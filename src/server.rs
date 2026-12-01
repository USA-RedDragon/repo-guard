//! Receives GitHub webhooks and runs the periodic sweep.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use sha2::Sha256;
use tokio::sync::{Semaphore, mpsc};
use tracing::{debug, error, info, warn};

use crate::guard::{Api, Guard};

const MAX_BODY: usize = 5 << 20;
const QUEUE_SIZE: usize = 1024;

/// Shared state of the webhook handler.
pub struct Hook {
    owner: String,
    secret: Vec<u8>,
    pending: Mutex<HashSet<String>>,
    queue: mpsc::Sender<String>,
}

/// The webhook handler and the receiving end of its queue.
pub fn router(owner: &str, secret: &str) -> (Router, Arc<Hook>, mpsc::Receiver<String>) {
    let (tx, rx) = mpsc::channel(QUEUE_SIZE);
    let hook = Arc::new(Hook {
        owner: owner.to_ascii_lowercase(),
        secret: secret.as_bytes().to_vec(),
        pending: Mutex::new(HashSet::new()),
        queue: tx,
    });
    let app = Router::new()
        .route("/webhook", post(webhook))
        .route("/healthz", get(|| async { StatusCode::OK }))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(Arc::clone(&hook));
    (app, hook, rx)
}

impl Hook {
    fn valid_signature(&self, body: &[u8], header: &str) -> bool {
        let Some(sig) = header.strip_prefix("sha256=") else {
            return false;
        };
        let Ok(got) = hex::decode(sig) else {
            return false;
        };
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&self.secret) else {
            return false;
        };
        mac.update(body);
        mac.verify_slice(&got).is_ok()
    }

    fn enqueue(&self, full_name: &str) {
        let Some((owner, _)) = full_name.split_once('/') else {
            return;
        };
        if !owner.eq_ignore_ascii_case(&self.owner) {
            return;
        }
        {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if !pending.insert(full_name.to_string()) {
                return;
            }
        }
        if self.queue.try_send(full_name.to_string()).is_err() {
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(full_name);
            warn!(
                repo = full_name,
                "queue full, leaving repo to the next sweep"
            );
        }
    }

    fn done(&self, full_name: &str) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(full_name);
    }
}

#[derive(Deserialize, Default)]
struct Payload {
    #[serde(default)]
    action: String,
    #[serde(default)]
    repository: Option<Named>,
    #[serde(default)]
    repositories_added: Vec<Named>,
}

#[derive(Deserialize)]
struct Named {
    full_name: String,
}

async fn webhook(State(hook): State<Arc<Hook>>, headers: HeaderMap, body: Bytes) -> StatusCode {
    let sig = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !hook.valid_signature(&body, sig) {
        return StatusCode::UNAUTHORIZED;
    }
    let event = headers
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if event == "ping" {
        return StatusCode::OK;
    }
    let Ok(payload) = serde_json::from_slice::<Payload>(&body) else {
        return StatusCode::BAD_REQUEST;
    };
    debug!(event, action = %payload.action, "webhook");
    match event {
        "repository" => {
            if !matches!(
                payload.action.as_str(),
                "deleted" | "archived" | "privatized"
            ) && let Some(repo) = &payload.repository
            {
                hook.enqueue(&repo.full_name);
            }
        }
        "installation_repositories" => {
            for repo in &payload.repositories_added {
                hook.enqueue(&repo.full_name);
            }
        }
        _ => {}
    }
    StatusCode::ACCEPTED
}

/// Reconciles queued repositories, `concurrency` at a time, until the queue closes.
pub async fn work<A: Api>(
    guard: Arc<Guard<A>>,
    hook: Arc<Hook>,
    mut rx: mpsc::Receiver<String>,
    concurrency: usize,
) {
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    while let Some(name) = rx.recv().await {
        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
            break;
        };
        hook.done(&name);
        let guard = Arc::clone(&guard);
        tokio::spawn(async move {
            let _permit = permit;
            let out = guard.reconcile(&name).await;
            guard.log(&out);
        });
    }
}

/// Checks every repository now and then every `interval`; a zero interval checks once.
pub async fn sweep_loop<A: Api>(guard: Arc<Guard<A>>, interval: Duration, concurrency: usize) {
    let mut ticker = (!interval.is_zero()).then(|| tokio::time::interval(interval));
    loop {
        if let Some(t) = ticker.as_mut() {
            t.tick().await;
        }
        match guard.sweep(concurrency).await {
            Ok(s) => info!(
                checked = s.checked,
                changed = s.changed,
                skipped = s.skipped,
                failed = s.failed,
                "sweep finished"
            ),
            Err(e) => error!(error = %e, "sweep failed"),
        }
        if ticker.is_none() {
            return;
        }
    }
}
