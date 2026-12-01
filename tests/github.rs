use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use repo_guard::github::Client;
use serde_json::{Value, json};

#[derive(Default)]
struct Counts {
    tokens: AtomicUsize,
    repo_calls: AtomicUsize,
}

fn private_key() -> String {
    let out = Command::new("openssl")
        .args(["genrsa", "-traditional", "2048"])
        .output()
        .expect("openssl is needed to make a test key");
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}

async fn serve(counts: Arc<Counts>) -> String {
    let app = Router::new()
        .route(
            "/users/alice/installation",
            get(|h: HeaderMap| async move {
                let bearer = h["authorization"].to_str().unwrap().to_string();
                assert_eq!(bearer.trim_start_matches("Bearer ").split('.').count(), 3);
                Json(json!({"id": 7}))
            }),
        )
        .route(
            "/app/installations/7/access_tokens",
            post(|State(c): State<Arc<Counts>>| async move {
                c.tokens.fetch_add(1, Ordering::SeqCst);
                Json(json!({"token": "tok", "expires_at": "2099-01-01T00:00:00Z"}))
            }),
        )
        .route(
            "/repos/alice/x",
            get(|State(c): State<Arc<Counts>>, h: HeaderMap| async move {
                assert_eq!(h["authorization"], "Bearer tok");
                if c.repo_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    return (
                        StatusCode::TOO_MANY_REQUESTS,
                        [("retry-after", "0")],
                        String::new(),
                    );
                }
                (
                    StatusCode::OK,
                    [("retry-after", "0")],
                    json!({"name":"x","full_name":"alice/x","allow_squash_merge":true}).to_string(),
                )
            }),
        )
        .route(
            "/repos/alice/nope/branches/main/protection",
            get(|| async {
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({"message": "Branch not protected"})),
                )
            }),
        )
        .route(
            "/repos/alice/missing",
            get(|| async { (StatusCode::NOT_FOUND, Json(Value::Null)) }),
        )
        .with_state(counts);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

#[tokio::test]
async fn authenticates_caches_the_token_and_retries_once() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let counts = Arc::new(Counts::default());
    let base = serve(Arc::clone(&counts)).await;
    let client = Client::new(&base, 42, &private_key(), "alice").unwrap();

    for _ in 0..2 {
        let r = client.repo("alice/x").await.unwrap();
        assert_eq!(r.full_name, "alice/x");
        assert!(r.allow_squash_merge);
    }
    assert_eq!(counts.tokens.load(Ordering::SeqCst), 1);
    assert_eq!(counts.repo_calls.load(Ordering::SeqCst), 3);

    assert!(
        client
            .branch_protection("alice/nope", "main")
            .await
            .unwrap()
            .is_none()
    );
    let err = client.repo("alice/missing").await.unwrap_err();
    assert!(err.is_status(StatusCode::NOT_FOUND), "{err}");
}

#[test]
fn a_bad_key_is_rejected() {
    assert!(Client::new("http://x", 1, "not pem", "alice").is_err());
}
