use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use repo_guard::config::Policy;
use repo_guard::github::{self, Repo, Ruleset};
use repo_guard::guard::{Api, Guard};
use repo_guard::server;
use sha2::Sha256;
use tokio::sync::mpsc;

const SECRET: &str = "s3cret";

struct Recorder(mpsc::UnboundedSender<String>);

impl Api for Recorder {
    async fn installation_repos(&self) -> github::Result<Vec<Repo>> {
        Ok(Vec::new())
    }
    async fn repo(&self, n: &str) -> github::Result<Repo> {
        let _ = self.0.send(n.to_string());
        Ok(Repo {
            full_name: n.into(),
            archived: true,
            ..Repo::default()
        })
    }
    async fn update_repo(&self, _: &str, _: &serde_json::Value) -> github::Result<()> {
        Ok(())
    }
    async fn fork_approval(&self, _: &str) -> github::Result<String> {
        Ok(String::new())
    }
    async fn set_fork_approval(&self, _: &str, _: &str) -> github::Result<()> {
        Ok(())
    }
    async fn rulesets(&self, _: &str) -> github::Result<Vec<Ruleset>> {
        Ok(Vec::new())
    }
    async fn create_ruleset(&self, _: &str, _: &Ruleset) -> github::Result<()> {
        Ok(())
    }
    async fn branch_protection(
        &self,
        _: &str,
        _: &str,
    ) -> github::Result<Option<repo_guard::github::Protection>> {
        Ok(None)
    }
    async fn delete_branch_protection(&self, _: &str, _: &str) -> github::Result<()> {
        Ok(())
    }
}

fn sign(body: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
    mac.update(body.as_bytes());
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

async fn start() -> (String, mpsc::UnboundedReceiver<String>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (tx, rx) = mpsc::unbounded_channel();
    let guard = Arc::new(Guard::new(Recorder(tx), Policy::default(), true));
    let (app, hook, queue) = server::router("Alice", SECRET);
    tokio::spawn(server::work(guard, hook, queue, 2));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), rx)
}

async fn post(base: &str, event: &str, body: &str, sig: &str) -> u16 {
    reqwest::Client::new()
        .post(format!("{base}/webhook"))
        .header("x-github-event", event)
        .header("x-hub-signature-256", sig)
        .body(body.to_string())
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

async fn expect(rx: &mut mpsc::UnboundedReceiver<String>, want: &str) {
    let got = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap_or_else(|_| panic!("{want} was never reconciled"))
        .unwrap();
    assert_eq!(got, want);
}

async fn expect_none(rx: &mut mpsc::UnboundedReceiver<String>) {
    if let Ok(got) = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await {
        panic!("unexpected reconcile of {got:?}");
    }
}

#[tokio::test]
async fn webhook_queues_new_repositories_and_rejects_bad_requests() {
    let (base, mut rx) = start().await;

    let created = r#"{"action":"created","repository":{"full_name":"alice/new"}}"#;
    assert_eq!(
        post(&base, "repository", created, &sign(created)).await,
        202
    );
    expect(&mut rx, "alice/new").await;

    assert_eq!(post(&base, "repository", created, "sha256=00").await, 401);
    assert_eq!(post(&base, "repository", created, "").await, 401);
    expect_none(&mut rx).await;

    let other = r#"{"action":"created","repository":{"full_name":"mallory/x"}}"#;
    post(&base, "repository", other, &sign(other)).await;
    expect_none(&mut rx).await;

    let deleted = r#"{"action":"deleted","repository":{"full_name":"alice/gone"}}"#;
    post(&base, "repository", deleted, &sign(deleted)).await;
    expect_none(&mut rx).await;

    let added = r#"{"action":"added","repositories_added":[{"full_name":"alice/one"},{"full_name":"alice/two"}]}"#;
    assert_eq!(
        post(&base, "installation_repositories", added, &sign(added)).await,
        202
    );
    let mut got = vec![rx.recv().await.unwrap(), rx.recv().await.unwrap()];
    got.sort();
    assert_eq!(got, ["alice/one", "alice/two"]);

    let ping = r#"{"zen":"hi"}"#;
    assert_eq!(post(&base, "ping", ping, &sign(ping)).await, 200);
    assert_eq!(post(&base, "repository", "{", &sign("{")).await, 400);

    let health = reqwest::get(format!("{base}/healthz")).await.unwrap();
    assert_eq!(health.status().as_u16(), 200);
}
