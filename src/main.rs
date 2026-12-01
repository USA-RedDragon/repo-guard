use std::process::ExitCode;
use std::sync::Arc;

use repo_guard::config::{self, AppConfig};
use repo_guard::github::Client;
use repo_guard::guard::Guard;
use repo_guard::server;
use tracing::{error, info};

#[tokio::main]
async fn main() -> ExitCode {
    let (cfg, sweep_once) = match config::load() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("repo-guard: failed to load config: {e}");
            return ExitCode::FAILURE;
        }
    };
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(&cfg.log_level))
        .init();
    if rustls::crypto::ring::default_provider()
        .install_default()
        .is_err()
    {
        error!("could not install the TLS provider");
        return ExitCode::FAILURE;
    }
    match run(cfg, sweep_once).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("{e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cfg: AppConfig, sweep_once: bool) -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::new(
        &cfg.github.api_url,
        cfg.github.app_id,
        &cfg.github.private_key,
        &cfg.github.owner,
    )?;
    let guard = Arc::new(Guard::new(client, cfg.policy.clone(), cfg.dry_run));
    let concurrency = cfg.sweep.concurrency;

    if sweep_once {
        let s = guard.sweep(concurrency).await?;
        info!(
            checked = s.checked,
            changed = s.changed,
            skipped = s.skipped,
            failed = s.failed,
            dry_run = cfg.dry_run,
            "sweep finished"
        );
        if s.failed > 0 {
            return Err(format!("{} repositories failed", s.failed).into());
        }
        return Ok(());
    }

    let (app, hook, rx) = server::router(&cfg.github.owner, &cfg.github.webhook_secret);
    tokio::spawn(server::work(Arc::clone(&guard), hook, rx, concurrency));
    tokio::spawn(server::sweep_loop(
        guard,
        cfg.sweep.interval.get(),
        concurrency,
    ));

    let host = cfg.http.host.trim_matches(|c| c == '[' || c == ']');
    let listener = tokio::net::TcpListener::bind((host, cfg.http.port)).await?;
    info!(addr = %listener.local_addr()?, dry_run = cfg.dry_run, "listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
