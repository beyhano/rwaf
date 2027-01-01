// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
//! Embedded decoy HTTP server used as a built-in honeypot target.
//!
//! The listener is managed by a background task that applies configuration
//! updates from [`HoneypotController`] live (start, stop, rebind) without a
//! process restart. It only serves a static decoy page and records hit counts.
use crate::state::{DEFAULT_EMBEDDED_HONEYPOT_LISTEN, EmbeddedHoneypotSettings};
use axum::Router;
use axum::extract::State;
use axum::response::Html;
use serde::Serialize;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::watch;

/// Static decoy response. Contains no real admin UI, endpoints, or data.
pub const DECOY_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Internal Portal</title>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f4f6f8;color:#1f2937;font-family:system-ui,-apple-system,sans-serif}
main{width:min(360px,92vw);padding:28px;background:#fff;border:1px solid #d1d5db;border-radius:6px;box-shadow:0 4px 18px rgba(0,0,0,.06)}
h1{margin:0 0 16px;font-size:1.3rem}
label{display:block;margin:10px 0 4px;font-size:.85rem;color:#4b5563}
input{width:100%;box-sizing:border-box;padding:8px 10px;border:1px solid #cbd5e1;border-radius:4px}
button{margin-top:18px;width:100%;padding:9px;border:0;border-radius:4px;background:#2563eb;color:#fff;font-size:.95rem}
p{min-height:1em;margin:12px 0 0;color:#b91c1c;font-size:.85rem}
</style>
</head>
<body>
<main>
<h1>Internal Portal — Sign in</h1>
<form method="post" action="/login">
<label for="u">Username</label>
<input id="u" name="username" autocomplete="username">
<label for="p">Password</label>
<input id="p" name="password" type="password" autocomplete="current-password">
<button type="submit">Sign in</button>
<p id="msg"></p>
</form>
</main>
</body>
</html>
"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoneypotServerConfig {
    pub enabled: bool,
    pub listen: String,
}

impl HoneypotServerConfig {
    pub fn from_settings(settings: &EmbeddedHoneypotSettings) -> Self {
        Self {
            enabled: settings.enabled,
            listen: settings.listen.trim().to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HoneypotServerStatus {
    pub running: bool,
    pub listen: String,
    pub error: Option<String>,
    pub hits: u64,
    pub last_hit_unix: Option<i64>,
}

#[derive(Debug)]
struct HoneypotRuntimeState {
    running: bool,
    listen: String,
    error: Option<String>,
}

#[derive(Clone)]
pub struct HoneypotController {
    tx: Arc<watch::Sender<HoneypotServerConfig>>,
    _keepalive: Arc<watch::Receiver<HoneypotServerConfig>>,
    state: Arc<Mutex<HoneypotRuntimeState>>,
    hits: Arc<AtomicU64>,
    last_hit_unix: Arc<AtomicI64>,
}

impl HoneypotController {
    pub fn new() -> Self {
        let initial = HoneypotServerConfig {
            enabled: false,
            listen: DEFAULT_EMBEDDED_HONEYPOT_LISTEN.to_string(),
        };
        let (tx, rx) = watch::channel(initial.clone());
        Self {
            tx: Arc::new(tx),
            _keepalive: Arc::new(rx),
            state: Arc::new(Mutex::new(HoneypotRuntimeState {
                running: false,
                listen: initial.listen,
                error: None,
            })),
            hits: Arc::new(AtomicU64::new(0)),
            last_hit_unix: Arc::new(AtomicI64::new(0)),
        }
    }

    pub fn apply_settings(&self, settings: &EmbeddedHoneypotSettings) {
        let _ = self.tx.send(HoneypotServerConfig::from_settings(settings));
    }

    pub fn subscribe(&self) -> watch::Receiver<HoneypotServerConfig> {
        self.tx.subscribe()
    }

    pub fn status(&self) -> HoneypotServerStatus {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let last_hit = self.last_hit_unix.load(Ordering::Relaxed);
        HoneypotServerStatus {
            running: state.running,
            listen: state.listen.clone(),
            error: state.error.clone(),
            hits: self.hits.load(Ordering::Relaxed),
            last_hit_unix: (last_hit > 0).then_some(last_hit),
        }
    }

    fn set_running(&self, listen: &str) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.running = true;
        state.listen = listen.to_string();
        state.error = None;
    }

    fn set_stopped(&self, listen: &str, error: Option<String>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.running = false;
        state.listen = listen.to_string();
        state.error = error;
    }

    fn record_hit(&self) {
        self.hits.fetch_add(1, Ordering::Relaxed);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|dur| dur.as_secs() as i64)
            .unwrap_or(0);
        self.last_hit_unix.store(now, Ordering::Relaxed);
    }
}

impl Default for HoneypotController {
    fn default() -> Self {
        Self::new()
    }
}

fn router(controller: HoneypotController) -> Router {
    Router::new().fallback(decoy).with_state(controller)
}

async fn decoy(State(controller): State<HoneypotController>) -> Html<&'static str> {
    controller.record_hit();
    Html(DECOY_HTML)
}

/// Background manager that starts, stops, and rebinds the embedded decoy
/// listener according to live settings updates.
pub async fn server_loop(controller: HoneypotController) {
    let mut rx = controller.subscribe();
    loop {
        let cfg = rx.borrow_and_update().clone();
        if !cfg.enabled {
            controller.set_stopped(&cfg.listen, None);
            if rx.changed().await.is_err() {
                break;
            }
            continue;
        }
        match tokio::net::TcpListener::bind(&cfg.listen).await {
            Ok(listener) => {
                let listen = cfg.listen.clone();
                controller.set_running(&listen);
                let listen_for_task = listen.clone();
                let app = router(controller.clone());
                let mut handle = tokio::spawn(async move {
                    if let Err(err) = axum::serve(listener, app).await {
                        tracing::error!(
                            error = %err,
                            listen = %listen_for_task,
                            "embedded honeypot server stopped"
                        );
                    }
                });
                let should_break = loop {
                    tokio::select! {
                        changed = rx.changed() => {
                            if changed.is_err() {
                                handle.abort();
                                let _ = handle.await;
                                break true;
                            }
                            let next = rx.borrow().clone();
                            if next.enabled && next.listen == listen {
                                // Identical running config: avoid needless rebind.
                                continue;
                            }
                            handle.abort();
                            let _ = handle.await;
                            break false;
                        }
                        _ = &mut handle => {
                            controller.set_stopped(
                                &listen,
                                Some(format!("embedded honeypot server on {listen} stopped unexpectedly")),
                            );
                            if rx.changed().await.is_err() {
                                break true;
                            }
                            break false;
                        }
                    }
                };
                if should_break {
                    break;
                }
            }
            Err(err) => {
                let message = format!(
                    "failed to bind embedded honeypot server on {}: {err}",
                    cfg.listen
                );
                tracing::error!(
                    listen = %cfg.listen,
                    error = %err,
                    "embedded honeypot bind failed"
                );
                controller.set_stopped(&cfg.listen, Some(message));
                if rx.changed().await.is_err() {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn free_addr() -> std::net::SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    }

    async fn wait_status<F>(
        controller: &HoneypotController,
        mut predicate: F,
    ) -> HoneypotServerStatus
    where
        F: FnMut(&HoneypotServerStatus) -> bool,
    {
        for _ in 0..150 {
            let status = controller.status();
            if predicate(&status) {
                return status;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        controller.status()
    }

    #[tokio::test]
    async fn starts_stops_and_records_hits() {
        let addr = free_addr();
        let controller = HoneypotController::new();
        let task = tokio::spawn(server_loop(controller.clone()));
        controller.apply_settings(&EmbeddedHoneypotSettings {
            enabled: true,
            listen: addr.to_string(),
        });
        let status = wait_status(&controller, |s| s.running).await;
        assert!(status.running, "status: {status:?}");
        assert_eq!(status.listen, addr.to_string());
        assert!(status.error.is_none());

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /probe HTTP/1.1\r\nHost: decoy\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let text = String::from_utf8_lossy(&response);
        assert!(text.contains("200 OK"), "response: {text}");
        assert!(text.contains("Internal Portal"), "response: {text}");

        let status = wait_status(&controller, |s| s.hits >= 1).await;
        assert!(status.hits >= 1, "status: {status:?}");
        assert!(status.last_hit_unix.is_some());

        controller.apply_settings(&EmbeddedHoneypotSettings {
            enabled: false,
            listen: addr.to_string(),
        });
        let status = wait_status(&controller, |s| !s.running).await;
        assert!(!status.running);
        assert!(status.error.is_none());
        for _ in 0..50 {
            if tokio::net::TcpStream::connect(addr).await.is_err() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(tokio::net::TcpStream::connect(addr).await.is_err());
        task.abort();
    }

    #[tokio::test]
    async fn reports_bind_errors_and_recovers() {
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let blocked_addr = occupied.local_addr().unwrap();
        let free = free_addr();
        let controller = HoneypotController::new();
        let task = tokio::spawn(server_loop(controller.clone()));
        controller.apply_settings(&EmbeddedHoneypotSettings {
            enabled: true,
            listen: blocked_addr.to_string(),
        });
        let status = wait_status(&controller, |s| s.error.is_some()).await;
        assert!(!status.running);
        assert!(
            status
                .error
                .as_deref()
                .unwrap_or("")
                .contains("failed to bind")
        );

        controller.apply_settings(&EmbeddedHoneypotSettings {
            enabled: true,
            listen: free.to_string(),
        });
        let status = wait_status(&controller, |s| s.running && s.error.is_none()).await;
        assert!(status.running, "status: {status:?}");
        assert_eq!(status.listen, free.to_string());
        drop(occupied);
        task.abort();
    }

    #[tokio::test]
    async fn rapid_rebind_and_identical_update_do_not_fail() {
        let addr_a = free_addr();
        let addr_b = free_addr();
        let controller = HoneypotController::new();
        let task = tokio::spawn(server_loop(controller.clone()));

        controller.apply_settings(&EmbeddedHoneypotSettings {
            enabled: true,
            listen: addr_a.to_string(),
        });
        let status =
            wait_status(&controller, |s| s.running && s.listen == addr_a.to_string()).await;
        assert!(
            status.running && status.error.is_none(),
            "status: {status:?}"
        );

        // Identical config update keeps listener running cleanly.
        controller.apply_settings(&EmbeddedHoneypotSettings {
            enabled: true,
            listen: addr_a.to_string(),
        });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let status = controller.status();
        assert!(
            status.running && status.error.is_none(),
            "status: {status:?}"
        );

        // Rapid switch A -> B -> A must wait for the old listener to release its socket.
        controller.apply_settings(&EmbeddedHoneypotSettings {
            enabled: true,
            listen: addr_b.to_string(),
        });
        let status =
            wait_status(&controller, |s| s.running && s.listen == addr_b.to_string()).await;
        assert!(
            status.running && status.error.is_none(),
            "status: {status:?}"
        );

        controller.apply_settings(&EmbeddedHoneypotSettings {
            enabled: true,
            listen: addr_a.to_string(),
        });
        let status =
            wait_status(&controller, |s| s.running && s.listen == addr_a.to_string()).await;
        assert!(
            status.running && status.error.is_none(),
            "status: {status:?}"
        );

        task.abort();
    }
}
