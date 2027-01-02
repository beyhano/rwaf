// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
//! Embedded decoy HTTP server used as a built-in honeypot target.
//!
//! The listener is managed by a background task that applies configuration
//! updates from [`HoneypotController`] live (start, stop, rebind) without a
//! process restart. It serves a static decoy page, records hit counts, and
//! captures a bounded in-memory log of attacker activity (paths, headers,
//! body previews, and fake login form attempts).
use crate::state::{DEFAULT_EMBEDDED_HONEYPOT_LISTEN, EmbeddedHoneypotSettings};
use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, Method, header};
use axum::response::Html;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::watch;

/// Maximum number of honeypot events retained in memory.
pub const MAX_CAPTURED_EVENTS: usize = 500;
const MAX_CAPTURE_READ_BYTES: usize = 16 * 1024;
const MAX_BODY_PREVIEW_BYTES: usize = 2048;
const MAX_PATH_CHARS: usize = 512;
const MAX_HEADER_VALUE_CHARS: usize = 256;
const MAX_CRED_CHARS: usize = 128;
const MAX_CAPTURED_HEADERS: usize = 8;

const INTERESTING_HEADERS: [&str; 6] = [
    "referer",
    "origin",
    "accept-language",
    "cookie",
    "authorization",
    "x-forwarded-for",
];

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

/// Static decoy response for POST submissions, giving realistic feedback.
pub const DECOY_LOGIN_FAILED_HTML: &str = r#"<!DOCTYPE html>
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
<p id="msg">Invalid username or password.</p>
</form>
</main>
</body>
</html>
"#;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapturedCredentials {
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HoneypotEvent {
    pub id: u64,
    pub timestamp_unix: i64,
    pub client_ip: String,
    pub host: String,
    pub method: String,
    pub path: String,
    pub user_agent: Option<String>,
    pub content_type: Option<String>,
    pub request_id: Option<String>,
    pub reason: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body_preview: Option<String>,
    pub body_size: usize,
    pub body_truncated: bool,
    pub credentials: Option<CapturedCredentials>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HoneypotEventsSummary {
    pub unique_ips: usize,
    pub credential_attempts: usize,
    pub post_payloads: usize,
}

#[derive(Debug, Clone)]
pub struct HoneypotEventsPage {
    pub events: Vec<HoneypotEvent>,
    pub total_captured: usize,
    pub total_matched: usize,
    pub offset: usize,
    pub limit: usize,
    pub summary: HoneypotEventsSummary,
}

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
    pub captured_events: usize,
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
    next_event_id: Arc<AtomicU64>,
    events: Arc<Mutex<VecDeque<HoneypotEvent>>>,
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
            next_event_id: Arc::new(AtomicU64::new(0)),
            events: Arc::new(Mutex::new(VecDeque::new())),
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
        let captured_events = self
            .events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        let last_hit = self.last_hit_unix.load(Ordering::Relaxed);
        HoneypotServerStatus {
            running: state.running,
            listen: state.listen.clone(),
            error: state.error.clone(),
            hits: self.hits.load(Ordering::Relaxed),
            last_hit_unix: (last_hit > 0).then_some(last_hit),
            captured_events,
        }
    }

    pub fn record_event(&self, mut event: HoneypotEvent) {
        self.hits.fetch_add(1, Ordering::Relaxed);
        let now = if event.timestamp_unix > 0 {
            event.timestamp_unix
        } else {
            now_unix()
        };
        event.timestamp_unix = now;
        self.last_hit_unix.store(now, Ordering::Relaxed);
        event.id = self.next_event_id.fetch_add(1, Ordering::Relaxed) + 1;

        let mut events = self
            .events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if events.len() >= MAX_CAPTURED_EVENTS {
            events.pop_front();
        }
        events.push_back(event);
    }

    pub fn events(&self, limit: usize, search: Option<&str>) -> (Vec<HoneypotEvent>, usize) {
        let page = self.events_page(limit, 0, search);
        (page.events, page.total_captured)
    }

    pub fn events_page(
        &self,
        limit: usize,
        offset: usize,
        search: Option<&str>,
    ) -> HoneypotEventsPage {
        let needle = search
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_ascii_lowercase);
        let events = self
            .events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let total_captured = events.len();
        let capped_limit = limit.clamp(1, MAX_CAPTURED_EVENTS);

        let mut total_matched = 0usize;
        let mut unique_ips = HashSet::new();
        let mut credential_attempts = 0usize;
        let mut post_payloads = 0usize;
        let mut page_events = Vec::new();

        for ev in events.iter().rev() {
            if let Some(q) = needle.as_deref()
                && !event_matches_query(ev, q)
            {
                continue;
            }
            let matched_idx = total_matched;
            total_matched += 1;

            if !ev.client_ip.is_empty() {
                unique_ips.insert(ev.client_ip.as_str());
            }
            if ev
                .credentials
                .as_ref()
                .is_some_and(|c| c.username.is_some() || c.password.is_some())
            {
                credential_attempts += 1;
            }
            if ev.method == "POST" || ev.body_size > 0 {
                post_payloads += 1;
            }

            if matched_idx >= offset && page_events.len() < capped_limit {
                page_events.push(ev.clone());
            }
        }

        HoneypotEventsPage {
            events: page_events,
            total_captured,
            total_matched,
            offset,
            limit: capped_limit,
            summary: HoneypotEventsSummary {
                unique_ips: unique_ips.len(),
                credential_attempts,
                post_payloads,
            },
        }
    }

    pub fn clear_events(&self) -> usize {
        let mut events = self
            .events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let removed = events.len();
        events.clear();
        removed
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
}

impl Default for HoneypotController {
    fn default() -> Self {
        Self::new()
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur| dur.as_secs() as i64)
        .unwrap_or(0)
}

fn sanitize_text(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in input.chars() {
        if out.chars().count() >= max_chars {
            break;
        }
        if ch.is_control() && !matches!(ch, '\t' | '\n' | '\r') {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

fn header_string(headers: &HeaderMap, name: &str, max_chars: usize) -> Option<String> {
    let value = headers.get(name)?.to_str().ok()?.trim();
    if value.is_empty() {
        return None;
    }
    Some(sanitize_text(value, max_chars))
}

fn resolve_client_ip(headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
    if let Some(real_ip) = header_string(headers, "x-real-ip", 64) {
        return real_ip;
    }
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = xff.split(',').map(str::trim).find(|item| !item.is_empty())
    {
        return sanitize_text(first, 64);
    }
    peer.map(|addr| addr.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn extract_interesting_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for name in INTERESTING_HEADERS {
        if out.len() >= MAX_CAPTURED_HEADERS {
            break;
        }
        if let Some(value) = header_string(headers, name, MAX_HEADER_VALUE_CHARS) {
            out.push((name.to_string(), value));
        }
    }
    out
}

fn is_username_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "username" | "user" | "email" | "login" | "uname" | "log"
    )
}

fn is_password_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "password" | "pass" | "passwd" | "pwd"
    )
}

fn decode_form_component(raw: &str) -> String {
    let replaced = raw.replace('+', " ");
    percent_decode_str(&replaced)
        .decode_utf8_lossy()
        .into_owned()
}

fn extract_credentials(content_type: Option<&str>, body: &[u8]) -> Option<CapturedCredentials> {
    if body.is_empty() {
        return None;
    }
    let ct_lower = content_type.unwrap_or("").to_ascii_lowercase();
    let mut username: Option<String> = None;
    let mut password: Option<String> = None;

    if ct_lower.contains("json") || body.first().is_some_and(|b| *b == b'{') {
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_slice(body) {
            for (key, value) in map {
                let Some(text) = value.as_str() else {
                    continue;
                };
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if username.is_none() && is_username_key(&key) {
                    username = Some(sanitize_text(trimmed, MAX_CRED_CHARS));
                } else if password.is_none() && is_password_key(&key) {
                    password = Some(sanitize_text(trimmed, MAX_CRED_CHARS));
                }
            }
        }
    } else if ct_lower.contains("x-www-form-urlencoded")
        || (body.contains(&b'=') && !body.starts_with(b"{"))
    {
        let text = String::from_utf8_lossy(body);
        for pair in text.split('&') {
            let Some((raw_key, raw_val)) = pair.split_once('=') else {
                continue;
            };
            let key = decode_form_component(raw_key);
            let val = decode_form_component(raw_val);
            let trimmed = val.trim();
            if trimmed.is_empty() {
                continue;
            }
            if username.is_none() && is_username_key(&key) {
                username = Some(sanitize_text(trimmed, MAX_CRED_CHARS));
            } else if password.is_none() && is_password_key(&key) {
                password = Some(sanitize_text(trimmed, MAX_CRED_CHARS));
            }
        }
    }

    if username.is_some() || password.is_some() {
        Some(CapturedCredentials { username, password })
    } else {
        None
    }
}

fn contains_ignore_case(haystack: &str, needle_lower: &str) -> bool {
    haystack.to_ascii_lowercase().contains(needle_lower)
}

fn event_matches_query(ev: &HoneypotEvent, needle_lower: &str) -> bool {
    if contains_ignore_case(&ev.client_ip, needle_lower)
        || contains_ignore_case(&ev.host, needle_lower)
        || contains_ignore_case(&ev.method, needle_lower)
        || contains_ignore_case(&ev.path, needle_lower)
    {
        return true;
    }
    if ev
        .user_agent
        .as_deref()
        .is_some_and(|v| contains_ignore_case(v, needle_lower))
        || ev
            .request_id
            .as_deref()
            .is_some_and(|v| contains_ignore_case(v, needle_lower))
        || ev
            .reason
            .as_deref()
            .is_some_and(|v| contains_ignore_case(v, needle_lower))
        || ev
            .body_preview
            .as_deref()
            .is_some_and(|v| contains_ignore_case(v, needle_lower))
    {
        return true;
    }
    if let Some(creds) = &ev.credentials
        && (creds
            .username
            .as_deref()
            .is_some_and(|v| contains_ignore_case(v, needle_lower))
            || creds
                .password
                .as_deref()
                .is_some_and(|v| contains_ignore_case(v, needle_lower)))
    {
        return true;
    }
    false
}

fn router(controller: HoneypotController) -> Router {
    Router::new().fallback(decoy).with_state(controller)
}

async fn decoy(State(controller): State<HoneypotController>, req: Request) -> Html<&'static str> {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0);
    let method = req.method().clone();
    let raw_path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or_else(|| req.uri().path());
    let path = sanitize_text(raw_path, MAX_PATH_CHARS);
    let headers = req.headers();
    let client_ip = resolve_client_ip(headers, peer);
    let host = header_string(headers, "x-forwarded-host", 255)
        .or_else(|| header_string(headers, "host", 255))
        .unwrap_or_else(|| "-".to_string());
    let user_agent = header_string(headers, "user-agent", MAX_HEADER_VALUE_CHARS);
    let content_type = header_string(headers, "content-type", 128);
    let request_id = header_string(headers, "x-request-id", 128);
    let reason = header_string(headers, "x-rwaf-honeypot-reason", 64);
    let captured_headers = extract_interesting_headers(headers);
    let content_length_hint = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok());

    let (body_preview, body_size, body_truncated, credentials) =
        match axum::body::to_bytes(req.into_body(), MAX_CAPTURE_READ_BYTES).await {
            Ok(bytes) => {
                let size = bytes.len();
                let truncated = size > MAX_BODY_PREVIEW_BYTES;
                let creds = extract_credentials(content_type.as_deref(), &bytes);
                let preview = if size > 0 {
                    let slice = &bytes[..size.min(MAX_BODY_PREVIEW_BYTES)];
                    let lossy = String::from_utf8_lossy(slice);
                    let cleaned = sanitize_text(&lossy, MAX_BODY_PREVIEW_BYTES);
                    if cleaned.trim().is_empty() {
                        None
                    } else {
                        Some(cleaned)
                    }
                } else {
                    None
                };
                (preview, size, truncated, creds)
            }
            Err(_) => (
                None,
                content_length_hint.unwrap_or(MAX_CAPTURE_READ_BYTES),
                true,
                None,
            ),
        };

    controller.record_event(HoneypotEvent {
        id: 0,
        timestamp_unix: now_unix(),
        client_ip,
        host,
        method: method.to_string(),
        path,
        user_agent,
        content_type,
        request_id,
        reason,
        headers: captured_headers,
        body_preview,
        body_size,
        body_truncated,
        credentials,
    });

    if method == Method::POST {
        Html(DECOY_LOGIN_FAILED_HTML)
    } else {
        Html(DECOY_HTML)
    }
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
                    if let Err(err) = axum::serve(
                        listener,
                        app.into_make_service_with_connect_info::<SocketAddr>(),
                    )
                    .await
                    {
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

    #[tokio::test]
    async fn captures_get_post_credentials_and_json_payloads() {
        let addr = free_addr();
        let controller = HoneypotController::new();
        let task = tokio::spawn(server_loop(controller.clone()));
        controller.apply_settings(&EmbeddedHoneypotSettings {
            enabled: true,
            listen: addr.to_string(),
        });
        let status = wait_status(&controller, |s| s.running).await;
        assert!(status.running);

        // Form-urlencoded POST with credentials and forwarded rwaf headers.
        let form = "username=admin%40corp.local&password=s3cr3t%2Bpass";
        let req = format!(
            "POST /login?next=%2Fadmin HTTP/1.1\r\nHost: decoy\r\nX-Forwarded-Host: app.example.com\r\nX-Real-IP: 203.0.113.55\r\nX-Request-Id: req-123\r\nX-Rwaf-Honeypot-Reason: honeypot_trap\r\nUser-Agent: evil-scanner/1.0\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
            form.len()
        );
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let text = String::from_utf8_lossy(&response);
        assert!(text.contains("200 OK"));
        assert!(text.contains("Internal Portal"));
        assert!(text.contains("Invalid username or password."));

        // JSON POST.
        let json_body = r#"{"user":"root","pass":"toor123"}"#;
        let req2 = format!(
            "POST /api/login HTTP/1.1\r\nHost: decoy\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
            json_body.len()
        );
        let mut stream2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream2.write_all(req2.as_bytes()).await.unwrap();
        let mut response2 = Vec::new();
        stream2.read_to_end(&mut response2).await.unwrap();

        let status = wait_status(&controller, |s| s.captured_events >= 2).await;
        assert_eq!(status.captured_events, 2);

        let (events, total) = controller.events(10, None);
        assert_eq!(total, 2);
        assert_eq!(events.len(), 2);

        // Newest first: JSON POST.
        assert_eq!(events[0].method, "POST");
        assert_eq!(events[0].path, "/api/login");
        assert_eq!(events[0].client_ip, "127.0.0.1");
        assert_eq!(
            events[0].credentials,
            Some(CapturedCredentials {
                username: Some("root".to_string()),
                password: Some("toor123".to_string()),
            })
        );

        // Older: form POST.
        assert_eq!(events[1].client_ip, "203.0.113.55");
        assert_eq!(events[1].host, "app.example.com");
        assert_eq!(events[1].path, "/login?next=%2Fadmin");
        assert_eq!(events[1].request_id.as_deref(), Some("req-123"));
        assert_eq!(events[1].reason.as_deref(), Some("honeypot_trap"));
        assert_eq!(events[1].user_agent.as_deref(), Some("evil-scanner/1.0"));
        assert_eq!(
            events[1].credentials,
            Some(CapturedCredentials {
                username: Some("admin@corp.local".to_string()),
                password: Some("s3cr3t+pass".to_string()),
            })
        );

        // Search filter.
        let (filtered, total_after_filter) = controller.events(10, Some("s3cr3t"));
        assert_eq!(total_after_filter, 2);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].client_ip, "203.0.113.55");

        task.abort();
    }

    #[tokio::test]
    async fn ring_buffer_caps_events_handles_oversized_body_and_clears() {
        let addr = free_addr();
        let controller = HoneypotController::new();
        let task = tokio::spawn(server_loop(controller.clone()));
        controller.apply_settings(&EmbeddedHoneypotSettings {
            enabled: true,
            listen: addr.to_string(),
        });
        let status = wait_status(&controller, |s| s.running).await;
        assert!(status.running);

        // Body > 16 KiB must still return 200 OK and mark body_truncated=true.
        let big_body = "A".repeat(MAX_CAPTURE_READ_BYTES + 2048);
        let req = format!(
            "POST /upload HTTP/1.1\r\nHost: decoy\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_body}",
            big_body.len()
        );
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        assert!(String::from_utf8_lossy(&response).contains("200 OK"));

        let status = wait_status(&controller, |s| s.captured_events >= 1).await;
        assert_eq!(status.captured_events, 1);
        let (events, _) = controller.events(5, None);
        assert!(events[0].body_truncated);
        assert!(events[0].body_preview.is_none());
        assert_eq!(events[0].body_size, big_body.len());

        // Fill past MAX_CAPTURED_EVENTS to verify FIFO eviction.
        for i in 0..(MAX_CAPTURED_EVENTS + 10) {
            controller.record_event(HoneypotEvent {
                id: 0,
                timestamp_unix: 1_700_000_000 + i as i64,
                client_ip: "198.51.100.1".to_string(),
                host: "test".to_string(),
                method: "GET".to_string(),
                path: format!("/p/{i}"),
                user_agent: None,
                content_type: None,
                request_id: None,
                reason: None,
                headers: Vec::new(),
                body_preview: None,
                body_size: 0,
                body_truncated: false,
                credentials: None,
            });
        }
        let (capped, total) = controller.events(MAX_CAPTURED_EVENTS + 50, None);
        assert_eq!(total, MAX_CAPTURED_EVENTS);
        assert_eq!(capped.len(), MAX_CAPTURED_EVENTS);
        assert_eq!(capped[0].path, format!("/p/{}", MAX_CAPTURED_EVENTS + 9));
        assert_eq!(capped[MAX_CAPTURED_EVENTS - 1].path, "/p/10");

        let removed = controller.clear_events();
        assert_eq!(removed, MAX_CAPTURED_EVENTS);
        assert_eq!(controller.status().captured_events, 0);

        task.abort();
    }

    #[test]
    fn events_page_paginates_filters_and_computes_full_summary() {
        let controller = HoneypotController::new();
        let samples = [
            (
                "198.51.100.1",
                "GET",
                "/a",
                0,
                None,
                Some("bot-alpha"),
            ),
            (
                "198.51.100.2",
                "POST",
                "/login",
                20,
                Some(CapturedCredentials {
                    username: Some("admin".to_string()),
                    password: Some("1234".to_string()),
                }),
                Some("bot-alpha"),
            ),
            (
                "198.51.100.1",
                "PUT",
                "/upload",
                12,
                None,
                Some("bot-beta"),
            ),
            (
                "198.51.100.3",
                "POST",
                "/wp-login.php",
                30,
                Some(CapturedCredentials {
                    username: Some("root".to_string()),
                    password: None,
                }),
                Some("bot-alpha"),
            ),
            (
                "198.51.100.4",
                "GET",
                "/robots.txt",
                0,
                None,
                Some("bot-gamma"),
            ),
        ];
        for (idx, (ip, method, path, body_size, creds, ua)) in samples.into_iter().enumerate() {
            controller.record_event(HoneypotEvent {
                id: 0,
                timestamp_unix: 1_700_000_000 + idx as i64,
                client_ip: ip.to_string(),
                host: "decoy.example".to_string(),
                method: method.to_string(),
                path: path.to_string(),
                user_agent: ua.map(str::to_string),
                content_type: None,
                request_id: None,
                reason: Some("honeypot_trap".to_string()),
                headers: Vec::new(),
                body_preview: None,
                body_size,
                body_truncated: false,
                credentials: creds,
            });
        }

        // Page 1 (newest first: /robots.txt, /wp-login.php)
        let p1 = controller.events_page(2, 0, None);
        assert_eq!(p1.total_captured, 5);
        assert_eq!(p1.total_matched, 5);
        assert_eq!(p1.offset, 0);
        assert_eq!(p1.limit, 2);
        assert_eq!(
            p1.events.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(),
            vec!["/robots.txt", "/wp-login.php"]
        );
        // Summary reflects all 5 matching events, not just page 1.
        assert_eq!(
            p1.summary,
            HoneypotEventsSummary {
                unique_ips: 4,
                credential_attempts: 2,
                post_payloads: 3,
            }
        );

        // Page 2 (/upload, /login)
        let p2 = controller.events_page(2, 2, None);
        assert_eq!(p2.total_matched, 5);
        assert_eq!(p2.offset, 2);
        assert_eq!(
            p2.events.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(),
            vec!["/upload", "/login"]
        );
        assert_eq!(p2.summary, p1.summary);

        // Out-of-range offset returns empty events but preserves totals & summary.
        let p_empty = controller.events_page(2, 99, None);
        assert!(p_empty.events.is_empty());
        assert_eq!(p_empty.total_captured, 5);
        assert_eq!(p_empty.total_matched, 5);
        assert_eq!(p_empty.offset, 99);
        assert_eq!(p_empty.summary, p1.summary);

        // Search + offset pagination combined.
        let filtered = controller.events_page(1, 1, Some("bot-alpha"));
        assert_eq!(filtered.total_captured, 5);
        assert_eq!(filtered.total_matched, 3);
        assert_eq!(filtered.events.len(), 1);
        assert_eq!(filtered.events[0].path, "/login");
        assert_eq!(
            filtered.summary,
            HoneypotEventsSummary {
                unique_ips: 3,
                credential_attempts: 2,
                post_payloads: 2,
            }
        );
    }
}
