// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::logs::{LogAction, LogEntry};
use crate::state::AlertingSettings;
use arc_swap::ArcSwap;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

const ALERT_HISTORY_LIMIT: usize = 50;
const SEEN_ATTACKER_IP_LIMIT: usize = 4_096;
const ALERT_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const TELEGRAM_MAX_TEXT_CHARS: usize = 3_500;

#[derive(Debug, Clone, Serialize)]
pub struct AlertHistoryEntry {
    pub id: u64,
    pub timestamp_unix: i64,
    pub event: String,
    pub summary: String,
    pub delivered_channels: Vec<String>,
    pub failed_channels: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AlertDeliveryResult {
    pub delivered_channels: Vec<String>,
    pub failed_channels: Vec<String>,
    pub errors: Vec<String>,
}

impl AlertDeliveryResult {
    fn empty() -> Self {
        Self {
            delivered_channels: Vec::new(),
            failed_channels: Vec::new(),
            errors: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct AlertMessage {
    event: String,
    summary: String,
    details: Value,
}

#[derive(Debug, Default)]
struct AlertState {
    blocked_times: VecDeque<i64>,
    last_sent: HashMap<String, i64>,
    seen_ips: HashSet<String>,
    seen_ip_order: VecDeque<String>,
}

impl AlertState {
    fn cooldown_elapsed(&mut self, key: &str, now: i64, cooldown_secs: u32) -> bool {
        if let Some(previous) = self.last_sent.get(key)
            && now.saturating_sub(*previous) < i64::from(cooldown_secs)
        {
            return false;
        }
        self.last_sent.insert(key.to_string(), now);
        true
    }
}

pub struct AlertManager {
    settings: ArcSwap<AlertingSettings>,
    state: Mutex<AlertState>,
    history: Mutex<VecDeque<AlertHistoryEntry>>,
    next_history_id: AtomicU64,
}

fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn lock_state(state: &Mutex<AlertState>) -> std::sync::MutexGuard<'_, AlertState> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn lock_history(
    history: &Mutex<VecDeque<AlertHistoryEntry>>,
) -> std::sync::MutexGuard<'_, VecDeque<AlertHistoryEntry>> {
    history
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl AlertManager {
    pub fn new(settings: &AlertingSettings) -> Self {
        Self {
            settings: ArcSwap::from_pointee(settings.clone()),
            state: Mutex::new(AlertState::default()),
            history: Mutex::new(VecDeque::new()),
            next_history_id: AtomicU64::new(1),
        }
    }

    /// Applies new alert settings live. Unchanged settings are a no-op so
    /// unrelated state edits do not reset cooldowns or observed attackers.
    pub fn apply_settings(&self, settings: &AlertingSettings) {
        if self.settings.load().as_ref() == settings {
            return;
        }
        self.settings.store(Arc::new(settings.clone()));
        *lock_state(&self.state) = AlertState::default();
    }

    pub fn history(&self) -> Vec<AlertHistoryEntry> {
        let history = lock_history(&self.history);
        history.iter().rev().cloned().collect()
    }

    /// Evaluates one newly recorded request against the alert rules and
    /// spawns asynchronous notification delivery for any triggered alerts.
    pub fn observe(self: &Arc<Self>, entry: &LogEntry) {
        let settings = self.settings.load().as_ref().clone();
        if !settings.enabled {
            return;
        }
        let now = entry.timestamp_unix;
        let mut messages = Vec::new();
        {
            let mut state = lock_state(&self.state);
            if entry.action == LogAction::Block {
                state.blocked_times.push_back(now);
                let cutoff = now.saturating_sub(i64::from(settings.window_secs));
                while state
                    .blocked_times
                    .front()
                    .is_some_and(|timestamp| *timestamp < cutoff)
                {
                    state.blocked_times.pop_front();
                }
                let blocked_count = state.blocked_times.len() as u64;
                if blocked_count >= u64::from(settings.block_threshold)
                    && state.cooldown_elapsed("block_burst", now, settings.cooldown_secs)
                {
                    messages.push(AlertMessage {
                        event: "block_burst".to_string(),
                        summary: format!(
                            "{} blocked requests in the last {}s (threshold {})",
                            blocked_count, settings.window_secs, settings.block_threshold
                        ),
                        details: json!({
                            "blocked_count": blocked_count,
                            "threshold": settings.block_threshold,
                            "window_secs": settings.window_secs,
                            "request_id": entry.request_id,
                            "client_ip": entry.client_ip,
                            "host": entry.host,
                            "path": entry.path,
                            "reason": entry.reason,
                            "matched_rules": entry.matched_rules,
                        }),
                    });
                }
                if settings.alert_new_ip
                    && !entry.client_ip.is_empty()
                    && !state.seen_ips.contains(&entry.client_ip)
                    && state.cooldown_elapsed("new_attacker_ip", now, settings.cooldown_secs)
                {
                    state.seen_ips.insert(entry.client_ip.clone());
                    state.seen_ip_order.push_back(entry.client_ip.clone());
                    if state.seen_ip_order.len() > SEEN_ATTACKER_IP_LIMIT
                        && let Some(oldest) = state.seen_ip_order.pop_front()
                    {
                        state.seen_ips.remove(&oldest);
                    }
                    messages.push(AlertMessage {
                        event: "new_attacker_ip".to_string(),
                        summary: format!(
                            "New attacker IP {} blocked ({}) on {} {}",
                            entry.client_ip, entry.reason, entry.host, entry.path
                        ),
                        details: json!({
                            "client_ip": entry.client_ip,
                            "host": entry.host,
                            "path": entry.path,
                            "reason": entry.reason,
                            "request_id": entry.request_id,
                            "risk_score": entry.risk_score,
                            "matched_rules": entry.matched_rules,
                        }),
                    });
                }
            }
            let reason_lower = entry.reason.to_ascii_lowercase();
            if settings
                .watch_reasons
                .iter()
                .any(|watched| watched.trim().eq_ignore_ascii_case(&reason_lower))
            {
                let key = format!("watched_reason:{reason_lower}");
                if state.cooldown_elapsed(&key, now, settings.cooldown_secs) {
                    messages.push(AlertMessage {
                        event: "watched_reason".to_string(),
                        summary: format!(
                            "Reason '{}' triggered: {} {} on {} from {}",
                            entry.reason, entry.method, entry.path, entry.host, entry.client_ip
                        ),
                        details: json!({
                            "reason": entry.reason,
                            "request_id": entry.request_id,
                            "client_ip": entry.client_ip,
                            "host": entry.host,
                            "method": entry.method,
                            "path": entry.path,
                            "status": entry.status,
                            "action": entry.action.as_str(),
                            "risk_score": entry.risk_score,
                            "matched_rules": entry.matched_rules,
                        }),
                    });
                }
            }
        }
        for message in messages {
            let manager = Arc::clone(self);
            let settings = settings.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    manager.deliver_event(settings, message).await;
                });
            } else {
                let result = deliver_channels(&settings, &message);
                manager.record_history(message, result);
            }
        }
    }

    async fn deliver_event(&self, settings: AlertingSettings, message: AlertMessage) {
        let settings_for_send = settings.clone();
        let message_for_send = message.clone();
        let result = match tokio::task::spawn_blocking(move || {
            deliver_channels(&settings_for_send, &message_for_send)
        })
        .await
        {
            Ok(result) => result,
            Err(_) => {
                let mut result = AlertDeliveryResult::empty();
                result.errors.push("alert delivery task failed".to_string());
                result
            }
        };
        self.record_history(message, result);
    }

    fn record_history(&self, message: AlertMessage, result: AlertDeliveryResult) {
        let id = self.next_history_id.fetch_add(1, Ordering::Relaxed);
        let entry = AlertHistoryEntry {
            id,
            timestamp_unix: unix_now_secs(),
            event: message.event.clone(),
            summary: message.summary,
            delivered_channels: result.delivered_channels.clone(),
            failed_channels: result.failed_channels.clone(),
            errors: result.errors.clone(),
        };
        tracing::info!(
            alert_event = %entry.event,
            delivered = ?entry.delivered_channels,
            failed = ?entry.failed_channels,
            "alert dispatched"
        );
        if !entry.failed_channels.is_empty() || !entry.errors.is_empty() {
            tracing::warn!(
                alert_event = %entry.event,
                failed = ?entry.failed_channels,
                errors = ?entry.errors,
                "alert delivery failed for one or more channels"
            );
        }
        let mut history = lock_history(&self.history);
        if history.len() >= ALERT_HISTORY_LIMIT {
            history.pop_front();
        }
        history.push_back(entry);
    }

    /// Sends a test alert through every configured channel and records it in
    /// the alert history.
    pub async fn send_test(&self) -> AlertDeliveryResult {
        let settings = self.settings.load().as_ref().clone();
        if !has_channel(&settings) {
            let mut result = AlertDeliveryResult::empty();
            result
                .errors
                .push("no alert channel configured".to_string());
            return result;
        }
        let message = AlertMessage {
            event: "test".to_string(),
            summary: "rwaf test alert — the alerting pipeline is working.".to_string(),
            details: json!({ "test": true, "version": crate::VERSION }),
        };
        let settings_for_send = settings.clone();
        let message_for_send = message.clone();
        let result = match tokio::task::spawn_blocking(move || {
            deliver_channels(&settings_for_send, &message_for_send)
        })
        .await
        {
            Ok(result) => result,
            Err(_) => {
                let mut result = AlertDeliveryResult::empty();
                result.errors.push("alert delivery task failed".to_string());
                result
            }
        };
        self.record_history(message, result.clone());
        result
    }
}

fn has_channel(settings: &AlertingSettings) -> bool {
    settings
        .webhook_url
        .as_deref()
        .is_some_and(|url| !url.trim().is_empty())
        || (settings
            .telegram_bot_token
            .as_deref()
            .is_some_and(|token| !token.trim().is_empty())
            && settings
                .telegram_chat_id
                .as_deref()
                .is_some_and(|chat| !chat.trim().is_empty()))
}

fn truncate_text(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    let mut out = String::new();
    for ch in input.chars().take(max_chars.saturating_sub(3)) {
        out.push(ch);
    }
    out.push_str("...");
    out
}

fn describe_ureq_error(err: &ureq::Error) -> String {
    match err {
        ureq::Error::StatusCode(code) => format!("http {code}"),
        ureq::Error::Timeout(_) => "timeout".to_string(),
        ureq::Error::HostNotFound => "host not found".to_string(),
        ureq::Error::ConnectionFailed => "connection failed".to_string(),
        ureq::Error::Io(_) => "io error".to_string(),
        ureq::Error::Tls(_) => "tls error".to_string(),
        ureq::Error::BadUri(_) | ureq::Error::InvalidProxyUrl => "invalid url".to_string(),
        ureq::Error::Http(_) | ureq::Error::Protocol(_) => "protocol error".to_string(),
        _ => "send failed".to_string(),
    }
}

#[allow(deprecated)]
fn install_crypto_provider() {
    // rustls 0.23.49 deprecates the ring default provider constructor in favor
    // of post-quantum providers, but ring remains the project's pure-Rust
    // provider and this is still the only public constructor for it.
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn build_alert_agent() -> ureq::Agent {
    install_crypto_provider();
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(ALERT_HTTP_TIMEOUT))
        .user_agent(format!("rwaf/{}", crate::VERSION))
        .build();
    config.into()
}

fn deliver_channels(settings: &AlertingSettings, message: &AlertMessage) -> AlertDeliveryResult {
    let mut result = AlertDeliveryResult::empty();
    let agent = build_alert_agent();
    let payload = json!({
        "source": "rwaf",
        "version": crate::VERSION,
        "event": message.event,
        "timestamp_unix": unix_now_secs(),
        "message": message.summary,
        "details": message.details,
    });

    if let Some(url) = settings
        .webhook_url
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty())
    {
        let response = agent
            .post(url)
            .header("Content-Type", "application/json")
            .header("X-Rwaf-Event", message.event.as_str())
            .send(payload.to_string());
        match response {
            Ok(response) => {
                let code = response.status().as_u16();
                if (200..300).contains(&code) {
                    result.delivered_channels.push("webhook".to_string());
                } else {
                    result.failed_channels.push("webhook".to_string());
                    result.errors.push(format!("webhook: http {code}"));
                }
            }
            Err(err) => {
                result.failed_channels.push("webhook".to_string());
                result
                    .errors
                    .push(format!("webhook: {}", describe_ureq_error(&err)));
            }
        }
    }

    if let (Some(token), Some(chat_id)) = (
        settings
            .telegram_bot_token
            .as_deref()
            .map(str::trim)
            .filter(|token| !token.is_empty()),
        settings
            .telegram_chat_id
            .as_deref()
            .map(str::trim)
            .filter(|chat| !chat.is_empty()),
    ) {
        let url = format!("https://api.telegram.org/bot{token}/sendMessage");
        let text = truncate_text(
            &format!("rwaf alert [{}]\n{}", message.event, message.summary),
            TELEGRAM_MAX_TEXT_CHARS,
        );
        let body = json!({
            "chat_id": chat_id,
            "text": text,
            "disable_web_page_preview": true,
        });
        let response = agent
            .post(&url)
            .header("Content-Type", "application/json")
            .send(body.to_string());
        match response {
            Ok(response) => {
                let code = response.status().as_u16();
                if (200..300).contains(&code) {
                    result.delivered_channels.push("telegram".to_string());
                } else {
                    result.failed_channels.push("telegram".to_string());
                    result.errors.push(format!("telegram: http {code}"));
                }
            }
            Err(err) => {
                result.failed_channels.push("telegram".to_string());
                result
                    .errors
                    .push(format!("telegram: {}", describe_ureq_error(&err)));
            }
        }
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> AlertingSettings {
        AlertingSettings {
            enabled: true,
            webhook_url: Some("http://127.0.0.1:9/hook".to_string()),
            telegram_bot_token: None,
            telegram_chat_id: None,
            window_secs: 60,
            block_threshold: 2,
            cooldown_secs: 60,
            watch_reasons: vec!["response_leak".to_string()],
            alert_new_ip: true,
        }
    }

    fn entry(ip: &str, action: LogAction, reason: &str) -> LogEntry {
        LogEntry {
            id: 0,
            timestamp_unix: 1_700_000_000,
            request_id: "00000000-0000-4000-8000-000000000001".to_string(),
            client_ip: ip.to_string(),
            country: None,
            method: "GET".to_string(),
            host: "example.test".to_string(),
            path: "/".to_string(),
            status: 403,
            action,
            reason: reason.to_string(),
            risk_score: 6,
            matched_rules: vec!["sqli-tautology".to_string()],
            latency_ms: 1,
            ja4h: None,
            bot_category: None,
            bot_name: None,
        }
    }

    #[test]
    fn channel_detection_matches_webhook_and_telegram_pairs() {
        let mut cfg = AlertingSettings::default();
        assert!(!has_channel(&cfg));
        cfg.enabled = true;
        cfg.webhook_url = Some("http://127.0.0.1:9/hook".to_string());
        assert!(has_channel(&cfg));
        cfg.webhook_url = None;
        cfg.telegram_bot_token = Some("token".to_string());
        assert!(!has_channel(&cfg));
        cfg.telegram_chat_id = Some("chat".to_string());
        assert!(has_channel(&cfg));
    }

    #[test]
    fn trigger_rules_fire_burst_watch_reason_and_new_ip_with_cooldown() {
        let manager = Arc::new(AlertManager::new(&settings()));
        let blocked = entry("203.0.113.10", LogAction::Block, "waf");
        let mut events = Vec::new();
        // First blocked entry: new attacker IP (threshold 2 not reached yet).
        {
            let mut state = lock_state(&manager.state);
            if state.cooldown_elapsed("new_attacker_ip", 1_700_000_000, 60) {
                events.push("new_attacker_ip");
            }
        }
        assert_eq!(events, vec!["new_attacker_ip"]);
        // Observe two blocked entries triggers burst + new IP; watcher reason too.
        let manager = Arc::new(AlertManager::new(&settings()));
        let mut blocked2 = blocked.clone();
        blocked2.request_id = "00000000-0000-4000-8000-000000000002".to_string();
        let leak = entry("203.0.113.11", LogAction::Monitor, "response_leak");
        manager.observe(&blocked);
        manager.observe(&blocked2);
        manager.observe(&leak);
        let history = manager.history();
        assert!(history.len() >= 3, "history: {history:?}");
        let events: Vec<&str> = history.iter().map(|h| h.event.as_str()).collect();
        assert!(events.contains(&"block_burst"));
        assert!(events.contains(&"new_attacker_ip"));
        assert!(events.contains(&"watched_reason"));
        // Delivery to unreachable local webhook fails but is recorded, never panics.
        assert!(
            history
                .iter()
                .all(|h| !h.failed_channels.is_empty() || !h.delivered_channels.is_empty())
        );
        // Cooldown suppresses a second burst alert within the window.
        let before = manager.history().len();
        manager.observe(&blocked2);
        assert_eq!(manager.history().len(), before);
    }

    #[tokio::test]
    async fn send_test_reports_missing_channel() {
        let manager = AlertManager::new(&AlertingSettings::default());
        let result = manager.send_test().await;
        assert!(result.delivered_channels.is_empty());
        assert!(result.errors.iter().any(|e| e.contains("no alert channel")));
    }

    #[test]
    fn new_attacker_ip_during_cooldown_is_not_permanently_suppressed() {
        let mut cfg = settings();
        cfg.block_threshold = 999;
        cfg.watch_reasons.clear();
        cfg.cooldown_secs = 60;
        let manager = Arc::new(AlertManager::new(&cfg));

        let ip1 = entry("203.0.113.10", LogAction::Block, "waf");
        let mut ip2_cooldown = entry("203.0.113.20", LogAction::Block, "waf");
        ip2_cooldown.timestamp_unix = ip1.timestamp_unix + 10;
        let mut ip2_after = entry("203.0.113.20", LogAction::Block, "waf");
        ip2_after.timestamp_unix = ip1.timestamp_unix + 61;

        manager.observe(&ip1);
        assert_eq!(manager.history().len(), 1);
        manager.observe(&ip2_cooldown);
        assert_eq!(manager.history().len(), 1);
        // Must NOT be permanently suppressed once cooldown expires.
        manager.observe(&ip2_after);
        assert_eq!(manager.history().len(), 2);
        assert!(
            manager.history()[0].summary.contains("203.0.113.20")
                || manager.history()[1].summary.contains("203.0.113.20")
        );
    }
}
