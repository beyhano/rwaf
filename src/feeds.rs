// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::runtime::Runtime;
use crate::state::{
    AppState, IpEntry, IpFeedCacheEntry, IpFeedConfig, IpFeedFormat, MIN_IP_FEED_REFRESH_HOURS,
};
use serde::Serialize;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Maximum accepted feed download size (10 MiB).
pub const MAX_FEED_BYTES: u64 = 10 * 1024 * 1024;
/// Maximum accepted parsed lines/entries per feed before rejecting the update.
pub const MAX_FEED_ENTRIES: usize = 200_000;
/// Per-request timeout for feed downloads.
pub const FEED_FETCH_TIMEOUT: Duration = Duration::from_secs(20);
/// How often the background loop checks whether feeds are due.
pub const FEED_LOOP_TICK_SECS: u64 = 30;
/// Bounded error message stored in cache/status.
const MAX_ERROR_CHARS: usize = 400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedError {
    Http(String),
    Parse(String),
}

impl std::fmt::Display for FeedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FeedError::Http(msg) => write!(f, "feed request failed: {msg}"),
            FeedError::Parse(msg) => write!(f, "feed parse failed: {msg}"),
        }
    }
}

impl std::error::Error for FeedError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedFetch {
    Updated {
        entries: Vec<IpEntry>,
        etag: Option<String>,
        last_modified: Option<String>,
    },
    NotModified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IpFeedStatus {
    pub id: String,
    pub name: String,
    pub url: String,
    pub format: IpFeedFormat,
    pub enabled: bool,
    pub refresh_hours: u64,
    pub entry_count: usize,
    pub cache_present: bool,
    pub active: bool,
    pub last_attempt_unix: Option<i64>,
    pub last_success_unix: Option<i64>,
    pub last_error: Option<String>,
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur| dur.as_secs() as i64)
        .unwrap_or(0)
}

fn bounded_error(message: impl Into<String>) -> String {
    let raw = message.into();
    let trimmed = raw.trim();
    if trimmed.chars().count() <= MAX_ERROR_CHARS {
        return trimmed.to_string();
    }
    let mut out: String = trimmed.chars().take(MAX_ERROR_CHARS).collect();
    out.push('…');
    out
}

/// Parses a remote IP feed body into deduplicated IP/CIDR entries.
/// Invalid data lines are skipped; an empty result (or too many entries) is an
/// error so the previous good cache is kept.
pub fn parse_feed(body: &str, format: IpFeedFormat) -> Result<Vec<IpEntry>, FeedError> {
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    let mut candidates = 0usize;
    let mut invalid = 0usize;

    for raw_line in body.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let candidate = match format {
            IpFeedFormat::SpamhausDrop => {
                if line.starts_with(';') || line.starts_with('#') {
                    continue;
                }
                line.split(';').next().unwrap_or("").trim()
            }
            IpFeedFormat::Plain => {
                if line.starts_with('#') || line.starts_with(';') {
                    continue;
                }
                let end = line.find(['#', ';']).unwrap_or(line.len());
                line[..end].trim()
            }
        };
        if candidate.is_empty() {
            continue;
        }
        candidates = candidates.saturating_add(1);
        if candidates > MAX_FEED_ENTRIES {
            return Err(FeedError::Parse(format!(
                "feed contains more than {MAX_FEED_ENTRIES} entries"
            )));
        }
        match candidate.parse::<IpEntry>() {
            Ok(entry) => {
                if seen.insert(entry) {
                    entries.push(entry);
                }
            }
            Err(_) => invalid = invalid.saturating_add(1),
        }
    }

    if entries.is_empty() {
        return Err(FeedError::Parse(format!(
            "feed contained no valid IP/CIDR entries ({invalid} invalid lines skipped)"
        )));
    }
    Ok(entries)
}

fn build_agent() -> ureq::Agent {
    crate::update::install_crypto_provider();
    ureq::Agent::config_builder()
        .timeout_global(Some(FEED_FETCH_TIMEOUT))
        .user_agent(format!("rwaf/{}", crate::VERSION))
        .http_status_as_error(false)
        .build()
        .into()
}

/// Fetches one feed, using conditional headers from the cached response when
/// available. Network/parse errors are returned to the caller so the caller
/// can preserve the last good cached list.
pub fn fetch_feed(
    feed: &IpFeedConfig,
    cached: Option<&IpFeedCacheEntry>,
) -> Result<FeedFetch, FeedError> {
    let agent = build_agent();
    let mut request = agent.get(feed.url.trim());
    if let Some(etag) = cached.and_then(|entry| entry.etag.as_deref()) {
        request = request.header("If-None-Match", etag);
    }
    if let Some(last_modified) = cached.and_then(|entry| entry.last_modified.as_deref()) {
        request = request.header("If-Modified-Since", last_modified);
    }
    let mut response = request
        .call()
        .map_err(|err| FeedError::Http(bounded_error(err.to_string())))?;
    let status = response.status().as_u16();
    if status == 304 {
        return Ok(FeedFetch::NotModified);
    }
    if !(200..300).contains(&status) {
        return Err(FeedError::Http(format!("HTTP status {status}")));
    }
    let etag = response
        .headers()
        .get("etag")
        .and_then(|value| value.to_str().ok())
        .map(bounded_error);
    let last_modified = response
        .headers()
        .get("last-modified")
        .and_then(|value| value.to_str().ok())
        .map(bounded_error);
    let text = response
        .body_mut()
        .with_config()
        .limit(MAX_FEED_BYTES)
        .read_to_string()
        .map_err(|err| FeedError::Http(bounded_error(err.to_string())))?;
    let entries = parse_feed(&text, feed.format)?;
    Ok(FeedFetch::Updated {
        entries,
        etag,
        last_modified,
    })
}

fn find_cache<'a>(state: &'a AppState, feed: &IpFeedConfig) -> Option<&'a IpFeedCacheEntry> {
    state
        .ip_feed_cache
        .iter()
        .find(|cache| cache.id == feed.id && cache.url == feed.url && cache.format == feed.format)
}

/// Builds the admin-facing status list for all configured feeds.
pub fn feed_statuses(state: &AppState) -> Vec<IpFeedStatus> {
    state
        .settings
        .ip_feeds
        .iter()
        .map(|feed| {
            let cache = find_cache(state, feed);
            let entry_count = cache.map_or(0, |entry| entry.entries.len());
            IpFeedStatus {
                id: feed.id.clone(),
                name: feed.name.clone(),
                url: feed.url.clone(),
                format: feed.format,
                enabled: feed.enabled,
                refresh_hours: feed.refresh_hours,
                entry_count,
                cache_present: cache.is_some(),
                active: feed.enabled && entry_count > 0,
                last_attempt_unix: cache.and_then(|entry| entry.last_attempt_unix),
                last_success_unix: cache.and_then(|entry| entry.last_success_unix),
                last_error: cache.and_then(|entry| entry.last_error.clone()),
            }
        })
        .collect()
}

pub fn feed_due(last_attempt_unix: Option<i64>, refresh_hours: u64, now_unix: i64) -> bool {
    let Some(last) = last_attempt_unix else {
        return true;
    };
    let interval_secs = refresh_hours
        .max(MIN_IP_FEED_REFRESH_HOURS)
        .saturating_mul(3600) as i64;
    now_unix.saturating_sub(last) >= interval_secs
}

fn upsert_failure(
    cache: &mut Vec<IpFeedCacheEntry>,
    feed: &IpFeedConfig,
    now: i64,
    message: String,
) {
    if let Some(entry) = cache
        .iter_mut()
        .find(|entry| entry.id == feed.id && entry.url == feed.url && entry.format == feed.format)
    {
        entry.last_attempt_unix = Some(now);
        entry.last_error = Some(bounded_error(message));
        return;
    }
    cache.push(IpFeedCacheEntry {
        id: feed.id.clone(),
        url: feed.url.clone(),
        format: feed.format,
        entries: Vec::new(),
        etag: None,
        last_modified: None,
        last_attempt_unix: Some(now),
        last_success_unix: None,
        last_error: Some(bounded_error(message)),
    });
}

fn apply_outcome(
    state: &mut AppState,
    feed: &IpFeedConfig,
    outcome: Result<FeedFetch, String>,
    now: i64,
) {
    let still_present = state.settings.ip_feeds.iter().any(|current| {
        current.id == feed.id && current.url == feed.url && current.format == feed.format
    });
    if !still_present {
        return;
    }
    match outcome {
        Ok(FeedFetch::Updated {
            entries,
            etag,
            last_modified,
        }) => {
            let entry = IpFeedCacheEntry {
                id: feed.id.clone(),
                url: feed.url.clone(),
                format: feed.format,
                entries,
                etag,
                last_modified,
                last_attempt_unix: Some(now),
                last_success_unix: Some(now),
                last_error: None,
            };
            if let Some(existing) = state.ip_feed_cache.iter_mut().find(|cache| {
                cache.id == feed.id && cache.url == feed.url && cache.format == feed.format
            }) {
                *existing = entry;
            } else {
                state.ip_feed_cache.push(entry);
            }
        }
        Ok(FeedFetch::NotModified) => {
            if let Some(existing) = state.ip_feed_cache.iter_mut().find(|cache| {
                cache.id == feed.id && cache.url == feed.url && cache.format == feed.format
            }) {
                existing.last_attempt_unix = Some(now);
                existing.last_success_unix = Some(now);
                existing.last_error = None;
            } else {
                upsert_failure(
                    &mut state.ip_feed_cache,
                    feed,
                    now,
                    "received HTTP 304 without cached feed data".to_string(),
                );
            }
        }
        Err(message) => upsert_failure(&mut state.ip_feed_cache, feed, now, message),
    }
}

/// Refreshes all due enabled feeds (or one specific feed id when provided) and
/// atomically applies the updated cache to the live traffic guard. Individual
/// feed errors are stored in the cache and never discard the last good list.
pub async fn refresh_feeds(runtime: Arc<Runtime>, only_id: Option<String>) -> Vec<IpFeedStatus> {
    let _refresh_guard = runtime.ip_feed_refresh_lock.lock().await;
    let snapshot = runtime.state.load().as_ref().clone();
    let now = unix_now_secs();
    let mut targets = Vec::new();
    for feed in &snapshot.settings.ip_feeds {
        if let Some(id) = only_id.as_deref()
            && feed.id != id
        {
            continue;
        }
        if only_id.is_none() && !feed.enabled {
            continue;
        }
        if only_id.is_none() {
            let cache = find_cache(&snapshot, feed);
            if !feed_due(
                cache.and_then(|entry| entry.last_attempt_unix),
                feed.refresh_hours,
                now,
            ) {
                continue;
            }
        }
        targets.push((feed.clone(), find_cache(&snapshot, feed).cloned()));
    }
    if targets.is_empty() {
        return feed_statuses(&snapshot);
    }

    let mut outcomes = Vec::with_capacity(targets.len());
    for (feed, cache) in targets {
        let fetch_config = feed.clone();
        let result =
            tokio::task::spawn_blocking(move || fetch_feed(&fetch_config, cache.as_ref())).await;
        let outcome = match result {
            Ok(Ok(fetch)) => Ok(fetch),
            Ok(Err(err)) => Err(err.to_string()),
            Err(err) => Err(format!("feed refresh task failed: {err}")),
        };
        if let Err(err) = &outcome {
            tracing::warn!(
                feed_id = %feed.id,
                feed_name = %feed.name,
                error = %err,
                "ip feed refresh failed; keeping last good list"
            );
        }
        outcomes.push((feed, outcome));
    }

    let apply_result = runtime.mutate(move |current| {
        let mut next = current.clone();
        let now = unix_now_secs();
        for (feed, outcome) in outcomes {
            apply_outcome(&mut next, &feed, outcome, now);
        }
        next.prune_ip_feed_cache();
        Ok(next)
    });
    if let Err(err) = apply_result {
        tracing::warn!(error = %err, "failed to apply refreshed IP feeds");
    }

    let updated = runtime.state.load();
    feed_statuses(&updated)
}

/// Background loop that checks every enabled feed and refreshes due entries.
pub async fn refresh_loop(runtime: Arc<Runtime>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(FEED_LOOP_TICK_SECS));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        let _ = refresh_feeds(Arc::clone(&runtime), None).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn parses_spamhaus_drop_and_plain_formats() {
        let drop = "\
; Spamhaus DROP header
;
1.10.16.0/20 ; SBL256894
192.0.2.0/24 ; SBL000001
2001:db8::/32 ; SBL000002
not-a-cidr ; SBL000003
1.10.16.0/20 ; duplicate
# comment
";
        let entries = parse_feed(drop, IpFeedFormat::SpamhausDrop).expect("parse drop");
        assert_eq!(entries.len(), 3);
        assert!(entries.contains(&"1.10.16.0/20".parse().unwrap()));
        assert!(entries.contains(&"2001:db8::/32".parse().unwrap()));

        let plain = "\
# plain list
198.51.100.0/24
203.0.113.7 # inline comment
203.0.113.8
198.51.100.0/24
invalid line
";
        let entries = parse_feed(plain, IpFeedFormat::Plain).expect("parse plain");
        assert_eq!(entries.len(), 3);
        assert!(entries.contains(&"203.0.113.7".parse().unwrap()));
    }

    #[test]
    fn rejects_empty_or_invalid_feed_bodies() {
        assert!(matches!(
            parse_feed("\n; only comment\n", IpFeedFormat::SpamhausDrop),
            Err(FeedError::Parse(_))
        ));
        assert!(matches!(
            parse_feed("not-an-ip\nnot-a-cidr\n", IpFeedFormat::Plain),
            Err(FeedError::Parse(_))
        ));
    }

    #[test]
    fn due_check_uses_attempt_time_and_refresh_hours() {
        let now = 10_000_000;
        assert!(feed_due(None, 6, now));
        assert!(!feed_due(Some(now - 1), 6, now));
        assert!(feed_due(Some(now - 6 * 3600), 6, now));
        assert!(!feed_due(Some(now - 6 * 3600 + 1), 6, now));
    }

    #[test]
    fn fetch_supports_etag_not_modified_and_parse() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local http");
        let addr = listener.local_addr().expect("local addr");
        let server = thread::spawn(move || {
            for request_no in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 4096];
                let read = std::io::Read::read(&mut stream, &mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..read]);
                if request_no == 0 {
                    assert!(!request.to_ascii_lowercase().contains("if-none-match"));
                    let body = "198.51.100.0/24 ; SBLTEST\n";
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nETag: \"feed-v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = std::io::Write::write_all(&mut stream, response.as_bytes());
                } else {
                    assert!(
                        request
                            .to_ascii_lowercase()
                            .contains("if-none-match: \"feed-v1\"")
                    );
                    let response = "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n";
                    let _ = std::io::Write::write_all(&mut stream, response.as_bytes());
                }
            }
        });
        let feed = IpFeedConfig {
            id: "spamhaus".to_string(),
            name: "Test drop".to_string(),
            url: format!("http://{addr}/drop.txt"),
            format: IpFeedFormat::SpamhausDrop,
            enabled: true,
            refresh_hours: 6,
        };
        let first = fetch_feed(&feed, None).expect("first fetch");
        let (entries, etag) = match first {
            FeedFetch::Updated { entries, etag, .. } => (entries, etag),
            FeedFetch::NotModified => panic!("expected updated"),
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(etag.as_deref(), Some("\"feed-v1\""));
        let cached = IpFeedCacheEntry {
            id: feed.id.clone(),
            url: feed.url.clone(),
            format: feed.format,
            entries,
            etag,
            last_modified: None,
            last_attempt_unix: Some(1),
            last_success_unix: Some(1),
            last_error: None,
        };
        let second = fetch_feed(&feed, Some(&cached)).expect("second fetch");
        assert_eq!(second, FeedFetch::NotModified);
        server.join().expect("join test server");
    }
}
