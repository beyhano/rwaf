// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::state::CacheSettings;
use arc_swap::ArcSwap;
use dashmap::DashMap;
use pingora::http::{RequestHeader, ResponseHeader};
use serde::Serialize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheCheck {
    Disabled,
    Bypass,
    Eligible,
}

#[derive(Debug, Clone)]
pub struct CachedResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub host: String,
    pub path: String,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub bytes: usize,
}

impl CachedResponse {
    pub fn new(
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        host: String,
        path: String,
        ttl_secs: u64,
    ) -> Self {
        let now = unix_now_secs();
        let header_bytes: usize = headers.iter().map(|(k, v)| k.len() + v.len()).sum();
        let bytes = body
            .len()
            .saturating_add(header_bytes)
            .saturating_add(host.len())
            .saturating_add(path.len());
        let ttl_i64 = i64::try_from(ttl_secs).unwrap_or(i64::MAX);
        Self {
            status,
            headers,
            body,
            host,
            path,
            created_at_unix: now,
            expires_at_unix: now.saturating_add(ttl_i64),
            bytes,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CacheStats {
    pub enabled: bool,
    pub entries: usize,
    pub used_bytes: u64,
    pub max_bytes: u64,
    pub hits: u64,
    pub misses: u64,
    pub bypasses: u64,
    pub stores: u64,
    pub evictions: u64,
}

pub struct ResponseCache {
    entries: DashMap<String, CachedResponse>,
    settings: ArcSwap<CacheSettings>,
    current_bytes: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    bypasses: AtomicU64,
    stores: AtomicU64,
    evictions: AtomicU64,
}

impl ResponseCache {
    pub fn new(settings: &CacheSettings) -> Self {
        Self {
            entries: DashMap::new(),
            settings: ArcSwap::from_pointee(settings.clone()),
            current_bytes: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            bypasses: AtomicU64::new(0),
            stores: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    pub fn settings(&self) -> Arc<CacheSettings> {
        self.settings.load_full()
    }

    pub fn apply_settings(&self, settings: &CacheSettings) {
        self.settings.store(Arc::new(settings.clone()));
        if !settings.enabled {
            self.purge(None, None);
            return;
        }
        self.evict_if_needed(settings.max_bytes);
    }

    /// Computes a normalized cache key. `HEAD` shares entries with `GET` so
    /// HEAD requests can be satisfied without caching duplicate payloads.
    pub fn make_key(method: &str, host: &str, uri: &str, encoding_bucket: &str) -> String {
        let normalized_method = if method.eq_ignore_ascii_case("HEAD") {
            "GET"
        } else {
            method
        };
        format!(
            "{normalized_method}|{}|{uri}|{encoding_bucket}",
            host.to_ascii_lowercase()
        )
    }

    pub fn is_request_cacheable(
        &self,
        method: &str,
        host_override: Option<bool>,
        req_headers: &RequestHeader,
    ) -> CacheCheck {
        let cfg = self.settings.load();
        let enabled = host_override.unwrap_or(cfg.enabled);
        if !enabled {
            return CacheCheck::Disabled;
        }
        if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
            return CacheCheck::Bypass;
        }
        if cfg.bypass_cookies
            && (req_headers.headers.contains_key("authorization")
                || req_headers.headers.contains_key("cookie"))
        {
            return CacheCheck::Bypass;
        }
        if cfg.respect_cache_control
            && let Some(cc) = req_headers
                .headers
                .get("cache-control")
                .and_then(|v| v.to_str().ok())
            && cache_control_has_bypass(cc)
        {
            return CacheCheck::Bypass;
        }
        CacheCheck::Eligible
    }

    pub fn compute_response_ttl(
        &self,
        status: u16,
        resp_headers: &ResponseHeader,
        host_ttl_override: Option<u64>,
    ) -> Option<u64> {
        if !matches!(status, 200 | 203 | 204 | 206 | 300 | 301 | 308 | 404 | 410) {
            return None;
        }
        let cfg = self.settings.load();
        if cfg.bypass_cookies && resp_headers.headers.contains_key("set-cookie") {
            return None;
        }
        if let Some(vary) = resp_headers
            .headers
            .get("vary")
            .and_then(|v| v.to_str().ok())
            && vary.split(',').any(|tok| tok.trim() == "*")
        {
            return None;
        }
        let fallback_ttl = host_ttl_override
            .unwrap_or(cfg.default_ttl_secs)
            .min(cfg.max_ttl_secs)
            .max(1);
        if !cfg.respect_cache_control {
            return Some(fallback_ttl);
        }
        let mut s_maxage: Option<u64> = None;
        let mut max_age: Option<u64> = None;
        for value in resp_headers.headers.get_all("cache-control").iter() {
            let Ok(text) = value.to_str() else {
                continue;
            };
            for raw_dir in text.split(',') {
                let dir = raw_dir.trim().to_ascii_lowercase();
                if dir == "private" || dir == "no-store" || dir == "no-cache" {
                    return None;
                }
                if let Some(rest) = dir.strip_prefix("s-maxage=") {
                    let parsed = rest.trim().trim_matches('"').parse::<u64>().ok()?;
                    if parsed == 0 {
                        return None;
                    }
                    s_maxage = Some(parsed);
                } else if let Some(rest) = dir.strip_prefix("max-age=") {
                    let parsed = rest.trim().trim_matches('"').parse::<u64>().ok()?;
                    if parsed == 0 {
                        return None;
                    }
                    max_age = Some(parsed);
                }
            }
        }
        let chosen = s_maxage.or(max_age).unwrap_or(fallback_ttl);
        Some(chosen.clamp(1, cfg.max_ttl_secs.max(1)))
    }

    pub fn record_bypass(&self) {
        self.bypasses.fetch_add(1, Ordering::Relaxed);
    }

    pub fn get(&self, key: &str) -> Option<(CachedResponse, u64)> {
        let now = unix_now_secs();
        let entry = self.entries.get(key)?;
        if now >= entry.expires_at_unix {
            let bytes = entry.bytes as u64;
            drop(entry);
            if self.entries.remove(key).is_some() {
                self.subtract_bytes(bytes);
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let cloned = entry.value().clone();
        drop(entry);
        let age_secs = u64::try_from(now.saturating_sub(cloned.created_at_unix)).unwrap_or(0);
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some((cloned, age_secs))
    }

    pub fn record_miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    pub fn put(&self, key: String, entry: CachedResponse) {
        let cfg = self.settings.load();
        if !cfg.enabled {
            return;
        }
        let max_object = usize::try_from(cfg.max_object_bytes).unwrap_or(usize::MAX);
        if entry.bytes > max_object || (entry.bytes as u64) > cfg.max_bytes {
            return;
        }
        let target_limit = cfg.max_bytes.saturating_sub(entry.bytes as u64);
        self.evict_if_needed(target_limit);
        let added = entry.bytes as u64;
        if let Some(old) = self.entries.insert(key, entry) {
            self.subtract_bytes(old.bytes as u64);
        }
        self.current_bytes.fetch_add(added, Ordering::Relaxed);
        self.stores.fetch_add(1, Ordering::Relaxed);
    }

    pub fn purge(&self, host: Option<&str>, path_prefix: Option<&str>) -> usize {
        let host_filter = host
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let path_filter = path_prefix.map(str::trim).filter(|s| !s.is_empty());

        let keys_to_remove: Vec<String> = self
            .entries
            .iter()
            .filter(|entry| {
                let host_ok = host_filter
                    .as_deref()
                    .is_none_or(|h| entry.value().host == h);
                let path_ok = path_filter.is_none_or(|p| entry.value().path.starts_with(p));
                host_ok && path_ok
            })
            .map(|entry| entry.key().clone())
            .collect();

        let mut purged = 0usize;
        for key in keys_to_remove {
            if let Some((_, removed)) = self.entries.remove(&key) {
                self.subtract_bytes(removed.bytes as u64);
                purged = purged.saturating_add(1);
            }
        }
        purged
    }

    pub fn stats(&self) -> CacheStats {
        let cfg = self.settings.load();
        CacheStats {
            enabled: cfg.enabled,
            entries: self.entries.len(),
            used_bytes: self.current_bytes.load(Ordering::Relaxed),
            max_bytes: cfg.max_bytes,
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            bypasses: self.bypasses.load(Ordering::Relaxed),
            stores: self.stores.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
        }
    }

    fn subtract_bytes(&self, amount: u64) {
        let _ = self
            .current_bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                Some(cur.saturating_sub(amount))
            });
    }

    fn evict_if_needed(&self, max_bytes: u64) {
        if self.current_bytes.load(Ordering::Relaxed) <= max_bytes {
            return;
        }
        let now = unix_now_secs();
        let expired: Vec<String> = self
            .entries
            .iter()
            .filter(|entry| now >= entry.value().expires_at_unix)
            .map(|entry| entry.key().clone())
            .collect();
        for key in expired {
            if let Some((_, removed)) = self.entries.remove(&key) {
                self.subtract_bytes(removed.bytes as u64);
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
        }
        if self.current_bytes.load(Ordering::Relaxed) <= max_bytes {
            return;
        }
        let mut candidates: Vec<(String, i64)> = self
            .entries
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().created_at_unix))
            .collect();
        candidates.sort_by_key(|(_, created)| *created);
        for (key, _) in candidates {
            if self.current_bytes.load(Ordering::Relaxed) <= max_bytes {
                break;
            }
            if let Some((_, removed)) = self.entries.remove(&key) {
                self.subtract_bytes(removed.bytes as u64);
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

fn cache_control_has_bypass(value: &str) -> bool {
    value.split(',').any(|raw| {
        let dir = raw.trim().to_ascii_lowercase();
        dir == "no-store" || dir == "no-cache"
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req_header(method: &str, headers: &[(&str, &str)]) -> RequestHeader {
        let mut req = RequestHeader::build(method, b"/test", Some(headers.len())).unwrap();
        for (k, v) in headers {
            req.insert_header((*k).to_string(), *v).unwrap();
        }
        req
    }

    fn resp_header(status: u16, headers: &[(&str, &str)]) -> ResponseHeader {
        let mut resp = ResponseHeader::build(status, Some(headers.len())).unwrap();
        for (k, v) in headers {
            resp.insert_header((*k).to_string(), *v).unwrap();
        }
        resp
    }

    #[test]
    fn request_cacheability_and_response_ttl_rules() {
        let cfg = CacheSettings {
            enabled: true,
            default_ttl_secs: 60,
            max_ttl_secs: 600,
            ..Default::default()
        };
        let cache = ResponseCache::new(&cfg);

        assert_eq!(
            cache.is_request_cacheable("GET", None, &req_header("GET", &[])),
            CacheCheck::Eligible
        );
        assert_eq!(
            cache.is_request_cacheable("HEAD", None, &req_header("HEAD", &[])),
            CacheCheck::Eligible
        );
        assert_eq!(
            cache.is_request_cacheable("POST", None, &req_header("POST", &[])),
            CacheCheck::Bypass
        );
        assert_eq!(
            cache.is_request_cacheable("GET", None, &req_header("GET", &[("Cookie", "sid=1")])),
            CacheCheck::Bypass
        );
        assert_eq!(
            cache.is_request_cacheable(
                "GET",
                None,
                &req_header("GET", &[("Cache-Control", "no-cache")])
            ),
            CacheCheck::Bypass
        );
        assert_eq!(
            cache.is_request_cacheable("GET", Some(false), &req_header("GET", &[])),
            CacheCheck::Disabled
        );

        assert_eq!(
            cache.compute_response_ttl(
                200,
                &resp_header(
                    200,
                    &[("Cache-Control", "public, max-age=120, s-maxage=300")]
                ),
                None
            ),
            Some(300)
        );
        assert_eq!(
            cache.compute_response_ttl(
                200,
                &resp_header(200, &[("Cache-Control", "public, max-age=9999")]),
                None
            ),
            Some(600)
        );
        assert_eq!(
            cache.compute_response_ttl(
                200,
                &resp_header(200, &[("Cache-Control", "private, max-age=60")]),
                None
            ),
            None
        );
        assert_eq!(
            cache.compute_response_ttl(200, &resp_header(200, &[("Set-Cookie", "a=1")]), None),
            None
        );
        assert_eq!(
            cache.compute_response_ttl(200, &resp_header(200, &[("Vary", "*")]), None),
            None
        );
        assert_eq!(
            cache.compute_response_ttl(500, &resp_header(500, &[]), None),
            None
        );
        assert_eq!(
            cache.compute_response_ttl(200, &resp_header(200, &[]), Some(15)),
            Some(15)
        );
    }

    #[test]
    fn hit_miss_expiry_eviction_and_purge() {
        let cfg = CacheSettings {
            enabled: true,
            max_bytes: 1024 * 1024,
            max_object_bytes: 512 * 1024,
            default_ttl_secs: 60,
            max_ttl_secs: 600,
            ..Default::default()
        };
        let cache = ResponseCache::new(&cfg);
        let key_get = ResponseCache::make_key("GET", "app.test", "/a", "identity");
        let key_head = ResponseCache::make_key("HEAD", "app.test", "/a", "identity");
        assert_eq!(key_get, key_head);

        let entry = CachedResponse::new(
            200,
            vec![("content-type".to_string(), "text/plain".to_string())],
            b"hello".to_vec(),
            "app.test".to_string(),
            "/a".to_string(),
            60,
        );
        cache.put(key_get.clone(), entry);
        let (hit, _age) = cache.get(&key_head).unwrap();
        assert_eq!(hit.body, b"hello");

        let mut expired = CachedResponse::new(
            200,
            Vec::new(),
            b"stale".to_vec(),
            "app.test".to_string(),
            "/old".to_string(),
            1,
        );
        expired.expires_at_unix = unix_now_secs() - 1;
        cache.put("k-old".to_string(), expired);
        assert!(cache.get("k-old").is_none());

        cache.put(
            "k-api".to_string(),
            CachedResponse::new(
                200,
                Vec::new(),
                b"v1".to_vec(),
                "app.test".to_string(),
                "/api/v1".to_string(),
                60,
            ),
        );
        cache.put(
            "k-other".to_string(),
            CachedResponse::new(
                200,
                Vec::new(),
                b"v2".to_vec(),
                "other.test".to_string(),
                "/api/v1".to_string(),
                60,
            ),
        );
        assert_eq!(cache.purge(Some("app.test"), Some("/api")), 1);
        assert!(cache.get("k-api").is_none());
        assert!(cache.get("k-other").is_some());

        // Tight max_bytes triggers eviction on insert.
        cache.apply_settings(&CacheSettings {
            enabled: true,
            max_bytes: 50,
            max_object_bytes: 40,
            ..Default::default()
        });
        cache.put(
            "e1".to_string(),
            CachedResponse::new(200, Vec::new(), vec![1; 20], "h".into(), "/1".into(), 60),
        );
        cache.put(
            "e2".to_string(),
            CachedResponse::new(200, Vec::new(), vec![2; 20], "h".into(), "/2".into(), 60),
        );
        assert!(cache.stats().used_bytes <= 50);
    }
}
