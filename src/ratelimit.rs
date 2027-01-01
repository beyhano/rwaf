// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::state::{BruteForceRule, IpEntry, RateLimitAction, ScopedRateLimitRule};
use arc_swap::ArcSwap;
use dashmap::DashMap;
use ipnet::IpNet;
use pingora_limits::rate::{PROPORTIONAL_RATE_ESTIMATE_CALC_FN, Rate};
use std::collections::HashSet;
use std::fmt;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrafficVerdict {
    Allow,
    Allowlisted,
    Blacklisted,
    FeedBlocked,
    TemporaryBanned,
    RateLimited,
    UriRateLimited,
    ScopedRateLimited {
        rule_id: String,
        action: RateLimitAction,
        ban_ttl_secs: Option<u64>,
    },
}

#[derive(Debug)]
pub enum GuardError {
    ZeroRate,
    ZeroBurst,
    ZeroUriRate,
    ZeroUriBurst,
    UriBurstWithoutRate,
}

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GuardError::ZeroRate => write!(f, "requests_per_second must be greater than 0"),
            GuardError::ZeroBurst => write!(f, "burst_size must be greater than 0"),
            GuardError::ZeroUriRate => {
                write!(f, "uri_requests_per_second must be greater than 0")
            }
            GuardError::ZeroUriBurst => write!(f, "uri_burst_size must be greater than 0"),
            GuardError::UriBurstWithoutRate => {
                write!(f, "uri_burst_size requires uri_requests_per_second")
            }
        }
    }
}

impl std::error::Error for GuardError {}

/// Sorted disjoint inclusive ranges with O(log n) binary-search lookup.
/// Large threat feeds (thousands of CIDRs) therefore stay cheap per request.
#[derive(Debug, Clone, Default)]
struct RangeSet<T> {
    ranges: Vec<(T, T)>,
}

impl<T: Ord + Copy> RangeSet<T> {
    fn from_ranges(mut ranges: Vec<(T, T)>) -> Self {
        ranges.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        let mut merged: Vec<(T, T)> = Vec::with_capacity(ranges.len());
        for (start, end) in ranges {
            if let Some(last) = merged.last_mut()
                && start <= last.1
            {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
            merged.push((start, end));
        }
        Self { ranges: merged }
    }

    fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    fn contains(&self, value: T) -> bool {
        let idx = self.ranges.partition_point(|(start, _)| *start <= value);
        if idx == 0 {
            return false;
        }
        let (_, end) = self.ranges[idx - 1];
        value <= end
    }
}

/// Fast immutable IP/CIDR set backed by sorted range sets: O(log n) lookup
/// for both exact addresses and CIDR networks.
#[derive(Debug, Default)]
pub struct IpSet {
    v4: RangeSet<u32>,
    v6: RangeSet<u128>,
}

impl IpSet {
    pub fn from_entries(entries: &[IpEntry]) -> Self {
        let mut v4: Vec<(u32, u32)> = Vec::new();
        let mut v6: Vec<(u128, u128)> = Vec::new();
        for entry in entries {
            match entry.as_net() {
                IpNet::V4(net) => {
                    v4.push((u32::from(net.network()), u32::from(net.broadcast())));
                }
                IpNet::V6(net) => {
                    v6.push((u128::from(net.network()), u128::from(net.broadcast())));
                }
            }
        }
        Self {
            v4: RangeSet::from_ranges(v4),
            v6: RangeSet::from_ranges(v6),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(addr) => self.v4.contains(u32::from(addr)),
            IpAddr::V6(addr) => self.v6.contains(u128::from(addr)),
        }
    }
}

/// Fixed-memory Count-Min Sketch rate limiter backed by `pingora-limits`.
struct CmsQuota {
    rate: Rate,
    rps: u32,
    burst: u32,
}

impl CmsQuota {
    fn new(rps: u32, burst: u32) -> Self {
        Self {
            rate: Rate::new(Duration::from_secs(1)),
            rps,
            burst,
        }
    }

    /// Returns `true` when the request is allowed, `false` when limited.
    fn check<K: Hash>(&self, key: &K) -> bool {
        let observed = self.rate.observe(key, 1);
        if observed > self.burst as isize {
            return false;
        }
        let (prev_samples, weighted_rate) = self.rate.rate_with(key, |c| {
            (c.prev_samples, PROPORTIONAL_RATE_ESTIMATE_CALC_FN(c))
        });
        !(prev_samples > 0 && weighted_rate > self.rps as f64)
    }
}

struct CompiledRateRule {
    id: String,
    host_exact: Option<String>,
    host_wildcard_suffix: Option<String>,
    path_prefix: Option<String>,
    methods: Vec<String>,
    limiter: CmsQuota,
    action: RateLimitAction,
    ban_ttl_secs: Option<u64>,
}

impl CompiledRateRule {
    fn from_config(cfg: &ScopedRateLimitRule) -> Option<Self> {
        if !cfg.enabled || cfg.requests_per_second == 0 {
            return None;
        }
        let burst = cfg.burst_size.unwrap_or(cfg.requests_per_second).max(1);
        let (host_exact, host_wildcard_suffix) = parse_host_pattern(cfg.host.as_deref());
        let path_prefix = cfg
            .path_prefix
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let methods = cfg
            .methods
            .iter()
            .map(|m| m.trim().to_ascii_uppercase())
            .filter(|m| !m.is_empty())
            .collect();
        Some(Self {
            id: cfg.id.clone(),
            host_exact,
            host_wildcard_suffix,
            path_prefix,
            methods,
            limiter: CmsQuota::new(cfg.requests_per_second, burst),
            action: cfg.action,
            ban_ttl_secs: cfg.ban_ttl_secs,
        })
    }

    fn matches(&self, host: &str, path: &str, method: &str) -> bool {
        if !host_matches(
            self.host_exact.as_deref(),
            self.host_wildcard_suffix.as_deref(),
            host,
        ) {
            return false;
        }
        if let Some(prefix) = self.path_prefix.as_deref()
            && !path.starts_with(prefix)
        {
            return false;
        }
        self.methods.is_empty() || self.methods.iter().any(|m| m.eq_ignore_ascii_case(method))
    }
}

struct CompiledBruteForceRule {
    id: String,
    host_exact: Option<String>,
    host_wildcard_suffix: Option<String>,
    path_prefix: String,
    methods: Vec<String>,
    status_codes: Vec<u16>,
    max_failures: u32,
    window: Duration,
    ban_ttl: Duration,
}

impl CompiledBruteForceRule {
    fn from_config(cfg: &BruteForceRule) -> Option<Self> {
        if !cfg.enabled || cfg.max_failures == 0 || cfg.window_secs == 0 || cfg.ban_ttl_secs == 0 {
            return None;
        }
        let (host_exact, host_wildcard_suffix) = parse_host_pattern(cfg.host.as_deref());
        let methods = cfg
            .methods
            .iter()
            .map(|m| m.trim().to_ascii_uppercase())
            .filter(|m| !m.is_empty())
            .collect();
        Some(Self {
            id: cfg.id.clone(),
            host_exact,
            host_wildcard_suffix,
            path_prefix: cfg.path_prefix.trim().to_string(),
            methods,
            status_codes: cfg.status_codes.clone(),
            max_failures: cfg.max_failures,
            window: Duration::from_secs(cfg.window_secs),
            ban_ttl: Duration::from_secs(cfg.ban_ttl_secs),
        })
    }

    fn matches(&self, host: &str, path: &str, method: &str, status: u16) -> bool {
        if !host_matches(
            self.host_exact.as_deref(),
            self.host_wildcard_suffix.as_deref(),
            host,
        ) {
            return false;
        }
        if !path.starts_with(&self.path_prefix) {
            return false;
        }
        if !self.methods.is_empty() && !self.methods.iter().any(|m| m.eq_ignore_ascii_case(method))
        {
            return false;
        }
        self.status_codes.contains(&status)
    }
}

fn parse_host_pattern(raw: Option<&str>) -> (Option<String>, Option<String>) {
    let Some(host) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return (None, None);
    };
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = lower.strip_prefix("*.") {
        (None, Some(format!(".{suffix}")))
    } else {
        (Some(lower), None)
    }
}

fn host_matches(exact: Option<&str>, wildcard_suffix: Option<&str>, host: &str) -> bool {
    if exact.is_none() && wildcard_suffix.is_none() {
        return true;
    }
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(ex) = exact {
        return normalized == ex;
    }
    if let Some(suffix) = wildcard_suffix
        && let Some(prefix) = normalized.strip_suffix(suffix)
    {
        return !prefix.is_empty() && !prefix.contains('.');
    }
    false
}

pub struct TrafficGuard {
    allowlist: IpSet,
    blacklist: IpSet,
    feed_blacklist: IpSet,
    trusted_proxies: IpSet,
    ip_limiter: CmsQuota,
    uri_limiter: Option<CmsQuota>,
    scoped_rules: Vec<CompiledRateRule>,
    brute_force_rules: Vec<CompiledBruteForceRule>,
}

impl TrafficGuard {
    pub fn new(
        blacklist: HashSet<IpAddr>,
        requests_per_second: u32,
        burst_size: u32,
    ) -> Result<Self, GuardError> {
        let entries: Vec<IpEntry> = blacklist.into_iter().map(IpEntry::from_ip).collect();
        Self::with_config(
            &[],
            &entries,
            &[],
            requests_per_second,
            burst_size,
            None,
            None,
        )
    }

    pub fn with_config(
        allowlist: &[IpEntry],
        blacklist: &[IpEntry],
        trusted_proxies: &[IpEntry],
        requests_per_second: u32,
        burst_size: u32,
        uri_requests_per_second: Option<u32>,
        uri_burst_size: Option<u32>,
    ) -> Result<Self, GuardError> {
        Self::with_config_and_feeds(
            allowlist,
            blacklist,
            &[],
            trusted_proxies,
            requests_per_second,
            burst_size,
            uri_requests_per_second,
            uri_burst_size,
        )
    }

    /// Builds a guard with separate feed-sourced block entries. Allowlist
    /// entries override manual blacklist, feed entries, and rate limits.
    #[allow(clippy::too_many_arguments)]
    pub fn with_config_and_feeds(
        allowlist: &[IpEntry],
        blacklist: &[IpEntry],
        feed_blacklist: &[IpEntry],
        trusted_proxies: &[IpEntry],
        requests_per_second: u32,
        burst_size: u32,
        uri_requests_per_second: Option<u32>,
        uri_burst_size: Option<u32>,
    ) -> Result<Self, GuardError> {
        Self::with_full_config(
            allowlist,
            blacklist,
            feed_blacklist,
            trusted_proxies,
            requests_per_second,
            burst_size,
            uri_requests_per_second,
            uri_burst_size,
            &[],
            &[],
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_full_config(
        allowlist: &[IpEntry],
        blacklist: &[IpEntry],
        feed_blacklist: &[IpEntry],
        trusted_proxies: &[IpEntry],
        requests_per_second: u32,
        burst_size: u32,
        uri_requests_per_second: Option<u32>,
        uri_burst_size: Option<u32>,
        scoped_rules: &[ScopedRateLimitRule],
        brute_force_rules: &[BruteForceRule],
    ) -> Result<Self, GuardError> {
        if requests_per_second == 0 {
            return Err(GuardError::ZeroRate);
        }
        if burst_size == 0 {
            return Err(GuardError::ZeroBurst);
        }
        let uri_limiter = match (uri_requests_per_second, uri_burst_size) {
            (Some(0), _) => return Err(GuardError::ZeroUriRate),
            (_, Some(0)) => return Err(GuardError::ZeroUriBurst),
            (None, Some(_)) => return Err(GuardError::UriBurstWithoutRate),
            (Some(rps), burst) => Some(CmsQuota::new(rps, burst.unwrap_or(rps))),
            (None, None) => None,
        };
        Ok(Self {
            allowlist: IpSet::from_entries(allowlist),
            blacklist: IpSet::from_entries(blacklist),
            feed_blacklist: IpSet::from_entries(feed_blacklist),
            trusted_proxies: IpSet::from_entries(trusted_proxies),
            ip_limiter: CmsQuota::new(requests_per_second, burst_size),
            uri_limiter,
            scoped_rules: scoped_rules
                .iter()
                .filter_map(CompiledRateRule::from_config)
                .collect(),
            brute_force_rules: brute_force_rules
                .iter()
                .filter_map(CompiledBruteForceRule::from_config)
                .collect(),
        })
    }

    /// Resolves the real client IP using trusted proxy headers.
    /// When the direct peer is not in `trusted_proxies`, `X-Forwarded-For` and
    /// `X-Real-IP` are ignored to prevent IP spoofing.
    /// When the direct peer is trusted, `X-Forwarded-For` is walked right-to-left
    /// returning the first untrusted IP (or the leftmost valid IP if all hops
    /// are trusted).
    pub fn resolve_client_ip(
        &self,
        peer_ip: Option<IpAddr>,
        xff: Option<&str>,
        x_real_ip: Option<&str>,
    ) -> Option<IpAddr> {
        let peer = peer_ip?;
        if !self.trusted_proxies.contains(peer) {
            return Some(peer);
        }
        if let Some(header) = xff {
            let mut leftmost_valid: Option<IpAddr> = None;
            for part in header.rsplit(',') {
                let Ok(ip) = part.trim().parse::<IpAddr>() else {
                    continue;
                };
                leftmost_valid = Some(ip);
                if !self.trusted_proxies.contains(ip) {
                    return Some(ip);
                }
            }
            if let Some(ip) = leftmost_valid {
                return Some(ip);
            }
        }
        if let Some(real_ip) = x_real_ip.and_then(|raw| raw.trim().parse::<IpAddr>().ok()) {
            return Some(real_ip);
        }
        Some(peer)
    }

    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        self.trusted_proxies.contains(ip)
    }

    pub fn is_allowlisted(&self, ip: IpAddr) -> bool {
        self.allowlist.contains(ip)
    }

    pub fn check(&self, ip: IpAddr) -> TrafficVerdict {
        if self.allowlist.contains(ip) {
            return TrafficVerdict::Allowlisted;
        }
        if self.blacklist.contains(ip) {
            return TrafficVerdict::Blacklisted;
        }
        if self.feed_blacklist.contains(ip) {
            return TrafficVerdict::FeedBlocked;
        }
        if !self.ip_limiter.check(&ip) {
            return TrafficVerdict::RateLimited;
        }
        TrafficVerdict::Allow
    }

    pub fn check_request(&self, ip: IpAddr, host: &str, path: &str) -> TrafficVerdict {
        self.check_request_scoped(ip, host, path, "GET")
    }

    pub fn check_request_scoped(
        &self,
        ip: IpAddr,
        host: &str,
        path: &str,
        method: &str,
    ) -> TrafficVerdict {
        if self.allowlist.contains(ip) {
            return TrafficVerdict::Allowlisted;
        }
        if self.blacklist.contains(ip) {
            return TrafficVerdict::Blacklisted;
        }
        if self.feed_blacklist.contains(ip) {
            return TrafficVerdict::FeedBlocked;
        }
        for rule in &self.scoped_rules {
            if rule.matches(host, path, method) && !rule.limiter.check(&(ip, host, path, method)) {
                return TrafficVerdict::ScopedRateLimited {
                    rule_id: rule.id.clone(),
                    action: rule.action,
                    ban_ttl_secs: rule.ban_ttl_secs,
                };
            }
        }
        if !self.ip_limiter.check(&ip) {
            return TrafficVerdict::RateLimited;
        }
        if let Some(uri_limiter) = &self.uri_limiter
            && !uri_limiter.check(&(ip, host, path))
        {
            return TrafficVerdict::UriRateLimited;
        }
        TrafficVerdict::Allow
    }
}

const MAX_TEMPORARY_BANS: usize = 50_000;
const MAX_BRUTE_FORCE_KEYS: usize = 50_000;

/// Lock-free holder for the active traffic guard so settings changes can be
/// applied live via [`DynamicGuard::replace`] without restarting the proxy.
pub struct DynamicGuard {
    inner: ArcSwap<TrafficGuard>,
    /// Runtime bans from honeypot hits or brute-force triggers. `None` means
    /// permanent; `Some(until)` means the ban expires at that instant.
    temporary_bans: DashMap<IpAddr, Option<Instant>>,
    /// Per `(client_ip, rule_id)` auth-failure counter `(count, window_expires)`.
    brute_force_hits: DashMap<(IpAddr, String), (u32, Instant)>,
}

impl DynamicGuard {
    pub fn new(guard: TrafficGuard) -> Self {
        Self {
            inner: ArcSwap::from_pointee(guard),
            temporary_bans: DashMap::new(),
            brute_force_hits: DashMap::new(),
        }
    }

    /// Evaluates brute-force rules against a completed response status. Returns
    /// `Some((rule_id, ban_ttl_secs))` when the failure threshold is reached and
    /// the client IP has been temporarily banned.
    pub fn record_auth_failure(
        &self,
        ip: IpAddr,
        host: &str,
        path: &str,
        method: &str,
        status: u16,
    ) -> Option<(String, u64)> {
        let guard = self.inner.load();
        if guard.is_allowlisted(ip) || guard.brute_force_rules.is_empty() {
            return None;
        }
        let now = Instant::now();
        for rule in &guard.brute_force_rules {
            if !rule.matches(host, path, method, status) {
                continue;
            }
            let key = (ip, rule.id.clone());
            if self.brute_force_hits.len() >= MAX_BRUTE_FORCE_KEYS
                && !self.brute_force_hits.contains_key(&key)
            {
                self.brute_force_hits.retain(|_, (_, exp)| now < *exp);
                if self.brute_force_hits.len() >= MAX_BRUTE_FORCE_KEYS {
                    continue;
                }
            }
            let count = {
                let mut entry = self
                    .brute_force_hits
                    .entry(key.clone())
                    .or_insert((0, now + rule.window));
                if now >= entry.1 {
                    *entry = (1, now + rule.window);
                } else {
                    entry.0 = entry.0.saturating_add(1);
                }
                entry.0
            };
            if count >= rule.max_failures {
                self.brute_force_hits.remove(&key);
                self.ban_temporarily(ip, Some(rule.ban_ttl));
                return Some((rule.id.clone(), rule.ban_ttl.as_secs()));
            }
        }
        None
    }

    /// Bans a client IP at runtime; `None` duration means permanent until
    /// restart or manual removal (not persisted). Bounds table size by
    /// sweeping expired entries and evicting the earliest-expiring entry when
    /// still at capacity.
    pub fn ban_temporarily(&self, ip: IpAddr, duration: Option<Duration>) {
        let now = Instant::now();
        if self.temporary_bans.len() >= MAX_TEMPORARY_BANS && !self.temporary_bans.contains_key(&ip)
        {
            self.temporary_bans
                .retain(|_, until| until.is_none_or(|exp| now < exp));
            if self.temporary_bans.len() >= MAX_TEMPORARY_BANS {
                let victim = self
                    .temporary_bans
                    .iter()
                    .min_by_key(|entry| {
                        entry
                            .value()
                            .unwrap_or(now + Duration::from_secs(365 * 86_400))
                    })
                    .map(|entry| *entry.key());
                if let Some(key) = victim {
                    self.temporary_bans.remove(&key);
                }
            }
        }
        let until = duration.map(|ttl| now + ttl);
        self.temporary_bans.insert(ip, until);
    }

    fn is_temporarily_banned(&self, ip: IpAddr) -> bool {
        let Some(entry) = self.temporary_bans.get(&ip) else {
            return false;
        };
        let expired = entry.value().is_some_and(|until| Instant::now() >= until);
        if expired {
            drop(entry);
            self.temporary_bans.remove(&ip);
            return false;
        }
        true
    }

    pub fn resolve_client_ip(
        &self,
        peer_ip: Option<IpAddr>,
        xff: Option<&str>,
        x_real_ip: Option<&str>,
    ) -> Option<IpAddr> {
        self.inner.load().resolve_client_ip(peer_ip, xff, x_real_ip)
    }

    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        self.inner.load().is_trusted_proxy(ip)
    }

    pub fn check(&self, ip: IpAddr) -> TrafficVerdict {
        let guard = self.inner.load();
        if guard.is_allowlisted(ip) {
            return TrafficVerdict::Allowlisted;
        }
        if self.is_temporarily_banned(ip) {
            return TrafficVerdict::TemporaryBanned;
        }
        guard.check(ip)
    }

    pub fn check_request(&self, ip: IpAddr, host: &str, path: &str) -> TrafficVerdict {
        self.check_request_scoped(ip, host, path, "GET")
    }

    pub fn check_request_scoped(
        &self,
        ip: IpAddr,
        host: &str,
        path: &str,
        method: &str,
    ) -> TrafficVerdict {
        let guard = self.inner.load();
        if guard.is_allowlisted(ip) {
            return TrafficVerdict::Allowlisted;
        }
        if self.is_temporarily_banned(ip) {
            return TrafficVerdict::TemporaryBanned;
        }
        guard.check_request_scoped(ip, host, path, method)
    }

    pub fn replace(&self, guard: TrafficGuard) {
        self.inner.store(Arc::new(guard));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn entry(s: &str) -> IpEntry {
        s.parse().unwrap()
    }

    #[test]
    fn allows_up_to_burst_then_limits() {
        let guard = TrafficGuard::new(HashSet::new(), 1, 1).unwrap();
        let client = ip("10.0.0.1");
        assert_eq!(guard.check(client), TrafficVerdict::Allow);
        assert_eq!(guard.check(client), TrafficVerdict::RateLimited);
    }

    #[test]
    fn limits_are_isolated_per_ip() {
        let guard = TrafficGuard::new(HashSet::new(), 1, 1).unwrap();
        let first = ip("10.0.0.1");
        let second = ip("10.0.0.2");
        assert_eq!(guard.check(first), TrafficVerdict::Allow);
        assert_eq!(guard.check(first), TrafficVerdict::RateLimited);
        assert_eq!(guard.check(second), TrafficVerdict::Allow);
    }

    #[test]
    fn blacklisted_ip_is_rejected_before_quota() {
        let mut blacklist = HashSet::new();
        blacklist.insert(ip("10.0.0.9"));
        let guard = TrafficGuard::new(blacklist, 100, 100).unwrap();
        assert_eq!(guard.check(ip("10.0.0.9")), TrafficVerdict::Blacklisted);
        assert_eq!(guard.check(ip("10.0.0.1")), TrafficVerdict::Allow);
    }

    #[test]
    fn cidr_blacklist_matches_v4_and_v6_ranges() {
        let guard = TrafficGuard::with_config(
            &[],
            &[entry("198.51.100.0/24"), entry("2001:db8:cafe::/48")],
            &[],
            100,
            100,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            guard.check(ip("198.51.100.42")),
            TrafficVerdict::Blacklisted
        );
        assert_eq!(guard.check(ip("198.51.101.1")), TrafficVerdict::Allow);
        assert_eq!(
            guard.check(ip("2001:db8:cafe::7")),
            TrafficVerdict::Blacklisted
        );
        assert_eq!(guard.check(ip("2001:db8:beef::7")), TrafficVerdict::Allow);
    }

    #[test]
    fn allowlist_overrides_blacklist_and_rate_limits() {
        let guard = TrafficGuard::with_config(
            &[entry("198.51.100.5/32")],
            &[entry("198.51.100.0/24")],
            &[],
            1,
            1,
            Some(1),
            Some(1),
        )
        .unwrap();
        let trusted = ip("198.51.100.5");
        let blocked = ip("198.51.100.6");
        assert_eq!(
            guard.check_request(trusted, "a.test", "/"),
            TrafficVerdict::Allowlisted
        );
        assert_eq!(
            guard.check_request(trusted, "a.test", "/"),
            TrafficVerdict::Allowlisted
        );
        assert_eq!(
            guard.check_request(blocked, "a.test", "/"),
            TrafficVerdict::Blacklisted
        );
    }

    #[test]
    fn uri_rate_limit_is_isolated_per_ip_host_and_path() {
        let guard = TrafficGuard::with_config(&[], &[], &[], 100, 100, Some(2), Some(2)).unwrap();
        let client = ip("10.0.0.1");
        assert_eq!(
            guard.check_request(client, "app.test", "/login"),
            TrafficVerdict::Allow
        );
        assert_eq!(
            guard.check_request(client, "app.test", "/login"),
            TrafficVerdict::Allow
        );
        assert_eq!(
            guard.check_request(client, "app.test", "/login"),
            TrafficVerdict::UriRateLimited
        );
        assert_eq!(
            guard.check_request(client, "app.test", "/healthz"),
            TrafficVerdict::Allow
        );
        assert_eq!(
            guard.check_request(client, "other.test", "/login"),
            TrafficVerdict::Allow
        );
        assert_eq!(
            guard.check_request(ip("10.0.0.2"), "app.test", "/login"),
            TrafficVerdict::Allow
        );
    }

    #[test]
    fn resolve_client_ip_walks_xff_from_right_only_for_trusted_proxies() {
        let guard = TrafficGuard::with_config(
            &[],
            &[],
            &[entry("10.0.0.0/8"), entry("127.0.0.1")],
            100,
            100,
            None,
            None,
        )
        .unwrap();

        // Untrusted peer cannot spoof X-Forwarded-For or X-Real-IP.
        assert_eq!(
            guard.resolve_client_ip(Some(ip("203.0.113.5")), Some("1.2.3.4"), Some("5.6.7.8")),
            Some(ip("203.0.113.5"))
        );

        // Trusted peer walks right-to-left skipping trusted hops, ignoring spoofed left entry.
        assert_eq!(
            guard.resolve_client_ip(
                Some(ip("127.0.0.1")),
                Some("1.1.1.1, 198.51.100.7, 10.0.0.2"),
                None
            ),
            Some(ip("198.51.100.7"))
        );

        // Falls back to X-Real-IP when XFF is absent or invalid.
        assert_eq!(
            guard.resolve_client_ip(Some(ip("127.0.0.1")), Some("invalid"), Some("198.51.100.9")),
            Some(ip("198.51.100.9"))
        );

        // If all XFF hops are trusted, returns leftmost valid hop.
        assert_eq!(
            guard.resolve_client_ip(Some(ip("127.0.0.1")), Some("10.0.0.3, 10.0.0.4"), None),
            Some(ip("10.0.0.3"))
        );

        assert_eq!(guard.resolve_client_ip(None, Some("1.2.3.4"), None), None);
    }

    #[test]
    fn invalid_rates_or_bursts_are_rejected() {
        assert!(matches!(
            TrafficGuard::new(HashSet::new(), 0, 1),
            Err(GuardError::ZeroRate)
        ));
        assert!(matches!(
            TrafficGuard::new(HashSet::new(), 1, 0),
            Err(GuardError::ZeroBurst)
        ));
        assert!(matches!(
            TrafficGuard::with_config(&[], &[], &[], 10, 10, Some(0), None),
            Err(GuardError::ZeroUriRate)
        ));
        assert!(matches!(
            TrafficGuard::with_config(&[], &[], &[], 10, 10, Some(10), Some(0)),
            Err(GuardError::ZeroUriBurst)
        ));
        assert!(matches!(
            TrafficGuard::with_config(&[], &[], &[], 10, 10, None, Some(10)),
            Err(GuardError::UriBurstWithoutRate)
        ));
    }

    #[test]
    fn dynamic_guard_replace_updates_blacklist() {
        let dynamic = DynamicGuard::new(TrafficGuard::new(HashSet::new(), 100, 100).unwrap());
        let client = ip("10.0.0.5");
        assert_eq!(dynamic.check(client), TrafficVerdict::Allow);

        let mut blacklist = HashSet::new();
        blacklist.insert(client);
        dynamic.replace(TrafficGuard::new(blacklist, 100, 100).unwrap());
        assert_eq!(dynamic.check(client), TrafficVerdict::Blacklisted);

        dynamic.replace(TrafficGuard::new(HashSet::new(), 100, 100).unwrap());
        assert_eq!(dynamic.check(client), TrafficVerdict::Allow);
    }

    #[test]
    fn range_set_handles_large_feeds_and_precedence() {
        let entries: Vec<IpEntry> = (0..5000u32)
            .map(|i| {
                let a = 10 + (i / 256);
                let b = i % 256;
                format!("{a}.{b}.0.0/16").parse().expect("parse cidr")
            })
            .chain(["198.51.100.0/24".parse().expect("parse cidr")])
            .collect();
        let guard = TrafficGuard::with_config_and_feeds(
            &["198.51.100.7".parse().expect("parse allow")],
            &[],
            &entries,
            &[],
            100,
            100,
            None,
            None,
        )
        .expect("build guard");
        assert_eq!(
            guard.check("198.51.100.7".parse().expect("parse ip")),
            TrafficVerdict::Allowlisted
        );
        assert_eq!(
            guard.check("198.51.100.8".parse().expect("parse ip")),
            TrafficVerdict::FeedBlocked
        );
        assert_eq!(
            guard.check("10.0.0.1".parse().expect("parse ip")),
            TrafficVerdict::FeedBlocked
        );
        assert_eq!(
            guard.check("192.0.2.1".parse().expect("parse ip")),
            TrafficVerdict::Allow
        );
    }

    #[test]
    fn ip_set_merges_overlapping_and_adjacent_ranges() {
        let entries = vec![
            "10.0.0.0/8".parse::<IpEntry>().unwrap(),
            "10.0.0.0/16".parse::<IpEntry>().unwrap(),
            "10.0.0.5".parse::<IpEntry>().unwrap(),
            "2001:db8::/32".parse::<IpEntry>().unwrap(),
            "::/0".parse::<IpEntry>().unwrap(),
        ];
        let set = IpSet::from_entries(&entries);
        assert!(set.contains("10.255.255.255".parse().unwrap()));
        assert!(set.contains("2001:db8::1".parse().unwrap()));
        assert!(set.contains("2001:4860::1".parse().unwrap()));
        assert!(!set.contains("192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn dynamic_guard_temporary_ban_expires_and_respects_allowlist() {
        let guard = DynamicGuard::new(
            TrafficGuard::with_config(&[entry("10.9.9.9")], &[], &[], 100, 100, None, None)
                .unwrap(),
        );
        guard.ban_temporarily(ip("10.0.0.1"), Some(Duration::from_secs(60)));
        assert_eq!(guard.check(ip("10.0.0.1")), TrafficVerdict::TemporaryBanned);
        assert_eq!(guard.check(ip("10.0.0.2")), TrafficVerdict::Allow);
        guard.ban_temporarily(ip("10.9.9.9"), None);
        assert_eq!(guard.check(ip("10.9.9.9")), TrafficVerdict::Allowlisted);
        guard.ban_temporarily(ip("10.0.0.3"), Some(Duration::from_millis(5)));
        std::thread::sleep(Duration::from_millis(15));
        assert_eq!(guard.check(ip("10.0.0.3")), TrafficVerdict::Allow);
        guard.ban_temporarily(ip("10.0.0.4"), None);
        assert_eq!(guard.check(ip("10.0.0.4")), TrafficVerdict::TemporaryBanned);
        assert_eq!(
            guard.check_request(ip("10.0.0.4"), "example.test", "/"),
            TrafficVerdict::TemporaryBanned
        );
    }

    #[test]
    fn dynamic_guard_replace_updates_quota() {
        let dynamic = DynamicGuard::new(TrafficGuard::new(HashSet::new(), 1, 1).unwrap());
        let client = ip("10.0.0.1");
        assert_eq!(dynamic.check(client), TrafficVerdict::Allow);
        assert_eq!(dynamic.check(client), TrafficVerdict::RateLimited);

        dynamic.replace(TrafficGuard::new(HashSet::new(), 100, 100).unwrap());
        assert_eq!(dynamic.check(client), TrafficVerdict::Allow);
    }

    #[test]
    fn scoped_rate_limit_and_brute_force_auto_ban() {
        let scoped = ScopedRateLimitRule {
            id: "api-post".to_string(),
            name: "API POST".to_string(),
            enabled: true,
            host: Some("*.example.com".to_string()),
            path_prefix: Some("/api/".to_string()),
            methods: vec!["POST".to_string()],
            requests_per_second: 1,
            burst_size: Some(1),
            action: RateLimitAction::Challenge,
            ban_ttl_secs: Some(60),
        };
        let bf = BruteForceRule {
            id: "login-bf".to_string(),
            name: "Login BF".to_string(),
            enabled: true,
            host: None,
            path_prefix: "/login".to_string(),
            methods: vec!["POST".to_string()],
            status_codes: vec![401],
            max_failures: 2,
            window_secs: 60,
            ban_ttl_secs: 120,
        };
        let guard = DynamicGuard::new(
            TrafficGuard::with_full_config(
                &[],
                &[],
                &[],
                &[],
                100,
                100,
                None,
                None,
                &[scoped],
                &[bf],
            )
            .unwrap(),
        );
        let client = ip("198.51.100.42");
        assert_eq!(
            guard.check_request_scoped(client, "app.example.com", "/api/items", "POST"),
            TrafficVerdict::Allow
        );
        assert!(matches!(
            guard.check_request_scoped(client, "app.example.com", "/api/items", "POST"),
            TrafficVerdict::ScopedRateLimited {
                action: RateLimitAction::Challenge,
                ..
            }
        ));
        assert_eq!(
            guard.check_request_scoped(client, "app.example.com", "/api/items", "GET"),
            TrafficVerdict::Allow
        );

        let bf_ip = ip("203.0.113.55");
        assert!(
            guard
                .record_auth_failure(bf_ip, "app.example.com", "/login", "POST", 401)
                .is_none()
        );
        assert_eq!(
            guard.record_auth_failure(bf_ip, "app.example.com", "/login", "POST", 401),
            Some(("login-bf".to_string(), 120))
        );
        assert_eq!(guard.check(bf_ip), TrafficVerdict::TemporaryBanned);
    }
}
