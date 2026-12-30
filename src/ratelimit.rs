// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::state::IpEntry;
use arc_swap::ArcSwap;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use pingora_limits::rate::{PROPORTIONAL_RATE_ESTIMATE_CALC_FN, Rate};
use std::collections::HashSet;
use std::fmt;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficVerdict {
    Allow,
    Allowlisted,
    Blacklisted,
    RateLimited,
    UriRateLimited,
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

/// Fast immutable IP/CIDR set: O(1) hash lookup for host addresses, followed
/// by compact prefix matching for IPv4/IPv6 CIDR networks.
#[derive(Debug, Default)]
pub struct IpSet {
    exact: HashSet<IpAddr>,
    v4_nets: Vec<Ipv4Net>,
    v6_nets: Vec<Ipv6Net>,
}

impl IpSet {
    pub fn from_entries(entries: &[IpEntry]) -> Self {
        let mut exact = HashSet::new();
        let mut v4_nets: Vec<Ipv4Net> = Vec::new();
        let mut v6_nets: Vec<Ipv6Net> = Vec::new();
        for entry in entries {
            if entry.is_host() {
                exact.insert(entry.as_net().addr());
                continue;
            }
            match entry.as_net() {
                IpNet::V4(net) => {
                    if !v4_nets.contains(&net) {
                        v4_nets.push(net);
                    }
                }
                IpNet::V6(net) => {
                    if !v6_nets.contains(&net) {
                        v6_nets.push(net);
                    }
                }
            }
        }
        Self {
            exact,
            v4_nets,
            v6_nets,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.v4_nets.is_empty() && self.v6_nets.is_empty()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        if self.exact.contains(&ip) {
            return true;
        }
        match ip {
            IpAddr::V4(addr) => self.v4_nets.iter().any(|net| net.contains(&addr)),
            IpAddr::V6(addr) => self.v6_nets.iter().any(|net| net.contains(&addr)),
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

pub struct TrafficGuard {
    allowlist: IpSet,
    blacklist: IpSet,
    trusted_proxies: IpSet,
    ip_limiter: CmsQuota,
    uri_limiter: Option<CmsQuota>,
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
            trusted_proxies: IpSet::from_entries(trusted_proxies),
            ip_limiter: CmsQuota::new(requests_per_second, burst_size),
            uri_limiter,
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

    pub fn check(&self, ip: IpAddr) -> TrafficVerdict {
        if self.allowlist.contains(ip) {
            return TrafficVerdict::Allowlisted;
        }
        if self.blacklist.contains(ip) {
            return TrafficVerdict::Blacklisted;
        }
        if !self.ip_limiter.check(&ip) {
            return TrafficVerdict::RateLimited;
        }
        TrafficVerdict::Allow
    }

    pub fn check_request(&self, ip: IpAddr, host: &str, path: &str) -> TrafficVerdict {
        if self.allowlist.contains(ip) {
            return TrafficVerdict::Allowlisted;
        }
        if self.blacklist.contains(ip) {
            return TrafficVerdict::Blacklisted;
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

/// Lock-free holder for the active traffic guard so settings changes can be
/// applied live via [`DynamicGuard::replace`] without restarting the proxy.
pub struct DynamicGuard {
    inner: ArcSwap<TrafficGuard>,
}

impl DynamicGuard {
    pub fn new(guard: TrafficGuard) -> Self {
        Self {
            inner: ArcSwap::from_pointee(guard),
        }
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
        self.inner.load().check(ip)
    }

    pub fn check_request(&self, ip: IpAddr, host: &str, path: &str) -> TrafficVerdict {
        self.inner.load().check_request(ip, host, path)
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
    fn dynamic_guard_replace_updates_quota() {
        let dynamic = DynamicGuard::new(TrafficGuard::new(HashSet::new(), 1, 1).unwrap());
        let client = ip("10.0.0.1");
        assert_eq!(dynamic.check(client), TrafficVerdict::Allow);
        assert_eq!(dynamic.check(client), TrafficVerdict::RateLimited);

        dynamic.replace(TrafficGuard::new(HashSet::new(), 100, 100).unwrap());
        assert_eq!(dynamic.check(client), TrafficVerdict::Allow);
    }
}
