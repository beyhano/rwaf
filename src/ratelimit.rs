use arc_swap::ArcSwap;
use governor::clock::DefaultClock;
use governor::state::keyed::DashMapStateStore;
use governor::{Quota, RateLimiter};
use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficVerdict {
    Allow,
    RateLimited,
    Blacklisted,
}

#[derive(Debug)]
pub enum GuardError {
    ZeroRate,
    ZeroBurst,
}

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GuardError::ZeroRate => write!(f, "requests_per_second must be greater than 0"),
            GuardError::ZeroBurst => write!(f, "burst_size must be greater than 0"),
        }
    }
}

impl std::error::Error for GuardError {}

type IpLimiter = RateLimiter<IpAddr, DashMapStateStore<IpAddr>, DefaultClock>;

pub struct TrafficGuard {
    limiter: IpLimiter,
    blacklist: HashSet<IpAddr>,
}

impl TrafficGuard {
    pub fn new(
        blacklist: HashSet<IpAddr>,
        requests_per_second: u32,
        burst_size: u32,
    ) -> Result<Self, GuardError> {
        let rate = NonZeroU32::new(requests_per_second).ok_or(GuardError::ZeroRate)?;
        let burst = NonZeroU32::new(burst_size).ok_or(GuardError::ZeroBurst)?;
        let quota = Quota::per_second(rate).allow_burst(burst);
        let limiter = RateLimiter::dashmap(quota);
        Ok(Self { limiter, blacklist })
    }

    /// GCRA check in a DashMap-backed keyed limiter (no `Mutex<HashMap>`).
    pub fn check(&self, ip: IpAddr) -> TrafficVerdict {
        if self.blacklist.contains(&ip) {
            return TrafficVerdict::Blacklisted;
        }
        match self.limiter.check_key(&ip) {
            Ok(()) => TrafficVerdict::Allow,
            Err(_) => TrafficVerdict::RateLimited,
        }
    }

    /// Drop entries whose GCRA state is indistinguishable from fresh.
    /// Reserved for a future periodic task; not called per request.
    pub fn retain_recent(&self) {
        self.limiter.retain_recent();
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

    pub fn check(&self, ip: IpAddr) -> TrafficVerdict {
        self.inner.load().check(ip)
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
    fn zero_rate_or_burst_is_rejected() {
        assert!(matches!(
            TrafficGuard::new(HashSet::new(), 0, 1),
            Err(GuardError::ZeroRate)
        ));
        assert!(matches!(
            TrafficGuard::new(HashSet::new(), 1, 0),
            Err(GuardError::ZeroBurst)
        ));
    }

    #[test]
    fn retain_recent_does_not_fail() {
        let guard = TrafficGuard::new(HashSet::new(), 1, 1).unwrap();
        assert_eq!(guard.check(ip("10.0.0.1")), TrafficVerdict::Allow);
        guard.retain_recent();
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
