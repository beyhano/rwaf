use crate::certs::{CertsError, CompiledUpstreamTls, compile_upstream_tls};
use crate::state::{
    AppState, UpstreamScheme, UpstreamTarget, UpstreamTlsConfig, normalize_domain,
    normalize_path_prefix,
};
use crate::waf::{WafEngine, WafError, effective_host_settings};
use arc_swap::ArcSwap;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_READ_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_WRITE_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_MULTI_UPSTREAM_HC_SECS: u64 = 10;
const HEALTH_CHECK_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub struct UpstreamEndpoint {
    pub host: String,
    pub port: u16,
    healthy: AtomicBool,
}

impl UpstreamEndpoint {
    pub fn new(host: String, port: u16) -> Self {
        Self {
            host,
            port,
            healthy: AtomicBool::new(true),
        }
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }

    /// Updates endpoint health and returns the previous health state.
    pub fn set_healthy(&self, healthy: bool) -> bool {
        self.healthy.swap(healthy, Ordering::Relaxed)
    }
}

#[derive(Debug)]
pub enum RouteBuildError {
    Waf(WafError),
    Certs(CertsError),
}

impl fmt::Display for RouteBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RouteBuildError::Waf(err) => write!(f, "{err}"),
            RouteBuildError::Certs(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for RouteBuildError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RouteBuildError::Waf(err) => Some(err),
            RouteBuildError::Certs(err) => Some(err),
        }
    }
}

impl From<WafError> for RouteBuildError {
    fn from(err: WafError) -> Self {
        RouteBuildError::Waf(err)
    }
}

impl From<CertsError> for RouteBuildError {
    fn from(err: CertsError) -> Self {
        RouteBuildError::Certs(err)
    }
}

#[derive(Debug)]
pub struct UpstreamPool {
    pub scheme: UpstreamScheme,
    pub upstreams: Vec<UpstreamEndpoint>,
    next_upstream: AtomicUsize,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub upstream_tls: Option<CompiledUpstreamTls>,
}

impl UpstreamPool {
    #[allow(clippy::too_many_arguments)]
    fn build(
        scheme: UpstreamScheme,
        primary_host: &str,
        primary_port: u16,
        extra_upstreams: &[UpstreamTarget],
        connect_timeout_ms: Option<u64>,
        read_timeout_ms: Option<u64>,
        write_timeout_ms: Option<u64>,
        tls_cfg: Option<&UpstreamTlsConfig>,
        strict: bool,
    ) -> Result<Self, RouteBuildError> {
        let mut upstreams = Vec::with_capacity(1 + extra_upstreams.len());
        upstreams.push(UpstreamEndpoint::new(primary_host.to_owned(), primary_port));
        for extra in extra_upstreams {
            upstreams.push(UpstreamEndpoint::new(extra.host.clone(), extra.port));
        }
        let upstream_tls = match (tls_cfg, strict) {
            (Some(cfg), true) => Some(compile_upstream_tls(cfg)?),
            (Some(cfg), false) => compile_upstream_tls(cfg).ok(),
            (None, _) => None,
        };
        Ok(Self {
            scheme,
            upstreams,
            next_upstream: AtomicUsize::new(0),
            connect_timeout: Duration::from_millis(
                connect_timeout_ms.unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS),
            ),
            read_timeout: Duration::from_millis(read_timeout_ms.unwrap_or(DEFAULT_READ_TIMEOUT_MS)),
            write_timeout: Duration::from_millis(
                write_timeout_ms.unwrap_or(DEFAULT_WRITE_TIMEOUT_MS),
            ),
            upstream_tls,
        })
    }

    /// Selects an upstream endpoint using round-robin order, preferring
    /// healthy endpoints that have not already been tried for this request.
    pub fn select_upstream(&self, exclude: &[usize]) -> (usize, &UpstreamEndpoint) {
        let len = self.upstreams.len();
        let start = self.next_upstream.fetch_add(1, Ordering::Relaxed) % len;
        for offset in 0..len {
            let idx = (start + offset) % len;
            if !exclude.contains(&idx) && self.upstreams[idx].is_healthy() {
                return (idx, &self.upstreams[idx]);
            }
        }
        for offset in 0..len {
            let idx = (start + offset) % len;
            if !exclude.contains(&idx) {
                return (idx, &self.upstreams[idx]);
            }
        }
        (0, &self.upstreams[0])
    }

    pub fn has_untried_upstream(&self, exclude: &[usize]) -> bool {
        (0..self.upstreams.len()).any(|idx| !exclude.contains(&idx))
    }

    pub fn mark_unhealthy(&self, index: usize) {
        if let Some(endpoint) = self.upstreams.get(index)
            && endpoint.set_healthy(false)
        {
            tracing::warn!(
                upstream = %format!("{}:{}", endpoint.host, endpoint.port),
                "upstream marked unhealthy"
            );
        }
    }

    pub fn mark_healthy(&self, index: usize) {
        if let Some(endpoint) = self.upstreams.get(index)
            && !endpoint.set_healthy(true)
        {
            tracing::info!(
                upstream = %format!("{}:{}", endpoint.host, endpoint.port),
                "upstream recovered and marked healthy"
            );
        }
    }
}

#[derive(Debug)]
pub struct CompiledPathRoute {
    pub path_prefix: String,
    pub pool: UpstreamPool,
}

#[derive(Debug)]
pub struct HostRoute {
    pub host_id: String,
    pub domains: Vec<String>,
    pub scheme: UpstreamScheme,
    pub upstream_host: String,
    pub upstream_port: u16,
    pub default_pool: UpstreamPool,
    pub path_routes: Vec<CompiledPathRoute>,
    pub health_check_interval: Option<Duration>,
    pub certificate_id: Option<String>,
    pub waf_enabled: bool,
    pub waf_engine: Option<Arc<WafEngine>>,
    pub challenge_enabled: bool,
    pub max_request_body_bytes: Option<u64>,
}

impl HostRoute {
    /// Returns the index of the longest matching path route on a segment
    /// boundary (`/api` matches `/api` and `/api/users`, not `/apiv2`).
    pub fn match_path_route(&self, req_path: &str) -> Option<usize> {
        self.path_routes.iter().position(|route| {
            let prefix = route.path_prefix.as_str();
            if prefix == "/" {
                return req_path.starts_with('/');
            }
            req_path == prefix
                || req_path
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    pub fn pool_for(&self, path_route_idx: Option<usize>) -> &UpstreamPool {
        path_route_idx
            .and_then(|idx| self.path_routes.get(idx))
            .map(|pr| &pr.pool)
            .unwrap_or(&self.default_pool)
    }

    pub fn select_upstream(&self, exclude: &[usize]) -> (usize, &UpstreamEndpoint) {
        self.default_pool.select_upstream(exclude)
    }

    pub fn has_untried_upstream(&self, exclude: &[usize]) -> bool {
        self.default_pool.has_untried_upstream(exclude)
    }

    pub fn mark_unhealthy(&self, index: usize) {
        self.default_pool.mark_unhealthy(index);
    }

    pub fn mark_healthy(&self, index: usize) {
        self.default_pool.mark_healthy(index);
    }
}

#[derive(Debug, Default)]
pub struct RouteTable {
    by_domain: HashMap<String, Arc<HostRoute>>,
}

impl RouteTable {
    /// Builds the lookup table from the persisted hosts. Domains are normalized
    /// (trimmed, lowercased, trailing dots stripped). When the same normalized
    /// domain appears more than once, the first host wins; state validation
    /// normally rejects duplicate domains before this point.
    pub fn from_state(state: &AppState) -> Self {
        Self::build_table(state, false).unwrap_or_default()
    }

    /// Builds the route table and compiles per-host WAF engines and upstream
    /// TLS settings, returning an error if compilation fails.
    pub fn try_from_state(state: &AppState) -> Result<Self, RouteBuildError> {
        Self::build_table(state, true)
    }

    fn build_table(state: &AppState, strict: bool) -> Result<Self, RouteBuildError> {
        let mut by_domain = HashMap::new();
        for host in &state.hosts {
            if !host.enabled {
                continue;
            }
            let waf_engine = match (&host.waf_policy, strict) {
                (Some(policy), true) => {
                    let effective = effective_host_settings(&state.settings, policy);
                    Some(Arc::new(WafEngine::from_settings(&effective)?))
                }
                (Some(policy), false) => {
                    let effective = effective_host_settings(&state.settings, policy);
                    WafEngine::from_settings(&effective).ok().map(Arc::new)
                }
                (None, _) => None,
            };
            let default_pool = UpstreamPool::build(
                host.scheme,
                &host.upstream_host,
                host.upstream_port,
                &host.extra_upstreams,
                host.connect_timeout_ms,
                host.read_timeout_ms,
                host.write_timeout_ms,
                host.upstream_tls.as_ref(),
                strict,
            )?;
            let mut path_routes = Vec::with_capacity(host.path_routes.len());
            for pr in &host.path_routes {
                let pool = UpstreamPool::build(
                    pr.scheme,
                    &pr.upstream_host,
                    pr.upstream_port,
                    &pr.extra_upstreams,
                    pr.connect_timeout_ms,
                    pr.read_timeout_ms,
                    pr.write_timeout_ms,
                    pr.upstream_tls.as_ref(),
                    strict,
                )?;
                path_routes.push(CompiledPathRoute {
                    path_prefix: normalize_path_prefix(&pr.path_prefix),
                    pool,
                });
            }
            // Longest prefix first so more specific routes always win.
            path_routes.sort_by_key(|pr| std::cmp::Reverse(pr.path_prefix.len()));
            let has_multi_upstream = default_pool.upstreams.len() > 1
                || path_routes.iter().any(|pr| pr.pool.upstreams.len() > 1);
            let health_check_interval = host
                .health_check_interval_secs
                .or(has_multi_upstream.then_some(DEFAULT_MULTI_UPSTREAM_HC_SECS))
                .map(Duration::from_secs);
            let route = Arc::new(HostRoute {
                host_id: host.id.clone(),
                domains: host
                    .domains
                    .iter()
                    .map(|domain| normalize_domain(domain))
                    .collect(),
                scheme: host.scheme,
                upstream_host: host.upstream_host.clone(),
                upstream_port: host.upstream_port,
                default_pool,
                path_routes,
                health_check_interval,
                certificate_id: host.certificate_id.clone(),
                waf_enabled: host.waf_enabled,
                waf_engine,
                challenge_enabled: host.challenge_enabled,
                max_request_body_bytes: host.max_request_body_bytes,
            });
            for domain in &host.domains {
                let normalized = normalize_domain(domain);
                if normalized.is_empty() {
                    continue;
                }
                by_domain
                    .entry(normalized)
                    .or_insert_with(|| Arc::clone(&route));
            }
        }
        Ok(Self { by_domain })
    }

    /// Exact, case-insensitive lookup after normalizing the input domain.
    pub fn lookup(&self, domain: &str) -> Option<Arc<HostRoute>> {
        let normalized = normalize_domain(domain);
        if normalized.is_empty() {
            return None;
        }
        self.by_domain.get(&normalized).cloned()
    }

    /// Looks up a raw `Host` header value. Surrounding whitespace is trimmed
    /// and a trailing `:<digits>` port is stripped before lookup. IPv6 literal
    /// hosts with brackets are not supported.
    pub fn lookup_host_header(&self, host_header: &str) -> Option<Arc<HostRoute>> {
        let trimmed = host_header.trim();
        let host = match trimmed.rsplit_once(':') {
            Some((host, port))
                if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                host
            }
            _ => trimmed,
        };
        self.lookup(host)
    }

    pub fn is_empty(&self) -> bool {
        self.by_domain.is_empty()
    }

    pub fn len(&self) -> usize {
        self.by_domain.len()
    }

    /// Returns one `Arc<HostRoute>` per unique enabled proxy host.
    pub fn unique_routes(&self) -> Vec<Arc<HostRoute>> {
        let mut seen = HashSet::new();
        let mut unique = Vec::new();
        for route in self.by_domain.values() {
            if seen.insert(route.host_id.as_str()) {
                unique.push(Arc::clone(route));
            }
        }
        unique
    }
}

/// Periodically probes upstream endpoints over TCP for routes with an active
/// health check interval and updates their health state in place.
pub async fn health_check_loop(routes: Arc<ArcSwap<RouteTable>>) {
    let mut last_checked: HashMap<String, Instant> = HashMap::new();
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let now = Instant::now();
        let active_routes = routes.load().unique_routes();
        let active_ids: HashSet<&str> = active_routes
            .iter()
            .map(|route| route.host_id.as_str())
            .collect();
        last_checked.retain(|host_id, _| active_ids.contains(host_id.as_str()));

        for route in active_routes {
            let Some(interval) = route.health_check_interval else {
                continue;
            };
            let due = last_checked
                .get(&route.host_id)
                .is_none_or(|prev| now.duration_since(*prev) >= interval);
            if !due {
                continue;
            }
            last_checked.insert(route.host_id.clone(), now);
            for (index, endpoint) in route.default_pool.upstreams.iter().enumerate() {
                let probe = tokio::time::timeout(
                    HEALTH_CHECK_TIMEOUT,
                    tokio::net::TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
                )
                .await;
                if matches!(probe, Ok(Ok(_))) {
                    route.default_pool.mark_healthy(index);
                } else {
                    route.default_pool.mark_unhealthy(index);
                }
            }
            for pr in &route.path_routes {
                for (index, endpoint) in pr.pool.upstreams.iter().enumerate() {
                    let probe = tokio::time::timeout(
                        HEALTH_CHECK_TIMEOUT,
                        tokio::net::TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
                    )
                    .await;
                    if matches!(probe, Ok(Ok(_))) {
                        pr.pool.mark_healthy(index);
                    } else {
                        pr.pool.mark_unhealthy(index);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{CertSource, CertStatus, CertificateRecord, ProxyHost, UpstreamTarget};

    fn host(
        id: &str,
        domains: &[&str],
        scheme: UpstreamScheme,
        upstream_host: &str,
        upstream_port: u16,
        waf_enabled: bool,
    ) -> ProxyHost {
        ProxyHost {
            id: id.to_string(),
            domains: domains.iter().map(|domain| (*domain).to_string()).collect(),
            scheme,
            upstream_host: upstream_host.to_string(),
            upstream_port,
            extra_upstreams: Vec::new(),
            connect_timeout_ms: None,
            read_timeout_ms: None,
            write_timeout_ms: None,
            health_check_interval_secs: None,
            certificate_id: Some("cert-1".to_string()),
            waf_enabled,
            challenge_enabled: false,
            waf_policy: None,
            enabled: true,
            max_request_body_bytes: None,
            path_routes: Vec::new(),
            upstream_tls: None,
        }
    }

    fn state_with(hosts: Vec<ProxyHost>) -> AppState {
        AppState {
            admin: None,
            hosts,
            certificates: vec![CertificateRecord {
                id: "cert-1".to_string(),
                domains: vec!["example.com".to_string()],
                cert_pem: "cert".to_string(),
                key_pem: "key".to_string(),
                source: CertSource::Custom,
                not_after_unix: None,
                status: CertStatus::Active,
                last_error: None,
            }],
            settings: Default::default(),
            acme_account: None,
            challenge_secret: None,
        }
    }

    #[test]
    fn from_state_maps_normalized_domains_and_preserves_fields() {
        let state = state_with(vec![host(
            "host-1",
            &["Example.COM.", "WWW.example.com"],
            UpstreamScheme::Https,
            "backend.internal",
            8443,
            false,
        )]);
        let table = RouteTable::from_state(&state);
        assert_eq!(table.len(), 2);
        assert!(!table.is_empty());

        let route = table.lookup("example.com").expect("route exists");
        assert_eq!(route.host_id, "host-1");
        assert_eq!(route.domains, vec!["example.com", "www.example.com"]);
        assert_eq!(route.scheme, UpstreamScheme::Https);
        assert_eq!(route.upstream_host, "backend.internal");
        assert_eq!(route.upstream_port, 8443);
        assert_eq!(route.certificate_id.as_deref(), Some("cert-1"));
        assert!(!route.waf_enabled);

        let www = table.lookup("www.example.com").expect("www route exists");
        assert!(Arc::ptr_eq(&route, &www));
    }

    #[test]
    fn lookup_is_case_insensitive_and_accepts_trailing_dot() {
        let state = state_with(vec![host(
            "host-1",
            &["example.com"],
            UpstreamScheme::Http,
            "127.0.0.1",
            8080,
            true,
        )]);
        let table = RouteTable::from_state(&state);
        assert!(table.lookup("EXAMPLE.COM").is_some());
        assert!(table.lookup("example.com.").is_some());
        assert!(table.lookup("  Example.Com. ").is_some());
    }

    #[test]
    fn lookup_host_header_strips_port() {
        let state = state_with(vec![host(
            "host-1",
            &["example.com"],
            UpstreamScheme::Http,
            "127.0.0.1",
            8080,
            true,
        )]);
        let table = RouteTable::from_state(&state);
        assert!(table.lookup_host_header("example.com:8080").is_some());
        assert!(table.lookup_host_header("  Example.COM:443 ").is_some());
        assert!(table.lookup_host_header("example.com").is_some());
        assert!(table.lookup_host_header("example.com:").is_none());
        assert!(table.lookup_host_header("example.com:abc").is_none());
        assert!(table.lookup_host_header("unknown.example:8080").is_none());
    }

    #[test]
    fn unknown_domain_and_empty_table_return_none() {
        let empty = RouteTable::default();
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert!(empty.lookup("example.com").is_none());
        assert!(empty.lookup_host_header("example.com:80").is_none());

        let state = state_with(vec![host(
            "host-1",
            &["example.com"],
            UpstreamScheme::Http,
            "127.0.0.1",
            8080,
            true,
        )]);
        let table = RouteTable::from_state(&state);
        assert!(table.lookup("other.example.com").is_none());
        assert!(table.lookup("").is_none());
    }

    #[test]
    fn disabled_hosts_are_not_routed() {
        let mut disabled = host(
            "host-disabled",
            &["disabled.example.com"],
            UpstreamScheme::Http,
            "127.0.0.1",
            8080,
            true,
        );
        disabled.enabled = false;
        let state = state_with(vec![
            disabled,
            host(
                "host-enabled",
                &["enabled.example.com"],
                UpstreamScheme::Http,
                "127.0.0.1",
                8080,
                true,
            ),
        ]);
        let table = RouteTable::from_state(&state);
        assert!(table.lookup("disabled.example.com").is_none());
        assert!(table.lookup("enabled.example.com").is_some());
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn duplicate_domain_keeps_first_host() {
        let state = state_with(vec![
            host(
                "host-first",
                &["example.com"],
                UpstreamScheme::Http,
                "127.0.0.1",
                8080,
                true,
            ),
            host(
                "host-second",
                &["EXAMPLE.com."],
                UpstreamScheme::Https,
                "127.0.0.1",
                8443,
                false,
            ),
        ]);
        let table = RouteTable::from_state(&state);
        assert_eq!(table.len(), 1);
        let route = table.lookup("example.com").expect("route exists");
        assert_eq!(route.host_id, "host-first");
    }

    #[test]
    fn multi_upstream_round_robin_health_and_timeouts() {
        let mut h = host(
            "host-lb",
            &["lb.example.com", "www.lb.example.com"],
            UpstreamScheme::Http,
            "10.0.0.1",
            8080,
            true,
        );
        h.extra_upstreams = vec![UpstreamTarget {
            host: "10.0.0.2".to_string(),
            port: 8081,
        }];
        h.connect_timeout_ms = Some(1500);
        h.read_timeout_ms = Some(10000);
        h.write_timeout_ms = Some(12000);
        let table = RouteTable::from_state(&state_with(vec![h]));
        assert_eq!(table.unique_routes().len(), 1);
        let route = table.lookup("lb.example.com").expect("route exists");
        assert_eq!(route.default_pool.upstreams.len(), 2);
        assert_eq!(
            route.default_pool.connect_timeout,
            Duration::from_millis(1500)
        );
        assert_eq!(
            route.default_pool.read_timeout,
            Duration::from_millis(10000)
        );
        assert_eq!(
            route.default_pool.write_timeout,
            Duration::from_millis(12000)
        );
        assert_eq!(
            route.health_check_interval,
            Some(Duration::from_secs(DEFAULT_MULTI_UPSTREAM_HC_SECS))
        );

        let (i1, _) = route.select_upstream(&[]);
        let (i2, _) = route.select_upstream(&[]);
        assert_ne!(i1, i2);

        route.mark_unhealthy(0);
        let (picked, ep) = route.select_upstream(&[]);
        assert_eq!(picked, 1);
        assert_eq!(ep.host, "10.0.0.2");

        // Excluding the healthy endpoint falls back to the untried unhealthy one.
        assert!(route.has_untried_upstream(&[1]));
        let (fallback, _) = route.select_upstream(&[1]);
        assert_eq!(fallback, 0);
        assert!(!route.has_untried_upstream(&[0, 1]));

        route.mark_healthy(0);
        assert!(route.default_pool.upstreams[0].is_healthy());
    }

    #[test]
    fn try_from_state_compiles_per_host_waf_engine_and_rejects_bad_regex() {
        let mut custom = host(
            "host-custom",
            &["custom.example.com"],
            UpstreamScheme::Http,
            "127.0.0.1",
            8080,
            true,
        );
        custom.waf_policy = Some(crate::state::HostWafPolicy {
            mode: Some(crate::state::WafMode::Monitor),
            ..Default::default()
        });
        let plain = host(
            "host-plain",
            &["plain.example.com"],
            UpstreamScheme::Http,
            "127.0.0.1",
            8080,
            true,
        );
        let table = RouteTable::try_from_state(&state_with(vec![custom, plain])).unwrap();
        assert!(
            table
                .lookup("custom.example.com")
                .unwrap()
                .waf_engine
                .is_some()
        );
        assert!(
            table
                .lookup("plain.example.com")
                .unwrap()
                .waf_engine
                .is_none()
        );

        let mut bad = host(
            "host-bad",
            &["bad.example.com"],
            UpstreamScheme::Http,
            "127.0.0.1",
            8080,
            true,
        );
        bad.waf_policy = Some(crate::state::HostWafPolicy {
            custom_rules: vec![crate::config::RuleConfig {
                id: "bad-re".to_string(),
                category: "sqli".to_string(),
                kind: crate::config::RuleKind::Regex,
                target: crate::config::RuleTarget::Any,
                pattern: "(".to_string(),
                score: 5,
            }],
            ..Default::default()
        });
        assert!(RouteTable::try_from_state(&state_with(vec![bad])).is_err());
    }

    #[test]
    fn path_routes_match_longest_prefix_on_segment_boundary() {
        let mut h = host(
            "host-path",
            &["app.example.com"],
            UpstreamScheme::Http,
            "127.0.0.1",
            8080,
            true,
        );
        h.path_routes = vec![
            crate::state::PathRoute {
                path_prefix: "/api".to_string(),
                scheme: UpstreamScheme::Http,
                upstream_host: "127.0.0.1".to_string(),
                upstream_port: 9001,
                extra_upstreams: Vec::new(),
                connect_timeout_ms: None,
                read_timeout_ms: None,
                write_timeout_ms: None,
                upstream_tls: None,
            },
            crate::state::PathRoute {
                path_prefix: "/api/v2/".to_string(),
                scheme: UpstreamScheme::Http,
                upstream_host: "127.0.0.1".to_string(),
                upstream_port: 9002,
                extra_upstreams: Vec::new(),
                connect_timeout_ms: None,
                read_timeout_ms: None,
                write_timeout_ms: None,
                upstream_tls: None,
            },
            crate::state::PathRoute {
                path_prefix: "/static".to_string(),
                scheme: UpstreamScheme::Http,
                upstream_host: "127.0.0.1".to_string(),
                upstream_port: 9003,
                extra_upstreams: Vec::new(),
                connect_timeout_ms: None,
                read_timeout_ms: None,
                write_timeout_ms: None,
                upstream_tls: None,
            },
        ];
        let table = RouteTable::try_from_state(&state_with(vec![h])).unwrap();
        let route = table.lookup("app.example.com").unwrap();

        let port_for = |path: &str| {
            let idx = route.match_path_route(path);
            route.pool_for(idx).upstreams[0].port
        };
        assert_eq!(port_for("/api/v2"), 9002);
        assert_eq!(port_for("/api/v2/items"), 9002);
        assert_eq!(port_for("/api"), 9001);
        assert_eq!(port_for("/api/users"), 9001);
        assert_eq!(port_for("/apiv2"), 8080);
        assert_eq!(port_for("/static/app.js"), 9003);
        assert_eq!(port_for("/"), 8080);
    }
}
