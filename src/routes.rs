// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::certs::{
    CertsError, CompiledUpstreamTls, build_health_tls_config, compile_upstream_tls,
};
use crate::state::{
    AppState, CorsConfig, CustomHeadersConfig, DEFAULT_PASSIVE_FAIL_TIMEOUT_SECS, HostType,
    HttpHealthCheckConfig, LoadBalancingAlgorithm, UpstreamScheme, UpstreamTarget,
    UpstreamTlsConfig, normalize_domain, normalize_path_prefix,
};
use crate::waf::{WafEngine, WafError, effective_host_settings};
use arc_swap::ArcSwap;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_READ_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_WRITE_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_MULTI_UPSTREAM_HC_SECS: u64 = 10;
const HEALTH_CHECK_TIMEOUT: Duration = Duration::from_secs(2);

fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn fnv1a_ip(ip: IpAddr) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    let bytes: &[u8] = match &ip {
        IpAddr::V4(v4) => &v4.octets(),
        IpAddr::V6(v6) => &v6.octets(),
    };
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[derive(Debug)]
pub struct UpstreamEndpoint {
    pub host: String,
    pub port: u16,
    pub weight: u32,
    healthy: AtomicBool,
    active_conns: AtomicUsize,
    consecutive_failures: AtomicU32,
    ejected_until_unix: AtomicI64,
}

impl UpstreamEndpoint {
    pub fn new(host: String, port: u16, weight: u32) -> Self {
        Self {
            host,
            port,
            weight: weight.max(1),
            healthy: AtomicBool::new(true),
            active_conns: AtomicUsize::new(0),
            consecutive_failures: AtomicU32::new(0),
            ejected_until_unix: AtomicI64::new(0),
        }
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }

    /// Returns `true` when the endpoint is both active-healthy and not
    /// currently ejected by the passive 5xx circuit breaker.
    pub fn is_available(&self, now_unix: i64) -> bool {
        if !self.is_healthy() {
            return false;
        }
        let ejected_until = self.ejected_until_unix.load(Ordering::Relaxed);
        ejected_until == 0 || now_unix >= ejected_until
    }

    /// Updates endpoint health and returns the previous health state.
    pub fn set_healthy(&self, healthy: bool) -> bool {
        self.healthy.swap(healthy, Ordering::Relaxed)
    }

    pub fn inc_active(&self) {
        self.active_conns.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_active(&self) {
        let _ = self
            .active_conns
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            });
    }

    pub fn active_conns(&self) -> usize {
        self.active_conns.load(Ordering::Relaxed)
    }

    pub fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        self.ejected_until_unix.store(0, Ordering::Relaxed);
    }

    pub fn record_passive_failure(&self, max_fails: u32, fail_timeout_secs: u64, now_unix: i64) {
        let fails = self
            .consecutive_failures
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if fails >= max_fails.max(1) {
            let until = now_unix.saturating_add(i64::try_from(fail_timeout_secs).unwrap_or(30));
            self.ejected_until_unix.store(until, Ordering::Relaxed);
            self.consecutive_failures.store(0, Ordering::Relaxed);
            tracing::warn!(
                upstream = %format!("{}:{}", self.host, self.port),
                fail_timeout_secs,
                "upstream passively ejected by circuit breaker"
            );
        }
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
    weighted_state: std::sync::Mutex<Vec<i64>>,
    rr_cursor: AtomicUsize,
    pub lb_algorithm: LoadBalancingAlgorithm,
    pub upstream_host_header: Option<String>,
    pub passive_max_fails: Option<u32>,
    pub passive_fail_timeout_secs: u64,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub upstream_tls: Option<CompiledUpstreamTls>,
    pub health_tls: Option<Arc<rustls::ClientConfig>>,
    pub upstream_http2: bool,
}

impl UpstreamPool {
    #[allow(clippy::too_many_arguments)]
    fn build(
        scheme: UpstreamScheme,
        primary_host: &str,
        primary_port: u16,
        primary_weight: u32,
        extra_upstreams: &[UpstreamTarget],
        connect_timeout_ms: Option<u64>,
        read_timeout_ms: Option<u64>,
        write_timeout_ms: Option<u64>,
        tls_cfg: Option<&UpstreamTlsConfig>,
        strict: bool,
        upstream_http2: bool,
        lb_algorithm: LoadBalancingAlgorithm,
        upstream_host_header: Option<&str>,
        passive_max_fails: Option<u32>,
        passive_fail_timeout_secs: u64,
    ) -> Result<Self, RouteBuildError> {
        let mut upstreams = Vec::with_capacity(1 + extra_upstreams.len());
        upstreams.push(UpstreamEndpoint::new(
            primary_host.to_owned(),
            primary_port,
            primary_weight,
        ));
        for extra in extra_upstreams {
            upstreams.push(UpstreamEndpoint::new(
                extra.host.clone(),
                extra.port,
                extra.weight,
            ));
        }
        let upstream_tls = match (tls_cfg, strict) {
            (Some(cfg), true) => Some(compile_upstream_tls(cfg)?),
            (Some(cfg), false) => compile_upstream_tls(cfg).ok(),
            (None, _) => None,
        };
        let health_tls = if scheme == UpstreamScheme::Https {
            match (tls_cfg, strict) {
                (_, true) => Some(build_health_tls_config(tls_cfg)?),
                (_, false) => build_health_tls_config(tls_cfg).ok(),
            }
        } else {
            None
        };
        Ok(Self {
            scheme,
            weighted_state: std::sync::Mutex::new(vec![0; upstreams.len()]),
            rr_cursor: AtomicUsize::new(0),
            lb_algorithm,
            upstream_host_header: upstream_host_header
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            passive_max_fails,
            passive_fail_timeout_secs,
            upstreams,
            connect_timeout: Duration::from_millis(
                connect_timeout_ms.unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS),
            ),
            read_timeout: Duration::from_millis(read_timeout_ms.unwrap_or(DEFAULT_READ_TIMEOUT_MS)),
            write_timeout: Duration::from_millis(
                write_timeout_ms.unwrap_or(DEFAULT_WRITE_TIMEOUT_MS),
            ),
            upstream_tls,
            health_tls,
            upstream_http2,
        })
    }

    /// Selects an upstream endpoint using the configured algorithm, preferring
    /// available (active-healthy and not circuit-breaker ejected) endpoints.
    pub fn select_upstream_for_client(
        &self,
        exclude: &[usize],
        client_ip: Option<IpAddr>,
        now_unix: i64,
    ) -> (usize, &UpstreamEndpoint) {
        let len = self.upstreams.len();
        if len == 0 {
            return (0, &self.upstreams[0]);
        }
        let mut candidates: Vec<usize> = (0..len)
            .filter(|idx| !exclude.contains(idx) && self.upstreams[*idx].is_available(now_unix))
            .collect();
        if candidates.is_empty() {
            candidates = (0..len).filter(|idx| !exclude.contains(idx)).collect();
        }
        if candidates.is_empty() {
            return (0, &self.upstreams[0]);
        }
        if candidates.len() == 1 {
            let idx = candidates[0];
            return (idx, &self.upstreams[idx]);
        }
        match self.lb_algorithm {
            LoadBalancingAlgorithm::WeightedRoundRobin => {
                let total: i64 = candidates
                    .iter()
                    .map(|idx| i64::from(self.upstreams[*idx].weight.max(1)))
                    .sum();
                let mut state = self
                    .weighted_state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if state.len() != len {
                    state.resize(len, 0);
                }
                let mut best_idx = candidates[0];
                let mut best_value = i64::MIN;
                for idx in &candidates {
                    let weight = i64::from(self.upstreams[*idx].weight.max(1));
                    state[*idx] = state[*idx].saturating_add(weight);
                    if state[*idx] > best_value {
                        best_value = state[*idx];
                        best_idx = *idx;
                    }
                }
                state[best_idx] = state[best_idx].saturating_sub(total);
                (best_idx, &self.upstreams[best_idx])
            }
            LoadBalancingAlgorithm::LeastConnections => {
                let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % candidates.len();
                let mut best_idx = candidates[start];
                let mut best_conns = self.upstreams[best_idx].active_conns();
                for offset in 1..candidates.len() {
                    let idx = candidates[(start + offset) % candidates.len()];
                    let conns = self.upstreams[idx].active_conns();
                    if conns < best_conns {
                        best_conns = conns;
                        best_idx = idx;
                    }
                }
                (best_idx, &self.upstreams[best_idx])
            }
            LoadBalancingAlgorithm::IpHash => {
                let pick = match client_ip {
                    Some(ip) => (fnv1a_ip(ip) as usize) % candidates.len(),
                    None => self.rr_cursor.fetch_add(1, Ordering::Relaxed) % candidates.len(),
                };
                let idx = candidates[pick];
                (idx, &self.upstreams[idx])
            }
        }
    }

    pub fn select_upstream(&self, exclude: &[usize]) -> (usize, &UpstreamEndpoint) {
        self.select_upstream_for_client(exclude, None, unix_now_secs())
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
    pub strip_prefix: bool,
    pub rewrite_prefix: Option<String>,
    pub access_list_id: Option<String>,
}

impl CompiledPathRoute {
    /// Rewrites the path portion of `path_and_query` when `strip_prefix` or
    /// `rewrite_prefix` is configured, preserving any `?query` suffix.
    pub fn rewrite_uri(&self, path_and_query: &str) -> Option<String> {
        if !self.strip_prefix && self.rewrite_prefix.is_none() {
            return None;
        }
        let (path, query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_and_query, None),
        };
        let remainder = if self.strip_prefix {
            let stripped = if self.path_prefix == "/" {
                path
            } else {
                path.strip_prefix(self.path_prefix.as_str()).unwrap_or(path)
            };
            if stripped.is_empty() { "/" } else { stripped }
        } else {
            path
        };
        let new_path = match &self.rewrite_prefix {
            Some(prefix) => {
                let p = prefix.trim_end_matches('/');
                if remainder == "/" {
                    if p.is_empty() {
                        "/".to_string()
                    } else {
                        p.to_string()
                    }
                } else {
                    format!("{p}{remainder}")
                }
            }
            None => remainder.to_string(),
        };
        Some(match query {
            Some(q) => format!("{new_path}?{q}"),
            None => new_path,
        })
    }
}

/// Compiled per-host HTTP health check probe configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpHealthCheck {
    pub path: String,
    pub expected_status: Option<u16>,
    pub host: Option<String>,
}

impl From<&HttpHealthCheckConfig> for HttpHealthCheck {
    fn from(cfg: &HttpHealthCheckConfig) -> Self {
        Self {
            path: cfg.path.trim().to_string(),
            expected_status: cfg.expected_status,
            host: cfg
                .host
                .as_deref()
                .map(str::trim)
                .filter(|host| !host.is_empty())
                .map(str::to_string),
        }
    }
}

#[derive(Debug)]
pub struct HostRoute {
    pub host_id: String,
    pub domains: Vec<String>,
    pub host_type: HostType,
    pub force_https: bool,
    pub redirect_to: Option<String>,
    pub redirect_status: u16,
    pub redirect_preserve_path: bool,
    pub scheme: UpstreamScheme,
    pub upstream_host: String,
    pub upstream_port: u16,
    pub default_pool: UpstreamPool,
    pub path_routes: Vec<CompiledPathRoute>,
    pub health_check_interval: Option<Duration>,
    pub health_check_http: Option<HttpHealthCheck>,
    pub certificate_id: Option<String>,
    pub waf_enabled: bool,
    pub waf_engine: Option<Arc<WafEngine>>,
    pub challenge_enabled: bool,
    pub max_request_body_bytes: Option<u64>,
    pub custom_headers: CustomHeadersConfig,
    pub cors: CorsConfig,
    pub cache_enabled: Option<bool>,
    pub cache_ttl_secs: Option<u64>,
    pub access_list_id: Option<String>,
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
    by_wildcard: HashMap<String, Arc<HostRoute>>,
}

impl RouteTable {
    /// Builds the lookup table from the persisted hosts. Domains are normalized
    /// (trimmed, lowercased, trailing dots stripped). When the same normalized
    /// domain appears more than once, the first host wins; state validation
    /// normally rejects duplicate domains before this point.
    pub fn from_state(state: &AppState) -> Self {
        Self::build_table(state, false, None).unwrap_or_default()
    }

    /// Builds the route table and compiles per-host WAF engines and upstream
    /// TLS settings, returning an error if compilation fails.
    pub fn try_from_state(state: &AppState) -> Result<Self, RouteBuildError> {
        Self::build_table(state, true, None)
    }

    /// Builds a new route table while preserving endpoint health states from
    /// `previous` for unchanged `(host_id, pool_prefix, host, port)` targets.
    pub fn try_from_state_preserving(
        state: &AppState,
        previous: Option<&RouteTable>,
    ) -> Result<Self, RouteBuildError> {
        Self::build_table(state, true, previous)
    }

    fn build_table(
        state: &AppState,
        strict: bool,
        previous: Option<&RouteTable>,
    ) -> Result<Self, RouteBuildError> {
        let mut by_domain = HashMap::new();
        let mut by_wildcard = HashMap::new();
        let prev_by_id: HashMap<String, Arc<HostRoute>> = previous
            .map(|table| {
                table
                    .unique_routes()
                    .into_iter()
                    .map(|r| (r.host_id.clone(), r))
                    .collect()
            })
            .unwrap_or_default();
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
            let fail_timeout = host
                .passive_fail_timeout_secs
                .unwrap_or(DEFAULT_PASSIVE_FAIL_TIMEOUT_SECS);
            let default_pool = UpstreamPool::build(
                host.scheme,
                &host.upstream_host,
                host.upstream_port,
                host.upstream_weight,
                &host.extra_upstreams,
                host.connect_timeout_ms,
                host.read_timeout_ms,
                host.write_timeout_ms,
                host.upstream_tls.as_ref(),
                strict,
                host.upstream_http2,
                host.lb_algorithm,
                host.upstream_host_header.as_deref(),
                host.passive_max_fails,
                fail_timeout,
            )?;
            let mut path_routes = Vec::with_capacity(host.path_routes.len());
            for pr in &host.path_routes {
                let effective_host_hdr = pr
                    .upstream_host_header
                    .as_deref()
                    .or(host.upstream_host_header.as_deref());
                let pool = UpstreamPool::build(
                    pr.scheme,
                    &pr.upstream_host,
                    pr.upstream_port,
                    pr.upstream_weight,
                    &pr.extra_upstreams,
                    pr.connect_timeout_ms,
                    pr.read_timeout_ms,
                    pr.write_timeout_ms,
                    pr.upstream_tls.as_ref(),
                    strict,
                    pr.upstream_http2,
                    host.lb_algorithm,
                    effective_host_hdr,
                    host.passive_max_fails,
                    fail_timeout,
                )?;
                path_routes.push(CompiledPathRoute {
                    path_prefix: normalize_path_prefix(&pr.path_prefix),
                    pool,
                    strip_prefix: pr.strip_prefix,
                    rewrite_prefix: pr
                        .rewrite_prefix
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                    access_list_id: pr
                        .access_list_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                });
            }
            // Longest prefix first so more specific routes always win.
            path_routes.sort_by_key(|pr| std::cmp::Reverse(pr.path_prefix.len()));
            // Preserve endpoint health across live reloads.
            if let Some(prev_route) = prev_by_id.get(host.id.as_str()) {
                for ep in &default_pool.upstreams {
                    if let Some(old_ep) = prev_route
                        .default_pool
                        .upstreams
                        .iter()
                        .find(|o| o.host == ep.host && o.port == ep.port)
                    {
                        ep.set_healthy(old_ep.is_healthy());
                    }
                }
                for pr in &path_routes {
                    if let Some(old_pr) = prev_route
                        .path_routes
                        .iter()
                        .find(|o| o.path_prefix == pr.path_prefix)
                    {
                        for ep in &pr.pool.upstreams {
                            if let Some(old_ep) = old_pr
                                .pool
                                .upstreams
                                .iter()
                                .find(|o| o.host == ep.host && o.port == ep.port)
                            {
                                ep.set_healthy(old_ep.is_healthy());
                            }
                        }
                    }
                }
            }
            let has_multi_upstream = default_pool.upstreams.len() > 1
                || path_routes.iter().any(|pr| pr.pool.upstreams.len() > 1);
            let needs_default_hc = host.host_type == HostType::Proxy
                && (has_multi_upstream || host.health_check_http.is_some());
            let health_check_interval = (host.host_type == HostType::Proxy)
                .then(|| {
                    host.health_check_interval_secs
                        .or(needs_default_hc.then_some(DEFAULT_MULTI_UPSTREAM_HC_SECS))
                        .map(Duration::from_secs)
                })
                .flatten();
            let route = Arc::new(HostRoute {
                host_id: host.id.clone(),
                domains: host
                    .domains
                    .iter()
                    .map(|domain| normalize_domain(domain))
                    .collect(),
                host_type: host.host_type,
                force_https: host.force_https,
                redirect_to: host.redirect_to.clone(),
                redirect_status: host.redirect_status,
                redirect_preserve_path: host.redirect_preserve_path,
                scheme: host.scheme,
                upstream_host: host.upstream_host.clone(),
                upstream_port: host.upstream_port,
                default_pool,
                path_routes,
                health_check_interval,
                health_check_http: host.health_check_http.as_ref().map(HttpHealthCheck::from),
                certificate_id: host.certificate_id.clone(),
                waf_enabled: host.waf_enabled,
                waf_engine,
                challenge_enabled: host.challenge_enabled,
                max_request_body_bytes: host.max_request_body_bytes,
                custom_headers: host.custom_headers.clone(),
                cors: host.cors.clone(),
                cache_enabled: host.cache_enabled,
                cache_ttl_secs: host.cache_ttl_secs,
                access_list_id: host
                    .access_list_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            });
            for domain in &host.domains {
                let normalized = normalize_domain(domain);
                if normalized.is_empty() {
                    continue;
                }
                if let Some(suffix) = normalized.strip_prefix("*.") {
                    if !suffix.is_empty() && suffix.contains('.') {
                        by_wildcard
                            .entry(suffix.to_string())
                            .or_insert_with(|| Arc::clone(&route));
                    }
                } else {
                    by_domain
                        .entry(normalized)
                        .or_insert_with(|| Arc::clone(&route));
                }
            }
        }
        Ok(Self {
            by_domain,
            by_wildcard,
        })
    }

    /// Exact, case-insensitive lookup with single-label wildcard fallback.
    pub fn lookup(&self, domain: &str) -> Option<Arc<HostRoute>> {
        let normalized = normalize_domain(domain);
        if normalized.is_empty() {
            return None;
        }
        if let Some(route) = self.by_domain.get(&normalized) {
            return Some(Arc::clone(route));
        }
        if let Some((label, parent)) = normalized.split_once('.')
            && !label.is_empty()
            && parent.contains('.')
            && let Some(route) = self.by_wildcard.get(parent)
        {
            return Some(Arc::clone(route));
        }
        None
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
        self.by_domain.is_empty() && self.by_wildcard.is_empty()
    }

    pub fn len(&self) -> usize {
        self.by_domain.len() + self.by_wildcard.len()
    }

    /// Returns one `Arc<HostRoute>` per unique enabled proxy host.
    pub fn unique_routes(&self) -> Vec<Arc<HostRoute>> {
        let mut seen = HashSet::new();
        let mut unique = Vec::new();
        for route in self.by_domain.values().chain(self.by_wildcard.values()) {
            if seen.insert(route.host_id.as_str()) {
                unique.push(Arc::clone(route));
            }
        }
        unique
    }
}

/// Periodically probes upstream endpoints for routes with an active health
/// check interval and updates their health state in place. Routes without an
/// HTTP health check config use a TCP connect probe; routes with one send an
/// HTTP GET probe (plain HTTP or TLS for HTTPS upstreams).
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

        let mut tasks = tokio::task::JoinSet::new();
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
            tasks.spawn(async move {
                let default_host = route.domains.first().map(String::as_str);
                for (index, endpoint) in route.default_pool.upstreams.iter().enumerate() {
                    if probe_upstream(route.as_ref(), &route.default_pool, endpoint, default_host)
                        .await
                    {
                        route.default_pool.mark_healthy(index);
                    } else {
                        route.default_pool.mark_unhealthy(index);
                    }
                }
                for pr in &route.path_routes {
                    for (index, endpoint) in pr.pool.upstreams.iter().enumerate() {
                        if probe_upstream(route.as_ref(), &pr.pool, endpoint, default_host).await {
                            pr.pool.mark_healthy(index);
                        } else {
                            pr.pool.mark_unhealthy(index);
                        }
                    }
                }
            });
        }
        while tasks.join_next().await.is_some() {}
    }
}

async fn probe_upstream(
    route: &HostRoute,
    pool: &UpstreamPool,
    endpoint: &UpstreamEndpoint,
    default_host: Option<&str>,
) -> bool {
    let Some(http_cfg) = route.health_check_http.as_ref() else {
        return probe_tcp(endpoint).await;
    };
    match pool.scheme {
        UpstreamScheme::Http => probe_http(endpoint, http_cfg, default_host).await,
        UpstreamScheme::Https => {
            let Some(tls_config) = pool.health_tls.as_ref() else {
                return probe_tcp(endpoint).await;
            };
            let sni = pool
                .upstream_tls
                .as_ref()
                .and_then(|tls| tls.sni.clone())
                .unwrap_or_else(|| endpoint.host.clone());
            probe_https(endpoint, http_cfg, default_host, tls_config, &sni).await
        }
    }
}

async fn probe_tcp(endpoint: &UpstreamEndpoint) -> bool {
    tokio::time::timeout(
        HEALTH_CHECK_TIMEOUT,
        tokio::net::TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
    )
    .await
    .map(|result| result.is_ok())
    .unwrap_or(false)
}

async fn probe_http(
    endpoint: &UpstreamEndpoint,
    cfg: &HttpHealthCheck,
    default_host: Option<&str>,
) -> bool {
    let host_header = cfg.host.as_deref().or(default_host).unwrap_or("localhost");
    let fut = async {
        let Ok(stream) =
            tokio::net::TcpStream::connect((endpoint.host.as_str(), endpoint.port)).await
        else {
            return false;
        };
        send_http_probe(stream, cfg, host_header).await
    };
    tokio::time::timeout(HEALTH_CHECK_TIMEOUT, fut)
        .await
        .unwrap_or(false)
}

async fn probe_https(
    endpoint: &UpstreamEndpoint,
    cfg: &HttpHealthCheck,
    default_host: Option<&str>,
    tls_config: &Arc<rustls::ClientConfig>,
    sni: &str,
) -> bool {
    let host_header = cfg.host.as_deref().or(default_host).unwrap_or("localhost");
    let sni_owned = sni.to_string();
    let tls_config = Arc::clone(tls_config);
    let fut = async {
        let Some(server_name) = server_name_for(&sni_owned) else {
            return false;
        };
        let Ok(stream) =
            tokio::net::TcpStream::connect((endpoint.host.as_str(), endpoint.port)).await
        else {
            return false;
        };
        let connector = tokio_rustls::TlsConnector::from(tls_config);
        let Ok(tls_stream) = connector.connect(server_name, stream).await else {
            return false;
        };
        send_http_probe(tls_stream, cfg, host_header).await
    };
    tokio::time::timeout(HEALTH_CHECK_TIMEOUT, fut)
        .await
        .unwrap_or(false)
}

fn server_name_for(host: &str) -> Option<rustls::pki_types::ServerName<'static>> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        Some(rustls::pki_types::ServerName::IpAddress(ip.into()))
    } else {
        rustls::pki_types::ServerName::try_from(host.to_string()).ok()
    }
}

async fn send_http_probe<S>(mut stream: S, cfg: &HttpHealthCheck, host_header: &str) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: rwaf-health-check\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        cfg.path, host_header
    );
    if stream.write_all(request.as_bytes()).await.is_err() {
        return false;
    }
    let _ = stream.flush().await;
    let mut received = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                received.extend_from_slice(&buf[..n]);
                if received.windows(2).any(|window| window == b"\r\n") || received.len() >= 4096 {
                    break;
                }
            }
            Err(_) => return false,
        }
    }
    let Some(status) = parse_http_status_line(&received) else {
        return false;
    };
    health_status_ok(status, cfg.expected_status)
}

/// Extracts the numeric HTTP status code from the first response line.
pub fn parse_http_status_line(response: &[u8]) -> Option<u16> {
    let line_end = response
        .windows(2)
        .position(|window| window == b"\r\n")
        .unwrap_or(response.len());
    let line = std::str::from_utf8(response.get(..line_end)?).ok()?;
    let mut parts = line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

/// Returns whether the health probe status code is acceptable. Without an
/// explicit expected status, any 2xx/3xx response is considered healthy.
pub fn health_status_ok(status: u16, expected_status: Option<u16>) -> bool {
    match expected_status {
        Some(expected) => status == expected,
        None => (200..=399).contains(&status),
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
            upstream_weight: 1,
            upstream_http2: false,
            extra_upstreams: Vec::new(),
            connect_timeout_ms: None,
            read_timeout_ms: None,
            write_timeout_ms: None,
            health_check_interval_secs: None,
            health_check_http: None,
            certificate_id: Some("cert-1".to_string()),
            waf_enabled,
            challenge_enabled: false,
            waf_policy: None,
            enabled: true,
            max_request_body_bytes: None,
            path_routes: Vec::new(),
            upstream_tls: None,
            host_type: HostType::Proxy,
            force_https: false,
            redirect_to: None,
            redirect_status: crate::state::DEFAULT_REDIRECT_STATUS,
            redirect_preserve_path: true,
            upstream_host_header: None,
            lb_algorithm: LoadBalancingAlgorithm::WeightedRoundRobin,
            passive_max_fails: None,
            passive_fail_timeout_secs: None,
            custom_headers: CustomHeadersConfig::default(),
            cors: CorsConfig::default(),
            cache_enabled: None,
            cache_ttl_secs: None,
            access_list_id: None,
        }
    }

    fn state_with(hosts: Vec<ProxyHost>) -> AppState {
        AppState {
            admin: None,
            admin_users: Vec::new(),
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
                acme_challenge: None,
            }],
            settings: Default::default(),
            acme_account: None,
            acme: None,
            challenge_secret: None,
            ip_feed_cache: Vec::new(),
            access_lists: Vec::new(),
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
    fn parses_http_health_status_lines_and_acceptance() {
        assert_eq!(
            parse_http_status_line(b"HTTP/1.1 204 No Content\r\n"),
            Some(204)
        );
        assert_eq!(parse_http_status_line(b"HTTP/2 503\r\n"), Some(503));
        assert_eq!(parse_http_status_line(b"garbage\r\n"), None);
        assert_eq!(parse_http_status_line(b"HTTP/1.1 abc\r\n"), None);
        assert!(health_status_ok(200, None));
        assert!(health_status_ok(302, None));
        assert!(!health_status_ok(404, None));
        assert!(!health_status_ok(503, None));
        assert!(health_status_ok(204, Some(204)));
        assert!(health_status_ok(200, Some(200)));
        assert!(!health_status_ok(200, Some(204)));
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
            weight: 1,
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
    fn weighted_upstream_selection_respects_weights_and_health() {
        let mut h = host(
            "host-weighted",
            &["weighted.example.com"],
            UpstreamScheme::Http,
            "10.0.0.1",
            8080,
            true,
        );
        h.upstream_weight = 3;
        h.extra_upstreams = vec![UpstreamTarget {
            host: "10.0.0.2".to_string(),
            port: 8081,
            weight: 1,
        }];
        let table = RouteTable::from_state(&state_with(vec![h]));
        let route = table.lookup("weighted.example.com").expect("route exists");
        let mut counts = [0usize; 2];
        for _ in 0..40 {
            let (idx, _) = route.select_upstream(&[]);
            counts[idx] += 1;
        }
        assert_eq!(counts, [30, 10]);

        route.mark_unhealthy(0);
        let mut extra_only = [0usize; 2];
        for _ in 0..5 {
            let (idx, _) = route.select_upstream(&[]);
            extra_only[idx] += 1;
        }
        assert_eq!(extra_only, [0, 5]);
        route.mark_healthy(0);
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
                ..Default::default()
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
                upstream_weight: 1,
                upstream_http2: false,
                extra_upstreams: Vec::new(),
                connect_timeout_ms: None,
                read_timeout_ms: None,
                write_timeout_ms: None,
                upstream_tls: None,
                strip_prefix: false,
                rewrite_prefix: None,
                upstream_host_header: None,
                access_list_id: None,
            },
            crate::state::PathRoute {
                path_prefix: "/api/v2/".to_string(),
                scheme: UpstreamScheme::Http,
                upstream_host: "127.0.0.1".to_string(),
                upstream_port: 9002,
                upstream_weight: 1,
                upstream_http2: false,
                extra_upstreams: Vec::new(),
                connect_timeout_ms: None,
                read_timeout_ms: None,
                write_timeout_ms: None,
                upstream_tls: None,
                strip_prefix: false,
                rewrite_prefix: None,
                upstream_host_header: None,
                access_list_id: None,
            },
            crate::state::PathRoute {
                path_prefix: "/static".to_string(),
                scheme: UpstreamScheme::Http,
                upstream_host: "127.0.0.1".to_string(),
                upstream_port: 9003,
                upstream_weight: 1,
                upstream_http2: false,
                extra_upstreams: Vec::new(),
                connect_timeout_ms: None,
                read_timeout_ms: None,
                write_timeout_ms: None,
                upstream_tls: None,
                strip_prefix: false,
                rewrite_prefix: None,
                upstream_host_header: None,
                access_list_id: None,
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

    #[test]
    fn wildcard_lookup_exact_precedence_and_multi_label_rejection() {
        let wild = host(
            "wild",
            &["*.example.com"],
            UpstreamScheme::Http,
            "127.0.0.1",
            8001,
            true,
        );
        let exact = host(
            "exact",
            &["api.example.com"],
            UpstreamScheme::Http,
            "127.0.0.1",
            8002,
            true,
        );
        let table = RouteTable::try_from_state(&state_with(vec![wild, exact])).unwrap();
        assert_eq!(table.lookup("app.example.com").unwrap().host_id, "wild");
        assert_eq!(table.lookup("api.example.com").unwrap().host_id, "exact");
        assert!(table.lookup("a.b.example.com").is_none());
        assert!(table.lookup("example.com").is_none());
    }

    #[test]
    fn least_connections_and_ip_hash_select_expected_endpoints() {
        let mut lc = host(
            "lc",
            &["lc.example.com"],
            UpstreamScheme::Http,
            "127.0.0.1",
            8081,
            true,
        );
        lc.lb_algorithm = LoadBalancingAlgorithm::LeastConnections;
        lc.extra_upstreams = vec![crate::state::UpstreamTarget {
            host: "127.0.0.1".to_string(),
            port: 8082,
            weight: 1,
        }];
        let table = RouteTable::try_from_state(&state_with(vec![lc])).unwrap();
        let pool = &table.lookup("lc.example.com").unwrap().default_pool;
        pool.upstreams[0].inc_active();
        pool.upstreams[0].inc_active();
        let (_, picked) = pool.select_upstream_for_client(&[], None, 100);
        assert_eq!(picked.port, 8082);
        pool.upstreams[0].dec_active();
        pool.upstreams[0].dec_active();

        let mut ih = host(
            "ih",
            &["ih.example.com"],
            UpstreamScheme::Http,
            "127.0.0.1",
            8081,
            true,
        );
        ih.lb_algorithm = LoadBalancingAlgorithm::IpHash;
        ih.extra_upstreams = vec![crate::state::UpstreamTarget {
            host: "127.0.0.1".to_string(),
            port: 8082,
            weight: 1,
        }];
        let ih_table = RouteTable::try_from_state(&state_with(vec![ih])).unwrap();
        let ih_pool = &ih_table.lookup("ih.example.com").unwrap().default_pool;
        let ip: std::net::IpAddr = "198.51.100.10".parse().unwrap();
        let first = ih_pool
            .select_upstream_for_client(&[], Some(ip), 100)
            .1
            .port;
        for _ in 0..5 {
            assert_eq!(
                ih_pool
                    .select_upstream_for_client(&[], Some(ip), 100)
                    .1
                    .port,
                first
            );
        }
    }

    #[test]
    fn passive_circuit_breaker_and_reload_health_preservation() {
        let mut h = host(
            "cb",
            &["cb.example.com"],
            UpstreamScheme::Http,
            "127.0.0.1",
            8081,
            true,
        );
        h.extra_upstreams = vec![crate::state::UpstreamTarget {
            host: "127.0.0.1".to_string(),
            port: 8082,
            weight: 1,
        }];
        let state = state_with(vec![h]);
        let table = RouteTable::try_from_state(&state).unwrap();
        let ep = &table
            .lookup("cb.example.com")
            .unwrap()
            .default_pool
            .upstreams[0];
        assert!(ep.is_available(1000));
        ep.record_passive_failure(2, 30, 1000);
        assert!(ep.is_available(1000));
        ep.record_passive_failure(2, 30, 1001);
        assert!(!ep.is_available(1010));
        assert!(ep.is_available(1031));
        ep.record_success();
        assert!(ep.is_available(1002));

        ep.set_healthy(false);
        let reloaded = RouteTable::try_from_state_preserving(&state, Some(&table)).unwrap();
        assert!(
            !reloaded
                .lookup("cb.example.com")
                .unwrap()
                .default_pool
                .upstreams[0]
                .is_healthy()
        );
    }

    #[test]
    fn compiled_path_route_rewrite_uri_preserves_query() {
        let mut h = host(
            "rw",
            &["rw.example.com"],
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
                upstream_weight: 1,
                upstream_http2: false,
                extra_upstreams: Vec::new(),
                connect_timeout_ms: None,
                read_timeout_ms: None,
                write_timeout_ms: None,
                upstream_tls: None,
                strip_prefix: true,
                rewrite_prefix: None,
                upstream_host_header: None,
                access_list_id: None,
            },
            crate::state::PathRoute {
                path_prefix: "/old".to_string(),
                scheme: UpstreamScheme::Http,
                upstream_host: "127.0.0.1".to_string(),
                upstream_port: 9002,
                upstream_weight: 1,
                upstream_http2: false,
                extra_upstreams: Vec::new(),
                connect_timeout_ms: None,
                read_timeout_ms: None,
                write_timeout_ms: None,
                upstream_tls: None,
                strip_prefix: true,
                rewrite_prefix: Some("/v2".to_string()),
                upstream_host_header: None,
                access_list_id: None,
            },
            crate::state::PathRoute {
                path_prefix: "/legacy".to_string(),
                scheme: UpstreamScheme::Http,
                upstream_host: "127.0.0.1".to_string(),
                upstream_port: 9003,
                upstream_weight: 1,
                upstream_http2: false,
                extra_upstreams: Vec::new(),
                connect_timeout_ms: None,
                read_timeout_ms: None,
                write_timeout_ms: None,
                upstream_tls: None,
                strip_prefix: false,
                rewrite_prefix: Some("/v1".to_string()),
                upstream_host_header: None,
                access_list_id: None,
            },
        ];
        let table = RouteTable::try_from_state(&state_with(vec![h])).unwrap();
        let route = table.lookup("rw.example.com").unwrap();
        let by_prefix = |p: &str| {
            route
                .path_routes
                .iter()
                .find(|r| r.path_prefix == p)
                .unwrap()
        };
        assert_eq!(
            by_prefix("/api").rewrite_uri("/api/users?a=1"),
            Some("/users?a=1".to_string())
        );
        assert_eq!(
            by_prefix("/api").rewrite_uri("/api?a=1"),
            Some("/?a=1".to_string())
        );
        assert_eq!(
            by_prefix("/old").rewrite_uri("/old/items?b=2"),
            Some("/v2/items?b=2".to_string())
        );
        assert_eq!(
            by_prefix("/legacy").rewrite_uri("/legacy/items?c=3"),
            Some("/v1/legacy/items?c=3".to_string())
        );
    }
}
