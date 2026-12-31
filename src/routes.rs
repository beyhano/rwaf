// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::certs::{
    CertsError, CompiledUpstreamTls, build_health_tls_config, compile_upstream_tls,
};
use crate::state::{
    AppState, HttpHealthCheckConfig, UpstreamScheme, UpstreamTarget, UpstreamTlsConfig,
    normalize_domain, normalize_path_prefix,
};
use crate::waf::{WafEngine, WafError, effective_host_settings};
use arc_swap::ArcSwap;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_READ_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_WRITE_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_MULTI_UPSTREAM_HC_SECS: u64 = 10;
const HEALTH_CHECK_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub struct UpstreamEndpoint {
    pub host: String,
    pub port: u16,
    pub weight: u32,
    healthy: AtomicBool,
}

impl UpstreamEndpoint {
    pub fn new(host: String, port: u16, weight: u32) -> Self {
        Self {
            host,
            port,
            weight: weight.max(1),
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
    weighted_state: std::sync::Mutex<Vec<i64>>,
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

    /// Selects an upstream endpoint using smooth weighted round-robin,
    /// preferring healthy endpoints that have not already been tried for this
    /// request. Equal weights behave as plain round-robin.
    pub fn select_upstream(&self, exclude: &[usize]) -> (usize, &UpstreamEndpoint) {
        let len = self.upstreams.len();
        if len == 0 {
            // Defensive: pools are always built with at least the primary target.
            return (0, &self.upstreams[0]);
        }
        let mut candidates: Vec<usize> = (0..len)
            .filter(|idx| !exclude.contains(idx) && self.upstreams[*idx].is_healthy())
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
                host.upstream_weight,
                &host.extra_upstreams,
                host.connect_timeout_ms,
                host.read_timeout_ms,
                host.write_timeout_ms,
                host.upstream_tls.as_ref(),
                strict,
                host.upstream_http2,
            )?;
            let mut path_routes = Vec::with_capacity(host.path_routes.len());
            for pr in &host.path_routes {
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
                health_check_http: host.health_check_http.as_ref().map(HttpHealthCheck::from),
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
            let default_host = route.domains.first().map(String::as_str);
            for (index, endpoint) in route.default_pool.upstreams.iter().enumerate() {
                if probe_upstream(route.as_ref(), &route.default_pool, endpoint, default_host).await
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
        }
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
            acme: None,
            challenge_secret: None,
            ip_feed_cache: Vec::new(),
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
