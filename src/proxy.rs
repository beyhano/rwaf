use crate::challenges::AcmeChallenges;
use crate::ratelimit::{DynamicGuard, TrafficVerdict};
use crate::routes::{HostRoute, RouteTable};
use crate::state::UpstreamScheme;
use crate::waf::{MatchedRule, WafEngine};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::proxy::{ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;
use pingora::{Error, Result};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const ACME_CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficDecision {
    Allow,
    Blacklist,
    RateLimit,
}

pub fn pre_waf_decision(guard: &DynamicGuard, client_ip: Option<IpAddr>) -> TrafficDecision {
    let Some(ip) = client_ip else {
        return TrafficDecision::Allow;
    };
    match guard.check(ip) {
        TrafficVerdict::Allow => TrafficDecision::Allow,
        TrafficVerdict::Blacklisted => TrafficDecision::Blacklist,
        TrafficVerdict::RateLimited => TrafficDecision::RateLimit,
    }
}

/// Extracts the HTTP-01 token from an ACME challenge path. Returns `None`
/// unless the path has the challenge prefix and the remainder is a single,
/// non-empty path segment.
fn acme_token_from_path(path: &str) -> Option<&str> {
    let token = path.strip_prefix(ACME_CHALLENGE_PREFIX)?;
    if token.is_empty() || token.contains('/') {
        return None;
    }
    Some(token)
}

pub struct RequestCtx {
    pub request_id: u64,
    pub client_ip: Option<IpAddr>,
    pub risk_score: u32,
    pub matched_rules: Vec<MatchedRule>,
    pub blocked: bool,
    pub host_route: Option<Arc<HostRoute>>,
}

pub struct RwafProxy {
    engine: Arc<WafEngine>,
    guard: Arc<DynamicGuard>,
    routes: Arc<ArcSwap<RouteTable>>,
    challenges: Arc<AcmeChallenges>,
    web_upstream: SocketAddr,
    next_request_id: AtomicU64,
}

impl RwafProxy {
    pub fn new(
        engine: Arc<WafEngine>,
        guard: Arc<DynamicGuard>,
        routes: Arc<ArcSwap<RouteTable>>,
        challenges: Arc<AcmeChallenges>,
        web_upstream: SocketAddr,
    ) -> Self {
        Self {
            engine,
            guard,
            routes,
            challenges,
            web_upstream,
            next_request_id: AtomicU64::new(1),
        }
    }
}

/// Returns the request host from the `Host` header, falling back to the URI
/// authority. HTTP/2 clients send `:authority` without a `Host` header, which
/// Pingora exposes as the request URI authority.
fn request_host(req: &RequestHeader) -> Option<&str> {
    if let Some(host) = req
        .headers
        .get("host")
        .and_then(|value| value.to_str().ok())
    {
        return Some(host);
    }
    req.uri.host()
}

fn client_ip_text(client_ip: Option<IpAddr>) -> String {
    client_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn rule_ids_text(matched: &[MatchedRule]) -> String {
    matched
        .iter()
        .map(|rule| rule.id.as_ref())
        .collect::<Vec<_>>()
        .join(",")
}

fn log_blocked(
    request_id: u64,
    client_ip: Option<IpAddr>,
    reason: &'static str,
    risk_score: u32,
    matched: &[MatchedRule],
) {
    let ip = client_ip_text(client_ip);
    let rules = rule_ids_text(matched);
    tracing::warn!(
        request_id,
        client_ip = %ip,
        reason,
        risk_score,
        matched_rules = %rules,
        "request blocked"
    );
}

async fn write_short_circuit(session: &mut Session, status: u16, request_id: u64) -> Result<()> {
    let mut header = ResponseHeader::build(status, None)?;
    header.insert_header("X-Request-Id", request_id.to_string())?;
    header.insert_header("Content-Length", "0")?;
    if status == 429 {
        header.insert_header("Retry-After", "1")?;
    }
    session.set_keepalive(None);
    session.write_response_header(Box::new(header), true).await
}

async fn write_acme_challenge(
    session: &mut Session,
    request_id: u64,
    key_authorization: &str,
) -> Result<()> {
    let body = Bytes::from(key_authorization.to_owned());
    let mut header = ResponseHeader::build(200, None)?;
    header.insert_header("X-Request-Id", request_id.to_string())?;
    header.insert_header("Content-Type", "text/plain; charset=utf-8")?;
    header.insert_header("Content-Length", body.len().to_string())?;
    session.set_keepalive(None);
    session
        .write_response_header(Box::new(header), false)
        .await?;
    session.write_response_body(Some(body), true).await
}

#[async_trait]
impl ProxyHttp for RwafProxy {
    type CTX = RequestCtx;

    fn new_ctx(&self) -> Self::CTX {
        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        RequestCtx {
            request_id,
            client_ip: None,
            risk_score: 0,
            matched_rules: Vec::new(),
            blocked: false,
            host_route: None,
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool>
    where
        Self::CTX: Send + Sync,
    {
        let req_path = session.req_header().uri.path().to_owned();
        if req_path.starts_with(ACME_CHALLENGE_PREFIX) {
            let key_authorization =
                acme_token_from_path(&req_path).and_then(|token| self.challenges.get(token));
            match key_authorization {
                Some(key_authorization) => {
                    write_acme_challenge(session, ctx.request_id, &key_authorization).await?;
                }
                None => {
                    write_short_circuit(session, 404, ctx.request_id).await?;
                }
            }
            return Ok(true);
        }

        let client_ip = session
            .client_addr()
            .and_then(|addr| addr.as_inet())
            .map(|addr| addr.ip());
        ctx.client_ip = client_ip;

        match pre_waf_decision(&self.guard, client_ip) {
            TrafficDecision::Blacklist => {
                log_blocked(ctx.request_id, client_ip, "blacklist", 0, &[]);
                ctx.blocked = true;
                write_short_circuit(session, 403, ctx.request_id).await?;
                return Ok(true);
            }
            TrafficDecision::RateLimit => {
                log_blocked(ctx.request_id, client_ip, "rate_limit", 0, &[]);
                ctx.blocked = true;
                write_short_circuit(session, 429, ctx.request_id).await?;
                return Ok(true);
            }
            TrafficDecision::Allow => {}
        }

        let host_route = request_host(session.req_header())
            .and_then(|host| self.routes.load().lookup_host_header(host));
        ctx.host_route = host_route;

        let waf_enabled = ctx
            .host_route
            .as_ref()
            .map(|route| route.waf_enabled)
            .unwrap_or(true);
        if waf_enabled {
            let verdict = self.engine.inspect(session.req_header());
            ctx.risk_score = verdict.score;
            ctx.matched_rules = verdict.matched;
            if verdict.blocked {
                log_blocked(
                    ctx.request_id,
                    client_ip,
                    "waf",
                    verdict.score,
                    &ctx.matched_rules,
                );
                ctx.blocked = true;
                write_short_circuit(session, 403, ctx.request_id).await?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        if let Some(route) = &ctx.host_route {
            let tls = route.scheme == UpstreamScheme::Https;
            let sni = if tls {
                route.upstream_host.clone()
            } else {
                String::new()
            };
            let peer = HttpPeer::new(
                (route.upstream_host.as_str(), route.upstream_port),
                tls,
                sni,
            );
            return Ok(Box::new(peer));
        }
        let peer = HttpPeer::new(self.web_upstream, false, String::new());
        Ok(Box::new(peer))
    }

    async fn upstream_request_filter(
        &self,
        _session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        upstream_request.insert_header("X-Request-Id", ctx.request_id.to_string())?;
        Ok(())
    }

    async fn logging(&self, session: &mut Session, error: Option<&Error>, ctx: &mut Self::CTX)
    where
        Self::CTX: Send + Sync,
    {
        if ctx.blocked {
            return;
        }
        let ip = client_ip_text(ctx.client_ip);
        let status = session
            .response_written()
            .map(|header| header.status.as_u16())
            .unwrap_or(0);
        tracing::info!(
            request_id = ctx.request_id,
            client_ip = %ip,
            risk_score = ctx.risk_score,
            status,
            upstream_error = error.is_some(),
            "request completed"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ratelimit::TrafficGuard;
    use pingora::proxy::ProxyHttp;
    use std::collections::HashSet;

    fn test_proxy() -> RwafProxy {
        let waf = Arc::new(WafEngine::builtin(5).unwrap());
        let guard = Arc::new(DynamicGuard::new(
            TrafficGuard::new(HashSet::new(), 100, 200).unwrap(),
        ));
        let routes = Arc::new(ArcSwap::from_pointee(RouteTable::default()));
        let challenges = Arc::new(AcmeChallenges::new());
        RwafProxy::new(
            waf,
            guard,
            routes,
            challenges,
            "127.0.0.1:9001".parse().unwrap(),
        )
    }

    #[test]
    fn missing_client_ip_allows_pre_waf_checks() {
        let guard = DynamicGuard::new(TrafficGuard::new(HashSet::new(), 1, 1).unwrap());
        assert_eq!(pre_waf_decision(&guard, None), TrafficDecision::Allow);
    }

    #[test]
    fn blacklisted_ip_gets_blacklist_decision() {
        let mut blacklist = HashSet::new();
        blacklist.insert("10.0.0.9".parse().unwrap());
        let guard = DynamicGuard::new(TrafficGuard::new(blacklist, 100, 100).unwrap());
        assert_eq!(
            pre_waf_decision(&guard, Some("10.0.0.9".parse().unwrap())),
            TrafficDecision::Blacklist
        );
    }

    #[test]
    fn exceeded_quota_gets_rate_limit_decision() {
        let guard = DynamicGuard::new(TrafficGuard::new(HashSet::new(), 1, 1).unwrap());
        let client = "10.0.0.1".parse().unwrap();
        assert_eq!(
            pre_waf_decision(&guard, Some(client)),
            TrafficDecision::Allow
        );
        assert_eq!(
            pre_waf_decision(&guard, Some(client)),
            TrafficDecision::RateLimit
        );
    }

    #[test]
    fn request_ids_increment_per_request() {
        let proxy = test_proxy();
        let first = <RwafProxy as ProxyHttp>::new_ctx(&proxy);
        let second = <RwafProxy as ProxyHttp>::new_ctx(&proxy);
        assert_eq!(first.request_id + 1, second.request_id);
        assert!(!first.blocked);
        assert!(first.host_route.is_none());
    }

    #[test]
    fn request_host_prefers_host_header() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.set_uri("https://uri.example:18443/".parse().unwrap());
        req.insert_header("Host", "header.example:18082").unwrap();
        assert_eq!(request_host(&req), Some("header.example:18082"));
    }

    #[test]
    fn request_host_falls_back_to_uri_authority_for_h2() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.set_uri("https://example.test:18443/".parse().unwrap());
        assert_eq!(request_host(&req), Some("example.test"));
    }

    #[test]
    fn request_host_is_none_without_host_or_authority() {
        let req = RequestHeader::build("GET", b"/", None).unwrap();
        assert_eq!(request_host(&req), None);
    }

    #[test]
    fn acme_token_from_path_parses_single_segment() {
        assert_eq!(
            acme_token_from_path("/.well-known/acme-challenge/abc"),
            Some("abc")
        );
        assert_eq!(acme_token_from_path("/foo"), None);
        assert_eq!(acme_token_from_path("/.well-known/acme-challenge/"), None);
        assert_eq!(
            acme_token_from_path("/.well-known/acme-challenge/a/b"),
            None
        );
        assert_eq!(acme_token_from_path("/.well-known/other/abc"), None);
    }
}
