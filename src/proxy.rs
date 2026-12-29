use crate::config::Config;
use crate::ratelimit::{TrafficGuard, TrafficVerdict};
use crate::waf::{MatchedRule, WafEngine};
use async_trait::async_trait;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::proxy::{ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;
use pingora::{Error, Result};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficDecision {
    Allow,
    Blacklist,
    RateLimit,
}

pub fn pre_waf_decision(guard: &TrafficGuard, client_ip: Option<IpAddr>) -> TrafficDecision {
    let Some(ip) = client_ip else {
        return TrafficDecision::Allow;
    };
    match guard.check(ip) {
        TrafficVerdict::Allow => TrafficDecision::Allow,
        TrafficVerdict::Blacklisted => TrafficDecision::Blacklist,
        TrafficVerdict::RateLimited => TrafficDecision::RateLimit,
    }
}

pub struct RequestCtx {
    pub request_id: u64,
    pub client_ip: Option<IpAddr>,
    pub risk_score: u32,
    pub matched_rules: Vec<MatchedRule>,
    pub blocked: bool,
}

struct UpstreamTarget {
    address: SocketAddr,
    tls: bool,
    sni: String,
}

pub struct RwafProxy {
    engine: Arc<WafEngine>,
    guard: Arc<TrafficGuard>,
    upstream: UpstreamTarget,
    next_request_id: AtomicU64,
}

impl RwafProxy {
    pub fn new(config: &Config, engine: Arc<WafEngine>, guard: Arc<TrafficGuard>) -> Self {
        Self {
            engine,
            guard,
            upstream: UpstreamTarget {
                address: config.upstream.address,
                tls: config.upstream.tls,
                sni: config.upstream.sni.clone(),
            },
            next_request_id: AtomicU64::new(1),
        }
    }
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
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool>
    where
        Self::CTX: Send + Sync,
    {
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
        Ok(false)
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let peer = HttpPeer::new(
            self.upstream.address,
            self.upstream.tls,
            self.upstream.sni.clone(),
        );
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
    use crate::config::{Config, RateLimitConfig, UpstreamConfig};
    use pingora::proxy::ProxyHttp;
    use std::collections::HashSet;

    fn test_config() -> Config {
        Config {
            listen: "127.0.0.1:8080".parse().unwrap(),
            upstream: UpstreamConfig {
                address: "127.0.0.1:9000".parse().unwrap(),
                tls: false,
                sni: String::new(),
            },
            rate_limit: RateLimitConfig {
                requests_per_second: 100,
                burst_size: Some(200),
            },
            tls: None,
            blacklist_ips: Vec::new(),
            threshold: 5,
            rules: Vec::new(),
        }
    }

    fn test_proxy() -> RwafProxy {
        let config = test_config();
        let waf = std::sync::Arc::new(WafEngine::builtin(config.threshold).unwrap());
        let guard = std::sync::Arc::new(TrafficGuard::new(HashSet::new(), 100, 200).unwrap());
        RwafProxy::new(&config, waf, guard)
    }

    #[test]
    fn missing_client_ip_allows_pre_waf_checks() {
        let guard = TrafficGuard::new(HashSet::new(), 1, 1).unwrap();
        assert_eq!(pre_waf_decision(&guard, None), TrafficDecision::Allow);
    }

    #[test]
    fn blacklisted_ip_gets_blacklist_decision() {
        let mut blacklist = HashSet::new();
        blacklist.insert("10.0.0.9".parse().unwrap());
        let guard = TrafficGuard::new(blacklist, 100, 100).unwrap();
        assert_eq!(
            pre_waf_decision(&guard, Some("10.0.0.9".parse().unwrap())),
            TrafficDecision::Blacklist
        );
    }

    #[test]
    fn exceeded_quota_gets_rate_limit_decision() {
        let guard = TrafficGuard::new(HashSet::new(), 1, 1).unwrap();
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
    }
}
