// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::access_list::{AccessDecision, AccessListTable};
use crate::alerts::AlertManager;
use crate::bots::BotEngine;
use crate::cache::{CacheCheck, CachedResponse, ResponseCache};
use crate::challenges::AcmeChallenges;
use crate::fingerprint::{FingerprintAction, compute_ja4h, compute_tls_profile};
use crate::geoip::{DynamicGeoIp, GeoIpAction};
use crate::icap::{IcapMethod, IcapOutcome, IcapService};
use crate::js_challenge::{
    CHALLENGE_VERIFY_PATH, JsChallengeEngine, MAX_CHALLENGE_SUBMIT_BYTES, parse_submission_body,
    render_challenge_html_for_settings, sanitize_redirect, verify_captcha_siteverify,
};
use crate::logs::{LogAction, LogEntry, LogStore};
use crate::ratelimit::{DynamicGuard, TrafficVerdict};
use crate::response::{
    ResponseBodyDecoder, ResponseBodyEncoder, ResponseEncoding, apply_cors_headers,
    apply_custom_request_headers, apply_custom_response_headers, apply_security_headers,
    build_block_response, build_upstream_error_response, decode_compressed_body,
    inspect_response_body_leaks_with_rules, is_compressible_content_type, match_cors_origin,
    negotiate_compression, negotiate_format, parse_response_encoding,
    sanitize_upstream_request_headers,
};
use crate::routes::{HostRoute, RouteTable};
use crate::state::{
    ChallengeProvider, ChallengeSettings, ConnectionPoolSettings, HoneypotSettings, HostType,
    RateLimitAction, ResponseInspectMode, UpstreamScheme,
};
use crate::syslog::SyslogSink;
use crate::waf::{MatchedRule, WafEngine};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::proxy::{FailToProxy, ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;
use pingora::{Error, ErrorSource, ErrorType, Result};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const ACME_CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";
const PINGORA_RETRY_BUFFER_LIMIT: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficDecision {
    Allow,
    Allowlist,
    Blacklist,
    IpFeedBlocked,
    HoneypotBan,
    RateLimit,
    UriRateLimit,
}

pub fn pre_waf_decision(guard: &DynamicGuard, client_ip: Option<IpAddr>) -> TrafficDecision {
    let Some(ip) = client_ip else {
        return TrafficDecision::Allow;
    };
    match guard.check(ip) {
        TrafficVerdict::Allow => TrafficDecision::Allow,
        TrafficVerdict::Allowlisted => TrafficDecision::Allowlist,
        TrafficVerdict::Blacklisted => TrafficDecision::Blacklist,
        TrafficVerdict::FeedBlocked => TrafficDecision::IpFeedBlocked,
        TrafficVerdict::TemporaryBanned => TrafficDecision::HoneypotBan,
        TrafficVerdict::RateLimited => TrafficDecision::RateLimit,
        TrafficVerdict::UriRateLimited => TrafficDecision::UriRateLimit,
        TrafficVerdict::ScopedRateLimited { .. } => TrafficDecision::RateLimit,
    }
}

pub fn pre_waf_request_decision(
    guard: &DynamicGuard,
    client_ip: Option<IpAddr>,
    host: &str,
    path: &str,
) -> TrafficDecision {
    let Some(ip) = client_ip else {
        return TrafficDecision::Allow;
    };
    match guard.check_request(ip, host, path) {
        TrafficVerdict::Allow => TrafficDecision::Allow,
        TrafficVerdict::Allowlisted => TrafficDecision::Allowlist,
        TrafficVerdict::Blacklisted => TrafficDecision::Blacklist,
        TrafficVerdict::FeedBlocked => TrafficDecision::IpFeedBlocked,
        TrafficVerdict::TemporaryBanned => TrafficDecision::HoneypotBan,
        TrafficVerdict::RateLimited => TrafficDecision::RateLimit,
        TrafficVerdict::UriRateLimited => TrafficDecision::UriRateLimit,
        TrafficVerdict::ScopedRateLimited { .. } => TrafficDecision::RateLimit,
    }
}

/// Returns `true` when a request path matches a configured honeypot trap path.
/// Matching is case-insensitive, ignores trailing slashes, and accepts either
/// an exact path or a segment-boundary suffix (e.g. trap `/.env` matches
/// `/app/.env`).
fn honeypot_trap_matches(path: &str, trap_paths: &[String]) -> bool {
    let decoded = crate::normalize::decode_percent(path);
    let normalized_path = crate::normalize::apply_transforms(
        &decoded,
        &[
            crate::normalize::Transform::UrlDecode,
            crate::normalize::Transform::NormalizePathWin,
        ],
    );
    let cleaned = normalized_path.replace('\0', "");
    let trimmed = cleaned.trim_end_matches('/');
    let normalized = if trimmed.is_empty() { "/" } else { trimmed };
    let path_lower = normalized.to_ascii_lowercase();
    trap_paths.iter().any(|trap| {
        let trap_trimmed = trap.trim().trim_end_matches('/');
        if trap_trimmed.is_empty() {
            return false;
        }
        let trap_lower = trap_trimmed.to_ascii_lowercase();
        path_lower == trap_lower || path_lower.ends_with(&trap_lower)
    })
}

/// Applies honeypot auto-blacklisting for a client IP when enabled.
fn maybe_auto_blacklist(
    guard: &DynamicGuard,
    honeypot: &HoneypotSettings,
    client_ip: Option<IpAddr>,
) {
    if honeypot.auto_blacklist
        && let Some(ip) = client_ip
    {
        guard.ban_temporarily(
            ip,
            honeypot
                .blacklist_ttl_secs
                .map(std::time::Duration::from_secs),
        );
    }
}

/// Selects the honeypot upstream target (external decoy or built-in server)
/// and binds it to the request context. Returns `false` when no usable target
/// is configured.
fn engage_honeypot_target(ctx: &mut RequestCtx, honeypot: &HoneypotSettings) -> bool {
    match honeypot.effective_target() {
        Some(target) => {
            ctx.route_to_honeypot = true;
            ctx.honeypot_target = Some(target);
            true
        }
        None => {
            ctx.route_to_honeypot = false;
            ctx.honeypot_target = None;
            false
        }
    }
}

fn normalized_host_key(host_header: Option<&str>) -> String {
    let Some(raw) = host_header else {
        return String::new();
    };
    let trimmed = raw.trim();
    let host = match trimmed.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => trimmed,
    };
    host.trim_end_matches('.').to_ascii_lowercase()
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

pub fn generate_request_id() -> String {
    static FALLBACK_COUNTER: AtomicU64 = AtomicU64::new(1);
    let mut bytes = [0u8; 16];
    if let Err(err) = getrandom::fill(&mut bytes) {
        tracing::error!(error = %err, "getrandom failed while generating request id");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = u64::from(std::process::id());
        let seq = FALLBACK_COUNTER.fetch_add(1, Ordering::Relaxed);
        let hi = (nanos as u64) ^ pid.rotate_left(17);
        let lo = ((nanos >> 64) as u64) ^ seq;
        bytes[..8].copy_from_slice(&hi.to_le_bytes());
        bytes[8..].copy_from_slice(&lo.to_le_bytes());
    }
    // RFC 4122 UUID version 4 and variant 1 bits.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

/// Builds or continues a W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`).
/// Preserves the incoming `trace_id` and flags when valid, generating a fresh
/// non-zero `span_id`; otherwise starts a new trace with sampled flag `01`.
pub fn build_or_continue_traceparent(incoming: Option<&str>) -> String {
    static SPAN_FALLBACK: AtomicU64 = AtomicU64::new(1);
    let hex_encode = |bytes: &[u8]| -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        out
    };
    let random_nonzero = |buf: &mut [u8]| {
        if getrandom::fill(buf).is_err() || buf.iter().all(|&b| b == 0) {
            let seq = SPAN_FALLBACK.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(1);
            let seed = nanos ^ seq ^ u64::from(std::process::id()).rotate_left(13);
            for (i, byte) in buf.iter_mut().enumerate() {
                *byte = ((seed >> ((i % 8) * 8)) as u8) ^ u8::try_from(i + 1).unwrap_or(1);
            }
            if buf.iter().all(|&b| b == 0)
                && let Some(last) = buf.last_mut()
            {
                *last = 1;
            }
        }
    };
    let mut span_bytes = [0u8; 8];
    random_nonzero(&mut span_bytes);
    let span_id = hex_encode(&span_bytes);

    let is_lower_hex = |s: &str, len: usize| {
        s.len() == len
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    if let Some(raw) = incoming.map(str::trim) {
        let mut parts = raw.split('-');
        if let (Some("00"), Some(trace_id), Some(parent_id), Some(flags), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) && is_lower_hex(trace_id, 32)
            && is_lower_hex(parent_id, 16)
            && is_lower_hex(flags, 2)
            && trace_id.bytes().any(|b| b != b'0')
            && parent_id.bytes().any(|b| b != b'0')
        {
            return format!("00-{trace_id}-{span_id}-{flags}");
        }
    }
    let mut trace_bytes = [0u8; 16];
    random_nonzero(&mut trace_bytes);
    let trace_id = hex_encode(&trace_bytes);
    format!("00-{trace_id}-{span_id}-01")
}

pub struct RequestCtx {
    pub request_id: String,
    pub traceparent: Option<String>,
    pub started_at: std::time::Instant,
    pub method: String,
    pub req_path: String,
    pub peer_ip: Option<IpAddr>,
    pub peer_trusted: bool,
    pub client_ip: Option<IpAddr>,
    pub country: Option<String>,
    pub original_host: Option<String>,
    pub is_https: bool,
    pub selected_path_route: Option<usize>,
    pub selected_upstream: Option<usize>,
    pub tried_upstreams: Vec<usize>,
    pub route_to_honeypot: bool,
    pub honeypot_target: Option<(UpstreamScheme, String, u16)>,
    pub risk_score: u32,
    pub matched_rules: Vec<MatchedRule>,
    pub blocked: bool,
    pub log_action: LogAction,
    pub log_reason: &'static str,
    pub host_route: Option<Arc<HostRoute>>,
    pub body_bytes_received: u64,
    pub max_request_body_bytes: Option<u64>,
    pub waf_active: bool,
    pub waf_engine: Option<Arc<WafEngine>>,
    pub body_inspect_limit: Option<usize>,
    pub body_is_form_urlencoded: bool,
    pub body_content_type: Option<String>,
    pub request_body_encoding: Option<ResponseEncoding>,
    pub request_body_encoding_unsupported: bool,
    pub body_inspect_buf: Vec<u8>,
    pub pre_read_replay: Option<Vec<u8>>,
    pub waf_pre_read_capture: Option<Vec<u8>>,
    pub body_inspected: bool,
    pub icap_response_active: bool,
    pub icap_response_buffer: Vec<u8>,
    pub icap_response_head: Option<Vec<u8>>,
    pub block_status: Option<u16>,
    pub block_reason: Option<&'static str>,
    pub response_hide_5xx: bool,
    pub response_override_body: Option<Bytes>,
    pub response_inspect_active: bool,
    pub response_inspect_finished: bool,
    pub response_inspect_buffer: Vec<u8>,
    pub response_decode: Option<ResponseBodyDecoder>,
    pub response_encode: Option<ResponseBodyEncoder>,
    pub request_origin: Option<String>,
    pub active_conn_tracked: bool,
    pub ja4h: Option<String>,
    pub strip_auth_header: bool,
    pub cache_status: Option<&'static str>,
    pub bot_category: Option<crate::state::BotCategory>,
    pub bot_name: Option<String>,
    pub cache_key: Option<String>,
    pub cache_host: Option<String>,
    pub cache_path: Option<String>,
    pub cache_store_ttl: Option<u64>,
    pub cache_store_status: u16,
    pub cache_store_headers: Vec<(String, String)>,
    pub cache_store_buf: Vec<u8>,
    pub cache_store_active: bool,
    pub cache_max_object_bytes: usize,
}

/// Joins all non-empty values for a repeated HTTP header using `", "` so
/// multi-header `X-Forwarded-For` chains cannot bypass trusted-proxy parsing.
fn joined_header_values(req: &RequestHeader, name: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for value in req.headers.get_all(name) {
        if let Ok(text) = value.to_str() {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                parts.push(trimmed);
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

/// Builds the outbound `X-Forwarded-For` value. When the direct peer is
/// trusted, the peer address is appended to the existing chain; otherwise any
/// client-supplied header is discarded and replaced with the peer address.
fn build_forwarded_for(
    peer_ip: Option<IpAddr>,
    peer_trusted: bool,
    existing_xff: Option<&str>,
) -> Option<String> {
    let peer = peer_ip?;
    let peer_str = peer.to_string();
    if peer_trusted && let Some(existing) = existing_xff.map(str::trim).filter(|v| !v.is_empty()) {
        return Some(format!("{existing}, {peer_str}"));
    }
    Some(peer_str)
}

/// Buffers incoming request body bytes up to `limit` for WAF inspection.
/// Returns `(ready_to_inspect, overflow_tail)`.
fn buffer_body_chunk(
    buf: &mut Vec<u8>,
    chunk: Option<Bytes>,
    limit: usize,
    end_of_stream: bool,
) -> (bool, Option<Bytes>) {
    let mut overflow = None;
    if let Some(bytes) = chunk {
        let remaining = limit.saturating_sub(buf.len());
        if bytes.len() <= remaining {
            buf.extend_from_slice(&bytes);
        } else {
            buf.extend_from_slice(&bytes[..remaining]);
            overflow = Some(bytes.slice(remaining..));
        }
    }
    let ready = end_of_stream || buf.len() >= limit;
    (ready, overflow)
}

/// Produces the byte slice scanned by request body inspection, decompressing
/// supported `Content-Encoding` bodies (gzip/x-gzip, br, deflate) up to
/// `limit` decoded bytes. Returns `Err(())` when a complete compressed body
/// cannot be decoded.
fn request_body_for_scan<'a>(
    encoding: Option<ResponseEncoding>,
    raw: &'a [u8],
    limit: usize,
    complete: bool,
) -> Option<std::borrow::Cow<'a, [u8]>> {
    match encoding {
        None => {
            let len = raw.len().min(limit);
            Some(std::borrow::Cow::Borrowed(&raw[..len]))
        }
        Some(encoding) => {
            decode_compressed_body(raw, encoding, limit, complete).map(std::borrow::Cow::Owned)
        }
    }
}

/// Returns the effective request body limit for a request: per-host override
/// takes precedence over the global WAF setting.
pub fn effective_max_body_bytes(engine: &WafEngine, route: Option<&HostRoute>) -> Option<u64> {
    route
        .and_then(|r| r.max_request_body_bytes)
        .or_else(|| engine.max_request_body_bytes())
}

/// Parses and validates all `Content-Length` headers on a request.
/// Returns `None` if absent, `Some(Ok(len))` when all values agree and parse
/// as `u64`, or `Some(Err(()))` if any value is invalid or conflicting.
pub fn parse_content_length(req: &RequestHeader) -> Option<std::result::Result<u64, ()>> {
    let mut parsed_len: Option<u64> = None;
    for value in req.headers.get_all("content-length") {
        let Ok(raw) = value.to_str() else {
            return Some(Err(()));
        };
        let Ok(len) = raw.trim().parse::<u64>() else {
            return Some(Err(()));
        };
        match parsed_len {
            None => parsed_len = Some(len),
            Some(prev) if prev != len => return Some(Err(())),
            Some(_) => {}
        }
    }
    parsed_len.map(Ok)
}

fn exceed_body_limit(received: &mut u64, chunk_len: usize, limit: Option<u64>) -> bool {
    *received = received.saturating_add(chunk_len as u64);
    limit.is_some_and(|max| *received > max)
}

pub struct RwafProxy {
    engine: Arc<WafEngine>,
    guard: Arc<DynamicGuard>,
    routes: Arc<ArcSwap<RouteTable>>,
    challenges: Arc<AcmeChallenges>,
    geoip: Arc<DynamicGeoIp>,
    js_challenge: Arc<JsChallengeEngine>,
    logs: Arc<LogStore>,
    alerts: Arc<AlertManager>,
    syslog: Arc<SyslogSink>,
    icap: Arc<IcapService>,
    cache: Arc<ResponseCache>,
    bots: Arc<BotEngine>,
    access_lists: Arc<ArcSwap<AccessListTable>>,
    web_upstream: SocketAddr,
}

impl RwafProxy {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        engine: Arc<WafEngine>,
        guard: Arc<DynamicGuard>,
        routes: Arc<ArcSwap<RouteTable>>,
        challenges: Arc<AcmeChallenges>,
        geoip: Arc<DynamicGeoIp>,
        js_challenge: Arc<JsChallengeEngine>,
        logs: Arc<LogStore>,
        alerts: Arc<AlertManager>,
        syslog: Arc<SyslogSink>,
        icap: Arc<IcapService>,
        cache: Arc<ResponseCache>,
        bots: Arc<BotEngine>,
        access_lists: Arc<ArcSwap<AccessListTable>>,
        web_upstream: SocketAddr,
    ) -> Self {
        Self {
            engine,
            guard,
            routes,
            challenges,
            geoip,
            js_challenge,
            logs,
            alerts,
            syslog,
            icap,
            cache,
            bots,
            access_lists,
            web_upstream,
        }
    }

    fn active_waf<'a>(&'a self, ctx: &'a RequestCtx) -> &'a WafEngine {
        ctx.waf_engine.as_deref().unwrap_or(&self.engine)
    }

    fn record_response_leaks(&self, ctx: &mut RequestCtx, ids: &[String]) {
        if ids.is_empty() {
            return;
        }
        for id in ids {
            if !ctx
                .matched_rules
                .iter()
                .any(|rule| rule.id.as_ref() == id.as_str())
            {
                ctx.matched_rules.push(MatchedRule {
                    id: Arc::from(id.as_str()),
                    category: Arc::from("response_leak"),
                    score: 0,
                });
            }
        }
        if ctx.log_reason == "allow" || ctx.log_reason == "waf_monitor" {
            ctx.log_reason = "response_leak";
        }
        if ctx.log_action == LogAction::Allow {
            ctx.log_action = LogAction::Monitor;
        }
        tracing::warn!(
            request_id = %ctx.request_id,
            rules = ?ids,
            "sensitive data detected in upstream response body"
        );
    }

    fn finalize_response_leaks(&self, ctx: &mut RequestCtx, mask: bool) {
        let rules = self.engine.compiled_leak_rules();
        let ids =
            inspect_response_body_leaks_with_rules(&mut ctx.response_inspect_buffer, mask, &rules);
        self.record_response_leaks(ctx, &ids);
    }

    async fn icap_request_failure(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
        cfg: &crate::state::IcapClientSettings,
        reason: &str,
    ) -> Result<bool> {
        tracing::warn!(
            request_id = %ctx.request_id,
            reason,
            fail_open = cfg.fail_open,
            "ICAP request inspection failed"
        );
        if cfg.fail_open {
            return Ok(false);
        }
        log_blocked(
            &ctx.request_id,
            ctx.client_ip,
            "icap_unavailable",
            ctx.risk_score,
            &ctx.matched_rules,
        );
        ctx.blocked = true;
        ctx.log_action = LogAction::Block;
        ctx.log_reason = "icap_unavailable";
        ctx.block_status = Some(503);
        ctx.block_reason = Some("icap_unavailable");
        write_block_response(session, 503, "icap_unavailable", &ctx.request_id).await?;
        Ok(true)
    }

    async fn apply_icap_reqmod(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
        allowlisted: bool,
    ) -> Result<bool> {
        let cfg = self.icap.client_settings();
        if !cfg.enabled || !cfg.request_modification || allowlisted || ctx.route_to_honeypot {
            return Ok(false);
        }
        let max_body = usize::try_from(cfg.max_body_bytes).unwrap_or(usize::MAX);
        let mut too_large = false;
        let body = if let Some(mut captured) = ctx.waf_pre_read_capture.take() {
            if session.retry_buffer_truncated() && captured.len() < max_body {
                while captured.len() <= max_body {
                    match session.read_request_body().await? {
                        None => break,
                        Some(chunk) => {
                            let next_len = captured.len().saturating_add(chunk.len());
                            captured.extend_from_slice(&chunk);
                            if next_len > max_body {
                                too_large = true;
                                break;
                            }
                        }
                    }
                }
                if !too_large {
                    ctx.pre_read_replay = Some(captured.clone());
                }
            }
            captured
        } else if session.is_body_empty() {
            Vec::new()
        } else {
            session.enable_retry_buffering();
            let mut captured = Vec::new();
            loop {
                match session.read_request_body().await? {
                    None => break,
                    Some(chunk) => {
                        let next_len = captured.len().saturating_add(chunk.len());
                        captured.extend_from_slice(&chunk);
                        if next_len > max_body {
                            too_large = true;
                            break;
                        }
                    }
                }
            }
            if session.retry_buffer_truncated() {
                ctx.pre_read_replay = Some(captured.clone());
            }
            captured
        };
        if too_large {
            return self
                .icap_request_failure(
                    session,
                    ctx,
                    &cfg,
                    "request body exceeds ICAP max_body_bytes",
                )
                .await;
        }
        let req_msg = crate::icap::request_message_from_header(session.req_header(), body);
        let response =
            match crate::icap::exchange_icap(&cfg, IcapMethod::Reqmod, &req_msg, None).await {
                Ok(response) => response,
                Err(err) => {
                    return self
                        .icap_request_failure(session, ctx, &cfg, &err.to_string())
                        .await;
                }
            };
        let outcome = match crate::icap::interpret_reqmod_response(response) {
            Ok(outcome) => outcome,
            Err(err) => {
                return self
                    .icap_request_failure(session, ctx, &cfg, &err.to_string())
                    .await;
            }
        };
        match outcome {
            IcapOutcome::Allow => Ok(false),
            IcapOutcome::ReplaceRequest(modified) => {
                if modified.body != req_msg.body {
                    return self
                        .icap_request_failure(
                            session,
                            ctx,
                            &cfg,
                            "ICAP request body modification is not supported yet",
                        )
                        .await;
                }
                let header = session.req_header_mut();
                if let Ok(method) = modified.method.parse::<pingora::http::Method>() {
                    header.set_method(method);
                }
                if !modified.target.is_empty() {
                    let _ = header.set_raw_path(modified.target.as_bytes());
                }
                let existing_names: Vec<String> = header
                    .headers
                    .iter()
                    .map(|(name, _)| name.as_str().to_string())
                    .collect();
                let mut seen = std::collections::HashSet::new();
                for name in existing_names {
                    if seen.insert(name.to_ascii_lowercase()) {
                        header.remove_header(name.as_str());
                    }
                }
                for (name, value) in modified.headers {
                    let _ = header.insert_header(name, value.as_str());
                }
                Ok(false)
            }
            IcapOutcome::ReplaceResponse(response) => {
                let status = if (200..=599).contains(&response.status) {
                    response.status
                } else {
                    403
                };
                if let Err(err) =
                    write_http_message_response(session, &response, &ctx.request_id).await
                {
                    tracing::debug!(error = %err, request_id = %ctx.request_id, "failed to write ICAP block response");
                }
                log_blocked(
                    &ctx.request_id,
                    ctx.client_ip,
                    "icap",
                    ctx.risk_score,
                    &ctx.matched_rules,
                );
                ctx.blocked = true;
                ctx.log_action = LogAction::Block;
                ctx.log_reason = "icap";
                ctx.block_status = Some(status);
                ctx.block_reason = Some("icap");
                Ok(true)
            }
        }
    }
}

fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn configure_pool_peer(
    pool: &crate::routes::UpstreamPool,
    endpoint: &crate::routes::UpstreamEndpoint,
    pool_cfg: &ConnectionPoolSettings,
) -> HttpPeer {
    let tls = pool.scheme == UpstreamScheme::Https;
    let sni = if tls {
        pool.upstream_tls
            .as_ref()
            .and_then(|t| t.sni.clone())
            .unwrap_or_else(|| endpoint.host.clone())
    } else {
        String::new()
    };
    let mut peer = HttpPeer::new((endpoint.host.as_str(), endpoint.port), tls, sni);
    peer.options.connection_timeout = Some(pool.connect_timeout);
    peer.options.read_timeout = Some(pool.read_timeout);
    peer.options.write_timeout = Some(pool.write_timeout);
    if pool.upstream_http2 {
        peer.options.set_http_version(2, 2);
    }
    if tls && let Some(tls_cfg) = &pool.upstream_tls {
        if tls_cfg.insecure_skip_verify {
            peer.options.verify_cert = false;
            peer.options.verify_hostname = false;
        } else if let Some(ca) = &tls_cfg.ca {
            peer.options.ca = Some(Arc::clone(ca));
        }
        if let Some(cert_key) = &tls_cfg.client_cert_key {
            peer.client_cert_key = Some(Arc::clone(cert_key));
        }
    }
    apply_connection_pool_options(&mut peer, pool_cfg);
    peer
}

fn apply_connection_pool_options(peer: &mut HttpPeer, settings: &ConnectionPoolSettings) {
    peer.options.idle_timeout = settings
        .idle_timeout_secs
        .map(std::time::Duration::from_secs);
    if let Some(idle_secs) = settings.tcp_keepalive_idle_secs {
        let interval_secs = settings
            .tcp_keepalive_interval_secs
            .unwrap_or_else(|| idle_secs.max(1));
        let count = settings.tcp_keepalive_count.unwrap_or(3) as usize;
        peer.options.tcp_keepalive = Some(pingora::protocols::TcpKeepalive {
            idle: std::time::Duration::from_secs(idle_secs),
            interval: std::time::Duration::from_secs(interval_secs),
            count,
            #[cfg(target_os = "linux")]
            user_timeout: std::time::Duration::ZERO,
        });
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
    request_id: &str,
    client_ip: Option<IpAddr>,
    reason: &'static str,
    risk_score: u32,
    matched: &[MatchedRule],
) {
    let ip = client_ip_text(client_ip);
    let rules = rule_ids_text(matched);
    tracing::warn!(
        request_id = %request_id,
        client_ip = %ip,
        reason,
        risk_score,
        matched_rules = %rules,
        "request blocked"
    );
}

async fn write_short_circuit(session: &mut Session, status: u16, request_id: &str) -> Result<()> {
    let mut header = ResponseHeader::build(status, None)?;
    header.insert_header("X-Request-Id", request_id)?;
    header.insert_header("Content-Length", "0")?;
    if status == 429 {
        header.insert_header("Retry-After", "1")?;
    }
    session.set_keepalive(None);
    session.write_response_header(Box::new(header), true).await
}

async fn write_block_response(
    session: &mut Session,
    status: u16,
    reason: &'static str,
    request_id: &str,
) -> Result<()> {
    let accept = session
        .req_header()
        .headers
        .get("accept")
        .and_then(|value| value.to_str().ok());
    let is_head = session
        .req_header()
        .method
        .as_str()
        .eq_ignore_ascii_case("HEAD");
    let (body, content_type) =
        build_block_response(status, reason, request_id, negotiate_format(accept));
    let mut header = ResponseHeader::build(status, None)?;
    header.insert_header("X-Request-Id", request_id)?;
    header.insert_header("Content-Type", content_type)?;
    header.insert_header("Content-Length", body.len().to_string())?;
    header.insert_header("Cache-Control", "no-store")?;
    header.insert_header("X-Content-Type-Options", "nosniff")?;
    if status == 429 {
        header.insert_header("Retry-After", "1")?;
    }
    session.set_keepalive(None);
    if is_head {
        session.write_response_header(Box::new(header), true).await
    } else {
        session
            .write_response_header(Box::new(header), false)
            .await?;
        session
            .write_response_body(Some(Bytes::from(body)), true)
            .await
    }
}

fn response_head_bytes(header: &ResponseHeader) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {} {}\r\n",
        header.status.as_u16(),
        header.status.canonical_reason().unwrap_or("")
    );
    for (name, value) in header.headers.iter() {
        let value = value.to_str().unwrap_or("");
        out.push_str(name.as_str());
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out.into_bytes()
}

async fn write_http_message_response(
    session: &mut Session,
    message: &crate::icap::HttpMessage,
    request_id: &str,
) -> Result<()> {
    let status = if (200..=599).contains(&message.status) {
        message.status
    } else {
        403
    };
    let is_head = session
        .req_header()
        .method
        .as_str()
        .eq_ignore_ascii_case("HEAD");
    let mut header = ResponseHeader::build(status, None)?;
    header.insert_header("X-Request-Id", request_id)?;
    for (name, value) in &message.headers {
        if name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        let _ = header.insert_header(name.clone(), value.as_str());
    }
    header.insert_header("Content-Length", message.body.len().to_string())?;
    header.insert_header("Cache-Control", "no-store")?;
    session.set_keepalive(None);
    if is_head {
        session.write_response_header(Box::new(header), true).await
    } else {
        session
            .write_response_header(Box::new(header), false)
            .await?;
        session
            .write_response_body(Some(Bytes::from(message.body.clone())), true)
            .await
    }
}

async fn write_proxy_error_response(
    session: &mut Session,
    status: u16,
    request_id: &str,
    is_https: bool,
    security_headers: &crate::state::SecurityHeadersSettings,
) -> Result<()> {
    let accept = session
        .req_header()
        .headers
        .get("accept")
        .and_then(|value| value.to_str().ok());
    let is_head = session
        .req_header()
        .method
        .as_str()
        .eq_ignore_ascii_case("HEAD");
    let (body, content_type) =
        build_upstream_error_response(status, request_id, negotiate_format(accept));
    let mut header = ResponseHeader::build(status, None)?;
    header.insert_header("X-Request-Id", request_id)?;
    header.insert_header("Content-Type", content_type)?;
    if !is_head {
        header.insert_header("Content-Length", body.len().to_string())?;
    }
    header.insert_header("Cache-Control", "no-store")?;
    apply_security_headers(&mut header, security_headers, is_https)?;
    session.set_keepalive(None);
    if is_head {
        session.write_response_header(Box::new(header), true).await
    } else {
        session
            .write_response_header(Box::new(header), false)
            .await?;
        session
            .write_response_body(Some(Bytes::from(body)), true)
            .await
    }
}

async fn write_acme_challenge(
    session: &mut Session,
    request_id: &str,
    key_authorization: &str,
) -> Result<()> {
    let body = Bytes::from(key_authorization.to_owned());
    let mut header = ResponseHeader::build(200, None)?;
    header.insert_header("X-Request-Id", request_id)?;
    header.insert_header("Content-Type", "text/plain; charset=utf-8")?;
    header.insert_header("Content-Length", body.len().to_string())?;
    session.set_keepalive(None);
    session
        .write_response_header(Box::new(header), false)
        .await?;
    session.write_response_body(Some(body), true).await
}

async fn write_js_challenge_response(
    session: &mut Session,
    settings: &ChallengeSettings,
    token: &str,
    redirect_path: &str,
    request_id: &str,
) -> Result<()> {
    let accept = session
        .req_header()
        .headers
        .get("accept")
        .and_then(|value| value.to_str().ok());
    let is_head = session
        .req_header()
        .method
        .as_str()
        .eq_ignore_ascii_case("HEAD");
    if negotiate_format(accept) == crate::response::ResponseFormat::Json {
        return write_block_response(session, 403, "js_challenge", request_id).await;
    }
    let body = render_challenge_html_for_settings(settings, token, redirect_path, request_id);
    let mut header = ResponseHeader::build(403, None)?;
    header.insert_header("X-Request-Id", request_id)?;
    header.insert_header("X-Rwaf-Challenge", "required")?;
    header.insert_header("Content-Type", "text/html; charset=utf-8")?;
    header.insert_header("Content-Length", body.len().to_string())?;
    header.insert_header("Cache-Control", "no-store")?;
    header.insert_header("X-Content-Type-Options", "nosniff")?;
    session.set_keepalive(None);
    if is_head {
        session.write_response_header(Box::new(header), true).await
    } else {
        session
            .write_response_header(Box::new(header), false)
            .await?;
        session
            .write_response_body(Some(Bytes::from(body)), true)
            .await
    }
}

async fn handle_challenge_submission(
    session: &mut Session,
    engine: &JsChallengeEngine,
    client_ip: Option<IpAddr>,
    host_key: &str,
    is_https: bool,
    request_id: &str,
) -> Result<(bool, u16, &'static str)> {
    let Some(ip) = client_ip else {
        write_block_response(session, 403, "invalid_challenge", request_id).await?;
        return Ok((false, 403, "invalid_challenge"));
    };
    let content_type = session
        .req_header()
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let mut buf = Vec::new();
    while let Some(chunk) = session.read_request_body().await? {
        if buf.len().saturating_add(chunk.len()) > MAX_CHALLENGE_SUBMIT_BYTES {
            write_block_response(session, 413, "payload_too_large", request_id).await?;
            return Ok((false, 413, "payload_too_large"));
        }
        buf.extend_from_slice(&chunk);
    }
    let Some((token, solution, redirect)) = parse_submission_body(&buf, content_type.as_deref())
    else {
        write_block_response(session, 403, "invalid_challenge", request_id).await?;
        return Ok((false, 403, "invalid_challenge"));
    };
    let now_unix = unix_now_secs();
    let cfg = engine.settings();
    let valid = match cfg.provider {
        ChallengeProvider::Pow => {
            engine.verify_submission(&token, &solution, ip, host_key, now_unix)
        }
        ChallengeProvider::Turnstile | ChallengeProvider::Hcaptcha => {
            if !engine.verify_token_only(&token, ip, host_key, now_unix) || solution.is_empty() {
                false
            } else {
                let provider = cfg.provider;
                let secret = cfg.secret_key.clone().unwrap_or_default();
                let resp_token = solution.clone();
                match tokio::task::spawn_blocking(move || {
                    verify_captcha_siteverify(provider, &secret, &resp_token, ip)
                })
                .await
                {
                    Ok(Ok(ok)) => ok,
                    Ok(Err(err)) => {
                        tracing::warn!(request_id, error = %err, "captcha verification error");
                        false
                    }
                    Err(err) => {
                        tracing::warn!(request_id, error = %err, "captcha verification task failed");
                        false
                    }
                }
            }
        }
    };
    if !valid {
        log_blocked(request_id, Some(ip), "invalid_challenge", 0, &[]);
        write_block_response(session, 403, "invalid_challenge", request_id).await?;
        return Ok((false, 403, "invalid_challenge"));
    }
    let cookie = engine.issue_pass_cookie(ip, host_key, now_unix, is_https);
    let accept = session
        .req_header()
        .headers
        .get("accept")
        .and_then(|v| v.to_str().ok());
    if negotiate_format(accept) == crate::response::ResponseFormat::Json {
        let body = Bytes::from_static(br#"{"ok":true}"#);
        let mut header = ResponseHeader::build(200, None)?;
        header.insert_header("X-Request-Id", request_id)?;
        header.insert_header("Set-Cookie", cookie)?;
        header.insert_header("Content-Type", "application/json; charset=utf-8")?;
        header.insert_header("Content-Length", body.len().to_string())?;
        header.insert_header("Cache-Control", "no-store")?;
        session.set_keepalive(None);
        session
            .write_response_header(Box::new(header), false)
            .await?;
        session.write_response_body(Some(body), true).await?;
        Ok((true, 200, "js_challenge_verify"))
    } else {
        let location = sanitize_redirect(&redirect);
        let mut header = ResponseHeader::build(303, None)?;
        header.insert_header("X-Request-Id", request_id)?;
        header.insert_header("Set-Cookie", cookie)?;
        header.insert_header("Location", location)?;
        header.insert_header("Content-Length", "0")?;
        header.insert_header("Cache-Control", "no-store")?;
        session.set_keepalive(None);
        session
            .write_response_header(Box::new(header), true)
            .await?;
        Ok((true, 303, "js_challenge_verify"))
    }
}

#[async_trait]
impl ProxyHttp for RwafProxy {
    type CTX = RequestCtx;

    fn new_ctx(&self) -> Self::CTX {
        RequestCtx {
            request_id: generate_request_id(),
            traceparent: None,
            started_at: std::time::Instant::now(),
            method: String::new(),
            req_path: String::new(),
            peer_ip: None,
            peer_trusted: false,
            client_ip: None,
            country: None,
            original_host: None,
            is_https: false,
            selected_path_route: None,
            selected_upstream: None,
            tried_upstreams: Vec::new(),
            route_to_honeypot: false,
            honeypot_target: None,
            risk_score: 0,
            matched_rules: Vec::new(),
            blocked: false,
            log_action: LogAction::Allow,
            log_reason: "allow",
            host_route: None,
            body_bytes_received: 0,
            max_request_body_bytes: None,
            waf_active: false,
            waf_engine: None,
            body_inspect_limit: None,
            body_is_form_urlencoded: false,
            body_content_type: None,
            request_body_encoding: None,
            request_body_encoding_unsupported: false,
            body_inspect_buf: Vec::new(),
            pre_read_replay: None,
            waf_pre_read_capture: None,
            body_inspected: false,
            icap_response_active: false,
            icap_response_buffer: Vec::new(),
            icap_response_head: None,
            block_status: None,
            block_reason: None,
            response_hide_5xx: false,
            response_override_body: None,
            response_inspect_active: false,
            response_inspect_finished: false,
            response_inspect_buffer: Vec::new(),
            response_decode: None,
            response_encode: None,
            request_origin: None,
            active_conn_tracked: false,
            ja4h: None,
            strip_auth_header: false,
            cache_status: None,
            bot_category: None,
            bot_name: None,
            cache_key: None,
            cache_host: None,
            cache_path: None,
            cache_store_ttl: None,
            cache_store_status: 0,
            cache_store_headers: Vec::new(),
            cache_store_buf: Vec::new(),
            cache_store_active: false,
            cache_max_object_bytes: 0,
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool>
    where
        Self::CTX: Send + Sync,
    {
        let req_path = session.req_header().uri.path().to_owned();
        ctx.method = session.req_header().method.as_str().to_owned();
        ctx.req_path = req_path.clone();
        let incoming_tp = session
            .req_header()
            .headers
            .get("traceparent")
            .and_then(|v| v.to_str().ok());
        ctx.traceparent = Some(build_or_continue_traceparent(incoming_tp));
        if req_path.starts_with(ACME_CHALLENGE_PREFIX) {
            ctx.log_reason = "acme_challenge";
            let key_authorization =
                acme_token_from_path(&req_path).and_then(|token| self.challenges.get(token));
            match key_authorization {
                Some(key_authorization) => {
                    ctx.block_status = Some(200);
                    write_acme_challenge(session, &ctx.request_id, &key_authorization).await?;
                }
                None => {
                    ctx.block_status = Some(404);
                    write_short_circuit(session, 404, &ctx.request_id).await?;
                }
            }
            return Ok(true);
        }

        let peer_ip = session
            .client_addr()
            .and_then(|addr| addr.as_inet())
            .map(|addr| addr.ip());
        let peer_trusted = peer_ip.is_some_and(|ip| self.guard.is_trusted_proxy(ip));
        ctx.peer_ip = peer_ip;
        ctx.peer_trusted = peer_trusted;
        let tls_terminated = session
            .digest()
            .and_then(|digest| digest.ssl_digest.as_ref())
            .is_some();
        let forwarded_https = peer_trusted
            && session
                .req_header()
                .headers
                .get("x-forwarded-proto")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("https"));
        ctx.is_https = tls_terminated || forwarded_https;

        let xff = joined_header_values(session.req_header(), "x-forwarded-for");
        let x_real_ip = session
            .req_header()
            .headers
            .get("x-real-ip")
            .and_then(|value| value.to_str().ok());
        let client_ip = self
            .guard
            .resolve_client_ip(peer_ip, xff.as_deref(), x_real_ip);
        ctx.client_ip = client_ip;
        match parse_response_encoding(
            session
                .req_header()
                .headers
                .get("content-encoding")
                .and_then(|value| value.to_str().ok()),
        ) {
            Ok(encoding) => {
                ctx.request_body_encoding = encoding;
                ctx.request_body_encoding_unsupported = false;
            }
            Err(_) => {
                ctx.request_body_encoding = None;
                ctx.request_body_encoding_unsupported = true;
            }
        }

        let raw_host = request_host(session.req_header()).map(str::to_owned);
        ctx.original_host = raw_host.clone();
        let host_key = normalized_host_key(raw_host.as_deref());
        let ja4h = compute_ja4h(session.req_header());
        let tls_profile = session
            .digest()
            .and_then(|digest| digest.ssl_digest.as_ref())
            .map(|ssl| compute_tls_profile(Some(ssl.version.as_ref()), Some(ssl.cipher.as_ref())))
            .unwrap_or_else(|| compute_tls_profile(None, None));
        ctx.ja4h = Some(ja4h.clone());

        let allowlisted = match client_ip {
            None => false,
            Some(ip) => match self
                .guard
                .check_request_scoped(ip, &host_key, &req_path, &ctx.method)
            {
                TrafficVerdict::Blacklisted => {
                    log_blocked(&ctx.request_id, client_ip, "blacklist", 0, &[]);
                    ctx.blocked = true;
                    ctx.log_action = LogAction::Block;
                    ctx.log_reason = "blacklist";
                    ctx.block_status = Some(403);
                    write_block_response(session, 403, "blacklist", &ctx.request_id).await?;
                    return Ok(true);
                }
                TrafficVerdict::FeedBlocked => {
                    log_blocked(&ctx.request_id, client_ip, "ip_feed", 0, &[]);
                    ctx.blocked = true;
                    ctx.log_action = LogAction::Block;
                    ctx.log_reason = "ip_feed";
                    ctx.block_status = Some(403);
                    write_block_response(session, 403, "ip_feed", &ctx.request_id).await?;
                    return Ok(true);
                }
                TrafficVerdict::TemporaryBanned => {
                    log_blocked(&ctx.request_id, client_ip, "honeypot_ban", 0, &[]);
                    ctx.blocked = true;
                    ctx.log_action = LogAction::Block;
                    ctx.log_reason = "honeypot_ban";
                    ctx.block_status = Some(403);
                    write_block_response(session, 403, "honeypot_ban", &ctx.request_id).await?;
                    return Ok(true);
                }
                TrafficVerdict::RateLimited => {
                    log_blocked(&ctx.request_id, client_ip, "rate_limit", 0, &[]);
                    ctx.blocked = true;
                    ctx.log_action = LogAction::Block;
                    ctx.log_reason = "rate_limit";
                    ctx.block_status = Some(429);
                    write_block_response(session, 429, "rate_limit", &ctx.request_id).await?;
                    return Ok(true);
                }
                TrafficVerdict::UriRateLimited => {
                    log_blocked(&ctx.request_id, client_ip, "uri_rate_limit", 0, &[]);
                    ctx.blocked = true;
                    ctx.log_action = LogAction::Block;
                    ctx.log_reason = "uri_rate_limit";
                    ctx.block_status = Some(429);
                    write_block_response(session, 429, "uri_rate_limit", &ctx.request_id).await?;
                    return Ok(true);
                }
                TrafficVerdict::ScopedRateLimited {
                    rule_id,
                    action,
                    ban_ttl_secs,
                } => {
                    match action {
                        RateLimitAction::Challenge if self.js_challenge.is_enabled() => {
                            let chal_cfg = self.js_challenge.settings();
                            let (token, _) = self.js_challenge.issue_challenge_token(
                                ip,
                                &host_key,
                                unix_now_secs(),
                            );
                            let redirect_target = session
                                .req_header()
                                .uri
                                .path_and_query()
                                .map(|pq| pq.as_str().to_owned())
                                .unwrap_or_else(|| req_path.clone());
                            ctx.blocked = true;
                            ctx.log_action = LogAction::Challenge;
                            ctx.log_reason = "scoped_rate_limit";
                            ctx.block_status = Some(403);
                            write_js_challenge_response(
                                session,
                                &chal_cfg,
                                &token,
                                &redirect_target,
                                &ctx.request_id,
                            )
                            .await?;
                            return Ok(true);
                        }
                        RateLimitAction::Ban => {
                            let ttl = ban_ttl_secs.map(std::time::Duration::from_secs);
                            self.guard.ban_temporarily(ip, ttl);
                        }
                        _ => {}
                    }
                    tracing::warn!(
                        request_id = %ctx.request_id,
                        client_ip = %ip,
                        rule_id = %rule_id,
                        reason = "scoped_rate_limit",
                        "request blocked by scoped rate limit"
                    );
                    ctx.blocked = true;
                    ctx.log_action = LogAction::Block;
                    ctx.log_reason = "scoped_rate_limit";
                    ctx.block_status = Some(429);
                    write_block_response(session, 429, "rate_limit", &ctx.request_id).await?;
                    return Ok(true);
                }
                TrafficVerdict::Allowlisted => true,
                TrafficVerdict::Allow => false,
            },
        };

        if self.js_challenge.is_enabled()
            && req_path == CHALLENGE_VERIFY_PATH
            && session
                .req_header()
                .method
                .as_str()
                .eq_ignore_ascii_case("POST")
        {
            ctx.blocked = true;
            let (ok, status, reason) = handle_challenge_submission(
                session,
                &self.js_challenge,
                client_ip,
                &host_key,
                ctx.is_https,
                &ctx.request_id,
            )
            .await?;
            ctx.log_action = if ok {
                LogAction::Challenge
            } else {
                LogAction::Block
            };
            ctx.log_reason = reason;
            ctx.block_status = Some(status);
            return Ok(true);
        }

        if !allowlisted {
            let fp_engine = self.engine.fingerprint_engine();
            if fp_engine.is_active() {
                match fp_engine.evaluate(&ja4h, &tls_profile) {
                    FingerprintAction::Block => {
                        log_blocked(&ctx.request_id, client_ip, "fingerprint_block", 0, &[]);
                        ctx.blocked = true;
                        ctx.log_action = LogAction::Block;
                        ctx.log_reason = "fingerprint_block";
                        ctx.block_status = Some(403);
                        write_block_response(session, 403, "fingerprint_block", &ctx.request_id)
                            .await?;
                        return Ok(true);
                    }
                    FingerprintAction::Challenge if self.js_challenge.is_enabled() => {
                        if let Some(ip) = client_ip {
                            let cookie = session
                                .req_header()
                                .headers
                                .get("cookie")
                                .and_then(|v| v.to_str().ok());
                            let now_unix = unix_now_secs();
                            if !self
                                .js_challenge
                                .has_valid_pass_cookie(cookie, ip, &host_key, now_unix)
                            {
                                let chal_cfg = self.js_challenge.settings();
                                let (token, _) = self
                                    .js_challenge
                                    .issue_challenge_token(ip, &host_key, now_unix);
                                let redirect_target = session
                                    .req_header()
                                    .uri
                                    .path_and_query()
                                    .map(|pq| pq.as_str().to_owned())
                                    .unwrap_or_else(|| req_path.clone());
                                ctx.blocked = true;
                                ctx.log_action = LogAction::Challenge;
                                ctx.log_reason = "fingerprint_challenge";
                                ctx.block_status = Some(403);
                                write_js_challenge_response(
                                    session,
                                    &chal_cfg,
                                    &token,
                                    &redirect_target,
                                    &ctx.request_id,
                                )
                                .await?;
                                return Ok(true);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        let host_route = raw_host
            .as_deref()
            .and_then(|host| self.routes.load().lookup_host_header(host));
        ctx.selected_path_route = host_route
            .as_deref()
            .and_then(|route| route.match_path_route(&req_path));
        ctx.host_route = host_route;
        ctx.request_origin = session
            .req_header()
            .headers
            .get("origin")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        if let Some(route) = ctx.host_route.as_ref().map(Arc::clone) {
            let pq = session
                .req_header()
                .uri
                .path_and_query()
                .map(|p| p.as_str().to_owned())
                .unwrap_or_else(|| req_path.clone());
            match route.host_type {
                HostType::Block404 => {
                    ctx.blocked = true;
                    ctx.log_action = LogAction::Block;
                    ctx.log_reason = "host_404";
                    ctx.block_status = Some(404);
                    write_block_response(session, 404, "not_found", &ctx.request_id).await?;
                    return Ok(true);
                }
                HostType::Redirect => {
                    let base = route
                        .redirect_to
                        .as_deref()
                        .unwrap_or("/")
                        .trim()
                        .trim_end_matches('/');
                    let location = if route.redirect_preserve_path {
                        format!("{base}{pq}")
                    } else {
                        route
                            .redirect_to
                            .as_deref()
                            .unwrap_or("/")
                            .trim()
                            .to_string()
                    };
                    let status = route.redirect_status;
                    let mut header = ResponseHeader::build(status, None)?;
                    header.insert_header("X-Request-Id", ctx.request_id.as_str())?;
                    header.insert_header("Location", location)?;
                    header.insert_header("Content-Length", "0")?;
                    header.insert_header("Cache-Control", "no-store")?;
                    ctx.blocked = true;
                    ctx.log_action = LogAction::Allow;
                    ctx.log_reason = "host_redirect";
                    ctx.block_status = Some(status);
                    session.set_keepalive(None);
                    session
                        .write_response_header(Box::new(header), true)
                        .await?;
                    return Ok(true);
                }
                HostType::Proxy => {
                    let effective_list_id = ctx
                        .selected_path_route
                        .and_then(|idx| route.path_routes.get(idx))
                        .and_then(|pr| pr.access_list_id.as_deref())
                        .or(route.access_list_id.as_deref());
                    if let Some(list_id) = effective_list_id {
                        let auth_header = session
                            .req_header()
                            .headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok());
                        match self
                            .access_lists
                            .load()
                            .evaluate(list_id, client_ip, auth_header)
                        {
                            AccessDecision::Allow { strip_auth_header } => {
                                ctx.strip_auth_header = strip_auth_header;
                            }
                            AccessDecision::DenyForbidden => {
                                ctx.blocked = true;
                                ctx.log_action = LogAction::Block;
                                ctx.log_reason = "access_list_ip";
                                ctx.block_status = Some(403);
                                write_block_response(
                                    session,
                                    403,
                                    "access_list_ip",
                                    &ctx.request_id,
                                )
                                .await?;
                                return Ok(true);
                            }
                            AccessDecision::ChallengeBasic { realm } => {
                                ctx.blocked = true;
                                ctx.log_action = LogAction::Block;
                                ctx.log_reason = "access_list_auth";
                                ctx.block_status = Some(401);
                                let accept = session
                                    .req_header()
                                    .headers
                                    .get("accept")
                                    .and_then(|v| v.to_str().ok());
                                let format = negotiate_format(accept);
                                let (body, content_type) = build_block_response(
                                    401,
                                    "access_list_auth",
                                    &ctx.request_id,
                                    format,
                                );
                                let body_bytes = body.into_bytes();
                                let mut header = ResponseHeader::build(401, None)?;
                                header.insert_header(
                                    "WWW-Authenticate",
                                    format!("Basic realm=\"{realm}\""),
                                )?;
                                header.insert_header("Content-Type", content_type)?;
                                header.insert_header(
                                    "Content-Length",
                                    body_bytes.len().to_string(),
                                )?;
                                header.insert_header("Cache-Control", "no-store")?;
                                header.insert_header("X-Request-Id", ctx.request_id.as_str())?;
                                if let Some(tp) = ctx.traceparent.as_deref() {
                                    header.insert_header("traceparent", tp)?;
                                }
                                let sec = self.engine.security_headers();
                                apply_security_headers(&mut header, &sec, ctx.is_https)?;
                                session.set_keepalive(None);
                                session
                                    .write_response_header(Box::new(header), false)
                                    .await?;
                                session
                                    .write_response_body(Some(Bytes::from(body_bytes)), true)
                                    .await?;
                                return Ok(true);
                            }
                        }
                    }
                    if route.force_https && !ctx.is_https {
                        let clean_host = raw_host
                            .as_deref()
                            .map(str::trim)
                            .unwrap_or(host_key.as_str());
                        let host_only = match clean_host.rsplit_once(':') {
                            Some((h, p))
                                if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) =>
                            {
                                h
                            }
                            _ => clean_host,
                        };
                        let status = if matches!(ctx.method.as_str(), "GET" | "HEAD") {
                            301
                        } else {
                            308
                        };
                        let location = format!("https://{host_only}{pq}");
                        let mut header = ResponseHeader::build(status, None)?;
                        header.insert_header("X-Request-Id", ctx.request_id.as_str())?;
                        header.insert_header("Location", location)?;
                        header.insert_header("Content-Length", "0")?;
                        header.insert_header("Cache-Control", "no-store")?;
                        ctx.blocked = true;
                        ctx.log_action = LogAction::Allow;
                        ctx.log_reason = "force_https";
                        ctx.block_status = Some(status);
                        session.set_keepalive(None);
                        session
                            .write_response_header(Box::new(header), true)
                            .await?;
                        return Ok(true);
                    }
                    if route.cors.enabled
                        && ctx.method.eq_ignore_ascii_case("OPTIONS")
                        && session
                            .req_header()
                            .headers
                            .get("access-control-request-method")
                            .is_some()
                        && let Some(origin) = ctx.request_origin.as_deref()
                        && let Some(allow_origin) = match_cors_origin(origin, &route.cors)
                    {
                        let mut header = ResponseHeader::build(204, None)?;
                        header.insert_header("X-Request-Id", ctx.request_id.as_str())?;
                        apply_cors_headers(&mut header, allow_origin, &route.cors, true)?;
                        header.insert_header("Content-Length", "0")?;
                        ctx.blocked = true;
                        ctx.log_action = LogAction::Allow;
                        ctx.log_reason = "cors_preflight";
                        ctx.block_status = Some(204);
                        session.set_keepalive(None);
                        session
                            .write_response_header(Box::new(header), true)
                            .await?;
                        return Ok(true);
                    }
                }
            }
        }
        ctx.max_request_body_bytes =
            effective_max_body_bytes(&self.engine, ctx.host_route.as_deref());

        let parsed_content_length = parse_content_length(session.req_header());
        match parsed_content_length {
            Some(Err(())) => {
                log_blocked(&ctx.request_id, client_ip, "invalid_content_length", 0, &[]);
                ctx.blocked = true;
                ctx.log_action = LogAction::Block;
                ctx.log_reason = "invalid_content_length";
                ctx.block_status = Some(400);
                write_block_response(session, 400, "invalid_content_length", &ctx.request_id)
                    .await?;
                return Ok(true);
            }
            Some(Ok(len)) if ctx.max_request_body_bytes.is_some_and(|max| len > max) => {
                log_blocked(&ctx.request_id, client_ip, "payload_too_large", 0, &[]);
                ctx.blocked = true;
                ctx.log_action = LogAction::Block;
                ctx.log_reason = "payload_too_large";
                ctx.block_status = Some(413);
                write_block_response(session, 413, "payload_too_large", &ctx.request_id).await?;
                return Ok(true);
            }
            _ => {}
        }

        let redirect_target = session
            .req_header()
            .uri
            .path_and_query()
            .map(|pq| pq.as_str().to_owned())
            .unwrap_or_else(|| req_path.clone());
        let cookie_header = session
            .req_header()
            .headers
            .get("cookie")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let now_unix = unix_now_secs();

        if !allowlisted && let Some(ip) = client_ip {
            let (country, geo_action) = self.geoip.evaluate(ip);
            ctx.country = country.clone();
            if geo_action == GeoIpAction::Block {
                let ip_text = client_ip_text(Some(ip));
                tracing::warn!(
                    request_id = %ctx.request_id,
                    client_ip = %ip_text,
                    country = country.as_deref().unwrap_or("unknown"),
                    reason = "geoip",
                    "request blocked by geoip policy"
                );
                ctx.blocked = true;
                ctx.log_action = LogAction::Block;
                ctx.log_reason = "geoip";
                ctx.block_status = Some(403);
                write_block_response(session, 403, "geoip", &ctx.request_id).await?;
                return Ok(true);
            }
            let pre_waf_challenge = geo_action == GeoIpAction::Challenge
                || ctx
                    .host_route
                    .as_ref()
                    .is_some_and(|route| route.challenge_enabled);
            if pre_waf_challenge
                && self.js_challenge.is_enabled()
                && !self.js_challenge.has_valid_pass_cookie(
                    cookie_header.as_deref(),
                    ip,
                    &host_key,
                    now_unix,
                )
            {
                let (token, _bits) = self
                    .js_challenge
                    .issue_challenge_token(ip, &host_key, now_unix);
                log_blocked(&ctx.request_id, Some(ip), "js_challenge", 0, &[]);
                ctx.blocked = true;
                ctx.log_action = LogAction::Challenge;
                ctx.log_reason = "js_challenge";
                ctx.block_status = Some(403);
                let chal_cfg = self.js_challenge.settings();
                write_js_challenge_response(
                    session,
                    &chal_cfg,
                    &token,
                    &redirect_target,
                    &ctx.request_id,
                )
                .await?;
                return Ok(true);
            }
        }

        let honeypot = self.engine.honeypot();
        let user_agent_header = session
            .req_header()
            .headers
            .get("user-agent")
            .and_then(|value| value.to_str().ok());
        if let Some(bot) = self.bots.evaluate(user_agent_header) {
            ctx.bot_category = Some(bot.category);
            ctx.bot_name = Some(bot.name.clone());
            if !allowlisted {
                match bot.action {
                    crate::state::BotAction::Allow => {}
                    crate::state::BotAction::Monitor => {
                        ctx.log_action = LogAction::Monitor;
                        ctx.log_reason = "bot_monitor";
                    }
                    crate::state::BotAction::Block => {
                        log_blocked(&ctx.request_id, client_ip, "bot", 0, &[]);
                        ctx.blocked = true;
                        ctx.log_action = LogAction::Block;
                        ctx.log_reason = "bot";
                        ctx.block_status = Some(403);
                        write_block_response(session, 403, "bot", &ctx.request_id).await?;
                        return Ok(true);
                    }
                    crate::state::BotAction::Challenge => {
                        if self.js_challenge.is_enabled()
                            && let Some(ip) = client_ip
                        {
                            if !self.js_challenge.has_valid_pass_cookie(
                                cookie_header.as_deref(),
                                ip,
                                &host_key,
                                now_unix,
                            ) {
                                let (token, _bits) = self
                                    .js_challenge
                                    .issue_challenge_token(ip, &host_key, now_unix);
                                log_blocked(&ctx.request_id, Some(ip), "bot_challenge", 0, &[]);
                                ctx.blocked = true;
                                ctx.log_action = LogAction::Challenge;
                                ctx.log_reason = "bot_challenge";
                                ctx.block_status = Some(403);
                                let chal_cfg = self.js_challenge.settings();
                                write_js_challenge_response(
                                    session,
                                    &chal_cfg,
                                    &token,
                                    &redirect_target,
                                    &ctx.request_id,
                                )
                                .await?;
                                return Ok(true);
                            }
                        } else {
                            log_blocked(&ctx.request_id, client_ip, "bot", 0, &[]);
                            ctx.blocked = true;
                            ctx.log_action = LogAction::Block;
                            ctx.log_reason = "bot";
                            ctx.block_status = Some(403);
                            write_block_response(session, 403, "bot", &ctx.request_id).await?;
                            return Ok(true);
                        }
                    }
                    crate::state::BotAction::Honeypot => {
                        if honeypot.enabled && engage_honeypot_target(ctx, &honeypot) {
                            ctx.log_action = LogAction::Honeypot;
                            ctx.log_reason = "bot_honeypot";
                            maybe_auto_blacklist(&self.guard, &honeypot, client_ip);
                            let ip = client_ip_text(client_ip);
                            tracing::warn!(
                                request_id = %ctx.request_id,
                                client_ip = %ip,
                                bot_name = %bot.name,
                                bot_category = bot.category.as_str(),
                                reason = "bot_honeypot",
                                action = "honeypot",
                                "request routed to honeypot by bot policy"
                            );
                        } else {
                            log_blocked(&ctx.request_id, client_ip, "bot", 0, &[]);
                            ctx.blocked = true;
                            ctx.log_action = LogAction::Block;
                            ctx.log_reason = "bot";
                            ctx.block_status = Some(403);
                            write_block_response(session, 403, "bot", &ctx.request_id).await?;
                            return Ok(true);
                        }
                    }
                }
            }
        }
        if !allowlisted
            && !ctx.route_to_honeypot
            && honeypot.enabled
            && honeypot_trap_matches(&req_path, &honeypot.trap_paths)
            && engage_honeypot_target(ctx, &honeypot)
        {
            ctx.log_action = LogAction::Honeypot;
            ctx.log_reason = "honeypot_trap";
            maybe_auto_blacklist(&self.guard, &honeypot, client_ip);
            let ip = client_ip_text(client_ip);
            tracing::warn!(
                request_id = %ctx.request_id,
                client_ip = %ip,
                reason = "honeypot_trap",
                action = "honeypot",
                auto_blacklisted = honeypot.auto_blacklist,
                "request routed to honeypot by trap path"
            );
        }
        let waf_enabled = ctx
            .host_route
            .as_ref()
            .map(|route| route.waf_enabled)
            .unwrap_or(true);
        ctx.waf_active = waf_enabled && !allowlisted;
        ctx.waf_engine = ctx
            .host_route
            .as_ref()
            .and_then(|route| route.waf_engine.clone());
        if ctx.waf_active && !ctx.route_to_honeypot {
            let content_type = session
                .req_header()
                .headers
                .get("content-type")
                .and_then(|value| value.to_str().ok());
            let (should_inspect, is_form, inspect_limit, verdict) = {
                let waf = self.active_waf(ctx);
                let (should_inspect, is_form) = waf.should_inspect_body(&req_path, content_type);
                let inspect_limit = should_inspect
                    .then(|| {
                        waf.body_inspection_limit_bytes()
                            .and_then(|n| usize::try_from(n).ok())
                    })
                    .flatten();
                let verdict = waf.inspect(session.req_header());
                (should_inspect, is_form, inspect_limit, verdict)
            };
            if should_inspect {
                ctx.body_inspect_limit = inspect_limit;
                ctx.body_is_form_urlencoded = is_form;
                ctx.body_content_type = content_type.map(str::to_owned);
            }
            ctx.risk_score = verdict.score;
            ctx.matched_rules = verdict.matched;
            if verdict.blocked {
                if honeypot.enabled
                    && honeypot.route_blocked_waf
                    && engage_honeypot_target(ctx, &honeypot)
                {
                    ctx.log_action = LogAction::Honeypot;
                    ctx.log_reason = "honeypot";
                    maybe_auto_blacklist(&self.guard, &honeypot, client_ip);
                    let ip = client_ip_text(client_ip);
                    let rules = rule_ids_text(&ctx.matched_rules);
                    tracing::warn!(
                        request_id = %ctx.request_id,
                        client_ip = %ip,
                        reason = "honeypot",
                        action = "honeypot",
                        risk_score = verdict.score,
                        matched_rules = %rules,
                        "request silently routed to honeypot"
                    );
                } else {
                    log_blocked(
                        &ctx.request_id,
                        client_ip,
                        "waf",
                        verdict.score,
                        &ctx.matched_rules,
                    );
                    ctx.blocked = true;
                    ctx.log_action = LogAction::Block;
                    ctx.log_reason = "waf";
                    ctx.block_status = Some(403);
                    write_block_response(session, 403, "waf", &ctx.request_id).await?;
                    return Ok(true);
                }
            }
            if !ctx.route_to_honeypot && verdict.would_block {
                ctx.log_action = LogAction::Monitor;
                ctx.log_reason = "waf_monitor";
                let ip = client_ip_text(client_ip);
                let rules = rule_ids_text(&ctx.matched_rules);
                tracing::warn!(
                    request_id = %ctx.request_id,
                    client_ip = %ip,
                    reason = "waf_monitor",
                    action = "monitor",
                    risk_score = verdict.score,
                    matched_rules = %rules,
                    "request flagged in monitor mode"
                );
            }

            if !ctx.route_to_honeypot
                && let Some(inspect_limit) = ctx.body_inspect_limit
                && !session.is_body_empty()
            {
                if ctx.request_body_encoding_unsupported {
                    log_blocked(
                        &ctx.request_id,
                        client_ip,
                        "invalid_content_encoding",
                        ctx.risk_score,
                        &ctx.matched_rules,
                    );
                    ctx.blocked = true;
                    ctx.log_action = LogAction::Block;
                    ctx.log_reason = "invalid_content_encoding";
                    ctx.block_status = Some(400);
                    write_block_response(session, 400, "invalid_content_encoding", &ctx.request_id)
                        .await?;
                    return Ok(true);
                }
                let pre_read_limit = inspect_limit.min(PINGORA_RETRY_BUFFER_LIMIT);
                let should_pre_read = match parsed_content_length {
                    Some(Ok(0)) => false,
                    Some(Ok(len)) => len <= pre_read_limit as u64,
                    None => true,
                    Some(Err(())) => false,
                };
                if should_pre_read {
                    session.enable_retry_buffering();
                    let mut pre_buf: Vec<u8> = Vec::new();
                    let mut pre_eof = false;
                    while pre_buf.len() < pre_read_limit {
                        match session.read_request_body().await? {
                            None => {
                                pre_eof = true;
                                break;
                            }
                            Some(chunk) => {
                                let next_len =
                                    (pre_buf.len() as u64).saturating_add(chunk.len() as u64);
                                if ctx.max_request_body_bytes.is_some_and(|max| next_len > max) {
                                    log_blocked(
                                        &ctx.request_id,
                                        client_ip,
                                        "payload_too_large",
                                        ctx.risk_score,
                                        &ctx.matched_rules,
                                    );
                                    ctx.blocked = true;
                                    ctx.log_action = LogAction::Block;
                                    ctx.log_reason = "payload_too_large";
                                    ctx.block_status = Some(413);
                                    write_block_response(
                                        session,
                                        413,
                                        "payload_too_large",
                                        &ctx.request_id,
                                    )
                                    .await?;
                                    return Ok(true);
                                }
                                pre_buf.extend_from_slice(&chunk);
                                if session.retry_buffer_truncated() {
                                    break;
                                }
                            }
                        }
                    }

                    ctx.body_inspected = true;
                    ctx.waf_pre_read_capture = Some(pre_buf.clone());
                    if !pre_buf.is_empty() {
                        let scan_bytes = match request_body_for_scan(
                            ctx.request_body_encoding,
                            &pre_buf,
                            inspect_limit,
                            pre_eof,
                        ) {
                            Some(bytes) => bytes,
                            None => {
                                log_blocked(
                                    &ctx.request_id,
                                    client_ip,
                                    "invalid_content_encoding",
                                    ctx.risk_score,
                                    &ctx.matched_rules,
                                );
                                ctx.blocked = true;
                                ctx.log_action = LogAction::Block;
                                ctx.log_reason = "invalid_content_encoding";
                                ctx.block_status = Some(400);
                                write_block_response(
                                    session,
                                    400,
                                    "invalid_content_encoding",
                                    &ctx.request_id,
                                )
                                .await?;
                                return Ok(true);
                            }
                        };
                        let body_verdict = self.active_waf(ctx).inspect_body_structured(
                            scan_bytes.as_ref(),
                            ctx.body_content_type.as_deref(),
                            ctx.risk_score,
                            &ctx.matched_rules,
                        );
                        ctx.risk_score = body_verdict.score;
                        ctx.matched_rules = body_verdict.matched;
                        if body_verdict.blocked {
                            if honeypot.enabled
                                && honeypot.route_blocked_waf
                                && engage_honeypot_target(ctx, &honeypot)
                            {
                                ctx.log_action = LogAction::Honeypot;
                                ctx.log_reason = "honeypot";
                                maybe_auto_blacklist(&self.guard, &honeypot, client_ip);
                                let ip = client_ip_text(client_ip);
                                let rules = rule_ids_text(&ctx.matched_rules);
                                tracing::warn!(
                                    request_id = %ctx.request_id,
                                    client_ip = %ip,
                                    reason = "honeypot",
                                    action = "honeypot",
                                    risk_score = ctx.risk_score,
                                    matched_rules = %rules,
                                    "request body silently routed to honeypot"
                                );
                            } else {
                                log_blocked(
                                    &ctx.request_id,
                                    client_ip,
                                    "waf_body",
                                    ctx.risk_score,
                                    &ctx.matched_rules,
                                );
                                ctx.blocked = true;
                                ctx.log_action = LogAction::Block;
                                ctx.log_reason = "waf_body";
                                ctx.block_status = Some(403);
                                write_block_response(session, 403, "waf", &ctx.request_id).await?;
                                return Ok(true);
                            }
                        }
                        if !ctx.route_to_honeypot && body_verdict.would_block {
                            ctx.log_action = LogAction::Monitor;
                            ctx.log_reason = "waf_monitor";
                            let ip = client_ip_text(client_ip);
                            let rules = rule_ids_text(&ctx.matched_rules);
                            tracing::warn!(
                                request_id = %ctx.request_id,
                                client_ip = %ip,
                                reason = "waf_monitor",
                                action = "monitor",
                                risk_score = body_verdict.score,
                                matched_rules = %rules,
                                "request body flagged in monitor mode"
                            );
                        }
                    }

                    if session.retry_buffer_truncated() {
                        ctx.pre_read_replay = Some(pre_buf);
                    }
                }
            }

            if !ctx.blocked
                && !ctx.route_to_honeypot
                && honeypot.enabled
                && honeypot
                    .score_threshold
                    .is_some_and(|threshold| ctx.risk_score >= threshold)
                && engage_honeypot_target(ctx, &honeypot)
            {
                ctx.log_action = LogAction::Honeypot;
                ctx.log_reason = "honeypot";
                maybe_auto_blacklist(&self.guard, &honeypot, client_ip);
                let ip = client_ip_text(client_ip);
                let rules = rule_ids_text(&ctx.matched_rules);
                tracing::warn!(
                    request_id = %ctx.request_id,
                    client_ip = %ip,
                    reason = "honeypot",
                    action = "honeypot",
                    risk_score = ctx.risk_score,
                    matched_rules = %rules,
                    "suspicious score silently routed to honeypot"
                );
            }

            if !ctx.blocked
                && !ctx.route_to_honeypot
                && self.js_challenge.should_challenge_score(ctx.risk_score)
                && let Some(ip) = client_ip
                && !self.js_challenge.has_valid_pass_cookie(
                    cookie_header.as_deref(),
                    ip,
                    &host_key,
                    now_unix,
                )
            {
                let (token, _bits) = self
                    .js_challenge
                    .issue_challenge_token(ip, &host_key, now_unix);
                log_blocked(
                    &ctx.request_id,
                    Some(ip),
                    "js_challenge_score",
                    ctx.risk_score,
                    &ctx.matched_rules,
                );
                ctx.blocked = true;
                ctx.log_action = LogAction::Challenge;
                ctx.log_reason = "js_challenge_score";
                ctx.block_status = Some(403);
                let chal_cfg = self.js_challenge.settings();
                write_js_challenge_response(
                    session,
                    &chal_cfg,
                    &token,
                    &redirect_target,
                    &ctx.request_id,
                )
                .await?;
                return Ok(true);
            }
        }
        if !ctx.route_to_honeypot
            && let Some(route) = ctx.host_route.as_ref().map(Arc::clone)
            && route.host_type == HostType::Proxy
        {
            match self.cache.is_request_cacheable(
                &ctx.method,
                route.cache_enabled,
                session.req_header(),
            ) {
                CacheCheck::Disabled => {}
                CacheCheck::Bypass => {
                    self.cache.record_bypass();
                    ctx.cache_status = Some("BYPASS");
                }
                CacheCheck::Eligible => {
                    let compression = self.engine.compression();
                    let enc_bucket = if compression.enabled {
                        let accept_enc = session
                            .req_header()
                            .headers
                            .get("accept-encoding")
                            .and_then(|v| v.to_str().ok());
                        match negotiate_compression(accept_enc, &compression) {
                            Some(crate::response::CompressionEncoding::Brotli) => "br",
                            Some(crate::response::CompressionEncoding::Gzip) => "gzip",
                            None => "identity",
                        }
                    } else {
                        "identity"
                    };
                    let pq = session
                        .req_header()
                        .uri
                        .path_and_query()
                        .map(|p| p.as_str())
                        .unwrap_or(req_path.as_str());
                    let key = ResponseCache::make_key(&ctx.method, &host_key, pq, enc_bucket);
                    if let Some((cached, age_secs)) = self.cache.get(&key) {
                        let mut header = ResponseHeader::build(cached.status, None)?;
                        for (name, value) in &cached.headers {
                            let lower = name.to_ascii_lowercase();
                            if matches!(
                                lower.as_str(),
                                "connection"
                                    | "keep-alive"
                                    | "transfer-encoding"
                                    | "content-length"
                                    | "x-rwaf-cache"
                                    | "age"
                                    | "x-request-id"
                                    | "traceparent"
                            ) {
                                continue;
                            }
                            let _ = header.insert_header(name.clone(), value.as_str());
                        }
                        header.insert_header("Content-Length", cached.body.len().to_string())?;
                        header.insert_header("X-Rwaf-Cache", "HIT")?;
                        header.insert_header("Age", age_secs.to_string())?;
                        header.insert_header("X-Request-Id", ctx.request_id.as_str())?;
                        if let Some(tp) = ctx.traceparent.as_deref() {
                            header.insert_header("traceparent", tp)?;
                        }
                        let sec = self.engine.security_headers();
                        apply_security_headers(&mut header, &sec, ctx.is_https)?;
                        apply_custom_response_headers(&mut header, &route.custom_headers)?;
                        if route.cors.enabled
                            && let Some(origin) = ctx.request_origin.as_deref()
                            && let Some(allow_origin) = match_cors_origin(origin, &route.cors)
                        {
                            apply_cors_headers(&mut header, allow_origin, &route.cors, false)?;
                        }
                        ctx.blocked = true;
                        ctx.log_action = LogAction::Allow;
                        ctx.log_reason = "cache_hit";
                        ctx.block_status = Some(cached.status);
                        ctx.cache_status = Some("HIT");
                        let is_head = ctx.method.eq_ignore_ascii_case("HEAD");
                        session.set_keepalive(None);
                        session
                            .write_response_header(Box::new(header), is_head)
                            .await?;
                        if !is_head {
                            session
                                .write_response_body(Some(Bytes::from(cached.body)), true)
                                .await?;
                        }
                        return Ok(true);
                    }
                    ctx.cache_status = Some("MISS");
                    ctx.cache_key = Some(key);
                    ctx.cache_host = Some(host_key.clone());
                    ctx.cache_path = Some(req_path.clone());
                }
            }
        }
        self.apply_icap_reqmod(session, ctx, allowlisted).await
    }

    async fn request_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        if let Some(mut replay) = ctx.pre_read_replay.take() {
            if let Some(existing) = body.take() {
                replay.extend_from_slice(&existing);
            }
            *body = Some(Bytes::from(replay));
        }
        if let Some(chunk) = body.as_ref()
            && exceed_body_limit(
                &mut ctx.body_bytes_received,
                chunk.len(),
                ctx.max_request_body_bytes,
            )
        {
            ctx.body_inspect_buf.clear();
            *body = None;
            log_blocked(
                &ctx.request_id,
                ctx.client_ip,
                "payload_too_large",
                ctx.risk_score,
                &ctx.matched_rules,
            );
            ctx.blocked = true;
            ctx.log_action = LogAction::Block;
            ctx.log_reason = "payload_too_large";
            ctx.block_status = Some(413);
            ctx.block_reason = Some("payload_too_large");
            return Err(Error::new(ErrorType::HTTPStatus(413)));
        }

        if ctx.waf_active
            && !ctx.body_inspected
            && !ctx.route_to_honeypot
            && let Some(limit) = ctx.body_inspect_limit
        {
            let incoming = body.take();
            let (ready, overflow) =
                buffer_body_chunk(&mut ctx.body_inspect_buf, incoming, limit, end_of_stream);
            let body_complete = end_of_stream && overflow.is_none();
            if !ready {
                // Empty slice tells Pingora not to forward anything yet without signaling EOF.
                *body = Some(Bytes::new());
                return Ok(());
            }

            ctx.body_inspected = true;
            if !ctx.body_inspect_buf.is_empty() {
                let scan_bytes = match request_body_for_scan(
                    ctx.request_body_encoding,
                    &ctx.body_inspect_buf,
                    limit,
                    body_complete,
                ) {
                    Some(bytes) => bytes,
                    None => {
                        ctx.body_inspect_buf.clear();
                        *body = None;
                        log_blocked(
                            &ctx.request_id,
                            ctx.client_ip,
                            "invalid_content_encoding",
                            ctx.risk_score,
                            &ctx.matched_rules,
                        );
                        ctx.blocked = true;
                        ctx.log_action = LogAction::Block;
                        ctx.log_reason = "invalid_content_encoding";
                        ctx.block_status = Some(400);
                        ctx.block_reason = Some("invalid_content_encoding");
                        return Err(Error::new(ErrorType::HTTPStatus(400)));
                    }
                };
                let verdict = self.active_waf(ctx).inspect_body_structured(
                    scan_bytes.as_ref(),
                    ctx.body_content_type.as_deref(),
                    ctx.risk_score,
                    &ctx.matched_rules,
                );
                ctx.risk_score = verdict.score;
                ctx.matched_rules = verdict.matched;
                if verdict.blocked {
                    ctx.body_inspect_buf.clear();
                    *body = None;
                    log_blocked(
                        &ctx.request_id,
                        ctx.client_ip,
                        "waf_body",
                        ctx.risk_score,
                        &ctx.matched_rules,
                    );
                    ctx.blocked = true;
                    ctx.log_action = LogAction::Block;
                    ctx.log_reason = "waf_body";
                    ctx.block_status = Some(403);
                    ctx.block_reason = Some("waf");
                    return Err(Error::new(ErrorType::HTTPStatus(403)));
                }
                if verdict.would_block {
                    ctx.log_action = LogAction::Monitor;
                    ctx.log_reason = "waf_monitor";
                    let ip = client_ip_text(ctx.client_ip);
                    let rules = rule_ids_text(&ctx.matched_rules);
                    tracing::warn!(
                        request_id = %ctx.request_id,
                        client_ip = %ip,
                        reason = "waf_monitor",
                        action = "monitor",
                        risk_score = verdict.score,
                        matched_rules = %rules,
                        "request body flagged in monitor mode"
                    );
                }
            }

            let mut flushed = std::mem::take(&mut ctx.body_inspect_buf);
            if let Some(tail) = overflow {
                flushed.extend_from_slice(&tail);
            }
            *body = if flushed.is_empty() {
                None
            } else {
                Some(Bytes::from(flushed))
            };
        }
        Ok(())
    }

    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &Error,
        ctx: &mut Self::CTX,
    ) -> FailToProxy
    where
        Self::CTX: Send + Sync,
    {
        if let Some(status) = ctx.block_status {
            if session.response_written().is_none()
                && let Err(err) = write_block_response(
                    session,
                    status,
                    ctx.block_reason.unwrap_or("blocked"),
                    &ctx.request_id,
                )
                .await
            {
                tracing::debug!(error = %err, request_id = %ctx.request_id, "failed to send block response");
            }
            return FailToProxy {
                error_code: status,
                can_reuse_downstream: false,
            };
        }

        let code = match e.etype() {
            ErrorType::HTTPStatus(code) => *code,
            _ => match e.esource() {
                ErrorSource::Upstream => 502,
                ErrorSource::Downstream => match e.etype() {
                    ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed => 0,
                    _ => 400,
                },
                ErrorSource::Internal | ErrorSource::Unset => 500,
            },
        };
        if code > 0 && session.response_written().is_none() {
            let cfg = self.engine.response_inspection();
            let result = if cfg.enabled && cfg.hide_upstream_errors {
                let security_headers = self.engine.security_headers();
                write_proxy_error_response(
                    session,
                    code,
                    &ctx.request_id,
                    ctx.is_https,
                    &security_headers,
                )
                .await
            } else {
                session.respond_error(code).await
            };
            if let Err(err) = result {
                tracing::debug!(
                    error = %err,
                    request_id = %ctx.request_id,
                    "failed to send error response to downstream"
                );
            }
        }
        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }

    fn fail_to_connect(
        &self,
        _session: &mut Session,
        peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut e: Box<Error>,
    ) -> Box<Error> {
        if !ctx.route_to_honeypot
            && let Some(route) = &ctx.host_route
            && let Some(idx) = ctx.selected_upstream
        {
            let pool = route.pool_for(ctx.selected_path_route);
            if ctx.active_conn_tracked
                && let Some(ep) = pool.upstreams.get(idx)
            {
                ep.dec_active();
                ctx.active_conn_tracked = false;
            }
            pool.mark_unhealthy(idx);
            if !ctx.tried_upstreams.contains(&idx) {
                ctx.tried_upstreams.push(idx);
            }
            if pool.has_untried_upstream(&ctx.tried_upstreams) {
                tracing::warn!(
                    request_id = %ctx.request_id,
                    host_id = %route.host_id,
                    failed_upstream = %peer._address,
                    error = %e,
                    "upstream connect failed; retrying next upstream"
                );
                e.set_retry(true);
            }
        }
        e
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        if let Some((scheme, host, port)) = &ctx.honeypot_target {
            ctx.selected_upstream = None;
            let tls = *scheme == UpstreamScheme::Https;
            let sni = if tls { host.clone() } else { String::new() };
            let mut peer = HttpPeer::new((host.as_str(), *port), tls, sni);
            let pool_cfg = self.engine.connection_pool();
            apply_connection_pool_options(&mut peer, &pool_cfg);
            return Ok(Box::new(peer));
        }
        if let Some(route) = &ctx.host_route {
            let pool = route.pool_for(ctx.selected_path_route);
            let (idx, endpoint) = pool.select_upstream_for_client(
                &ctx.tried_upstreams,
                ctx.client_ip,
                unix_now_secs(),
            );
            endpoint.inc_active();
            ctx.active_conn_tracked = true;
            ctx.selected_upstream = Some(idx);
            let pool_cfg = self.engine.connection_pool();
            let peer = configure_pool_peer(pool, endpoint, &pool_cfg);
            return Ok(Box::new(peer));
        }
        ctx.selected_upstream = None;
        let mut peer = HttpPeer::new(self.web_upstream, false, String::new());
        let pool_cfg = self.engine.connection_pool();
        apply_connection_pool_options(&mut peer, &pool_cfg);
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
        let existing_xff = joined_header_values(upstream_request, "x-forwarded-for");
        let req_headers_settings = self.engine.request_headers();
        sanitize_upstream_request_headers(
            upstream_request,
            &req_headers_settings,
            ctx.peer_trusted,
        );
        upstream_request.insert_header("X-Request-Id", ctx.request_id.as_str())?;
        if let Some(tp) = ctx.traceparent.as_deref() {
            upstream_request.insert_header("traceparent", tp)?;
        }
        if let Some(client_ip) = ctx.client_ip {
            upstream_request.insert_header("X-Real-IP", client_ip.to_string())?;
        }
        if let Some(xff) =
            build_forwarded_for(ctx.peer_ip, ctx.peer_trusted, existing_xff.as_deref())
        {
            upstream_request.insert_header("X-Forwarded-For", xff)?;
        }
        upstream_request.insert_header(
            "X-Forwarded-Proto",
            if ctx.is_https { "https" } else { "http" },
        )?;
        if let Some(host) = &ctx.original_host {
            upstream_request.insert_header("X-Forwarded-Host", host.as_str())?;
        }
        if !ctx.route_to_honeypot
            && let Some(route) = &ctx.host_route
        {
            if let Some(pr_idx) = ctx.selected_path_route
                && let Some(pr) = route.path_routes.get(pr_idx)
            {
                let pq = upstream_request
                    .uri
                    .path_and_query()
                    .map(|p| p.as_str().to_owned())
                    .unwrap_or_else(|| upstream_request.uri.path().to_owned());
                if let Some(rewritten) = pr.rewrite_uri(&pq)
                    && let Ok(new_uri) = rewritten.parse::<axum::http::Uri>()
                {
                    upstream_request.set_uri(new_uri);
                }
            }
            let pool = route.pool_for(ctx.selected_path_route);
            if let Some(host_override) = pool.upstream_host_header.as_deref() {
                let target_host = if host_override == "$upstream" {
                    ctx.selected_upstream
                        .and_then(|idx| pool.upstreams.get(idx))
                        .map(|ep| {
                            let default_port = if pool.scheme == UpstreamScheme::Https {
                                443
                            } else {
                                80
                            };
                            if ep.port == default_port {
                                ep.host.clone()
                            } else {
                                format!("{}:{}", ep.host, ep.port)
                            }
                        })
                } else {
                    Some(host_override.to_string())
                };
                if let Some(h) = target_host {
                    upstream_request.insert_header("Host", h)?;
                }
            }
            apply_custom_request_headers(upstream_request, &route.custom_headers)?;
        }
        if ctx.strip_auth_header {
            upstream_request.remove_header("authorization");
        }
        if ctx.route_to_honeypot {
            upstream_request.insert_header("X-Rwaf-Honeypot", "1")?;
            let reason = if ctx.log_reason.is_empty() {
                "honeypot"
            } else {
                ctx.log_reason
            };
            upstream_request.insert_header("X-Rwaf-Honeypot-Reason", reason)?;
        } else {
            upstream_request.remove_header("x-rwaf-honeypot");
            upstream_request.remove_header("x-rwaf-honeypot-reason");
        }
        Ok(())
    }

    async fn upstream_response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        let cfg = self.engine.response_inspection();
        let compression = self.engine.compression();
        let icap_cfg = self.icap.client_settings();
        let icap_respmod = icap_cfg.enabled && icap_cfg.response_modification;
        let status = upstream_response.status.as_u16();
        // Passive 5xx circuit breaker update.
        if !ctx.route_to_honeypot
            && let Some(route) = &ctx.host_route
            && let Some(idx) = ctx.selected_upstream
        {
            let pool = route.pool_for(ctx.selected_path_route);
            if let Some(ep) = pool.upstreams.get(idx) {
                if status >= 500 {
                    if let Some(max_fails) = pool.passive_max_fails {
                        ep.record_passive_failure(
                            max_fails,
                            pool.passive_fail_timeout_secs,
                            unix_now_secs(),
                        );
                    }
                } else {
                    ep.record_success();
                }
            }
        }
        if let Some(ip) = ctx.client_ip {
            let host_key = normalized_host_key(ctx.original_host.as_deref());
            if let Some((rule_id, ban_ttl)) =
                self.guard
                    .record_auth_failure(ip, &host_key, &ctx.req_path, &ctx.method, status)
            {
                tracing::warn!(
                    request_id = %ctx.request_id,
                    client_ip = %ip,
                    rule_id = %rule_id,
                    ban_ttl_secs = ban_ttl,
                    status,
                    "client temporarily banned by brute-force protection"
                );
            }
        }
        if ctx.cache_key.is_some() && !ctx.blocked && !ctx.method.eq_ignore_ascii_case("HEAD") {
            let host_ttl = ctx.host_route.as_ref().and_then(|r| r.cache_ttl_secs);
            let cache_cfg = self.cache.settings();
            let max_obj = usize::try_from(cache_cfg.max_object_bytes).unwrap_or(usize::MAX);
            let content_len_ok = upstream_response
                .headers
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok())
                .is_none_or(|len| len <= cache_cfg.max_object_bytes);
            if content_len_ok
                && let Some(ttl) =
                    self.cache
                        .compute_response_ttl(status, upstream_response, host_ttl)
            {
                ctx.cache_store_ttl = Some(ttl);
                ctx.cache_store_status = status;
                ctx.cache_store_active = true;
                ctx.cache_max_object_bytes = max_obj;
                ctx.cache_store_buf.clear();
            }
        }
        if !cfg.enabled && !icap_respmod && !compression.enabled {
            return Ok(());
        }
        let had_content_encoding = upstream_response
            .headers
            .get("content-encoding")
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .is_some_and(|value| !value.is_empty() && !value.eq_ignore_ascii_case("identity"));
        if cfg.enabled && cfg.hide_upstream_errors && status >= 500 {
            let accept = session
                .req_header()
                .headers
                .get("accept")
                .and_then(|value| value.to_str().ok());
            let format = negotiate_format(accept);
            let (body, content_type) =
                build_upstream_error_response(status, &ctx.request_id, format);
            ctx.response_hide_5xx = true;
            ctx.response_override_body = Some(Bytes::from(body));
            ctx.response_inspect_active = false;
            ctx.response_inspect_finished = false;
            ctx.response_inspect_buffer.clear();
            ctx.response_decode = None;
            if ctx.log_reason == "allow" || ctx.log_reason == "waf_monitor" {
                ctx.log_reason = "upstream_5xx";
            }
            for header in [
                "content-length",
                "content-encoding",
                "transfer-encoding",
                "content-range",
                "etag",
                "last-modified",
            ] {
                upstream_response.remove_header(header);
            }
            upstream_response.insert_header("content-type", content_type)?;
            upstream_response.insert_header("cache-control", "no-store")?;
            return Ok(());
        }
        if cfg.enabled
            && cfg.inspect_body_leaks
            && status != 204
            && status != 304
            && !ctx.method.eq_ignore_ascii_case("HEAD")
        {
            let content_type = upstream_response
                .headers
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            let media_type = content_type
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let content_match = cfg.content_types.iter().any(|pattern| {
                let p = pattern.trim().to_ascii_lowercase();
                if p.ends_with('/') {
                    media_type.starts_with(&p)
                } else {
                    media_type == p
                }
            });
            if content_match {
                let encoding_header = upstream_response
                    .headers
                    .get("content-encoding")
                    .and_then(|value| value.to_str().ok());
                match parse_response_encoding(encoding_header) {
                    Ok(None) => {
                        ctx.response_inspect_active = true;
                        ctx.response_inspect_finished = false;
                        ctx.response_inspect_buffer.clear();
                        ctx.response_decode = None;
                    }
                    Ok(Some(encoding)) => {
                        ctx.response_decode = Some(ResponseBodyDecoder::new(encoding));
                        ctx.response_inspect_active = true;
                        ctx.response_inspect_finished = false;
                        ctx.response_inspect_buffer.clear();
                        upstream_response.remove_header("content-encoding");
                        upstream_response.remove_header("content-length");
                    }
                    Err(_) => {
                        // Unsupported or stacked content encoding: skip
                        // inspection and leave the response untouched.
                    }
                }
            }
        }
        if icap_respmod
            && !ctx.response_hide_5xx
            && !had_content_encoding
            && ctx.response_decode.is_none()
            && status != 204
            && status != 304
            && !(100..200).contains(&status)
            && !ctx.method.eq_ignore_ascii_case("HEAD")
        {
            ctx.icap_response_head = Some(response_head_bytes(upstream_response));
            ctx.icap_response_active = true;
            ctx.icap_response_buffer.clear();
            upstream_response.remove_header("content-length");
        }
        // Optional on-the-fly response compression (also re-compresses bodies decoded for leak inspection).
        if compression.enabled
            && !ctx.response_hide_5xx
            && !ctx.icap_response_active
            && !ctx.method.eq_ignore_ascii_case("HEAD")
            && (200..300).contains(&status)
            && status != 204
            && status != 206
            && (!had_content_encoding || ctx.response_decode.is_some())
            && upstream_response.headers.get("content-range").is_none()
        {
            let no_transform = upstream_response
                .headers
                .get("cache-control")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.to_ascii_lowercase().contains("no-transform"));
            let length_ok = ctx.response_decode.is_some()
                || upstream_response
                    .headers
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .is_none_or(|len| len >= compression.min_bytes);
            let ct = upstream_response
                .headers
                .get("content-type")
                .and_then(|v| v.to_str().ok());
            let accept_enc = session
                .req_header()
                .headers
                .get("accept-encoding")
                .and_then(|v| v.to_str().ok());
            if !no_transform
                && length_ok
                && is_compressible_content_type(ct, &compression.content_types)
                && let Some(encoding) = negotiate_compression(accept_enc, &compression)
            {
                upstream_response.insert_header("Content-Encoding", encoding.header_value())?;
                upstream_response.append_header("Vary", "Accept-Encoding")?;
                upstream_response.remove_header("content-length");
                if let Some(etag) = upstream_response
                    .headers
                    .get("etag")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
                    && !etag.starts_with("W/")
                    && !etag.starts_with("w/")
                {
                    upstream_response.insert_header("ETag", format!("W/{etag}"))?;
                }
                ctx.response_encode = Some(ResponseBodyEncoder::new(encoding));
            }
        }
        Ok(())
    }

    fn response_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<std::time::Duration>>
    where
        Self::CTX: Send + Sync,
    {
        if ctx.response_hide_5xx {
            *body = ctx.response_override_body.take();
            return Ok(None);
        }
        if ctx.icap_response_active {
            let cfg = self.icap.client_settings();
            let max = usize::try_from(cfg.max_body_bytes).unwrap_or(usize::MAX);
            let incoming = body.take().map(|bytes| bytes.to_vec()).unwrap_or_default();
            if ctx
                .icap_response_buffer
                .len()
                .saturating_add(incoming.len())
                > max
            {
                ctx.icap_response_active = false;
                if cfg.fail_open {
                    let mut output = std::mem::take(&mut ctx.icap_response_buffer);
                    output.extend_from_slice(&incoming);
                    ctx.icap_response_head = None;
                    *body = if output.is_empty() {
                        None
                    } else {
                        Some(Bytes::from(output))
                    };
                    return Ok(None);
                }
                ctx.icap_response_head = None;
                ctx.icap_response_buffer.clear();
                ctx.log_action = LogAction::Block;
                ctx.log_reason = "icap_unavailable";
                let (error_body, _) = build_block_response(
                    503,
                    "icap_unavailable",
                    &ctx.request_id,
                    crate::response::ResponseFormat::Html,
                );
                *body = Some(Bytes::from(error_body));
                return Ok(None);
            }
            ctx.icap_response_buffer.extend_from_slice(&incoming);
            if !end_of_stream {
                *body = None;
                return Ok(None);
            }
            let original_body = std::mem::take(&mut ctx.icap_response_buffer);
            let head = ctx.icap_response_head.take().unwrap_or_default();
            let mut final_body = original_body.clone();
            let req_msg =
                crate::icap::request_message_from_header(session.req_header(), Vec::new());
            let resp_msg = if !head.is_empty() {
                crate::icap::HttpMessage::parse_head(&head, false, original_body.clone()).ok()
            } else {
                None
            };
            let outcome = match resp_msg {
                Some(resp_msg) => {
                    match crate::icap::exchange_icap_blocking(
                        &cfg,
                        IcapMethod::Respmod,
                        &req_msg,
                        Some(&resp_msg),
                    ) {
                        Ok(message) => crate::icap::interpret_respmod_response(message),
                        Err(err) => Err(err),
                    }
                }
                None => Err(crate::icap::IcapError::Invalid(
                    "missing response headers for ICAP RESPMOD".to_string(),
                )),
            };
            match outcome {
                Ok(IcapOutcome::Allow) => {}
                Ok(IcapOutcome::ReplaceResponse(modified)) => {
                    final_body = modified.body;
                    if ctx.log_action == LogAction::Allow {
                        ctx.log_action = LogAction::Monitor;
                    }
                    if ctx.log_reason == "allow" {
                        ctx.log_reason = "icap_response";
                    }
                }
                Ok(IcapOutcome::ReplaceRequest(_)) => {}
                Err(err) => {
                    tracing::warn!(
                        request_id = %ctx.request_id,
                        error = %err,
                        fail_open = cfg.fail_open,
                        "ICAP response inspection failed"
                    );
                    if !cfg.fail_open {
                        ctx.log_action = LogAction::Block;
                        ctx.log_reason = "icap_unavailable";
                        let (error_body, _) = build_block_response(
                            503,
                            "icap_unavailable",
                            &ctx.request_id,
                            crate::response::ResponseFormat::Html,
                        );
                        final_body = error_body.into_bytes();
                    }
                }
            }
            if ctx.response_inspect_active && !ctx.response_inspect_finished {
                let inspect_cfg = self.engine.response_inspection();
                let max_inspect =
                    usize::try_from(inspect_cfg.max_inspect_bytes).unwrap_or(usize::MAX);
                let mask = inspect_cfg.mode == ResponseInspectMode::Mask;
                let limit = final_body.len().min(max_inspect);
                if limit > 0 {
                    let mut prefix = final_body[..limit].to_vec();
                    let rules = self.engine.compiled_leak_rules();
                    let ids = inspect_response_body_leaks_with_rules(&mut prefix, mask, &rules);
                    if !ids.is_empty() {
                        self.record_response_leaks(ctx, &ids);
                        final_body[..limit].copy_from_slice(&prefix);
                    }
                }
            }
            ctx.response_inspect_active = false;
            ctx.response_inspect_finished = false;
            ctx.response_inspect_buffer.clear();
            ctx.response_decode = None;
            ctx.icap_response_active = false;
            *body = if final_body.is_empty() {
                None
            } else {
                Some(Bytes::from(final_body))
            };
            return Ok(None);
        }
        if !ctx.response_inspect_active && ctx.response_decode.is_none() {
            let mut out = if let Some(encoder) = ctx.response_encode.as_mut() {
                let incoming = body.take();
                let mut encoded = Vec::new();
                if let Some(chunk) = incoming.as_ref() {
                    encoded.extend_from_slice(&encoder.feed(chunk));
                }
                if end_of_stream && let Some(encoder) = ctx.response_encode.take() {
                    encoded.extend_from_slice(&encoder.finish());
                }
                encoded
            } else {
                body.take().map(|b| b.to_vec()).unwrap_or_default()
            };
            if ctx.cache_store_active {
                if ctx.cache_store_buf.len().saturating_add(out.len()) <= ctx.cache_max_object_bytes
                {
                    ctx.cache_store_buf.extend_from_slice(&out);
                } else {
                    ctx.cache_store_active = false;
                    ctx.cache_store_buf.clear();
                }
                if end_of_stream
                    && ctx.cache_store_active
                    && let (Some(key), Some(ttl)) =
                        (ctx.cache_key.take(), ctx.cache_store_ttl.take())
                {
                    let mut headers = std::mem::take(&mut ctx.cache_store_headers);
                    let data = std::mem::take(&mut ctx.cache_store_buf);
                    headers.push(("Content-Length".to_string(), data.len().to_string()));
                    let entry = CachedResponse::new(
                        ctx.cache_store_status,
                        headers,
                        data,
                        ctx.cache_host.take().unwrap_or_default(),
                        ctx.cache_path.take().unwrap_or_default(),
                        ttl,
                    );
                    self.cache.put(key, entry);
                    ctx.cache_store_active = false;
                }
            }
            *body = if out.is_empty() {
                None
            } else {
                Some(Bytes::from(std::mem::take(&mut out)))
            };
            return Ok(None);
        }
        let cfg = self.engine.response_inspection();
        let max = usize::try_from(cfg.max_inspect_bytes).unwrap_or(usize::MAX);
        let mask = cfg.mode == ResponseInspectMode::Mask;

        let incoming = body.take();
        let mut decoded = Vec::new();
        if let Some(decoder) = ctx.response_decode.as_mut() {
            if let Some(chunk) = incoming.as_ref() {
                decoded.extend_from_slice(&decoder.feed(chunk));
            } else if !end_of_stream {
                decoded.extend_from_slice(&decoder.feed(&[]));
            }
            if end_of_stream {
                decoded.extend_from_slice(&decoder.finish());
            }
        } else if let Some(chunk) = incoming {
            decoded.extend_from_slice(&chunk);
        }

        let mut output = Vec::new();
        if ctx.response_inspect_active && !ctx.response_inspect_finished {
            let remaining = max.saturating_sub(ctx.response_inspect_buffer.len());
            if decoded.len() <= remaining {
                ctx.response_inspect_buffer.extend_from_slice(&decoded);
                if end_of_stream {
                    self.finalize_response_leaks(ctx, mask);
                    output = std::mem::take(&mut ctx.response_inspect_buffer);
                    ctx.response_inspect_finished = true;
                    ctx.response_inspect_active = false;
                }
            } else {
                ctx.response_inspect_buffer
                    .extend_from_slice(&decoded[..remaining]);
                let remainder = decoded.split_off(remaining);
                self.finalize_response_leaks(ctx, mask);
                output.extend_from_slice(&ctx.response_inspect_buffer);
                ctx.response_inspect_buffer.clear();
                output.extend_from_slice(&remainder);
                ctx.response_inspect_finished = true;
                if ctx.response_decode.is_none() {
                    ctx.response_inspect_active = false;
                }
            }
        } else if ctx.response_inspect_finished {
            output.extend_from_slice(&decoded);
        }

        if end_of_stream {
            if ctx.response_inspect_active && !ctx.response_inspect_finished {
                self.finalize_response_leaks(ctx, mask);
                output.extend_from_slice(&std::mem::take(&mut ctx.response_inspect_buffer));
            }
            ctx.response_inspect_active = false;
            ctx.response_inspect_finished = false;
            ctx.response_decode = None;
        }

        if let Some(encoder) = ctx.response_encode.as_mut() {
            output = encoder.feed(&output);
        }
        if end_of_stream && let Some(encoder) = ctx.response_encode.take() {
            output.extend_from_slice(&encoder.finish());
        }

        if ctx.cache_store_active {
            if ctx.cache_store_buf.len().saturating_add(output.len()) <= ctx.cache_max_object_bytes
            {
                ctx.cache_store_buf.extend_from_slice(&output);
            } else {
                ctx.cache_store_active = false;
                ctx.cache_store_buf.clear();
            }
            if end_of_stream
                && ctx.cache_store_active
                && let (Some(key), Some(ttl)) = (ctx.cache_key.take(), ctx.cache_store_ttl.take())
            {
                let mut headers = std::mem::take(&mut ctx.cache_store_headers);
                let data = std::mem::take(&mut ctx.cache_store_buf);
                headers.push(("Content-Length".to_string(), data.len().to_string()));
                let entry = CachedResponse::new(
                    ctx.cache_store_status,
                    headers,
                    data,
                    ctx.cache_host.take().unwrap_or_default(),
                    ctx.cache_path.take().unwrap_or_default(),
                    ttl,
                );
                self.cache.put(key, entry);
                ctx.cache_store_active = false;
            }
        }

        *body = if output.is_empty() {
            None
        } else {
            Some(Bytes::from(output))
        };
        Ok(None)
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        upstream_response.insert_header("X-Request-Id", ctx.request_id.as_str())?;
        if let Some(tp) = ctx.traceparent.as_deref() {
            upstream_response.insert_header("traceparent", tp)?;
        }
        let security_headers = self.engine.security_headers();
        apply_security_headers(upstream_response, &security_headers, ctx.is_https)?;
        if !ctx.route_to_honeypot
            && let Some(route) = &ctx.host_route
        {
            apply_custom_response_headers(upstream_response, &route.custom_headers)?;
            if route.cors.enabled
                && let Some(origin) = ctx.request_origin.as_deref()
                && let Some(allow_origin) = match_cors_origin(origin, &route.cors)
            {
                apply_cors_headers(upstream_response, allow_origin, &route.cors, false)?;
            }
        }
        if let Some(cache_status) = ctx.cache_status {
            upstream_response.insert_header("X-Rwaf-Cache", cache_status)?;
        }
        if ctx.cache_store_active {
            ctx.cache_store_headers = upstream_response
                .headers
                .iter()
                .filter_map(|(name, value)| {
                    let lower = name.as_str().to_ascii_lowercase();
                    if matches!(
                        lower.as_str(),
                        "connection"
                            | "keep-alive"
                            | "transfer-encoding"
                            | "content-length"
                            | "x-rwaf-cache"
                            | "age"
                            | "x-request-id"
                            | "traceparent"
                    ) {
                        return None;
                    }
                    let val = value.to_str().ok()?;
                    Some((name.as_str().to_string(), val.to_string()))
                })
                .collect();
        }
        Ok(())
    }

    async fn logging(&self, session: &mut Session, error: Option<&Error>, ctx: &mut Self::CTX)
    where
        Self::CTX: Send + Sync,
    {
        if ctx.active_conn_tracked
            && let Some(route) = &ctx.host_route
            && let Some(idx) = ctx.selected_upstream
        {
            let pool = route.pool_for(ctx.selected_path_route);
            if let Some(ep) = pool.upstreams.get(idx) {
                ep.dec_active();
            }
            ctx.active_conn_tracked = false;
        }
        let ip = client_ip_text(ctx.client_ip);
        let status = session
            .response_written()
            .map(|header| header.status.as_u16())
            .or(ctx.block_status)
            .unwrap_or(0);
        let latency_ms = u32::try_from(ctx.started_at.elapsed().as_millis()).unwrap_or(u32::MAX);
        let reason = if error.is_some() && ctx.log_reason == "allow" {
            "upstream_error"
        } else {
            ctx.log_reason
        };
        let entry = LogEntry {
            id: 0,
            timestamp_unix: unix_now_secs(),
            request_id: ctx.request_id.clone(),
            client_ip: ip.clone(),
            country: ctx.country.clone(),
            method: ctx.method.clone(),
            host: ctx.original_host.clone().unwrap_or_default(),
            path: ctx.req_path.clone(),
            status,
            action: ctx.log_action,
            reason: reason.to_string(),
            risk_score: ctx.risk_score,
            matched_rules: ctx.matched_rules.iter().map(|r| r.id.to_string()).collect(),
            latency_ms,
            ja4h: ctx.ja4h.clone(),
            bot_category: ctx.bot_category.map(|c| c.as_str().to_string()),
            bot_name: ctx.bot_name.clone(),
        };
        let _ = self.logs.record(entry.clone());
        self.bots.observe(
            ctx.bot_category,
            ctx.bot_name.as_deref(),
            ctx.log_action,
            &ip,
            entry.timestamp_unix,
        );
        self.alerts.observe(&entry);
        self.syslog.send_request_log(&entry);
        if ctx.blocked {
            return;
        }
        tracing::info!(
            request_id = %ctx.request_id,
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
        let geoip = Arc::new(DynamicGeoIp::new(
            crate::geoip::GeoIpDb::empty(),
            &crate::state::GeoIpSettings::default(),
        ));
        let js_challenge = Arc::new(JsChallengeEngine::new(
            None,
            &crate::state::ChallengeSettings::default(),
        ));
        let logs = LogStore::in_memory(100);
        RwafProxy::new(
            waf,
            guard,
            routes,
            challenges,
            geoip,
            js_challenge,
            logs,
            Arc::new(crate::alerts::AlertManager::new(
                &crate::state::AlertingSettings::default(),
            )),
            Arc::new(crate::syslog::SyslogSink::new()),
            Arc::new(crate::icap::IcapService::new()),
            Arc::new(ResponseCache::new(&crate::state::CacheSettings::default())),
            Arc::new(BotEngine::new(&crate::state::BotSettings::default())),
            Arc::new(ArcSwap::from_pointee(AccessListTable::default())),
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
    fn allowlist_and_uri_rate_limit_decisions() {
        let guard = DynamicGuard::new(
            TrafficGuard::with_config(
                &["10.0.0.5/32".parse().unwrap()],
                &["10.0.0.0/24".parse().unwrap()],
                &[],
                100,
                100,
                Some(1),
                Some(1),
            )
            .unwrap(),
        );
        assert_eq!(
            pre_waf_request_decision(
                &guard,
                Some("10.0.0.5".parse().unwrap()),
                "a.test",
                "/login"
            ),
            TrafficDecision::Allowlist
        );
        assert_eq!(
            pre_waf_request_decision(
                &guard,
                Some("10.0.0.9".parse().unwrap()),
                "a.test",
                "/login"
            ),
            TrafficDecision::Blacklist
        );
        let client = "192.168.1.2".parse().unwrap();
        assert_eq!(
            pre_waf_request_decision(&guard, Some(client), "a.test", "/login"),
            TrafficDecision::Allow
        );
        assert_eq!(
            pre_waf_request_decision(&guard, Some(client), "a.test", "/login"),
            TrafficDecision::UriRateLimit
        );
        assert_eq!(
            pre_waf_request_decision(&guard, Some(client), "a.test", "/other"),
            TrafficDecision::Allow
        );
        assert_eq!(
            normalized_host_key(Some(" Example.COM:8080 ")),
            "example.com"
        );
        assert_eq!(normalized_host_key(None), "");
    }

    #[test]
    fn request_ids_are_unique_uuid_v4_per_request() {
        let proxy = test_proxy();
        let first = <RwafProxy as ProxyHttp>::new_ctx(&proxy);
        let second = <RwafProxy as ProxyHttp>::new_ctx(&proxy);
        assert_ne!(first.request_id, second.request_id);
        assert_eq!(first.request_id.len(), 36);
        assert_eq!(second.request_id.len(), 36);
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

    #[test]
    fn parse_content_length_validates_single_and_multiple_headers() {
        let req = RequestHeader::build("GET", b"/", None).unwrap();
        assert_eq!(parse_content_length(&req), None);

        let mut req = RequestHeader::build("POST", b"/", None).unwrap();
        req.insert_header("Content-Length", "128").unwrap();
        assert_eq!(parse_content_length(&req), Some(Ok(128)));

        let mut req = RequestHeader::build("POST", b"/", None).unwrap();
        req.append_header("Content-Length", "64").unwrap();
        req.append_header("Content-Length", "64").unwrap();
        assert_eq!(parse_content_length(&req), Some(Ok(64)));

        let mut req = RequestHeader::build("POST", b"/", None).unwrap();
        req.append_header("Content-Length", "64").unwrap();
        req.append_header("Content-Length", "128").unwrap();
        assert_eq!(parse_content_length(&req), Some(Err(())));

        let mut req = RequestHeader::build("POST", b"/", None).unwrap();
        req.insert_header("Content-Length", "not-a-number").unwrap();
        assert_eq!(parse_content_length(&req), Some(Err(())));
    }

    #[test]
    fn honeypot_trap_path_matching_handles_case_and_suffixes() {
        let traps = vec![
            "/.env".to_string(),
            "/wp-login.php".to_string(),
            "/.git/config".to_string(),
        ];
        assert!(honeypot_trap_matches("/.env", &traps));
        assert!(honeypot_trap_matches("/.ENV/", &traps));
        assert!(honeypot_trap_matches("/app/.env", &traps));
        assert!(honeypot_trap_matches("/%2eenv", &traps));
        assert!(honeypot_trap_matches("/a/../.env", &traps));
        assert!(honeypot_trap_matches("//.env", &traps));
        assert!(honeypot_trap_matches("/%2e%2e/.env", &traps));
        assert!(honeypot_trap_matches("/.env%00", &traps));
        assert!(honeypot_trap_matches("/app/.env%00", &traps));
        assert!(honeypot_trap_matches("/WP-Login.php", &traps));
        assert!(honeypot_trap_matches("/sub/.git/config", &traps));
        assert!(!honeypot_trap_matches("/", &traps));
        assert!(!honeypot_trap_matches("/app/env", &traps));
        assert!(!honeypot_trap_matches("/.env/extra", &traps));
        assert!(!honeypot_trap_matches("/login", &traps));
    }

    #[test]
    fn effective_max_body_bytes_prefers_host_override() {
        let engine = WafEngine::builtin(5).unwrap();
        assert_eq!(
            effective_max_body_bytes(&engine, None),
            Some(crate::state::DEFAULT_MAX_REQUEST_BODY_BYTES)
        );
        let state = crate::state::AppState {
            hosts: vec![
                crate::state::ProxyHost {
                    id: "h1".to_string(),
                    domains: vec!["a.test".to_string()],
                    scheme: UpstreamScheme::Http,
                    upstream_host: "127.0.0.1".to_string(),
                    upstream_port: 8080,
                    upstream_weight: 1,
                    upstream_http2: false,
                    extra_upstreams: Vec::new(),
                    connect_timeout_ms: None,
                    read_timeout_ms: None,
                    write_timeout_ms: None,
                    health_check_interval_secs: None,
                    health_check_http: None,
                    certificate_id: None,
                    waf_enabled: true,
                    challenge_enabled: false,
                    waf_policy: None,
                    enabled: true,
                    max_request_body_bytes: Some(512),
                    path_routes: Vec::new(),
                    upstream_tls: None,
                    host_type: HostType::Proxy,
                    force_https: false,
                    redirect_to: None,
                    redirect_status: crate::state::DEFAULT_REDIRECT_STATUS,
                    redirect_preserve_path: true,
                    upstream_host_header: None,
                    lb_algorithm: crate::state::LoadBalancingAlgorithm::WeightedRoundRobin,
                    passive_max_fails: None,
                    passive_fail_timeout_secs: None,
                    custom_headers: crate::state::CustomHeadersConfig::default(),
                    cors: crate::state::CorsConfig::default(),
                    cache_enabled: None,
                    cache_ttl_secs: None,
                    access_list_id: None,
                },
                crate::state::ProxyHost {
                    id: "h2".to_string(),
                    domains: vec!["b.test".to_string()],
                    scheme: UpstreamScheme::Http,
                    upstream_host: "127.0.0.1".to_string(),
                    upstream_port: 8080,
                    upstream_weight: 1,
                    upstream_http2: false,
                    extra_upstreams: Vec::new(),
                    connect_timeout_ms: None,
                    read_timeout_ms: None,
                    write_timeout_ms: None,
                    health_check_interval_secs: None,
                    health_check_http: None,
                    certificate_id: None,
                    waf_enabled: true,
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
                    lb_algorithm: crate::state::LoadBalancingAlgorithm::WeightedRoundRobin,
                    passive_max_fails: None,
                    passive_fail_timeout_secs: None,
                    custom_headers: crate::state::CustomHeadersConfig::default(),
                    cors: crate::state::CorsConfig::default(),
                    cache_enabled: None,
                    cache_ttl_secs: None,
                    access_list_id: None,
                },
            ],
            ..Default::default()
        };
        let table = RouteTable::from_state(&state);
        let route = table.lookup("a.test").unwrap();
        assert_eq!(effective_max_body_bytes(&engine, Some(&route)), Some(512));

        let inherit_route = table.lookup("b.test").unwrap();
        assert_eq!(
            effective_max_body_bytes(&engine, Some(&inherit_route)),
            Some(crate::state::DEFAULT_MAX_REQUEST_BODY_BYTES)
        );
    }

    #[test]
    fn build_forwarded_for_prevents_spoofing_from_untrusted_peers() {
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        let trusted: IpAddr = "10.0.0.2".parse().unwrap();

        assert_eq!(
            build_forwarded_for(Some(peer), false, Some("1.2.3.4")),
            Some("203.0.113.9".to_string())
        );
        assert_eq!(
            build_forwarded_for(Some(peer), false, None),
            Some("203.0.113.9".to_string())
        );
        assert_eq!(
            build_forwarded_for(Some(trusted), true, Some("198.51.100.7")),
            Some("198.51.100.7, 10.0.0.2".to_string())
        );
        assert_eq!(
            build_forwarded_for(Some(trusted), true, Some("   ")),
            Some("10.0.0.2".to_string())
        );
        assert_eq!(build_forwarded_for(None, true, Some("1.2.3.4")), None);
    }

    #[test]
    fn exceed_body_limit_tracks_streaming_total() {
        let mut received = 0u64;
        assert!(!exceed_body_limit(&mut received, 40, Some(100)));
        assert_eq!(received, 40);
        assert!(!exceed_body_limit(&mut received, 60, Some(100)));
        assert_eq!(received, 100);
        assert!(exceed_body_limit(&mut received, 1, Some(100)));
        assert_eq!(received, 101);

        let mut unlimited = 0u64;
        assert!(!exceed_body_limit(&mut unlimited, 1024, None));
    }

    #[test]
    fn buffer_body_chunk_reassembles_and_splits_overflow() {
        let mut buf = Vec::new();
        let (ready, overflow) = buffer_body_chunk(&mut buf, Some(Bytes::from("hello ")), 10, false);
        assert!(!ready);
        assert!(overflow.is_none());
        assert_eq!(buf, b"hello ");

        let (ready, overflow) = buffer_body_chunk(&mut buf, Some(Bytes::from("world!")), 10, false);
        assert!(ready);
        assert_eq!(buf, b"hello worl");
        assert_eq!(overflow, Some(Bytes::from("d!")));

        let mut short = Vec::new();
        let (ready, overflow) = buffer_body_chunk(&mut short, Some(Bytes::from("abc")), 10, true);
        assert!(ready);
        assert!(overflow.is_none());
        assert_eq!(short, b"abc");

        let (ready, overflow) = buffer_body_chunk(&mut short, None, 10, true);
        assert!(ready);
        assert!(overflow.is_none());
        assert_eq!(short, b"abc");
    }

    #[test]
    fn generate_request_id_produces_valid_unique_uuid_v4() {
        let a = generate_request_id();
        let b = generate_request_id();
        assert_ne!(a, b);
        for id in [&a, &b] {
            assert_eq!(id.len(), 36);
            let bytes = id.as_bytes();
            assert_eq!(bytes[8], b'-');
            assert_eq!(bytes[13], b'-');
            assert_eq!(bytes[14], b'4');
            assert_eq!(bytes[18], b'-');
            assert!(matches!(bytes[19], b'8' | b'9' | b'a' | b'b'));
            assert_eq!(bytes[23], b'-');
            assert!(
                id.bytes()
                    .enumerate()
                    .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
            );
        }
    }

    #[test]
    fn build_or_continue_traceparent_generates_and_continues_w3c_traces() {
        let fresh = build_or_continue_traceparent(None);
        let parts: Vec<&str> = fresh.split('-').collect();
        assert_eq!(parts.len(), 4, "tp={fresh}");
        assert_eq!(parts[0], "00");
        assert_eq!(parts[1].len(), 32);
        assert_eq!(parts[2].len(), 16);
        assert_eq!(parts[3], "01");

        let incoming = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00";
        let cont = build_or_continue_traceparent(Some(incoming));
        let cparts: Vec<&str> = cont.split('-').collect();
        assert_eq!(cparts[1], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_ne!(cparts[2], "00f067aa0ba902b7");
        assert_eq!(cparts[3], "00");

        let invalid = build_or_continue_traceparent(Some(
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
        ));
        assert_ne!(&invalid[3..35], "00000000000000000000000000000000");
    }

    #[test]
    fn configure_pool_peer_wires_http2_and_insecure_skip_verify() {
        let mut h = crate::state::ProxyHost {
            id: "h2".to_string(),
            domains: vec!["grpc.test".to_string()],
            scheme: UpstreamScheme::Https,
            upstream_host: "127.0.0.1".to_string(),
            upstream_port: 8443,
            extra_upstreams: Vec::new(),
            connect_timeout_ms: None,
            read_timeout_ms: None,
            write_timeout_ms: None,
            health_check_interval_secs: None,
            health_check_http: None,
            certificate_id: None,
            waf_enabled: true,
            challenge_enabled: false,
            waf_policy: None,
            enabled: true,
            max_request_body_bytes: None,
            path_routes: Vec::new(),
            upstream_tls: Some(crate::state::UpstreamTlsConfig {
                insecure_skip_verify: true,
                ..Default::default()
            }),
            upstream_weight: 1,
            upstream_http2: true,
            host_type: HostType::Proxy,
            force_https: false,
            redirect_to: None,
            redirect_status: crate::state::DEFAULT_REDIRECT_STATUS,
            redirect_preserve_path: true,
            upstream_host_header: None,
            lb_algorithm: crate::state::LoadBalancingAlgorithm::WeightedRoundRobin,
            passive_max_fails: None,
            passive_fail_timeout_secs: None,
            custom_headers: crate::state::CustomHeadersConfig::default(),
            cors: crate::state::CorsConfig::default(),
            cache_enabled: None,
            cache_ttl_secs: None,
            access_list_id: None,
        };
        let state = crate::state::AppState {
            hosts: vec![h.clone()],
            ..Default::default()
        };
        let table = RouteTable::try_from_state(&state).unwrap();
        let route = table.lookup("grpc.test").unwrap();
        let peer = configure_pool_peer(
            &route.default_pool,
            &route.default_pool.upstreams[0],
            &ConnectionPoolSettings::default(),
        );
        assert_eq!(peer.options.alpn, pingora::protocols::ALPN::H2);
        assert!(!peer.options.verify_cert);
        assert!(!peer.options.verify_hostname);

        h.upstream_http2 = false;
        let state_h1 = crate::state::AppState {
            hosts: vec![h],
            ..Default::default()
        };
        let table_h1 = RouteTable::try_from_state(&state_h1).unwrap();
        let route_h1 = table_h1.lookup("grpc.test").unwrap();
        let peer_h1 = configure_pool_peer(
            &route_h1.default_pool,
            &route_h1.default_pool.upstreams[0],
            &ConnectionPoolSettings::default(),
        );
        assert_eq!(peer_h1.options.alpn, pingora::protocols::ALPN::H1);
    }

    #[test]
    fn joined_header_values_concatenates_repeated_xff_headers() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.append_header("X-Forwarded-For", "1.2.3.4").unwrap();
        req.append_header("X-Forwarded-For", " 5.6.7.8 ").unwrap();
        assert_eq!(
            joined_header_values(&req, "x-forwarded-for").as_deref(),
            Some("1.2.3.4, 5.6.7.8")
        );
    }
}
