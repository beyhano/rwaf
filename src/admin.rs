// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::certs::{
    CertsError, build_certified_key, domain_covered, parse_cert_domains, parse_cert_expiry,
};
use crate::feeds;
use crate::logs::{LogAction, LogQuery, entries_to_csv};
use crate::runtime::{Runtime, RuntimeError};
use crate::state::{
    AccessList, AccessListAuthUser, AccessListClientRule, AcmeChallengeType, AcmeDnsProviderConfig,
    AcmeSettings, AdminAccount, AdminRole, CertSource, CertStatus, CertificateRecord, CorsConfig,
    CustomHeadersConfig, DEFAULT_REDIRECT_STATUS, DnsProviderKind, HostType, HostWafPolicy,
    HttpHealthCheckConfig, LoadBalancingAlgorithm, PathRoute, ProxyHost, UpstreamScheme,
    UpstreamTarget, UpstreamTlsConfig, WafSettings, default_upstream_weight, normalize_domain,
    normalize_path_prefix,
};
use crate::update::{UpdateError, UpdateResult, UpdateStatus};
use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use dashmap::DashMap;
use governor::clock::DefaultClock;
use governor::state::keyed::DashMapStateStore;
use governor::{Quota, RateLimiter};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

const SESSION_COOKIE: &str = "rwaf_session";
const CSRF_HEADER: &str = "x-csrf-token";
const LOGIN_ATTEMPTS_PER_MINUTE: u32 = 5;
const MIN_PASSWORD_CHARS: usize = 8;
const MAX_PASSWORD_BYTES: usize = 256;
const SESSION_TTL_SECS: i64 = 12 * 3600;
const MAX_ACTIVE_SESSIONS: usize = 128;
const MAX_AUDIT_ENTRIES: usize = 500;

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEntry {
    pub timestamp_unix: i64,
    pub username: String,
    pub action: String,
    pub target: String,
    pub detail: String,
}

#[derive(Debug, Default)]
struct AuditLog {
    entries: Mutex<VecDeque<AuditEntry>>,
}

impl AuditLog {
    fn record(
        &self,
        username: impl Into<String>,
        action: impl Into<String>,
        target: impl Into<String>,
        detail: impl Into<String>,
    ) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.len() >= MAX_AUDIT_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(AuditEntry {
            timestamp_unix: now_unix_secs(),
            username: username.into(),
            action: action.into(),
            target: target.into(),
            detail: detail.into(),
        });
    }

    fn list_newest_first(&self) -> Vec<AuditEntry> {
        let guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.iter().rev().cloned().collect()
    }
}

type LoginLimiter = RateLimiter<IpAddr, DashMapStateStore<IpAddr>, DefaultClock>;

type IssuanceSpawner = Arc<dyn Fn(Arc<Runtime>, String) + Send + Sync>;
type UpdateCheckFn = Arc<dyn Fn() -> UpdateStatus + Send + Sync>;
type UpdateApplyFn = Arc<dyn Fn() -> Result<UpdateResult, UpdateError> + Send + Sync>;
type RestartTrigger = Arc<dyn Fn() + Send + Sync>;

#[derive(Debug, Clone)]
pub struct Session {
    pub username: String,
    pub role: AdminRole,
    pub csrf_token: String,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
}

#[derive(Debug, Default)]
struct SessionStore {
    sessions: DashMap<String, Session>,
}

impl SessionStore {
    fn insert(&self, token: String, session: Session) {
        let now = now_unix_secs();
        if self.sessions.len() >= MAX_ACTIVE_SESSIONS && !self.sessions.contains_key(&token) {
            self.sessions.retain(|_, s| s.expires_at_unix > now);
            if self.sessions.len() >= MAX_ACTIVE_SESSIONS {
                let oldest = self
                    .sessions
                    .iter()
                    .min_by_key(|entry| entry.value().created_at_unix)
                    .map(|entry| entry.key().clone());
                if let Some(key) = oldest {
                    self.sessions.remove(&key);
                }
            }
        }
        self.sessions.insert(token, session);
    }

    fn get(&self, token: &str) -> Option<Session> {
        let session = self
            .sessions
            .get(token)
            .map(|entry| entry.value().clone())?;
        if now_unix_secs() >= session.expires_at_unix {
            self.sessions.remove(token);
            return None;
        }
        Some(session)
    }

    fn remove(&self, token: &str) -> Option<Session> {
        self.sessions.remove(token).map(|(_, session)| session)
    }

    fn retain_user_token(&self, username: &str, keep_token: &str) {
        self.sessions
            .retain(|k, s| s.username != username || k == keep_token);
    }

    fn remove_user_sessions(&self, username: &str) {
        self.sessions.retain(|_, s| s.username != username);
    }
}

pub struct AdminState {
    pub runtime: Arc<Runtime>,
    sessions: Arc<SessionStore>,
    audit: Arc<AuditLog>,
    login_limiter: LoginLimiter,
    issuance_spawner: IssuanceSpawner,
    update_lock: tokio::sync::Mutex<()>,
    update_check: UpdateCheckFn,
    update_apply: UpdateApplyFn,
    restart_trigger: Option<RestartTrigger>,
}

impl AdminState {
    pub fn new(runtime: Arc<Runtime>) -> Self {
        Self::with_fns(
            runtime,
            Arc::new(crate::acme::spawn_issuance),
            Arc::new(crate::update::check_status),
            Arc::new(crate::update::apply_update),
        )
    }

    fn with_fns(
        runtime: Arc<Runtime>,
        issuance_spawner: IssuanceSpawner,
        update_check: UpdateCheckFn,
        update_apply: UpdateApplyFn,
    ) -> Self {
        let attempts = NonZeroU32::new(LOGIN_ATTEMPTS_PER_MINUTE).unwrap_or(NonZeroU32::MIN);
        let quota = Quota::per_minute(attempts);
        let login_limiter: LoginLimiter = RateLimiter::dashmap(quota);
        Self {
            runtime,
            sessions: Arc::new(SessionStore::default()),
            audit: Arc::new(AuditLog::default()),
            login_limiter,
            issuance_spawner,
            update_lock: tokio::sync::Mutex::new(()),
            update_check,
            update_apply,
            restart_trigger: None,
        }
    }

    /// Registers a callback invoked after a successful self-update to request a
    /// managed service restart (for supervisors configured to respawn rwaf).
    pub fn with_restart_trigger(mut self, trigger: impl Fn() + Send + Sync + 'static) -> Self {
        self.restart_trigger = Some(Arc::new(trigger));
        self
    }

    #[cfg(test)]
    fn with_issuance_spawner(runtime: Arc<Runtime>, issuance_spawner: IssuanceSpawner) -> Self {
        Self::with_fns(
            runtime,
            issuance_spawner,
            Arc::new(crate::update::check_status),
            Arc::new(crate::update::apply_update),
        )
    }

    #[cfg(test)]
    fn with_update_fns(
        runtime: Arc<Runtime>,
        update_check: UpdateCheckFn,
        update_apply: UpdateApplyFn,
    ) -> Self {
        Self::with_fns(
            runtime,
            Arc::new(crate::acme::spawn_issuance),
            update_check,
            update_apply,
        )
    }
}

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized")
    }

    pub fn invalid_credentials() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "invalid credentials")
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    pub fn too_many_requests() -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "too many login attempts")
    }

    pub fn internal(context: &str, detail: impl fmt::Display) -> Self {
        tracing::error!(error = %detail, context, "admin api internal error");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let high = HEX_DIGITS
            .get(usize::from(byte >> 4))
            .copied()
            .unwrap_or(b'0');
        let low = HEX_DIGITS
            .get(usize::from(byte & 0x0f))
            .copied()
            .unwrap_or(b'0');
        out.push(char::from(high));
        out.push(char::from(low));
    }
    out
}

fn random_hex<const N: usize>() -> Result<String, ApiError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes)
        .map_err(|err| ApiError::internal("failed to generate random token", err))?;
    Ok(hex_encode(&bytes))
}

fn random_token() -> Result<String, ApiError> {
    random_hex::<32>()
}

fn random_id() -> Result<String, ApiError> {
    random_hex::<16>()
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Hashes an admin password with Argon2 default parameters and returns its PHC
/// string representation.
pub fn hash_password(password: &str) -> Result<String, ApiError> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|err| ApiError::internal("failed to hash password", err))
}

/// Verifies a password against a stored Argon2 PHC string. Malformed hashes
/// simply fail verification.
pub fn verify_password(password: &str, password_hash: &str) -> bool {
    match PasswordHash::new(password_hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

fn session_token_from_headers(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(COOKIE) {
        let Ok(cookie_header) = value.to_str() else {
            continue;
        };
        for pair in cookie_header.split(';') {
            let Some((name, value)) = pair.trim().split_once('=') else {
                continue;
            };
            if name.trim() == SESSION_COOKIE {
                let token = value.trim();
                if !token.is_empty() {
                    return Some(token.to_string());
                }
            }
        }
    }
    None
}

fn request_is_https(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("https"))
}

fn session_cookie(token: &str, is_https: bool) -> String {
    let secure = if is_https { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL_SECS}{secure}"
    )
}

fn cleared_session_cookie(is_https: bool) -> String {
    let secure = if is_https { "; Secure" } else { "" };
    format!("{SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure}")
}

fn set_cookie_header(response: &mut Response, cookie: String) -> Result<(), ApiError> {
    let value = HeaderValue::from_str(&cookie)
        .map_err(|err| ApiError::internal("invalid session cookie header", err))?;
    response.headers_mut().insert(SET_COOKIE, value);
    Ok(())
}

fn lookup_session(state: &AdminState, headers: &HeaderMap) -> Option<Session> {
    let token = session_token_from_headers(headers)?;
    state.sessions.get(&token)
}

/// Requires a valid session cookie and returns the raw session token together
/// with a copy of the session metadata.
pub(crate) fn require_session(
    state: &AdminState,
    headers: &HeaderMap,
) -> Result<(String, Session), ApiError> {
    let token = session_token_from_headers(headers).ok_or_else(ApiError::unauthorized)?;
    let session = state
        .sessions
        .get(&token)
        .ok_or_else(ApiError::unauthorized)?;
    Ok((token, session))
}

/// Requires the `X-CSRF-Token` header to match the session's CSRF token.
pub(crate) fn require_csrf(headers: &HeaderMap, session: &Session) -> Result<(), ApiError> {
    let provided = headers
        .get(CSRF_HEADER)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| ApiError::forbidden("missing csrf token"))?;
    if !constant_time_eq(provided, &session.csrf_token) {
        return Err(ApiError::forbidden("invalid csrf token"));
    }
    Ok(())
}

fn create_session(
    state: &AdminState,
    username: String,
    role: AdminRole,
) -> Result<(String, Session), ApiError> {
    let token = random_token()?;
    let csrf_token = random_token()?;
    let now = now_unix_secs();
    let session = Session {
        username,
        role,
        csrf_token,
        created_at_unix: now,
        expires_at_unix: now.saturating_add(SESSION_TTL_SECS),
    };
    state.sessions.insert(token.clone(), session.clone());
    Ok((token, session))
}

fn session_json_response(
    state: &AdminState,
    username: String,
    role: AdminRole,
    status: StatusCode,
    is_https: bool,
) -> Result<Response, ApiError> {
    let (token, session) = create_session(state, username, role)?;
    let mut response = (
        status,
        Json(json!({
            "username": session.username,
            "role": session.role,
            "csrf_token": session.csrf_token,
        })),
    )
        .into_response();
    set_cookie_header(&mut response, session_cookie(&token, is_https))?;
    Ok(response)
}

fn parse_json<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    match payload {
        Ok(Json(value)) => Ok(value),
        Err(err) => {
            tracing::debug!(error = %err, "rejected invalid admin api payload");
            Err(ApiError::bad_request("invalid request body"))
        }
    }
}

fn map_runtime_error(err: RuntimeError) -> ApiError {
    match err {
        RuntimeError::State(state_err) => ApiError::bad_request(state_err.to_string()),
        RuntimeError::Certs(certs_err) => ApiError::bad_request(certs_err.to_string()),
        RuntimeError::Waf(waf_err) => ApiError::bad_request(waf_err.to_string()),
        RuntimeError::Guard(guard_err) => ApiError::bad_request(guard_err.to_string()),
        RuntimeError::GeoIp(geoip_err) => ApiError::bad_request(geoip_err.to_string()),
        RuntimeError::NotFound(message) => ApiError::not_found(message),
        RuntimeError::Conflict(message) => ApiError::conflict(message),
        RuntimeError::Store(store_err) => {
            ApiError::internal("failed to persist runtime state", store_err)
        }
    }
}

fn map_certs_error(err: CertsError) -> ApiError {
    ApiError::bad_request(err.to_string())
}

fn map_update_error(err: UpdateError) -> ApiError {
    match err {
        UpdateError::UnsupportedPlatform(message) | UpdateError::NoAsset(message) => {
            ApiError::new(StatusCode::BAD_REQUEST, message)
        }
        UpdateError::Http(message) | UpdateError::Json(message) => {
            ApiError::new(StatusCode::BAD_GATEWAY, message)
        }
        UpdateError::Archive(message) => {
            tracing::error!(error = %message, "update archive rejected");
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, message)
        }
        UpdateError::Replace(message) => {
            tracing::error!(error = %message, "update binary replacement failed");
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, message)
        }
        UpdateError::CurrentExe(message) => {
            tracing::error!(error = %message, "update executable resolution failed");
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, message)
        }
        UpdateError::Io(err) => ApiError::internal("update filesystem operation failed", err),
    }
}

fn require_role(
    state: &AdminState,
    headers: &HeaderMap,
    min_role: AdminRole,
) -> Result<(String, Session), ApiError> {
    let (token, session) = require_session(state, headers)?;
    if session.role < min_role {
        return Err(ApiError::forbidden(
            "insufficient permissions for this operation",
        ));
    }
    Ok((token, session))
}

fn require_mutation_role(
    state: &AdminState,
    headers: &HeaderMap,
    min_role: AdminRole,
) -> Result<(String, Session), ApiError> {
    let (token, session) = require_session(state, headers)?;
    require_csrf(headers, &session)?;
    if session.role < min_role {
        return Err(ApiError::forbidden(
            "insufficient permissions for this operation",
        ));
    }
    Ok((token, session))
}

fn require_admin(state: &AdminState, headers: &HeaderMap) -> Result<(), ApiError> {
    let _ = require_role(state, headers, AdminRole::Viewer)?;
    Ok(())
}

fn require_admin_mutation(
    state: &AdminState,
    headers: &HeaderMap,
) -> Result<(String, Session), ApiError> {
    require_mutation_role(state, headers, AdminRole::Operator)
}

fn normalize_domains(domains: Vec<String>) -> Vec<String> {
    domains
        .into_iter()
        .map(|domain| normalize_domain(&domain))
        .collect()
}

fn default_waf_enabled() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct SetupRequest {
    username: String,
    password: String,
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

fn default_redirect_status_api() -> u16 {
    DEFAULT_REDIRECT_STATUS
}

#[derive(Debug, Deserialize)]
struct HostInput {
    domains: Vec<String>,
    #[serde(default)]
    host_type: HostType,
    #[serde(default)]
    force_https: bool,
    #[serde(default)]
    redirect_to: Option<String>,
    #[serde(default = "default_redirect_status_api")]
    redirect_status: u16,
    #[serde(default = "default_waf_enabled")]
    redirect_preserve_path: bool,
    #[serde(default)]
    scheme: UpstreamScheme,
    #[serde(default)]
    upstream_host: String,
    #[serde(default)]
    upstream_port: u16,
    #[serde(default = "default_upstream_weight")]
    upstream_weight: u32,
    #[serde(default)]
    upstream_http2: bool,
    #[serde(default)]
    upstream_host_header: Option<String>,
    #[serde(default)]
    lb_algorithm: LoadBalancingAlgorithm,
    #[serde(default)]
    passive_max_fails: Option<u32>,
    #[serde(default)]
    passive_fail_timeout_secs: Option<u64>,
    #[serde(default)]
    extra_upstreams: Vec<UpstreamTarget>,
    #[serde(default)]
    connect_timeout_ms: Option<u64>,
    #[serde(default)]
    read_timeout_ms: Option<u64>,
    #[serde(default)]
    write_timeout_ms: Option<u64>,
    #[serde(default)]
    health_check_interval_secs: Option<u64>,
    #[serde(default)]
    health_check_http: Option<HttpHealthCheckConfig>,
    #[serde(default)]
    certificate_id: Option<String>,
    #[serde(default = "default_waf_enabled")]
    waf_enabled: bool,
    #[serde(default)]
    challenge_enabled: bool,
    #[serde(default)]
    waf_policy: Option<HostWafPolicy>,
    #[serde(default = "default_waf_enabled")]
    enabled: bool,
    #[serde(default)]
    max_request_body_bytes: Option<u64>,
    #[serde(default)]
    path_routes: Vec<PathRoute>,
    #[serde(default)]
    upstream_tls: Option<UpstreamTlsConfig>,
    #[serde(default)]
    custom_headers: CustomHeadersConfig,
    #[serde(default)]
    cors: CorsConfig,
    #[serde(default)]
    cache_enabled: Option<bool>,
    #[serde(default)]
    cache_ttl_secs: Option<u64>,
    #[serde(default)]
    access_list_id: Option<String>,
}

fn normalize_path_route(mut route: PathRoute) -> PathRoute {
    route.path_prefix = normalize_path_prefix(&route.path_prefix);
    route.upstream_tls = route.upstream_tls.and_then(|cfg| cfg.normalized());
    route.access_list_id = route
        .access_list_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    route
}

fn merge_preserved_tls_key(
    incoming: Option<UpstreamTlsConfig>,
    existing: Option<&UpstreamTlsConfig>,
) -> Option<UpstreamTlsConfig> {
    let mut cfg = incoming?.normalized()?;
    if cfg.client_cert_pem.is_some()
        && cfg.client_key_pem.is_none()
        && let Some(prev) = existing
        && let Some(prev_key) = prev
            .client_key_pem
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        cfg.client_key_pem = Some(prev_key.to_string());
    }
    Some(cfg)
}

impl HostInput {
    fn into_host(self, id: String) -> ProxyHost {
        ProxyHost {
            id,
            domains: normalize_domains(self.domains),
            host_type: self.host_type,
            force_https: self.force_https,
            redirect_to: self
                .redirect_to
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            redirect_status: self.redirect_status,
            redirect_preserve_path: self.redirect_preserve_path,
            scheme: self.scheme,
            upstream_host: self.upstream_host,
            upstream_port: self.upstream_port,
            upstream_weight: self.upstream_weight,
            upstream_http2: self.upstream_http2,
            upstream_host_header: self
                .upstream_host_header
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            lb_algorithm: self.lb_algorithm,
            passive_max_fails: self.passive_max_fails,
            passive_fail_timeout_secs: self.passive_fail_timeout_secs,
            extra_upstreams: self.extra_upstreams,
            connect_timeout_ms: self.connect_timeout_ms,
            read_timeout_ms: self.read_timeout_ms,
            write_timeout_ms: self.write_timeout_ms,
            health_check_interval_secs: self.health_check_interval_secs,
            health_check_http: self.health_check_http.map(|mut hc| {
                hc.path = hc.path.trim().to_string();
                hc.host = hc.host.and_then(|host| {
                    let trimmed = host.trim().to_string();
                    if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed)
                    }
                });
                hc
            }),
            certificate_id: self.certificate_id,
            waf_enabled: self.waf_enabled,
            challenge_enabled: self.challenge_enabled,
            waf_policy: self.waf_policy,
            enabled: self.enabled,
            max_request_body_bytes: self.max_request_body_bytes,
            path_routes: self
                .path_routes
                .into_iter()
                .map(normalize_path_route)
                .collect(),
            upstream_tls: self.upstream_tls.and_then(|cfg| cfg.normalized()),
            custom_headers: self.custom_headers,
            cors: self.cors,
            cache_enabled: self.cache_enabled,
            cache_ttl_secs: self.cache_ttl_secs,
            access_list_id: self
                .access_list_id
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct UpstreamTlsView {
    sni: Option<String>,
    ca_pem: Option<String>,
    client_cert_pem: Option<String>,
    has_client_key: bool,
    insecure_skip_verify: bool,
}

impl From<&UpstreamTlsConfig> for UpstreamTlsView {
    fn from(cfg: &UpstreamTlsConfig) -> Self {
        Self {
            sni: cfg.sni.clone(),
            ca_pem: cfg.ca_pem.clone(),
            client_cert_pem: cfg.client_cert_pem.clone(),
            has_client_key: cfg
                .client_key_pem
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            insecure_skip_verify: cfg.insecure_skip_verify,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct PathRouteView {
    path_prefix: String,
    scheme: UpstreamScheme,
    upstream_host: String,
    upstream_port: u16,
    upstream_weight: u32,
    upstream_http2: bool,
    extra_upstreams: Vec<UpstreamTarget>,
    connect_timeout_ms: Option<u64>,
    read_timeout_ms: Option<u64>,
    write_timeout_ms: Option<u64>,
    upstream_tls: Option<UpstreamTlsView>,
    strip_prefix: bool,
    rewrite_prefix: Option<String>,
    upstream_host_header: Option<String>,
    access_list_id: Option<String>,
}

impl From<&PathRoute> for PathRouteView {
    fn from(route: &PathRoute) -> Self {
        Self {
            path_prefix: route.path_prefix.clone(),
            scheme: route.scheme,
            upstream_host: route.upstream_host.clone(),
            upstream_port: route.upstream_port,
            upstream_weight: route.upstream_weight,
            upstream_http2: route.upstream_http2,
            extra_upstreams: route.extra_upstreams.clone(),
            connect_timeout_ms: route.connect_timeout_ms,
            read_timeout_ms: route.read_timeout_ms,
            write_timeout_ms: route.write_timeout_ms,
            upstream_tls: route.upstream_tls.as_ref().map(UpstreamTlsView::from),
            strip_prefix: route.strip_prefix,
            rewrite_prefix: route.rewrite_prefix.clone(),
            upstream_host_header: route.upstream_host_header.clone(),
            access_list_id: route.access_list_id.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct ProxyHostView {
    id: String,
    domains: Vec<String>,
    host_type: HostType,
    force_https: bool,
    redirect_to: Option<String>,
    redirect_status: u16,
    redirect_preserve_path: bool,
    scheme: UpstreamScheme,
    upstream_host: String,
    upstream_port: u16,
    upstream_weight: u32,
    upstream_http2: bool,
    upstream_host_header: Option<String>,
    lb_algorithm: LoadBalancingAlgorithm,
    passive_max_fails: Option<u32>,
    passive_fail_timeout_secs: Option<u64>,
    extra_upstreams: Vec<UpstreamTarget>,
    connect_timeout_ms: Option<u64>,
    read_timeout_ms: Option<u64>,
    write_timeout_ms: Option<u64>,
    health_check_interval_secs: Option<u64>,
    health_check_http: Option<HttpHealthCheckConfig>,
    certificate_id: Option<String>,
    waf_enabled: bool,
    challenge_enabled: bool,
    waf_policy: Option<HostWafPolicy>,
    enabled: bool,
    max_request_body_bytes: Option<u64>,
    path_routes: Vec<PathRouteView>,
    upstream_tls: Option<UpstreamTlsView>,
    custom_headers: CustomHeadersConfig,
    cors: CorsConfig,
    cache_enabled: Option<bool>,
    cache_ttl_secs: Option<u64>,
    access_list_id: Option<String>,
}

impl From<&ProxyHost> for ProxyHostView {
    fn from(host: &ProxyHost) -> Self {
        Self {
            id: host.id.clone(),
            domains: host.domains.clone(),
            host_type: host.host_type,
            force_https: host.force_https,
            redirect_to: host.redirect_to.clone(),
            redirect_status: host.redirect_status,
            redirect_preserve_path: host.redirect_preserve_path,
            scheme: host.scheme,
            upstream_host: host.upstream_host.clone(),
            upstream_port: host.upstream_port,
            upstream_weight: host.upstream_weight,
            upstream_http2: host.upstream_http2,
            upstream_host_header: host.upstream_host_header.clone(),
            lb_algorithm: host.lb_algorithm,
            passive_max_fails: host.passive_max_fails,
            passive_fail_timeout_secs: host.passive_fail_timeout_secs,
            extra_upstreams: host.extra_upstreams.clone(),
            connect_timeout_ms: host.connect_timeout_ms,
            read_timeout_ms: host.read_timeout_ms,
            write_timeout_ms: host.write_timeout_ms,
            health_check_interval_secs: host.health_check_interval_secs,
            health_check_http: host.health_check_http.clone(),
            certificate_id: host.certificate_id.clone(),
            waf_enabled: host.waf_enabled,
            challenge_enabled: host.challenge_enabled,
            waf_policy: host.waf_policy.clone(),
            enabled: host.enabled,
            max_request_body_bytes: host.max_request_body_bytes,
            path_routes: host.path_routes.iter().map(PathRouteView::from).collect(),
            upstream_tls: host.upstream_tls.as_ref().map(UpstreamTlsView::from),
            custom_headers: host.custom_headers.clone(),
            cors: host.cors.clone(),
            cache_enabled: host.cache_enabled,
            cache_ttl_secs: host.cache_ttl_secs,
            access_list_id: host.access_list_id.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct CertMeta {
    id: String,
    domains: Vec<String>,
    source: CertSource,
    not_after_unix: Option<i64>,
    status: CertStatus,
    last_error: Option<String>,
}

impl From<&CertificateRecord> for CertMeta {
    fn from(record: &CertificateRecord) -> Self {
        Self {
            id: record.id.clone(),
            domains: record.domains.clone(),
            source: record.source,
            not_after_unix: record.not_after_unix,
            status: record.status,
            last_error: record.last_error.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct UploadCertificateRequest {
    domains: Vec<String>,
    cert_pem: String,
    key_pem: String,
}

#[derive(Debug, Default, Deserialize)]
struct AcmeDnsProviderUpdate {
    #[serde(default)]
    provider: DnsProviderKind,
    #[serde(default)]
    api_token: Option<String>,
    #[serde(default)]
    clear_api_token: bool,
    #[serde(default)]
    zone_id: Option<String>,
    #[serde(default)]
    webhook_url: Option<String>,
    #[serde(default)]
    propagation_secs: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
struct AcmeSettingsUpdate {
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    directory_url: Option<String>,
    #[serde(default)]
    challenge_type: AcmeChallengeType,
    #[serde(default)]
    dns_provider: AcmeDnsProviderUpdate,
}

fn acme_settings_view(settings: &AcmeSettings) -> serde_json::Value {
    let email = settings
        .email
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let directory_url = settings
        .directory_url
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let dns = &settings.dns_provider;
    let has_api_token = dns
        .api_token
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    json!({
        "email": email,
        "directory_url": directory_url,
        "configured": email.is_some(),
        "challenge_type": settings.challenge_type,
        "dns_provider": {
            "provider": dns.provider,
            "zone_id": dns.zone_id,
            "webhook_url": dns.webhook_url,
            "propagation_secs": dns.propagation_secs,
            "has_api_token": has_api_token,
        },
    })
}

async fn get_acme_settings(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&state, &headers)?;
    let snapshot = state.runtime.state.load();
    let settings = snapshot.acme.clone().unwrap_or_default();
    Ok(Json(acme_settings_view(&settings)))
}

async fn update_acme_settings(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    payload: Result<Json<AcmeSettingsUpdate>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (_, session) = require_mutation_role(&state, &headers, AdminRole::Admin)?;
    let update = parse_json(payload)?;
    let existing_token = state
        .runtime
        .state
        .load()
        .acme
        .as_ref()
        .and_then(|a| a.dns_provider.api_token.clone());
    let api_token = if update.dns_provider.clear_api_token {
        None
    } else if let Some(tok) = update
        .dns_provider
        .api_token
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(tok)
    } else {
        existing_token
    };
    let normalized = AcmeSettings {
        email: update.email.and_then(|value| {
            let trimmed = value.trim().to_string();
            (!trimmed.is_empty()).then_some(trimmed)
        }),
        directory_url: update.directory_url.and_then(|value| {
            let trimmed = value.trim().to_string();
            (!trimmed.is_empty()).then_some(trimmed)
        }),
        challenge_type: update.challenge_type,
        dns_provider: AcmeDnsProviderConfig {
            provider: update.dns_provider.provider,
            api_token,
            zone_id: update.dns_provider.zone_id.and_then(|value| {
                let trimmed = value.trim().to_string();
                (!trimmed.is_empty()).then_some(trimmed)
            }),
            webhook_url: update.dns_provider.webhook_url.and_then(|value| {
                let trimmed = value.trim().to_string();
                (!trimmed.is_empty()).then_some(trimmed)
            }),
            propagation_secs: update
                .dns_provider
                .propagation_secs
                .unwrap_or(crate::state::DEFAULT_DNS_PROPAGATION_SECS),
        },
    };
    let saved = state
        .runtime
        .mutate(move |current| {
            let mut next = current.clone();
            next.acme = Some(normalized);
            Ok(next)
        })
        .map_err(map_runtime_error)?;
    let settings = saved.acme.unwrap_or_default();
    state.audit.record(
        &session.username,
        "acme_update",
        "acme",
        "updated ACME settings",
    );
    Ok(Json(acme_settings_view(&settings)))
}

#[derive(Debug, Deserialize)]
struct AcmeCertificateRequest {
    domains: Vec<String>,
    #[serde(default)]
    challenge_type: Option<AcmeChallengeType>,
}

async fn setup_status(State(state): State<Arc<AdminState>>) -> Json<serde_json::Value> {
    let needs_setup = state.runtime.state.load().admin.is_none();
    Json(json!({ "needs_setup": needs_setup }))
}

async fn setup(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    payload: Result<Json<SetupRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let payload = parse_json(payload)?;
    let username = payload.username.trim();
    if username.is_empty() {
        return Err(ApiError::bad_request("username must not be empty"));
    }
    if payload.password.len() > MAX_PASSWORD_BYTES {
        return Err(ApiError::bad_request("password must not exceed 256 bytes"));
    }
    if payload.password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(ApiError::bad_request(
            "password must be at least 8 characters",
        ));
    }

    let username = username.to_string();
    if state.runtime.state.load().admin.is_some() {
        return Err(ApiError::conflict("admin account already exists"));
    }

    let password_hash = hash_password(&payload.password)?;
    let username_for_mutation = username.clone();
    state
        .runtime
        .mutate(move |current| {
            if current.admin.is_some() {
                return Err(RuntimeError::Conflict(
                    "admin account already exists".to_string(),
                ));
            }
            let mut next = current.clone();
            next.admin = Some(AdminAccount {
                username: username_for_mutation,
                password_hash,
                role: AdminRole::Admin,
            });
            Ok(next)
        })
        .map_err(map_runtime_error)?;
    state
        .audit
        .record(&username, "setup", "account", "created admin account");
    session_json_response(
        &state,
        username,
        AdminRole::Admin,
        StatusCode::CREATED,
        request_is_https(&headers),
    )
}

async fn login(
    State(state): State<Arc<AdminState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    payload: Result<Json<LoginRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let payload = parse_json(payload)?;
    state.login_limiter.retain_recent();
    if state.login_limiter.check_key(&addr.ip()).is_err() {
        return Err(ApiError::too_many_requests());
    }
    if payload.password.len() > MAX_PASSWORD_BYTES {
        return Err(ApiError::bad_request("password must not exceed 256 bytes"));
    }

    let snapshot = state.runtime.state.load();
    let trimmed_user = payload.username.trim();
    let mut matched: Option<(String, AdminRole, String)> = None;
    for user in snapshot.all_admin_users() {
        if constant_time_eq(trimmed_user, &user.username) {
            matched = Some((user.username.clone(), user.role, user.password_hash.clone()));
        }
    }
    let Some((username, role, password_hash)) = matched else {
        return Err(ApiError::invalid_credentials());
    };
    if !verify_password(&payload.password, &password_hash) {
        return Err(ApiError::invalid_credentials());
    }

    state
        .audit
        .record(&username, "login", "session", addr.ip().to_string());
    session_json_response(
        &state,
        username,
        role,
        StatusCode::OK,
        request_is_https(&headers),
    )
}

async fn logout(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if let Some(token) = session_token_from_headers(&headers)
        && let Some(session) = state.sessions.get(&token)
    {
        require_csrf(&headers, &session)?;
        let _ = state.sessions.remove(&token);
        state
            .audit
            .record(&session.username, "logout", "session", "signed out");
    }

    let mut response = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    set_cookie_header(
        &mut response,
        cleared_session_cookie(request_is_https(&headers)),
    )?;
    Ok(response)
}

async fn session_status(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Json<serde_json::Value> {
    match lookup_session(&state, &headers) {
        Some(session) => Json(json!({
            "authenticated": true,
            "username": session.username,
            "role": session.role,
            "csrf_token": session.csrf_token,
        })),
        None => Json(json!({ "authenticated": false })),
    }
}

async fn admin_status(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _ = require_session(&state, &headers)?;
    let snapshot = state.runtime.state.load();
    let log_stats = state.runtime.logs.stats();
    Ok(Json(json!({
        "hosts": snapshot.hosts.len(),
        "certificates": snapshot.certificates.len(),
        "version": crate::VERSION,
        "geoip_loaded": state.runtime.geoip.is_loaded(),
        "total_requests": log_stats.total_requests,
        "blocked_requests": log_stats.blocked_requests,
        "monitored_requests": log_stats.monitored_requests,
        "challenged_requests": log_stats.challenged_requests,
        "honeypot_requests": log_stats.honeypot_requests,
        "persisted_enabled": log_stats.persisted_enabled,
        "log_dropped_disk_writes": log_stats.dropped_disk_writes,
        "syslog_dropped_messages": state.runtime.syslog.dropped_messages(),
        "syslog_errors": state.runtime.syslog.error_count(),
    })))
}

async fn run_blocking<T, F>(context: &'static str, f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::task::spawn_blocking(f)
            .await
            .map_err(|err| ApiError::internal(context, err))
    } else {
        Ok(f())
    }
}

async fn update_status(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<UpdateStatus>, ApiError> {
    require_admin(&state, &headers)?;
    let check = Arc::clone(&state.update_check);
    let status = run_blocking("update status task failed", move || check()).await?;
    Ok(Json(status))
}

async fn update_apply(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<UpdateResult>, ApiError> {
    let (_, session) = require_mutation_role(&state, &headers, AdminRole::Admin)?;
    let _guard = state.update_lock.lock().await;
    let apply = Arc::clone(&state.update_apply);
    let mut result = run_blocking("update apply task failed", move || apply())
        .await?
        .map_err(map_update_error)?;
    state.audit.record(
        &session.username,
        "update_apply",
        "binary",
        result
            .version
            .clone()
            .unwrap_or_else(|| "unchanged".to_string()),
    );
    if result.updated
        && let Some(trigger) = &state.restart_trigger
    {
        result.restarting = true;
        result.message = match result.version.as_deref() {
            Some(version) => {
                format!("binary updated to v{version}; restarting service automatically")
            }
            None => "binary updated; restarting service automatically".to_string(),
        };
        trigger();
    }
    Ok(Json(result))
}

fn running_pool_status(pool: &crate::routes::UpstreamPool) -> serde_json::Value {
    json!({
        "scheme": pool.scheme,
        "upstreams": pool.upstreams.iter().map(|endpoint| json!({
            "host": endpoint.host,
            "port": endpoint.port,
            "weight": endpoint.weight,
            "healthy": endpoint.is_healthy(),
            "active_conns": endpoint.active_conns(),
        })).collect::<Vec<_>>(),
        "lb_algorithm": pool.lb_algorithm,
        "upstream_http2": pool.upstream_http2,
        "connect_timeout_ms": u64::try_from(pool.connect_timeout.as_millis()).unwrap_or(u64::MAX),
        "read_timeout_ms": u64::try_from(pool.read_timeout.as_millis()).unwrap_or(u64::MAX),
        "write_timeout_ms": u64::try_from(pool.write_timeout.as_millis()).unwrap_or(u64::MAX),
    })
}

async fn routing_status(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&state, &headers)?;
    let routes = state.runtime.routes.load();
    let hosts: Vec<serde_json::Value> = routes
        .unique_routes()
        .into_iter()
        .map(|route| {
            json!({
                "host_id": route.host_id,
                "domains": route.domains,
                "health_check_interval_secs": route.health_check_interval.map(|d| d.as_secs()),
                "health_check_http": route.health_check_http.as_ref().map(|hc| json!({
                    "path": hc.path,
                    "expected_status": hc.expected_status,
                    "host": hc.host,
                })),
                "default_pool": running_pool_status(&route.default_pool),
                "path_routes": route.path_routes.iter().map(|pr| json!({
                    "path_prefix": pr.path_prefix,
                    "pool": running_pool_status(&pr.pool),
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(Json(json!({ "hosts": hosts })))
}

async fn list_hosts(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<ProxyHostView>>, ApiError> {
    require_admin(&state, &headers)?;
    let hosts: Vec<ProxyHostView> = state
        .runtime
        .state
        .load()
        .hosts
        .iter()
        .map(ProxyHostView::from)
        .collect();
    Ok(Json(hosts))
}

async fn create_host(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    payload: Result<Json<HostInput>, JsonRejection>,
) -> Result<Response, ApiError> {
    let (_, session) = require_admin_mutation(&state, &headers)?;
    let input = parse_json(payload)?;
    let id = random_id()?;
    let host = input.into_host(id);
    let host_id = host.id.clone();
    let view = ProxyHostView::from(&host);
    state
        .runtime
        .mutate(move |current| {
            let mut next = current.clone();
            next.hosts.push(host);
            Ok(next)
        })
        .map_err(map_runtime_error)?;
    state.audit.record(
        &session.username,
        "host_create",
        host_id,
        view.domains.join(", "),
    );
    Ok((StatusCode::CREATED, Json(view)).into_response())
}

async fn update_host(
    State(state): State<Arc<AdminState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<HostInput>, JsonRejection>,
) -> Result<Json<ProxyHostView>, ApiError> {
    let (_, session) = require_admin_mutation(&state, &headers)?;
    let input = parse_json(payload)?;
    let mut updated = input.into_host(id);
    let target_id = updated.id.clone();
    let target_id_for_mutation = target_id.clone();
    let next_state = state
        .runtime
        .mutate(move |current| {
            let mut next = current.clone();
            let Some(index) = next
                .hosts
                .iter()
                .position(|host| host.id == target_id_for_mutation)
            else {
                return Err(RuntimeError::NotFound("host not found".to_string()));
            };
            let existing = &next.hosts[index];
            updated.upstream_tls =
                merge_preserved_tls_key(updated.upstream_tls, existing.upstream_tls.as_ref());
            for pr in &mut updated.path_routes {
                let prev_tls = existing
                    .path_routes
                    .iter()
                    .find(|old| {
                        normalize_path_prefix(&old.path_prefix)
                            == normalize_path_prefix(&pr.path_prefix)
                    })
                    .and_then(|old| old.upstream_tls.as_ref());
                pr.upstream_tls = merge_preserved_tls_key(pr.upstream_tls.take(), prev_tls);
            }
            next.hosts[index] = updated;
            Ok(next)
        })
        .map_err(map_runtime_error)?;
    let view = next_state
        .hosts
        .iter()
        .find(|host| host.id == target_id)
        .map(ProxyHostView::from)
        .ok_or_else(|| ApiError::not_found("host not found"))?;
    state.audit.record(
        &session.username,
        "host_update",
        target_id,
        view.domains.join(", "),
    );
    Ok(Json(view))
}

async fn delete_host(
    State(state): State<Arc<AdminState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (_, session) = require_admin_mutation(&state, &headers)?;
    let deleted_id = id.clone();
    state
        .runtime
        .mutate(move |current| {
            let mut next = current.clone();
            let Some(index) = next.hosts.iter().position(|host| host.id == id) else {
                return Err(RuntimeError::NotFound("host not found".to_string()));
            };
            next.hosts.remove(index);
            Ok(next)
        })
        .map_err(map_runtime_error)?;
    state
        .audit
        .record(&session.username, "host_delete", deleted_id, "deleted host");
    Ok(Json(json!({ "ok": true })))
}

async fn list_certificates(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<CertMeta>>, ApiError> {
    require_admin(&state, &headers)?;
    let certificates = state.runtime.state.load().certificates.clone();
    let metas = certificates.iter().map(CertMeta::from).collect();
    Ok(Json(metas))
}

async fn upload_certificate(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    payload: Result<Json<UploadCertificateRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let (_, session) = require_admin_mutation(&state, &headers)?;
    let request = parse_json(payload)?;
    let domains = normalize_domains(request.domains);
    if domains.is_empty() {
        return Err(ApiError::bad_request("domains must not be empty"));
    }
    let not_after_unix = parse_cert_expiry(&request.cert_pem).map_err(map_certs_error)?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| ApiError::internal("system clock is before unix epoch", err))?
        .as_secs() as i64;
    if not_after_unix <= now_unix {
        return Err(ApiError::bad_request("certificate has expired"));
    }
    let sans = parse_cert_domains(&request.cert_pem).map_err(map_certs_error)?;
    for domain in &domains {
        if !domain_covered(&sans, domain) {
            return Err(ApiError::bad_request(format!(
                "certificate does not cover domain '{domain}'"
            )));
        }
    }
    build_certified_key(&request.cert_pem, &request.key_pem).map_err(map_certs_error)?;
    let id = random_id()?;
    let record = CertificateRecord {
        id,
        domains,
        cert_pem: request.cert_pem,
        key_pem: request.key_pem,
        source: CertSource::Custom,
        not_after_unix: Some(not_after_unix),
        status: CertStatus::Active,
        last_error: None,
        acme_challenge: None,
    };
    let record_for_mutation = record.clone();
    state
        .runtime
        .mutate(move |current| {
            let mut next = current.clone();
            next.certificates.push(record_for_mutation);
            Ok(next)
        })
        .map_err(map_runtime_error)?;
    state.audit.record(
        &session.username,
        "cert_upload",
        &record.id,
        record.domains.join(", "),
    );
    Ok((StatusCode::CREATED, Json(CertMeta::from(&record))).into_response())
}

async fn delete_certificate(
    State(state): State<Arc<AdminState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (_, session) = require_admin_mutation(&state, &headers)?;
    let deleted_id = id.clone();
    state
        .runtime
        .mutate(move |current| {
            let mut next = current.clone();
            let Some(index) = next.certificates.iter().position(|record| record.id == id) else {
                return Err(RuntimeError::NotFound("certificate not found".to_string()));
            };
            if let Some(host) = next
                .hosts
                .iter()
                .find(|host| host.certificate_id.as_deref() == Some(id.as_str()))
            {
                return Err(RuntimeError::Conflict(format!(
                    "certificate is in use by host '{}'",
                    host.id
                )));
            }
            next.certificates.remove(index);
            Ok(next)
        })
        .map_err(map_runtime_error)?;
    state.audit.record(
        &session.username,
        "cert_delete",
        deleted_id,
        "deleted certificate",
    );
    Ok(Json(json!({ "ok": true })))
}

async fn request_acme_certificate(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    payload: Result<Json<AcmeCertificateRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let (_, session) = require_admin_mutation(&state, &headers)?;
    let AcmeCertificateRequest {
        domains,
        challenge_type,
    } = parse_json(payload)?;
    if state.runtime.acme_config().is_none() {
        return Err(ApiError::bad_request(
            "acme is not configured (set ACME email in Admin Settings)",
        ));
    }
    let acme_settings = state.runtime.state.load().acme.clone().unwrap_or_default();
    let has_wildcard = domains.iter().any(|d| d.trim().starts_with("*."));
    let effective_challenge = match challenge_type {
        Some(ct) => ct,
        None if has_wildcard => AcmeChallengeType::Dns01,
        None => acme_settings.challenge_type,
    };
    let domains = crate::acme::normalize_and_validate_domains_for(&domains, effective_challenge)
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    if effective_challenge == AcmeChallengeType::Dns01
        && acme_settings.dns_provider.provider == DnsProviderKind::None
    {
        return Err(ApiError::bad_request(
            "DNS-01 challenge requires a configured DNS provider in ACME settings",
        ));
    }

    let record = CertificateRecord {
        id: random_id()?,
        domains,
        cert_pem: String::new(),
        key_pem: String::new(),
        source: CertSource::Acme,
        not_after_unix: None,
        status: CertStatus::Pending,
        last_error: None,
        acme_challenge: Some(effective_challenge),
    };
    let record_for_mutation = record.clone();
    state
        .runtime
        .mutate(move |current| {
            let mut next = current.clone();
            next.certificates.push(record_for_mutation);
            Ok(next)
        })
        .map_err(map_runtime_error)?;

    state.audit.record(
        &session.username,
        "cert_acme",
        &record.id,
        record.domains.join(", "),
    );
    (state.issuance_spawner)(Arc::clone(&state.runtime), record.id.clone());
    Ok((StatusCode::ACCEPTED, Json(CertMeta::from(&record))).into_response())
}

#[derive(Debug, Deserialize)]
struct LogsQueryParams {
    limit: Option<usize>,
    before_id: Option<u64>,
    action: Option<LogAction>,
    ip: Option<String>,
    host: Option<String>,
    reason: Option<String>,
    status: Option<u16>,
    bot_category: Option<String>,
    search: Option<String>,
    format: Option<String>,
}

impl LogsQueryParams {
    fn into_log_query(self, default_limit: usize) -> LogQuery {
        LogQuery {
            limit: self.limit.unwrap_or(default_limit),
            before_id: self.before_id,
            action: self.action,
            ip: self.ip,
            host: self.host,
            reason: self.reason,
            status: self.status,
            bot_category: self.bot_category,
            search: self.search,
        }
    }
}

async fn get_logs(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    Query(params): Query<LogsQueryParams>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&state, &headers)?;
    let query = params.into_log_query(100);
    let entries = state.runtime.logs.query(&query);
    let stats = state.runtime.logs.stats();
    let analytics = state.runtime.logs.analytics();
    Ok(Json(json!({
        "entries": entries,
        "stats": stats,
        "analytics": analytics,
    })))
}

async fn export_logs(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    Query(params): Query<LogsQueryParams>,
) -> Result<Response, ApiError> {
    require_admin(&state, &headers)?;
    let format = params
        .format
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "csv".to_string());
    let query = params.into_log_query(5_000);
    let entries = state.runtime.logs.query_export(&query);
    let (content_type, filename, body) = if format == "json" {
        let body = serde_json::to_string_pretty(&entries)
            .map_err(|err| ApiError::internal("failed to serialize log export", err))?;
        ("application/json; charset=utf-8", "rwaf-logs.json", body)
    } else {
        (
            "text/csv; charset=utf-8",
            "rwaf-logs.csv",
            entries_to_csv(&entries),
        )
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, content_type)
        .header(
            CONTENT_DISPOSITION,
            format!("attachment; filename=\"{filename}\""),
        )
        .header(CACHE_CONTROL, "no-store")
        .body(axum::body::Body::from(body))
        .map_err(|err| ApiError::internal("failed to build log export response", err))
}

async fn alert_history(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&state, &headers)?;
    Ok(Json(json!({
        "entries": state.runtime.alerts.history(),
    })))
}

async fn alert_test(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<crate::alerts::AlertDeliveryResult>, ApiError> {
    require_admin_mutation(&state, &headers)?;
    let result = state.runtime.alerts.send_test().await;
    Ok(Json(result))
}

async fn clear_logs(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (_, session) = require_admin_mutation(&state, &headers)?;
    state
        .runtime
        .logs
        .clear()
        .map_err(|err| ApiError::internal("failed to clear logs", err))?;
    state.audit.record(
        &session.username,
        "logs_clear",
        "logs",
        "cleared request logs",
    );
    Ok(Json(json!({ "ok": true })))
}

fn settings_view(settings: &WafSettings) -> Result<Json<serde_json::Value>, ApiError> {
    let mut value = serde_json::to_value(settings)
        .map_err(|err| ApiError::internal("failed to serialize settings view", err))?;
    let has_webhook = settings
        .alerting
        .webhook_url
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let has_token = settings
        .alerting
        .telegram_bot_token
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    value["alerting"] = json!({
        "enabled": settings.alerting.enabled,
        "webhook_url": serde_json::Value::Null,
        "has_webhook_url": has_webhook,
        "telegram_bot_token": serde_json::Value::Null,
        "has_telegram_bot_token": has_token,
        "telegram_chat_id": settings.alerting.telegram_chat_id,
        "window_secs": settings.alerting.window_secs,
        "block_threshold": settings.alerting.block_threshold,
        "cooldown_secs": settings.alerting.cooldown_secs,
        "watch_reasons": settings.alerting.watch_reasons,
        "alert_new_ip": settings.alerting.alert_new_ip,
    });
    let has_challenge_secret = settings
        .challenge
        .secret_key
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    value["challenge"] = json!({
        "enabled": settings.challenge.enabled,
        "provider": settings.challenge.provider,
        "site_key": settings.challenge.site_key,
        "secret_key": serde_json::Value::Null,
        "has_secret_key": has_challenge_secret,
        "difficulty_bits": settings.challenge.difficulty_bits,
        "cookie_ttl_secs": settings.challenge.cookie_ttl_secs,
        "score_threshold": settings.challenge.score_threshold,
    });
    Ok(Json(value))
}

#[derive(Debug, Deserialize)]
struct WafSettingsUpdate {
    #[serde(flatten)]
    settings: WafSettings,
    #[serde(default)]
    clear_webhook_url: bool,
    #[serde(default)]
    clear_telegram_bot_token: bool,
    #[serde(default)]
    clear_challenge_secret_key: bool,
}

async fn get_settings(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&state, &headers)?;
    let settings = state.runtime.state.load().settings.clone();
    settings_view(&settings)
}

async fn update_settings(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    payload: Result<Json<WafSettingsUpdate>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (_, session) = require_admin_mutation(&state, &headers)?;
    let update = parse_json(payload)?;
    let mut incoming = update.settings;
    let clear_webhook = update.clear_webhook_url;
    let clear_token = update.clear_telegram_bot_token;
    let clear_challenge_secret = update.clear_challenge_secret_key;
    let next_state = state
        .runtime
        .mutate(move |current| {
            let mut next = current.clone();
            let incoming_webhook = incoming
                .alerting
                .webhook_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            incoming.alerting.webhook_url = if incoming_webhook.is_some() {
                incoming_webhook
            } else if clear_webhook {
                None
            } else {
                current.settings.alerting.webhook_url.clone()
            };
            let incoming_token = incoming
                .alerting
                .telegram_bot_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            incoming.alerting.telegram_bot_token = if incoming_token.is_some() {
                incoming_token
            } else if clear_token {
                None
            } else {
                current.settings.alerting.telegram_bot_token.clone()
            };
            let incoming_challenge_secret = incoming
                .challenge
                .secret_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            incoming.challenge.secret_key = if incoming_challenge_secret.is_some() {
                incoming_challenge_secret
            } else if clear_challenge_secret {
                None
            } else {
                current.settings.challenge.secret_key.clone()
            };
            next.settings = incoming;
            next.prune_ip_feed_cache();
            Ok(next)
        })
        .map_err(map_runtime_error)?;
    state.audit.record(
        &session.username,
        "settings_update",
        "settings",
        "updated WAF settings",
    );
    settings_view(&next_state.settings)
}

#[derive(Debug, Deserialize)]
struct CrsImportRequest {
    content: String,
    #[serde(default)]
    data_files: std::collections::HashMap<String, String>,
}

const MAX_CRS_IMPORT_BYTES: usize = 4 * 1024 * 1024;

async fn import_crs_rules(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    payload: Result<Json<CrsImportRequest>, JsonRejection>,
) -> Result<Json<crate::crs::CrsImportReport>, ApiError> {
    require_admin_mutation(&state, &headers)?;
    let request = parse_json(payload)?;
    let data_bytes: usize = request.data_files.values().map(|v| v.len()).sum();
    if request.content.len().saturating_add(data_bytes) > MAX_CRS_IMPORT_BYTES {
        return Err(ApiError::bad_request(
            "CRS import content is too large (max 4 MiB)",
        ));
    }
    Ok(Json(crate::crs::import_crs_with_data(
        &request.content,
        &request.data_files,
    )))
}

async fn reload_geoip(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (_, session) = require_admin_mutation(&state, &headers)?;
    let reloaded = state
        .runtime
        .geoip
        .reload_db()
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    state.audit.record(
        &session.username,
        "geoip_reload",
        "geoip",
        if reloaded {
            "reloaded"
        } else {
            "not configured"
        },
    );
    Ok(Json(json!({
        "reloaded": reloaded,
        "geoip_loaded": state.runtime.geoip.is_loaded(),
        "path": state.runtime.geoip.db_path().map(|p| p.display().to_string()),
    })))
}

async fn healthz_endpoint() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "version": crate::VERSION }))
}

async fn readyz_endpoint(State(state): State<Arc<AdminState>>) -> Json<serde_json::Value> {
    let routes = state.runtime.routes.load().unique_routes().len();
    let certs = state.runtime.certs.load().len();
    Json(json!({
        "ready": true,
        "routes": routes,
        "certs": certs,
        "geoip_loaded": state.runtime.geoip.is_loaded(),
    }))
}

async fn metrics_endpoint(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_admin(&state, &headers)?;
    let body = crate::metrics::render_prometheus(&state.runtime);
    let mut response = Response::new(axum::body::Body::from(body));
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn get_audit_log(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&state, &headers)?;
    Ok(Json(json!({ "entries": state.audit.list_newest_first() })))
}

#[derive(Debug, Deserialize)]
struct PasswordChangeRequest {
    current_password: String,
    new_password: String,
}

async fn change_password(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    payload: Result<Json<PasswordChangeRequest>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (token, session) = require_mutation_role(&state, &headers, AdminRole::Viewer)?;
    let request = parse_json(payload)?;
    if request.new_password.len() > MAX_PASSWORD_BYTES {
        return Err(ApiError::bad_request("password must not exceed 256 bytes"));
    }
    if request.new_password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(ApiError::bad_request(
            "password must be at least 8 characters",
        ));
    }
    let Some(account) = state
        .runtime
        .state
        .load()
        .find_admin_user(&session.username)
        .cloned()
    else {
        return Err(ApiError::invalid_credentials());
    };
    if !verify_password(&request.current_password, &account.password_hash) {
        return Err(ApiError::invalid_credentials());
    }
    let new_hash = hash_password(&request.new_password)?;
    let target_username = session.username.clone();
    state
        .runtime
        .mutate(move |current| {
            let mut next = current.clone();
            if let Some(primary) = next.admin.as_mut()
                && primary.username == target_username
            {
                primary.password_hash = new_hash;
            } else if let Some(extra) = next
                .admin_users
                .iter_mut()
                .find(|u| u.username == target_username)
            {
                extra.password_hash = new_hash;
            } else {
                return Err(RuntimeError::NotFound("user not found".to_string()));
            }
            Ok(next)
        })
        .map_err(map_runtime_error)?;
    state.sessions.retain_user_token(&session.username, &token);
    state.audit.record(
        &session.username,
        "password_change",
        "account",
        "changed password and revoked other sessions",
    );
    Ok(Json(json!({ "ok": true })))
}

async fn export_backup(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let _ = require_role(&state, &headers, AdminRole::Admin)?;
    let snapshot = state.runtime.state.load();
    let mut hosts = snapshot.hosts.clone();
    for host in &mut hosts {
        if let Some(tls) = host.upstream_tls.as_mut() {
            tls.client_key_pem = None;
        }
        for pr in &mut host.path_routes {
            if let Some(tls) = pr.upstream_tls.as_mut() {
                tls.client_key_pem = None;
            }
        }
    }
    let mut settings = snapshot.settings.clone();
    settings.alerting.webhook_url = None;
    settings.alerting.telegram_bot_token = None;
    settings.challenge.secret_key = None;
    let mut acme = snapshot.acme.clone();
    if let Some(acme_cfg) = acme.as_mut() {
        acme_cfg.dns_provider.api_token = None;
    }
    let body = serde_json::to_string_pretty(&json!({
        "version": crate::VERSION,
        "exported_at_unix": now_unix_secs(),
        "hosts": hosts,
        "settings": settings,
        "acme": acme,
    }))
    .map_err(|err| ApiError::internal("failed to serialize backup", err))?;
    let mut response = Response::new(axum::body::Body::from(body));
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    response.headers_mut().insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"rwaf-backup.json\""),
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

#[derive(Debug, Deserialize)]
struct RestoreBackupRequest {
    #[serde(default)]
    hosts: Vec<ProxyHost>,
    settings: WafSettings,
    #[serde(default)]
    acme: Option<AcmeSettings>,
}

async fn restore_backup(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    payload: Result<Json<RestoreBackupRequest>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (_, session) = require_mutation_role(&state, &headers, AdminRole::Admin)?;
    let mut req = parse_json(payload)?;
    let host_count = req.hosts.len();
    state
        .runtime
        .mutate(move |current| {
            let mut next = current.clone();
            // Preserve stored secrets when omitted in sanitized backup.
            if req
                .settings
                .alerting
                .webhook_url
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
            {
                req.settings.alerting.webhook_url = current.settings.alerting.webhook_url.clone();
            }
            if req
                .settings
                .alerting
                .telegram_bot_token
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
            {
                req.settings.alerting.telegram_bot_token =
                    current.settings.alerting.telegram_bot_token.clone();
            }
            if req
                .settings
                .challenge
                .secret_key
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
            {
                req.settings.challenge.secret_key = current.settings.challenge.secret_key.clone();
            }
            if let Some(acme_cfg) = req.acme.as_mut()
                && acme_cfg
                    .dns_provider
                    .api_token
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
            {
                acme_cfg.dns_provider.api_token = current
                    .acme
                    .as_ref()
                    .and_then(|a| a.dns_provider.api_token.clone());
            }
            for host in &mut req.hosts {
                if let Some(existing) = current.hosts.iter().find(|old| old.id == host.id) {
                    host.upstream_tls = merge_preserved_tls_key(
                        host.upstream_tls.take(),
                        existing.upstream_tls.as_ref(),
                    );
                    for pr in &mut host.path_routes {
                        let prev_tls = existing
                            .path_routes
                            .iter()
                            .find(|old| {
                                normalize_path_prefix(&old.path_prefix)
                                    == normalize_path_prefix(&pr.path_prefix)
                            })
                            .and_then(|old| old.upstream_tls.as_ref());
                        pr.upstream_tls = merge_preserved_tls_key(pr.upstream_tls.take(), prev_tls);
                    }
                }
            }
            next.hosts = req.hosts;
            next.settings = req.settings;
            if req.acme.is_some() {
                next.acme = req.acme;
            }
            next.prune_ip_feed_cache();
            Ok(next)
        })
        .map_err(map_runtime_error)?;
    state.audit.record(
        &session.username,
        "config_restore",
        "backup",
        format!("restored {host_count} hosts"),
    );
    Ok(Json(json!({ "ok": true, "hosts": host_count })))
}

#[derive(Debug, Deserialize)]
struct WafDryRunRequest {
    #[serde(default = "default_dry_run_method")]
    method: String,
    #[serde(default)]
    host: Option<String>,
    #[serde(default = "default_dry_run_path")]
    path: String,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    content_type: Option<String>,
}

fn default_dry_run_method() -> String {
    "GET".to_string()
}

fn default_dry_run_path() -> String {
    "/".to_string()
}

async fn waf_dry_run(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    payload: Result<Json<WafDryRunRequest>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_mutation_role(&state, &headers, AdminRole::Viewer)?;
    let input = parse_json(payload)?;
    let method = input.method.trim().to_ascii_uppercase();
    let path = if input.path.starts_with('/') {
        input.path.trim().replace(' ', "%20")
    } else {
        format!("/{}", input.path.trim().replace(' ', "%20"))
    };
    let uri = match input
        .query
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty())
    {
        Some(q) => format!("{path}?{}", q.trim_start_matches('?').replace(' ', "%20")),
        None => path,
    };
    let mut req = pingora::http::RequestHeader::build(method.as_str(), uri.as_bytes(), None)
        .map_err(|err| ApiError::bad_request(format!("invalid synthetic request: {err}")))?;
    if let Some(host) = input
        .host
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
    {
        let _ = req.insert_header("Host", host);
    }
    for (k, v) in &input.headers {
        let name = k.trim();
        if !name.is_empty() {
            let _ = req.insert_header(name.to_string(), v.trim().to_string());
        }
    }
    if let Some(ct) = input
        .content_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = req.insert_header("Content-Type", ct);
    }

    let matched_route = input
        .host
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .and_then(|h| state.runtime.routes.load().lookup_host_header(h));
    let host_matched = matched_route.as_ref().map(|r| r.host_id.clone());
    let waf_enabled = matched_route
        .as_ref()
        .map(|r| r.waf_enabled)
        .unwrap_or(true);
    let waf = matched_route
        .as_ref()
        .and_then(|r| r.waf_engine.as_deref())
        .unwrap_or(&state.runtime.waf);

    let ja4h = crate::fingerprint::compute_ja4h(&req);
    let mut verdict = waf.inspect(&req);
    if let Some(body) = input.body.as_deref().filter(|b| !b.is_empty()) {
        let ct = input.content_type.as_deref().or_else(|| {
            req.headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
        });
        verdict = waf.inspect_body_structured(body.as_bytes(), ct, verdict.score, &verdict.matched);
    }
    Ok(Json(json!({
        "host_matched": host_matched,
        "waf_enabled": waf_enabled,
        "mode": verdict.mode,
        "would_block": verdict.would_block,
        "blocked": verdict.blocked && waf_enabled,
        "score": verdict.score,
        "matched_rules": verdict.matched.iter().map(|r| json!({
            "id": r.id.as_ref(),
            "category": r.category.as_ref(),
            "score": r.score,
        })).collect::<Vec<_>>(),
        "ja4h": ja4h,
    })))
}

async fn admin_security_headers(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        axum::http::header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        axum::http::header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
        ),
    );
    headers.insert(
        axum::http::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    response
}

async fn honeypot_status(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<crate::honeypot::HoneypotServerStatus>, ApiError> {
    require_admin(&state, &headers)?;
    Ok(Json(state.runtime.honeypot.status()))
}

#[derive(Deserialize)]
struct HoneypotEventsQuery {
    limit: Option<usize>,
    offset: Option<usize>,
    search: Option<String>,
}

async fn list_honeypot_events(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    Query(query): Query<HoneypotEventsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&state, &headers)?;
    let limit = query
        .limit
        .unwrap_or(20)
        .clamp(1, crate::honeypot::MAX_CAPTURED_EVENTS);
    let offset = query.offset.unwrap_or(0);
    let page = state
        .runtime
        .honeypot
        .events_page(limit, offset, query.search.as_deref());
    let status = state.runtime.honeypot.status();
    let has_more = page.offset.saturating_add(page.events.len()) < page.total_matched;
    Ok(Json(json!({
        "events": page.events,
        "total_captured": page.total_captured,
        "total_matched": page.total_matched,
        "total_hits": status.hits,
        "capacity": crate::honeypot::MAX_CAPTURED_EVENTS,
        "offset": page.offset,
        "limit": page.limit,
        "has_more": has_more,
        "summary": page.summary,
    })))
}

async fn get_bot_stats(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<crate::bots::BotStatsSnapshot>, ApiError> {
    require_admin(&state, &headers)?;
    Ok(Json(state.runtime.bots.snapshot()))
}

async fn clear_bot_stats(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (_, session) = require_admin_mutation(&state, &headers)?;
    state.runtime.bots.clear_stats();
    state.audit.record(
        &session.username,
        "bots.stats.clear",
        "bots",
        "cleared bot statistics",
    );
    Ok(Json(json!({ "cleared": true })))
}

#[derive(Deserialize)]
struct BotTestRequest {
    #[serde(default)]
    user_agent: Option<String>,
}

async fn test_bot_user_agent(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    payload: Result<Json<BotTestRequest>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (_, session) = require_session(&state, &headers)?;
    require_csrf(&headers, &session)?;
    let Json(req) = payload.map_err(|err| ApiError::bad_request(err.to_string()))?;
    match state
        .runtime
        .bots
        .test_user_agent(req.user_agent.as_deref())
    {
        Some(verdict) => Ok(Json(json!({
            "matched": true,
            "name": verdict.name,
            "category": verdict.category.as_str(),
            "action": verdict.action.as_str(),
            "matched_rule_id": verdict.matched_rule_id,
            "is_custom": verdict.is_custom,
        }))),
        None => Ok(Json(json!({
            "matched": false,
            "name": serde_json::Value::Null,
            "category": serde_json::Value::Null,
            "action": "allow",
            "matched_rule_id": serde_json::Value::Null,
            "is_custom": false,
        }))),
    }
}

async fn clear_honeypot_events(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (_, session) = require_admin_mutation(&state, &headers)?;
    let cleared = state.runtime.honeypot.clear_events();
    state.audit.record(
        &session.username,
        "honeypot.events.clear",
        "honeypot",
        format!("cleared {cleared} events"),
    );
    Ok(Json(json!({ "cleared": cleared })))
}

async fn get_ip_feed_status(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&state, &headers)?;
    let snapshot = state.runtime.state.load();
    Ok(Json(json!({ "feeds": feeds::feed_statuses(&snapshot) })))
}

#[derive(Debug, Default, Deserialize)]
struct IpFeedRefreshRequest {
    #[serde(default)]
    id: Option<String>,
}

async fn refresh_ip_feeds(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    payload: Result<Json<IpFeedRefreshRequest>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin_mutation(&state, &headers)?;
    let request = parse_json(payload)?;
    let feed_id = request
        .id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_string);
    if let Some(id) = feed_id.as_deref() {
        let configured = state
            .runtime
            .state
            .load()
            .settings
            .ip_feeds
            .iter()
            .any(|feed| feed.id == id);
        if !configured {
            return Err(ApiError::not_found(format!("unknown IP feed '{id}'")));
        }
    }
    let statuses = feeds::refresh_feeds(Arc::clone(&state.runtime), feed_id).await;
    Ok(Json(json!({ "feeds": statuses })))
}

#[derive(Debug, Default, Deserialize)]
struct CachePurgeRequest {
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    path_prefix: Option<String>,
}

async fn cache_stats(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<crate::cache::CacheStats>, ApiError> {
    require_admin(&state, &headers)?;
    Ok(Json(state.runtime.cache.stats()))
}

async fn cache_purge(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    payload: Option<Json<CachePurgeRequest>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (_, session) = require_admin_mutation(&state, &headers)?;
    let req = payload.map(|Json(v)| v).unwrap_or_default();
    let purged = state
        .runtime
        .cache
        .purge(req.host.as_deref(), req.path_prefix.as_deref());
    let target = req
        .host
        .as_deref()
        .or(req.path_prefix.as_deref())
        .unwrap_or("all");
    state.audit.record(
        &session.username,
        "cache_purge",
        target,
        format!("purged {purged} entries"),
    );
    Ok(Json(json!({
        "purged": purged,
        "stats": state.runtime.cache.stats(),
    })))
}

#[derive(Debug, Clone, Serialize)]
struct AccessListUserView {
    username: String,
}

#[derive(Debug, Clone, Serialize)]
struct AccessListView {
    id: String,
    name: String,
    satisfy_any: bool,
    pass_auth_header: bool,
    users: Vec<AccessListUserView>,
    clients: Vec<AccessListClientRule>,
    in_use: bool,
}

fn access_list_in_use(hosts: &[ProxyHost], id: &str) -> bool {
    hosts.iter().any(|host| {
        host.access_list_id.as_deref() == Some(id)
            || host
                .path_routes
                .iter()
                .any(|pr| pr.access_list_id.as_deref() == Some(id))
    })
}

fn access_list_view(list: &AccessList, hosts: &[ProxyHost]) -> AccessListView {
    AccessListView {
        id: list.id.clone(),
        name: list.name.clone(),
        satisfy_any: list.satisfy_any,
        pass_auth_header: list.pass_auth_header,
        users: list
            .users
            .iter()
            .map(|u| AccessListUserView {
                username: u.username.clone(),
            })
            .collect(),
        clients: list.clients.clone(),
        in_use: access_list_in_use(hosts, &list.id),
    }
}

#[derive(Debug, Deserialize)]
struct AccessListUserInput {
    username: String,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AccessListInput {
    name: String,
    #[serde(default)]
    satisfy_any: bool,
    #[serde(default)]
    pass_auth_header: bool,
    #[serde(default)]
    users: Vec<AccessListUserInput>,
    #[serde(default)]
    clients: Vec<AccessListClientRule>,
}

fn compile_access_list_input(
    id: String,
    input: AccessListInput,
    existing: Option<&AccessList>,
) -> Result<AccessList, ApiError> {
    let mut users = Vec::with_capacity(input.users.len());
    for user in input.users {
        let username = user.username.trim().to_string();
        if username.is_empty() {
            return Err(ApiError::bad_request(
                "access list username must not be empty",
            ));
        }
        let pw = user.password.unwrap_or_default();
        let password_hash = if pw.is_empty() {
            let prev = existing
                .and_then(|list| list.users.iter().find(|u| u.username == username))
                .ok_or_else(|| {
                    ApiError::bad_request(format!(
                        "password is required for new access list user '{username}'"
                    ))
                })?;
            prev.password_hash.clone()
        } else {
            if pw.len() > MAX_PASSWORD_BYTES {
                return Err(ApiError::bad_request(format!(
                    "password for user '{username}' must not exceed {MAX_PASSWORD_BYTES} bytes"
                )));
            }
            Argon2::default()
                .hash_password(pw.as_bytes())
                .map_err(|err| ApiError::internal("failed to hash access list password", err))?
                .to_string()
        };
        users.push(AccessListAuthUser {
            username,
            password_hash,
        });
    }
    Ok(AccessList {
        id,
        name: input.name.trim().to_string(),
        satisfy_any: input.satisfy_any,
        pass_auth_header: input.pass_auth_header,
        users,
        clients: input.clients,
    })
}

async fn list_access_lists(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&state, &headers)?;
    let snapshot = state.runtime.state.load();
    let lists: Vec<AccessListView> = snapshot
        .access_lists
        .iter()
        .map(|l| access_list_view(l, &snapshot.hosts))
        .collect();
    Ok(Json(json!({ "access_lists": lists })))
}

async fn create_access_list(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    payload: Result<Json<AccessListInput>, JsonRejection>,
) -> Result<Response, ApiError> {
    let (_, session) = require_admin_mutation(&state, &headers)?;
    let input = parse_json(payload)?;
    let id = random_id()?;
    let list = compile_access_list_input(id, input, None)?;
    let list_id = list.id.clone();
    let list_name = list.name.clone();
    let next_state = state
        .runtime
        .mutate(move |current| {
            let mut next = current.clone();
            next.access_lists.push(list);
            Ok(next)
        })
        .map_err(map_runtime_error)?;
    let view = next_state
        .access_lists
        .iter()
        .find(|l| l.id == list_id)
        .map(|l| access_list_view(l, &next_state.hosts))
        .ok_or_else(|| {
            ApiError::internal("created access list missing", io::Error::other("missing"))
        })?;
    state
        .audit
        .record(&session.username, "access_list_create", list_id, list_name);
    Ok((StatusCode::CREATED, Json(view)).into_response())
}

async fn update_access_list(
    State(state): State<Arc<AdminState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AccessListInput>, JsonRejection>,
) -> Result<Json<AccessListView>, ApiError> {
    let (_, session) = require_admin_mutation(&state, &headers)?;
    let input = parse_json(payload)?;
    let existing = state
        .runtime
        .state
        .load()
        .access_lists
        .iter()
        .find(|l| l.id == id)
        .cloned()
        .ok_or_else(|| ApiError::not_found("access list not found"))?;
    let updated = compile_access_list_input(id.clone(), input, Some(&existing))?;
    let list_name = updated.name.clone();
    let target_id = id.clone();
    let next_state = state
        .runtime
        .mutate(move |current| {
            let mut next = current.clone();
            let Some(pos) = next.access_lists.iter().position(|l| l.id == target_id) else {
                return Err(RuntimeError::NotFound("access list not found".to_string()));
            };
            next.access_lists[pos] = updated;
            Ok(next)
        })
        .map_err(map_runtime_error)?;
    let view = next_state
        .access_lists
        .iter()
        .find(|l| l.id == id)
        .map(|l| access_list_view(l, &next_state.hosts))
        .ok_or_else(|| ApiError::not_found("access list not found"))?;
    state
        .audit
        .record(&session.username, "access_list_update", id, list_name);
    Ok(Json(view))
}

async fn delete_access_list(
    State(state): State<Arc<AdminState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (_, session) = require_admin_mutation(&state, &headers)?;
    let target_id = id.clone();
    state
        .runtime
        .mutate(move |current| {
            if !current.access_lists.iter().any(|l| l.id == target_id) {
                return Err(RuntimeError::NotFound("access list not found".to_string()));
            }
            if access_list_in_use(&current.hosts, &target_id) {
                return Err(RuntimeError::Conflict(
                    "access list is still assigned to a host or path route".to_string(),
                ));
            }
            let mut next = current.clone();
            next.access_lists.retain(|l| l.id != target_id);
            Ok(next)
        })
        .map_err(map_runtime_error)?;
    state
        .audit
        .record(&session.username, "access_list_delete", id, "deleted");
    Ok(Json(json!({ "ok": true })))
}

#[derive(Debug, Deserialize)]
struct CreateUserRequest {
    username: String,
    password: String,
    #[serde(default)]
    role: AdminRole,
}

#[derive(Debug, Deserialize)]
struct UpdateUserRequest {
    #[serde(default)]
    role: Option<AdminRole>,
    #[serde(default)]
    password: Option<String>,
}

async fn list_users(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _ = require_role(&state, &headers, AdminRole::Admin)?;
    let snapshot = state.runtime.state.load();
    let primary_name = snapshot.admin.as_ref().map(|u| u.username.as_str());
    let users: Vec<serde_json::Value> = snapshot
        .all_admin_users()
        .into_iter()
        .map(|u| {
            json!({
                "username": u.username,
                "role": u.role,
                "is_primary": primary_name == Some(u.username.as_str()),
            })
        })
        .collect();
    Ok(Json(json!({ "users": users })))
}

async fn create_user(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    payload: Result<Json<CreateUserRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let (_, session) = require_mutation_role(&state, &headers, AdminRole::Admin)?;
    let req = parse_json(payload)?;
    let username = req.username.trim().to_string();
    if username.is_empty() || username.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(ApiError::bad_request(
            "username must be non-empty without whitespace",
        ));
    }
    if req.password.len() > MAX_PASSWORD_BYTES {
        return Err(ApiError::bad_request("password must not exceed 256 bytes"));
    }
    if req.password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(ApiError::bad_request(
            "password must be at least 8 characters",
        ));
    }
    let password_hash = hash_password(&req.password)?;
    let role = req.role;
    let uname_clone = username.clone();
    state
        .runtime
        .mutate(move |current| {
            if current.find_admin_user(&uname_clone).is_some() {
                return Err(RuntimeError::Conflict(format!(
                    "user '{uname_clone}' already exists"
                )));
            }
            let mut next = current.clone();
            next.admin_users.push(AdminAccount {
                username: uname_clone,
                password_hash,
                role,
            });
            Ok(next)
        })
        .map_err(map_runtime_error)?;
    state.audit.record(
        &session.username,
        "user_create",
        &username,
        format!("role={role:?}"),
    );
    Ok((
        StatusCode::CREATED,
        Json(json!({ "username": username, "role": role, "is_primary": false })),
    )
        .into_response())
}

async fn update_user(
    State(state): State<Arc<AdminState>>,
    Path(username): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateUserRequest>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (_, session) = require_mutation_role(&state, &headers, AdminRole::Admin)?;
    let req = parse_json(payload)?;
    let new_hash = match req.password.as_deref().filter(|s| !s.is_empty()) {
        Some(pw) => {
            if pw.len() > MAX_PASSWORD_BYTES {
                return Err(ApiError::bad_request("password must not exceed 256 bytes"));
            }
            if pw.chars().count() < MIN_PASSWORD_CHARS {
                return Err(ApiError::bad_request(
                    "password must be at least 8 characters",
                ));
            }
            Some(hash_password(pw)?)
        }
        None => None,
    };
    let target = username.clone();
    let new_role = req.role;
    let password_changed = new_hash.is_some();
    let next_state = state
        .runtime
        .mutate(move |current| {
            let mut next = current.clone();
            let account = if let Some(primary) = next.admin.as_mut()
                && primary.username == target
            {
                primary
            } else if let Some(extra) = next.admin_users.iter_mut().find(|u| u.username == target) {
                extra
            } else {
                return Err(RuntimeError::NotFound("user not found".to_string()));
            };
            if let Some(r) = new_role {
                account.role = r;
            }
            if let Some(h) = new_hash {
                account.password_hash = h;
            }
            let admins_left = next
                .all_admin_users()
                .into_iter()
                .filter(|u| u.role == AdminRole::Admin)
                .count();
            if admins_left == 0 {
                return Err(RuntimeError::State(crate::state::StateError::Invalid(
                    "cannot demote the last admin user".to_string(),
                )));
            }
            Ok(next)
        })
        .map_err(map_runtime_error)?;
    let updated = next_state
        .find_admin_user(&username)
        .ok_or_else(|| ApiError::not_found("user not found"))?;
    let is_primary =
        next_state.admin.as_ref().map(|u| u.username.as_str()) == Some(username.as_str());
    if new_role.is_some() || password_changed {
        state.sessions.remove_user_sessions(&username);
    }
    state.audit.record(
        &session.username,
        "user_update",
        &username,
        format!("role={:?}", updated.role),
    );
    Ok(Json(json!({
        "username": updated.username,
        "role": updated.role,
        "is_primary": is_primary,
    })))
}

async fn delete_user(
    State(state): State<Arc<AdminState>>,
    Path(username): Path<String>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (_, session) = require_mutation_role(&state, &headers, AdminRole::Admin)?;
    if session.username == username {
        return Err(ApiError::bad_request(
            "cannot delete the currently signed-in user",
        ));
    }
    let target = username.clone();
    state
        .runtime
        .mutate(move |current| {
            if current.admin.as_ref().map(|u| u.username.as_str()) == Some(target.as_str()) {
                return Err(RuntimeError::State(crate::state::StateError::Invalid(
                    "cannot delete the primary admin account".to_string(),
                )));
            }
            let before = current.admin_users.len();
            let mut next = current.clone();
            next.admin_users.retain(|u| u.username != target);
            if next.admin_users.len() == before {
                return Err(RuntimeError::NotFound("user not found".to_string()));
            }
            let admins_left = next
                .all_admin_users()
                .into_iter()
                .filter(|u| u.role == AdminRole::Admin)
                .count();
            if admins_left == 0 {
                return Err(RuntimeError::State(crate::state::StateError::Invalid(
                    "cannot delete the last admin user".to_string(),
                )));
            }
            Ok(next)
        })
        .map_err(map_runtime_error)?;
    state.sessions.remove_user_sessions(&username);
    state
        .audit
        .record(&session.username, "user_delete", &username, "deleted");
    Ok(Json(json!({ "ok": true })))
}

const INDEX_HTML: &str = include_str!("../admin-ui/index.html");
const I18N_JS: &str = include_str!("../admin-ui/i18n.js");
const APP_JS: &str = include_str!("../admin-ui/app.js");
const STYLES_CSS: &str = include_str!("../admin-ui/styles.css");

fn static_response(content_type: &'static str, body: &'static str) -> Response {
    let mut response = Response::new(axum::body::Body::from(body));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn index_asset() -> Response {
    static_response("text/html; charset=utf-8", INDEX_HTML)
}

async fn i18n_asset() -> Response {
    static_response("application/javascript; charset=utf-8", I18N_JS)
}

async fn app_asset() -> Response {
    static_response("application/javascript; charset=utf-8", APP_JS)
}

async fn styles_asset() -> Response {
    static_response("text/css; charset=utf-8", STYLES_CSS)
}

pub fn router(state: Arc<AdminState>) -> axum::Router {
    axum::Router::new()
        .route("/", get(index_asset))
        .route("/i18n.js", get(i18n_asset))
        .route("/app.js", get(app_asset))
        .route("/styles.css", get(styles_asset))
        .route("/healthz", get(healthz_endpoint))
        .route("/readyz", get(readyz_endpoint))
        .route("/metrics", get(metrics_endpoint))
        .route("/api/setup/status", get(setup_status))
        .route("/api/setup", post(setup))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/session", get(session_status))
        .route("/api/account/password", post(change_password))
        .route("/api/status", get(admin_status))
        .route("/api/audit", get(get_audit_log))
        .route("/api/backup", get(export_backup))
        .route("/api/restore", post(restore_backup))
        .route("/api/waf/test", post(waf_dry_run))
        .route("/api/update/status", get(update_status))
        .route("/api/update", post(update_apply))
        .route("/api/hosts", get(list_hosts).post(create_host))
        .route("/api/routing/status", get(routing_status))
        .route("/api/hosts/{id}", put(update_host).delete(delete_host))
        .route("/api/certificates", get(list_certificates))
        .route("/api/certificates/upload", post(upload_certificate))
        .route("/api/certificates/acme", post(request_acme_certificate))
        .route("/api/certificates/{id}", delete(delete_certificate))
        .route("/api/settings", get(get_settings).put(update_settings))
        .route(
            "/api/crs/import",
            post(import_crs_rules).layer(axum::extract::DefaultBodyLimit::max(
                MAX_CRS_IMPORT_BYTES + 64 * 1024,
            )),
        )
        .route("/api/honeypot/status", get(honeypot_status))
        .route(
            "/api/honeypot/events",
            get(list_honeypot_events).delete(clear_honeypot_events),
        )
        .route(
            "/api/bots/stats",
            get(get_bot_stats).delete(clear_bot_stats),
        )
        .route("/api/bots/test", post(test_bot_user_agent))
        .route(
            "/api/acme/settings",
            get(get_acme_settings).put(update_acme_settings),
        )
        .route("/api/ip-feeds/status", get(get_ip_feed_status))
        .route("/api/ip-feeds/refresh", post(refresh_ip_feeds))
        .route("/api/geoip/reload", post(reload_geoip))
        .route("/api/cache/stats", get(cache_stats))
        .route("/api/cache/purge", post(cache_purge))
        .route(
            "/api/access-lists",
            get(list_access_lists).post(create_access_list),
        )
        .route(
            "/api/access-lists/{id}",
            put(update_access_list).delete(delete_access_list),
        )
        .route("/api/users", get(list_users).post(create_user))
        .route(
            "/api/users/{username}",
            put(update_user).delete(delete_user),
        )
        .route("/api/logs", get(get_logs).delete(clear_logs))
        .route("/api/logs/export", get(export_logs))
        .route("/api/alerts/history", get(alert_history))
        .route("/api/alerts/test", post(alert_test))
        .layer(axum::middleware::from_fn(admin_security_headers))
        .with_state(state)
}

pub struct AdminHandle {
    _thread: JoinHandle<()>,
}

#[derive(Debug)]
pub enum AdminError {
    Bind(io::Error),
    Runtime(io::Error),
    Thread(io::Error),
}

impl fmt::Display for AdminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdminError::Bind(err) => write!(f, "failed to bind admin server listener: {err}"),
            AdminError::Runtime(err) => write!(f, "failed to build admin server runtime: {err}"),
            AdminError::Thread(err) => write!(f, "failed to spawn admin server thread: {err}"),
        }
    }
}

impl std::error::Error for AdminError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AdminError::Bind(err) | AdminError::Runtime(err) | AdminError::Thread(err) => Some(err),
        }
    }
}

/// Binds synchronously (surfacing bind errors immediately) and spawns the
/// admin server on an existing Tokio runtime handle.
pub fn spawn_on(
    listen: SocketAddr,
    state: Arc<AdminState>,
    handle: &tokio::runtime::Handle,
) -> Result<(), AdminError> {
    let std_listener = std::net::TcpListener::bind(listen).map_err(AdminError::Bind)?;
    std_listener
        .set_nonblocking(true)
        .map_err(AdminError::Bind)?;
    let _enter = handle.enter();
    let listener = tokio::net::TcpListener::from_std(std_listener).map_err(AdminError::Bind)?;
    let app = router(state).into_make_service_with_connect_info::<SocketAddr>();
    handle.spawn(async move {
        tracing::info!(listen = %listen, "admin server started");
        if let Err(err) = axum::serve(listener, app).await {
            tracing::error!(error = %err, "admin server stopped");
        }
    });
    Ok(())
}

pub fn start(listen: SocketAddr, state: Arc<AdminState>) -> Result<AdminHandle, AdminError> {
    let std_listener = std::net::TcpListener::bind(listen).map_err(AdminError::Bind)?;
    std_listener
        .set_nonblocking(true)
        .map_err(AdminError::Bind)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(AdminError::Runtime)?;
    let handle = std::thread::Builder::new()
        .name("rwaf-admin".into())
        .spawn(move || {
            runtime.block_on(async move {
                match tokio::net::TcpListener::from_std(std_listener) {
                    Ok(listener) => {
                        tracing::info!(listen = %listen, "admin server started");
                        if let Err(err) = axum::serve(
                            listener,
                            router(state).into_make_service_with_connect_info::<SocketAddr>(),
                        )
                        .await
                        {
                            tracing::error!(error = %err, "admin server stopped");
                        }
                    }
                    Err(err) => {
                        tracing::error!(err = %err, "admin listener setup failed");
                    }
                }
            });
        })
        .map_err(AdminError::Thread)?;
    Ok(AdminHandle { _thread: handle })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AcmeConfig;
    use crate::ratelimit::TrafficVerdict;
    use crate::state::AppState;
    use crate::store::{JsonStore, StateStore};
    use axum::Router;
    use axum::body::Body;
    use axum::http::header::{CONTENT_TYPE, COOKIE, SET_COOKIE};
    use axum::http::{HeaderName, Method, Request};
    use rcgen::{CertificateParams, KeyPair};
    use serde_json::{Value, json};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use tower::ServiceExt;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|dur| dur.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!("rwaf-admin-{pid}-{nanos}-{id}-{label}"));
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn join(&self, name: &str) -> PathBuf {
            self.path.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct TestApp {
        _dir: TempDir,
        path: PathBuf,
        app: Router,
        runtime: Arc<Runtime>,
    }

    impl TestApp {
        fn new(label: &str) -> Self {
            let dir = TempDir::new(label);
            let path = dir.join("state.json");
            let runtime = Arc::new(
                Runtime::load(Box::new(JsonStore::new(&path)), None).expect("load runtime"),
            );
            let state = Arc::new(AdminState::new(Arc::clone(&runtime)));
            let app = router(state);
            Self {
                _dir: dir,
                path,
                app,
                runtime,
            }
        }

        fn with_acme(label: &str, acme: AcmeConfig, spawner: IssuanceSpawner) -> Self {
            let dir = TempDir::new(label);
            let path = dir.join("state.json");
            let runtime = Arc::new(
                Runtime::load(Box::new(JsonStore::new(&path)), Some(acme)).expect("load runtime"),
            );
            let state = Arc::new(AdminState::with_issuance_spawner(
                Arc::clone(&runtime),
                spawner,
            ));
            let app = router(state);
            Self {
                _dir: dir,
                path,
                app,
                runtime,
            }
        }

        fn with_update_fns(
            label: &str,
            update_check: UpdateCheckFn,
            update_apply: UpdateApplyFn,
        ) -> Self {
            let dir = TempDir::new(label);
            let path = dir.join("state.json");
            let runtime = Arc::new(
                Runtime::load(Box::new(JsonStore::new(&path)), None).expect("load runtime"),
            );
            let state = Arc::new(AdminState::with_update_fns(
                Arc::clone(&runtime),
                update_check,
                update_apply,
            ));
            let app = router(state);
            Self {
                _dir: dir,
                path,
                app,
                runtime,
            }
        }

        async fn authenticated(&self) -> (String, String) {
            setup_admin(&self.app).await
        }
    }

    fn generate_self_signed(domains: &[&str]) -> (String, String) {
        let key = KeyPair::generate().expect("generate test key pair");
        let params =
            CertificateParams::new(domains.iter().map(|d| d.to_string()).collect::<Vec<_>>())
                .expect("build certificate params");
        let cert = params.self_signed(&key).expect("sign self-signed cert");
        (cert.pem(), key.serialize_pem())
    }

    fn generate_expired_self_signed(domains: &[&str]) -> (String, String) {
        let key = KeyPair::generate().expect("generate test key pair");
        let mut params =
            CertificateParams::new(domains.iter().map(|d| d.to_string()).collect::<Vec<_>>())
                .expect("build certificate params");
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2020, 1, 2);
        let cert = params.self_signed(&key).expect("sign self-signed cert");
        (cert.pem(), key.serialize_pem())
    }

    async fn send(
        app: &Router,
        method: Method,
        uri: &str,
        body: Option<Value>,
        cookie: Option<&str>,
        csrf: Option<&str>,
    ) -> (StatusCode, Option<String>, Value) {
        let default_ip = "127.0.0.1".parse::<IpAddr>().expect("parse loopback ip");
        send_from(app, default_ip, method, uri, body, cookie, csrf).await
    }

    async fn send_from(
        app: &Router,
        ip: IpAddr,
        method: Method,
        uri: &str,
        body: Option<Value>,
        cookie: Option<&str>,
        csrf: Option<&str>,
    ) -> (StatusCode, Option<String>, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .extension(ConnectInfo(SocketAddr::new(ip, 12345)));
        if let Some(cookie) = cookie {
            builder = builder.header(COOKIE, cookie);
        }
        if let Some(csrf) = csrf {
            builder = builder.header(CSRF_HEADER, csrf);
        }
        let request = match body {
            Some(value) => {
                let bytes = serde_json::to_vec(&value).expect("serialize request body");
                builder
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(bytes))
                    .expect("build request")
            }
            None => builder.body(Body::empty()).expect("build request"),
        };
        let response = app.clone().oneshot(request).await.expect("send request");
        let status = response.status();
        let set_cookie = response
            .headers()
            .get(SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("read response body");
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, set_cookie, json)
    }

    fn cookie_pair(set_cookie: &str) -> String {
        set_cookie
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_string()
    }

    async fn setup_admin(app: &Router) -> (String, String) {
        let (status, set_cookie, body) = send(
            app,
            Method::POST,
            "/api/setup",
            Some(json!({ "username": "admin", "password": "password123" })),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let set_cookie = set_cookie.expect("setup sets session cookie");
        assert!(set_cookie.contains("rwaf_session="));
        let cookie = cookie_pair(&set_cookie);
        let csrf = body
            .get("csrf_token")
            .and_then(Value::as_str)
            .expect("csrf token in setup response")
            .to_string();
        (cookie, csrf)
    }

    #[tokio::test]
    async fn setup_status_needs_setup_true_then_false() {
        let app = TestApp::new("setup-status");

        let (status, _, body) =
            send(&app.app, Method::GET, "/api/setup/status", None, None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["needs_setup"], Value::Bool(true));

        let _ = setup_admin(&app.app).await;

        let (status, _, body) =
            send(&app.app, Method::GET, "/api/setup/status", None, None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["needs_setup"], Value::Bool(false));

        let (status, _, body) = send(
            &app.app,
            Method::POST,
            "/api/setup",
            Some(json!({ "username": "second", "password": "password456" })),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(body.get("error").is_some());
    }

    #[tokio::test]
    async fn setup_creates_admin_persists_and_logs_in() {
        let app = TestApp::new("setup-persist");
        let (status, set_cookie, body) = send(
            &app.app,
            Method::POST,
            "/api/setup",
            Some(json!({ "username": " admin ", "password": "password123" })),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);

        let set_cookie = set_cookie.expect("setup sets session cookie");
        assert!(set_cookie.contains("rwaf_session="));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        assert!(set_cookie.contains("Path=/"));
        let cookie = cookie_pair(&set_cookie);
        let csrf = body
            .get("csrf_token")
            .and_then(Value::as_str)
            .expect("csrf token present")
            .to_string();
        assert!(!csrf.is_empty());
        assert_eq!(body["username"], "admin");

        let raw = fs::read_to_string(&app.path).expect("read persisted state");
        let persisted: AppState = serde_json::from_str(&raw).expect("parse persisted state");
        let admin = persisted.admin.expect("admin persisted");
        assert_eq!(admin.username, "admin");
        assert!(admin.password_hash.starts_with("$argon2"));
        assert_ne!(admin.password_hash, "password123");
        assert!(verify_password("password123", &admin.password_hash));

        let (status, _, body) = send(
            &app.app,
            Method::GET,
            "/api/session",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["authenticated"], Value::Bool(true));
        assert_eq!(body["username"], "admin");
        assert_eq!(body["csrf_token"], csrf);

        let (status, _, body) = send(
            &app.app,
            Method::GET,
            "/api/status",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["hosts"], json!(0));
        assert_eq!(body["certificates"], json!(0));
        assert_eq!(body["version"], json!(crate::VERSION));
    }

    #[tokio::test]
    async fn login_wrong_and_right_password() {
        let app = TestApp::new("login");
        let _ = setup_admin(&app.app).await;

        let (status, _, _) = send(&app.app, Method::GET, "/api/status", None, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _, body) = send(
            &app.app,
            Method::POST,
            "/api/login",
            Some(json!({ "username": "admin", "password": "wrong-password" })),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "invalid credentials");

        let (status, set_cookie, body) = send(
            &app.app,
            Method::POST,
            "/api/login",
            Some(json!({ "username": "admin", "password": "password123" })),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["username"], "admin");
        assert!(
            body.get("csrf_token")
                .and_then(Value::as_str)
                .is_some_and(|token| !token.is_empty())
        );
        let set_cookie = set_cookie.expect("login sets session cookie");
        assert!(set_cookie.contains("rwaf_session="));
        let cookie = cookie_pair(&set_cookie);

        let (status, _, body) = send(
            &app.app,
            Method::GET,
            "/api/status",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["hosts"], json!(0));
        assert_eq!(body["certificates"], json!(0));
        assert_eq!(body["version"], json!(crate::VERSION));
    }

    #[tokio::test]
    async fn logs_api_requires_auth_filters_paginates_and_clears() {
        let app = TestApp::new("logs-api");

        let (status, _, _) = send(&app.app, Method::GET, "/api/logs", None, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _, _) = send(&app.app, Method::DELETE, "/api/logs", None, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (cookie, csrf) = app.authenticated().await;

        app.runtime.logs.record(crate::logs::LogEntry {
            id: 0,
            timestamp_unix: 1_700_000_001,
            request_id: "00000000-0000-4000-8000-000000000001".to_string(),
            client_ip: "198.51.100.1".to_string(),
            country: Some("TR".to_string()),
            method: "GET".to_string(),
            host: "app.test".to_string(),
            path: "/".to_string(),
            status: 200,
            action: LogAction::Allow,
            reason: "allow".to_string(),
            risk_score: 0,
            matched_rules: Vec::new(),
            latency_ms: 2,
            ja4h: None,
            bot_category: None,
            bot_name: None,
        });
        app.runtime.logs.record(crate::logs::LogEntry {
            id: 0,
            timestamp_unix: 1_700_000_002,
            request_id: "00000000-0000-4000-8000-000000000002".to_string(),
            client_ip: "203.0.113.9".to_string(),
            country: Some("US".to_string()),
            method: "GET".to_string(),
            host: "app.test".to_string(),
            path: "/?q=union+select".to_string(),
            status: 403,
            action: LogAction::Block,
            reason: "waf".to_string(),
            risk_score: 6,
            matched_rules: vec!["sqli-union-select".to_string()],
            latency_ms: 1,
            ja4h: None,
            bot_category: None,
            bot_name: None,
        });

        let (status, _, body) = send(
            &app.app,
            Method::GET,
            "/api/logs",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["entries"].as_array().unwrap().len(), 2);
        assert_eq!(body["stats"]["total_requests"], 2);
        assert_eq!(body["stats"]["blocked_requests"], 1);
        assert_eq!(body["entries"][0]["action"], "block");

        let (status, _, filtered) = send(
            &app.app,
            Method::GET,
            "/api/logs?action=block&search=sqli-union",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(filtered["entries"].as_array().unwrap().len(), 1);
        assert_eq!(filtered["entries"][0]["client_ip"], "203.0.113.9");

        let (status, _, paged) = send(
            &app.app,
            Method::GET,
            "/api/logs?before_id=2&limit=10",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(paged["entries"].as_array().unwrap().len(), 1);
        assert_eq!(paged["entries"][0]["id"], 1);

        let (status, _, _) = send(
            &app.app,
            Method::DELETE,
            "/api/logs",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _, cleared) = send(
            &app.app,
            Method::DELETE,
            "/api/logs",
            None,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(cleared["ok"], Value::Bool(true));

        let (status, _, after) = send(
            &app.app,
            Method::GET,
            "/api/logs",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(after["entries"].as_array().unwrap().len(), 0);
        assert_eq!(after["stats"]["total_requests"], 0);
    }

    #[tokio::test]
    async fn login_rate_limited() {
        let app = TestApp::new("login-rate");
        let _ = setup_admin(&app.app).await;

        for attempt in 0..LOGIN_ATTEMPTS_PER_MINUTE {
            let (status, _, body) = send(
                &app.app,
                Method::POST,
                "/api/login",
                Some(json!({ "username": "admin", "password": "wrong-password" })),
                None,
                None,
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "attempt {attempt}");
            assert_eq!(body["error"], "invalid credentials");
        }

        let (status, _, body) = send(
            &app.app,
            Method::POST,
            "/api/login",
            Some(json!({ "username": "admin", "password": "password123" })),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(body.get("error").is_some());
    }

    #[tokio::test]
    async fn login_rate_limit_is_per_ip_and_cannot_be_bypassed_by_username() {
        let app = TestApp::new("login-rate-ip");
        let _ = setup_admin(&app.app).await;
        let blocked_ip = "127.0.0.1".parse::<IpAddr>().expect("parse blocked ip");
        let other_ip = "192.0.2.10".parse::<IpAddr>().expect("parse other ip");

        for attempt in 0..LOGIN_ATTEMPTS_PER_MINUTE {
            let (status, _, body) = send_from(
                &app.app,
                blocked_ip,
                Method::POST,
                "/api/login",
                Some(json!({
                    "username": format!("rotating-{attempt}"),
                    "password": "wrong-password",
                })),
                None,
                None,
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "attempt {attempt}");
            assert_eq!(body["error"], "invalid credentials");
        }

        // Same IP with the correct credentials is still rate limited.
        let (status, _, _) = send_from(
            &app.app,
            blocked_ip,
            Method::POST,
            "/api/login",
            Some(json!({ "username": "admin", "password": "password123" })),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

        // A different client IP is not affected by the blocked IP's attempts.
        let (status, _, body) = send_from(
            &app.app,
            other_ip,
            Method::POST,
            "/api/login",
            Some(json!({ "username": "admin", "password": "password123" })),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["username"], "admin");
    }

    #[tokio::test]
    async fn rejects_overlong_passwords_for_setup_and_login() {
        let app = TestApp::new("password-cap");
        let long_password = "a".repeat(MAX_PASSWORD_BYTES + 1);

        let (status, _, body) = send(
            &app.app,
            Method::POST,
            "/api/setup",
            Some(json!({ "username": "admin", "password": long_password })),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.get("error").is_some());
        let (_, _, status_body) =
            send(&app.app, Method::GET, "/api/setup/status", None, None, None).await;
        assert_eq!(status_body["needs_setup"], Value::Bool(true));

        let _ = setup_admin(&app.app).await;
        let (status, _, body) = send(
            &app.app,
            Method::POST,
            "/api/login",
            Some(json!({ "username": "admin", "password": long_password })),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.get("error").is_some());
    }

    #[tokio::test]
    async fn logout_invalidates_session() {
        let app = TestApp::new("logout");
        let (cookie, csrf) = setup_admin(&app.app).await;

        let (status, _, _) = send(
            &app.app,
            Method::POST,
            "/api/logout",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _, body) = send(
            &app.app,
            Method::GET,
            "/api/session",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["authenticated"], Value::Bool(true));

        let (status, set_cookie, body) = send(
            &app.app,
            Method::POST,
            "/api/logout",
            None,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], Value::Bool(true));
        let set_cookie = set_cookie.expect("logout clears cookie");
        assert!(set_cookie.contains("rwaf_session="));
        assert!(set_cookie.contains("Max-Age=0"));

        let (status, _, body) = send(
            &app.app,
            Method::GET,
            "/api/session",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["authenticated"], Value::Bool(false));

        let (status, _, _) = send(
            &app.app,
            Method::GET,
            "/api/status",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, set_cookie, _) =
            send(&app.app, Method::POST, "/api/logout", None, None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            set_cookie
                .expect("logout without session clears cookie")
                .contains("Max-Age=0")
        );
    }

    #[test]
    fn csrf_helper_requires_matching_header() {
        let session = Session {
            username: "admin".to_string(),
            role: AdminRole::Admin,
            csrf_token: "csrf-token-123".to_string(),
            created_at_unix: 0,
            expires_at_unix: i64::MAX,
        };
        let header_name = HeaderName::from_static(CSRF_HEADER);

        let empty = HeaderMap::new();
        let err = require_csrf(&empty, &session).expect_err("missing csrf must fail");
        assert_eq!(err.status, StatusCode::FORBIDDEN);

        let mut wrong = HeaderMap::new();
        wrong.insert(header_name.clone(), HeaderValue::from_static("wrong-token"));
        let err = require_csrf(&wrong, &session).expect_err("wrong csrf must fail");
        assert_eq!(err.status, StatusCode::FORBIDDEN);

        let mut matching = HeaderMap::new();
        matching.insert(header_name, HeaderValue::from_static("csrf-token-123"));
        require_csrf(&matching, &session).expect("matching csrf passes");
    }

    #[tokio::test]
    async fn setup_validates_username_and_password() {
        let app = TestApp::new("setup-validation");

        let (status, _, body) = send(
            &app.app,
            Method::POST,
            "/api/setup",
            Some(json!({ "username": "   ", "password": "password123" })),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.get("error").is_some());

        let (status, _, body) = send(
            &app.app,
            Method::POST,
            "/api/setup",
            Some(json!({ "username": "admin", "password": "short" })),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.get("error").is_some());

        let (status, _, body) =
            send(&app.app, Method::GET, "/api/setup/status", None, None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["needs_setup"], Value::Bool(true));
    }

    #[test]
    fn start_fails_cleanly_when_port_in_use() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let addr = listener.local_addr().expect("read local addr");
        let dir = TempDir::new("admin-bind");
        let runtime = Arc::new(
            Runtime::load(Box::new(JsonStore::new(dir.join("state.json"))), None)
                .expect("load runtime"),
        );
        let state = Arc::new(AdminState::new(runtime));
        assert!(matches!(start(addr, state), Err(AdminError::Bind(_))));
    }

    fn persisted_state(path: &PathBuf) -> AppState {
        JsonStore::new(path)
            .load()
            .expect("load persisted state")
            .expect("state persisted")
    }

    #[tokio::test]
    async fn hosts_require_auth_and_csrf() {
        let app = TestApp::new("hosts-auth");
        let create_body = json!({
            "domains": ["example.test"],
            "upstream_host": "127.0.0.1",
            "upstream_port": 8080,
        });

        let (status, _, _) = send(&app.app, Method::GET, "/api/hosts", None, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _, _) = send(
            &app.app,
            Method::POST,
            "/api/hosts",
            Some(create_body.clone()),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (cookie, _csrf) = app.authenticated().await;

        let (status, _, body) = send(
            &app.app,
            Method::POST,
            "/api/hosts",
            Some(create_body.clone()),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.get("error").is_some());

        let (status, _, _) = send(
            &app.app,
            Method::POST,
            "/api/hosts",
            Some(create_body),
            Some(&cookie),
            Some("wrong-csrf"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _, body) = send(
            &app.app,
            Method::GET,
            "/api/hosts",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!([]));
        assert!(app.runtime.state.load().hosts.is_empty());
    }

    #[tokio::test]
    async fn host_create_normalizes_persists_and_lists() {
        let app = TestApp::new("host-create");
        let (cookie, csrf) = app.authenticated().await;

        let (status, _, body) = send(
            &app.app,
            Method::POST,
            "/api/hosts",
            Some(json!({
                "domains": ["Example.COM.", "WWW.Example.COM"],
                "upstream_host": "127.0.0.1",
                "upstream_port": 8080,
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let id = body["id"].as_str().expect("host id").to_string();
        assert!(!id.is_empty());
        assert_eq!(body["domains"], json!(["example.com", "www.example.com"]));
        assert_eq!(body["scheme"], "http");
        assert!(body["certificate_id"].is_null());
        assert_eq!(body["waf_enabled"], Value::Bool(true));
        assert_eq!(body["upstream_host"], "127.0.0.1");
        assert_eq!(body["upstream_port"], 8080);

        let persisted = persisted_state(&app.path);
        assert_eq!(persisted.hosts.len(), 1);
        assert_eq!(persisted.hosts[0].id, id);
        assert_eq!(
            persisted.hosts[0].domains,
            vec!["example.com", "www.example.com"]
        );
        assert_eq!(persisted.hosts[0].scheme, UpstreamScheme::Http);
        assert_eq!(persisted.hosts[0].upstream_host, "127.0.0.1");
        assert_eq!(persisted.hosts[0].upstream_port, 8080);
        assert_eq!(persisted.hosts[0].certificate_id, None);
        assert!(persisted.hosts[0].waf_enabled);

        let route = app
            .runtime
            .routes
            .load()
            .lookup("example.com")
            .expect("route exists");
        assert_eq!(route.host_id, id);
        assert_eq!(route.upstream_host, "127.0.0.1");
        assert_eq!(route.upstream_port, 8080);
        assert!(route.waf_enabled);
        assert!(
            app.runtime
                .routes
                .load()
                .lookup("www.example.com")
                .is_some()
        );

        let (status, _, list) = send(
            &app.app,
            Method::GET,
            "/api/hosts",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let items = list.as_array().expect("hosts array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["id"], id);
        assert_eq!(
            items[0]["domains"],
            json!(["example.com", "www.example.com"])
        );
    }

    #[tokio::test]
    async fn host_update_and_delete_lifecycle() {
        let app = TestApp::new("host-lifecycle");
        let (cookie, csrf) = app.authenticated().await;

        let (status, _, created) = send(
            &app.app,
            Method::POST,
            "/api/hosts",
            Some(json!({
                "domains": ["app.test"],
                "upstream_host": "127.0.0.1",
                "upstream_port": 8080,
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let id = created["id"].as_str().expect("host id").to_string();
        let uri = format!("/api/hosts/{id}");
        let updated_body = json!({
            "domains": ["app.test", "www.app.test"],
            "scheme": "https",
            "upstream_host": "backend.internal",
            "upstream_port": 8443,
            "upstream_weight": 2,
            "extra_upstreams": [{ "host": "backend2.internal", "port": 8444, "weight": 5 }],
            "connect_timeout_ms": 2000,
            "read_timeout_ms": 15000,
            "write_timeout_ms": 12000,
            "health_check_interval_secs": 15,
            "health_check_http": {
                "path": "/healthz",
                "expected_status": 204,
                "host": "health.internal",
            },
            "certificate_id": null,
            "waf_enabled": false,
            "challenge_enabled": true,
            "waf_policy": {
                "mode": "monitor",
                "threshold": 8,
                "rule_mode": "auto",
                "disabled_builtin_categories": ["xss"],
                "custom_rules": [{
                    "id": "host-r1",
                    "category": "custom",
                    "kind": "literal",
                    "target": "body",
                    "pattern": "forbidden",
                    "score": 8,
                }],
                "body_inspection_limit_bytes": 16384,
                "body_inspection": {
                    "mode": "custom",
                    "content_types": ["application/json"],
                    "excluded_paths": ["/upload"],
                },
            },
            "max_request_body_bytes": 4096,
        });

        let (status, _, _) = send(
            &app.app,
            Method::PUT,
            &uri,
            Some(updated_body.clone()),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _, body) = send(
            &app.app,
            Method::PUT,
            &uri,
            Some(updated_body.clone()),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["id"], id);
        assert_eq!(body["domains"], json!(["app.test", "www.app.test"]));
        assert_eq!(body["scheme"], "https");
        assert_eq!(body["upstream_host"], "backend.internal");
        assert_eq!(body["upstream_port"], 8443);
        assert_eq!(body["upstream_weight"], 2);
        assert_eq!(
            body["extra_upstreams"],
            json!([{ "host": "backend2.internal", "port": 8444, "weight": 5 }])
        );
        assert_eq!(body["connect_timeout_ms"], 2000);
        assert_eq!(body["read_timeout_ms"], 15000);
        assert_eq!(body["write_timeout_ms"], 12000);
        assert_eq!(body["health_check_interval_secs"], 15);
        assert_eq!(body["health_check_http"]["path"], "/healthz");
        assert_eq!(body["health_check_http"]["expected_status"], 204);
        assert_eq!(body["health_check_http"]["host"], "health.internal");
        assert_eq!(body["waf_enabled"], Value::Bool(false));
        assert_eq!(body["challenge_enabled"], Value::Bool(true));
        assert_eq!(body["waf_policy"]["mode"], "monitor");
        assert_eq!(body["waf_policy"]["threshold"], 8);
        assert_eq!(body["waf_policy"]["custom_rules"][0]["id"], "host-r1");
        assert_eq!(body["max_request_body_bytes"], 4096);

        let (status, _, _) = send(
            &app.app,
            Method::PUT,
            &uri,
            Some(json!({
                "domains": ["app.test", "www.app.test"],
                "scheme": "https",
                "upstream_host": "backend.internal",
                "upstream_port": 8443,
                "waf_enabled": true,
                "waf_policy": {
                    "custom_rules": [{
                        "id": "bad-re",
                        "category": "sqli",
                        "kind": "regex",
                        "pattern": "(",
                        "score": 5,
                    }],
                },
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _, _) = send(
            &app.app,
            Method::PUT,
            &uri,
            Some(json!({
                "domains": ["app.test", "www.app.test"],
                "scheme": "https",
                "upstream_host": "backend.internal",
                "upstream_port": 8443,
                "certificate_id": null,
                "waf_enabled": false,
                "max_request_body_bytes": 0,
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _, _) = send(
            &app.app,
            Method::PUT,
            &uri,
            Some(json!({
                "domains": ["app.test", "www.app.test"],
                "scheme": "https",
                "upstream_host": "backend.internal",
                "upstream_port": 8443,
                "connect_timeout_ms": 0,
                "certificate_id": null,
                "waf_enabled": false,
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let route = app
            .runtime
            .routes
            .load()
            .lookup("app.test")
            .expect("route exists");
        assert_eq!(route.host_id, id);
        assert_eq!(route.upstream_host, "backend.internal");
        assert_eq!(route.upstream_port, 8443);
        assert!(!route.waf_enabled);
        assert!(app.runtime.routes.load().lookup("www.app.test").is_some());

        let persisted = persisted_state(&app.path);
        assert_eq!(persisted.hosts.len(), 1);
        assert_eq!(persisted.hosts[0].upstream_port, 8443);
        assert!(!persisted.hosts[0].waf_enabled);

        let (status, _, _) = send(&app.app, Method::DELETE, &uri, None, Some(&cookie), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _, body) = send(
            &app.app,
            Method::DELETE,
            &uri,
            None,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({ "ok": true }));

        assert!(app.runtime.state.load().hosts.is_empty());
        assert!(app.runtime.routes.load().lookup("app.test").is_none());
        assert!(persisted_state(&app.path).hosts.is_empty());

        let (status, _, _) = send(
            &app.app,
            Method::DELETE,
            &uri,
            None,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, _, _) = send(
            &app.app,
            Method::PUT,
            "/api/hosts/missing-host",
            Some(updated_body),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, _, _) = send(
            &app.app,
            Method::DELETE,
            "/api/hosts/missing-host",
            None,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn host_create_validation_failures_leave_state_unchanged() {
        let app = TestApp::new("host-validation");
        let (cookie, csrf) = app.authenticated().await;

        let (status, _, _) = send(
            &app.app,
            Method::POST,
            "/api/hosts",
            Some(json!({
                "domains": ["one.test"],
                "upstream_host": "127.0.0.1",
                "upstream_port": 8080,
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);

        let baseline = persisted_state(&app.path);
        let baseline_bytes = fs::read(&app.path).expect("read persisted state");

        let invalid_cases = [
            json!({
                "domains": [],
                "upstream_host": "127.0.0.1",
                "upstream_port": 8080,
            }),
            json!({
                "domains": ["two.test"],
                "upstream_host": "127.0.0.1",
                "upstream_port": 0,
            }),
            json!({
                "domains": ["ONE.TEST"],
                "upstream_host": "127.0.0.1",
                "upstream_port": 8080,
            }),
            json!({
                "domains": ["three.test"],
                "upstream_host": "127.0.0.1",
                "upstream_port": 8080,
                "certificate_id": "missing-cert",
            }),
            json!({
                "domains": [""],
                "upstream_host": "127.0.0.1",
                "upstream_port": 8080,
            }),
        ];

        for case in invalid_cases {
            let (status, _, body) = send(
                &app.app,
                Method::POST,
                "/api/hosts",
                Some(case.clone()),
                Some(&cookie),
                Some(&csrf),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "case {case}");
            assert!(body.get("error").is_some());
            assert_eq!(persisted_state(&app.path), baseline);
            assert_eq!(fs::read(&app.path).expect("read state"), baseline_bytes);
            assert_eq!(app.runtime.state.load().as_ref(), &baseline);
        }

        assert!(app.runtime.routes.load().lookup("one.test").is_some());
        assert!(app.runtime.routes.load().lookup("two.test").is_none());
        assert_eq!(app.runtime.state.load().hosts.len(), 1);
    }

    #[tokio::test]
    async fn certificates_upload_list_and_delete_lifecycle() {
        let app = TestApp::new("cert-lifecycle");
        let (cookie, csrf) = app.authenticated().await;
        let (cert_pem, key_pem) = generate_self_signed(&["example.test"]);

        let (status, _, body) = send(
            &app.app,
            Method::POST,
            "/api/certificates/upload",
            Some(json!({
                "domains": ["Example.TEST."],
                "cert_pem": cert_pem.clone(),
                "key_pem": key_pem.clone(),
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let body_text = body.to_string();
        assert!(!body_text.contains("cert_pem"));
        assert!(!body_text.contains("key_pem"));
        assert!(!body_text.contains("PRIVATE KEY"));
        assert!(!body_text.contains("BEGIN CERTIFICATE"));

        let cert_id = body["id"].as_str().expect("cert id").to_string();
        assert!(!cert_id.is_empty());
        assert_eq!(body["domains"], json!(["example.test"]));
        assert_eq!(body["source"], "custom");
        assert_eq!(body["status"], "active");
        assert!(body["not_after_unix"].as_i64().is_some());
        assert!(body["last_error"].is_null());
        assert!(body.get("cert_pem").is_none());
        assert!(body.get("key_pem").is_none());

        assert!(app.runtime.certs.load().get("example.test").is_some());
        assert!(app.runtime.certs.load().get("EXAMPLE.TEST.").is_some());

        let persisted = persisted_state(&app.path);
        assert_eq!(persisted.certificates.len(), 1);
        let record = &persisted.certificates[0];
        assert_eq!(record.id, cert_id);
        assert_eq!(record.domains, vec!["example.test"]);
        assert_eq!(record.source, CertSource::Custom);
        assert_eq!(record.status, CertStatus::Active);
        assert!(record.not_after_unix.is_some());
        assert!(record.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(record.key_pem.contains("PRIVATE KEY"));

        let (status, _, list) = send(
            &app.app,
            Method::GET,
            "/api/certificates",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let list_text = list.to_string();
        assert!(!list_text.contains("cert_pem"));
        assert!(!list_text.contains("key_pem"));
        assert!(!list_text.contains("PRIVATE KEY"));
        let items = list.as_array().expect("certificate array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["id"], cert_id);
        assert_eq!(items[0]["domains"], json!(["example.test"]));
        assert_eq!(items[0]["source"], "custom");
        assert_eq!(items[0]["status"], "active");
        assert!(items[0]["not_after_unix"].as_i64().is_some());
        assert!(items[0]["last_error"].is_null());

        let (cert_dup, key_dup) = generate_self_signed(&["example.test"]);
        let (status, _, body) = send(
            &app.app,
            Method::POST,
            "/api/certificates/upload",
            Some(json!({
                "domains": ["EXAMPLE.TEST"],
                "cert_pem": cert_dup,
                "key_pem": key_dup,
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.get("error").is_some());
        assert_eq!(app.runtime.state.load().certificates.len(), 1);
        assert!(app.runtime.certs.load().get("example.test").is_some());

        let invalid_cases = [
            json!({
                "domains": ["bad.test"],
                "cert_pem": "invalid",
                "key_pem": key_pem.clone(),
            }),
            json!({
                "domains": ["bad.test"],
                "cert_pem": cert_pem.clone(),
                "key_pem": "invalid",
            }),
            json!({
                "domains": [],
                "cert_pem": cert_pem.clone(),
                "key_pem": key_pem.clone(),
            }),
        ];
        for case in invalid_cases {
            let (status, _, body) = send(
                &app.app,
                Method::POST,
                "/api/certificates/upload",
                Some(case),
                Some(&cookie),
                Some(&csrf),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(body.get("error").is_some());
            assert_eq!(app.runtime.state.load().certificates.len(), 1);
        }

        let uri = format!("/api/certificates/{cert_id}");
        let (status, _, body) = send(
            &app.app,
            Method::DELETE,
            &uri,
            None,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({ "ok": true }));
        assert!(app.runtime.certs.load().get("example.test").is_none());
        assert!(app.runtime.state.load().certificates.is_empty());
        assert!(persisted_state(&app.path).certificates.is_empty());

        let (status, _, _) = send(
            &app.app,
            Method::DELETE,
            &uri,
            None,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn certificate_upload_rejects_mismatched_key_san_mismatch_and_expired() {
        let app = TestApp::new("cert-validation");
        let (cookie, csrf) = app.authenticated().await;
        let (cert_pem, key_pem) = generate_self_signed(&["example.test"]);
        let (_, other_key_pem) = generate_self_signed(&["example.test"]);

        let cases = [
            (
                json!({
                    "domains": ["example.test"],
                    "cert_pem": cert_pem.clone(),
                    "key_pem": other_key_pem,
                }),
                "do not match",
            ),
            (
                json!({
                    "domains": ["other.test"],
                    "cert_pem": cert_pem,
                    "key_pem": key_pem,
                }),
                "does not cover",
            ),
        ];
        for (case, expected_error) in cases {
            let (status, _, body) = send(
                &app.app,
                Method::POST,
                "/api/certificates/upload",
                Some(case),
                Some(&cookie),
                Some(&csrf),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            let message = body["error"].as_str().unwrap_or_default();
            assert!(
                message.contains(expected_error),
                "unexpected error: {message}"
            );
        }

        let (expired_cert, expired_key) = generate_expired_self_signed(&["example.test"]);
        let (status, _, body) = send(
            &app.app,
            Method::POST,
            "/api/certificates/upload",
            Some(json!({
                "domains": ["example.test"],
                "cert_pem": expired_cert,
                "key_pem": expired_key,
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let message = body["error"].as_str().unwrap_or_default();
        assert!(message.contains("expired"), "unexpected error: {message}");

        assert!(app.runtime.state.load().certificates.is_empty());
        assert!(app.runtime.certs.load().is_empty());
        assert!(persisted_state(&app.path).certificates.is_empty());
    }

    #[tokio::test]
    async fn certificate_in_use_and_host_reference_flow() {
        let app = TestApp::new("cert-in-use");
        let (cookie, csrf) = app.authenticated().await;
        let (cert_pem, key_pem) = generate_self_signed(&["example.test"]);

        let (status, _, cert) = send(
            &app.app,
            Method::POST,
            "/api/certificates/upload",
            Some(json!({
                "domains": ["example.test"],
                "cert_pem": cert_pem,
                "key_pem": key_pem,
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let cert_id = cert["id"].as_str().expect("cert id").to_string();

        let (status, _, host) = send(
            &app.app,
            Method::POST,
            "/api/hosts",
            Some(json!({
                "domains": ["example.test"],
                "scheme": "https",
                "upstream_host": "127.0.0.1",
                "upstream_port": 8443,
                "certificate_id": cert_id.clone(),
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let host_id = host["id"].as_str().expect("host id").to_string();
        assert_eq!(host["certificate_id"], cert_id);

        let cert_uri = format!("/api/certificates/{cert_id}");
        let (status, _, body) = send(
            &app.app,
            Method::DELETE,
            &cert_uri,
            None,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            body["error"],
            format!("certificate is in use by host '{host_id}'")
        );
        assert_eq!(app.runtime.state.load().certificates.len(), 1);
        assert!(app.runtime.certs.load().get("example.test").is_some());

        let host_uri = format!("/api/hosts/{host_id}");
        let (status, _, _) = send(
            &app.app,
            Method::DELETE,
            &host_uri,
            None,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, _, body) = send(
            &app.app,
            Method::DELETE,
            &cert_uri,
            None,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({ "ok": true }));
        assert!(app.runtime.certs.load().get("example.test").is_none());
        let persisted = persisted_state(&app.path);
        assert!(persisted.hosts.is_empty());
        assert!(persisted.certificates.is_empty());
    }

    #[tokio::test]
    async fn certificates_require_auth_and_csrf() {
        let app = TestApp::new("cert-auth");
        let (cert_pem, key_pem) = generate_self_signed(&["auth.test"]);
        let upload_body = json!({
            "domains": ["auth.test"],
            "cert_pem": cert_pem,
            "key_pem": key_pem,
        });

        let (status, _, _) =
            send(&app.app, Method::GET, "/api/certificates", None, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _, _) = send(
            &app.app,
            Method::POST,
            "/api/certificates/upload",
            Some(upload_body.clone()),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (cookie, csrf) = app.authenticated().await;

        let (status, _, _) = send(
            &app.app,
            Method::POST,
            "/api/certificates/upload",
            Some(upload_body.clone()),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _, _) = send(
            &app.app,
            Method::POST,
            "/api/certificates/upload",
            Some(upload_body),
            Some(&cookie),
            Some("wrong-csrf"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _, _) = send(
            &app.app,
            Method::DELETE,
            "/api/certificates/missing",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _, _) = send(
            &app.app,
            Method::DELETE,
            "/api/certificates/missing",
            None,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, _, list) = send(
            &app.app,
            Method::GET,
            "/api/certificates",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list, json!([]));
    }

    #[tokio::test]
    async fn settings_get_put_and_live_apply() {
        let app = TestApp::new("settings-apply");
        let (cookie, csrf) = app.authenticated().await;

        let (status, _, body) = send(
            &app.app,
            Method::GET,
            "/api/settings",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["threshold"], 5);
        assert_eq!(body["rate_limit"]["requests_per_second"], 100);
        assert_eq!(body["rate_limit"]["burst_size"], 200);
        assert_eq!(body["rate_limit"]["uri_requests_per_second"], Value::Null);
        assert_eq!(body["rate_limit"]["uri_burst_size"], Value::Null);
        assert_eq!(body["blacklist_ips"], json!([]));
        assert_eq!(body["allowlist_ips"], json!([]));
        assert_eq!(body["trusted_proxies"], json!([]));
        assert_eq!(body["rules"], json!([]));
        assert_eq!(body["mode"], "block");
        assert_eq!(body["max_request_body_bytes"], 10_485_760);
        assert_eq!(body["body_inspection_limit_bytes"], 65_536);
        assert_eq!(
            body["security_headers"],
            json!({
                "enabled": true,
                "strip_server_headers": true,
                "x_content_type_options_nosniff": true,
                "x_frame_options": "SAMEORIGIN",
                "referrer_policy": "strict-origin-when-cross-origin",
                "hsts": "max-age=31536000; includeSubDomains",
                "content_security_policy": null,
            })
        );
        assert_eq!(
            body["geoip"],
            json!({
                "blocked_countries": [],
                "allowed_countries": [],
                "challenge_countries": [],
            })
        );
        assert_eq!(
            body["challenge"],
            json!({
                "enabled": false,
                "provider": "pow",
                "site_key": null,
                "secret_key": null,
                "has_secret_key": false,
                "difficulty_bits": 16,
                "cookie_ttl_secs": 1800,
                "score_threshold": null,
            })
        );
        assert_eq!(body["rule_mode"], "auto");
        assert_eq!(body["disabled_builtin_categories"], json!([]));
        assert_eq!(
            body["body_inspection"],
            json!({
                "mode": "auto",
                "content_types": [],
                "excluded_paths": [],
                "inspect_multipart": false,
            })
        );

        let updated_settings = json!({
            "rate_limit": {
                "requests_per_second": 50,
                "burst_size": 100,
                "uri_requests_per_second": 10,
                "uri_burst_size": 20,
                "rules": [],
                "brute_force": [],
            },
            "blacklist_ips": ["127.0.0.1", "10.0.0.0/8"],
            "allowlist_ips": ["192.168.1.0/24"],
            "trusted_proxies": ["10.1.0.1"],
            "ip_feeds": [],
            "threshold": 9,
            "paranoia_level": 2,
            "rules": [{
                "id": "custom-secret",
                "category": "xss",
                "kind": "literal",
                "target": "body",
                "pattern": "<script",
                "score": 9,
            }],
            "mode": "monitor",
            "max_request_body_bytes": 1_048_576,
            "body_inspection_limit_bytes": 32_768,
            "security_headers": {
                "enabled": true,
                "strip_server_headers": false,
                "x_content_type_options_nosniff": true,
                "x_frame_options": "DENY",
                "referrer_policy": "no-referrer",
                "hsts": "max-age=63072000; includeSubDomains",
                "content_security_policy": "default-src 'self'",
            },
            "geoip": {
                "blocked_countries": ["KP"],
                "allowed_countries": [],
                "challenge_countries": ["US"],
            },
            "challenge": {
                "enabled": true,
                "provider": "pow",
                "site_key": null,
                "secret_key": null,
                "difficulty_bits": 12,
                "cookie_ttl_secs": 600,
                "score_threshold": 4,
            },
            "rule_mode": "auto",
            "disabled_builtin_categories": ["scanner"],
            "body_inspection": {
                "mode": "custom",
                "content_types": ["application/json"],
                "excluded_paths": ["/upload"],
                "inspect_multipart": false,
            },
            "request_headers": {
                "enabled": true,
                "strip_spoofing_headers": true,
                "strip_headers": ["X-Internal-Secret"],
            },
            "honeypot": {
                "enabled": true,
                "scheme": "http",
                "upstream_host": "127.0.0.1",
                "upstream_port": 9999,
                "score_threshold": 4,
                "route_blocked_waf": true,
                "trap_paths": ["/.env", "/wp-login.php"],
                "auto_blacklist": true,
                "blacklist_ttl_secs": 1800,
                "use_embedded": false,
                "embedded_server": {
                    "enabled": false,
                    "listen": "127.0.0.1:9999",
                },
            },
            "response_inspection": {
                "enabled": true,
                "hide_upstream_errors": true,
                "inspect_body_leaks": true,
                "mode": "mask",
                "max_inspect_bytes": 262144,
                "content_types": [
                    "text/html",
                    "application/json",
                    "text/plain",
                    "text/xml",
                    "application/xml",
                    "application/javascript",
                    "text/javascript",
                ],
                "custom_rules": [],
                "disabled_builtin_rules": [],
            },
            "alerting": {
                "enabled": true,
                "webhook_url": "https://hooks.example.test/rwaf",
                "telegram_bot_token": null,
                "telegram_chat_id": null,
                "window_secs": 30,
                "block_threshold": 5,
                "cooldown_secs": 15,
                "watch_reasons": ["waf", "response_leak"],
                "alert_new_ip": true,
            },
            "syslog": {
                "enabled": false,
                "host": "127.0.0.1",
                "port": 514,
                "protocol": "udp",
                "format": "rfc5424",
                "facility": 16,
                "app_name": "rwaf",
                "send_app_logs": true,
                "send_request_logs": true,
                "insecure_skip_verify": false,
            },
            "icap": {
                "client": {
                    "enabled": false,
                    "host": "127.0.0.1",
                    "port": 1344,
                    "reqmod_path": "/reqmod",
                    "respmod_path": "/respmod",
                    "request_modification": true,
                    "response_modification": true,
                    "timeout_ms": 5000,
                    "max_body_bytes": 4194304,
                    "fail_open": true,
                },
            },
            "connection_pool": {
                "idle_timeout_secs": null,
                "tcp_keepalive_idle_secs": null,
                "tcp_keepalive_interval_secs": null,
                "tcp_keepalive_count": null,
            },
            "compression": {
                "enabled": false,
                "gzip": true,
                "brotli": true,
                "min_bytes": 1024,
                "content_types": [
                    "text/",
                    "application/json",
                    "application/javascript",
                    "text/javascript",
                    "application/xml",
                    "text/xml",
                    "image/svg+xml",
                ],
            },
            "fingerprint": {
                "enabled": false,
                "blocked_ja4h": [],
                "challenge_ja4h": [],
                "blocked_tls_profiles": [],
            },
            "cache": {
                "enabled": false,
                "max_bytes": 67108864,
                "max_object_bytes": 2097152,
                "default_ttl_secs": 60,
                "max_ttl_secs": 3600,
                "respect_cache_control": true,
                "bypass_cookies": true,
            },
            "bots": {
                "enabled": true,
                "ai_crawler": "allow",
                "search_engine": "allow",
                "social_preview": "allow",
                "seo_crawler": "allow",
                "monitoring": "allow",
                "security_scanner": "allow",
                "automation": "allow",
                "empty_ua": "allow",
                "custom_rules": [],
            },
        });

        let (status, _, body) = send(
            &app.app,
            Method::PUT,
            "/api/settings",
            Some(updated_settings.clone()),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let mut expected_view = updated_settings.clone();
        expected_view["alerting"]["webhook_url"] = Value::Null;
        expected_view["alerting"]["has_webhook_url"] = Value::Bool(true);
        expected_view["alerting"]["has_telegram_bot_token"] = Value::Bool(false);
        expected_view["challenge"]["has_secret_key"] = Value::Bool(false);
        assert_eq!(body, expected_view);

        let state = app.runtime.state.load();
        assert_eq!(state.settings.rate_limit.requests_per_second, 50);
        assert_eq!(state.settings.rate_limit.burst_size, Some(100));
        assert_eq!(state.settings.rate_limit.uri_requests_per_second, Some(10));
        assert_eq!(state.settings.rate_limit.uri_burst_size, Some(20));
        assert_eq!(state.settings.threshold, 9);
        assert_eq!(state.settings.paranoia_level, 2);
        assert!(state.settings.alerting.enabled);
        assert_eq!(
            state.settings.alerting.webhook_url.as_deref(),
            Some("https://hooks.example.test/rwaf")
        );
        assert_eq!(state.settings.alerting.window_secs, 30);
        assert_eq!(state.settings.alerting.block_threshold, 5);
        assert_eq!(state.settings.alerting.cooldown_secs, 15);
        assert_eq!(
            state.settings.alerting.watch_reasons,
            vec!["waf".to_string(), "response_leak".to_string()]
        );
        assert!(state.settings.alerting.alert_new_ip);
        assert!(state.settings.honeypot.auto_blacklist);
        assert_eq!(state.settings.honeypot.blacklist_ttl_secs, Some(1800));
        assert!(!state.settings.honeypot.use_embedded);
        assert!(!state.settings.honeypot.embedded_server.enabled);
        assert_eq!(
            state.settings.honeypot.embedded_server.listen,
            "127.0.0.1:9999"
        );
        assert_eq!(
            state.settings.honeypot.trap_paths,
            vec!["/.env".to_string(), "/wp-login.php".to_string()]
        );
        assert_eq!(state.settings.mode, crate::state::WafMode::Monitor);
        assert_eq!(state.settings.max_request_body_bytes, Some(1_048_576));
        let loopback: std::net::IpAddr = "127.0.0.1".parse().expect("parse loopback");
        let cidr: crate::state::IpEntry = "10.0.0.0/8".parse().expect("parse cidr");
        assert_eq!(
            state.settings.blacklist_ips,
            vec![crate::state::IpEntry::from_ip(loopback), cidr]
        );
        assert_eq!(
            state.settings.allowlist_ips,
            vec!["192.168.1.0/24".parse().expect("parse allowlist")]
        );
        assert_eq!(
            state.settings.trusted_proxies,
            vec!["10.1.0.1".parse().expect("parse trusted proxy")]
        );
        assert_eq!(state.settings.rules.len(), 1);
        assert_eq!(state.settings.rules[0].id, "custom-secret");
        assert_eq!(state.settings.rules[0].score, 9);
        drop(state);

        assert_eq!(app.runtime.waf.mode(), crate::state::WafMode::Monitor);
        assert_eq!(app.runtime.waf.max_request_body_bytes(), Some(1_048_576));
        assert_eq!(app.runtime.waf.body_inspection_limit_bytes(), Some(32_768));
        assert_eq!(
            app.runtime
                .waf
                .security_headers()
                .x_frame_options
                .as_deref(),
            Some("DENY")
        );
        assert_eq!(
            app.runtime
                .waf
                .security_headers()
                .content_security_policy
                .as_deref(),
            Some("default-src 'self'")
        );
        assert!(app.runtime.js_challenge.is_enabled());
        assert!(app.runtime.js_challenge.should_challenge_score(4));
        assert!(!app.runtime.js_challenge.should_challenge_score(3));
        assert_eq!(
            app.runtime.guard.check(loopback),
            TrafficVerdict::Blacklisted
        );
        assert_eq!(
            app.runtime
                .guard
                .check("10.2.3.4".parse().expect("parse cidr member")),
            TrafficVerdict::Blacklisted
        );
        assert_eq!(
            app.runtime
                .guard
                .check("192.168.1.44".parse().expect("parse allowlisted ip")),
            TrafficVerdict::Allowlisted
        );
        assert_eq!(
            app.runtime.guard.resolve_client_ip(
                Some("10.1.0.1".parse().expect("parse proxy")),
                Some("203.0.113.9"),
                None,
            ),
            Some("203.0.113.9".parse().expect("parse forwarded"))
        );

        let persisted = persisted_state(&app.path);
        assert_eq!(persisted.settings.rate_limit.requests_per_second, 50);
        assert_eq!(persisted.settings.threshold, 9);
        assert_eq!(
            persisted.settings.blacklist_ips,
            vec![crate::state::IpEntry::from_ip(loopback), cidr]
        );
        assert_eq!(persisted.settings.rules.len(), 1);
        let raw = fs::read_to_string(&app.path).expect("read persisted state");
        assert!(raw.contains("127.0.0.1"));
        assert!(raw.contains("custom-secret"));
        assert!(raw.contains("threshold"));

        let (status, _, body) = send(
            &app.app,
            Method::GET,
            "/api/settings",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, expected_view);
    }

    #[tokio::test]
    async fn settings_invalid_updates_leave_state_and_store_unchanged() {
        let app = TestApp::new("settings-invalid");
        let (cookie, csrf) = app.authenticated().await;
        let baseline = app.runtime.state.load().as_ref().clone();
        let baseline_bytes = fs::read(&app.path).expect("read persisted state");

        let invalid_cases = [
            json!({
                "rate_limit": { "requests_per_second": 0, "burst_size": 100 },
                "blacklist_ips": [],
                "threshold": 5,
                "rules": [],
            }),
            json!({
                "rate_limit": { "requests_per_second": 100, "burst_size": 200 },
                "blacklist_ips": [],
                "threshold": 5,
                "rules": [],
                "max_request_body_bytes": 0,
            }),
            json!({
                "rate_limit": { "requests_per_second": 100, "burst_size": 200 },
                "blacklist_ips": ["not-an-ip"],
                "threshold": 5,
                "rules": [],
            }),
            json!({
                "rate_limit": { "requests_per_second": 100, "burst_size": 200, "uri_requests_per_second": 0 },
                "blacklist_ips": [],
                "threshold": 5,
                "rules": [],
            }),
            json!({
                "rate_limit": { "requests_per_second": 100, "burst_size": 200, "uri_burst_size": 10 },
                "blacklist_ips": [],
                "threshold": 5,
                "rules": [],
            }),
            json!({
                "rate_limit": { "requests_per_second": 100, "burst_size": 200 },
                "blacklist_ips": [],
                "threshold": 5,
                "rules": [],
                "body_inspection_limit_bytes": 0,
            }),
            json!({
                "rate_limit": { "requests_per_second": 100, "burst_size": 200 },
                "blacklist_ips": [],
                "threshold": 5,
                "rules": [],
                "body_inspection_limit_bytes": 20_000_000,
            }),
            json!({
                "rate_limit": { "requests_per_second": 100, "burst_size": 200 },
                "blacklist_ips": [],
                "threshold": 5,
                "rules": [],
                "security_headers": {
                    "x_frame_options": "DENY\r\nX-Injected: 1",
                },
            }),
            json!({
                "rate_limit": { "requests_per_second": 100, "burst_size": 200 },
                "blacklist_ips": [],
                "threshold": 5,
                "rules": [],
                "geoip": {
                    "blocked_countries": ["USA"],
                },
            }),
            json!({
                "rate_limit": { "requests_per_second": 100, "burst_size": 200 },
                "blacklist_ips": [],
                "threshold": 5,
                "rules": [],
                "challenge": {
                    "enabled": true,
                    "difficulty_bits": 30,
                    "cookie_ttl_secs": 1800,
                },
            }),
            json!({
                "rate_limit": { "requests_per_second": 100, "burst_size": 200 },
                "blacklist_ips": [],
                "threshold": 5,
                "rules": [],
                "challenge": {
                    "enabled": true,
                    "difficulty_bits": 12,
                    "cookie_ttl_secs": 30,
                },
            }),
            json!({
                "rate_limit": { "requests_per_second": 100, "burst_size": 200 },
                "blacklist_ips": [],
                "threshold": 5,
                "rules": [],
                "challenge": {
                    "enabled": true,
                    "difficulty_bits": 12,
                    "cookie_ttl_secs": 600,
                    "score_threshold": 0,
                },
            }),
            json!({
                "rate_limit": { "requests_per_second": 100, "burst_size": 200 },
                "blacklist_ips": [],
                "threshold": 5,
                "rules": [],
                "disabled_builtin_categories": ["invalid-category"],
            }),
            json!({
                "rate_limit": { "requests_per_second": 100, "burst_size": 200 },
                "blacklist_ips": [],
                "threshold": 5,
                "rules": [],
                "body_inspection": {
                    "mode": "auto",
                    "excluded_paths": ["no-leading-slash"],
                },
            }),
            json!({
                "rate_limit": { "requests_per_second": 100, "burst_size": 200 },
                "blacklist_ips": [],
                "threshold": 5,
                "rules": [{
                    "id": "bad-regex",
                    "category": "sqli",
                    "kind": "regex",
                    "pattern": "(",
                    "score": 5,
                }],
            }),
            json!({
                "rate_limit": { "requests_per_second": 100, "burst_size": 200 },
                "blacklist_ips": [],
                "threshold": 5,
                "rules": [
                    {
                        "id": "duplicate",
                        "category": "xss",
                        "kind": "literal",
                        "pattern": "a",
                        "score": 5,
                    },
                    {
                        "id": "duplicate",
                        "category": "xss",
                        "kind": "literal",
                        "pattern": "b",
                        "score": 5,
                    },
                ],
            }),
        ];

        for case in invalid_cases {
            let (status, _, body) = send(
                &app.app,
                Method::PUT,
                "/api/settings",
                Some(case),
                Some(&cookie),
                Some(&csrf),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(body.get("error").is_some());
            assert_eq!(app.runtime.state.load().as_ref(), &baseline);
            assert_eq!(fs::read(&app.path).expect("read state"), baseline_bytes);
        }
    }

    #[tokio::test]
    async fn settings_require_auth_and_csrf() {
        let app = TestApp::new("settings-auth");
        let put_body = json!({
            "rate_limit": { "requests_per_second": 10, "burst_size": 20 },
            "blacklist_ips": [],
            "threshold": 7,
            "rules": [],
        });

        let (status, _, _) = send(&app.app, Method::GET, "/api/settings", None, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _, _) = send(
            &app.app,
            Method::PUT,
            "/api/settings",
            Some(put_body.clone()),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (cookie, _csrf) = app.authenticated().await;

        let (status, _, _) = send(
            &app.app,
            Method::PUT,
            "/api/settings",
            Some(put_body.clone()),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _, _) = send(
            &app.app,
            Method::PUT,
            "/api/settings",
            Some(put_body),
            Some(&cookie),
            Some("wrong-csrf"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _, body) = send(
            &app.app,
            Method::GET,
            "/api/settings",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["threshold"], 5);
    }

    #[tokio::test]
    async fn acme_settings_get_put_validation_and_disable() {
        let app = TestApp::new("acme-settings");
        let (cookie, csrf) = app.authenticated().await;

        let (status, _, body) = send(
            &app.app,
            Method::GET,
            "/api/acme/settings",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["configured"], Value::Bool(false));
        assert!(body["email"].is_null());

        let (status, _, _) = send(
            &app.app,
            Method::PUT,
            "/api/acme/settings",
            Some(json!({ "email": "ops@example.com" })),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _, _) = send(
            &app.app,
            Method::PUT,
            "/api/acme/settings",
            Some(json!({ "email": "not-an-email" })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _, _) = send(
            &app.app,
            Method::PUT,
            "/api/acme/settings",
            Some(json!({
                "email": null,
                "directory_url": "https://acme-staging-v02.api.letsencrypt.org/directory"
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _, body) = send(
            &app.app,
            Method::PUT,
            "/api/acme/settings",
            Some(json!({
                "email": " ops@example.com ",
                "directory_url": "https://acme-staging-v02.api.letsencrypt.org/directory"
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["configured"], Value::Bool(true));
        assert_eq!(body["email"], "ops@example.com");
        assert_eq!(
            body["directory_url"],
            "https://acme-staging-v02.api.letsencrypt.org/directory"
        );
        let state_cfg = app
            .runtime
            .state
            .load()
            .acme
            .clone()
            .expect("acme settings persisted");
        assert_eq!(state_cfg.email.as_deref(), Some("ops@example.com"));
        let acme_cfg = app.runtime.acme_config().expect("acme configured live");
        assert_eq!(acme_cfg.email, "ops@example.com");
        assert_eq!(
            acme_cfg.directory_url.as_deref(),
            Some("https://acme-staging-v02.api.letsencrypt.org/directory")
        );
        assert_eq!(
            persisted_state(&app.path)
                .acme
                .expect("persisted acme")
                .email
                .as_deref(),
            Some("ops@example.com")
        );

        let (status, _, body) = send(
            &app.app,
            Method::PUT,
            "/api/acme/settings",
            Some(json!({ "email": null, "directory_url": null })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["configured"], Value::Bool(false));
        assert!(app.runtime.acme_config().is_none());
        assert!(persisted_state(&app.path).acme.is_some());
    }

    #[tokio::test]
    async fn acme_request_requires_auth_csrf_and_config() {
        let app = TestApp::new("acme-auth");
        let request_body = json!({ "domains": ["acme.test"] });

        let (status, _, _) = send(
            &app.app,
            Method::POST,
            "/api/certificates/acme",
            Some(request_body.clone()),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (cookie, csrf) = app.authenticated().await;

        let (status, _, _) = send(
            &app.app,
            Method::POST,
            "/api/certificates/acme",
            Some(request_body.clone()),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _, _) = send(
            &app.app,
            Method::POST,
            "/api/certificates/acme",
            Some(request_body.clone()),
            Some(&cookie),
            Some("wrong-csrf"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _, body) = send(
            &app.app,
            Method::POST,
            "/api/certificates/acme",
            Some(request_body),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body["error"],
            "acme is not configured (set ACME email in Admin Settings)"
        );
        assert!(app.runtime.state.load().certificates.is_empty());
        assert!(persisted_state(&app.path).certificates.is_empty());
    }

    #[tokio::test]
    async fn acme_request_creates_pending_record_and_spawns_issuance() {
        let spawned_ids: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorder = Arc::clone(&spawned_ids);
        let spawner: IssuanceSpawner = Arc::new(move |_runtime, certificate_id| {
            recorder
                .lock()
                .expect("lock spawned ids")
                .push(certificate_id);
        });
        let acme = AcmeConfig {
            email: "admin@example.com".to_string(),
            directory_url: Some("http://127.0.0.1:1/directory".to_string()),
        };
        let app = TestApp::with_acme("acme-pending", acme, spawner);
        let (cookie, csrf) = app.authenticated().await;

        let (status, _, _) = send(
            &app.app,
            Method::POST,
            "/api/certificates/acme",
            Some(json!({ "domains": ["*.acme.test"] })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(app.runtime.state.load().certificates.is_empty());
        assert!(spawned_ids.lock().expect("lock spawned ids").is_empty());

        let (status, _, body) = send(
            &app.app,
            Method::POST,
            "/api/certificates/acme",
            Some(json!({ "domains": ["  ACME.Test. "] })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let id = body["id"]
            .as_str()
            .expect("pending certificate id")
            .to_string();
        assert_eq!(body["domains"], json!(["acme.test"]));
        assert_eq!(body["source"], "acme");
        assert_eq!(body["status"], "pending");
        assert!(body["not_after_unix"].is_null());
        assert!(body["last_error"].is_null());
        assert!(body.get("cert_pem").is_none());
        assert!(body.get("key_pem").is_none());

        let snapshot = app.runtime.state.load();
        assert_eq!(snapshot.certificates.len(), 1);
        let record = &snapshot.certificates[0];
        assert_eq!(record.id, id);
        assert_eq!(record.domains, vec!["acme.test".to_string()]);
        assert_eq!(record.source, CertSource::Acme);
        assert_eq!(record.status, CertStatus::Pending);
        assert!(record.cert_pem.is_empty());
        assert!(record.key_pem.is_empty());
        assert!(record.not_after_unix.is_none());
        assert!(record.last_error.is_none());
        drop(snapshot);

        let stored = persisted_state(&app.path);
        assert_eq!(stored.certificates.len(), 1);
        assert_eq!(stored.certificates[0].id, id);
        assert_eq!(stored.certificates[0].status, CertStatus::Pending);
        assert_eq!(
            spawned_ids.lock().expect("lock spawned ids").as_slice(),
            &[id]
        );
    }

    fn stub_update_status(update_available: bool, latest: &str) -> UpdateStatus {
        UpdateStatus {
            current_version: crate::VERSION.to_string(),
            latest_version: Some(latest.to_string()),
            update_available,
            asset_name: Some("rwaf-x86_64-unknown-linux-gnu.tar.gz".to_string()),
            download_url: Some("https://example.test/rwaf.tar.gz".to_string()),
            release_url: Some("https://example.test/release".to_string()),
            error: None,
        }
    }

    fn noop_update_apply() -> UpdateApplyFn {
        Arc::new(|| {
            Ok(UpdateResult {
                updated: false,
                version: Some(crate::VERSION.to_string()),
                restart_required: false,
                restarting: false,
                message: "unused".to_string(),
            })
        })
    }

    #[tokio::test]
    async fn update_status_requires_auth_and_returns_injected_status() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_check = Arc::clone(&calls);
        let check: UpdateCheckFn = Arc::new(move || {
            calls_for_check.fetch_add(1, Ordering::SeqCst);
            stub_update_status(true, "0.2.0")
        });
        let app = TestApp::with_update_fns("update-status", check, noop_update_apply());

        let (status, _, body) = send(
            &app.app,
            Method::GET,
            "/api/update/status",
            None,
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(body.get("error").is_some());
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let (cookie, _csrf) = app.authenticated().await;
        let (status, _, body) = send(
            &app.app,
            Method::GET,
            "/api/update/status",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["current_version"], json!(crate::VERSION));
        assert_eq!(body["latest_version"], json!("0.2.0"));
        assert_eq!(body["update_available"], Value::Bool(true));
        assert_eq!(
            body["asset_name"],
            json!("rwaf-x86_64-unknown-linux-gnu.tar.gz")
        );
        assert_eq!(
            body["download_url"],
            json!("https://example.test/rwaf.tar.gz")
        );
        assert_eq!(body["release_url"], json!("https://example.test/release"));
        assert_eq!(body["error"], Value::Null);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn update_status_reports_latest_when_up_to_date() {
        let check: UpdateCheckFn = Arc::new(|| stub_update_status(false, crate::VERSION));
        let app = TestApp::with_update_fns("update-status-current", check, noop_update_apply());
        let (cookie, _csrf) = app.authenticated().await;
        let (status, _, body) = send(
            &app.app,
            Method::GET,
            "/api/update/status",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["update_available"], Value::Bool(false));
        assert_eq!(body["latest_version"], json!(crate::VERSION));
    }

    #[tokio::test]
    async fn update_apply_requires_csrf_and_maps_errors() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_apply = Arc::clone(&calls);
        let apply: UpdateApplyFn = Arc::new(move || {
            calls_for_apply.fetch_add(1, Ordering::SeqCst);
            Err(UpdateError::Http("upstream unavailable".to_string()))
        });
        let check: UpdateCheckFn = Arc::new(|| stub_update_status(true, "0.2.0"));
        let app = TestApp::with_update_fns("update-apply-errors", check, apply);
        let (cookie, csrf) = app.authenticated().await;

        let (status, _, _) = send(&app.app, Method::POST, "/api/update", None, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _, body) = send(
            &app.app,
            Method::POST,
            "/api/update",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.get("error").is_some());

        let (status, _, _) = send(
            &app.app,
            Method::POST,
            "/api/update",
            None,
            Some(&cookie),
            Some("wrong-csrf"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let (status, _, body) = send(
            &app.app,
            Method::POST,
            "/api/update",
            None,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(body["error"], "upstream unavailable");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn update_apply_returns_injected_success_result() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_apply = Arc::clone(&calls);
        let apply: UpdateApplyFn = Arc::new(move || {
            calls_for_apply.fetch_add(1, Ordering::SeqCst);
            Ok(UpdateResult {
                updated: true,
                version: Some("0.2.0".to_string()),
                restart_required: true,
                restarting: false,
                message: "binary updated to v0.2.0; restart the rwaf service/task to apply"
                    .to_string(),
            })
        });
        let check: UpdateCheckFn = Arc::new(|| stub_update_status(true, "0.2.0"));
        let app = TestApp::with_update_fns("update-apply-ok", check, apply);
        let (cookie, csrf) = app.authenticated().await;

        let (status, _, body) = send(
            &app.app,
            Method::POST,
            "/api/update",
            None,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["updated"], Value::Bool(true));
        assert_eq!(body["version"], json!("0.2.0"));
        assert_eq!(body["restart_required"], Value::Bool(true));
        assert!(
            body["message"]
                .as_str()
                .is_some_and(|message| message.contains("restart"))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn update_apply_triggers_managed_restart() {
        let restarted = Arc::new(AtomicBool::new(false));
        let restarted_for_trigger = Arc::clone(&restarted);
        let apply: UpdateApplyFn = Arc::new(|| {
            Ok(UpdateResult {
                updated: true,
                version: Some("9.9.9".to_string()),
                restart_required: true,
                restarting: false,
                message: "binary updated".to_string(),
            })
        });
        let check: UpdateCheckFn = Arc::new(|| stub_update_status(true, "9.9.9"));
        let dir = TempDir::new("update-restart");
        let path = dir.join("state.json");
        let runtime =
            Arc::new(Runtime::load(Box::new(JsonStore::new(&path)), None).expect("load runtime"));
        let state = AdminState::with_update_fns(Arc::clone(&runtime), check, apply)
            .with_restart_trigger(move || restarted_for_trigger.store(true, Ordering::SeqCst));
        let app = TestApp {
            _dir: dir,
            path,
            app: router(Arc::new(state)),
            runtime,
        };
        let (cookie, csrf) = app.authenticated().await;
        let (status, _, body) = send(
            &app.app,
            Method::POST,
            "/api/update",
            None,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["updated"], Value::Bool(true));
        assert_eq!(body["restart_required"], Value::Bool(true));
        assert_eq!(body["restarting"], Value::Bool(true));
        assert!(restarted.load(Ordering::SeqCst));
    }

    #[test]
    fn update_error_mapping_uses_expected_statuses() {
        let cases = [
            (
                UpdateError::UnsupportedPlatform("plan9-sparc".to_string()),
                StatusCode::BAD_REQUEST,
            ),
            (
                UpdateError::NoAsset("rwaf-missing.tar.gz".to_string()),
                StatusCode::BAD_REQUEST,
            ),
            (
                UpdateError::Http("connection refused".to_string()),
                StatusCode::BAD_GATEWAY,
            ),
            (
                UpdateError::Json("bad json".to_string()),
                StatusCode::BAD_GATEWAY,
            ),
            (
                UpdateError::Archive("missing binary".to_string()),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (
                UpdateError::CurrentExe("no exe".to_string()),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (
                UpdateError::Replace("cannot rename".to_string()),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (
                UpdateError::Io(std::io::Error::other("disk full")),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ];
        for (err, expected) in cases {
            assert_eq!(map_update_error(err).status, expected);
        }
    }

    #[tokio::test]
    async fn static_assets_served_without_auth_with_content_types() {
        let app = TestApp::new("static-assets");
        let cases: [(&str, &str, &[&str]); 4] = [
            (
                "/",
                "text/html; charset=utf-8",
                &[
                    "<!DOCTYPE html>",
                    "rwaf",
                    "Admin Console",
                    "/i18n.js",
                    "/app.js",
                    "/styles.css",
                ],
            ),
            (
                "/i18n.js",
                "application/javascript; charset=utf-8",
                &["RWAF_I18N", "\"tr\"", "\"de\""],
            ),
            (
                "/app.js",
                "application/javascript; charset=utf-8",
                &[
                    "use strict",
                    "/api/setup/status",
                    "/api/hosts",
                    "X-CSRF-Token",
                ],
            ),
            (
                "/styles.css",
                "text/css; charset=utf-8",
                &["--accent", ".data-table", "prefers-reduced-motion"],
            ),
        ];

        for (uri, expected_type, needles) in cases {
            let request = Request::builder()
                .method(Method::GET)
                .uri(uri)
                .body(Body::empty())
                .expect("build static asset request");
            let response = app
                .app
                .clone()
                .oneshot(request)
                .await
                .expect("send static asset request");
            assert_eq!(response.status(), StatusCode::OK, "uri {uri}");
            let content_type = response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok());
            assert_eq!(content_type, Some(expected_type), "uri {uri}");
            let cache_control = response
                .headers()
                .get(CACHE_CONTROL)
                .and_then(|value| value.to_str().ok());
            assert_eq!(cache_control, Some("no-store"), "uri {uri}");

            let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .expect("read static asset body");
            let text = String::from_utf8_lossy(&bytes);
            for needle in needles {
                assert!(text.contains(needle), "uri {uri} should contain {needle}");
            }
        }

        let (status, _, body) =
            send(&app.app, Method::GET, "/api/setup/status", None, None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["needs_setup"], Value::Bool(true));
    }

    #[tokio::test]
    async fn host_upstream_tls_redacts_private_key_and_preserves_on_update() {
        let app = TestApp::new("tls-redaction");
        let (cookie, csrf) = app.authenticated().await;
        let (ca_pem, _) = generate_self_signed(&["ca.internal"]);
        let (client_cert, client_key) = generate_self_signed(&["client.internal"]);

        let create_payload = json!({
            "domains": ["mtls.test"],
            "scheme": "https",
            "upstream_host": "127.0.0.1",
            "upstream_port": 9443,
            "waf_enabled": true,
            "enabled": true,
            "upstream_tls": {
                "sni": "backend.internal",
                "ca_pem": ca_pem,
                "client_cert_pem": client_cert,
                "client_key_pem": client_key,
            },
        });
        let (status, _, created) = send(
            &app.app,
            Method::POST,
            "/api/hosts",
            Some(create_payload),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let id = created["id"].as_str().unwrap().to_string();
        assert!(created["upstream_tls"].get("client_key_pem").is_none());
        assert_eq!(created["upstream_tls"]["has_client_key"], true);
        assert_eq!(created["upstream_tls"]["sni"], "backend.internal");

        let (status, _, list) = send(
            &app.app,
            Method::GET,
            "/api/hosts",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(list[0]["upstream_tls"].get("client_key_pem").is_none());
        assert_eq!(list[0]["upstream_tls"]["has_client_key"], true);

        // Update host without resending client_key_pem -> server must preserve it.
        let update_payload = json!({
            "domains": ["mtls.test"],
            "scheme": "https",
            "upstream_host": "127.0.0.1",
            "upstream_port": 9443,
            "waf_enabled": true,
            "enabled": false,
            "upstream_tls": {
                "sni": "backend.internal",
                "ca_pem": ca_pem,
                "client_cert_pem": client_cert,
                "client_key_pem": null,
            },
        });
        let (status, _, updated) = send(
            &app.app,
            Method::PUT,
            &format!("/api/hosts/{id}"),
            Some(update_payload),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(updated["enabled"], false);
        assert!(updated["upstream_tls"].get("client_key_pem").is_none());
        assert_eq!(updated["upstream_tls"]["has_client_key"], true);
        assert!(
            app.runtime.state.load().hosts[0]
                .upstream_tls
                .as_ref()
                .and_then(|t| t.client_key_pem.as_deref())
                .is_some()
        );
    }

    #[tokio::test]
    async fn crs_import_requires_auth_csrf_and_reports_skipped_rules() {
        let app = TestApp::new("crs-import");
        let content = "SecRule REQUEST_URI \"@rx ^/admin\" \"id:920350,phase:1,deny,severity:'CRITICAL',t:urlDecodeUni,t:lowercase,tag:'attack-protocol',tag:'paranoia-level/2'\"\nSecRule ARGS \"@detectSQLi\" \"id:942100,phase:2,deny\"\n";
        let (status, _, _) = send(
            &app.app,
            Method::POST,
            "/api/crs/import",
            Some(json!({ "content": content })),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (cookie, csrf) = app.authenticated().await;
        let (status, _, _) = send(
            &app.app,
            Method::POST,
            "/api/crs/import",
            Some(json!({ "content": content })),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _, body) = send(
            &app.app,
            Method::POST,
            "/api/crs/import",
            Some(json!({ "content": content })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["imported"], 1);
        assert_eq!(body["rules"][0]["id"], "crs-920350");
        assert_eq!(body["rules"][0]["paranoia_level"], 2);
        assert_eq!(body["rules"][0]["crs_id"], 920350);
        assert_eq!(
            body["rules"][0]["transforms"],
            json!(["url_decode_uni", "lowercase"])
        );
        assert_eq!(body["skipped"].as_array().map(Vec::len), Some(1));
    }

    #[tokio::test]
    async fn honeypot_status_endpoint_requires_auth_and_reports_stopped_state() {
        let app = TestApp::new("honeypot-status");
        let (status, _, _) = send(
            &app.app,
            Method::GET,
            "/api/honeypot/status",
            None,
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (cookie, _csrf) = app.authenticated().await;
        let (status, _, body) = send(
            &app.app,
            Method::GET,
            "/api/honeypot/status",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["running"], false);
        assert_eq!(body["listen"], "127.0.0.1:9999");
        assert_eq!(body["hits"], 0);
        assert_eq!(body["captured_events"], 0);
        assert!(body.get("error").is_none_or(|v| v.is_null()));
    }

    #[tokio::test]
    async fn honeypot_events_endpoint_lists_filters_and_clears_with_rbac_and_csrf() {
        let app = TestApp::new("honeypot-events");
        let (status, _, _) = send(
            &app.app,
            Method::GET,
            "/api/honeypot/events",
            None,
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        app.runtime
            .honeypot
            .record_event(crate::honeypot::HoneypotEvent {
                id: 0,
                timestamp_unix: 1_700_000_010,
                client_ip: "203.0.113.9".to_string(),
                host: "app.example.com".to_string(),
                method: "POST".to_string(),
                path: "/wp-login.php".to_string(),
                user_agent: Some("sqlmap/1.7".to_string()),
                content_type: Some("application/x-www-form-urlencoded".to_string()),
                request_id: Some("req-abc".to_string()),
                reason: Some("honeypot_trap".to_string()),
                headers: vec![("referer".to_string(), "http://evil.test".to_string())],
                body_preview: Some("username=admin&password=pw".to_string()),
                body_size: 26,
                body_truncated: false,
                credentials: Some(crate::honeypot::CapturedCredentials {
                    username: Some("admin".to_string()),
                    password: Some("pw".to_string()),
                }),
            });

        let (admin_cookie, admin_csrf) = app.authenticated().await;
        let (status, _, body) = send(
            &app.app,
            Method::GET,
            "/api/honeypot/events?limit=50",
            None,
            Some(&admin_cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["total_captured"], 1);
        assert_eq!(body["total_hits"], 1);
        assert_eq!(body["capacity"], crate::honeypot::MAX_CAPTURED_EVENTS);
        assert_eq!(body["events"][0]["client_ip"], "203.0.113.9");
        assert_eq!(body["events"][0]["credentials"]["username"], "admin");

        // Search filter matches and excludes.
        let (status, _, hit) = send(
            &app.app,
            Method::GET,
            "/api/honeypot/events?search=sqlmap",
            None,
            Some(&admin_cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(hit["events"].as_array().map(Vec::len), Some(1));

        let (status, _, miss) = send(
            &app.app,
            Method::GET,
            "/api/honeypot/events?search=nope-no-match",
            None,
            Some(&admin_cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(miss["events"].as_array().map(Vec::len), Some(0));
        assert_eq!(miss["total_captured"], 1);

        // Missing CSRF must be rejected on DELETE.
        let (status, _, _) = send(
            &app.app,
            Method::DELETE,
            "/api/honeypot/events",
            None,
            Some(&admin_cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Create viewer and verify DELETE is forbidden.
        let (st, _, _) = send(
            &app.app,
            Method::POST,
            "/api/users",
            Some(json!({ "username": "viewer_hp", "password": "password123", "role": "viewer" })),
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let (st, v_cookie_opt, v_body) = send(
            &app.app,
            Method::POST,
            "/api/login",
            Some(json!({ "username": "viewer_hp", "password": "password123" })),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let v_cookie = v_cookie_opt.unwrap();
        let v_csrf = v_body["csrf_token"].as_str().unwrap().to_string();
        let (status, _, _) = send(
            &app.app,
            Method::DELETE,
            "/api/honeypot/events",
            None,
            Some(&v_cookie),
            Some(&v_csrf),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Admin DELETE clears events and records audit entry.
        let (status, _, cleared) = send(
            &app.app,
            Method::DELETE,
            "/api/honeypot/events",
            None,
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(cleared["cleared"], 1);
        assert_eq!(app.runtime.honeypot.status().captured_events, 0);

        let (status, _, audit) = send(
            &app.app,
            Method::GET,
            "/api/audit",
            None,
            Some(&admin_cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(audit["entries"].as_array().is_some_and(|entries| {
            entries
                .iter()
                .any(|e| e["action"] == "honeypot.events.clear")
        }));
    }

    #[tokio::test]
    async fn honeypot_events_endpoint_paginates_and_returns_summary() {
        let app = TestApp::new("honeypot-events-page");
        let items = [
            ("203.0.113.1", "GET", "/p1", 0usize, false, "alpha"),
            ("203.0.113.2", "POST", "/p2", 12usize, true, "alpha"),
            ("203.0.113.1", "GET", "/p3", 0usize, false, "beta"),
            ("203.0.113.3", "POST", "/p4", 18usize, true, "alpha"),
            ("203.0.113.4", "GET", "/p5", 0usize, false, "gamma"),
        ];
        for (idx, (ip, method, path, body_size, has_creds, ua)) in items.into_iter().enumerate() {
            app.runtime
                .honeypot
                .record_event(crate::honeypot::HoneypotEvent {
                    id: 0,
                    timestamp_unix: 1_700_000_100 + idx as i64,
                    client_ip: ip.to_string(),
                    host: "app.example.com".to_string(),
                    method: method.to_string(),
                    path: path.to_string(),
                    user_agent: Some(ua.to_string()),
                    content_type: None,
                    request_id: None,
                    reason: Some("honeypot_trap".to_string()),
                    headers: Vec::new(),
                    body_preview: None,
                    body_size,
                    body_truncated: false,
                    credentials: has_creds.then(|| crate::honeypot::CapturedCredentials {
                        username: Some("admin".to_string()),
                        password: Some("pw".to_string()),
                    }),
                });
        }

        let (admin_cookie, _) = app.authenticated().await;
        let (status, _, p1) = send(
            &app.app,
            Method::GET,
            "/api/honeypot/events?limit=2&offset=0",
            None,
            Some(&admin_cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(p1["total_captured"], 5);
        assert_eq!(p1["total_matched"], 5);
        assert_eq!(p1["offset"], 0);
        assert_eq!(p1["limit"], 2);
        assert_eq!(p1["has_more"], true);
        assert_eq!(p1["events"].as_array().map(Vec::len), Some(2));
        assert_eq!(p1["events"][0]["path"], "/p5");
        assert_eq!(p1["events"][1]["path"], "/p4");
        assert_eq!(p1["summary"]["unique_ips"], 4);
        assert_eq!(p1["summary"]["credential_attempts"], 2);
        assert_eq!(p1["summary"]["post_payloads"], 2);

        let (status, _, p3) = send(
            &app.app,
            Method::GET,
            "/api/honeypot/events?limit=2&offset=4",
            None,
            Some(&admin_cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(p3["offset"], 4);
        assert_eq!(p3["has_more"], false);
        assert_eq!(p3["events"].as_array().map(Vec::len), Some(1));
        assert_eq!(p3["events"][0]["path"], "/p1");
        assert_eq!(p3["summary"]["unique_ips"], 4);

        let (status, _, filtered) = send(
            &app.app,
            Method::GET,
            "/api/honeypot/events?limit=1&offset=1&search=alpha",
            None,
            Some(&admin_cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(filtered["total_captured"], 5);
        assert_eq!(filtered["total_matched"], 3);
        assert_eq!(filtered["has_more"], true);
        assert_eq!(filtered["events"][0]["path"], "/p2");
        assert_eq!(filtered["summary"]["unique_ips"], 3);
        assert_eq!(filtered["summary"]["credential_attempts"], 2);
        assert_eq!(filtered["summary"]["post_payloads"], 2);
    }

    #[tokio::test]
    async fn bots_api_settings_stats_test_clear_and_log_filter() {
        let app = TestApp::new("bots-api");
        let (status, _, _) = send(&app.app, Method::GET, "/api/bots/stats", None, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (admin_cookie, admin_csrf) = app.authenticated().await;

        // Roundtrip bots policy via /api/settings.
        let (status, _, mut settings) = send(
            &app.app,
            Method::GET,
            "/api/settings",
            None,
            Some(&admin_cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        settings["bots"]["ai_crawler"] = json!("block");
        settings["bots"]["custom_rules"] = json!([
            {
                "id": "allow-oai",
                "name": "OpenAI Search",
                "pattern": "OAI-SearchBot",
                "category": "ai_crawler",
                "action": "allow",
                "enabled": true
            }
        ]);
        let (status, _, _) = send(
            &app.app,
            Method::PUT,
            "/api/settings",
            Some(settings),
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // /api/bots/test reflects live updated policy.
        let (status, _, gpt) = send(
            &app.app,
            Method::POST,
            "/api/bots/test",
            Some(json!({ "user_agent": "GPTBot/1.2" })),
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(gpt["matched"], true);
        assert_eq!(gpt["name"], "GPTBot");
        assert_eq!(gpt["category"], "ai_crawler");
        assert_eq!(gpt["action"], "block");

        let (status, _, oai) = send(
            &app.app,
            Method::POST,
            "/api/bots/test",
            Some(json!({ "user_agent": "OAI-SearchBot/1.0" })),
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(oai["action"], "allow");
        assert_eq!(oai["is_custom"], true);

        // Record stats + log entry and filter /api/logs?bot_category=ai_crawler.
        app.runtime.bots.observe(
            Some(crate::state::BotCategory::AiCrawler),
            Some("GPTBot"),
            LogAction::Block,
            "203.0.113.42",
            1_700_000_100,
        );
        app.runtime.logs.record(crate::logs::LogEntry {
            id: 0,
            timestamp_unix: 1_700_000_100,
            request_id: "00000000-0000-4000-8000-000000000099".to_string(),
            client_ip: "203.0.113.42".to_string(),
            country: None,
            method: "GET".to_string(),
            host: "app.test".to_string(),
            path: "/".to_string(),
            status: 403,
            action: LogAction::Block,
            reason: "bot".to_string(),
            risk_score: 0,
            matched_rules: Vec::new(),
            latency_ms: 1,
            ja4h: None,
            bot_category: Some("ai_crawler".to_string()),
            bot_name: Some("GPTBot".to_string()),
        });
        let (status, _, stats) = send(
            &app.app,
            Method::GET,
            "/api/bots/stats",
            None,
            Some(&admin_cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(stats["bot_requests"], 1);
        assert_eq!(stats["bots"][0]["name"], "GPTBot");

        let (status, _, logs) = send(
            &app.app,
            Method::GET,
            "/api/logs?bot_category=ai_crawler",
            None,
            Some(&admin_cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(logs["entries"].as_array().map(Vec::len), Some(1));
        assert_eq!(logs["entries"][0]["bot_name"], "GPTBot");

        // Clear stats requires CSRF + Operator+.
        let (status, _, _) = send(
            &app.app,
            Method::DELETE,
            "/api/bots/stats",
            None,
            Some(&admin_cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = send(
            &app.app,
            Method::DELETE,
            "/api/bots/stats",
            None,
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(app.runtime.bots.snapshot().bot_requests, 0);
    }

    #[tokio::test]
    async fn settings_redacts_alerting_secrets_preserves_and_clears() {
        let app = TestApp::new("settings-secret-redact");
        let (cookie, csrf) = app.authenticated().await;

        let (_, _, initial) = send(
            &app.app,
            Method::GET,
            "/api/settings",
            None,
            Some(&cookie),
            None,
        )
        .await;
        let mut put = initial.clone();
        put["alerting"]["enabled"] = json!(true);
        put["alerting"]["webhook_url"] = json!("https://hooks.example.test/secret-path");
        put["alerting"]["telegram_bot_token"] = json!("12345:SECRET_TOKEN");
        put["alerting"]["telegram_chat_id"] = json!("@secops");

        let (status, _, saved) = send(
            &app.app,
            Method::PUT,
            "/api/settings",
            Some(put),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(saved["alerting"]["webhook_url"], Value::Null);
        assert_eq!(saved["alerting"]["has_webhook_url"], true);
        assert_eq!(saved["alerting"]["telegram_bot_token"], Value::Null);
        assert_eq!(saved["alerting"]["has_telegram_bot_token"], true);

        let mut preserve = saved.clone();
        preserve["threshold"] = json!(7);
        let (status, _, preserved) = send(
            &app.app,
            Method::PUT,
            "/api/settings",
            Some(preserve),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(preserved["alerting"]["has_webhook_url"], true);
        assert_eq!(preserved["alerting"]["has_telegram_bot_token"], true);
        let stored = app.runtime.state.load();
        assert_eq!(
            stored.settings.alerting.webhook_url.as_deref(),
            Some("https://hooks.example.test/secret-path")
        );
        assert_eq!(
            stored.settings.alerting.telegram_bot_token.as_deref(),
            Some("12345:SECRET_TOKEN")
        );

        let mut cleared = preserved.clone();
        cleared["alerting"]["enabled"] = json!(false);
        cleared["alerting"]["telegram_chat_id"] = Value::Null;
        cleared["clear_webhook_url"] = json!(true);
        cleared["clear_telegram_bot_token"] = json!(true);
        let (status, _, after_clear) = send(
            &app.app,
            Method::PUT,
            "/api/settings",
            Some(cleared),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(after_clear["alerting"]["has_webhook_url"], false);
        assert_eq!(after_clear["alerting"]["has_telegram_bot_token"], false);
        let stored = app.runtime.state.load();
        assert!(stored.settings.alerting.webhook_url.is_none());
        assert!(stored.settings.alerting.telegram_bot_token.is_none());
    }

    #[tokio::test]
    async fn faz1_host_types_cors_headers_rewrite_and_compression_roundtrip() {
        let app = TestApp::new("faz1-admin-roundtrip");
        let (cookie, csrf) = app.authenticated().await;

        let redirect_payload = json!({
            "domains": ["old.example.com"],
            "host_type": "redirect",
            "force_https": true,
            "redirect_to": "https://new.example.com",
            "redirect_status": 308,
            "redirect_preserve_path": true,
            "waf_enabled": true,
            "enabled": true
        });
        let (status, _, created_redirect) = send(
            &app.app,
            Method::POST,
            "/api/hosts",
            Some(redirect_payload),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "redirect={created_redirect}");
        assert_eq!(created_redirect["host_type"], "redirect");
        assert_eq!(created_redirect["redirect_status"], 308);
        assert_eq!(created_redirect["force_https"], true);

        let block_payload = json!({
            "domains": ["dead.example.com"],
            "host_type": "block404",
            "waf_enabled": true,
            "enabled": true
        });
        let (status, _, created_block) = send(
            &app.app,
            Method::POST,
            "/api/hosts",
            Some(block_payload),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "block={created_block}");
        assert_eq!(created_block["host_type"], "block404");

        let proxy_payload = json!({
            "domains": ["*.app.example.com"],
            "host_type": "proxy",
            "scheme": "http",
            "upstream_host": "127.0.0.1",
            "upstream_port": 8081,
            "upstream_host_header": "$upstream",
            "lb_algorithm": "least_connections",
            "passive_max_fails": 3,
            "passive_fail_timeout_secs": 20,
            "waf_enabled": true,
            "enabled": true,
            "custom_headers": {
                "set_request_headers": [{ "name": "X-Edge", "value": "rwaf" }],
                "remove_request_headers": ["X-Internal"],
                "set_response_headers": [{ "name": "X-Served-By", "value": "rwaf" }],
                "remove_response_headers": ["X-Powered-By"]
            },
            "cors": {
                "enabled": true,
                "allowed_origins": ["https://spa.example.com"],
                "allowed_methods": ["GET", "POST", "OPTIONS"],
                "allowed_headers": ["Authorization"],
                "expose_headers": ["X-Request-Id"],
                "allow_credentials": true,
                "max_age_secs": 300
            },
            "path_routes": [{
                "path_prefix": "/api",
                "strip_prefix": true,
                "rewrite_prefix": "/v2",
                "upstream_host_header": "api.internal",
                "scheme": "http",
                "upstream_host": "127.0.0.1",
                "upstream_port": 9091
            }]
        });
        let (status, _, created_proxy) = send(
            &app.app,
            Method::POST,
            "/api/hosts",
            Some(proxy_payload),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "proxy={created_proxy}");
        assert_eq!(created_proxy["lb_algorithm"], "least_connections");
        assert_eq!(created_proxy["cors"]["enabled"], true);
        assert_eq!(created_proxy["path_routes"][0]["strip_prefix"], true);
        assert_eq!(created_proxy["path_routes"][0]["rewrite_prefix"], "/v2");
        assert_eq!(
            created_proxy["path_routes"][0]["upstream_host_header"],
            "api.internal"
        );

        let (_, _, initial_settings) = send(
            &app.app,
            Method::GET,
            "/api/settings",
            None,
            Some(&cookie),
            None,
        )
        .await;
        let mut put = initial_settings;
        put["compression"] = json!({
            "enabled": true,
            "gzip": true,
            "brotli": false,
            "min_bytes": 512,
            "content_types": ["text/", "application/json"]
        });
        let (status, _, saved_settings) = send(
            &app.app,
            Method::PUT,
            "/api/settings",
            Some(put),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "settings={saved_settings}");
        assert_eq!(saved_settings["compression"]["enabled"], true);
        assert_eq!(saved_settings["compression"]["brotli"], false);
        assert_eq!(saved_settings["compression"]["min_bytes"], 512);
    }

    #[tokio::test]
    async fn faz2_challenge_secret_geoip_reload_crs_data_and_settings_roundtrip() {
        let app = TestApp::new("faz2-admin-roundtrip");
        let (cookie, csrf) = app.authenticated().await;

        let (status, _, _) = send(
            &app.app,
            Method::POST,
            "/api/geoip/reload",
            None,
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _, reload_body) = send(
            &app.app,
            Method::POST,
            "/api/geoip/reload",
            None,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "reload={reload_body}");
        assert_eq!(reload_body["reloaded"], false);

        let (status, _, crs_body) = send(
            &app.app,
            Method::POST,
            "/api/crs/import",
            Some(json!({
                "content": "SecRule ARGS \"@pmFromFile terms.data\" \"id:910,phase:2,deny\"",
                "data_files": { "terms.data": "badword\n" }
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "crs={crs_body}");
        assert_eq!(crs_body["imported"], 1);

        let (_, _, initial) = send(
            &app.app,
            Method::GET,
            "/api/settings",
            None,
            Some(&cookie),
            None,
        )
        .await;
        let mut put = initial;
        put["challenge"]["enabled"] = json!(true);
        put["challenge"]["provider"] = json!("turnstile");
        put["challenge"]["site_key"] = json!("site-abc");
        put["challenge"]["secret_key"] = json!("super-secret-key");
        put["body_inspection"]["inspect_multipart"] = json!(true);
        put["fingerprint"] = json!({
            "enabled": true,
            "blocked_ja4h": ["ge11nn020000_aaa_000_000"],
            "challenge_ja4h": [],
            "blocked_tls_profiles": ["tlsv1.0_old"]
        });
        put["rate_limit"]["rules"] = json!([{
            "id": "api-rl",
            "name": "API Limit",
            "enabled": true,
            "host": "*.example.com",
            "path_prefix": "/api/",
            "methods": ["POST"],
            "requests_per_second": 5,
            "burst_size": 10,
            "action": "challenge",
            "ban_ttl_secs": 60
        }]);
        put["rate_limit"]["brute_force"] = json!([{
            "id": "bf-1",
            "name": "Login BF",
            "enabled": true,
            "path_prefix": "/login",
            "methods": ["POST"],
            "status_codes": [401],
            "max_failures": 5,
            "window_secs": 60,
            "ban_ttl_secs": 300
        }]);
        put["response_inspection"]["custom_rules"] = json!([{
            "id": "custom-iban",
            "name": "IBAN",
            "pattern": "TR[0-9]{24}",
            "enabled": true
        }]);
        let (status, _, saved) = send(
            &app.app,
            Method::PUT,
            "/api/settings",
            Some(put),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "saved={saved}");
        assert_eq!(saved["challenge"]["secret_key"], Value::Null);
        assert_eq!(saved["challenge"]["has_secret_key"], true);
        assert_eq!(saved["body_inspection"]["inspect_multipart"], true);
        assert_eq!(saved["fingerprint"]["enabled"], true);
        assert_eq!(saved["rate_limit"]["rules"][0]["id"], "api-rl");
        assert_eq!(saved["rate_limit"]["brute_force"][0]["id"], "bf-1");
        assert_eq!(
            saved["response_inspection"]["custom_rules"][0]["id"],
            "custom-iban"
        );

        let mut cleared = saved;
        cleared["challenge"]["enabled"] = json!(false);
        cleared["clear_challenge_secret_key"] = json!(true);
        let (status, _, after_clear) = send(
            &app.app,
            Method::PUT,
            "/api/settings",
            Some(cleared),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(after_clear["challenge"]["has_secret_key"], false);
    }

    #[tokio::test]
    async fn faz3_health_metrics_headers_audit_password_backup_restore_and_dry_run() {
        let app = TestApp::new("faz3-admin-ops");

        // Unauthenticated probes + security headers
        let hz_req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/healthz")
            .body(axum::body::Body::empty())
            .unwrap();
        let hz_resp = app.app.clone().oneshot(hz_req).await.unwrap();
        assert_eq!(hz_resp.status(), StatusCode::OK);
        let headers = hz_resp.headers().clone();
        let hz_bytes = axum::body::to_bytes(hz_resp.into_body(), 1024 * 64)
            .await
            .unwrap();
        let hz: Value = serde_json::from_slice(&hz_bytes).unwrap();
        assert_eq!(hz["status"], "ok");
        assert_eq!(
            headers
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        assert!(headers.get("content-security-policy").is_some());

        let (status, _, rz) = send(&app.app, Method::GET, "/readyz", None, None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(rz["ready"], true);

        // /metrics requires auth
        let (status, _, _) = send(&app.app, Method::GET, "/metrics", None, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (cookie, csrf) = app.authenticated().await;

        // /metrics returns Prometheus exposition format
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/metrics")
            .header(COOKIE, &cookie)
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let metrics_text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(metrics_text.contains("rwaf_build_info"));
        assert!(metrics_text.contains("rwaf_log_dropped_disk_writes_total"));

        // /api/status exposes drop counters
        let (status, _, st) = send(
            &app.app,
            Method::GET,
            "/api/status",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(st["log_dropped_disk_writes"], 0);
        assert_eq!(st["syslog_dropped_messages"], 0);
        assert_eq!(st["syslog_errors"], 0);

        // WAF dry-run detects SQLi without recording to LogStore
        let before_logs = app.runtime.logs.stats().total_requests;
        let (status, _, dry) = send(
            &app.app,
            Method::POST,
            "/api/waf/test",
            Some(json!({
                "method": "GET",
                "path": "/",
                "query": "id=1 UNION SELECT * FROM users"
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "dry={dry}");
        assert_eq!(dry["blocked"], true);
        assert!(dry["ja4h"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(app.runtime.logs.stats().total_requests, before_logs);

        // Backup redacts secrets and restore preserves stored secrets
        let (_, _, initial_settings) = send(
            &app.app,
            Method::GET,
            "/api/settings",
            None,
            Some(&cookie),
            None,
        )
        .await;
        let mut with_secret = initial_settings;
        with_secret["alerting"]["enabled"] = json!(true);
        with_secret["alerting"]["webhook_url"] = json!("https://hooks.example.test/keep-me");
        let (status, _, _) = send(
            &app.app,
            Method::PUT,
            "/api/settings",
            Some(with_secret),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, _, backup) = send(
            &app.app,
            Method::GET,
            "/api/backup",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(backup["settings"]["alerting"]["webhook_url"], Value::Null);

        let (status, _, restored) = send(
            &app.app,
            Method::POST,
            "/api/restore",
            Some(backup),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "restored={restored}");
        assert_eq!(
            app.runtime
                .state
                .load()
                .settings
                .alerting
                .webhook_url
                .as_deref(),
            Some("https://hooks.example.test/keep-me")
        );

        // Password change rejects bad current password, keeps current session, revokes other
        let mut login_req = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/api/login")
            .header(CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(
                json!({ "username": "admin", "password": "password123" }).to_string(),
            ))
            .unwrap();
        login_req.extensions_mut().insert(ConnectInfo(
            "127.0.0.1:12345".parse::<SocketAddr>().unwrap(),
        ));
        let login_resp = app.app.clone().oneshot(login_req).await.unwrap();
        assert_eq!(login_resp.status(), StatusCode::OK);
        let other_cookie = cookie_pair(
            login_resp
                .headers()
                .get(SET_COOKIE)
                .unwrap()
                .to_str()
                .unwrap(),
        );
        let (status, _, _) = send(
            &app.app,
            Method::POST,
            "/api/account/password",
            Some(json!({
                "current_password": "wrong-password",
                "new_password": "new-strong-password"
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _, _) = send(
            &app.app,
            Method::POST,
            "/api/account/password",
            Some(json!({
                "current_password": "password123",
                "new_password": "new-strong-password"
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (other_status, _, _) = send(
            &app.app,
            Method::GET,
            "/api/status",
            None,
            Some(&other_cookie),
            None,
        )
        .await;
        assert_eq!(other_status, StatusCode::UNAUTHORIZED);

        // Audit log contains our mutations
        let (status, _, audit) = send(
            &app.app,
            Method::GET,
            "/api/audit",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let actions: Vec<&str> = audit["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["action"].as_str())
            .collect();
        assert!(actions.contains(&"password_change"), "actions={actions:?}");
        assert!(actions.contains(&"config_restore"), "actions={actions:?}");
        assert!(actions.contains(&"settings_update"), "actions={actions:?}");
    }

    #[test]
    fn session_store_enforces_ttl_and_max_capacity() {
        let store = SessionStore::default();
        let now = now_unix_secs();
        store.insert(
            "expired".to_string(),
            Session {
                username: "admin".to_string(),
                role: AdminRole::Admin,
                csrf_token: "c".to_string(),
                created_at_unix: now - 100,
                expires_at_unix: now - 1,
            },
        );
        assert!(store.get("expired").is_none());

        for i in 0..(MAX_ACTIVE_SESSIONS + 5) {
            store.insert(
                format!("tok-{i}"),
                Session {
                    username: "admin".to_string(),
                    role: AdminRole::Admin,
                    csrf_token: "c".to_string(),
                    created_at_unix: now + i as i64,
                    expires_at_unix: now + SESSION_TTL_SECS,
                },
            );
        }
        assert!(store.sessions.len() <= MAX_ACTIVE_SESSIONS);
        assert!(store.get("tok-0").is_none());
        assert!(
            store
                .get(&format!("tok-{}", MAX_ACTIVE_SESSIONS + 4))
                .is_some()
        );
    }

    #[test]
    fn secure_cookie_flag_tracks_https_header() {
        let mut plain = HeaderMap::new();
        assert!(!request_is_https(&plain));
        assert!(!session_cookie("tok", false).contains("Secure"));
        plain.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        assert!(request_is_https(&plain));
        assert!(session_cookie("tok", true).contains("; Secure"));
    }

    #[test]
    fn admin_spawn_on_surfaces_bind_error() {
        let app = TestApp::new("faz3-spawn-on");
        let admin_state = Arc::new(AdminState::new(Arc::clone(&app.runtime)));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = busy.local_addr().unwrap();
        assert!(matches!(
            spawn_on(addr, admin_state, rt.handle()),
            Err(AdminError::Bind(_))
        ));
    }

    #[tokio::test]
    async fn stage3a_cache_and_access_lists_admin_roundtrip() {
        let app = TestApp::new("stage3a-cache-acl");
        let (cookie, csrf) = app.authenticated().await;

        let (st, _, stats) = send(
            &app.app,
            Method::GET,
            "/api/cache/stats",
            None,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(stats["enabled"], false);

        let (st, _, purged) = send(
            &app.app,
            Method::POST,
            "/api/cache/purge",
            Some(json!({ "host": "app.test" })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(purged["purged"], 0);

        let (st, _, created_acl) = send(
            &app.app,
            Method::POST,
            "/api/access-lists",
            Some(json!({
                "name": "Office Only",
                "satisfy_any": false,
                "pass_auth_header": false,
                "users": [{ "username": "alice", "password": "secret" }],
                "clients": [{ "directive": "allow", "address": "192.168.1.0/24" }]
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "acl={created_acl}");
        let acl_id = created_acl["id"].as_str().unwrap().to_string();
        assert!(created_acl["users"][0].get("password_hash").is_none());
        assert_eq!(created_acl["in_use"], false);

        let (st, _, updated_acl) = send(
            &app.app,
            Method::PUT,
            &format!("/api/access-lists/{acl_id}"),
            Some(json!({
                "name": "Office + Staff",
                "satisfy_any": true,
                "pass_auth_header": true,
                "users": [{ "username": "alice" }],
                "clients": [{ "directive": "allow", "address": "10.0.0.0/8" }]
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "acl={updated_acl}");
        assert_eq!(updated_acl["satisfy_any"], true);

        let (st, _, host) = send(
            &app.app,
            Method::POST,
            "/api/hosts",
            Some(json!({
                "domains": ["secure.test"],
                "scheme": "http",
                "upstream_host": "127.0.0.1",
                "upstream_port": 8080,
                "cache_enabled": true,
                "cache_ttl_secs": 120,
                "access_list_id": acl_id
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "host={host}");
        assert_eq!(host["cache_enabled"], true);
        assert_eq!(host["cache_ttl_secs"], 120);
        assert_eq!(host["access_list_id"], acl_id);

        let (st, _, _) = send(
            &app.app,
            Method::DELETE,
            &format!("/api/access-lists/{acl_id}"),
            None,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn stage3b_rbac_user_crud_and_role_enforcement() {
        let app = TestApp::new("stage3b-rbac");
        let (admin_cookie, admin_csrf) = app.authenticated().await;

        // Create viewer & operator
        let (st, _, _) = send(
            &app.app,
            Method::POST,
            "/api/users",
            Some(json!({ "username": "viewer1", "password": "password123", "role": "viewer" })),
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);

        let (st, _, _) = send(
            &app.app,
            Method::POST,
            "/api/users",
            Some(json!({ "username": "ops1", "password": "password123", "role": "operator" })),
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);

        // Login as viewer1
        let (st, v_cookie_opt, body) = send(
            &app.app,
            Method::POST,
            "/api/login",
            Some(json!({ "username": "viewer1", "password": "password123" })),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "body={body}");
        assert_eq!(body["role"], "viewer");
        let v_cookie = v_cookie_opt.unwrap();
        let v_csrf = body["csrf_token"].as_str().unwrap().to_string();

        // Viewer can read & dry-run, cannot mutate hosts or read /api/users or /api/backup
        let (st, _, _) = send(
            &app.app,
            Method::GET,
            "/api/hosts",
            None,
            Some(&v_cookie),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = send(
            &app.app,
            Method::POST,
            "/api/waf/test",
            Some(json!({ "method": "GET", "path": "/", "query": "a=1" })),
            Some(&v_cookie),
            Some(&v_csrf),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = send(
            &app.app,
            Method::POST,
            "/api/hosts",
            Some(json!({ "domains": ["x.test"], "host_type": "block404" })),
            Some(&v_cookie),
            Some(&v_csrf),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _, _) = send(
            &app.app,
            Method::GET,
            "/api/users",
            None,
            Some(&v_cookie),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _, _) = send(
            &app.app,
            Method::GET,
            "/api/backup",
            None,
            Some(&v_cookie),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Login as ops1
        let (st, o_cookie_opt, body) = send(
            &app.app,
            Method::POST,
            "/api/login",
            Some(json!({ "username": "ops1", "password": "password123" })),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "body={body}");
        assert_eq!(body["role"], "operator");
        let o_cookie = o_cookie_opt.unwrap();
        let o_csrf = body["csrf_token"].as_str().unwrap().to_string();

        // Operator can create hosts & purge cache, cannot manage users or backup
        let (st, _, _) = send(
            &app.app,
            Method::POST,
            "/api/hosts",
            Some(json!({ "domains": ["ops.test"], "host_type": "block404" })),
            Some(&o_cookie),
            Some(&o_csrf),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let (st, _, _) = send(
            &app.app,
            Method::GET,
            "/api/users",
            None,
            Some(&o_cookie),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _, _) = send(
            &app.app,
            Method::GET,
            "/api/backup",
            None,
            Some(&o_cookie),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Last admin cannot be demoted or deleted
        let (st, _, _) = send(
            &app.app,
            Method::PUT,
            "/api/users/admin",
            Some(json!({ "role": "viewer" })),
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Viewer can change own password without logging out admin
        let (st, _, _) = send(
            &app.app,
            Method::POST,
            "/api/account/password",
            Some(json!({ "current_password": "password123", "new_password": "newpassword123" })),
            Some(&v_cookie),
            Some(&v_csrf),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = send(
            &app.app,
            Method::GET,
            "/api/hosts",
            None,
            Some(&admin_cookie),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // Admin deletes viewer1; viewer1 session is revoked
        let (st, _, _) = send(
            &app.app,
            Method::DELETE,
            "/api/users/viewer1",
            None,
            Some(&admin_cookie),
            Some(&admin_csrf),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = send(
            &app.app,
            Method::GET,
            "/api/hosts",
            None,
            Some(&v_cookie),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn stage3b_dns01_acme_settings_redaction_and_wildcard() {
        let app = TestApp::new("stage3b-dns01");
        let (cookie, csrf) = app.authenticated().await;

        let (st, _, saved) = send(
            &app.app,
            Method::PUT,
            "/api/acme/settings",
            Some(json!({
                "email": "ops@example.test",
                "challenge_type": "dns01",
                "dns_provider": {
                    "provider": "webhook",
                    "api_token": "super-secret-dns-token",
                    "webhook_url": "https://dns.example.test/hook",
                    "propagation_secs": 10
                }
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "saved={saved}");
        assert_eq!(saved["challenge_type"], "dns01");
        assert_eq!(saved["dns_provider"]["has_api_token"], true);
        assert!(saved["dns_provider"].get("api_token").is_none());

        // Blank api_token preserves existing secret
        let (st, _, kept) = send(
            &app.app,
            Method::PUT,
            "/api/acme/settings",
            Some(json!({
                "email": "ops@example.test",
                "challenge_type": "dns01",
                "dns_provider": {
                    "provider": "webhook",
                    "webhook_url": "https://dns.example.test/hook",
                    "propagation_secs": 15
                }
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(kept["dns_provider"]["has_api_token"], true);

        // HTTP-01 rejects wildcard
        let (st, _, _) = send(
            &app.app,
            Method::POST,
            "/api/certificates/acme",
            Some(json!({
                "domains": ["*.example.test"],
                "challenge_type": "http01"
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // DNS-01 accepts wildcard
        let (st, _, cert) = send(
            &app.app,
            Method::POST,
            "/api/certificates/acme",
            Some(json!({
                "domains": ["*.example.test"]
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED, "cert={cert}");
        assert_eq!(cert["status"], "pending");

        // Clear api_token
        let (st, _, cleared) = send(
            &app.app,
            Method::PUT,
            "/api/acme/settings",
            Some(json!({
                "email": "ops@example.test",
                "challenge_type": "http01",
                "dns_provider": {
                    "provider": "none",
                    "clear_api_token": true
                }
            })),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(cleared["dns_provider"]["has_api_token"], false);
    }
}
