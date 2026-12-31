// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::certs::{
    CertsError, build_certified_key, domain_covered, parse_cert_domains, parse_cert_expiry,
};
use crate::feeds;
use crate::logs::{LogAction, LogQuery, entries_to_csv};
use crate::runtime::{Runtime, RuntimeError};
use crate::state::{
    AcmeSettings, AdminAccount, CertSource, CertStatus, CertificateRecord, HostWafPolicy,
    HttpHealthCheckConfig, PathRoute, ProxyHost, UpstreamScheme, UpstreamTarget, UpstreamTlsConfig,
    WafSettings, default_upstream_weight, normalize_domain, normalize_path_prefix,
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
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

const SESSION_COOKIE: &str = "rwaf_session";
const CSRF_HEADER: &str = "x-csrf-token";
const LOGIN_ATTEMPTS_PER_MINUTE: u32 = 5;
const MIN_PASSWORD_CHARS: usize = 8;
const MAX_PASSWORD_BYTES: usize = 256;

type LoginLimiter = RateLimiter<IpAddr, DashMapStateStore<IpAddr>, DefaultClock>;

type IssuanceSpawner = Arc<dyn Fn(Arc<Runtime>, String) + Send + Sync>;
type UpdateCheckFn = Arc<dyn Fn() -> UpdateStatus + Send + Sync>;
type UpdateApplyFn = Arc<dyn Fn() -> Result<UpdateResult, UpdateError> + Send + Sync>;
type RestartTrigger = Arc<dyn Fn() + Send + Sync>;

#[derive(Debug, Clone)]
pub struct Session {
    pub username: String,
    pub csrf_token: String,
}

#[derive(Debug, Default)]
struct SessionStore {
    sessions: DashMap<String, Session>,
}

impl SessionStore {
    fn insert(&self, token: String, session: Session) {
        self.sessions.insert(token, session);
    }

    fn get(&self, token: &str) -> Option<Session> {
        self.sessions.get(token).map(|entry| entry.value().clone())
    }

    fn remove(&self, token: &str) -> Option<Session> {
        self.sessions.remove(token).map(|(_, session)| session)
    }
}

pub struct AdminState {
    pub runtime: Arc<Runtime>,
    sessions: Arc<SessionStore>,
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

fn session_cookie(token: &str) -> String {
    format!("{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/")
}

fn cleared_session_cookie() -> String {
    format!("{SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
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

fn create_session(state: &AdminState, username: String) -> Result<(String, Session), ApiError> {
    let token = random_token()?;
    let csrf_token = random_token()?;
    let session = Session {
        username,
        csrf_token,
    };
    state.sessions.insert(token.clone(), session.clone());
    Ok((token, session))
}

fn session_json_response(
    state: &AdminState,
    username: String,
    status: StatusCode,
) -> Result<Response, ApiError> {
    let (token, session) = create_session(state, username)?;
    let mut response = (
        status,
        Json(json!({
            "username": session.username,
            "csrf_token": session.csrf_token,
        })),
    )
        .into_response();
    set_cookie_header(&mut response, session_cookie(&token))?;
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

fn require_admin(state: &AdminState, headers: &HeaderMap) -> Result<(), ApiError> {
    let _ = require_session(state, headers)?;
    Ok(())
}

fn require_admin_mutation(state: &AdminState, headers: &HeaderMap) -> Result<(), ApiError> {
    let (_, session) = require_session(state, headers)?;
    require_csrf(headers, &session)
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

#[derive(Debug, Deserialize)]
struct HostInput {
    domains: Vec<String>,
    #[serde(default)]
    scheme: UpstreamScheme,
    upstream_host: String,
    upstream_port: u16,
    #[serde(default = "default_upstream_weight")]
    upstream_weight: u32,
    #[serde(default)]
    upstream_http2: bool,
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
}

fn normalize_path_route(mut route: PathRoute) -> PathRoute {
    route.path_prefix = normalize_path_prefix(&route.path_prefix);
    route.upstream_tls = route.upstream_tls.and_then(|cfg| cfg.normalized());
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
            scheme: self.scheme,
            upstream_host: self.upstream_host,
            upstream_port: self.upstream_port,
            upstream_weight: self.upstream_weight,
            upstream_http2: self.upstream_http2,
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
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct ProxyHostView {
    id: String,
    domains: Vec<String>,
    scheme: UpstreamScheme,
    upstream_host: String,
    upstream_port: u16,
    upstream_weight: u32,
    upstream_http2: bool,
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
}

impl From<&ProxyHost> for ProxyHostView {
    fn from(host: &ProxyHost) -> Self {
        Self {
            id: host.id.clone(),
            domains: host.domains.clone(),
            scheme: host.scheme,
            upstream_host: host.upstream_host.clone(),
            upstream_port: host.upstream_port,
            upstream_weight: host.upstream_weight,
            upstream_http2: host.upstream_http2,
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

async fn get_acme_settings(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&state, &headers)?;
    let snapshot = state.runtime.state.load();
    let settings = snapshot.acme.clone().unwrap_or_default();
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
    Ok(Json(json!({
        "email": email,
        "directory_url": directory_url,
        "configured": email.is_some(),
    })))
}

async fn update_acme_settings(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    payload: Result<Json<AcmeSettings>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin_mutation(&state, &headers)?;
    let AcmeSettings {
        email,
        directory_url,
    } = parse_json(payload)?;
    let normalized = AcmeSettings {
        email: email.and_then(|value| {
            let trimmed = value.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }),
        directory_url: directory_url.and_then(|value| {
            let trimmed = value.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }),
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
    Ok(Json(json!({
        "email": email,
        "directory_url": directory_url,
        "configured": email.is_some(),
    })))
}

#[derive(Debug, Deserialize)]
struct AcmeCertificateRequest {
    domains: Vec<String>,
}

async fn setup_status(State(state): State<Arc<AdminState>>) -> Json<serde_json::Value> {
    let needs_setup = state.runtime.state.load().admin.is_none();
    Json(json!({ "needs_setup": needs_setup }))
}

async fn setup(
    State(state): State<Arc<AdminState>>,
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
            });
            Ok(next)
        })
        .map_err(map_runtime_error)?;
    session_json_response(&state, username, StatusCode::CREATED)
}

async fn login(
    State(state): State<Arc<AdminState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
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

    let admin = state.runtime.state.load().admin.clone();
    let Some(admin) = admin else {
        return Err(ApiError::invalid_credentials());
    };

    let username_matches = constant_time_eq(payload.username.trim(), &admin.username);
    let password_matches = verify_password(&payload.password, &admin.password_hash);
    if !(username_matches && password_matches) {
        return Err(ApiError::invalid_credentials());
    }

    session_json_response(&state, admin.username, StatusCode::OK)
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
    }

    let mut response = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    set_cookie_header(&mut response, cleared_session_cookie())?;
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
    require_admin_mutation(&state, &headers)?;
    let _guard = state.update_lock.lock().await;
    let apply = Arc::clone(&state.update_apply);
    let mut result = run_blocking("update apply task failed", move || apply())
        .await?
        .map_err(map_update_error)?;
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
        })).collect::<Vec<_>>(),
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
    require_admin_mutation(&state, &headers)?;
    let input = parse_json(payload)?;
    let id = random_id()?;
    let host = input.into_host(id);
    let view = ProxyHostView::from(&host);
    state
        .runtime
        .mutate(move |current| {
            let mut next = current.clone();
            next.hosts.push(host);
            Ok(next)
        })
        .map_err(map_runtime_error)?;
    Ok((StatusCode::CREATED, Json(view)).into_response())
}

async fn update_host(
    State(state): State<Arc<AdminState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<HostInput>, JsonRejection>,
) -> Result<Json<ProxyHostView>, ApiError> {
    require_admin_mutation(&state, &headers)?;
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
    Ok(Json(view))
}

async fn delete_host(
    State(state): State<Arc<AdminState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin_mutation(&state, &headers)?;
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
    require_admin_mutation(&state, &headers)?;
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
    Ok((StatusCode::CREATED, Json(CertMeta::from(&record))).into_response())
}

async fn delete_certificate(
    State(state): State<Arc<AdminState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin_mutation(&state, &headers)?;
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
    Ok(Json(json!({ "ok": true })))
}

async fn request_acme_certificate(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    payload: Result<Json<AcmeCertificateRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    require_admin_mutation(&state, &headers)?;
    let AcmeCertificateRequest { domains } = parse_json(payload)?;
    if state.runtime.acme_config().is_none() {
        return Err(ApiError::bad_request(
            "acme is not configured (set ACME email in Admin Settings)",
        ));
    }
    let domains = crate::acme::normalize_and_validate_domains(&domains)
        .map_err(|err| ApiError::bad_request(err.to_string()))?;

    let record = CertificateRecord {
        id: random_id()?,
        domains,
        cert_pem: String::new(),
        key_pem: String::new(),
        source: CertSource::Acme,
        not_after_unix: None,
        status: CertStatus::Pending,
        last_error: None,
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
    require_admin_mutation(&state, &headers)?;
    state
        .runtime
        .logs
        .clear()
        .map_err(|err| ApiError::internal("failed to clear logs", err))?;
    Ok(Json(json!({ "ok": true })))
}

async fn get_settings(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<WafSettings>, ApiError> {
    require_admin(&state, &headers)?;
    let settings = state.runtime.state.load().settings.clone();
    Ok(Json(settings))
}

async fn update_settings(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    payload: Result<Json<WafSettings>, JsonRejection>,
) -> Result<Json<WafSettings>, ApiError> {
    require_admin_mutation(&state, &headers)?;
    let settings = parse_json(payload)?;
    let settings_for_mutation = settings.clone();
    state
        .runtime
        .mutate(move |current| {
            let mut next = current.clone();
            next.settings = settings_for_mutation;
            next.prune_ip_feed_cache();
            Ok(next)
        })
        .map_err(map_runtime_error)?;
    Ok(Json(settings))
}

#[derive(Debug, Deserialize)]
struct CrsImportRequest {
    content: String,
}

const MAX_CRS_IMPORT_BYTES: usize = 4 * 1024 * 1024;

async fn import_crs_rules(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    payload: Result<Json<CrsImportRequest>, JsonRejection>,
) -> Result<Json<crate::crs::CrsImportReport>, ApiError> {
    require_admin_mutation(&state, &headers)?;
    let request = parse_json(payload)?;
    if request.content.len() > MAX_CRS_IMPORT_BYTES {
        return Err(ApiError::bad_request(
            "CRS import content is too large (max 4 MiB)",
        ));
    }
    Ok(Json(crate::crs::import_crs(&request.content)))
}

async fn honeypot_status(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Result<Json<crate::honeypot::HoneypotServerStatus>, ApiError> {
    require_admin(&state, &headers)?;
    Ok(Json(state.runtime.honeypot.status()))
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

const INDEX_HTML: &str = include_str!("../admin-ui/index.html");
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

async fn app_asset() -> Response {
    static_response("application/javascript; charset=utf-8", APP_JS)
}

async fn styles_asset() -> Response {
    static_response("text/css; charset=utf-8", STYLES_CSS)
}

pub fn router(state: Arc<AdminState>) -> axum::Router {
    axum::Router::new()
        .route("/", get(index_asset))
        .route("/app.js", get(app_asset))
        .route("/styles.css", get(styles_asset))
        .route("/api/setup/status", get(setup_status))
        .route("/api/setup", post(setup))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/session", get(session_status))
        .route("/api/status", get(admin_status))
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
        .route("/api/crs/import", post(import_crs_rules))
        .route("/api/honeypot/status", get(honeypot_status))
        .route(
            "/api/acme/settings",
            get(get_acme_settings).put(update_acme_settings),
        )
        .route("/api/ip-feeds/status", get(get_ip_feed_status))
        .route("/api/ip-feeds/refresh", post(refresh_ip_feeds))
        .route("/api/logs", get(get_logs).delete(clear_logs))
        .route("/api/logs/export", get(export_logs))
        .route("/api/alerts/history", get(alert_history))
        .route("/api/alerts/test", post(alert_test))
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
            csrf_token: "csrf-token-123".to_string(),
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
            })
        );

        let updated_settings = json!({
            "rate_limit": {
                "requests_per_second": 50,
                "burst_size": 100,
                "uri_requests_per_second": 10,
                "uri_burst_size": 20,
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
        assert_eq!(body, updated_settings);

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
        assert_eq!(body, updated_settings);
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
        let cases: [(&str, &str, &[&str]); 3] = [
            (
                "/",
                "text/html; charset=utf-8",
                &[
                    "<!DOCTYPE html>",
                    "rwaf",
                    "Admin Console",
                    "/app.js",
                    "/styles.css",
                ],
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
        assert!(body.get("error").is_none_or(|v| v.is_null()));
    }
}
