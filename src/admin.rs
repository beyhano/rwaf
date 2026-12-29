use crate::runtime::{Runtime, RuntimeError};
use crate::state::AdminAccount;
use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use dashmap::DashMap;
use governor::clock::DefaultClock;
use governor::state::keyed::DashMapStateStore;
use governor::{Quota, RateLimiter};
use serde::Deserialize;
use serde_json::json;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::thread::JoinHandle;

const SESSION_COOKIE: &str = "rwaf_session";
const CSRF_HEADER: &str = "x-csrf-token";
const LOGIN_ATTEMPTS_PER_MINUTE: u32 = 5;
const MIN_PASSWORD_CHARS: usize = 8;

type LoginLimiter = RateLimiter<String, DashMapStateStore<String>, DefaultClock>;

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
}

impl AdminState {
    pub fn new(runtime: Arc<Runtime>) -> Self {
        let attempts = NonZeroU32::new(LOGIN_ATTEMPTS_PER_MINUTE).unwrap_or(NonZeroU32::MIN);
        let quota = Quota::per_minute(attempts);
        Self {
            runtime,
            sessions: Arc::new(SessionStore::default()),
            login_limiter: RateLimiter::dashmap(quota),
        }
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

fn random_token() -> Result<String, ApiError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|err| ApiError::internal("failed to generate random token", err))?;
    Ok(hex_encode(&bytes))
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

fn normalize_username(username: &str) -> String {
    username.trim().to_ascii_lowercase()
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
        other => ApiError::internal("failed to apply runtime state", other),
    }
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
    if payload.password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(ApiError::bad_request(
            "password must be at least 8 characters",
        ));
    }

    let mut new_state = state.runtime.state.load().as_ref().clone();
    if new_state.admin.is_some() {
        return Err(ApiError::conflict("admin account already exists"));
    }

    let password_hash = hash_password(&payload.password)?;
    let username = username.to_string();
    new_state.admin = Some(AdminAccount {
        username: username.clone(),
        password_hash,
    });
    state.runtime.apply(new_state).map_err(map_runtime_error)?;
    session_json_response(&state, username, StatusCode::CREATED)
}

async fn login(
    State(state): State<Arc<AdminState>>,
    payload: Result<Json<LoginRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let payload = parse_json(payload)?;
    let rate_key = normalize_username(&payload.username);
    if state.login_limiter.check_key(&rate_key).is_err() {
        return Err(ApiError::too_many_requests());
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
    Ok(Json(json!({
        "hosts": snapshot.hosts.len(),
        "certificates": snapshot.certificates.len(),
    })))
}

pub fn router(state: Arc<AdminState>) -> axum::Router {
    axum::Router::new()
        .route("/api/setup/status", get(setup_status))
        .route("/api/setup", post(setup))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/session", get(session_status))
        .route("/api/status", get(admin_status))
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
                        if let Err(err) = axum::serve(listener, router(state)).await {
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
    use crate::state::AppState;
    use crate::store::JsonStore;
    use axum::Router;
    use axum::body::Body;
    use axum::http::header::{CONTENT_TYPE, COOKIE, SET_COOKIE};
    use axum::http::{HeaderName, Method, Request};
    use serde_json::{Value, json};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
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
    }

    impl TestApp {
        fn new(label: &str) -> Self {
            let dir = TempDir::new(label);
            let path = dir.join("state.json");
            let runtime =
                Arc::new(Runtime::load(Box::new(JsonStore::new(&path))).expect("load runtime"));
            let state = Arc::new(AdminState::new(runtime));
            let app = router(state);
            Self {
                _dir: dir,
                path,
                app,
            }
        }
    }

    async fn send(
        app: &Router,
        method: Method,
        uri: &str,
        body: Option<Value>,
        cookie: Option<&str>,
        csrf: Option<&str>,
    ) -> (StatusCode, Option<String>, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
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
            Runtime::load(Box::new(JsonStore::new(dir.join("state.json")))).expect("load runtime"),
        );
        let state = Arc::new(AdminState::new(runtime));
        assert!(matches!(start(addr, state), Err(AdminError::Bind(_))));
    }
}
