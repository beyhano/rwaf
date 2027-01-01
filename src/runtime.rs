// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::access_list::AccessListTable;
use crate::alerts::AlertManager;
use crate::bots::BotEngine;
use crate::cache::ResponseCache;
use crate::certs::{CertStore, CertsError};
use crate::challenges::AcmeChallenges;
use crate::config::{AcmeConfig, GeoIpConfig};
use crate::geoip::{DynamicGeoIp, GeoIpDb, GeoIpError};
use crate::honeypot::HoneypotController;
use crate::icap::IcapService;
use crate::js_challenge::JsChallengeEngine;
use crate::logs::{DEFAULT_RING_CAPACITY, LogStore};
use crate::ratelimit::{DynamicGuard, GuardError, TrafficGuard};
use crate::routes::{RouteBuildError, RouteTable};
use crate::state::{AcmeSettings, AppState, IpEntry, StateError};
use crate::store::{StateStore, StoreError};
use crate::syslog::SyslogSink;
use crate::waf::{WafEngine, WafError};
use arc_swap::ArcSwap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Poll interval for detecting external edits to the persisted state file.
pub const STATE_WATCH_INTERVAL_SECS: u64 = 2;

/// Builds a [`TrafficGuard`] from persisted state: manual settings lists plus
/// entries from the last good cache of every enabled IP feed whose cached
/// source URL/format still matches its current configuration. When
/// `burst_size` is unset, the burst equals `requests_per_second`.
pub fn build_guard(state: &AppState) -> Result<TrafficGuard, GuardError> {
    let settings = &state.settings;
    let requests_per_second = settings.rate_limit.requests_per_second;
    let burst_size = settings
        .rate_limit
        .burst_size
        .unwrap_or(requests_per_second);
    let mut feed_entries: Vec<IpEntry> = Vec::new();
    for cache in &state.ip_feed_cache {
        let matches_config = settings.ip_feeds.iter().any(|feed| {
            feed.enabled
                && feed.id == cache.id
                && feed.url == cache.url
                && feed.format == cache.format
        });
        if matches_config {
            feed_entries.extend(cache.entries.iter().copied());
        }
    }
    TrafficGuard::with_full_config(
        &settings.allowlist_ips,
        &settings.blacklist_ips,
        &feed_entries,
        &settings.trusted_proxies,
        requests_per_second,
        burst_size,
        settings.rate_limit.uri_requests_per_second,
        settings.rate_limit.uri_burst_size,
        &settings.rate_limit.rules,
        &settings.rate_limit.brute_force,
    )
}

#[derive(Debug)]
pub enum RuntimeError {
    State(StateError),
    Store(StoreError),
    Certs(CertsError),
    Waf(WafError),
    Guard(GuardError),
    GeoIp(GeoIpError),
    NotFound(String),
    Conflict(String),
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuntimeError::State(err) => write!(f, "{err}"),
            RuntimeError::Store(err) => write!(f, "{err}"),
            RuntimeError::Certs(err) => write!(f, "{err}"),
            RuntimeError::Waf(err) => write!(f, "{err}"),
            RuntimeError::Guard(err) => write!(f, "{err}"),
            RuntimeError::GeoIp(err) => write!(f, "{err}"),
            RuntimeError::NotFound(message) => write!(f, "{message}"),
            RuntimeError::Conflict(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for RuntimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RuntimeError::State(err) => Some(err),
            RuntimeError::Store(err) => Some(err),
            RuntimeError::Certs(err) => Some(err),
            RuntimeError::Waf(err) => Some(err),
            RuntimeError::Guard(err) => Some(err),
            RuntimeError::GeoIp(err) => Some(err),
            RuntimeError::NotFound(_) | RuntimeError::Conflict(_) => None,
        }
    }
}

impl From<StateError> for RuntimeError {
    fn from(err: StateError) -> Self {
        RuntimeError::State(err)
    }
}

impl From<StoreError> for RuntimeError {
    fn from(err: StoreError) -> Self {
        RuntimeError::Store(err)
    }
}

impl From<CertsError> for RuntimeError {
    fn from(err: CertsError) -> Self {
        RuntimeError::Certs(err)
    }
}

impl From<WafError> for RuntimeError {
    fn from(err: WafError) -> Self {
        RuntimeError::Waf(err)
    }
}

impl From<GuardError> for RuntimeError {
    fn from(err: GuardError) -> Self {
        RuntimeError::Guard(err)
    }
}

impl From<GeoIpError> for RuntimeError {
    fn from(err: GeoIpError) -> Self {
        RuntimeError::GeoIp(err)
    }
}

impl From<RouteBuildError> for RuntimeError {
    fn from(err: RouteBuildError) -> Self {
        match err {
            RouteBuildError::Waf(err) => RuntimeError::Waf(err),
            RouteBuildError::Certs(err) => RuntimeError::Certs(err),
        }
    }
}

/// Shared runtime snapshot and live configuration holders used by the proxy
/// and the admin API. Every live component is held behind an `Arc` so it can be
/// swapped atomically by [`Runtime::apply`].
pub struct Runtime {
    pub state: Arc<ArcSwap<AppState>>,
    pub routes: Arc<ArcSwap<RouteTable>>,
    pub certs: Arc<ArcSwap<CertStore>>,
    pub waf: Arc<WafEngine>,
    pub guard: Arc<DynamicGuard>,
    pub geoip: Arc<DynamicGeoIp>,
    pub js_challenge: Arc<JsChallengeEngine>,
    pub logs: Arc<LogStore>,
    pub alerts: Arc<AlertManager>,
    pub challenges: Arc<AcmeChallenges>,
    pub store: Arc<dyn StateStore>,
    pub syslog: Arc<SyslogSink>,
    pub icap: Arc<IcapService>,
    pub honeypot: HoneypotController,
    pub cache: Arc<ResponseCache>,
    pub bots: Arc<BotEngine>,
    pub access_lists: Arc<ArcSwap<AccessListTable>>,
    pub ip_feed_refresh_lock: tokio::sync::Mutex<()>,
    write_lock: Mutex<()>,
}

impl Runtime {
    /// Loads persisted state from `store` (or uses [`AppState::default`] when
    /// the store is empty), validates it, and builds all live components.
    pub fn load(
        store: Box<dyn StateStore>,
        acme: Option<AcmeConfig>,
    ) -> Result<Self, RuntimeError> {
        Self::load_with_options(store, acme, None, None)
    }

    /// Same as [`Runtime::load`] with an optional GeoIP `.mmdb` database config.
    pub fn load_with_geoip(
        store: Box<dyn StateStore>,
        acme: Option<AcmeConfig>,
        geoip_config: Option<GeoIpConfig>,
    ) -> Result<Self, RuntimeError> {
        Self::load_with_options(store, acme, geoip_config, None)
    }

    /// Loads runtime state with optional GeoIP database and persistent log store.
    pub fn load_with_options(
        store: Box<dyn StateStore>,
        acme: Option<AcmeConfig>,
        geoip_config: Option<GeoIpConfig>,
        logs: Option<Arc<LogStore>>,
    ) -> Result<Self, RuntimeError> {
        Self::load_with_options_and_syslog(
            store,
            acme,
            geoip_config,
            logs,
            Arc::new(SyslogSink::new()),
        )
    }

    /// Same as [`Runtime::load_with_options`] while sharing the process-wide
    /// syslog sink used by the tracing tee writer.
    pub fn load_with_options_and_syslog(
        store: Box<dyn StateStore>,
        acme: Option<AcmeConfig>,
        geoip_config: Option<GeoIpConfig>,
        logs: Option<Arc<LogStore>>,
        syslog: Arc<SyslogSink>,
    ) -> Result<Self, RuntimeError> {
        let loaded = store.load()?;
        let mut state = loaded.unwrap_or_default();
        let mut seeded_acme = false;
        // Legacy bootstrap compatibility: an ACME block in config.json is
        // imported into persisted state only when the state has no ACME block
        // at all. Once written, Admin Settings owns ACME configuration.
        if state.acme.is_none()
            && let Some(cfg) = &acme
        {
            let email = cfg.email.trim();
            let directory_url = cfg
                .directory_url
                .as_deref()
                .map(str::trim)
                .filter(|url| !url.is_empty())
                .map(str::to_string);
            state.acme = Some(AcmeSettings {
                email: (!email.is_empty()).then(|| email.to_string()),
                directory_url,
                ..AcmeSettings::default()
            });
            seeded_acme = true;
        }
        state.validate()?;
        if seeded_acme {
            store.save(&state)?;
        }

        let routes = RouteTable::try_from_state(&state)?;
        let certs = CertStore::from_state(&state)?;
        let waf = WafEngine::from_settings(&state.settings)?;
        let guard = build_guard(&state)?;
        let (geoip_db, geoip_path) = match geoip_config {
            Some(cfg) => (GeoIpDb::open_file(&cfg.db_path)?, Some(cfg.db_path)),
            None => (GeoIpDb::empty(), None),
        };
        let geoip = DynamicGeoIp::new_with_path(geoip_db, geoip_path, &state.settings.geoip);
        let js_challenge =
            JsChallengeEngine::new(state.challenge_secret.as_deref(), &state.settings.challenge);
        let logs = logs.unwrap_or_else(|| LogStore::in_memory(DEFAULT_RING_CAPACITY));
        let alerts = Arc::new(AlertManager::new(&state.settings.alerting));
        let store: Arc<dyn StateStore> = Arc::from(store);
        syslog.apply_settings(&state.settings.syslog);
        let icap = Arc::new(IcapService::new());
        icap.apply_settings(&state.settings.icap);
        let honeypot = HoneypotController::new();
        honeypot.apply_settings(&state.settings.honeypot.embedded_server);
        let cache = Arc::new(ResponseCache::new(&state.settings.cache));
        let bots = Arc::new(BotEngine::new(&state.settings.bots));
        let access_lists = Arc::new(ArcSwap::from_pointee(AccessListTable::from_state(&state)));

        Ok(Self {
            state: Arc::new(ArcSwap::from_pointee(state)),
            routes: Arc::new(ArcSwap::from_pointee(routes)),
            certs: Arc::new(ArcSwap::from_pointee(certs)),
            waf: Arc::new(waf),
            guard: Arc::new(DynamicGuard::new(guard)),
            geoip: Arc::new(geoip),
            js_challenge: Arc::new(js_challenge),
            logs,
            alerts,
            challenges: Arc::new(AcmeChallenges::new()),
            store,
            syslog,
            icap,
            honeypot,
            cache,
            bots,
            access_lists,
            ip_feed_refresh_lock: tokio::sync::Mutex::new(()),
            write_lock: Mutex::new(()),
        })
    }

    /// Returns the active ACME configuration from persisted state. `None`
    /// means ACME issuance/renewal is disabled (email empty or ACME block
    /// absent). Admin Settings manages this live.
    pub fn acme_config(&self) -> Option<AcmeConfig> {
        let state = self.state.load();
        let settings = state.acme.as_ref()?;
        let email = settings.email.as_deref()?.trim();
        if email.is_empty() {
            return None;
        }
        Some(AcmeConfig {
            email: email.to_string(),
            directory_url: settings
                .directory_url
                .as_deref()
                .map(str::trim)
                .filter(|url| !url.is_empty())
                .map(str::to_string),
        })
    }

    /// Validates and applies a complete replacement state. State mutations are
    /// serialized so concurrent writers cannot lose each other's changes.
    pub fn apply(&self, new_state: AppState) -> Result<(), RuntimeError> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.apply_locked(new_state, true)
    }

    /// Runs a read-modify-write transaction against the latest runtime state.
    /// The runtime lock is held while `f` builds the next state and while the
    /// resulting state is validated, persisted, and swapped into the live
    /// components. Callers must not hold this lock across async waits.
    pub fn mutate<F>(&self, f: F) -> Result<AppState, RuntimeError>
    where
        F: FnOnce(&AppState) -> Result<AppState, RuntimeError>,
    {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = self.state.load().as_ref().clone();
        let next = f(&current)?;
        self.apply_locked(next.clone(), true)?;
        Ok(next)
    }

    /// Reloads persisted state from the store and swaps it into the live
    /// components without persisting again. Returns `Ok(false)` when the
    /// stored state matches the current live state. Used by the state-file
    /// watcher and `SIGHUP` handler.
    pub fn reload_from_store(&self) -> Result<bool, RuntimeError> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(mut loaded) = self.store.load()? else {
            return Ok(false);
        };
        if loaded.challenge_secret.is_none() {
            loaded.challenge_secret = Some(self.js_challenge.secret_hex().to_string());
        }
        if self.state.load().as_ref() == &loaded {
            return Ok(false);
        }
        self.apply_locked(loaded, false)?;
        Ok(true)
    }

    /// Validates and applies a new state. All derivable components are built
    /// before the state is persisted so that validation/build failures leave
    /// both memory and disk unchanged. The persisted state is then swapped into
    /// the live route table, certificate store, WAF engine, traffic guard, and
    /// state snapshot.
    fn apply_locked(&self, mut new_state: AppState, persist: bool) -> Result<(), RuntimeError> {
        new_state.validate()?;
        if new_state.challenge_secret.is_none() {
            new_state.challenge_secret = Some(self.js_challenge.secret_hex().to_string());
        }

        let previous_routes = self.routes.load();
        let routes = RouteTable::try_from_state_preserving(&new_state, Some(&previous_routes))?;
        let certs = CertStore::from_state(&new_state)?;
        // Compile the rule set once up front so invalid regex rules fail before
        // the state is persisted, then swap the compiled snapshot atomically.
        let compiled_waf = WafEngine::compile_ruleset(&new_state.settings)?;
        let guard = build_guard(&new_state)?;

        if persist {
            self.store.save(&new_state)?;
        }

        self.routes.store(Arc::new(routes));
        self.certs.store(Arc::new(certs));
        self.waf.swap_ruleset(compiled_waf);
        self.guard.replace(guard);
        self.geoip.replace_policy(&new_state.settings.geoip);
        self.js_challenge
            .apply_settings(&new_state.settings.challenge);
        self.alerts.apply_settings(&new_state.settings.alerting);
        self.syslog.apply_settings(&new_state.settings.syslog);
        self.icap.apply_settings(&new_state.settings.icap);
        self.honeypot
            .apply_settings(&new_state.settings.honeypot.embedded_server);
        self.cache.apply_settings(&new_state.settings.cache);
        self.bots.apply_settings(&new_state.settings.bots);
        self.access_lists
            .store(Arc::new(AccessListTable::from_state(&new_state)));
        self.state.store(Arc::new(new_state));
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StateFileFingerprint {
    modified: Option<std::time::SystemTime>,
    len: u64,
}

fn state_file_fingerprint(path: &Path) -> Option<StateFileFingerprint> {
    let metadata = std::fs::metadata(path).ok()?;
    Some(StateFileFingerprint {
        modified: metadata.modified().ok(),
        len: metadata.len(),
    })
}

/// Watches the persisted state file for external modifications and reloads
/// live configuration through [`Runtime::reload_from_store`]. Invalid or
/// unreadable files are logged and the current live state is preserved.
pub async fn state_file_watch_loop(runtime: Arc<Runtime>, path: PathBuf) {
    let mut last_fingerprint = state_file_fingerprint(&path);
    loop {
        tokio::time::sleep(Duration::from_secs(STATE_WATCH_INTERVAL_SECS)).await;
        let Some(fingerprint) = state_file_fingerprint(&path) else {
            continue;
        };
        if last_fingerprint == Some(fingerprint) {
            continue;
        }
        last_fingerprint = Some(fingerprint);
        match runtime.reload_from_store() {
            Ok(true) => tracing::info!(
                state_path = %path.display(),
                "persisted state reloaded from file"
            ),
            Ok(false) => {}
            Err(err) => tracing::warn!(
                state_path = %path.display(),
                error = %err,
                "failed to reload persisted state; keeping current configuration"
            ),
        }
    }
}

/// Handles `SIGHUP` on Unix by immediately reloading persisted state from the
/// store. Other shutdown signals remain owned by the Pingora server watcher.
#[cfg(unix)]
pub async fn sighup_reload_loop(runtime: Arc<Runtime>) {
    use tokio::signal::unix::{SignalKind, signal};
    let mut hangup = match signal(SignalKind::hangup()) {
        Ok(stream) => stream,
        Err(err) => {
            tracing::warn!(error = %err, "failed to install SIGHUP reload handler");
            return;
        }
    };
    while hangup.recv().await.is_some() {
        match runtime.reload_from_store() {
            Ok(true) => tracing::info!("persisted state reloaded after SIGHUP"),
            Ok(false) => tracing::info!("SIGHUP received; persisted state unchanged"),
            Err(err) => tracing::warn!(
                error = %err,
                "failed to reload persisted state after SIGHUP"
            ),
        }
        match runtime.geoip.reload_db() {
            Ok(true) => tracing::info!("GeoIP database reloaded after SIGHUP"),
            Ok(false) => {}
            Err(err) => tracing::warn!(
                error = %err,
                "failed to reload GeoIP database after SIGHUP"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certs::{DynamicCertResolver, parse_cert_expiry};
    use crate::config::{AcmeConfig, RuleConfig, RuleKind, RuleTarget};
    use crate::ratelimit::TrafficVerdict;
    use crate::state::{
        AcmeSettings, AdminAccount, CertSource, CertStatus, CertificateRecord,
        DEFAULT_BODY_INSPECTION_LIMIT_BYTES, DEFAULT_MAX_REQUEST_BODY_BYTES, IpFeedCacheEntry,
        IpFeedConfig, IpFeedFormat, ProxyHost, RateLimitSettings, SecurityHeadersSettings,
        UpstreamScheme, WafMode, WafSettings,
    };
    use crate::store::JsonStore;
    use pingora::http::RequestHeader;
    use rcgen::{CertificateParams, KeyPair};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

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
            let path =
                std::env::temp_dir().join(format!("rwaf-runtime-{pid}-{nanos}-{id}-{label}"));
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

    fn generate_self_signed(domains: &[&str]) -> (String, String) {
        let key = KeyPair::generate().expect("generate test key pair");
        let params =
            CertificateParams::new(domains.iter().map(|d| d.to_string()).collect::<Vec<_>>())
                .expect("build certificate params");
        let cert = params.self_signed(&key).expect("sign self-signed cert");
        (cert.pem(), key.serialize_pem())
    }

    fn active_cert(id: &str, domains: &[&str]) -> CertificateRecord {
        let (cert_pem, key_pem) = generate_self_signed(domains);
        let not_after_unix = parse_cert_expiry(&cert_pem).expect("parse generated expiry");
        CertificateRecord {
            id: id.to_string(),
            domains: domains.iter().map(|d| d.to_string()).collect(),
            cert_pem,
            key_pem,
            source: CertSource::Custom,
            not_after_unix: Some(not_after_unix),
            status: CertStatus::Active,
            last_error: None,
            acme_challenge: None,
        }
    }

    fn probe_request() -> RequestHeader {
        let mut req = RequestHeader::build("GET", b"/api", None).expect("build request");
        req.insert_header("X-Probe", "top-secret")
            .expect("insert probe header");
        req
    }

    fn baseline_state() -> AppState {
        AppState {
            admin: None,
            admin_users: Vec::new(),
            hosts: vec![ProxyHost {
                id: "host-1".to_string(),
                domains: vec!["example.test".to_string()],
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
                host_type: crate::state::HostType::Proxy,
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
            }],
            certificates: Vec::new(),
            settings: WafSettings {
                rate_limit: RateLimitSettings {
                    requests_per_second: 50,
                    burst_size: Some(100),
                    uri_requests_per_second: None,
                    uri_burst_size: None,
                    ..Default::default()
                },
                blacklist_ips: vec!["10.0.0.5".parse().expect("parse blacklist ip")],
                allowlist_ips: Vec::new(),
                trusted_proxies: Vec::new(),
                ip_feeds: Vec::new(),
                threshold: 6,
                paranoia_level: crate::state::DEFAULT_PARANOIA_LEVEL,
                rules: vec![RuleConfig {
                    id: "custom-secret".to_string(),
                    category: "custom".to_string(),
                    kind: RuleKind::Literal,
                    target: RuleTarget::Any,
                    pattern: "top-secret".to_string(),
                    score: 6,
                    ..Default::default()
                }],
                mode: WafMode::Block,
                max_request_body_bytes: Some(DEFAULT_MAX_REQUEST_BODY_BYTES),
                body_inspection_limit_bytes: Some(DEFAULT_BODY_INSPECTION_LIMIT_BYTES),
                security_headers: SecurityHeadersSettings::default(),
                geoip: crate::state::GeoIpSettings::default(),
                challenge: crate::state::ChallengeSettings::default(),
                fingerprint: crate::state::FingerprintSettings::default(),
                cache: crate::state::CacheSettings::default(),
                bots: crate::state::BotSettings::default(),
                rule_mode: crate::state::RuleMode::Auto,
                disabled_builtin_categories: Vec::new(),
                body_inspection: crate::state::BodyInspectionSettings::default(),
                request_headers: crate::state::RequestHeadersSettings::default(),
                honeypot: crate::state::HoneypotSettings::default(),
                response_inspection: crate::state::ResponseInspectionSettings::default(),
                alerting: crate::state::AlertingSettings::default(),
                syslog: crate::state::SyslogSettings::default(),
                icap: crate::state::IcapSettings::default(),
                connection_pool: crate::state::ConnectionPoolSettings::default(),
                compression: crate::state::CompressionSettings::default(),
            },
            acme_account: None,
            acme: None,
            challenge_secret: None,
            ip_feed_cache: Vec::new(),
            access_lists: Vec::new(),
        }
    }

    fn load_runtime(path: &PathBuf) -> Runtime {
        Runtime::load(Box::new(JsonStore::new(path)), None).expect("load runtime")
    }

    #[test]
    fn load_empty_store_uses_defaults() {
        use std::net::IpAddr;
        let dir = TempDir::new("empty");
        let runtime = load_runtime(&dir.join("state.json"));

        assert_eq!(runtime.state.load().as_ref(), &AppState::default());
        assert!(runtime.routes.load().is_empty());
        assert!(runtime.certs.load().is_empty());

        let mut req = RequestHeader::build("GET", b"/", None).expect("build request");
        req.insert_header("X-Probe", "<script")
            .expect("insert header");
        let verdict = runtime.waf.inspect(&req);
        assert_eq!(verdict.score, 5);
        assert!(verdict.blocked);

        let mut below = RequestHeader::build("GET", b"/search/../x", None).expect("build request");
        below
            .insert_header("User-Agent", "Mozilla/5.0")
            .expect("ua");
        let verdict = runtime.waf.inspect(&below);
        assert_eq!(verdict.score, 4);
        assert!(!verdict.blocked);

        let client = "10.0.0.1".parse::<IpAddr>().expect("parse ip");
        for _ in 0..200 {
            assert_eq!(runtime.guard.check(client), TrafficVerdict::Allow);
        }
        assert_eq!(runtime.guard.check(client), TrafficVerdict::RateLimited);
    }

    #[test]
    fn apply_persists_and_updates_live_components() {
        use std::net::IpAddr;
        let dir = TempDir::new("apply");
        let path = dir.join("state.json");
        let runtime = load_runtime(&path);
        let mut updated = baseline_state();

        runtime.apply(updated.clone()).expect("apply state");
        updated.challenge_secret = Some(runtime.js_challenge.secret_hex().to_string());

        let stored = JsonStore::new(&path).load().expect("load stored state");
        assert_eq!(stored, Some(updated.clone()));
        let raw = fs::read_to_string(&path).expect("read stored file");
        assert!(raw.contains("host-1"));

        assert_eq!(runtime.state.load().as_ref(), &updated);
        let route = runtime
            .routes
            .load()
            .lookup("example.test")
            .expect("route exists");
        assert_eq!(route.host_id, "host-1");
        assert_eq!(route.upstream_port, 8080);

        let blacklisted = "10.0.0.5".parse::<IpAddr>().expect("parse ip");
        assert_eq!(
            runtime.guard.check(blacklisted),
            TrafficVerdict::Blacklisted
        );

        let verdict = runtime.waf.inspect(&probe_request());
        assert_eq!(verdict.score, 6);
        assert!(verdict.blocked);

        let mut higher_threshold = updated.clone();
        higher_threshold.settings.threshold = 7;
        higher_threshold.settings.mode = WafMode::Monitor;
        higher_threshold.settings.max_request_body_bytes = Some(2048);
        runtime
            .apply(higher_threshold.clone())
            .expect("apply threshold update");
        let verdict = runtime.waf.inspect(&probe_request());
        assert_eq!(verdict.score, 6);
        assert!(!verdict.blocked);
        assert_eq!(runtime.waf.mode(), WafMode::Monitor);
        assert_eq!(runtime.waf.max_request_body_bytes(), Some(2048));
        assert_eq!(runtime.state.load().as_ref(), &higher_threshold);
    }

    #[test]
    fn failed_apply_leaves_store_and_memory_unchanged() {
        let dir = TempDir::new("failed-apply");
        let path = dir.join("state.json");
        let runtime = load_runtime(&path);
        let mut baseline = baseline_state();
        runtime.apply(baseline.clone()).expect("apply baseline");
        baseline.challenge_secret = Some(runtime.js_challenge.secret_hex().to_string());
        let baseline_bytes = fs::read(&path).expect("read baseline file");

        let assert_unchanged = || {
            assert_eq!(fs::read(&path).expect("read state file"), baseline_bytes);
            assert_eq!(runtime.state.load().as_ref(), &baseline);
            let route = runtime
                .routes
                .load()
                .lookup("example.test")
                .expect("route remains");
            assert_eq!(route.host_id, "host-1");
            assert_eq!(
                runtime.guard.check("10.0.0.5".parse().expect("parse ip")),
                TrafficVerdict::Blacklisted
            );
        };

        // Invalid state: duplicate domain across hosts fails before any build.
        let mut duplicate_domains = baseline.clone();
        duplicate_domains.hosts.push(ProxyHost {
            id: "host-2".to_string(),
            domains: vec!["EXAMPLE.TEST".to_string()],
            scheme: UpstreamScheme::Http,
            upstream_host: "127.0.0.1".to_string(),
            upstream_port: 8081,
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
            host_type: crate::state::HostType::Proxy,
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
        });
        assert!(matches!(
            runtime.apply(duplicate_domains),
            Err(RuntimeError::State(_))
        ));
        assert_unchanged();

        // Invalid active certificate PEM fails certificate store build.
        let mut bad_cert = baseline.clone();
        bad_cert.certificates.push(CertificateRecord {
            id: "bad-cert".to_string(),
            domains: vec!["bad.test".to_string()],
            cert_pem: "invalid".to_string(),
            key_pem: "invalid".to_string(),
            source: CertSource::Custom,
            not_after_unix: None,
            status: CertStatus::Active,
            last_error: None,
            acme_challenge: None,
        });
        assert!(matches!(
            runtime.apply(bad_cert),
            Err(RuntimeError::Certs(_))
        ));
        assert_unchanged();

        // Invalid regex rule fails WAF validation before persistence.
        let mut bad_regex = baseline.clone();
        bad_regex.settings.rules = vec![RuleConfig {
            id: "bad-regex".to_string(),
            category: "sqli".to_string(),
            kind: RuleKind::Regex,
            target: RuleTarget::Any,
            pattern: "(".to_string(),
            score: 5,
            ..Default::default()
        }];
        assert!(matches!(
            runtime.apply(bad_regex),
            Err(RuntimeError::Waf(_))
        ));
        assert_unchanged();
    }

    #[test]
    fn guard_applies_feed_cache_with_allowlist_precedence_and_config_matching() {
        let dir = TempDir::new("feed-guard");
        let path = dir.join("state.json");
        let runtime = load_runtime(&path);
        let mut state = baseline_state();
        state.settings.ip_feeds = vec![IpFeedConfig {
            id: "spamhaus".to_string(),
            name: "Spamhaus DROP".to_string(),
            url: "https://www.spamhaus.org/drop/drop.txt".to_string(),
            format: IpFeedFormat::SpamhausDrop,
            enabled: true,
            refresh_hours: 6,
        }];
        state.settings.allowlist_ips = vec!["203.0.113.9".parse().expect("parse allow ip")];
        state.ip_feed_cache = vec![IpFeedCacheEntry {
            id: "spamhaus".to_string(),
            url: "https://www.spamhaus.org/drop/drop.txt".to_string(),
            format: IpFeedFormat::SpamhausDrop,
            entries: vec!["203.0.113.0/24".parse().expect("parse feed cidr")],
            etag: None,
            last_modified: None,
            last_attempt_unix: Some(1),
            last_success_unix: Some(1),
            last_error: None,
        }];
        runtime.apply(state.clone()).expect("apply feed state");
        assert_eq!(
            runtime
                .guard
                .check("203.0.113.5".parse().expect("parse ip")),
            TrafficVerdict::FeedBlocked
        );
        assert_eq!(
            runtime
                .guard
                .check("203.0.113.9".parse().expect("parse ip")),
            TrafficVerdict::Allowlisted
        );
        assert_eq!(
            runtime
                .guard
                .check("198.51.100.1".parse().expect("parse ip")),
            TrafficVerdict::Allow
        );

        let mut disabled = state.clone();
        disabled.settings.ip_feeds[0].enabled = false;
        runtime.apply(disabled).expect("apply disabled feed");
        assert_eq!(
            runtime
                .guard
                .check("203.0.113.5".parse().expect("parse ip")),
            TrafficVerdict::Allow
        );

        let mut changed_url = state;
        changed_url.settings.ip_feeds[0].url = "https://example.test/other.txt".to_string();
        runtime.apply(changed_url).expect("apply changed url");
        assert_eq!(
            runtime
                .guard
                .check("203.0.113.5".parse().expect("parse ip")),
            TrafficVerdict::Allow
        );
    }

    #[test]
    fn load_existing_persisted_state_builds_matching_components() {
        let dir = TempDir::new("load-existing");
        let path = dir.join("state.json");
        let persisted = AppState {
            admin: Some(AdminAccount {
                username: "admin".to_string(),
                password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".to_string(),
                role: crate::state::AdminRole::Admin,
            }),
            admin_users: Vec::new(),
            hosts: vec![ProxyHost {
                id: "host-1".to_string(),
                domains: vec!["example.test".to_string()],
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
                certificate_id: Some("cert-1".to_string()),
                waf_enabled: true,
                challenge_enabled: false,
                waf_policy: None,
                enabled: true,
                max_request_body_bytes: None,
                path_routes: Vec::new(),
                upstream_tls: None,
                host_type: crate::state::HostType::Proxy,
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
            }],
            certificates: vec![active_cert("cert-1", &["example.test"])],
            settings: baseline_state().settings,
            acme_account: None,
            acme: None,
            challenge_secret: None,
            ip_feed_cache: Vec::new(),
            access_lists: Vec::new(),
        };
        JsonStore::new(&path)
            .save(&persisted)
            .expect("save persisted state");

        let runtime = load_runtime(&path);

        assert_eq!(runtime.state.load().as_ref(), &persisted);
        assert_eq!(
            runtime
                .routes
                .load()
                .lookup("example.test")
                .expect("route exists")
                .host_id,
            "host-1"
        );
        assert!(runtime.certs.load().get("example.test").is_some());
        assert_eq!(
            runtime.guard.check("10.0.0.5".parse().expect("parse ip")),
            TrafficVerdict::Blacklisted
        );
        let verdict = runtime.waf.inspect(&probe_request());
        assert!(verdict.blocked);
        assert_eq!(verdict.score, 6);
    }

    #[test]
    fn apply_replaces_cert_store_domains() {
        let dir = TempDir::new("cert-reload");
        let path = dir.join("state.json");
        let runtime = load_runtime(&path);
        let resolver = DynamicCertResolver::new(Arc::clone(&runtime.certs));

        let first = AppState {
            certificates: vec![active_cert("cert-old", &["old.test"])],
            ..AppState::default()
        };
        runtime.apply(first).expect("apply first certificate");
        assert!(runtime.certs.load().get("old.test").is_some());
        assert!(resolver.resolve_name(Some("old.test")).is_some());

        let mut second = AppState {
            certificates: vec![active_cert("cert-new", &["new.test"])],
            ..AppState::default()
        };
        runtime
            .apply(second.clone())
            .expect("apply second certificate");
        second.challenge_secret = Some(runtime.js_challenge.secret_hex().to_string());
        assert!(runtime.certs.load().get("old.test").is_none());
        assert!(runtime.certs.load().get("new.test").is_some());
        assert!(resolver.resolve_name(Some("old.test")).is_none());
        assert!(resolver.resolve_name(Some("new.test")).is_some());
        assert_eq!(runtime.state.load().as_ref(), &second);
        assert_eq!(
            JsonStore::new(&path).load().expect("load stored state"),
            Some(second)
        );
    }

    #[test]
    fn concurrent_mutations_preserve_every_update() {
        use std::collections::HashSet;
        use std::sync::Barrier;

        let dir = TempDir::new("concurrent-mutate");
        let path = dir.join("state.json");
        let runtime = Arc::new(load_runtime(&path));
        let workers = 3;
        let barrier = Arc::new(Barrier::new(workers));
        let mut handles = Vec::new();

        for index in 0..2 {
            let runtime = Arc::clone(&runtime);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let domain = format!("host-{index}.test");
                let host = ProxyHost {
                    id: format!("host-{index}"),
                    domains: vec![domain],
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
                    host_type: crate::state::HostType::Proxy,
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
                barrier.wait();
                runtime
                    .mutate(move |current| {
                        let mut next = current.clone();
                        next.hosts.push(host);
                        Ok(next)
                    })
                    .expect("mutate host");
            }));
        }

        let runtime_for_settings = Arc::clone(&runtime);
        let barrier_for_settings = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier_for_settings.wait();
            runtime_for_settings
                .mutate(|current| {
                    let mut next = current.clone();
                    next.settings.threshold = 9;
                    Ok(next)
                })
                .expect("mutate settings");
        }));

        for handle in handles {
            handle.join().expect("join mutation worker");
        }

        let snapshot = runtime.state.load();
        assert_eq!(snapshot.hosts.len(), 2);
        let domains: HashSet<&str> = snapshot
            .hosts
            .iter()
            .flat_map(|host| host.domains.iter().map(String::as_str))
            .collect();
        assert!(domains.contains("host-0.test"));
        assert!(domains.contains("host-1.test"));
        assert_eq!(snapshot.settings.threshold, 9);
        drop(snapshot);

        let persisted = JsonStore::new(&path)
            .load()
            .expect("load persisted state")
            .expect("state persisted");
        assert_eq!(persisted, runtime.state.load().as_ref().clone());
        assert_eq!(persisted.hosts.len(), 2);
        assert_eq!(persisted.settings.threshold, 9);
    }
    #[test]
    fn reload_from_store_updates_live_state_and_ignores_invalid_files() {
        let dir = TempDir::new("reload");
        let path = dir.join("state.json");
        let runtime = load_runtime(&path);
        runtime.apply(baseline_state()).expect("apply baseline");

        // No-op reload when the stored state already matches live state.
        assert!(!runtime.reload_from_store().expect("noop reload"));

        // External edit: add a second host and change threshold.
        let mut external = baseline_state();
        external.settings.threshold = 11;
        let mut second = baseline_state().hosts.remove(0);
        second.id = "host-2".to_string();
        second.domains = vec!["second.test".to_string()];
        external.hosts.push(second);
        JsonStore::new(&path)
            .save(&external)
            .expect("save external");

        assert!(runtime.reload_from_store().expect("reload"));
        assert_eq!(runtime.state.load().settings.threshold, 11);
        assert_eq!(runtime.state.load().hosts.len(), 2);
        assert!(runtime.routes.load().lookup("second.test").is_some());
        // The reload must not rewrite the file or persist again.
        let persisted = JsonStore::new(&path)
            .load()
            .expect("load persisted")
            .expect("persisted");
        assert_eq!(persisted.settings.threshold, 11);

        // Invalid JSON is rejected and leaves live state intact.
        fs::write(&path, b"{not valid json").expect("write invalid");
        assert!(runtime.reload_from_store().is_err());
        assert_eq!(runtime.state.load().settings.threshold, 11);
        assert_eq!(runtime.state.load().hosts.len(), 2);
    }
    #[test]
    fn acme_config_migrates_legacy_config_once_and_tracks_live_state() {
        let dir = TempDir::new("acme-config");
        let path = dir.join("state.json");
        let legacy = AcmeConfig {
            email: "legacy@example.com".to_string(),
            directory_url: Some(
                "https://acme-staging-v02.api.letsencrypt.org/directory".to_string(),
            ),
        };
        let runtime =
            Runtime::load(Box::new(JsonStore::new(&path)), Some(legacy.clone())).expect("load");
        let state_cfg = runtime
            .state
            .load()
            .acme
            .clone()
            .expect("legacy acme imported");
        assert_eq!(state_cfg.email.as_deref(), Some("legacy@example.com"));
        let effective = runtime.acme_config().expect("acme configured");
        assert_eq!(effective.email, "legacy@example.com");
        assert_eq!(
            effective.directory_url.as_deref(),
            Some("https://acme-staging-v02.api.letsencrypt.org/directory")
        );
        let persisted = JsonStore::new(&path)
            .load()
            .expect("load")
            .expect("persisted");
        assert_eq!(
            persisted.acme.expect("persisted acme").email.as_deref(),
            Some("legacy@example.com")
        );

        let mut disabled = baseline_state();
        disabled.acme = Some(AcmeSettings {
            email: None,
            directory_url: None,
            challenge_type: crate::state::AcmeChallengeType::Http01,
            dns_provider: crate::state::AcmeDnsProviderConfig::default(),
        });
        runtime.apply(disabled).expect("disable acme live");
        assert!(runtime.acme_config().is_none());
        let persisted = JsonStore::new(&path)
            .load()
            .expect("load")
            .expect("persisted");
        assert!(persisted.acme.is_some());
        assert!(
            runtime
                .state
                .load()
                .acme
                .as_ref()
                .expect("explicit block")
                .email
                .is_none()
        );
        drop(runtime);

        // Restart with the same legacy config must respect the explicit disable.
        let restarted =
            Runtime::load(Box::new(JsonStore::new(&path)), Some(legacy)).expect("reload");
        assert!(restarted.acme_config().is_none());
        assert!(
            restarted
                .state
                .load()
                .acme
                .as_ref()
                .expect("block")
                .email
                .is_none()
        );
    }
}
