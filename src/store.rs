// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::config::{StorageBackend, StorageConfig};
use crate::state::AppState;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const STATE_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("state");
const SNAPSHOT_KEY: &str = "snapshot";

pub trait StateStore: Send + Sync {
    fn load(&self) -> Result<Option<AppState>, StoreError>;
    fn save(&self, state: &AppState) -> Result<(), StoreError>;
}

#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    Serde(serde_json::Error),
    Redb(Box<dyn std::error::Error + Send + Sync>),
    Invalid(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Io(err) => write!(f, "storage io error: {err}"),
            StoreError::Serde(err) => write!(f, "storage serialization error: {err}"),
            StoreError::Redb(err) => write!(f, "redb storage error: {err}"),
            StoreError::Invalid(msg) => write!(f, "invalid storage configuration: {msg}"),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            StoreError::Io(err) => Some(err),
            StoreError::Serde(err) => Some(err),
            StoreError::Redb(err) => Some(err.as_ref()),
            StoreError::Invalid(_) => None,
        }
    }
}

fn create_parent_dir(path: &Path) -> Result<(), StoreError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(StoreError::Io)?;
    }
    Ok(())
}

fn unique_temp_path(path: &Path) -> PathBuf {
    static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut name = std::ffi::OsString::from(".");
    match path.file_name() {
        Some(file_name) => name.push(file_name),
        None => name.push("state"),
    }
    name.push(format!(".{}.{}.tmp", std::process::id(), id));
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    }
}

fn write_private_temp_file(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(StoreError::Io)?;
    file.write_all(bytes).map_err(StoreError::Io)?;
    file.sync_all().map_err(StoreError::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(StoreError::Io)?;
    }
    Ok(())
}

fn restrict_permissions(path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(StoreError::Io)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn ensure_private_file(path: &Path) -> Result<(), StoreError> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path).map_err(StoreError::Io)?;
    drop(file);
    restrict_permissions(path)
}

#[derive(Debug, Clone)]
pub struct JsonStore {
    path: PathBuf,
}

impl JsonStore {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl StateStore for JsonStore {
    fn load(&self) -> Result<Option<AppState>, StoreError> {
        let raw = match fs::read_to_string(&self.path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(StoreError::Io(err)),
        };
        let state: AppState = serde_json::from_str(&raw).map_err(StoreError::Serde)?;
        Ok(Some(state))
    }

    fn save(&self, state: &AppState) -> Result<(), StoreError> {
        let bytes = serde_json::to_vec_pretty(state).map_err(StoreError::Serde)?;
        create_parent_dir(&self.path)?;
        let tmp = unique_temp_path(&self.path);
        if let Err(err) = write_private_temp_file(&tmp, &bytes) {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        if let Err(err) = fs::rename(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(StoreError::Io(err));
        }
        Ok(())
    }
}

fn redb_error(err: impl std::error::Error + Send + Sync + 'static) -> StoreError {
    StoreError::Redb(Box::new(err))
}

pub struct RedbStore {
    db: Database,
    path: PathBuf,
}

impl RedbStore {
    pub fn new(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        if path.as_os_str().is_empty() {
            return Err(StoreError::Invalid(
                "storage.path must not be empty".to_string(),
            ));
        }
        create_parent_dir(&path)?;
        // Pre-create with 0600 so the database is never observable with broader
        // permissions, then enforce 0600 after redb opens it.
        ensure_private_file(&path)?;
        // `Database::create` opens an existing valid database and initializes a
        // new one when the file is missing or empty.
        let db = Database::create(&path).map_err(redb_error)?;
        restrict_permissions(&path)?;
        let write_txn = db.begin_write().map_err(redb_error)?;
        {
            let _table = write_txn.open_table(STATE_TABLE).map_err(redb_error)?;
        }
        write_txn.commit().map_err(redb_error)?;
        Ok(Self { db, path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl StateStore for RedbStore {
    fn load(&self) -> Result<Option<AppState>, StoreError> {
        let read_txn = self.db.begin_read().map_err(redb_error)?;
        let table = match read_txn.open_table(STATE_TABLE) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(err) => return Err(redb_error(err)),
        };
        let guard = match table.get(SNAPSHOT_KEY).map_err(redb_error)? {
            Some(guard) => guard,
            None => return Ok(None),
        };
        let state: AppState = serde_json::from_slice(guard.value()).map_err(StoreError::Serde)?;
        Ok(Some(state))
    }

    fn save(&self, state: &AppState) -> Result<(), StoreError> {
        let bytes = serde_json::to_vec(state).map_err(StoreError::Serde)?;
        let write_txn = self.db.begin_write().map_err(redb_error)?;
        {
            let mut table = write_txn.open_table(STATE_TABLE).map_err(redb_error)?;
            table
                .insert(SNAPSHOT_KEY, bytes.as_slice())
                .map_err(redb_error)?;
        }
        write_txn.commit().map_err(redb_error)?;
        Ok(())
    }
}

pub fn open_store(config: &StorageConfig) -> Result<Box<dyn StateStore>, StoreError> {
    if config.path.as_os_str().is_empty() {
        return Err(StoreError::Invalid(
            "storage.path must not be empty".to_string(),
        ));
    }
    match config.backend {
        StorageBackend::Json => Ok(Box::new(JsonStore::new(&config.path))),
        StorageBackend::Redb => Ok(Box::new(RedbStore::new(&config.path)?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RuleConfig;
    use crate::state::{
        AdminAccount, CertSource, CertStatus, CertificateRecord, CorsConfig, CustomHeadersConfig,
        DEFAULT_BODY_INSPECTION_LIMIT_BYTES, DEFAULT_MAX_REQUEST_BODY_BYTES,
        DEFAULT_REDIRECT_STATUS, HostType, LoadBalancingAlgorithm, ProxyHost, RateLimitSettings,
        SecurityHeadersSettings, UpstreamScheme, WafMode, WafSettings,
    };
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Barrier};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|dur| dur.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!("rwaf-store-{pid}-{nanos}-{id}-{label}"));
            fs::create_dir_all(&path).unwrap();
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

    fn sample_state() -> AppState {
        AppState {
            admin: Some(AdminAccount {
                username: "admin".to_string(),
                password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".to_string(),
                role: crate::state::AdminRole::Admin,
            }),
            admin_users: Vec::new(),
            hosts: vec![ProxyHost {
                id: "host-1".to_string(),
                domains: vec!["example.com".to_string(), "www.example.com".to_string()],
                scheme: UpstreamScheme::Https,
                upstream_host: "upstream.internal".to_string(),
                upstream_port: 8443,
                upstream_weight: 1,
                upstream_http2: false,
                extra_upstreams: Vec::new(),
                connect_timeout_ms: None,
                read_timeout_ms: None,
                write_timeout_ms: None,
                health_check_interval_secs: None,
                health_check_http: None,
                certificate_id: Some("cert-1".to_string()),
                waf_enabled: false,
                challenge_enabled: false,
                waf_policy: None,
                enabled: true,
                max_request_body_bytes: Some(2 * 1024 * 1024),
                path_routes: Vec::new(),
                upstream_tls: None,
                host_type: HostType::Proxy,
                force_https: false,
                redirect_to: None,
                redirect_status: DEFAULT_REDIRECT_STATUS,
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
            }],
            certificates: vec![CertificateRecord {
                id: "cert-1".to_string(),
                domains: vec!["example.com".to_string(), "www.example.com".to_string()],
                cert_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
                    .to_string(),
                key_pem: "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n"
                    .to_string(),
                source: CertSource::Acme,
                not_after_unix: Some(1_900_000_000),
                status: CertStatus::Pending,
                last_error: Some("waiting for validation".to_string()),
                acme_challenge: None,
            }],
            settings: WafSettings {
                rate_limit: RateLimitSettings {
                    requests_per_second: 75,
                    burst_size: Some(150),
                    uri_requests_per_second: None,
                    uri_burst_size: None,
                    ..Default::default()
                },
                blacklist_ips: vec!["10.0.0.5".parse().unwrap()],
                allowlist_ips: Vec::new(),
                trusted_proxies: Vec::new(),
                ip_feeds: Vec::new(),
                threshold: 6,
                paranoia_level: crate::state::DEFAULT_PARANOIA_LEVEL,
                rules: vec![RuleConfig {
                    id: "r1".to_string(),
                    category: "xss".to_string(),
                    kind: crate::config::RuleKind::Regex,
                    target: crate::config::RuleTarget::Body,
                    pattern: "<script".to_string(),
                    score: 5,
                    ..Default::default()
                }],
                mode: WafMode::Monitor,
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
            acme_account: Some("{\"account\":\"secret\"}".to_string()),
            acme: None,
            challenge_secret: None,
            ip_feed_cache: Vec::new(),
            access_lists: Vec::new(),
        }
    }

    #[test]
    fn json_store_roundtrip() {
        let dir = TempDir::new("json-roundtrip");
        let store = JsonStore::new(dir.join("nested/state.json"));
        assert_eq!(store.path(), dir.join("nested/state.json"));
        let state = sample_state();
        store.save(&state).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded, Some(state));
    }

    #[test]
    fn json_store_missing_file_returns_none() {
        let dir = TempDir::new("json-missing");
        let store = JsonStore::new(dir.join("state.json"));
        assert_eq!(store.load().unwrap(), None);
    }

    #[test]
    fn json_store_corrupt_file_returns_error() {
        let dir = TempDir::new("json-corrupt");
        let path = dir.join("state.json");
        fs::write(&path, b"{ not valid json").unwrap();
        let store = JsonStore::new(&path);
        assert!(matches!(store.load(), Err(StoreError::Serde(_))));
    }

    #[test]
    fn json_store_writes_private_file_permissions() {
        let dir = TempDir::new("json-perms");
        let path = dir.join("state.json");
        let store = JsonStore::new(&path);
        store.save(&sample_state()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn json_store_concurrent_saves_do_not_corrupt_file() {
        let dir = TempDir::new("json-concurrent");
        let path = dir.join("state.json");
        let store = JsonStore::new(&path);
        let states: Vec<AppState> = (0..8)
            .map(|index| {
                let mut state = sample_state();
                state.settings.threshold = 10 + index;
                if let Some(admin) = state.admin.as_mut() {
                    admin.username = format!("admin-{index}");
                }
                state
            })
            .collect();
        let barrier = Arc::new(Barrier::new(states.len()));
        let mut handles = Vec::new();
        for state in states.clone() {
            let store = store.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                store.save(&state).expect("save concurrent state");
            }));
        }
        for handle in handles {
            handle.join().expect("join save worker");
        }

        let loaded = store
            .load()
            .expect("load final state")
            .expect("file exists");
        assert!(
            states.contains(&loaded),
            "loaded state must equal one of the concurrently saved states"
        );
        let entries = fs::read_dir(&dir.path)
            .expect("read temp dir")
            .collect::<Result<Vec<_>, _>>()
            .expect("list temp dir")
            .into_iter()
            .map(|entry| entry.file_name())
            .collect::<Vec<_>>();
        assert_eq!(entries, vec![std::ffi::OsString::from("state.json")]);
    }

    #[test]
    fn redb_store_roundtrip() {
        let dir = TempDir::new("redb-roundtrip");
        let path = dir.join("nested/state.redb");
        let store = RedbStore::new(&path).unwrap();
        assert_eq!(store.path(), path);
        let state = sample_state();
        store.save(&state).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded, Some(state));
    }

    #[test]
    fn redb_store_enforces_private_file_permissions() {
        let dir = TempDir::new("redb-perms");
        let path = dir.join("state.redb");
        let store = RedbStore::new(&path).unwrap();
        store.save(&sample_state()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        #[cfg(not(unix))]
        let _ = &store;
    }

    #[test]
    fn redb_store_missing_key_returns_none() {
        let dir = TempDir::new("redb-missing-key");
        let store = RedbStore::new(dir.join("state.redb")).unwrap();
        assert_eq!(store.load().unwrap(), None);
    }

    #[test]
    fn redb_store_reopens_existing_database() {
        let dir = TempDir::new("redb-reopen");
        let path = dir.join("state.redb");
        let state = sample_state();
        {
            let store = RedbStore::new(&path).unwrap();
            store.save(&state).unwrap();
        }
        let reopened = RedbStore::new(&path).unwrap();
        assert_eq!(reopened.load().unwrap(), Some(state));
    }

    #[test]
    fn both_backends_roundtrip_to_equal_state() {
        let dir = TempDir::new("backends-equal");
        let json_store = JsonStore::new(dir.join("state.json"));
        let redb_store = RedbStore::new(dir.join("state.redb")).unwrap();
        let state = sample_state();
        json_store.save(&state).unwrap();
        redb_store.save(&state).unwrap();
        let json_state = json_store.load().unwrap();
        let redb_state = redb_store.load().unwrap();
        assert_eq!(json_state, redb_state);
        assert_eq!(json_state, Some(state));
    }

    #[test]
    fn open_store_selects_backend() {
        let dir = TempDir::new("open-store");
        let json_config = StorageConfig {
            backend: StorageBackend::Json,
            path: dir.join("state.json"),
        };
        let redb_config = StorageConfig {
            backend: StorageBackend::Redb,
            path: dir.join("state.redb"),
        };
        let json_store = open_store(&json_config).unwrap();
        let redb_store = open_store(&redb_config).unwrap();
        let state = sample_state();
        json_store.save(&state).unwrap();
        redb_store.save(&state).unwrap();
        assert_eq!(json_store.load().unwrap(), Some(state.clone()));
        assert_eq!(redb_store.load().unwrap(), Some(state));
    }

    #[test]
    fn open_store_rejects_empty_path() {
        let config = StorageConfig {
            backend: StorageBackend::Json,
            path: PathBuf::new(),
        };
        assert!(matches!(open_store(&config), Err(StoreError::Invalid(_))));
    }
}
