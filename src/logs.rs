// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

pub const DEFAULT_RING_CAPACITY: usize = 2_000;
pub const DEFAULT_MAX_PERSISTED_ENTRIES: usize = 50_000;
const DEFAULT_QUERY_LIMIT: usize = 100;
const MAX_QUERY_LIMIT: usize = 500;
const MAX_EXPORT_LIMIT: usize = 10_000;
const ANALYTICS_RING_MINUTES: i64 = 60;
const ANALYTICS_TOP_LIMIT: usize = 10;
const ANALYTICS_MAX_KEYS: usize = 4_096;
const DISK_CHANNEL_CAPACITY: usize = 4_096;
const WRITER_BATCH_MAX: usize = 128;
const WRITER_FLUSH_INTERVAL: Duration = Duration::from_millis(250);
const LOGS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("logs");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogAction {
    Allow,
    Block,
    Monitor,
    Challenge,
    Honeypot,
}

impl LogAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Block => "block",
            Self::Monitor => "monitor",
            Self::Challenge => "challenge",
            Self::Honeypot => "honeypot",
        }
    }
}

fn deserialize_request_id<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct RequestIdVisitor;

    impl serde::de::Visitor<'_> for RequestIdVisitor {
        type Value = String;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string or integer request id")
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(v.to_string())
        }

        fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
            Ok(v)
        }

        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
            Ok(v.to_string())
        }

        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
            Ok(v.to_string())
        }
    }

    deserializer.deserialize_any(RequestIdVisitor)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub id: u64,
    pub timestamp_unix: i64,
    #[serde(deserialize_with = "deserialize_request_id")]
    pub request_id: String,
    pub client_ip: String,
    #[serde(default)]
    pub country: Option<String>,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: u16,
    pub action: LogAction,
    pub reason: String,
    pub risk_score: u32,
    #[serde(default)]
    pub matched_rules: Vec<String>,
    pub latency_ms: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ja4h: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogStats {
    pub total_requests: u64,
    pub blocked_requests: u64,
    pub monitored_requests: u64,
    pub challenged_requests: u64,
    pub honeypot_requests: u64,
    pub dropped_disk_writes: u64,
    pub buffered_entries: usize,
    pub persisted_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedCount {
    pub name: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogBucket {
    pub minute_start: i64,
    pub total: u64,
    pub blocked: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct LogAnalytics {
    pub by_action: Vec<NamedCount>,
    pub by_reason: Vec<NamedCount>,
    pub top_ips: Vec<NamedCount>,
    pub top_rules: Vec<NamedCount>,
    pub top_paths: Vec<NamedCount>,
    pub top_hosts: Vec<NamedCount>,
    #[serde(default)]
    pub by_bot_category: Vec<NamedCount>,
    #[serde(default)]
    pub top_bots: Vec<NamedCount>,
    pub buckets: Vec<LogBucket>,
}

fn increment_capped(map: &mut HashMap<String, u64>, key: &str, cap: usize) {
    if let Some(count) = map.get_mut(key) {
        *count = count.saturating_add(1);
        return;
    }
    if map.len() >= cap {
        map.retain(|_, count| *count > 1);
        if map.len() >= cap {
            let target = (cap * 3 / 4).max(1);
            let mut entries: Vec<(String, u64)> =
                map.iter().map(|(k, v)| (k.clone(), *v)).collect();
            entries.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
            let remove_count = map.len().saturating_sub(target);
            for (old_key, _) in entries.into_iter().take(remove_count) {
                map.remove(&old_key);
            }
        }
    }
    map.insert(key.to_string(), 1);
}

fn sorted_top(map: &HashMap<String, u64>, limit: usize) -> Vec<NamedCount> {
    let mut items: Vec<NamedCount> = map
        .iter()
        .map(|(name, count)| NamedCount {
            name: name.clone(),
            count: *count,
        })
        .collect();
    items.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    items.truncate(limit);
    items
}

#[derive(Debug, Default)]
struct AnalyticsState {
    by_action: HashMap<&'static str, u64>,
    by_reason: HashMap<String, u64>,
    blocked_ips: HashMap<String, u64>,
    rules: HashMap<String, u64>,
    blocked_paths: HashMap<String, u64>,
    blocked_hosts: HashMap<String, u64>,
    bot_categories: HashMap<String, u64>,
    bots: HashMap<String, u64>,
    buckets: BTreeMap<i64, (u64, u64)>,
}

impl AnalyticsState {
    fn observe(&mut self, entry: &LogEntry) {
        let action = entry.action.as_str();
        let count = self.by_action.entry(action).or_insert(0);
        *count = count.saturating_add(1);
        increment_capped(&mut self.by_reason, &entry.reason, 256);
        for rule in &entry.matched_rules {
            increment_capped(&mut self.rules, rule, ANALYTICS_MAX_KEYS);
        }
        if let Some(cat) = entry.bot_category.as_deref().filter(|v| !v.is_empty()) {
            increment_capped(&mut self.bot_categories, cat, 64);
        }
        if let Some(name) = entry.bot_name.as_deref().filter(|v| !v.is_empty()) {
            increment_capped(&mut self.bots, name, ANALYTICS_MAX_KEYS);
        }
        if entry.action == LogAction::Block {
            if !entry.client_ip.is_empty() {
                increment_capped(&mut self.blocked_ips, &entry.client_ip, ANALYTICS_MAX_KEYS);
            }
            increment_capped(&mut self.blocked_paths, &entry.path, ANALYTICS_MAX_KEYS);
            if !entry.host.is_empty() {
                increment_capped(&mut self.blocked_hosts, &entry.host, ANALYTICS_MAX_KEYS);
            }
        }
        let minute = entry.timestamp_unix.div_euclid(60) * 60;
        let bucket = self.buckets.entry(minute).or_insert((0, 0));
        bucket.0 = bucket.0.saturating_add(1);
        if entry.action == LogAction::Block {
            bucket.1 = bucket.1.saturating_add(1);
        }
        let cutoff = minute.saturating_sub(24 * 3600);
        while let Some((&first, _)) = self.buckets.iter().next() {
            if first < cutoff {
                self.buckets.remove(&first);
            } else {
                break;
            }
        }
    }

    fn snapshot(&self, now_unix: i64) -> LogAnalytics {
        let by_action = ["allow", "block", "monitor", "challenge", "honeypot"]
            .into_iter()
            .map(|name| NamedCount {
                name: name.to_string(),
                count: self.by_action.get(name).copied().unwrap_or(0),
            })
            .collect();
        let current_minute = now_unix.div_euclid(60) * 60;
        let start = current_minute - (ANALYTICS_RING_MINUTES - 1) * 60;
        let mut buckets = Vec::with_capacity(ANALYTICS_RING_MINUTES as usize);
        for index in 0..ANALYTICS_RING_MINUTES {
            let minute_start = start + index * 60;
            let (total, blocked) = self.buckets.get(&minute_start).copied().unwrap_or((0, 0));
            buckets.push(LogBucket {
                minute_start,
                total,
                blocked,
            });
        }
        LogAnalytics {
            by_action,
            by_reason: sorted_top(&self.by_reason, 15),
            top_ips: sorted_top(&self.blocked_ips, ANALYTICS_TOP_LIMIT),
            top_rules: sorted_top(&self.rules, ANALYTICS_TOP_LIMIT),
            top_paths: sorted_top(&self.blocked_paths, ANALYTICS_TOP_LIMIT),
            top_hosts: sorted_top(&self.blocked_hosts, ANALYTICS_TOP_LIMIT),
            by_bot_category: sorted_top(&self.bot_categories, ANALYTICS_TOP_LIMIT),
            top_bots: sorted_top(&self.bots, ANALYTICS_TOP_LIMIT),
            buckets,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LogQuery {
    pub limit: usize,
    pub before_id: Option<u64>,
    pub action: Option<LogAction>,
    pub ip: Option<String>,
    pub host: Option<String>,
    pub reason: Option<String>,
    pub status: Option<u16>,
    pub bot_category: Option<String>,
    pub search: Option<String>,
}

impl Default for LogQuery {
    fn default() -> Self {
        Self {
            limit: DEFAULT_QUERY_LIMIT,
            before_id: None,
            action: None,
            ip: None,
            host: None,
            reason: None,
            status: None,
            bot_category: None,
            search: None,
        }
    }
}

impl LogQuery {
    fn matches(&self, entry: &LogEntry, search_lower: Option<&str>) -> bool {
        if self.before_id.is_some_and(|before| entry.id >= before) {
            return false;
        }
        if self.action.is_some_and(|action| entry.action != action) {
            return false;
        }
        if let Some(ip) = self.ip.as_deref().filter(|v| !v.is_empty())
            && !entry.client_ip.eq_ignore_ascii_case(ip)
        {
            return false;
        }
        if let Some(host) = self.host.as_deref().filter(|v| !v.is_empty())
            && !entry
                .host
                .to_ascii_lowercase()
                .contains(&host.to_ascii_lowercase())
        {
            return false;
        }
        if let Some(reason) = self.reason.as_deref().filter(|v| !v.is_empty())
            && !entry.reason.eq_ignore_ascii_case(reason)
        {
            return false;
        }
        if let Some(status) = self.status
            && entry.status != status
        {
            return false;
        }
        if let Some(cat) = self.bot_category.as_deref().filter(|v| !v.is_empty())
            && !entry
                .bot_category
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case(cat))
        {
            return false;
        }
        if let Some(needle) = search_lower {
            let hit = entry.client_ip.to_ascii_lowercase().contains(needle)
                || entry.request_id.to_ascii_lowercase().contains(needle)
                || entry.host.to_ascii_lowercase().contains(needle)
                || entry.path.to_ascii_lowercase().contains(needle)
                || entry.reason.to_ascii_lowercase().contains(needle)
                || entry.method.to_ascii_lowercase().contains(needle)
                || entry
                    .country
                    .as_deref()
                    .is_some_and(|c| c.to_ascii_lowercase().contains(needle))
                || entry
                    .bot_category
                    .as_deref()
                    .is_some_and(|c| c.to_ascii_lowercase().contains(needle))
                || entry
                    .bot_name
                    .as_deref()
                    .is_some_and(|b| b.to_ascii_lowercase().contains(needle))
                || entry
                    .matched_rules
                    .iter()
                    .any(|rule| rule.to_ascii_lowercase().contains(needle));
            if !hit {
                return false;
            }
        }
        true
    }
}

#[derive(Debug)]
pub enum LogError {
    Io(std::io::Error),
    Redb(Box<dyn std::error::Error + Send + Sync>),
    Serde(serde_json::Error),
    Invalid(String),
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LogError::Io(err) => write!(f, "log io error: {err}"),
            LogError::Redb(err) => write!(f, "log redb error: {err}"),
            LogError::Serde(err) => write!(f, "log serialization error: {err}"),
            LogError::Invalid(msg) => write!(f, "invalid log config: {msg}"),
        }
    }
}

impl std::error::Error for LogError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            LogError::Io(err) => Some(err),
            LogError::Redb(err) => Some(err.as_ref()),
            LogError::Serde(err) => Some(err),
            LogError::Invalid(_) => None,
        }
    }
}

fn redb_error(err: impl std::error::Error + Send + Sync + 'static) -> LogError {
    LogError::Redb(Box::new(err))
}

fn create_parent_dir(path: &Path) -> Result<(), LogError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(LogError::Io)?;
    }
    Ok(())
}

fn restrict_permissions(path: &Path) -> Result<(), LogError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(LogError::Io)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn ensure_private_file(path: &Path) -> Result<(), LogError> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path).map_err(LogError::Io)?;
    drop(file);
    restrict_permissions(path)
}

pub struct LogStore {
    ring: Mutex<VecDeque<LogEntry>>,
    analytics: Mutex<AnalyticsState>,
    ring_capacity: usize,
    next_id: AtomicU64,
    total_requests: AtomicU64,
    blocked_requests: AtomicU64,
    monitored_requests: AtomicU64,
    challenged_requests: AtomicU64,
    honeypot_requests: AtomicU64,
    dropped_disk_writes: AtomicU64,
    clear_generation: Arc<AtomicU64>,
    db_write_lock: Arc<Mutex<()>>,
    db: Option<Arc<Database>>,
    tx: Option<mpsc::Sender<(u64, LogEntry)>>,
}

pub struct LogWriter {
    db: Arc<Database>,
    rx: mpsc::Receiver<(u64, LogEntry)>,
    max_entries: usize,
    clear_generation: Arc<AtomicU64>,
    db_write_lock: Arc<Mutex<()>>,
}

impl LogStore {
    /// Creates an in-memory-only log store (used by unit tests or when disk
    /// persistence is not attached).
    pub fn in_memory(ring_capacity: usize) -> Arc<Self> {
        let cap = ring_capacity.max(1);
        Arc::new(Self {
            ring: Mutex::new(VecDeque::with_capacity(cap.min(256))),
            analytics: Mutex::new(AnalyticsState::default()),
            ring_capacity: cap,
            next_id: AtomicU64::new(1),
            total_requests: AtomicU64::new(0),
            blocked_requests: AtomicU64::new(0),
            monitored_requests: AtomicU64::new(0),
            challenged_requests: AtomicU64::new(0),
            honeypot_requests: AtomicU64::new(0),
            dropped_disk_writes: AtomicU64::new(0),
            clear_generation: Arc::new(AtomicU64::new(0)),
            db_write_lock: Arc::new(Mutex::new(())),
            db: None,
            tx: None,
        })
    }

    /// Opens a separate persistent `logs.redb` database with `0600` permissions,
    /// pre-warms the in-memory ring buffer with the newest entries, and returns
    /// the lock-free store alongside its background async writer.
    pub fn open(
        path: &Path,
        max_entries: usize,
        ring_capacity: usize,
    ) -> Result<(Arc<Self>, LogWriter), LogError> {
        if path.as_os_str().is_empty() {
            return Err(LogError::Invalid("logs.path must not be empty".to_string()));
        }
        let max_entries = max_entries.max(1);
        let ring_capacity = ring_capacity.max(1);

        create_parent_dir(path)?;
        ensure_private_file(path)?;
        let db = Database::create(path).map_err(redb_error)?;
        restrict_permissions(path)?;

        let write_txn = db.begin_write().map_err(redb_error)?;
        {
            let _table = write_txn.open_table(LOGS_TABLE).map_err(redb_error)?;
        }
        write_txn.commit().map_err(redb_error)?;

        let mut warm = Vec::new();
        let mut analytics = AnalyticsState::default();
        let mut next_id = 1u64;
        let mut blocked_requests = 0u64;
        let mut monitored_requests = 0u64;
        let mut challenged_requests = 0u64;
        let mut honeypot_requests = 0u64;

        let read_txn = db.begin_read().map_err(redb_error)?;
        let table = read_txn.open_table(LOGS_TABLE).map_err(redb_error)?;
        if let Some((last_key, _)) = table.last().map_err(redb_error)? {
            next_id = last_key.value().saturating_add(1);
        }
        let total_requests = table.len().map_err(redb_error)?;
        for item in table.range(..).map_err(redb_error)?.rev() {
            let Ok((_, value)) = item else {
                continue;
            };
            let Ok(entry) = serde_json::from_slice::<LogEntry>(value.value()) else {
                continue;
            };
            analytics.observe(&entry);
            match entry.action {
                LogAction::Block => blocked_requests = blocked_requests.saturating_add(1),
                LogAction::Monitor => monitored_requests = monitored_requests.saturating_add(1),
                LogAction::Challenge => {
                    challenged_requests = challenged_requests.saturating_add(1);
                }
                LogAction::Honeypot => {
                    honeypot_requests = honeypot_requests.saturating_add(1);
                }
                LogAction::Allow => {}
            }
            if warm.len() < ring_capacity {
                warm.push(entry);
            }
        }
        drop(table);
        drop(read_txn);

        warm.reverse();
        let mut ring = VecDeque::with_capacity(warm.len().min(ring_capacity));
        for entry in warm {
            ring.push_back(entry);
        }

        let db = Arc::new(db);
        let clear_generation = Arc::new(AtomicU64::new(0));
        let db_write_lock = Arc::new(Mutex::new(()));
        let (tx, rx) = mpsc::channel(DISK_CHANNEL_CAPACITY);
        let store = Arc::new(Self {
            ring: Mutex::new(ring),
            analytics: Mutex::new(analytics),
            ring_capacity,
            next_id: AtomicU64::new(next_id),
            total_requests: AtomicU64::new(total_requests),
            blocked_requests: AtomicU64::new(blocked_requests),
            monitored_requests: AtomicU64::new(monitored_requests),
            challenged_requests: AtomicU64::new(challenged_requests),
            honeypot_requests: AtomicU64::new(honeypot_requests),
            dropped_disk_writes: AtomicU64::new(0),
            clear_generation: Arc::clone(&clear_generation),
            db_write_lock: Arc::clone(&db_write_lock),
            db: Some(Arc::clone(&db)),
            tx: Some(tx),
        });
        let writer = LogWriter {
            db,
            rx,
            max_entries,
            clear_generation,
            db_write_lock,
        };
        Ok((store, writer))
    }

    /// Records a request/WAF log entry without blocking the request path.
    /// Pushes into the bounded ring buffer and enqueues an async disk write
    /// via `try_send`. If the disk queue is full, drops the disk write and
    /// increments `dropped_disk_writes` instead of stalling traffic.
    pub fn record(&self, mut entry: LogEntry) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        entry.id = id;
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        match entry.action {
            LogAction::Block => {
                self.blocked_requests.fetch_add(1, Ordering::Relaxed);
            }
            LogAction::Monitor => {
                self.monitored_requests.fetch_add(1, Ordering::Relaxed);
            }
            LogAction::Challenge => {
                self.challenged_requests.fetch_add(1, Ordering::Relaxed);
            }
            LogAction::Honeypot => {
                self.honeypot_requests.fetch_add(1, Ordering::Relaxed);
            }
            LogAction::Allow => {}
        }

        let for_disk = if self.tx.is_some() {
            Some(entry.clone())
        } else {
            None
        };

        self.analytics
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .observe(&entry);

        {
            let mut ring = self
                .ring
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if ring.len() >= self.ring_capacity {
                ring.pop_front();
            }
            ring.push_back(entry);
        }

        if let (Some(tx), Some(disk_entry)) = (&self.tx, for_disk) {
            let generation = self.clear_generation.load(Ordering::Acquire);
            if tx.try_send((generation, disk_entry)).is_err() {
                self.dropped_disk_writes.fetch_add(1, Ordering::Relaxed);
            }
        }
        id
    }

    /// Queries newest-first log entries matching `filter`. Reads from the
    /// in-memory ring buffer first, then falls back to `logs.redb` for older
    /// entries beyond the ring buffer without duplicates.
    pub fn query(&self, filter: &LogQuery) -> Vec<LogEntry> {
        self.query_inner(filter, MAX_QUERY_LIMIT)
    }

    /// Queries up to `MAX_EXPORT_LIMIT` entries for CSV/JSON export.
    pub fn query_export(&self, filter: &LogQuery) -> Vec<LogEntry> {
        self.query_inner(filter, MAX_EXPORT_LIMIT)
    }

    fn query_inner(&self, filter: &LogQuery, max_limit: usize) -> Vec<LogEntry> {
        let limit = filter.limit.clamp(1, max_limit);
        let search_lower = filter
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        let mut results = Vec::new();
        let oldest_ring_id: Option<u64>;
        {
            let ring = self
                .ring
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            oldest_ring_id = ring.front().map(|entry| entry.id);
            for entry in ring.iter().rev() {
                if filter.matches(entry, search_lower.as_deref()) {
                    results.push(entry.clone());
                    if results.len() >= limit {
                        return results;
                    }
                }
            }
        }

        if results.len() < limit
            && let Some(db) = &self.db
        {
            let upper_bound = match (filter.before_id, oldest_ring_id) {
                (Some(b), Some(oldest)) => b.min(oldest),
                (Some(b), None) => b,
                (None, Some(oldest)) => oldest,
                (None, None) => return results,
            };
            if upper_bound == 0 {
                return results;
            }
            let Ok(read_txn) = db.begin_read() else {
                return results;
            };
            let Ok(table) = read_txn.open_table(LOGS_TABLE) else {
                return results;
            };
            let Ok(iter) = table.range(..upper_bound) else {
                return results;
            };
            for item in iter.rev() {
                let Ok((_, value)) = item else {
                    continue;
                };
                let Ok(entry) = serde_json::from_slice::<LogEntry>(value.value()) else {
                    continue;
                };
                if filter.matches(&entry, search_lower.as_deref()) {
                    results.push(entry);
                    if results.len() >= limit {
                        break;
                    }
                }
            }
        }

        results
    }

    pub fn analytics(&self) -> LogAnalytics {
        let analytics = self
            .analytics
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        analytics.snapshot(unix_now_secs())
    }

    pub fn stats(&self) -> LogStats {
        let buffered_entries = self
            .ring
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        LogStats {
            total_requests: self.total_requests.load(Ordering::Relaxed),
            blocked_requests: self.blocked_requests.load(Ordering::Relaxed),
            monitored_requests: self.monitored_requests.load(Ordering::Relaxed),
            challenged_requests: self.challenged_requests.load(Ordering::Relaxed),
            honeypot_requests: self.honeypot_requests.load(Ordering::Relaxed),
            dropped_disk_writes: self.dropped_disk_writes.load(Ordering::Relaxed),
            buffered_entries,
            persisted_enabled: self.db.is_some(),
        }
    }

    pub fn clear(&self) -> Result<(), LogError> {
        let _write_guard = self
            .db_write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.clear_generation.fetch_add(1, Ordering::AcqRel);
        {
            let mut ring = self
                .ring
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            ring.clear();
        }
        *self
            .analytics
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = AnalyticsState::default();
        self.total_requests.store(0, Ordering::Relaxed);
        self.blocked_requests.store(0, Ordering::Relaxed);
        self.monitored_requests.store(0, Ordering::Relaxed);
        self.challenged_requests.store(0, Ordering::Relaxed);
        self.honeypot_requests.store(0, Ordering::Relaxed);
        self.dropped_disk_writes.store(0, Ordering::Relaxed);

        if let Some(db) = &self.db {
            let write_txn = db.begin_write().map_err(redb_error)?;
            let _ = write_txn.delete_table(LOGS_TABLE).map_err(redb_error)?;
            {
                let _table = write_txn.open_table(LOGS_TABLE).map_err(redb_error)?;
            }
            write_txn.commit().map_err(redb_error)?;
        }
        Ok(())
    }
}

/// Persists a batch of log entries to `logs.redb` and prunes the oldest entries
/// so total stored rows never exceed `max_entries`.
pub fn write_batch_to_db(
    db: &Database,
    batch: &[LogEntry],
    max_entries: usize,
) -> Result<(), LogError> {
    if batch.is_empty() {
        return Ok(());
    }
    let write_txn = db.begin_write().map_err(redb_error)?;
    {
        let mut table = write_txn.open_table(LOGS_TABLE).map_err(redb_error)?;
        for entry in batch {
            let bytes = serde_json::to_vec(entry).map_err(LogError::Serde)?;
            table
                .insert(entry.id, bytes.as_slice())
                .map_err(redb_error)?;
        }
        let max_len = max_entries.max(1) as u64;
        while table.len().map_err(redb_error)? > max_len {
            if table.pop_first().map_err(redb_error)?.is_none() {
                break;
            }
        }
    }
    write_txn.commit().map_err(redb_error)?;
    Ok(())
}

fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn csv_escape(value: &str) -> String {
    let formula_neutralized = matches!(
        value.as_bytes().first(),
        Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')
    );
    let needs_quotes = formula_neutralized || value.contains([',', '"', '\n', '\r']);
    if needs_quotes {
        let mut out = String::with_capacity(value.len() + 3);
        out.push('"');
        if formula_neutralized {
            out.push('\'');
        }
        for ch in value.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
        out
    } else {
        value.to_string()
    }
}

/// Serializes log entries as CSV (header plus one row per entry).
pub fn entries_to_csv(entries: &[LogEntry]) -> String {
    let mut out = String::from(
        "id,timestamp_unix,request_id,client_ip,country,method,host,path,status,action,reason,risk_score,matched_rules,latency_ms,bot_category,bot_name\n",
    );
    for entry in entries {
        let fields = [
            entry.id.to_string(),
            entry.timestamp_unix.to_string(),
            csv_escape(&entry.request_id),
            csv_escape(&entry.client_ip),
            csv_escape(entry.country.as_deref().unwrap_or("")),
            csv_escape(&entry.method),
            csv_escape(&entry.host),
            csv_escape(&entry.path),
            entry.status.to_string(),
            entry.action.as_str().to_string(),
            csv_escape(&entry.reason),
            entry.risk_score.to_string(),
            csv_escape(&entry.matched_rules.join(";")),
            entry.latency_ms.to_string(),
            csv_escape(entry.bot_category.as_deref().unwrap_or("")),
            csv_escape(entry.bot_name.as_deref().unwrap_or("")),
        ];
        out.push_str(&fields.join(","));
        out.push('\n');
    }
    out
}

/// Background Tokio task that coalesces queued log entries and commits them in
/// batched `redb` write transactions on the blocking thread pool.
pub async fn writer_loop(mut writer: LogWriter) {
    let mut batch: Vec<(u64, LogEntry)> = Vec::with_capacity(WRITER_BATCH_MAX);
    while let Some(first) = writer.rx.recv().await {
        batch.clear();
        batch.push(first);
        let deadline = tokio::time::Instant::now() + WRITER_FLUSH_INTERVAL;
        while batch.len() < WRITER_BATCH_MAX {
            match writer.rx.try_recv() {
                Ok(item) => batch.push(item),
                Err(mpsc::error::TryRecvError::Empty) => {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    match tokio::time::timeout(remaining, writer.rx.recv()).await {
                        Ok(Some(item)) => batch.push(item),
                        Ok(None) | Err(_) => break,
                    }
                }
                Err(mpsc::error::TryRecvError::Disconnected) => break,
            }
        }

        let current_gen = writer.clear_generation.load(Ordering::Acquire);
        if !batch
            .iter()
            .any(|(generation, _)| *generation >= current_gen)
        {
            continue;
        }
        let db = Arc::clone(&writer.db);
        let clear_generation = Arc::clone(&writer.clear_generation);
        let db_write_lock = Arc::clone(&writer.db_write_lock);
        let to_write = std::mem::take(&mut batch);
        let max_entries = writer.max_entries;
        match tokio::task::spawn_blocking(move || {
            let _guard = db_write_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let active_gen = clear_generation.load(Ordering::Acquire);
            let surviving: Vec<LogEntry> = to_write
                .into_iter()
                .filter_map(|(generation, entry)| (generation >= active_gen).then_some(entry))
                .collect();
            if surviving.is_empty() {
                return Ok(());
            }
            write_batch_to_db(&db, &surviving, max_entries)
        })
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::error!(error = %err, "failed to persist log batch");
            }
            Err(err) => {
                tracing::error!(error = %err, "log writer task panicked");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "rwaf-logs-{}-{nanos}-{id}-{label}",
                std::process::id()
            ));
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

    fn sample_entry(
        ip: &str,
        host: &str,
        path: &str,
        action: LogAction,
        reason: &str,
        rules: Vec<&str>,
    ) -> LogEntry {
        LogEntry {
            id: 0,
            timestamp_unix: 1_700_000_000,
            request_id: "00000000-0000-4000-8000-000000000001".to_string(),
            client_ip: ip.to_string(),
            country: Some("TR".to_string()),
            method: "GET".to_string(),
            host: host.to_string(),
            path: path.to_string(),
            status: match action {
                LogAction::Allow | LogAction::Monitor | LogAction::Honeypot => 200,
                LogAction::Block | LogAction::Challenge => 403,
            },
            action,
            reason: reason.to_string(),
            risk_score: if action == LogAction::Allow { 0 } else { 6 },
            matched_rules: rules.into_iter().map(str::to_string).collect(),
            latency_ms: 3,
            ja4h: None,
            bot_category: None,
            bot_name: None,
        }
    }

    #[test]
    fn ring_buffer_evicts_oldest_and_filters() {
        let store = LogStore::in_memory(3);
        store.record(sample_entry(
            "10.0.0.1",
            "a.test",
            "/one",
            LogAction::Allow,
            "allow",
            vec![],
        ));
        store.record(sample_entry(
            "10.0.0.2",
            "b.test",
            "/two",
            LogAction::Block,
            "waf",
            vec!["sqli-union"],
        ));
        store.record(sample_entry(
            "10.0.0.3",
            "a.test",
            "/three",
            LogAction::Challenge,
            "js_challenge",
            vec![],
        ));
        store.record(sample_entry(
            "10.0.0.4",
            "c.test",
            "/four",
            LogAction::Monitor,
            "waf_monitor",
            vec!["xss-script"],
        ));

        let stats = store.stats();
        assert_eq!(stats.total_requests, 4);
        assert_eq!(stats.blocked_requests, 1);
        assert_eq!(stats.challenged_requests, 1);
        assert_eq!(stats.monitored_requests, 1);
        assert_eq!(stats.honeypot_requests, 0);
        assert_eq!(stats.buffered_entries, 3);
        assert!(!stats.persisted_enabled);

        store.record(sample_entry(
            "10.0.0.5",
            "d.test",
            "/five",
            LogAction::Honeypot,
            "honeypot",
            vec!["sqli-union"],
        ));
        assert_eq!(store.stats().honeypot_requests, 1);

        let all = store.query(&LogQuery::default());
        assert_eq!(all.len(), 3);
        assert_eq!(all.iter().map(|e| e.id).collect::<Vec<_>>(), vec![5, 4, 3]);

        let by_req_id = store.query(&LogQuery {
            search: Some("00000000-0000-4000-8000-000000000001".to_string()),
            ..Default::default()
        });
        assert_eq!(by_req_id.len(), 3);

        let honeypot_only = store.query(&LogQuery {
            action: Some(LogAction::Honeypot),
            ..Default::default()
        });
        assert_eq!(honeypot_only.len(), 1);
        assert_eq!(honeypot_only[0].client_ip, "10.0.0.5");

        let by_rule = store.query(&LogQuery {
            search: Some("XSS-SCRIPT".to_string()),
            ..Default::default()
        });
        assert_eq!(by_rule.len(), 1);
        assert_eq!(by_rule[0].id, 4);

        let paged = store.query(&LogQuery {
            before_id: Some(4),
            limit: 1,
            ..Default::default()
        });
        assert_eq!(paged.len(), 1);
        assert_eq!(paged[0].id, 3);
    }

    #[test]
    fn deserialize_legacy_numeric_and_string_request_id() {
        let numeric_json = r#"{"id":1,"timestamp_unix":1,"request_id":42,"client_ip":"1.2.3.4","method":"GET","host":"a.test","path":"/","status":200,"action":"allow","reason":"allow","risk_score":0,"latency_ms":1}"#;
        let parsed: LogEntry = serde_json::from_str(numeric_json).unwrap();
        assert_eq!(parsed.request_id, "42");

        let uuid_json = r#"{"id":2,"timestamp_unix":1,"request_id":"11111111-2222-4333-8444-555555555555","client_ip":"1.2.3.4","method":"GET","host":"a.test","path":"/","status":200,"action":"honeypot","reason":"honeypot","risk_score":5,"latency_ms":1}"#;
        let parsed_uuid: LogEntry = serde_json::from_str(uuid_json).unwrap();
        assert_eq!(
            parsed_uuid.request_id,
            "11111111-2222-4333-8444-555555555555"
        );
        assert_eq!(parsed_uuid.action, LogAction::Honeypot);
    }

    #[test]
    fn redb_persistence_pruning_restart_and_disk_fallback() {
        let dir = TempDir::new("persist");
        let path = dir.join("logs.redb");

        let (store, writer) = LogStore::open(&path, 4, 2).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let mut batch = Vec::new();
        for i in 1..=6 {
            let mut e = sample_entry(
                "192.0.2.1",
                "app.test",
                &format!("/p{i}"),
                if i % 2 == 0 {
                    LogAction::Block
                } else {
                    LogAction::Allow
                },
                if i % 2 == 0 { "waf" } else { "allow" },
                vec![],
            );
            e.id = store.record(e.clone());
            batch.push(e);
        }

        // Write all 6 with max_entries=4 so IDs 1 and 2 get pruned.
        write_batch_to_db(&writer.db, &batch, 4).unwrap();
        drop(writer);
        drop(store);

        let (reopened, _writer2) = LogStore::open(&path, 4, 2).unwrap();
        let stats = reopened.stats();
        assert_eq!(stats.total_requests, 4);
        assert_eq!(stats.blocked_requests, 2);
        assert_eq!(stats.buffered_entries, 2);
        assert!(stats.persisted_enabled);

        // Ring holds [5, 6]; query limit=10 must pull [4, 3] from redb without duplicates.
        let all = reopened.query(&LogQuery {
            limit: 10,
            ..Default::default()
        });
        assert_eq!(
            all.iter().map(|e| e.id).collect::<Vec<_>>(),
            vec![6, 5, 4, 3]
        );

        // Next recorded id must continue after 6.
        let next_id = reopened.record(sample_entry(
            "192.0.2.2",
            "app.test",
            "/p7",
            LogAction::Allow,
            "allow",
            vec![],
        ));
        assert_eq!(next_id, 7);

        reopened.clear().unwrap();
        assert_eq!(reopened.stats().total_requests, 0);
        assert!(reopened.query(&LogQuery::default()).is_empty());
    }
    #[test]
    fn analytics_and_status_filter_and_csv_export() {
        let store = LogStore::in_memory(20);
        let now = unix_now_secs();
        let entries = [
            (
                "192.0.2.1",
                "/ok",
                LogAction::Allow,
                "allow",
                200,
                Vec::new(),
            ),
            (
                "203.0.113.5",
                "/admin",
                LogAction::Block,
                "waf",
                403,
                vec!["sqli-tautology"],
            ),
            (
                "203.0.113.5",
                "/admin",
                LogAction::Block,
                "waf",
                403,
                vec!["xss-script-tag"],
            ),
            (
                "198.51.100.9",
                "/api",
                LogAction::Monitor,
                "response_leak",
                200,
                vec!["resp-leak-card"],
            ),
            (
                "198.51.100.9",
                "/api",
                LogAction::Block,
                "rate_limit",
                429,
                Vec::new(),
            ),
        ];
        for (ip, path, action, reason, status, rules) in entries {
            let mut entry = sample_entry(ip, "app.test", path, action, reason, rules);
            entry.status = status;
            entry.timestamp_unix = now;
            store.record(entry);
        }
        let analytics = store.analytics();
        let action_count = |name: &str| {
            analytics
                .by_action
                .iter()
                .find(|item| item.name == name)
                .map(|item| item.count)
                .unwrap_or(0)
        };
        assert_eq!(action_count("allow"), 1);
        assert_eq!(action_count("block"), 3);
        assert_eq!(action_count("monitor"), 1);
        assert_eq!(analytics.top_ips[0].name, "203.0.113.5");
        assert_eq!(analytics.top_ips[0].count, 2);
        assert_eq!(analytics.top_paths[0].name, "/admin");
        assert_eq!(analytics.top_paths[0].count, 2);
        assert_eq!(analytics.top_rules.len(), 3);
        assert_eq!(analytics.by_reason[0].name, "waf");
        assert_eq!(analytics.by_reason[0].count, 2);
        assert_eq!(analytics.buckets.len(), 60);
        let total_in_buckets: u64 = analytics.buckets.iter().map(|bucket| bucket.total).sum();
        assert_eq!(total_in_buckets, 5);
        let blocked_in_buckets: u64 = analytics.buckets.iter().map(|bucket| bucket.blocked).sum();
        assert_eq!(blocked_in_buckets, 3);

        let blocked_only = store.query(&LogQuery {
            status: Some(403),
            limit: 10,
            ..Default::default()
        });
        assert_eq!(blocked_only.len(), 2);
        assert!(blocked_only.iter().all(|entry| entry.status == 403));

        let csv = entries_to_csv(&blocked_only);
        assert!(csv.starts_with("id,timestamp_unix,request_id,client_ip,country,method,host,path,status,action,reason,risk_score,matched_rules,latency_ms,bot_category,bot_name\n"));
        assert!(csv.contains("203.0.113.5,,\n") || csv.contains("203.0.113.5"));
        assert!(csv.contains("sqli-tautology") || csv.contains("xss-script-tag"));

        let escaped = entries_to_csv(&[LogEntry {
            path: "/a,b \"quoted\"".to_string(),
            ..sample_entry(
                "192.0.2.1",
                "a.test",
                "/x",
                LogAction::Allow,
                "allow",
                Vec::new(),
            )
        }]);
        assert!(
            escaped.contains("\"/a,b \"\"quoted\"\"\""),
            "csv: {escaped}"
        );

        for dangerous in ["=CMD|' /C calc'!A0", "+1+1", "-2-2", "@SUM(A1:A2)"] {
            let cell = csv_escape(dangerous);
            assert!(
                cell.starts_with("\"'"),
                "expected formula neutralization for {dangerous}, got {cell}"
            );
        }

        store.clear().unwrap();
        let cleared = store.analytics();
        assert_eq!(
            cleared
                .by_action
                .iter()
                .find(|item| item.name == "block")
                .map(|item| item.count),
            Some(0)
        );
        assert!(cleared.top_ips.is_empty());
    }

    #[test]
    fn increment_capped_evicts_low_count_keys_instead_of_freezing() {
        let mut map = HashMap::new();
        for i in 0..8 {
            increment_capped(&mut map, &format!("ip-{i}"), 8);
        }
        increment_capped(&mut map, "hot-ip", 8);
        increment_capped(&mut map, "hot-ip", 8);
        assert_eq!(map.get("hot-ip"), Some(&2));
        // When all entries have count > 1, lowest-count entries are evicted to make room.
        let mut warm = HashMap::new();
        for i in 0..4 {
            increment_capped(&mut warm, &format!("k-{i}"), 4);
            increment_capped(&mut warm, &format!("k-{i}"), 4);
        }
        increment_capped(&mut warm, "k-new", 4);
        assert_eq!(warm.get("k-new"), Some(&1));
        assert!(warm.len() <= 4);
    }

    #[tokio::test]
    async fn clear_drops_queued_pre_clear_entries() {
        let dir = TempDir::new("clear-gen");
        let path = dir.join("logs.redb");
        let (store, writer) = LogStore::open(&path, 100, 10).unwrap();
        store.record(sample_entry(
            "198.51.100.1",
            "a.test",
            "/before-clear",
            LogAction::Block,
            "waf",
            vec!["sqli"],
        ));
        store.clear().unwrap();
        let writer_task = tokio::spawn(writer_loop(writer));
        store.record(sample_entry(
            "198.51.100.2",
            "a.test",
            "/after-clear",
            LogAction::Allow,
            "allow",
            Vec::new(),
        ));
        drop(store);
        let _ = writer_task.await;

        let (reopened, _) = LogStore::open(&path, 100, 10).unwrap();
        let entries = reopened.query(&LogQuery {
            limit: 10,
            ..Default::default()
        });
        assert_eq!(entries.len(), 1, "entries: {entries:?}");
        assert_eq!(entries[0].path, "/after-clear");
    }
}
