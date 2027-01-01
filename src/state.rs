// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::certs::domain_covered;
use crate::config::RuleConfig;
use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

/// Single IP address or CIDR network prefix (IPv4 or IPv6).
/// Bare IPs serialize without `/32` or `/128` for backward compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpEntry(IpNet);

impl IpEntry {
    pub fn from_ip(ip: IpAddr) -> Self {
        Self(IpNet::from(ip))
    }

    pub fn from_net(net: IpNet) -> Self {
        Self(net.trunc())
    }

    pub fn as_net(&self) -> IpNet {
        self.0
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0.contains(&ip)
    }

    pub fn is_host(&self) -> bool {
        match self.0 {
            IpNet::V4(net) => net.prefix_len() == 32,
            IpNet::V6(net) => net.prefix_len() == 128,
        }
    }
}

impl From<IpAddr> for IpEntry {
    fn from(ip: IpAddr) -> Self {
        Self::from_ip(ip)
    }
}

impl From<IpNet> for IpEntry {
    fn from(net: IpNet) -> Self {
        Self::from_net(net)
    }
}

impl FromStr for IpEntry {
    type Err = String;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err("IP/CIDR entry must not be empty".to_string());
        }
        if trimmed.contains('/') {
            let net = trimmed
                .parse::<IpNet>()
                .map_err(|err| format!("invalid CIDR '{trimmed}': {err}"))?;
            Ok(Self(net.trunc()))
        } else {
            let ip = trimmed
                .parse::<IpAddr>()
                .map_err(|err| format!("invalid IP address '{trimmed}': {err}"))?;
            Ok(Self(IpNet::from(ip)))
        }
    }
}

impl fmt::Display for IpEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_host() {
            write!(f, "{}", self.0.addr())
        } else {
            write!(f, "{}", self.0)
        }
    }
}

impl Serialize for IpEntry {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for IpEntry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse::<IpEntry>().map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcmeChallengeType {
    #[default]
    Http01,
    Dns01,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsProviderKind {
    #[default]
    None,
    Cloudflare,
    Webhook,
}

pub const DEFAULT_DNS_PROPAGATION_SECS: u64 = 30;
pub const MAX_DNS_PROPAGATION_SECS: u64 = 300;

fn default_dns_propagation_secs() -> u64 {
    DEFAULT_DNS_PROPAGATION_SECS
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeDnsProviderConfig {
    #[serde(default)]
    pub provider: DnsProviderKind,
    #[serde(default)]
    pub api_token: Option<String>,
    #[serde(default)]
    pub zone_id: Option<String>,
    #[serde(default)]
    pub webhook_url: Option<String>,
    #[serde(default = "default_dns_propagation_secs")]
    pub propagation_secs: u64,
}

impl Default for AcmeDnsProviderConfig {
    fn default() -> Self {
        Self {
            provider: DnsProviderKind::None,
            api_token: None,
            zone_id: None,
            webhook_url: None,
            propagation_secs: DEFAULT_DNS_PROPAGATION_SECS,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeSettings {
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub directory_url: Option<String>,
    #[serde(default)]
    pub challenge_type: AcmeChallengeType,
    #[serde(default)]
    pub dns_provider: AcmeDnsProviderConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppState {
    #[serde(default)]
    pub admin: Option<AdminAccount>,
    #[serde(default)]
    pub admin_users: Vec<AdminAccount>,
    #[serde(default)]
    pub hosts: Vec<ProxyHost>,
    #[serde(default)]
    pub certificates: Vec<CertificateRecord>,
    #[serde(default)]
    pub settings: WafSettings,
    #[serde(default)]
    pub acme: Option<AcmeSettings>,
    #[serde(default)]
    pub acme_account: Option<String>,
    #[serde(default)]
    pub challenge_secret: Option<String>,
    #[serde(default)]
    pub ip_feed_cache: Vec<IpFeedCacheEntry>,
    #[serde(default)]
    pub access_lists: Vec<AccessList>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessDirective {
    #[default]
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessListAuthUser {
    pub username: String,
    pub password_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessListClientRule {
    #[serde(default)]
    pub directive: AccessDirective,
    pub address: IpEntry,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessList {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub satisfy_any: bool,
    #[serde(default)]
    pub pass_auth_header: bool,
    #[serde(default)]
    pub users: Vec<AccessListAuthUser>,
    #[serde(default)]
    pub clients: Vec<AccessListClientRule>,
}

pub const MIN_CACHE_BYTES: u64 = 1024 * 1024;
pub const MAX_CACHE_BYTES: u64 = 1024 * 1024 * 1024;
pub const DEFAULT_CACHE_MAX_BYTES: u64 = 64 * 1024 * 1024;
pub const MIN_CACHE_OBJECT_BYTES: u64 = 1024;
pub const MAX_CACHE_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_CACHE_MAX_OBJECT_BYTES: u64 = 2 * 1024 * 1024;
pub const DEFAULT_CACHE_TTL_SECS: u64 = 60;
pub const MAX_CACHE_DEFAULT_TTL_SECS: u64 = 86_400;
pub const DEFAULT_CACHE_MAX_TTL_SECS: u64 = 3600;
pub const MAX_CACHE_TTL_SECS: u64 = 7 * 86_400;

fn default_cache_max_bytes() -> u64 {
    DEFAULT_CACHE_MAX_BYTES
}

fn default_cache_max_object_bytes() -> u64 {
    DEFAULT_CACHE_MAX_OBJECT_BYTES
}

fn default_cache_ttl_secs() -> u64 {
    DEFAULT_CACHE_TTL_SECS
}

fn default_cache_max_ttl_secs() -> u64 {
    DEFAULT_CACHE_MAX_TTL_SECS
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_cache_max_bytes")]
    pub max_bytes: u64,
    #[serde(default = "default_cache_max_object_bytes")]
    pub max_object_bytes: u64,
    #[serde(default = "default_cache_ttl_secs")]
    pub default_ttl_secs: u64,
    #[serde(default = "default_cache_max_ttl_secs")]
    pub max_ttl_secs: u64,
    #[serde(default = "default_true")]
    pub respect_cache_control: bool,
    #[serde(default = "default_true")]
    pub bypass_cookies: bool,
}

impl Default for CacheSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            max_bytes: DEFAULT_CACHE_MAX_BYTES,
            max_object_bytes: DEFAULT_CACHE_MAX_OBJECT_BYTES,
            default_ttl_secs: DEFAULT_CACHE_TTL_SECS,
            max_ttl_secs: DEFAULT_CACHE_MAX_TTL_SECS,
            respect_cache_control: true,
            bypass_cookies: true,
        }
    }
}

/// Supported remote IP feed formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpFeedFormat {
    /// Spamhaus DROP style: `CIDR ; SBL...` lines, `;` comments, blank lines.
    SpamhausDrop,
    /// Plain one-IP/CIDR-per-line lists with `#` or `;` comments.
    #[default]
    Plain,
}

pub const DEFAULT_IP_FEED_REFRESH_HOURS: u64 = 6;
pub const MIN_IP_FEED_REFRESH_HOURS: u64 = 1;
pub const MAX_IP_FEED_REFRESH_HOURS: u64 = 168;
pub const MAX_IP_FEEDS: usize = 16;

fn default_ip_feed_refresh_hours() -> u64 {
    DEFAULT_IP_FEED_REFRESH_HOURS
}

/// Admin-configured remote IP threat feed (for example Spamhaus DROP).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpFeedConfig {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub format: IpFeedFormat,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_ip_feed_refresh_hours")]
    pub refresh_hours: u64,
}

/// Last known persisted state for a configured IP feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpFeedCacheEntry {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub format: IpFeedFormat,
    #[serde(default)]
    pub entries: Vec<IpEntry>,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub last_modified: Option<String>,
    #[serde(default)]
    pub last_attempt_unix: Option<i64>,
    #[serde(default)]
    pub last_success_unix: Option<i64>,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminRole {
    Viewer,
    Operator,
    #[default]
    Admin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAccount {
    pub username: String,
    pub password_hash: String,
    #[serde(default)]
    pub role: AdminRole,
}

pub const DEFAULT_MAX_REQUEST_BODY_BYTES: u64 = 10 * 1024 * 1024;
pub const DEFAULT_BODY_INSPECTION_LIMIT_BYTES: u64 = 64 * 1024;
pub const MAX_BODY_INSPECTION_LIMIT_BYTES: u64 = 10 * 1024 * 1024;
pub const BUILTIN_WAF_CATEGORIES: [&str; 11] = [
    "scanner", "xss", "lfi", "rce", "sqli", "ssrf", "xxe", "ssti", "jndi", "nosqli", "protocol",
];
pub const DEFAULT_STRIPPED_REQUEST_HEADERS: [&str; 6] = [
    "proxy",
    "x-original-url",
    "x-rewrite-url",
    "x-forwarded-prefix",
    "x-custom-ip-authorization",
    "via",
];
pub const UNTRUSTED_CLIENT_IP_HEADERS: [&str; 3] =
    ["forwarded", "true-client-ip", "cf-connecting-ip"];
pub const FORBIDDEN_STRIP_HEADERS: [&str; 4] =
    ["host", "content-length", "transfer-encoding", "connection"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestHeadersSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub strip_spoofing_headers: bool,
    #[serde(default)]
    pub strip_headers: Vec<String>,
}

impl Default for RequestHeadersSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            strip_spoofing_headers: true,
            strip_headers: Vec::new(),
        }
    }
}

pub const MIN_PARANOIA_LEVEL: u8 = 1;
pub const MAX_PARANOIA_LEVEL: u8 = 4;
pub const DEFAULT_PARANOIA_LEVEL: u8 = 1;

fn default_paranoia_level() -> u8 {
    DEFAULT_PARANOIA_LEVEL
}

pub const DEFAULT_HONEYPOT_BLACKLIST_TTL_SECS: u64 = 3600;
pub const DEFAULT_EMBEDDED_HONEYPOT_LISTEN: &str = "127.0.0.1:9999";

fn default_embedded_honeypot_listen() -> String {
    DEFAULT_EMBEDDED_HONEYPOT_LISTEN.to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedHoneypotSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_embedded_honeypot_listen")]
    pub listen: String,
}

impl Default for EmbeddedHoneypotSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: default_embedded_honeypot_listen(),
        }
    }
}
pub const MAX_HONEYPOT_BLACKLIST_TTL_SECS: u64 = 2_592_000;
pub const MAX_HONEYPOT_TRAP_PATHS: usize = 64;

fn default_honeypot_trap_paths() -> Vec<String> {
    vec![
        "/.env".to_string(),
        "/wp-login.php".to_string(),
        "/.git/config".to_string(),
        "/xmlrpc.php".to_string(),
    ]
}

fn default_honeypot_blacklist_ttl_secs() -> Option<u64> {
    Some(DEFAULT_HONEYPOT_BLACKLIST_TTL_SECS)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoneypotSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub scheme: UpstreamScheme,
    #[serde(default)]
    pub upstream_host: String,
    #[serde(default)]
    pub upstream_port: u16,
    #[serde(default)]
    pub score_threshold: Option<u32>,
    #[serde(default = "default_true")]
    pub route_blocked_waf: bool,
    #[serde(default = "default_honeypot_trap_paths")]
    pub trap_paths: Vec<String>,
    #[serde(default)]
    pub auto_blacklist: bool,
    #[serde(default = "default_honeypot_blacklist_ttl_secs")]
    pub blacklist_ttl_secs: Option<u64>,
    #[serde(default)]
    pub use_embedded: bool,
    #[serde(default)]
    pub embedded_server: EmbeddedHoneypotSettings,
}

impl Default for HoneypotSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            scheme: UpstreamScheme::Http,
            upstream_host: String::new(),
            upstream_port: 0,
            score_threshold: None,
            route_blocked_waf: true,
            trap_paths: default_honeypot_trap_paths(),
            auto_blacklist: false,
            blacklist_ttl_secs: default_honeypot_blacklist_ttl_secs(),
            use_embedded: false,
            embedded_server: EmbeddedHoneypotSettings::default(),
        }
    }
}

impl HoneypotSettings {
    /// Resolves the effective honeypot upstream target, including the built-in
    /// decoy server when `use_embedded` is enabled.
    pub fn effective_target(&self) -> Option<(UpstreamScheme, String, u16)> {
        if !self.enabled {
            return None;
        }
        if self.use_embedded {
            let addr: SocketAddr = self.embedded_server.listen.trim().parse().ok()?;
            let host = if addr.ip().is_unspecified() {
                if addr.is_ipv4() {
                    "127.0.0.1".to_string()
                } else {
                    "::1".to_string()
                }
            } else {
                addr.ip().to_string()
            };
            return Some((UpstreamScheme::Http, host, addr.port()));
        }
        if !self.upstream_host.trim().is_empty() && self.upstream_port > 0 {
            return Some((
                self.scheme,
                self.upstream_host.trim().to_string(),
                self.upstream_port,
            ));
        }
        None
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamTlsConfig {
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub ca_pem: Option<String>,
    #[serde(default)]
    pub client_cert_pem: Option<String>,
    #[serde(default)]
    pub client_key_pem: Option<String>,
    #[serde(default)]
    pub insecure_skip_verify: bool,
}

impl UpstreamTlsConfig {
    /// Trims optional fields, converts empty strings to `None`, and returns
    /// `None` if every field is absent.
    pub fn normalized(self) -> Option<Self> {
        let clean = |v: Option<String>| v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let out = Self {
            sni: clean(self.sni),
            ca_pem: clean(self.ca_pem),
            client_cert_pem: clean(self.client_cert_pem),
            client_key_pem: clean(self.client_key_pem),
            insecure_skip_verify: self.insecure_skip_verify,
        };
        if out.sni.is_none()
            && out.ca_pem.is_none()
            && out.client_cert_pem.is_none()
            && out.client_key_pem.is_none()
            && !out.insecure_skip_verify
        {
            None
        } else {
            Some(out)
        }
    }
}

/// Normalizes a path-route prefix: trims whitespace, collapses root slashes to
/// `"/"`, and strips trailing slashes from non-root prefixes.
pub fn normalize_path_prefix(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        "/".to_string()
    } else {
        stripped.to_string()
    }
}

pub const DEFAULT_UPSTREAM_WEIGHT: u32 = 1;
pub const MAX_UPSTREAM_WEIGHT: u32 = 1000;

pub fn default_upstream_weight() -> u32 {
    DEFAULT_UPSTREAM_WEIGHT
}

pub const DEFAULT_REDIRECT_STATUS: u16 = 301;
pub const DEFAULT_PASSIVE_FAIL_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_COMPRESSION_MIN_BYTES: u64 = 1024;

fn default_redirect_status() -> u16 {
    DEFAULT_REDIRECT_STATUS
}

fn default_compression_min_bytes() -> u64 {
    DEFAULT_COMPRESSION_MIN_BYTES
}

fn default_cors_methods() -> Vec<String> {
    ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
        .into_iter()
        .map(str::to_string)
        .collect()
}

fn default_compression_content_types() -> Vec<String> {
    [
        "text/",
        "application/json",
        "application/javascript",
        "text/javascript",
        "application/xml",
        "text/xml",
        "image/svg+xml",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostType {
    #[default]
    Proxy,
    Redirect,
    Block404,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalancingAlgorithm {
    #[default]
    WeightedRoundRobin,
    LeastConnections,
    IpHash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderRule {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomHeadersConfig {
    #[serde(default)]
    pub set_request_headers: Vec<HeaderRule>,
    #[serde(default)]
    pub remove_request_headers: Vec<String>,
    #[serde(default)]
    pub set_response_headers: Vec<HeaderRule>,
    #[serde(default)]
    pub remove_response_headers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    #[serde(default = "default_cors_methods")]
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    pub allowed_headers: Vec<String>,
    #[serde(default)]
    pub expose_headers: Vec<String>,
    #[serde(default)]
    pub allow_credentials: bool,
    #[serde(default)]
    pub max_age_secs: Option<u32>,
}

impl Default for CorsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_origins: Vec::new(),
            allowed_methods: default_cors_methods(),
            allowed_headers: Vec::new(),
            expose_headers: Vec::new(),
            allow_credentials: false,
            max_age_secs: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressionSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub gzip: bool,
    #[serde(default = "default_true")]
    pub brotli: bool,
    #[serde(default = "default_compression_min_bytes")]
    pub min_bytes: u64,
    #[serde(default = "default_compression_content_types")]
    pub content_types: Vec<String>,
}

impl Default for CompressionSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            gzip: true,
            brotli: true,
            min_bytes: DEFAULT_COMPRESSION_MIN_BYTES,
            content_types: default_compression_content_types(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathRoute {
    pub path_prefix: String,
    #[serde(default)]
    pub scheme: UpstreamScheme,
    pub upstream_host: String,
    pub upstream_port: u16,
    #[serde(default = "default_upstream_weight")]
    pub upstream_weight: u32,
    #[serde(default)]
    pub upstream_http2: bool,
    #[serde(default)]
    pub extra_upstreams: Vec<UpstreamTarget>,
    #[serde(default)]
    pub connect_timeout_ms: Option<u64>,
    #[serde(default)]
    pub read_timeout_ms: Option<u64>,
    #[serde(default)]
    pub write_timeout_ms: Option<u64>,
    #[serde(default)]
    pub upstream_tls: Option<UpstreamTlsConfig>,
    #[serde(default)]
    pub strip_prefix: bool,
    #[serde(default)]
    pub rewrite_prefix: Option<String>,
    #[serde(default)]
    pub upstream_host_header: Option<String>,
    #[serde(default)]
    pub access_list_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMode {
    #[default]
    Auto,
    CustomOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyInspectionMode {
    #[default]
    Auto,
    Custom,
    Off,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodyInspectionSettings {
    #[serde(default)]
    pub mode: BodyInspectionMode,
    #[serde(default)]
    pub content_types: Vec<String>,
    #[serde(default)]
    pub excluded_paths: Vec<String>,
    #[serde(default)]
    pub inspect_multipart: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostWafPolicy {
    #[serde(default)]
    pub mode: Option<WafMode>,
    #[serde(default)]
    pub threshold: Option<u32>,
    #[serde(default)]
    pub paranoia_level: Option<u8>,
    #[serde(default)]
    pub rule_mode: Option<RuleMode>,
    #[serde(default)]
    pub disabled_builtin_categories: Option<Vec<String>>,
    #[serde(default)]
    pub custom_rules: Vec<RuleConfig>,
    #[serde(default)]
    pub body_inspection_limit_bytes: Option<u64>,
    #[serde(default)]
    pub body_inspection: Option<BodyInspectionSettings>,
}
pub const DEFAULT_CHALLENGE_DIFFICULTY_BITS: u8 = 16;
pub const MIN_CHALLENGE_DIFFICULTY_BITS: u8 = 8;
pub const MAX_CHALLENGE_DIFFICULTY_BITS: u8 = 24;
pub const DEFAULT_CHALLENGE_COOKIE_TTL_SECS: u64 = 1800;
pub const MIN_CHALLENGE_COOKIE_TTL_SECS: u64 = 60;
pub const MAX_CHALLENGE_COOKIE_TTL_SECS: u64 = 86_400;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoIpSettings {
    #[serde(default)]
    pub blocked_countries: Vec<String>,
    #[serde(default)]
    pub allowed_countries: Vec<String>,
    #[serde(default)]
    pub challenge_countries: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeProvider {
    #[default]
    Pow,
    Turnstile,
    Hcaptcha,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub provider: ChallengeProvider,
    #[serde(default)]
    pub site_key: Option<String>,
    #[serde(default)]
    pub secret_key: Option<String>,
    #[serde(default = "default_challenge_difficulty_bits")]
    pub difficulty_bits: u8,
    #[serde(default = "default_challenge_cookie_ttl_secs")]
    pub cookie_ttl_secs: u64,
    #[serde(default)]
    pub score_threshold: Option<u32>,
}

fn default_challenge_difficulty_bits() -> u8 {
    DEFAULT_CHALLENGE_DIFFICULTY_BITS
}

fn default_challenge_cookie_ttl_secs() -> u64 {
    DEFAULT_CHALLENGE_COOKIE_TTL_SECS
}

impl Default for ChallengeSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: ChallengeProvider::Pow,
            site_key: None,
            secret_key: None,
            difficulty_bits: DEFAULT_CHALLENGE_DIFFICULTY_BITS,
            cookie_ttl_secs: DEFAULT_CHALLENGE_COOKIE_TTL_SECS,
            score_threshold: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub blocked_ja4h: Vec<String>,
    #[serde(default)]
    pub challenge_ja4h: Vec<String>,
    #[serde(default)]
    pub blocked_tls_profiles: Vec<String>,
}

/// Validates and uppercases an ISO 3166-1 alpha-2 country code.
pub fn normalize_country_code(raw: &str) -> Result<String, StateError> {
    let trimmed = raw.trim().to_ascii_uppercase();
    if trimmed.len() != 2 || !trimmed.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(StateError::Invalid(format!(
            "invalid country code '{raw}': expected 2 ASCII letters (ISO 3166-1 alpha-2)"
        )));
    }
    Ok(trimmed)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamTarget {
    pub host: String,
    pub port: u16,
    #[serde(default = "default_upstream_weight")]
    pub weight: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityHeadersSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub strip_server_headers: bool,
    #[serde(default = "default_true")]
    pub x_content_type_options_nosniff: bool,
    #[serde(default = "default_x_frame_options")]
    pub x_frame_options: Option<String>,
    #[serde(default = "default_referrer_policy")]
    pub referrer_policy: Option<String>,
    #[serde(default = "default_hsts")]
    pub hsts: Option<String>,
    #[serde(default)]
    pub content_security_policy: Option<String>,
}

fn default_x_frame_options() -> Option<String> {
    Some("SAMEORIGIN".to_string())
}

fn default_referrer_policy() -> Option<String> {
    Some("strict-origin-when-cross-origin".to_string())
}

fn default_hsts() -> Option<String> {
    Some("max-age=31536000; includeSubDomains".to_string())
}

impl Default for SecurityHeadersSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            strip_server_headers: true,
            x_content_type_options_nosniff: true,
            x_frame_options: default_x_frame_options(),
            referrer_policy: default_referrer_policy(),
            hsts: default_hsts(),
            content_security_policy: None,
        }
    }
}

pub const DEFAULT_RESPONSE_INSPECT_BYTES: u64 = 256 * 1024;
pub const MIN_RESPONSE_INSPECT_BYTES: u64 = 1024;
pub const MAX_RESPONSE_INSPECT_BYTES: u64 = 5 * 1024 * 1024;

fn default_response_inspect_bytes() -> u64 {
    DEFAULT_RESPONSE_INSPECT_BYTES
}

pub fn default_response_content_types() -> Vec<String> {
    vec![
        "text/html".to_string(),
        "application/json".to_string(),
        "text/plain".to_string(),
        "text/xml".to_string(),
        "application/xml".to_string(),
        "application/javascript".to_string(),
        "text/javascript".to_string(),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseInspectMode {
    #[default]
    Mask,
    Monitor,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomLeakRule {
    pub id: String,
    pub name: String,
    pub pattern: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseInspectionSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub hide_upstream_errors: bool,
    #[serde(default = "default_true")]
    pub inspect_body_leaks: bool,
    #[serde(default)]
    pub mode: ResponseInspectMode,
    #[serde(default = "default_response_inspect_bytes")]
    pub max_inspect_bytes: u64,
    #[serde(default = "default_response_content_types")]
    pub content_types: Vec<String>,
    #[serde(default)]
    pub custom_rules: Vec<CustomLeakRule>,
    #[serde(default)]
    pub disabled_builtin_rules: Vec<String>,
}

impl Default for ResponseInspectionSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            hide_upstream_errors: true,
            inspect_body_leaks: true,
            mode: ResponseInspectMode::Mask,
            max_inspect_bytes: default_response_inspect_bytes(),
            content_types: default_response_content_types(),
            custom_rules: Vec::new(),
            disabled_builtin_rules: Vec::new(),
        }
    }
}

pub const DEFAULT_ALERTING_WINDOW_SECS: u32 = 60;
pub const DEFAULT_ALERTING_BLOCK_THRESHOLD: u32 = 20;
pub const DEFAULT_ALERTING_COOLDOWN_SECS: u32 = 60;
pub const MIN_ALERTING_WINDOW_SECS: u32 = 5;
pub const MAX_ALERTING_WINDOW_SECS: u32 = 3600;
pub const MAX_ALERTING_COOLDOWN_SECS: u32 = 3600;

fn default_alerting_window_secs() -> u32 {
    DEFAULT_ALERTING_WINDOW_SECS
}

fn default_alerting_block_threshold() -> u32 {
    DEFAULT_ALERTING_BLOCK_THRESHOLD
}

fn default_alerting_cooldown_secs() -> u32 {
    DEFAULT_ALERTING_COOLDOWN_SECS
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertingSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub webhook_url: Option<String>,
    #[serde(default)]
    pub telegram_bot_token: Option<String>,
    #[serde(default)]
    pub telegram_chat_id: Option<String>,
    #[serde(default = "default_alerting_window_secs")]
    pub window_secs: u32,
    #[serde(default = "default_alerting_block_threshold")]
    pub block_threshold: u32,
    #[serde(default = "default_alerting_cooldown_secs")]
    pub cooldown_secs: u32,
    #[serde(default)]
    pub watch_reasons: Vec<String>,
    #[serde(default)]
    pub alert_new_ip: bool,
}

impl Default for AlertingSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            webhook_url: None,
            telegram_bot_token: None,
            telegram_chat_id: None,
            window_secs: default_alerting_window_secs(),
            block_threshold: default_alerting_block_threshold(),
            cooldown_secs: default_alerting_cooldown_secs(),
            watch_reasons: Vec::new(),
            alert_new_ip: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpHealthCheckConfig {
    #[serde(default = "default_health_check_path")]
    pub path: String,
    #[serde(default)]
    pub expected_status: Option<u16>,
    #[serde(default)]
    pub host: Option<String>,
}

fn default_health_check_path() -> String {
    "/healthz".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyHost {
    pub id: String,
    pub domains: Vec<String>,
    #[serde(default)]
    pub host_type: HostType,
    #[serde(default)]
    pub force_https: bool,
    #[serde(default)]
    pub redirect_to: Option<String>,
    #[serde(default = "default_redirect_status")]
    pub redirect_status: u16,
    #[serde(default = "default_true")]
    pub redirect_preserve_path: bool,
    #[serde(default)]
    pub scheme: UpstreamScheme,
    #[serde(default)]
    pub upstream_host: String,
    #[serde(default)]
    pub upstream_port: u16,
    #[serde(default = "default_upstream_weight")]
    pub upstream_weight: u32,
    #[serde(default)]
    pub upstream_http2: bool,
    #[serde(default)]
    pub upstream_host_header: Option<String>,
    #[serde(default)]
    pub lb_algorithm: LoadBalancingAlgorithm,
    #[serde(default)]
    pub passive_max_fails: Option<u32>,
    #[serde(default)]
    pub passive_fail_timeout_secs: Option<u64>,
    #[serde(default)]
    pub extra_upstreams: Vec<UpstreamTarget>,
    #[serde(default)]
    pub connect_timeout_ms: Option<u64>,
    #[serde(default)]
    pub read_timeout_ms: Option<u64>,
    #[serde(default)]
    pub write_timeout_ms: Option<u64>,
    #[serde(default)]
    pub health_check_interval_secs: Option<u64>,
    #[serde(default)]
    pub health_check_http: Option<HttpHealthCheckConfig>,
    #[serde(default)]
    pub certificate_id: Option<String>,
    #[serde(default = "default_true")]
    pub waf_enabled: bool,
    #[serde(default)]
    pub challenge_enabled: bool,
    #[serde(default)]
    pub waf_policy: Option<HostWafPolicy>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub max_request_body_bytes: Option<u64>,
    #[serde(default)]
    pub path_routes: Vec<PathRoute>,
    #[serde(default)]
    pub upstream_tls: Option<UpstreamTlsConfig>,
    #[serde(default)]
    pub custom_headers: CustomHeadersConfig,
    #[serde(default)]
    pub cors: CorsConfig,
    #[serde(default)]
    pub cache_enabled: Option<bool>,
    #[serde(default)]
    pub cache_ttl_secs: Option<u64>,
    #[serde(default)]
    pub access_list_id: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_max_request_body_bytes() -> Option<u64> {
    Some(DEFAULT_MAX_REQUEST_BODY_BYTES)
}

fn default_body_inspection_limit_bytes() -> Option<u64> {
    Some(DEFAULT_BODY_INSPECTION_LIMIT_BYTES)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WafMode {
    #[default]
    Block,
    Monitor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamScheme {
    #[default]
    Http,
    Https,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateRecord {
    pub id: String,
    pub domains: Vec<String>,
    pub cert_pem: String,
    pub key_pem: String,
    pub source: CertSource,
    #[serde(default)]
    pub not_after_unix: Option<i64>,
    pub status: CertStatus,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub acme_challenge: Option<AcmeChallengeType>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CertSource {
    Custom,
    Acme,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CertStatus {
    Active,
    Pending,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyslogProtocol {
    #[default]
    Udp,
    Tcp,
    Tls,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyslogFormat {
    #[default]
    Rfc5424,
    Json,
}

pub const DEFAULT_SYSLOG_PORT: u16 = 514;
pub const DEFAULT_SYSLOG_FACILITY: u8 = 16;
pub const MAX_SYSLOG_FACILITY: u8 = 23;
pub const MAX_SYSLOG_APP_NAME_LEN: usize = 48;

fn default_syslog_host() -> String {
    "127.0.0.1".to_string()
}

fn default_syslog_port() -> u16 {
    DEFAULT_SYSLOG_PORT
}

fn default_syslog_facility() -> u8 {
    DEFAULT_SYSLOG_FACILITY
}

fn default_syslog_app_name() -> String {
    "rwaf".to_string()
}

/// Optional built-in syslog forwarding. Existing stdout/file logs, UI logs,
/// and exports are always kept; syslog is an additional sink.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyslogSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_syslog_host")]
    pub host: String,
    #[serde(default = "default_syslog_port")]
    pub port: u16,
    #[serde(default)]
    pub protocol: SyslogProtocol,
    #[serde(default)]
    pub format: SyslogFormat,
    #[serde(default = "default_syslog_facility")]
    pub facility: u8,
    #[serde(default = "default_syslog_app_name")]
    pub app_name: String,
    #[serde(default = "default_true")]
    pub send_app_logs: bool,
    #[serde(default = "default_true")]
    pub send_request_logs: bool,
    #[serde(default)]
    pub insecure_skip_verify: bool,
}

impl Default for SyslogSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            host: default_syslog_host(),
            port: default_syslog_port(),
            protocol: SyslogProtocol::default(),
            format: SyslogFormat::default(),
            facility: default_syslog_facility(),
            app_name: default_syslog_app_name(),
            send_app_logs: true,
            send_request_logs: true,
            insecure_skip_verify: false,
        }
    }
}

pub const DEFAULT_ICAP_PORT: u16 = 1344;
pub const DEFAULT_ICAP_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_ICAP_MAX_BODY_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_ICAP_TIMEOUT_MS: u64 = 60_000;
pub const MAX_ICAP_BODY_BYTES: u64 = 64 * 1024 * 1024;

fn default_icap_host() -> String {
    "127.0.0.1".to_string()
}
fn default_icap_port() -> u16 {
    DEFAULT_ICAP_PORT
}
fn default_icap_reqmod_path() -> String {
    "/reqmod".to_string()
}
fn default_icap_respmod_path() -> String {
    "/respmod".to_string()
}
fn default_icap_timeout_ms() -> u64 {
    DEFAULT_ICAP_TIMEOUT_MS
}
fn default_icap_max_body_bytes() -> u64 {
    DEFAULT_ICAP_MAX_BODY_BYTES
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcapClientSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_icap_host")]
    pub host: String,
    #[serde(default = "default_icap_port")]
    pub port: u16,
    #[serde(default = "default_icap_reqmod_path")]
    pub reqmod_path: String,
    #[serde(default = "default_icap_respmod_path")]
    pub respmod_path: String,
    #[serde(default = "default_true")]
    pub request_modification: bool,
    #[serde(default = "default_true")]
    pub response_modification: bool,
    #[serde(default = "default_icap_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_icap_max_body_bytes")]
    pub max_body_bytes: u64,
    #[serde(default = "default_true")]
    pub fail_open: bool,
}

impl Default for IcapClientSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            host: default_icap_host(),
            port: default_icap_port(),
            reqmod_path: default_icap_reqmod_path(),
            respmod_path: default_icap_respmod_path(),
            request_modification: true,
            response_modification: true,
            timeout_ms: default_icap_timeout_ms(),
            max_body_bytes: default_icap_max_body_bytes(),
            fail_open: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcapSettings {
    #[serde(default)]
    pub client: IcapClientSettings,
}

pub const MAX_CONNECTION_POOL_TIMEOUT_SECS: u64 = 86_400;
pub const MAX_TCP_KEEPALIVE_COUNT: u32 = 100;

/// Pingora upstream connection pool tuning (pooling/reuse is always enabled by
/// Pingora; these settings tune idle reuse and TCP keepalive on upstream peers).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionPoolSettings {
    #[serde(default)]
    pub idle_timeout_secs: Option<u64>,
    #[serde(default)]
    pub tcp_keepalive_idle_secs: Option<u64>,
    #[serde(default)]
    pub tcp_keepalive_interval_secs: Option<u64>,
    #[serde(default)]
    pub tcp_keepalive_count: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BotCategory {
    AiCrawler,
    SearchEngine,
    SocialPreview,
    SeoCrawler,
    Monitoring,
    SecurityScanner,
    Automation,
    EmptyUa,
    Custom,
}

impl BotCategory {
    pub const ALL: [Self; 9] = [
        Self::AiCrawler,
        Self::SearchEngine,
        Self::SocialPreview,
        Self::SeoCrawler,
        Self::Monitoring,
        Self::SecurityScanner,
        Self::Automation,
        Self::EmptyUa,
        Self::Custom,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::AiCrawler => "ai_crawler",
            Self::SearchEngine => "search_engine",
            Self::SocialPreview => "social_preview",
            Self::SeoCrawler => "seo_crawler",
            Self::Monitoring => "monitoring",
            Self::SecurityScanner => "security_scanner",
            Self::Automation => "automation",
            Self::EmptyUa => "empty_ua",
            Self::Custom => "custom",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ai_crawler" => Some(Self::AiCrawler),
            "search_engine" => Some(Self::SearchEngine),
            "social_preview" => Some(Self::SocialPreview),
            "seo_crawler" => Some(Self::SeoCrawler),
            "monitoring" => Some(Self::Monitoring),
            "security_scanner" => Some(Self::SecurityScanner),
            "automation" => Some(Self::Automation),
            "empty_ua" => Some(Self::EmptyUa),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BotAction {
    #[default]
    Allow,
    Monitor,
    Challenge,
    Honeypot,
    Block,
}

impl BotAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Monitor => "monitor",
            Self::Challenge => "challenge",
            Self::Honeypot => "honeypot",
            Self::Block => "block",
        }
    }
}

fn default_custom_bot_category() -> BotCategory {
    BotCategory::Custom
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotRuleConfig {
    pub id: String,
    pub name: String,
    pub pattern: String,
    #[serde(default = "default_custom_bot_category")]
    pub category: BotCategory,
    #[serde(default)]
    pub action: BotAction,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub ai_crawler: BotAction,
    #[serde(default)]
    pub search_engine: BotAction,
    #[serde(default)]
    pub social_preview: BotAction,
    #[serde(default)]
    pub seo_crawler: BotAction,
    #[serde(default)]
    pub monitoring: BotAction,
    #[serde(default)]
    pub security_scanner: BotAction,
    #[serde(default)]
    pub automation: BotAction,
    #[serde(default)]
    pub empty_ua: BotAction,
    #[serde(default)]
    pub custom_rules: Vec<BotRuleConfig>,
}

impl Default for BotSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            ai_crawler: BotAction::Allow,
            search_engine: BotAction::Allow,
            social_preview: BotAction::Allow,
            seo_crawler: BotAction::Allow,
            monitoring: BotAction::Allow,
            security_scanner: BotAction::Allow,
            automation: BotAction::Allow,
            empty_ua: BotAction::Allow,
            custom_rules: Vec::new(),
        }
    }
}

impl BotSettings {
    pub fn action_for(&self, category: BotCategory) -> BotAction {
        match category {
            BotCategory::AiCrawler => self.ai_crawler,
            BotCategory::SearchEngine => self.search_engine,
            BotCategory::SocialPreview => self.social_preview,
            BotCategory::SeoCrawler => self.seo_crawler,
            BotCategory::Monitoring => self.monitoring,
            BotCategory::SecurityScanner => self.security_scanner,
            BotCategory::Automation => self.automation,
            BotCategory::EmptyUa => self.empty_ua,
            BotCategory::Custom => BotAction::Allow,
        }
    }
}

const MAX_BOT_CUSTOM_RULES: usize = 256;

fn validate_bot_settings(settings: &BotSettings) -> Result<(), StateError> {
    if settings.custom_rules.len() > MAX_BOT_CUSTOM_RULES {
        return Err(StateError::Invalid(format!(
            "bots.custom_rules must have at most {MAX_BOT_CUSTOM_RULES} entries"
        )));
    }
    let mut ids = HashSet::new();
    for rule in &settings.custom_rules {
        let id = rule.id.trim();
        if id.is_empty() || id.len() > 64 || id.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(StateError::Invalid(
                "bot rule id must be 1-64 chars without whitespace".to_string(),
            ));
        }
        if !ids.insert(id.to_ascii_lowercase()) {
            return Err(StateError::Invalid(format!("duplicate bot rule id '{id}'")));
        }
        let name = rule.name.trim();
        if name.is_empty() || name.chars().count() > 128 {
            return Err(StateError::Invalid(format!(
                "bot rule '{id}' name must be 1-128 characters"
            )));
        }
        let pattern = rule.pattern.trim();
        if pattern.is_empty()
            || pattern.chars().count() > 256
            || pattern.chars().any(|c| c == '\r' || c == '\n')
        {
            return Err(StateError::Invalid(format!(
                "bot rule '{id}' pattern must be 1-256 characters without line breaks"
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafSettings {
    pub rate_limit: RateLimitSettings,
    #[serde(default)]
    pub blacklist_ips: Vec<IpEntry>,
    #[serde(default)]
    pub allowlist_ips: Vec<IpEntry>,
    #[serde(default)]
    pub trusted_proxies: Vec<IpEntry>,
    #[serde(default)]
    pub ip_feeds: Vec<IpFeedConfig>,
    pub threshold: u32,
    #[serde(default = "default_paranoia_level")]
    pub paranoia_level: u8,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    #[serde(default)]
    pub mode: WafMode,
    #[serde(default = "default_max_request_body_bytes")]
    pub max_request_body_bytes: Option<u64>,
    #[serde(default = "default_body_inspection_limit_bytes")]
    pub body_inspection_limit_bytes: Option<u64>,
    #[serde(default)]
    pub security_headers: SecurityHeadersSettings,
    #[serde(default)]
    pub geoip: GeoIpSettings,
    #[serde(default)]
    pub challenge: ChallengeSettings,
    #[serde(default)]
    pub rule_mode: RuleMode,
    #[serde(default)]
    pub disabled_builtin_categories: Vec<String>,
    #[serde(default)]
    pub body_inspection: BodyInspectionSettings,
    #[serde(default)]
    pub request_headers: RequestHeadersSettings,
    #[serde(default)]
    pub honeypot: HoneypotSettings,
    #[serde(default)]
    pub response_inspection: ResponseInspectionSettings,
    #[serde(default)]
    pub alerting: AlertingSettings,
    #[serde(default)]
    pub syslog: SyslogSettings,
    #[serde(default)]
    pub icap: IcapSettings,
    #[serde(default)]
    pub connection_pool: ConnectionPoolSettings,
    #[serde(default)]
    pub compression: CompressionSettings,
    #[serde(default)]
    pub fingerprint: FingerprintSettings,
    #[serde(default)]
    pub cache: CacheSettings,
    #[serde(default)]
    pub bots: BotSettings,
}

impl Default for WafSettings {
    fn default() -> Self {
        Self {
            rate_limit: RateLimitSettings::default(),
            blacklist_ips: Vec::new(),
            allowlist_ips: Vec::new(),
            trusted_proxies: Vec::new(),
            ip_feeds: Vec::new(),
            threshold: 5,
            paranoia_level: DEFAULT_PARANOIA_LEVEL,
            rules: Vec::new(),
            mode: WafMode::Block,
            max_request_body_bytes: Some(DEFAULT_MAX_REQUEST_BODY_BYTES),
            body_inspection_limit_bytes: Some(DEFAULT_BODY_INSPECTION_LIMIT_BYTES),
            security_headers: SecurityHeadersSettings::default(),
            geoip: GeoIpSettings::default(),
            challenge: ChallengeSettings::default(),
            rule_mode: RuleMode::Auto,
            disabled_builtin_categories: Vec::new(),
            body_inspection: BodyInspectionSettings::default(),
            request_headers: RequestHeadersSettings::default(),
            honeypot: HoneypotSettings::default(),
            response_inspection: ResponseInspectionSettings::default(),
            alerting: AlertingSettings::default(),
            syslog: SyslogSettings::default(),
            icap: IcapSettings::default(),
            connection_pool: ConnectionPoolSettings::default(),
            compression: CompressionSettings::default(),
            fingerprint: FingerprintSettings::default(),
            cache: CacheSettings::default(),
            bots: BotSettings::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitAction {
    #[default]
    Block429,
    Challenge,
    Ban,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedRateLimitRule {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub methods: Vec<String>,
    pub requests_per_second: u32,
    #[serde(default)]
    pub burst_size: Option<u32>,
    #[serde(default)]
    pub action: RateLimitAction,
    #[serde(default)]
    pub ban_ttl_secs: Option<u64>,
}

fn default_bf_methods() -> Vec<String> {
    vec!["POST".to_string()]
}

fn default_bf_status_codes() -> Vec<u16> {
    vec![401, 403]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BruteForceRule {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub host: Option<String>,
    pub path_prefix: String,
    #[serde(default = "default_bf_methods")]
    pub methods: Vec<String>,
    #[serde(default = "default_bf_status_codes")]
    pub status_codes: Vec<u16>,
    pub max_failures: u32,
    pub window_secs: u64,
    pub ban_ttl_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitSettings {
    pub requests_per_second: u32,
    #[serde(default)]
    pub burst_size: Option<u32>,
    #[serde(default)]
    pub uri_requests_per_second: Option<u32>,
    #[serde(default)]
    pub uri_burst_size: Option<u32>,
    #[serde(default)]
    pub rules: Vec<ScopedRateLimitRule>,
    #[serde(default)]
    pub brute_force: Vec<BruteForceRule>,
}

impl Default for RateLimitSettings {
    fn default() -> Self {
        Self {
            requests_per_second: 100,
            burst_size: Some(200),
            uri_requests_per_second: None,
            uri_burst_size: None,
            rules: Vec::new(),
            brute_force: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateError {
    Invalid(String),
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateError::Invalid(msg) => write!(f, "invalid state: {msg}"),
        }
    }
}

impl std::error::Error for StateError {}

/// Normalizes a domain for comparisons and lookups: trims surrounding
/// whitespace, strips trailing dots, and lowercases the result.
pub fn normalize_domain(input: &str) -> String {
    input.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn validate_icap_settings(settings: &IcapSettings) -> Result<(), StateError> {
    let client = &settings.client;
    let host = client.host.trim();
    if host.is_empty()
        || host.len() > 255
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(StateError::Invalid(
            "icap.client.host must be a non-empty hostname or IP without whitespace".to_string(),
        ));
    }
    if client.port == 0 {
        return Err(StateError::Invalid(
            "icap.client.port must be greater than 0".to_string(),
        ));
    }
    for (name, path) in [
        ("reqmod_path", &client.reqmod_path),
        ("respmod_path", &client.respmod_path),
    ] {
        let path = path.trim();
        if !path.starts_with('/')
            || path.len() > 256
            || path
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(StateError::Invalid(format!(
                "icap.client.{name} must start with '/' and contain no whitespace"
            )));
        }
    }
    if !(100..=MAX_ICAP_TIMEOUT_MS).contains(&client.timeout_ms) {
        return Err(StateError::Invalid(format!(
            "icap.client.timeout_ms must be between 100 and {MAX_ICAP_TIMEOUT_MS}"
        )));
    }
    if !(1024..=MAX_ICAP_BODY_BYTES).contains(&client.max_body_bytes) {
        return Err(StateError::Invalid(format!(
            "icap.client.max_body_bytes must be between 1024 and {MAX_ICAP_BODY_BYTES}"
        )));
    }
    Ok(())
}

fn validate_connection_pool_settings(settings: &ConnectionPoolSettings) -> Result<(), StateError> {
    for (name, value) in [
        ("idle_timeout_secs", settings.idle_timeout_secs),
        ("tcp_keepalive_idle_secs", settings.tcp_keepalive_idle_secs),
        (
            "tcp_keepalive_interval_secs",
            settings.tcp_keepalive_interval_secs,
        ),
    ] {
        if let Some(value) = value
            && (value == 0 || value > MAX_CONNECTION_POOL_TIMEOUT_SECS)
        {
            return Err(StateError::Invalid(format!(
                "connection_pool.{name} must be between 1 and {MAX_CONNECTION_POOL_TIMEOUT_SECS} seconds"
            )));
        }
    }
    if let Some(count) = settings.tcp_keepalive_count
        && (count == 0 || count > MAX_TCP_KEEPALIVE_COUNT)
    {
        return Err(StateError::Invalid(format!(
            "connection_pool.tcp_keepalive_count must be between 1 and {MAX_TCP_KEEPALIVE_COUNT}"
        )));
    }
    Ok(())
}

fn validate_syslog_settings(settings: &SyslogSettings) -> Result<(), StateError> {
    let host = settings.host.trim();
    if host.is_empty()
        || host.len() > 255
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(StateError::Invalid(
            "syslog.host must be a non-empty hostname or IP without whitespace".to_string(),
        ));
    }
    if settings.port == 0 {
        return Err(StateError::Invalid(
            "syslog.port must be greater than 0".to_string(),
        ));
    }
    if settings.facility > MAX_SYSLOG_FACILITY {
        return Err(StateError::Invalid(format!(
            "syslog.facility must be between 0 and {MAX_SYSLOG_FACILITY}"
        )));
    }
    let app_name = settings.app_name.trim();
    if app_name.is_empty()
        || app_name.len() > MAX_SYSLOG_APP_NAME_LEN
        || !app_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(StateError::Invalid(format!(
            "syslog.app_name must be 1-{MAX_SYSLOG_APP_NAME_LEN} ASCII alphanumeric, '-', '_' or '.' characters"
        )));
    }
    Ok(())
}

fn validate_acme_settings(settings: &AcmeSettings) -> Result<(), StateError> {
    let email = settings
        .email
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(raw) = settings.email.as_deref() {
        let trimmed = raw.trim();
        if raw.bytes().any(|b| b.is_ascii_control())
            || trimmed.is_empty()
            || !trimmed.is_ascii()
            || trimmed.len() > 254
            || trimmed.bytes().any(|b| b.is_ascii_whitespace())
            || !trimmed.contains('@')
        {
            return Err(StateError::Invalid(
                "acme.email must be a valid email address".to_string(),
            ));
        }
    }
    if let Some(raw) = settings.directory_url.as_deref() {
        let trimmed = raw.trim();
        if raw.bytes().any(|b| b.is_ascii_control())
            || trimmed.is_empty()
            || !trimmed.is_ascii()
            || trimmed.bytes().any(|b| b.is_ascii_whitespace())
            || !(trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        {
            return Err(StateError::Invalid(
                "acme.directory_url must be an http:// or https:// URL without whitespace"
                    .to_string(),
            ));
        }
        if email.is_none() {
            return Err(StateError::Invalid(
                "acme.email is required when acme.directory_url is set".to_string(),
            ));
        }
    }
    let dns = &settings.dns_provider;
    if dns.propagation_secs > MAX_DNS_PROPAGATION_SECS {
        return Err(StateError::Invalid(format!(
            "acme.dns_provider.propagation_secs must not exceed {MAX_DNS_PROPAGATION_SECS}"
        )));
    }
    match dns.provider {
        DnsProviderKind::None => {}
        DnsProviderKind::Cloudflare => {
            let token = dns.api_token.as_deref().map(str::trim).unwrap_or("");
            if token.is_empty()
                || token
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return Err(StateError::Invalid(
                    "acme.dns_provider.api_token must be non-empty without whitespace for Cloudflare"
                        .to_string(),
                ));
            }
        }
        DnsProviderKind::Webhook => {
            let url = dns.webhook_url.as_deref().map(str::trim).unwrap_or("");
            if !(url.starts_with("http://") || url.starts_with("https://"))
                || url
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return Err(StateError::Invalid(
                    "acme.dns_provider.webhook_url must be a valid http:// or https:// URL"
                        .to_string(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_domain(domain: &str, context: &str) -> Result<String, StateError> {
    let trimmed = domain.trim();
    if trimmed.is_empty() {
        return Err(StateError::Invalid(format!(
            "{context} domain must not be empty"
        )));
    }
    let normalized = normalize_domain(trimmed);
    if normalized.is_empty() {
        return Err(StateError::Invalid(format!(
            "{context} domain must not be empty"
        )));
    }
    if normalized.len() > 253 {
        return Err(StateError::Invalid(format!(
            "{context} domain '{trimmed}' is too long"
        )));
    }
    // Allow strict single-label leading wildcard (`*.example.com`) only.
    let validate_target = if let Some(rest) = normalized.strip_prefix("*.") {
        if rest.is_empty() || !rest.contains('.') || rest.contains('*') {
            return Err(StateError::Invalid(format!(
                "{context} domain '{trimmed}' has invalid wildcard pattern (expected *.example.com)"
            )));
        }
        rest
    } else {
        if normalized.contains('*') {
            return Err(StateError::Invalid(format!(
                "{context} domain '{trimmed}' has invalid wildcard placement"
            )));
        }
        normalized.as_str()
    };
    for label in validate_target.split('.') {
        if label.is_empty() {
            return Err(StateError::Invalid(format!(
                "{context} domain '{trimmed}' contains an empty label"
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(StateError::Invalid(format!(
                "{context} domain '{trimmed}' has a label starting or ending with '-'"
            )));
        }
        for ch in label.chars() {
            if !(ch.is_ascii_alphanumeric() || ch == '-') {
                return Err(StateError::Invalid(format!(
                    "{context} domain '{trimmed}' contains invalid character '{ch}'"
                )));
            }
        }
    }
    Ok(normalized)
}

fn validate_builtin_categories(categories: &[String], context: &str) -> Result<(), StateError> {
    for category in categories {
        let normalized = category.trim().to_ascii_lowercase();
        if !BUILTIN_WAF_CATEGORIES.contains(&normalized.as_str()) {
            return Err(StateError::Invalid(format!(
                "{context} contains unknown builtin WAF category '{category}'"
            )));
        }
    }
    Ok(())
}

fn validate_body_inspection(
    settings: &BodyInspectionSettings,
    context: &str,
) -> Result<(), StateError> {
    for content_type in &settings.content_types {
        let trimmed = content_type.trim();
        if trimmed.is_empty()
            || !trimmed.is_ascii()
            || trimmed.bytes().any(|b| b.is_ascii_whitespace())
        {
            return Err(StateError::Invalid(format!(
                "{context}.content_types contains invalid media type '{content_type}'"
            )));
        }
    }
    for path in &settings.excluded_paths {
        let trimmed = path.trim();
        if !trimmed.starts_with('/') || trimmed.contains('\r') || trimmed.contains('\n') {
            return Err(StateError::Invalid(format!(
                "{context}.excluded_paths entry '{path}' must start with '/'"
            )));
        }
    }
    Ok(())
}

fn validate_health_check_http(
    cfg: &HttpHealthCheckConfig,
    host_id: &str,
) -> Result<(), StateError> {
    let path = cfg.path.trim();
    if path.is_empty()
        || !path.starts_with('/')
        || path
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(StateError::Invalid(format!(
            "host '{host_id}' health_check_http.path must start with '/' and contain no whitespace or control characters"
        )));
    }
    if let Some(status) = cfg.expected_status
        && !(100..=599).contains(&status)
    {
        return Err(StateError::Invalid(format!(
            "host '{host_id}' health_check_http.expected_status must be a valid HTTP status code (100-599)"
        )));
    }
    if let Some(host) = &cfg.host {
        let trimmed = host.trim();
        if trimmed.is_empty()
            || trimmed
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(StateError::Invalid(format!(
                "host '{host_id}' health_check_http.host must be a non-empty host header value without whitespace"
            )));
        }
    }
    Ok(())
}

fn validate_alerting(settings: &AlertingSettings) -> Result<(), StateError> {
    let webhook = settings
        .webhook_url
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(raw) = settings.webhook_url.as_deref() {
        let trimmed = raw.trim();
        if raw.bytes().any(|b| b.is_ascii_control())
            || trimmed.is_empty()
            || !trimmed.is_ascii()
            || trimmed.bytes().any(|b| b.is_ascii_whitespace())
            || !(trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        {
            return Err(StateError::Invalid(
                "alerting.webhook_url must be an http:// or https:// URL without whitespace"
                    .to_string(),
            ));
        }
    }
    let token = settings
        .telegram_bot_token
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(raw) = settings.telegram_bot_token.as_deref()
        && (raw.trim().is_empty()
            || raw
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control()))
    {
        return Err(StateError::Invalid(
            "alerting.telegram_bot_token must not be empty or contain whitespace".to_string(),
        ));
    }
    let chat_id = settings
        .telegram_chat_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(raw) = settings.telegram_chat_id.as_deref()
        && (raw.trim().is_empty()
            || raw
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control()))
    {
        return Err(StateError::Invalid(
            "alerting.telegram_chat_id must not be empty or contain whitespace".to_string(),
        ));
    }
    if token.is_some() != chat_id.is_some() {
        return Err(StateError::Invalid(
            "alerting.telegram_bot_token and alerting.telegram_chat_id must be set together"
                .to_string(),
        ));
    }
    if settings.enabled && webhook.is_none() && token.is_none() {
        return Err(StateError::Invalid(
            "alerting.enabled requires alerting.webhook_url or Telegram bot token and chat id"
                .to_string(),
        ));
    }
    if !(MIN_ALERTING_WINDOW_SECS..=MAX_ALERTING_WINDOW_SECS).contains(&settings.window_secs) {
        return Err(StateError::Invalid(format!(
            "alerting.window_secs must be between {MIN_ALERTING_WINDOW_SECS} and {MAX_ALERTING_WINDOW_SECS}"
        )));
    }
    if settings.block_threshold == 0 {
        return Err(StateError::Invalid(
            "alerting.block_threshold must be greater than 0".to_string(),
        ));
    }
    if settings.cooldown_secs > MAX_ALERTING_COOLDOWN_SECS {
        return Err(StateError::Invalid(format!(
            "alerting.cooldown_secs must be between 0 and {MAX_ALERTING_COOLDOWN_SECS}"
        )));
    }
    for reason in &settings.watch_reasons {
        let trimmed = reason.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(StateError::Invalid(format!(
                "alerting.watch_reasons contains invalid reason '{reason}'"
            )));
        }
    }
    Ok(())
}

fn validate_upstream_tls(cfg: &UpstreamTlsConfig, context: &str) -> Result<(), StateError> {
    if let Some(sni) = cfg.sni.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        validate_domain(sni, &format!("{context}.sni"))?;
    }
    let has_cert = cfg
        .client_cert_pem
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let has_key = cfg
        .client_key_pem
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if has_cert != has_key {
        return Err(StateError::Invalid(format!(
            "{context} requires both client_cert_pem and client_key_pem for mTLS"
        )));
    }
    Ok(())
}

fn validate_header_name(name: &str, context: &str) -> Result<(), StateError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(StateError::Invalid(format!(
            "{context} contains invalid header name '{name}'"
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    if FORBIDDEN_STRIP_HEADERS.contains(&lower.as_str()) {
        return Err(StateError::Invalid(format!(
            "{context} must not modify hop-by-hop/framing header '{name}'"
        )));
    }
    Ok(())
}

fn validate_custom_headers(cfg: &CustomHeadersConfig, context: &str) -> Result<(), StateError> {
    for (list_name, rules) in [
        ("set_request_headers", &cfg.set_request_headers),
        ("set_response_headers", &cfg.set_response_headers),
    ] {
        for rule in rules {
            validate_header_name(&rule.name, &format!("{context}.{list_name}"))?;
            if rule.value.contains('\r') || rule.value.contains('\n') {
                return Err(StateError::Invalid(format!(
                    "{context}.{list_name} value for '{}' must not contain CR or LF",
                    rule.name
                )));
            }
        }
    }
    for (list_name, names) in [
        ("remove_request_headers", &cfg.remove_request_headers),
        ("remove_response_headers", &cfg.remove_response_headers),
    ] {
        for name in names {
            validate_header_name(name, &format!("{context}.{list_name}"))?;
        }
    }
    Ok(())
}

fn validate_cors(cfg: &CorsConfig, context: &str) -> Result<(), StateError> {
    if !cfg.enabled {
        return Ok(());
    }
    let origins: Vec<&str> = cfg
        .allowed_origins
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if origins.is_empty() {
        return Err(StateError::Invalid(format!(
            "{context}.allowed_origins must not be empty when CORS is enabled"
        )));
    }
    for origin in &origins {
        if origin.contains('\r') || origin.contains('\n') {
            return Err(StateError::Invalid(format!(
                "{context}.allowed_origins contains CR or LF"
            )));
        }
    }
    if cfg.allow_credentials && origins.contains(&"*") {
        return Err(StateError::Invalid(format!(
            "{context}.allow_credentials cannot be true when allowed_origins contains '*'"
        )));
    }
    for (name, items) in [
        ("allowed_methods", &cfg.allowed_methods),
        ("allowed_headers", &cfg.allowed_headers),
        ("expose_headers", &cfg.expose_headers),
    ] {
        for item in items {
            if item.contains('\r') || item.contains('\n') {
                return Err(StateError::Invalid(format!(
                    "{context}.{name} must not contain CR or LF"
                )));
            }
        }
    }
    Ok(())
}

fn validate_upstream_host_value(host: &str, context: &str) -> Result<(), StateError> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'\r' || b == b'\n')
    {
        return Err(StateError::Invalid(format!(
            "{context} upstream_host must not be empty or contain whitespace"
        )));
    }
    Ok(())
}

fn validate_rules(rules: &[RuleConfig], context: &str) -> Result<(), StateError> {
    let mut rule_ids = HashSet::new();
    for rule in rules {
        if rule.id.trim().is_empty() {
            return Err(StateError::Invalid(format!(
                "{context} rule id must not be empty"
            )));
        }
        if rule.category.trim().is_empty() {
            return Err(StateError::Invalid(format!(
                "{context} rule '{}' category must not be empty",
                rule.id
            )));
        }
        if rule.pattern.trim().is_empty() {
            return Err(StateError::Invalid(format!(
                "{context} rule '{}' pattern must not be empty",
                rule.id
            )));
        }
        if rule.score == 0 {
            return Err(StateError::Invalid(format!(
                "{context} rule '{}' score must be greater than 0",
                rule.id
            )));
        }
        if let Some(level) = rule.paranoia_level
            && !(MIN_PARANOIA_LEVEL..=MAX_PARANOIA_LEVEL).contains(&level)
        {
            return Err(StateError::Invalid(format!(
                "{context} rule '{}' paranoia_level must be between {MIN_PARANOIA_LEVEL} and {MAX_PARANOIA_LEVEL}",
                rule.id
            )));
        }
        for transform in &rule.transforms {
            if crate::normalize::Transform::parse_strict(transform).is_err()
                || transform.trim().eq_ignore_ascii_case("none")
            {
                return Err(StateError::Invalid(format!(
                    "{context} rule '{}' contains unknown transform '{transform}'",
                    rule.id
                )));
            }
        }
        for (idx, cond) in rule.chain.iter().enumerate() {
            if cond.pattern.trim().is_empty() {
                return Err(StateError::Invalid(format!(
                    "{context} rule '{}' chain[{idx}] pattern must not be empty",
                    rule.id
                )));
            }
            for transform in &cond.transforms {
                if crate::normalize::Transform::parse_strict(transform).is_err()
                    || transform.trim().eq_ignore_ascii_case("none")
                {
                    return Err(StateError::Invalid(format!(
                        "{context} rule '{}' chain[{idx}] contains unknown transform '{transform}'",
                        rule.id
                    )));
                }
            }
        }
        if !rule_ids.insert(rule.id.clone()) {
            return Err(StateError::Invalid(format!(
                "{context} duplicate rule id '{}'",
                rule.id
            )));
        }
    }
    Ok(())
}

impl AppState {
    pub fn all_admin_users(&self) -> Vec<&AdminAccount> {
        let mut users = Vec::new();
        if let Some(primary) = self.admin.as_ref() {
            users.push(primary);
        }
        users.extend(self.admin_users.iter());
        users
    }

    pub fn find_admin_user(&self, username: &str) -> Option<&AdminAccount> {
        self.all_admin_users()
            .into_iter()
            .find(|u| u.username == username)
    }

    /// Removes cached feed entries that no longer match a configured feed
    /// (removed entries, or changed URL/format). Disabled feeds keep their
    /// cache so re-enabling applies the last good list immediately.
    pub fn prune_ip_feed_cache(&mut self) {
        let feeds = &self.settings.ip_feeds;
        self.ip_feed_cache.retain(|cache| {
            feeds.iter().any(|feed| {
                feed.id == cache.id && feed.url == cache.url && feed.format == cache.format
            })
        });
    }

    pub fn validate(&self) -> Result<(), StateError> {
        if let Some(admin) = &self.admin {
            if admin.username.trim().is_empty() {
                return Err(StateError::Invalid(
                    "admin username must not be empty".to_string(),
                ));
            }
            if admin.password_hash.trim().is_empty() {
                return Err(StateError::Invalid(
                    "admin password_hash must not be empty".to_string(),
                ));
            }
            if !admin.password_hash.starts_with("$argon2") {
                return Err(StateError::Invalid(
                    "admin password_hash must be an argon2 phc string".to_string(),
                ));
            }
        }
        if self.admin.is_some() || !self.admin_users.is_empty() {
            let mut seen_admins = HashSet::new();
            let mut admin_role_count = 0usize;
            for user in self.all_admin_users() {
                let uname = user.username.trim();
                if uname.is_empty() || uname.bytes().any(|b| b.is_ascii_whitespace()) {
                    return Err(StateError::Invalid(format!(
                        "admin username '{uname}' must be non-empty without whitespace"
                    )));
                }
                if !seen_admins.insert(uname) {
                    return Err(StateError::Invalid(format!(
                        "duplicate admin username '{uname}'"
                    )));
                }
                if user.password_hash.trim().is_empty()
                    || !user.password_hash.starts_with("$argon2")
                {
                    return Err(StateError::Invalid(format!(
                        "admin user '{uname}' password_hash must be an argon2 phc string"
                    )));
                }
                if user.role == AdminRole::Admin {
                    admin_role_count = admin_role_count.saturating_add(1);
                }
            }
            if self.admin.is_some() && admin_role_count == 0 {
                return Err(StateError::Invalid(
                    "at least one admin user with role 'admin' is required".to_string(),
                ));
            }
        }

        if let Some(acme) = &self.acme {
            validate_acme_settings(acme)?;
        }

        let mut certificates_by_id: HashMap<&str, &CertificateRecord> = HashMap::new();
        for cert in &self.certificates {
            if cert.id.trim().is_empty() {
                return Err(StateError::Invalid(
                    "certificate id must not be empty".to_string(),
                ));
            }
            if certificates_by_id.insert(cert.id.as_str(), cert).is_some() {
                return Err(StateError::Invalid(format!(
                    "duplicate certificate id '{}'",
                    cert.id
                )));
            }
            if cert.domains.is_empty() {
                return Err(StateError::Invalid(format!(
                    "certificate '{}' must include at least one domain",
                    cert.id
                )));
            }
            for domain in &cert.domains {
                validate_domain(domain, &format!("certificate '{}'", cert.id))?;
            }
            if cert.status == CertStatus::Active {
                if cert.cert_pem.trim().is_empty() {
                    return Err(StateError::Invalid(format!(
                        "certificate '{}' cert_pem must not be empty",
                        cert.id
                    )));
                }
                if cert.key_pem.trim().is_empty() {
                    return Err(StateError::Invalid(format!(
                        "certificate '{}' key_pem must not be empty",
                        cert.id
                    )));
                }
            }
        }

        let mut host_ids = HashSet::new();
        let mut host_domains = HashSet::new();
        for host in &self.hosts {
            if host.id.trim().is_empty() {
                return Err(StateError::Invalid("host id must not be empty".to_string()));
            }
            if !host_ids.insert(host.id.clone()) {
                return Err(StateError::Invalid(format!(
                    "duplicate host id '{}'",
                    host.id
                )));
            }
            if host.domains.is_empty() {
                return Err(StateError::Invalid(format!(
                    "host '{}' must include at least one domain",
                    host.id
                )));
            }
            for domain in &host.domains {
                let normalized = validate_domain(domain, &format!("host '{}'", host.id))?;
                if !host_domains.insert(normalized.clone()) {
                    return Err(StateError::Invalid(format!(
                        "duplicate domain '{normalized}' across hosts"
                    )));
                }
            }
            match host.host_type {
                HostType::Proxy => {
                    if host.upstream_host.trim().is_empty() {
                        return Err(StateError::Invalid(format!(
                            "host '{}' upstream_host must not be empty",
                            host.id
                        )));
                    }
                    if host.upstream_port == 0 {
                        return Err(StateError::Invalid(format!(
                            "host '{}' upstream_port must be greater than 0",
                            host.id
                        )));
                    }
                    if !(1..=MAX_UPSTREAM_WEIGHT).contains(&host.upstream_weight) {
                        return Err(StateError::Invalid(format!(
                            "host '{}' upstream_weight must be between 1 and {MAX_UPSTREAM_WEIGHT}",
                            host.id
                        )));
                    }
                }
                HostType::Redirect => {
                    let target = host.redirect_to.as_deref().map(str::trim).unwrap_or("");
                    if !(target.starts_with("http://") || target.starts_with("https://"))
                        || target
                            .bytes()
                            .any(|b| b.is_ascii_whitespace() || b == b'\r' || b == b'\n')
                    {
                        return Err(StateError::Invalid(format!(
                            "host '{}' redirect_to must be an http:// or https:// URL without whitespace",
                            host.id
                        )));
                    }
                    if !matches!(host.redirect_status, 301 | 302 | 307 | 308) {
                        return Err(StateError::Invalid(format!(
                            "host '{}' redirect_status must be 301, 302, 307, or 308",
                            host.id
                        )));
                    }
                }
                HostType::Block404 => {}
            }
            if let Some(hdr) = host
                .upstream_host_header
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && hdr
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b == b'\r' || b == b'\n')
            {
                return Err(StateError::Invalid(format!(
                    "host '{}' upstream_host_header must not contain whitespace",
                    host.id
                )));
            }
            if host.passive_max_fails == Some(0) {
                return Err(StateError::Invalid(format!(
                    "host '{}' passive_max_fails must be greater than 0 when set",
                    host.id
                )));
            }
            if host.passive_fail_timeout_secs == Some(0) {
                return Err(StateError::Invalid(format!(
                    "host '{}' passive_fail_timeout_secs must be greater than 0 when set",
                    host.id
                )));
            }
            validate_custom_headers(
                &host.custom_headers,
                &format!("host '{}' custom_headers", host.id),
            )?;
            validate_cors(&host.cors, &format!("host '{}' cors", host.id))?;
            for target in &host.extra_upstreams {
                if target.host.trim().is_empty() {
                    return Err(StateError::Invalid(format!(
                        "host '{}' extra_upstreams host must not be empty",
                        host.id
                    )));
                }
                if target.port == 0 {
                    return Err(StateError::Invalid(format!(
                        "host '{}' extra_upstreams port must be greater than 0",
                        host.id
                    )));
                }
                if !(1..=MAX_UPSTREAM_WEIGHT).contains(&target.weight) {
                    return Err(StateError::Invalid(format!(
                        "host '{}' extra_upstreams weight must be between 1 and {MAX_UPSTREAM_WEIGHT}",
                        host.id
                    )));
                }
            }
            if host.connect_timeout_ms == Some(0) {
                return Err(StateError::Invalid(format!(
                    "host '{}' connect_timeout_ms must be greater than 0 when set",
                    host.id
                )));
            }
            if host.read_timeout_ms == Some(0) {
                return Err(StateError::Invalid(format!(
                    "host '{}' read_timeout_ms must be greater than 0 when set",
                    host.id
                )));
            }
            if host.write_timeout_ms == Some(0) {
                return Err(StateError::Invalid(format!(
                    "host '{}' write_timeout_ms must be greater than 0 when set",
                    host.id
                )));
            }
            if host.health_check_interval_secs == Some(0) {
                return Err(StateError::Invalid(format!(
                    "host '{}' health_check_interval_secs must be greater than 0 when set",
                    host.id
                )));
            }
            if let Some(hc) = &host.health_check_http {
                validate_health_check_http(hc, &host.id)?;
            }
            if host.max_request_body_bytes == Some(0) {
                return Err(StateError::Invalid(format!(
                    "host '{}' max_request_body_bytes must be greater than 0 when set",
                    host.id
                )));
            }
            if let Some(policy) = &host.waf_policy {
                let ctx = format!("host '{}' waf_policy", host.id);
                if policy.threshold == Some(0) {
                    return Err(StateError::Invalid(format!(
                        "{ctx}.threshold must be greater than 0 when set"
                    )));
                }
                if policy.body_inspection_limit_bytes == Some(0) {
                    return Err(StateError::Invalid(format!(
                        "{ctx}.body_inspection_limit_bytes must be greater than 0 when set"
                    )));
                }
                if policy
                    .body_inspection_limit_bytes
                    .is_some_and(|n| n > MAX_BODY_INSPECTION_LIMIT_BYTES)
                {
                    return Err(StateError::Invalid(format!(
                        "{ctx}.body_inspection_limit_bytes must not exceed 10485760 bytes"
                    )));
                }
                if let Some(categories) = &policy.disabled_builtin_categories {
                    validate_builtin_categories(
                        categories,
                        &format!("{ctx}.disabled_builtin_categories"),
                    )?;
                }
                if let Some(body_inspection) = &policy.body_inspection {
                    validate_body_inspection(body_inspection, &format!("{ctx}.body_inspection"))?;
                }
                if let Some(level) = policy.paranoia_level
                    && !(MIN_PARANOIA_LEVEL..=MAX_PARANOIA_LEVEL).contains(&level)
                {
                    return Err(StateError::Invalid(format!(
                        "{ctx}.paranoia_level must be between {MIN_PARANOIA_LEVEL} and {MAX_PARANOIA_LEVEL}"
                    )));
                }
                validate_rules(&policy.custom_rules, &ctx)?;
            }
            if let Some(tls) = &host.upstream_tls {
                validate_upstream_tls(tls, &format!("host '{}' upstream_tls", host.id))?;
            }
            let mut seen_prefixes = HashSet::new();
            for route in &host.path_routes {
                let ctx = format!("host '{}' path_route '{}'", host.id, route.path_prefix);
                let trimmed = route.path_prefix.trim();
                if !trimmed.starts_with('/')
                    || trimmed.bytes().any(|b| {
                        b.is_ascii_whitespace() || matches!(b, b'\r' | b'\n' | b'?' | b'#')
                    })
                {
                    return Err(StateError::Invalid(format!(
                        "{ctx} path_prefix must start with '/' and contain no whitespace, query, or fragment"
                    )));
                }
                let normalized_prefix = normalize_path_prefix(trimmed);
                if !seen_prefixes.insert(normalized_prefix.clone()) {
                    return Err(StateError::Invalid(format!(
                        "host '{}' contains duplicate path_route prefix '{normalized_prefix}'",
                        host.id
                    )));
                }
                validate_upstream_host_value(&route.upstream_host, &ctx)?;
                if route.upstream_port == 0 {
                    return Err(StateError::Invalid(format!(
                        "{ctx} upstream_port must be greater than 0"
                    )));
                }
                if !(1..=MAX_UPSTREAM_WEIGHT).contains(&route.upstream_weight) {
                    return Err(StateError::Invalid(format!(
                        "{ctx} upstream_weight must be between 1 and {MAX_UPSTREAM_WEIGHT}"
                    )));
                }
                for target in &route.extra_upstreams {
                    validate_upstream_host_value(&target.host, &format!("{ctx} extra_upstreams"))?;
                    if target.port == 0 {
                        return Err(StateError::Invalid(format!(
                            "{ctx} extra_upstreams port must be greater than 0"
                        )));
                    }
                    if !(1..=MAX_UPSTREAM_WEIGHT).contains(&target.weight) {
                        return Err(StateError::Invalid(format!(
                            "{ctx} extra_upstreams weight must be between 1 and {MAX_UPSTREAM_WEIGHT}"
                        )));
                    }
                }
                if route.connect_timeout_ms == Some(0) {
                    return Err(StateError::Invalid(format!(
                        "{ctx} connect_timeout_ms must be greater than 0 when set"
                    )));
                }
                if route.read_timeout_ms == Some(0) {
                    return Err(StateError::Invalid(format!(
                        "{ctx} read_timeout_ms must be greater than 0 when set"
                    )));
                }
                if route.write_timeout_ms == Some(0) {
                    return Err(StateError::Invalid(format!(
                        "{ctx} write_timeout_ms must be greater than 0 when set"
                    )));
                }
                if let Some(tls) = &route.upstream_tls {
                    validate_upstream_tls(tls, &format!("{ctx}.upstream_tls"))?;
                }
                if let Some(rewrite) = route
                    .rewrite_prefix
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && (!rewrite.starts_with('/')
                        || rewrite.bytes().any(|b| {
                            b.is_ascii_whitespace() || matches!(b, b'\r' | b'\n' | b'?' | b'#')
                        }))
                {
                    return Err(StateError::Invalid(format!(
                        "{ctx} rewrite_prefix must start with '/' and contain no whitespace, query, or fragment"
                    )));
                }
                if let Some(hdr) = route
                    .upstream_host_header
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && hdr
                        .bytes()
                        .any(|b| b.is_ascii_whitespace() || b == b'\r' || b == b'\n')
                {
                    return Err(StateError::Invalid(format!(
                        "{ctx} upstream_host_header must not contain whitespace"
                    )));
                }
            }
            if let Some(certificate_id) = &host.certificate_id {
                let Some(certificate) = certificates_by_id.get(certificate_id.as_str()) else {
                    return Err(StateError::Invalid(format!(
                        "host '{}' references unknown certificate '{certificate_id}'",
                        host.id
                    )));
                };
                // SNI resolution serves active certificates by domain, so a
                // host referencing a certificate must only claim domains that
                // the referenced certificate actually covers.
                for domain in &host.domains {
                    if !domain_covered(&certificate.domains, domain) {
                        return Err(StateError::Invalid(format!(
                            "host '{}' domain '{}' is not covered by certificate '{certificate_id}'",
                            host.id,
                            normalize_domain(domain)
                        )));
                    }
                }
            }
        }

        let settings = &self.settings;
        if settings.rate_limit.requests_per_second == 0 {
            return Err(StateError::Invalid(
                "rate_limit.requests_per_second must be greater than 0".to_string(),
            ));
        }
        if let Some(burst) = settings.rate_limit.burst_size
            && burst == 0
        {
            return Err(StateError::Invalid(
                "rate_limit.burst_size must be greater than 0 when set".to_string(),
            ));
        }
        if let Some(uri_rps) = settings.rate_limit.uri_requests_per_second
            && uri_rps == 0
        {
            return Err(StateError::Invalid(
                "rate_limit.uri_requests_per_second must be greater than 0 when set".to_string(),
            ));
        }
        if let Some(uri_burst) = settings.rate_limit.uri_burst_size {
            if uri_burst == 0 {
                return Err(StateError::Invalid(
                    "rate_limit.uri_burst_size must be greater than 0 when set".to_string(),
                ));
            }
            if settings.rate_limit.uri_requests_per_second.is_none() {
                return Err(StateError::Invalid(
                    "rate_limit.uri_burst_size requires rate_limit.uri_requests_per_second"
                        .to_string(),
                ));
            }
        }
        if settings.threshold == 0 {
            return Err(StateError::Invalid(
                "threshold must be greater than 0".to_string(),
            ));
        }
        if settings.ip_feeds.len() > MAX_IP_FEEDS {
            return Err(StateError::Invalid(format!(
                "settings.ip_feeds must not contain more than {MAX_IP_FEEDS} feeds"
            )));
        }
        let mut feed_ids = HashSet::new();
        for feed in &settings.ip_feeds {
            let id = feed.id.trim();
            if id.is_empty()
                || id.len() > 64
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(StateError::Invalid(
                    "settings.ip_feeds[].id must be 1-64 ASCII alphanumeric, '-' or '_' characters"
                        .to_string(),
                ));
            }
            if !feed_ids.insert(id.to_string()) {
                return Err(StateError::Invalid(format!(
                    "duplicate settings.ip_feeds id '{id}'"
                )));
            }
            let name = feed.name.trim();
            if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
                return Err(StateError::Invalid(format!(
                    "settings.ip_feeds '{id}' name must be 1-128 characters without control characters"
                )));
            }
            let url = feed.url.trim();
            if url.is_empty()
                || url.len() > 2048
                || url
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
                || !(url.starts_with("https://") || url.starts_with("http://"))
            {
                return Err(StateError::Invalid(format!(
                    "settings.ip_feeds '{id}' url must be an http:// or https:// URL without whitespace"
                )));
            }
            if !(MIN_IP_FEED_REFRESH_HOURS..=MAX_IP_FEED_REFRESH_HOURS)
                .contains(&feed.refresh_hours)
            {
                return Err(StateError::Invalid(format!(
                    "settings.ip_feeds '{id}' refresh_hours must be between {MIN_IP_FEED_REFRESH_HOURS} and {MAX_IP_FEED_REFRESH_HOURS}"
                )));
            }
        }
        validate_syslog_settings(&settings.syslog)?;
        validate_icap_settings(&settings.icap)?;
        validate_connection_pool_settings(&settings.connection_pool)?;
        if settings.max_request_body_bytes == Some(0) {
            return Err(StateError::Invalid(
                "max_request_body_bytes must be greater than 0 when set".to_string(),
            ));
        }
        if settings.body_inspection_limit_bytes == Some(0) {
            return Err(StateError::Invalid(
                "body_inspection_limit_bytes must be greater than 0 when set".to_string(),
            ));
        }
        if settings
            .body_inspection_limit_bytes
            .is_some_and(|n| n > MAX_BODY_INSPECTION_LIMIT_BYTES)
        {
            return Err(StateError::Invalid(
                "body_inspection_limit_bytes must not exceed 10485760 bytes".to_string(),
            ));
        }
        for (name, value) in [
            (
                "x_frame_options",
                &settings.security_headers.x_frame_options,
            ),
            (
                "referrer_policy",
                &settings.security_headers.referrer_policy,
            ),
            ("hsts", &settings.security_headers.hsts),
            (
                "content_security_policy",
                &settings.security_headers.content_security_policy,
            ),
        ] {
            if let Some(raw) = value
                && (raw.contains('\r') || raw.contains('\n'))
            {
                return Err(StateError::Invalid(format!(
                    "security_headers.{name} must not contain CR or LF characters"
                )));
            }
        }
        for (list_name, codes) in [
            ("blocked_countries", &settings.geoip.blocked_countries),
            ("allowed_countries", &settings.geoip.allowed_countries),
            ("challenge_countries", &settings.geoip.challenge_countries),
        ] {
            for code in codes {
                normalize_country_code(code).map_err(|_| {
                    StateError::Invalid(format!(
                        "geoip.{list_name} contains invalid country code '{code}'"
                    ))
                })?;
            }
        }
        if !(MIN_CHALLENGE_DIFFICULTY_BITS..=MAX_CHALLENGE_DIFFICULTY_BITS)
            .contains(&settings.challenge.difficulty_bits)
        {
            return Err(StateError::Invalid(format!(
                "challenge.difficulty_bits must be between {MIN_CHALLENGE_DIFFICULTY_BITS} and {MAX_CHALLENGE_DIFFICULTY_BITS}"
            )));
        }
        if !(MIN_CHALLENGE_COOKIE_TTL_SECS..=MAX_CHALLENGE_COOKIE_TTL_SECS)
            .contains(&settings.challenge.cookie_ttl_secs)
        {
            return Err(StateError::Invalid(format!(
                "challenge.cookie_ttl_secs must be between {MIN_CHALLENGE_COOKIE_TTL_SECS} and {MAX_CHALLENGE_COOKIE_TTL_SECS}"
            )));
        }
        if settings.challenge.score_threshold == Some(0) {
            return Err(StateError::Invalid(
                "challenge.score_threshold must be greater than 0 when set".to_string(),
            ));
        }
        for header in &settings.request_headers.strip_headers {
            let trimmed = header.trim();
            if trimmed.is_empty()
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(StateError::Invalid(format!(
                    "request_headers.strip_headers contains invalid header name '{header}'"
                )));
            }
            let lower = trimmed.to_ascii_lowercase();
            if FORBIDDEN_STRIP_HEADERS.contains(&lower.as_str()) {
                return Err(StateError::Invalid(format!(
                    "request_headers.strip_headers must not strip hop-by-hop/framing header '{header}'"
                )));
            }
        }
        if settings.honeypot.score_threshold == Some(0) {
            return Err(StateError::Invalid(
                "honeypot.score_threshold must be greater than 0 when set".to_string(),
            ));
        }
        let embedded_listen = settings.honeypot.embedded_server.listen.trim();
        let embedded_addr: SocketAddr = embedded_listen.parse().map_err(|_| {
            StateError::Invalid(
                "honeypot.embedded_server.listen must be a valid IP:port (for example 127.0.0.1:9999)"
                    .to_string(),
            )
        })?;
        if embedded_addr.port() == 0 {
            return Err(StateError::Invalid(
                "honeypot.embedded_server.listen port must be greater than 0".to_string(),
            ));
        }
        if settings.honeypot.use_embedded
            && settings.honeypot.enabled
            && !settings.honeypot.embedded_server.enabled
        {
            return Err(StateError::Invalid(
                "honeypot.use_embedded requires honeypot.embedded_server.enabled when honeypot routing is enabled"
                    .to_string(),
            ));
        }
        if settings.honeypot.enabled && !settings.honeypot.use_embedded {
            validate_upstream_host_value(&settings.honeypot.upstream_host, "honeypot")?;
            if settings.honeypot.upstream_port == 0 {
                return Err(StateError::Invalid(
                    "honeypot.upstream_port must be greater than 0 when enabled".to_string(),
                ));
            }
        }
        if settings.honeypot.trap_paths.len() > MAX_HONEYPOT_TRAP_PATHS {
            return Err(StateError::Invalid(format!(
                "honeypot.trap_paths must not contain more than {MAX_HONEYPOT_TRAP_PATHS} paths"
            )));
        }
        for path in &settings.honeypot.trap_paths {
            let trimmed = path.trim();
            if !trimmed.starts_with('/')
                || trimmed.len() > 256
                || trimmed
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || matches!(b, b'\r' | b'\n' | b'?' | b'#'))
            {
                return Err(StateError::Invalid(format!(
                    "honeypot.trap_paths entry '{path}' must start with '/' and contain no whitespace, query, or fragment"
                )));
            }
        }
        if let Some(ttl) = settings.honeypot.blacklist_ttl_secs
            && (ttl == 0 || ttl > MAX_HONEYPOT_BLACKLIST_TTL_SECS)
        {
            return Err(StateError::Invalid(format!(
                "honeypot.blacklist_ttl_secs must be between 1 and {MAX_HONEYPOT_BLACKLIST_TTL_SECS}"
            )));
        }
        if !(MIN_RESPONSE_INSPECT_BYTES..=MAX_RESPONSE_INSPECT_BYTES)
            .contains(&settings.response_inspection.max_inspect_bytes)
        {
            return Err(StateError::Invalid(format!(
                "response_inspection.max_inspect_bytes must be between {MIN_RESPONSE_INSPECT_BYTES} and {MAX_RESPONSE_INSPECT_BYTES}"
            )));
        }
        for content_type in &settings.response_inspection.content_types {
            let trimmed = content_type.trim();
            if trimmed.is_empty()
                || !trimmed.is_ascii()
                || trimmed.bytes().any(|b| b.is_ascii_whitespace())
            {
                return Err(StateError::Invalid(format!(
                    "response_inspection.content_types contains invalid media type '{content_type}'"
                )));
            }
        }
        for content_type in &settings.compression.content_types {
            let trimmed = content_type.trim();
            if trimmed.is_empty()
                || !trimmed.is_ascii()
                || trimmed.bytes().any(|b| b.is_ascii_whitespace())
            {
                return Err(StateError::Invalid(format!(
                    "compression.content_types contains invalid media type '{content_type}'"
                )));
            }
        }
        validate_alerting(&settings.alerting)?;
        if !(MIN_PARANOIA_LEVEL..=MAX_PARANOIA_LEVEL).contains(&settings.paranoia_level) {
            return Err(StateError::Invalid(format!(
                "paranoia_level must be between {MIN_PARANOIA_LEVEL} and {MAX_PARANOIA_LEVEL}"
            )));
        }
        validate_builtin_categories(
            &settings.disabled_builtin_categories,
            "disabled_builtin_categories",
        )?;
        validate_body_inspection(&settings.body_inspection, "body_inspection")?;
        validate_rules(&settings.rules, "settings")?;

        if settings.challenge.enabled && settings.challenge.provider != ChallengeProvider::Pow {
            let site_key = settings
                .challenge
                .site_key
                .as_deref()
                .map(str::trim)
                .unwrap_or("");
            let secret_key = settings
                .challenge
                .secret_key
                .as_deref()
                .map(str::trim)
                .unwrap_or("");
            if site_key.is_empty()
                || site_key
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b == b'\r' || b == b'\n')
            {
                return Err(StateError::Invalid(
                    "challenge.site_key must be non-empty without whitespace when CAPTCHA provider is enabled"
                        .to_string(),
                ));
            }
            if secret_key.is_empty()
                || secret_key
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b == b'\r' || b == b'\n')
            {
                return Err(StateError::Invalid(
                    "challenge.secret_key must be non-empty without whitespace when CAPTCHA provider is enabled"
                        .to_string(),
                ));
            }
        }

        let mut scoped_ids = HashSet::new();
        for rule in &settings.rate_limit.rules {
            if rule.id.trim().is_empty() || rule.id.bytes().any(|b| b.is_ascii_whitespace()) {
                return Err(StateError::Invalid(
                    "rate_limit.rules id must be non-empty without whitespace".to_string(),
                ));
            }
            if !scoped_ids.insert(rule.id.as_str()) {
                return Err(StateError::Invalid(format!(
                    "duplicate rate_limit.rules id '{}'",
                    rule.id
                )));
            }
            if rule.requests_per_second == 0 {
                return Err(StateError::Invalid(format!(
                    "rate_limit.rules '{}' requests_per_second must be greater than 0",
                    rule.id
                )));
            }
            if rule.burst_size == Some(0) {
                return Err(StateError::Invalid(format!(
                    "rate_limit.rules '{}' burst_size must be greater than 0 when set",
                    rule.id
                )));
            }
            if let Some(path) = rule.path_prefix.as_deref().filter(|s| !s.trim().is_empty())
                && (!path.starts_with('/') || path.bytes().any(|b| b.is_ascii_whitespace()))
            {
                return Err(StateError::Invalid(format!(
                    "rate_limit.rules '{}' path_prefix must start with '/'",
                    rule.id
                )));
            }
            if let Some(host) = rule.host.as_deref().filter(|s| !s.trim().is_empty()) {
                validate_domain(host, &format!("rate_limit.rules '{}'", rule.id))?;
            }
            if rule.ban_ttl_secs == Some(0) {
                return Err(StateError::Invalid(format!(
                    "rate_limit.rules '{}' ban_ttl_secs must be greater than 0 when set",
                    rule.id
                )));
            }
        }

        let mut bf_ids = HashSet::new();
        for rule in &settings.rate_limit.brute_force {
            if rule.id.trim().is_empty() || rule.id.bytes().any(|b| b.is_ascii_whitespace()) {
                return Err(StateError::Invalid(
                    "rate_limit.brute_force id must be non-empty without whitespace".to_string(),
                ));
            }
            if !bf_ids.insert(rule.id.as_str()) {
                return Err(StateError::Invalid(format!(
                    "duplicate rate_limit.brute_force id '{}'",
                    rule.id
                )));
            }
            if !rule.path_prefix.starts_with('/')
                || rule.path_prefix.bytes().any(|b| b.is_ascii_whitespace())
            {
                return Err(StateError::Invalid(format!(
                    "rate_limit.brute_force '{}' path_prefix must start with '/'",
                    rule.id
                )));
            }
            if let Some(host) = rule.host.as_deref().filter(|s| !s.trim().is_empty()) {
                validate_domain(host, &format!("rate_limit.brute_force '{}'", rule.id))?;
            }
            if rule.max_failures == 0 || rule.window_secs == 0 || rule.ban_ttl_secs == 0 {
                return Err(StateError::Invalid(format!(
                    "rate_limit.brute_force '{}' max_failures, window_secs, and ban_ttl_secs must be greater than 0",
                    rule.id
                )));
            }
        }

        for (label, list) in [
            (
                "fingerprint.blocked_ja4h",
                &settings.fingerprint.blocked_ja4h,
            ),
            (
                "fingerprint.challenge_ja4h",
                &settings.fingerprint.challenge_ja4h,
            ),
            (
                "fingerprint.blocked_tls_profiles",
                &settings.fingerprint.blocked_tls_profiles,
            ),
        ] {
            for item in list {
                let trimmed = item.trim();
                if trimmed.is_empty()
                    || trimmed
                        .bytes()
                        .any(|b| b.is_ascii_whitespace() || b == b'\r' || b == b'\n')
                {
                    return Err(StateError::Invalid(format!(
                        "{label} entries must be non-empty without whitespace"
                    )));
                }
            }
        }

        let mut leak_ids = HashSet::new();
        for rule in &settings.response_inspection.custom_rules {
            if rule.id.trim().is_empty() || rule.id.bytes().any(|b| b.is_ascii_whitespace()) {
                return Err(StateError::Invalid(
                    "response_inspection.custom_rules id must be non-empty without whitespace"
                        .to_string(),
                ));
            }
            if !leak_ids.insert(rule.id.as_str()) {
                return Err(StateError::Invalid(format!(
                    "duplicate response_inspection.custom_rules id '{}'",
                    rule.id
                )));
            }
            if rule.name.trim().is_empty() {
                return Err(StateError::Invalid(format!(
                    "response_inspection.custom_rules '{}' name must not be empty",
                    rule.id
                )));
            }
            if rule.pattern.trim().is_empty() {
                return Err(StateError::Invalid(format!(
                    "response_inspection.custom_rules '{}' pattern must not be empty",
                    rule.id
                )));
            }
            regex::Regex::new(&rule.pattern).map_err(|err| {
                StateError::Invalid(format!(
                    "response_inspection.custom_rules '{}' invalid regex: {err}",
                    rule.id
                ))
            })?;
        }

        // Cache settings validation
        let cache = &settings.cache;
        if !(MIN_CACHE_BYTES..=MAX_CACHE_BYTES).contains(&cache.max_bytes) {
            return Err(StateError::Invalid(format!(
                "cache.max_bytes must be between {MIN_CACHE_BYTES} and {MAX_CACHE_BYTES}"
            )));
        }
        if !(MIN_CACHE_OBJECT_BYTES..=MAX_CACHE_OBJECT_BYTES).contains(&cache.max_object_bytes) {
            return Err(StateError::Invalid(format!(
                "cache.max_object_bytes must be between {MIN_CACHE_OBJECT_BYTES} and {MAX_CACHE_OBJECT_BYTES}"
            )));
        }
        if cache.max_object_bytes > cache.max_bytes {
            return Err(StateError::Invalid(
                "cache.max_object_bytes must not exceed cache.max_bytes".to_string(),
            ));
        }
        if !(1..=MAX_CACHE_DEFAULT_TTL_SECS).contains(&cache.default_ttl_secs) {
            return Err(StateError::Invalid(format!(
                "cache.default_ttl_secs must be between 1 and {MAX_CACHE_DEFAULT_TTL_SECS}"
            )));
        }
        if cache.max_ttl_secs < cache.default_ttl_secs || cache.max_ttl_secs > MAX_CACHE_TTL_SECS {
            return Err(StateError::Invalid(format!(
                "cache.max_ttl_secs must be between cache.default_ttl_secs and {MAX_CACHE_TTL_SECS}"
            )));
        }

        validate_bot_settings(&self.settings.bots)?;

        // Access lists validation
        let mut access_list_ids = HashSet::new();
        let mut access_list_names = HashSet::new();
        for list in &self.access_lists {
            let id = list.id.trim();
            if id.is_empty() || id.bytes().any(|b| b.is_ascii_whitespace()) {
                return Err(StateError::Invalid(
                    "access_list id must be non-empty without whitespace".to_string(),
                ));
            }
            if !access_list_ids.insert(id) {
                return Err(StateError::Invalid(format!(
                    "duplicate access_list id '{id}'"
                )));
            }
            let name = list.name.trim();
            if name.is_empty() {
                return Err(StateError::Invalid(format!(
                    "access_list '{id}' name must not be empty"
                )));
            }
            let name_lower = name.to_ascii_lowercase();
            if !access_list_names.insert(name_lower) {
                return Err(StateError::Invalid(format!(
                    "duplicate access_list name '{name}'"
                )));
            }
            if list.users.is_empty() && list.clients.is_empty() {
                return Err(StateError::Invalid(format!(
                    "access_list '{name}' must define at least one user or client rule"
                )));
            }
            let mut usernames = HashSet::new();
            for user in &list.users {
                let uname = user.username.trim();
                if uname.is_empty() || uname.bytes().any(|b| b.is_ascii_whitespace() || b == b':') {
                    return Err(StateError::Invalid(format!(
                        "access_list '{name}' contains invalid username '{uname}'"
                    )));
                }
                if !usernames.insert(uname) {
                    return Err(StateError::Invalid(format!(
                        "access_list '{name}' contains duplicate username '{uname}'"
                    )));
                }
                if user.password_hash.trim().is_empty() {
                    return Err(StateError::Invalid(format!(
                        "access_list '{name}' user '{uname}' password_hash must not be empty"
                    )));
                }
            }
        }

        // Per-host cache overrides & access_list_id references
        for host in &self.hosts {
            if let Some(ttl) = host.cache_ttl_secs
                && !(1..=MAX_CACHE_TTL_SECS).contains(&ttl)
            {
                return Err(StateError::Invalid(format!(
                    "host '{}' cache_ttl_secs must be between 1 and {MAX_CACHE_TTL_SECS}",
                    host.id
                )));
            }
            if let Some(list_id) = host
                .access_list_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && !access_list_ids.contains(list_id)
            {
                return Err(StateError::Invalid(format!(
                    "host '{}' references unknown access_list_id '{list_id}'",
                    host.id
                )));
            }
            for route in &host.path_routes {
                if let Some(list_id) = route
                    .access_list_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && !access_list_ids.contains(list_id)
                {
                    return Err(StateError::Invalid(format!(
                        "host '{}' path_route '{}' references unknown access_list_id '{list_id}'",
                        host.id, route.path_prefix
                    )));
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RuleKind;

    fn valid_rule(id: &str) -> RuleConfig {
        RuleConfig {
            id: id.to_string(),
            category: "xss".to_string(),
            kind: RuleKind::Literal,
            target: crate::config::RuleTarget::Any,
            pattern: "<script".to_string(),
            score: 5,
            ..Default::default()
        }
    }

    fn valid_state() -> AppState {
        AppState {
            admin: Some(AdminAccount {
                username: "admin".to_string(),
                password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".to_string(),
                role: AdminRole::Admin,
            }),
            admin_users: Vec::new(),
            hosts: vec![ProxyHost {
                id: "host-1".to_string(),
                domains: vec!["Example.COM.".to_string(), "www.example.com".to_string()],
                scheme: UpstreamScheme::Https,
                upstream_host: "127.0.0.1".to_string(),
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
                source: CertSource::Custom,
                not_after_unix: Some(1_900_000_000),
                status: CertStatus::Active,
                last_error: None,
                acme_challenge: None,
            }],
            settings: WafSettings {
                rate_limit: RateLimitSettings {
                    requests_per_second: 50,
                    burst_size: Some(100),
                    uri_requests_per_second: None,
                    uri_burst_size: None,
                    ..Default::default()
                },
                blacklist_ips: vec!["10.0.0.1".parse::<IpEntry>().unwrap()],
                allowlist_ips: Vec::new(),
                trusted_proxies: Vec::new(),
                ip_feeds: Vec::new(),
                threshold: 7,
                rules: vec![valid_rule("r1")],
                mode: WafMode::Block,
                max_request_body_bytes: Some(DEFAULT_MAX_REQUEST_BODY_BYTES),
                body_inspection_limit_bytes: Some(DEFAULT_BODY_INSPECTION_LIMIT_BYTES),
                security_headers: SecurityHeadersSettings::default(),
                geoip: GeoIpSettings::default(),
                challenge: ChallengeSettings::default(),
                rule_mode: RuleMode::Auto,
                disabled_builtin_categories: Vec::new(),
                body_inspection: BodyInspectionSettings::default(),
                request_headers: RequestHeadersSettings::default(),
                honeypot: HoneypotSettings::default(),
                response_inspection: ResponseInspectionSettings::default(),
                alerting: AlertingSettings::default(),
                syslog: SyslogSettings::default(),
                icap: IcapSettings::default(),
                connection_pool: ConnectionPoolSettings::default(),
                compression: CompressionSettings::default(),
                ..Default::default()
            },
            acme_account: None,
            acme: None,
            challenge_secret: None,
            ip_feed_cache: Vec::new(),
            access_lists: Vec::new(),
        }
    }

    #[test]
    fn default_state_is_valid_and_matches_contract() {
        let state = AppState::default();
        assert!(state.validate().is_ok());
        assert!(state.admin.is_none());
        assert!(state.hosts.is_empty());
        assert!(state.certificates.is_empty());
        assert!(state.acme_account.is_none());
        assert_eq!(state.settings.rate_limit.requests_per_second, 100);
        assert_eq!(state.settings.rate_limit.burst_size, Some(200));
        assert_eq!(state.settings.threshold, 5);
        assert!(state.settings.blacklist_ips.is_empty());
        assert!(state.settings.allowlist_ips.is_empty());
        assert!(state.settings.trusted_proxies.is_empty());
        assert!(state.settings.rate_limit.uri_requests_per_second.is_none());
        assert!(state.settings.rate_limit.uri_burst_size.is_none());
        assert!(state.settings.rules.is_empty());
        assert_eq!(state.settings.mode, WafMode::Block);
        assert_eq!(
            state.settings.max_request_body_bytes,
            Some(DEFAULT_MAX_REQUEST_BODY_BYTES)
        );
        assert_eq!(
            state.settings.body_inspection_limit_bytes,
            Some(DEFAULT_BODY_INSPECTION_LIMIT_BYTES)
        );
        assert!(state.settings.security_headers.enabled);
        assert!(state.settings.security_headers.strip_server_headers);
        assert!(
            state
                .settings
                .security_headers
                .x_content_type_options_nosniff
        );
        assert_eq!(
            state.settings.security_headers.x_frame_options.as_deref(),
            Some("SAMEORIGIN")
        );
        assert_eq!(
            state.settings.security_headers.referrer_policy.as_deref(),
            Some("strict-origin-when-cross-origin")
        );
        assert_eq!(
            state.settings.security_headers.hsts.as_deref(),
            Some("max-age=31536000; includeSubDomains")
        );
        assert!(
            state
                .settings
                .security_headers
                .content_security_policy
                .is_none()
        );
    }

    #[test]
    fn normalize_domain_trims_lowercases_and_strips_trailing_dots() {
        assert_eq!(normalize_domain("  Example.COM. "), "example.com");
        assert_eq!(normalize_domain("EXAMPLE.com.."), "example.com");
        assert_eq!(normalize_domain("plain.example.com"), "plain.example.com");
        assert_eq!(normalize_domain("   "), "");
    }

    #[test]
    fn valid_full_state_passes() {
        assert!(valid_state().validate().is_ok());
    }

    #[test]
    fn rejects_invalid_admin_account() {
        let mut state = valid_state();
        state.admin = Some(AdminAccount {
            username: "  ".to_string(),
            password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".to_string(),
            role: AdminRole::Admin,
        });
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        state.admin = Some(AdminAccount {
            username: "admin".to_string(),
            password_hash: "".to_string(),
            role: AdminRole::Admin,
        });
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        state.admin = Some(AdminAccount {
            username: "admin".to_string(),
            password_hash: "plain-text-password".to_string(),
            role: AdminRole::Admin,
        });
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));
    }

    #[test]
    fn rejects_duplicate_host_ids() {
        let mut state = valid_state();
        let mut second = state.hosts[0].clone();
        second.domains = vec!["other.example.com".to_string()];
        second.certificate_id = None;
        state.hosts.push(second);
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));
    }

    #[test]
    fn rejects_duplicate_domains_case_insensitively() {
        let mut state = valid_state();
        state.hosts.push(ProxyHost {
            id: "host-2".to_string(),
            domains: vec!["EXAMPLE.com.".to_string()],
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
        });
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));
    }

    #[test]
    fn rejects_empty_and_invalid_host_domains() {
        let mut state = valid_state();
        state.hosts[0].domains = Vec::new();
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        for bad in [
            "   ",
            "*",
            "*.com",
            "*.*.example.com",
            "a.*.example.com",
            "foo*.example.com",
            "bad/host",
            "bad host",
            "bad:host",
            "bad?host",
            "bad#host",
            "bad\\host",
            "-bad.example.com",
            "bad..example.com",
        ] {
            let mut state = valid_state();
            state.hosts[0].domains = vec![bad.to_string()];
            assert!(
                matches!(state.validate(), Err(StateError::Invalid(_))),
                "domain should be rejected: {bad:?}"
            );
        }

        let mut wildcard = valid_state();
        wildcard.certificates[0].domains = vec!["*.example.com".to_string()];
        wildcard.hosts[0].domains = vec!["*.example.com".to_string()];
        assert!(wildcard.validate().is_ok());
    }

    #[test]
    fn rejects_invalid_host_upstream() {
        let mut state = valid_state();
        state.hosts[0].upstream_host = "  ".to_string();
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.hosts[0].upstream_port = 0;
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));
    }

    #[test]
    fn rejects_host_referencing_missing_certificate() {
        let mut state = valid_state();
        state.hosts[0].certificate_id = Some("missing".to_string());
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));
    }

    #[test]
    fn rejects_host_domain_not_covered_by_referenced_certificate() {
        let mut state = valid_state();
        state.hosts[0].domains = vec!["example.com".to_string(), "other.example.com".to_string()];
        state.hosts[0].certificate_id = Some("cert-1".to_string());
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        state.hosts[0].domains = vec!["example.com".to_string()];
        assert!(state.validate().is_ok());
    }

    #[test]
    fn rejects_invalid_certificates() {
        let mut state = valid_state();
        state.certificates.push(state.certificates[0].clone());
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.certificates[0].domains = Vec::new();
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.certificates[0].domains = vec!["*.*.example.com".to_string()];
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.certificates[0].cert_pem = "  ".to_string();
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.certificates[0].key_pem = "".to_string();
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.certificates[0].id = " ".to_string();
        state.hosts[0].certificate_id = None;
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));
    }

    #[test]
    fn allows_pending_and_error_certificates_without_pem() {
        for status in [CertStatus::Pending, CertStatus::Error] {
            let mut state = valid_state();
            state.certificates[0].status = status;
            state.certificates[0].cert_pem = String::new();
            state.certificates[0].key_pem = String::new();
            state.certificates[0].not_after_unix = None;
            assert!(state.validate().is_ok());
        }

        let mut active = valid_state();
        active.certificates[0].cert_pem = String::new();
        active.certificates[0].key_pem = String::new();
        assert!(matches!(active.validate(), Err(StateError::Invalid(_))));
    }

    #[test]
    fn rejects_invalid_settings_and_rules() {
        let mut state = valid_state();
        state.settings.rate_limit.requests_per_second = 0;
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.settings.rate_limit.burst_size = Some(0);
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.settings.threshold = 0;
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.settings.rules = vec![RuleConfig {
            id: "  ".to_string(),
            category: "xss".to_string(),
            kind: RuleKind::Literal,
            target: crate::config::RuleTarget::Any,
            pattern: "<script".to_string(),
            score: 5,
            ..Default::default()
        }];
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.settings.rules = vec![RuleConfig {
            id: "r1".to_string(),
            category: " ".to_string(),
            kind: RuleKind::Literal,
            target: crate::config::RuleTarget::Any,
            pattern: "<script".to_string(),
            score: 5,
            ..Default::default()
        }];
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.settings.rules = vec![RuleConfig {
            id: "r1".to_string(),
            category: "xss".to_string(),
            kind: RuleKind::Regex,
            target: crate::config::RuleTarget::Any,
            pattern: " ".to_string(),
            score: 5,
            ..Default::default()
        }];
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.settings.rules = vec![RuleConfig {
            id: "r1".to_string(),
            category: "xss".to_string(),
            kind: RuleKind::Literal,
            target: crate::config::RuleTarget::Any,
            pattern: "<script".to_string(),
            score: 0,
            ..Default::default()
        }];
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.settings.rules = vec![valid_rule("dup"), valid_rule("dup")];
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));
    }

    #[test]
    fn rejects_zero_max_request_body_bytes_and_deserializes_defaults() {
        let mut state = valid_state();
        state.settings.max_request_body_bytes = Some(0);
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.hosts[0].max_request_body_bytes = Some(0);
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.settings.max_request_body_bytes = None;
        state.settings.mode = WafMode::Monitor;
        state.hosts[0].max_request_body_bytes = Some(4096);
        assert!(state.validate().is_ok());

        let legacy: WafSettings = serde_json::from_str(
            r#"{
                "rate_limit": { "requests_per_second": 50, "burst_size": 100 },
                "blacklist_ips": [],
                "threshold": 5,
                "rules": []
            }"#,
        )
        .unwrap();
        assert_eq!(legacy.mode, WafMode::Block);
        assert_eq!(
            legacy.max_request_body_bytes,
            Some(DEFAULT_MAX_REQUEST_BODY_BYTES)
        );
        assert!(legacy.allowlist_ips.is_empty());
        assert!(legacy.trusted_proxies.is_empty());
        assert_eq!(
            legacy.body_inspection_limit_bytes,
            Some(DEFAULT_BODY_INSPECTION_LIMIT_BYTES)
        );

        let mut bad_inspect = valid_state();
        bad_inspect.settings.body_inspection_limit_bytes = Some(0);
        assert!(matches!(
            bad_inspect.validate(),
            Err(StateError::Invalid(_))
        ));

        let mut huge_inspect = valid_state();
        huge_inspect.settings.body_inspection_limit_bytes =
            Some(MAX_BODY_INSPECTION_LIMIT_BYTES + 1);
        assert!(matches!(
            huge_inspect.validate(),
            Err(StateError::Invalid(_))
        ));

        let mut ok_inspect = valid_state();
        ok_inspect.settings.body_inspection_limit_bytes = None;
        assert!(ok_inspect.validate().is_ok());
    }

    #[test]
    fn ip_entry_parses_truncates_and_serializes() {
        let host_v4: IpEntry = " 127.0.0.1 ".parse().unwrap();
        assert!(host_v4.is_host());
        assert_eq!(host_v4.to_string(), "127.0.0.1");
        assert_eq!(serde_json::to_string(&host_v4).unwrap(), "\"127.0.0.1\"");

        let host_v4_cidr: IpEntry = "127.0.0.1/32".parse().unwrap();
        assert!(host_v4_cidr.is_host());
        assert_eq!(host_v4_cidr.to_string(), "127.0.0.1");

        let net_v4: IpEntry = "192.168.1.42/24".parse().unwrap();
        assert!(!net_v4.is_host());
        assert_eq!(net_v4.to_string(), "192.168.1.0/24");
        assert!(net_v4.contains("192.168.1.9".parse().unwrap()));
        assert!(!net_v4.contains("192.168.2.1".parse().unwrap()));

        let host_v6: IpEntry = "::1".parse().unwrap();
        assert!(host_v6.is_host());
        assert_eq!(host_v6.to_string(), "::1");

        let net_v6: IpEntry = "2001:db8::1/32".parse().unwrap();
        assert!(!net_v6.is_host());
        assert_eq!(net_v6.to_string(), "2001:db8::/32");
        assert!(net_v6.contains("2001:db8:abcd::5".parse().unwrap()));
        assert!(!net_v6.contains("2001:db9::1".parse().unwrap()));

        assert!("not-an-ip".parse::<IpEntry>().is_err());
        assert!("10.0.0.1/99".parse::<IpEntry>().is_err());
        assert!("   ".parse::<IpEntry>().is_err());
    }

    #[test]
    fn validates_uri_rate_limit_settings() {
        let mut state = valid_state();
        state.settings.rate_limit.uri_requests_per_second = Some(0);
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.settings.rate_limit.uri_requests_per_second = Some(10);
        state.settings.rate_limit.uri_burst_size = Some(0);
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.settings.rate_limit.uri_requests_per_second = None;
        state.settings.rate_limit.uri_burst_size = Some(10);
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.settings.rate_limit.uri_requests_per_second = Some(10);
        state.settings.rate_limit.uri_burst_size = Some(20);
        assert!(state.validate().is_ok());
    }

    #[test]
    fn validates_acme_settings_and_legacy_defaults() {
        let mut ok = valid_state();
        ok.acme = Some(AcmeSettings {
            email: Some("ops@example.com".to_string()),
            directory_url: Some(
                "https://acme-staging-v02.api.letsencrypt.org/directory".to_string(),
            ),
            challenge_type: AcmeChallengeType::Http01,
            dns_provider: AcmeDnsProviderConfig::default(),
        });
        assert!(ok.validate().is_ok());

        let mut email_only = valid_state();
        email_only.acme = Some(AcmeSettings {
            email: Some("admin@example.com".to_string()),
            directory_url: None,
            challenge_type: AcmeChallengeType::Http01,
            dns_provider: AcmeDnsProviderConfig::default(),
        });
        assert!(email_only.validate().is_ok());

        let mut disabled = valid_state();
        disabled.acme = Some(AcmeSettings::default());
        assert!(disabled.validate().is_ok());
        assert!(AppState::default().acme.is_none());

        for email in [
            "",
            "   ",
            "not-an-email",
            "bad email@example.com",
            "a@b\r\n",
        ] {
            for with_dir in [None, Some("https://acme.example.test/directory")] {
                let mut bad = valid_state();
                bad.acme = Some(AcmeSettings {
                    email: Some(email.to_string()),
                    directory_url: with_dir.map(str::to_string),
                    challenge_type: AcmeChallengeType::Http01,
                    dns_provider: AcmeDnsProviderConfig::default(),
                });
                assert!(
                    matches!(bad.validate(), Err(StateError::Invalid(_))),
                    "expected email {email:?} dir {with_dir:?} rejected"
                );
            }
        }
        for url in [
            "",
            "   ",
            "ftp://acme.example.test/directory",
            "https://bad url",
            "https://bad\r\n",
        ] {
            let mut bad = valid_state();
            bad.acme = Some(AcmeSettings {
                email: Some("admin@example.com".to_string()),
                directory_url: Some(url.to_string()),
                challenge_type: AcmeChallengeType::Http01,
                dns_provider: AcmeDnsProviderConfig::default(),
            });
            assert!(matches!(bad.validate(), Err(StateError::Invalid(_))));
        }
        let mut dir_without_email = valid_state();
        dir_without_email.acme = Some(AcmeSettings {
            email: None,
            directory_url: Some("https://acme.example.test/directory".to_string()),
            challenge_type: AcmeChallengeType::Http01,
            dns_provider: AcmeDnsProviderConfig::default(),
        });
        assert!(matches!(
            dir_without_email.validate(),
            Err(StateError::Invalid(_))
        ));

        let legacy: AppState = serde_json::from_str("{}").unwrap();
        assert!(legacy.acme.is_none());
        assert!(legacy.validate().is_ok());
    }

    #[test]
    fn validates_paranoia_level_and_rule_transform_metadata() {
        let mut ok = valid_state();
        ok.settings.paranoia_level = MAX_PARANOIA_LEVEL;
        ok.settings.rules = vec![RuleConfig {
            id: "crs-1".to_string(),
            category: "xss".to_string(),
            kind: RuleKind::Regex,
            target: crate::config::RuleTarget::Any,
            pattern: "<script".to_string(),
            score: 5,
            paranoia_level: Some(2),
            transforms: vec!["lowercase".to_string(), "html_entity_decode".to_string()],
            crs_id: Some(1),
            chain: Vec::new(),
        }];
        ok.hosts[0].waf_policy = Some(HostWafPolicy {
            paranoia_level: Some(3),
            ..Default::default()
        });
        assert!(ok.validate().is_ok());

        for bad_level in [0, MAX_PARANOIA_LEVEL + 1] {
            let mut bad = valid_state();
            bad.settings.paranoia_level = bad_level;
            assert!(matches!(bad.validate(), Err(StateError::Invalid(_))));
            let mut bad_rule = valid_state();
            bad_rule.settings.rules = vec![RuleConfig {
                id: "bad-pl".to_string(),
                category: "xss".to_string(),
                kind: RuleKind::Literal,
                target: crate::config::RuleTarget::Any,
                pattern: "<script".to_string(),
                score: 5,
                paranoia_level: Some(bad_level),
                transforms: Vec::new(),
                crs_id: None,
                chain: Vec::new(),
            }];
            assert!(matches!(bad_rule.validate(), Err(StateError::Invalid(_))));
            let mut bad_policy = valid_state();
            bad_policy.hosts[0].waf_policy = Some(HostWafPolicy {
                paranoia_level: Some(bad_level),
                ..Default::default()
            });
            assert!(matches!(bad_policy.validate(), Err(StateError::Invalid(_))));
        }
        for bad_transform in ["bogus", "none"] {
            let mut bad = valid_state();
            bad.settings.rules = vec![RuleConfig {
                id: "bad-t".to_string(),
                category: "xss".to_string(),
                kind: RuleKind::Literal,
                target: crate::config::RuleTarget::Any,
                pattern: "<script".to_string(),
                score: 5,
                paranoia_level: None,
                transforms: vec![bad_transform.to_string()],
                crs_id: None,
                chain: Vec::new(),
            }];
            assert!(matches!(bad.validate(), Err(StateError::Invalid(_))));
        }
    }

    #[test]
    fn validates_alerting_settings() {
        let mut enabled_no_channel = valid_state();
        enabled_no_channel.settings.alerting = AlertingSettings {
            enabled: true,
            ..Default::default()
        };
        assert!(matches!(
            enabled_no_channel.validate(),
            Err(StateError::Invalid(_))
        ));

        let mut ok = valid_state();
        ok.settings.alerting = AlertingSettings {
            enabled: true,
            webhook_url: Some("https://hooks.example.test/rwaf".to_string()),
            window_secs: 30,
            block_threshold: 5,
            cooldown_secs: 10,
            watch_reasons: vec!["waf".to_string(), "response_leak".to_string()],
            alert_new_ip: true,
            ..Default::default()
        };
        assert!(ok.validate().is_ok());

        for (webhook, token, chat) in [
            (Some("ftp://hook".to_string()), None, None),
            (Some("https://bad hook".to_string()), None, None),
            (Some(String::new()), None, None),
            (None, Some("token".to_string()), None),
            (None, None, Some("chat".to_string())),
            (
                None,
                Some("bad token".to_string()),
                Some("chat".to_string()),
            ),
            (None, Some("token".to_string()), Some(" ".to_string())),
        ] {
            let mut bad = valid_state();
            bad.settings.alerting.enabled = true;
            bad.settings.alerting.webhook_url = webhook.clone();
            bad.settings.alerting.telegram_bot_token = token.clone();
            bad.settings.alerting.telegram_chat_id = chat.clone();
            if webhook.is_none() && token.is_none() && chat.is_none() {
                continue;
            }
            assert!(matches!(bad.validate(), Err(StateError::Invalid(_))));
        }

        let mut telegram_ok = valid_state();
        telegram_ok.settings.alerting.enabled = true;
        telegram_ok.settings.alerting.telegram_bot_token = Some("123456:ABC-DEF".to_string());
        telegram_ok.settings.alerting.telegram_chat_id = Some("-100123456".to_string());
        assert!(telegram_ok.validate().is_ok());

        for mutate in [
            |a: &mut AlertingSettings| a.window_secs = 4,
            |a: &mut AlertingSettings| a.window_secs = 3601,
            |a: &mut AlertingSettings| a.block_threshold = 0,
            |a: &mut AlertingSettings| a.cooldown_secs = 3601,
            |a: &mut AlertingSettings| a.watch_reasons = vec!["bad reason".to_string()],
            |a: &mut AlertingSettings| a.watch_reasons = vec![String::new()],
        ] {
            let mut bad = valid_state();
            bad.settings.alerting.webhook_url = Some("http://127.0.0.1:9000/hook".to_string());
            mutate(&mut bad.settings.alerting);
            assert!(matches!(bad.validate(), Err(StateError::Invalid(_))));
        }

        let mut disabled = valid_state();
        disabled.settings.alerting = AlertingSettings::default();
        assert!(disabled.validate().is_ok());
    }

    #[test]
    fn validates_http_health_check_config_and_defaults() {
        let mut ok = valid_state();
        ok.hosts[0].health_check_http = Some(HttpHealthCheckConfig {
            path: "/healthz".to_string(),
            expected_status: Some(204),
            host: Some("health.internal:8080".to_string()),
        });
        assert!(ok.validate().is_ok());

        for (path, status, host) in [
            ("healthz", None, None),
            ("/health z", None, None),
            ("/healthz\r\nX: y", None, None),
            ("", None, None),
            ("/healthz", Some(99), None),
            ("/healthz", Some(600), None),
            ("/healthz", None, Some("bad host")),
            ("/healthz", None, Some("   ")),
        ] {
            let mut bad = valid_state();
            bad.hosts[0].health_check_http = Some(HttpHealthCheckConfig {
                path: path.to_string(),
                expected_status: status,
                host: host.map(str::to_string),
            });
            assert!(
                matches!(bad.validate(), Err(StateError::Invalid(_))),
                "expected ({path:?}, {status:?}, {host:?}) to be rejected"
            );
        }

        let legacy_host: ProxyHost = serde_json::from_str(
            r#"{
                "id": "h1",
                "domains": ["example.test"],
                "upstream_host": "127.0.0.1",
                "upstream_port": 8080
            }"#,
        )
        .unwrap();
        assert_eq!(legacy_host.health_check_http, None);

        let defaulted: HttpHealthCheckConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(defaulted.path, "/healthz");
        assert_eq!(defaulted.expected_status, None);
        assert_eq!(defaulted.host, None);
    }

    #[test]
    fn validates_extra_upstreams_timeouts_and_security_headers() {
        let mut state = valid_state();
        state.hosts[0].extra_upstreams = vec![UpstreamTarget {
            host: "127.0.0.1".to_string(),
            port: 8444,
            weight: 1,
        }];
        state.hosts[0].connect_timeout_ms = Some(2000);
        state.hosts[0].read_timeout_ms = Some(15000);
        state.hosts[0].write_timeout_ms = Some(15000);
        state.hosts[0].health_check_interval_secs = Some(10);
        assert!(state.validate().is_ok());

        let mut bad_host = valid_state();
        bad_host.hosts[0].extra_upstreams = vec![UpstreamTarget {
            host: "  ".to_string(),
            port: 8444,
            weight: 1,
        }];
        assert!(matches!(bad_host.validate(), Err(StateError::Invalid(_))));

        let mut bad_port = valid_state();
        bad_port.hosts[0].extra_upstreams = vec![UpstreamTarget {
            host: "127.0.0.1".to_string(),
            port: 0,
            weight: 1,
        }];
        assert!(matches!(bad_port.validate(), Err(StateError::Invalid(_))));

        for field in 0..4 {
            let mut bad_timeout = valid_state();
            match field {
                0 => bad_timeout.hosts[0].connect_timeout_ms = Some(0),
                1 => bad_timeout.hosts[0].read_timeout_ms = Some(0),
                2 => bad_timeout.hosts[0].write_timeout_ms = Some(0),
                _ => bad_timeout.hosts[0].health_check_interval_secs = Some(0),
            }
            assert!(matches!(
                bad_timeout.validate(),
                Err(StateError::Invalid(_))
            ));
        }

        for header in 0..4 {
            let mut bad_hdr = valid_state();
            match header {
                0 => {
                    bad_hdr.settings.security_headers.x_frame_options =
                        Some("DENY\r\nX-Injected: 1".to_string())
                }
                1 => {
                    bad_hdr.settings.security_headers.referrer_policy =
                        Some("no-referrer\nEvil: 1".to_string())
                }
                2 => bad_hdr.settings.security_headers.hsts = Some("max-age=60\r".to_string()),
                _ => {
                    bad_hdr.settings.security_headers.content_security_policy =
                        Some("default-src 'self'\n".to_string())
                }
            }
            assert!(matches!(bad_hdr.validate(), Err(StateError::Invalid(_))));
        }

        let legacy: WafSettings = serde_json::from_str(
            r#"{
                "rate_limit": { "requests_per_second": 50, "burst_size": 100 },
                "blacklist_ips": [],
                "threshold": 5,
                "rules": []
            }"#,
        )
        .unwrap();
        assert!(legacy.security_headers.enabled);
        assert!(legacy.security_headers.strip_server_headers);
        assert_eq!(
            legacy.security_headers.x_frame_options.as_deref(),
            Some("SAMEORIGIN")
        );
        assert!(legacy.geoip.blocked_countries.is_empty());
        assert!(!legacy.challenge.enabled);
        assert_eq!(
            legacy.challenge.difficulty_bits,
            DEFAULT_CHALLENGE_DIFFICULTY_BITS
        );
        assert_eq!(
            legacy.challenge.cookie_ttl_secs,
            DEFAULT_CHALLENGE_COOKIE_TTL_SECS
        );
        assert!(legacy.challenge.score_threshold.is_none());
    }

    #[test]
    fn validates_geoip_and_challenge_settings() {
        assert_eq!(normalize_country_code(" tr ").unwrap(), "TR");
        assert!(normalize_country_code("TUR").is_err());
        assert!(normalize_country_code("1A").is_err());
        assert!(normalize_country_code("").is_err());

        let mut ok = valid_state();
        ok.settings.geoip.blocked_countries = vec!["KP".to_string()];
        ok.settings.geoip.allowed_countries = vec!["tr".to_string()];
        ok.settings.geoip.challenge_countries = vec!["US".to_string()];
        ok.settings.challenge = ChallengeSettings {
            enabled: true,
            difficulty_bits: 12,
            cookie_ttl_secs: 600,
            score_threshold: Some(4),
            ..Default::default()
        };
        assert!(ok.validate().is_ok());

        for bad_list in 0..3 {
            let mut s = valid_state();
            match bad_list {
                0 => s.settings.geoip.blocked_countries = vec!["USA".to_string()],
                1 => s.settings.geoip.allowed_countries = vec!["12".to_string()],
                _ => s.settings.geoip.challenge_countries = vec![" ".to_string()],
            }
            assert!(matches!(s.validate(), Err(StateError::Invalid(_))));
        }

        for bad_diff in [7u8, 25u8] {
            let mut s = valid_state();
            s.settings.challenge.difficulty_bits = bad_diff;
            assert!(matches!(s.validate(), Err(StateError::Invalid(_))));
        }

        for bad_ttl in [59u64, 86_401u64] {
            let mut s = valid_state();
            s.settings.challenge.cookie_ttl_secs = bad_ttl;
            assert!(matches!(s.validate(), Err(StateError::Invalid(_))));
        }

        let mut bad_score = valid_state();
        bad_score.settings.challenge.score_threshold = Some(0);
        assert!(matches!(bad_score.validate(), Err(StateError::Invalid(_))));
    }

    #[test]
    fn validates_rule_mode_body_inspection_and_host_waf_policy() {
        let mut ok = valid_state();
        ok.settings.rule_mode = RuleMode::CustomOnly;
        ok.settings.disabled_builtin_categories = vec!["xss".to_string(), "SQLI".to_string()];
        ok.settings.body_inspection = BodyInspectionSettings {
            mode: BodyInspectionMode::Custom,
            content_types: vec!["application/json".to_string(), "text/".to_string()],
            excluded_paths: vec!["/upload".to_string()],
            inspect_multipart: false,
        };
        ok.hosts[0].waf_policy = Some(HostWafPolicy {
            mode: Some(WafMode::Monitor),
            threshold: Some(8),
            rule_mode: Some(RuleMode::Auto),
            disabled_builtin_categories: Some(vec!["scanner".to_string()]),
            custom_rules: vec![valid_rule("host-r1")],
            body_inspection_limit_bytes: Some(32 * 1024),
            body_inspection: Some(BodyInspectionSettings {
                mode: BodyInspectionMode::Auto,
                content_types: Vec::new(),
                excluded_paths: vec!["/media".to_string()],
                inspect_multipart: false,
            }),
            ..Default::default()
        });
        assert!(ok.validate().is_ok());

        let mut bad_cat = valid_state();
        bad_cat.settings.disabled_builtin_categories = vec!["unknown".to_string()];
        assert!(matches!(bad_cat.validate(), Err(StateError::Invalid(_))));

        let mut bad_ct = valid_state();
        bad_ct.settings.body_inspection.content_types = vec!["application json".to_string()];
        assert!(matches!(bad_ct.validate(), Err(StateError::Invalid(_))));

        let mut bad_path = valid_state();
        bad_path.settings.body_inspection.excluded_paths = vec!["upload".to_string()];
        assert!(matches!(bad_path.validate(), Err(StateError::Invalid(_))));

        let mut bad_host_threshold = valid_state();
        bad_host_threshold.hosts[0].waf_policy = Some(HostWafPolicy {
            threshold: Some(0),
            ..Default::default()
        });
        assert!(matches!(
            bad_host_threshold.validate(),
            Err(StateError::Invalid(_))
        ));

        let mut bad_host_cat = valid_state();
        bad_host_cat.hosts[0].waf_policy = Some(HostWafPolicy {
            disabled_builtin_categories: Some(vec!["bogus".to_string()]),
            ..Default::default()
        });
        assert!(matches!(
            bad_host_cat.validate(),
            Err(StateError::Invalid(_))
        ));

        let mut bad_host_dup = valid_state();
        bad_host_dup.hosts[0].waf_policy = Some(HostWafPolicy {
            custom_rules: vec![valid_rule("dup"), valid_rule("dup")],
            ..Default::default()
        });
        assert!(matches!(
            bad_host_dup.validate(),
            Err(StateError::Invalid(_))
        ));

        let legacy: WafSettings = serde_json::from_str(
            r#"{
                "rate_limit": { "requests_per_second": 50, "burst_size": 100 },
                "blacklist_ips": [],
                "threshold": 5,
                "rules": []
            }"#,
        )
        .unwrap();
        assert_eq!(legacy.rule_mode, RuleMode::Auto);
        assert!(legacy.disabled_builtin_categories.is_empty());
        assert_eq!(legacy.body_inspection.mode, BodyInspectionMode::Auto);
        assert!(legacy.request_headers.enabled);
        assert!(legacy.request_headers.strip_spoofing_headers);
        assert!(!legacy.honeypot.enabled);
        assert!(legacy.honeypot.route_blocked_waf);
        assert!(!legacy.honeypot.trap_paths.is_empty());
        assert!(!legacy.honeypot.auto_blacklist);
        assert_eq!(
            legacy.honeypot.blacklist_ttl_secs,
            Some(DEFAULT_HONEYPOT_BLACKLIST_TTL_SECS)
        );
        assert!(!legacy.honeypot.use_embedded);
        assert!(!legacy.honeypot.embedded_server.enabled);
        assert_eq!(
            legacy.honeypot.embedded_server.listen,
            DEFAULT_EMBEDDED_HONEYPOT_LISTEN
        );
        assert!(legacy.response_inspection.enabled);
        assert!(legacy.response_inspection.hide_upstream_errors);
        assert!(legacy.response_inspection.inspect_body_leaks);
        assert_eq!(legacy.response_inspection.mode, ResponseInspectMode::Mask);
        assert_eq!(
            legacy.response_inspection.max_inspect_bytes,
            DEFAULT_RESPONSE_INSPECT_BYTES
        );
        assert!(!legacy.response_inspection.content_types.is_empty());
        assert!(!legacy.alerting.enabled);
        assert!(legacy.alerting.webhook_url.is_none());
        assert_eq!(legacy.alerting.window_secs, DEFAULT_ALERTING_WINDOW_SECS);
        assert_eq!(
            legacy.alerting.block_threshold,
            DEFAULT_ALERTING_BLOCK_THRESHOLD
        );
        assert_eq!(
            legacy.alerting.cooldown_secs,
            DEFAULT_ALERTING_COOLDOWN_SECS
        );
        assert!(legacy.alerting.watch_reasons.is_empty());
        assert!(!legacy.alerting.alert_new_ip);
    }

    #[test]
    fn validates_request_headers_path_routes_upstream_tls_and_honeypot() {
        // Invalid strip header name and forbidden hop-by-hop headers.
        for bad in ["", "X Bad", "Host", "content-length", "Connection"] {
            let mut state = valid_state();
            state.settings.request_headers.strip_headers = vec![bad.to_string()];
            assert!(
                matches!(state.validate(), Err(StateError::Invalid(_))),
                "expected '{bad}' to be rejected"
            );
        }

        // Valid custom strip header.
        let mut ok_headers = valid_state();
        ok_headers.settings.request_headers.strip_headers = vec!["X-Internal-Secret".to_string()];
        assert!(ok_headers.validate().is_ok());

        // Honeypot validation.
        let mut hp_no_host = valid_state();
        hp_no_host.settings.honeypot = HoneypotSettings {
            enabled: true,
            upstream_host: String::new(),
            upstream_port: 9999,
            ..Default::default()
        };
        assert!(matches!(hp_no_host.validate(), Err(StateError::Invalid(_))));

        let mut hp_zero_port = valid_state();
        hp_zero_port.settings.honeypot = HoneypotSettings {
            enabled: true,
            upstream_host: "127.0.0.1".to_string(),
            upstream_port: 0,
            ..Default::default()
        };
        assert!(matches!(
            hp_zero_port.validate(),
            Err(StateError::Invalid(_))
        ));

        let mut hp_zero_score = valid_state();
        hp_zero_score.settings.honeypot.score_threshold = Some(0);
        assert!(matches!(
            hp_zero_score.validate(),
            Err(StateError::Invalid(_))
        ));

        for bad_path in ["", ".env", "/bad path", "/x?y=1", "/x#frag"] {
            let mut hp_bad_path = valid_state();
            hp_bad_path.settings.honeypot.trap_paths = vec![bad_path.to_string()];
            assert!(
                matches!(hp_bad_path.validate(), Err(StateError::Invalid(_))),
                "expected trap path '{bad_path}' to be rejected"
            );
        }
        let mut hp_too_many = valid_state();
        hp_too_many.settings.honeypot.trap_paths = (0..=MAX_HONEYPOT_TRAP_PATHS)
            .map(|i| format!("/trap-{i}"))
            .collect();
        assert!(matches!(
            hp_too_many.validate(),
            Err(StateError::Invalid(_))
        ));
        for bad_ttl in [0, MAX_HONEYPOT_BLACKLIST_TTL_SECS + 1] {
            let mut hp_bad_ttl = valid_state();
            hp_bad_ttl.settings.honeypot.auto_blacklist = true;
            hp_bad_ttl.settings.honeypot.blacklist_ttl_secs = Some(bad_ttl);
            assert!(matches!(hp_bad_ttl.validate(), Err(StateError::Invalid(_))));
        }
        let mut hp_ok_traps = valid_state();
        hp_ok_traps.settings.honeypot.enabled = true;
        hp_ok_traps.settings.honeypot.upstream_host = "127.0.0.1".to_string();
        hp_ok_traps.settings.honeypot.upstream_port = 9999;
        hp_ok_traps.settings.honeypot.trap_paths =
            vec!["/.env".to_string(), "/wp-login.php".to_string()];
        hp_ok_traps.settings.honeypot.auto_blacklist = true;
        hp_ok_traps.settings.honeypot.blacklist_ttl_secs = Some(60);
        assert!(hp_ok_traps.validate().is_ok());

        // Embedded honeypot server validation and effective target resolution.
        let mut hp_embedded_missing_server = valid_state();
        hp_embedded_missing_server.settings.honeypot = HoneypotSettings {
            enabled: true,
            use_embedded: true,
            ..Default::default()
        };
        assert!(matches!(
            hp_embedded_missing_server.validate(),
            Err(StateError::Invalid(_))
        ));

        for bad_listen in ["", "not-an-address", "127.0.0.1:0", "127.0.0.1"] {
            let mut hp_bad_listen = valid_state();
            hp_bad_listen.settings.honeypot.embedded_server = EmbeddedHoneypotSettings {
                enabled: true,
                listen: bad_listen.to_string(),
            };
            assert!(
                matches!(hp_bad_listen.validate(), Err(StateError::Invalid(_))),
                "expected listen '{bad_listen}' to be rejected"
            );
        }

        let mut hp_embedded_ok = valid_state();
        hp_embedded_ok.settings.honeypot = HoneypotSettings {
            enabled: true,
            use_embedded: true,
            embedded_server: EmbeddedHoneypotSettings {
                enabled: true,
                listen: "127.0.0.1:9999".to_string(),
            },
            ..Default::default()
        };
        assert!(hp_embedded_ok.validate().is_ok());
        assert_eq!(
            hp_embedded_ok.settings.honeypot.effective_target(),
            Some((UpstreamScheme::Http, "127.0.0.1".to_string(), 9999))
        );
        let mut hp_unspecified = hp_embedded_ok.settings.honeypot.clone();
        hp_unspecified.embedded_server.listen = "0.0.0.0:9998".to_string();
        assert_eq!(
            hp_unspecified.effective_target(),
            Some((UpstreamScheme::Http, "127.0.0.1".to_string(), 9998))
        );
        let mut hp_external = hp_ok_traps.settings.honeypot.clone();
        hp_external.use_embedded = false;
        assert_eq!(
            hp_external.effective_target(),
            Some((UpstreamScheme::Http, "127.0.0.1".to_string(), 9999))
        );
        let mut hp_disabled = hp_external.clone();
        hp_disabled.enabled = false;
        assert_eq!(hp_disabled.effective_target(), None);

        // Response inspection validation.
        for bad_max in [
            0,
            MIN_RESPONSE_INSPECT_BYTES - 1,
            MAX_RESPONSE_INSPECT_BYTES + 1,
        ] {
            let mut state = valid_state();
            state.settings.response_inspection.max_inspect_bytes = bad_max;
            assert!(matches!(state.validate(), Err(StateError::Invalid(_))));
        }
        let mut bad_resp_type = valid_state();
        bad_resp_type.settings.response_inspection.content_types = vec!["text bad".to_string()];
        assert!(matches!(
            bad_resp_type.validate(),
            Err(StateError::Invalid(_))
        ));

        // PathRoute validation: invalid prefix, duplicate after normalization.
        let mut pr_bad_prefix = valid_state();
        pr_bad_prefix.hosts[0].path_routes.push(PathRoute {
            path_prefix: "api".to_string(),
            scheme: UpstreamScheme::Http,
            upstream_host: "127.0.0.1".to_string(),
            upstream_port: 8081,
            upstream_weight: 1,
            upstream_http2: false,
            extra_upstreams: Vec::new(),
            connect_timeout_ms: None,
            read_timeout_ms: None,
            write_timeout_ms: None,
            upstream_tls: None,
            strip_prefix: false,
            rewrite_prefix: None,
            upstream_host_header: None,
            access_list_id: None,
        });
        assert!(matches!(
            pr_bad_prefix.validate(),
            Err(StateError::Invalid(_))
        ));

        let mut pr_dup = valid_state();
        for p in ["/api", "/api/"] {
            pr_dup.hosts[0].path_routes.push(PathRoute {
                path_prefix: p.to_string(),
                scheme: UpstreamScheme::Http,
                upstream_host: "127.0.0.1".to_string(),
                upstream_port: 8081,
                upstream_weight: 1,
                upstream_http2: false,
                extra_upstreams: Vec::new(),
                connect_timeout_ms: None,
                read_timeout_ms: None,
                write_timeout_ms: None,
                upstream_tls: None,
                strip_prefix: false,
                rewrite_prefix: None,
                upstream_host_header: None,
                access_list_id: None,
            });
        }
        assert!(matches!(pr_dup.validate(), Err(StateError::Invalid(_))));

        // UpstreamTlsConfig validation: mTLS requires both cert and key.
        let mut tls_half = valid_state();
        tls_half.hosts[0].upstream_tls = Some(UpstreamTlsConfig {
            sni: Some("backend.internal".to_string()),
            ca_pem: None,
            client_cert_pem: Some("cert".to_string()),
            client_key_pem: None,
            insecure_skip_verify: false,
        });
        assert!(matches!(tls_half.validate(), Err(StateError::Invalid(_))));

        let mut tls_bad_sni = valid_state();
        tls_bad_sni.hosts[0].upstream_tls = Some(UpstreamTlsConfig {
            sni: Some("bad host".to_string()),
            ..Default::default()
        });
        assert!(matches!(
            tls_bad_sni.validate(),
            Err(StateError::Invalid(_))
        ));
    }

    #[test]
    fn validates_connection_pool_settings() {
        let mut state = valid_state();
        state.settings.connection_pool = ConnectionPoolSettings {
            idle_timeout_secs: Some(60),
            tcp_keepalive_idle_secs: Some(30),
            tcp_keepalive_interval_secs: Some(10),
            tcp_keepalive_count: Some(3),
        };
        assert!(state.validate().is_ok());
        for mutate in [
            (|c: &mut ConnectionPoolSettings| c.idle_timeout_secs = Some(0))
                as fn(&mut ConnectionPoolSettings),
            |c| c.idle_timeout_secs = Some(86_401),
            |c| c.tcp_keepalive_idle_secs = Some(0),
            |c| c.tcp_keepalive_interval_secs = Some(86_401),
            |c| c.tcp_keepalive_count = Some(0),
            |c| c.tcp_keepalive_count = Some(101),
        ] {
            let mut bad = valid_state();
            mutate(&mut bad.settings.connection_pool);
            assert!(matches!(bad.validate(), Err(StateError::Invalid(_))));
        }
    }

    #[test]
    fn validates_icap_settings() {
        let mut state = valid_state();
        assert_eq!(state.settings.icap, IcapSettings::default());
        state.settings.icap.client.enabled = true;
        assert!(state.validate().is_ok());

        let bad_cases: Vec<fn(&mut IcapClientSettings)> = vec![
            |c| c.host = "  ".to_string(),
            |c| c.host = "bad host".to_string(),
            |c| c.port = 0,
            |c| c.reqmod_path = "reqmod".to_string(),
            |c| c.respmod_path = "/bad path".to_string(),
            |c| c.timeout_ms = 99,
            |c| c.timeout_ms = 60_001,
            |c| c.max_body_bytes = 1023,
            |c| c.max_body_bytes = 64 * 1024 * 1024 + 1,
        ];
        for mutate in bad_cases {
            let mut bad = valid_state();
            mutate(&mut bad.settings.icap.client);
            assert!(matches!(bad.validate(), Err(StateError::Invalid(_))));
        }
    }

    #[test]
    fn validates_syslog_settings() {
        let mut state = valid_state();
        assert_eq!(state.settings.syslog, SyslogSettings::default());
        state.settings.syslog.enabled = true;
        assert!(state.validate().is_ok());

        let bad_cases: Vec<fn(&mut SyslogSettings)> = vec![
            |s| s.host = "  ".to_string(),
            |s| s.host = "bad host".to_string(),
            |s| s.port = 0,
            |s| s.facility = 24,
            |s| s.app_name.clear(),
            |s| s.app_name = "bad app".to_string(),
            |s| s.app_name = "x".repeat(49),
        ];
        for mutate in bad_cases {
            let mut bad = valid_state();
            mutate(&mut bad.settings.syslog);
            assert!(matches!(bad.validate(), Err(StateError::Invalid(_))));
        }
    }

    #[test]
    fn validates_ip_feed_settings_and_cache_pruning() {
        let feed = |id: &str, url: &str| IpFeedConfig {
            id: id.to_string(),
            name: "Spamhaus DROP".to_string(),
            url: url.to_string(),
            format: IpFeedFormat::SpamhausDrop,
            enabled: true,
            refresh_hours: 6,
        };
        let mut state = valid_state();
        state.settings.ip_feeds = vec![feed("spamhaus", "https://www.spamhaus.org/drop/drop.txt")];
        assert!(state.validate().is_ok());

        let mut cache = IpFeedCacheEntry {
            id: "spamhaus".to_string(),
            url: "https://www.spamhaus.org/drop/drop.txt".to_string(),
            format: IpFeedFormat::SpamhausDrop,
            entries: vec!["203.0.113.0/24".parse().unwrap()],
            etag: None,
            last_modified: None,
            last_attempt_unix: Some(1),
            last_success_unix: Some(1),
            last_error: None,
        };
        state.ip_feed_cache = vec![cache.clone()];
        state.prune_ip_feed_cache();
        assert_eq!(state.ip_feed_cache.len(), 1);
        cache.id = "other".to_string();
        state.ip_feed_cache = vec![cache];
        state.prune_ip_feed_cache();
        assert!(state.ip_feed_cache.is_empty());

        type StateMutator = Box<dyn Fn(&mut AppState)>;
        let bad_cases: Vec<StateMutator> = vec![
            Box::new(|s| s.settings.ip_feeds[0].id.clear()),
            Box::new(|s| s.settings.ip_feeds[0].id = "bad id".to_string()),
            Box::new(move |s| {
                s.settings
                    .ip_feeds
                    .push(feed("spamhaus", "https://example.test/feed.txt"))
            }),
            Box::new(|s| s.settings.ip_feeds[0].name = "  ".to_string()),
            Box::new(|s| s.settings.ip_feeds[0].url = "ftp://example.test/feed.txt".to_string()),
            Box::new(|s| s.settings.ip_feeds[0].url = "https://example.test/a b".to_string()),
            Box::new(|s| s.settings.ip_feeds[0].refresh_hours = 0),
            Box::new(|s| s.settings.ip_feeds[0].refresh_hours = 169),
            Box::new(move |s| {
                s.settings.ip_feeds = (0..17)
                    .map(|i| feed(&format!("feed-{i}"), "https://example.test/feed.txt"))
                    .collect();
            }),
        ];
        for mutate in bad_cases {
            let mut bad = valid_state();
            bad.settings.ip_feeds =
                vec![feed("spamhaus", "https://www.spamhaus.org/drop/drop.txt")];
            mutate(&mut bad);
            assert!(matches!(bad.validate(), Err(StateError::Invalid(_))));
        }
    }

    #[test]
    fn host_type_redirect_block404_and_faz1_validation() {
        let mut redirect_state = valid_state();
        redirect_state.hosts[0].host_type = HostType::Redirect;
        redirect_state.hosts[0].upstream_host.clear();
        redirect_state.hosts[0].upstream_port = 0;
        redirect_state.hosts[0].redirect_to = Some("https://target.example.com".to_string());
        redirect_state.hosts[0].redirect_status = 308;
        assert!(redirect_state.validate().is_ok());

        let mut bad_url = redirect_state.clone();
        bad_url.hosts[0].redirect_to = Some("ftp://target.example.com".to_string());
        assert!(bad_url.validate().is_err());

        let mut bad_status = redirect_state.clone();
        bad_status.hosts[0].redirect_status = 200;
        assert!(bad_status.validate().is_err());

        let mut block404_state = valid_state();
        block404_state.hosts[0].host_type = HostType::Block404;
        block404_state.hosts[0].upstream_host.clear();
        block404_state.hosts[0].upstream_port = 0;
        assert!(block404_state.validate().is_ok());

        let mut bad_cors = valid_state();
        bad_cors.hosts[0].cors = CorsConfig {
            enabled: true,
            allowed_origins: vec!["*".to_string()],
            allow_credentials: true,
            ..Default::default()
        };
        assert!(bad_cors.validate().is_err());

        let mut bad_header = valid_state();
        bad_header.hosts[0].custom_headers.set_request_headers = vec![HeaderRule {
            name: "Bad Header".to_string(),
            value: "v".to_string(),
        }];
        assert!(bad_header.validate().is_err());

        let mut bad_crlf = valid_state();
        bad_crlf.hosts[0].custom_headers.set_response_headers = vec![HeaderRule {
            name: "X-Test".to_string(),
            value: "a\r\nb".to_string(),
        }];
        assert!(bad_crlf.validate().is_err());

        let mut bad_comp = valid_state();
        bad_comp.settings.compression.content_types = vec!["text/ html".to_string()];
        assert!(bad_comp.validate().is_err());

        let mut bad_rewrite = valid_state();
        bad_rewrite.hosts[0].path_routes.push(PathRoute {
            path_prefix: "/api".to_string(),
            scheme: UpstreamScheme::Http,
            upstream_host: "127.0.0.1".to_string(),
            upstream_port: 8081,
            upstream_weight: 1,
            upstream_http2: false,
            extra_upstreams: Vec::new(),
            connect_timeout_ms: None,
            read_timeout_ms: None,
            write_timeout_ms: None,
            upstream_tls: None,
            strip_prefix: false,
            rewrite_prefix: Some("no-slash".to_string()),
            upstream_host_header: None,
            access_list_id: None,
        });
        assert!(bad_rewrite.validate().is_err());
    }
}
