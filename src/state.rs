use crate::certs::domain_covered;
use crate::config::RuleConfig;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppState {
    #[serde(default)]
    pub admin: Option<AdminAccount>,
    #[serde(default)]
    pub hosts: Vec<ProxyHost>,
    #[serde(default)]
    pub certificates: Vec<CertificateRecord>,
    #[serde(default)]
    pub settings: WafSettings,
    #[serde(default)]
    pub acme_account: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAccount {
    pub username: String,
    pub password_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyHost {
    pub id: String,
    pub domains: Vec<String>,
    #[serde(default)]
    pub scheme: UpstreamScheme,
    pub upstream_host: String,
    pub upstream_port: u16,
    #[serde(default)]
    pub certificate_id: Option<String>,
    #[serde(default = "default_true")]
    pub waf_enabled: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafSettings {
    pub rate_limit: RateLimitSettings,
    #[serde(default)]
    pub blacklist_ips: Vec<IpAddr>,
    pub threshold: u32,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
}

impl Default for WafSettings {
    fn default() -> Self {
        Self {
            rate_limit: RateLimitSettings::default(),
            blacklist_ips: Vec::new(),
            threshold: 5,
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitSettings {
    pub requests_per_second: u32,
    #[serde(default)]
    pub burst_size: Option<u32>,
}

impl Default for RateLimitSettings {
    fn default() -> Self {
        Self {
            requests_per_second: 100,
            burst_size: Some(200),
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

fn validate_domain(domain: &str, context: &str) -> Result<String, StateError> {
    let trimmed = domain.trim();
    if trimmed.is_empty() {
        return Err(StateError::Invalid(format!(
            "{context} domain must not be empty"
        )));
    }
    if trimmed.contains('*') {
        return Err(StateError::Invalid(format!(
            "{context} domain '{trimmed}' uses wildcards, which are not supported"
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
    for label in normalized.split('.') {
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

impl AppState {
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
        if settings.threshold == 0 {
            return Err(StateError::Invalid(
                "threshold must be greater than 0".to_string(),
            ));
        }
        let mut rule_ids = HashSet::new();
        for rule in &settings.rules {
            if rule.id.trim().is_empty() {
                return Err(StateError::Invalid("rule id must not be empty".to_string()));
            }
            if rule.category.trim().is_empty() {
                return Err(StateError::Invalid(format!(
                    "rule '{}' category must not be empty",
                    rule.id
                )));
            }
            if rule.pattern.trim().is_empty() {
                return Err(StateError::Invalid(format!(
                    "rule '{}' pattern must not be empty",
                    rule.id
                )));
            }
            if rule.score == 0 {
                return Err(StateError::Invalid(format!(
                    "rule '{}' score must be greater than 0",
                    rule.id
                )));
            }
            if !rule_ids.insert(rule.id.clone()) {
                return Err(StateError::Invalid(format!(
                    "duplicate rule id '{}'",
                    rule.id
                )));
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
            pattern: "<script".to_string(),
            score: 5,
        }
    }

    fn valid_state() -> AppState {
        AppState {
            admin: Some(AdminAccount {
                username: "admin".to_string(),
                password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".to_string(),
            }),
            hosts: vec![ProxyHost {
                id: "host-1".to_string(),
                domains: vec!["Example.COM.".to_string(), "www.example.com".to_string()],
                scheme: UpstreamScheme::Https,
                upstream_host: "127.0.0.1".to_string(),
                upstream_port: 8443,
                certificate_id: Some("cert-1".to_string()),
                waf_enabled: true,
                enabled: true,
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
            }],
            settings: WafSettings {
                rate_limit: RateLimitSettings {
                    requests_per_second: 50,
                    burst_size: Some(100),
                },
                blacklist_ips: vec!["10.0.0.1".parse::<IpAddr>().unwrap()],
                threshold: 7,
                rules: vec![valid_rule("r1")],
            },
            acme_account: None,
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
        assert!(state.settings.rules.is_empty());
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
        });
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        state.admin = Some(AdminAccount {
            username: "admin".to_string(),
            password_hash: "".to_string(),
        });
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        state.admin = Some(AdminAccount {
            username: "admin".to_string(),
            password_hash: "plain-text-password".to_string(),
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
            certificate_id: None,
            waf_enabled: true,
            enabled: true,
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
            "*.example.com",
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
        state.certificates[0].domains = vec!["*.example.com".to_string()];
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
            pattern: "<script".to_string(),
            score: 5,
        }];
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.settings.rules = vec![RuleConfig {
            id: "r1".to_string(),
            category: " ".to_string(),
            kind: RuleKind::Literal,
            pattern: "<script".to_string(),
            score: 5,
        }];
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.settings.rules = vec![RuleConfig {
            id: "r1".to_string(),
            category: "xss".to_string(),
            kind: RuleKind::Regex,
            pattern: " ".to_string(),
            score: 5,
        }];
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.settings.rules = vec![RuleConfig {
            id: "r1".to_string(),
            category: "xss".to_string(),
            kind: RuleKind::Literal,
            pattern: "<script".to_string(),
            score: 0,
        }];
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));

        let mut state = valid_state();
        state.settings.rules = vec![valid_rule("dup"), valid_rule("dup")];
        assert!(matches!(state.validate(), Err(StateError::Invalid(_))));
    }
}
