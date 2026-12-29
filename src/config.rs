use serde::Deserialize;
use std::fmt;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub http_listen: Option<SocketAddr>,
    #[serde(default)]
    pub https: Option<HttpsConfig>,
    pub web: WebConfig,
    pub rate_limit: RateLimitConfig,
    #[serde(default)]
    pub blacklist_ips: Vec<IpAddr>,
    #[serde(default = "default_threshold")]
    pub threshold: u32,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpsConfig {
    pub listen: SocketAddr,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebConfig {
    pub listen: SocketAddr,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    pub requests_per_second: u32,
    #[serde(default)]
    pub burst_size: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    pub id: String,
    pub category: String,
    pub kind: RuleKind,
    pub pattern: String,
    pub score: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleKind {
    Literal,
    Regex,
}

fn default_threshold() -> u32 {
    5
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path).map_err(ConfigError::Io)?;
        let config: Config = serde_json::from_str(&raw).map_err(ConfigError::Parse)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.http_listen.is_none() && self.https.is_none() {
            return Err(ConfigError::Invalid(
                "at least one of http_listen or https must be configured".to_string(),
            ));
        }
        if !self.web.listen.ip().is_loopback() {
            return Err(ConfigError::Invalid(
                "web.listen must be a loopback address".to_string(),
            ));
        }
        if let Some(https) = &self.https
            && (https.cert_path.as_os_str().is_empty() || https.key_path.as_os_str().is_empty())
        {
            return Err(ConfigError::Invalid(
                "https.cert_path and https.key_path are required".to_string(),
            ));
        }
        if self.rate_limit.requests_per_second == 0 {
            return Err(ConfigError::Invalid(
                "rate_limit.requests_per_second must be greater than 0".to_string(),
            ));
        }
        if let Some(burst) = self.rate_limit.burst_size
            && burst == 0
        {
            return Err(ConfigError::Invalid(
                "rate_limit.burst_size must be greater than 0 when set".to_string(),
            ));
        }
        if self.threshold == 0 {
            return Err(ConfigError::Invalid(
                "threshold must be greater than 0".to_string(),
            ));
        }
        for rule in &self.rules {
            if rule.id.trim().is_empty() {
                return Err(ConfigError::Invalid(
                    "rule id must not be empty".to_string(),
                ));
            }
            if rule.category.trim().is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "rule '{}' category must not be empty",
                    rule.id
                )));
            }
            if rule.pattern.trim().is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "rule '{}' pattern must not be empty",
                    rule.id
                )));
            }
            if rule.score == 0 {
                return Err(ConfigError::Invalid(format!(
                    "rule '{}' score must be greater than 0",
                    rule.id
                )));
            }
        }
        for (i, rule) in self.rules.iter().enumerate() {
            if self.rules[..i].iter().any(|other| other.id == rule.id) {
                return Err(ConfigError::Invalid(format!(
                    "duplicate rule id '{}'",
                    rule.id
                )));
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum ConfigError {
    Io(std::io::Error),
    Parse(serde_json::Error),
    Invalid(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Io(err) => write!(f, "failed to read config: {err}"),
            ConfigError::Parse(err) => write!(f, "failed to parse config json: {err}"),
            ConfigError::Invalid(msg) => write!(f, "invalid config: {msg}"),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ConfigError::Io(err) => Some(err),
            ConfigError::Parse(err) => Some(err),
            ConfigError::Invalid(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_json() -> &'static str {
        r#"{
            "http_listen": "0.0.0.0:8080",
            "https": null,
            "web": { "listen": "127.0.0.1:9001" },
            "rate_limit": { "requests_per_second": 50, "burst_size": 100 },
            "blacklist_ips": ["10.0.0.1"],
            "threshold": 5,
            "rules": [
                { "id": "r1", "category": "sqli", "kind": "regex", "pattern": "union select", "score": 5 }
            ]
        }"#
    }

    #[test]
    fn parses_valid_config() {
        let cfg: Config = serde_json::from_str(sample_json()).unwrap();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.http_listen.map(|addr| addr.port()), Some(8080));
        assert_eq!(cfg.web.listen.port(), 9001);
        assert!(cfg.https.is_none());
        assert_eq!(cfg.threshold, 5);
        assert_eq!(
            cfg.blacklist_ips,
            vec!["10.0.0.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(cfg.rules.len(), 1);
        assert_eq!(cfg.rules[0].kind, RuleKind::Regex);
    }

    #[test]
    fn applies_default_threshold_when_omitted() {
        let raw = r#"{
            "http_listen": "0.0.0.0:8080",
            "web": { "listen": "127.0.0.1:9001" },
            "rate_limit": { "requests_per_second": 50 }
        }"#;
        let cfg: Config = serde_json::from_str(raw).unwrap();
        assert_eq!(cfg.threshold, 5);
        assert_eq!(cfg.rate_limit.burst_size, None);
        assert!(cfg.blacklist_ips.is_empty());
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn rejects_zero_rate() {
        let raw = r#"{
            "http_listen": "0.0.0.0:8080",
            "web": { "listen": "127.0.0.1:9001" },
            "rate_limit": { "requests_per_second": 0 }
        }"#;
        let cfg: Config = serde_json::from_str(raw).unwrap();
        assert!(matches!(cfg.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_no_public_listener() {
        let raw = r#"{
            "web": { "listen": "127.0.0.1:9001" },
            "rate_limit": { "requests_per_second": 10 }
        }"#;
        let cfg: Config = serde_json::from_str(raw).unwrap();
        assert!(matches!(cfg.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_non_loopback_web_listen() {
        let raw = r#"{
            "http_listen": "0.0.0.0:8080",
            "web": { "listen": "0.0.0.0:9001" },
            "rate_limit": { "requests_per_second": 10 }
        }"#;
        let cfg: Config = serde_json::from_str(raw).unwrap();
        assert!(matches!(cfg.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn accepts_https_only_listener() {
        let raw = r#"{
            "https": {
                "listen": "0.0.0.0:8443",
                "cert_path": "/tmp/cert.pem",
                "key_path": "/tmp/key.pem"
            },
            "web": { "listen": "127.0.0.1:9001" },
            "rate_limit": { "requests_per_second": 10 }
        }"#;
        let cfg: Config = serde_json::from_str(raw).unwrap();
        assert!(cfg.validate().is_ok());
        assert!(cfg.http_listen.is_none());
        assert!(cfg.https.is_some());
    }

    #[test]
    fn rejects_empty_https_paths() {
        for (cert, key) in [("", "/tmp/key.pem"), ("/tmp/cert.pem", "")] {
            let raw = format!(
                r#"{{
                    "http_listen": "0.0.0.0:8080",
                    "web": {{ "listen": "127.0.0.1:9001" }},
                    "rate_limit": {{ "requests_per_second": 10 }},
                    "https": {{
                        "listen": "0.0.0.0:8443",
                        "cert_path": "{cert}",
                        "key_path": "{key}"
                    }}
                }}"#
            );
            let cfg: Config = serde_json::from_str(&raw).unwrap();
            assert!(matches!(cfg.validate(), Err(ConfigError::Invalid(_))));
        }
    }

    #[test]
    fn rejects_duplicate_rule_ids() {
        let raw = r#"{
            "http_listen": "0.0.0.0:8080",
            "web": { "listen": "127.0.0.1:9001" },
            "rate_limit": { "requests_per_second": 10 },
            "rules": [
                { "id": "dup", "category": "xss", "kind": "literal", "pattern": "<script", "score": 5 },
                { "id": "dup", "category": "xss", "kind": "literal", "pattern": "onerror=", "score": 5 }
            ]
        }"#;
        let cfg: Config = serde_json::from_str(raw).unwrap();
        assert!(matches!(cfg.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn missing_file_returns_io_error() {
        let err = Config::load(Path::new("/nonexistent/rwaf-config.json")).unwrap_err();
        assert!(matches!(err, ConfigError::Io(_)));
    }

    #[test]
    fn rejects_unknown_config_field() {
        let top_level = r#"{
            "http_listen": "0.0.0.0:8080",
            "web": { "listen": "127.0.0.1:9001" },
            "rate_limit": { "requests_per_second": 10 },
            "threshhold": 10
        }"#;
        assert!(serde_json::from_str::<Config>(top_level).is_err());

        let nested_web = r#"{
            "http_listen": "0.0.0.0:8080",
            "web": { "listen": "127.0.0.1:9001", "extra": true },
            "rate_limit": { "requests_per_second": 10 }
        }"#;
        assert!(serde_json::from_str::<Config>(nested_web).is_err());

        let nested_https = r#"{
            "http_listen": "0.0.0.0:8080",
            "web": { "listen": "127.0.0.1:9001" },
            "rate_limit": { "requests_per_second": 10 },
            "https": {
                "listen": "0.0.0.0:8443",
                "cert_path": "/tmp/cert.pem",
                "key_path": "/tmp/key.pem",
                "extra": true
            }
        }"#;
        assert!(serde_json::from_str::<Config>(nested_https).is_err());
    }

    #[test]
    fn rejects_zero_burst_size() {
        let raw = r#"{
            "http_listen": "0.0.0.0:8080",
            "web": { "listen": "127.0.0.1:9001" },
            "rate_limit": { "requests_per_second": 10, "burst_size": 0 }
        }"#;
        let cfg: Config = serde_json::from_str(raw).unwrap();
        assert!(matches!(cfg.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_zero_threshold() {
        let raw = r#"{
            "http_listen": "0.0.0.0:8080",
            "web": { "listen": "127.0.0.1:9001" },
            "rate_limit": { "requests_per_second": 10 },
            "threshold": 0
        }"#;
        let cfg: Config = serde_json::from_str(raw).unwrap();
        assert!(matches!(cfg.validate(), Err(ConfigError::Invalid(_))));
    }

    fn config_with_rule(rule: &str) -> Result<Config, serde_json::Error> {
        let raw = format!(
            r#"{{
                "http_listen": "0.0.0.0:8080",
                "web": {{ "listen": "127.0.0.1:9001" }},
                "rate_limit": {{ "requests_per_second": 10 }},
                "rules": [{rule}]
            }}"#
        );
        serde_json::from_str(&raw)
    }

    #[test]
    fn rejects_empty_rule_fields() {
        let cases = [
            r#"{ "id": "  ", "category": "xss", "kind": "literal", "pattern": "a", "score": 1 }"#,
            r#"{ "id": "r1", "category": "  ", "kind": "literal", "pattern": "a", "score": 1 }"#,
            r#"{ "id": "r1", "category": "xss", "kind": "literal", "pattern": " ", "score": 1 }"#,
            r#"{ "id": "r1", "category": "xss", "kind": "literal", "pattern": "a", "score": 0 }"#,
        ];
        for rule in cases {
            let cfg = config_with_rule(rule).unwrap();
            assert!(
                matches!(cfg.validate(), Err(ConfigError::Invalid(_))),
                "rule should fail validation: {rule}"
            );
        }
    }
}
