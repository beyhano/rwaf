use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub http_listen: Option<SocketAddr>,
    #[serde(default)]
    pub https: Option<HttpsConfig>,
    pub web: WebConfig,
    pub admin: AdminConfig,
    pub storage: StorageConfig,
    #[serde(default)]
    pub acme: Option<AcmeConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpsConfig {
    pub listen: SocketAddr,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebConfig {
    pub listen: SocketAddr,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    pub listen: SocketAddr,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    pub backend: StorageBackend,
    pub path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StorageBackend {
    Json,
    Redb,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    pub email: String,
    #[serde(default)]
    pub directory_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RuleConfig {
    pub id: String,
    pub category: String,
    pub kind: RuleKind,
    #[serde(default)]
    pub target: RuleTarget,
    pub pattern: String,
    pub score: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleKind {
    Literal,
    Regex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleTarget {
    #[default]
    Any,
    Path,
    Query,
    Headers,
    UserAgent,
    Referer,
    Cookie,
    Body,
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
        if self.storage.path.as_os_str().is_empty() {
            return Err(ConfigError::Invalid(
                "storage.path must not be empty".to_string(),
            ));
        }
        if let Some(acme) = &self.acme {
            if self.http_listen.is_none() {
                return Err(ConfigError::Invalid(
                    "acme HTTP-01 requires http_listen".to_string(),
                ));
            }
            if acme.email.trim().is_empty() {
                return Err(ConfigError::Invalid(
                    "acme.email must not be empty when acme is configured".to_string(),
                ));
            }
            if let Some(directory_url) = &acme.directory_url {
                let directory_url = directory_url.trim();
                if directory_url.is_empty() {
                    return Err(ConfigError::Invalid(
                        "acme.directory_url must not be empty when set".to_string(),
                    ));
                }
                if !(directory_url.starts_with("https://") || directory_url.starts_with("http://"))
                {
                    return Err(ConfigError::Invalid(
                        "acme.directory_url must start with https:// or http://".to_string(),
                    ));
                }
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
            "admin": { "listen": "127.0.0.1:9090" },
            "storage": { "backend": "json", "path": "data/state.json" },
            "acme": {
                "email": "admin@example.com",
                "directory_url": "https://acme-v02.api.letsencrypt.org/directory"
            }
        }"#
    }

    #[test]
    fn parses_valid_config() {
        let cfg: Config = serde_json::from_str(sample_json()).unwrap();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.http_listen.map(|addr| addr.port()), Some(8080));
        assert_eq!(cfg.web.listen.port(), 9001);
        assert_eq!(cfg.admin.listen.port(), 9090);
        assert!(cfg.https.is_none());
        assert_eq!(cfg.storage.backend, StorageBackend::Json);
        assert_eq!(cfg.storage.path, PathBuf::from("data/state.json"));
        let acme = cfg.acme.expect("acme configured");
        assert_eq!(acme.email, "admin@example.com");
        assert_eq!(
            acme.directory_url.as_deref(),
            Some("https://acme-v02.api.letsencrypt.org/directory")
        );
    }

    #[test]
    fn applies_optional_defaults() {
        let raw = r#"{
            "https": { "listen": "0.0.0.0:8443" },
            "web": { "listen": "127.0.0.1:9001" },
            "admin": { "listen": "127.0.0.1:9090" },
            "storage": { "backend": "redb", "path": "data/state.redb" }
        }"#;
        let cfg: Config = serde_json::from_str(raw).unwrap();
        assert!(cfg.http_listen.is_none());
        assert!(cfg.https.is_some());
        assert!(cfg.acme.is_none());
        assert_eq!(cfg.storage.backend, StorageBackend::Redb);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn rejects_no_public_listener() {
        let raw = r#"{
            "web": { "listen": "127.0.0.1:9001" },
            "admin": { "listen": "127.0.0.1:9090" },
            "storage": { "backend": "json", "path": "data/state.json" }
        }"#;
        let cfg: Config = serde_json::from_str(raw).unwrap();
        assert!(matches!(cfg.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn allows_non_loopback_web_and_admin_listen() {
        let raw = r#"{
            "http_listen": "0.0.0.0:8080",
            "web": { "listen": "0.0.0.0:9001" },
            "admin": { "listen": "0.0.0.0:9090" },
            "storage": { "backend": "json", "path": "data/state.json" }
        }"#;
        let cfg: Config = serde_json::from_str(raw).unwrap();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.web.listen.to_string(), "0.0.0.0:9001");
        assert_eq!(cfg.admin.listen.to_string(), "0.0.0.0:9090");
    }

    #[test]
    fn rejects_empty_storage_path() {
        let raw = r#"{
            "http_listen": "0.0.0.0:8080",
            "web": { "listen": "127.0.0.1:9001" },
            "admin": { "listen": "127.0.0.1:9090" },
            "storage": { "backend": "json", "path": "" }
        }"#;
        let cfg: Config = serde_json::from_str(raw).unwrap();
        assert!(matches!(cfg.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_empty_acme_email() {
        let raw = r#"{
            "http_listen": "0.0.0.0:8080",
            "web": { "listen": "127.0.0.1:9001" },
            "admin": { "listen": "127.0.0.1:9090" },
            "storage": { "backend": "json", "path": "data/state.json" },
            "acme": { "email": "   " }
        }"#;
        let cfg: Config = serde_json::from_str(raw).unwrap();
        assert!(matches!(cfg.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_empty_acme_directory_url() {
        let raw = r#"{
            "http_listen": "0.0.0.0:8080",
            "web": { "listen": "127.0.0.1:9001" },
            "admin": { "listen": "127.0.0.1:9090" },
            "storage": { "backend": "json", "path": "data/state.json" },
            "acme": { "email": "admin@example.com", "directory_url": " " }
        }"#;
        let cfg: Config = serde_json::from_str(raw).unwrap();
        assert!(matches!(cfg.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_acme_without_http_listener() {
        let raw = r#"{
            "https": { "listen": "0.0.0.0:8443" },
            "web": { "listen": "127.0.0.1:9001" },
            "admin": { "listen": "127.0.0.1:9090" },
            "storage": { "backend": "json", "path": "data/state.json" },
            "acme": { "email": "admin@example.com" }
        }"#;
        let cfg: Config = serde_json::from_str(raw).unwrap();
        assert!(matches!(cfg.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_acme_directory_url_without_http_scheme() {
        let raw = r#"{
            "http_listen": "0.0.0.0:8080",
            "web": { "listen": "127.0.0.1:9001" },
            "admin": { "listen": "127.0.0.1:9090" },
            "storage": { "backend": "json", "path": "data/state.json" },
            "acme": { "email": "admin@example.com", "directory_url": "ftp://example.com/directory" }
        }"#;
        let cfg: Config = serde_json::from_str(raw).unwrap();
        assert!(matches!(cfg.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_unknown_config_field() {
        let top_level = r#"{
            "http_listen": "0.0.0.0:8080",
            "web": { "listen": "127.0.0.1:9001" },
            "admin": { "listen": "127.0.0.1:9090" },
            "storage": { "backend": "json", "path": "data/state.json" },
            "threshold": 10
        }"#;
        assert!(serde_json::from_str::<Config>(top_level).is_err());

        let nested_storage = r#"{
            "http_listen": "0.0.0.0:8080",
            "web": { "listen": "127.0.0.1:9001" },
            "admin": { "listen": "127.0.0.1:9090" },
            "storage": { "backend": "json", "path": "data/state.json", "extra": true }
        }"#;
        assert!(serde_json::from_str::<Config>(nested_storage).is_err());

        let nested_web = r#"{
            "http_listen": "0.0.0.0:8080",
            "web": { "listen": "127.0.0.1:9001", "extra": true },
            "admin": { "listen": "127.0.0.1:9090" },
            "storage": { "backend": "json", "path": "data/state.json" }
        }"#;
        assert!(serde_json::from_str::<Config>(nested_web).is_err());

        let nested_acme = r#"{
            "http_listen": "0.0.0.0:8080",
            "web": { "listen": "127.0.0.1:9001" },
            "admin": { "listen": "127.0.0.1:9090" },
            "storage": { "backend": "json", "path": "data/state.json" },
            "acme": { "email": "admin@example.com", "extra": true }
        }"#;
        assert!(serde_json::from_str::<Config>(nested_acme).is_err());
    }

    #[test]
    fn rejects_invalid_storage_backend() {
        let raw = r#"{
            "http_listen": "0.0.0.0:8080",
            "web": { "listen": "127.0.0.1:9001" },
            "admin": { "listen": "127.0.0.1:9090" },
            "storage": { "backend": "sqlite", "path": "data/state.db" }
        }"#;
        assert!(serde_json::from_str::<Config>(raw).is_err());
    }

    #[test]
    fn missing_file_returns_io_error() {
        let err = Config::load(Path::new("/nonexistent/rwaf-config.json")).unwrap_err();
        assert!(matches!(err, ConfigError::Io(_)));
    }

    #[test]
    fn config_example_is_valid() {
        let cfg: Config = serde_json::from_str(include_str!("../config.example.json")).unwrap();
        assert!(cfg.validate().is_ok());
    }
}
