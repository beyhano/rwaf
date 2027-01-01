// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::state::GeoIpSettings;
use arc_swap::ArcSwap;
use maxminddb::geoip2::Country;
use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoIpAction {
    Allow,
    Block,
    Challenge,
}

#[derive(Debug)]
pub struct GeoIpError {
    pub message: String,
}

impl GeoIpError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for GeoIpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "geoip error: {}", self.message)
    }
}

impl std::error::Error for GeoIpError {}

pub struct GeoIpDb {
    reader: Option<maxminddb::Reader<Vec<u8>>>,
    #[cfg(test)]
    overrides: Option<std::collections::HashMap<IpAddr, String>>,
}

impl GeoIpDb {
    pub fn empty() -> Self {
        Self {
            reader: None,
            #[cfg(test)]
            overrides: None,
        }
    }

    pub fn open_file(path: &Path) -> Result<Self, GeoIpError> {
        let reader = maxminddb::Reader::open_readfile(path).map_err(|err| {
            GeoIpError::new(format!("failed to load mmdb '{}': {err}", path.display()))
        })?;
        Ok(Self {
            reader: Some(reader),
            #[cfg(test)]
            overrides: None,
        })
    }

    #[cfg(test)]
    pub fn with_overrides(map: std::collections::HashMap<IpAddr, String>) -> Self {
        Self {
            reader: None,
            overrides: Some(map),
        }
    }

    pub fn is_loaded(&self) -> bool {
        #[cfg(test)]
        if self.overrides.is_some() {
            return true;
        }
        self.reader.is_some()
    }

    /// Resolves the ISO 3166-1 alpha-2 country code (uppercased) for `ip`.
    pub fn lookup_country(&self, ip: IpAddr) -> Option<String> {
        #[cfg(test)]
        if let Some(overrides) = &self.overrides {
            return overrides.get(&ip).map(|code| code.to_ascii_uppercase());
        }
        let reader = self.reader.as_ref()?;
        let lookup = reader.lookup(ip).ok()?;
        let record = lookup.decode::<Country<'_>>().ok()??;
        record
            .country
            .iso_code
            .or(record.registered_country.iso_code)
            .map(|code| code.to_ascii_uppercase())
    }
}

#[derive(Debug, Default)]
pub struct GeoIpPolicy {
    blocked: HashSet<String>,
    allowed: HashSet<String>,
    challenge: HashSet<String>,
}

impl GeoIpPolicy {
    pub fn from_settings(settings: &GeoIpSettings) -> Self {
        let normalize = |list: &[String]| -> HashSet<String> {
            list.iter()
                .map(|code| code.trim().to_ascii_uppercase())
                .filter(|code| code.len() == 2)
                .collect()
        };
        Self {
            blocked: normalize(&settings.blocked_countries),
            allowed: normalize(&settings.allowed_countries),
            challenge: normalize(&settings.challenge_countries),
        }
    }

    pub fn is_active(&self) -> bool {
        !(self.blocked.is_empty() && self.allowed.is_empty() && self.challenge.is_empty())
    }

    /// Evaluates GeoIP policy for a resolved country code.
    /// Precedence: allowlist enforcement (when non-empty) -> blocklist -> challenge -> allow.
    pub fn evaluate(&self, country: Option<&str>) -> GeoIpAction {
        if !self.is_active() {
            return GeoIpAction::Allow;
        }
        if !self.allowed.is_empty() && !country.is_some_and(|code| self.allowed.contains(code)) {
            return GeoIpAction::Block;
        }
        if country.is_some_and(|code| self.blocked.contains(code)) {
            return GeoIpAction::Block;
        }
        if country.is_some_and(|code| self.challenge.contains(code)) {
            return GeoIpAction::Challenge;
        }
        GeoIpAction::Allow
    }
}

pub struct DynamicGeoIp {
    db: ArcSwap<GeoIpDb>,
    db_path: Option<PathBuf>,
    policy: ArcSwap<GeoIpPolicy>,
}

impl DynamicGeoIp {
    pub fn new(db: GeoIpDb, settings: &GeoIpSettings) -> Self {
        Self::new_with_path(db, None, settings)
    }

    pub fn new_with_path(db: GeoIpDb, db_path: Option<PathBuf>, settings: &GeoIpSettings) -> Self {
        Self {
            db: ArcSwap::from_pointee(db),
            db_path,
            policy: ArcSwap::from_pointee(GeoIpPolicy::from_settings(settings)),
        }
    }

    pub fn db_path(&self) -> Option<&Path> {
        self.db_path.as_deref()
    }

    pub fn is_loaded(&self) -> bool {
        self.db.load().is_loaded()
    }

    pub fn evaluate(&self, ip: IpAddr) -> (Option<String>, GeoIpAction) {
        let policy = self.policy.load();
        let db = self.db.load();
        if !policy.is_active() || !db.is_loaded() {
            return (None, GeoIpAction::Allow);
        }
        let country = db.lookup_country(ip);
        let action = policy.evaluate(country.as_deref());
        (country, action)
    }

    pub fn replace_policy(&self, settings: &GeoIpSettings) {
        self.policy
            .store(Arc::new(GeoIpPolicy::from_settings(settings)));
    }

    /// Hot-reloads the configured MaxMind `.mmdb` file atomically. Preserves
    /// the previously loaded database if reopening fails.
    pub fn reload_db(&self) -> Result<bool, GeoIpError> {
        let Some(path) = self.db_path.as_deref() else {
            return Ok(false);
        };
        let next = GeoIpDb::open_file(path)?;
        self.db.store(Arc::new(next));
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn policy_precedence_allow_block_challenge() {
        let empty = GeoIpPolicy::from_settings(&GeoIpSettings::default());
        assert!(!empty.is_active());
        assert_eq!(empty.evaluate(Some("US")), GeoIpAction::Allow);
        assert_eq!(empty.evaluate(None), GeoIpAction::Allow);

        let blocked_policy = GeoIpPolicy::from_settings(&GeoIpSettings {
            blocked_countries: vec!["kp".to_string()],
            allowed_countries: Vec::new(),
            challenge_countries: vec!["us".to_string(), "kp".to_string()],
        });
        assert_eq!(blocked_policy.evaluate(Some("KP")), GeoIpAction::Block);
        assert_eq!(blocked_policy.evaluate(Some("US")), GeoIpAction::Challenge);
        assert_eq!(blocked_policy.evaluate(Some("TR")), GeoIpAction::Allow);
        assert_eq!(blocked_policy.evaluate(None), GeoIpAction::Allow);

        let allowlist_policy = GeoIpPolicy::from_settings(&GeoIpSettings {
            blocked_countries: vec!["de".to_string()],
            allowed_countries: vec!["tr".to_string(), "de".to_string()],
            challenge_countries: vec!["tr".to_string()],
        });
        assert_eq!(allowlist_policy.evaluate(Some("US")), GeoIpAction::Block);
        assert_eq!(allowlist_policy.evaluate(None), GeoIpAction::Block);
        assert_eq!(allowlist_policy.evaluate(Some("DE")), GeoIpAction::Block);
        assert_eq!(
            allowlist_policy.evaluate(Some("TR")),
            GeoIpAction::Challenge
        );
    }

    #[test]
    fn dynamic_geoip_evaluates_and_replaces_policy_live() {
        let mut map = HashMap::new();
        let tr_ip: IpAddr = "198.51.100.1".parse().unwrap();
        let us_ip: IpAddr = "203.0.113.5".parse().unwrap();
        map.insert(tr_ip, "tr".to_string());
        map.insert(us_ip, "us".to_string());

        let geo = DynamicGeoIp::new(GeoIpDb::with_overrides(map), &GeoIpSettings::default());
        assert!(geo.is_loaded());
        assert_eq!(geo.evaluate(us_ip), (None, GeoIpAction::Allow));

        geo.replace_policy(&GeoIpSettings {
            blocked_countries: vec!["US".to_string()],
            allowed_countries: Vec::new(),
            challenge_countries: vec!["TR".to_string()],
        });
        assert_eq!(
            geo.evaluate(us_ip),
            (Some("US".to_string()), GeoIpAction::Block)
        );
        assert_eq!(
            geo.evaluate(tr_ip),
            (Some("TR".to_string()), GeoIpAction::Challenge)
        );
    }

    #[test]
    fn open_file_returns_error_on_missing_db() {
        let err = GeoIpDb::open_file(Path::new("/nonexistent/GeoLite2-Country.mmdb"));
        assert!(err.is_err());
    }

    #[test]
    fn reload_db_handles_missing_path_and_preserves_old_db_on_error() {
        let no_path = DynamicGeoIp::new(GeoIpDb::empty(), &GeoIpSettings::default());
        assert!(!no_path.reload_db().unwrap());

        let mut map = HashMap::new();
        let tr_ip: IpAddr = "198.51.100.7".parse().unwrap();
        map.insert(tr_ip, "TR".to_string());
        let geo = DynamicGeoIp::new_with_path(
            GeoIpDb::with_overrides(map),
            Some(PathBuf::from("/nonexistent/broken.mmdb")),
            &GeoIpSettings {
                blocked_countries: vec!["TR".to_string()],
                ..Default::default()
            },
        );
        assert!(geo.reload_db().is_err());
        assert_eq!(
            geo.evaluate(tr_ip),
            (Some("TR".to_string()), GeoIpAction::Block)
        );
    }
}
