use crate::state::{AppState, UpstreamScheme, normalize_domain};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct HostRoute {
    pub host_id: String,
    pub domains: Vec<String>,
    pub scheme: UpstreamScheme,
    pub upstream_host: String,
    pub upstream_port: u16,
    pub certificate_id: Option<String>,
    pub waf_enabled: bool,
}

#[derive(Debug, Default)]
pub struct RouteTable {
    by_domain: HashMap<String, Arc<HostRoute>>,
}

impl RouteTable {
    /// Builds the lookup table from the persisted hosts. Domains are normalized
    /// (trimmed, lowercased, trailing dots stripped). When the same normalized
    /// domain appears more than once, the first host wins; state validation
    /// normally rejects duplicate domains before this point.
    pub fn from_state(state: &AppState) -> Self {
        let mut by_domain = HashMap::new();
        for host in &state.hosts {
            if !host.enabled {
                continue;
            }
            let route = Arc::new(HostRoute {
                host_id: host.id.clone(),
                domains: host
                    .domains
                    .iter()
                    .map(|domain| normalize_domain(domain))
                    .collect(),
                scheme: host.scheme,
                upstream_host: host.upstream_host.clone(),
                upstream_port: host.upstream_port,
                certificate_id: host.certificate_id.clone(),
                waf_enabled: host.waf_enabled,
            });
            for domain in &host.domains {
                let normalized = normalize_domain(domain);
                if normalized.is_empty() {
                    continue;
                }
                by_domain
                    .entry(normalized)
                    .or_insert_with(|| Arc::clone(&route));
            }
        }
        Self { by_domain }
    }

    /// Exact, case-insensitive lookup after normalizing the input domain.
    pub fn lookup(&self, domain: &str) -> Option<Arc<HostRoute>> {
        let normalized = normalize_domain(domain);
        if normalized.is_empty() {
            return None;
        }
        self.by_domain.get(&normalized).cloned()
    }

    /// Looks up a raw `Host` header value. Surrounding whitespace is trimmed
    /// and a trailing `:<digits>` port is stripped before lookup. IPv6 literal
    /// hosts with brackets are not supported.
    pub fn lookup_host_header(&self, host_header: &str) -> Option<Arc<HostRoute>> {
        let trimmed = host_header.trim();
        let host = match trimmed.rsplit_once(':') {
            Some((host, port))
                if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                host
            }
            _ => trimmed,
        };
        self.lookup(host)
    }

    pub fn is_empty(&self) -> bool {
        self.by_domain.is_empty()
    }

    pub fn len(&self) -> usize {
        self.by_domain.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{CertSource, CertStatus, CertificateRecord, ProxyHost};

    fn host(
        id: &str,
        domains: &[&str],
        scheme: UpstreamScheme,
        upstream_host: &str,
        upstream_port: u16,
        waf_enabled: bool,
    ) -> ProxyHost {
        ProxyHost {
            id: id.to_string(),
            domains: domains.iter().map(|domain| (*domain).to_string()).collect(),
            scheme,
            upstream_host: upstream_host.to_string(),
            upstream_port,
            certificate_id: Some("cert-1".to_string()),
            waf_enabled,
            enabled: true,
        }
    }

    fn state_with(hosts: Vec<ProxyHost>) -> AppState {
        AppState {
            admin: None,
            hosts,
            certificates: vec![CertificateRecord {
                id: "cert-1".to_string(),
                domains: vec!["example.com".to_string()],
                cert_pem: "cert".to_string(),
                key_pem: "key".to_string(),
                source: CertSource::Custom,
                not_after_unix: None,
                status: CertStatus::Active,
                last_error: None,
            }],
            settings: Default::default(),
            acme_account: None,
        }
    }

    #[test]
    fn from_state_maps_normalized_domains_and_preserves_fields() {
        let state = state_with(vec![host(
            "host-1",
            &["Example.COM.", "WWW.example.com"],
            UpstreamScheme::Https,
            "backend.internal",
            8443,
            false,
        )]);
        let table = RouteTable::from_state(&state);
        assert_eq!(table.len(), 2);
        assert!(!table.is_empty());

        let route = table.lookup("example.com").expect("route exists");
        assert_eq!(route.host_id, "host-1");
        assert_eq!(route.domains, vec!["example.com", "www.example.com"]);
        assert_eq!(route.scheme, UpstreamScheme::Https);
        assert_eq!(route.upstream_host, "backend.internal");
        assert_eq!(route.upstream_port, 8443);
        assert_eq!(route.certificate_id.as_deref(), Some("cert-1"));
        assert!(!route.waf_enabled);

        let www = table.lookup("www.example.com").expect("www route exists");
        assert!(Arc::ptr_eq(&route, &www));
    }

    #[test]
    fn lookup_is_case_insensitive_and_accepts_trailing_dot() {
        let state = state_with(vec![host(
            "host-1",
            &["example.com"],
            UpstreamScheme::Http,
            "127.0.0.1",
            8080,
            true,
        )]);
        let table = RouteTable::from_state(&state);
        assert!(table.lookup("EXAMPLE.COM").is_some());
        assert!(table.lookup("example.com.").is_some());
        assert!(table.lookup("  Example.Com. ").is_some());
    }

    #[test]
    fn lookup_host_header_strips_port() {
        let state = state_with(vec![host(
            "host-1",
            &["example.com"],
            UpstreamScheme::Http,
            "127.0.0.1",
            8080,
            true,
        )]);
        let table = RouteTable::from_state(&state);
        assert!(table.lookup_host_header("example.com:8080").is_some());
        assert!(table.lookup_host_header("  Example.COM:443 ").is_some());
        assert!(table.lookup_host_header("example.com").is_some());
        assert!(table.lookup_host_header("example.com:").is_none());
        assert!(table.lookup_host_header("example.com:abc").is_none());
        assert!(table.lookup_host_header("unknown.example:8080").is_none());
    }

    #[test]
    fn unknown_domain_and_empty_table_return_none() {
        let empty = RouteTable::default();
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert!(empty.lookup("example.com").is_none());
        assert!(empty.lookup_host_header("example.com:80").is_none());

        let state = state_with(vec![host(
            "host-1",
            &["example.com"],
            UpstreamScheme::Http,
            "127.0.0.1",
            8080,
            true,
        )]);
        let table = RouteTable::from_state(&state);
        assert!(table.lookup("other.example.com").is_none());
        assert!(table.lookup("").is_none());
    }

    #[test]
    fn disabled_hosts_are_not_routed() {
        let mut disabled = host(
            "host-disabled",
            &["disabled.example.com"],
            UpstreamScheme::Http,
            "127.0.0.1",
            8080,
            true,
        );
        disabled.enabled = false;
        let state = state_with(vec![
            disabled,
            host(
                "host-enabled",
                &["enabled.example.com"],
                UpstreamScheme::Http,
                "127.0.0.1",
                8080,
                true,
            ),
        ]);
        let table = RouteTable::from_state(&state);
        assert!(table.lookup("disabled.example.com").is_none());
        assert!(table.lookup("enabled.example.com").is_some());
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn duplicate_domain_keeps_first_host() {
        let state = state_with(vec![
            host(
                "host-first",
                &["example.com"],
                UpstreamScheme::Http,
                "127.0.0.1",
                8080,
                true,
            ),
            host(
                "host-second",
                &["EXAMPLE.com."],
                UpstreamScheme::Https,
                "127.0.0.1",
                8443,
                false,
            ),
        ]);
        let table = RouteTable::from_state(&state);
        assert_eq!(table.len(), 1);
        let route = table.lookup("example.com").expect("route exists");
        assert_eq!(route.host_id, "host-first");
    }
}
