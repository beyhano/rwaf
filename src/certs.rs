use crate::state::{AppState, CertStatus, normalize_domain};
use arc_swap::ArcSwap;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertsError {
    CertPem(String),
    KeyPem(String),
    Expiry(String),
    Build(String),
    DuplicateDomain(String),
}

impl fmt::Display for CertsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CertsError::CertPem(msg) => write!(f, "invalid certificate PEM: {msg}"),
            CertsError::KeyPem(msg) => write!(f, "invalid private key PEM: {msg}"),
            CertsError::Expiry(msg) => write!(f, "failed to parse certificate expiry: {msg}"),
            CertsError::Build(msg) => write!(f, "failed to build certified key: {msg}"),
            CertsError::DuplicateDomain(domain) => {
                write!(f, "duplicate certificate domain '{domain}'")
            }
        }
    }
}

impl std::error::Error for CertsError {}

pub fn parse_cert_chain(cert_pem: &str) -> Result<Vec<CertificateDer<'static>>, CertsError> {
    let mut reader = cert_pem.as_bytes();
    let chain = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, std::io::Error>>()
        .map_err(|err| CertsError::CertPem(format!("failed to parse PEM blocks: {err}")))?;
    if chain.is_empty() {
        return Err(CertsError::CertPem(
            "no certificates found in PEM".to_string(),
        ));
    }
    Ok(chain)
}

pub fn parse_private_key(key_pem: &str) -> Result<PrivateKeyDer<'static>, CertsError> {
    let mut reader = key_pem.as_bytes();
    match rustls_pemfile::private_key(&mut reader) {
        Ok(Some(key)) => Ok(key),
        Ok(None) => Err(CertsError::KeyPem(
            "no private key found in PEM".to_string(),
        )),
        Err(err) => Err(CertsError::KeyPem(format!(
            "failed to parse PEM blocks: {err}"
        ))),
    }
}

pub fn parse_cert_expiry(cert_pem: &str) -> Result<i64, CertsError> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes())
        .map_err(|err| CertsError::Expiry(format!("failed to parse PEM: {err}")))?;
    let (_, cert) = x509_parser::parse_x509_certificate(&pem.contents)
        .map_err(|err| CertsError::Expiry(format!("failed to parse X.509 certificate: {err}")))?;
    Ok(cert.validity().not_after.timestamp())
}

pub fn build_certified_key(cert_pem: &str, key_pem: &str) -> Result<Arc<CertifiedKey>, CertsError> {
    let chain = parse_cert_chain(cert_pem)?;
    let key = parse_private_key(key_pem)?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|err| CertsError::Build(format!("unsupported private key: {err}")))?;
    Ok(Arc::new(CertifiedKey::new(chain, signing_key)))
}

#[derive(Debug, Default)]
pub struct CertStore {
    by_domain: HashMap<String, Arc<CertifiedKey>>,
}

impl CertStore {
    pub fn from_state(state: &AppState) -> Result<Self, CertsError> {
        let mut by_domain = HashMap::new();
        for record in &state.certificates {
            if record.status != CertStatus::Active {
                continue;
            }
            let certified_key = build_certified_key(&record.cert_pem, &record.key_pem)?;
            for domain in &record.domains {
                let normalized = normalize_domain(domain);
                if normalized.is_empty() {
                    continue;
                }
                match by_domain.entry(normalized) {
                    Entry::Occupied(entry) => {
                        return Err(CertsError::DuplicateDomain(entry.key().clone()));
                    }
                    Entry::Vacant(entry) => {
                        entry.insert(Arc::clone(&certified_key));
                    }
                }
            }
        }
        Ok(Self { by_domain })
    }

    pub fn get(&self, domain: &str) -> Option<Arc<CertifiedKey>> {
        let normalized = normalize_domain(domain);
        if normalized.is_empty() {
            return None;
        }
        self.by_domain.get(&normalized).cloned()
    }

    pub fn len(&self) -> usize {
        self.by_domain.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_domain.is_empty()
    }
}

pub struct DynamicCertResolver {
    store: Arc<ArcSwap<CertStore>>,
}

impl DynamicCertResolver {
    pub fn new(store: Arc<ArcSwap<CertStore>>) -> Self {
        Self { store }
    }

    pub fn resolve_name(&self, server_name: Option<&str>) -> Option<Arc<CertifiedKey>> {
        let name = server_name?;
        let normalized = normalize_domain(name);
        if normalized.is_empty() {
            return None;
        }
        self.store.load().get(&normalized)
    }
}

impl fmt::Debug for DynamicCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicCertResolver")
            .field("domains", &self.store.load().len())
            .finish()
    }
}

impl rustls::server::ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.resolve_name(hello.server_name())
    }
}

pub fn reload_cert_store(store: &ArcSwap<CertStore>, state: &AppState) -> Result<(), CertsError> {
    let new_store = CertStore::from_state(state)?;
    store.store(Arc::new(new_store));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{CertSource, CertificateRecord};
    use rcgen::{CertificateParams, KeyPair};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn generate_self_signed(domains: &[&str]) -> (String, String) {
        let key = KeyPair::generate().expect("generate test key pair");
        let params =
            CertificateParams::new(domains.iter().map(|d| d.to_string()).collect::<Vec<_>>())
                .expect("build certificate params");
        let cert = params.self_signed(&key).expect("sign self-signed cert");
        (cert.pem(), key.serialize_pem())
    }

    fn active_record(id: &str, domains: &[&str]) -> CertificateRecord {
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
        }
    }

    fn state_with(certificates: Vec<CertificateRecord>) -> AppState {
        AppState {
            certificates,
            ..AppState::default()
        }
    }

    #[test]
    fn parses_generated_cert_chain_and_private_key() {
        let (cert_pem, key_pem) = generate_self_signed(&["example.test"]);
        let chain = parse_cert_chain(&cert_pem).expect("parse cert chain");
        assert_eq!(chain.len(), 1);
        assert!(!chain[0].as_ref().is_empty());

        let key = parse_private_key(&key_pem).expect("parse private key");
        // The parsed key must be usable by rustls' ring provider.
        let signer = rustls::crypto::ring::sign::any_supported_type(&key);
        assert!(signer.is_ok());
    }

    #[test]
    fn parses_generated_cert_expiry() {
        let (cert_pem, _) = generate_self_signed(&["example.test"]);
        let expiry = parse_cert_expiry(&cert_pem).expect("parse expiry");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_secs() as i64;
        assert!(expiry > now, "expiry {expiry} should be after now {now}");
        // rcgen defaults to not_after 4096-01-01.
        assert_eq!(expiry, 67_090_118_400);
    }

    #[test]
    fn builds_certified_key_from_generated_material() {
        let (cert_pem, key_pem) = generate_self_signed(&["example.test"]);
        let certified = build_certified_key(&cert_pem, &key_pem).expect("build certified key");
        assert_eq!(certified.cert.len(), 1);
        assert!(certified.key.public_key().is_some());
    }

    #[test]
    fn rejects_invalid_cert_pem() {
        assert!(matches!(parse_cert_chain(""), Err(CertsError::CertPem(_))));
        assert!(matches!(
            parse_cert_chain("not a pem block"),
            Err(CertsError::CertPem(_))
        ));
        let bad = "-----BEGIN CERTIFICATE-----\n!!!notbase64!!!\n-----END CERTIFICATE-----\n";
        assert!(matches!(parse_cert_chain(bad), Err(CertsError::CertPem(_))));

        let (_, key_pem) = generate_self_signed(&["example.test"]);
        assert!(matches!(
            build_certified_key("invalid", &key_pem),
            Err(CertsError::CertPem(_))
        ));
    }

    #[test]
    fn rejects_invalid_private_key_pem() {
        assert!(matches!(parse_private_key(""), Err(CertsError::KeyPem(_))));
        assert!(matches!(
            parse_private_key("not a pem block"),
            Err(CertsError::KeyPem(_))
        ));
        let (cert_pem, _) = generate_self_signed(&["example.test"]);
        assert!(matches!(
            parse_private_key(&cert_pem),
            Err(CertsError::KeyPem(_))
        ));

        assert!(matches!(
            build_certified_key(&cert_pem, "invalid"),
            Err(CertsError::KeyPem(_))
        ));
    }

    #[test]
    fn rejects_invalid_expiry_input() {
        assert!(matches!(parse_cert_expiry(""), Err(CertsError::Expiry(_))));
        assert!(matches!(
            parse_cert_expiry("not a pem block"),
            Err(CertsError::Expiry(_))
        ));
        let bogus = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        assert!(matches!(
            parse_cert_expiry(bogus),
            Err(CertsError::Expiry(_))
        ));
    }

    #[test]
    fn cert_store_maps_normalized_domains_and_skips_inactive() {
        let record = active_record("cert-1", &["Example.TEST", "www.example.test"]);
        let state = state_with(vec![
            record,
            CertificateRecord {
                id: "pending".to_string(),
                domains: vec!["pending.test".to_string()],
                cert_pem: "invalid".to_string(),
                key_pem: "invalid".to_string(),
                source: CertSource::Acme,
                not_after_unix: None,
                status: CertStatus::Pending,
                last_error: None,
            },
            CertificateRecord {
                id: "error".to_string(),
                domains: vec!["error.test".to_string()],
                cert_pem: "invalid".to_string(),
                key_pem: "invalid".to_string(),
                source: CertSource::Acme,
                not_after_unix: None,
                status: CertStatus::Error,
                last_error: Some("failed".to_string()),
            },
        ]);

        let store = CertStore::from_state(&state).expect("build cert store");
        assert_eq!(store.len(), 2);
        assert!(!store.is_empty());
        assert!(store.get("example.test").is_some());
        assert!(store.get("EXAMPLE.TEST").is_some());
        assert!(store.get("example.test.").is_some());
        assert!(store.get("www.example.test").is_some());
        assert!(store.get("pending.test").is_none());
        assert!(store.get("error.test").is_none());
        assert!(store.get("").is_none());
        assert!(
            store.get("example.test").is_some_and(|a| Arc::ptr_eq(
                &a,
                &store.get("www.example.test").expect("www cert")
            ))
        );
    }

    #[test]
    fn cert_store_rejects_duplicate_domains_across_certs() {
        let state = state_with(vec![
            active_record("cert-1", &["example.test"]),
            active_record("cert-2", &["EXAMPLE.test."]),
        ]);
        assert!(matches!(
            CertStore::from_state(&state),
            Err(CertsError::DuplicateDomain(domain)) if domain == "example.test"
        ));
    }

    #[test]
    fn cert_store_rejects_duplicate_domains_within_one_cert() {
        let state = state_with(vec![active_record(
            "cert-1",
            &["example.test", "EXAMPLE.TEST."],
        )]);
        assert!(matches!(
            CertStore::from_state(&state),
            Err(CertsError::DuplicateDomain(domain)) if domain == "example.test"
        ));
    }

    #[test]
    fn cert_store_rejects_invalid_active_certificate() {
        let state = state_with(vec![CertificateRecord {
            id: "bad".to_string(),
            domains: vec!["bad.test".to_string()],
            cert_pem: "invalid".to_string(),
            key_pem: "invalid".to_string(),
            source: CertSource::Custom,
            not_after_unix: None,
            status: CertStatus::Active,
            last_error: None,
        }]);
        assert!(matches!(
            CertStore::from_state(&state),
            Err(CertsError::CertPem(_))
        ));
    }

    #[test]
    fn resolver_resolves_known_names_and_fails_closed() {
        let state = state_with(vec![active_record("cert-1", &["example.test"])]);
        let store = Arc::new(ArcSwap::from_pointee(
            CertStore::from_state(&state).expect("build cert store"),
        ));
        let resolver = DynamicCertResolver::new(store);

        assert!(resolver.resolve_name(Some("example.test")).is_some());
        assert!(resolver.resolve_name(Some("EXAMPLE.TEST")).is_some());
        assert!(resolver.resolve_name(Some("example.test.")).is_some());
        assert!(resolver.resolve_name(Some("unknown.test")).is_none());
        assert!(resolver.resolve_name(None).is_none());
        assert!(resolver.resolve_name(Some("")).is_none());
        assert!(resolver.resolve_name(Some("   ")).is_none());
        assert!(format!("{resolver:?}").contains("DynamicCertResolver"));
    }

    #[test]
    fn reload_replaces_store_and_failed_reload_keeps_old_store() {
        let store = Arc::new(ArcSwap::from_pointee(CertStore::default()));
        let resolver = DynamicCertResolver::new(Arc::clone(&store));

        let first = state_with(vec![active_record("cert-1", &["old.test"])]);
        reload_cert_store(&store, &first).expect("first reload");
        assert!(resolver.resolve_name(Some("old.test")).is_some());

        let second = state_with(vec![active_record("cert-2", &["new.test"])]);
        reload_cert_store(&store, &second).expect("second reload");
        assert!(resolver.resolve_name(Some("old.test")).is_none());
        assert!(resolver.resolve_name(Some("new.test")).is_some());

        let bad = state_with(vec![CertificateRecord {
            id: "bad".to_string(),
            domains: vec!["bad.test".to_string()],
            cert_pem: "invalid".to_string(),
            key_pem: "invalid".to_string(),
            source: CertSource::Custom,
            not_after_unix: None,
            status: CertStatus::Active,
            last_error: None,
        }]);
        assert!(matches!(
            reload_cert_store(&store, &bad),
            Err(CertsError::CertPem(_))
        ));
        assert!(resolver.resolve_name(Some("new.test")).is_some());
        assert!(resolver.resolve_name(Some("bad.test")).is_none());
    }
}
