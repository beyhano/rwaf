// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::state::{AppState, CertStatus, UpstreamTlsConfig, normalize_domain};
use arc_swap::ArcSwap;
use pingora::protocols::tls::CaType;
use pingora::utils::tls::{CertKey, WrappedX509, parse_x509};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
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

pub fn parse_cert_domains(cert_pem: &str) -> Result<Vec<String>, CertsError> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes())
        .map_err(|err| CertsError::CertPem(format!("failed to parse PEM: {err}")))?;
    let (_, cert) = x509_parser::parse_x509_certificate(&pem.contents)
        .map_err(|err| CertsError::CertPem(format!("failed to parse X.509 certificate: {err}")))?;
    let Some(extension) = cert
        .subject_alternative_name()
        .map_err(|err| CertsError::CertPem(format!("failed to parse subjectAltName: {err}")))?
    else {
        return Ok(Vec::new());
    };
    let mut domains = Vec::new();
    for name in &extension.value.general_names {
        if let x509_parser::extensions::GeneralName::DNSName(dns) = name {
            let normalized = normalize_domain(dns);
            if !normalized.is_empty() && !domains.contains(&normalized) {
                domains.push(normalized);
            }
        }
    }
    Ok(domains)
}

/// Returns true when `domain` is covered by one of `patterns` under exact
/// normalized matching or a single-prefix wildcard (`*.example.com`).
pub fn domain_covered(patterns: &[String], domain: &str) -> bool {
    let normalized_domain = normalize_domain(domain);
    if normalized_domain.is_empty() {
        return false;
    }
    patterns.iter().any(|pattern| {
        let normalized_pattern = normalize_domain(pattern);
        if normalized_pattern.is_empty() {
            return false;
        }
        if normalized_pattern == normalized_domain {
            return true;
        }
        let Some(suffix) = normalized_pattern.strip_prefix("*.") else {
            return false;
        };
        if suffix.is_empty() {
            return false;
        }
        let marker = format!(".{suffix}");
        let Some(prefix) = normalized_domain.strip_suffix(&marker) else {
            return false;
        };
        !prefix.is_empty()
            && !prefix.starts_with('.')
            && !prefix.ends_with('.')
            && !prefix.contains('.')
    })
}

pub fn build_certified_key(cert_pem: &str, key_pem: &str) -> Result<Arc<CertifiedKey>, CertsError> {
    let chain = parse_cert_chain(cert_pem)?;
    let key = parse_private_key(key_pem)?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|err| CertsError::Build(format!("unsupported private key: {err}")))?;
    let certified_key = CertifiedKey::new(chain, signing_key);
    certified_key.keys_match().map_err(|err| {
        CertsError::Build(format!("certificate and private key do not match: {err}"))
    })?;
    Ok(Arc::new(certified_key))
}

#[derive(Debug, Clone)]
pub struct CompiledUpstreamTls {
    pub sni: Option<String>,
    pub ca: Option<Arc<CaType>>,
    pub client_cert_key: Option<Arc<CertKey>>,
    pub insecure_skip_verify: bool,
}

/// Parses and validates a PEM CA bundle for upstream TLS verification before
/// wrapping into Pingora's `CaType` so malformed DER never panics.
pub fn parse_upstream_ca_bundle(ca_pem: &str) -> Result<Arc<CaType>, CertsError> {
    let chain = parse_cert_chain(ca_pem)?;
    let mut root_store = RootCertStore::empty();
    let mut wrapped = Vec::with_capacity(chain.len());
    for cert in chain {
        x509_parser::parse_x509_certificate(cert.as_ref()).map_err(|err| {
            CertsError::CertPem(format!("invalid X.509 CA certificate DER: {err}"))
        })?;
        root_store.add(cert.clone()).map_err(|err| {
            CertsError::CertPem(format!("failed to add CA certificate to root store: {err}"))
        })?;
        wrapped.push(WrappedX509::new(cert.as_ref().to_vec(), parse_x509));
    }
    Ok(Arc::from(wrapped.into_boxed_slice()))
}

/// Parses, verifies key match, and validates DER encoding for an upstream mTLS
/// client certificate and private key before constructing Pingora's `CertKey`.
pub fn build_upstream_client_cert_key(
    cert_pem: &str,
    key_pem: &str,
) -> Result<Arc<CertKey>, CertsError> {
    let _ = build_certified_key(cert_pem, key_pem)?;
    let chain = parse_cert_chain(cert_pem)?;
    let mut cert_ders = Vec::with_capacity(chain.len());
    for cert in chain {
        x509_parser::parse_x509_certificate(cert.as_ref()).map_err(|err| {
            CertsError::CertPem(format!("invalid X.509 client certificate DER: {err}"))
        })?;
        cert_ders.push(cert.as_ref().to_vec());
    }
    let key_der = parse_private_key(key_pem)?.secret_der().to_vec();
    if PrivateKeyDer::try_from(key_der.clone()).is_err() {
        return Err(CertsError::KeyPem(
            "unsupported or invalid client private key DER format".to_string(),
        ));
    }
    Ok(Arc::new(CertKey::new(cert_ders, key_der)))
}

/// Compiles optional upstream TLS/mTLS settings into runtime Pingora/rustls types.
pub fn compile_upstream_tls(cfg: &UpstreamTlsConfig) -> Result<CompiledUpstreamTls, CertsError> {
    let sni = cfg
        .sni
        .as_deref()
        .map(normalize_domain)
        .filter(|s| !s.is_empty());
    let ca = match cfg
        .ca_pem
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(pem) => Some(parse_upstream_ca_bundle(pem)?),
        None => None,
    };
    let cert_pem = cfg
        .client_cert_pem
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let key_pem = cfg
        .client_key_pem
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let client_cert_key = match (cert_pem, key_pem) {
        (Some(cert), Some(key)) => Some(build_upstream_client_cert_key(cert, key)?),
        (None, None) => None,
        _ => {
            return Err(CertsError::Build(
                "both client_cert_pem and client_key_pem are required for mTLS".to_string(),
            ));
        }
    };
    Ok(CompiledUpstreamTls {
        sni,
        ca,
        client_cert_key,
        insecure_skip_verify: cfg.insecure_skip_verify,
    })
}

/// Explicitly insecure certificate verifier used only when a host/path sets
/// `insecure_skip_verify = true`. Hostname and chain validation are skipped,
/// while TLS handshake signature verification still uses the ring provider.
#[derive(Debug)]
struct InsecureServerCertVerifier {
    supported_algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for InsecureServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

/// Builds a rustls client configuration for HTTP health probes against HTTPS
/// upstreams. Uses the configured custom CA when present, otherwise the
/// bundled webpki roots, and presents the configured mTLS client certificate
/// when both certificate and key are set.
// rustls 0.23.49 deprecates the ring default provider constructor in favor of
// post-quantum providers, but ring remains the project's pure-Rust provider and
// this is the only public constructor for it.
#[allow(deprecated)]
pub fn build_health_tls_config(
    tls_cfg: Option<&UpstreamTlsConfig>,
) -> Result<Arc<ClientConfig>, CertsError> {
    let mut roots = RootCertStore::empty();
    let ca_pem = tls_cfg
        .and_then(|cfg| cfg.ca_pem.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match ca_pem {
        Some(pem) => {
            for cert in parse_cert_chain(pem)? {
                roots.add(cert).map_err(|err| {
                    CertsError::CertPem(format!(
                        "failed to add CA certificate to root store: {err}"
                    ))
                })?;
            }
        }
        None => {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
    }
    let provider = rustls::crypto::ring::default_provider();
    let supported_algs = provider.signature_verification_algorithms;
    let base = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| CertsError::Build(format!("failed to build TLS client config: {err}")))?;
    let builder = if tls_cfg.is_some_and(|cfg| cfg.insecure_skip_verify) {
        base.dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureServerCertVerifier {
                supported_algs,
            }))
    } else {
        base.with_root_certificates(roots)
    };
    let cert_pem = tls_cfg
        .and_then(|cfg| cfg.client_cert_pem.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let key_pem = tls_cfg
        .and_then(|cfg| cfg.client_key_pem.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let config = match (cert_pem, key_pem) {
        (Some(cert), Some(key)) => {
            let chain = parse_cert_chain(cert)?;
            let key = parse_private_key(key)?;
            builder.with_client_auth_cert(chain, key).map_err(|err| {
                CertsError::Build(format!("failed to set mTLS client cert: {err}"))
            })?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => {
            return Err(CertsError::Build(
                "both client_cert_pem and client_key_pem are required for mTLS".to_string(),
            ));
        }
    };
    Ok(Arc::new(config))
}

#[derive(Debug, Default)]
pub struct CertStore {
    by_domain: HashMap<String, Arc<CertifiedKey>>,
    by_wildcard: HashMap<String, Arc<CertifiedKey>>,
}

impl CertStore {
    pub fn from_state(state: &AppState) -> Result<Self, CertsError> {
        let mut by_domain = HashMap::new();
        let mut by_wildcard = HashMap::new();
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
                if let Some(suffix) = normalized.strip_prefix("*.") {
                    if suffix.is_empty() || !suffix.contains('.') {
                        continue;
                    }
                    match by_wildcard.entry(suffix.to_string()) {
                        Entry::Occupied(_) => {
                            return Err(CertsError::DuplicateDomain(normalized));
                        }
                        Entry::Vacant(entry) => {
                            entry.insert(Arc::clone(&certified_key));
                        }
                    }
                } else {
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
        }
        Ok(Self {
            by_domain,
            by_wildcard,
        })
    }

    pub fn get(&self, domain: &str) -> Option<Arc<CertifiedKey>> {
        let normalized = normalize_domain(domain);
        if normalized.is_empty() {
            return None;
        }
        if let Some(cert) = self.by_domain.get(&normalized) {
            return Some(Arc::clone(cert));
        }
        if let Some((label, parent)) = normalized.split_once('.')
            && !label.is_empty()
            && parent.contains('.')
            && let Some(cert) = self.by_wildcard.get(parent)
        {
            return Some(Arc::clone(cert));
        }
        None
    }

    pub fn len(&self) -> usize {
        self.by_domain.len() + self.by_wildcard.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_domain.is_empty() && self.by_wildcard.is_empty()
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
            acme_challenge: None,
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
    fn rejects_certificate_with_mismatched_private_key() {
        let (cert_pem, _) = generate_self_signed(&["example.test"]);
        let (_, other_key_pem) = generate_self_signed(&["example.test"]);
        let err = build_certified_key(&cert_pem, &other_key_pem)
            .expect_err("mismatched key must be rejected");
        assert!(matches!(err, CertsError::Build(message) if message.contains("do not match")));
    }

    #[test]
    fn parses_dns_sans_from_certificate() {
        let (cert_pem, _) =
            generate_self_signed(&["Example.TEST.", "www.example.test", "example.test"]);
        let domains = parse_cert_domains(&cert_pem).expect("parse SAN domains");
        assert_eq!(domains, vec!["example.test", "www.example.test"]);

        assert!(matches!(
            parse_cert_domains("invalid"),
            Err(CertsError::CertPem(_))
        ));
    }

    #[test]
    fn domain_covered_handles_exact_and_wildcard_patterns() {
        let patterns = vec!["Example.TEST.".to_string(), "*.wild.test".to_string()];
        assert!(domain_covered(&patterns, "example.test"));
        assert!(domain_covered(&patterns, "EXAMPLE.test."));
        assert!(domain_covered(&patterns, "a.wild.test"));
        assert!(!domain_covered(&patterns, "a.b.wild.test"));
        assert!(!domain_covered(&patterns, "wild.test"));
        assert!(!domain_covered(&patterns, "badexample.test"));
        assert!(!domain_covered(&patterns, "a.wild.test.evil"));
        assert!(!domain_covered(&patterns, ""));
        assert!(!domain_covered(&[], "example.test"));
        assert!(!domain_covered(&["*.".to_string()], "example.test"));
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
                acme_challenge: None,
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
                acme_challenge: None,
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
            acme_challenge: None,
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
            acme_challenge: None,
        }]);
        assert!(matches!(
            reload_cert_store(&store, &bad),
            Err(CertsError::CertPem(_))
        ));
        assert!(resolver.resolve_name(Some("new.test")).is_some());
        assert!(resolver.resolve_name(Some("bad.test")).is_none());
    }

    #[test]
    fn insecure_skip_verify_compiles_and_sets_flag() {
        let cfg = UpstreamTlsConfig {
            insecure_skip_verify: true,
            ..Default::default()
        };
        let compiled = compile_upstream_tls(&cfg).expect("compile insecure tls");
        assert!(compiled.insecure_skip_verify);
        assert!(compiled.ca.is_none());
        let normalized = cfg.normalized().expect("insecure flag keeps config");
        assert!(normalized.insecure_skip_verify);
        let health = build_health_tls_config(Some(&normalized)).expect("health tls config");
        assert!(Arc::strong_count(&health) >= 1);
    }

    #[test]
    fn upstream_ca_and_mtls_client_cert_key_compile_and_reject_invalid() {
        let (ca_pem, _) = generate_self_signed(&["ca.internal"]);
        assert!(parse_upstream_ca_bundle(&ca_pem).is_ok());
        assert!(parse_upstream_ca_bundle("not-a-pem").is_err());

        let (client_cert, client_key) = generate_self_signed(&["rwaf-client.internal"]);
        let (_, other_key) = generate_self_signed(&["other.internal"]);

        let compiled = compile_upstream_tls(&UpstreamTlsConfig {
            sni: Some("Backend.Internal.".to_string()),
            ca_pem: Some(ca_pem.clone()),
            client_cert_pem: Some(client_cert.clone()),
            client_key_pem: Some(client_key),
            insecure_skip_verify: false,
        })
        .expect("compile valid upstream tls");
        assert_eq!(compiled.sni.as_deref(), Some("backend.internal"));
        assert!(compiled.ca.is_some());
        assert!(compiled.client_cert_key.is_some());

        assert!(build_upstream_client_cert_key(&client_cert, &other_key).is_err());
        assert!(build_upstream_client_cert_key("bad", "bad").is_err());
    }

    #[test]
    fn cert_store_supports_exact_first_and_single_label_wildcard() {
        let (wild_cert, wild_key) = generate_self_signed(&["*.example.com"]);
        let (exact_cert, exact_key) = generate_self_signed(&["api.example.com"]);
        let state = state_with(vec![
            CertificateRecord {
                id: "wild".to_string(),
                domains: vec!["*.example.com".to_string()],
                cert_pem: wild_cert,
                key_pem: wild_key,
                source: CertSource::Custom,
                not_after_unix: None,
                status: CertStatus::Active,
                last_error: None,
                acme_challenge: None,
            },
            CertificateRecord {
                id: "exact".to_string(),
                domains: vec!["api.example.com".to_string()],
                cert_pem: exact_cert,
                key_pem: exact_key,
                source: CertSource::Custom,
                not_after_unix: None,
                status: CertStatus::Active,
                last_error: None,
                acme_challenge: None,
            },
        ]);
        let store = CertStore::from_state(&state).expect("build cert store");
        let wild_hit = store.get("app.example.com").expect("wildcard hit");
        let exact_hit = store.get("api.example.com").expect("exact hit");
        assert!(!Arc::ptr_eq(&wild_hit, &exact_hit));
        assert!(store.get("a.b.example.com").is_none());
        assert!(store.get("example.com").is_none());
    }
}
