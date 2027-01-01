// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::certs::{CertsError, parse_cert_expiry};
use crate::challenges::AcmeChallenges;
use crate::config::AcmeConfig;
use crate::runtime::{Runtime, RuntimeError};
use crate::state::{
    AcmeChallengeType, AcmeDnsProviderConfig, CertSource, CertStatus, DnsProviderKind, StateError,
    normalize_domain,
};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, Order, OrderStatus, RetryPolicy,
};
use std::collections::HashSet;
use std::fmt;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DEFAULT_DIRECTORY_URL: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const RENEWAL_WINDOW_SECS: i64 = 30 * 24 * 60 * 60;

const RENEWAL_INITIAL_DELAY: Duration = Duration::from_secs(60);
const RENEWAL_CHECK_INTERVAL: Duration = Duration::from_secs(12 * 60 * 60);

/// Serializes account creation so concurrent issuance tasks cannot create
/// multiple ACME accounts or overwrite each other's credentials.
static ACCOUNT_LOCK: LazyLock<tokio::sync::Mutex<()>> =
    LazyLock::new(|| tokio::sync::Mutex::new(()));

#[derive(Debug)]
pub enum AcmeError {
    NotConfigured,
    InvalidDomains(String),
    MissingChallenge(String),
    DnsProvider(String),
    UnexpectedStatus(String),
    CertificateNotFound(String),
    Clock(String),
    Acme(instant_acme::Error),
    Rcgen(rcgen::Error),
    Json(serde_json::Error),
    Certs(CertsError),
    Runtime(RuntimeError),
    State(StateError),
}

impl fmt::Display for AcmeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AcmeError::NotConfigured => {
                write!(
                    f,
                    "acme is not configured (set ACME email in Admin Settings)"
                )
            }
            AcmeError::InvalidDomains(message) => write!(f, "invalid acme domains: {message}"),
            AcmeError::MissingChallenge(domain) => {
                write!(f, "no acme challenge offered for '{domain}'")
            }
            AcmeError::DnsProvider(message) => {
                write!(f, "dns-01 provider error: {message}")
            }
            AcmeError::UnexpectedStatus(message) => {
                write!(f, "unexpected acme status: {message}")
            }
            AcmeError::CertificateNotFound(id) => write!(f, "certificate '{id}' was not found"),
            AcmeError::Clock(message) => write!(f, "system clock error: {message}"),
            AcmeError::Acme(err) => write!(f, "acme request failed: {err}"),
            AcmeError::Rcgen(err) => write!(f, "failed to generate certificate request: {err}"),
            AcmeError::Json(err) => {
                write!(f, "failed to serialize or parse acme credentials: {err}")
            }
            AcmeError::Certs(err) => write!(f, "{err}"),
            AcmeError::Runtime(err) => write!(f, "{err}"),
            AcmeError::State(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for AcmeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AcmeError::Acme(err) => Some(err),
            AcmeError::Rcgen(err) => Some(err),
            AcmeError::Json(err) => Some(err),
            AcmeError::Certs(err) => Some(err),
            AcmeError::Runtime(err) => Some(err),
            AcmeError::State(err) => Some(err),
            AcmeError::NotConfigured
            | AcmeError::InvalidDomains(_)
            | AcmeError::MissingChallenge(_)
            | AcmeError::DnsProvider(_)
            | AcmeError::UnexpectedStatus(_)
            | AcmeError::CertificateNotFound(_)
            | AcmeError::Clock(_) => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct IssuedCertificate {
    pub cert_pem: String,
    pub key_pem: String,
    pub not_after_unix: i64,
}

impl fmt::Debug for IssuedCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedCertificate")
            .field("cert_pem_len", &self.cert_pem.len())
            .field("not_after_unix", &self.not_after_unix)
            .finish_non_exhaustive()
    }
}

/// Returns the configured ACME directory URL, defaulting to Let's Encrypt
/// production when no override is set.
pub fn directory_url(acme: &AcmeConfig) -> String {
    acme.directory_url
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| DEFAULT_DIRECTORY_URL.to_string())
}

/// Reads the ACME directory URL embedded in persisted account credentials.
/// Returns `None` when the JSON is invalid or has no string `directory` field.
pub fn stored_directory(credentials_json: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(credentials_json).ok()?;
    value
        .get("directory")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
}

/// Returns true when persisted credentials are compatible with the configured
/// directory. Credentials without a stored directory are treated as legacy and
/// still accepted.
pub fn directory_matches(stored: Option<&str>, configured: &str) -> bool {
    match stored {
        None => true,
        Some(stored) => stored == configured,
    }
}

fn map_mutation_error(err: RuntimeError) -> AcmeError {
    match err {
        RuntimeError::NotFound(certificate_id) => AcmeError::CertificateNotFound(certificate_id),
        other => AcmeError::Runtime(other),
    }
}

/// Converts domain names into ACME DNS identifiers.
pub fn identifiers(domains: &[String]) -> Vec<Identifier> {
    domains
        .iter()
        .map(|domain| Identifier::Dns(domain.clone()))
        .collect()
}

/// Normalizes and validates a requested certificate domain list for HTTP-01.
/// Wildcards are rejected; use [`normalize_and_validate_domains_for`] for DNS-01.
pub fn normalize_and_validate_domains(domains: &[String]) -> Result<Vec<String>, AcmeError> {
    normalize_and_validate_domains_for(domains, AcmeChallengeType::Http01)
}

/// Normalizes and validates a requested certificate domain list for the given
/// challenge type. `Dns01` permits single-label wildcards such as `*.example.com`.
pub fn normalize_and_validate_domains_for(
    domains: &[String],
    challenge_type: AcmeChallengeType,
) -> Result<Vec<String>, AcmeError> {
    if domains.is_empty() {
        return Err(AcmeError::InvalidDomains(
            "at least one domain is required".to_string(),
        ));
    }
    let allow_wildcard = challenge_type == AcmeChallengeType::Dns01;
    let mut normalized_domains = Vec::with_capacity(domains.len());
    let mut seen = HashSet::new();
    for domain in domains {
        let normalized = normalize_single_domain(domain, allow_wildcard)?;
        if !seen.insert(normalized.clone()) {
            return Err(AcmeError::InvalidDomains(format!(
                "duplicate domain '{normalized}'"
            )));
        }
        normalized_domains.push(normalized);
    }
    Ok(normalized_domains)
}

/// Returns the `_acme-challenge.<base>` DNS TXT record name for `domain`.
pub fn dns01_record_name(domain: &str) -> String {
    let normalized = normalize_domain(domain);
    let base = normalized.strip_prefix("*.").unwrap_or(&normalized);
    format!("_acme-challenge.{base}")
}

fn normalize_single_domain(domain: &str, allow_wildcard: bool) -> Result<String, AcmeError> {
    let trimmed = domain.trim();
    if trimmed.is_empty() {
        return Err(AcmeError::InvalidDomains(
            "domain must not be empty".to_string(),
        ));
    }
    let normalized = normalize_domain(trimmed);
    if normalized.is_empty() {
        return Err(AcmeError::InvalidDomains(
            "domain must not be empty".to_string(),
        ));
    }
    if normalized.len() > 253 {
        return Err(AcmeError::InvalidDomains(format!(
            "domain '{trimmed}' is too long"
        )));
    }
    let check_part = if let Some(suffix) = normalized.strip_prefix("*.") {
        if !allow_wildcard {
            return Err(AcmeError::InvalidDomains(format!(
                "domain '{trimmed}' uses wildcards, which require DNS-01 challenge"
            )));
        }
        if suffix.contains('*') || !suffix.contains('.') {
            return Err(AcmeError::InvalidDomains(format!(
                "domain '{trimmed}' is not a valid single-label wildcard domain"
            )));
        }
        suffix
    } else if normalized.contains('*') {
        return Err(AcmeError::InvalidDomains(format!(
            "domain '{trimmed}' contains invalid wildcard placement"
        )));
    } else {
        normalized.as_str()
    };
    for label in check_part.split('.') {
        if label.is_empty() {
            return Err(AcmeError::InvalidDomains(format!(
                "domain '{trimmed}' contains an empty label"
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(AcmeError::InvalidDomains(format!(
                "domain '{trimmed}' has a label starting or ending with '-'"
            )));
        }
        for ch in label.chars() {
            if !(ch.is_ascii_alphanumeric() || ch == '-') {
                return Err(AcmeError::InvalidDomains(format!(
                    "domain '{trimmed}' contains invalid character '{ch}'"
                )));
            }
        }
    }
    Ok(normalized)
}

/// Restores the persisted ACME account when present, or creates and persists
/// a new account using `acme.email`.
async fn ensure_account(runtime: &Arc<Runtime>, acme: &AcmeConfig) -> Result<Account, AcmeError> {
    let _guard = ACCOUNT_LOCK.lock().await;
    let configured_url = directory_url(acme);
    let stored = runtime.state.load().acme_account.clone();
    if let Some(raw) = stored {
        let credentials: AccountCredentials =
            serde_json::from_str(&raw).map_err(AcmeError::Json)?;
        let stored_dir = stored_directory(&raw);
        if directory_matches(stored_dir.as_deref(), &configured_url) {
            let builder = Account::builder().map_err(AcmeError::Acme)?;
            return builder
                .from_credentials(credentials)
                .await
                .map_err(AcmeError::Acme);
        }
        tracing::warn!(
            stored_directory = ?stored_dir,
            configured_directory = %configured_url,
            "acme directory changed; creating a new account for the configured directory"
        );
    }

    let contact = format!("mailto:{}", acme.email.trim());
    let contacts = [contact.as_str()];
    let new_account = NewAccount {
        contact: &contacts,
        terms_of_service_agreed: true,
        only_return_existing: false,
    };
    let builder = Account::builder().map_err(AcmeError::Acme)?;
    let (account, credentials) = builder
        .create(&new_account, configured_url, None)
        .await
        .map_err(AcmeError::Acme)?;
    let raw = serde_json::to_string(&credentials).map_err(AcmeError::Json)?;
    runtime
        .mutate(move |current| {
            let mut next = current.clone();
            next.acme_account = Some(raw);
            Ok(next)
        })
        .map_err(AcmeError::Runtime)?;
    Ok(account)
}

/// Removes all HTTP-01 challenge tokens from the shared map.
pub fn cleanup_tokens(challenges: &AcmeChallenges, tokens: &[String]) {
    for token in tokens {
        challenges.remove(token);
    }
}

/// Issues a certificate for `domains` using ACME HTTP-01 challenges. All
/// challenge tokens inserted during the flow are removed before returning,
/// regardless of success or failure.
pub async fn issue_certificate(
    runtime: &Arc<Runtime>,
    acme: &AcmeConfig,
    domains: &[String],
) -> Result<IssuedCertificate, AcmeError> {
    issue_certificate_with_settings(
        runtime,
        acme,
        AcmeChallengeType::Http01,
        &AcmeDnsProviderConfig::default(),
        domains,
    )
    .await
}

/// Issues a certificate using the requested ACME challenge type (`Http01` or `Dns01`).
pub async fn issue_certificate_with_settings(
    runtime: &Arc<Runtime>,
    acme: &AcmeConfig,
    challenge_type: AcmeChallengeType,
    dns_provider: &AcmeDnsProviderConfig,
    domains: &[String],
) -> Result<IssuedCertificate, AcmeError> {
    let normalized = normalize_and_validate_domains_for(domains, challenge_type)?;
    let account = ensure_account(runtime, acme).await?;
    let dns_identifiers = identifiers(&normalized);
    let mut order = account
        .new_order(&NewOrder::new(&dns_identifiers))
        .await
        .map_err(AcmeError::Acme)?;

    match challenge_type {
        AcmeChallengeType::Http01 => {
            let mut tokens = Vec::new();
            let result = complete_order(runtime, &mut order, &normalized, &mut tokens).await;
            cleanup_tokens(&runtime.challenges, &tokens);
            result
        }
        AcmeChallengeType::Dns01 => {
            let mut created = Vec::new();
            let result =
                complete_order_dns01(&mut order, &normalized, dns_provider, &mut created).await;
            cleanup_dns_records(dns_provider, &created).await;
            result
        }
    }
}

#[derive(Debug, Clone)]
struct CreatedDnsRecord {
    domain: String,
    record_name: String,
    record_value: String,
    provider_record_id: Option<String>,
    zone_id: Option<String>,
}

fn dns_agent() -> ureq::Agent {
    crate::update::install_crypto_provider();
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(20)))
        .http_status_as_error(false)
        .build()
        .new_agent()
}

fn cloudflare_find_zone(
    agent: &ureq::Agent,
    token: &str,
    domain: &str,
) -> Result<String, AcmeError> {
    let base = normalize_domain(domain);
    let mut candidate = base.strip_prefix("*.").unwrap_or(&base);
    while candidate.contains('.') {
        let url =
            format!("https://api.cloudflare.com/client/v4/zones?name={candidate}&status=active");
        let mut resp = agent
            .get(&url)
            .header("Authorization", &format!("Bearer {token}"))
            .call()
            .map_err(|err| {
                AcmeError::DnsProvider(format!("cloudflare zone lookup failed: {err}"))
            })?;
        let text = resp
            .body_mut()
            .read_to_string()
            .map_err(|err| AcmeError::DnsProvider(format!("cloudflare zone read failed: {err}")))?;
        let json: serde_json::Value = serde_json::from_str(&text)
            .map_err(|err| AcmeError::DnsProvider(format!("cloudflare zone json failed: {err}")))?;
        if let Some(id) = json
            .get("result")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .and_then(|z| z.get("id"))
            .and_then(|v| v.as_str())
        {
            return Ok(id.to_string());
        }
        match candidate.split_once('.') {
            Some((_, rest)) => candidate = rest,
            None => break,
        }
    }
    Err(AcmeError::DnsProvider(format!(
        "could not resolve Cloudflare zone for '{domain}'"
    )))
}

fn present_dns_record(
    cfg: &AcmeDnsProviderConfig,
    domain: &str,
    record_name: &str,
    record_value: &str,
) -> Result<CreatedDnsRecord, AcmeError> {
    let agent = dns_agent();
    match cfg.provider {
        DnsProviderKind::None => Err(AcmeError::DnsProvider(
            "no DNS provider configured for DNS-01 challenge".to_string(),
        )),
        DnsProviderKind::Cloudflare => {
            let token = cfg
                .api_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AcmeError::DnsProvider("Cloudflare API token is missing".to_string())
                })?;
            let zone_id = match cfg
                .zone_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(z) => z.to_string(),
                None => cloudflare_find_zone(&agent, token, domain)?,
            };
            let url = format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records");
            let body = serde_json::json!({
                "type": "TXT",
                "name": record_name,
                "content": record_value,
                "ttl": 120,
            })
            .to_string();
            let mut resp = agent
                .post(&url)
                .header("Authorization", &format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .send(&body)
                .map_err(|err| {
                    AcmeError::DnsProvider(format!("cloudflare TXT create failed: {err}"))
                })?;
            let status = resp.status().as_u16();
            let text = resp.body_mut().read_to_string().map_err(|err| {
                AcmeError::DnsProvider(format!("cloudflare TXT read failed: {err}"))
            })?;
            let json: serde_json::Value = serde_json::from_str(&text).map_err(|err| {
                AcmeError::DnsProvider(format!("cloudflare TXT json failed: {err}"))
            })?;
            if !(200..300).contains(&status)
                || !json
                    .get("success")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            {
                return Err(AcmeError::DnsProvider(format!(
                    "cloudflare TXT create returned HTTP {status}"
                )));
            }
            let record_id = json
                .get("result")
                .and_then(|r| r.get("id"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            Ok(CreatedDnsRecord {
                domain: domain.to_string(),
                record_name: record_name.to_string(),
                record_value: record_value.to_string(),
                provider_record_id: record_id,
                zone_id: Some(zone_id),
            })
        }
        DnsProviderKind::Webhook => {
            let url = cfg
                .webhook_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AcmeError::DnsProvider("DNS-01 webhook URL is missing".to_string())
                })?;
            let payload = serde_json::json!({
                "action": "present",
                "domain": domain,
                "record_name": record_name,
                "record_value": record_value,
            })
            .to_string();
            let mut req = agent.post(url).header("Content-Type", "application/json");
            if let Some(token) = cfg
                .api_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                req = req.header("Authorization", &format!("Bearer {token}"));
            }
            let resp = req
                .send(&payload)
                .map_err(|err| AcmeError::DnsProvider(format!("webhook present failed: {err}")))?;
            let status = resp.status().as_u16();
            if !(200..300).contains(&status) {
                return Err(AcmeError::DnsProvider(format!(
                    "webhook present returned HTTP {status}"
                )));
            }
            Ok(CreatedDnsRecord {
                domain: domain.to_string(),
                record_name: record_name.to_string(),
                record_value: record_value.to_string(),
                provider_record_id: None,
                zone_id: None,
            })
        }
    }
}

fn cleanup_dns_record(cfg: &AcmeDnsProviderConfig, rec: &CreatedDnsRecord) {
    let agent = dns_agent();
    match cfg.provider {
        DnsProviderKind::None => {}
        DnsProviderKind::Cloudflare => {
            let Some(token) = cfg
                .api_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return;
            };
            let (Some(zone_id), Some(record_id)) =
                (rec.zone_id.as_deref(), rec.provider_record_id.as_deref())
            else {
                return;
            };
            let url = format!(
                "https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{record_id}"
            );
            if let Err(err) = agent
                .delete(&url)
                .header("Authorization", &format!("Bearer {token}"))
                .call()
            {
                tracing::warn!(error = %err, record = %rec.record_name, "failed to clean up Cloudflare TXT record");
            }
        }
        DnsProviderKind::Webhook => {
            let Some(url) = cfg
                .webhook_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return;
            };
            let payload = serde_json::json!({
                "action": "cleanup",
                "domain": rec.domain,
                "record_name": rec.record_name,
                "record_value": rec.record_value,
            })
            .to_string();
            let mut req = agent.post(url).header("Content-Type", "application/json");
            if let Some(token) = cfg
                .api_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                req = req.header("Authorization", &format!("Bearer {token}"));
            }
            if let Err(err) = req.send(&payload) {
                tracing::warn!(error = %err, record = %rec.record_name, "failed to clean up DNS-01 webhook TXT record");
            }
        }
    }
}

async fn cleanup_dns_records(cfg: &AcmeDnsProviderConfig, records: &[CreatedDnsRecord]) {
    if records.is_empty() {
        return;
    }
    let cfg = cfg.clone();
    let records = records.to_vec();
    let _ = tokio::task::spawn_blocking(move || {
        for rec in &records {
            cleanup_dns_record(&cfg, rec);
        }
    })
    .await;
}

async fn complete_order_dns01(
    order: &mut Order,
    domains: &[String],
    dns_provider: &AcmeDnsProviderConfig,
    created: &mut Vec<CreatedDnsRecord>,
) -> Result<IssuedCertificate, AcmeError> {
    let mut ready_handles = Vec::new();
    let mut authorizations = order.authorizations();
    while let Some(result) = authorizations.next().await {
        let mut authz = result.map_err(AcmeError::Acme)?;
        match authz.status {
            AuthorizationStatus::Pending => {
                let identifier = authz.identifier().to_string();
                let challenge = authz
                    .challenge(ChallengeType::Dns01)
                    .ok_or_else(|| AcmeError::MissingChallenge(identifier.clone()))?;
                let record_name = dns01_record_name(&identifier);
                let record_value = challenge.key_authorization().dns_value();
                let cfg_clone = dns_provider.clone();
                let id_clone = identifier.clone();
                let rn_clone = record_name.clone();
                let rv_clone = record_value.clone();
                let rec = tokio::task::spawn_blocking(move || {
                    present_dns_record(&cfg_clone, &id_clone, &rn_clone, &rv_clone)
                })
                .await
                .map_err(|err| AcmeError::DnsProvider(format!("dns task join failed: {err}")))??;
                created.push(rec);
                ready_handles.push(challenge.url.clone());
            }
            AuthorizationStatus::Valid => {}
            other => {
                return Err(AcmeError::UnexpectedStatus(format!(
                    "authorization status {other:?}"
                )));
            }
        }
    }

    if !created.is_empty() && dns_provider.propagation_secs > 0 {
        tokio::time::sleep(Duration::from_secs(dns_provider.propagation_secs)).await;
    }

    if !ready_handles.is_empty() {
        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut authz = result.map_err(AcmeError::Acme)?;
            if authz.status == AuthorizationStatus::Pending
                && let Some(mut challenge) = authz.challenge(ChallengeType::Dns01)
                && ready_handles.iter().any(|u| u == &challenge.url)
            {
                challenge.set_ready().await.map_err(AcmeError::Acme)?;
            }
        }
    }

    let status = order
        .poll_ready(&RetryPolicy::new())
        .await
        .map_err(AcmeError::Acme)?;
    if status != OrderStatus::Ready {
        return Err(AcmeError::UnexpectedStatus(format!(
            "order status {status:?}"
        )));
    }

    let key_pair = rcgen::KeyPair::generate().map_err(AcmeError::Rcgen)?;
    let params = build_csr_params(domains)?;
    let csr = params
        .serialize_request(&key_pair)
        .map_err(AcmeError::Rcgen)?;
    order
        .finalize_csr(csr.der())
        .await
        .map_err(AcmeError::Acme)?;
    let cert_pem = order
        .poll_certificate(&RetryPolicy::new())
        .await
        .map_err(AcmeError::Acme)?;
    let key_pem = key_pair.serialize_pem();
    let not_after_unix = parse_cert_expiry(&cert_pem).map_err(AcmeError::Certs)?;
    Ok(IssuedCertificate {
        cert_pem,
        key_pem,
        not_after_unix,
    })
}

/// Builds rcgen certificate parameters for an ACME CSR. rcgen's default
/// distinguished name contains the human-readable CN "rcgen self signed cert",
/// which Let's Encrypt rejects as an invalid domain identifier during order
/// finalization. Use the primary domain as CN (when it fits the X.509 CN
/// limit) and rely on the DNS SAN entries for every requested domain.
fn build_csr_params(domains: &[String]) -> Result<rcgen::CertificateParams, AcmeError> {
    let mut params = rcgen::CertificateParams::new(domains.to_vec()).map_err(AcmeError::Rcgen)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    if let Some(primary) = domains.first()
        && primary.len() <= 64
    {
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, primary.as_str());
    }
    Ok(params)
}

async fn complete_order(
    runtime: &Arc<Runtime>,
    order: &mut Order,
    domains: &[String],
    tokens: &mut Vec<String>,
) -> Result<IssuedCertificate, AcmeError> {
    let mut authorizations = order.authorizations();
    while let Some(result) = authorizations.next().await {
        let mut authz = result.map_err(AcmeError::Acme)?;
        match authz.status {
            AuthorizationStatus::Pending => {
                let identifier = authz.identifier().to_string();
                let mut challenge = authz
                    .challenge(ChallengeType::Http01)
                    .ok_or_else(|| AcmeError::MissingChallenge(identifier))?;
                let token = challenge.token.clone();
                let key_authorization = challenge.key_authorization().as_str().to_owned();
                runtime.challenges.insert(token.clone(), key_authorization);
                tokens.push(token);
                challenge.set_ready().await.map_err(AcmeError::Acme)?;
            }
            AuthorizationStatus::Valid => {}
            other => {
                return Err(AcmeError::UnexpectedStatus(format!(
                    "authorization status {other:?}"
                )));
            }
        }
    }

    let status = order
        .poll_ready(&RetryPolicy::new())
        .await
        .map_err(AcmeError::Acme)?;
    if status != OrderStatus::Ready {
        return Err(AcmeError::UnexpectedStatus(format!(
            "order status {status:?}"
        )));
    }

    let key_pair = rcgen::KeyPair::generate().map_err(AcmeError::Rcgen)?;
    let params = build_csr_params(domains)?;
    let csr = params
        .serialize_request(&key_pair)
        .map_err(AcmeError::Rcgen)?;
    order
        .finalize_csr(csr.der())
        .await
        .map_err(AcmeError::Acme)?;
    let cert_pem = order
        .poll_certificate(&RetryPolicy::new())
        .await
        .map_err(AcmeError::Acme)?;
    let key_pem = key_pair.serialize_pem();
    let not_after_unix = parse_cert_expiry(&cert_pem).map_err(AcmeError::Certs)?;
    Ok(IssuedCertificate {
        cert_pem,
        key_pem,
        not_after_unix,
    })
}

/// Applies a successful issuance to the matching certificate record, activates
/// it, clears any previous error, and refreshes live state.
pub fn apply_issued_certificate(
    runtime: &Arc<Runtime>,
    certificate_id: &str,
    issued: &IssuedCertificate,
) -> Result<(), AcmeError> {
    runtime
        .mutate(|current| {
            let mut next = current.clone();
            let record = next
                .certificates
                .iter_mut()
                .find(|record| record.id == certificate_id)
                .ok_or_else(|| RuntimeError::NotFound(certificate_id.to_string()))?;
            record.cert_pem = issued.cert_pem.clone();
            record.key_pem = issued.key_pem.clone();
            record.source = CertSource::Acme;
            record.status = CertStatus::Active;
            record.not_after_unix = Some(issued.not_after_unix);
            record.last_error = None;
            Ok(next)
        })
        .map_err(map_mutation_error)?;
    Ok(())
}

/// Marks a pending issuance as failed with a safe error message and empty PEM
/// fields.
pub fn mark_certificate_error(
    runtime: &Arc<Runtime>,
    certificate_id: &str,
    error_message: &str,
) -> Result<(), AcmeError> {
    runtime
        .mutate(|current| {
            let mut next = current.clone();
            let record = next
                .certificates
                .iter_mut()
                .find(|record| record.id == certificate_id)
                .ok_or_else(|| RuntimeError::NotFound(certificate_id.to_string()))?;
            record.cert_pem.clear();
            record.key_pem.clear();
            record.not_after_unix = None;
            record.status = CertStatus::Error;
            record.last_error = Some(error_message.to_string());
            Ok(next)
        })
        .map_err(map_mutation_error)?;
    Ok(())
}

/// Records a renewal failure without disturbing the existing active
/// certificate, so the previous certificate remains usable.
pub fn mark_renewal_failed(
    runtime: &Arc<Runtime>,
    certificate_id: &str,
    error_message: &str,
) -> Result<(), AcmeError> {
    runtime
        .mutate(|current| {
            let mut next = current.clone();
            let record = next
                .certificates
                .iter_mut()
                .find(|record| record.id == certificate_id)
                .ok_or_else(|| RuntimeError::NotFound(certificate_id.to_string()))?;
            record.last_error = Some(error_message.to_string());
            Ok(next)
        })
        .map_err(map_mutation_error)?;
    Ok(())
}

/// Runs issuance for the certificate record identified by `certificate_id`,
/// updating the persisted record to Active or Error. Never logs certificate
/// private keys or account credentials.
pub async fn run_issuance(runtime: Arc<Runtime>, certificate_id: String) {
    let Some(acme) = runtime.acme_config() else {
        let message = AcmeError::NotConfigured.to_string();
        tracing::error!(
            certificate_id = %certificate_id,
            error = %message,
            "acme issuance failed"
        );
        if let Err(err) = mark_certificate_error(&runtime, &certificate_id, &message) {
            tracing::error!(
                certificate_id = %certificate_id,
                error = %err,
                "failed to persist acme error state"
            );
        }
        return;
    };

    let (domains, cert_challenge, acme_settings) = {
        let state = runtime.state.load();
        let rec = state
            .certificates
            .iter()
            .find(|record| record.id == certificate_id)
            .map(|record| (record.domains.clone(), record.acme_challenge));
        let acme_settings = state.acme.clone().unwrap_or_default();
        (
            rec.as_ref().map(|(d, _)| d.clone()),
            rec.and_then(|(_, c)| c),
            acme_settings,
        )
    };
    let Some(domains) = domains else {
        tracing::error!(
            certificate_id = %certificate_id,
            "acme issuance skipped: certificate record not found"
        );
        return;
    };
    let effective_challenge = if domains.iter().any(|d| d.trim().starts_with("*.")) {
        AcmeChallengeType::Dns01
    } else {
        cert_challenge.unwrap_or(acme_settings.challenge_type)
    };

    match issue_certificate_with_settings(
        &runtime,
        &acme,
        effective_challenge,
        &acme_settings.dns_provider,
        &domains,
    )
    .await
    {
        Ok(issued) => {
            if let Err(err) = apply_issued_certificate(&runtime, &certificate_id, &issued) {
                let message = err.to_string();
                tracing::error!(
                    certificate_id = %certificate_id,
                    error = %message,
                    "failed to persist issued certificate"
                );
                if let Err(mark_err) = mark_certificate_error(&runtime, &certificate_id, &message) {
                    tracing::error!(
                        certificate_id = %certificate_id,
                        error = %mark_err,
                        "failed to persist acme error state"
                    );
                }
            }
        }
        Err(err) => {
            let message = err.to_string();
            tracing::error!(
                certificate_id = %certificate_id,
                error = %message,
                "acme issuance failed"
            );
            if let Err(mark_err) = mark_certificate_error(&runtime, &certificate_id, &message) {
                tracing::error!(
                    certificate_id = %certificate_id,
                    error = %mark_err,
                    "failed to persist acme error state"
                );
            }
        }
    }
}

/// Spawns [`run_issuance`] on the current Tokio runtime, if one is available.
/// If called without a runtime (for example from a synchronous test), the task
/// is skipped with a warning instead of panicking.
pub fn spawn_issuance(runtime: Arc<Runtime>, certificate_id: String) {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => {
            handle.spawn(run_issuance(runtime, certificate_id));
        }
        Err(_) => {
            tracing::warn!(
                certificate_id = %certificate_id,
                "no tokio runtime available; acme issuance task was not spawned"
            );
        }
    }
}

/// Returns true when a certificate expiring at `not_after_unix` is within
/// `window_secs` of `now_unix` or already expired.
pub fn needs_renewal(not_after_unix: i64, now_unix: i64, window_secs: i64) -> bool {
    not_after_unix.saturating_sub(now_unix) <= window_secs
}

fn current_unix_time() -> Result<i64, AcmeError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| AcmeError::Clock(err.to_string()))?;
    i64::try_from(duration.as_secs())
        .map_err(|_| AcmeError::Clock("timestamp out of range".to_string()))
}

/// Renews active ACME certificates that are within the renewal window. A
/// failed renewal records `last_error` on the certificate but leaves its
/// active certificate material intact so traffic continues to be served.
pub async fn check_and_renew(runtime: &Arc<Runtime>) -> Result<(), AcmeError> {
    let Some(acme) = runtime.acme_config() else {
        return Ok(());
    };
    let now_unix = current_unix_time()?;
    let (candidates, acme_settings) = {
        let state = runtime.state.load();
        let list = state
            .certificates
            .iter()
            .filter(|record| {
                record.source == CertSource::Acme && record.status == CertStatus::Active
            })
            .filter_map(|record| {
                let not_after_unix = record.not_after_unix?;
                if needs_renewal(not_after_unix, now_unix, RENEWAL_WINDOW_SECS) {
                    Some((
                        record.id.clone(),
                        record.domains.clone(),
                        record.acme_challenge,
                    ))
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        (list, state.acme.clone().unwrap_or_default())
    };

    for (certificate_id, domains, cert_challenge) in candidates {
        let effective_challenge = if domains.iter().any(|d| d.trim().starts_with("*.")) {
            AcmeChallengeType::Dns01
        } else {
            cert_challenge.unwrap_or(acme_settings.challenge_type)
        };
        match issue_certificate_with_settings(
            runtime,
            &acme,
            effective_challenge,
            &acme_settings.dns_provider,
            &domains,
        )
        .await
        {
            Ok(issued) => {
                if let Err(err) = apply_issued_certificate(runtime, &certificate_id, &issued) {
                    let message = err.to_string();
                    tracing::error!(
                        certificate_id = %certificate_id,
                        error = %message,
                        "failed to persist renewed certificate"
                    );
                    if let Err(mark_err) = mark_renewal_failed(runtime, &certificate_id, &message) {
                        tracing::error!(
                            certificate_id = %certificate_id,
                            error = %mark_err,
                            "failed to persist renewal error"
                        );
                    }
                }
            }
            Err(err) => {
                let message = err.to_string();
                tracing::error!(
                    certificate_id = %certificate_id,
                    error = %message,
                    "acme renewal failed"
                );
                if let Err(mark_err) = mark_renewal_failed(runtime, &certificate_id, &message) {
                    tracing::error!(
                        certificate_id = %certificate_id,
                        error = %mark_err,
                        "failed to persist renewal error"
                    );
                }
            }
        }
    }
    Ok(())
}

/// Recovers orphaned `CertStatus::Pending` ACME certificates on startup.
/// When ACME is configured, re-spawns issuance; otherwise marks them as
/// `CertStatus::Error` so they do not stay permanently stuck in pending state.
pub fn recover_pending_certificates(runtime: &Arc<Runtime>) {
    let pending: Vec<String> = runtime
        .state
        .load()
        .certificates
        .iter()
        .filter(|cert| cert.source == CertSource::Acme && cert.status == CertStatus::Pending)
        .map(|cert| cert.id.clone())
        .collect();
    if pending.is_empty() {
        return;
    }
    let acme_enabled = runtime.acme_config().is_some();
    for cert_id in pending {
        if acme_enabled {
            tracing::info!(
                certificate_id = %cert_id,
                "resuming pending ACME certificate issuance after restart"
            );
            spawn_issuance(Arc::clone(runtime), cert_id);
        } else if let Err(err) = mark_certificate_error(
            runtime,
            &cert_id,
            "ACME issuance interrupted by restart (ACME is disabled)",
        ) {
            tracing::warn!(
                certificate_id = %cert_id,
                error = %err,
                "failed to mark orphaned pending ACME certificate as error"
            );
        }
    }
}

/// Background renewal task. Task 8 (main wiring) spawns this on a Tokio
/// runtime; it waits briefly before the first check and then checks every 12
/// hours.
pub async fn renewal_loop(runtime: Arc<Runtime>) {
    tokio::time::sleep(RENEWAL_INITIAL_DELAY).await;
    loop {
        if let Err(err) = check_and_renew(&runtime).await {
            tracing::error!(error = %err, "acme renewal check failed");
        }
        tokio::time::sleep(RENEWAL_CHECK_INTERVAL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::Runtime;
    use crate::state::{AcmeSettings, AppState, CertificateRecord};
    use crate::store::{JsonStore, StateStore};
    use rcgen::{CertificateParams, KeyPair};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|dur| dur.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!("rwaf-acme-{pid}-{nanos}-{id}-{label}"));
            fs::create_dir_all(&path).expect("create temp dir");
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

    fn generate_self_signed(domains: &[&str]) -> (String, String) {
        let key = KeyPair::generate().expect("generate test key pair");
        let params =
            CertificateParams::new(domains.iter().map(|d| d.to_string()).collect::<Vec<_>>())
                .expect("build certificate params");
        let cert = params.self_signed(&key).expect("sign self-signed cert");
        (cert.pem(), key.serialize_pem())
    }

    fn issued_material(domains: &[&str]) -> IssuedCertificate {
        let (cert_pem, key_pem) = generate_self_signed(domains);
        let not_after_unix = parse_cert_expiry(&cert_pem).expect("parse expiry");
        IssuedCertificate {
            cert_pem,
            key_pem,
            not_after_unix,
        }
    }

    fn pending_record(id: &str, domains: &[&str]) -> CertificateRecord {
        CertificateRecord {
            id: id.to_string(),
            domains: domains.iter().map(|d| d.to_string()).collect(),
            cert_pem: String::new(),
            key_pem: String::new(),
            source: CertSource::Acme,
            not_after_unix: None,
            status: CertStatus::Pending,
            last_error: None,
            acme_challenge: None,
        }
    }

    fn active_acme_record(id: &str, domains: &[&str], not_after_unix: i64) -> CertificateRecord {
        let material = issued_material(domains);
        CertificateRecord {
            id: id.to_string(),
            domains: domains.iter().map(|d| d.to_string()).collect(),
            cert_pem: material.cert_pem,
            key_pem: material.key_pem,
            source: CertSource::Acme,
            not_after_unix: Some(not_after_unix),
            status: CertStatus::Active,
            last_error: None,
            acme_challenge: None,
        }
    }

    fn runtime_with_state(
        label: &str,
        state: AppState,
        acme: Option<AcmeConfig>,
    ) -> (TempDir, PathBuf, Arc<Runtime>) {
        let dir = TempDir::new(label);
        let path = dir.join("state.json");
        let runtime = Arc::new(
            Runtime::load(Box::new(JsonStore::new(&path)), acme.clone()).expect("load runtime"),
        );
        let mut state = state;
        if state.acme.is_none()
            && let Some(cfg) = acme
        {
            state.acme = Some(AcmeSettings {
                email: Some(cfg.email),
                directory_url: cfg.directory_url,
                challenge_type: AcmeChallengeType::Http01,
                dns_provider: AcmeDnsProviderConfig::default(),
            });
        }
        runtime.apply(state).expect("apply state");
        (dir, path, runtime)
    }

    fn persisted(path: &Path) -> AppState {
        JsonStore::new(path)
            .load()
            .expect("load persisted state")
            .expect("state persisted")
    }

    fn now_unix() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_secs() as i64
    }

    #[test]
    fn directory_url_defaults_to_lets_encrypt_and_honors_override() {
        let default_config = AcmeConfig {
            email: "admin@example.com".to_string(),
            directory_url: None,
        };
        assert_eq!(directory_url(&default_config), DEFAULT_DIRECTORY_URL);

        let blank_override = AcmeConfig {
            email: "admin@example.com".to_string(),
            directory_url: Some("   ".to_string()),
        };
        assert_eq!(directory_url(&blank_override), DEFAULT_DIRECTORY_URL);

        let staging = AcmeConfig {
            email: "admin@example.com".to_string(),
            directory_url: Some("https://acme-staging-v02.api.letsencrypt.org/directory".into()),
        };
        assert_eq!(
            directory_url(&staging),
            "https://acme-staging-v02.api.letsencrypt.org/directory"
        );
    }

    #[test]
    fn stored_directory_and_directory_matches_handle_credentials() {
        assert_eq!(
            stored_directory(r#"{"directory":"https://acme.example/directory"}"#),
            Some("https://acme.example/directory".to_string())
        );
        assert_eq!(stored_directory(r#"{"directory":123}"#), None);
        assert_eq!(stored_directory(r#"{"account":"secret"}"#), None);
        assert_eq!(stored_directory("not json"), None);

        assert!(directory_matches(None, "https://acme.example/directory"));
        assert!(directory_matches(
            Some("https://acme.example/directory"),
            "https://acme.example/directory"
        ));
        assert!(!directory_matches(
            Some("https://acme.example/directory"),
            "https://other.example/directory"
        ));
    }

    #[test]
    fn identifiers_are_built_as_dns_identifiers() {
        let domains = vec!["example.test".to_string(), "www.example.test".to_string()];
        assert_eq!(
            identifiers(&domains),
            vec![
                Identifier::Dns("example.test".to_string()),
                Identifier::Dns("www.example.test".to_string()),
            ]
        );
        assert!(identifiers(&[]).is_empty());
    }

    #[test]
    fn normalize_and_validate_domains_normalizes_and_rejects_bad_input() {
        let normalized = normalize_and_validate_domains(&[
            "  Example.COM. ".to_string(),
            "www.example.com".to_string(),
        ])
        .expect("valid domains");
        assert_eq!(normalized, vec!["example.com", "www.example.com"]);

        assert!(matches!(
            normalize_and_validate_domains(&[]),
            Err(AcmeError::InvalidDomains(_))
        ));
        for bad in [
            "",
            "   ",
            "*.example.com",
            "bad host",
            "-bad.example.com",
            "a..b",
        ] {
            assert!(
                matches!(
                    normalize_and_validate_domains(&[bad.to_string()]),
                    Err(AcmeError::InvalidDomains(_))
                ),
                "domain should be rejected: {bad:?}"
            );
        }
        assert!(matches!(
            normalize_and_validate_domains(&[
                "example.com".to_string(),
                "EXAMPLE.COM.".to_string()
            ]),
            Err(AcmeError::InvalidDomains(_))
        ));
    }

    #[test]
    fn needs_renewal_respects_window_and_expired_boundaries() {
        let now = 1_000_000_i64;
        assert!(needs_renewal(
            now + RENEWAL_WINDOW_SECS,
            now,
            RENEWAL_WINDOW_SECS
        ));
        assert!(!needs_renewal(
            now + RENEWAL_WINDOW_SECS + 1,
            now,
            RENEWAL_WINDOW_SECS
        ));
        assert!(needs_renewal(now, now, RENEWAL_WINDOW_SECS));
        assert!(needs_renewal(now - 60, now, RENEWAL_WINDOW_SECS));
        assert!(!needs_renewal(
            now + 365 * 24 * 60 * 60,
            now,
            RENEWAL_WINDOW_SECS
        ));
    }

    #[test]
    fn cleanup_tokens_removes_only_listed_tokens() {
        let challenges = AcmeChallenges::new();
        challenges.insert("token-a".to_string(), "a.auth".to_string());
        challenges.insert("token-b".to_string(), "b.auth".to_string());
        challenges.insert("token-c".to_string(), "c.auth".to_string());

        cleanup_tokens(&challenges, &["token-a".to_string(), "token-b".to_string()]);

        assert!(challenges.get("token-a").is_none());
        assert!(challenges.get("token-b").is_none());
        assert_eq!(challenges.get("token-c").as_deref(), Some("c.auth"));
    }

    #[test]
    fn apply_issued_certificate_activates_record_and_cert_store() {
        let state = AppState {
            certificates: vec![pending_record("cert-1", &["acme.test"])],
            ..AppState::default()
        };
        let (_dir, path, runtime) = runtime_with_state("activate", state, None);
        assert!(runtime.certs.load().is_empty());

        let issued = issued_material(&["acme.test"]);
        apply_issued_certificate(&runtime, "cert-1", &issued).expect("apply issued certificate");

        let snapshot = runtime.state.load();
        let record = &snapshot.certificates[0];
        assert_eq!(record.status, CertStatus::Active);
        assert_eq!(record.source, CertSource::Acme);
        assert_eq!(record.cert_pem, issued.cert_pem);
        assert_eq!(record.key_pem, issued.key_pem);
        assert_eq!(record.not_after_unix, Some(issued.not_after_unix));
        assert!(record.last_error.is_none());
        drop(snapshot);

        assert!(runtime.certs.load().get("acme.test").is_some());
        let stored = persisted(&path);
        assert_eq!(stored.certificates[0].cert_pem, issued.cert_pem);
        assert_eq!(stored.certificates[0].status, CertStatus::Active);

        let err = apply_issued_certificate(&runtime, "missing", &issued)
            .expect_err("missing record must fail");
        assert!(matches!(err, AcmeError::CertificateNotFound(id) if id == "missing"));
    }

    #[test]
    fn mark_certificate_error_updates_pending_record() {
        let state = AppState {
            certificates: vec![pending_record("cert-1", &["acme.test"])],
            ..AppState::default()
        };
        let (_dir, path, runtime) = runtime_with_state("error", state, None);

        mark_certificate_error(&runtime, "cert-1", "domain validation failed")
            .expect("mark certificate error");

        let snapshot = runtime.state.load();
        let record = &snapshot.certificates[0];
        assert_eq!(record.status, CertStatus::Error);
        assert_eq!(record.source, CertSource::Acme);
        assert!(record.cert_pem.is_empty());
        assert!(record.key_pem.is_empty());
        assert!(record.not_after_unix.is_none());
        assert_eq!(
            record.last_error.as_deref(),
            Some("domain validation failed")
        );
        drop(snapshot);

        assert!(runtime.certs.load().is_empty());
        let stored = persisted(&path);
        assert_eq!(stored.certificates[0].status, CertStatus::Error);
        assert_eq!(
            stored.certificates[0].last_error.as_deref(),
            Some("domain validation failed")
        );
    }

    #[test]
    fn mark_renewal_failed_keeps_active_certificate_usable() {
        let expiring = now_unix() + 60;
        let state = AppState {
            certificates: vec![active_acme_record("cert-1", &["renew.test"], expiring)],
            ..AppState::default()
        };
        let (_dir, path, runtime) = runtime_with_state("renew-failed", state, None);
        let original_pem = runtime.state.load().certificates[0].cert_pem.clone();
        assert!(runtime.certs.load().get("renew.test").is_some());

        mark_renewal_failed(&runtime, "cert-1", "acme server unavailable")
            .expect("mark renewal failed");

        let snapshot = runtime.state.load();
        let record = &snapshot.certificates[0];
        assert_eq!(record.status, CertStatus::Active);
        assert_eq!(record.cert_pem, original_pem);
        assert!(!record.key_pem.is_empty());
        assert_eq!(record.not_after_unix, Some(expiring));
        assert_eq!(
            record.last_error.as_deref(),
            Some("acme server unavailable")
        );
        drop(snapshot);

        assert!(runtime.certs.load().get("renew.test").is_some());
        let stored = persisted(&path);
        assert_eq!(stored.certificates[0].status, CertStatus::Active);
        assert_eq!(
            stored.certificates[0].last_error.as_deref(),
            Some("acme server unavailable")
        );
    }

    #[tokio::test]
    async fn check_and_renew_without_config_is_noop() {
        let expiring = now_unix() - 10;
        let state = AppState {
            certificates: vec![active_acme_record("cert-1", &["expired.test"], expiring)],
            ..AppState::default()
        };
        let (_dir, _path, runtime) = runtime_with_state("no-config", state, None);

        check_and_renew(&runtime).await.expect("noop check");

        let snapshot = runtime.state.load();
        assert_eq!(snapshot.certificates[0].status, CertStatus::Active);
        assert!(snapshot.certificates[0].last_error.is_none());
        assert!(runtime.certs.load().get("expired.test").is_some());
    }

    #[tokio::test]
    async fn check_and_renew_skips_certificates_outside_window() {
        let far_future = now_unix() + 180 * 24 * 60 * 60;
        let state = AppState {
            certificates: vec![active_acme_record("cert-1", &["fresh.test"], far_future)],
            ..AppState::default()
        };
        let acme = AcmeConfig {
            email: "admin@example.com".to_string(),
            directory_url: Some("http://127.0.0.1:1/directory".to_string()),
        };
        let (_dir, _path, runtime) = runtime_with_state("fresh", state, Some(acme));

        check_and_renew(&runtime).await.expect("no renewal needed");

        let snapshot = runtime.state.load();
        assert_eq!(snapshot.certificates[0].status, CertStatus::Active);
        assert!(snapshot.certificates[0].last_error.is_none());
    }

    #[test]
    fn spawn_issuance_without_runtime_does_not_panic() {
        let state = AppState::default();
        let (_dir, _path, runtime) = runtime_with_state("spawn-sync", state, None);
        spawn_issuance(Arc::clone(&runtime), "cert-missing".to_string());
    }
    #[test]
    fn acme_csr_common_name_uses_primary_domain_not_rcgen_default() {
        let domains = vec!["example.com".to_string(), "www.example.com".to_string()];
        let params = build_csr_params(&domains).expect("build csr params");
        match params.distinguished_name.get(&rcgen::DnType::CommonName) {
            Some(rcgen::DnValue::Utf8String(cn)) => assert_eq!(cn, "example.com"),
            other => panic!("unexpected common name: {other:?}"),
        }
        let key = KeyPair::generate().expect("generate key");
        let csr = params.serialize_request(&key).expect("serialize csr");
        assert!(
            !String::from_utf8_lossy(csr.der()).contains("rcgen self signed cert"),
            "CSR must not contain rcgen's default CN"
        );

        let long_primary = format!("{}.example.com", "a".repeat(60));
        let long_domains = vec![long_primary];
        let long_params = build_csr_params(&long_domains).expect("long csr params");
        assert!(
            long_params
                .distinguished_name
                .get(&rcgen::DnType::CommonName)
                .is_none()
        );
    }

    #[test]
    fn recover_pending_certificates_marks_orphaned_pending_as_error_without_acme() {
        let state = AppState {
            certificates: vec![CertificateRecord {
                id: "cert-pending".to_string(),
                domains: vec!["orphan.test".to_string()],
                cert_pem: String::new(),
                key_pem: String::new(),
                source: CertSource::Acme,
                not_after_unix: None,
                status: CertStatus::Pending,
                last_error: None,
                acme_challenge: None,
            }],
            ..AppState::default()
        };
        let (_dir, _path, runtime) = runtime_with_state("recover-pending", state, None);
        recover_pending_certificates(&runtime);
        let snapshot = runtime.state.load();
        assert_eq!(snapshot.certificates[0].status, CertStatus::Error);
        assert!(snapshot.certificates[0].last_error.is_some());
    }

    #[test]
    fn dns01_wildcard_validation_and_record_name() {
        assert_eq!(
            dns01_record_name("*.example.com"),
            "_acme-challenge.example.com"
        );
        assert_eq!(
            dns01_record_name("api.example.com."),
            "_acme-challenge.api.example.com"
        );

        assert!(normalize_and_validate_domains(&["*.example.com".to_string()]).is_err());
        assert_eq!(
            normalize_and_validate_domains_for(
                &["*.Example.COM.".to_string(), "example.com".to_string()],
                AcmeChallengeType::Dns01
            )
            .unwrap(),
            vec!["*.example.com", "example.com"]
        );
        assert!(
            normalize_and_validate_domains_for(
                &["*.*.example.com".to_string()],
                AcmeChallengeType::Dns01
            )
            .is_err()
        );
        assert!(
            normalize_and_validate_domains_for(&["*.com".to_string()], AcmeChallengeType::Dns01)
                .is_err()
        );
    }

    #[test]
    fn dns01_webhook_present_and_cleanup_roundtrip() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::Mutex;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::<String>::new()));
        let rec_clone = Arc::clone(&received);
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut data = Vec::new();
                let mut buf = [0u8; 4096];
                let mut expected_len: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                loop {
                    let n = stream.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&buf[..n]);
                    if header_end.is_none()
                        && let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let head = String::from_utf8_lossy(&data[..pos]);
                        for line in head.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                expected_len = v.trim().parse::<usize>().ok();
                            }
                        }
                    }
                    if let (Some(hend), Some(clen)) = (header_end, expected_len)
                        && data.len() >= hend + clen
                    {
                        break;
                    }
                }
                let req = String::from_utf8_lossy(&data).to_string();
                rec_clone.lock().unwrap().push(req);
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .unwrap();
            }
        });

        let cfg = AcmeDnsProviderConfig {
            provider: DnsProviderKind::Webhook,
            api_token: Some("hook-secret".to_string()),
            zone_id: None,
            webhook_url: Some(format!("http://{addr}/dns")),
            propagation_secs: 0,
        };
        let created = present_dns_record(
            &cfg,
            "*.example.test",
            "_acme-challenge.example.test",
            "val123",
        )
        .unwrap();
        cleanup_dns_record(&cfg, &created);
        server.join().unwrap();

        let logs = received.lock().unwrap();
        assert_eq!(logs.len(), 2);
        assert!(logs[0].contains("\"action\":\"present\""));
        assert!(logs[0].contains("Bearer hook-secret"));
        assert!(logs[0].contains("_acme-challenge.example.test"));
        assert!(logs[1].contains("\"action\":\"cleanup\""));
    }
}
