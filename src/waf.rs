// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::config::{RuleConfig, RuleKind as ConfigRuleKind, RuleTarget};
use crate::normalize::{self, Transform};
use crate::state::{
    BodyInspectionMode, BodyInspectionSettings, DEFAULT_BODY_INSPECTION_LIMIT_BYTES,
    DEFAULT_MAX_REQUEST_BODY_BYTES, DEFAULT_PARANOIA_LEVEL, HoneypotSettings, HostWafPolicy,
    MAX_PARANOIA_LEVEL, RequestHeadersSettings, ResponseInspectionSettings, RuleMode,
    SecurityHeadersSettings, WafMode, WafSettings,
};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use arc_swap::ArcSwap;
use pingora::http::RequestHeader;
use regex::RegexSetBuilder;
use std::fmt;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleKind {
    Literal,
    Regex,
}

#[derive(Debug, Clone)]
pub struct RuleSpec {
    pub id: Arc<str>,
    pub category: Arc<str>,
    pub kind: RuleKind,
    pub target: RuleTarget,
    pub pattern: String,
    pub score: u32,
    pub paranoia_level: u8,
    pub transforms: Vec<Transform>,
    pub crs_id: Option<u32>,
}

impl RuleSpec {
    pub fn literal(id: &str, category: &str, pattern: &str, score: u32) -> Self {
        Self {
            id: Arc::from(id),
            category: Arc::from(category),
            kind: RuleKind::Literal,
            target: RuleTarget::Any,
            pattern: pattern.to_owned(),
            score,
            paranoia_level: DEFAULT_PARANOIA_LEVEL,
            transforms: Vec::new(),
            crs_id: None,
        }
    }

    pub fn regex(id: &str, category: &str, pattern: &str, score: u32) -> Self {
        Self {
            id: Arc::from(id),
            category: Arc::from(category),
            kind: RuleKind::Regex,
            target: RuleTarget::Any,
            pattern: pattern.to_owned(),
            score,
            paranoia_level: DEFAULT_PARANOIA_LEVEL,
            transforms: Vec::new(),
            crs_id: None,
        }
    }

    pub fn with_target(mut self, target: RuleTarget) -> Self {
        self.target = target;
        self
    }

    pub fn with_paranoia_level(mut self, paranoia_level: u8) -> Self {
        self.paranoia_level = paranoia_level.clamp(1, MAX_PARANOIA_LEVEL);
        self
    }

    pub fn with_transforms(mut self, transforms: Vec<Transform>) -> Self {
        self.transforms = transforms;
        self
    }

    pub fn with_crs_id(mut self, crs_id: u32) -> Self {
        self.crs_id = Some(crs_id);
        self
    }

    pub fn try_from_config(cfg: &RuleConfig) -> Result<Self, WafError> {
        let kind = match cfg.kind {
            ConfigRuleKind::Literal => RuleKind::Literal,
            ConfigRuleKind::Regex => RuleKind::Regex,
        };
        let mut transforms = Vec::new();
        for raw in &cfg.transforms {
            match Transform::parse_strict(raw) {
                Ok(Some(transform)) => transforms.push(transform),
                Ok(None) => {}
                Err(reason) => {
                    return Err(WafError::Invalid(format!("rule '{}' {reason}", cfg.id)));
                }
            }
        }
        Ok(Self {
            id: Arc::from(cfg.id.as_str()),
            category: Arc::from(cfg.category.as_str()),
            kind,
            target: cfg.target,
            pattern: cfg.pattern.clone(),
            score: cfg.score,
            paranoia_level: cfg.paranoia_level.unwrap_or(DEFAULT_PARANOIA_LEVEL),
            transforms,
            crs_id: cfg.crs_id,
        })
    }
}

impl TryFrom<&RuleConfig> for RuleSpec {
    type Error = WafError;

    fn try_from(cfg: &RuleConfig) -> Result<Self, Self::Error> {
        Self::try_from_config(cfg)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldContext {
    Path,
    Query,
    UserAgent,
    Referer,
    Cookie,
    OtherHeader,
    Body,
}

fn matches_target(target: RuleTarget, ctx: FieldContext) -> bool {
    match target {
        RuleTarget::Any => true,
        RuleTarget::Path => ctx == FieldContext::Path,
        RuleTarget::Query => ctx == FieldContext::Query,
        RuleTarget::Headers => matches!(
            ctx,
            FieldContext::UserAgent
                | FieldContext::Referer
                | FieldContext::Cookie
                | FieldContext::OtherHeader
        ),
        RuleTarget::UserAgent => ctx == FieldContext::UserAgent,
        RuleTarget::Referer => ctx == FieldContext::Referer,
        RuleTarget::Cookie => ctx == FieldContext::Cookie,
        RuleTarget::Body => ctx == FieldContext::Body,
    }
}

/// Returns `(should_inspect, is_form_urlencoded)` for a request `Content-Type`.
/// Inspects JSON, XML, form-urlencoded, GraphQL, JS, text/*, and missing headers;
/// skips binary/multipart payloads.
pub fn is_inspectable_content_type(content_type: Option<&str>) -> (bool, bool) {
    let Some(raw) = content_type else {
        return (true, false);
    };
    let media_type = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media_type.is_empty() {
        return (true, false);
    }
    if media_type == "application/x-www-form-urlencoded" {
        return (true, true);
    }
    if matches!(
        media_type.as_str(),
        "application/json" | "application/xml" | "application/graphql" | "application/javascript"
    ) || media_type.starts_with("text/")
        || media_type.ends_with("+json")
        || media_type.ends_with("+xml")
    {
        return (true, false);
    }
    (false, false)
}

#[derive(Debug, Clone)]
pub struct MatchedRule {
    pub id: Arc<str>,
    pub category: Arc<str>,
    pub score: u32,
}

#[derive(Debug, Clone, Default)]
pub struct Verdict {
    pub score: u32,
    pub matched: Vec<MatchedRule>,
    pub mode: WafMode,
    pub would_block: bool,
    pub blocked: bool,
}

#[derive(Debug)]
pub enum WafError {
    Regex(regex::Error),
    AhoCorasick(aho_corasick::BuildError),
    Invalid(String),
}

impl fmt::Display for WafError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WafError::Regex(err) => write!(f, "invalid regex rule: {err}"),
            WafError::AhoCorasick(err) => write!(f, "invalid literal rule set: {err}"),
            WafError::Invalid(msg) => write!(f, "invalid waf build input: {msg}"),
        }
    }
}

impl std::error::Error for WafError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            WafError::Regex(err) => Some(err),
            WafError::AhoCorasick(err) => Some(err),
            WafError::Invalid(_) => None,
        }
    }
}

struct RuleGroup {
    transforms: Vec<Transform>,
    prefilter: AhoCorasick,
    prefilter_rules: Vec<RuleSpec>,
    deep: regex::RegexSet,
    deep_rules: Vec<RuleSpec>,
}

impl RuleGroup {
    fn build(transforms: Vec<Transform>, rules: Vec<RuleSpec>) -> Result<Self, WafError> {
        let mut literal_patterns: Vec<&str> = Vec::new();
        let mut regex_patterns: Vec<&str> = Vec::new();
        for rule in &rules {
            match rule.kind {
                RuleKind::Literal => literal_patterns.push(rule.pattern.as_str()),
                RuleKind::Regex => regex_patterns.push(rule.pattern.as_str()),
            }
        }
        let prefilter = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(&literal_patterns)
            .map_err(WafError::AhoCorasick)?;
        let deep = RegexSetBuilder::new(regex_patterns.iter().copied())
            .case_insensitive(true)
            .build()
            .map_err(WafError::Regex)?;
        let mut prefilter_rules: Vec<RuleSpec> = Vec::new();
        let mut deep_rules: Vec<RuleSpec> = Vec::new();
        for rule in rules {
            match rule.kind {
                RuleKind::Literal => prefilter_rules.push(rule),
                RuleKind::Regex => deep_rules.push(rule),
            }
        }
        Ok(Self {
            transforms,
            prefilter,
            prefilter_rules,
            deep,
            deep_rules,
        })
    }
}

struct RuleSet {
    threshold: u32,
    paranoia_level: u8,
    mode: WafMode,
    max_request_body_bytes: Option<u64>,
    body_inspection_limit_bytes: Option<u64>,
    body_inspection: Arc<BodyInspectionSettings>,
    security_headers: Arc<SecurityHeadersSettings>,
    request_headers: Arc<RequestHeadersSettings>,
    honeypot: Arc<HoneypotSettings>,
    response_inspection: Arc<ResponseInspectionSettings>,
    connection_pool: Arc<crate::state::ConnectionPoolSettings>,
    groups: Vec<RuleGroup>,
}

impl RuleSet {
    #[allow(clippy::too_many_arguments)]
    fn build(
        threshold: u32,
        paranoia_level: u8,
        rules: &[RuleSpec],
        mode: WafMode,
        max_request_body_bytes: Option<u64>,
        body_inspection_limit_bytes: Option<u64>,
        body_inspection: Arc<BodyInspectionSettings>,
        security_headers: Arc<SecurityHeadersSettings>,
        request_headers: Arc<RequestHeadersSettings>,
        honeypot: Arc<HoneypotSettings>,
        response_inspection: Arc<ResponseInspectionSettings>,
        connection_pool: Arc<crate::state::ConnectionPoolSettings>,
    ) -> Result<Self, WafError> {
        if threshold == 0 {
            return Err(WafError::Invalid(
                "threshold must be greater than 0".to_string(),
            ));
        }

        let mut grouped: Vec<(Vec<Transform>, Vec<RuleSpec>)> = vec![(Vec::new(), Vec::new())];
        for rule in rules {
            if rule.id.trim().is_empty() {
                return Err(WafError::Invalid("rule id must not be empty".to_string()));
            }
            if rule.pattern.trim().is_empty() {
                return Err(WafError::Invalid(format!(
                    "rule '{}' pattern must not be empty",
                    rule.id
                )));
            }
            if rule.paranoia_level > paranoia_level {
                continue;
            }
            if let Some((_, bucket)) = grouped
                .iter_mut()
                .find(|(transforms, _)| *transforms == rule.transforms)
            {
                bucket.push(rule.clone());
            } else {
                grouped.push((rule.transforms.clone(), vec![rule.clone()]));
            }
        }
        let mut groups = Vec::with_capacity(grouped.len());
        for (transforms, group_rules) in grouped {
            groups.push(RuleGroup::build(transforms, group_rules)?);
        }

        Ok(Self {
            threshold,
            paranoia_level,
            mode,
            max_request_body_bytes,
            body_inspection_limit_bytes,
            body_inspection,
            security_headers,
            request_headers,
            honeypot,
            response_inspection,
            connection_pool,
            groups,
        })
    }

    fn record(verdict: &mut Verdict, rule: &RuleSpec) {
        if verdict.matched.iter().any(|matched| matched.id == rule.id) {
            return;
        }
        verdict.score = verdict.score.saturating_add(rule.score);
        verdict.matched.push(MatchedRule {
            id: Arc::clone(&rule.id),
            category: Arc::clone(&rule.category),
            score: rule.score,
        });
    }

    fn scan_field(&self, field: &str, ctx: FieldContext, verdict: &mut Verdict) {
        if field.is_empty() {
            return;
        }
        let is_path = matches!(ctx, FieldContext::Path);
        for variant in normalize::baseline_scan_variants(field, is_path) {
            for group in &self.groups {
                if group.prefilter_rules.is_empty() && group.deep_rules.is_empty() {
                    continue;
                }
                let transformed = normalize::apply_transforms(variant.as_ref(), &group.transforms);
                let scan_field = transformed.as_ref();
                for found in group.prefilter.find_overlapping_iter(scan_field) {
                    if let Some(rule) = group.prefilter_rules.get(found.pattern().as_usize())
                        && matches_target(rule.target, ctx)
                    {
                        Self::record(verdict, rule);
                    }
                }
                for index in group.deep.matches(scan_field).iter() {
                    if let Some(rule) = group.deep_rules.get(index)
                        && matches_target(rule.target, ctx)
                    {
                        Self::record(verdict, rule);
                    }
                }
            }
        }
    }
}

/// Merges a per-domain [`HostWafPolicy`] override onto the global [`WafSettings`].
pub fn effective_host_settings(global: &WafSettings, policy: &HostWafPolicy) -> WafSettings {
    let rule_mode = policy.rule_mode.unwrap_or(global.rule_mode);
    let rules = match rule_mode {
        RuleMode::CustomOnly => {
            if policy.custom_rules.is_empty() {
                global.rules.clone()
            } else {
                policy.custom_rules.clone()
            }
        }
        RuleMode::Auto => {
            let mut merged: Vec<RuleConfig> = global
                .rules
                .iter()
                .filter(|rule| !policy.custom_rules.iter().any(|h| h.id == rule.id))
                .cloned()
                .collect();
            merged.extend(policy.custom_rules.iter().cloned());
            merged
        }
    };
    WafSettings {
        rate_limit: global.rate_limit.clone(),
        blacklist_ips: global.blacklist_ips.clone(),
        allowlist_ips: global.allowlist_ips.clone(),
        trusted_proxies: global.trusted_proxies.clone(),
        ip_feeds: global.ip_feeds.clone(),
        threshold: policy.threshold.unwrap_or(global.threshold),
        paranoia_level: policy.paranoia_level.unwrap_or(global.paranoia_level),
        rules,
        mode: policy.mode.unwrap_or(global.mode),
        max_request_body_bytes: global.max_request_body_bytes,
        body_inspection_limit_bytes: policy
            .body_inspection_limit_bytes
            .or(global.body_inspection_limit_bytes),
        security_headers: global.security_headers.clone(),
        geoip: global.geoip.clone(),
        challenge: global.challenge.clone(),
        rule_mode,
        disabled_builtin_categories: policy
            .disabled_builtin_categories
            .clone()
            .unwrap_or_else(|| global.disabled_builtin_categories.clone()),
        body_inspection: policy
            .body_inspection
            .clone()
            .unwrap_or_else(|| global.body_inspection.clone()),
        request_headers: global.request_headers.clone(),
        honeypot: global.honeypot.clone(),
        response_inspection: global.response_inspection.clone(),
        alerting: global.alerting.clone(),
        syslog: global.syslog.clone(),
        icap: global.icap.clone(),
        connection_pool: global.connection_pool.clone(),
    }
}

fn build_rule_set(settings: &WafSettings) -> Result<RuleSet, WafError> {
    let configured_rules: Vec<RuleSpec> = settings
        .rules
        .iter()
        .map(RuleSpec::try_from_config)
        .collect::<Result<_, _>>()?;
    let rules = match settings.rule_mode {
        RuleMode::CustomOnly => configured_rules,
        RuleMode::Auto => {
            let disabled: Vec<String> = settings
                .disabled_builtin_categories
                .iter()
                .map(|c| c.trim().to_ascii_lowercase())
                .collect();
            let mut combined: Vec<RuleSpec> = builtin_rules()
                .into_iter()
                .filter(|rule| {
                    let cat_disabled = disabled.iter().any(|c| c == rule.category.as_ref());
                    let overridden = settings.rules.iter().any(|r| r.id == rule.id.as_ref());
                    !cat_disabled && !overridden
                })
                .collect();
            combined.extend(configured_rules);
            combined
        }
    };
    RuleSet::build(
        settings.threshold,
        settings.paranoia_level,
        &rules,
        settings.mode,
        settings.max_request_body_bytes,
        settings.body_inspection_limit_bytes,
        Arc::new(settings.body_inspection.clone()),
        Arc::new(settings.security_headers.clone()),
        Arc::new(settings.request_headers.clone()),
        Arc::new(settings.honeypot.clone()),
        Arc::new(settings.response_inspection.clone()),
        Arc::new(settings.connection_pool.clone()),
    )
}

pub struct WafEngine {
    rules: ArcSwap<RuleSet>,
}

impl fmt::Debug for WafEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let set = self.rules.load();
        f.debug_struct("WafEngine")
            .field("threshold", &set.threshold)
            .field("paranoia_level", &set.paranoia_level)
            .field("mode", &set.mode)
            .field(
                "prefilter_rules",
                &set.groups
                    .iter()
                    .map(|g| g.prefilter_rules.len())
                    .sum::<usize>(),
            )
            .field(
                "deep_rules",
                &set.groups.iter().map(|g| g.deep_rules.len()).sum::<usize>(),
            )
            .finish()
    }
}

impl WafEngine {
    pub fn new(threshold: u32, rules: Vec<RuleSpec>) -> Result<Self, WafError> {
        let set = RuleSet::build(
            threshold,
            MAX_PARANOIA_LEVEL,
            &rules,
            WafMode::Block,
            Some(DEFAULT_MAX_REQUEST_BODY_BYTES),
            Some(DEFAULT_BODY_INSPECTION_LIMIT_BYTES),
            Arc::new(BodyInspectionSettings::default()),
            Arc::new(SecurityHeadersSettings::default()),
            Arc::new(RequestHeadersSettings::default()),
            Arc::new(HoneypotSettings::default()),
            Arc::new(ResponseInspectionSettings::default()),
            Arc::new(crate::state::ConnectionPoolSettings::default()),
        )?;
        Ok(Self {
            rules: ArcSwap::from_pointee(set),
        })
    }

    pub fn builtin(threshold: u32) -> Result<Self, WafError> {
        Self::new(threshold, builtin_rules())
    }

    pub fn from_settings(settings: &WafSettings) -> Result<Self, WafError> {
        let set = build_rule_set(settings)?;
        Ok(Self {
            rules: ArcSwap::from_pointee(set),
        })
    }

    pub fn mode(&self) -> WafMode {
        self.rules.load().mode
    }

    pub fn max_request_body_bytes(&self) -> Option<u64> {
        self.rules.load().max_request_body_bytes
    }

    pub fn body_inspection_limit_bytes(&self) -> Option<u64> {
        self.rules.load().body_inspection_limit_bytes
    }

    pub fn security_headers(&self) -> Arc<SecurityHeadersSettings> {
        Arc::clone(&self.rules.load().security_headers)
    }

    pub fn request_headers(&self) -> Arc<RequestHeadersSettings> {
        Arc::clone(&self.rules.load().request_headers)
    }

    pub fn honeypot(&self) -> Arc<HoneypotSettings> {
        Arc::clone(&self.rules.load().honeypot)
    }

    pub fn response_inspection(&self) -> Arc<ResponseInspectionSettings> {
        Arc::clone(&self.rules.load().response_inspection)
    }

    pub fn connection_pool(&self) -> Arc<crate::state::ConnectionPoolSettings> {
        Arc::clone(&self.rules.load().connection_pool)
    }

    /// Evaluates whether a request body should be inspected under the active
    /// `BodyInspectionSettings`. Returns `(should_inspect, is_form_urlencoded)`.
    pub fn should_inspect_body(&self, path: &str, content_type: Option<&str>) -> (bool, bool) {
        let set = self.rules.load();
        if set.body_inspection_limit_bytes.is_none() {
            return (false, false);
        }
        let cfg = &set.body_inspection;
        if cfg.mode == BodyInspectionMode::Off {
            return (false, false);
        }
        if cfg
            .excluded_paths
            .iter()
            .any(|prefix| !prefix.trim().is_empty() && path.starts_with(prefix.trim()))
        {
            return (false, false);
        }
        match cfg.mode {
            BodyInspectionMode::Off => (false, false),
            BodyInspectionMode::Auto => is_inspectable_content_type(content_type),
            BodyInspectionMode::Custom => {
                let media_type = content_type
                    .and_then(|raw| raw.split(';').next())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default();
                let matched = cfg.content_types.iter().any(|pattern| {
                    let p = pattern.trim().to_ascii_lowercase();
                    if p.ends_with('/') {
                        media_type.starts_with(&p)
                    } else {
                        media_type == p
                    }
                });
                if matched {
                    (true, media_type == "application/x-www-form-urlencoded")
                } else {
                    (false, false)
                }
            }
        }
    }

    /// Lock-free rule swap: builds the new set first, then atomically stores it.
    /// Preserves the currently active WAF mode, body limits, body inspection, and security headers.
    pub fn reload(&self, threshold: u32, rules: Vec<RuleSpec>) -> Result<(), WafError> {
        let current = self.rules.load();
        let set = RuleSet::build(
            threshold,
            current.paranoia_level,
            &rules,
            current.mode,
            current.max_request_body_bytes,
            current.body_inspection_limit_bytes,
            Arc::clone(&current.body_inspection),
            Arc::clone(&current.security_headers),
            Arc::clone(&current.request_headers),
            Arc::clone(&current.honeypot),
            Arc::clone(&current.response_inspection),
            Arc::clone(&current.connection_pool),
        )?;
        self.rules.store(Arc::new(set));
        Ok(())
    }

    /// Applies persisted WAF settings live. The new rule set is built first;
    /// on error the previously active rules remain in place.
    pub fn apply_settings(&self, settings: &WafSettings) -> Result<(), WafError> {
        let set = build_rule_set(settings)?;
        self.rules.store(Arc::new(set));
        Ok(())
    }

    /// Inspect URI path, query, and all header values (normalized first).
    pub fn inspect(&self, req: &RequestHeader) -> Verdict {
        let set = self.rules.load();
        let mut verdict = Verdict::default();

        let path = normalize::decode_percent(req.uri.path());
        set.scan_field(&path, FieldContext::Path, &mut verdict);

        if let Some(query) = req.uri.query() {
            let decoded_query = normalize::decode_query(query);
            set.scan_field(&decoded_query, FieldContext::Query, &mut verdict);
        }

        for (name, value) in req.headers.iter() {
            let ctx = if name.as_str().eq_ignore_ascii_case("user-agent") {
                FieldContext::UserAgent
            } else if name.as_str().eq_ignore_ascii_case("referer") {
                FieldContext::Referer
            } else if name.as_str().eq_ignore_ascii_case("cookie") {
                FieldContext::Cookie
            } else {
                FieldContext::OtherHeader
            };
            let raw = String::from_utf8_lossy(value.as_bytes());
            let decoded = normalize::decode_percent(raw.as_ref());
            set.scan_field(&decoded, ctx, &mut verdict);
        }

        verdict.mode = set.mode;
        verdict.would_block = verdict.score >= set.threshold;
        verdict.blocked = verdict.would_block && set.mode == WafMode::Block;
        verdict
    }

    /// Inspect a bounded request body buffer and combine/dedupe matches with
    /// the prior header/path/query verdict.
    pub fn inspect_body(
        &self,
        body: &[u8],
        form_urlencoded: bool,
        existing_score: u32,
        existing_matched: &[MatchedRule],
    ) -> Verdict {
        let set = self.rules.load();
        let mut verdict = Verdict {
            score: existing_score,
            matched: existing_matched.to_vec(),
            mode: set.mode,
            would_block: false,
            blocked: false,
        };
        let raw = String::from_utf8_lossy(body);
        let decoded = if form_urlencoded {
            normalize::decode_query(raw.as_ref())
        } else {
            normalize::decode_percent(raw.as_ref())
        };
        set.scan_field(&decoded, FieldContext::Body, &mut verdict);
        verdict.would_block = verdict.score >= set.threshold;
        verdict.blocked = verdict.would_block && set.mode == WafMode::Block;
        verdict
    }
}

/// Starter rule set: literal prefilter for signatures/forbidden UAs/simple
/// payloads, regex deep analysis for SQLi/XSS/LFI/RCE, anomaly-scored.
pub fn builtin_rules() -> Vec<RuleSpec> {
    vec![
        // Scanner User-Agent rules (scoped to User-Agent to avoid path/body FPs)
        RuleSpec::literal("ua-sqlmap", "scanner", "sqlmap", 10).with_target(RuleTarget::UserAgent),
        RuleSpec::literal("ua-nikto", "scanner", "nikto", 10).with_target(RuleTarget::UserAgent),
        RuleSpec::literal("ua-nmap", "scanner", "nmap", 8).with_target(RuleTarget::UserAgent),
        RuleSpec::literal("ua-masscan", "scanner", "masscan", 10)
            .with_target(RuleTarget::UserAgent),
        RuleSpec::literal("ua-nuclei", "scanner", "nuclei", 10).with_target(RuleTarget::UserAgent),
        RuleSpec::literal("ua-gobuster", "scanner", "gobuster", 8)
            .with_target(RuleTarget::UserAgent),
        RuleSpec::literal("ua-dirbuster", "scanner", "dirbuster", 8)
            .with_target(RuleTarget::UserAgent),
        RuleSpec::literal("ua-wpscan", "scanner", "wpscan", 10).with_target(RuleTarget::UserAgent),
        RuleSpec::literal("xss-script-tag", "xss", "<script", 5),
        RuleSpec::literal("xss-javascript-uri", "xss", "javascript:", 5),
        RuleSpec::literal("xss-onerror", "xss", "onerror=", 5),
        RuleSpec::literal("lfi-dotdot-slash", "lfi", "../", 4),
        RuleSpec::literal("lfi-dotdot-backslash", "lfi", "..\\", 4),
        RuleSpec::literal("lfi-etc-passwd", "lfi", "/etc/passwd", 6),
        RuleSpec::literal("lfi-php-wrapper", "lfi", "php://", 6),
        RuleSpec::literal("rce-cmd-exe", "rce", "cmd.exe", 6),
        RuleSpec::literal("rce-powershell", "rce", "powershell", 6),
        // Regex rules (deep analysis, linear-time regex crate)
        RuleSpec::regex("sqli-union-select", "sqli", r"union\s+(?:all\s+)?select", 6),
        RuleSpec::regex(
            "sqli-tautology",
            "sqli",
            r#"(?:'|"|\))\s*(?:or|and)\s+(?:'|"|\d+|true|false)"#,
            6,
        ),
        RuleSpec::regex(
            "sqli-stacked",
            "sqli",
            r";\s*(?:drop|delete|update|insert|alter|create|truncate)\b",
            7,
        ),
        RuleSpec::regex(
            "sqli-time",
            "sqli",
            r"\b(?:sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(",
            7,
        ),
        RuleSpec::regex(
            "xss-event-handler",
            "xss",
            r"<[^>]*\bon(?:error|load|click|mouseover|focus)\s*=",
            6,
        ),
        RuleSpec::regex("xss-iframe", "xss", r"<iframe\b", 5),
        RuleSpec::regex("xss-svg-handler", "xss", r"<svg[^>]*\bon\w+\s*=", 6),
        RuleSpec::regex(
            "lfi-windows-paths",
            "lfi",
            r"(?:win\.ini|boot\.ini|/proc/self/environ)",
            6,
        ),
        RuleSpec::regex(
            "rce-shell-metachar",
            "rce",
            r"(?:;|\||&&|\$\()\s*(?:cat|ls|id|whoami|uname|curl|wget|nc|bash|sh)\b",
            7,
        ),
        RuleSpec::regex(
            "rce-eval-fn",
            "rce",
            r"\b(?:eval|system|exec|passthru|shell_exec|assert)\s*\(",
            7,
        ),
        RuleSpec::regex(
            "rce-shell-flag",
            "rce",
            r"\b(?:cmd|powershell|bash)\s+(?:/c|-c)\b",
            7,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::RateLimitSettings;
    use pingora::http::RequestHeader;

    fn engine(threshold: u32, rules: Vec<RuleSpec>) -> WafEngine {
        WafEngine::new(threshold, rules).unwrap()
    }

    fn get_request(path: &[u8]) -> RequestHeader {
        RequestHeader::build("GET", path, None).unwrap()
    }

    fn settings(threshold: u32, rules: Vec<RuleConfig>) -> WafSettings {
        WafSettings {
            rate_limit: RateLimitSettings {
                requests_per_second: 10,
                burst_size: None,
                uri_requests_per_second: None,
                uri_burst_size: None,
            },
            blacklist_ips: Vec::new(),
            allowlist_ips: Vec::new(),
            trusted_proxies: Vec::new(),
            ip_feeds: Vec::new(),
            threshold,
            rules,
            mode: WafMode::Block,
            max_request_body_bytes: Some(DEFAULT_MAX_REQUEST_BODY_BYTES),
            body_inspection_limit_bytes: Some(DEFAULT_BODY_INSPECTION_LIMIT_BYTES),
            security_headers: SecurityHeadersSettings::default(),
            geoip: crate::state::GeoIpSettings::default(),
            challenge: crate::state::ChallengeSettings::default(),
            rule_mode: RuleMode::Auto,
            disabled_builtin_categories: Vec::new(),
            body_inspection: BodyInspectionSettings::default(),
            request_headers: RequestHeadersSettings::default(),
            honeypot: HoneypotSettings::default(),
            response_inspection: ResponseInspectionSettings::default(),
            alerting: crate::state::AlertingSettings::default(),
            syslog: crate::state::SyslogSettings::default(),
            icap: crate::state::IcapSettings::default(),
            connection_pool: crate::state::ConnectionPoolSettings::default(),
            ..Default::default()
        }
    }

    #[test]
    fn rule_transforms_and_paranoia_levels_apply_at_build_time() {
        let rule = RuleConfig {
            id: "crs-1".to_string(),
            category: "xss".to_string(),
            kind: ConfigRuleKind::Regex,
            target: RuleTarget::Path,
            pattern: r"^/<script>$".to_string(),
            score: 5,
            paranoia_level: Some(2),
            transforms: vec!["html_entity_decode".to_string(), "lowercase".to_string()],
            crs_id: Some(1),
        };
        let mut cfg = settings(5, vec![rule]);
        cfg.rule_mode = RuleMode::CustomOnly;
        cfg.paranoia_level = 1;
        let pl1 = WafEngine::from_settings(&cfg).unwrap();
        let encoded = get_request(b"/&lt;SCRIPT&gt;");
        let verdict = pl1.inspect(&encoded);
        assert!(!verdict.blocked);
        assert!(verdict.matched.is_empty());

        cfg.paranoia_level = 2;
        let pl2 = WafEngine::from_settings(&cfg).unwrap();
        let verdict = pl2.inspect(&encoded);
        assert!(verdict.blocked, "{verdict:?}");
        assert_eq!(verdict.matched[0].id.as_ref(), "crs-1");

        let plain = get_request(b"/%3Cscript%3E");
        assert!(pl2.inspect(&plain).blocked);
        let unrelated = get_request(b"/safe");
        assert!(!pl2.inspect(&unrelated).blocked);

        // Unknown transforms must fail closed at build time.
        let bad_rule = RuleConfig {
            id: "bad-transform".to_string(),
            category: "custom".to_string(),
            kind: ConfigRuleKind::Literal,
            target: RuleTarget::Any,
            pattern: "x".to_string(),
            score: 5,
            paranoia_level: None,
            transforms: vec!["not-a-transform".to_string()],
            crs_id: None,
        };
        let bad_cfg = settings(5, vec![bad_rule]);
        assert!(matches!(
            WafEngine::from_settings(&bad_cfg),
            Err(WafError::Invalid(_))
        ));
    }

    #[test]
    fn builtin_rules_compile() {
        assert!(WafEngine::builtin(5).is_ok());
    }

    #[test]
    fn clean_request_is_not_blocked() {
        let waf = WafEngine::builtin(5).unwrap();
        let mut req = get_request(b"/api/v1/items");
        req.insert_header("User-Agent", "Mozilla/5.0").unwrap();
        let verdict = waf.inspect(&req);
        assert_eq!(verdict.score, 0);
        assert!(verdict.matched.is_empty());
        assert!(!verdict.blocked);
    }

    #[test]
    fn literal_rule_blocks_scanner_user_agent() {
        let waf = engine(
            5,
            vec![RuleSpec::literal("ua-sqlmap", "scanner", "sqlmap", 10)],
        );
        let mut req = get_request(b"/");
        req.insert_header("User-Agent", "sqlmap/1.7.2").unwrap();
        let verdict = waf.inspect(&req);
        assert!(verdict.blocked);
        assert_eq!(verdict.score, 10);
        assert_eq!(verdict.matched.len(), 1);
        assert_eq!(verdict.matched[0].id.as_ref(), "ua-sqlmap");
    }

    #[test]
    fn regex_rule_matches_decoded_query() {
        let waf = engine(
            5,
            vec![RuleSpec::regex(
                "sqli-union-select",
                "sqli",
                r"union\s+(?:all\s+)?select",
                6,
            )],
        );
        let req = get_request(b"/search?q=union%20select%20users");
        let verdict = waf.inspect(&req);
        assert!(verdict.blocked);
        assert_eq!(verdict.score, 6);
    }

    #[test]
    fn double_encoded_path_is_normalized_before_matching() {
        let waf = engine(5, vec![RuleSpec::literal("lfi-dotdot", "lfi", "../", 9)]);
        let req = get_request(b"/search/%252e%252e%252fetc/passwd");
        let verdict = waf.inspect(&req);
        assert!(verdict.blocked);
        assert_eq!(verdict.score, 9);
    }

    #[test]
    fn score_below_threshold_allows() {
        let waf = engine(5, vec![RuleSpec::literal("lfi-dotdot", "lfi", "../", 4)]);
        let req = get_request(b"/search/../x");
        let verdict = waf.inspect(&req);
        assert_eq!(verdict.score, 4);
        assert_eq!(verdict.matched.len(), 1);
        assert!(!verdict.blocked);
    }

    #[test]
    fn score_accumulates_and_dedupes_per_rule() {
        let waf = engine(
            5,
            vec![
                RuleSpec::literal("lfi-dotdot", "lfi", "../", 3),
                RuleSpec::literal("xss-script", "xss", "<script", 3),
            ],
        );
        let mut req = get_request(b"/search?a=../&b=%3Cscript");
        req.insert_header("User-Agent", "<script").unwrap();
        let verdict = waf.inspect(&req);
        assert_eq!(verdict.score, 6);
        assert_eq!(verdict.matched.len(), 2);
        assert!(verdict.blocked);
    }

    #[test]
    fn reload_swaps_rules_lock_free() {
        let waf = engine(5, Vec::new());
        let req = get_request(b"/search/../x");
        assert!(!waf.inspect(&req).blocked);

        waf.reload(5, vec![RuleSpec::literal("lfi-dotdot", "lfi", "../", 9)])
            .unwrap();
        let verdict = waf.inspect(&req);
        assert!(verdict.blocked);
        assert_eq!(verdict.score, 9);
    }

    #[test]
    fn from_settings_maps_custom_rules_and_blocks() {
        let cfg = settings(
            5,
            vec![RuleConfig {
                id: "custom-secret".to_string(),
                category: "custom".to_string(),
                kind: ConfigRuleKind::Literal,
                target: RuleTarget::Any,
                pattern: "top-secret".to_string(),
                score: 9,
                ..Default::default()
            }],
        );
        let waf = WafEngine::from_settings(&cfg).unwrap();
        let mut req = get_request(b"/api");
        req.insert_header("X-Probe", "top-secret").unwrap();
        let verdict = waf.inspect(&req);
        assert!(verdict.blocked);
        assert_eq!(verdict.score, 9);
        assert_eq!(verdict.matched.len(), 1);
        assert_eq!(verdict.matched[0].id.as_ref(), "custom-secret");
    }

    #[test]
    fn from_settings_uses_builtin_rules_when_none_configured() {
        let cfg = settings(5, Vec::new());
        let waf = WafEngine::from_settings(&cfg).unwrap();
        let mut req = get_request(b"/");
        req.insert_header("User-Agent", "sqlmap/1.7.2").unwrap();
        let verdict = waf.inspect(&req);
        assert!(verdict.blocked);
        assert_eq!(verdict.score, 10);
    }

    #[test]
    fn from_settings_rejects_invalid_regex() {
        let cfg = settings(
            5,
            vec![RuleConfig {
                id: "bad-regex".to_string(),
                category: "sqli".to_string(),
                kind: ConfigRuleKind::Regex,
                target: RuleTarget::Any,
                pattern: "(".to_string(),
                score: 5,
                ..Default::default()
            }],
        );
        assert!(matches!(
            WafEngine::from_settings(&cfg),
            Err(WafError::Regex(_))
        ));
    }

    #[test]
    fn apply_settings_swaps_rules_and_threshold_live() {
        let waf = WafEngine::from_settings(&settings(5, Vec::new())).unwrap();
        let mut req = get_request(b"/api");
        req.insert_header("X-Probe", "top-secret").unwrap();
        assert!(!waf.inspect(&req).blocked);

        let mut cfg = settings(
            5,
            vec![RuleConfig {
                id: "custom-secret".to_string(),
                category: "custom".to_string(),
                kind: ConfigRuleKind::Literal,
                target: RuleTarget::Any,
                pattern: "top-secret".to_string(),
                score: 6,
                ..Default::default()
            }],
        );
        waf.apply_settings(&cfg).unwrap();
        let verdict = waf.inspect(&req);
        assert!(verdict.blocked);
        assert_eq!(verdict.score, 6);

        cfg.threshold = 7;
        waf.apply_settings(&cfg).unwrap();
        let verdict = waf.inspect(&req);
        assert!(!verdict.blocked);
        assert_eq!(verdict.score, 6);

        cfg.threshold = 6;
        waf.apply_settings(&cfg).unwrap();
        assert!(waf.inspect(&req).blocked);

        cfg.rules.clear();
        waf.apply_settings(&cfg).unwrap();
        let mut ua_req = get_request(b"/");
        ua_req.insert_header("User-Agent", "sqlmap/1.7.2").unwrap();
        assert!(waf.inspect(&ua_req).blocked);
    }

    #[test]
    fn failed_apply_settings_preserves_previous_rules() {
        let waf = engine(5, vec![RuleSpec::literal("lfi-dotdot", "lfi", "../", 9)]);
        let req = get_request(b"/search/../x");
        assert!(waf.inspect(&req).blocked);

        let bad = settings(
            5,
            vec![RuleConfig {
                id: "bad-regex".to_string(),
                category: "sqli".to_string(),
                kind: ConfigRuleKind::Regex,
                target: RuleTarget::Any,
                pattern: "(".to_string(),
                score: 5,
                ..Default::default()
            }],
        );
        assert!(matches!(waf.apply_settings(&bad), Err(WafError::Regex(_))));

        let verdict = waf.inspect(&req);
        assert!(verdict.blocked);
        assert_eq!(verdict.score, 9);
        assert_eq!(verdict.matched[0].id.as_ref(), "lfi-dotdot");
    }

    #[test]
    fn literal_rule_is_case_insensitive() {
        let waf = engine(
            5,
            vec![RuleSpec::literal("ua-sqlmap", "scanner", "sqlmap", 10)],
        );
        let mut req = get_request(b"/");
        req.insert_header("User-Agent", "SQLMAP/1.7.2").unwrap();
        let verdict = waf.inspect(&req);
        assert!(verdict.blocked);
        assert_eq!(verdict.score, 10);
    }

    #[test]
    fn regex_rule_is_case_insensitive() {
        let waf = engine(
            5,
            vec![RuleSpec::regex(
                "sqli-union-select",
                "sqli",
                r"union\s+select",
                6,
            )],
        );
        let req = get_request(b"/search?q=UNION%20SELECT%20users");
        let verdict = waf.inspect(&req);
        assert!(verdict.blocked);
        assert_eq!(verdict.score, 6);
    }

    #[test]
    fn exact_threshold_boundary_blocks_at_threshold_only() {
        let rules = || vec![RuleSpec::literal("lfi-dotdot", "lfi", "../", 5)];

        let req = get_request(b"/search/../x");
        let at_threshold = engine(5, rules()).inspect(&req);
        assert_eq!(at_threshold.score, 5);
        assert!(at_threshold.blocked);

        let below = engine(6, rules()).inspect(&req);
        assert_eq!(below.score, 5);
        assert!(!below.blocked);
    }

    #[test]
    fn regex_rule_dedupes_across_fields() {
        let waf = engine(
            5,
            vec![RuleSpec::regex(
                "sqli-union-select",
                "sqli",
                r"union\s+select",
                6,
            )],
        );
        let mut req = get_request(b"/union%20select/x?q=union%20select");
        req.insert_header("User-Agent", "union select").unwrap();
        let verdict = waf.inspect(&req);
        assert_eq!(verdict.score, 6);
        assert_eq!(verdict.matched.len(), 1);
        assert!(verdict.blocked);
    }

    #[test]
    fn failed_reload_preserves_previous_rules() {
        let waf = engine(5, vec![RuleSpec::literal("lfi-dotdot", "lfi", "../", 9)]);
        let req = get_request(b"/search/../x");
        assert!(waf.inspect(&req).blocked);

        let result = waf.reload(5, vec![RuleSpec::regex("bad-regex", "sqli", "(", 9)]);
        assert!(matches!(result, Err(WafError::Regex(_))));

        let verdict = waf.inspect(&req);
        assert!(verdict.blocked);
        assert_eq!(verdict.score, 9);
        assert_eq!(verdict.matched[0].id.as_ref(), "lfi-dotdot");
    }

    #[test]
    fn score_saturates_instead_of_overflowing() {
        let waf = engine(
            5,
            vec![
                RuleSpec::literal("lfi-dotdot", "lfi", "../", u32::MAX),
                RuleSpec::literal("search-path", "custom", "search", 5),
            ],
        );
        let req = get_request(b"/search/../x");
        let verdict = waf.inspect(&req);
        assert_eq!(verdict.score, u32::MAX);
        assert_eq!(verdict.matched.len(), 2);
        assert!(verdict.blocked);
    }

    #[test]
    fn invalid_threshold_and_empty_patterns_are_rejected() {
        assert!(matches!(
            WafEngine::new(0, Vec::new()),
            Err(WafError::Invalid(_))
        ));
        assert!(matches!(
            WafEngine::new(5, vec![RuleSpec::literal("r1", "xss", "", 5)]),
            Err(WafError::Invalid(_))
        ));
        assert!(matches!(
            WafEngine::new(5, vec![RuleSpec::regex("r2", "xss", "   ", 5)]),
            Err(WafError::Invalid(_))
        ));
        assert!(matches!(
            WafEngine::new(5, vec![RuleSpec::literal("  ", "xss", "abc", 5)]),
            Err(WafError::Invalid(_))
        ));
        assert!(WafEngine::new(5, vec![RuleSpec::literal("r3", "xss", "abc", 5)]).is_ok());
    }

    #[test]
    fn monitor_mode_flags_without_blocking_and_swaps_live() {
        let mut cfg = settings(
            5,
            vec![RuleConfig {
                id: "xss-script".to_string(),
                category: "xss".to_string(),
                kind: ConfigRuleKind::Literal,
                target: RuleTarget::Any,
                pattern: "<script".to_string(),
                score: 5,
                ..Default::default()
            }],
        );
        cfg.mode = WafMode::Monitor;
        cfg.max_request_body_bytes = Some(1024);

        let waf = WafEngine::from_settings(&cfg).unwrap();
        assert_eq!(waf.mode(), WafMode::Monitor);
        assert_eq!(waf.max_request_body_bytes(), Some(1024));

        let req = get_request(b"/search?q=%3Cscript");
        let verdict = waf.inspect(&req);
        assert_eq!(verdict.mode, WafMode::Monitor);
        assert!(verdict.would_block);
        assert!(!verdict.blocked);

        cfg.mode = WafMode::Block;
        cfg.max_request_body_bytes = None;
        waf.apply_settings(&cfg).unwrap();
        assert_eq!(waf.mode(), WafMode::Block);
        assert_eq!(waf.max_request_body_bytes(), None);

        let verdict = waf.inspect(&req);
        assert_eq!(verdict.mode, WafMode::Block);
        assert!(verdict.would_block);
        assert!(verdict.blocked);
    }

    #[test]
    fn targeted_rules_only_match_designated_fields() {
        let waf = engine(
            5,
            vec![
                RuleSpec::literal("ua-only", "scanner", "sqlmap", 10)
                    .with_target(RuleTarget::UserAgent),
                RuleSpec::literal("path-only", "path", "secret-admin", 6)
                    .with_target(RuleTarget::Path),
                RuleSpec::literal("query-only", "query", "drop_table", 6)
                    .with_target(RuleTarget::Query),
                RuleSpec::literal("referer-only", "referer", "evil.test", 6)
                    .with_target(RuleTarget::Referer),
                RuleSpec::literal("cookie-only", "cookie", "forged=1", 6)
                    .with_target(RuleTarget::Cookie),
                RuleSpec::literal("headers-only", "header", "x-bad", 6)
                    .with_target(RuleTarget::Headers),
                RuleSpec::literal("body-only", "body", "payload-bad", 6)
                    .with_target(RuleTarget::Body),
            ],
        );

        let mut clean = get_request(b"/docs/sqlmap?q=secret-admin&r=evil.test&c=forged=1");
        clean.insert_header("User-Agent", "Mozilla/5.0").unwrap();
        clean
            .insert_header("Referer", "https://example.test/payload-bad")
            .unwrap();
        assert!(!waf.inspect(&clean).blocked);

        let mut ua = get_request(b"/");
        ua.insert_header("User-Agent", "sqlmap/1.7").unwrap();
        assert_eq!(waf.inspect(&ua).matched[0].id.as_ref(), "ua-only");

        assert_eq!(
            waf.inspect(&get_request(b"/secret-admin")).matched[0]
                .id
                .as_ref(),
            "path-only"
        );
        assert_eq!(
            waf.inspect(&get_request(b"/?x=drop_table")).matched[0]
                .id
                .as_ref(),
            "query-only"
        );

        let mut referer = get_request(b"/");
        referer
            .insert_header("Referer", "https://evil.test/")
            .unwrap();
        assert_eq!(waf.inspect(&referer).matched[0].id.as_ref(), "referer-only");

        let mut cookie = get_request(b"/");
        cookie.insert_header("Cookie", "a=1; forged=1").unwrap();
        assert_eq!(waf.inspect(&cookie).matched[0].id.as_ref(), "cookie-only");

        let mut header = get_request(b"/");
        header.insert_header("X-Custom", "x-bad").unwrap();
        assert_eq!(waf.inspect(&header).matched[0].id.as_ref(), "headers-only");

        let body_verdict = waf.inspect_body(b"payload-bad", false, 0, &[]);
        assert!(body_verdict.blocked);
        assert_eq!(body_verdict.matched[0].id.as_ref(), "body-only");
    }

    #[test]
    fn builtin_scanner_ua_does_not_false_positive_on_path() {
        let waf = WafEngine::builtin(5).unwrap();
        let mut req = get_request(b"/docs/sqlmap");
        req.insert_header("User-Agent", "Mozilla/5.0").unwrap();
        assert!(!waf.inspect(&req).blocked);

        let mut scanner = get_request(b"/");
        scanner.insert_header("User-Agent", "sqlmap/1.7").unwrap();
        assert!(waf.inspect(&scanner).blocked);
    }

    #[test]
    fn inspect_body_decodes_dedupes_and_respects_monitor_mode() {
        let mut cfg = settings(
            6,
            vec![
                RuleConfig {
                    id: "sqli-or".to_string(),
                    category: "sqli".to_string(),
                    kind: ConfigRuleKind::Regex,
                    target: RuleTarget::Body,
                    pattern: r"union\s+select".to_string(),
                    score: 4,
                    ..Default::default()
                },
                RuleConfig {
                    id: "hdr-flag".to_string(),
                    category: "custom".to_string(),
                    kind: ConfigRuleKind::Literal,
                    target: RuleTarget::Any,
                    pattern: "flagged".to_string(),
                    score: 3,
                    ..Default::default()
                },
            ],
        );
        cfg.rule_mode = RuleMode::CustomOnly;
        let waf = WafEngine::from_settings(&cfg).unwrap();

        let mut req = get_request(b"/api");
        req.insert_header("X-Test", "flagged").unwrap();
        let hdr_verdict = waf.inspect(&req);
        assert_eq!(hdr_verdict.score, 3);
        assert!(!hdr_verdict.blocked);

        let combined = waf.inspect_body(
            b"q=union+select+1&x=flagged",
            true,
            hdr_verdict.score,
            &hdr_verdict.matched,
        );
        assert_eq!(combined.score, 7);
        assert_eq!(combined.matched.len(), 2);
        assert!(combined.blocked);

        cfg.mode = WafMode::Monitor;
        waf.apply_settings(&cfg).unwrap();
        let monitored = waf.inspect_body(
            br#"{"q":"union select 1"}"#,
            false,
            hdr_verdict.score,
            &hdr_verdict.matched,
        );
        assert_eq!(monitored.score, 7);
        assert!(monitored.would_block);
        assert!(!monitored.blocked);
    }

    #[test]
    fn is_inspectable_content_type_filters_binary_and_multipart() {
        assert_eq!(is_inspectable_content_type(None), (true, false));
        assert_eq!(
            is_inspectable_content_type(Some("application/json; charset=utf-8")),
            (true, false)
        );
        assert_eq!(
            is_inspectable_content_type(Some("application/problem+json")),
            (true, false)
        );
        assert_eq!(
            is_inspectable_content_type(Some("application/x-www-form-urlencoded")),
            (true, true)
        );
        assert_eq!(
            is_inspectable_content_type(Some("text/plain")),
            (true, false)
        );
        assert_eq!(
            is_inspectable_content_type(Some("application/xml")),
            (true, false)
        );
        assert_eq!(
            is_inspectable_content_type(Some("application/octet-stream")),
            (false, false)
        );
        assert_eq!(
            is_inspectable_content_type(Some("multipart/form-data; boundary=abc")),
            (false, false)
        );
        assert_eq!(
            is_inspectable_content_type(Some("image/png")),
            (false, false)
        );
    }

    #[test]
    fn auto_mode_keeps_builtins_with_custom_rules_and_allows_category_disable() {
        let mut cfg = settings(
            5,
            vec![RuleConfig {
                id: "custom-secret".to_string(),
                category: "custom".to_string(),
                kind: ConfigRuleKind::Literal,
                target: RuleTarget::Any,
                pattern: "top-secret".to_string(),
                score: 9,
                ..Default::default()
            }],
        );
        let waf = WafEngine::from_settings(&cfg).unwrap();

        let mut custom_req = get_request(b"/");
        custom_req.insert_header("X-Probe", "top-secret").unwrap();
        assert!(waf.inspect(&custom_req).blocked);

        let mut scanner_req = get_request(b"/");
        scanner_req
            .insert_header("User-Agent", "sqlmap/1.7")
            .unwrap();
        assert!(waf.inspect(&scanner_req).blocked);

        // Disable scanner category only; XSS builtin and custom rule stay active.
        cfg.disabled_builtin_categories = vec!["scanner".to_string()];
        waf.apply_settings(&cfg).unwrap();
        assert!(!waf.inspect(&scanner_req).blocked);
        assert!(waf.inspect(&custom_req).blocked);
        assert!(waf.inspect(&get_request(b"/?q=%3Cscript")).blocked);

        // CustomOnly ignores builtins completely.
        cfg.rule_mode = RuleMode::CustomOnly;
        cfg.disabled_builtin_categories.clear();
        waf.apply_settings(&cfg).unwrap();
        assert!(waf.inspect(&custom_req).blocked);
        assert!(!waf.inspect(&scanner_req).blocked);
        assert!(!waf.inspect(&get_request(b"/?q=%3Cscript")).blocked);
    }

    #[test]
    fn should_inspect_body_honors_auto_custom_off_and_excluded_paths() {
        let mut cfg = settings(5, Vec::new());
        cfg.body_inspection = BodyInspectionSettings {
            mode: BodyInspectionMode::Auto,
            content_types: Vec::new(),
            excluded_paths: vec!["/upload".to_string()],
        };
        let waf = WafEngine::from_settings(&cfg).unwrap();
        assert_eq!(
            waf.should_inspect_body("/api/login", Some("application/json")),
            (true, false)
        );
        assert_eq!(
            waf.should_inspect_body("/upload/file", Some("application/json")),
            (false, false)
        );

        cfg.body_inspection = BodyInspectionSettings {
            mode: BodyInspectionMode::Custom,
            content_types: vec![
                "application/json".to_string(),
                "text/".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            ],
            excluded_paths: Vec::new(),
        };
        waf.apply_settings(&cfg).unwrap();
        assert_eq!(
            waf.should_inspect_body("/a", Some("application/json; charset=utf-8")),
            (true, false)
        );
        assert_eq!(
            waf.should_inspect_body("/a", Some("text/csv")),
            (true, false)
        );
        assert_eq!(
            waf.should_inspect_body("/a", Some("application/x-www-form-urlencoded")),
            (true, true)
        );
        assert_eq!(
            waf.should_inspect_body("/a", Some("application/xml")),
            (false, false)
        );

        cfg.body_inspection.mode = BodyInspectionMode::Off;
        waf.apply_settings(&cfg).unwrap();
        assert_eq!(
            waf.should_inspect_body("/a", Some("application/json")),
            (false, false)
        );
    }

    #[test]
    fn effective_host_settings_merges_overrides_without_clobbering_global() {
        let mut global = settings(
            5,
            vec![RuleConfig {
                id: "global-rule".to_string(),
                category: "custom".to_string(),
                kind: ConfigRuleKind::Literal,
                target: RuleTarget::Any,
                pattern: "g-bad".to_string(),
                score: 5,
                ..Default::default()
            }],
        );
        let policy = HostWafPolicy {
            mode: Some(WafMode::Monitor),
            threshold: Some(9),
            paranoia_level: None,
            rule_mode: Some(RuleMode::Auto),
            disabled_builtin_categories: Some(vec!["xss".to_string()]),
            custom_rules: vec![RuleConfig {
                id: "host-rule".to_string(),
                category: "custom".to_string(),
                kind: ConfigRuleKind::Literal,
                target: RuleTarget::Any,
                pattern: "h-bad".to_string(),
                score: 9,
                ..Default::default()
            }],
            body_inspection_limit_bytes: Some(1024),
            body_inspection: Some(BodyInspectionSettings {
                mode: BodyInspectionMode::Off,
                content_types: Vec::new(),
                excluded_paths: Vec::new(),
            }),
        };
        let merged = effective_host_settings(&global, &policy);
        assert_eq!(merged.mode, WafMode::Monitor);
        assert_eq!(merged.threshold, 9);
        assert_eq!(merged.rules.len(), 2);
        assert_eq!(merged.body_inspection.mode, BodyInspectionMode::Off);
        assert_eq!(merged.body_inspection_limit_bytes, Some(1024));
        assert_eq!(global.mode, WafMode::Block);
        assert_eq!(global.threshold, 5);

        global.rule_mode = RuleMode::CustomOnly;
        let custom_merged = effective_host_settings(
            &global,
            &HostWafPolicy {
                rule_mode: Some(RuleMode::CustomOnly),
                custom_rules: policy.custom_rules,
                ..Default::default()
            },
        );
        assert_eq!(custom_merged.rules.len(), 1);
        assert_eq!(custom_merged.rules[0].id, "host-rule");
    }
}
