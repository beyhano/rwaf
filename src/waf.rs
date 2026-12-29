use crate::config::{RuleConfig, RuleKind as ConfigRuleKind};
use crate::normalize;
use crate::state::WafSettings;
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
    pub pattern: String,
    pub score: u32,
}

impl RuleSpec {
    pub fn literal(id: &str, category: &str, pattern: &str, score: u32) -> Self {
        Self {
            id: Arc::from(id),
            category: Arc::from(category),
            kind: RuleKind::Literal,
            pattern: pattern.to_owned(),
            score,
        }
    }

    pub fn regex(id: &str, category: &str, pattern: &str, score: u32) -> Self {
        Self {
            id: Arc::from(id),
            category: Arc::from(category),
            kind: RuleKind::Regex,
            pattern: pattern.to_owned(),
            score,
        }
    }
}

impl From<&RuleConfig> for RuleSpec {
    fn from(cfg: &RuleConfig) -> Self {
        let kind = match cfg.kind {
            ConfigRuleKind::Literal => RuleKind::Literal,
            ConfigRuleKind::Regex => RuleKind::Regex,
        };
        Self {
            id: Arc::from(cfg.id.as_str()),
            category: Arc::from(cfg.category.as_str()),
            kind,
            pattern: cfg.pattern.clone(),
            score: cfg.score,
        }
    }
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

struct RuleSet {
    threshold: u32,
    prefilter: AhoCorasick,
    prefilter_rules: Vec<RuleSpec>,
    deep: regex::RegexSet,
    deep_rules: Vec<RuleSpec>,
}

impl RuleSet {
    fn build(threshold: u32, rules: &[RuleSpec]) -> Result<Self, WafError> {
        if threshold == 0 {
            return Err(WafError::Invalid(
                "threshold must be greater than 0".to_string(),
            ));
        }

        let mut literal_patterns: Vec<&str> = Vec::new();
        let mut prefilter_rules: Vec<RuleSpec> = Vec::new();
        let mut regex_patterns: Vec<&str> = Vec::new();
        let mut deep_rules: Vec<RuleSpec> = Vec::new();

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
            match rule.kind {
                RuleKind::Literal => {
                    literal_patterns.push(rule.pattern.as_str());
                    prefilter_rules.push(rule.clone());
                }
                RuleKind::Regex => {
                    regex_patterns.push(rule.pattern.as_str());
                    deep_rules.push(rule.clone());
                }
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

        Ok(Self {
            threshold,
            prefilter,
            prefilter_rules,
            deep,
            deep_rules,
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

    fn scan_field(&self, field: &str, verdict: &mut Verdict) {
        if field.is_empty() {
            return;
        }
        for found in self.prefilter.find_overlapping_iter(field) {
            if let Some(rule) = self.prefilter_rules.get(found.pattern().as_usize()) {
                Self::record(verdict, rule);
            }
        }
        for index in self.deep.matches(field).iter() {
            if let Some(rule) = self.deep_rules.get(index) {
                Self::record(verdict, rule);
            }
        }
    }
}

fn build_rule_set(settings: &WafSettings) -> Result<RuleSet, WafError> {
    let rules = if settings.rules.is_empty() {
        builtin_rules()
    } else {
        settings.rules.iter().map(RuleSpec::from).collect()
    };
    RuleSet::build(settings.threshold, &rules)
}

pub struct WafEngine {
    rules: ArcSwap<RuleSet>,
}

impl WafEngine {
    pub fn new(threshold: u32, rules: Vec<RuleSpec>) -> Result<Self, WafError> {
        let set = RuleSet::build(threshold, &rules)?;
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

    /// Lock-free rule swap: builds the new set first, then atomically stores it.
    pub fn reload(&self, threshold: u32, rules: Vec<RuleSpec>) -> Result<(), WafError> {
        let set = RuleSet::build(threshold, &rules)?;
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
        set.scan_field(&path, &mut verdict);

        if let Some(query) = req.uri.query() {
            let decoded_query = normalize::decode_query(query);
            set.scan_field(&decoded_query, &mut verdict);
        }

        for (_name, value) in req.headers.iter() {
            let raw = String::from_utf8_lossy(value.as_bytes());
            let decoded = normalize::decode_percent(raw.as_ref());
            set.scan_field(&decoded, &mut verdict);
        }

        verdict.blocked = verdict.score >= set.threshold;
        verdict
    }
}

/// Starter rule set: literal prefilter for signatures/forbidden UAs/simple
/// payloads, regex deep analysis for SQLi/XSS/LFI/RCE, anomaly-scored.
pub fn builtin_rules() -> Vec<RuleSpec> {
    vec![
        // Literal rules (Aho-Corasick, O(n) single pass)
        RuleSpec::literal("ua-sqlmap", "scanner", "sqlmap", 10),
        RuleSpec::literal("ua-nikto", "scanner", "nikto", 10),
        RuleSpec::literal("ua-nmap", "scanner", "nmap", 8),
        RuleSpec::literal("ua-masscan", "scanner", "masscan", 10),
        RuleSpec::literal("ua-nuclei", "scanner", "nuclei", 10),
        RuleSpec::literal("ua-gobuster", "scanner", "gobuster", 8),
        RuleSpec::literal("ua-dirbuster", "scanner", "dirbuster", 8),
        RuleSpec::literal("ua-wpscan", "scanner", "wpscan", 10),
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
            },
            blacklist_ips: Vec::new(),
            threshold,
            rules,
        }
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
                pattern: "top-secret".to_string(),
                score: 9,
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
                pattern: "(".to_string(),
                score: 5,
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
                pattern: "top-secret".to_string(),
                score: 6,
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
                pattern: "(".to_string(),
                score: 5,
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
}
