// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
//! Bounded OWASP CRS / ModSecurity `SecRule` importer.
//!
//! This is intentionally a subset importer: single (non-chained) `SecRule`
//! directives with common variables, operators, transformations, paranoia
//! metadata, and severity-based anomaly scores are converted into native
//! [`RuleConfig`] entries. Unsupported constructs are reported in
//! [`CrsImportReport::skipped`] with the source line and reason instead of
//! being silently approximated.

use crate::config::{RuleConfig, RuleKind, RuleTarget};
use crate::normalize::Transform;
use serde::Serialize;
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CrsSkippedLine {
    pub line: usize,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CrsImportReport {
    pub imported: usize,
    pub skipped: Vec<CrsSkippedLine>,
    pub rules: Vec<RuleConfig>,
}

/// Parses supported OWASP CRS / ModSecurity `SecRule` directives into native
/// WAF rule configuration. Returns per-line diagnostics for skipped content.
pub fn import_crs(content: &str) -> CrsImportReport {
    let mut report = CrsImportReport {
        imported: 0,
        skipped: Vec::new(),
        rules: Vec::new(),
    };
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut chain_skip_active = false;
    let logical_lines = logical_directive_lines(content);

    for (line_no, raw_line) in logical_lines {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("SecRule") {
            if rest.is_empty() || !(rest.starts_with(char::is_whitespace) || rest.starts_with('"'))
            {
                report.skipped.push(CrsSkippedLine {
                    line: line_no,
                    reason: "malformed SecRule directive".to_string(),
                });
                continue;
            }
            let rest = rest.trim_start();
            let tokens = match split_directive_args(rest) {
                Some(tokens) => tokens,
                None => {
                    report.skipped.push(CrsSkippedLine {
                        line: line_no,
                        reason: "unbalanced quotes in SecRule directive".to_string(),
                    });
                    continue;
                }
            };
            if tokens.len() < 3 {
                report.skipped.push(CrsSkippedLine {
                    line: line_no,
                    reason: "SecRule requires target, operator, and action arguments".to_string(),
                });
                continue;
            }
            let targets = &tokens[0];
            let operator = &tokens[1];
            let actions_raw = &tokens[2];

            let actions = match parse_actions(actions_raw) {
                Ok(actions) => actions,
                Err(reason) => {
                    report.skipped.push(CrsSkippedLine {
                        line: line_no,
                        reason,
                    });
                    continue;
                }
            };

            if chain_skip_active {
                chain_skip_active = actions.has_chain;
                report.skipped.push(CrsSkippedLine {
                    line: line_no,
                    reason: "chained SecRule continuation is not supported".to_string(),
                });
                continue;
            }
            if actions.has_chain {
                chain_skip_active = true;
                report.skipped.push(CrsSkippedLine {
                    line: line_no,
                    reason: "chained SecRule directives are not supported".to_string(),
                });
                continue;
            }
            if let Some(reason) = actions.unsupported_reason() {
                report.skipped.push(CrsSkippedLine {
                    line: line_no,
                    reason,
                });
                continue;
            }

            let id = match actions.id {
                Some(id) => id,
                None => {
                    report.skipped.push(CrsSkippedLine {
                        line: line_no,
                        reason: "SecRule is missing a numeric id action".to_string(),
                    });
                    continue;
                }
            };
            let rule_id = format!("crs-{id}");
            if !seen_ids.insert(rule_id.clone()) {
                report.skipped.push(CrsSkippedLine {
                    line: line_no,
                    reason: format!("duplicate CRS rule id {id}"),
                });
                continue;
            }

            let target = match map_variables(targets) {
                Ok(target) => target,
                Err(reason) => {
                    report.skipped.push(CrsSkippedLine {
                        line: line_no,
                        reason,
                    });
                    continue;
                }
            };
            let (kind, pattern) = match parse_operator(operator) {
                Ok(parsed) => parsed,
                Err(reason) => {
                    report.skipped.push(CrsSkippedLine {
                        line: line_no,
                        reason,
                    });
                    continue;
                }
            };
            if let Err(reason) = validate_pattern(kind, &pattern) {
                report.skipped.push(CrsSkippedLine {
                    line: line_no,
                    reason,
                });
                continue;
            }

            let category = actions.category();
            let paranoia_level = actions.paranoia_level().unwrap_or(1);
            let score = actions.score();
            report.rules.push(RuleConfig {
                id: rule_id,
                category,
                kind,
                target,
                pattern,
                score,
                paranoia_level: Some(paranoia_level),
                transforms: actions.transforms,
                crs_id: Some(id),
            });
            continue;
        }

        if let Some(directive) = line.split_whitespace().next() {
            let reason = match directive {
                "SecAction"
                | "SecDefaultAction"
                | "SecMarker"
                | "SecRuleUpdateTargetById"
                | "SecRuleUpdateActionById"
                | "SecRuleRemoveById"
                | "SecRuleRemoveByTag"
                | "SecRuleRemoveByMsg"
                | "SecRuleRemoveByMetadata"
                | "SecComponentSignature"
                | "SecRequestBodyAccess"
                | "SecResponseBodyAccess"
                | "Include" => {
                    format!("{directive} directives are not imported")
                }
                _ => format!("unsupported line or directive '{directive}'"),
            };
            report.skipped.push(CrsSkippedLine {
                line: line_no,
                reason,
            });
        }
    }

    report.imported = report.rules.len();
    report
}

/// Joins backslash-continued physical lines into logical lines while keeping
/// the first physical line number for diagnostics.
fn logical_directive_lines(content: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut start_line = 0usize;
    for (idx, raw) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim_end_matches('\r');
        if current.is_empty() {
            start_line = line_no;
        } else {
            current.push(' ');
        }
        let trimmed_end = line.trim_end();
        if let Some(without_slash) = trimmed_end.strip_suffix('\\') {
            current.push_str(without_slash.trim_end());
        } else {
            current.push_str(line);
            out.push((start_line, std::mem::take(&mut current)));
        }
    }
    if !current.is_empty() {
        out.push((start_line, current));
    }
    out
}

/// Splits a quoted directive argument list into whitespace-separated tokens,
/// honoring double-quoted segments and backslash escapes.
fn split_directive_args(input: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();
    let mut token_started = false;
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                token_started = true;
            }
            '\\' if in_quotes => {
                if let Some(next) = chars.next() {
                    current.push(next);
                } else {
                    current.push('\\');
                }
            }
            c if c.is_whitespace() && !in_quotes => {
                if token_started {
                    tokens.push(std::mem::take(&mut current));
                    token_started = false;
                }
            }
            c => {
                current.push(c);
                token_started = true;
            }
        }
    }
    if in_quotes {
        return None;
    }
    if token_started {
        tokens.push(current);
    }
    Some(tokens)
}

#[derive(Debug, Default)]
struct ParsedActions {
    id: Option<u32>,
    severity_score: Option<u32>,
    paranoia_level_action: Option<u8>,
    paranoia_level_tag: Option<u8>,
    categories: Vec<String>,
    transforms: Vec<String>,
    has_chain: bool,
    has_unsupported: Option<String>,
}

impl ParsedActions {
    fn paranoia_level(&self) -> Option<u8> {
        self.paranoia_level_action.or(self.paranoia_level_tag)
    }

    fn score(&self) -> u32 {
        self.severity_score.unwrap_or(5)
    }

    fn category(&self) -> String {
        for prefix in [
            ("attack-sqli", "sqli"),
            ("attack-xss", "xss"),
            ("attack-lfi", "lfi"),
            ("attack-rce", "rce"),
            ("attack-session", "session"),
            ("attack-protocol", "protocol"),
            ("attack-scanner", "scanner"),
            ("attack-generic", "generic"),
        ] {
            if self.categories.iter().any(|tag| tag.starts_with(prefix.0)) {
                return prefix.1.to_string();
            }
        }
        "crs".to_string()
    }

    fn unsupported_reason(&self) -> Option<String> {
        self.has_unsupported.clone()
    }
}

fn strip_single_quotes(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        trimmed[1..trimmed.len() - 1]
            .replace("\\'", "'")
            .replace("\\\\", "\\")
    } else {
        trimmed.to_string()
    }
}

/// Splits an action list on commas that are outside single-quoted values.
fn split_action_tokens(actions: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut chars = actions.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\'' => {
                in_single = !in_single;
                current.push(ch);
            }
            '\\' if in_single => {
                current.push(ch);
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            ',' if !in_single => {
                if !current.trim().is_empty() {
                    tokens.push(std::mem::take(&mut current));
                } else {
                    current.clear();
                }
            }
            c => current.push(c),
        }
    }
    if !current.trim().is_empty() {
        tokens.push(current);
    }
    tokens
}

fn parse_actions(raw: &str) -> Result<ParsedActions, String> {
    let mut actions = ParsedActions::default();
    for token in split_action_tokens(raw) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let (key, value) = match token.split_once(':') {
            Some((key, value)) => (key.trim().to_ascii_lowercase(), strip_single_quotes(value)),
            None => (token.to_ascii_lowercase(), String::new()),
        };
        match key.as_str() {
            "id" => match value.parse::<u32>() {
                Ok(id) => actions.id = Some(id),
                Err(_) => {
                    return Err(format!("action id '{value}' is not a positive integer"));
                }
            },
            "chain" => actions.has_chain = true,
            "t" => {
                if value.trim().is_empty() {
                    continue;
                }
                match Transform::parse_strict(&value) {
                    Ok(Some(transform)) => {
                        let name = transform.as_str().to_string();
                        if !actions.transforms.contains(&name) {
                            actions.transforms.push(name);
                        }
                    }
                    Ok(None) => {}
                    Err(_) => {
                        actions.has_unsupported =
                            Some(format!("unsupported transform 't:{value}'"));
                    }
                }
            }
            "severity" => {
                actions.severity_score = Some(match value.trim().to_ascii_uppercase().as_str() {
                    "CRITICAL" | "2" => 10,
                    "ERROR" | "3" => 8,
                    "WARNING" | "4" => 6,
                    "NOTICE" | "5" => 4,
                    _ => 5,
                });
            }
            "paranoia-level" => {
                if let Ok(level) = value.trim().parse::<u8>() {
                    if (1..=4).contains(&level) {
                        actions.paranoia_level_action = Some(level);
                    } else {
                        actions.has_unsupported = Some(format!("invalid paranoia-level '{value}'"));
                    }
                } else {
                    actions.has_unsupported = Some(format!("invalid paranoia-level '{value}'"));
                }
            }
            "tag" => {
                let tag = value.trim().to_ascii_lowercase();
                if let Some(level) = tag.strip_prefix("paranoia-level/")
                    && let Ok(parsed) = level.parse::<u8>()
                    && (1..=4).contains(&parsed)
                {
                    actions.paranoia_level_tag = Some(parsed);
                }
                actions.categories.push(tag);
            }
            "ctl" | "skip" | "skipafter" | "execute" => {
                actions.has_unsupported =
                    Some(format!("action '{key}' has no safe native equivalent"));
            }
            // Known metadata / scoring / logging actions with no direct effect
            // on our native rule evaluation.
            "phase" | "msg" | "rev" | "ver" | "status" | "log" | "nolog" | "auditlog"
            | "noauditlog" | "deny" | "block" | "drop" | "pass" | "capture" | "multimatch"
            | "setvar" | "expirevar" | "requestbodyaccess" => {}
            _ => {}
        }
    }
    Ok(actions)
}

fn map_variables(raw: &str) -> Result<RuleTarget, String> {
    let mut targets = Vec::new();
    for variable in raw.split('|') {
        let variable = variable.trim();
        if variable.is_empty() {
            continue;
        }
        if variable.starts_with('!') {
            return Err(format!("variable exclusion '{variable}' is not supported"));
        }
        let upper = variable.to_ascii_uppercase();
        let mapped = match upper.as_str() {
            "REQUEST_URI" | "REQUEST_URI_RAW" | "REQUEST_FILENAME" | "REQUEST_BASENAME"
            | "REQUEST_LINE" => Some(RuleTarget::Path),
            "QUERY_STRING" | "ARGS_GET" | "ARGS_GET_NAMES" => Some(RuleTarget::Query),
            "ARGS" | "ARGS_NAMES" | "ARGS_COMBINED_SIZE" => Some(RuleTarget::Any),
            "ARGS_POST" | "ARGS_POST_NAMES" | "REQUEST_BODY" => Some(RuleTarget::Body),
            "REQUEST_COOKIES" | "REQUEST_COOKIES_NAMES" | "ARGS_COOKIE" => Some(RuleTarget::Cookie),
            "REQUEST_HEADERS" | "REQUEST_HEADERS_NAMES" => Some(RuleTarget::Headers),
            "REQUEST_HEADERS:USER-AGENT" => Some(RuleTarget::UserAgent),
            "REQUEST_HEADERS:REFERER" => Some(RuleTarget::Referer),
            "REQUEST_HEADERS:COOKIE" => Some(RuleTarget::Cookie),
            other if other.starts_with("REQUEST_HEADERS:") => Some(RuleTarget::Headers),
            _ => None,
        };
        if let Some(target) = mapped {
            if !targets.contains(&target) {
                targets.push(target);
            }
        } else {
            return Err(format!("unsupported variable '{variable}'"));
        }
    }
    match targets.len() {
        0 => Err("SecRule has no supported variables".to_string()),
        1 => Ok(targets[0]),
        _ => Ok(RuleTarget::Any),
    }
}

fn regex_escape_literal(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn parse_operator(raw: &str) -> Result<(RuleKind, String), String> {
    let trimmed = raw.trim();
    let (operator, argument) = if let Some(rest) = trimmed.strip_prefix('@') {
        match rest.find(char::is_whitespace) {
            Some(pos) => (&rest[..pos], rest[pos..].trim_start()),
            None => (rest, ""),
        }
    } else {
        ("rx", trimmed)
    };
    let op = operator.to_ascii_lowercase();
    match op.as_str() {
        "rx" => {
            if argument.trim().is_empty() {
                return Err("@rx operator requires a pattern".to_string());
            }
            Ok((RuleKind::Regex, argument.to_string()))
        }
        "contains" => {
            if argument.trim().is_empty() {
                return Err("@contains operator requires a pattern".to_string());
            }
            Ok((RuleKind::Literal, argument.to_string()))
        }
        "containsword" => {
            if argument.trim().is_empty() {
                return Err("@containsWord operator requires a pattern".to_string());
            }
            Ok((
                RuleKind::Regex,
                format!(r"\b{}\b", regex_escape_literal(argument)),
            ))
        }
        "streq" | "strmatch" => Ok((
            RuleKind::Regex,
            format!("^{}$", regex_escape_literal(argument)),
        )),
        "beginswith" => Ok((
            RuleKind::Regex,
            format!("^{}", regex_escape_literal(argument)),
        )),
        "endswith" => Ok((
            RuleKind::Regex,
            format!("{}$", regex_escape_literal(argument)),
        )),
        "pm" => {
            let words: Vec<String> = argument
                .split_whitespace()
                .map(regex_escape_literal)
                .collect();
            if words.is_empty() {
                return Err("@pm operator requires at least one word".to_string());
            }
            Ok((RuleKind::Regex, format!("(?:{})", words.join("|"))))
        }
        "pmfromfile" => {
            Err("@pmFromFile is not supported (inline data files are not read)".to_string())
        }
        "detectsqli" | "detectxss" => Err(format!(
            "@{operator} (libinjection) is not supported; rely on built-in sqli/xss rules"
        )),
        "within" => Err("@within is not supported".to_string()),
        "ipmatch" => Err("@ipMatch is not supported; use IP/CIDR lists instead".to_string()),
        other => Err(format!("unsupported operator '@{other}'")),
    }
}

fn validate_pattern(kind: RuleKind, pattern: &str) -> Result<(), String> {
    match kind {
        RuleKind::Literal => {
            if pattern.is_empty() {
                return Err("empty literal pattern".to_string());
            }
            Ok(())
        }
        RuleKind::Regex => regex::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .size_limit(10 * 1024 * 1024)
            .build()
            .map(|_| ())
            .map_err(|err| format!("invalid regex pattern: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_basic_rules_with_metadata_and_transforms() {
        let input = r#"
# OWASP CRS excerpt
SecRule REQUEST_URI "@rx ^/(?:admin|wp-admin)" \
    "id:920350,phase:1,deny,status:403,msg:'Admin path',severity:'CRITICAL',t:none,t:urlDecodeUni,t:lowercase,tag:'OWASP_CRS',tag:'attack-protocol',tag:'paranoia-level/2'"
SecRule ARGS "@contains <script>" "id:941100,phase:2,block,severity:'WARNING',paranoia-level:3,t:htmlEntityDecode,tag:'attack-xss'"
SecRule REQUEST_HEADERS:User-Agent "@pm sqlmap nikto" "id:913100,phase:1,pass,severity:'ERROR'"
"#;
        let report = import_crs(input);
        assert_eq!(report.imported, 3, "{:?}", report);
        assert!(report.skipped.is_empty(), "{:?}", report.skipped);

        let first = &report.rules[0];
        assert_eq!(first.id, "crs-920350");
        assert_eq!(first.category, "protocol");
        assert_eq!(first.target, RuleTarget::Path);
        assert_eq!(first.kind, RuleKind::Regex);
        assert_eq!(first.score, 10);
        assert_eq!(first.paranoia_level, Some(2));
        assert_eq!(first.crs_id, Some(920350));
        assert_eq!(
            first.transforms,
            vec!["url_decode_uni".to_string(), "lowercase".to_string()]
        );

        let second = &report.rules[1];
        assert_eq!(second.category, "xss");
        assert_eq!(second.target, RuleTarget::Any);
        assert_eq!(second.kind, RuleKind::Literal);
        assert_eq!(second.score, 6);
        assert_eq!(second.paranoia_level, Some(3));
        assert_eq!(second.transforms, vec!["html_entity_decode".to_string()]);

        let third = &report.rules[2];
        assert_eq!(third.target, RuleTarget::UserAgent);
        assert_eq!(third.kind, RuleKind::Regex);
        assert_eq!(third.score, 8);
    }

    #[test]
    fn reports_skipped_constructs_without_importing_broken_rules() {
        let input = r#"
SecAction "id:900001,phase:1,nolog,pass,setvar:'tx.anomaly_score=0'"
SecRule ARGS "@rx foo" "id:1,phase:2,chain,deny"
SecRule REQUEST_HEADERS:Host "@rx bar" "id:2,phase:2,deny"
SecRule ARGS "@detectSQLi" "id:3,phase:2,deny,severity:'CRITICAL'"
SecRule ARGS "@rx (" "id:4,phase:2,deny"
SecRule ARGS "@rx foo" "id:5,t:bogusTransform,deny"
SecRule ARGS "@rx foo" "id:6,ctl:ruleEngine=Off,deny"
SecRule REQUEST_METHOD "@streq POST" "id:7,deny"
SecRule ARGS "@rx foo" "id:8,deny"
SecRule ARGS "@rx foo" "id:8,deny"
"#;
        let report = import_crs(input);
        assert_eq!(report.imported, 1, "{:?}", report.rules);
        assert_eq!(report.rules[0].id, "crs-8");
        let reasons: Vec<&str> = report.skipped.iter().map(|s| s.reason.as_str()).collect();
        assert!(reasons.iter().any(|r| r.contains("chained")));
        assert!(reasons.iter().any(|r| r.contains("unsupported variable")));
        assert!(reasons.iter().any(|r| r.contains("libinjection")));
        assert!(reasons.iter().any(|r| r.contains("invalid regex")));
        assert!(reasons.iter().any(|r| r.contains("unsupported transform")));
        assert!(reasons.iter().any(|r| r.contains("ction 'ctl'")));
        assert!(reasons.iter().any(|r| r.contains("duplicate CRS rule id")));
        // Stats line inside quoted SecRule string can appear as continuation collateral only when malformed.
        let stats_skips = report
            .skipped
            .iter()
            .filter(|s| s.reason.contains("SecAction"))
            .count();
        assert_eq!(stats_skips, 1);
    }

    #[test]
    fn handles_operator_variants_and_variable_mapping() {
        let report = import_crs(
            r#"
SecRule QUERY_STRING "@streq abc" "id:10,deny"
SecRule ARGS_POST "@beginsWith pre" "id:11,deny"
SecRule REQUEST_COOKIES "@endsWith suf" "id:12,deny"
SecRule REQUEST_HEADERS "@containsWord token" "id:13,deny"
SecRule REQUEST_URI|REQUEST_FILENAME "@rx ^/x" "id:14,deny"
SecRule ARGS|REQUEST_HEADERS "@rx y" "id:15,deny"
"#,
        );
        assert_eq!(report.imported, 6, "{:?}", report.skipped);
        assert_eq!(report.rules[0].target, RuleTarget::Query);
        assert_eq!(report.rules[0].kind, RuleKind::Regex);
        assert_eq!(report.rules[1].target, RuleTarget::Body);
        assert_eq!(report.rules[2].target, RuleTarget::Cookie);
        assert_eq!(report.rules[3].target, RuleTarget::Headers);
        assert_eq!(report.rules[4].target, RuleTarget::Path);
        assert_eq!(report.rules[5].target, RuleTarget::Any);
    }
}
