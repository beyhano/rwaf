// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use percent_encoding::percent_decode_str;
use std::borrow::Cow;

/// Maximum number of decode passes. Protects against pathological
/// multi-encoded payloads while defeating common single/double encoding bypasses.
pub const MAX_DECODE_ROUNDS: usize = 3;

/// Percent-decode a value repeatedly until stable or the round cap is reached.
/// Returns a borrow when the input needs no decoding (zero-allocation fast path).
pub fn decode_percent(input: &str) -> Cow<'_, str> {
    let mut current = Cow::Borrowed(input);
    for _ in 0..MAX_DECODE_ROUNDS {
        if !current.contains('%') {
            break;
        }
        let decoded = percent_decode_str(current.as_ref()).decode_utf8_lossy();
        if decoded.as_ref() == current.as_ref() {
            break;
        }
        let owned = decoded.into_owned();
        current = Cow::Owned(owned);
    }
    current
}

/// Decode a query string: application/x-www-form-urlencoded `+` means space,
/// then percent-decode repeatedly (anti-bypass). Borrows when no decoding applies.
pub fn decode_query(input: &str) -> Cow<'_, str> {
    let mut current = if input.contains('+') {
        Cow::Owned(input.replace('+', " "))
    } else {
        Cow::Borrowed(input)
    };
    for _ in 0..MAX_DECODE_ROUNDS {
        if !current.contains('%') {
            break;
        }
        let decoded = percent_decode_str(current.as_ref()).decode_utf8_lossy();
        if decoded.as_ref() == current.as_ref() {
            break;
        }
        let owned = decoded.into_owned();
        current = Cow::Owned(owned);
    }
    current
}

/// Folds fullwidth ASCII, zero-width characters, and common Cyrillic/Greek
/// homoglyphs into their ASCII lookalikes so keyword rules cannot be bypassed
/// with visually equivalent characters.
fn fold_unicode_confusables(input: &str) -> Option<String> {
    if !input.chars().any(|c| (c as u32) >= 0x80 && !c.is_ascii()) {
        return None;
    }
    let mut changed = false;
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let mapped = match ch {
            '\u{3000}' => Some(' '),
            '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}' => Some('\u{0}'),
            '\u{FF01}'..='\u{FF5E}' => char::from_u32(ch as u32 - 0xFEE0),
            '\u{0430}' | '\u{03B1}' => Some('a'),
            '\u{0435}' | '\u{03B5}' => Some('e'),
            '\u{043E}' | '\u{03BF}' => Some('o'),
            '\u{0440}' | '\u{03C1}' => Some('p'),
            '\u{0441}' => Some('c'),
            '\u{0445}' | '\u{03C7}' => Some('x'),
            '\u{0443}' => Some('y'),
            '\u{0456}' | '\u{03B9}' => Some('i'),
            '\u{0458}' => Some('j'),
            '\u{0455}' => Some('s'),
            '\u{043A}' | '\u{03BA}' => Some('k'),
            '\u{03BD}' => Some('v'),
            '\u{03C4}' => Some('t'),
            _ => None,
        };
        match mapped {
            Some('\u{0}') => {
                changed = true;
            }
            Some(replacement) => {
                changed = true;
                out.push(replacement);
            }
            None => out.push(ch),
        }
    }
    changed.then_some(out)
}

/// Builds the normalized scan variants for a field: the base decoded value
/// plus one hardened variant (unicode/URL/HTML/JS/comment/slash/null
/// normalization, with path resolution for path fields). Variants that equal
/// the base or each other are skipped.
pub fn baseline_scan_variants(input: &str, is_path: bool) -> Vec<std::borrow::Cow<'_, str>> {
    let mut transforms = vec![
        Transform::UrlDecodeUni,
        Transform::HtmlEntityDecode,
        Transform::RemoveNulls,
        Transform::JsDecode,
        Transform::CompressWhitespace,
    ];
    if is_path {
        transforms.push(Transform::NormalizePath);
    }
    let mut hardened = apply_transforms(input, &transforms);
    if let Some(folded) = fold_unicode_confusables(hardened.as_ref()) {
        hardened = std::borrow::Cow::Owned(folded);
    }
    let mut variants = vec![std::borrow::Cow::Borrowed(input)];
    if hardened.as_ref() != input {
        variants.push(hardened.clone());
    }
    if hardened.as_ref().contains("/*") || hardened.as_ref().contains("*/") {
        let mut comment_transforms = transforms.clone();
        comment_transforms.push(Transform::ReplaceComments);
        let replaced = apply_transforms(input, &comment_transforms);
        if replaced.as_ref() != input && !variants.iter().any(|v| v.as_ref() == replaced.as_ref()) {
            variants.push(std::borrow::Cow::Owned(replaced.into_owned()));
        }
        let mut remove_transforms = transforms;
        remove_transforms.push(Transform::RemoveComments);
        let removed = apply_transforms(input, &remove_transforms);
        if removed.as_ref() != input && !variants.iter().any(|v| v.as_ref() == removed.as_ref()) {
            variants.push(std::borrow::Cow::Owned(removed.into_owned()));
        }
    }
    variants
}

/// Canonical transformation pipeline steps supported by custom and imported
/// (OWASP CRS-style) WAF rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transform {
    Lowercase,
    UrlDecode,
    UrlDecodeUni,
    HtmlEntityDecode,
    RemoveNulls,
    ReplaceNulls,
    CompressWhitespace,
    RemoveWhitespace,
    Trim,
    NormalizePath,
    RemoveComments,
    ReplaceComments,
    RemoveCommentsChar,
    JsDecode,
}

impl Transform {
    pub const ALL: &'static [Transform] = &[
        Self::Lowercase,
        Self::UrlDecode,
        Self::UrlDecodeUni,
        Self::HtmlEntityDecode,
        Self::RemoveNulls,
        Self::ReplaceNulls,
        Self::CompressWhitespace,
        Self::RemoveWhitespace,
        Self::Trim,
        Self::NormalizePath,
        Self::RemoveComments,
        Self::ReplaceComments,
        Self::RemoveCommentsChar,
        Self::JsDecode,
    ];

    /// Parses a canonical (snake_case) or CRS (`htmlEntityDecode`, etc.)
    /// transformation name case-insensitively.
    pub fn parse(raw: &str) -> Option<Self> {
        let normalized: String = raw
            .trim()
            .chars()
            .filter(|c| *c != '_' && *c != '-')
            .map(|c| c.to_ascii_lowercase())
            .collect();
        match normalized.as_str() {
            "none" => None,
            "lowercase" => Some(Self::Lowercase),
            "urldecode" => Some(Self::UrlDecode),
            "urldecodeuni" => Some(Self::UrlDecodeUni),
            "htmlentitydecode" => Some(Self::HtmlEntityDecode),
            "removenulls" => Some(Self::RemoveNulls),
            "replacenulls" => Some(Self::ReplaceNulls),
            "compresswhitespace" => Some(Self::CompressWhitespace),
            "removewhitespace" => Some(Self::RemoveWhitespace),
            "trim" => Some(Self::Trim),
            "normalizepath" => Some(Self::NormalizePath),
            "removecomments" => Some(Self::RemoveComments),
            "replacecomments" => Some(Self::ReplaceComments),
            "removecommentschar" => Some(Self::RemoveCommentsChar),
            "jsdecode" => Some(Self::JsDecode),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Lowercase => "lowercase",
            Self::UrlDecode => "url_decode",
            Self::UrlDecodeUni => "url_decode_uni",
            Self::HtmlEntityDecode => "html_entity_decode",
            Self::RemoveNulls => "remove_nulls",
            Self::ReplaceNulls => "replace_nulls",
            Self::CompressWhitespace => "compress_whitespace",
            Self::RemoveWhitespace => "remove_whitespace",
            Self::Trim => "trim",
            Self::NormalizePath => "normalize_path",
            Self::RemoveComments => "remove_comments",
            Self::ReplaceComments => "replace_comments",
            Self::RemoveCommentsChar => "remove_comments_char",
            Self::JsDecode => "js_decode",
        }
    }

    pub fn parse_strict(raw: &str) -> Result<Option<Transform>, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        if trimmed.eq_ignore_ascii_case("none") {
            return Ok(None);
        }
        Self::parse(trimmed)
            .map(Some)
            .ok_or_else(|| format!("unknown transform '{raw}'"))
    }
}

fn decode_url_once(input: &str) -> Option<String> {
    if !input.contains('%') {
        return None;
    }
    let decoded = percent_decode_str(input).decode_utf8_lossy().into_owned();
    (decoded != input).then_some(decoded)
}

fn decode_url_uni(input: &str) -> Option<String> {
    let mut changed = false;
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 5 < bytes.len()
            && (bytes[i + 1] == b'u' || bytes[i + 1] == b'U')
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 2..i + 6])
            && let Ok(code) = u32::from_str_radix(hex, 16)
            && let Some(ch) = char::from_u32(code)
        {
            out.push(ch);
            i += 6;
            changed = true;
            continue;
        }
        let ch = input[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    let base = if changed {
        percent_decode_str(&out).decode_utf8_lossy().into_owned()
    } else {
        decode_url_once(input)?
    };
    (base != input).then_some(base)
}

fn decode_html_entities(input: &str) -> Option<String> {
    if !input.contains('&') {
        return None;
    }
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut changed = false;
    while i < chars.len() {
        if chars[i] == '&'
            && let Some(rel_end) = chars[i + 1..].iter().position(|c| *c == ';')
        {
            let end = i + 1 + rel_end;
            if end - i <= 12 {
                let entity: String = chars[i + 1..end].iter().collect();
                let decoded = match entity.as_str() {
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "amp" => Some('&'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" => Some(' '),
                    _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                        u32::from_str_radix(&entity[2..], 16)
                            .ok()
                            .and_then(char::from_u32)
                    }
                    _ if entity.starts_with('#') => {
                        entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                    }
                    _ => None,
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                    i = end + 1;
                    changed = true;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    changed.then_some(out)
}

fn normalize_path_slashes(input: &str) -> Option<String> {
    if !input.contains('\\')
        && !input.contains("//")
        && !input.contains("/./")
        && !input.contains("/../")
    {
        return None;
    }
    let replaced = input.replace('\\', "/");
    let absolute = replaced.starts_with('/');
    let trailing_slash = replaced.ends_with('/') && replaced.len() > 1;
    let mut parts: Vec<&str> = Vec::new();
    for segment in replaced.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if matches!(parts.last(), Some(last) if *last != "..") {
                    parts.pop();
                } else if !absolute {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    let mut out = String::with_capacity(replaced.len());
    if absolute {
        out.push('/');
    }
    out.push_str(&parts.join("/"));
    if trailing_slash && !out.ends_with('/') && !out.is_empty() {
        out.push('/');
    }
    (out != input).then_some(out)
}

fn strip_block_comments(input: &str, replacement: &str) -> Option<String> {
    if !input.contains("/*") && !input.contains("*/") {
        return None;
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut changed = false;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find("*/") {
            out.push_str(replacement);
            rest = &after[end + 2..];
        } else {
            rest = "";
            changed = true;
            break;
        }
        changed = true;
    }
    out.push_str(rest);
    changed.then_some(out)
}

fn remove_comment_chars(input: &str) -> Option<String> {
    if !input.contains("/*")
        && !input.contains("*/")
        && !input.contains("--")
        && !input.contains('#')
    {
        return None;
    }
    let out = input
        .replace("/*", "")
        .replace("*/", "")
        .replace("--", "")
        .replace('#', "");
    (out != input).then_some(out)
}

fn decode_js_escapes(input: &str) -> Option<String> {
    if !input.contains('\\') {
        return None;
    }
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut changed = false;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            let next = chars[i + 1];
            match next {
                'n' => {
                    out.push('\n');
                    i += 2;
                    changed = true;
                    continue;
                }
                'r' => {
                    out.push('\r');
                    i += 2;
                    changed = true;
                    continue;
                }
                't' => {
                    out.push('\t');
                    i += 2;
                    changed = true;
                    continue;
                }
                'b' => {
                    out.push('\u{0008}');
                    i += 2;
                    changed = true;
                    continue;
                }
                'f' => {
                    out.push('\u{000c}');
                    i += 2;
                    changed = true;
                    continue;
                }
                'v' => {
                    out.push('\u{000b}');
                    i += 2;
                    changed = true;
                    continue;
                }
                '\\' | '\'' | '"' => {
                    out.push(next);
                    i += 2;
                    changed = true;
                    continue;
                }
                'x' if i + 3 < chars.len() => {
                    let hex: String = chars[i + 2..i + 4].iter().collect();
                    if let Ok(code) = u8::from_str_radix(&hex, 16) {
                        out.push(char::from(code));
                        i += 4;
                        changed = true;
                        continue;
                    }
                }
                'u' if i + 5 < chars.len() => {
                    let hex: String = chars[i + 2..i + 6].iter().collect();
                    if let Ok(code) = u32::from_str_radix(&hex, 16)
                        && let Some(ch) = char::from_u32(code)
                    {
                        out.push(ch);
                        i += 6;
                        changed = true;
                        continue;
                    }
                }
                _ => {}
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    changed.then_some(out)
}

/// Applies a rule-scoped transformation pipeline in order. Returns a borrowed
/// string when the pipeline makes no changes.
pub fn apply_transforms<'a>(input: &'a str, transforms: &[Transform]) -> Cow<'a, str> {
    if transforms.is_empty() {
        return Cow::Borrowed(input);
    }
    let mut current = Cow::Borrowed(input);
    for transform in transforms {
        let next = match transform {
            Transform::Lowercase => {
                let lowered = current.to_ascii_lowercase();
                (lowered != current.as_ref()).then_some(lowered)
            }
            Transform::UrlDecode => decode_url_once(current.as_ref()),
            Transform::UrlDecodeUni => decode_url_uni(current.as_ref()),
            Transform::HtmlEntityDecode => decode_html_entities(current.as_ref()),
            Transform::RemoveNulls => {
                let cleaned: String = current.chars().filter(|c| *c != '\0').collect();
                (cleaned != current.as_ref()).then_some(cleaned)
            }
            Transform::ReplaceNulls => {
                let replaced = current.replace('\0', " ");
                (replaced != current.as_ref()).then_some(replaced)
            }
            Transform::CompressWhitespace => {
                let mut out = String::with_capacity(current.len());
                let mut pending_space = false;
                for ch in current.chars() {
                    if ch.is_whitespace() {
                        pending_space = !out.is_empty();
                    } else {
                        if pending_space {
                            out.push(' ');
                            pending_space = false;
                        }
                        out.push(ch);
                    }
                }
                (out != current.as_ref()).then_some(out)
            }
            Transform::RemoveWhitespace => {
                let cleaned: String = current.chars().filter(|c| !c.is_whitespace()).collect();
                (cleaned != current.as_ref()).then_some(cleaned)
            }
            Transform::Trim => {
                let trimmed = current.trim();
                (trimmed != current.as_ref()).then(|| trimmed.to_string())
            }
            Transform::NormalizePath => normalize_path_slashes(current.as_ref()),
            Transform::RemoveComments => strip_block_comments(current.as_ref(), ""),
            Transform::ReplaceComments => strip_block_comments(current.as_ref(), " "),
            Transform::RemoveCommentsChar => remove_comment_chars(current.as_ref()),
            Transform::JsDecode => decode_js_escapes(current.as_ref()),
        };
        if let Some(next) = next {
            current = Cow::Owned(next);
        }
    }
    current
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;

    #[test]
    fn leaves_clean_input_borrowed() {
        let input = "/app/v1/items";
        let decoded = decode_percent(input);
        assert!(matches!(decoded, Cow::Borrowed(_)));
        assert_eq!(decoded, input);
    }

    #[test]
    fn decodes_single_percent_encoding() {
        assert_eq!(decode_percent("/%2e%2e/etc%2fpasswd"), "/../etc/passwd");
        assert_eq!(decode_query("q=union%20select"), "q=union select");
    }

    #[test]
    fn decodes_double_and_triple_encoding() {
        assert_eq!(decode_percent("%252e%252e%252f"), "../");
        assert_eq!(
            decode_query("q=%2527%2520union%2520select"),
            "q=' union select"
        );
    }

    #[test]
    fn decodes_plus_as_space_in_query() {
        assert_eq!(decode_query("q=a+b%2Fc"), "q=a b/c");
        assert_eq!(decode_query("q=a+b"), "q=a b");
    }

    #[test]
    fn decode_rounds_are_bounded() {
        // five nested encoding layers cannot be fully unwrapped by 3 rounds
        let decoded = decode_percent("%252525252e");
        assert_ne!(decoded, ".");
    }

    #[test]
    fn invalid_percent_escape_is_preserved() {
        assert_eq!(decode_percent("/100%zz"), "/100%zz");
        assert_eq!(decode_percent("/%e2"), "/\u{FFFD}");
    }

    #[test]
    fn transformation_pipeline_matches_crs_semantics() {
        use Transform::*;
        assert_eq!(
            apply_transforms("\\u003cSCRIPT\\u003e", &[JsDecode, Lowercase]),
            "<script>"
        );
        assert_eq!(
            apply_transforms("&lt;ScRiPt&gt;", &[HtmlEntityDecode, Lowercase]),
            "<script>"
        );
        assert_eq!(
            apply_transforms("%u003cscript", &[UrlDecodeUni]).as_ref(),
            "<script"
        );
        assert_eq!(apply_transforms("a%2fb", &[UrlDecode]).as_ref(), "a/b");
        assert_eq!(apply_transforms("a\0b", &[RemoveNulls]).as_ref(), "ab");
        assert_eq!(apply_transforms("a\0b", &[ReplaceNulls]).as_ref(), "a b");
        assert_eq!(
            apply_transforms("  a   b\t c ", &[CompressWhitespace]).as_ref(),
            "a b c"
        );
        assert_eq!(
            apply_transforms(" a b ", &[RemoveWhitespace]).as_ref(),
            "ab"
        );
        assert_eq!(
            apply_transforms("\\windows\\..\\etc//passwd", &[NormalizePath]).as_ref(),
            "/etc/passwd"
        );
        assert_eq!(
            apply_transforms("union/*x*/select", &[RemoveComments]).as_ref(),
            "unionselect"
        );
        assert_eq!(
            apply_transforms("union/*x*/select", &[ReplaceComments]).as_ref(),
            "union select"
        );
        assert_eq!(
            apply_transforms("union/*select", &[RemoveCommentsChar]).as_ref(),
            "unionselect"
        );
        let borrowed = apply_transforms("clean", &[Lowercase]);
        assert!(matches!(borrowed, Cow::Borrowed(_)));
    }

    #[test]
    fn transform_name_parsing_accepts_canonical_and_crs_names() {
        assert_eq!(
            Transform::parse("htmlEntityDecode"),
            Some(Transform::HtmlEntityDecode)
        );
        assert_eq!(
            Transform::parse("normalize_path"),
            Some(Transform::NormalizePath)
        );
        assert_eq!(Transform::parse("lowercase"), Some(Transform::Lowercase));
        assert_eq!(Transform::parse("bogus"), None);
        assert_eq!(Transform::parse("none"), None);
        assert!(Transform::parse_strict("bogus").is_err());
        assert_eq!(Transform::parse_strict("none").unwrap(), None);
    }

    #[test]
    fn baseline_scan_variants_harden_bypass_encodings() {
        let variants = baseline_scan_variants("/a/../etc//passwd", true);
        assert!(
            variants.iter().any(|v| v.as_ref() == "/etc/passwd"),
            "{variants:?}"
        );
        let variants = baseline_scan_variants("/%00../etc//passwd", true);
        assert!(
            variants.iter().any(|v| v.as_ref() == "/etc/passwd"),
            "{variants:?}"
        );
        let variants = baseline_scan_variants("%u003cSCRIPT%u003e", true);
        assert!(
            variants
                .iter()
                .any(|v| v.as_ref() == "/<SCRIPT>" || v.as_ref() == "<SCRIPT>"),
            "{variants:?}"
        );
        let variants = baseline_scan_variants("&lt;script&gt;", false);
        assert!(
            variants.iter().any(|v| v.as_ref() == "<script>"),
            "{variants:?}"
        );
        let variants = baseline_scan_variants("union/**/select", false);
        assert!(
            variants.iter().any(|v| v.as_ref() == "union select"),
            "{variants:?}"
        );
        assert!(
            variants.iter().any(|v| v.as_ref() == "unionselect"),
            "{variants:?}"
        );
        let fullwidth = baseline_scan_variants("\u{FF1C}script\u{FF1E}", false);
        assert!(
            fullwidth.iter().any(|v| v.as_ref() == "<script>"),
            "{fullwidth:?}"
        );
        let zw = baseline_scan_variants("java\u{200B}script:", false);
        assert!(zw.iter().any(|v| v.as_ref() == "javascript:"), "{zw:?}");
        let clean = baseline_scan_variants("/hello", true);
        assert_eq!(clean.len(), 1);
        assert_eq!(clean[0].as_ref(), "/hello");
    }
}
