// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::state::FingerprintSettings;
use pingora::http::RequestHeader;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FingerprintAction {
    Allow,
    Block,
    Challenge,
}

fn sha256_12(input: &str) -> String {
    if input.is_empty() {
        return "000000000000".to_string();
    }
    let digest = Sha256::digest(input.as_bytes());
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(12);
    for &byte in &digest[..6] {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// Computes a JA4H-style HTTP request fingerprint:
/// `<method2><ver2><c|n><r|n><hdr_cnt2><lang4>_<hdr_hash12>_<cookie_names_hash12>_<cookie_pairs_hash12>`
pub fn compute_ja4h(req: &RequestHeader) -> String {
    let method_raw = req.method.as_str().to_ascii_lowercase();
    let method2: String = method_raw.chars().take(2).collect();
    let method2 = format!("{method2:0<2}");

    let ver2 = match req.version {
        pingora::http::Version::HTTP_09 => "09",
        pingora::http::Version::HTTP_10 => "10",
        pingora::http::Version::HTTP_11 => "11",
        pingora::http::Version::HTTP_2 => "20",
        pingora::http::Version::HTTP_3 => "30",
        _ => "00",
    };

    let mut has_cookie = false;
    let mut has_referer = false;
    let mut header_names: Vec<String> = Vec::new();
    let mut cookie_names: Vec<String> = Vec::new();
    let mut cookie_pairs: Vec<String> = Vec::new();
    let mut lang_raw: Option<&str> = None;

    for (name, value) in req.headers.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if lower == "cookie" {
            has_cookie = true;
            if let Ok(cookie_str) = value.to_str() {
                for pair in cookie_str.split(';') {
                    let trimmed = pair.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let cname = trimmed
                        .split_once('=')
                        .map(|(k, _)| k.trim())
                        .unwrap_or(trimmed);
                    if !cname.is_empty() {
                        cookie_names.push(cname.to_string());
                        cookie_pairs.push(trimmed.to_string());
                    }
                }
            }
            continue;
        }
        if lower == "referer" {
            has_referer = true;
            continue;
        }
        if lower == "accept-language" && lang_raw.is_none() {
            lang_raw = value.to_str().ok();
        }
        // Exclude HTTP/2 pseudo-headers from count and hash.
        if !lower.starts_with(':') {
            header_names.push(lower);
        }
    }

    cookie_names.sort();
    cookie_pairs.sort();

    let hdr_count = header_names.len().min(99);
    let mut lang4: String = lang_raw
        .unwrap_or("")
        .split(',')
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(4)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    while lang4.len() < 4 {
        lang4.push('0');
    }

    let c_flag = if has_cookie { 'c' } else { 'n' };
    let r_flag = if has_referer { 'r' } else { 'n' };

    let hdr_hash = sha256_12(&header_names.join(","));
    let cname_hash = sha256_12(&cookie_names.join(","));
    let cpair_hash = sha256_12(&cookie_pairs.join(","));

    format!(
        "{method2}{ver2}{c_flag}{r_flag}{hdr_count:02}{lang4}_{hdr_hash}_{cname_hash}_{cpair_hash}"
    )
}

/// Computes a normalized TLS profile identifier from the negotiated protocol
/// version and cipher suite. Returns `"plain"` for non-TLS requests.
pub fn compute_tls_profile(version: Option<&str>, cipher: Option<&str>) -> String {
    let Some(ver) = version.map(str::trim).filter(|s| !s.is_empty()) else {
        return "plain".to_string();
    };
    let normalize = |s: &str| -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                    c.to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect()
    };
    let ver_norm = normalize(ver);
    match cipher.map(str::trim).filter(|s| !s.is_empty()) {
        Some(c) => format!("{ver_norm}_{}", normalize(c)),
        None => ver_norm,
    }
}

#[derive(Debug, Clone, Default)]
pub struct FingerprintEngine {
    enabled: bool,
    blocked_ja4h: HashSet<String>,
    challenge_ja4h: HashSet<String>,
    blocked_tls_profiles: HashSet<String>,
}

impl FingerprintEngine {
    pub fn from_settings(settings: &FingerprintSettings) -> Self {
        let norm_set = |items: &[String]| -> HashSet<String> {
            items
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        };
        Self {
            enabled: settings.enabled,
            blocked_ja4h: norm_set(&settings.blocked_ja4h),
            challenge_ja4h: norm_set(&settings.challenge_ja4h),
            blocked_tls_profiles: norm_set(&settings.blocked_tls_profiles),
        }
    }

    pub fn is_active(&self) -> bool {
        self.enabled
            && !(self.blocked_ja4h.is_empty()
                && self.challenge_ja4h.is_empty()
                && self.blocked_tls_profiles.is_empty())
    }

    pub fn evaluate(&self, ja4h: &str, tls_profile: &str) -> FingerprintAction {
        if !self.enabled {
            return FingerprintAction::Allow;
        }
        let ja4h_lc = ja4h.to_ascii_lowercase();
        let tls_lc = tls_profile.to_ascii_lowercase();
        if self.blocked_ja4h.contains(&ja4h_lc) || self.blocked_tls_profiles.contains(&tls_lc) {
            return FingerprintAction::Block;
        }
        if self.challenge_ja4h.contains(&ja4h_lc) {
            return FingerprintAction::Challenge;
        }
        FingerprintAction::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ja4h_format_is_deterministic_with_and_without_cookies() {
        let mut req = RequestHeader::build("GET", b"/hello", None).unwrap();
        req.insert_header("Host", "example.com").unwrap();
        req.insert_header("User-Agent", "TestBrowser/1.0").unwrap();
        req.insert_header("Accept-Language", "tr-TR,tr;q=0.9")
            .unwrap();
        let fp1 = compute_ja4h(&req);
        let fp2 = compute_ja4h(&req);
        assert_eq!(fp1, fp2);
        let parts: Vec<&str> = fp1.split('_').collect();
        assert_eq!(parts.len(), 4, "fp={fp1}");
        assert!(parts[0].starts_with("ge11nn03trtr"), "a={}", parts[0]);
        assert_eq!(parts[1].len(), 12);
        assert_eq!(parts[2], "000000000000");
        assert_eq!(parts[3], "000000000000");

        req.insert_header("Cookie", "b=2; a=1").unwrap();
        req.insert_header("Referer", "https://example.com/")
            .unwrap();
        let fp_with_cookie = compute_ja4h(&req);
        let cparts: Vec<&str> = fp_with_cookie.split('_').collect();
        assert!(cparts[0].starts_with("ge11cr03trtr"), "a={}", cparts[0]);
        assert_ne!(cparts[2], "000000000000");
        assert_ne!(cparts[3], "000000000000");
    }

    #[test]
    fn tls_profile_and_engine_evaluation() {
        assert_eq!(compute_tls_profile(None, None), "plain");
        assert_eq!(
            compute_tls_profile(Some("TLSv1.3"), Some("TLS13_AES_256_GCM_SHA384")),
            "tlsv1.3_tls13_aes_256_gcm_sha384"
        );
        let engine = FingerprintEngine::from_settings(&FingerprintSettings {
            enabled: true,
            blocked_ja4h: vec!["GE11NN02ENUS_abc_000_000".to_string()],
            challenge_ja4h: vec!["ge11nn020000_def_000_000".to_string()],
            blocked_tls_profiles: vec!["tlsv1.0_old_cipher".to_string()],
        });
        assert_eq!(
            engine.evaluate("ge11nn02enus_abc_000_000", "plain"),
            FingerprintAction::Block
        );
        assert_eq!(
            engine.evaluate("other", "TLSv1.0_OLD_CIPHER"),
            FingerprintAction::Block
        );
        assert_eq!(
            engine.evaluate("ge11nn020000_def_000_000", "plain"),
            FingerprintAction::Challenge
        );
        assert_eq!(engine.evaluate("clean", "plain"), FingerprintAction::Allow);
    }
}
