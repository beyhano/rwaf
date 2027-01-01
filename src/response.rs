// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::state::{
    CompressionSettings, CorsConfig, CustomHeadersConfig, DEFAULT_STRIPPED_REQUEST_HEADERS,
    RequestHeadersSettings, ResponseInspectionSettings, SecurityHeadersSettings,
    UNTRUSTED_CLIENT_IP_HEADERS,
};
use brotli::{CompressorWriter, DecompressorWriter};
use flate2::Compression;
use flate2::write::{GzEncoder, MultiGzDecoder, ZlibDecoder};
use pingora::http::{RequestHeader, ResponseHeader};
use regex::Regex;
use serde_json::json;
use std::collections::HashSet;
use std::io::Write;
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseFormat {
    Html,
    Json,
}

/// Negotiates block response format from the request `Accept` header.
/// Returns `Json` when `application/json` or `+json` is present and appears
/// before `text/html` (or `text/html` is absent); otherwise defaults to `Html`.
pub fn negotiate_format(accept_header: Option<&str>) -> ResponseFormat {
    let Some(raw) = accept_header else {
        return ResponseFormat::Html;
    };
    let lower = raw.to_ascii_lowercase();
    let json_pos = [lower.find("application/json"), lower.find("+json")]
        .into_iter()
        .flatten()
        .min();
    let html_pos = lower.find("text/html");
    match (json_pos, html_pos) {
        (Some(_), None) => ResponseFormat::Json,
        (Some(j), Some(h)) if j < h => ResponseFormat::Json,
        _ => ResponseFormat::Html,
    }
}

fn status_title(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Access Denied",
        404 => "Not Found",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Request Blocked",
    }
}

fn status_message(status: u16, reason: &str) -> &'static str {
    match (status, reason) {
        (400, "invalid_content_length") => {
            "The request contains an invalid or conflicting Content-Length header."
        }
        (403, "blacklist") => "Your IP address has been blocked by the server security policy.",
        (403, "ip_feed") => "Your IP address is blocked by an active IP threat feed.",
        (403, "geoip") => "Access from your region is not permitted by the security policy.",
        (503, "icap_unavailable") => {
            "The external content inspection service is currently unavailable."
        }
        (403, "js_challenge") => "Browser verification is required before accessing this resource.",
        (403, "invalid_challenge") => {
            "Browser verification failed or expired. Please reload and try again."
        }
        (403, "waf") => "This request was blocked by the web application firewall.",
        (404, _) => "The requested resource could not be found.",
        (413, _) => "The request body exceeds the maximum allowed size.",
        (429, "uri_rate_limit") => {
            "Too many requests to this resource in a short period. Please slow down and retry."
        }
        (429, _) => "Too many requests were sent in a short period. Please slow down and retry.",
        _ => "This request cannot be processed under the current security policy.",
    }
}

/// Escapes minimal HTML special characters for dynamic/text values embedded in HTML.
fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Builds a content-negotiated error/block response body and its `Content-Type`.
/// Never leaks rule patterns, internal file paths, or backend topology.
pub fn build_block_response(
    status: u16,
    reason: &'static str,
    request_id: &str,
    format: ResponseFormat,
) -> (String, &'static str) {
    let title = status_title(status);
    match format {
        ResponseFormat::Json => {
            let body = json!({
                "error": title,
                "status": status,
                "reason": reason,
                "request_id": request_id,
            })
            .to_string();
            (body, "application/json; charset=utf-8")
        }
        ResponseFormat::Html => {
            let message = status_message(status, reason);
            let safe_reason = escape_html(reason);
            let safe_request_id = escape_html(request_id);
            let body = format!(
                "<!DOCTYPE html>\
<html lang=\"en\">\
<head>\
<meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<meta name=\"color-scheme\" content=\"dark\">\
<title>{status} {title} — rwaf</title>\
<style>\
*{{box-sizing:border-box}}\
body{{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#0a0d10;color:#e8eef3;font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;line-height:1.5}}\
main{{width:min(480px,100%);padding:28px;background:#11171d;border:1px solid #24303a;border-top:2px solid #ffb454;border-radius:2px}}\
.code{{margin:0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.82rem;letter-spacing:.14em;text-transform:uppercase;color:#ffb454}}\
h1{{margin:8px 0 12px;font-size:1.5rem;font-weight:650}}\
p{{margin:0 0 18px;color:#9aa9b6;font-size:.92rem}}\
dl{{margin:0;padding-top:14px;border-top:1px solid #24303a;display:grid;grid-template-columns:auto 1fr;gap:6px 14px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.76rem}}\
dt{{color:#7f8e9b;text-transform:uppercase;letter-spacing:.08em}}\
dd{{margin:0;color:#e8eef3;overflow-wrap:anywhere}}\
</style>\
</head>\
<body>\
<main>\
<p class=\"code\">HTTP {status}</p>\
<h1>{title}</h1>\
<p>{message}</p>\
<dl><dt>Reason</dt><dd>{safe_reason}</dd><dt>Request ID</dt><dd>{safe_request_id}</dd></dl>\
</main>\
</body>\
</html>"
            );
            (body, "text/html; charset=utf-8")
        }
    }
}

pub const RESPONSE_LEAK_CARD_ID: &str = "resp-leak-card";
pub const RESPONSE_LEAK_API_KEY_ID: &str = "resp-leak-api-key";
pub const RESPONSE_LEAK_PRIVATE_KEY_ID: &str = "resp-leak-private-key";
pub const RESPONSE_LEAK_STACK_TRACE_ID: &str = "resp-leak-stack-trace";
pub const RESPONSE_LEAK_DB_ERROR_ID: &str = "resp-leak-db-error";

struct ResponseLeakRule {
    id: &'static str,
    regex: Regex,
    require_luhn: bool,
}

static RESPONSE_LEAK_RULES: LazyLock<Vec<ResponseLeakRule>> = LazyLock::new(|| {
    let specs: [(&'static str, &str, bool); 5] = [
        (RESPONSE_LEAK_CARD_ID, r"\b\d(?:[ -]?\d){12,18}\b", true),
        (
            RESPONSE_LEAK_API_KEY_ID,
            r"(?i)(?:sk_(?:live|test)_[A-Za-z0-9]{12,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})",
            false,
        ),
        (
            RESPONSE_LEAK_PRIVATE_KEY_ID,
            r"(?s)-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
            false,
        ),
        (
            RESPONSE_LEAK_STACK_TRACE_ID,
            r#"(?:Traceback \(most recent call last\):|File "[^"\r\n]+", line \d+(?:, in [^\r\n<]+)?|Exception in thread "[^"\r\n<]+" [A-Za-z0-9_.$]+|goroutine \d+ \[running\]:|\bat\s+(?:[A-Za-z_$][\w.$]*\s*\([^)\r\n]*:\d+(?::\d+)?\)|[A-Za-z0-9_./\\-]+:\d+:\d+)|\b(?:[A-Z][A-Za-z0-9_]*\.)*[A-Z][A-Za-z0-9_]*(?:Exception|Error): [^\r\n<]+)"#,
            false,
        ),
        (
            RESPONSE_LEAK_DB_ERROR_ID,
            r"(?i)(?:SQLSTATE\[[0-9A-Z]{5}\][^\r\n<]*|ORA-\d{4,5}[^\r\n<]*|syntax error at or near[^\r\n<]*|You have an error in your SQL syntax[^\r\n<]*|(?:psycopg2|sqlite3|pymysql|mysql\.connector)\.[A-Za-z_]+[^\r\n<]*|(?:PostgreSQL|MySQL|MariaDB|SQLite|SQL Server)\s+(?:error|exception)\b[^\r\n<]*)",
            false,
        ),
    ];
    specs
        .into_iter()
        .filter_map(|(id, pattern, require_luhn)| {
            Regex::new(pattern).ok().map(|regex| ResponseLeakRule {
                id,
                regex,
                require_luhn,
            })
        })
        .collect()
});

fn luhn_valid(input: &str) -> bool {
    let digits: Vec<u32> = input
        .bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| u32::from(b - b'0'))
        .collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for digit in digits.iter().rev() {
        let mut value = *digit;
        if double {
            value *= 2;
            if value > 9 {
                value -= 9;
            }
        }
        sum = sum.saturating_add(value);
        double = !double;
    }
    sum.is_multiple_of(10)
}

/// Returns the length of the longest valid UTF-8 prefix of `bytes`, trimming
/// up to 3 trailing incomplete bytes when a multi-byte sequence is split at
/// an inspection boundary.
pub fn utf8_valid_prefix_len(bytes: &[u8]) -> usize {
    match std::str::from_utf8(bytes) {
        Ok(_) => bytes.len(),
        Err(err) => {
            if err.error_len().is_none() {
                err.valid_up_to()
            } else {
                bytes.len()
            }
        }
    }
}

/// Precompiled response-body leak inspection rules combining enabled built-ins
/// with admin-configured custom regex rules.
#[derive(Debug, Clone, Default)]
pub struct CompiledLeakRules {
    disabled_builtins: HashSet<String>,
    custom: Vec<(String, Regex)>,
}

impl CompiledLeakRules {
    pub fn from_settings(settings: &ResponseInspectionSettings) -> Result<Self, regex::Error> {
        let disabled_builtins = settings
            .disabled_builtin_rules
            .iter()
            .map(|id| id.trim().to_ascii_lowercase())
            .filter(|id| !id.is_empty())
            .collect();
        let mut custom = Vec::new();
        for rule in &settings.custom_rules {
            if !rule.enabled {
                continue;
            }
            let re = regex::RegexBuilder::new(&rule.pattern)
                .size_limit(2 * 1024 * 1024)
                .build()?;
            custom.push((rule.id.clone(), re));
        }
        Ok(Self {
            disabled_builtins,
            custom,
        })
    }
}

/// Detects sensitive response-body leaks using compiled built-in + custom rules
/// and optionally masks matched bytes in place with `*` preserving byte length.
pub fn inspect_response_body_leaks_with_rules(
    body: &mut [u8],
    mask: bool,
    rules: &CompiledLeakRules,
) -> Vec<String> {
    let valid_len = utf8_valid_prefix_len(body);
    let Ok(text) = std::str::from_utf8(&body[..valid_len]) else {
        return Vec::new();
    };
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut ids: Vec<String> = Vec::new();
    for rule in RESPONSE_LEAK_RULES.iter() {
        if rules
            .disabled_builtins
            .contains(&rule.id.to_ascii_lowercase())
        {
            continue;
        }
        let mut matched_rule = false;
        for found in rule.regex.find_iter(text) {
            if rule.require_luhn && !luhn_valid(found.as_str()) {
                continue;
            }
            ranges.push((found.start(), found.end()));
            matched_rule = true;
        }
        if matched_rule && !ids.iter().any(|existing| existing == rule.id) {
            ids.push(rule.id.to_string());
        }
    }
    for (custom_id, re) in &rules.custom {
        let mut matched_rule = false;
        for found in re.find_iter(text) {
            ranges.push((found.start(), found.end()));
            matched_rule = true;
        }
        if matched_rule && !ids.iter().any(|existing| existing == custom_id) {
            ids.push(custom_id.clone());
        }
    }
    if mask {
        for (start, end) in ranges {
            if let Some(slice) = body.get_mut(start..end) {
                for byte in slice {
                    if !matches!(*byte, b'\r' | b'\n' | b'\t' | b' ') {
                        *byte = b'*';
                    }
                }
            }
        }
    }
    ids
}

/// Detects sensitive response-body leaks (card numbers, API/private keys, stack
/// traces, database error messages) and optionally masks matched bytes in place
/// with `*` preserving the original byte length (so Content-Length stays valid).
pub fn inspect_response_body_leaks(body: &mut [u8], mask: bool) -> Vec<&'static str> {
    let default_rules = CompiledLeakRules::default();
    inspect_response_body_leaks_with_rules(body, mask, &default_rules)
        .into_iter()
        .filter_map(|id| match id.as_str() {
            RESPONSE_LEAK_CARD_ID => Some(RESPONSE_LEAK_CARD_ID),
            RESPONSE_LEAK_API_KEY_ID => Some(RESPONSE_LEAK_API_KEY_ID),
            RESPONSE_LEAK_PRIVATE_KEY_ID => Some(RESPONSE_LEAK_PRIVATE_KEY_ID),
            RESPONSE_LEAK_STACK_TRACE_ID => Some(RESPONSE_LEAK_STACK_TRACE_ID),
            RESPONSE_LEAK_DB_ERROR_ID => Some(RESPONSE_LEAK_DB_ERROR_ID),
            _ => None,
        })
        .collect()
}

fn upstream_error_title(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Server Error",
    }
}

fn upstream_error_message(status: u16) -> &'static str {
    match status {
        502 => "The upstream service could not be reached. Please try again later.",
        503 => "The upstream service is temporarily unavailable. Please try again later.",
        504 => "The upstream service did not respond in time. Please try again later.",
        500 => "The server encountered an internal error while processing the request.",
        _ => "The request could not be completed. Please try again later.",
    }
}

/// Content encodings supported for response body inspection decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseEncoding {
    Gzip,
    Brotli,
    Deflate,
}

/// Returned when a response uses an unsupported or stacked content encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsupportedResponseEncoding;

/// Parses a `Content-Encoding` header value. Returns `Ok(None)` when no
/// encoding (or `identity`) is applied, `Ok(Some(encoding))` for a single
/// supported encoding, and `Err(UnsupportedResponseEncoding)` for unsupported
/// or stacked encodings.
pub fn parse_response_encoding(
    value: Option<&str>,
) -> Result<Option<ResponseEncoding>, UnsupportedResponseEncoding> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("identity") {
        return Ok(None);
    }
    if trimmed.contains(',') {
        return Err(UnsupportedResponseEncoding);
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "gzip" | "x-gzip" => Ok(Some(ResponseEncoding::Gzip)),
        "br" => Ok(Some(ResponseEncoding::Brotli)),
        "deflate" => Ok(Some(ResponseEncoding::Deflate)),
        _ => Err(UnsupportedResponseEncoding),
    }
}

struct LimitedWriter {
    buf: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl LimitedWriter {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
            exceeded: false,
        }
    }
}

impl Write for LimitedWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let remaining = self.limit.saturating_sub(self.buf.len());
        if remaining == 0 {
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "decompression limit exceeded",
            ));
        }
        let take = data.len().min(remaining);
        self.buf.extend_from_slice(&data[..take]);
        if take < data.len() {
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "decompression limit exceeded",
            ));
        }
        Ok(take)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One-shot bounded decoder for request bodies inspected by the WAF. Supports
/// the same encodings as response inspection (`gzip`/`x-gzip`, `br`, `deflate`)
/// and caps decoded output at `max_bytes`. When `complete` is false (the raw
/// body capture was truncated at the inspection limit), prefix decode errors
/// are tolerated and whatever decoded bytes were produced are returned. A
/// complete stream that fails to decode returns `None`.
pub fn decode_compressed_body(
    body: &[u8],
    encoding: ResponseEncoding,
    max_bytes: usize,
    complete: bool,
) -> Option<Vec<u8>> {
    if body.is_empty() {
        return Some(Vec::new());
    }
    let mut errored = false;
    let (decoded, limit_exceeded) = match encoding {
        ResponseEncoding::Gzip => {
            let mut decoder = MultiGzDecoder::new(LimitedWriter::new(max_bytes));
            if decoder.write_all(body).is_err() {
                errored = true;
            }
            if !decoder.get_ref().exceeded && decoder.try_finish().is_err() {
                errored = true;
            }
            let exceeded = decoder.get_ref().exceeded;
            (std::mem::take(&mut decoder.get_mut().buf), exceeded)
        }
        ResponseEncoding::Brotli => {
            let mut decoder =
                Box::new(DecompressorWriter::new(LimitedWriter::new(max_bytes), 4096));
            if decoder.write_all(body).is_err() {
                errored = true;
            }
            if !decoder.get_ref().exceeded && decoder.flush().is_err() {
                errored = true;
            }
            let exceeded = decoder.get_ref().exceeded;
            let _ = decoder.close();
            (std::mem::take(&mut decoder.get_mut().buf), exceeded)
        }
        ResponseEncoding::Deflate => {
            let mut decoder = ZlibDecoder::new(LimitedWriter::new(max_bytes));
            if decoder.write_all(body).is_err() {
                errored = true;
            }
            if !decoder.get_ref().exceeded && decoder.try_finish().is_err() {
                errored = true;
            }
            let exceeded = decoder.get_ref().exceeded;
            (std::mem::take(&mut decoder.get_mut().buf), exceeded)
        }
    };
    if complete && errored && !limit_exceeded {
        return None;
    }
    Some(decoded)
}

/// Streaming decoder for supported response content encodings. Decoded bytes/// Streaming encoder for on-the-fly response compression (`gzip` or `br`).
pub enum ResponseBodyEncoder {
    Gzip(GzEncoder<Vec<u8>>),
    Brotli(Box<CompressorWriter<Vec<u8>>>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionEncoding {
    Gzip,
    Brotli,
}

impl CompressionEncoding {
    pub fn header_value(self) -> &'static str {
        match self {
            CompressionEncoding::Gzip => "gzip",
            CompressionEncoding::Brotli => "br",
        }
    }
}

/// Negotiates response compression from `Accept-Encoding` and global settings.
/// Respects explicit `q=0` exclusions and prefers `br` over `gzip`.
pub fn negotiate_compression(
    accept_encoding: Option<&str>,
    settings: &CompressionSettings,
) -> Option<CompressionEncoding> {
    if !settings.enabled || (!settings.gzip && !settings.brotli) {
        return None;
    }
    let raw = accept_encoding?;
    let mut br_allowed = false;
    let mut gz_allowed = false;
    let mut wildcard_allowed = false;
    let mut br_denied = false;
    let mut gz_denied = false;
    for part in raw.split(',') {
        let mut iter = part.split(';');
        let Some(token) = iter.next().map(|s| s.trim().to_ascii_lowercase()) else {
            continue;
        };
        let mut q = 1.0_f32;
        for param in iter {
            if let Some((k, v)) = param.split_once('=')
                && k.trim().eq_ignore_ascii_case("q")
                && let Ok(parsed) = v.trim().parse::<f32>()
            {
                q = parsed;
            }
        }
        match token.as_str() {
            "br" => {
                if q <= 0.0 {
                    br_denied = true;
                } else {
                    br_allowed = true;
                }
            }
            "gzip" | "x-gzip" => {
                if q <= 0.0 {
                    gz_denied = true;
                } else {
                    gz_allowed = true;
                }
            }
            "*" if q > 0.0 => {
                wildcard_allowed = true;
            }
            _ => {}
        }
    }
    if settings.brotli && (br_allowed || (wildcard_allowed && !br_denied)) {
        return Some(CompressionEncoding::Brotli);
    }
    if settings.gzip && (gz_allowed || (wildcard_allowed && !gz_denied)) {
        return Some(CompressionEncoding::Gzip);
    }
    None
}

/// Checks whether a response `Content-Type` matches configured compressible types.
pub fn is_compressible_content_type(content_type: Option<&str>, patterns: &[String]) -> bool {
    let Some(raw) = content_type else {
        return false;
    };
    let media_type = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media_type.is_empty() {
        return false;
    }
    patterns.iter().any(|pattern| {
        let p = pattern.trim().to_ascii_lowercase();
        if p.is_empty() {
            false
        } else if p.ends_with('/') {
            media_type.starts_with(&p)
        } else {
            media_type == p
        }
    })
}

impl ResponseBodyEncoder {
    pub fn new(encoding: CompressionEncoding) -> Self {
        match encoding {
            CompressionEncoding::Gzip => {
                Self::Gzip(GzEncoder::new(Vec::new(), Compression::fast()))
            }
            CompressionEncoding::Brotli => {
                Self::Brotli(Box::new(CompressorWriter::new(Vec::new(), 4096, 4, 22)))
            }
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) -> Vec<u8> {
        if chunk.is_empty() {
            return Vec::new();
        }
        match self {
            Self::Gzip(enc) => {
                let _ = enc.write_all(chunk);
                std::mem::take(enc.get_mut())
            }
            Self::Brotli(enc) => {
                let _ = enc.write_all(chunk);
                std::mem::take(enc.get_mut())
            }
        }
    }

    pub fn finish(self) -> Vec<u8> {
        match self {
            Self::Gzip(enc) => enc.finish().unwrap_or_default(),
            Self::Brotli(enc) => enc.into_inner(),
        }
    }
}

/// Applies per-host custom request header removals and insertions.
pub fn apply_custom_request_headers(
    req: &mut RequestHeader,
    cfg: &CustomHeadersConfig,
) -> pingora::Result<()> {
    for name in &cfg.remove_request_headers {
        let lower = name.trim().to_ascii_lowercase();
        if !lower.is_empty() {
            req.remove_header(&lower);
        }
    }
    for rule in &cfg.set_request_headers {
        let name = rule.name.trim();
        if !name.is_empty() {
            req.insert_header(name.to_string(), rule.value.as_str())?;
        }
    }
    Ok(())
}

/// Applies per-host custom response header removals and insertions.
pub fn apply_custom_response_headers(
    resp: &mut ResponseHeader,
    cfg: &CustomHeadersConfig,
) -> pingora::Result<()> {
    for name in &cfg.remove_response_headers {
        let lower = name.trim().to_ascii_lowercase();
        if !lower.is_empty() {
            resp.remove_header(&lower);
        }
    }
    for rule in &cfg.set_response_headers {
        let name = rule.name.trim();
        if !name.is_empty() {
            resp.insert_header(name.to_string(), rule.value.as_str())?;
        }
    }
    Ok(())
}

/// Returns the matching `Access-Control-Allow-Origin` value for `origin`, or `None`.
pub fn match_cors_origin<'a>(origin: &'a str, cfg: &CorsConfig) -> Option<&'a str> {
    if !cfg.enabled {
        return None;
    }
    let trimmed = origin.trim();
    if trimmed.is_empty() {
        return None;
    }
    for allowed in &cfg.allowed_origins {
        let a = allowed.trim();
        if a == "*" {
            return if cfg.allow_credentials {
                None
            } else {
                Some("*")
            };
        }
        if a.eq_ignore_ascii_case(trimmed) {
            return Some(trimmed);
        }
    }
    None
}

/// Injects CORS response headers for an allowed origin (and preflight headers when `is_preflight`).
pub fn apply_cors_headers(
    resp: &mut ResponseHeader,
    allow_origin: &str,
    cfg: &CorsConfig,
    is_preflight: bool,
) -> pingora::Result<()> {
    resp.insert_header("Access-Control-Allow-Origin", allow_origin)?;
    if allow_origin != "*" {
        resp.insert_header("Vary", "Origin")?;
    }
    if cfg.allow_credentials && allow_origin != "*" {
        resp.insert_header("Access-Control-Allow-Credentials", "true")?;
    }
    if !cfg.expose_headers.is_empty() {
        let joined = cfg
            .expose_headers
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", ");
        if !joined.is_empty() {
            resp.insert_header("Access-Control-Expose-Headers", joined)?;
        }
    }
    if is_preflight {
        if !cfg.allowed_methods.is_empty() {
            let joined = cfg
                .allowed_methods
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(", ");
            if !joined.is_empty() {
                resp.insert_header("Access-Control-Allow-Methods", joined)?;
            }
        }
        if !cfg.allowed_headers.is_empty() {
            let joined = cfg
                .allowed_headers
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(", ");
            if !joined.is_empty() {
                resp.insert_header("Access-Control-Allow-Headers", joined)?;
            }
        }
        if let Some(max_age) = cfg.max_age_secs {
            resp.insert_header("Access-Control-Max-Age", max_age.to_string())?;
        }
    }
    Ok(())
}

/// Streaming decoder for supported response content encodings. Decoded bytes
/// are appended to an internal `Vec<u8>` that callers drain after each feed.
pub enum ResponseBodyDecoder {
    Gzip(MultiGzDecoder<Vec<u8>>),
    Brotli(Box<DecompressorWriter<Vec<u8>>>),
    Deflate(ZlibDecoder<Vec<u8>>),
}

impl ResponseBodyDecoder {
    pub fn new(encoding: ResponseEncoding) -> Self {
        match encoding {
            ResponseEncoding::Gzip => Self::Gzip(MultiGzDecoder::new(Vec::new())),
            ResponseEncoding::Brotli => {
                Self::Brotli(Box::new(DecompressorWriter::new(Vec::new(), 4096)))
            }
            ResponseEncoding::Deflate => Self::Deflate(ZlibDecoder::new(Vec::new())),
        }
    }

    /// Feeds compressed bytes and returns decoded bytes produced so far.
    pub fn feed(&mut self, input: &[u8]) -> Vec<u8> {
        match self {
            Self::Gzip(dec) => {
                if !input.is_empty() && dec.write_all(input).is_err() {
                    return Vec::new();
                }
                let _ = dec.flush();
                std::mem::take(dec.get_mut())
            }
            Self::Brotli(dec) => {
                if !input.is_empty() && dec.write_all(input).is_err() {
                    return Vec::new();
                }
                let _ = dec.flush();
                std::mem::take(dec.get_mut())
            }
            Self::Deflate(dec) => {
                if !input.is_empty() && dec.write_all(input).is_err() {
                    return Vec::new();
                }
                let _ = dec.flush();
                std::mem::take(dec.get_mut())
            }
        }
    }

    /// Finishes the stream and returns any remaining decoded bytes.
    pub fn finish(&mut self) -> Vec<u8> {
        match self {
            Self::Gzip(dec) => {
                let _ = dec.try_finish();
                std::mem::take(dec.get_mut())
            }
            Self::Brotli(dec) => {
                let _ = dec.close();
                std::mem::take(dec.get_mut())
            }
            Self::Deflate(dec) => {
                let _ = dec.try_finish();
                std::mem::take(dec.get_mut())
            }
        }
    }
}

/// Builds a sanitized custom error page for upstream 5xx responses so raw
/// backend error bodies never reach the client.
pub fn build_upstream_error_response(
    status: u16,
    request_id: &str,
    format: ResponseFormat,
) -> (String, &'static str) {
    let title = upstream_error_title(status);
    match format {
        ResponseFormat::Json => {
            let body = json!({
                "error": title,
                "status": status,
                "reason": "upstream_error",
                "request_id": request_id,
            })
            .to_string();
            (body, "application/json; charset=utf-8")
        }
        ResponseFormat::Html => {
            let safe_request_id = escape_html(request_id);
            let message = upstream_error_message(status);
            let body = format!(
                "<!DOCTYPE html>\
<html lang=\"en\">\
<head>\
<meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<meta name=\"color-scheme\" content=\"dark\">\
<title>{status} {title} — rwaf</title>\
<style>\
*{{box-sizing:border-box}}\
body{{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#0a0d10;color:#e8eef3;font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;line-height:1.5}}\
main{{width:min(480px,100%);padding:28px;background:#11171d;border:1px solid #24303a;border-top:2px solid #ff6b6b;border-radius:2px}}\
.code{{margin:0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.82rem;letter-spacing:.14em;text-transform:uppercase;color:#ff6b6b}}\
h1{{margin:8px 0 12px;font-size:1.5rem;font-weight:650}}\
p{{margin:0 0 18px;color:#9aa9b6;font-size:.92rem}}\
dl{{margin:0;padding-top:14px;border-top:1px solid #24303a;display:grid;grid-template-columns:auto 1fr;gap:6px 14px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.76rem}}\
dt{{color:#7f8e9b;text-transform:uppercase;letter-spacing:.08em}}\
dd{{margin:0;color:#e8eef3;overflow-wrap:anywhere}}\
</style>\
</head>\
<body>\
<main>\
<p class=\"code\">HTTP {status}</p>\
<h1>{title}</h1>\
<p>{message}</p>\
<dl><dt>Request ID</dt><dd>{safe_request_id}</dd></dl>\
</main>\
</body>\
</html>"
            );
            (body, "text/html; charset=utf-8")
        }
    }
}

/// Removes spoofable/internal headers from outbound upstream requests before
/// authoritative forwarding headers are written.
pub fn sanitize_upstream_request_headers(
    req: &mut RequestHeader,
    settings: &RequestHeadersSettings,
    peer_trusted: bool,
) {
    if !peer_trusted {
        for name in [
            "x-real-ip",
            "x-forwarded-for",
            "x-forwarded-proto",
            "x-forwarded-host",
        ] {
            req.remove_header(name);
        }
    }
    if !settings.enabled {
        return;
    }
    if settings.strip_spoofing_headers {
        for name in DEFAULT_STRIPPED_REQUEST_HEADERS {
            req.remove_header(name);
        }
        if !peer_trusted {
            for name in UNTRUSTED_CLIENT_IP_HEADERS {
                req.remove_header(name);
            }
        }
    }
    for name in &settings.strip_headers {
        let lower = name.trim().to_ascii_lowercase();
        if !lower.is_empty() {
            req.remove_header(&lower);
        }
    }
}

/// Strips leaky upstream server headers and injects configured response
/// security headers. HSTS is emitted only when the client connection is HTTPS.
pub fn apply_security_headers(
    response: &mut ResponseHeader,
    settings: &SecurityHeadersSettings,
    is_https: bool,
) -> pingora::Result<()> {
    if !settings.enabled {
        return Ok(());
    }
    if settings.strip_server_headers {
        for name in [
            "server",
            "x-powered-by",
            "x-aspnet-version",
            "x-aspnetmvc-version",
        ] {
            response.remove_header(name);
        }
    }
    if settings.x_content_type_options_nosniff {
        response.insert_header("X-Content-Type-Options", "nosniff")?;
    }
    if let Some(value) = settings
        .x_frame_options
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        response.insert_header("X-Frame-Options", value)?;
    }
    if let Some(value) = settings
        .referrer_policy
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        response.insert_header("Referrer-Policy", value)?;
    }
    if let Some(value) = settings
        .content_security_policy
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        response.insert_header("Content-Security-Policy", value)?;
    }
    if is_https
        && let Some(value) = settings
            .hsts
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
    {
        response.insert_header("Strict-Transport-Security", value)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn negotiate_format_prefers_json_or_html() {
        assert_eq!(negotiate_format(None), ResponseFormat::Html);
        assert_eq!(negotiate_format(Some("*/*")), ResponseFormat::Html);
        assert_eq!(negotiate_format(Some("text/html")), ResponseFormat::Html);
        assert_eq!(
            negotiate_format(Some("text/html,application/json;q=0.9")),
            ResponseFormat::Html
        );
        assert_eq!(
            negotiate_format(Some("application/json")),
            ResponseFormat::Json
        );
        assert_eq!(
            negotiate_format(Some("APPLICATION/JSON, text/html;q=0.8")),
            ResponseFormat::Json
        );
        assert_eq!(
            negotiate_format(Some("application/problem+json")),
            ResponseFormat::Json
        );
    }

    #[test]
    fn build_block_response_formats_json_and_html() {
        let cases = [
            (400u16, "invalid_content_length", "Bad Request"),
            (403u16, "blacklist", "Access Denied"),
            (403u16, "waf", "Access Denied"),
            (413u16, "payload_too_large", "Payload Too Large"),
            (429u16, "rate_limit", "Too Many Requests"),
        ];

        for (status, reason, title) in cases {
            let (json_body, json_ct) =
                build_block_response(status, reason, "req-42", ResponseFormat::Json);
            assert_eq!(json_ct, "application/json; charset=utf-8");
            let parsed: Value = serde_json::from_str(&json_body).unwrap();
            assert_eq!(parsed["error"], title);
            assert_eq!(parsed["status"], status);
            assert_eq!(parsed["reason"], reason);
            assert_eq!(parsed["request_id"], "req-42");

            let (html_body, html_ct) =
                build_block_response(status, reason, "req-42", ResponseFormat::Html);
            assert_eq!(html_ct, "text/html; charset=utf-8");
            assert!(html_body.starts_with("<!DOCTYPE html>"));
            assert!(html_body.contains(&format!("HTTP {status}")));
            assert!(html_body.contains(title));
            assert!(html_body.contains(reason));
            assert!(html_body.contains("req-42"));
        }
    }

    #[test]
    fn html_response_escapes_reason() {
        let (html_body, _) = build_block_response(
            403,
            "<script>alert(1)</script>",
            "<b>7</b>",
            ResponseFormat::Html,
        );
        assert!(!html_body.contains("<script>alert(1)</script>"));
        assert!(html_body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html_body.contains("<b>7</b>"));
        assert!(html_body.contains("&lt;b&gt;7&lt;/b&gt;"));
    }

    #[test]
    fn sanitize_upstream_request_headers_strips_spoofed_and_custom_headers() {
        let settings = RequestHeadersSettings {
            enabled: true,
            strip_spoofing_headers: true,
            strip_headers: vec!["X-Internal-Secret".to_string()],
        };
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("X-Original-URL", "/admin").unwrap();
        req.insert_header("X-Rewrite-URL", "/admin").unwrap();
        req.insert_header("X-Forwarded-Prefix", "/internal")
            .unwrap();
        req.insert_header("Proxy", "http://evil.test").unwrap();
        req.insert_header("Via", "1.1 fake").unwrap();
        req.insert_header("X-Custom-IP-Authorization", "127.0.0.1")
            .unwrap();
        req.insert_header("Forwarded", "for=1.2.3.4").unwrap();
        req.insert_header("True-Client-IP", "1.2.3.4").unwrap();
        req.insert_header("CF-Connecting-IP", "1.2.3.4").unwrap();
        req.insert_header("X-Real-IP", "1.2.3.4").unwrap();
        req.insert_header("X-Forwarded-Proto", "https").unwrap();
        req.insert_header("X-Forwarded-Host", "evil.test").unwrap();
        req.insert_header("X-Internal-Secret", "topsecret").unwrap();
        req.insert_header("X-App-Header", "keep").unwrap();

        sanitize_upstream_request_headers(&mut req, &settings, false);
        for removed in [
            "x-original-url",
            "x-rewrite-url",
            "x-forwarded-prefix",
            "proxy",
            "via",
            "x-custom-ip-authorization",
            "forwarded",
            "true-client-ip",
            "cf-connecting-ip",
            "x-real-ip",
            "x-forwarded-proto",
            "x-forwarded-host",
            "x-internal-secret",
        ] {
            assert!(
                req.headers.get(removed).is_none(),
                "expected {removed} to be stripped"
            );
        }
        assert_eq!(
            req.headers
                .get("x-app-header")
                .and_then(|v| v.to_str().ok()),
            Some("keep")
        );

        let mut trusted_req = RequestHeader::build("GET", b"/", None).unwrap();
        trusted_req
            .insert_header("Forwarded", "for=203.0.113.10")
            .unwrap();
        trusted_req
            .insert_header("CF-Connecting-IP", "203.0.113.10")
            .unwrap();
        trusted_req
            .insert_header("X-Original-URL", "/admin")
            .unwrap();
        trusted_req
            .insert_header("X-Internal-Secret", "drop")
            .unwrap();
        sanitize_upstream_request_headers(&mut trusted_req, &settings, true);
        assert!(trusted_req.headers.get("forwarded").is_some());
        assert!(trusted_req.headers.get("cf-connecting-ip").is_some());
        assert!(trusted_req.headers.get("x-original-url").is_none());
        assert!(trusted_req.headers.get("x-internal-secret").is_none());
    }

    #[test]
    fn response_leak_detection_masks_cards_keys_and_traces() {
        let fake_key = concat!("sk_", "live_", "abcdefghijklmnopqrstuvwxyz123456");
        let original = format!(
            "hello card 4111 1111 1111 1111 token {fake_key} trace\nTraceback (most recent call last):\n  File \"x.py\", line 1\nSQLSTATE[42P01] missing table\n"
        );
        let mut body = original.as_bytes().to_vec();
        let ids = inspect_response_body_leaks(&mut body, true);
        assert!(ids.contains(&RESPONSE_LEAK_CARD_ID));
        assert!(ids.contains(&RESPONSE_LEAK_API_KEY_ID));
        assert!(ids.contains(&RESPONSE_LEAK_STACK_TRACE_ID));
        assert!(ids.contains(&RESPONSE_LEAK_DB_ERROR_ID));
        let masked = String::from_utf8(body.clone()).unwrap();
        assert!(!masked.contains("4111 1111 1111 1111"));
        assert!(!masked.contains(fake_key));
        assert!(!masked.contains("SQLSTATE[42P01]"));
        assert_eq!(masked.len(), original.len());
        assert!(masked.contains("hello card"));

        // monitor mode detects without mutating
        let mut unchanged = original.as_bytes().to_vec();
        let ids2 = inspect_response_body_leaks(&mut unchanged, false);
        assert!(!ids2.is_empty());
        assert_eq!(unchanged, original.as_bytes());

        // invalid Luhn number is not treated as a card
        let mut not_card = b"order 4111 1111 1111 1112".to_vec();
        let ids3 = inspect_response_body_leaks(&mut not_card, true);
        assert!(!ids3.contains(&RESPONSE_LEAK_CARD_ID));
    }

    #[test]
    fn parses_supported_response_encodings_and_rejects_unknown() {
        assert_eq!(parse_response_encoding(None), Ok(None));
        assert_eq!(parse_response_encoding(Some("")), Ok(None));
        assert_eq!(parse_response_encoding(Some("identity")), Ok(None));
        assert_eq!(
            parse_response_encoding(Some("gzip")),
            Ok(Some(ResponseEncoding::Gzip))
        );
        assert_eq!(
            parse_response_encoding(Some("X-GZIP")),
            Ok(Some(ResponseEncoding::Gzip))
        );
        assert_eq!(
            parse_response_encoding(Some("br")),
            Ok(Some(ResponseEncoding::Brotli))
        );
        assert_eq!(
            parse_response_encoding(Some("deflate")),
            Ok(Some(ResponseEncoding::Deflate))
        );
        assert!(parse_response_encoding(Some("compress")).is_err());
        assert!(parse_response_encoding(Some("gzip, br")).is_err());
    }

    fn gzip_compress(input: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(input).unwrap();
        encoder.finish().unwrap()
    }

    fn brotli_compress(input: &[u8]) -> Vec<u8> {
        let mut encoder = brotli::CompressorWriter::new(Vec::new(), 4096, 5, 22);
        encoder.write_all(input).unwrap();
        encoder.into_inner()
    }

    fn deflate_compress(input: &[u8]) -> Vec<u8> {
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(input).unwrap();
        encoder.finish().unwrap()
    }

    fn decode_in_chunks(encoding: ResponseEncoding, compressed: &[u8]) -> Vec<u8> {
        let mut decoder = ResponseBodyDecoder::new(encoding);
        let mut output = Vec::new();
        for chunk in compressed.chunks(7) {
            output.extend_from_slice(&decoder.feed(chunk));
        }
        output.extend_from_slice(&decoder.finish());
        output
    }

    #[test]
    fn compressed_request_body_decoder_roundtrips_caps_and_rejects_complete_malformed() {
        let original = b"{\"q\":\"union select * from users\"}";
        for (encoding, compressed) in [
            (ResponseEncoding::Gzip, gzip_compress(original)),
            (ResponseEncoding::Brotli, brotli_compress(original)),
            (ResponseEncoding::Deflate, deflate_compress(original)),
        ] {
            let decoded = decode_compressed_body(&compressed, encoding, 1024, true).unwrap();
            assert_eq!(decoded, original);
            let capped = decode_compressed_body(&compressed, encoding, 8, true).unwrap();
            assert_eq!(capped.as_slice(), &original[..8]);
        }
        let gz = gzip_compress(original);
        let truncated = &gz[..gz.len() / 2];
        // incomplete capture tolerates a truncated prefix
        assert!(decode_compressed_body(truncated, ResponseEncoding::Gzip, 1024, false).is_some());
        // complete malformed stream fails closed
        assert!(decode_compressed_body(b"not gzip", ResponseEncoding::Gzip, 1024, true).is_none());
        assert!(decode_compressed_body(&[], ResponseEncoding::Gzip, 1024, true).is_some());
    }

    #[test]
    fn response_decoders_roundtrip_gzip_brotli_and_deflate() {
        let original = b"hello card 4111 1111 1111 1111 token secret trace";
        for (encoding, compressed) in [
            (ResponseEncoding::Gzip, gzip_compress(original)),
            (ResponseEncoding::Brotli, brotli_compress(original)),
            (ResponseEncoding::Deflate, deflate_compress(original)),
        ] {
            let decoded = decode_in_chunks(encoding, &compressed);
            assert_eq!(decoded.as_slice(), original.as_slice());
            let mut body = decoded;
            let ids = inspect_response_body_leaks(&mut body, true);
            assert!(ids.contains(&RESPONSE_LEAK_CARD_ID));
            let masked = String::from_utf8(body).unwrap();
            assert!(!masked.contains("4111 1111 1111 1111"));
            assert_eq!(masked.len(), original.len());
        }
    }

    #[test]
    fn response_leak_detection_ignores_ordinary_js_and_gitea_i18n_strings() {
        let gitea_html = r#"<script>
window.config = {
  i18n: {
    copy_success: "Copied!",
    copy_error: "Copy failed",
    error_occurred: "An error occurred",
    remove_label_str: "Remove item \"%s\"",
    modal_confirm: "Confirm",
    modal_cancel: "Cancel",
    more_items: "More items",
  },
};
window.config.pageData = window.config.pageData || {};
</script>"#;
        let mut body = gitea_html.as_bytes().to_vec();
        let ids = inspect_response_body_leaks(&mut body, true);
        assert!(ids.is_empty(), "unexpected leak ids: {ids:?}");
        assert_eq!(String::from_utf8(body).unwrap(), gitea_html);

        let mut trace = b"ValueError: bad input\n  at com.example.Foo.bar(Foo.java:42)".to_vec();
        let ids = inspect_response_body_leaks(&mut trace, false);
        assert!(ids.contains(&RESPONSE_LEAK_STACK_TRACE_ID), "ids: {ids:?}");
    }

    #[test]
    fn build_upstream_error_response_hides_backend_details() {
        let (json_body, ct) = build_upstream_error_response(502, "req-<1>", ResponseFormat::Json);
        assert_eq!(ct, "application/json; charset=utf-8");
        let parsed: Value = serde_json::from_str(&json_body).unwrap();
        assert_eq!(parsed["status"], 502);
        assert_eq!(parsed["reason"], "upstream_error");
        assert_eq!(parsed["request_id"], "req-<1>");
        let (html, ct) = build_upstream_error_response(500, "req-<1>", ResponseFormat::Html);
        assert_eq!(ct, "text/html; charset=utf-8");
        assert!(html.contains("Internal Server Error"));
        assert!(html.contains("req-&lt;1&gt;"));
        assert!(!html.contains("req-<1>"));
    }

    #[test]
    fn apply_security_headers_strips_and_injects_respecting_https() {
        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header("Server", "nginx/1.25").unwrap();
        resp.insert_header("X-Powered-By", "Express").unwrap();
        resp.insert_header("X-AspNet-Version", "4.0").unwrap();
        resp.insert_header("X-AspNetMvc-Version", "5.2").unwrap();

        let settings = SecurityHeadersSettings {
            content_security_policy: Some("default-src 'self'".to_string()),
            ..Default::default()
        };
        apply_security_headers(&mut resp, &settings, false).unwrap();

        assert!(resp.headers.get("server").is_none());
        assert!(resp.headers.get("x-powered-by").is_none());
        assert!(resp.headers.get("x-aspnet-version").is_none());
        assert!(resp.headers.get("x-aspnetmvc-version").is_none());
        assert_eq!(
            resp.headers
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers
                .get("x-frame-options")
                .and_then(|v| v.to_str().ok()),
            Some("SAMEORIGIN")
        );
        assert_eq!(
            resp.headers
                .get("referrer-policy")
                .and_then(|v| v.to_str().ok()),
            Some("strict-origin-when-cross-origin")
        );
        assert_eq!(
            resp.headers
                .get("content-security-policy")
                .and_then(|v| v.to_str().ok()),
            Some("default-src 'self'")
        );
        assert!(resp.headers.get("strict-transport-security").is_none());

        let mut https_resp = ResponseHeader::build(200, None).unwrap();
        apply_security_headers(&mut https_resp, &settings, true).unwrap();
        assert_eq!(
            https_resp
                .headers
                .get("strict-transport-security")
                .and_then(|v| v.to_str().ok()),
            Some("max-age=31536000; includeSubDomains")
        );

        let mut disabled = settings;
        disabled.enabled = false;
        let mut raw_resp = ResponseHeader::build(200, None).unwrap();
        raw_resp.insert_header("Server", "Apache").unwrap();
        apply_security_headers(&mut raw_resp, &disabled, true).unwrap();
        assert_eq!(
            raw_resp.headers.get("server").and_then(|v| v.to_str().ok()),
            Some("Apache")
        );
        assert!(raw_resp.headers.get("x-content-type-options").is_none());
        assert!(raw_resp.headers.get("strict-transport-security").is_none());
    }

    #[test]
    fn inspect_response_body_leaks_handles_truncated_utf8_tail() {
        let mut payload = b"key=sk-proj-1234567890abcdefghijklmnop ".to_vec();
        // Append incomplete 2-byte UTF-8 lead byte (simulating slice at max_inspect_bytes).
        payload.push(0xC3);
        let ids = inspect_response_body_leaks(&mut payload, true);
        assert!(ids.contains(&"resp-leak-api-key"), "ids={ids:?}");
    }

    #[test]
    fn decode_compressed_body_aborts_on_limit_without_failing() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        let big = vec![b'A'; 4096];
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&big).unwrap();
        let compressed = enc.finish().unwrap();
        let decoded = decode_compressed_body(&compressed, ResponseEncoding::Gzip, 128, true)
            .expect("limit truncation must return prefix, not None");
        assert_eq!(decoded.len(), 128);
        assert!(decoded.iter().all(|&b| b == b'A'));
    }

    #[test]
    fn sanitize_strips_xff_from_untrusted_peer() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("X-Forwarded-For", "1.2.3.4").unwrap();
        sanitize_upstream_request_headers(&mut req, &RequestHeadersSettings::default(), false);
        assert!(req.headers.get("x-forwarded-for").is_none());
    }

    #[test]
    fn negotiate_compression_prefers_brotli_and_respects_q0() {
        let mut settings = CompressionSettings {
            enabled: true,
            gzip: true,
            brotli: true,
            ..Default::default()
        };
        assert_eq!(
            negotiate_compression(Some("gzip, deflate, br"), &settings),
            Some(CompressionEncoding::Brotli)
        );
        assert_eq!(
            negotiate_compression(Some("br;q=0, gzip;q=0.8"), &settings),
            Some(CompressionEncoding::Gzip)
        );
        assert_eq!(
            negotiate_compression(Some("gzip;q=0, br;q=0"), &settings),
            None
        );
        settings.brotli = false;
        assert_eq!(
            negotiate_compression(Some("br, gzip"), &settings),
            Some(CompressionEncoding::Gzip)
        );
        settings.enabled = false;
        assert_eq!(negotiate_compression(Some("br, gzip"), &settings), None);
    }

    #[test]
    fn response_body_encoder_roundtrips_gzip_and_brotli() {
        let sample = b"hello rwaf compression roundtrip! ".repeat(40);
        for (enc_kind, dec_kind) in [
            (CompressionEncoding::Gzip, ResponseEncoding::Gzip),
            (CompressionEncoding::Brotli, ResponseEncoding::Brotli),
        ] {
            let mut encoder = ResponseBodyEncoder::new(enc_kind);
            let mut compressed = encoder.feed(&sample[..100]);
            compressed.extend_from_slice(&encoder.feed(&sample[100..]));
            compressed.extend_from_slice(&encoder.finish());
            assert!(!compressed.is_empty());
            assert!(compressed.len() < sample.len());
            let decoded =
                decode_compressed_body(&compressed, dec_kind, sample.len() + 64, false).unwrap();
            assert_eq!(decoded, sample);
        }
    }

    #[test]
    fn custom_headers_and_cors_headers_apply_cleanly() {
        use crate::state::HeaderRule;
        let cfg = CustomHeadersConfig {
            set_request_headers: vec![HeaderRule {
                name: "X-Edge".to_string(),
                value: "rwaf".to_string(),
            }],
            remove_request_headers: vec!["X-Remove-Me".to_string()],
            set_response_headers: vec![HeaderRule {
                name: "X-Served-By".to_string(),
                value: "edge-1".to_string(),
            }],
            remove_response_headers: vec!["X-Powered-By".to_string()],
        };
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("X-Remove-Me", "secret").unwrap();
        apply_custom_request_headers(&mut req, &cfg).unwrap();
        assert!(req.headers.get("x-remove-me").is_none());
        assert_eq!(
            req.headers.get("x-edge").and_then(|v| v.to_str().ok()),
            Some("rwaf")
        );

        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header("X-Powered-By", "php").unwrap();
        apply_custom_response_headers(&mut resp, &cfg).unwrap();
        assert!(resp.headers.get("x-powered-by").is_none());
        assert_eq!(
            resp.headers
                .get("x-served-by")
                .and_then(|v| v.to_str().ok()),
            Some("edge-1")
        );

        let cors = CorsConfig {
            enabled: true,
            allowed_origins: vec!["https://app.example.com".to_string()],
            allowed_methods: vec!["GET".to_string(), "POST".to_string()],
            allowed_headers: vec!["Authorization".to_string()],
            expose_headers: vec!["X-Request-Id".to_string()],
            allow_credentials: true,
            max_age_secs: Some(600),
        };
        assert_eq!(
            match_cors_origin("https://app.example.com", &cors),
            Some("https://app.example.com")
        );
        assert_eq!(match_cors_origin("https://evil.example.com", &cors), None);

        let mut preflight = ResponseHeader::build(204, None).unwrap();
        apply_cors_headers(&mut preflight, "https://app.example.com", &cors, true).unwrap();
        assert_eq!(
            preflight
                .headers
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://app.example.com")
        );
        assert_eq!(
            preflight
                .headers
                .get("access-control-allow-credentials")
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );
        assert_eq!(
            preflight
                .headers
                .get("access-control-max-age")
                .and_then(|v| v.to_str().ok()),
            Some("600")
        );
        assert_eq!(
            preflight
                .headers
                .get("access-control-allow-methods")
                .and_then(|v| v.to_str().ok()),
            Some("GET, POST")
        );
    }

    #[test]
    fn compiled_leak_rules_support_custom_patterns_and_disable_builtins() {
        let settings = ResponseInspectionSettings {
            disabled_builtin_rules: vec![RESPONSE_LEAK_API_KEY_ID.to_string()],
            custom_rules: vec![crate::state::CustomLeakRule {
                id: "leak-secret-id".to_string(),
                name: "Secret ID".to_string(),
                pattern: r"SEC-[0-9]{6}".to_string(),
                enabled: true,
            }],
            ..Default::default()
        };
        let compiled = CompiledLeakRules::from_settings(&settings).unwrap();
        let mut body = b"api=sk-proj-1234567890abcdefghijklmnop id=SEC-123456".to_vec();
        let ids = inspect_response_body_leaks_with_rules(&mut body, true, &compiled);
        assert!(!ids.iter().any(|id| id == RESPONSE_LEAK_API_KEY_ID));
        assert!(ids.iter().any(|id| id == "leak-secret-id"));
        let masked = String::from_utf8(body).unwrap();
        assert!(masked.contains("**********"));
        assert!(!masked.contains("SEC-123456"));
    }
}
