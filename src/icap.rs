// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::response::{
    ResponseFormat, build_block_response, decode_compressed_body,
    inspect_response_body_leaks_with_rules, parse_response_encoding,
};
use crate::state::{IcapClientSettings, IcapSettings, ResponseInspectMode};
use crate::waf::WafEngine;
use arc_swap::ArcSwap;
use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream as AsyncTcpStream;

/// Hard cap for ICAP message bodies to keep memory bounded.
pub const MAX_ICAP_MESSAGE_BYTES: usize = 32 * 1024 * 1024;
const ICAP_CHUNK_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IcapError {
    Invalid(String),
    Incomplete,
    Network(String),
    Timeout,
    TooLarge,
    Unsupported(String),
}

impl fmt::Display for IcapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IcapError::Invalid(msg) => write!(f, "invalid ICAP message: {msg}"),
            IcapError::Incomplete => write!(f, "incomplete ICAP message"),
            IcapError::Network(msg) => write!(f, "ICAP network error: {msg}"),
            IcapError::Timeout => write!(f, "ICAP request timed out"),
            IcapError::TooLarge => write!(f, "ICAP message exceeds maximum size"),
            IcapError::Unsupported(msg) => write!(f, "unsupported ICAP response: {msg}"),
        }
    }
}

impl std::error::Error for IcapError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcapMethod {
    Reqmod,
    Respmod,
    Options,
}

impl IcapMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            IcapMethod::Reqmod => "REQMOD",
            IcapMethod::Respmod => "RESPMOD",
            IcapMethod::Options => "OPTIONS",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "REQMOD" => Some(IcapMethod::Reqmod),
            "RESPMOD" => Some(IcapMethod::Respmod),
            "OPTIONS" => Some(IcapMethod::Options),
            _ => None,
        }
    }
}

/// Minimal HTTP/1.x message used inside ICAP encapsulation or when applying
/// modifications returned by an ICAP server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpMessage {
    pub is_request: bool,
    pub method: String,
    pub target: String,
    pub version: String,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpMessage {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn remove_header(&mut self, name: &str) {
        self.headers
            .retain(|(key, _)| !key.eq_ignore_ascii_case(name));
    }

    pub fn set_header(&mut self, name: &str, value: impl Into<String>) {
        self.remove_header(name);
        self.headers.push((name.to_string(), value.into()));
    }

    pub fn to_head_bytes(&self) -> Vec<u8> {
        let mut out = String::new();
        if self.is_request {
            out.push_str(&format!(
                "{} {} {}\r\n",
                self.method,
                if self.target.is_empty() {
                    "/"
                } else {
                    self.target.as_str()
                },
                if self.version.is_empty() {
                    "HTTP/1.1"
                } else {
                    self.version.as_str()
                }
            ));
        } else {
            out.push_str(&format!(
                "{} {} {}\r\n",
                if self.version.is_empty() {
                    "HTTP/1.1"
                } else {
                    self.version.as_str()
                },
                self.status,
                self.reason
            ));
        }
        for (name, value) in &self.headers {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push_str("\r\n");
        }
        out.push_str("\r\n");
        out.into_bytes()
    }

    pub fn parse_head(head: &[u8], is_request: bool, body: Vec<u8>) -> Result<Self, IcapError> {
        let text = String::from_utf8_lossy(head);
        let mut lines = text.split("\r\n");
        let start = lines
            .next()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .ok_or_else(|| IcapError::Invalid("HTTP start line is empty".to_string()))?;
        let headers = parse_header_lines(lines);
        if is_request {
            let mut parts = start.splitn(3, ' ');
            let method = parts
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| IcapError::Invalid("HTTP method missing".to_string()))?;
            let target = parts
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| IcapError::Invalid("HTTP request target missing".to_string()))?;
            let version = parts.next().unwrap_or("HTTP/1.1");
            Ok(Self {
                is_request: true,
                method: method.to_string(),
                target: target.to_string(),
                version: version.to_string(),
                status: 0,
                reason: String::new(),
                headers,
                body,
            })
        } else {
            let mut parts = start.splitn(3, ' ');
            let version = parts
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| IcapError::Invalid("HTTP version missing".to_string()))?;
            let status_raw = parts
                .next()
                .ok_or_else(|| IcapError::Invalid("HTTP status missing".to_string()))?;
            let status = status_raw
                .parse::<u16>()
                .map_err(|_| IcapError::Invalid(format!("invalid HTTP status '{status_raw}'")))?;
            let reason = parts.next().unwrap_or("");
            Ok(Self {
                is_request: false,
                method: String::new(),
                target: String::new(),
                version: version.to_string(),
                status,
                reason: reason.to_string(),
                headers,
                body,
            })
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EncapsulatedParts {
    pub req_hdr: Vec<u8>,
    pub req_body: Vec<u8>,
    pub res_hdr: Vec<u8>,
    pub res_body: Vec<u8>,
    pub opt_body: Vec<u8>,
    pub msg_body: Vec<u8>,
}

impl EncapsulatedParts {
    pub fn request_message(&self) -> Result<HttpMessage, IcapError> {
        if self.req_hdr.is_empty() {
            return Err(IcapError::Invalid(
                "ICAP response contains no request headers".to_string(),
            ));
        }
        HttpMessage::parse_head(&self.req_hdr, true, self.req_body.clone())
    }

    pub fn response_message(&self) -> Result<HttpMessage, IcapError> {
        if self.res_hdr.is_empty() {
            return Err(IcapError::Invalid(
                "ICAP response contains no response headers".to_string(),
            ));
        }
        HttpMessage::parse_head(&self.res_hdr, false, self.res_body.clone())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcapMessage {
    pub is_request: bool,
    pub method: Option<IcapMethod>,
    pub uri: Option<String>,
    pub status: Option<u16>,
    pub reason: Option<String>,
    pub headers: Vec<(String, String)>,
    pub parts: EncapsulatedParts,
}

impl IcapMessage {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_header_lines<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        headers.push((name.to_string(), value.trim().to_string()));
    }
    headers
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn decode_icap_chunked(data: &[u8]) -> Result<(Vec<u8>, usize), IcapError> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    loop {
        let line_end = data[pos..]
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or(IcapError::Incomplete)?;
        let line = &data[pos..pos + line_end];
        pos += line_end + 2;
        let line = std::str::from_utf8(line)
            .map_err(|_| IcapError::Invalid("non-UTF8 chunk size line".to_string()))?;
        let size_part = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_part, 16)
            .map_err(|_| IcapError::Invalid(format!("invalid ICAP chunk size '{size_part}'")))?;
        if size == 0 {
            if data[pos..].starts_with(b"\r\n") {
                pos += 2;
            }
            return Ok((out, pos));
        }
        if size > MAX_ICAP_MESSAGE_BYTES || out.len().saturating_add(size) > MAX_ICAP_MESSAGE_BYTES
        {
            return Err(IcapError::TooLarge);
        }
        if data.len() < pos.saturating_add(size).saturating_add(2) {
            return Err(IcapError::Incomplete);
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size;
        if &data[pos..pos + 2] != b"\r\n" {
            return Err(IcapError::Invalid(
                "ICAP chunk data not followed by CRLF".to_string(),
            ));
        }
        pos += 2;
    }
}

fn encode_icap_chunked(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(data.len() + data.len() / 16 + 16);
    for chunk in data.chunks(ICAP_CHUNK_SIZE) {
        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fn parse_encapsulated(value: &str, body: &[u8]) -> Result<EncapsulatedParts, IcapError> {
    let mut entries: Vec<(String, usize)> = Vec::new();
    for part in value.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (name, offset) = part
            .split_once('=')
            .ok_or_else(|| IcapError::Invalid(format!("invalid Encapsulated entry '{part}'")))?;
        let offset = offset
            .trim()
            .parse::<usize>()
            .map_err(|_| IcapError::Invalid(format!("invalid Encapsulated offset '{offset}'")))?;
        entries.push((name.trim().to_ascii_lowercase(), offset));
    }
    entries.sort_by_key(|(_, offset)| *offset);
    let mut parts = EncapsulatedParts::default();
    for (index, (name, start)) in entries.iter().enumerate() {
        if *start > body.len() {
            return Err(IcapError::Incomplete);
        }
        let end = entries
            .get(index + 1)
            .map(|(_, next)| *next)
            .unwrap_or(body.len());
        if end < *start {
            return Err(IcapError::Invalid(
                "Encapsulated offsets are not ordered".to_string(),
            ));
        }
        if end > body.len() {
            return Err(IcapError::Incomplete);
        }
        if name == "null-body" {
            continue;
        }
        let slice = &body[*start..end];
        let is_body = name.ends_with("-body");
        let data = if is_body {
            let (decoded, _consumed) = decode_icap_chunked(slice)?;
            decoded
        } else {
            slice.to_vec()
        };
        match name.as_str() {
            "req-hdr" => parts.req_hdr = data,
            "req-body" => parts.req_body = data,
            "res-hdr" => parts.res_hdr = data,
            "res-body" => parts.res_body = data,
            "opt-body" => parts.opt_body = data,
            "msg-body" => parts.msg_body = data,
            other => {
                return Err(IcapError::Invalid(format!(
                    "unknown Encapsulated part '{other}'"
                )));
            }
        }
    }
    Ok(parts)
}

/// Parses an ICAP request or response. Returns `Incomplete` while more bytes
/// are needed; `eof` allows close-delimited bodies when no framing headers exist.
pub fn parse_icap_message(
    bytes: &[u8],
    is_request: bool,
    eof: bool,
) -> Result<IcapMessage, IcapError> {
    let Some(head_end) = find_header_end(bytes) else {
        return Err(IcapError::Incomplete);
    };
    let head = &bytes[..head_end];
    let rest = &bytes[head_end + 4..];
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let start_line = lines
        .next()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .ok_or_else(|| IcapError::Invalid("ICAP start line is empty".to_string()))?;
    let headers = parse_header_lines(lines);

    let content_length = match header_value(&headers, "content-length") {
        Some(raw) => Some(
            raw.trim()
                .parse::<usize>()
                .map_err(|_| IcapError::Invalid(format!("invalid Content-Length '{raw}'")))?,
        ),
        None => None,
    };
    let encapsulated = header_value(&headers, "encapsulated");
    let body_slice: &[u8] = match content_length {
        Some(len) => {
            if len > MAX_ICAP_MESSAGE_BYTES {
                return Err(IcapError::TooLarge);
            }
            if rest.len() < len {
                return Err(IcapError::Incomplete);
            }
            &rest[..len]
        }
        None => {
            if is_request && encapsulated.is_none() {
                if eof {
                    rest
                } else {
                    return Err(IcapError::Incomplete);
                }
            } else {
                rest
            }
        }
    };

    let parts = match encapsulated {
        Some(enc) => parse_encapsulated(enc, body_slice)?,
        None => EncapsulatedParts::default(),
    };

    if is_request {
        let mut tokens = start_line.splitn(3, ' ');
        let method_raw = tokens
            .next()
            .ok_or_else(|| IcapError::Invalid("ICAP method missing".to_string()))?;
        let uri = tokens
            .next()
            .ok_or_else(|| IcapError::Invalid("ICAP URI missing".to_string()))?;
        let version = tokens.next().unwrap_or("ICAP/1.0");
        if !version.eq_ignore_ascii_case("ICAP/1.0") {
            return Err(IcapError::Invalid(format!(
                "unsupported ICAP version '{version}'"
            )));
        }
        let method = IcapMethod::parse(method_raw)
            .ok_or_else(|| IcapError::Invalid(format!("unsupported ICAP method '{method_raw}'")))?;
        Ok(IcapMessage {
            is_request: true,
            method: Some(method),
            uri: Some(uri.to_string()),
            status: None,
            reason: None,
            headers,
            parts,
        })
    } else {
        let mut tokens = start_line.splitn(3, ' ');
        let version = tokens
            .next()
            .ok_or_else(|| IcapError::Invalid("ICAP version missing".to_string()))?;
        if !version.eq_ignore_ascii_case("ICAP/1.0") {
            return Err(IcapError::Invalid(format!(
                "unsupported ICAP version '{version}'"
            )));
        }
        let status_raw = tokens
            .next()
            .ok_or_else(|| IcapError::Invalid("ICAP status missing".to_string()))?;
        let status = status_raw
            .parse::<u16>()
            .map_err(|_| IcapError::Invalid(format!("invalid ICAP status '{status_raw}'")))?;
        let reason = tokens.next().unwrap_or("").to_string();
        if content_length.is_none() && encapsulated.is_none() && !eof && status != 204 {
            return Err(IcapError::Incomplete);
        }
        let parts = if content_length.is_none()
            && encapsulated.is_none()
            && eof
            && !body_slice.is_empty()
        {
            EncapsulatedParts {
                msg_body: body_slice.to_vec(),
                ..EncapsulatedParts::default()
            }
        } else {
            parts
        };
        Ok(IcapMessage {
            is_request: false,
            method: None,
            uri: None,
            status: Some(status),
            reason: Some(reason),
            headers,
            parts,
        })
    }
}

fn build_encapsulated(parts: &[(&str, &[u8])]) -> (String, Vec<u8>) {
    if parts.is_empty() {
        return ("null-body=0".to_string(), Vec::new());
    }
    let mut header_parts = Vec::with_capacity(parts.len() + 1);
    let mut payload = Vec::new();
    for (name, data) in parts {
        header_parts.push(format!("{name}={}", payload.len()));
        if name.ends_with("-body") {
            payload.extend_from_slice(&encode_icap_chunked(data));
        } else {
            payload.extend_from_slice(data);
        }
    }
    if let Some((last_name, _)) = parts.last()
        && !last_name.ends_with("-body")
    {
        header_parts.push(format!("null-body={}", payload.len()));
    }
    (header_parts.join(", "), payload)
}

fn service_uri(settings: &IcapClientSettings, method: IcapMethod) -> (String, String) {
    let host = settings.host.trim();
    let host_header = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{}", settings.port)
    } else {
        format!("{host}:{}", settings.port)
    };
    let path = match method {
        IcapMethod::Reqmod => settings.reqmod_path.trim(),
        IcapMethod::Respmod => settings.respmod_path.trim(),
        IcapMethod::Options => "/",
    };
    let path = if path.is_empty() {
        "/"
    } else if path.starts_with('/') {
        path
    } else {
        return (host_header.clone(), format!("icap://{host_header}/{path}"));
    };
    (host_header.clone(), format!("icap://{host_header}{path}"))
}

/// Builds one complete ICAP request message ready to write to an ICAP server.
pub fn build_icap_request(
    settings: &IcapClientSettings,
    method: IcapMethod,
    request: &HttpMessage,
    response: Option<&HttpMessage>,
) -> Result<Vec<u8>, IcapError> {
    let (host_header, uri) = service_uri(settings, method);
    let req_head = request.to_head_bytes();
    let res_head = response.map(HttpMessage::to_head_bytes);
    let mut parts: Vec<(&str, &[u8])> = Vec::new();
    match method {
        IcapMethod::Reqmod => {
            parts.push(("req-hdr", req_head.as_slice()));
            if !request.body.is_empty() {
                parts.push(("req-body", request.body.as_slice()));
            }
        }
        IcapMethod::Respmod => {
            let Some(res_head) = res_head.as_deref() else {
                return Err(IcapError::Invalid(
                    "RESPMOD requires a response message".to_string(),
                ));
            };
            let Some(response) = response else {
                return Err(IcapError::Invalid(
                    "RESPMOD requires a response message".to_string(),
                ));
            };
            parts.push(("req-hdr", req_head.as_slice()));
            parts.push(("res-hdr", res_head));
            if !response.body.is_empty() {
                parts.push(("res-body", response.body.as_slice()));
            }
        }
        IcapMethod::Options => {}
    }
    let (encapsulated, payload) = build_encapsulated(&parts);
    let mut head = format!(
        "{} {} ICAP/1.0\r\nHost: {}\r\nAllow: 204\r\nUser-Agent: rwaf/{}\r\nEncapsulated: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        method.as_str(),
        uri,
        host_header,
        crate::VERSION,
        encapsulated,
        payload.len()
    )
    .into_bytes();
    head.extend_from_slice(&payload);
    Ok(head)
}

/// Builds an ICAP response (used by the built-in ICAP server).
pub fn build_icap_response(
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    parts: &[(&str, &[u8])],
) -> Vec<u8> {
    let mut out = format!("ICAP/1.0 {status} {reason}\r\n");
    for (name, value) in extra_headers {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    if status == 204 || parts.is_empty() {
        out.push_str("Content-Length: 0\r\n");
        out.push_str("Connection: close\r\n\r\n");
        return out.into_bytes();
    }
    let (encapsulated, payload) = build_encapsulated(parts);
    out.push_str(&format!("Encapsulated: {encapsulated}\r\n"));
    out.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    out.push_str("Connection: close\r\n\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(&payload);
    bytes
}

fn timeout_for(settings: &IcapClientSettings) -> Duration {
    Duration::from_millis(settings.timeout_ms.clamp(100, 60_000))
}

fn resolve_target(host: &str, port: u16) -> Result<SocketAddr, IcapError> {
    let mut addrs = (host, port)
        .to_socket_addrs()
        .map_err(|err| IcapError::Network(err.to_string()))?;
    addrs
        .next()
        .ok_or_else(|| IcapError::Network("ICAP host resolved to no address".to_string()))
}

fn read_icap_response_blocking(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<IcapMessage, IcapError> {
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => {
                return parse_icap_message(&buf, false, true);
            }
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > MAX_ICAP_MESSAGE_BYTES {
                    return Err(IcapError::TooLarge);
                }
                match parse_icap_message(&buf, false, false) {
                    Ok(msg) => return Ok(msg),
                    Err(IcapError::Incomplete) => continue,
                    Err(err) => return Err(err),
                }
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err(IcapError::Timeout);
            }
            Err(err) => return Err(IcapError::Network(err.to_string())),
        }
    }
}

/// Synchronous ICAP exchange used in Pingora's sync response body filter.
pub fn exchange_icap_blocking(
    settings: &IcapClientSettings,
    method: IcapMethod,
    request: &HttpMessage,
    response: Option<&HttpMessage>,
) -> Result<IcapMessage, IcapError> {
    let payload = build_icap_request(settings, method, request, response)?;
    let timeout = timeout_for(settings);
    let target = resolve_target(settings.host.trim(), settings.port)?;
    let mut stream = TcpStream::connect_timeout(&target, timeout)
        .map_err(|err| IcapError::Network(err.to_string()))?;
    let _ = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(&payload)
        .map_err(|err| IcapError::Network(err.to_string()))?;
    stream
        .flush()
        .map_err(|err| IcapError::Network(err.to_string()))?;
    read_icap_response_blocking(&mut stream, timeout)
}

/// Async ICAP exchange used before forwarding a request.
pub async fn exchange_icap(
    settings: &IcapClientSettings,
    method: IcapMethod,
    request: &HttpMessage,
    response: Option<&HttpMessage>,
) -> Result<IcapMessage, IcapError> {
    let payload = build_icap_request(settings, method, request, response)?;
    let timeout = timeout_for(settings);
    let host = settings.host.trim();
    let mut addrs = tokio::net::lookup_host((host, settings.port))
        .await
        .map_err(|err| IcapError::Network(err.to_string()))?;
    let target = addrs
        .next()
        .ok_or_else(|| IcapError::Network("ICAP host resolved to no address".to_string()))?;
    let mut stream = tokio::time::timeout(timeout, AsyncTcpStream::connect(target))
        .await
        .map_err(|_| IcapError::Timeout)?
        .map_err(|err| IcapError::Network(err.to_string()))?;
    tokio::time::timeout(timeout, async {
        stream.write_all(&payload).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| IcapError::Timeout)?
    .map_err(|err| IcapError::Network(err.to_string()))?;

    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let read = tokio::time::timeout(timeout, stream.read(&mut chunk))
            .await
            .map_err(|_| IcapError::Timeout)?
            .map_err(|err| IcapError::Network(err.to_string()))?;
        if read == 0 {
            return parse_icap_message(&buf, false, true);
        }
        buf.extend_from_slice(&chunk[..read]);
        if buf.len() > MAX_ICAP_MESSAGE_BYTES {
            return Err(IcapError::TooLarge);
        }
        match parse_icap_message(&buf, false, false) {
            Ok(msg) => return Ok(msg),
            Err(IcapError::Incomplete) => continue,
            Err(err) => return Err(err),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IcapOutcome {
    Allow,
    ReplaceRequest(HttpMessage),
    ReplaceResponse(HttpMessage),
}

/// Interprets a REQMOD ICAP response (204 allow, 200 replacement request or
/// encapsulated HTTP response used for blocking).
pub fn interpret_reqmod_response(message: IcapMessage) -> Result<IcapOutcome, IcapError> {
    match message.status {
        Some(204) => Ok(IcapOutcome::Allow),
        Some(200) => {
            if !message.parts.res_hdr.is_empty() {
                return Ok(IcapOutcome::ReplaceResponse(
                    message.parts.response_message()?,
                ));
            }
            if !message.parts.req_hdr.is_empty() {
                return Ok(IcapOutcome::ReplaceRequest(
                    message.parts.request_message()?,
                ));
            }
            Err(IcapError::Unsupported(
                "200 response has no encapsulated request or response".to_string(),
            ))
        }
        Some(status) => Err(IcapError::Unsupported(format!(
            "ICAP server returned status {status}"
        ))),
        None => Err(IcapError::Invalid(
            "ICAP response has no status".to_string(),
        )),
    }
}

/// Interprets a RESPMOD ICAP response (204 allow, 200 modified response).
pub fn interpret_respmod_response(message: IcapMessage) -> Result<IcapOutcome, IcapError> {
    match message.status {
        Some(204) => Ok(IcapOutcome::Allow),
        Some(200) => {
            if !message.parts.res_hdr.is_empty() {
                return Ok(IcapOutcome::ReplaceResponse(
                    message.parts.response_message()?,
                ));
            }
            if !message.parts.req_hdr.is_empty() {
                return Ok(IcapOutcome::ReplaceRequest(
                    message.parts.request_message()?,
                ));
            }
            Err(IcapError::Unsupported(
                "200 response has no encapsulated response".to_string(),
            ))
        }
        Some(status) => Err(IcapError::Unsupported(format!(
            "ICAP server returned status {status}"
        ))),
        None => Err(IcapError::Invalid(
            "ICAP response has no status".to_string(),
        )),
    }
}

/// Shared live ICAP client configuration holder.
pub struct IcapService {
    client: Arc<ArcSwap<IcapClientSettings>>,
}

impl Default for IcapService {
    fn default() -> Self {
        Self::new()
    }
}

impl IcapService {
    pub fn new() -> Self {
        Self {
            client: Arc::new(ArcSwap::from_pointee(IcapClientSettings::default())),
        }
    }

    pub fn apply_settings(&self, settings: &IcapSettings) {
        self.client.store(Arc::new(settings.client.clone()));
    }

    pub fn client_settings(&self) -> IcapClientSettings {
        self.client.load().as_ref().clone()
    }
}

fn http_message_from_pingora_request(
    req: &pingora::http::RequestHeader,
    body: Vec<u8>,
) -> HttpMessage {
    let target = req
        .uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let headers = req
        .headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_string(), value.to_string()))
        })
        .collect();
    HttpMessage {
        is_request: true,
        method: req.method.as_str().to_string(),
        target,
        version: "HTTP/1.1".to_string(),
        status: 0,
        reason: String::new(),
        headers,
        body,
    }
}

pub fn request_message_from_header(
    req: &pingora::http::RequestHeader,
    body: Vec<u8>,
) -> HttpMessage {
    http_message_from_pingora_request(req, body)
}

/// Serves ICAP OPTIONS/REQMOD/RESPMOD using the live WAF engine. REQMOD returns
/// 204 allow or a 200 encapsulated 403 block response; RESPMOD masks detected
/// response-body leaks and returns 200 with the modified response when changed.
pub async fn server_loop(listen: SocketAddr, engine: Arc<WafEngine>) {
    let listener = match tokio::net::TcpListener::bind(listen).await {
        Ok(listener) => listener,
        Err(err) => {
            tracing::error!(listen = %listen, error = %err, "ICAP server failed to bind");
            return;
        }
    };
    tracing::info!(listen = %listen, "ICAP server started");
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let engine = Arc::clone(&engine);
                tokio::spawn(async move {
                    if let Err(err) = handle_connection(stream, engine).await {
                        tracing::debug!(error = %err, "ICAP connection ended with error");
                    }
                });
            }
            Err(err) => {
                tracing::warn!(error = %err, "ICAP server accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn handle_connection(
    mut stream: AsyncTcpStream,
    engine: Arc<WafEngine>,
) -> Result<(), IcapError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let message = loop {
        let read = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut chunk))
            .await
            .map_err(|_| IcapError::Timeout)?
            .map_err(|err| IcapError::Network(err.to_string()))?;
        if read == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..read]);
        if buf.len() > MAX_ICAP_MESSAGE_BYTES {
            return Err(IcapError::TooLarge);
        }
        match parse_icap_message(&buf, true, false) {
            Ok(message) => break message,
            Err(IcapError::Incomplete) => continue,
            Err(_) => {
                break IcapMessage {
                    is_request: true,
                    method: None,
                    uri: None,
                    status: None,
                    reason: None,
                    headers: Vec::new(),
                    parts: EncapsulatedParts::default(),
                };
            }
        }
    };
    let response = handle_icap_request(&message, &engine);
    tokio::time::timeout(Duration::from_secs(15), async {
        stream.write_all(&response).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| IcapError::Timeout)?
    .map_err(|err| IcapError::Network(err.to_string()))?;
    Ok(())
}

fn handle_icap_request(message: &IcapMessage, engine: &WafEngine) -> Vec<u8> {
    match message.method {
        Some(IcapMethod::Options) => build_icap_response(
            200,
            "OK",
            &[
                ("Methods", "REQMOD, RESPMOD"),
                ("Allow", "204"),
                ("ISTag", &format!("\"rwaf-{}\"", crate::VERSION)),
            ],
            &[],
        ),
        Some(IcapMethod::Reqmod) => handle_reqmod(message, engine),
        Some(IcapMethod::Respmod) => handle_respmod(message, engine),
        None => build_icap_response(501, "Not Implemented", &[], &[]),
    }
}

fn handle_reqmod(message: &IcapMessage, engine: &WafEngine) -> Vec<u8> {
    let Ok(req) = message.parts.request_message() else {
        return build_icap_response(400, "Bad Request", &[], &[]);
    };
    let Ok(mut req_header) = pingora::http::RequestHeader::build(
        req.method.as_str(),
        req.target.as_bytes(),
        Some(req.headers.len()),
    ) else {
        return build_icap_response(400, "Bad Request", &[], &[]);
    };
    for (name, value) in &req.headers {
        let _ = req_header.insert_header(name.clone(), value.as_str());
    }
    let mut verdict = engine.inspect(&req_header);
    if !req.body.is_empty() {
        let path = req_header.uri.path();
        let content_type = req_header
            .headers
            .get("content-type")
            .and_then(|value| value.to_str().ok());
        let (inspect, _is_form) = engine.should_inspect_body(path, content_type);
        if inspect {
            let limit = engine
                .body_inspection_limit_bytes()
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(req.body.len());
            let capped_len = req.body.len().min(limit);
            let complete = req.body.len() <= limit;
            let content_encoding = req_header
                .headers
                .get("content-encoding")
                .and_then(|value| value.to_str().ok());
            let scan_bytes: std::borrow::Cow<'_, [u8]> =
                match parse_response_encoding(content_encoding) {
                    Ok(Some(enc)) => {
                        match decode_compressed_body(&req.body[..capped_len], enc, limit, complete)
                        {
                            Some(decoded) => std::borrow::Cow::Owned(decoded),
                            None => {
                                let (body, content_type) = build_block_response(
                                    400,
                                    "invalid_content_encoding",
                                    "icap",
                                    ResponseFormat::Html,
                                );
                                let body_bytes = body.into_bytes();
                                let res = HttpMessage {
                                    is_request: false,
                                    method: String::new(),
                                    target: String::new(),
                                    version: "HTTP/1.1".to_string(),
                                    status: 400,
                                    reason: "Bad Request".to_string(),
                                    headers: vec![
                                        ("Content-Type".to_string(), content_type.to_string()),
                                        (
                                            "Content-Length".to_string(),
                                            body_bytes.len().to_string(),
                                        ),
                                        ("Cache-Control".to_string(), "no-store".to_string()),
                                        ("X-Request-Id".to_string(), "icap".to_string()),
                                    ],
                                    body: body_bytes,
                                };
                                let res_head = res.to_head_bytes();
                                return build_icap_response(
                                    200,
                                    "OK",
                                    &[],
                                    &[
                                        ("res-hdr", res_head.as_slice()),
                                        ("res-body", res.body.as_slice()),
                                    ],
                                );
                            }
                        }
                    }
                    Ok(None) => std::borrow::Cow::Borrowed(&req.body[..capped_len]),
                    Err(_) => std::borrow::Cow::Borrowed(&req.body[..capped_len]),
                };
            verdict = engine.inspect_body_structured(
                scan_bytes.as_ref(),
                content_type,
                verdict.score,
                &verdict.matched,
            );
        }
    }
    if !verdict.blocked {
        return build_icap_response(204, "No Content", &[], &[]);
    }
    let (body, content_type) = build_block_response(403, "waf", "icap", ResponseFormat::Html);
    let body_bytes = body.into_bytes();
    let res = HttpMessage {
        is_request: false,
        method: String::new(),
        target: String::new(),
        version: "HTTP/1.1".to_string(),
        status: 403,
        reason: "Forbidden".to_string(),
        headers: vec![
            ("Content-Type".to_string(), content_type.to_string()),
            ("Content-Length".to_string(), body_bytes.len().to_string()),
            ("Cache-Control".to_string(), "no-store".to_string()),
            ("X-Request-Id".to_string(), "icap".to_string()),
        ],
        body: body_bytes,
    };
    let res_head = res.to_head_bytes();
    build_icap_response(
        200,
        "OK",
        &[],
        &[
            ("res-hdr", res_head.as_slice()),
            ("res-body", res.body.as_slice()),
        ],
    )
}

fn handle_respmod(message: &IcapMessage, engine: &WafEngine) -> Vec<u8> {
    let Ok(req) = message.parts.request_message() else {
        return build_icap_response(400, "Bad Request", &[], &[]);
    };
    let Ok(mut res) = message.parts.response_message() else {
        return build_icap_response(400, "Bad Request", &[], &[]);
    };
    let cfg = engine.response_inspection();
    if !cfg.enabled || !cfg.inspect_body_leaks {
        return build_icap_response(204, "No Content", &[], &[]);
    }
    let mask = cfg.mode == ResponseInspectMode::Mask;
    let leak_rules = engine.compiled_leak_rules();
    let max_bytes = usize::try_from(cfg.max_inspect_bytes).unwrap_or(usize::MAX);
    let encoding = match parse_response_encoding(res.header("content-encoding")) {
        Ok(enc) => enc,
        Err(_) => return build_icap_response(204, "No Content", &[], &[]),
    };
    let (ids, modified_compressed) = match encoding {
        None => {
            let inspect_len = res.body.len().min(max_bytes);
            let ids = inspect_response_body_leaks_with_rules(
                &mut res.body[..inspect_len],
                mask,
                &leak_rules,
            );
            (ids, None)
        }
        Some(enc) => {
            let complete = res.body.len() <= max_bytes;
            let Some(mut decoded) = decode_compressed_body(&res.body, enc, max_bytes, complete)
            else {
                return build_icap_response(204, "No Content", &[], &[]);
            };
            let ids = inspect_response_body_leaks_with_rules(&mut decoded, mask, &leak_rules);
            (ids, Some(decoded))
        }
    };
    if ids.is_empty() {
        return build_icap_response(204, "No Content", &[], &[]);
    }
    if !mask {
        tracing::warn!(
            rules = ?ids,
            "sensitive data detected in ICAP RESPMOD response body (monitor mode)"
        );
        return build_icap_response(204, "No Content", &[], &[]);
    }
    if let Some(decoded) = modified_compressed {
        res.body = decoded;
        res.remove_header("Content-Encoding");
    }
    res.set_header("Content-Length", res.body.len().to_string());
    res.remove_header("Transfer-Encoding");
    let req_head = req.to_head_bytes();
    let res_head = res.to_head_bytes();
    build_icap_response(
        200,
        "OK",
        &[],
        &[
            ("req-hdr", req_head.as_slice()),
            ("res-hdr", res_head.as_slice()),
            ("res-body", res.body.as_slice()),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{ResponseInspectionSettings, WafSettings};

    fn sample_request(body: &[u8]) -> HttpMessage {
        HttpMessage {
            is_request: true,
            method: "POST".to_string(),
            target: "/api?x=1".to_string(),
            version: "HTTP/1.1".to_string(),
            status: 0,
            reason: String::new(),
            headers: vec![
                ("Host".to_string(), "example.test".to_string()),
                ("Content-Type".to_string(), "text/plain".to_string()),
                ("Content-Length".to_string(), body.len().to_string()),
            ],
            body: body.to_vec(),
        }
    }

    fn sample_response(body: &[u8]) -> HttpMessage {
        HttpMessage {
            is_request: false,
            method: String::new(),
            target: String::new(),
            version: "HTTP/1.1".to_string(),
            status: 200,
            reason: "OK".to_string(),
            headers: vec![
                ("Content-Type".to_string(), "text/plain".to_string()),
                ("Content-Length".to_string(), body.len().to_string()),
            ],
            body: body.to_vec(),
        }
    }

    #[test]
    fn builds_and_parses_reqmod_round_trip() {
        let cfg = IcapClientSettings::default();
        let req = sample_request(b"hello world");
        let payload = build_icap_request(&cfg, IcapMethod::Reqmod, &req, None).unwrap();
        let msg = parse_icap_message(&payload, true, false).unwrap();
        assert_eq!(msg.method, Some(IcapMethod::Reqmod));
        assert_eq!(msg.uri.as_deref(), Some("icap://127.0.0.1:1344/reqmod"));
        let parsed_req = msg.parts.request_message().unwrap();
        assert_eq!(parsed_req.method, "POST");
        assert_eq!(parsed_req.target, "/api?x=1");
        assert_eq!(parsed_req.body, b"hello world");
    }

    #[test]
    fn builds_and_parses_respmod_round_trip() {
        let cfg = IcapClientSettings::default();
        let req = sample_request(b"");
        let res = sample_response(b"response body");
        let payload = build_icap_request(&cfg, IcapMethod::Respmod, &req, Some(&res)).unwrap();
        let msg = parse_icap_message(&payload, true, false).unwrap();
        assert_eq!(msg.method, Some(IcapMethod::Respmod));
        let parsed_req = msg.parts.request_message().unwrap();
        let parsed_res = msg.parts.response_message().unwrap();
        assert_eq!(parsed_req.target, "/api?x=1");
        assert_eq!(parsed_res.status, 200);
        assert_eq!(parsed_res.body, b"response body");
    }

    #[test]
    fn parses_204_response_without_body() {
        let bytes = build_icap_response(204, "No Content", &[], &[]);
        let msg = parse_icap_message(&bytes, false, false).unwrap();
        assert_eq!(msg.status, Some(204));
        assert_eq!(interpret_reqmod_response(msg).unwrap(), IcapOutcome::Allow);
    }

    #[test]
    fn server_reqmod_blocks_waf_and_allows_clean_requests() {
        let engine = WafEngine::builtin(5).unwrap();
        let req = sample_request(b"");
        let payload = build_icap_request(
            &IcapClientSettings::default(),
            IcapMethod::Reqmod,
            &req,
            None,
        )
        .unwrap();
        let message = parse_icap_message(&payload, true, false).unwrap();
        let clean_resp = handle_icap_request(&message, &engine);
        let clean_msg = parse_icap_message(&clean_resp, false, false).unwrap();
        assert_eq!(clean_msg.status, Some(204));

        let mut attack = req;
        attack.target = "/api?q=union%20select".to_string();
        let payload = build_icap_request(
            &IcapClientSettings::default(),
            IcapMethod::Reqmod,
            &attack,
            None,
        )
        .unwrap();
        let message = parse_icap_message(&payload, true, false).unwrap();
        let blocked_resp = handle_icap_request(&message, &engine);
        let blocked_msg = parse_icap_message(&blocked_resp, false, false).unwrap();
        let outcome = interpret_reqmod_response(blocked_msg).unwrap();
        match outcome {
            IcapOutcome::ReplaceResponse(res) => assert_eq!(res.status, 403),
            other => panic!("expected blocked response, got {other:?}"),
        }
    }

    #[test]
    fn server_respmod_masks_response_leaks() {
        let settings = WafSettings {
            response_inspection: ResponseInspectionSettings {
                enabled: true,
                inspect_body_leaks: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let engine = WafEngine::from_settings(&settings).unwrap();
        let req = sample_request(b"");
        let res = sample_response(b"card 4111111111111111 end");
        let payload = build_icap_request(
            &IcapClientSettings::default(),
            IcapMethod::Respmod,
            &req,
            Some(&res),
        )
        .unwrap();
        let message = parse_icap_message(&payload, true, false).unwrap();
        let response = handle_icap_request(&message, &engine);
        let parsed = parse_icap_message(&response, false, false).unwrap();
        let outcome = interpret_respmod_response(parsed).unwrap();
        match outcome {
            IcapOutcome::ReplaceResponse(res) => {
                let body = String::from_utf8_lossy(&res.body);
                assert!(!body.contains("4111111111111111"));
                assert!(body.contains("****"));
            }
            other => panic!("expected modified response, got {other:?}"),
        }
    }

    #[test]
    fn server_reqmod_monitor_mode_and_compressed_body_parity() {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        let monitor_settings = WafSettings {
            mode: crate::state::WafMode::Monitor,
            ..Default::default()
        };
        let monitor_engine = WafEngine::from_settings(&monitor_settings).unwrap();
        let mut attack = sample_request(b"");
        attack.target = "/api?q=union%20select".to_string();
        let payload = build_icap_request(
            &IcapClientSettings::default(),
            IcapMethod::Reqmod,
            &attack,
            None,
        )
        .unwrap();
        let msg = parse_icap_message(&payload, true, false).unwrap();
        let resp =
            parse_icap_message(&handle_icap_request(&msg, &monitor_engine), false, false).unwrap();
        assert_eq!(resp.status, Some(204));

        // Compressed gzip JSON SQLi blocked with 403
        let block_engine = WafEngine::from_settings(&WafSettings::default()).unwrap();
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        std::io::Write::write_all(&mut gz, br#"{"q":"1' UNION SELECT * FROM users--"}"#).unwrap();
        let gz_bytes = gz.finish().unwrap();
        let mut req = sample_request(&gz_bytes);
        req.headers = vec![
            ("Host".to_string(), "example.test".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Content-Encoding".to_string(), "gzip".to_string()),
            ("Content-Length".to_string(), gz_bytes.len().to_string()),
        ];
        let payload = build_icap_request(
            &IcapClientSettings::default(),
            IcapMethod::Reqmod,
            &req,
            None,
        )
        .unwrap();
        let msg = parse_icap_message(&payload, true, false).unwrap();
        let resp =
            parse_icap_message(&handle_icap_request(&msg, &block_engine), false, false).unwrap();
        match interpret_reqmod_response(resp).unwrap() {
            IcapOutcome::ReplaceResponse(res) => assert_eq!(res.status, 403),
            other => panic!("expected 403, got {other:?}"),
        }

        // Invalid completed gzip stream returns 400
        let mut bad_req = sample_request(b"not-valid-gzip");
        bad_req.headers = vec![
            ("Host".to_string(), "example.test".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Content-Encoding".to_string(), "gzip".to_string()),
            ("Content-Length".to_string(), "14".to_string()),
        ];
        let payload = build_icap_request(
            &IcapClientSettings::default(),
            IcapMethod::Reqmod,
            &bad_req,
            None,
        )
        .unwrap();
        let msg = parse_icap_message(&payload, true, false).unwrap();
        let resp =
            parse_icap_message(&handle_icap_request(&msg, &block_engine), false, false).unwrap();
        match interpret_reqmod_response(resp).unwrap() {
            IcapOutcome::ReplaceResponse(res) => assert_eq!(res.status, 400),
            other => panic!("expected 400, got {other:?}"),
        }
    }

    #[test]
    fn server_respmod_supports_monitor_gzip_and_custom_rules() {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        // Monitor mode returns 204 without modifying body.
        let monitor_settings = WafSettings {
            response_inspection: ResponseInspectionSettings {
                enabled: true,
                inspect_body_leaks: true,
                mode: ResponseInspectMode::Monitor,
                ..Default::default()
            },
            ..Default::default()
        };
        let monitor_engine = WafEngine::from_settings(&monitor_settings).unwrap();
        let req = sample_request(b"");
        let res = sample_response(b"card 4111111111111111 end");
        let payload = build_icap_request(
            &IcapClientSettings::default(),
            IcapMethod::Respmod,
            &req,
            Some(&res),
        )
        .unwrap();
        let msg = parse_icap_message(&payload, true, false).unwrap();
        let resp =
            parse_icap_message(&handle_icap_request(&msg, &monitor_engine), false, false).unwrap();
        assert_eq!(resp.status, Some(204));

        // Gzip response with custom leak rule gets decoded, masked, and Content-Encoding stripped.
        let custom_settings = WafSettings {
            response_inspection: ResponseInspectionSettings {
                enabled: true,
                inspect_body_leaks: true,
                mode: ResponseInspectMode::Mask,
                custom_rules: vec![crate::state::CustomLeakRule {
                    id: "resp-custom-tok".to_string(),
                    name: "Custom Token".to_string(),
                    pattern: r"MYSECRET-[0-9]{6}".to_string(),
                    enabled: true,
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let custom_engine = WafEngine::from_settings(&custom_settings).unwrap();
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        std::io::Write::write_all(&mut gz, b"token=MYSECRET-123456 ok").unwrap();
        let gz_bytes = gz.finish().unwrap();
        let mut gz_res = sample_response(&gz_bytes);
        gz_res.headers = vec![
            ("Content-Type".to_string(), "text/plain".to_string()),
            ("Content-Encoding".to_string(), "gzip".to_string()),
            ("Content-Length".to_string(), gz_bytes.len().to_string()),
        ];
        let payload = build_icap_request(
            &IcapClientSettings::default(),
            IcapMethod::Respmod,
            &req,
            Some(&gz_res),
        )
        .unwrap();
        let msg = parse_icap_message(&payload, true, false).unwrap();
        let resp =
            parse_icap_message(&handle_icap_request(&msg, &custom_engine), false, false).unwrap();
        match interpret_respmod_response(resp).unwrap() {
            IcapOutcome::ReplaceResponse(modified) => {
                assert!(modified.header("content-encoding").is_none());
                let body = String::from_utf8_lossy(&modified.body);
                assert!(!body.contains("MYSECRET-123456"), "body={body}");
                assert!(body.contains("****"), "body={body}");
            }
            other => panic!("expected modified response, got {other:?}"),
        }
    }
}
