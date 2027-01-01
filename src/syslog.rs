// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::logs::{LogAction, LogEntry};
use crate::state::{SyslogFormat, SyslogProtocol, SyslogSettings};
use arc_swap::ArcSwap;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing_subscriber::fmt::MakeWriter;

const SYSLOG_QUEUE_CAPACITY: usize = 1024;
const SYSLOG_SEND_TIMEOUT: Duration = Duration::from_secs(5);

enum SyslogPayload {
    App(String),
    Request(String),
}

struct SyslogRecord {
    timestamp_unix: i64,
    severity: u8,
    payload: SyslogPayload,
}

/// Non-blocking optional syslog sink. Existing stdout/file logs, in-memory
/// request logs, `logs.redb`, UI/export, and alerts remain unchanged; syslog is
/// an additional destination configured live from Settings.
pub struct SyslogSink {
    settings: Arc<ArcSwap<SyslogSettings>>,
    tx: Mutex<Option<SyncSender<SyslogRecord>>>,
    dropped: Arc<AtomicU64>,
    errors: Arc<AtomicU64>,
}

impl Default for SyslogSink {
    fn default() -> Self {
        Self::new()
    }
}

impl SyslogSink {
    pub fn new() -> Self {
        Self {
            settings: Arc::new(ArcSwap::from_pointee(SyslogSettings::default())),
            tx: Mutex::new(None),
            dropped: Arc::new(AtomicU64::new(0)),
            errors: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Applies syslog settings live. The worker thread starts lazily on first
    /// enable and is reused across destination changes.
    pub fn apply_settings(&self, settings: &SyslogSettings) {
        if self.settings.load().as_ref() == settings {
            return;
        }
        self.settings.store(Arc::new(settings.clone()));
        if !settings.enabled {
            return;
        }
        let mut guard = self
            .tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.is_some() {
            return;
        }
        let (sender, receiver) = mpsc::sync_channel(SYSLOG_QUEUE_CAPACITY);
        let settings_ref = Arc::clone(&self.settings);
        let errors = Arc::clone(&self.errors);
        match std::thread::Builder::new()
            .name("rwaf-syslog".into())
            .spawn(move || syslog_worker_loop(receiver, settings_ref, errors))
        {
            Ok(_) => *guard = Some(sender),
            Err(err) => {
                tracing::warn!(error = %err, "failed to spawn syslog worker");
            }
        }
    }

    pub fn dropped_messages(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn error_count(&self) -> u64 {
        self.errors.load(Ordering::Relaxed)
    }

    /// Sends one already-formatted JSON application log line to syslog when
    /// enabled and `send_app_logs` is set.
    pub fn send_app_json(&self, line: &str) {
        let settings = self.settings.load();
        if !settings.enabled || !settings.send_app_logs {
            return;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        self.enqueue(SyslogRecord {
            timestamp_unix: unix_now_secs(),
            severity: severity_from_json_line(trimmed),
            payload: SyslogPayload::App(trimmed.to_string()),
        });
    }

    /// Sends one structured request/access log entry to syslog when enabled
    /// and `send_request_logs` is set.
    pub fn send_request_log(&self, entry: &LogEntry) {
        let settings = self.settings.load();
        if !settings.enabled || !settings.send_request_logs {
            return;
        }
        let Ok(json) = serde_json::to_string(entry) else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let severity = if entry.action == LogAction::Block {
            4
        } else {
            6
        };
        self.enqueue(SyslogRecord {
            timestamp_unix: entry.timestamp_unix,
            severity,
            payload: SyslogPayload::Request(json),
        });
    }

    fn enqueue(&self, record: SyslogRecord) {
        let guard = self
            .tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(tx) = guard.as_ref() else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if tx.try_send(record).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn severity_from_json_line(line: &str) -> u8 {
    if line.contains("\"level\":\"ERROR\"") || line.contains("\"level\":\"error\"") {
        3
    } else if line.contains("\"level\":\"WARN\"") || line.contains("\"level\":\"warn\"") {
        4
    } else if line.contains("\"level\":\"DEBUG\"")
        || line.contains("\"level\":\"debug\"")
        || line.contains("\"level\":\"TRACE\"")
        || line.contains("\"level\":\"trace\"")
    {
        7
    } else {
        6
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TransportKey {
    protocol: SyslogProtocol,
    host: String,
    port: u16,
    insecure_skip_verify: bool,
}

impl TransportKey {
    fn from_settings(settings: &SyslogSettings) -> Self {
        Self {
            protocol: settings.protocol,
            host: settings.host.trim().to_string(),
            port: settings.port,
            insecure_skip_verify: settings.insecure_skip_verify,
        }
    }
}

enum TransportConn {
    Udp {
        socket: UdpSocket,
        target: SocketAddr,
    },
    Tcp(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

struct SyslogTransport {
    key: Option<TransportKey>,
    conn: Option<TransportConn>,
}

impl SyslogTransport {
    fn new() -> Self {
        Self {
            key: None,
            conn: None,
        }
    }

    fn reset(&mut self) {
        self.key = None;
        self.conn = None;
    }

    fn ensure_connected(&mut self, settings: &SyslogSettings) -> Result<(), String> {
        let next_key = TransportKey::from_settings(settings);
        if self.key.as_ref() == Some(&next_key) && self.conn.is_some() {
            return Ok(());
        }
        self.reset();
        let conn = open_syslog_transport(settings)?;
        self.key = Some(next_key);
        self.conn = Some(conn);
        Ok(())
    }

    fn write_message(&mut self, message: &str) -> Result<(), String> {
        let Some(conn) = self.conn.as_mut() else {
            return Err("syslog transport not connected".to_string());
        };
        match conn {
            TransportConn::Udp { socket, target } => {
                socket
                    .send_to(message.as_bytes(), *target)
                    .map_err(|err| format!("send syslog udp: {err}"))?;
                Ok(())
            }
            TransportConn::Tcp(stream) => {
                let mut framed = String::with_capacity(message.len() + 1);
                framed.push_str(message);
                framed.push('\n');
                stream
                    .write_all(framed.as_bytes())
                    .map_err(|err| format!("write syslog tcp: {err}"))?;
                stream
                    .flush()
                    .map_err(|err| format!("flush syslog tcp: {err}"))?;
                Ok(())
            }
            TransportConn::Tls(tls) => {
                let mut framed = String::with_capacity(message.len() + 1);
                framed.push_str(message);
                framed.push('\n');
                tls.write_all(framed.as_bytes())
                    .map_err(|err| format!("write syslog tls: {err}"))?;
                tls.flush()
                    .map_err(|err| format!("flush syslog tls: {err}"))?;
                Ok(())
            }
        }
    }

    fn send(&mut self, settings: &SyslogSettings, message: &str) -> Result<(), String> {
        let had_conn = self.conn.is_some()
            && self.key.as_ref() == Some(&TransportKey::from_settings(settings));
        self.ensure_connected(settings)?;
        match self.write_message(message) {
            Ok(()) => Ok(()),
            Err(_) if had_conn => {
                self.reset();
                self.ensure_connected(settings)?;
                self.write_message(message)
            }
            Err(err) => {
                self.reset();
                Err(err)
            }
        }
    }
}

fn syslog_worker_loop(
    receiver: Receiver<SyslogRecord>,
    settings: Arc<ArcSwap<SyslogSettings>>,
    errors: Arc<AtomicU64>,
) {
    let mut transport = SyslogTransport::new();
    for record in receiver {
        let cfg = settings.load().as_ref().clone();
        if !cfg.enabled {
            transport.reset();
            continue;
        }
        let message = match record.payload {
            SyslogPayload::App(message) if cfg.send_app_logs => message,
            SyslogPayload::Request(message) if cfg.send_request_logs => message,
            _ => continue,
        };
        let formatted =
            format_syslog_message(&cfg, record.timestamp_unix, record.severity, &message);
        if transport.send(&cfg, &formatted).is_err() {
            errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Formats one message for syslog. RFC5424 puts the JSON payload in MSG;
/// JSON format emits the raw JSON line (useful for JSON-aware collectors).
pub fn format_syslog_message(
    settings: &SyslogSettings,
    timestamp_unix: i64,
    severity: u8,
    message: &str,
) -> String {
    let safe_message = message.replace(['\r', '\n'], " ");
    match settings.format {
        SyslogFormat::Json => safe_message,
        SyslogFormat::Rfc5424 => {
            let pri = u16::from(settings.facility.min(23)) * 8 + u16::from(severity.min(7));
            let app_name = settings.app_name.trim();
            format!(
                "<{pri}>1 {} - {} {} - - {safe_message}",
                format_rfc3339_utc(timestamp_unix),
                app_name,
                std::process::id()
            )
        }
    }
}

fn format_rfc3339_utc(unix_secs: i64) -> String {
    let secs = unix_secs.max(0);
    let days = secs.div_euclid(86_400);
    let day_secs = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        day_secs / 3600,
        (day_secs % 3600) / 60,
        day_secs % 60
    )
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        if month <= 2 { year + 1 } else { year },
        month as u32,
        day as u32,
    )
}

fn resolve_target(host: &str, port: u16) -> Result<SocketAddr, String> {
    let mut addrs = (host, port)
        .to_socket_addrs()
        .map_err(|err| format!("resolve syslog target: {err}"))?;
    addrs
        .next()
        .ok_or_else(|| "syslog target resolved to no address".to_string())
}

fn open_syslog_transport(settings: &SyslogSettings) -> Result<TransportConn, String> {
    let host = settings.host.trim();
    let target = resolve_target(host, settings.port)?;
    match settings.protocol {
        SyslogProtocol::Udp => {
            let bind = if target.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let socket = UdpSocket::bind(bind).map_err(|err| format!("bind syslog udp: {err}"))?;
            socket
                .set_write_timeout(Some(SYSLOG_SEND_TIMEOUT))
                .map_err(|err| format!("syslog udp timeout: {err}"))?;
            Ok(TransportConn::Udp { socket, target })
        }
        SyslogProtocol::Tcp => {
            let stream = TcpStream::connect_timeout(&target, SYSLOG_SEND_TIMEOUT)
                .map_err(|err| format!("connect syslog tcp: {err}"))?;
            let _ = stream.set_write_timeout(Some(SYSLOG_SEND_TIMEOUT));
            let _ = stream.set_read_timeout(Some(SYSLOG_SEND_TIMEOUT));
            Ok(TransportConn::Tcp(stream))
        }
        SyslogProtocol::Tls => {
            crate::update::install_crypto_provider();
            let stream = TcpStream::connect_timeout(&target, SYSLOG_SEND_TIMEOUT)
                .map_err(|err| format!("connect syslog tls: {err}"))?;
            let _ = stream.set_write_timeout(Some(SYSLOG_SEND_TIMEOUT));
            let _ = stream.set_read_timeout(Some(SYSLOG_SEND_TIMEOUT));
            let tls_cfg = crate::state::UpstreamTlsConfig {
                insecure_skip_verify: settings.insecure_skip_verify,
                ..Default::default()
            };
            let client_config = crate::certs::build_health_tls_config(Some(&tls_cfg))
                .map_err(|err| format!("syslog tls config: {err}"))?;
            let server_name = if let Ok(ip) = host.parse::<IpAddr>() {
                rustls::pki_types::ServerName::IpAddress(ip.into())
            } else {
                rustls::pki_types::ServerName::try_from(host.to_string())
                    .map_err(|err| format!("syslog tls server name: {err}"))?
            };
            let connection = rustls::ClientConnection::new(client_config, server_name)
                .map_err(|err| format!("syslog tls handshake init: {err}"))?;
            Ok(TransportConn::Tls(Box::new(rustls::StreamOwned::new(
                connection, stream,
            ))))
        }
    }
}

#[cfg(test)]
fn send_syslog_message(settings: &SyslogSettings, message: &str) -> Result<(), String> {
    let mut transport = SyslogTransport::new();
    transport.send(settings, message)
}

/// `tracing_subscriber` writer that tees JSON application log lines to stdout
/// (preserving existing behaviour) and to the optional syslog sink.
#[derive(Clone)]
pub struct SyslogTeeMaker {
    sink: Arc<SyslogSink>,
}

impl SyslogTeeMaker {
    pub fn new(sink: Arc<SyslogSink>) -> Self {
        Self { sink }
    }
}

impl<'a> MakeWriter<'a> for SyslogTeeMaker {
    type Writer = SyslogTeeWriter;

    fn make_writer(&'a self) -> Self::Writer {
        SyslogTeeWriter {
            stdout: io::stdout(),
            sink: Arc::clone(&self.sink),
            buffer: Vec::with_capacity(256),
        }
    }
}

pub struct SyslogTeeWriter {
    stdout: io::Stdout,
    sink: Arc<SyslogSink>,
    buffer: Vec<u8>,
}

impl SyslogTeeWriter {
    fn flush_syslog(&mut self) {
        if self.buffer.is_empty() {
            return;
        }
        let line = String::from_utf8_lossy(&self.buffer);
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            self.sink.send_app_json(trimmed);
        }
        self.buffer.clear();
    }
}

impl Write for SyslogTeeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let result = self.stdout.write(buf);
        self.buffer.extend_from_slice(buf);
        result
    }

    fn flush(&mut self) -> io::Result<()> {
        let result = self.stdout.flush();
        self.flush_syslog();
        result
    }
}

impl Drop for SyslogTeeWriter {
    fn drop(&mut self) {
        self.flush_syslog();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn settings(protocol: SyslogProtocol, format: SyslogFormat, port: u16) -> SyslogSettings {
        SyslogSettings {
            enabled: true,
            host: "127.0.0.1".to_string(),
            port,
            protocol,
            format,
            facility: 16,
            app_name: "rwaf".to_string(),
            send_app_logs: true,
            send_request_logs: true,
            insecure_skip_verify: false,
        }
    }

    #[test]
    fn formats_rfc5424_and_json_messages() {
        let rfc = settings(SyslogProtocol::Udp, SyslogFormat::Rfc5424, 514);
        let formatted = format_syslog_message(&rfc, 0, 6, "{\"message\":\"hello\"}");
        assert!(formatted.starts_with("<134>1 1970-01-01T00:00:00Z - rwaf "));
        assert!(formatted.ends_with(" - - {\"message\":\"hello\"}"));

        let mut json = settings(SyslogProtocol::Udp, SyslogFormat::Json, 514);
        json.format = SyslogFormat::Json;
        assert_eq!(
            format_syslog_message(&json, 0, 6, "{\"line\":\"a\\nb\"}"),
            "{\"line\":\"a\\nb\"}"
        );
        assert_eq!(
            format_syslog_message(&json, 0, 6, "line1\nline2"),
            "line1 line2"
        );
    }

    #[test]
    fn formats_known_utc_dates() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_767_225_600), "2026-01-01T00:00:00Z");
    }

    #[test]
    fn sends_udp_and_tcp_datagrams() {
        let udp = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
        let udp_port = udp.local_addr().expect("local addr").port();
        let cfg = settings(SyslogProtocol::Udp, SyslogFormat::Rfc5424, udp_port);
        let formatted = format_syslog_message(&cfg, 0, 6, "{\"a\":1}");
        send_syslog_message(&cfg, &formatted).expect("send udp");
        let mut buf = [0u8; 1024];
        let (n, _) = udp.recv_from(&mut buf).expect("recv udp");
        let received = String::from_utf8_lossy(&buf[..n]);
        assert!(received.starts_with("<134>1 "));
        assert!(received.ends_with("{\"a\":1}"));

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind tcp");
        let tcp_port = listener.local_addr().expect("local addr").port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut line = String::new();
            std::io::BufRead::read_line(&mut std::io::BufReader::new(&mut stream), &mut line)
                .expect("read line");
            line
        });
        let tcp_cfg = settings(SyslogProtocol::Tcp, SyslogFormat::Json, tcp_port);
        send_syslog_message(&tcp_cfg, "{\"tcp\":true}").expect("send tcp");
        let line = handle.join().expect("join tcp");
        assert_eq!(line, "{\"tcp\":true}\n");
    }

    #[test]
    fn sink_forwards_application_json_over_udp() {
        let udp = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
        udp.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set timeout");
        let port = udp.local_addr().expect("local addr").port();
        let sink = Arc::new(SyslogSink::new());
        sink.apply_settings(&settings(SyslogProtocol::Udp, SyslogFormat::Rfc5424, port));
        sink.send_app_json("{\"level\":\"INFO\",\"message\":\"hello\"}");
        let mut buf = [0u8; 2048];
        let (n, _) = udp.recv_from(&mut buf).expect("recv");
        let line = String::from_utf8_lossy(&buf[..n]);
        assert!(line.contains("\"message\":\"hello\""));
        assert!(line.starts_with("<134>1 "));
    }
}
