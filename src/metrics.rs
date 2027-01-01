// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::runtime::Runtime;
use crate::state::CertStatus;
use std::fmt::Write;
use std::time::{SystemTime, UNIX_EPOCH};

fn escape_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Renders runtime health, traffic, log/syslog drop, certificate, and upstream
/// metrics in Prometheus exposition format (`version=0.0.4`).
pub fn render_prometheus(runtime: &Runtime) -> String {
    let mut out = String::with_capacity(2048);
    let version = escape_label(crate::VERSION);
    let _ = writeln!(out, "# HELP rwaf_build_info Build version metadata.");
    let _ = writeln!(out, "# TYPE rwaf_build_info gauge");
    let _ = writeln!(out, "rwaf_build_info{{version=\"{version}\"}} 1");

    let stats = runtime.logs.stats();
    let _ = writeln!(
        out,
        "# HELP rwaf_requests_total Total requests recorded by rwaf."
    );
    let _ = writeln!(out, "# TYPE rwaf_requests_total counter");
    let _ = writeln!(out, "rwaf_requests_total {}", stats.total_requests);

    let allowed = stats
        .total_requests
        .saturating_sub(stats.blocked_requests)
        .saturating_sub(stats.monitored_requests)
        .saturating_sub(stats.challenged_requests)
        .saturating_sub(stats.honeypot_requests);
    let _ = writeln!(
        out,
        "# HELP rwaf_requests_by_action_total Requests grouped by final WAF action."
    );
    let _ = writeln!(out, "# TYPE rwaf_requests_by_action_total counter");
    for (action, count) in [
        ("allow", allowed),
        ("block", stats.blocked_requests),
        ("monitor", stats.monitored_requests),
        ("challenge", stats.challenged_requests),
        ("honeypot", stats.honeypot_requests),
    ] {
        let _ = writeln!(
            out,
            "rwaf_requests_by_action_total{{action=\"{action}\"}} {count}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP rwaf_log_dropped_disk_writes_total Request log entries dropped before disk write."
    );
    let _ = writeln!(out, "# TYPE rwaf_log_dropped_disk_writes_total counter");
    let _ = writeln!(
        out,
        "rwaf_log_dropped_disk_writes_total {}",
        stats.dropped_disk_writes
    );

    let _ = writeln!(
        out,
        "# HELP rwaf_syslog_dropped_messages_total Syslog messages dropped due to full queue."
    );
    let _ = writeln!(out, "# TYPE rwaf_syslog_dropped_messages_total counter");
    let _ = writeln!(
        out,
        "rwaf_syslog_dropped_messages_total {}",
        runtime.syslog.dropped_messages()
    );

    let _ = writeln!(
        out,
        "# HELP rwaf_syslog_errors_total Syslog delivery errors."
    );
    let _ = writeln!(out, "# TYPE rwaf_syslog_errors_total counter");
    let _ = writeln!(
        out,
        "rwaf_syslog_errors_total {}",
        runtime.syslog.error_count()
    );

    let snapshot = runtime.state.load();
    let hosts_total = snapshot.hosts.len();
    let hosts_enabled = snapshot.hosts.iter().filter(|h| h.enabled).count();
    let _ = writeln!(
        out,
        "# HELP rwaf_hosts_configured Total configured proxy hosts."
    );
    let _ = writeln!(out, "# TYPE rwaf_hosts_configured gauge");
    let _ = writeln!(out, "rwaf_hosts_configured {hosts_total}");
    let _ = writeln!(out, "# HELP rwaf_hosts_enabled Enabled proxy hosts.");
    let _ = writeln!(out, "# TYPE rwaf_hosts_enabled gauge");
    let _ = writeln!(out, "rwaf_hosts_enabled {hosts_enabled}");

    let mut active_certs = 0u64;
    let mut pending_certs = 0u64;
    let mut error_certs = 0u64;
    let mut min_expiry_secs: Option<i64> = None;
    let now = unix_now_secs();
    for cert in &snapshot.certificates {
        match cert.status {
            CertStatus::Active => {
                active_certs += 1;
                if let Some(not_after) = cert.not_after_unix {
                    let remaining = not_after.saturating_sub(now).max(0);
                    min_expiry_secs = Some(match min_expiry_secs {
                        Some(current) => current.min(remaining),
                        None => remaining,
                    });
                }
            }
            CertStatus::Pending => pending_certs += 1,
            CertStatus::Error => error_certs += 1,
        }
    }
    let _ = writeln!(
        out,
        "# HELP rwaf_certificates_total Certificates grouped by status."
    );
    let _ = writeln!(out, "# TYPE rwaf_certificates_total gauge");
    let _ = writeln!(
        out,
        "rwaf_certificates_total{{status=\"active\"}} {active_certs}"
    );
    let _ = writeln!(
        out,
        "rwaf_certificates_total{{status=\"pending\"}} {pending_certs}"
    );
    let _ = writeln!(
        out,
        "rwaf_certificates_total{{status=\"error\"}} {error_certs}"
    );
    if let Some(min_secs) = min_expiry_secs {
        let _ = writeln!(
            out,
            "# HELP rwaf_certificate_min_expiry_seconds Minimum remaining lifetime of active certificates."
        );
        let _ = writeln!(out, "# TYPE rwaf_certificate_min_expiry_seconds gauge");
        let _ = writeln!(out, "rwaf_certificate_min_expiry_seconds {min_secs}");
    }

    let routes = runtime.routes.load();
    let _ = writeln!(
        out,
        "# HELP rwaf_upstream_healthy Upstream endpoint health state (1=healthy, 0=unhealthy)."
    );
    let _ = writeln!(out, "# TYPE rwaf_upstream_healthy gauge");
    let _ = writeln!(
        out,
        "# HELP rwaf_upstream_active_connections Active connections per upstream endpoint."
    );
    let _ = writeln!(out, "# TYPE rwaf_upstream_active_connections gauge");
    for route in routes.unique_routes() {
        let host_id = escape_label(&route.host_id);
        for ep in &route.default_pool.upstreams {
            let upstream = escape_label(&format!("{}:{}", ep.host, ep.port));
            let healthy = if ep.is_healthy() { 1 } else { 0 };
            let _ = writeln!(
                out,
                "rwaf_upstream_healthy{{host_id=\"{host_id}\",upstream=\"{upstream}\"}} {healthy}"
            );
            let _ = writeln!(
                out,
                "rwaf_upstream_active_connections{{host_id=\"{host_id}\",upstream=\"{upstream}\"}} {}",
                ep.active_conns()
            );
        }
    }

    let hp = runtime.honeypot.status();
    let _ = writeln!(
        out,
        "# HELP rwaf_geoip_loaded Whether a GeoIP database is loaded (1/0)."
    );
    let _ = writeln!(out, "# TYPE rwaf_geoip_loaded gauge");
    let _ = writeln!(
        out,
        "rwaf_geoip_loaded {}",
        if runtime.geoip.is_loaded() { 1 } else { 0 }
    );
    let _ = writeln!(
        out,
        "# HELP rwaf_honeypot_running Whether the embedded honeypot server is running (1/0)."
    );
    let _ = writeln!(out, "# TYPE rwaf_honeypot_running gauge");
    let _ = writeln!(
        out,
        "rwaf_honeypot_running {}",
        if hp.running { 1 } else { 0 }
    );
    let _ = writeln!(
        out,
        "# HELP rwaf_honeypot_hits_total Hits recorded by the embedded honeypot server."
    );
    let _ = writeln!(out, "# TYPE rwaf_honeypot_hits_total counter");
    let _ = writeln!(out, "rwaf_honeypot_hits_total {}", hp.hits);

    let cache = runtime.cache.stats();
    let _ = writeln!(
        out,
        "# HELP rwaf_cache_entries Number of cached HTTP responses."
    );
    let _ = writeln!(out, "# TYPE rwaf_cache_entries gauge");
    let _ = writeln!(out, "rwaf_cache_entries {}", cache.entries);
    let _ = writeln!(
        out,
        "# HELP rwaf_cache_bytes_used Approximate bytes stored in HTTP cache."
    );
    let _ = writeln!(out, "# TYPE rwaf_cache_bytes_used gauge");
    let _ = writeln!(out, "rwaf_cache_bytes_used {}", cache.used_bytes);
    let _ = writeln!(
        out,
        "# HELP rwaf_cache_hits_total HTTP response cache hits."
    );
    let _ = writeln!(out, "# TYPE rwaf_cache_hits_total counter");
    let _ = writeln!(out, "rwaf_cache_hits_total {}", cache.hits);
    let _ = writeln!(
        out,
        "# HELP rwaf_cache_misses_total HTTP response cache misses."
    );
    let _ = writeln!(out, "# TYPE rwaf_cache_misses_total counter");
    let _ = writeln!(out, "rwaf_cache_misses_total {}", cache.misses);
    let _ = writeln!(
        out,
        "# HELP rwaf_cache_bypasses_total HTTP response cache bypasses."
    );
    let _ = writeln!(out, "# TYPE rwaf_cache_bypasses_total counter");
    let _ = writeln!(out, "rwaf_cache_bypasses_total {}", cache.bypasses);
    let _ = writeln!(
        out,
        "# HELP rwaf_cache_evictions_total HTTP response cache evictions."
    );
    let _ = writeln!(out, "# TYPE rwaf_cache_evictions_total counter");
    let _ = writeln!(out, "rwaf_cache_evictions_total {}", cache.evictions);

    let bot_stats = runtime.bots.snapshot();
    let _ = writeln!(
        out,
        "# HELP rwaf_bot_requests_total Total requests classified as bots."
    );
    let _ = writeln!(out, "# TYPE rwaf_bot_requests_total counter");
    let _ = writeln!(out, "rwaf_bot_requests_total {}", bot_stats.bot_requests);
    let _ = writeln!(
        out,
        "# HELP rwaf_bot_requests_by_category_total Bot requests grouped by category."
    );
    let _ = writeln!(out, "# TYPE rwaf_bot_requests_by_category_total counter");
    for cat in &bot_stats.by_category {
        let label = escape_label(&cat.category);
        let _ = writeln!(
            out,
            "rwaf_bot_requests_by_category_total{{category=\"{label}\"}} {}",
            cat.total
        );
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::JsonStore;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn render_prometheus_includes_all_metric_families() {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("rwaf-metrics-test-{}-{}", std::process::id(), id));
        std::fs::create_dir_all(&dir).unwrap();
        let path: PathBuf = dir.join("state.json");
        let store = Box::new(JsonStore::new(path.clone()));
        let runtime = Runtime::load(store, None).unwrap();

        let text = render_prometheus(&runtime);
        for name in [
            "rwaf_build_info",
            "rwaf_requests_total",
            "rwaf_requests_by_action_total",
            "rwaf_log_dropped_disk_writes_total",
            "rwaf_syslog_dropped_messages_total",
            "rwaf_syslog_errors_total",
            "rwaf_hosts_configured",
            "rwaf_hosts_enabled",
            "rwaf_certificates_total",
            "rwaf_upstream_healthy",
            "rwaf_upstream_active_connections",
            "rwaf_geoip_loaded",
            "rwaf_honeypot_running",
            "rwaf_honeypot_hits_total",
            "rwaf_cache_entries",
            "rwaf_cache_bytes_used",
            "rwaf_cache_hits_total",
            "rwaf_cache_misses_total",
            "rwaf_cache_bypasses_total",
            "rwaf_cache_evictions_total",
        ] {
            assert!(text.contains(name), "missing metric {name} in:\n{text}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
