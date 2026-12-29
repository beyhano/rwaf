#![forbid(unsafe_code)]

use pingora::listeners::tls::TlsSettings;
use pingora::prelude::*;
use rwaf::config::{Config, HttpsConfig};
use rwaf::proxy::RwafProxy;
use rwaf::ratelimit::TrafficGuard;
use rwaf::waf::WafEngine;
use rwaf::web;
use std::collections::HashSet;
use std::error::Error;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

fn init_tracing() -> Result<(), Box<dyn Error>> {
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new("info"))
        .map_err(|err| format!("invalid log filter: {err}"))?;
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .try_init()
        .map_err(|err| format!("failed to initialize tracing: {err}"))?;
    Ok(())
}

fn load_config() -> Result<Config, Box<dyn Error>> {
    let path = std::env::var_os("RWAF_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("config.json"));
    Config::load(&path).map_err(|err| {
        tracing::error!(
            config_path = %path.display(),
            error = %err,
            "failed to load config"
        );
        Box::<dyn Error>::from(format!("config load failed for {}: {err}", path.display()))
    })
}

fn preflight_tls_file(label: &str, path: &Path) -> Result<(), Box<dyn Error>> {
    std::fs::File::open(path).map(|_| ()).map_err(|err| {
        tracing::error!(
            tls_file = label,
            path = %path.display(),
            error = %err,
            "tls file preflight failed"
        );
        Box::<dyn Error>::from(format!(
            "tls {label} file {} is not readable: {err}",
            path.display()
        ))
    })
}

fn preflight_tls(https: &HttpsConfig) -> Result<(), Box<dyn Error>> {
    preflight_tls_file("cert", &https.cert_path)?;
    preflight_tls_file("key", &https.key_path)?;
    Ok(())
}

fn tls_path_str<'a>(label: &str, path: &'a Path) -> Result<&'a str, Box<dyn Error>> {
    path.to_str().ok_or_else(|| {
        tracing::error!(
            tls_file = label,
            path = %path.display(),
            "tls path is not valid UTF-8"
        );
        Box::<dyn Error>::from(format!(
            "tls {label} path {} is not valid UTF-8",
            path.display()
        ))
    })
}

fn main() -> Result<(), Box<dyn Error>> {
    init_tracing()?;
    let config = load_config()?;

    let engine = Arc::new(WafEngine::from_config(&config).map_err(|err| {
        tracing::error!(error = %err, "waf init failed");
        format!("waf init failed: {err}")
    })?);
    let blacklist: HashSet<IpAddr> = config.blacklist_ips.iter().copied().collect();
    let burst = config
        .rate_limit
        .burst_size
        .unwrap_or(config.rate_limit.requests_per_second);
    let guard = Arc::new(
        TrafficGuard::new(blacklist, config.rate_limit.requests_per_second, burst).map_err(
            |err| {
                tracing::error!(error = %err, "rate limiter init failed");
                format!("rate limiter init failed: {err}")
            },
        )?,
    );
    let proxy = RwafProxy::new(&config, engine, guard);

    let _web_handle = web::start(config.web.listen).map_err(|err| {
        tracing::error!(
            web_listen = %config.web.listen,
            error = %err,
            "embedded web server failed to start"
        );
        format!(
            "embedded web server failed to start on {}: {err}",
            config.web.listen
        )
    })?;

    let mut server = Server::new(Some(Opt::parse_args())).map_err(|err| {
        tracing::error!(error = %err, "pingora server init failed");
        format!("pingora server init failed: {err}")
    })?;
    server.bootstrap();

    let mut service = http_proxy_service(&server.configuration, proxy);
    let mut listener_count = 0usize;
    if let Some(http_listen) = config.http_listen {
        service.add_tcp(&http_listen.to_string());
        listener_count += 1;
    }
    if let Some(https) = &config.https {
        preflight_tls(https)?;
        let listen_addr = https.listen.to_string();
        let cert = tls_path_str("cert", &https.cert_path)?;
        let key = tls_path_str("key", &https.key_path)?;
        let mut tls_settings = TlsSettings::intermediate(cert, key).map_err(|err| {
            tracing::error!(
                listen_addr = %listen_addr,
                error = %err,
                "failed to configure tls listener"
            );
            format!("failed to configure tls listener on {listen_addr}: {err}")
        })?;
        tls_settings.enable_h2();
        service.add_tls_with_settings(&listen_addr, None, tls_settings);
        listener_count += 1;
    }
    if listener_count == 0 {
        return Err("no listener configured".into());
    }

    server.add_service(service);
    server.run_forever();
}
