#![forbid(unsafe_code)]

use pingora::prelude::*;
use rwaf::config::{Config, TlsConfig};
use rwaf::proxy::RwafProxy;
use rwaf::ratelimit::TrafficGuard;
use rwaf::waf::WafEngine;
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

fn preflight_tls(tls: &TlsConfig) -> Result<(), Box<dyn Error>> {
    preflight_tls_file("cert", &tls.cert_path)?;
    preflight_tls_file("key", &tls.key_path)?;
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

    let mut server = Server::new(Some(Opt::parse_args())).map_err(|err| {
        tracing::error!(error = %err, "pingora server init failed");
        format!("pingora server init failed: {err}")
    })?;
    server.bootstrap();

    let mut service = http_proxy_service(&server.configuration, proxy);
    let listen_addr = config.listen.to_string();
    match &config.tls {
        Some(tls) => {
            preflight_tls(tls)?;
            let cert = tls_path_str("cert", &tls.cert_path)?;
            let key = tls_path_str("key", &tls.key_path)?;
            service.add_tls(&listen_addr, cert, key).map_err(|err| {
                tracing::error!(
                    listen_addr = %listen_addr,
                    error = %err,
                    "failed to add tls listener"
                );
                format!("failed to add tls listener: {err}")
            })?;
        }
        None => service.add_tcp(&listen_addr),
    }

    server.add_service(service);
    server.run_forever();
}
