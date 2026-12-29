#![forbid(unsafe_code)]

use pingora::prelude::*;
use rwaf::config::Config;
use rwaf::proxy::RwafProxy;
use rwaf::ratelimit::TrafficGuard;
use rwaf::waf::WafEngine;
use std::collections::HashSet;
use std::error::Error;
use std::net::IpAddr;
use std::path::Path;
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
    let path = std::env::var("RWAF_CONFIG").unwrap_or_else(|_| "config.json".to_string());
    Config::load(Path::new(&path)).map_err(|err| {
        tracing::error!(config_path = %path, error = %err, "failed to load config");
        Box::<dyn Error>::from(format!("config load failed for {path}: {err}"))
    })
}

fn main() -> Result<(), Box<dyn Error>> {
    init_tracing()?;
    let config = load_config()?;

    let engine = Arc::new(
        WafEngine::from_config(&config)
            .map_err(|err| format!("waf init failed: {err}"))?,
    );
    let blacklist: HashSet<IpAddr> = config.blacklist_ips.iter().copied().collect();
    let burst = config
        .rate_limit
        .burst_size
        .unwrap_or(config.rate_limit.requests_per_second);
    let guard = Arc::new(
        TrafficGuard::new(blacklist, config.rate_limit.requests_per_second, burst)
            .map_err(|err| format!("rate limiter init failed: {err}"))?,
    );
    let proxy = RwafProxy::new(&config, engine, guard);

    let mut server = Server::new(Some(Opt::parse_args()))
        .map_err(|err| format!("pingora server init failed: {err}"))?;
    server.bootstrap();

    let mut service = http_proxy_service(&server.configuration, proxy);
    let listen_addr = config.listen.to_string();
    match &config.tls {
        Some(tls) => {
            let cert = tls
                .cert_path
                .to_str()
                .ok_or("tls cert path is not valid UTF-8")?;
            let key = tls
                .key_path
                .to_str()
                .ok_or("tls key path is not valid UTF-8")?;
            service
                .add_tls(&listen_addr, cert, key)
                .map_err(|err| format!("failed to add tls listener: {err}"))?;
        }
        None => service.add_tcp(&listen_addr),
    }

    server.add_service(service);
    server.run_forever();
}
