#![forbid(unsafe_code)]

use arc_swap::ArcSwap;
use pingora::prelude::*;
use rwaf::challenges::AcmeChallenges;
use rwaf::config::Config;
use rwaf::proxy::RwafProxy;
use rwaf::ratelimit::{DynamicGuard, TrafficGuard};
use rwaf::routes::RouteTable;
use rwaf::store::open_store;
use rwaf::waf::WafEngine;
use rwaf::web;
use std::collections::HashSet;
use std::error::Error;
use std::net::IpAddr;
use std::path::PathBuf;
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

fn main() -> Result<(), Box<dyn Error>> {
    init_tracing()?;
    let config = load_config()?;

    if let Some(https) = &config.https {
        tracing::error!(
            listen_addr = %https.listen,
            "https listener requires dynamic certificate resolver (not wired yet)"
        );
        return Err("https listener requires dynamic certificate resolver (not wired yet)".into());
    }

    let store = open_store(&config.storage).map_err(|err| {
        tracing::error!(
            storage_path = %config.storage.path.display(),
            error = %err,
            "failed to open state store"
        );
        format!(
            "failed to open state store at {}: {err}",
            config.storage.path.display()
        )
    })?;
    let state = store.load().map_err(|err| {
        tracing::error!(
            storage_path = %config.storage.path.display(),
            error = %err,
            "failed to load state"
        );
        format!(
            "failed to load state from {}: {err}",
            config.storage.path.display()
        )
    })?;
    let state = state.unwrap_or_default();
    state.validate().map_err(|err| {
        tracing::error!(error = %err, "state validation failed");
        format!("state validation failed: {err}")
    })?;

    let engine = Arc::new(WafEngine::from_settings(&state.settings).map_err(|err| {
        tracing::error!(error = %err, "waf init failed");
        format!("waf init failed: {err}")
    })?);
    let blacklist: HashSet<IpAddr> = state.settings.blacklist_ips.iter().copied().collect();
    let burst = state
        .settings
        .rate_limit
        .burst_size
        .unwrap_or(state.settings.rate_limit.requests_per_second);
    let guard = Arc::new(DynamicGuard::new(
        TrafficGuard::new(
            blacklist,
            state.settings.rate_limit.requests_per_second,
            burst,
        )
        .map_err(|err| {
            tracing::error!(error = %err, "rate limiter init failed");
            format!("rate limiter init failed: {err}")
        })?,
    ));
    let routes = Arc::new(ArcSwap::from_pointee(RouteTable::from_state(&state)));
    let challenges = Arc::new(AcmeChallenges::new());
    let proxy = RwafProxy::new(engine, guard, routes, challenges, config.web.listen);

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
    if listener_count == 0 {
        return Err("no listener configured".into());
    }

    server.add_service(service);
    server.run_forever();
}
