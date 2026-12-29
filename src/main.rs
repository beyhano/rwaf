#![forbid(unsafe_code)]

use pingora::listeners::tls::TlsSettings;
use pingora::prelude::*;
use rwaf::admin::{self, AdminState};
use rwaf::certs::DynamicCertResolver;
use rwaf::config::Config;
use rwaf::proxy::RwafProxy;
use rwaf::runtime::Runtime;
use rwaf::store::open_store;
use rwaf::web;
use std::error::Error;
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
    if std::env::args()
        .skip(1)
        .any(|arg| arg == "--version" || arg == "-V" || arg == "version")
    {
        println!("rwaf {}", rwaf::VERSION);
        return Ok(());
    }
    init_tracing()?;
    tracing::info!(version = rwaf::VERSION, "rwaf starting");
    let config = load_config()?;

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
    let runtime = Arc::new(Runtime::load(store, config.acme.clone()).map_err(|err| {
        tracing::error!(error = %err, "runtime init failed");
        format!("runtime init failed: {err}")
    })?);

    let proxy = RwafProxy::new(
        Arc::clone(&runtime.waf),
        Arc::clone(&runtime.guard),
        Arc::clone(&runtime.routes),
        Arc::clone(&runtime.challenges),
        config.web.listen,
    );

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

    let admin_state = Arc::new(AdminState::new(Arc::clone(&runtime)));
    let _admin_handle = admin::start(config.admin.listen, admin_state).map_err(|err| {
        tracing::error!(
            admin_listen = %config.admin.listen,
            error = %err,
            "admin server failed to start"
        );
        format!(
            "admin server failed to start on {}: {err}",
            config.admin.listen
        )
    })?;

    let background_runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| {
            tracing::error!(error = %err, "background runtime init failed");
            format!("background runtime init failed: {err}")
        })?;
    let _acme_handle = background_runtime.spawn(rwaf::acme::renewal_loop(Arc::clone(&runtime)));

    let mut server = Server::new(Some(Opt::parse_args())).map_err(|err| {
        tracing::error!(error = %err, "pingora server init failed");
        format!("pingora server init failed: {err}")
    })?;
    // Keep restarts (systemd/OpenRC/manual) responsive: Pingora's default
    // 300s grace period would block service stop/restart for five minutes.
    if let Some(conf) = Arc::get_mut(&mut server.configuration) {
        conf.grace_period_seconds = Some(5);
        conf.graceful_shutdown_timeout_seconds = Some(5);
    }
    server.bootstrap();

    let mut service = http_proxy_service(&server.configuration, proxy);
    let mut listener_count = 0usize;
    if let Some(http_listen) = config.http_listen {
        service.add_tcp(&http_listen.to_string());
        listener_count += 1;
    }
    if let Some(https) = &config.https {
        let mut tls_settings = TlsSettings::intermediate("", "").map_err(|err| {
            tracing::error!(
                listen_addr = %https.listen,
                error = %err,
                "https tls settings init failed"
            );
            format!("https tls settings init failed: {err}")
        })?;
        tls_settings.set_cert_resolver(Arc::new(DynamicCertResolver::new(Arc::clone(
            &runtime.certs,
        ))));
        tls_settings.enable_h2();
        service.add_tls_with_settings(&https.listen.to_string(), None, tls_settings);
        listener_count += 1;
    }
    if listener_count == 0 {
        return Err("no listener configured".into());
    }

    server.add_service(service);
    server.run_forever();
}
