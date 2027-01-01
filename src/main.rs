// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
#![forbid(unsafe_code)]

#[cfg(unix)]
use async_trait::async_trait;
use pingora::listeners::tls::TlsSettings;
use pingora::prelude::*;
#[cfg(unix)]
use pingora::server::{RunArgs, ShutdownSignal, ShutdownSignalWatch, UnixShutdownSignalWatch};
use rwaf::admin::{self, AdminState};
use rwaf::certs::DynamicCertResolver;
use rwaf::config::Config;
use rwaf::logs::{DEFAULT_MAX_PERSISTED_ENTRIES, DEFAULT_RING_CAPACITY, LogStore};
use rwaf::proxy::RwafProxy;
use rwaf::runtime::Runtime;
use rwaf::store::open_store;
use rwaf::syslog::{SyslogSink, SyslogTeeMaker};
use rwaf::web;
use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

fn init_tracing(syslog: Arc<SyslogSink>) -> Result<(), Box<dyn Error>> {
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new("info"))
        .map_err(|err| format!("invalid log filter: {err}"))?;
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_writer(SyslogTeeMaker::new(syslog))
        .try_init()
        .map_err(|err| format!("failed to initialize tracing: {err}"))?;
    Ok(())
}

fn is_service_managed() -> bool {
    matches!(
        std::env::var("RWAF_MANAGED").as_deref(),
        Ok("1") | Ok("true") | Ok("yes")
    )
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
    let syslog = Arc::new(SyslogSink::new());
    init_tracing(Arc::clone(&syslog))?;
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
    let logs_path = config.resolved_logs_path();
    let logs_max_entries = config
        .logs
        .as_ref()
        .and_then(|logs| logs.max_entries)
        .unwrap_or(DEFAULT_MAX_PERSISTED_ENTRIES);
    let logs_ring_capacity = config
        .logs
        .as_ref()
        .and_then(|logs| logs.ring_capacity)
        .unwrap_or(DEFAULT_RING_CAPACITY);
    let (log_store, log_writer) = LogStore::open(&logs_path, logs_max_entries, logs_ring_capacity)
        .map_err(|err| {
            tracing::error!(
                logs_path = %logs_path.display(),
                error = %err,
                "failed to open log store"
            );
            format!("failed to open log store at {}: {err}", logs_path.display())
        })?;

    let runtime = Arc::new(
        Runtime::load_with_options_and_syslog(
            store,
            config.acme.clone(),
            config.geoip.clone(),
            Some(Arc::clone(&log_store)),
            Arc::clone(&syslog),
        )
        .map_err(|err| {
            tracing::error!(error = %err, "runtime init failed");
            format!("runtime init failed: {err}")
        })?,
    );

    let proxy = RwafProxy::new(
        Arc::clone(&runtime.waf),
        Arc::clone(&runtime.guard),
        Arc::clone(&runtime.routes),
        Arc::clone(&runtime.challenges),
        Arc::clone(&runtime.geoip),
        Arc::clone(&runtime.js_challenge),
        Arc::clone(&runtime.logs),
        Arc::clone(&runtime.alerts),
        Arc::clone(&runtime.syslog),
        Arc::clone(&runtime.icap),
        Arc::clone(&runtime.cache),
        Arc::clone(&runtime.bots),
        Arc::clone(&runtime.access_lists),
        config.web.listen,
    );

    let control_runtime = tokio::runtime::Builder::new_multi_thread()
        .thread_name("rwaf-control")
        .enable_all()
        .build()
        .map_err(|err| {
            tracing::error!(error = %err, "control runtime init failed");
            format!("control runtime init failed: {err}")
        })?;

    web::spawn_on(config.web.listen, control_runtime.handle()).map_err(|err| {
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

    let managed_service = is_service_managed();
    let (restart_tx, restart_rx) = tokio::sync::watch::channel(false);
    let admin_state = if managed_service {
        let state = AdminState::new(Arc::clone(&runtime)).with_restart_trigger(move || {
            tracing::info!("update installed; requesting managed service restart");
            let _ = restart_tx.send(true);
        });
        Arc::new(state)
    } else {
        drop(restart_tx);
        Arc::new(AdminState::new(Arc::clone(&runtime)))
    };
    admin::spawn_on(config.admin.listen, admin_state, control_runtime.handle()).map_err(|err| {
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

    let _acme_handle = control_runtime.spawn(rwaf::acme::renewal_loop(Arc::clone(&runtime)));
    rwaf::acme::recover_pending_certificates(&runtime);
    let _feeds_handle = control_runtime.spawn(rwaf::feeds::refresh_loop(Arc::clone(&runtime)));
    let _hc_handle =
        control_runtime.spawn(rwaf::routes::health_check_loop(Arc::clone(&runtime.routes)));
    if let Some(icap) = &config.icap {
        let _icap_handle = control_runtime.spawn(rwaf::icap::server_loop(
            icap.listen,
            Arc::clone(&runtime.waf),
        ));
    }
    let _state_watch_handle = control_runtime.spawn(rwaf::runtime::state_file_watch_loop(
        Arc::clone(&runtime),
        config.storage.path.clone(),
    ));
    #[cfg(unix)]
    let _sighup_handle =
        control_runtime.spawn(rwaf::runtime::sighup_reload_loop(Arc::clone(&runtime)));
    let _log_handle = control_runtime.spawn(rwaf::logs::writer_loop(log_writer));
    let _honeypot_handle =
        control_runtime.spawn(rwaf::honeypot::server_loop(runtime.honeypot.clone()));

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
    #[cfg(unix)]
    {
        let shutdown_signal = Box::new(ManagedShutdownWatch {
            restart: restart_rx,
        });
        server.run(RunArgs { shutdown_signal });
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = restart_rx;
        server.run_forever()
    }
}

/// Combined shutdown watcher: OS signals behave like Pingora's default watcher,
/// while a self-update in a managed service (systemd/OpenRC with respawn)
/// requests a graceful restart by exiting; the service supervisor starts the
/// replaced binary again automatically.
#[cfg(unix)]
struct ManagedShutdownWatch {
    restart: tokio::sync::watch::Receiver<bool>,
}

#[cfg(unix)]
#[async_trait]
impl ShutdownSignalWatch for ManagedShutdownWatch {
    async fn recv(&self) -> ShutdownSignal {
        let mut restart = self.restart.clone();
        if *restart.borrow() {
            return ShutdownSignal::GracefulTerminate;
        }
        let signal_watch = UnixShutdownSignalWatch;
        let restart_wait = async move {
            loop {
                if *restart.borrow() {
                    break;
                }
                if restart.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        };
        tokio::select! {
            signal = signal_watch.recv() => signal,
            _ = restart_wait => ShutdownSignal::GracefulTerminate,
        }
    }
}
