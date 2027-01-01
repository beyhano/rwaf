// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use axum::Json;
use axum::routing::get;
use serde_json::json;
use std::fmt;
use std::net::SocketAddr;
use std::thread::JoinHandle;

pub fn router() -> axum::Router {
    axum::Router::new()
        .route("/", get(root))
        .route("/healthz", get(healthz))
}

async fn root() -> &'static str {
    "rwaf embedded web server"
}

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok" }))
}

pub struct WebHandle {
    _thread: JoinHandle<()>,
}

#[derive(Debug)]
pub enum WebError {
    Bind(std::io::Error),
    Runtime(std::io::Error),
    Thread(std::io::Error),
}

impl fmt::Display for WebError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WebError::Bind(err) => write!(f, "failed to bind web server listener: {err}"),
            WebError::Runtime(err) => write!(f, "failed to build web server runtime: {err}"),
            WebError::Thread(err) => write!(f, "failed to spawn web server thread: {err}"),
        }
    }
}

impl std::error::Error for WebError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            WebError::Bind(err) | WebError::Runtime(err) | WebError::Thread(err) => Some(err),
        }
    }
}

/// Binds synchronously (surfacing bind errors immediately) and spawns the
/// embedded web server on an existing Tokio runtime handle.
pub fn spawn_on(listen: SocketAddr, handle: &tokio::runtime::Handle) -> Result<(), WebError> {
    let std_listener = std::net::TcpListener::bind(listen).map_err(WebError::Bind)?;
    std_listener.set_nonblocking(true).map_err(WebError::Bind)?;
    let _enter = handle.enter();
    let listener = tokio::net::TcpListener::from_std(std_listener).map_err(WebError::Bind)?;
    handle.spawn(async move {
        tracing::info!(listen = %listen, "embedded web server started");
        if let Err(err) = axum::serve(listener, router()).await {
            tracing::error!(error = %err, "embedded web server stopped");
        }
    });
    Ok(())
}

pub fn start(listen: SocketAddr) -> Result<WebHandle, WebError> {
    let std_listener = std::net::TcpListener::bind(listen).map_err(WebError::Bind)?;
    std_listener.set_nonblocking(true).map_err(WebError::Bind)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(WebError::Runtime)?;
    let handle = std::thread::Builder::new()
        .name("rwaf-web".into())
        .spawn(move || {
            runtime.block_on(async move {
                match tokio::net::TcpListener::from_std(std_listener) {
                    Ok(listener) => {
                        tracing::info!(listen = %listen, "embedded web server started");
                        if let Err(err) = axum::serve(listener, router()).await {
                            tracing::error!(error = %err, "embedded web server stopped");
                        }
                    }
                    Err(err) => {
                        tracing::error!(err = %err, "embedded web listener setup failed")
                    }
                }
            });
        })
        .map_err(WebError::Thread)?;
    Ok(WebHandle { _thread: handle })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_accepts_non_loopback() {
        let addr: SocketAddr = "0.0.0.0:0".parse().unwrap();
        assert!(start(addr).is_ok());
    }

    #[test]
    fn start_fails_cleanly_when_port_in_use() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(matches!(start(addr), Err(WebError::Bind(_))));
    }

    #[test]
    fn spawn_on_shares_runtime_and_surfaces_bind_error() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert!(spawn_on("127.0.0.1:0".parse().unwrap(), rt.handle()).is_ok());

        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = busy.local_addr().unwrap();
        assert!(matches!(
            spawn_on(addr, rt.handle()),
            Err(WebError::Bind(_))
        ));
    }
}
