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
    NonLoopback(String),
    Bind(std::io::Error),
    Runtime(std::io::Error),
    Thread(std::io::Error),
}

impl fmt::Display for WebError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WebError::NonLoopback(addr) => {
                write!(f, "web server listen address must be loopback: {addr}")
            }
            WebError::Bind(err) => write!(f, "failed to bind web server listener: {err}"),
            WebError::Runtime(err) => write!(f, "failed to build web server runtime: {err}"),
            WebError::Thread(err) => write!(f, "failed to spawn web server thread: {err}"),
        }
    }
}

impl std::error::Error for WebError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            WebError::NonLoopback(_) => None,
            WebError::Bind(err) | WebError::Runtime(err) | WebError::Thread(err) => Some(err),
        }
    }
}

pub fn start(listen: SocketAddr) -> Result<WebHandle, WebError> {
    if !listen.ip().is_loopback() {
        return Err(WebError::NonLoopback(listen.to_string()));
    }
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
    fn start_rejects_non_loopback() {
        let addr: SocketAddr = "0.0.0.0:9001".parse().unwrap();
        assert!(matches!(start(addr), Err(WebError::NonLoopback(_))));
    }

    #[test]
    fn start_fails_cleanly_when_port_in_use() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(matches!(start(addr), Err(WebError::Bind(_))));
    }
}
