use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_tungstenite::accept_async_with_config;
use tokio_tungstenite::tungstenite::Message;

use crate::audit::AuditLogger;
use crate::discovery::{cdp_ws_config, UpstreamConnection};
use crate::filter::UrlFilter;
use crate::http::{
    read_http_request, write_http_response, write_json_error, HttpReadError, PrefixedStream,
};
use crate::mux::{spawn_mux, MuxConfig, MuxExitReason, MuxHandle};
use crate::security;
use crate::state::{default_state_path, remove_state_if_owned, write_state_atomic, RuntimeState};

#[derive(Debug, Clone)]
pub enum StateFileConfig {
    /// Use `$XDG_RUNTIME_DIR/cdp-mux/<bound_port>.json` (fallback `~/.cache/cdp-mux/<bound_port>.json`).
    Default,
    /// Write state to a specific path.
    Path(PathBuf),
    /// Do not write a state file (useful for in-process tests).
    Disabled,
}

#[derive(Clone)]
pub struct ServerConfig {
    pub port: u16,
    pub token: Option<String>,
    pub no_focus: bool,
    pub no_focus_emulation: bool,
    pub url_filter: UrlFilter,
    pub audit: Arc<AuditLogger>,
    pub state_file: StateFileConfig,
}

pub struct RunningServer {
    addr: SocketAddr,
    token: Option<String>,
    upstream_url: String,
    state_file: Option<PathBuf>,
    mux: MuxHandle,
    shutdown_tx: watch::Sender<bool>,
    join: JoinHandle<MuxExitReason>,
}

struct ConnContext {
    token: Option<String>,
    mux: MuxHandle,
}

enum WsRoute {
    Browser,
    Page { target_id: String },
}

impl RunningServer {
    /// Bind strictly to `127.0.0.1:<port>`, start the CDP multiplexer, and write the atomic `0600`
    /// runtime state file if configured.
    pub async fn start(upstream: UpstreamConnection, config: ServerConfig) -> io::Result<Self> {
        let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, config.port));
        let listener = TcpListener::bind(bind_addr).await?;
        let addr = listener.local_addr()?;
        let bound_port = addr.port();
        let pid = std::process::id();

        let upstream_url = upstream.upstream_url.clone();
        let mux_cfg = MuxConfig {
            no_focus: config.no_focus,
            no_focus_emulation: config.no_focus_emulation,
            url_filter: config.url_filter,
            audit: config.audit,
            auth_enabled: config.token.is_some(),
            bound_port,
            upstream_url: upstream_url.clone(),
            pid,
        };
        let (mux, mux_join) = spawn_mux(upstream.ws, upstream.initial_version, mux_cfg);

        let (resolved_state_file, enforce_dir_mode) = match config.state_file {
            StateFileConfig::Default => (Some(default_state_path(bound_port)?), true),
            StateFileConfig::Path(path) => (Some(path), false),
            StateFileConfig::Disabled => (None, false),
        };

        if let Some(ref state_path) = resolved_state_file {
            let state = RuntimeState {
                pid,
                port: bound_port,
                http_url: format!("http://127.0.0.1:{bound_port}"),
                ws_url: format!("ws://127.0.0.1:{bound_port}/devtools/browser"),
                token: config.token.clone(),
                upstream_url: upstream_url.clone(),
            };
            if let Err(err) = write_state_atomic(state_path, &state, enforce_dir_mode) {
                mux.shutdown().await;
                let _ = mux_join.await;
                return Err(err);
            }
        }

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let ctx = Arc::new(ConnContext {
            token: config.token.clone(),
            mux: mux.clone(),
        });
        let state_file_for_task = resolved_state_file.clone();
        let mux_for_task = mux.clone();

        let join = tokio::spawn(async move {
            let mut mux_join = mux_join;
            let exit_reason = loop {
                tokio::select! {
                    biased;

                    res = &mut mux_join => {
                        break res.unwrap_or(MuxExitReason::UpstreamClosed);
                    }

                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            mux_for_task.shutdown().await;
                            break mux_join.await.unwrap_or(MuxExitReason::ShutdownRequested);
                        }
                    }

                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                let conn_ctx = Arc::clone(&ctx);
                                tokio::spawn(async move {
                                    handle_connection(stream, conn_ctx).await;
                                });
                            }
                            Err(err) => {
                                eprintln!("cdp-mux: accept error: {err}");
                            }
                        }
                    }
                }
            };

            if let Some(ref state_path) = state_file_for_task {
                remove_state_if_owned(state_path, pid);
            }
            exit_reason
        });

        Ok(Self {
            addr,
            token: config.token,
            upstream_url,
            state_file: resolved_state_file,
            mux,
            shutdown_tx,
            join,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    pub fn upstream_url(&self) -> &str {
        &self.upstream_url
    }

    pub fn state_file(&self) -> Option<&PathBuf> {
        self.state_file.as_ref()
    }

    pub fn mux(&self) -> &MuxHandle {
        &self.mux
    }

    pub fn request_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub fn shutdown_trigger(&self) -> watch::Sender<bool> {
        self.shutdown_tx.clone()
    }

    pub async fn wait(self) -> MuxExitReason {
        self.join.await.unwrap_or(MuxExitReason::UpstreamClosed)
    }

    pub async fn shutdown(self) -> MuxExitReason {
        self.request_shutdown();
        self.wait().await
    }
}

async fn handle_connection(mut stream: TcpStream, ctx: Arc<ConnContext>) {
    let _ = stream.set_nodelay(true);

    let req = match read_http_request(&mut stream).await {
        Ok(r) => r,
        Err(HttpReadError::EmptyConnection) | Err(HttpReadError::Io(_)) => return,
        Err(HttpReadError::Timeout) => {
            let _ = write_json_error(
                &mut stream,
                408,
                "Request Timeout",
                "request timed out",
                &[],
            )
            .await;
            return;
        }
        Err(HttpReadError::HeaderTooLarge) => {
            let _ = write_json_error(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                "HTTP headers too large",
                &[],
            )
            .await;
            return;
        }
        Err(HttpReadError::Malformed(msg)) => {
            let _ = write_json_error(&mut stream, 400, "Bad Request", msg, &[]).await;
            return;
        }
    };

    if let Err(sec_err) =
        security::validate_request(ctx.token.as_deref(), req.query.as_deref(), &req.headers)
    {
        let extra: &[(&str, &str)] = if sec_err.status_code() == 401 {
            &[("WWW-Authenticate", "Bearer")]
        } else {
            &[]
        };
        let _ = write_json_error(
            &mut stream,
            sec_err.status_code(),
            sec_err.reason_phrase(),
            sec_err.message(),
            extra,
        )
        .await;
        return;
    }

    if req.is_websocket_upgrade() {
        let route = match parse_ws_route(&req.path) {
            Some(r) => r,
            None => {
                let _ = write_json_error(
                    &mut stream,
                    404,
                    "Not Found",
                    "unknown WebSocket endpoint",
                    &[],
                )
                .await;
                return;
            }
        };

        if let WsRoute::Page { ref target_id } = route {
            match ctx.mux.check_target_allowed(target_id.clone()).await {
                Ok(true) => {}
                Ok(false) => {
                    let _ = write_json_error(
                        &mut stream,
                        403,
                        "Forbidden",
                        "Target is blocked by URL filter",
                        &[],
                    )
                    .await;
                    return;
                }
                Err(_) => {
                    let _ = write_json_error(
                        &mut stream,
                        503,
                        "Service Unavailable",
                        "multiplexer unavailable",
                        &[],
                    )
                    .await;
                    return;
                }
            }
        }

        let prefixed = PrefixedStream::new(req.raw_bytes, stream);
        let ws = match accept_async_with_config(prefixed, Some(cdp_ws_config())).await {
            Ok(ws) => ws,
            Err(_) => return,
        };

        serve_websocket_client(ws, route, &ctx.mux).await;
        return;
    }

    if !req.method.eq_ignore_ascii_case("GET") {
        let _ = write_json_error(
            &mut stream,
            405,
            "Method Not Allowed",
            "only GET is supported",
            &[("Allow", "GET")],
        )
        .await;
        return;
    }

    match req.path.as_str() {
        "/json/version" => match ctx.mux.get_version_json().await {
            Ok(body) => {
                let json_bytes = serde_json::to_vec(&body).unwrap_or_default();
                let _ = write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    "application/json; charset=utf-8",
                    &json_bytes,
                    &[],
                )
                .await;
            }
            Err(msg) => {
                let _ = write_json_error(&mut stream, 502, "Bad Gateway", &msg, &[]).await;
            }
        },
        "/json/list" | "/json" => match ctx.mux.get_targets_list_json().await {
            Ok(body) => {
                let json_bytes = serde_json::to_vec(&body).unwrap_or_default();
                let _ = write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    "application/json; charset=utf-8",
                    &json_bytes,
                    &[],
                )
                .await;
            }
            Err(msg) => {
                let _ = write_json_error(&mut stream, 502, "Bad Gateway", &msg, &[]).await;
            }
        },
        "/cdp-mux/status" => match ctx.mux.get_status_json().await {
            Ok(body) => {
                let json_bytes = serde_json::to_vec(&body).unwrap_or_default();
                let _ = write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    "application/json; charset=utf-8",
                    &json_bytes,
                    &[],
                )
                .await;
            }
            Err(msg) => {
                let _ = write_json_error(&mut stream, 503, "Service Unavailable", &msg, &[]).await;
            }
        },
        _ => {
            let _ = write_json_error(&mut stream, 404, "Not Found", "not found", &[]).await;
        }
    }
}

fn parse_ws_route(path: &str) -> Option<WsRoute> {
    if path == "/" || path == "/devtools/browser" || path.starts_with("/devtools/browser/") {
        return Some(WsRoute::Browser);
    }
    if let Some(target_id) = path.strip_prefix("/devtools/page/") {
        if !target_id.is_empty() && !target_id.contains('/') {
            return Some(WsRoute::Page {
                target_id: target_id.to_string(),
            });
        }
    }
    None
}

async fn serve_websocket_client(
    mut ws: tokio_tungstenite::WebSocketStream<PrefixedStream<TcpStream>>,
    route: WsRoute,
    mux: &MuxHandle,
) {
    let (client_id, mut outbound_rx) = match route {
        WsRoute::Browser => match mux.register_browser_client().await {
            Ok(pair) => pair,
            Err(_) => {
                let _ = ws.close(None).await;
                return;
            }
        },
        WsRoute::Page { target_id } => match mux.register_page_client(target_id).await {
            Ok(pair) => pair,
            Err(_) => {
                let _ = ws.close(None).await;
                return;
            }
        },
    };

    loop {
        tokio::select! {
            biased;

            out = outbound_rx.recv() => {
                match out {
                    Some(text) => {
                        if ws.send(Message::Text(text.into())).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        let _ = ws.close(None).await;
                        break;
                    }
                }
            }

            incoming = ws.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        if mux.send_client_message(client_id, text.to_string()).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if ws.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => {}
                    Some(Ok(Message::Binary(_))) => {}
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                        break;
                    }
                }
            }
        }
    }

    mux.unregister_client(client_id).await;
}
