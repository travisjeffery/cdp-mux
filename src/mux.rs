use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Map, Value};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;

use crate::audit::AuditLogger;
use crate::discovery::{BrowserVersionInfo, UpstreamWsStream};
use crate::filter::UrlFilter;

const CLIENT_OUTBOUND_QUEUE: usize = 1024;
const MUX_COMMAND_QUEUE: usize = 2048;
const INTERNAL_RPC_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MuxExitReason {
    ShutdownRequested,
    UpstreamClosed,
}

#[derive(Debug, Clone)]
pub struct MuxConfig {
    pub no_focus: bool,
    pub no_focus_emulation: bool,
    pub url_filter: UrlFilter,
    pub audit: Arc<AuditLogger>,
    pub auth_enabled: bool,
    pub bound_port: u16,
    pub upstream_url: String,
    pub pid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MuxClosed;

impl fmt::Display for MuxClosed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("multiplexer stopped")
    }
}

impl std::error::Error for MuxClosed {}

#[derive(Debug, Clone)]
pub struct MuxHandle {
    tx: mpsc::Sender<MuxCommand>,
}

impl MuxHandle {
    pub async fn register_browser_client(
        &self,
    ) -> Result<(ClientId, mpsc::Receiver<String>), MuxClosed> {
        let (out_tx, out_rx) = mpsc::channel(CLIENT_OUTBOUND_QUEUE);
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(MuxCommand::RegisterBrowserClient {
                outbound: out_tx,
                reply: reply_tx,
            })
            .await
            .map_err(|_| MuxClosed)?;
        let client_id = reply_rx.await.map_err(|_| MuxClosed)?;
        Ok((client_id, out_rx))
    }

    pub async fn check_target_allowed(&self, target_id: String) -> Result<bool, MuxClosed> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(MuxCommand::CheckTargetAllowed {
                target_id,
                reply: reply_tx,
            })
            .await
            .map_err(|_| MuxClosed)?;
        reply_rx.await.map_err(|_| MuxClosed)
    }

    pub async fn register_page_client(
        &self,
        target_id: String,
    ) -> Result<(ClientId, mpsc::Receiver<String>), String> {
        let (out_tx, out_rx) = mpsc::channel(CLIENT_OUTBOUND_QUEUE);
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(MuxCommand::RegisterPageClient {
                target_id,
                outbound: out_tx,
                reply: reply_tx,
            })
            .await
            .map_err(|_| "multiplexer stopped".to_string())?;
        let client_id = reply_rx
            .await
            .map_err(|_| "multiplexer stopped".to_string())??;
        Ok((client_id, out_rx))
    }

    pub async fn send_client_message(
        &self,
        client_id: ClientId,
        raw: String,
    ) -> Result<(), MuxClosed> {
        self.tx
            .send(MuxCommand::ClientMessage { client_id, raw })
            .await
            .map_err(|_| MuxClosed)
    }

    pub async fn unregister_client(&self, client_id: ClientId) {
        let _ = self
            .tx
            .send(MuxCommand::UnregisterClient { client_id })
            .await;
    }

    pub async fn get_version_json(&self) -> Result<Value, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(MuxCommand::HttpGetVersion { reply: reply_tx })
            .await
            .map_err(|_| "multiplexer stopped".to_string())?;
        timeout(INTERNAL_RPC_TIMEOUT, reply_rx)
            .await
            .map_err(|_| "timed out querying Browser.getVersion".to_string())?
            .map_err(|_| "multiplexer stopped".to_string())
    }

    pub async fn get_targets_list_json(&self) -> Result<Value, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(MuxCommand::HttpGetList { reply: reply_tx })
            .await
            .map_err(|_| "multiplexer stopped".to_string())?;
        timeout(INTERNAL_RPC_TIMEOUT, reply_rx)
            .await
            .map_err(|_| "timed out querying Target.getTargets".to_string())?
            .map_err(|_| "multiplexer stopped".to_string())?
    }

    pub async fn get_status_json(&self) -> Result<Value, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(MuxCommand::HttpGetStatus { reply: reply_tx })
            .await
            .map_err(|_| "multiplexer stopped".to_string())?;
        reply_rx
            .await
            .map_err(|_| "multiplexer stopped".to_string())
    }

    pub async fn shutdown(&self) {
        let _ = self.tx.send(MuxCommand::Shutdown).await;
    }
}

enum MuxCommand {
    RegisterBrowserClient {
        outbound: mpsc::Sender<String>,
        reply: oneshot::Sender<ClientId>,
    },
    CheckTargetAllowed {
        target_id: String,
        reply: oneshot::Sender<bool>,
    },
    RegisterPageClient {
        target_id: String,
        outbound: mpsc::Sender<String>,
        reply: oneshot::Sender<Result<ClientId, String>>,
    },
    ClientMessage {
        client_id: ClientId,
        raw: String,
    },
    UnregisterClient {
        client_id: ClientId,
    },
    HttpGetVersion {
        reply: oneshot::Sender<Value>,
    },
    HttpGetList {
        reply: oneshot::Sender<Result<Value, String>>,
    },
    HttpGetStatus {
        reply: oneshot::Sender<Value>,
    },
    Shutdown,
}

#[derive(Debug, Clone)]
enum ClientKind {
    Browser,
    Page {
        #[allow(dead_code)]
        target_id: String,
        session_id: String,
    },
}

struct ClientState {
    label: String,
    kind: ClientKind,
    outbound: mpsc::Sender<String>,
    sessions: HashSet<String>,
    browser_contexts: HashSet<String>,
    discover_targets: bool,
    auto_attach: bool,
}

#[derive(Debug, Clone)]
struct TargetRecord {
    target_id: String,
    target_type: String,
    title: String,
    url: String,
    browser_context_id: Option<String>,
    raw: Value,
}

impl TargetRecord {
    fn from_value(v: &Value) -> Option<Self> {
        let target_id = v.get("targetId")?.as_str()?.to_string();
        let target_type = v
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("page")
            .to_string();
        let title = v
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let url = v
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let browser_context_id = v
            .get("browserContextId")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        Some(Self {
            target_id,
            target_type,
            title,
            url,
            browser_context_id,
            raw: v.clone(),
        })
    }
}

enum ClientRequestKind {
    Normal,
    AttachToTarget { target_id: Option<String> },
    DetachFromTarget { session_id: Option<String> },
    CreateBrowserContext,
    DisposeBrowserContext { browser_context_id: Option<String> },
    GetTargets { unfiltered: bool },
    GetTargetInfo,
}

struct AutoAttachSyncGroup {
    client_id: ClientId,
    client_label: String,
    original_id: Value,
    remaining: usize,
}

enum PendingRequest {
    Client {
        client_id: ClientId,
        client_label: String,
        original_id: Value,
        method: String,
        target_id: Option<String>,
        session_id: Option<String>,
        strip_session_id: Option<String>,
        orphaned: bool,
        kind: ClientRequestKind,
    },
    PreAttachCheck {
        client_id: ClientId,
        client_label: String,
        original_id: Value,
        target_id: String,
        session_id: Option<String>,
        strip_session_id: Option<String>,
        request_map: Map<String, Value>,
        orphaned: bool,
    },
    HttpVersion {
        reply: oneshot::Sender<Value>,
    },
    HttpList {
        reply: oneshot::Sender<Result<Value, String>>,
    },
    CheckTargetAllowed {
        target_id: String,
        reply: oneshot::Sender<bool>,
    },
    PageAttach {
        client_id: ClientId,
        target_id: String,
        outbound: mpsc::Sender<String>,
        reply: oneshot::Sender<Result<ClientId, String>>,
    },
    AutoAttachSyncExisting {
        client_id: ClientId,
        client_label: String,
        original_id: Value,
        target_filter: Option<Vec<Value>>,
        orphaned: bool,
    },
    AutoAttachFanout {
        client_id: ClientId,
        target_id: String,
        target_info: Value,
        waiting_for_debugger: bool,
        event_delivered: bool,
        sync_group_id: Option<u64>,
    },
    InternalNoop,
}

/// Spawn the central CDP multiplexer actor and return its control handle and task join handle.
pub fn spawn_mux(
    upstream: UpstreamWsStream,
    initial_version: Option<BrowserVersionInfo>,
    config: MuxConfig,
) -> (MuxHandle, tokio::task::JoinHandle<MuxExitReason>) {
    let (tx, rx) = mpsc::channel(MUX_COMMAND_QUEUE);
    let actor = MuxActor::new(upstream, initial_version, config, rx);
    let join = tokio::spawn(actor.run());
    (MuxHandle { tx }, join)
}

struct MuxActor {
    upstream: UpstreamWsStream,
    cmd_rx: mpsc::Receiver<MuxCommand>,
    config: MuxConfig,
    started_at: Instant,
    next_upstream_id: u64,
    next_client_id: u64,
    next_sync_group_id: u64,
    clients: HashMap<ClientId, ClientState>,
    pending: HashMap<u64, PendingRequest>,
    pending_attaches: HashMap<String, VecDeque<(u64, ClientId)>>,
    auto_attach_sync_groups: HashMap<u64, AutoAttachSyncGroup>,
    suppressed_attached_events: HashSet<String>,
    blocked_detached_sessions: HashSet<String>,
    session_owners: HashMap<String, ClientId>,
    browser_context_owners: HashMap<String, ClientId>,
    focus_emulation_sent: HashSet<String>,
    known_targets: HashMap<String, TargetRecord>,
    cached_version: Option<BrowserVersionInfo>,
    upstream_discover_enabled: bool,
    upstream_auto_attach_enabled: bool,
    stalled_clients: Vec<ClientId>,
}

impl MuxActor {
    fn new(
        upstream: UpstreamWsStream,
        initial_version: Option<BrowserVersionInfo>,
        config: MuxConfig,
        cmd_rx: mpsc::Receiver<MuxCommand>,
    ) -> Self {
        Self {
            upstream,
            cmd_rx,
            config,
            started_at: Instant::now(),
            next_upstream_id: 1,
            next_client_id: 1,
            next_sync_group_id: 1,
            clients: HashMap::new(),
            pending: HashMap::new(),
            pending_attaches: HashMap::new(),
            auto_attach_sync_groups: HashMap::new(),
            suppressed_attached_events: HashSet::new(),
            blocked_detached_sessions: HashSet::new(),
            session_owners: HashMap::new(),
            browser_context_owners: HashMap::new(),
            focus_emulation_sent: HashSet::new(),
            known_targets: HashMap::new(),
            cached_version: initial_version,
            upstream_discover_enabled: false,
            upstream_auto_attach_enabled: false,
            stalled_clients: Vec::new(),
        }
    }

    async fn run(mut self) -> MuxExitReason {
        let reason = loop {
            if !self.stalled_clients.is_empty() {
                let stalled = std::mem::take(&mut self.stalled_clients);
                let mut failed = false;
                for cid in stalled {
                    if self.cleanup_client(cid).await.is_err() {
                        failed = true;
                        break;
                    }
                }
                if failed {
                    break MuxExitReason::UpstreamClosed;
                }
            }

            tokio::select! {
                biased;

                upstream_msg = self.upstream.next() => {
                    match upstream_msg {
                        Some(Ok(Message::Text(text))) => {
                            if self.handle_upstream_text(text.as_str()).await.is_err() {
                                break MuxExitReason::UpstreamClosed;
                            }
                        }
                        Some(Ok(Message::Ping(payload))) => {
                            if self.upstream.send(Message::Pong(payload)).await.is_err() {
                                break MuxExitReason::UpstreamClosed;
                            }
                        }
                        Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => {}
                        Some(Ok(Message::Binary(_))) => {}
                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                            break MuxExitReason::UpstreamClosed;
                        }
                    }
                }

                cmd = self.cmd_rx.recv() => {
                    match cmd {
                        Some(MuxCommand::Shutdown) | None => {
                            self.cleanup_all_clients().await;
                            let _ = self.upstream.close(None).await;
                            break MuxExitReason::ShutdownRequested;
                        }
                        Some(cmd) => {
                            if self.handle_command(cmd).await.is_err() {
                                break MuxExitReason::UpstreamClosed;
                            }
                        }
                    }
                }
            }
        };

        // Dropping all client outbound senders closes downstream client connections cleanly.
        self.clients.clear();
        reason
    }

    fn alloc_upstream_id(&mut self) -> u64 {
        let id = self.next_upstream_id;
        self.next_upstream_id = self.next_upstream_id.wrapping_add(1).max(1);
        id
    }

    fn alloc_client_id(&mut self) -> ClientId {
        let id = ClientId(self.next_client_id);
        self.next_client_id += 1;
        id
    }

    async fn send_upstream_json(&mut self, value: &Value) -> Result<(), ()> {
        let text = serde_json::to_string(value).map_err(|_| ())?;
        self.upstream
            .send(Message::Text(text.into()))
            .await
            .map_err(|_| ())
    }

    async fn send_internal(
        &mut self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
        pending: PendingRequest,
    ) -> Result<u64, ()> {
        let id = self.alloc_upstream_id();
        let mut msg = Map::new();
        msg.insert("id".into(), Value::from(id));
        msg.insert("method".into(), Value::from(method));
        msg.insert("params".into(), params);
        if let Some(sid) = session_id {
            msg.insert("sessionId".into(), Value::from(sid));
        }
        self.pending.insert(id, pending);
        self.send_upstream_json(&Value::Object(msg)).await?;
        Ok(id)
    }

    fn deliver_to_client(&mut self, client_id: ClientId, msg: &Value) {
        let Ok(text) = serde_json::to_string(msg) else {
            return;
        };
        let overflowed = if let Some(client) = self.clients.get(&client_id) {
            match client.outbound.try_send(text) {
                Ok(()) => false,
                Err(mpsc::error::TrySendError::Full(_)) => true,
                Err(mpsc::error::TrySendError::Closed(_)) => false,
            }
        } else {
            false
        };
        if overflowed {
            // Schedule full cleanup (detach sessions, dispose contexts) on the next loop turn
            // so a stalled client cannot backpressure healthy clients or leak browser state.
            if let Some(client) = self.clients.get(&client_id) {
                eprintln!(
                    "cdp-mux: client {} outbound queue full; disconnecting stalled client",
                    client.label
                );
            }
            if !self.stalled_clients.contains(&client_id) {
                self.stalled_clients.push(client_id);
            }
        }
    }

    async fn handle_command(&mut self, cmd: MuxCommand) -> Result<(), ()> {
        match cmd {
            MuxCommand::RegisterBrowserClient { outbound, reply } => {
                let id = self.alloc_client_id();
                let label = format!("c{}", id.0);
                self.clients.insert(
                    id,
                    ClientState {
                        label,
                        kind: ClientKind::Browser,
                        outbound,
                        sessions: HashSet::new(),
                        browser_contexts: HashSet::new(),
                        discover_targets: false,
                        auto_attach: false,
                    },
                );
                let _ = reply.send(id);
            }
            MuxCommand::CheckTargetAllowed { target_id, reply } => {
                if !self.config.url_filter.is_active() {
                    let _ = reply.send(true);
                } else {
                    // Always refresh live target URLs when URL filters are active so a tab
                    // navigated to an excluded URL after an earlier lookup cannot bypass filters.
                    self.send_internal(
                        "Target.getTargets",
                        json!({}),
                        None,
                        PendingRequest::CheckTargetAllowed { target_id, reply },
                    )
                    .await?;
                }
            }
            MuxCommand::RegisterPageClient {
                target_id,
                outbound,
                reply,
            } => {
                let client_id = self.alloc_client_id();
                let upstream_id = self
                    .send_internal(
                        "Target.attachToTarget",
                        json!({ "targetId": target_id, "flatten": true }),
                        None,
                        PendingRequest::PageAttach {
                            client_id,
                            target_id: target_id.clone(),
                            outbound,
                            reply,
                        },
                    )
                    .await?;
                self.pending_attaches
                    .entry(target_id)
                    .or_default()
                    .push_back((upstream_id, client_id));
            }
            MuxCommand::ClientMessage { client_id, raw } => {
                self.handle_client_message(client_id, &raw).await?;
            }
            MuxCommand::UnregisterClient { client_id } => {
                self.cleanup_client(client_id).await?;
            }
            MuxCommand::HttpGetVersion { reply } => {
                if let Some(ref info) = self.cached_version {
                    let _ = reply.send(info.to_json(self.config.bound_port));
                } else {
                    self.send_internal(
                        "Browser.getVersion",
                        json!({}),
                        None,
                        PendingRequest::HttpVersion { reply },
                    )
                    .await?;
                }
            }
            MuxCommand::HttpGetList { reply } => {
                self.send_internal(
                    "Target.getTargets",
                    json!({}),
                    None,
                    PendingRequest::HttpList { reply },
                )
                .await?;
            }
            MuxCommand::HttpGetStatus { reply } => {
                let status = json!({
                    "status": "ok",
                    "pid": self.config.pid,
                    "port": self.config.bound_port,
                    "http_url": format!("http://127.0.0.1:{}", self.config.bound_port),
                    "ws_url": format!("ws://127.0.0.1:{}/devtools/browser", self.config.bound_port),
                    "upstream_url": self.config.upstream_url,
                    "uptime_secs": self.started_at.elapsed().as_secs(),
                    "auth_enabled": self.config.auth_enabled,
                    "no_focus": self.config.no_focus,
                    "clients_connected": self.clients.len(),
                    "active_sessions": self.session_owners.len(),
                    "active_browser_contexts": self.browser_context_owners.len(),
                });
                let _ = reply.send(status);
            }
            MuxCommand::Shutdown => {}
        }
        Ok(())
    }

    async fn handle_client_message(&mut self, client_id: ClientId, raw: &str) -> Result<(), ()> {
        let Some(client_info) = self
            .clients
            .get(&client_id)
            .map(|c| (c.label.clone(), c.kind.clone()))
        else {
            return Ok(());
        };
        let (client_label, client_kind) = client_info;

        let parsed: Value = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(_) => {
                self.deliver_to_client(
                    client_id,
                    &json!({
                        "id": Value::Null,
                        "error": { "code": -32700, "message": "Invalid JSON" }
                    }),
                );
                return Ok(());
            }
        };

        let Some(mut map) = parsed.as_object().cloned() else {
            self.deliver_to_client(
                client_id,
                &json!({
                    "id": Value::Null,
                    "error": { "code": -32600, "message": "CDP message must be a JSON object" }
                }),
            );
            return Ok(());
        };

        let original_id = match map.get("id").cloned() {
            Some(id) => id,
            None => {
                self.deliver_to_client(
                    client_id,
                    &json!({
                        "id": Value::Null,
                        "error": { "code": -32600, "message": "CDP command missing id" }
                    }),
                );
                return Ok(());
            }
        };

        let Some(method) = map
            .get("method")
            .and_then(Value::as_str)
            .map(ToString::to_string)
        else {
            self.deliver_to_client(
                client_id,
                &json!({
                    "id": original_id,
                    "error": { "code": -32600, "message": "CDP command missing method" }
                }),
            );
            return Ok(());
        };

        // Page-level clients omit top-level sessionId; inject their bound sessionId on ingress.
        let mut strip_session_id = None;
        if let ClientKind::Page { ref session_id, .. } = client_kind {
            if !map.contains_key("sessionId") {
                map.insert("sessionId".into(), Value::String(session_id.clone()));
                strip_session_id = Some(session_id.clone());
            }
        }

        let session_id = map
            .get("sessionId")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let target_id_param = map
            .get("params")
            .and_then(|p| p.get("targetId"))
            .and_then(Value::as_str)
            .map(ToString::to_string);

        // Enforce flat sessionId ownership on every session-scoped command.
        if let Some(ref sid) = session_id {
            if self.session_owners.get(sid) != Some(&client_id) {
                let err_msg = "Session not found or not owned by client";
                self.config.audit.log(
                    &client_label,
                    &method,
                    target_id_param.as_deref(),
                    Some(sid.as_str()),
                    false,
                    Some(err_msg),
                );
                self.send_client_error(
                    client_id,
                    original_id,
                    if strip_session_id.is_some() {
                        None
                    } else {
                        Some(sid.as_str())
                    },
                    -32000,
                    err_msg,
                );
                return Ok(());
            }
        }

        // Intercept Browser.close so a disconnecting client cannot terminate Brave/Chrome.
        if method == "Browser.close" {
            self.config.audit.log(
                &client_label,
                &method,
                None,
                session_id.as_deref(),
                true,
                None,
            );
            self.send_client_ok(
                client_id,
                original_id,
                if strip_session_id.is_some() {
                    None
                } else {
                    session_id.as_deref()
                },
                json!({}),
            );
            return Ok(());
        }

        // --no-focus interceptions.
        if self.config.no_focus {
            if method == "Target.activateTarget" || method == "Page.bringToFront" {
                self.config.audit.log(
                    &client_label,
                    &method,
                    target_id_param.as_deref(),
                    session_id.as_deref(),
                    true,
                    None,
                );
                self.send_client_ok(
                    client_id,
                    original_id,
                    if strip_session_id.is_some() {
                        None
                    } else {
                        session_id.as_deref()
                    },
                    json!({}),
                );
                return Ok(());
            }
            if method == "Target.createTarget" {
                let params = map
                    .entry("params")
                    .or_insert_with(|| Value::Object(Map::new()));
                if !params.is_object() {
                    *params = Value::Object(Map::new());
                }
                if let Some(obj) = params.as_object_mut() {
                    let is_new_window = obj
                        .get("newWindow")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if !is_new_window {
                        obj.insert("background".into(), Value::Bool(true));
                    }
                }
            }
        }

        // Browser-level Target.setDiscoverTargets multiplexing across clients.
        if method == "Target.setDiscoverTargets" && session_id.is_none() {
            let discover = map
                .get("params")
                .and_then(|p| p.get("discover"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if let Some(c) = self.clients.get_mut(&client_id) {
                c.discover_targets = discover;
            }
            if discover {
                if self.upstream_discover_enabled {
                    let existing: Vec<Value> = self
                        .known_targets
                        .values()
                        .filter(|t| self.config.url_filter.is_allowed(&t.url))
                        .map(|t| t.raw.clone())
                        .collect();
                    for target_info in existing {
                        self.deliver_to_client(
                            client_id,
                            &json!({
                                "method": "Target.targetCreated",
                                "params": { "targetInfo": target_info }
                            }),
                        );
                    }
                    self.config
                        .audit
                        .log(&client_label, &method, None, None, true, None);
                    self.send_client_ok(client_id, original_id, None, json!({}));
                    return Ok(());
                }
                self.upstream_discover_enabled = true;
            } else {
                let any_other = self
                    .clients
                    .iter()
                    .any(|(&cid, c)| cid != client_id && c.discover_targets);
                if any_other {
                    self.config
                        .audit
                        .log(&client_label, &method, None, None, true, None);
                    self.send_client_ok(client_id, original_id, None, json!({}));
                    return Ok(());
                }
                self.upstream_discover_enabled = false;
            }
        }

        // Browser-level Target.setAutoAttach coordination across clients.
        if method == "Target.setAutoAttach" && session_id.is_none() {
            let auto_attach = map
                .get("params")
                .and_then(|p| p.get("autoAttach"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if let Some(c) = self.clients.get_mut(&client_id) {
                c.auto_attach = auto_attach;
            }
            if !auto_attach {
                let any_other = self
                    .clients
                    .iter()
                    .any(|(&cid, c)| cid != client_id && c.auto_attach);
                if any_other {
                    self.config
                        .audit
                        .log(&client_label, &method, None, None, true, None);
                    self.send_client_ok(client_id, original_id, None, json!({}));
                    return Ok(());
                }
                self.upstream_auto_attach_enabled = false;
            } else if self.upstream_auto_attach_enabled {
                // Upstream auto-attach is already active for an earlier client. Do not send a
                // duplicate browser-level Target.setAutoAttach upstream; instead enumerate live
                // targets and attach isolated flat sessions for this client before answering OK.
                let target_filter = map
                    .get("params")
                    .and_then(|p| p.get("filter"))
                    .and_then(Value::as_array)
                    .cloned();
                self.send_internal(
                    "Target.getTargets",
                    json!({}),
                    None,
                    PendingRequest::AutoAttachSyncExisting {
                        client_id,
                        client_label,
                        original_id,
                        target_filter,
                        orphaned: false,
                    },
                )
                .await?;
                return Ok(());
            } else {
                self.upstream_auto_attach_enabled = true;
            }
        }

        let reply_sid = if strip_session_id.is_some() {
            None
        } else {
            session_id.as_deref()
        };

        // Require a client-owned sessionId on Target.sendMessageToTarget (blocks targetId-only bypass).
        if method == "Target.sendMessageToTarget" {
            let param_sid = map
                .get("params")
                .and_then(|p| p.get("sessionId"))
                .and_then(Value::as_str);
            let authorized =
                param_sid.is_some_and(|sid| self.session_owners.get(sid) == Some(&client_id));
            if !authorized {
                let err_msg = "Session not found or not owned by client";
                self.config.audit.log(
                    &client_label,
                    &method,
                    target_id_param.as_deref(),
                    param_sid.or(session_id.as_deref()),
                    false,
                    Some(err_msg),
                );
                self.send_client_error(client_id, original_id, reply_sid, -32000, err_msg);
                return Ok(());
            }
        }

        // URL filter enforcement on Target.closeTarget and Target.activateTarget for known excluded targets.
        if matches!(
            method.as_str(),
            "Target.closeTarget" | "Target.activateTarget"
        ) && self.config.url_filter.is_active()
        {
            if let Some(ref tid) = target_id_param {
                if let Some(rec) = self.known_targets.get(tid) {
                    if !self.config.url_filter.is_allowed(&rec.url) {
                        let err_msg = "Target is blocked by URL filter";
                        self.config.audit.log(
                            &client_label,
                            &method,
                            Some(tid.as_str()),
                            session_id.as_deref(),
                            false,
                            Some(err_msg),
                        );
                        self.send_client_error(client_id, original_id, reply_sid, -32000, err_msg);
                        return Ok(());
                    }
                }
            }
        }

        // Require a client-owned sessionId on Target.detachFromTarget (blocks targetId-only bypass).
        if method == "Target.detachFromTarget" {
            let detach_sid = map
                .get("params")
                .and_then(|p| p.get("sessionId"))
                .and_then(Value::as_str)
                .map(ToString::to_string)
                .or_else(|| session_id.clone());
            let authorized = detach_sid
                .as_deref()
                .is_some_and(|sid| self.session_owners.get(sid) == Some(&client_id));
            if !authorized {
                let err_msg = "Session not found or not owned by client";
                self.config.audit.log(
                    &client_label,
                    &method,
                    target_id_param.as_deref(),
                    detach_sid.as_deref(),
                    false,
                    Some(err_msg),
                );
                self.send_client_error(client_id, original_id, reply_sid, -32000, err_msg);
                return Ok(());
            }
        }

        // Validate ownership on Target.disposeBrowserContext.
        if method == "Target.disposeBrowserContext" {
            if let Some(ctx_id) = map
                .get("params")
                .and_then(|p| p.get("browserContextId"))
                .and_then(Value::as_str)
            {
                if let Some(&owner) = self.browser_context_owners.get(ctx_id) {
                    if owner != client_id {
                        let err_msg = "Browser context not owned by client";
                        self.config.audit.log(
                            &client_label,
                            &method,
                            None,
                            session_id.as_deref(),
                            false,
                            Some(err_msg),
                        );
                        self.send_client_error(client_id, original_id, reply_sid, -32000, err_msg);
                        return Ok(());
                    }
                }
            }
        }

        // URL filter enforcement on Target.attachToTarget.
        // Always refresh live target URLs via Target.getTargets before allowing attach so a tab
        // that navigated to an excluded URL after an earlier cache populate cannot bypass filters.
        if method == "Target.attachToTarget" && self.config.url_filter.is_active() {
            if let Some(ref tid) = target_id_param {
                self.send_internal(
                    "Target.getTargets",
                    json!({}),
                    None,
                    PendingRequest::PreAttachCheck {
                        client_id,
                        client_label,
                        original_id,
                        target_id: tid.clone(),
                        session_id,
                        strip_session_id,
                        request_map: map,
                        orphaned: false,
                    },
                )
                .await?;
                return Ok(());
            }
        }

        self.forward_client_request(
            client_id,
            client_label,
            original_id,
            method,
            target_id_param,
            session_id,
            strip_session_id,
            map,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn forward_client_request(
        &mut self,
        client_id: ClientId,
        client_label: String,
        original_id: Value,
        method: String,
        target_id_param: Option<String>,
        session_id: Option<String>,
        strip_session_id: Option<String>,
        mut map: Map<String, Value>,
    ) -> Result<(), ()> {
        let kind = match method.as_str() {
            "Target.attachToTarget" => ClientRequestKind::AttachToTarget {
                target_id: target_id_param.clone(),
            },
            "Target.detachFromTarget" => {
                let detach_sid = map
                    .get("params")
                    .and_then(|p| p.get("sessionId"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                    .or_else(|| session_id.clone());
                ClientRequestKind::DetachFromTarget {
                    session_id: detach_sid,
                }
            }
            "Target.createBrowserContext" => ClientRequestKind::CreateBrowserContext,
            "Target.disposeBrowserContext" => {
                let ctx_id = map
                    .get("params")
                    .and_then(|p| p.get("browserContextId"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                ClientRequestKind::DisposeBrowserContext {
                    browser_context_id: ctx_id,
                }
            }
            "Target.getTargets" => {
                let unfiltered = map
                    .get("params")
                    .and_then(|p| p.get("filter"))
                    .is_none_or(Value::is_null);
                ClientRequestKind::GetTargets { unfiltered }
            }
            "Target.getTargetInfo" => ClientRequestKind::GetTargetInfo,
            _ => ClientRequestKind::Normal,
        };

        let upstream_id = self.alloc_upstream_id();
        map.insert("id".into(), Value::from(upstream_id));

        if let ClientRequestKind::AttachToTarget {
            target_id: Some(ref tid),
        } = kind
        {
            self.pending_attaches
                .entry(tid.clone())
                .or_default()
                .push_back((upstream_id, client_id));
        }

        self.pending.insert(
            upstream_id,
            PendingRequest::Client {
                client_id,
                client_label,
                original_id,
                method,
                target_id: target_id_param,
                session_id,
                strip_session_id,
                orphaned: false,
                kind,
            },
        );

        self.send_upstream_json(&Value::Object(map)).await
    }

    async fn handle_upstream_text(&mut self, text: &str) -> Result<(), ()> {
        let Ok(value) = serde_json::from_str::<Value>(text) else {
            return Ok(());
        };
        let Some(obj) = value.as_object() else {
            return Ok(());
        };

        if let Some(id) = obj.get("id").and_then(Value::as_u64) {
            self.handle_upstream_response(id, value).await
        } else {
            self.handle_upstream_event(value).await
        }
    }

    async fn handle_upstream_response(
        &mut self,
        upstream_id: u64,
        mut msg: Value,
    ) -> Result<(), ()> {
        let Some(pending) = self.pending.remove(&upstream_id) else {
            return Ok(());
        };

        match pending {
            PendingRequest::InternalNoop => Ok(()),
            PendingRequest::HttpVersion { reply } => {
                let info = if let Some(result) = msg.get("result") {
                    let parsed = BrowserVersionInfo::from_cdp_get_version(result);
                    self.cached_version = Some(parsed.clone());
                    parsed
                } else {
                    BrowserVersionInfo::fallback()
                };
                let _ = reply.send(info.to_json(self.config.bound_port));
                Ok(())
            }
            PendingRequest::HttpList { reply } => {
                if let Some(err) = msg.get("error") {
                    let _ = reply.send(Err(format!("upstream Target.getTargets failed: {err}")));
                    return Ok(());
                }
                let target_infos = msg
                    .get("result")
                    .and_then(|r| r.get("targetInfos"))
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                self.replace_target_list(&target_infos);

                let list: Vec<Value> = target_infos
                    .iter()
                    .filter_map(TargetRecord::from_value)
                    .filter(|t| self.config.url_filter.is_allowed(&t.url))
                    .map(|t| {
                        json!({
                            "description": "",
                            "devtoolsFrontendUrl": "",
                            "id": t.target_id,
                            "title": t.title,
                            "type": t.target_type,
                            "url": t.url,
                            "webSocketDebuggerUrl": format!(
                                "ws://127.0.0.1:{}/devtools/page/{}",
                                self.config.bound_port, t.target_id
                            ),
                        })
                    })
                    .collect();
                let _ = reply.send(Ok(Value::Array(list)));
                Ok(())
            }
            PendingRequest::CheckTargetAllowed { target_id, reply } => {
                if msg.get("error").is_some() {
                    // Fail closed if target lookup failed while URL filters are active.
                    let _ = reply.send(false);
                    return Ok(());
                }
                if let Some(infos) = msg
                    .get("result")
                    .and_then(|r| r.get("targetInfos"))
                    .and_then(Value::as_array)
                {
                    self.replace_target_list(infos);
                }
                let allowed = self
                    .known_targets
                    .get(&target_id)
                    .map(|t| self.config.url_filter.is_allowed(&t.url))
                    .unwrap_or(true);
                let _ = reply.send(allowed);
                Ok(())
            }
            PendingRequest::PageAttach {
                client_id,
                target_id,
                outbound,
                reply,
            } => {
                self.remove_pending_attach(&target_id, upstream_id);
                let Some(session_id) = msg
                    .get("result")
                    .and_then(|r| r.get("sessionId"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                else {
                    let err_text = msg
                        .get("error")
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "missing sessionId".into());
                    let _ = reply.send(Err(err_text));
                    return Ok(());
                };

                let mut sessions = HashSet::new();
                sessions.insert(session_id.clone());
                self.session_owners.insert(session_id.clone(), client_id);
                self.clients.insert(
                    client_id,
                    ClientState {
                        label: format!("c{}", client_id.0),
                        kind: ClientKind::Page {
                            target_id: target_id.clone(),
                            session_id: session_id.clone(),
                        },
                        outbound,
                        sessions,
                        browser_contexts: HashSet::new(),
                        discover_targets: false,
                        auto_attach: false,
                    },
                );
                self.maybe_send_focus_emulation(&session_id, Some(&target_id))
                    .await?;
                if reply.send(Ok(client_id)).is_err() {
                    self.cleanup_client(client_id).await?;
                }
                Ok(())
            }
            PendingRequest::AutoAttachSyncExisting {
                client_id,
                client_label,
                original_id,
                target_filter,
                orphaned,
            } => {
                if let Some(err) = msg.get("error") {
                    let err_msg = err
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("upstream Target.getTargets failed");
                    self.config.audit.log(
                        &client_label,
                        "Target.setAutoAttach",
                        None,
                        None,
                        false,
                        Some(err_msg),
                    );
                    if !orphaned && self.clients.contains_key(&client_id) {
                        self.send_client_error(client_id, original_id, None, -32000, err_msg);
                    }
                    return Ok(());
                }

                let target_infos = msg
                    .get("result")
                    .and_then(|r| r.get("targetInfos"))
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                self.replace_target_list(&target_infos);

                if orphaned || !self.clients.contains_key(&client_id) {
                    return Ok(());
                }

                let attachable: Vec<(TargetRecord, Value)> = target_infos
                    .into_iter()
                    .filter_map(|raw| TargetRecord::from_value(&raw).map(|rec| (rec, raw)))
                    .filter(|(rec, _)| {
                        self.config.url_filter.is_allowed(&rec.url)
                            && matches_cdp_target_filter(&rec.target_type, target_filter.as_deref())
                            && rec.browser_context_id.as_deref().is_none_or(|ctx_id| {
                                self.browser_context_owners
                                    .get(ctx_id)
                                    .is_none_or(|&owner| owner == client_id)
                            })
                    })
                    .collect();

                if attachable.is_empty() {
                    self.config.audit.log(
                        &client_label,
                        "Target.setAutoAttach",
                        None,
                        None,
                        true,
                        None,
                    );
                    self.send_client_ok(client_id, original_id, None, json!({}));
                    return Ok(());
                }

                let sync_group_id = self.next_sync_group_id;
                self.next_sync_group_id += 1;
                self.auto_attach_sync_groups.insert(
                    sync_group_id,
                    AutoAttachSyncGroup {
                        client_id,
                        client_label,
                        original_id,
                        remaining: attachable.len(),
                    },
                );

                for (rec, raw_info) in attachable {
                    self.send_auto_attach_fanout(
                        client_id,
                        rec.target_id,
                        raw_info,
                        false,
                        Some(sync_group_id),
                    )
                    .await?;
                }
                Ok(())
            }
            PendingRequest::AutoAttachFanout {
                client_id,
                target_id,
                target_info,
                waiting_for_debugger,
                event_delivered,
                sync_group_id,
            } => {
                self.remove_pending_attach(&target_id, upstream_id);

                if let Some(session_id) = msg
                    .get("result")
                    .and_then(|r| r.get("sessionId"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                {
                    let was_blocked_event = self.blocked_detached_sessions.remove(&session_id);
                    let is_excluded = self.config.url_filter.is_active()
                        && self
                            .known_targets
                            .get(&target_id)
                            .is_some_and(|r| !self.config.url_filter.is_allowed(&r.url));

                    if was_blocked_event || is_excluded {
                        if !was_blocked_event {
                            self.detach_blocked_session(&session_id, None, false)
                                .await?;
                        }
                    } else if !self.clients.contains_key(&client_id) {
                        self.unregister_session(&session_id);
                        self.send_internal(
                            "Target.detachFromTarget",
                            json!({ "sessionId": session_id }),
                            None,
                            PendingRequest::InternalNoop,
                        )
                        .await?;
                    } else if !event_delivered {
                        self.register_session(client_id, &session_id);
                        self.maybe_send_focus_emulation(&session_id, Some(&target_id))
                            .await?;
                        self.suppressed_attached_events.insert(session_id.clone());
                        self.deliver_to_client(
                            client_id,
                            &json!({
                                "method": "Target.attachedToTarget",
                                "params": {
                                    "sessionId": session_id,
                                    "targetInfo": target_info,
                                    "waitingForDebugger": waiting_for_debugger
                                }
                            }),
                        );
                    }
                }

                if let Some(group_id) = sync_group_id {
                    self.complete_auto_attach_sync_step(group_id);
                }
                Ok(())
            }
            PendingRequest::PreAttachCheck {
                client_id,
                client_label,
                original_id,
                target_id,
                session_id,
                strip_session_id,
                request_map,
                orphaned,
            } => {
                let reply_sid = if strip_session_id.is_some() {
                    None
                } else {
                    session_id.as_deref()
                };
                if msg.get("error").is_some() {
                    let err_msg = "Target URL verification failed";
                    self.config.audit.log(
                        &client_label,
                        "Target.attachToTarget",
                        Some(&target_id),
                        session_id.as_deref(),
                        false,
                        Some(err_msg),
                    );
                    if !orphaned && self.clients.contains_key(&client_id) {
                        self.send_client_error(client_id, original_id, reply_sid, -32000, err_msg);
                    }
                    return Ok(());
                }
                if let Some(infos) = msg
                    .get("result")
                    .and_then(|r| r.get("targetInfos"))
                    .and_then(Value::as_array)
                {
                    self.replace_target_list(infos);
                }
                if orphaned || !self.clients.contains_key(&client_id) {
                    return Ok(());
                }
                if let Some(rec) = self.known_targets.get(&target_id) {
                    if !self.config.url_filter.is_allowed(&rec.url) {
                        let err_msg = "Target is blocked by URL filter";
                        self.config.audit.log(
                            &client_label,
                            "Target.attachToTarget",
                            Some(&target_id),
                            session_id.as_deref(),
                            false,
                            Some(err_msg),
                        );
                        self.send_client_error(client_id, original_id, reply_sid, -32000, err_msg);
                        return Ok(());
                    }
                }
                self.forward_client_request(
                    client_id,
                    client_label,
                    original_id,
                    "Target.attachToTarget".into(),
                    Some(target_id),
                    session_id,
                    strip_session_id,
                    request_map,
                )
                .await
            }
            PendingRequest::Client {
                client_id,
                client_label,
                original_id,
                method,
                target_id,
                session_id,
                strip_session_id,
                orphaned,
                kind,
            } => {
                let is_err = msg.get("error").is_some();
                let err_summary = msg.get("error").map(|e| {
                    e.get("message")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                        .unwrap_or_else(|| e.to_string())
                });

                let mut audit_session_id = session_id.clone();

                match kind {
                    ClientRequestKind::AttachToTarget { target_id: tid } => {
                        if let Some(ref t) = tid {
                            self.remove_pending_attach(t, upstream_id);
                        }
                        if let Some(new_sid) = msg
                            .get("result")
                            .and_then(|r| r.get("sessionId"))
                            .and_then(Value::as_str)
                            .map(ToString::to_string)
                        {
                            audit_session_id = Some(new_sid.clone());
                            let was_blocked_event = self.blocked_detached_sessions.remove(&new_sid);
                            let is_excluded = self.config.url_filter.is_active()
                                && tid
                                    .as_deref()
                                    .and_then(|t| self.known_targets.get(t))
                                    .is_some_and(|r| !self.config.url_filter.is_allowed(&r.url));
                            if was_blocked_event || is_excluded {
                                self.unregister_session(&new_sid);
                                if !was_blocked_event {
                                    self.detach_blocked_session(
                                        &new_sid,
                                        session_id.as_deref(),
                                        false,
                                    )
                                    .await?;
                                }
                                let err_msg = "Target is blocked by URL filter";
                                self.config.audit.log(
                                    &client_label,
                                    &method,
                                    target_id.as_deref(),
                                    Some(new_sid.as_str()),
                                    false,
                                    Some(err_msg),
                                );
                                if !orphaned && self.clients.contains_key(&client_id) {
                                    let reply_sid = if strip_session_id.is_some() {
                                        None
                                    } else {
                                        session_id.as_deref()
                                    };
                                    self.send_client_error(
                                        client_id,
                                        original_id,
                                        reply_sid,
                                        -32000,
                                        err_msg,
                                    );
                                }
                                return Ok(());
                            }
                            if orphaned || !self.clients.contains_key(&client_id) {
                                self.unregister_session(&new_sid);
                                self.send_internal(
                                    "Target.detachFromTarget",
                                    json!({ "sessionId": new_sid }),
                                    session_id.as_deref(),
                                    PendingRequest::InternalNoop,
                                )
                                .await?;
                                return Ok(());
                            }
                            self.register_session(client_id, &new_sid);
                            self.maybe_send_focus_emulation(&new_sid, tid.as_deref())
                                .await?;
                        }
                    }
                    ClientRequestKind::DetachFromTarget { session_id: dsid } => {
                        if !is_err {
                            if let Some(ref sid) = dsid {
                                audit_session_id = Some(sid.clone());
                                self.unregister_session(sid);
                            }
                        }
                    }
                    ClientRequestKind::CreateBrowserContext => {
                        if let Some(ctx_id) = msg
                            .get("result")
                            .and_then(|r| r.get("browserContextId"))
                            .and_then(Value::as_str)
                            .map(ToString::to_string)
                        {
                            if orphaned || !self.clients.contains_key(&client_id) {
                                self.send_internal(
                                    "Target.disposeBrowserContext",
                                    json!({ "browserContextId": ctx_id }),
                                    None,
                                    PendingRequest::InternalNoop,
                                )
                                .await?;
                                return Ok(());
                            }
                            self.browser_context_owners
                                .insert(ctx_id.clone(), client_id);
                            if let Some(c) = self.clients.get_mut(&client_id) {
                                c.browser_contexts.insert(ctx_id);
                            }
                        }
                    }
                    ClientRequestKind::DisposeBrowserContext { browser_context_id } => {
                        if let Some(ref ctx_id) = browser_context_id {
                            if self.browser_context_owners.get(ctx_id) == Some(&client_id) {
                                self.browser_context_owners.remove(ctx_id);
                                if let Some(c) = self.clients.get_mut(&client_id) {
                                    c.browser_contexts.remove(ctx_id);
                                }
                            }
                        }
                    }
                    ClientRequestKind::GetTargets { unfiltered } => {
                        if let Some(infos) = msg
                            .get_mut("result")
                            .and_then(|r| r.get_mut("targetInfos"))
                            .and_then(Value::as_array_mut)
                        {
                            if unfiltered {
                                self.replace_target_list(infos);
                            } else {
                                self.ingest_target_list(infos);
                            }
                            if self.config.url_filter.is_active() {
                                infos.retain(|item| {
                                    item.get("url")
                                        .and_then(Value::as_str)
                                        .map(|u| self.config.url_filter.is_allowed(u))
                                        .unwrap_or(true)
                                });
                            }
                        }
                    }
                    ClientRequestKind::GetTargetInfo => {
                        if let Some(info) = msg.get("result").and_then(|r| r.get("targetInfo")) {
                            if let Some(rec) = TargetRecord::from_value(info) {
                                let allowed = self.config.url_filter.is_allowed(&rec.url);
                                self.known_targets.insert(rec.target_id.clone(), rec);
                                if !allowed {
                                    let err_msg = "Target is blocked by URL filter";
                                    self.config.audit.log(
                                        &client_label,
                                        &method,
                                        target_id.as_deref(),
                                        audit_session_id.as_deref(),
                                        false,
                                        Some(err_msg),
                                    );
                                    if !orphaned && self.clients.contains_key(&client_id) {
                                        let reply_sid = if strip_session_id.is_some() {
                                            None
                                        } else {
                                            session_id.as_deref()
                                        };
                                        self.send_client_error(
                                            client_id,
                                            original_id,
                                            reply_sid,
                                            -32000,
                                            err_msg,
                                        );
                                    }
                                    return Ok(());
                                }
                            }
                        }
                    }
                    ClientRequestKind::Normal => {}
                }

                self.config.audit.log(
                    &client_label,
                    &method,
                    target_id.as_deref(),
                    audit_session_id.as_deref(),
                    !is_err,
                    err_summary.as_deref(),
                );

                if orphaned || !self.clients.contains_key(&client_id) {
                    return Ok(());
                }

                if let Some(obj) = msg.as_object_mut() {
                    obj.insert("id".into(), original_id);
                    if let Some(ref strip_sid) = strip_session_id {
                        if obj.get("sessionId").and_then(Value::as_str) == Some(strip_sid.as_str())
                        {
                            obj.remove("sessionId");
                        }
                    }
                }
                self.deliver_to_client(client_id, &msg);
                Ok(())
            }
        }
    }

    async fn handle_upstream_event(&mut self, mut msg: Value) -> Result<(), ()> {
        let method = msg
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let top_session_id = msg
            .get("sessionId")
            .and_then(Value::as_str)
            .map(ToString::to_string);

        // Session-scoped events: route strictly to the session owner.
        if let Some(ref sid) = top_session_id {
            let Some(&owner) = self.session_owners.get(sid) else {
                return Ok(());
            };

            if method == "Target.attachedToTarget" {
                if let Some(child_sid) = msg
                    .get("params")
                    .and_then(|p| p.get("sessionId"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                {
                    let target_info = msg.get("params").and_then(|p| p.get("targetInfo"));
                    if let Some(rec) = target_info.and_then(TargetRecord::from_value) {
                        let allowed = self.config.url_filter.is_allowed(&rec.url);
                        self.known_targets.insert(rec.target_id.clone(), rec);
                        if !allowed {
                            let waiting = msg
                                .get("params")
                                .and_then(|p| p.get("waitingForDebugger"))
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            self.blocked_detached_sessions.insert(child_sid.clone());
                            self.detach_blocked_session(&child_sid, Some(sid.as_str()), waiting)
                                .await?;
                            return Ok(());
                        }
                    }
                    self.register_session(owner, &child_sid);
                    let child_tid = target_info
                        .and_then(|t| t.get("targetId"))
                        .and_then(Value::as_str);
                    self.maybe_send_focus_emulation(&child_sid, child_tid)
                        .await?;
                }
            } else if method == "Target.detachedFromTarget" {
                if let Some(child_sid) = msg
                    .get("params")
                    .and_then(|p| p.get("sessionId"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                {
                    self.unregister_session(&child_sid);
                }
            }

            // Strip top-level sessionId for page-level clients whose implicit session matches.
            let should_strip = self.clients.get(&owner).is_some_and(
                |c| matches!(&c.kind, ClientKind::Page { session_id, .. } if session_id == sid),
            );
            if should_strip {
                if let Some(obj) = msg.as_object_mut() {
                    obj.remove("sessionId");
                }
            }
            self.deliver_to_client(owner, &msg);
            return Ok(());
        }

        // Browser-level events (no top-level sessionId).
        match method.as_str() {
            "Target.targetCreated" | "Target.targetInfoChanged" => {
                let Some(info) = msg.get("params").and_then(|p| p.get("targetInfo")) else {
                    return Ok(());
                };
                if let Some(rec) = TargetRecord::from_value(info) {
                    let allowed = self.config.url_filter.is_allowed(&rec.url);
                    self.known_targets.insert(rec.target_id.clone(), rec);
                    if !allowed {
                        return Ok(());
                    }
                }
                self.broadcast_target_event(&msg);
            }
            "Target.targetDestroyed" => {
                let target_id = msg
                    .get("params")
                    .and_then(|p| p.get("targetId"))
                    .and_then(Value::as_str);
                if let Some(tid) = target_id {
                    if let Some(prev) = self.known_targets.remove(tid) {
                        if !self.config.url_filter.is_allowed(&prev.url) {
                            return Ok(());
                        }
                    }
                }
                self.broadcast_target_event(&msg);
            }
            "Target.attachedToTarget" => {
                let Some(child_sid) = msg
                    .get("params")
                    .and_then(|p| p.get("sessionId"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                else {
                    return Ok(());
                };
                let target_info = msg.get("params").and_then(|p| p.get("targetInfo")).cloned();
                let waiting = msg
                    .get("params")
                    .and_then(|p| p.get("waitingForDebugger"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let target_rec = target_info.as_ref().and_then(TargetRecord::from_value);
                if let Some(ref rec) = target_rec {
                    self.known_targets
                        .insert(rec.target_id.clone(), rec.clone());
                }

                // If URL filter excludes this target, detach upstream immediately and suppress event.
                if let Some(ref rec) = target_rec {
                    if !self.config.url_filter.is_allowed(&rec.url) {
                        if let Some(queue) = self.pending_attaches.get_mut(&rec.target_id) {
                            if queue.pop_front().is_some() {
                                self.blocked_detached_sessions.insert(child_sid.clone());
                            }
                            if queue.is_empty() {
                                self.pending_attaches.remove(&rec.target_id);
                            }
                        }
                        self.detach_blocked_session(&child_sid, None, waiting)
                            .await?;
                        return Ok(());
                    }
                }

                // 1. Already owned (response arrived before event).
                if let Some(&owner) = self.session_owners.get(&child_sid) {
                    if self.suppressed_attached_events.remove(&child_sid) {
                        return Ok(());
                    }
                    if self.is_browser_client(owner) {
                        self.deliver_to_client(owner, &msg);
                    }
                    return Ok(());
                }

                // 2. Matches a pending Target.attachToTarget (explicit, page, or auto-attach fanout).
                if let Some(ref rec) = target_rec {
                    if let Some(queue) = self.pending_attaches.get_mut(&rec.target_id) {
                        if let Some((upstream_id, client_id)) = queue.pop_front() {
                            if queue.is_empty() {
                                self.pending_attaches.remove(&rec.target_id);
                            }
                            match self.pending.get_mut(&upstream_id) {
                                Some(PendingRequest::PageAttach { .. }) => {
                                    // PageAttach completes ownership registration on its response.
                                    return Ok(());
                                }
                                Some(PendingRequest::AutoAttachFanout {
                                    event_delivered, ..
                                }) => {
                                    if !self.clients.contains_key(&client_id) {
                                        self.detach_blocked_session(&child_sid, None, waiting)
                                            .await?;
                                        return Ok(());
                                    }
                                    *event_delivered = true;
                                    self.register_session(client_id, &child_sid);
                                    self.maybe_send_focus_emulation(
                                        &child_sid,
                                        Some(&rec.target_id),
                                    )
                                    .await?;
                                    if self.is_browser_client(client_id) {
                                        self.deliver_to_client(client_id, &msg);
                                    }
                                    return Ok(());
                                }
                                Some(PendingRequest::Client { orphaned: true, .. }) => {
                                    self.detach_blocked_session(&child_sid, None, waiting)
                                        .await?;
                                    return Ok(());
                                }
                                _ => {
                                    if !self.clients.contains_key(&client_id) {
                                        self.detach_blocked_session(&child_sid, None, waiting)
                                            .await?;
                                        return Ok(());
                                    }
                                    self.register_session(client_id, &child_sid);
                                    self.maybe_send_focus_emulation(
                                        &child_sid,
                                        Some(&rec.target_id),
                                    )
                                    .await?;
                                    if self.is_browser_client(client_id) {
                                        self.deliver_to_client(client_id, &msg);
                                    }
                                    return Ok(());
                                }
                            }
                        }
                    }
                }

                // 3. Target lives inside a client-owned browserContextId.
                if let Some(ctx_id) = target_rec
                    .as_ref()
                    .and_then(|r| r.browser_context_id.as_deref())
                {
                    if let Some(&owner) = self.browser_context_owners.get(ctx_id) {
                        self.register_session(owner, &child_sid);
                        let tid = target_rec.as_ref().map(|r| r.target_id.as_str());
                        self.maybe_send_focus_emulation(&child_sid, tid).await?;
                        if self.is_browser_client(owner) {
                            self.deliver_to_client(owner, &msg);
                        }
                        return Ok(());
                    }
                }

                // 4. Browser-level auto-attach clients.
                let mut auto_clients: Vec<ClientId> = self
                    .clients
                    .iter()
                    .filter(|(_, c)| matches!(c.kind, ClientKind::Browser) && c.auto_attach)
                    .map(|(&cid, _)| cid)
                    .collect();
                auto_clients.sort_by_key(|c| c.0);

                if let Some(&primary) = auto_clients.first() {
                    self.register_session(primary, &child_sid);
                    let tid = target_rec.as_ref().map(|r| r.target_id.as_str());
                    self.maybe_send_focus_emulation(&child_sid, tid).await?;
                    self.deliver_to_client(primary, &msg);

                    // Give additional auto-attach clients their own isolated session on this target.
                    if let (Some(rec), Some(raw_info)) = (target_rec, target_info) {
                        for &other_cid in &auto_clients[1..] {
                            self.send_auto_attach_fanout(
                                other_cid,
                                rec.target_id.clone(),
                                raw_info.clone(),
                                false,
                                None,
                            )
                            .await?;
                        }
                    }
                } else {
                    // Nobody owns this session; detach so we don't leak upstream sessions.
                    self.detach_blocked_session(&child_sid, None, waiting)
                        .await?;
                }
            }
            "Target.detachedFromTarget" => {
                if let Some(sid) = msg
                    .get("params")
                    .and_then(|p| p.get("sessionId"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                {
                    if let Some(owner) = self.unregister_session(&sid) {
                        if self.is_browser_client(owner) {
                            self.deliver_to_client(owner, &msg);
                        }
                    }
                }
            }
            "Target.receivedMessageFromTarget" => {
                if let Some(sid) = msg
                    .get("params")
                    .and_then(|p| p.get("sessionId"))
                    .and_then(Value::as_str)
                {
                    if let Some(&owner) = self.session_owners.get(sid) {
                        self.deliver_to_client(owner, &msg);
                    }
                }
            }
            _ => {
                // Other browser-level events go to browser-level clients only.
                let targets: Vec<ClientId> = self
                    .clients
                    .iter()
                    .filter(|(_, c)| matches!(c.kind, ClientKind::Browser))
                    .map(|(&cid, _)| cid)
                    .collect();
                for cid in targets {
                    self.deliver_to_client(cid, &msg);
                }
            }
        }
        Ok(())
    }

    fn broadcast_target_event(&mut self, msg: &Value) {
        let any_discovering = self
            .clients
            .values()
            .any(|c| matches!(c.kind, ClientKind::Browser) && c.discover_targets);
        let recipients: Vec<ClientId> = self
            .clients
            .iter()
            .filter(|(_, c)| {
                matches!(c.kind, ClientKind::Browser) && (!any_discovering || c.discover_targets)
            })
            .map(|(&cid, _)| cid)
            .collect();
        for cid in recipients {
            self.deliver_to_client(cid, msg);
        }
    }

    async fn send_auto_attach_fanout(
        &mut self,
        client_id: ClientId,
        target_id: String,
        target_info: Value,
        waiting_for_debugger: bool,
        sync_group_id: Option<u64>,
    ) -> Result<(), ()> {
        let upstream_id = self
            .send_internal(
                "Target.attachToTarget",
                json!({ "targetId": target_id, "flatten": true }),
                None,
                PendingRequest::AutoAttachFanout {
                    client_id,
                    target_id: target_id.clone(),
                    target_info,
                    waiting_for_debugger,
                    event_delivered: false,
                    sync_group_id,
                },
            )
            .await?;
        self.pending_attaches
            .entry(target_id)
            .or_default()
            .push_back((upstream_id, client_id));
        Ok(())
    }

    fn complete_auto_attach_sync_step(&mut self, group_id: u64) {
        let finished = if let Some(group) = self.auto_attach_sync_groups.get_mut(&group_id) {
            group.remaining = group.remaining.saturating_sub(1);
            group.remaining == 0
        } else {
            false
        };
        if finished {
            if let Some(group) = self.auto_attach_sync_groups.remove(&group_id) {
                self.config.audit.log(
                    &group.client_label,
                    "Target.setAutoAttach",
                    None,
                    None,
                    true,
                    None,
                );
                if self.clients.contains_key(&group.client_id) {
                    self.send_client_ok(group.client_id, group.original_id, None, json!({}));
                }
            }
        }
    }

    async fn detach_blocked_session(
        &mut self,
        session_id: &str,
        parent_session_id: Option<&str>,
        waiting_for_debugger: bool,
    ) -> Result<(), ()> {
        if waiting_for_debugger {
            let _ = self
                .send_internal(
                    "Runtime.runIfWaitingForDebugger",
                    json!({}),
                    Some(session_id),
                    PendingRequest::InternalNoop,
                )
                .await;
        }
        self.send_internal(
            "Target.detachFromTarget",
            json!({ "sessionId": session_id }),
            parent_session_id,
            PendingRequest::InternalNoop,
        )
        .await?;
        Ok(())
    }

    async fn maybe_send_focus_emulation(
        &mut self,
        session_id: &str,
        target_id: Option<&str>,
    ) -> Result<(), ()> {
        if !self.config.no_focus || self.config.no_focus_emulation {
            return Ok(());
        }
        if self.focus_emulation_sent.contains(session_id) {
            return Ok(());
        }
        let target_type = target_id
            .and_then(|tid| self.known_targets.get(tid))
            .map(|r| r.target_type.as_str());
        if matches!(
            target_type,
            Some("service_worker" | "worker" | "shared_worker" | "browser")
        ) {
            return Ok(());
        }
        self.focus_emulation_sent.insert(session_id.to_string());
        self.send_internal(
            "Emulation.setFocusEmulationEnabled",
            json!({ "enabled": true }),
            Some(session_id),
            PendingRequest::InternalNoop,
        )
        .await?;
        Ok(())
    }

    fn is_browser_client(&self, client_id: ClientId) -> bool {
        self.clients
            .get(&client_id)
            .is_some_and(|c| matches!(c.kind, ClientKind::Browser))
    }

    fn register_session(&mut self, client_id: ClientId, session_id: &str) {
        if let Some(prev_owner) = self
            .session_owners
            .insert(session_id.to_string(), client_id)
        {
            if prev_owner != client_id {
                if let Some(prev_client) = self.clients.get_mut(&prev_owner) {
                    prev_client.sessions.remove(session_id);
                }
            }
        }
        if let Some(c) = self.clients.get_mut(&client_id) {
            c.sessions.insert(session_id.to_string());
        }
    }

    fn unregister_session(&mut self, session_id: &str) -> Option<ClientId> {
        self.focus_emulation_sent.remove(session_id);
        self.suppressed_attached_events.remove(session_id);
        let owner = self.session_owners.remove(session_id)?;
        if let Some(c) = self.clients.get_mut(&owner) {
            c.sessions.remove(session_id);
        }
        Some(owner)
    }

    fn remove_pending_attach(&mut self, target_id: &str, upstream_id: u64) {
        if let Some(queue) = self.pending_attaches.get_mut(target_id) {
            queue.retain(|(uid, _)| *uid != upstream_id);
            if queue.is_empty() {
                self.pending_attaches.remove(target_id);
            }
        }
    }

    fn ingest_target_list(&mut self, target_infos: &[Value]) {
        for item in target_infos {
            if let Some(rec) = TargetRecord::from_value(item) {
                self.known_targets.insert(rec.target_id.clone(), rec);
            }
        }
    }

    fn replace_target_list(&mut self, target_infos: &[Value]) {
        let mut next = HashMap::with_capacity(target_infos.len());
        for item in target_infos {
            if let Some(rec) = TargetRecord::from_value(item) {
                next.insert(rec.target_id.clone(), rec);
            }
        }
        self.known_targets = next;
    }

    async fn cleanup_client(&mut self, client_id: ClientId) -> Result<(), ()> {
        // Mark in-flight requests from this client as orphaned so late-arriving
        // attach/createBrowserContext responses are cleanly detached/disposed upstream.
        for pending in self.pending.values_mut() {
            match pending {
                PendingRequest::Client {
                    client_id: cid,
                    orphaned,
                    ..
                } if *cid == client_id => {
                    *orphaned = true;
                }
                PendingRequest::PreAttachCheck {
                    client_id: cid,
                    orphaned,
                    ..
                } if *cid == client_id => {
                    *orphaned = true;
                }
                PendingRequest::AutoAttachSyncExisting {
                    client_id: cid,
                    orphaned,
                    ..
                } if *cid == client_id => {
                    *orphaned = true;
                }
                _ => {}
            }
        }
        self.auto_attach_sync_groups
            .retain(|_, g| g.client_id != client_id);

        let Some(client) = self.clients.remove(&client_id) else {
            return Ok(());
        };

        let mut sessions: Vec<String> = client.sessions.into_iter().collect();
        sessions.sort();
        for sid in sessions {
            self.session_owners.remove(&sid);
            self.focus_emulation_sent.remove(&sid);
            self.send_internal(
                "Target.detachFromTarget",
                json!({ "sessionId": sid }),
                None,
                PendingRequest::InternalNoop,
            )
            .await?;
        }

        let mut contexts: Vec<String> = client.browser_contexts.into_iter().collect();
        contexts.sort();
        for ctx_id in contexts {
            self.browser_context_owners.remove(&ctx_id);
            self.send_internal(
                "Target.disposeBrowserContext",
                json!({ "browserContextId": ctx_id }),
                None,
                PendingRequest::InternalNoop,
            )
            .await?;
        }

        if self.upstream_discover_enabled && !self.clients.values().any(|c| c.discover_targets) {
            self.upstream_discover_enabled = false;
            self.send_internal(
                "Target.setDiscoverTargets",
                json!({ "discover": false }),
                None,
                PendingRequest::InternalNoop,
            )
            .await?;
        }

        if self.upstream_auto_attach_enabled && !self.clients.values().any(|c| c.auto_attach) {
            self.upstream_auto_attach_enabled = false;
            self.send_internal(
                "Target.setAutoAttach",
                json!({ "autoAttach": false, "waitForDebuggerOnStart": false }),
                None,
                PendingRequest::InternalNoop,
            )
            .await?;
        }

        Ok(())
    }

    async fn cleanup_all_clients(&mut self) {
        let ids: Vec<ClientId> = self.clients.keys().copied().collect();
        for cid in ids {
            let _ = self.cleanup_client(cid).await;
        }
    }

    fn send_client_ok(
        &mut self,
        client_id: ClientId,
        id: Value,
        session_id: Option<&str>,
        result: Value,
    ) {
        let mut obj = Map::new();
        obj.insert("id".into(), id);
        if let Some(sid) = session_id {
            obj.insert("sessionId".into(), Value::from(sid));
        }
        obj.insert("result".into(), result);
        self.deliver_to_client(client_id, &Value::Object(obj));
    }

    fn send_client_error(
        &mut self,
        client_id: ClientId,
        id: Value,
        session_id: Option<&str>,
        code: i64,
        message: &str,
    ) {
        let mut obj = Map::new();
        obj.insert("id".into(), id);
        if let Some(sid) = session_id {
            obj.insert("sessionId".into(), Value::from(sid));
        }
        obj.insert("error".into(), json!({ "code": code, "message": message }));
        self.deliver_to_client(client_id, &Value::Object(obj));
    }
}

/// Evaluate CDP `Target.TargetFilter` (`[{ type?, exclude? }]`) for browser-level auto-attach.
fn matches_cdp_target_filter(target_type: &str, filter: Option<&[Value]>) -> bool {
    let Some(entries) = filter else {
        return target_type != "browser";
    };
    for entry in entries {
        let matches_type = entry
            .get("type")
            .and_then(Value::as_str)
            .is_none_or(|t| t == target_type);
        if matches_type {
            return !entry
                .get("exclude")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        }
    }
    false
}
