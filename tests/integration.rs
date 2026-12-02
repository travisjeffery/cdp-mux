use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{accept_async, connect_async};

use cdp_mux::audit::AuditLogger;
use cdp_mux::discovery::{discover_and_connect, UpstreamConnection};
use cdp_mux::filter::UrlFilter;
use cdp_mux::http::{http_get, read_http_request, write_http_response, PrefixedStream};
use cdp_mux::mux::MuxExitReason;
use cdp_mux::security;
use cdp_mux::server::{RunningServer, ServerConfig, StateFileConfig};
use cdp_mux::state::read_state;

#[derive(Debug, Clone)]
struct RecordedCommand {
    id: u64,
    method: String,
    params: Value,
    session_id: Option<String>,
}

#[derive(Clone)]
struct MockTarget {
    target_id: String,
    target_type: String,
    title: String,
    url: String,
}

impl MockTarget {
    fn to_json(&self) -> Value {
        json!({
            "targetId": self.target_id,
            "type": self.target_type,
            "title": self.title,
            "url": self.url,
            "attached": false,
        })
    }
}

struct MockUpstream {
    addr: SocketAddr,
    ws_url: String,
    http_url: String,
    recorded: Arc<Mutex<Vec<RecordedCommand>>>,
    targets: Arc<Mutex<HashMap<String, MockTarget>>>,
    fail_get_targets: Arc<Mutex<bool>>,
    attach_url_override: Arc<Mutex<Option<(String, String)>>>,
    push_event_tx: mpsc::UnboundedSender<Value>,
    close_tx: Mutex<Option<oneshot::Sender<()>>>,
}

impl MockUpstream {
    async fn start(targets: Vec<MockTarget>, emit_attached_before_response: bool) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ws_url = format!("ws://127.0.0.1:{}/devtools/browser/mock", addr.port());
        let http_url = format!("http://127.0.0.1:{}", addr.port());

        let recorded = Arc::new(Mutex::new(Vec::new()));
        let recorded_clone = Arc::clone(&recorded);
        let targets_shared = Arc::new(Mutex::new(
            targets
                .into_iter()
                .map(|t| (t.target_id.clone(), t))
                .collect::<HashMap<String, MockTarget>>(),
        ));
        let targets_clone = Arc::clone(&targets_shared);
        let fail_get_targets = Arc::new(Mutex::new(false));
        let fail_get_targets_clone = Arc::clone(&fail_get_targets);
        let attach_url_override = Arc::new(Mutex::new(None));
        let attach_url_override_clone = Arc::clone(&attach_url_override);
        let (push_event_tx, push_event_rx) = mpsc::unbounded_channel::<Value>();
        let push_event_rx = Arc::new(tokio::sync::Mutex::new(push_event_rx));
        let (close_tx, close_rx) = oneshot::channel::<()>();
        let close_rx = Arc::new(tokio::sync::Mutex::new(Some(close_rx)));
        let ws_url_for_http = ws_url.clone();

        tokio::spawn(async move {
            let mut session_seq: u64 = 1;
            let mut ctx_seq: u64 = 1;
            let mut target_seq: u64 = 100;

            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let Ok(req) = read_http_request(&mut stream).await else {
                    continue;
                };
                if !req.is_websocket_upgrade() {
                    if req.path == "/json/version" {
                        let body = json!({
                            "Browser": "MockChrome/136.0",
                            "Protocol-Version": "1.3",
                            "User-Agent": "MockAgent/1.0",
                            "V8-Version": "13.6.0",
                            "WebKit-Version": "537.36 (@mock)",
                            "webSocketDebuggerUrl": ws_url_for_http,
                        })
                        .to_string();
                        let _ = write_http_response(
                            &mut stream,
                            200,
                            "OK",
                            "application/json",
                            body.as_bytes(),
                            &[],
                        )
                        .await;
                    } else {
                        let _ = write_http_response(
                            &mut stream,
                            404,
                            "Not Found",
                            "text/plain",
                            b"not found",
                            &[],
                        )
                        .await;
                    }
                    continue;
                }

                let prefixed = PrefixedStream::new(req.raw_bytes, stream);
                let Ok(mut ws) = accept_async(prefixed).await else {
                    continue;
                };

                let mut rx_guard = push_event_rx.lock().await;
                let mut maybe_close = close_rx.lock().await.take();

                loop {
                    tokio::select! {
                        biased;

                        _ = async {
                            if let Some(ref mut c) = maybe_close {
                                let _ = c.await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        } => {
                            let _ = ws.close(None).await;
                            return;
                        }

                        ev = rx_guard.recv() => {
                            if let Some(val) = ev {
                                let _ = ws.send(Message::Text(val.to_string().into())).await;
                            }
                        }

                        incoming = ws.next() => {
                            let Some(Ok(msg)) = incoming else {
                                break;
                            };
                            let Message::Text(text) = msg else {
                                continue;
                            };
                            let Ok(val) = serde_json::from_str::<Value>(text.as_str()) else {
                                continue;
                            };
                            let id = val["id"].as_u64().unwrap_or(0);
                            let method = val["method"].as_str().unwrap_or("").to_string();
                            let params = val.get("params").cloned().unwrap_or_else(|| json!({}));
                            let session_id = val.get("sessionId").and_then(Value::as_str).map(ToString::to_string);

                            recorded_clone.lock().unwrap().push(RecordedCommand {
                                id,
                                method: method.clone(),
                                params: params.clone(),
                                session_id: session_id.clone(),
                            });

                            let response = match method.as_str() {
                                "Browser.getVersion" => json!({
                                    "id": id,
                                    "result": {
                                        "protocolVersion": "1.3",
                                        "product": "MockChrome/136.0",
                                        "revision": "@mockrev",
                                        "userAgent": "MockAgent/1.0",
                                        "jsVersion": "13.6.0"
                                    }
                                }),
                                "Target.getTargets" => {
                                    if *fail_get_targets_clone.lock().unwrap() {
                                        json!({
                                            "id": id,
                                            "error": { "code": -32000, "message": "getTargets failed" }
                                        })
                                    } else {
                                        let list: Vec<Value> = targets_clone
                                            .lock()
                                            .unwrap()
                                            .values()
                                            .map(MockTarget::to_json)
                                            .collect();
                                        json!({
                                            "id": id,
                                            "result": { "targetInfos": list }
                                        })
                                    }
                                }
                                "Target.setAutoAttach" => {
                                    if session_id.is_none()
                                        && params.get("autoAttach").and_then(Value::as_bool) == Some(true)
                                    {
                                        let existing: Vec<MockTarget> = targets_clone
                                            .lock()
                                            .unwrap()
                                            .values()
                                            .cloned()
                                            .collect();
                                        for t in existing {
                                            let sid = format!("S{session_seq}");
                                            session_seq += 1;
                                            let attached_ev = json!({
                                                "method": "Target.attachedToTarget",
                                                "params": {
                                                    "sessionId": sid,
                                                    "targetInfo": t.to_json(),
                                                    "waitingForDebugger": false
                                                }
                                            });
                                            let _ = ws.send(Message::Text(attached_ev.to_string().into())).await;
                                        }
                                    }
                                    json!({
                                        "id": id,
                                        "result": {}
                                    })
                                }
                                "Target.attachToTarget" => {
                                    let tid = params["targetId"].as_str().unwrap_or("").to_string();
                                    let sid = format!("S{session_seq}");
                                    session_seq += 1;
                                    if emit_attached_before_response {
                                        let mut info = targets_clone
                                            .lock()
                                            .unwrap()
                                            .get(&tid)
                                            .map(MockTarget::to_json)
                                            .unwrap_or_else(|| json!({
                                                "targetId": tid,
                                                "type": "page",
                                                "title": "",
                                                "url": "about:blank"
                                            }));
                                        if let Some((ref ov_tid, ref ov_url)) =
                                            *attach_url_override_clone.lock().unwrap()
                                        {
                                            if ov_tid == &tid {
                                                info["url"] = json!(ov_url);
                                            }
                                        }
                                        let attached_ev = json!({
                                            "method": "Target.attachedToTarget",
                                            "params": {
                                                "sessionId": sid,
                                                "targetInfo": info,
                                                "waitingForDebugger": false
                                            }
                                        });
                                        let _ = ws.send(Message::Text(attached_ev.to_string().into())).await;
                                    }
                                    json!({
                                        "id": id,
                                        "result": { "sessionId": sid }
                                    })
                                }
                                "Target.createTarget" => {
                                    let tid = format!("T_CREATED_{target_seq}");
                                    target_seq += 1;
                                    json!({
                                        "id": id,
                                        "result": { "targetId": tid }
                                    })
                                }
                                "Target.createBrowserContext" => {
                                    let cid = format!("CTX_{ctx_seq}");
                                    ctx_seq += 1;
                                    json!({
                                        "id": id,
                                        "result": { "browserContextId": cid }
                                    })
                                }
                                "Runtime.evaluate" => {
                                    let expr = params["expression"].as_str().unwrap_or("");
                                    let mut obj = json!({
                                        "id": id,
                                        "result": { "result": { "value": format!("{expr}@{:?}", session_id) } }
                                    });
                                    if let Some(ref sid) = session_id {
                                        obj["sessionId"] = json!(sid);
                                    }
                                    obj
                                }
                                _ => {
                                    let mut obj = json!({
                                        "id": id,
                                        "result": {}
                                    });
                                    if let Some(ref sid) = session_id {
                                        obj["sessionId"] = json!(sid);
                                    }
                                    obj
                                }
                            };
                            let _ = ws.send(Message::Text(response.to_string().into())).await;
                        }
                    }
                }
            }
        });

        Self {
            addr,
            ws_url,
            http_url,
            recorded,
            targets: targets_shared,
            fail_get_targets,
            attach_url_override,
            push_event_tx,
            close_tx: Mutex::new(Some(close_tx)),
        }
    }

    fn set_targets(&self, targets: Vec<MockTarget>) {
        let mut guard = self.targets.lock().unwrap();
        guard.clear();
        for t in targets {
            guard.insert(t.target_id.clone(), t);
        }
    }

    fn set_fail_get_targets(&self, fail: bool) {
        *self.fail_get_targets.lock().unwrap() = fail;
    }

    fn set_attach_url_override(&self, ov: Option<(String, String)>) {
        *self.attach_url_override.lock().unwrap() = ov;
    }

    fn commands(&self) -> Vec<RecordedCommand> {
        self.recorded.lock().unwrap().clone()
    }

    fn push_event(&self, ev: Value) {
        let _ = self.push_event_tx.send(ev);
    }

    fn force_close(&self) {
        if let Some(tx) = self.close_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
    }
}

fn default_targets() -> Vec<MockTarget> {
    vec![
        MockTarget {
            target_id: "T_PUBLIC".into(),
            target_type: "page".into(),
            title: "Docs".into(),
            url: "https://docs.example.com/guide".into(),
        },
        MockTarget {
            target_id: "T_BANK".into(),
            target_type: "page".into(),
            title: "Bank".into(),
            url: "https://bank.example.com/account".into(),
        },
        MockTarget {
            target_id: "T_MAIL".into(),
            target_type: "page".into(),
            title: "Mail".into(),
            url: "https://mail.google.com/mail/u/0/".into(),
        },
    ]
}

async fn start_mux(
    upstream: &MockUpstream,
    token: Option<String>,
    no_focus: bool,
    no_focus_emulation: bool,
    url_filter: UrlFilter,
    audit: Arc<AuditLogger>,
    state_file: StateFileConfig,
) -> RunningServer {
    let conn: UpstreamConnection = discover_and_connect(Some(&upstream.ws_url), None, "")
        .await
        .expect("connect to mock upstream");
    RunningServer::start(
        conn,
        ServerConfig {
            port: 0,
            token,
            no_focus,
            no_focus_emulation,
            url_filter,
            audit,
            state_file,
        },
    )
    .await
    .expect("start cdp-mux")
}

async fn raw_http_request(addr: SocketAddr, request: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = Vec::new();
    let _ = timeout(Duration::from_secs(3), stream.read_to_end(&mut buf))
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, text)
}

async fn ws_send_recv(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    msg: Value,
) -> Value {
    let want_id = msg["id"].clone();
    ws.send(Message::Text(msg.to_string().into()))
        .await
        .unwrap();
    loop {
        let frame = timeout(Duration::from_secs(3), ws.next())
            .await
            .expect("ws response timeout")
            .expect("ws closed")
            .expect("ws err");
        if let Message::Text(text) = frame {
            let val: Value = serde_json::from_str(text.as_str()).unwrap();
            if val.get("id") == Some(&want_id) {
                return val;
            }
        }
    }
}

async fn ws_next_json(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
) -> Value {
    loop {
        let frame = timeout(Duration::from_secs(3), ws.next())
            .await
            .expect("ws event timeout")
            .expect("ws closed")
            .expect("ws err");
        if let Message::Text(text) = frame {
            return serde_json::from_str(text.as_str()).unwrap();
        }
    }
}

#[tokio::test]
async fn concurrent_clients_remap_ids_and_isolate_sessions() {
    let upstream = MockUpstream::start(default_targets(), true).await;
    let token = "test-secret-token".to_string();
    let server = start_mux(
        &upstream,
        Some(token.clone()),
        false,
        false,
        UrlFilter::default(),
        Arc::new(AuditLogger::disabled()),
        StateFileConfig::Disabled,
    )
    .await;

    let ws_url = format!(
        "ws://127.0.0.1:{}/devtools/browser?token={token}",
        server.port()
    );
    let (mut client_a, _) = connect_async(&ws_url).await.expect("client A connect");
    let (mut client_b, _) = connect_async(&ws_url).await.expect("client B connect");

    // Both clients use the exact same JSON-RPC id (1) to attach to T_PUBLIC.
    let attach_req = json!({
        "id": 1,
        "method": "Target.attachToTarget",
        "params": { "targetId": "T_PUBLIC", "flatten": true }
    });
    let resp_a = ws_send_recv(&mut client_a, attach_req.clone()).await;
    let resp_b = ws_send_recv(&mut client_b, attach_req).await;

    assert_eq!(resp_a["id"], 1);
    assert_eq!(resp_b["id"], 1);
    let sid_a = resp_a["result"]["sessionId"].as_str().unwrap().to_string();
    let sid_b = resp_b["result"]["sessionId"].as_str().unwrap().to_string();
    assert_ne!(sid_a, sid_b);

    // Concurrent commands with identical client id (42) on isolated sessions.
    let (eval_a, eval_b) = tokio::join!(
        ws_send_recv(
            &mut client_a,
            json!({
                "id": 42,
                "sessionId": sid_a,
                "method": "Runtime.evaluate",
                "params": { "expression": "fromA" }
            })
        ),
        ws_send_recv(
            &mut client_b,
            json!({
                "id": 42,
                "sessionId": sid_b,
                "method": "Runtime.evaluate",
                "params": { "expression": "fromB" }
            })
        ),
    );
    assert_eq!(eval_a["id"], 42);
    assert_eq!(eval_a["sessionId"], sid_a);
    assert_eq!(
        eval_a["result"]["result"]["value"],
        format!("fromA@Some(\"{sid_a}\")")
    );
    assert_eq!(eval_b["id"], 42);
    assert_eq!(eval_b["sessionId"], sid_b);
    assert_eq!(
        eval_b["result"]["result"]["value"],
        format!("fromB@Some(\"{sid_b}\")")
    );

    // Upstream must have seen strictly distinct remapped JSON-RPC IDs.
    let cmds = upstream.commands();
    let mut ids: Vec<u64> = cmds.iter().map(|c| c.id).collect();
    let total = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), total, "upstream JSON-RPC IDs must be unique");

    // Client B cannot use, detach, or sendMessageToTarget on Client A's sessionId.
    let hijack = ws_send_recv(
        &mut client_b,
        json!({
            "id": 77,
            "sessionId": sid_a,
            "method": "Runtime.evaluate",
            "params": { "expression": "hijack" }
        }),
    )
    .await;
    assert!(
        hijack.get("error").is_some(),
        "cross-client session use must fail"
    );

    let detach_hijack = ws_send_recv(
        &mut client_b,
        json!({
            "id": 78,
            "method": "Target.detachFromTarget",
            "params": { "sessionId": sid_a }
        }),
    )
    .await;
    assert!(
        detach_hijack.get("error").is_some(),
        "cross-client detach must fail"
    );

    let legacy_hijack = ws_send_recv(
        &mut client_b,
        json!({
            "id": 79,
            "method": "Target.sendMessageToTarget",
            "params": { "sessionId": sid_a, "message": "{}" }
        }),
    )
    .await;
    assert!(
        legacy_hijack.get("error").is_some(),
        "cross-client sendMessageToTarget must fail"
    );

    // Verify none of the hijacked commands reached upstream.
    assert!(!upstream.commands().iter().any(|c| c
        .params
        .get("expression")
        .and_then(Value::as_str)
        == Some("hijack")));

    // Session-scoped event on sid_a must be delivered ONLY to client A, never client B.
    upstream.push_event(json!({
        "sessionId": sid_a,
        "method": "Runtime.consoleAPICalled",
        "params": { "type": "log", "args": [{ "value": "only-for-a" }] }
    }));

    let ev_a = ws_next_json(&mut client_a).await;
    assert_eq!(ev_a["method"], "Runtime.consoleAPICalled");
    assert_eq!(ev_a["sessionId"], sid_a);

    let ev_b = timeout(Duration::from_millis(200), client_b.next()).await;
    assert!(
        ev_b.is_err(),
        "client B must not receive events for client A's session"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn security_enforces_host_origin_and_bearer_token_on_http_and_ws() {
    let upstream = MockUpstream::start(default_targets(), false).await;
    let token = security::generate_token().unwrap();
    let server = start_mux(
        &upstream,
        Some(token.clone()),
        false,
        false,
        UrlFilter::default(),
        Arc::new(AuditLogger::disabled()),
        StateFileConfig::Disabled,
    )
    .await;

    let addr = server.addr();
    let port = server.port();

    // 1. Non-loopback Host header -> 421.
    let (status, _) = raw_http_request(
        addr,
        &format!(
            "GET /json/version?token={token} HTTP/1.1\r\nHost: evil.example:{port}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 421);

    // 2. Missing Host header -> 421.
    let (status, _) = raw_http_request(
        addr,
        &format!("GET /json/version?token={token} HTTP/1.1\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 421);

    // 3. Origin header present on HTTP -> 403 even with valid token.
    let (status, _) = raw_http_request(
        addr,
        &format!(
            "GET /json/version?token={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://localhost:3000\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 403);

    // 4. Origin header present on WebSocket upgrade -> 403.
    let mut ws_req = format!("ws://127.0.0.1:{port}/devtools/browser?token={token}")
        .into_client_request()
        .unwrap();
    ws_req
        .headers_mut()
        .insert("Origin", HeaderValue::from_static("https://evil.example"));
    let ws_err = connect_async(ws_req).await.unwrap_err();
    assert!(
        ws_err.to_string().contains("403"),
        "expected HTTP 403 on Origin WS upgrade, got: {ws_err}"
    );

    // 5. Missing token on HTTP & /cdp-mux/status -> 401.
    for path in ["/json/version", "/json/list", "/cdp-mux/status"] {
        let resp = http_get(
            &format!("http://127.0.0.1:{port}{path}"),
            &[],
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(resp.status, 401, "expected 401 on {path} without token");
    }

    // 6. Wrong token on WS -> 401.
    let ws_bad = connect_async(format!(
        "ws://127.0.0.1:{port}/devtools/browser?token=wrong"
    ))
    .await
    .unwrap_err();
    assert!(ws_bad.to_string().contains("401"));

    // 7. Valid token via ?token=, Authorization: Bearer, and x-cdp-mux-token all work.
    let r_query = http_get(
        &format!("http://127.0.0.1:{port}/json/version?token={token}"),
        &[],
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(r_query.status, 200);
    let ver: Value = serde_json::from_slice(&r_query.body).unwrap();
    assert_eq!(ver["Browser"], "MockChrome/136.0");
    assert_eq!(
        ver["webSocketDebuggerUrl"],
        format!("ws://127.0.0.1:{port}/devtools/browser")
    );

    let bearer = format!("Bearer {token}");
    let r_bearer = http_get(
        &format!("http://127.0.0.1:{port}/cdp-mux/status"),
        &[("Authorization", bearer.as_str())],
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(r_bearer.status, 200);
    let status_body = String::from_utf8(r_bearer.body).unwrap();
    assert!(
        !status_body.contains(&token),
        "status endpoint must never echo secret token"
    );
    let status_json: Value = serde_json::from_str(&status_body).unwrap();
    assert_eq!(status_json["status"], "ok");
    assert_eq!(status_json["auth_enabled"], true);

    let r_header = http_get(
        &format!("http://127.0.0.1:{port}/json/list"),
        &[("x-cdp-mux-token", token.as_str())],
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(r_header.status, 200);
    let list: Value = serde_json::from_slice(&r_header.body).unwrap();
    assert_eq!(list.as_array().unwrap().len(), 3);

    // 8. WebSocket with Authorization Bearer header works.
    let mut ws_bearer_req = format!("ws://localhost:{port}/devtools/browser")
        .into_client_request()
        .unwrap();
    ws_bearer_req
        .headers_mut()
        .insert("Authorization", HeaderValue::from_str(&bearer).unwrap());
    let (mut ws, _) = connect_async(ws_bearer_req).await.expect("WS Bearer ok");
    let _ = ws.close(None).await;

    server.shutdown().await;
}

#[tokio::test]
async fn no_token_mode_allows_unauthenticated_loopback_but_still_blocks_origin_and_bad_host() {
    let upstream = MockUpstream::start(default_targets(), false).await;
    let server = start_mux(
        &upstream,
        None,
        false,
        false,
        UrlFilter::default(),
        Arc::new(AuditLogger::disabled()),
        StateFileConfig::Disabled,
    )
    .await;
    let port = server.port();

    let ok = http_get(
        &format!("http://127.0.0.1:{port}/cdp-mux/status"),
        &[],
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(ok.status, 200);

    let (origin_status, _) = raw_http_request(
        server.addr(),
        &format!(
            "GET /cdp-mux/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://evil.test\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(origin_status, 403);

    let (host_status, _) = raw_http_request(
        server.addr(),
        &format!(
            "GET /cdp-mux/status HTTP/1.1\r\nHost: evil.test:{port}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(host_status, 421);

    server.shutdown().await;
}

#[tokio::test]
async fn intercepts_browser_close_and_enforces_no_focus_and_focus_emulation() {
    let upstream = MockUpstream::start(default_targets(), false).await;
    let server = start_mux(
        &upstream,
        None,
        true,  // --no-focus
        false, // focus emulation enabled
        UrlFilter::default(),
        Arc::new(AuditLogger::disabled()),
        StateFileConfig::Disabled,
    )
    .await;

    let ws_url = format!("ws://127.0.0.1:{}/devtools/browser", server.port());
    let (mut client, _) = connect_async(&ws_url).await.unwrap();

    // Browser.close returns {} without forwarding upstream.
    let close_resp = ws_send_recv(&mut client, json!({ "id": 1, "method": "Browser.close" })).await;
    assert_eq!(close_resp["result"], json!({}));

    // Target.createTarget without newWindow gets background: true injected.
    let create_tab = ws_send_recv(
        &mut client,
        json!({
            "id": 2,
            "method": "Target.createTarget",
            "params": { "url": "https://example.com" }
        }),
    )
    .await;
    assert!(create_tab["result"]["targetId"].is_string());

    // Target.createTarget with newWindow: true does NOT force background: true.
    let create_win = ws_send_recv(
        &mut client,
        json!({
            "id": 3,
            "method": "Target.createTarget",
            "params": { "url": "https://example.com/win", "newWindow": true }
        }),
    )
    .await;
    assert!(create_win["result"]["targetId"].is_string());

    // Target.activateTarget returns no-op {} without forwarding.
    let act = ws_send_recv(
        &mut client,
        json!({
            "id": 4,
            "method": "Target.activateTarget",
            "params": { "targetId": "T_PUBLIC" }
        }),
    )
    .await;
    assert_eq!(act["result"], json!({}));

    // Attach to T_PUBLIC -> should trigger Emulation.setFocusEmulationEnabled({enabled: true}).
    let attach = ws_send_recv(
        &mut client,
        json!({
            "id": 5,
            "method": "Target.attachToTarget",
            "params": { "targetId": "T_PUBLIC", "flatten": true }
        }),
    )
    .await;
    let sid = attach["result"]["sessionId"].as_str().unwrap().to_string();

    // Page.bringToFront on owned session returns no-op {} without forwarding.
    let btf = ws_send_recv(
        &mut client,
        json!({
            "id": 6,
            "sessionId": sid,
            "method": "Page.bringToFront"
        }),
    )
    .await;
    assert_eq!(btf["result"], json!({}));
    assert_eq!(btf["sessionId"], sid);

    // Wait briefly so async internal Emulation.setFocusEmulationEnabled arrives upstream.
    sleep(Duration::from_millis(50)).await;

    let cmds = upstream.commands();
    assert!(!cmds.iter().any(|c| c.method == "Browser.close"));
    assert!(!cmds.iter().any(|c| c.method == "Target.activateTarget"));
    assert!(!cmds.iter().any(|c| c.method == "Page.bringToFront"));

    let creates: Vec<&RecordedCommand> = cmds
        .iter()
        .filter(|c| c.method == "Target.createTarget")
        .collect();
    assert_eq!(creates.len(), 2);
    assert_eq!(creates[0].params["background"], json!(true));
    assert!(creates[1].params.get("background").is_none());

    let focus_emul = cmds
        .iter()
        .find(|c| c.method == "Emulation.setFocusEmulationEnabled")
        .expect("expected Emulation.setFocusEmulationEnabled upstream");
    assert_eq!(focus_emul.session_id.as_deref(), Some(sid.as_str()));
    assert_eq!(focus_emul.params["enabled"], json!(true));

    server.shutdown().await;
}

#[tokio::test]
async fn no_focus_emulation_flag_suppresses_emulation_command() {
    let upstream = MockUpstream::start(default_targets(), false).await;
    let server = start_mux(
        &upstream,
        None,
        true, // --no-focus
        true, // --no-focus-emulation
        UrlFilter::default(),
        Arc::new(AuditLogger::disabled()),
        StateFileConfig::Disabled,
    )
    .await;

    let ws_url = format!("ws://127.0.0.1:{}/devtools/browser", server.port());
    let (mut client, _) = connect_async(&ws_url).await.unwrap();

    let _ = ws_send_recv(
        &mut client,
        json!({
            "id": 1,
            "method": "Target.attachToTarget",
            "params": { "targetId": "T_PUBLIC", "flatten": true }
        }),
    )
    .await;
    sleep(Duration::from_millis(50)).await;

    assert!(!upstream
        .commands()
        .iter()
        .any(|c| c.method == "Emulation.setFocusEmulationEnabled"));

    server.shutdown().await;
}

#[tokio::test]
async fn url_filters_hide_targets_events_and_block_attach() {
    let upstream = MockUpstream::start(default_targets(), false).await;
    let filter =
        UrlFilter::new(&[r"example\.com".into()], &[r"bank\.example\.com".into()]).unwrap();
    let server = start_mux(
        &upstream,
        None,
        false,
        false,
        filter,
        Arc::new(AuditLogger::disabled()),
        StateFileConfig::Disabled,
    )
    .await;
    let port = server.port();

    // 1. Cold Target.attachToTarget on excluded T_BANK (before any getTargets!) must be blocked.
    let (mut client, _) = connect_async(format!("ws://127.0.0.1:{port}/devtools/browser"))
        .await
        .unwrap();
    let blocked_attach = ws_send_recv(
        &mut client,
        json!({
            "id": 1,
            "method": "Target.attachToTarget",
            "params": { "targetId": "T_BANK", "flatten": true }
        }),
    )
    .await;
    assert!(
        blocked_attach.get("error").is_some(),
        "excluded target attach must be blocked"
    );
    assert!(
        !upstream
            .commands()
            .iter()
            .any(|c| c.method == "Target.attachToTarget"),
        "blocked attach must not reach upstream"
    );

    // 2. /json/list returns ONLY T_PUBLIC (matches include example.com, not excluded bank).
    let list_resp = http_get(
        &format!("http://127.0.0.1:{port}/json/list"),
        &[],
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(list_resp.status, 200);
    let list: Vec<Value> = serde_json::from_slice(&list_resp.body).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["id"], "T_PUBLIC");

    // 3. Target.getTargets returns ONLY T_PUBLIC.
    let gt = ws_send_recv(
        &mut client,
        json!({ "id": 2, "method": "Target.getTargets" }),
    )
    .await;
    let infos = gt["result"]["targetInfos"].as_array().unwrap();
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0]["targetId"], "T_PUBLIC");

    // 4. Direct page WS upgrade to excluded target returns HTTP 403.
    let page_err = connect_async(format!("ws://127.0.0.1:{port}/devtools/page/T_BANK"))
        .await
        .unwrap_err();
    assert!(page_err.to_string().contains("403"));

    // 5. Target events for excluded URLs are suppressed; allowed events pass through.
    upstream.push_event(json!({
        "method": "Target.targetCreated",
        "params": {
            "targetInfo": {
                "targetId": "T_SECRET_NEW",
                "type": "page",
                "title": "Secret",
                "url": "https://bank.example.com/wire"
            }
        }
    }));
    upstream.push_event(json!({
        "method": "Target.targetCreated",
        "params": {
            "targetInfo": {
                "targetId": "T_ALLOWED_NEW",
                "type": "page",
                "title": "Allowed",
                "url": "https://blog.example.com/post"
            }
        }
    }));

    let ev = ws_next_json(&mut client).await;
    assert_eq!(ev["method"], "Target.targetCreated");
    assert_eq!(ev["params"]["targetInfo"]["targetId"], "T_ALLOWED_NEW");

    // 6. Allowed target attach succeeds.
    let ok_attach = ws_send_recv(
        &mut client,
        json!({
            "id": 3,
            "method": "Target.attachToTarget",
            "params": { "targetId": "T_PUBLIC", "flatten": true }
        }),
    )
    .await;
    assert!(ok_attach["result"]["sessionId"].is_string());

    server.shutdown().await;
}

#[tokio::test]
async fn client_disconnect_cleans_only_its_sessions_and_contexts() {
    let upstream = MockUpstream::start(default_targets(), false).await;
    let server = start_mux(
        &upstream,
        None,
        false,
        false,
        UrlFilter::default(),
        Arc::new(AuditLogger::disabled()),
        StateFileConfig::Disabled,
    )
    .await;
    let ws_url = format!("ws://127.0.0.1:{}/devtools/browser", server.port());

    let (mut client_a, _) = connect_async(&ws_url).await.unwrap();
    let (mut client_b, _) = connect_async(&ws_url).await.unwrap();

    let ctx_a = ws_send_recv(
        &mut client_a,
        json!({ "id": 1, "method": "Target.createBrowserContext" }),
    )
    .await["result"]["browserContextId"]
        .as_str()
        .unwrap()
        .to_string();
    let sid_a = ws_send_recv(
        &mut client_a,
        json!({
            "id": 2,
            "method": "Target.attachToTarget",
            "params": { "targetId": "T_PUBLIC", "flatten": true }
        }),
    )
    .await["result"]["sessionId"]
        .as_str()
        .unwrap()
        .to_string();

    let ctx_b = ws_send_recv(
        &mut client_b,
        json!({ "id": 1, "method": "Target.createBrowserContext" }),
    )
    .await["result"]["browserContextId"]
        .as_str()
        .unwrap()
        .to_string();
    let sid_b = ws_send_recv(
        &mut client_b,
        json!({
            "id": 2,
            "method": "Target.attachToTarget",
            "params": { "targetId": "T_PUBLIC", "flatten": true }
        }),
    )
    .await["result"]["sessionId"]
        .as_str()
        .unwrap()
        .to_string();

    // Client B cannot dispose Client A's browser context.
    let bad_dispose = ws_send_recv(
        &mut client_b,
        json!({
            "id": 3,
            "method": "Target.disposeBrowserContext",
            "params": { "browserContextId": ctx_a }
        }),
    )
    .await;
    assert!(bad_dispose.get("error").is_some());

    // Disconnect Client A.
    let _ = client_a.close(None).await;
    drop(client_a);

    // Wait for disconnect cleanup commands to arrive upstream.
    let mut cleaned = false;
    for _ in 0..40 {
        let cmds = upstream.commands();
        let detached_a = cmds.iter().any(|c| {
            c.method == "Target.detachFromTarget"
                && c.params["sessionId"].as_str() == Some(sid_a.as_str())
        });
        let disposed_a = cmds.iter().any(|c| {
            c.method == "Target.disposeBrowserContext"
                && c.params["browserContextId"].as_str() == Some(ctx_a.as_str())
        });
        if detached_a && disposed_a {
            cleaned = true;
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    assert!(cleaned, "client A sessions and contexts must be cleaned up");

    // Verify default tabs were NOT closed and client B's session/context are untouched.
    let cmds = upstream.commands();
    assert!(!cmds.iter().any(|c| c.method == "Target.closeTarget"));
    assert!(!cmds.iter().any(|c| {
        c.method == "Target.detachFromTarget"
            && c.params["sessionId"].as_str() == Some(sid_b.as_str())
    }));
    assert!(!cmds.iter().any(|c| {
        c.method == "Target.disposeBrowserContext"
            && c.params["browserContextId"].as_str() == Some(ctx_b.as_str())
    }));

    // Client B continues operating normally.
    let eval_b = ws_send_recv(
        &mut client_b,
        json!({
            "id": 10,
            "sessionId": sid_b,
            "method": "Runtime.evaluate",
            "params": { "expression": "still-alive" }
        }),
    )
    .await;
    assert_eq!(
        eval_b["result"]["result"]["value"],
        format!("still-alive@Some(\"{sid_b}\")")
    );

    server.shutdown().await;
}

#[tokio::test]
async fn page_ws_endpoint_transparently_binds_and_detaches_session() {
    let upstream = MockUpstream::start(default_targets(), false).await;
    let server = start_mux(
        &upstream,
        None,
        false,
        false,
        UrlFilter::default(),
        Arc::new(AuditLogger::disabled()),
        StateFileConfig::Disabled,
    )
    .await;

    let page_url = format!("ws://127.0.0.1:{}/devtools/page/T_PUBLIC", server.port());
    let (mut page_ws, _) = connect_async(&page_url).await.unwrap();

    // Send Runtime.evaluate without sessionId; mux injects and strips the bound sessionId.
    let resp = ws_send_recv(
        &mut page_ws,
        json!({
            "id": 1,
            "method": "Runtime.evaluate",
            "params": { "expression": "page-direct" }
        }),
    )
    .await;
    assert_eq!(resp["id"], 1);
    assert!(resp.get("sessionId").is_none());
    assert!(resp["result"]["result"]["value"]
        .as_str()
        .unwrap()
        .starts_with("page-direct@Some(\"S"));

    let _ = page_ws.close(None).await;
    drop(page_ws);

    let mut detached = false;
    for _ in 0..40 {
        if upstream
            .commands()
            .iter()
            .any(|c| c.method == "Target.detachFromTarget")
        {
            detached = true;
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    assert!(detached, "page WS disconnect must detach upstream session");

    server.shutdown().await;
}

#[tokio::test]
async fn audit_log_records_metadata_and_never_logs_typed_params() {
    let upstream = MockUpstream::start(default_targets(), false).await;
    let tmp_dir = std::env::temp_dir().join(format!(
        "cdp-mux-it-audit-{}",
        security::generate_token().unwrap()
    ));
    let log_path = tmp_dir.join("audit.jsonl");
    let logger = Arc::new(AuditLogger::open(&log_path).unwrap());

    let server = start_mux(
        &upstream,
        None,
        false,
        false,
        UrlFilter::new(&[], &[r"bank\.example\.com".into()]).unwrap(),
        logger,
        StateFileConfig::Disabled,
    )
    .await;

    let (mut client, _) =
        connect_async(format!("ws://127.0.0.1:{}/devtools/browser", server.port()))
            .await
            .unwrap();

    let sid = ws_send_recv(
        &mut client,
        json!({
            "id": 1,
            "method": "Target.attachToTarget",
            "params": { "targetId": "T_PUBLIC", "flatten": true }
        }),
    )
    .await["result"]["sessionId"]
        .as_str()
        .unwrap()
        .to_string();

    let _ = ws_send_recv(
        &mut client,
        json!({
            "id": 2,
            "sessionId": sid,
            "method": "Input.insertText",
            "params": { "text": "super-secret-password-999" }
        }),
    )
    .await;

    let _ = ws_send_recv(
        &mut client,
        json!({
            "id": 3,
            "method": "Target.attachToTarget",
            "params": { "targetId": "T_BANK", "flatten": true }
        }),
    )
    .await;

    server.shutdown().await;

    let raw = fs::read_to_string(&log_path).unwrap();
    assert!(!raw.contains("super-secret-password-999"));
    let entries: Vec<Value> = raw
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(entries
        .iter()
        .any(|e| e["method"] == "Input.insertText" && e["ok"] == true));
    assert!(entries
        .iter()
        .any(|e| e["method"] == "Target.attachToTarget"
            && e["targetId"] == "T_BANK"
            && e["ok"] == false));

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn discovery_prefers_live_devtools_active_port_and_falls_back_to_http() {
    let upstream = MockUpstream::start(default_targets(), false).await;

    // Case 1: Stale Brave DevToolsActivePort (closed port) + live Chrome DevToolsActivePort.
    let tmp_cfg = std::env::temp_dir().join(format!(
        "cdp-mux-it-disc-{}",
        security::generate_token().unwrap()
    ));
    let brave_dir = tmp_cfg.join("BraveSoftware/Brave-Browser");
    let chrome_dir = tmp_cfg.join("google-chrome");
    fs::create_dir_all(&brave_dir).unwrap();
    fs::create_dir_all(&chrome_dir).unwrap();

    // Reserve and drop a port so we have a guaranteed closed port for the stale file.
    let closed_port = {
        let l = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        l.local_addr().unwrap().port()
    };
    fs::write(
        brave_dir.join("DevToolsActivePort"),
        format!("{closed_port}\n/devtools/browser/stale\n"),
    )
    .unwrap();
    fs::write(
        chrome_dir.join("DevToolsActivePort"),
        format!("{}\n/devtools/browser/mock\n", upstream.addr.port()),
    )
    .unwrap();

    let conn = discover_and_connect(
        None,
        Some(vec![tmp_cfg.clone()]),
        "http://127.0.0.1:1/json/version",
    )
    .await
    .expect("should skip stale Brave file and connect to Chrome");
    assert_eq!(conn.upstream_url, upstream.ws_url);
    drop(conn);

    // Case 2: No DevToolsActivePort files -> falls back to HTTP /json/version.
    let empty_cfg = tmp_cfg.join("empty");
    fs::create_dir_all(&empty_cfg).unwrap();
    let fallback_url = format!("{}/json/version", upstream.http_url);
    let conn2 = discover_and_connect(None, Some(vec![empty_cfg]), &fallback_url)
        .await
        .expect("should fall back to HTTP /json/version");
    assert_eq!(conn2.upstream_url, upstream.ws_url);
    assert_eq!(conn2.initial_version.unwrap().browser, "MockChrome/136.0");

    let _ = fs::remove_dir_all(&tmp_cfg);
}

#[tokio::test]
async fn upstream_drop_exits_with_upstream_closed_and_cleans_state_file() {
    let upstream = MockUpstream::start(default_targets(), false).await;
    let tmp_dir = std::env::temp_dir().join(format!(
        "cdp-mux-it-drop-{}",
        security::generate_token().unwrap()
    ));
    let state_path = tmp_dir.join("state.json");

    let server = start_mux(
        &upstream,
        Some("tok".into()),
        false,
        false,
        UrlFilter::default(),
        Arc::new(AuditLogger::disabled()),
        StateFileConfig::Path(state_path.clone()),
    )
    .await;
    assert!(state_path.exists());

    upstream.force_close();
    let reason = timeout(Duration::from_secs(3), server.wait())
        .await
        .expect("server should exit promptly on upstream drop");
    assert_eq!(reason, MuxExitReason::UpstreamClosed);
    assert!(
        !state_path.exists(),
        "runtime state file must be removed when upstream closes"
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn set_discover_targets_multiplexes_across_clients_and_filters_urls() {
    let upstream = MockUpstream::start(default_targets(), false).await;
    let filter = UrlFilter::new(&[], &[r"bank\.example\.com".into()]).unwrap();
    let server = start_mux(
        &upstream,
        None,
        false,
        false,
        filter,
        Arc::new(AuditLogger::disabled()),
        StateFileConfig::Disabled,
    )
    .await;
    let ws_url = format!("ws://127.0.0.1:{}/devtools/browser", server.port());

    let (mut client_a, _) = connect_async(&ws_url).await.unwrap();
    let (mut client_b, _) = connect_async(&ws_url).await.unwrap();

    // Seed known_targets via Target.getTargets.
    let _ = ws_send_recv(
        &mut client_a,
        json!({ "id": 1, "method": "Target.getTargets" }),
    )
    .await;

    // Client A enables discovery -> forwarded upstream once.
    let r1 = ws_send_recv(
        &mut client_a,
        json!({ "id": 2, "method": "Target.setDiscoverTargets", "params": { "discover": true } }),
    )
    .await;
    assert_eq!(r1["result"], json!({}));

    // Client B enables discovery -> receives synthesized Target.targetCreated for allowed targets only.
    let r2 = ws_send_recv(
        &mut client_b,
        json!({ "id": 1, "method": "Target.setDiscoverTargets", "params": { "discover": true } }),
    )
    .await;
    assert_eq!(r2["result"], json!({}));

    // Upstream should only have received ONE Target.setDiscoverTargets(true).
    let discover_true_count = upstream
        .commands()
        .iter()
        .filter(|c| c.method == "Target.setDiscoverTargets" && c.params["discover"] == json!(true))
        .count();
    assert_eq!(discover_true_count, 1);

    // Client A disables discovery -> upstream must stay enabled because Client B still discovers.
    let _ = ws_send_recv(
        &mut client_a,
        json!({ "id": 3, "method": "Target.setDiscoverTargets", "params": { "discover": false } }),
    )
    .await;
    assert!(!upstream.commands().iter().any(|c| {
        c.method == "Target.setDiscoverTargets" && c.params["discover"] == json!(false)
    }));

    // New allowed event arrives only at Client B, not Client A.
    upstream.push_event(json!({
        "method": "Target.targetCreated",
        "params": {
            "targetInfo": {
                "targetId": "T_NEW",
                "type": "page",
                "title": "New",
                "url": "https://example.org/new"
            }
        }
    }));

    // Drain any synthesized targetCreated events for client B until we see T_NEW, ensuring T_BANK never appeared.
    let mut saw_new = false;
    for _ in 0..5 {
        let ev = ws_next_json(&mut client_b).await;
        if ev["method"] == "Target.targetCreated" {
            let tid = ev["params"]["targetInfo"]["targetId"].as_str().unwrap();
            assert_ne!(tid, "T_BANK", "excluded target must not be synthesized");
            if tid == "T_NEW" {
                saw_new = true;
                break;
            }
        }
    }
    assert!(saw_new, "client B must receive T_NEW targetCreated");

    let ev_a = timeout(Duration::from_millis(150), client_a.next()).await;
    assert!(
        ev_a.is_err(),
        "client A disabled discovery and must not receive T_NEW"
    );

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_daemon_status_stop_and_upstream_failure_exit_code() {
    let bin = env!("CARGO_BIN_EXE_cdp-mux");
    let upstream = MockUpstream::start(default_targets(), false).await;
    let tmp_dir = std::env::temp_dir().join(format!(
        "cdp-mux-it-cli-{}",
        security::generate_token().unwrap()
    ));
    fs::create_dir_all(&tmp_dir).unwrap();
    let state_path: PathBuf = tmp_dir.join("daemon.json");

    // Pick a free port for the daemon test.
    let port = {
        let l = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        l.local_addr().unwrap().port()
    };

    // 1. Start in daemon mode.
    let bin_s = bin.to_string();
    let port_s = port.to_string();
    let ws_url_s = upstream.ws_url.clone();
    let state_s = state_path.to_str().unwrap().to_string();
    let start_out = tokio::task::spawn_blocking(move || {
        Command::new(&bin_s)
            .args([
                "start",
                "--daemon",
                "--port",
                &port_s,
                "--chrome",
                &ws_url_s,
                "--state-file",
                &state_s,
            ])
            .output()
            .expect("run cdp-mux start --daemon")
    })
    .await
    .unwrap();
    assert!(
        start_out.status.success(),
        "daemon start failed: stderr={}",
        String::from_utf8_lossy(&start_out.stderr)
    );

    // Verify 0600 state file fields.
    let st = read_state(&state_path).expect("read daemon state");
    assert_eq!(st.port, port);
    assert_eq!(st.http_url, format!("http://127.0.0.1:{port}"));
    assert_eq!(st.ws_url, format!("ws://127.0.0.1:{port}/devtools/browser"));
    assert_eq!(st.upstream_url, upstream.ws_url);
    assert!(st.token.as_ref().is_some_and(|t| t.len() == 64));

    // 2. Run `cdp-mux status --json`.
    let bin_s = bin.to_string();
    let state_s = state_path.to_str().unwrap().to_string();
    let status_out = tokio::task::spawn_blocking(move || {
        Command::new(&bin_s)
            .args(["status", "--state-file", &state_s, "--json"])
            .output()
            .expect("run cdp-mux status")
    })
    .await
    .unwrap();
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["status"], "ok");
    assert_eq!(status_json["pid"], st.pid);

    // 3. Run `cdp-mux stop`.
    let bin_s = bin.to_string();
    let state_s = state_path.to_str().unwrap().to_string();
    let stop_out = tokio::task::spawn_blocking(move || {
        Command::new(&bin_s)
            .args(["stop", "--state-file", &state_s])
            .output()
            .expect("run cdp-mux stop")
    })
    .await
    .unwrap();
    assert!(
        stop_out.status.success(),
        "stop failed: {}",
        String::from_utf8_lossy(&stop_out.stderr)
    );
    assert!(!state_path.exists());

    // 4. Verify foreground process exits non-zero when upstream closes.
    let upstream2 = MockUpstream::start(default_targets(), false).await;
    let state_path2 = tmp_dir.join("fg.json");
    let mut fg_child = Command::new(bin)
        .args([
            "--foreground",
            "--port",
            "0",
            "--chrome",
            &upstream2.ws_url,
            "--state-file",
            state_path2.to_str().unwrap(),
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn foreground cdp-mux");

    let mut ready = false;
    for _ in 0..60 {
        if state_path2.exists() {
            ready = true;
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "foreground cdp-mux did not write state file");

    upstream2.force_close();
    let exit_status = tokio::task::spawn_blocking(move || fg_child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(
        !exit_status.success(),
        "cdp-mux must exit non-zero when upstream closes (got {exit_status})"
    );
    assert!(!state_path2.exists());

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn concurrent_auto_attach_clients_no_storm_and_sync_existing_targets() {
    // Reproduces real Chrome ordering where Target.attachedToTarget arrives BEFORE the
    // Target.attachToTarget response across >=2 browser-level Target.setAutoAttach clients.
    let upstream = MockUpstream::start(
        vec![MockTarget {
            target_id: "T_PUBLIC".into(),
            target_type: "page".into(),
            title: "Docs".into(),
            url: "https://docs.example.com/guide".into(),
        }],
        true,
    )
    .await;
    let server = start_mux(
        &upstream,
        None,
        false,
        false,
        UrlFilter::default(),
        Arc::new(AuditLogger::disabled()),
        StateFileConfig::Disabled,
    )
    .await;
    let ws_url = format!("ws://127.0.0.1:{}/devtools/browser", server.port());

    let (mut client_a, _) = connect_async(&ws_url).await.unwrap();
    let (mut client_b, _) = connect_async(&ws_url).await.unwrap();

    // Client A enables browser-level auto-attach -> receives existing T_PUBLIC attachedToTarget.
    client_a
        .send(Message::Text(
            json!({
                "id": 1,
                "method": "Target.setAutoAttach",
                "params": { "autoAttach": true, "waitForDebuggerOnStart": false, "flatten": true }
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let mut sid_a1 = None;
    let mut got_a_resp = false;
    while !got_a_resp || sid_a1.is_none() {
        let msg = ws_next_json(&mut client_a).await;
        if msg.get("method").and_then(Value::as_str) == Some("Target.attachedToTarget") {
            assert_eq!(msg["params"]["targetInfo"]["targetId"], "T_PUBLIC");
            sid_a1 = Some(msg["params"]["sessionId"].as_str().unwrap().to_string());
        } else if msg.get("id") == Some(&json!(1)) {
            got_a_resp = true;
        }
    }
    let sid_a1 = sid_a1.unwrap();

    // Client B enables browser-level auto-attach -> must NOT forward a duplicate setAutoAttach
    // upstream, MUST receive an isolated Target.attachedToTarget for existing T_PUBLIC before its
    // response resolves, and MUST NOT trigger an attach storm.
    client_b
        .send(Message::Text(
            json!({
                "id": 1,
                "method": "Target.setAutoAttach",
                "params": { "autoAttach": true, "waitForDebuggerOnStart": false, "flatten": true }
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let mut sid_b1 = None;
    let mut got_b_resp = false;
    let mut attached_before_resp = false;
    while !got_b_resp {
        let msg = ws_next_json(&mut client_b).await;
        if msg.get("method").and_then(Value::as_str) == Some("Target.attachedToTarget") {
            assert_eq!(msg["params"]["targetInfo"]["targetId"], "T_PUBLIC");
            sid_b1 = Some(msg["params"]["sessionId"].as_str().unwrap().to_string());
            attached_before_resp = true;
        } else if msg.get("id") == Some(&json!(1)) {
            got_b_resp = true;
        }
    }
    let sid_b1 = sid_b1.expect("2nd auto-attach client must receive existing target");
    assert!(attached_before_resp);
    assert_ne!(sid_a1, sid_b1);

    // Wait briefly and verify no attach storm and only 1 upstream Target.setAutoAttach(true).
    sleep(Duration::from_millis(100)).await;
    let cmds = upstream.commands();
    let set_auto_count = cmds
        .iter()
        .filter(|c| c.method == "Target.setAutoAttach" && c.params["autoAttach"] == json!(true))
        .count();
    assert_eq!(
        set_auto_count, 1,
        "must not forward duplicate setAutoAttach"
    );
    let attach_public_count = cmds
        .iter()
        .filter(|c| {
            c.method == "Target.attachToTarget" && c.params["targetId"] == json!("T_PUBLIC")
        })
        .count();
    assert_eq!(
        attach_public_count, 1,
        "2nd client existing-target sync must attach exactly once"
    );

    // Now simulate a brand-new tab auto-attaching from Chrome.
    upstream.push_event(json!({
        "method": "Target.attachedToTarget",
        "params": {
            "sessionId": "S_AUTO_NEW",
            "targetInfo": {
                "targetId": "T_NEW",
                "type": "page",
                "title": "New Tab",
                "url": "https://example.org/new"
            },
            "waitingForDebugger": false
        }
    }));

    let ev_a = ws_next_json(&mut client_a).await;
    let ev_b = ws_next_json(&mut client_b).await;
    assert_eq!(ev_a["method"], "Target.attachedToTarget");
    assert_eq!(ev_b["method"], "Target.attachedToTarget");
    let sid_a2 = ev_a["params"]["sessionId"].as_str().unwrap().to_string();
    let sid_b2 = ev_b["params"]["sessionId"].as_str().unwrap().to_string();
    assert_eq!(sid_a2, "S_AUTO_NEW");
    assert_ne!(sid_a2, sid_b2);

    // Wait and assert ZERO infinite attach storm: exactly 1 fan-out Target.attachToTarget for T_NEW.
    sleep(Duration::from_millis(150)).await;
    let attach_new_count = upstream
        .commands()
        .iter()
        .filter(|c| c.method == "Target.attachToTarget" && c.params["targetId"] == json!("T_NEW"))
        .count();
    assert_eq!(
        attach_new_count, 1,
        "auto-attach fanout must attach exactly once per sibling client"
    );

    // Verify neither client received spurious duplicate Target.attachedToTarget events.
    assert!(timeout(Duration::from_millis(100), client_a.next())
        .await
        .is_err());
    assert!(timeout(Duration::from_millis(100), client_b.next())
        .await
        .is_err());

    // Disconnecting Client A must detach ONLY Client A's sessions, keeping Client B's intact.
    let _ = client_a.close(None).await;
    drop(client_a);

    let mut detached_a_all = false;
    for _ in 0..40 {
        let cmds = upstream.commands();
        let d1 = cmds.iter().any(|c| {
            c.method == "Target.detachFromTarget" && c.params["sessionId"] == json!(sid_a1)
        });
        let d2 = cmds.iter().any(|c| {
            c.method == "Target.detachFromTarget" && c.params["sessionId"] == json!(sid_a2)
        });
        if d1 && d2 {
            detached_a_all = true;
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    assert!(detached_a_all);
    let cmds = upstream.commands();
    assert!(!cmds.iter().any(|c| {
        c.method == "Target.detachFromTarget"
            && (c.params["sessionId"] == json!(sid_b1) || c.params["sessionId"] == json!(sid_b2))
    }));

    // Client B can still evaluate on both of its sessions.
    let eval_b = ws_send_recv(
        &mut client_b,
        json!({
            "id": 99,
            "sessionId": sid_b2,
            "method": "Runtime.evaluate",
            "params": { "expression": "b-ok" }
        }),
    )
    .await;
    assert_eq!(
        eval_b["result"]["result"]["value"],
        format!("b-ok@Some(\"{sid_b2}\")")
    );

    server.shutdown().await;
}

#[tokio::test]
async fn http_get_and_discovery_work_against_keep_alive_http_servers() {
    // Reproduces Chromium/Brave DevToolsHttpHandler (net::HttpServer), which sends
    // Content-Length (or Transfer-Encoding: chunked) and keeps the TCP socket open.
    let upstream_ws = MockUpstream::start(default_targets(), false).await;
    let ws_url = upstream_ws.ws_url.clone();

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let keepalive_port = listener.local_addr().unwrap().port();
    let (done_tx, mut done_rx) = tokio::sync::watch::channel(false);

    let server_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = done_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let ws_url = ws_url.clone();
                    let mut conn_done = done_rx.clone();
                    tokio::spawn(async move {
                        let Ok(req) = read_http_request(&mut stream).await else { return };
                        if req.path == "/json/version" {
                            let body = json!({
                                "Browser": "KeepAliveChrome/136.0",
                                "Protocol-Version": "1.3",
                                "webSocketDebuggerUrl": ws_url,
                            })
                            .to_string();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            let _ = stream.flush().await;
                        } else if req.path == "/chunked" {
                            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{\"ok\":t\r\n4\r\nrue}\r\n0\r\n\r\n";
                            let _ = stream.write_all(resp.as_bytes()).await;
                            let _ = stream.flush().await;
                        }
                        // Deliberately keep socket open until test signals shutdown!
                        let _ = conn_done.changed().await;
                    });
                }
            }
        }
    });

    // 1. Discovery over HTTP against keep-alive Content-Length server must succeed quickly.
    let conn = timeout(
        Duration::from_secs(2),
        discover_and_connect(
            Some(&format!("http://127.0.0.1:{keepalive_port}")),
            None,
            "",
        ),
    )
    .await
    .expect("keep-alive /json/version discovery must not hang")
    .expect("discovery should succeed");
    assert_eq!(conn.upstream_url, upstream_ws.ws_url);
    assert_eq!(
        conn.initial_version.unwrap().browser,
        "KeepAliveChrome/136.0"
    );

    // 2. Chunked keep-alive HTTP response must also return immediately without EOF.
    let chunked = timeout(
        Duration::from_secs(2),
        http_get(
            &format!("http://127.0.0.1:{keepalive_port}/chunked"),
            &[],
            Duration::from_secs(2),
        ),
    )
    .await
    .expect("keep-alive chunked response must not hang")
    .expect("chunked http_get should succeed");
    assert_eq!(chunked.status, 200);
    assert_eq!(chunked.body, br#"{"ok":true}"#);

    let _ = done_tx.send(true);
    let _ = server_task.await;
}

#[tokio::test]
async fn target_id_only_detach_and_send_message_are_blocked() {
    let upstream = MockUpstream::start(default_targets(), false).await;
    let server = start_mux(
        &upstream,
        None,
        false,
        false,
        UrlFilter::default(),
        Arc::new(AuditLogger::disabled()),
        StateFileConfig::Disabled,
    )
    .await;
    let ws_url = format!("ws://127.0.0.1:{}/devtools/browser", server.port());
    let (mut client_a, _) = connect_async(&ws_url).await.unwrap();
    let (mut client_b, _) = connect_async(&ws_url).await.unwrap();

    let sid_a = ws_send_recv(
        &mut client_a,
        json!({
            "id": 1,
            "method": "Target.attachToTarget",
            "params": { "targetId": "T_PUBLIC", "flatten": true }
        }),
    )
    .await["result"]["sessionId"]
        .as_str()
        .unwrap()
        .to_string();

    // Client B tries deprecated targetId-only detach and sendMessageToTarget without sessionId.
    let detach_bypass = ws_send_recv(
        &mut client_b,
        json!({
            "id": 10,
            "method": "Target.detachFromTarget",
            "params": { "targetId": "T_PUBLIC" }
        }),
    )
    .await;
    assert!(
        detach_bypass.get("error").is_some(),
        "targetId-only Target.detachFromTarget must be rejected"
    );

    let send_bypass = ws_send_recv(
        &mut client_b,
        json!({
            "id": 11,
            "method": "Target.sendMessageToTarget",
            "params": { "targetId": "T_PUBLIC", "message": "{\"id\":1,\"method\":\"Page.reload\"}" }
        }),
    )
    .await;
    assert!(
        send_bypass.get("error").is_some(),
        "targetId-only Target.sendMessageToTarget must be rejected"
    );

    let cmds = upstream.commands();
    assert!(!cmds.iter().any(|c| c.method == "Target.detachFromTarget"));
    assert!(!cmds
        .iter()
        .any(|c| c.method == "Target.sendMessageToTarget"));

    // Client A's session still works.
    let eval_a = ws_send_recv(
        &mut client_a,
        json!({
            "id": 2,
            "sessionId": sid_a,
            "method": "Runtime.evaluate",
            "params": { "expression": "intact" }
        }),
    )
    .await;
    assert_eq!(
        eval_a["result"]["result"]["value"],
        format!("intact@Some(\"{sid_a}\")")
    );

    server.shutdown().await;
}

#[tokio::test]
async fn url_filter_edge_cases_fail_closed_prune_stale_preserve_session_and_parent_detach() {
    let upstream = MockUpstream::start(default_targets(), true).await;
    let filter = UrlFilter::new(&[], &[r"bank\.example\.com".into()]).unwrap();
    let server = start_mux(
        &upstream,
        None,
        false,
        false,
        filter,
        Arc::new(AuditLogger::disabled()),
        StateFileConfig::Disabled,
    )
    .await;
    let ws_url = format!("ws://127.0.0.1:{}/devtools/browser", server.port());
    let (mut client_a, _) = connect_async(&ws_url).await.unwrap();
    let (mut client_b, _) = connect_async(&ws_url).await.unwrap();

    // 1. Attach to T_PUBLIC -> gets sid_a.
    let sid_a = ws_send_recv(
        &mut client_a,
        json!({
            "id": 1,
            "method": "Target.attachToTarget",
            "params": { "targetId": "T_PUBLIC", "flatten": true }
        }),
    )
    .await["result"]["sessionId"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Session-scoped locally rejected command preserves sessionId on the error response.
    let _ = ws_send_recv(
        &mut client_a,
        json!({ "id": 2, "method": "Target.getTargets" }),
    )
    .await;
    let err_with_sid = ws_send_recv(
        &mut client_a,
        json!({
            "id": 3,
            "sessionId": sid_a,
            "method": "Target.closeTarget",
            "params": { "targetId": "T_BANK" }
        }),
    )
    .await;
    assert!(err_with_sid.get("error").is_some());
    assert_eq!(
        err_with_sid.get("sessionId").and_then(Value::as_str),
        Some(sid_a.as_str()),
        "locally synthesized error must preserve client sessionId"
    );

    // 3. Fail closed if PreAttachCheck's Target.getTargets returns an error.
    upstream.set_fail_get_targets(true);
    let attach_err = ws_send_recv(
        &mut client_a,
        json!({
            "id": 4,
            "method": "Target.attachToTarget",
            "params": { "targetId": "T_PUBLIC", "flatten": true }
        }),
    )
    .await;
    assert!(
        attach_err.get("error").is_some(),
        "PreAttachCheck must fail closed when Target.getTargets errors"
    );
    upstream.set_fail_get_targets(false);

    // 4. Target navigates to excluded URL right as Target.attachedToTarget arrives before the
    // Target.attachToTarget response -> mux detaches it AND returns JSON-RPC error instead of a
    // detached sessionId.
    upstream.set_attach_url_override(Some((
        "T_PUBLIC".into(),
        "https://bank.example.com/raced".into(),
    )));
    let raced_attach = ws_send_recv(
        &mut client_b,
        json!({
            "id": 5,
            "method": "Target.attachToTarget",
            "params": { "targetId": "T_PUBLIC", "flatten": true }
        }),
    )
    .await;
    assert!(
        raced_attach.get("error").is_some(),
        "raced attach whose attachedToTarget URL is excluded must return error, got: {raced_attach}"
    );
    upstream.set_attach_url_override(None);

    // 5. URL-filtered child session attached inside a page session detaches using parent sessionId.
    upstream.push_event(json!({
        "sessionId": sid_a,
        "method": "Target.attachedToTarget",
        "params": {
            "sessionId": "S_CHILD_BLOCKED",
            "targetInfo": {
                "targetId": "T_CHILD_IFRAME",
                "type": "iframe",
                "title": "Bank Frame",
                "url": "https://bank.example.com/embed"
            },
            "waitingForDebugger": false
        }
    }));
    let mut detached_with_parent = false;
    for _ in 0..40 {
        if upstream.commands().iter().any(|c| {
            c.method == "Target.detachFromTarget"
                && c.params["sessionId"] == json!("S_CHILD_BLOCKED")
                && c.session_id.as_deref() == Some(sid_a.as_str())
        }) {
            detached_with_parent = true;
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    assert!(
        detached_with_parent,
        "child blocked session detach must carry parent top-level sessionId"
    );

    // 6. Removed targets are pruned on unfiltered Target.getTargets so later setDiscoverTargets
    // clients do not receive closed tabs.
    upstream.set_targets(vec![MockTarget {
        target_id: "T_SURVIVOR".into(),
        target_type: "page".into(),
        title: "Survivor".into(),
        url: "https://docs.example.com/alive".into(),
    }]);
    let _ = ws_send_recv(
        &mut client_a,
        json!({ "id": 6, "method": "Target.getTargets" }),
    )
    .await;
    let _ = ws_send_recv(
        &mut client_a,
        json!({ "id": 7, "method": "Target.setDiscoverTargets", "params": { "discover": true } }),
    )
    .await;
    client_b
        .send(Message::Text(
            json!({
                "id": 8,
                "method": "Target.setDiscoverTargets",
                "params": { "discover": true }
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let mut synthesized_ids = Vec::new();
    loop {
        let msg = ws_next_json(&mut client_b).await;
        if msg.get("method").and_then(Value::as_str) == Some("Target.targetCreated") {
            synthesized_ids.push(
                msg["params"]["targetInfo"]["targetId"]
                    .as_str()
                    .unwrap()
                    .to_string(),
            );
        } else if msg.get("id") == Some(&json!(8)) {
            break;
        }
    }
    assert_eq!(synthesized_ids, vec!["T_SURVIVOR"]);

    // 7. Bare LF/CR inside HTTP header value is rejected with 400 Bad Request.
    let port = server.port();
    let (bad_hdr_status, _) = raw_http_request(
        server.addr(),
        &format!(
            "GET /cdp-mux/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Test: foo\nbar\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(bad_hdr_status, 400);

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_relative_state_file_works_without_chmodding_cwd() {
    let bin = env!("CARGO_BIN_EXE_cdp-mux");
    let upstream = MockUpstream::start(default_targets(), false).await;
    let tmp_dir = std::env::temp_dir().join(format!(
        "cdp-mux-rel-state-{}",
        security::generate_token().unwrap()
    ));
    fs::create_dir_all(&tmp_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let mut child = Command::new(bin)
        .current_dir(&tmp_dir)
        .args([
            "--foreground",
            "--port",
            "0",
            "--chrome",
            &upstream.ws_url,
            "--state-file",
            "relative-state.json",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn cdp-mux with relative --state-file");

    let expected_state = tmp_dir.join("relative-state.json");
    let mut ready = false;
    for _ in 0..60 {
        if expected_state.exists() {
            ready = true;
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "relative --state-file must be created cleanly");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(&tmp_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(&expected_state).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o755, "working directory perms must stay intact");
        assert_eq!(file_mode, 0o600, "state file must still be 0600");
    }

    upstream.force_close();
    let _ = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap();
    assert!(!expected_state.exists());
    let _ = fs::remove_dir_all(&tmp_dir);
}
