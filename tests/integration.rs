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
        let (push_event_tx, push_event_rx) = mpsc::unbounded_channel::<Value>();
        let push_event_rx = Arc::new(tokio::sync::Mutex::new(push_event_rx));
        let (close_tx, close_rx) = oneshot::channel::<()>();
        let close_rx = Arc::new(tokio::sync::Mutex::new(Some(close_rx)));
        let ws_url_for_http = ws_url.clone();

        tokio::spawn(async move {
            let mut session_seq: u64 = 1;
            let mut ctx_seq: u64 = 1;
            let mut target_seq: u64 = 100;
            let targets_map: HashMap<String, MockTarget> = targets
                .into_iter()
                .map(|t| (t.target_id.clone(), t))
                .collect();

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
                                    let list: Vec<Value> = targets_map.values().map(MockTarget::to_json).collect();
                                    json!({
                                        "id": id,
                                        "result": { "targetInfos": list }
                                    })
                                }
                                "Target.attachToTarget" => {
                                    let tid = params["targetId"].as_str().unwrap_or("").to_string();
                                    let sid = format!("S{session_seq}");
                                    session_seq += 1;
                                    if emit_attached_before_response {
                                        let info = targets_map
                                            .get(&tid)
                                            .map(MockTarget::to_json)
                                            .unwrap_or_else(|| json!({
                                                "targetId": tid,
                                                "type": "page",
                                                "title": "",
                                                "url": "about:blank"
                                            }));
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
            push_event_tx,
            close_tx: Mutex::new(Some(close_tx)),
        }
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
