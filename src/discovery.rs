use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{connect_async_with_config, MaybeTlsStream, WebSocketStream};
use url::Url;

use crate::http::http_get;

pub const DEFAULT_FALLBACK_HTTP_URL: &str = "http://127.0.0.1:9222/json/version";
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CDP_MESSAGE_BYTES: usize = 128 * 1024 * 1024;

pub type UpstreamWsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Browser metadata exposed by `/json/version`.
#[derive(Debug, Clone, Default)]
pub struct BrowserVersionInfo {
    pub browser: String,
    pub protocol_version: String,
    pub user_agent: String,
    pub v8_version: String,
    pub webkit_version: String,
}

impl BrowserVersionInfo {
    pub fn from_cdp_get_version(v: &serde_json::Value) -> Self {
        let browser = v
            .get("product")
            .and_then(|x| x.as_str())
            .unwrap_or("cdp-mux")
            .to_string();
        let protocol_version = v
            .get("protocolVersion")
            .and_then(|x| x.as_str())
            .unwrap_or("1.3")
            .to_string();
        let user_agent = v
            .get("userAgent")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let v8_version = v
            .get("jsVersion")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let revision = v.get("revision").and_then(|x| x.as_str()).unwrap_or("");
        let webkit_version = if revision.is_empty() {
            String::new()
        } else {
            format!("537.36 ({revision})")
        };
        Self {
            browser,
            protocol_version,
            user_agent,
            v8_version,
            webkit_version,
        }
    }

    pub fn fallback() -> Self {
        Self {
            browser: format!("cdp-mux/{}", env!("CARGO_PKG_VERSION")),
            protocol_version: "1.3".into(),
            user_agent: String::new(),
            v8_version: String::new(),
            webkit_version: String::new(),
        }
    }

    pub fn to_json(&self, port: u16) -> serde_json::Value {
        serde_json::json!({
            "Browser": self.browser,
            "Protocol-Version": self.protocol_version,
            "User-Agent": self.user_agent,
            "V8-Version": self.v8_version,
            "WebKit-Version": self.webkit_version,
            "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/browser"),
        })
    }
}

#[derive(Debug, Deserialize)]
struct HttpVersionPayload {
    #[serde(rename = "Browser", default)]
    browser: String,
    #[serde(rename = "Protocol-Version", default)]
    protocol_version: String,
    #[serde(rename = "User-Agent", default)]
    user_agent: String,
    #[serde(rename = "V8-Version", default)]
    v8_version: String,
    #[serde(rename = "WebKit-Version", default)]
    webkit_version: String,
    #[serde(rename = "webSocketDebuggerUrl")]
    ws_url: String,
}

pub struct UpstreamConnection {
    pub ws: UpstreamWsStream,
    pub upstream_url: String,
    pub initial_version: Option<BrowserVersionInfo>,
}

#[derive(Debug)]
pub struct DiscoveryError {
    pub message: String,
}

impl DiscoveryError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DiscoveryError {}

/// Shared WebSocket configuration with generous message/frame limits for large CDP payloads.
pub fn cdp_ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_CDP_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_CDP_MESSAGE_BYTES))
}

/// Parse a Chromium/Brave `DevToolsActivePort` file into `ws://127.0.0.1:<port><ws_path>`.
pub fn parse_devtools_active_port(contents: &str) -> Result<String, DiscoveryError> {
    let mut lines = contents.lines().map(str::trim).filter(|l| !l.is_empty());
    let port_str = lines
        .next()
        .ok_or_else(|| DiscoveryError::new("DevToolsActivePort is empty"))?;
    let ws_path = lines
        .next()
        .ok_or_else(|| DiscoveryError::new("DevToolsActivePort is missing WebSocket path"))?;

    let port: u16 = port_str.parse().ok().filter(|&p| p > 0).ok_or_else(|| {
        DiscoveryError::new(format!("invalid port in DevToolsActivePort: {port_str}"))
    })?;
    if !ws_path.starts_with('/') || ws_path.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(DiscoveryError::new(format!(
            "invalid WebSocket path in DevToolsActivePort: {ws_path}"
        )));
    }
    Ok(format!("ws://127.0.0.1:{port}{ws_path}"))
}

const BROWSER_DIRS: &[&str] = &[
    "BraveSoftware/Brave-Browser",
    "google-chrome",
    "chromium",
    "microsoft-edge",
];

/// Return candidate `DevToolsActivePort` paths given configuration root directories.
pub fn candidate_active_port_paths(config_dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for root in config_dirs {
        for sub in BROWSER_DIRS {
            paths.push(root.join(sub).join("DevToolsActivePort"));
        }
    }
    paths
}

fn default_config_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            dirs.push(PathBuf::from(xdg));
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            let dot_config = PathBuf::from(&home).join(".config");
            if !dirs.contains(&dot_config) {
                dirs.push(dot_config);
            }
            #[cfg(target_os = "macos")]
            {
                let app_support = PathBuf::from(&home)
                    .join("Library")
                    .join("Application Support");
                if !dirs.contains(&app_support) {
                    dirs.push(app_support);
                }
            }
        }
    }
    dirs
}

/// Discover and connect to an upstream Chrome/Brave CDP WebSocket endpoint.
///
/// Order:
/// 1. Explicit `--chrome <http|ws URL>` if provided.
/// 2. `DevToolsActivePort` under `$XDG_CONFIG_HOME` / `~/.config` for Brave, Chrome, Chromium, Edge.
/// 3. Fallback `http://127.0.0.1:9222/json/version`.
pub async fn discover_and_connect(
    chrome_arg: Option<&str>,
    config_dirs_override: Option<Vec<PathBuf>>,
    fallback_http_url: &str,
) -> Result<UpstreamConnection, DiscoveryError> {
    if let Some(explicit) = chrome_arg {
        return connect_explicit(explicit).await;
    }

    let config_dirs = config_dirs_override.unwrap_or_else(default_config_dirs);
    let mut attempts = Vec::new();

    for path in candidate_active_port_paths(&config_dirs) {
        let Ok(contents) = fs::read_to_string(&path) else {
            continue;
        };
        let ws_url = match parse_devtools_active_port(&contents) {
            Ok(u) => u,
            Err(e) => {
                attempts.push(format!("{}: {e}", path.display()));
                continue;
            }
        };
        match connect_ws(&ws_url).await {
            Ok(ws) => {
                return Ok(UpstreamConnection {
                    ws,
                    upstream_url: ws_url,
                    initial_version: None,
                });
            }
            Err(e) => {
                attempts.push(format!("{} ({ws_url}): {e}", path.display()));
            }
        }
    }

    match connect_via_http_version(fallback_http_url).await {
        Ok(conn) => Ok(conn),
        Err(fallback_err) => {
            attempts.push(format!("{fallback_http_url}: {fallback_err}"));
            Err(DiscoveryError::new(format!(
                "failed to connect to upstream browser CDP endpoint; tried:\n  - {}",
                attempts.join("\n  - ")
            )))
        }
    }
}

async fn connect_explicit(raw: &str) -> Result<UpstreamConnection, DiscoveryError> {
    let parsed = Url::parse(raw)
        .map_err(|e| DiscoveryError::new(format!("invalid --chrome URL '{raw}': {e}")))?;
    match parsed.scheme() {
        "ws" => {
            let ws = connect_ws(raw).await?;
            Ok(UpstreamConnection {
                ws,
                upstream_url: raw.to_string(),
                initial_version: None,
            })
        }
        "http" => {
            let version_url = normalize_http_version_url(&parsed);
            connect_via_http_version(&version_url).await
        }
        other => Err(DiscoveryError::new(format!(
            "unsupported --chrome URL scheme '{other}' (expected http:// or ws://)"
        ))),
    }
}

fn normalize_http_version_url(parsed: &Url) -> String {
    if parsed.path() == "/" || parsed.path().is_empty() {
        let mut cloned = parsed.clone();
        cloned.set_path("/json/version");
        cloned.to_string()
    } else {
        parsed.to_string()
    }
}

async fn connect_via_http_version(version_url: &str) -> Result<UpstreamConnection, DiscoveryError> {
    let resp = http_get(version_url, &[], Duration::from_secs(5))
        .await
        .map_err(|e| DiscoveryError::new(format!("GET {version_url} failed: {e}")))?;
    if resp.status != 200 {
        return Err(DiscoveryError::new(format!(
            "GET {version_url} returned HTTP {}",
            resp.status
        )));
    }
    let payload: HttpVersionPayload = serde_json::from_slice(&resp.body)
        .map_err(|e| DiscoveryError::new(format!("invalid JSON from {version_url}: {e}")))?;
    if !payload.ws_url.starts_with("ws://") {
        return Err(DiscoveryError::new(format!(
            "unexpected webSocketDebuggerUrl from {version_url}: {}",
            payload.ws_url
        )));
    }
    let ws = connect_ws(&payload.ws_url).await?;
    let info = BrowserVersionInfo {
        browser: payload.browser,
        protocol_version: if payload.protocol_version.is_empty() {
            "1.3".into()
        } else {
            payload.protocol_version
        },
        user_agent: payload.user_agent,
        v8_version: payload.v8_version,
        webkit_version: payload.webkit_version,
    };
    Ok(UpstreamConnection {
        ws,
        upstream_url: payload.ws_url,
        initial_version: Some(info),
    })
}

async fn connect_ws(ws_url: &str) -> Result<UpstreamWsStream, DiscoveryError> {
    let (ws, _resp) = timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        connect_async_with_config(ws_url, Some(cdp_ws_config()), true),
    )
    .await
    .map_err(|_| DiscoveryError::new(format!("WebSocket connect to {ws_url} timed out")))?
    .map_err(|e| DiscoveryError::new(format!("WebSocket connect to {ws_url} failed: {e}")))?;
    Ok(ws)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_devtools_active_port_file() {
        let url = parse_devtools_active_port("41234\n/devtools/browser/abc-123\n")
            .expect("valid DevToolsActivePort");
        assert_eq!(url, "ws://127.0.0.1:41234/devtools/browser/abc-123");

        assert!(parse_devtools_active_port("").is_err());
        assert!(parse_devtools_active_port("9222\n").is_err());
        assert!(parse_devtools_active_port("0\n/devtools/browser/a").is_err());
        assert!(parse_devtools_active_port("abc\n/devtools/browser/a").is_err());
        assert!(parse_devtools_active_port("9222\ndevtools/no-slash").is_err());
    }

    #[test]
    fn lists_expected_browser_candidates_in_priority_order() {
        let paths = candidate_active_port_paths(&[PathBuf::from("/tmp/cfg")]);
        assert_eq!(
            paths,
            vec![
                PathBuf::from("/tmp/cfg/BraveSoftware/Brave-Browser/DevToolsActivePort"),
                PathBuf::from("/tmp/cfg/google-chrome/DevToolsActivePort"),
                PathBuf::from("/tmp/cfg/chromium/DevToolsActivePort"),
                PathBuf::from("/tmp/cfg/microsoft-edge/DevToolsActivePort"),
            ]
        );
    }

    #[test]
    fn normalizes_http_chrome_url() {
        let u1 = Url::parse("http://127.0.0.1:9222").unwrap();
        assert_eq!(
            normalize_http_version_url(&u1),
            "http://127.0.0.1:9222/json/version"
        );
        let u2 = Url::parse("http://127.0.0.1:9222/json/version").unwrap();
        assert_eq!(
            normalize_http_version_url(&u2),
            "http://127.0.0.1:9222/json/version"
        );
    }
}
