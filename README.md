# cdp-mux

A lightweight, standalone localhost Chrome DevTools Protocol (CDP) multiplexer written in Rust.

`cdp-mux` holds a single upstream WebSocket connection to Brave, Chrome, Chromium, or Edge and multiplexes multiple concurrent CDP clients (`chrome-devtools-mcp`, Playwright, Puppeteer, custom scripts) through it—so you approve remote debugging once instead of answering repeated permission prompts or fighting over a single browser connection.

## Features

- **Single upstream connection, many concurrent clients:** Remaps JSON-RPC `id` values per client so concurrent callers never collide.
- **Flat `sessionId` isolation:** Tracks ownership of every attached target session (`Target.attachToTarget` with `flatten: true`) and routes session responses and events strictly to the owning client.
- **Safe disconnect cleanup:** Tracks per-client attached sessions and `Target.createBrowserContext` IDs, detaching sessions and disposing created browser contexts when a client disconnects while leaving default browser tabs intact.
- **`Browser.close` protection:** Intercepts `Browser.close` from downstream clients and returns `{}` locally so an exiting tool cannot quit your browser.
- **Focus protection (`--no-focus`):** Injects `background: true` into `Target.createTarget` (unless `newWindow: true`), answers `Target.activateTarget` and `Page.bringToFront` with `{}`, and optionally sends `Emulation.setFocusEmulationEnabled({ enabled: true })` to attached page sessions (disable with `--no-focus-emulation`).
- **URL allow/deny filtering:** Repeatable `--exclude-url <regex>` and `--include-url <regex>` filter targets from `/json/list`, `Target.getTargets`, target lifecycle events, `Target.attachToTarget`, and `/devtools/page/<targetId>`.
- **Hardened localhost security:** Binds strictly to `127.0.0.1`, validates loopback `Host` headers, rejects any request carrying an `Origin` header, and requires a per-run 256-bit random bearer token by default.
- **Discovery & status endpoints:** Serves `GET /json/version`, `GET /json/list` (synthesized from live `Target.getTargets`), and `GET /cdp-mux/status`.
- **Metadata-only audit log:** Optional `--log <path.jsonl>` writes timestamp, client, method, `targetId`, `sessionId`, and `ok`/`err` without ever logging request parameters or typed input.

## Installation

Build from source with a stable Rust toolchain (1.85+):

```bash
cargo install --path .
```

Or build a release binary directly:

```bash
cargo build --release
# binary at ./target/release/cdp-mux
```

## Quickstart

### 1. Enable remote debugging in your browser

- **Brave:** Open `brave://inspect/#remote-debugging` and enable remote debugging.
- **Chrome / Chromium:** Open `chrome://inspect/#remote-debugging` (or launch with `--remote-debugging-port=9222`).

By default, `cdp-mux` discovers the browser automatically by checking `DevToolsActivePort` under `$XDG_CONFIG_HOME` / `~/.config` for:

1. `BraveSoftware/Brave-Browser/DevToolsActivePort`
2. `google-chrome/DevToolsActivePort`
3. `chromium/DevToolsActivePort`
4. `microsoft-edge/DevToolsActivePort`

and falls back to `http://127.0.0.1:9222/json/version`. You can also specify `--chrome http://127.0.0.1:9222` or `--chrome ws://127.0.0.1:<port>/devtools/browser/<id>` explicitly.

### 2. Start `cdp-mux`

```bash
# Foreground (default; ideal for terminals and systemd)
cdp-mux --no-focus \
  --exclude-url 'mail\.google\.com' \
  --exclude-url 'accounts\.google\.com'

# Or start detached in the background
cdp-mux start --daemon --no-focus
cdp-mux status
cdp-mux stop
```

On startup, `cdp-mux` writes an atomic `0600` runtime state file to `$XDG_RUNTIME_DIR/cdp-mux/<port>.json` (falling back to `~/.cache/cdp-mux/<port>.json` in a `0700` directory):

```json
{
  "pid": 12345,
  "port": 9333,
  "http_url": "http://127.0.0.1:9333",
  "ws_url": "ws://127.0.0.1:9333/devtools/browser",
  "token": "<64-hex-char-random-token>",
  "upstream_url": "ws://127.0.0.1:43210/devtools/browser/..."
}
```

### 3. Connect CDP clients

Read the WebSocket URL and token from the state file:

```bash
STATE="${XDG_RUNTIME_DIR:-$HOME/.cache}/cdp-mux/9333.json"
WS_URL="$(jq -r '.ws_url' "$STATE")"
TOKEN="$(jq -r '.token' "$STATE")"
```

#### `chrome-devtools-mcp`

```bash
npx -y chrome-devtools-mcp --wsEndpoint "${WS_URL}?token=${TOKEN}"
```

#### Playwright

```js
import { chromium } from 'playwright';

const browser = await chromium.connectOverCDP(
  `ws://127.0.0.1:9333/devtools/browser?token=${process.env.CDP_MUX_TOKEN}`
);
```

Or using the `Authorization` header against the HTTP endpoint:

```js
const browser = await chromium.connectOverCDP('http://127.0.0.1:9333', {
  headers: { Authorization: `Bearer ${process.env.CDP_MUX_TOKEN}` },
});
```

#### Puppeteer

```js
import puppeteer from 'puppeteer-core';

const browser = await puppeteer.connect({
  browserWSEndpoint: `ws://127.0.0.1:9333/devtools/browser?token=${process.env.CDP_MUX_TOKEN}`,
});
```

## CLI Reference

```text
cdp-mux [start] [OPTIONS]
cdp-mux status [--port <PORT>] [--state-file <PATH>] [--json]
cdp-mux stop   [--port <PORT>] [--state-file <PATH>]
```

| Flag | Default | Description |
| --- | --- | --- |
| `-p, --port <PORT>` | `9333` | Loopback port on `127.0.0.1` |
| `--chrome <URL>` | auto-discover | Explicit upstream `http://` or `ws://` CDP URL |
| `--token <auto\|TOKEN>` | `auto` | Per-run random 256-bit token (`auto`) or fixed bearer token |
| `--no-token` | off | Explicitly disable bearer token authentication |
| `--no-focus` | off | Prevent clients from stealing window or tab focus |
| `--no-focus-emulation` | off | Skip `Emulation.setFocusEmulationEnabled` when `--no-focus` is enabled |
| `--exclude-url <REGEX>` | none | Repeatable regex excluding matching target URLs |
| `--include-url <REGEX>` | none | Repeatable regex restricting targets to matching URLs |
| `--log <PATH>` | none | Append-only `0600` JSONL metadata audit log |
| `--state-file <PATH>` | XDG default | Override runtime state JSON path |
| `--foreground` | on | Run in the foreground (default) |
| `-d, --daemon` | off | Detach into the background and exit once listening |

## HTTP & WebSocket Endpoints

All endpoints enforce loopback `Host`, reject any `Origin` header, and require the bearer token (unless `--no-token` is set):

- `GET /json/version` — Browser version metadata and multiplexed `webSocketDebuggerUrl`
- `GET /json/list` (alias `GET /json`) — Filtered live target list synthesized from `Target.getTargets`
- `GET /cdp-mux/status` — Live multiplexer metrics (`pid`, `port`, `clients_connected`, `active_sessions`, `active_browser_contexts`, `uptime_secs`)
- `WS /` or `WS /devtools/browser` — Multiplexed browser-level CDP WebSocket
- `WS /devtools/page/<targetId>` — Target-scoped CDP WebSocket backed by an isolated flat session

## Systemd User Service

`cdp-mux` exits non-zero whenever the upstream browser connection closes, so systemd can restart it automatically once the browser comes back:

```ini
# ~/.config/systemd/user/cdp-mux.service
[Unit]
Description=Localhost Chrome DevTools Protocol Multiplexer
After=graphical-session.target

[Service]
Type=simple
ExecStart=%h/.cargo/bin/cdp-mux --foreground --port 9333 --no-focus
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
```

Enable and start it with:

```bash
systemctl --user daemon-reload
systemctl --user enable --now cdp-mux.service
```

## Security Model

Browser DevTools sockets grant full control over open tabs, cookies, and page execution. `cdp-mux` applies defense-in-depth by default:

1. **Loopback-only listener:** Always binds `127.0.0.1:<port>` (never `0.0.0.0`).
2. **Strict `Host` header allowlist:** Only `localhost`, `127.0.0.1`, and `[::1]` (with optional valid port) are accepted; all other or duplicate `Host` headers receive `421 Misdirected Request` to block DNS rebinding.
3. **Unconditional `Origin` rejection:** Any HTTP or WebSocket upgrade request carrying an `Origin` header receives `403 Forbidden`, preventing cross-site requests from web pages in your browser.
4. **Per-run CSPRNG bearer token:** Enabled by default using OS randomness (`getrandom`, 256 bits) and validated in constant time via `?token=...`, `Authorization: Bearer ...`, or `x-cdp-mux-token`. Disable only explicitly with `--no-token`.
5. **Private runtime files:** The runtime state file and optional audit log are created atomically with `0600` permissions (inside a `0700` directory). The token is never printed to logs or returned by `/cdp-mux/status`.
6. **Target isolation & URL filtering:** Clients cannot send commands to, detach, or dispose another client's sessions or browser contexts, and `--exclude-url` / `--include-url` re-check live target URLs before allowing attachment.
7. **Privacy-preserving audit logs:** `--log` records only `timestamp`, `client`, `method`, `targetId`, `sessionId`, `ok`, and `err`—never request parameters, form input, cookies, or tokens.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

MIT — see [LICENSE](LICENSE).
