use std::path::PathBuf;
use std::process::{Command as ProcessCommand, ExitCode, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use tokio::time::sleep;

use cdp_mux::audit::AuditLogger;
use cdp_mux::cli::{Cli, Command, StartArgs, StatusArgs, StopArgs, TokenMode};
use cdp_mux::discovery::{discover_and_connect, DEFAULT_FALLBACK_HTTP_URL};
use cdp_mux::filter::UrlFilter;
use cdp_mux::http::http_get;
use cdp_mux::mux::MuxExitReason;
use cdp_mux::security;
use cdp_mux::server::{RunningServer, ServerConfig, StateFileConfig};
use cdp_mux::state::{
    default_state_path, is_pid_alive, looks_like_cdp_mux_process, read_state,
    remove_state_if_owned, send_sigterm, RuntimeState,
};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Some(Command::Start(args)) => run_start(args).await,
        None => run_start(cli.start).await,
        Some(Command::Status(args)) => run_status(args).await,
        Some(Command::Stop(args)) => run_stop(args).await,
    }
}

async fn run_start(args: StartArgs) -> ExitCode {
    let token_mode = match args.token_mode() {
        Ok(m) => m,
        Err(e) => {
            eprintln!("cdp-mux: {e}");
            return ExitCode::from(2);
        }
    };

    let url_filter = match UrlFilter::new(&args.include_url, &args.exclude_url) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("cdp-mux: invalid URL filter regex: {e}");
            return ExitCode::from(2);
        }
    };

    if args.daemon {
        return run_daemon(args).await;
    }

    let audit = match args.log.as_deref() {
        Some(path) => match AuditLogger::open(path) {
            Ok(logger) => Arc::new(logger),
            Err(e) => {
                eprintln!("cdp-mux: failed to open audit log {}: {e}", path.display());
                return ExitCode::from(1);
            }
        },
        None => Arc::new(AuditLogger::disabled()),
    };

    let token = match token_mode {
        TokenMode::Auto => match security::generate_token() {
            Ok(t) => Some(t),
            Err(e) => {
                eprintln!("cdp-mux: failed to generate random token: {e}");
                return ExitCode::from(1);
            }
        },
        TokenMode::Fixed(t) => Some(t),
        TokenMode::Disabled => None,
    };

    let upstream =
        match discover_and_connect(args.chrome.as_deref(), None, DEFAULT_FALLBACK_HTTP_URL).await {
            Ok(conn) => conn,
            Err(e) => {
                eprintln!("cdp-mux: {e}");
                return ExitCode::from(1);
            }
        };

    let state_cfg = match args.state_file {
        Some(path) => StateFileConfig::Path(path),
        None => StateFileConfig::Default,
    };

    let server = match RunningServer::start(
        upstream,
        ServerConfig {
            port: args.port,
            token,
            no_focus: args.no_focus,
            no_focus_emulation: args.no_focus_emulation,
            url_filter,
            audit,
            state_file: state_cfg,
        },
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "cdp-mux: failed to start server on 127.0.0.1:{}: {e}",
                args.port
            );
            return ExitCode::from(1);
        }
    };

    let state_display = server
        .state_file()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "none".into());
    eprintln!(
        "cdp-mux listening on {} (pid {}, upstream {}, auth {}, no-focus {}, state {})",
        server.addr(),
        std::process::id(),
        server.upstream_url(),
        if server.token().is_some() {
            "enabled"
        } else {
            "disabled"
        },
        args.no_focus,
        state_display,
    );

    let shutdown_trigger = server.shutdown_trigger();
    let mut server_wait = Box::pin(server.wait());

    let exit_reason = tokio::select! {
        reason = &mut server_wait => reason,
        _ = wait_for_termination_signal() => {
            let _ = shutdown_trigger.send(true);
            server_wait.await
        }
    };

    match exit_reason {
        MuxExitReason::ShutdownRequested => ExitCode::SUCCESS,
        MuxExitReason::UpstreamClosed => {
            eprintln!("cdp-mux: upstream browser connection closed; exiting");
            ExitCode::from(1)
        }
    }
}

async fn run_daemon(args: StartArgs) -> ExitCode {
    if args.port == 0 && args.state_file.is_none() {
        eprintln!("cdp-mux: --daemon with --port 0 requires --state-file");
        return ExitCode::from(2);
    }

    let state_path = match resolve_state_path(args.state_file.as_ref(), args.port) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cdp-mux: failed to resolve state file path: {e}");
            return ExitCode::from(1);
        }
    };

    // Refuse to clobber an already-running instance on the same state file.
    if let Ok(existing) = read_state(&state_path) {
        if probe_status(&existing).await.is_ok() {
            eprintln!(
                "cdp-mux: already running on {} (pid {})",
                existing.http_url, existing.pid
            );
            return ExitCode::from(1);
        }
    }

    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cdp-mux: failed to locate current executable: {e}");
            return ExitCode::from(1);
        }
    };

    let mut cmd = ProcessCommand::new(exe);
    cmd.arg("start")
        .arg("--foreground")
        .arg("--port")
        .arg(args.port.to_string())
        .arg("--state-file")
        .arg(&state_path);
    if let Some(ref chrome) = args.chrome {
        cmd.arg("--chrome").arg(chrome);
    }
    if args.no_token {
        cmd.arg("--no-token");
    } else if let Some(ref token) = args.token {
        cmd.arg("--token").arg(token);
    }
    if args.no_focus {
        cmd.arg("--no-focus");
    }
    if args.no_focus_emulation {
        cmd.arg("--no-focus-emulation");
    }
    for pattern in &args.exclude_url {
        cmd.arg("--exclude-url").arg(pattern);
    }
    for pattern in &args.include_url {
        cmd.arg("--include-url").arg(pattern);
    }
    if let Some(ref log_path) = args.log {
        cmd.arg("--log").arg(log_path);
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cdp-mux: failed to spawn background daemon: {e}");
            return ExitCode::from(1);
        }
    };
    let child_pid = child.id();

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            eprintln!(
                "cdp-mux: background daemon exited early with status {status} (run in foreground for details)"
            );
            return ExitCode::from(1);
        }
        if let Ok(state) = read_state(&state_path) {
            if state.pid == child_pid && probe_status(&state).await.is_ok() {
                println!(
                    "cdp-mux started (pid {}, http {}, ws {}, state {})",
                    state.pid,
                    state.http_url,
                    state.ws_url,
                    state_path.display()
                );
                return ExitCode::SUCCESS;
            }
        }
        if Instant::now() >= deadline {
            eprintln!("cdp-mux: timed out waiting for background daemon to become ready");
            let _ = send_sigterm(child_pid);
            return ExitCode::from(1);
        }
        sleep(Duration::from_millis(50)).await;
    }
}

async fn run_status(args: StatusArgs) -> ExitCode {
    let state_path = match resolve_state_path(args.state_file.as_ref(), args.port) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cdp-mux: {e}");
            return ExitCode::from(1);
        }
    };

    let state = match read_state(&state_path) {
        Ok(s) => s,
        Err(_) => {
            eprintln!(
                "cdp-mux is not running (no state file at {})",
                state_path.display()
            );
            return ExitCode::from(1);
        }
    };

    match probe_status(&state).await {
        Ok(status_json) => {
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&status_json).unwrap_or_default()
                );
            } else {
                println!("status: running");
                println!("pid: {}", status_json["pid"]);
                println!("http_url: {}", state.http_url);
                println!("ws_url: {}", state.ws_url);
                println!("upstream_url: {}", state.upstream_url);
                println!("auth_enabled: {}", status_json["auth_enabled"]);
                println!("no_focus: {}", status_json["no_focus"]);
                println!("clients_connected: {}", status_json["clients_connected"]);
                println!("active_sessions: {}", status_json["active_sessions"]);
                println!(
                    "active_browser_contexts: {}",
                    status_json["active_browser_contexts"]
                );
                println!("uptime_secs: {}", status_json["uptime_secs"]);
                println!("state_file: {}", state_path.display());
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!(
                "cdp-mux is not reachable at {} (pid {}, state {}): {e}",
                state.http_url,
                state.pid,
                state_path.display()
            );
            ExitCode::from(1)
        }
    }
}

async fn run_stop(args: StopArgs) -> ExitCode {
    let state_path = match resolve_state_path(args.state_file.as_ref(), args.port) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cdp-mux: {e}");
            return ExitCode::from(1);
        }
    };

    let state = match read_state(&state_path) {
        Ok(s) => s,
        Err(_) => {
            eprintln!(
                "cdp-mux is not running (no state file at {})",
                state_path.display()
            );
            return ExitCode::from(1);
        }
    };

    let verified_by_http = match probe_status(&state).await {
        Ok(val) => val.get("pid").and_then(|v| v.as_u64()) == Some(u64::from(state.pid)),
        Err(_) => false,
    };

    if !is_pid_alive(state.pid) {
        remove_state_if_owned(&state_path, state.pid);
        eprintln!(
            "cdp-mux is not running (removed stale state file for pid {})",
            state.pid
        );
        return ExitCode::from(1);
    }

    if !verified_by_http && !looks_like_cdp_mux_process(state.pid) {
        eprintln!(
            "cdp-mux: refusing to signal pid {} (does not appear to be cdp-mux)",
            state.pid
        );
        return ExitCode::from(1);
    }

    if let Err(e) = send_sigterm(state.pid) {
        eprintln!("cdp-mux: failed to stop pid {}: {e}", state.pid);
        return ExitCode::from(1);
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    while is_pid_alive(state.pid) {
        if Instant::now() >= deadline {
            eprintln!(
                "cdp-mux: timed out waiting for pid {} to exit after SIGTERM",
                state.pid
            );
            return ExitCode::from(1);
        }
        sleep(Duration::from_millis(50)).await;
    }

    remove_state_if_owned(&state_path, state.pid);
    println!("stopped cdp-mux (pid {})", state.pid);
    ExitCode::SUCCESS
}

fn resolve_state_path(override_path: Option<&PathBuf>, port: u16) -> std::io::Result<PathBuf> {
    match override_path {
        Some(p) => Ok(p.clone()),
        None => default_state_path(port),
    }
}

async fn probe_status(state: &RuntimeState) -> Result<serde_json::Value, String> {
    let url = format!("{}/cdp-mux/status", state.http_url.trim_end_matches('/'));
    let auth_header = state.token.as_ref().map(|t| format!("Bearer {t}"));
    let headers: Vec<(&str, &str)> = match auth_header.as_deref() {
        Some(v) => vec![("Authorization", v)],
        None => Vec::new(),
    };
    let resp = http_get(&url, &headers, Duration::from_secs(2))
        .await
        .map_err(|e| e.to_string())?;
    if resp.status != 200 {
        return Err(format!("HTTP {}", resp.status));
    }
    serde_json::from_slice(&resp.body).map_err(|e| e.to_string())
}

async fn wait_for_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm =
            signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
