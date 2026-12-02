use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::security;

/// Runtime state written atomically with `0600` permissions while `cdp-mux` is running.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeState {
    pub pid: u32,
    pub port: u16,
    pub http_url: String,
    pub ws_url: String,
    pub token: Option<String>,
    pub upstream_url: String,
}

/// Resolve the default state file path:
/// `$XDG_RUNTIME_DIR/cdp-mux/<port>.json`, falling back to `$HOME/.cache/cdp-mux/<port>.json`.
pub fn default_state_path(port: u16) -> io::Result<PathBuf> {
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        if !dir.is_empty() {
            return Ok(PathBuf::from(dir)
                .join("cdp-mux")
                .join(format!("{port}.json")));
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            return Ok(PathBuf::from(home)
                .join(".cache")
                .join("cdp-mux")
                .join(format!("{port}.json")));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "neither XDG_RUNTIME_DIR nor HOME is set",
    ))
}

/// Atomically write the runtime state file (`0700` parent directory, `0600` file from creation).
pub fn write_state_atomic(path: &Path, state: &RuntimeState) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "state path has no parent directory",
        )
    })?;

    ensure_private_dir(parent)?;

    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes)
        .map_err(|e| io::Error::other(format!("getrandom failed: {e}")))?;
    let suffix = security::hex_encode(&rand_bytes);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("state.json");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{suffix}", state.pid));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut body = serde_json::to_vec_pretty(state)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    body.push(b'\n');

    let write_res = (|| -> io::Result<()> {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(&body)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
    }
    Ok(())
}

pub fn read_state(path: &Path) -> io::Result<RuntimeState> {
    let raw = fs::read(path)?;
    serde_json::from_slice(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Remove the runtime state file only if it still belongs to `pid`.
pub fn remove_state_if_owned(path: &Path, pid: u32) {
    if let Ok(state) = read_state(path) {
        if state.pid == pid {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(unix)]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` only checks process existence/permission without sending a signal.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(not(unix))]
pub fn is_pid_alive(_pid: u32) -> bool {
    false
}

/// Best-effort check on Linux whether `/proc/<pid>/cmdline` belongs to `cdp-mux`.
/// Returns `true` on platforms without `/proc` or when verified to be `cdp-mux`.
pub fn looks_like_cdp_mux_process(pid: u32) -> bool {
    let proc_cmdline = PathBuf::from(format!("/proc/{pid}/cmdline"));
    if let Ok(bytes) = fs::read(&proc_cmdline) {
        let text = String::from_utf8_lossy(&bytes);
        return text.contains("cdp-mux");
    }
    !Path::new("/proc").exists()
}

#[cfg(unix)]
pub fn send_sigterm(pid: u32) -> io::Result<()> {
    if pid == 0 || pid > i32::MAX as u32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid pid {pid}"),
        ));
    }
    // SAFETY: `pid` is validated to be positive and within `pid_t` bounds.
    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(unix))]
pub fn send_sigterm(_pid: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "SIGTERM is only supported on Unix platforms",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_state_write_sets_private_permissions_and_cleans_up() {
        let root = std::env::temp_dir().join(format!(
            "cdp-mux-state-test-{}",
            security::generate_token().expect("rand")
        ));
        let dir = root.join("cdp-mux");
        let path = dir.join("9333.json");

        let state = RuntimeState {
            pid: 424242,
            port: 9333,
            http_url: "http://127.0.0.1:9333".into(),
            ws_url: "ws://127.0.0.1:9333/devtools/browser".into(),
            token: Some("tok123".into()),
            upstream_url: "ws://127.0.0.1:9222/devtools/browser/abc".into(),
        };

        write_state_atomic(&path, &state).expect("write state");
        let loaded = read_state(&path).expect("read state");
        assert_eq!(loaded, state);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&dir).expect("dir meta").permissions().mode() & 0o777;
            let file_mode = fs::metadata(&path).expect("file meta").permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        // Wrong PID must not remove the file.
        remove_state_if_owned(&path, 999999);
        assert!(path.exists());

        // Matching PID removes the file.
        remove_state_if_owned(&path, 424242);
        assert!(!path.exists());

        let _ = fs::remove_dir_all(&root);
    }
}
