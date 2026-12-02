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

pub(crate) fn normalize_parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Atomically write the runtime state file with `0600` permissions from creation.
///
/// Missing parent directories are created with `0700` permissions. Existing parent directories are
/// only `chmod 0700` when `enforce_existing_dir_mode` is true (used for the default `cdp-mux`
/// subdirectory, never for shared/user directories like `/tmp`, `.`, or `$HOME`).
pub fn write_state_atomic(
    path: &Path,
    state: &RuntimeState,
    enforce_existing_dir_mode: bool,
) -> io::Result<()> {
    let parent = normalize_parent_dir(path);

    ensure_state_parent_dir(parent, enforce_existing_dir_mode)?;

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

fn ensure_state_parent_dir(dir: &Path, enforce_existing_dir_mode: bool) -> io::Result<()> {
    let existed = dir.exists();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !existed {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        } else if enforce_existing_dir_mode {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = enforce_existing_dir_mode;
        if !existed {
            fs::create_dir_all(dir)?;
        }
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

        write_state_atomic(&path, &state, true).expect("write state");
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

    #[test]
    fn custom_state_path_preserves_existing_parent_and_normalizes_empty_parent() {
        assert_eq!(normalize_parent_dir(Path::new("foo.json")), Path::new("."));
        assert_eq!(
            normalize_parent_dir(Path::new("/tmp/foo.json")),
            Path::new("/tmp")
        );

        let existing_dir = std::env::temp_dir().join(format!(
            "cdp-mux-existing-dir-{}",
            security::generate_token().expect("rand")
        ));
        fs::create_dir_all(&existing_dir).expect("create existing dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&existing_dir, fs::Permissions::from_mode(0o755))
                .expect("set 0755");
        }

        let state = RuntimeState {
            pid: 5150,
            port: 9333,
            http_url: "http://127.0.0.1:9333".into(),
            ws_url: "ws://127.0.0.1:9333/devtools/browser".into(),
            token: Some("tok".into()),
            upstream_url: "ws://127.0.0.1:9222/devtools/browser/abc".into(),
        };

        let custom_path = existing_dir.join("custom.json");
        write_state_atomic(&custom_path, &state, false).expect("write custom state");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&existing_dir)
                .expect("dir meta")
                .permissions()
                .mode()
                & 0o777;
            let file_mode = fs::metadata(&custom_path)
                .expect("file meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                dir_mode, 0o755,
                "existing custom parent directory permissions must not be modified"
            );
            assert_eq!(file_mode, 0o600);
        }

        if Path::new("/tmp").is_dir() {
            let tmp_direct = PathBuf::from(format!(
                "/tmp/cdp-mux-state-direct-{}.json",
                security::generate_token().expect("rand")
            ));
            write_state_atomic(&tmp_direct, &state, false).expect("write in /tmp without EPERM");
            assert_eq!(read_state(&tmp_direct).expect("read /tmp state"), state);
            let _ = fs::remove_file(&tmp_direct);
        }

        let _ = fs::remove_dir_all(&existing_dir);
    }
}
