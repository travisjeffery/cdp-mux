use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

/// Append-only JSONL audit logger recording metadata only (never typed input, params, or secrets).
#[derive(Debug)]
pub struct AuditLogger {
    file: Option<Mutex<File>>,
}

#[derive(Debug, Serialize)]
struct AuditEntry<'a> {
    timestamp: String,
    client: &'a str,
    method: &'a str,
    #[serde(rename = "targetId", skip_serializing_if = "Option::is_none")]
    target_id: Option<&'a str>,
    #[serde(rename = "sessionId", skip_serializing_if = "Option::is_none")]
    session_id: Option<&'a str>,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    err: Option<&'a str>,
}

impl AuditLogger {
    pub fn disabled() -> Self {
        Self { file: None }
    }

    pub fn open(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(path)?;
        Ok(Self {
            file: Some(Mutex::new(file)),
        })
    }

    pub fn log(
        &self,
        client: &str,
        method: &str,
        target_id: Option<&str>,
        session_id: Option<&str>,
        ok: bool,
        err: Option<&str>,
    ) {
        let Some(mutex) = &self.file else {
            return;
        };
        let sanitized_err = err.map(sanitize_error);
        let entry = AuditEntry {
            timestamp: format_utc_rfc3339(SystemTime::now()),
            client,
            method,
            target_id,
            session_id,
            ok,
            err: sanitized_err.as_deref(),
        };
        if let Ok(mut line) = serde_json::to_string(&entry) {
            line.push('\n');
            if let Ok(mut file) = mutex.lock() {
                let _ = file.write_all(line.as_bytes());
                let _ = file.flush();
            }
        }
    }
}

fn sanitize_error(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len().min(200));
    for ch in msg.chars() {
        if out.len() >= 200 {
            break;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Format a `SystemTime` as UTC RFC 3339 with millisecond precision (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
pub fn format_utc_rfc3339(time: SystemTime) -> String {
    let dur = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();

    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Howard Hinnant's algorithm converting days since 1970-01-01 to `(year, month, day)`.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn formats_known_utc_timestamps() {
        assert_eq!(format_utc_rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        // 2024-02-29T12:34:56.789Z (leap day)
        let t = UNIX_EPOCH + Duration::from_millis(1_709_210_096_789);
        assert_eq!(format_utc_rfc3339(t), "2024-02-29T12:34:56.789Z");
    }

    #[test]
    fn writes_metadata_only_jsonl() {
        let dir = std::env::temp_dir().join(format!(
            "cdp-mux-audit-test-{}",
            crate::security::generate_token().expect("rand")
        ));
        let path = dir.join("audit.jsonl");
        let logger = AuditLogger::open(&path).expect("open audit log");
        logger.log("c1", "Input.insertText", Some("T1"), Some("S1"), true, None);
        logger.log(
            "c2",
            "Target.attachToTarget",
            Some("T2"),
            None,
            false,
            Some("Target is blocked by URL filter"),
        );

        let content = fs::read_to_string(&path).expect("read audit log");
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);

        let first: serde_json::Value = serde_json::from_str(lines[0]).expect("json 1");
        assert_eq!(first["client"], "c1");
        assert_eq!(first["method"], "Input.insertText");
        assert_eq!(first["targetId"], "T1");
        assert_eq!(first["sessionId"], "S1");
        assert_eq!(first["ok"], true);
        assert!(first.get("err").is_none());
        assert!(first.get("params").is_none());

        let second: serde_json::Value = serde_json::from_str(lines[1]).expect("json 2");
        assert_eq!(second["ok"], false);
        assert_eq!(second["err"], "Target is blocked by URL filter");

        let _ = fs::remove_dir_all(&dir);
    }
}
