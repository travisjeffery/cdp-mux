use std::fmt;
use std::hint::black_box;
use std::io;

/// Generate a cryptographically random 256-bit bearer token encoded as 64 lowercase hex chars.
pub fn generate_token() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(format!("getrandom failed: {e}")))?;
    Ok(hex_encode(&bytes))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Constant-time byte slice equality check.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    black_box(diff) == 0
}

/// Validate that a `Host` header strictly targets a loopback address (`localhost`, `127.0.0.1`,
/// or `[::1]`) with an optional valid port (`1..=65535`).
pub fn is_valid_loopback_host(host: &str) -> bool {
    let host = host.trim_matches([' ', '\t']);
    if host.is_empty() {
        return false;
    }

    if let Some(rest) = host.strip_prefix('[') {
        let Some((addr, after_bracket)) = rest.split_once(']') else {
            return false;
        };
        if addr != "::1" {
            return false;
        }
        if after_bracket.is_empty() {
            return true;
        }
        let Some(port_str) = after_bracket.strip_prefix(':') else {
            return false;
        };
        return is_valid_port(port_str);
    }

    let (name, port) = match host.split_once(':') {
        Some((n, p)) => {
            // Reject multiple colons (e.g. unbracketed IPv6).
            if p.contains(':') {
                return false;
            }
            (n, Some(p))
        }
        None => (host, None),
    };

    let valid_name = name.eq_ignore_ascii_case("localhost") || name == "127.0.0.1";
    if !valid_name {
        return false;
    }

    match port {
        Some(p) => is_valid_port(p),
        None => true,
    }
}

fn is_valid_port(port_str: &str) -> bool {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(port_str.parse::<u16>(), Ok(p) if p > 0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityError {
    MissingOrInvalidHost,
    OriginNotAllowed,
    Unauthorized,
}

impl SecurityError {
    pub fn status_code(&self) -> u16 {
        match self {
            SecurityError::MissingOrInvalidHost => 421,
            SecurityError::OriginNotAllowed => 403,
            SecurityError::Unauthorized => 401,
        }
    }

    pub fn reason_phrase(&self) -> &'static str {
        match self {
            SecurityError::MissingOrInvalidHost => "Misdirected Request",
            SecurityError::OriginNotAllowed => "Forbidden",
            SecurityError::Unauthorized => "Unauthorized",
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            SecurityError::MissingOrInvalidHost => "non-loopback or missing Host header",
            SecurityError::OriginNotAllowed => "Origin header is not allowed",
            SecurityError::Unauthorized => "missing or invalid bearer token",
        }
    }
}

impl fmt::Display for SecurityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for SecurityError {}

/// Validate `Host`, `Origin`, and bearer token on an incoming HTTP or WebSocket upgrade request.
pub fn validate_request(
    expected_token: Option<&str>,
    query: Option<&str>,
    headers: &[(String, String)],
) -> Result<(), SecurityError> {
    // 1. Strict single loopback Host header.
    let mut host_value: Option<&str> = None;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host") {
            if host_value.is_some() {
                return Err(SecurityError::MissingOrInvalidHost);
            }
            host_value = Some(v.as_str());
        }
    }
    match host_value {
        Some(h) if is_valid_loopback_host(h) => {}
        _ => return Err(SecurityError::MissingOrInvalidHost),
    }

    // 2. Reject any request carrying an Origin header.
    if headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("origin"))
    {
        return Err(SecurityError::OriginNotAllowed);
    }

    // 3. Validate bearer token when enabled.
    let Some(expected) = expected_token else {
        return Ok(());
    };

    let mut saw_any = false;
    let expected_bytes = expected.as_bytes();

    if let Some(q) = query {
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            if k == "token" {
                saw_any = true;
                if !constant_time_eq(v.as_bytes(), expected_bytes) {
                    return Err(SecurityError::Unauthorized);
                }
            }
        }
    }

    for (k, v) in headers {
        if k.eq_ignore_ascii_case("authorization") {
            saw_any = true;
            let trimmed = v.trim_matches([' ', '\t']);
            let Some(rest) = strip_bearer_prefix(trimmed) else {
                return Err(SecurityError::Unauthorized);
            };
            let candidate = rest.trim_matches([' ', '\t']);
            if candidate.is_empty() || !constant_time_eq(candidate.as_bytes(), expected_bytes) {
                return Err(SecurityError::Unauthorized);
            }
        } else if k.eq_ignore_ascii_case("x-cdp-mux-token") {
            saw_any = true;
            let candidate = v.trim_matches([' ', '\t']);
            if candidate.is_empty() || !constant_time_eq(candidate.as_bytes(), expected_bytes) {
                return Err(SecurityError::Unauthorized);
            }
        }
    }

    if saw_any {
        Ok(())
    } else {
        Err(SecurityError::Unauthorized)
    }
}

fn strip_bearer_prefix(value: &str) -> Option<&str> {
    let prefix = value.get(..6)?;
    if !prefix.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let rest = &value[6..];
    if rest.starts_with(' ') || rest.starts_with('\t') {
        Some(rest)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_distinct_64_hex_tokens() {
        let a = generate_token().expect("token a");
        let b = generate_token().expect("token b");
        assert_eq!(a.len(), 64);
        assert_eq!(b.len(), 64);
        assert_ne!(a, b);
        assert!(a.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
    }

    #[test]
    fn loopback_host_validation() {
        for valid in [
            "localhost",
            "LOCALHOST",
            "localhost:9333",
            "127.0.0.1",
            "127.0.0.1:9333",
            "[::1]",
            "[::1]:9333",
            " 127.0.0.1:1 ",
            "[::1]:65535",
        ] {
            assert!(
                is_valid_loopback_host(valid),
                "expected valid loopback host: {valid}"
            );
        }

        for invalid in [
            "",
            "evil.com",
            "evil.com:9333",
            "localhost.evil.com",
            "127.0.0.1.evil.com",
            "127.0.0.2",
            "0.0.0.0:9333",
            "::1",
            "[::1]:",
            "[::1]:0",
            "[::1]:70000",
            "localhost:",
            "localhost:0",
            "localhost:+9333",
            "localhost:9333:9333",
            "[::2]:9333",
            "localhost.",
        ] {
            assert!(
                !is_valid_loopback_host(invalid),
                "expected rejected host: {invalid}"
            );
        }
    }

    #[test]
    fn request_validation_enforces_host_origin_and_token() {
        let tok = "secret123";
        let ok_headers = vec![("Host".into(), "127.0.0.1:9333".into())];

        // Missing token -> 401
        assert_eq!(
            validate_request(Some(tok), None, &ok_headers),
            Err(SecurityError::Unauthorized)
        );

        // Query param token -> ok
        assert_eq!(
            validate_request(Some(tok), Some("token=secret123"), &ok_headers),
            Ok(())
        );

        // Authorization Bearer -> ok (case-insensitive scheme)
        let bearer_headers = vec![
            ("Host".into(), "localhost:9333".into()),
            ("Authorization".into(), "bearer secret123".into()),
        ];
        assert_eq!(validate_request(Some(tok), None, &bearer_headers), Ok(()));

        // x-cdp-mux-token -> ok
        let custom_headers = vec![
            ("Host".into(), "[::1]:9333".into()),
            ("X-CDP-Mux-Token".into(), "secret123".into()),
        ];
        assert_eq!(validate_request(Some(tok), None, &custom_headers), Ok(()));

        // Conflicting tokens -> 401
        assert_eq!(
            validate_request(Some(tok), Some("token=wrong"), &custom_headers),
            Err(SecurityError::Unauthorized)
        );

        // Origin present -> 403 even with valid token
        let origin_headers = vec![
            ("Host".into(), "127.0.0.1:9333".into()),
            ("Origin".into(), "http://localhost:3000".into()),
            ("X-CDP-Mux-Token".into(), "secret123".into()),
        ];
        assert_eq!(
            validate_request(Some(tok), None, &origin_headers),
            Err(SecurityError::OriginNotAllowed)
        );

        // Bad Host -> 421
        let bad_host = vec![
            ("Host".into(), "attacker.example:9333".into()),
            ("X-CDP-Mux-Token".into(), "secret123".into()),
        ];
        assert_eq!(
            validate_request(Some(tok), None, &bad_host),
            Err(SecurityError::MissingOrInvalidHost)
        );

        // Duplicate Host -> 421
        let dup_host = vec![
            ("Host".into(), "127.0.0.1:9333".into()),
            ("Host".into(), "localhost:9333".into()),
        ];
        assert_eq!(
            validate_request(None, None, &dup_host),
            Err(SecurityError::MissingOrInvalidHost)
        );

        // --no-token allows missing token when Host/Origin pass
        assert_eq!(validate_request(None, None, &ok_headers), Ok(()));
    }
}
