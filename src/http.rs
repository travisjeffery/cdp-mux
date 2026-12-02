use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use url::Url;

const MAX_REQUEST_HEADER_BYTES: usize = 16 * 1024;
const MAX_CLIENT_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub struct ParsedHttpRequest {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: Vec<(String, String)>,
    pub raw_bytes: Vec<u8>,
}

impl ParsedHttpRequest {
    pub fn is_websocket_upgrade(&self) -> bool {
        if !self.method.eq_ignore_ascii_case("GET") {
            return false;
        }
        let has_ws_upgrade = self.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("upgrade")
                && v.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
        });
        let has_conn_upgrade = self.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("connection")
                && v.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        });
        has_ws_upgrade && has_conn_upgrade
    }
}

#[derive(Debug)]
pub enum HttpReadError {
    Io(io::Error),
    Timeout,
    HeaderTooLarge,
    Malformed(&'static str),
    EmptyConnection,
}

impl From<io::Error> for HttpReadError {
    fn from(err: io::Error) -> Self {
        HttpReadError::Io(err)
    }
}

/// Read and parse an HTTP/1.x request head from `stream`, keeping all read bytes intact in
/// `raw_bytes` so a WebSocket upgrade can replay them via [`PrefixedStream`].
pub async fn read_http_request(stream: &mut TcpStream) -> Result<ParsedHttpRequest, HttpReadError> {
    let mut raw = Vec::with_capacity(1024);
    let mut buf = [0u8; 2048];
    let mut header_end: Option<usize> = None;

    let read_res = timeout(REQUEST_READ_TIMEOUT, async {
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                if raw.is_empty() {
                    return Err(HttpReadError::EmptyConnection);
                }
                return Err(HttpReadError::Malformed("unexpected EOF in HTTP headers"));
            }
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = find_header_end(&raw) {
                header_end = Some(pos);
                break;
            }
            if raw.len() > MAX_REQUEST_HEADER_BYTES {
                return Err(HttpReadError::HeaderTooLarge);
            }
        }
        Ok::<(), HttpReadError>(())
    })
    .await;

    match read_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(HttpReadError::Timeout),
    }

    let end = header_end.ok_or(HttpReadError::Malformed("missing header terminator"))?;
    if end > MAX_REQUEST_HEADER_BYTES {
        return Err(HttpReadError::HeaderTooLarge);
    }

    let head = std::str::from_utf8(&raw[..end])
        .map_err(|_| HttpReadError::Malformed("non-UTF-8 HTTP header"))?;
    let mut lines = head.split("\r\n");
    let request_line = lines
        .next()
        .ok_or(HttpReadError::Malformed("missing request line"))?;
    if request_line
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0)
    {
        return Err(HttpReadError::Malformed(
            "invalid control character in request line",
        ));
    }

    let mut parts = request_line.split(' ');
    let method = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(HttpReadError::Malformed("missing HTTP method"))?;
    let target = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(HttpReadError::Malformed("missing request target"))?;
    let version = parts
        .next()
        .ok_or(HttpReadError::Malformed("missing HTTP version"))?;
    if parts.next().is_some() {
        return Err(HttpReadError::Malformed("extra tokens in request line"));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HttpReadError::Malformed("unsupported HTTP version"));
    }
    if !target.starts_with('/') {
        return Err(HttpReadError::Malformed(
            "request target must be origin-form",
        ));
    }

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (target.to_string(), None),
    };

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(HttpReadError::Malformed("malformed HTTP header line"));
        };
        if name.is_empty()
            || name
                .bytes()
                .any(|b| b <= 0x20 || b >= 0x7f || b == b':' || b == b' ')
        {
            return Err(HttpReadError::Malformed("invalid HTTP header name"));
        }
        if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(HttpReadError::Malformed(
                "invalid control character in HTTP header value",
            ));
        }
        let value = value.trim_matches([' ', '\t']);
        headers.push((name.to_string(), value.to_string()));
    }

    Ok(ParsedHttpRequest {
        method: method.to_string(),
        path,
        query,
        headers,
        raw_bytes: raw,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Write an HTTP/1.1 response with `Connection: close` and `Cache-Control: no-store`.
pub async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> io::Result<()> {
    let mut resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        resp.push_str(k);
        resp.push_str(": ");
        resp.push_str(v);
        resp.push_str("\r\n");
    }
    resp.push_str("\r\n");

    stream.write_all(resp.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

pub async fn write_json_error(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    message: &str,
    extra_headers: &[(&str, &str)],
) -> io::Result<()> {
    let body = serde_json::json!({ "error": message }).to_string();
    write_http_response(
        stream,
        status,
        reason,
        "application/json; charset=utf-8",
        body.as_bytes(),
        extra_headers,
    )
    .await
}

/// Async stream wrapper that replays an already-read prefix before delegating reads to `inner`.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.pos += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Minimal HTTP/1.1 GET client over TCP (no TLS) for loopback discovery and status checks.
pub async fn http_get(
    url_str: &str,
    extra_headers: &[(&str, &str)],
    io_timeout: Duration,
) -> io::Result<HttpResponse> {
    let parsed = Url::parse(url_str)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid URL: {e}")))?;
    if parsed.scheme() != "http" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported HTTP scheme: {}", parsed.scheme()),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "URL missing host"))?;
    let port = parsed.port_or_known_default().unwrap_or(80);
    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };
    let host_header = if parsed.port().is_some() {
        format!("{host}:{port}")
    } else {
        host.to_string()
    };

    let connect_host = host.trim_start_matches('[').trim_end_matches(']');
    let mut stream = timeout(io_timeout, TcpStream::connect((connect_host, port)))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP connect timed out"))??;

    let mut req = format!(
        "GET {path_and_query} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Accept: application/json\r\n\
         Connection: close\r\n"
    );
    for (k, v) in extra_headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    timeout(io_timeout, async {
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP write timed out"))??;

    let resp = timeout(io_timeout, read_http_response(&mut stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP read timed out"))??;

    Ok(resp)
}

#[derive(Debug)]
struct ResponseHead {
    status: u16,
    is_chunked: bool,
    content_length: Option<usize>,
}

async fn read_http_response(stream: &mut TcpStream) -> io::Result<HttpResponse> {
    let mut raw = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        if raw.len() > MAX_REQUEST_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response headers exceeded size limit",
            ));
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF while reading HTTP response headers",
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
    };

    let head = parse_response_head(&raw[..header_end])?;
    let mut body_buf = raw[header_end + 4..].to_vec();

    if matches!(head.status, 100..=199 | 204 | 304) {
        return Ok(HttpResponse {
            status: head.status,
            body: Vec::new(),
        });
    }

    if head.is_chunked {
        let body = read_chunked_body(stream, &mut body_buf).await?;
        return Ok(HttpResponse {
            status: head.status,
            body,
        });
    }

    if let Some(len) = head.content_length {
        if len > MAX_CLIENT_RESPONSE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response exceeded size limit",
            ));
        }
        while body_buf.len() < len {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF before Content-Length bytes received",
                ));
            }
            let remaining = len - body_buf.len();
            body_buf.extend_from_slice(&chunk[..n.min(remaining)]);
        }
        body_buf.truncate(len);
        return Ok(HttpResponse {
            status: head.status,
            body: body_buf,
        });
    }

    // No Content-Length and not chunked: read until EOF.
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if body_buf.len() + n > MAX_CLIENT_RESPONSE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response exceeded size limit",
            ));
        }
        body_buf.extend_from_slice(&chunk[..n]);
    }
    Ok(HttpResponse {
        status: head.status,
        body: body_buf,
    })
}

fn parse_response_head(head_bytes: &[u8]) -> io::Result<ResponseHead> {
    let head = std::str::from_utf8(head_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 HTTP response"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status line"))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status code"))?
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status code"))?;

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let v = v.trim();
            if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                let len = v.parse::<usize>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length header")
                })?;
                if let Some(prev) = content_length {
                    if prev != len {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "conflicting Content-Length headers",
                        ));
                    }
                }
                content_length = Some(len);
            }
        }
    }

    Ok(ResponseHead {
        status,
        is_chunked,
        content_length,
    })
}

async fn read_chunked_body(stream: &mut TcpStream, buf: &mut Vec<u8>) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];

    loop {
        let crlf_pos = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() > MAX_REQUEST_HEADER_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "chunk size line exceeded limit",
                ));
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated chunked HTTP body",
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line = std::str::from_utf8(&buf[..crlf_pos])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid hex chunk size"))?;
        buf.drain(..crlf_pos + 2);

        if size == 0 {
            // Consume trailing headers (if any) terminated by an empty line (`\r\n`).
            loop {
                if buf.starts_with(b"\r\n") {
                    buf.drain(..2);
                    break;
                }
                if let Some(end) = find_header_end(buf) {
                    buf.drain(..end + 4);
                    break;
                }
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                if buf.len() + n > MAX_REQUEST_HEADER_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "chunked trailer exceeded limit",
                    ));
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            return Ok(out);
        }

        if out.len().saturating_add(size) > MAX_CLIENT_RESPONSE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP chunked response exceeded size limit",
            ));
        }

        let need = size + 2;
        while buf.len() < need {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated chunk payload",
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        }

        if &buf[size..size + 2] != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing CRLF after chunk payload",
            ));
        }
        out.extend_from_slice(&buf[..size]);
        buf.drain(..need);
    }
}

#[cfg(test)]
fn parse_http_response(raw: &[u8]) -> io::Result<HttpResponse> {
    let header_end = find_header_end(raw)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP response"))?;
    let head = parse_response_head(&raw[..header_end])?;
    let raw_body = &raw[header_end + 4..];
    let body = if head.is_chunked {
        decode_chunked(raw_body)?
    } else if let Some(len) = head.content_length {
        raw_body[..raw_body.len().min(len)].to_vec()
    } else {
        raw_body.to_vec()
    };

    Ok(HttpResponse {
        status: head.status,
        body,
    })
}

#[cfg(test)]
fn decode_chunked(mut input: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated chunked HTTP body",
            ));
        };
        let size_line = std::str::from_utf8(&input[..pos])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid hex chunk size"))?;
        input = &input[pos + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size + 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated chunk payload",
            ));
        }
        out.extend_from_slice(&input[..size]);
        if &input[size..size + 2] != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing CRLF after chunk payload",
            ));
        }
        input = &input[size + 2..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_chunked_response() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let resp = parse_http_response(raw).expect("parse chunked");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello world");
    }
}
