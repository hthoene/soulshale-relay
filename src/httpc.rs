//! A small HTTP/1.1 client for the name check service and the route table of the hosting
//! panel: one request per connection, plain or TLS (web PKI), the answer read to its end (at
//! most 256 KiB, or the limit the caller gives).

use std::fmt::Write as _;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{self, ClientConfig};

/// Largest answer read.
const MAX_ANSWER: usize = 256 * 1024;

/// An `http://` or `https://` URL split into its parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    /// TLS.
    pub tls: bool,
    /// Host name or address (no brackets).
    pub host: String,
    /// Port.
    pub port: u16,
    /// Path and query.
    pub path: String,
}

impl Url {
    /// Parses a URL; `None` for anything else.
    pub fn parse(url: &str) -> Option<Self> {
        let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else {
            (false, url.strip_prefix("http://")?)
        };
        let (authority, path) = rest.find('/').map_or((rest, "/"), |i| rest.split_at(i));
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.ends_with(']') || authority.starts_with('[') => {
                match p.parse::<u16>() {
                    Ok(p) => (h, p),
                    Err(_) => (authority, if tls { 443 } else { 80 }),
                }
            }
            _ => (authority, if tls { 443 } else { 80 }),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() || host.contains(['@', ' ', '/']) {
            return None;
        }
        Some(Self {
            tls,
            host: host.to_owned(),
            port,
            path: path.to_owned(),
        })
    }
}

fn client_config() -> Arc<ClientConfig> {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = ClientConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .map_or_else(
            |_| {
                ClientConfig::builder()
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth()
            },
            |b| b.with_root_certificates(roots).with_no_client_auth(),
        );
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// POSTs a JSON body; returns the status code and the answer's body. The caller sets the
/// timeout.
pub async fn post_json(
    url: &Url,
    bearer: Option<&str>,
    body: &str,
) -> std::io::Result<(u16, Vec<u8>)> {
    request("POST", url, bearer, body, MAX_ANSWER).await
}

/// GETs a URL; returns the status code and the answer's body (at most `max` bytes). The caller
/// sets the timeout.
pub async fn get(url: &Url, bearer: Option<&str>, max: usize) -> std::io::Result<(u16, Vec<u8>)> {
    request("GET", url, bearer, "", max).await
}

async fn request(
    method: &str,
    url: &Url,
    bearer: Option<&str>,
    body: &str,
    max: usize,
) -> std::io::Result<(u16, Vec<u8>)> {
    let socket = TcpStream::connect((url.host.as_str(), url.port)).await?;
    let _ = socket.set_nodelay(true);
    let host = if url.port == if url.tls { 443 } else { 80 } {
        url.host.clone()
    } else {
        format!("{}:{}", url.host, url.port)
    };
    let mut request = format!(
        "{method} {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: soulshale-relay/{}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        url.path,
        env!("CARGO_PKG_VERSION"),
        body.len()
    );
    if let Some(token) = bearer {
        let _ = write!(request, "Authorization: Bearer {token}\r\n");
    }
    request.push_str("\r\n");
    request.push_str(body);
    if url.tls {
        let name = ServerName::try_from(url.host.clone())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let tls = tokio_rustls::TlsConnector::from(client_config())
            .connect(name, socket)
            .await?;
        exchange(tls, request.as_bytes(), max).await
    } else {
        exchange(socket, request.as_bytes(), max).await
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut s: S,
    request: &[u8],
    max: usize,
) -> std::io::Result<(u16, Vec<u8>)> {
    s.write_all(request).await?;
    s.flush().await?;
    let mut answer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    loop {
        match s.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                answer.extend_from_slice(chunk.get(..n).unwrap_or_default());
                if answer.len() > max {
                    return Err(std::io::Error::other("answer too large"));
                }
            }
            // A server that closes without a TLS close_notify still sent everything.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !answer.is_empty() => break,
            Err(e) => return Err(e),
        }
    }
    parse_response(&answer).ok_or_else(|| std::io::Error::other("not an HTTP answer"))
}

/// Status and body of a complete answer (`Content-Length`, chunked or until the end).
pub fn parse_response(answer: &[u8]) -> Option<(u16, Vec<u8>)> {
    let split = answer.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(answer.get(..split)?).ok()?;
    let body = answer.get(split + 4..)?;
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next()?.split(' ').nth(1)?.parse().ok()?;
    let mut chunked = false;
    let mut length = None;
    for line in lines {
        let (k, v) = line.split_once(':')?;
        let v = v.trim();
        if k.eq_ignore_ascii_case("transfer-encoding") && v.eq_ignore_ascii_case("chunked") {
            chunked = true;
        } else if k.eq_ignore_ascii_case("content-length") {
            length = v.parse::<usize>().ok();
        }
    }
    if chunked {
        let mut out = Vec::new();
        let mut rest = body;
        loop {
            let eol = rest.windows(2).position(|w| w == b"\r\n")?;
            let size = std::str::from_utf8(rest.get(..eol)?).ok()?;
            let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
            rest = rest.get(eol + 2..)?;
            if size == 0 {
                return Some((status, out));
            }
            out.extend_from_slice(rest.get(..size)?);
            rest = rest.get(size + 2..)?;
        }
    }
    let body = match length {
        Some(n) => body.get(..n)?,
        None => body,
    };
    Some((status, body.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_and_answers() {
        assert_eq!(
            Url::parse("https://api.example.org/v1/x"),
            Some(Url {
                tls: true,
                host: "api.example.org".into(),
                port: 443,
                path: "/v1/x".into()
            })
        );
        let u = Url::parse("http://127.0.0.1:8080").unwrap();
        assert_eq!((u.port, u.path.as_str()), (8080, "/"));
        assert_eq!(Url::parse("[::1]:80"), None);
        assert_eq!(
            Url::parse("http://[::1]:81/a").map(|u| (u.host, u.port)),
            Some(("::1".into(), 81))
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhiXX"),
            Some((200, b"hi".to_vec()))
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n1\r\n!\r\n0\r\n\r\n"),
            Some((200, b"hi!".to_vec()))
        );
    }
}
