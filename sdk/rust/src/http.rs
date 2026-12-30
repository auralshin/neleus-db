//! Minimal blocking HTTP/1.1 client: `http://`, and with the `tls` feature
//! `https://` (TLS 1.3) on the same socket.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::Error;

const MAX_RESPONSE: u64 = 4 * 1024 * 1024 * 1024;

pub(crate) struct Http {
    base: String,
    token: Option<String>,
    timeout: Duration,
    #[cfg(feature = "tls")]
    extra_roots: rustls::RootCertStore,
    // Built on the first https request: reading the system store is slow.
    #[cfg(feature = "tls")]
    tls_config: std::sync::OnceLock<Result<std::sync::Arc<rustls::ClientConfig>, String>>,
}

impl Http {
    pub(crate) fn new(base: &str, token: Option<String>, timeout: Duration) -> Self {
        Self {
            base: base.trim_end_matches('/').to_string(),
            token,
            timeout,
            #[cfg(feature = "tls")]
            extra_roots: rustls::RootCertStore::empty(),
            #[cfg(feature = "tls")]
            tls_config: std::sync::OnceLock::new(),
        }
    }

    pub(crate) fn request(
        &self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        self.send(method, path, content_type, body, None)
    }

    pub(crate) fn send(
        &self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: Option<&[u8]>,
        head: Option<&str>,
    ) -> Result<Vec<u8>, Error> {
        let (tls, rest) = match self.base.strip_prefix("https://") {
            Some(rest) => (true, rest),
            None => (
                false,
                self.base.strip_prefix("http://").ok_or_else(|| {
                    Error::Url("only http:// and https:// URLs are supported".into())
                })?,
            ),
        };
        if tls && cfg!(not(feature = "tls")) {
            return Err(Error::Url(
                "https:// URLs need the `tls` feature of neleus-client".into(),
            ));
        }
        // Either would end the request line or a header early and start another.
        let sent = [Some(path), head, self.token.as_deref()];
        if sent.iter().flatten().any(|v| v.contains(['\r', '\n'])) {
            return Err(Error::Protocol(
                "the request path, head or token holds a line break".into(),
            ));
        }
        let (host_port, prefix) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let addr = with_port(host_port, if tls { 443 } else { 80 });

        let stream = connect(&addr, self.timeout).map_err(|e| Error::Io(e.to_string()))?;
        stream.set_read_timeout(Some(self.timeout)).ok();
        stream.set_write_timeout(Some(self.timeout)).ok();

        let mut req = format!(
            "{method} {prefix}{path} HTTP/1.1\r\nhost: {host_port}\r\nconnection: close\r\n"
        );
        if let Some(token) = &self.token {
            req.push_str(&format!("authorization: Bearer {token}\r\n"));
        }
        if let Some(ct) = content_type {
            req.push_str(&format!("content-type: {ct}\r\n"));
        }
        if let Some(head) = head {
            req.push_str(&format!("x-neleus-head: {head}\r\n"));
        }
        req.push_str(&format!(
            "content-length: {}\r\n\r\n",
            body.map_or(0, |b| b.len())
        ));

        #[cfg(feature = "tls")]
        if tls {
            let host = match host_port.strip_prefix('[') {
                Some(v6) => v6.split(']').next().unwrap_or(v6),
                None => host_port.rsplit_once(':').map_or(host_port, |(h, _)| h),
            };
            return exchange(self.tls_stream(host, stream)?, &req, body);
        }
        exchange(stream, &req, body)
    }
}

#[cfg(feature = "tls")]
impl Http {
    pub(crate) fn add_ca_file(&mut self, pem: &std::path::Path) -> Result<(), Error> {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        let certs = CertificateDer::pem_file_iter(pem)
            .and_then(|certs| certs.collect::<Result<Vec<_>, _>>())
            .map_err(|e| Error::Io(format!("{}: {e}", pem.display())))?;
        if certs.is_empty() {
            return Err(Error::Protocol(format!(
                "{}: no certificates",
                pem.display()
            )));
        }
        for cert in certs {
            self.extra_roots
                .add(cert)
                .map_err(|e| Error::Protocol(format!("{}: {e}", pem.display())))?;
        }
        self.tls_config = std::sync::OnceLock::new();
        Ok(())
    }

    fn tls_stream(
        &self,
        host: &str,
        stream: TcpStream,
    ) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>, Error> {
        let config = self.tls_config.get_or_init(|| {
            let mut roots = self.extra_roots.clone();
            let system = rustls_native_certs::load_native_certs();
            roots.add_parsable_certificates(system.certs);
            if roots.is_empty() {
                return Err(format!("no trusted root certificates: {:?}", system.errors));
            }
            let provider = rustls::crypto::aws_lc_rs::default_provider();
            // Named, so another crate turning on rustls's `tls12` changes nothing here.
            let config = rustls::ClientConfig::builder_with_provider(provider.into())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| e.to_string())?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Ok(config.into())
        });
        let config = config.clone().map_err(Error::Io)?;
        let name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|e| Error::Url(format!("{host}: {e}")))?;
        let conn =
            rustls::ClientConnection::new(config, name).map_err(|e| Error::Io(e.to_string()))?;
        Ok(rustls::StreamOwned::new(conn, stream))
    }
}

/// `host[:port]` with `port` added when it names none. A bracketed IPv6
/// address holds colons of its own.
pub(crate) fn with_port(host_port: &str, port: u16) -> String {
    let named = match host_port.strip_prefix('[') {
        Some(v6) => v6.contains("]:"),
        None => host_port.contains(':'),
    };
    match named {
        true => host_port.to_string(),
        false => format!("{host_port}:{port}"),
    }
}

/// The first address of `addr` that takes a connection, each given `timeout`.
fn connect(addr: &str, timeout: Duration) -> std::io::Result<TcpStream> {
    let mut failed = std::io::Error::from(std::io::ErrorKind::AddrNotAvailable);
    for resolved in addr.to_socket_addrs()? {
        match TcpStream::connect_timeout(&resolved, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => failed = e,
        }
    }
    Err(failed)
}

fn exchange<S: Read + Write>(
    mut stream: S,
    req: &str,
    body: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    stream
        .write_all(req.as_bytes())
        .map_err(|e| Error::Io(e.to_string()))?;
    if let Some(body) = body {
        stream
            .write_all(body)
            .map_err(|e| Error::Io(e.to_string()))?;
    }
    stream.flush().map_err(|e| Error::Io(e.to_string()))?;

    let mut reader = BufReader::new(stream.take(MAX_RESPONSE));
    let status: u16 = line(&mut reader)?
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| Error::Protocol("malformed status line".into()))?;
    let (mut length, mut chunked) = (None, false);
    loop {
        let header = line(&mut reader)?;
        if header.is_empty() {
            break;
        }
        let Some((name, value)) = header.split_once(':') else {
            continue;
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                let n = value.trim().parse();
                length = Some(n.map_err(|_| Error::Protocol("malformed content-length".into()))?);
            }
            "transfer-encoding" => chunked = value.to_ascii_lowercase().contains("chunked"),
            _ => {}
        }
    }

    // The headers say where the body ends, so a peer that closes without a
    // TLS close_notify is an error only when nothing else marks the end.
    let mut payload = Vec::new();
    if chunked {
        loop {
            let size = line(&mut reader)?;
            let size = u64::from_str_radix(size.split(';').next().unwrap_or_default().trim(), 16)
                .map_err(|_| Error::Protocol("malformed chunk size".into()))?;
            if size == 0 {
                break;
            }
            read_body(&mut reader, size, &mut payload)?;
            line(&mut reader)?;
        }
    } else if let Some(length) = length {
        read_body(&mut reader, length, &mut payload)?;
    } else {
        reader
            .read_to_end(&mut payload)
            .map_err(|e| Error::Io(e.to_string()))?;
    }

    if !(200..300).contains(&status) {
        let body = serde_json::from_slice::<serde_json::Value>(&payload).ok();
        let field = |k: &str| {
            body.as_ref()
                .and_then(|v| v.get(k))
                .and_then(|s| s.as_str())
                .map(str::to_string)
        };
        let message =
            field("error").unwrap_or_else(|| String::from_utf8_lossy(&payload).to_string());
        return Err(Error::Status {
            status,
            message,
            code: field("code"),
            hint: field("hint"),
        });
    }
    Ok(payload)
}

fn line(reader: &mut impl BufRead) -> Result<String, Error> {
    let mut raw = Vec::new();
    let n = reader
        .read_until(b'\n', &mut raw)
        .map_err(|e| Error::Io(e.to_string()))?;
    if n == 0 {
        return Err(Error::Protocol("malformed HTTP response".into()));
    }
    Ok(String::from_utf8_lossy(&raw).trim_end().to_string())
}

fn read_body(reader: &mut impl Read, len: u64, payload: &mut Vec<u8>) -> Result<(), Error> {
    let n = reader
        .take(len)
        .read_to_end(payload)
        .map_err(|e| Error::Io(e.to_string()))?;
    if n as u64 != len {
        return Err(Error::Protocol("truncated HTTP response".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread::JoinHandle;

    use super::*;

    // Answers one request with `response`; yields the request line it saw.
    fn canned(response: &'static str) -> (Http, JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}/prefix/", listener.local_addr().unwrap());
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut seen = [0u8; 1024];
            let n = stream.read(&mut seen).unwrap();
            stream.write_all(response.as_bytes()).unwrap();
            let seen = String::from_utf8_lossy(&seen[..n]);
            seen.lines().next().unwrap_or_default().to_string()
        });
        (Http::new(&base, None, Duration::from_secs(10)), peer)
    }

    #[test]
    fn connecting_is_held_to_the_timeout() {
        // TEST-NET-1: nothing answers there and nothing refuses.
        let http = Http::new("http://192.0.2.1:9", None, Duration::from_millis(300));
        let started = std::time::Instant::now();
        assert!(http.request("GET", "/v1/health", None, None).is_err());
        let took = started.elapsed();
        assert!(took < Duration::from_secs(10), "{took:?}");
    }

    #[test]
    fn base_path_prefixes_the_request_path() {
        let (http, peer) = canned("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
        assert_eq!(http.request("GET", "/v1/x", None, None).unwrap(), b"ok");
        assert_eq!(peer.join().unwrap(), "GET /prefix/v1/x HTTP/1.1");
    }

    #[test]
    fn chunked_response_is_decoded() {
        let (http, peer) = canned(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
             4\r\n{\"ok\r\n7;ext=1\r\n\":true}\r\n0\r\n\r\n",
        );
        let body = http.request("GET", "/v1/x", None, None).unwrap();
        assert_eq!(body, b"{\"ok\":true}");
        peer.join().unwrap();
    }

    #[test]
    fn short_or_malformed_body_is_an_error() {
        for response in [
            "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nok",
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nzz\r\nok\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nok",
        ] {
            let (http, peer) = canned(response);
            let err = http.request("GET", "/v1/x", None, None).unwrap_err();
            assert!(matches!(err, Error::Protocol(_)), "{response:?}: {err}");
            peer.join().unwrap();
        }
    }

    #[test]
    fn a_line_break_in_the_head_is_refused_unsent() {
        // Nothing listens: a request that got as far as connecting is an `Io` error.
        let http = Http::new("http://127.0.0.1:1", None, Duration::from_secs(1));
        let head = Some("main\r\nx-neleus-subject: u");
        let err = http.send("GET", "/v1/x", None, None, head).unwrap_err();
        assert!(
            matches!(&err, Error::Protocol(m) if m.contains("line break")),
            "{err}"
        );
    }

    #[cfg(not(feature = "tls"))]
    #[test]
    fn https_without_the_feature_names_it() {
        let http = Http::new("https://127.0.0.1:1", None, Duration::from_secs(1));
        let err = http.request("GET", "/v1/x", None, None).unwrap_err();
        assert!(
            matches!(&err, Error::Url(m) if m.contains("`tls`")),
            "{err}"
        );
    }
}
