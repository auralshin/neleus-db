//! Outbound webhook alerting for policy violations. Delivery is best-effort,
//! over `http://` or `https://`, through the same client as replication.

use std::path::Path;

use anyhow::{Result, anyhow};
use serde_json::Value;

/// POST `payload` as JSON to an `http://` or `https://` `host[:port][/path]`
/// webhook.
pub fn post_webhook(url: &str, payload: &Value) -> Result<()> {
    post(url, payload, crate::sync::ca_file().as_deref())
}

/// `post_webhook` with the extra roots passed in.
fn post(url: &str, payload: &Value, ca: Option<&Path>) -> Result<()> {
    let (scheme, rest) = url
        .split_once("://")
        .filter(|(scheme, _)| matches!(*scheme, "http" | "https"))
        .ok_or_else(|| anyhow!("webhook must be http:// or https://: {url}"))?;
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let base = format!("{scheme}://{host_port}");
    let body = serde_json::to_vec(payload)?;
    crate::sync::request(
        &base,
        "POST",
        path,
        None,
        &[("content-type", "application/json")],
        Some(&body),
        crate::sync::TIMEOUT,
        None,
        ca,
    )?;
    Ok(())
}

#[cfg(test)]
/// One-shot listener: `(webhook url, handle yielding the raw request)`.
pub(crate) fn capture_one() -> (String, std::thread::JoinHandle<String>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || capture(listener.accept().unwrap().0));
    (format!("http://{addr}/hook"), server)
}

#[cfg(all(test, feature = "tls"))]
/// `capture_one` behind TLS, presenting the pair at `cert` and `key`. It
/// closes without close_notify, as some servers do.
fn capture_one_tls(cert: &Path, key: &Path) -> (String, std::thread::JoinHandle<String>) {
    let config = crate::server::tls_config(cert, key).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let conn = rustls::ServerConnection::new(config).unwrap();
        capture(rustls::StreamOwned::new(conn, listener.accept().unwrap().0))
    });
    (format!("https://{addr}/hook"), server)
}

#[cfg(test)]
/// Read one request off `stream`, answer 200, and return the request.
fn capture<S: std::io::Read + std::io::Write>(mut stream: S) -> String {
    // Drain the full request (headers + content-length body) before
    // responding, else closing with unread bytes RSTs the client.
    let mut data = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        let n = stream.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&data[..end]).to_ascii_lowercase();
            let clen: usize = headers
                .lines()
                .find_map(|l| {
                    l.strip_prefix("content-length:")
                        .map(|v| v.trim().parse().unwrap())
                })
                .unwrap_or(0);
            if data.len() >= end + 4 + clen {
                break;
            }
        }
    }
    stream
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
        .unwrap();
    stream.flush().unwrap();
    String::from_utf8_lossy(&data).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_other_schemes() {
        assert!(post_webhook("ftp://x", &json!({})).is_err());
        assert!(post_webhook("example.com/h", &json!({})).is_err());
    }

    #[cfg(feature = "tls")]
    #[test]
    fn posts_json_to_https_target() {
        let tmp = tempfile::TempDir::new().unwrap();
        let (ca, cert, key) = crate::server::mint_cert(tmp.path(), &["127.0.0.1"]);
        let (url, server) = capture_one_tls(&cert, &key);
        post(&url, &json!({"event": "v"}), Some(&ca)).unwrap();
        let req = server.join().unwrap();
        assert!(req.starts_with("POST /hook"), "request line: {req}");
        assert!(req.contains("\"event\":\"v\""));
    }

    #[test]
    fn posts_json_to_http_target() {
        let (url, server) = capture_one();
        post_webhook(&url, &json!({"event": "v"})).unwrap();
        let req = server.join().unwrap();
        assert!(req.starts_with("POST /hook"), "request line: {req}");
        assert!(req.contains("content-type: application/json"));
        assert!(req.contains("\"event\":\"v\""));
    }
}
