//! HTTPS against a rustls listener serving a certificate minted per test.
#![cfg(feature = "tls")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use neleus_client::{Client, Error};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{NamedGroup, ServerConfig, ServerConnection, StreamOwned};
use tempfile::TempDir;

struct Listener {
    port: u16,
    ca: PathBuf,
    // The request and the key exchange group; `None` when the client hung up first.
    peer: JoinHandle<Option<(String, NamedGroup)>>,
    _tmp: TempDir,
}

// Serves one request with a leaf for `san` under a fresh CA, then drops the
// socket without a close_notify.
fn listen(san: &str) -> Listener {
    let mut ca = CertificateParams::new(Vec::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![san.to_string()])
        .unwrap()
        .signed_by(&key, &ca)
        .unwrap();

    let tmp = TempDir::new().unwrap();
    let ca_file = tmp.path().join("ca.pem");
    std::fs::write(&ca_file, ca.pem()).unwrap();

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    let config = Arc::new(config);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let peer = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), tcp);
        let mut seen = Vec::new();
        let mut buf = [0u8; 1024];
        while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
            match tls.read(&mut buf) {
                Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
                _ => return None,
            }
        }
        tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 11\r\n\r\n{\"ok\":true}")
            .unwrap();
        tls.flush().unwrap();
        let group = tls.conn.negotiated_key_exchange_group().unwrap().name();
        Some((String::from_utf8(seen).unwrap(), group))
    });
    Listener {
        port,
        ca: ca_file,
        peer,
        _tmp: tmp,
    }
}

fn refusal(c: &Client) -> String {
    match c.health().unwrap_err() {
        Error::Io(m) => m,
        other => panic!("{other}"),
    }
}

#[test]
fn certificate_from_an_unknown_ca_is_refused() {
    let l = listen("127.0.0.1");
    let c = Client::with_timeout(
        &format!("https://127.0.0.1:{}", l.port),
        None,
        Duration::from_secs(10),
    );
    let m = refusal(&c);
    assert!(m.contains("UnknownIssuer"), "{m}");
    assert!(l.peer.join().unwrap().is_none());
}

#[test]
fn neleuss_round_trip_sends_the_token() {
    let l = listen("127.0.0.1");
    let c = Client::connect(&format!("neleuss://tok@127.0.0.1:{}", l.port))
        .unwrap()
        .with_ca_file(&l.ca)
        .unwrap();
    assert_eq!(c.health().unwrap(), serde_json::json!({"ok": true}));
    let (request, group) = l.peer.join().unwrap().unwrap();
    assert!(
        request.starts_with("GET /v1/health HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(
        request.contains("\r\nauthorization: Bearer tok\r\n"),
        "{request}"
    );
    assert_eq!(group, NamedGroup::X25519MLKEM768);
}

#[test]
fn certificate_for_another_name_is_refused() {
    let l = listen("localhost");
    let c = Client::with_timeout(
        &format!("https://127.0.0.1:{}", l.port),
        None,
        Duration::from_secs(10),
    )
    .with_ca_file(&l.ca)
    .unwrap();
    let m = refusal(&c);
    assert!(m.contains("not valid for name \"127.0.0.1\""), "{m}");
    assert!(l.peer.join().unwrap().is_none());
}
