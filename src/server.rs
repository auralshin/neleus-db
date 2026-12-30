//! Blocking HTTP/1.1 server over [`Engine`]; no async runtime. TLS 1.3 when a
//! certificate pair is configured.
//!
//! Security invariants:
//! - auth required unless `--no-auth` (loopback-only)
//! - non-loopback bind requires `allow_remote` + configured keys, and TLS
//!   here (`tls`) or in front (`tls_proxy`)
//! - tenant keys: heads under `<tenant>/` only, forced tenant filter, blob
//!   upload into their own namespace only, no blob read/pack/refs endpoints
//! - single writer mutex; readers run concurrently on commit snapshots
//! - bounds: headers 64 KiB, JSON 8 MiB, pack 4 GiB, top_k 1000, query 64 KiB,
//!   conns 256

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};

use crate::auth::{AuthRegistry, Principal, Role};
use crate::engine::{Engine, SearchFilter, SearchQuery};
use crate::hash::Hash;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_JSON_BODY: usize = 8 * 1024 * 1024;
const MAX_PACK_BODY: usize = 4 * 1024 * 1024 * 1024;
const MAX_TRANSCRIPT_BODY: usize = 64 * 1024 * 1024;
const MAX_TOP_K: usize = 1000;
const MAX_CONNECTIONS: usize = 256;
/// Smallest accepted chunk window; with overlap capped at half of it, one
/// request can produce at most `body_len / 32` chunks.
const MIN_CHUNK_SIZE: usize = 64;
/// Per-read and whole-phase budgets for the header phase. One thread per
/// connection against a fixed connection cap means a slow header reader is a
/// denial of service, so headers get a much tighter budget than bodies.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const HEADER_DEADLINE: Duration = Duration::from_secs(30);
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(600);
/// Routes that store what an agent did.
const CAPTURES: [&str; 3] = ["/v1/runs/hook", "/v1/runs/transcript", "/v1/traces"];
/// How long a refused request's unread body is taken for.
const REFUSAL_DRAIN: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 10 });
/// How often a running server looks for an erasure left part-way, and the
/// longest it waits after attempts that failed.
const ERASURE_RETRY: Duration = Duration::from_millis(if cfg!(test) { 50 } else { 30_000 });
const ERASURE_RETRY_MAX: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub addr: String,
    /// Permit binding non-loopback addresses (still requires auth keys).
    pub allow_remote: bool,
    /// Run without authentication. Loopback-only escape hatch for dev.
    pub no_auth: bool,
    /// `Access-Control-Allow-Origin` value for browser clients. None = no CORS
    /// headers; cross-origin browser calls fail. The bundled console is
    /// same-origin and needs no CORS.
    pub cors_origin: Option<String>,
    /// Mint a per-process admin token accepted only from loopback peers and
    /// injected into the served console, so localhost "just works". Ignored on
    /// remote binds and under `--no-auth`. Default on.
    pub bootstrap: bool,
    /// ML-DSA-65 seed file used to sign audit bundles exported over HTTP. Without
    /// it, bundles carry only the unkeyed integrity footer, which anyone editing
    /// the file can recompute. See the `/v1/audit/export` route.
    pub audit_signing_key: Option<std::path::PathBuf>,
    /// PEM certificate chain and private key. With them the listener speaks
    /// HTTPS only, and a changed pair is picked up without a restart.
    pub tls: Option<(std::path::PathBuf, std::path::PathBuf)>,
    /// TLS is terminated in front of the listener.
    pub tls_proxy: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            addr: "127.0.0.1:7117".into(),
            allow_remote: false,
            no_auth: false,
            cors_origin: None,
            bootstrap: true,
            audit_signing_key: None,
            tls: None,
            tls_proxy: false,
        }
    }
}

pub struct ServerHandle {
    pub addr: SocketAddr,
    /// The per-process loopback bootstrap admin token, if one was minted.
    pub bootstrap_token: Option<String>,
    /// Public half of the audit signing key, when exports are signed. An
    /// auditor needs this hex to run `neleus-verify --public-key`.
    pub audit_public_key: Option<String>,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
    retry: Option<std::thread::JoinHandle<()>>,
}

impl ServerHandle {
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Unblock accept() with a no-op connection.
        let _ = TcpStream::connect(self.addr);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        if let Some(retry) = self.retry.take() {
            retry.thread().unpark();
            let _ = retry.join();
        }
    }
}

struct ServerState {
    engine: Engine,
    cors_origin: Option<String>,
    /// `Some(db_root)` when auth is enabled; registry reloads per request so
    /// revocation is immediate.
    auth_root: Option<std::path::PathBuf>,
    /// Loopback-only admin token (see [`ServerConfig::bootstrap`]).
    bootstrap_token: Option<String>,
    /// Set by the first request that finds an API key.
    bootstrap_dead: AtomicBool,
    /// Signs audit bundles exported over HTTP, when configured.
    audit_signer: Option<crate::signing::MlDsaSigner>,
    #[cfg(feature = "tls")]
    tls: Option<Tls>,
    write_lock: FairLock,
}

/// A lock handed over in the order it was asked for: a holder that lets go
/// and asks again goes behind whoever was already waiting.
#[derive(Default)]
struct FairLock {
    /// The next ticket to hand out, and the one being served.
    turn: Mutex<(u64, u64)>,
    moved: std::sync::Condvar,
}

struct FairGuard<'a>(&'a FairLock);

impl FairLock {
    fn lock(&self) -> FairGuard<'_> {
        let mut turn = self.turn.lock().unwrap_or_else(|e| e.into_inner());
        let mine = turn.0;
        turn.0 += 1;
        while turn.1 != mine {
            turn = self.moved.wait(turn).unwrap_or_else(|e| e.into_inner());
        }
        FairGuard(self)
    }
}

impl Drop for FairGuard<'_> {
    fn drop(&mut self) {
        self.0.turn.lock().unwrap_or_else(|e| e.into_inner()).1 += 1;
        self.0.moved.notify_all();
    }
}

impl ServerState {
    fn write_guard(&self) -> FairGuard<'_> {
        self.write_lock.lock()
    }

    /// Whether the bootstrap token still works. It dies with the first key
    /// and stays dead if the keys are later removed.
    fn bootstrap_live(&self, keyless: bool) -> bool {
        if !keyless {
            self.bootstrap_dead.store(true, Ordering::SeqCst);
        }
        keyless && !self.bootstrap_dead.load(Ordering::SeqCst)
    }
}

/// Binds and serves on background threads until [`ServerHandle::shutdown`].
pub fn start(mut engine: Engine, config: ServerConfig) -> Result<ServerHandle> {
    let listener =
        TcpListener::bind(&config.addr).with_context(|| format!("binding {}", config.addr))?;
    let addr = listener.local_addr()?;
    let loopback = addr.ip().is_loopback();

    // Per-process bootstrap admin token: only minted on a loopback bind with
    // auth on and no API keys, only honored for loopback peers, never
    // persisted. Lets a fresh db serve a working console with zero key setup.
    // A same-host proxy makes every client a loopback peer, so a db with keys
    // never gets one.
    let keyless = !config.no_auth && AuthRegistry::load(&engine.db().root)?.is_empty();
    let bootstrap_token = if keyless && config.bootstrap && loopback {
        Some(format!(
            "nlk_{}",
            hex::encode(crate::encryption::utils::random_bytes(32)?)
        ))
    } else {
        None
    };

    // Load the audit signing key up front: a key that only fails at export time
    // would let an operator run for weeks believing exports were signed.
    let audit_signer = match &config.audit_signing_key {
        Some(path) => Some(
            crate::signing::MlDsaSigner::from_seed_file(path)
                .with_context(|| format!("loading audit signing key {}", path.display()))?,
        ),
        None => None,
    };
    let audit_public_key = audit_signer.as_ref().map(|s| s.public_key_hex());
    // The same key signs every commit the server makes, so commits are
    // attributable offline rather than only by the author string.
    if let Some(path) = &config.audit_signing_key {
        engine.set_commit_signer(Arc::new(crate::signing::MlDsaSigner::from_seed_file(path)?));
    }

    #[cfg(feature = "tls")]
    let tls = match &config.tls {
        Some((cert, key)) => Some(Tls::open(cert, key)?),
        None => None,
    };
    #[cfg(not(feature = "tls"))]
    if config.tls.is_some() {
        bail!("--tls-cert/--tls-key need the `tls` feature, which this build leaves out");
    }

    let auth_root = if config.no_auth {
        None
    } else {
        if keyless && bootstrap_token.is_none() {
            bail!(
                "no API keys configured (meta/auth.json). Mint one with \
                 `neleus-db auth add-key --id <name> --role <role>`, serve on \
                 loopback for an auto bootstrap token, or pass --no-auth for \
                 loopback-only development."
            );
        }
        Some(engine.db().root.clone())
    };

    if !loopback {
        if !config.allow_remote {
            bail!("refusing non-loopback bind {addr} without --allow-remote");
        }
        if auth_root.is_none() {
            bail!("refusing non-loopback bind {addr} with --no-auth");
        }
        if config.tls.is_none() && !config.tls_proxy {
            bail!(
                "refusing non-loopback bind {addr} without TLS: pass --tls-cert \
                 and --tls-key, or --tls-proxy when TLS is terminated in front"
            );
        }
    }

    let state = Arc::new(ServerState {
        engine,
        cors_origin: config.cors_origin.clone(),
        auth_root,
        bootstrap_token: bootstrap_token.clone(),
        bootstrap_dead: AtomicBool::new(false),
        audit_signer,
        #[cfg(feature = "tls")]
        tls,
        write_lock: FairLock::default(),
    });
    let stop = Arc::new(AtomicBool::new(false));
    let active = Arc::new(AtomicUsize::new(0));

    let retry = {
        let (state, stop) = (Arc::clone(&state), Arc::clone(&stop));
        std::thread::spawn(move || finish_erasures(&state, &stop))
    };

    let stop_accept = Arc::clone(&stop);
    let plain = config.tls.is_none();
    let join = std::thread::spawn(move || {
        for conn in listener.incoming() {
            if stop_accept.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = conn else { continue };
            if active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                // No handshake on the accept loop: a TLS client is just dropped.
                if plain {
                    let _ = respond_raw(
                        &stream,
                        503,
                        "application/json",
                        br#"{"error":"server overloaded","code":"overloaded","hint":"retry shortly; the connection cap was reached"}"#,
                    );
                }
                continue;
            }
            active.fetch_add(1, Ordering::SeqCst);
            let state = Arc::clone(&state);
            let active = Arc::clone(&active);
            std::thread::spawn(move || {
                // Released on unwind too, so a panic cannot leak a slot.
                struct Slot(Arc<AtomicUsize>);
                impl Drop for Slot {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                let slot = Slot(active);
                // A pack merge the request queues waits until its answer is
                // sent and the connection closed, clear of the request's locks.
                let held = crate::atomic::hold_later();
                let _ = handle_connection(stream, &state);
                drop(slot);
                drop(held);
            });
        }
    });

    Ok(ServerHandle {
        addr,
        bootstrap_token,
        audit_public_key,
        stop,
        join: Some(join),
        retry: Some(retry),
    })
}

/// Finish an erasure a killed process left part-way, as the next open would,
/// for as long as the server runs. A failed attempt may have dropped the
/// index, so the next waits twice as long.
fn finish_erasures(state: &ServerState, stop: &AtomicBool) {
    let mut wait = ERASURE_RETRY;
    loop {
        let until = Instant::now() + wait;
        while !stop.load(Ordering::SeqCst) && Instant::now() < until {
            std::thread::park_timeout(until.saturating_duration_since(Instant::now()));
        }
        if stop.load(Ordering::SeqCst) {
            return;
        }
        wait = match crate::erasure::finish(state.engine.db()) {
            Ok(()) => ERASURE_RETRY,
            Err(e) => {
                eprintln!("neleus-db: an erasure left part-way is still unfinished: {e:#}");
                (wait * 2).min(ERASURE_RETRY_MAX)
            }
        };
    }
}

// ---------- embedded web console ----------

#[cfg(feature = "console")]
mod console_assets {
    include!(concat!(env!("OUT_DIR"), "/console_assets.rs"));
}
#[cfg(not(feature = "console"))]
mod console_assets {
    pub static ASSETS: &[(&str, &str, bool, &[u8])] = &[];
}

struct StaticResponse {
    content_type: &'static str,
    cache: &'static str,
    /// `Some("zstd")` when the body is served compressed as-is.
    encoding: Option<&'static str>,
    body: Vec<u8>,
}

/// Resolve `raw_path` (may carry a query/fragment) to an embedded console
/// asset. Extension-less paths fall back to `index.html` for SPA client
/// routing. `bootstrap` injects a one-time admin token into `index.html` for
/// loopback callers. zstd-compressed assets are served as-is when the client
/// sent `accept-encoding: zstd`, else decompressed on the fly so no client
/// breaks.
fn serve_console(
    raw_path: &str,
    bootstrap: Option<&str>,
    accepts_zstd: bool,
) -> Option<StaticResponse> {
    let path = raw_path.split(['?', '#']).next().unwrap_or("/");
    let path = if path == "/" { "/index.html" } else { path };

    if let Some((ct, compressed, bytes)) = console_lookup(path) {
        return build_static(
            ct,
            cache_control(path),
            path,
            compressed,
            bytes,
            bootstrap,
            accepts_zstd,
        );
    }
    // Unknown, extension-less path -> hand the SPA its shell.
    let extensionless = !path.rsplit('/').next().unwrap_or("").contains('.');
    if extensionless && let Some((ct, compressed, bytes)) = console_lookup("/index.html") {
        return build_static(
            ct,
            "no-cache",
            "/index.html",
            compressed,
            bytes,
            bootstrap,
            accepts_zstd,
        );
    }
    None
}

fn build_static(
    content_type: &'static str,
    cache: &'static str,
    path: &str,
    compressed: bool,
    bytes: &'static [u8],
    bootstrap: Option<&str>,
    accepts_zstd: bool,
) -> Option<StaticResponse> {
    let (body, encoding) = if compressed {
        if accepts_zstd {
            (bytes.to_vec(), Some("zstd"))
        } else {
            // Rare client without zstd: decompress with the same crate.
            (crate::compression::decompress(bytes).ok()?, None)
        }
    } else {
        (inject_bootstrap(path, bytes, bootstrap), None)
    };
    Some(StaticResponse {
        content_type,
        cache,
        encoding,
        body,
    })
}

fn console_lookup(path: &str) -> Option<(&'static str, bool, &'static [u8])> {
    console_assets::ASSETS
        .iter()
        .find(|(p, _, _, _)| *p == path)
        .map(|(_, ct, compressed, bytes)| (*ct, *compressed, *bytes))
}

/// Vite fingerprints everything under `/assets/`, so those are immutable;
/// the HTML shell must always be revalidated.
fn cache_control(path: &str) -> &'static str {
    if path.starts_with("/assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    }
}

fn inject_bootstrap(path: &str, bytes: &'static [u8], bootstrap: Option<&str>) -> Vec<u8> {
    let Some(token) = bootstrap else {
        return bytes.to_vec();
    };
    if path != "/index.html" {
        return bytes.to_vec();
    }
    let html = String::from_utf8_lossy(bytes);
    let snippet = format!(
        "<script>window.__NELEUS_BOOTSTRAP__={};window.__NELEUS_ORIGIN__=location.origin;</script>",
        Value::from(token)
    );
    match html.find("</head>") {
        Some(i) => {
            let mut out = String::with_capacity(html.len() + snippet.len());
            out.push_str(&html[..i]);
            out.push_str(&snippet);
            out.push_str(&html[i..]);
            out.into_bytes()
        }
        None => bytes.to_vec(),
    }
}

// ---------- request plumbing ----------

struct Request {
    method: String,
    path: String,
    body: Vec<u8>,
    /// Set instead of `body` for uploads streamed straight to disk. Only
    /// `/v1/pack` uses it; the route owns the file and unlinks it.
    body_path: Option<std::path::PathBuf>,
    principal: Option<Principal>,
    content_type: Option<String>,
    content_encoding: Option<String>,
    /// `x-neleus-head`: the head for clients that cannot put one in the body.
    head: Option<String>,
    /// `x-neleus-subject`: whose data captured runs hold.
    subject: Option<String>,
    /// `x-neleus-time`: when a hook event was seen, in Unix seconds.
    time: Option<String>,
}

/// Unlinks a staged upload on every exit path. A `?` unwind mid-copy leaves
/// `handle_connection` before any explicit cleanup, and the temp name carries
/// the live server's PID, which `cleanup_orphan_temps` skips.
struct StagedUpload(std::path::PathBuf);

impl Drop for StagedUpload {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

enum HeadRead {
    Complete(String),
    TooLarge,
    TimedOut,
    PeerClosed,
}

/// Read the request line and headers, bounded in bytes *and* in wall-clock.
///
/// `BufRead::read_line` can do neither: it grows its buffer until it sees a
/// newline, and it loops on `read()` internally, so the socket timeout (which is
/// per syscall and resets on every byte) never bounds it. A client dribbling one
/// byte at a time with no newline would hold a connection, and one of the 256
/// worker threads, for as long as the byte budget lasted. Checking the deadline
/// between lines does not help either, because that client never finishes a line.
fn read_head<R: BufRead>(reader: &mut R, deadline: Instant) -> std::io::Result<HeadRead> {
    let mut head = String::new();
    let mut line_start = 0usize;
    let mut total = 0usize;
    loop {
        if Instant::now() >= deadline {
            return Ok(HeadRead::TimedOut);
        }
        let buf = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            // How a stalled peer surfaces once the socket read timeout fires.
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Ok(HeadRead::TimedOut);
            }
            Err(e) => return Err(e),
        };
        if buf.is_empty() {
            return Ok(HeadRead::PeerClosed);
        }
        let newline = buf.iter().position(|&b| b == b'\n');
        let take = newline.map_or(buf.len(), |i| i + 1);
        if total + take > MAX_HEADER_BYTES {
            return Ok(HeadRead::TooLarge);
        }
        head.push_str(&String::from_utf8_lossy(&buf[..take]));
        reader.consume(take);
        total += take;
        if newline.is_some() {
            // A blank line ends the header block; drop it from the result.
            if matches!(&head[line_start..], "\r\n" | "\n") {
                head.truncate(line_start);
                return Ok(HeadRead::Complete(head));
            }
            line_start = head.len();
        }
    }
}

/// Policy gate for a write route. Every path that lands bytes in the store goes
/// through this: the CLI gates the same operations, so an ungated HTTP route
/// would make the server the weaker of the two surfaces. Callers hold the write
/// lock, which serializes the event-log append inside `enforce_write`.
fn gate_write(db: &crate::db::Database, req: &Request, op: &'static str, head: &str) -> Result<()> {
    crate::policy::enforce_write(
        db,
        &crate::policy::WriteContext {
            op,
            head,
            principal: req.principal.as_ref().map(|p| p.key_id.as_str()),
            has_provenance: false,
        },
    )
}

/// `gate_write` for runs that carry the event or lines they came from.
fn gate_capture(db: &crate::db::Database, req: &Request, head: &str) -> Result<()> {
    crate::policy::enforce_write(
        db,
        &crate::policy::WriteContext {
            op: "runs",
            head,
            principal: req.principal.as_ref().map(|p| p.key_id.as_str()),
            has_provenance: true,
        },
    )
}

/// True when the client addressed us by a loopback name. Paired with a loopback
/// peer address this rules out DNS rebinding, where an attacker's domain
/// resolves to 127.0.0.1 but the browser origin stays the attacker's.
fn host_is_local(host: Option<&str>) -> bool {
    // HTTP/1.1 requires Host; treat its absence as untrusted rather than local.
    let Some(host) = host.map(str::trim) else {
        return false;
    };
    let name = match host.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((inner, _)) => inner,
            None => return false,
        },
        None => host.rsplit_once(':').map_or(host, |(h, _)| h),
    };
    // Must be a loopback literal or exactly "localhost". A prefix test would
    // accept an attacker-registered `127.0.0.1.evil.com`, which is a hostname,
    // not an address.
    name == "localhost"
        || name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Constant-time bearer comparison. The registry path already scans every
/// record without early exit; this keeps the bootstrap token consistent.
fn bearer_matches(bearer: Option<&str>, expected: &str) -> bool {
    let Some(bearer) = bearer else { return false };
    if bearer.len() != expected.len() {
        return false;
    }
    bearer
        .as_bytes()
        .iter()
        .zip(expected.as_bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// A `Transfer-Encoding: chunked` body into `body`; `false` once it would
/// pass `cap`.
pub(crate) fn read_chunked<R: BufRead>(
    reader: &mut R,
    body: &mut Vec<u8>,
    cap: usize,
) -> std::io::Result<bool> {
    let bad = || std::io::Error::from(std::io::ErrorKind::InvalidData);
    let mut line = String::new();
    loop {
        line.clear();
        reader.by_ref().take(64).read_line(&mut line)?;
        let size = line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size, 16).map_err(|_| bad())?;
        if size == 0 {
            // Trailers, if any, end at a blank line.
            for _ in 0..64 {
                line.clear();
                let n = reader.by_ref().take(1024).read_line(&mut line)?;
                if n == 0 || line.trim().is_empty() {
                    return Ok(true);
                }
            }
            return Err(bad());
        }
        if size > cap - body.len() {
            return Ok(false);
        }
        if reader.by_ref().take(size as u64).read_to_end(body)? != size {
            return Err(bad());
        }
        let mut end = [0u8; 2];
        reader.read_exact(&mut end)?;
    }
}

/// The stream under a connection: the socket, or TLS over it.
trait Conn: Read + Write {
    /// Headers are in: swap the header-phase read bounds for the body's.
    fn body_phase(&mut self) -> std::io::Result<()>;
    /// Give the next read `within` and no longer.
    fn read_within(&mut self, within: Duration) -> std::io::Result<()>;
}

impl Conn for TcpStream {
    fn body_phase(&mut self) -> std::io::Result<()> {
        self.set_read_timeout(Some(BODY_READ_TIMEOUT))
    }

    fn read_within(&mut self, within: Duration) -> std::io::Result<()> {
        self.set_read_timeout(Some(within))
    }
}

#[cfg(feature = "tls")]
type TlsStream = rustls::StreamOwned<rustls::ServerConnection, Bounded>;

#[cfg(feature = "tls")]
impl Conn for TlsStream {
    fn body_phase(&mut self) -> std::io::Result<()> {
        self.sock.deadline = None;
        self.sock.tcp.set_read_timeout(Some(BODY_READ_TIMEOUT))
    }

    fn read_within(&mut self, within: Duration) -> std::io::Result<()> {
        self.sock.deadline = Some(Instant::now() + within);
        self.sock.tcp.set_read_timeout(Some(within))
    }
}

/// The socket under TLS, with reads refused once `deadline` passes: a
/// handshake or a record dribbled in below `read_head` never trips the
/// per-read socket timeout.
#[cfg(feature = "tls")]
struct Bounded {
    tcp: TcpStream,
    deadline: Option<Instant>,
}

#[cfg(feature = "tls")]
impl Read for Bounded {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.tcp.read(buf)
    }
}

#[cfg(feature = "tls")]
impl Write for Bounded {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

/// When the certificate and key files were last written.
#[cfg(feature = "tls")]
type Stamp = [Option<std::time::SystemTime>; 2];

/// A file can be written again without its time moving, so a load this soon
/// after its stamp was first seen is not the last word.
#[cfg(feature = "tls")]
const SETTLE: Duration = Duration::from_secs(2);

#[cfg(feature = "tls")]
struct Live {
    stamp: Stamp,
    /// When `stamp` was first seen.
    seen: Instant,
    /// A load has happened `SETTLE` after `seen`.
    settled: bool,
    config: Arc<rustls::ServerConfig>,
}

/// The certificate pair `serve` presents, reloaded when either file changes.
#[cfg(feature = "tls")]
struct Tls {
    cert: std::path::PathBuf,
    key: std::path::PathBuf,
    live: Mutex<Live>,
}

#[cfg(feature = "tls")]
impl Tls {
    fn open(cert: &std::path::Path, key: &std::path::Path) -> Result<Self> {
        Ok(Self {
            cert: cert.to_path_buf(),
            key: key.to_path_buf(),
            // Stamped before the load: a write in between shows as a change.
            live: Mutex::new(Live {
                stamp: Self::stamp(cert, key),
                seen: Instant::now(),
                settled: false,
                config: tls_config(cert, key)?,
            }),
        })
    }

    fn stamp(cert: &std::path::Path, key: &std::path::Path) -> Stamp {
        [cert, key].map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok())
    }

    /// The pair for a new connection. A changed pair that does not load is
    /// reported once and the previous one stays.
    fn current(&self) -> Arc<rustls::ServerConfig> {
        let stamp = Self::stamp(&self.cert, &self.key);
        let mut live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        let changed = live.stamp != stamp;
        if changed {
            (live.stamp, live.seen) = (stamp, Instant::now());
        }
        if changed || !live.settled {
            // Judged before the load, as the stamp is taken before it.
            live.settled = live.seen.elapsed() > SETTLE;
            match tls_config(&self.cert, &self.key) {
                Ok(config) => live.config = config,
                Err(e) if changed => {
                    eprintln!("neleus-db: keeping the previous TLS certificate: {e:#}")
                }
                Err(_) => {}
            }
        }
        Arc::clone(&live.config)
    }

    /// Handshake on `tcp`, reading nothing once `deadline` passes.
    fn accept(&self, tcp: TcpStream, deadline: Instant) -> Result<TlsStream> {
        let conn = rustls::ServerConnection::new(self.current())?;
        let deadline = Some(deadline);
        let mut tls = rustls::StreamOwned::new(conn, Bounded { tcp, deadline });
        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock)?;
        }
        Ok(tls)
    }
}

/// TLS 1.3 with the provider's key-exchange order, presenting `cert`.
#[cfg(feature = "tls")]
pub(crate) fn tls_config(
    cert: &std::path::Path,
    key: &std::path::Path,
) -> Result<Arc<rustls::ServerConfig>> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(|certs| certs.collect::<std::result::Result<Vec<_>, _>>())
        .map_err(|e| anyhow!("reading TLS certificate {}: {e}", cert.display()))?;
    let key_der = PrivateKeyDer::from_pem_file(key)
        .map_err(|e| anyhow!("reading TLS key {}: {e}", key.display()))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        // Named: a dependant turning on rustls's `tls12` must not add TLS 1.2.
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(chain, key_der)
        .with_context(|| {
            format!(
                "TLS certificate {} and key {}",
                cert.display(),
                key.display()
            )
        })?;
    Ok(Arc::new(config))
}

fn handle_connection(stream: TcpStream, state: &ServerState) -> Result<()> {
    // Short timeout while reading headers: the 600s body timeout is per read
    // call and resets on every byte, so a client dribbling one byte at a time
    // would hold a connection (and a thread) open indefinitely.
    stream.set_read_timeout(Some(HEADER_READ_TIMEOUT))?;
    stream.set_write_timeout(Some(Duration::from_secs(600)))?;
    let loopback_peer = stream
        .peer_addr()
        .map(|a| a.ip().is_loopback())
        .unwrap_or(false);
    let deadline = Instant::now() + HEADER_DEADLINE;
    #[cfg(feature = "tls")]
    if let Some(tls) = &state.tls {
        let mut reader = BufReader::new(tls.accept(stream, deadline)?);
        let served = serve(&mut reader, loopback_peer, deadline, state);
        // The client reads to the end of the stream and takes a bare close
        // for a cut.
        reader.get_mut().conn.send_close_notify();
        let _ = reader.get_mut().flush();
        return served;
    }
    serve(&mut BufReader::new(stream), loopback_peer, deadline, state)
}

fn serve<S: Conn>(
    reader: &mut BufReader<S>,
    loopback_peer: bool,
    deadline: Instant,
    state: &ServerState,
) -> Result<()> {
    // Request line + headers, bounded in both bytes and wall-clock.
    let head = match read_head(reader, deadline)? {
        HeadRead::Complete(head) => head,
        HeadRead::PeerClosed => return Ok(()),
        HeadRead::TooLarge => {
            return respond(
                reader.get_mut(),
                431,
                &err_json(431, "request headers too large"),
            );
        }
        HeadRead::TimedOut => {
            return respond(
                reader.get_mut(),
                408,
                &err_json(408, "request headers timed out"),
            );
        }
    };

    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_uppercase();
    let path = parts.next().unwrap_or_default().to_string();

    let mut content_length = 0usize;
    let mut chunked = false;
    let mut bearer: Option<String> = None;
    let mut accepts_zstd = false;
    let mut host: Option<String> = None;
    let mut origin: Option<String> = None;
    let (mut content_type, mut content_encoding, mut head_header) = (None, None, None);
    let (mut subject, mut time) = (None, None);
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let v = v.trim();
        match k.to_ascii_lowercase().as_str() {
            "host" => host = Some(v.to_string()),
            "origin" => origin = Some(v.to_string()),
            "content-length" => content_length = v.parse().unwrap_or(0),
            "transfer-encoding" => chunked = v.to_ascii_lowercase().contains("chunked"),
            "content-type" => content_type = Some(v.to_ascii_lowercase()),
            "content-encoding" => content_encoding = Some(v.to_ascii_lowercase()),
            "x-neleus-head" => head_header = Some(v.to_string()),
            "x-neleus-subject" => subject = Some(v.to_string()),
            "x-neleus-time" => time = Some(v.to_string()),
            "authorization" => {
                bearer = v
                    .strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("bearer "))
                    .map(str::to_string);
            }
            "accept-encoding" => accepts_zstd = v.to_ascii_lowercase().contains("zstd"),
            _ => {}
        }
    }

    // CORS preflight: answered before auth (browsers cannot attach the
    // Authorization header to OPTIONS).
    if method == "OPTIONS" {
        return match &state.cors_origin {
            Some(origin) => Ok(respond_cors(
                reader.get_mut(),
                204,
                "text/plain",
                b"",
                origin,
            )?),
            None => Ok(respond_raw(reader.get_mut(), 204, "text/plain", b"")?),
        };
    }

    // Without auth, any page the user visits could drive us: require a local
    // Host (DNS rebinding) and, from a browser, a local or allowed Origin.
    if state.auth_root.is_none() {
        let origin_ok = origin.as_deref().is_none_or(|o| {
            state
                .cors_origin
                .as_deref()
                .is_some_and(|c| c == "*" || c == o)
                || host_is_local(o.split_once("://").map(|(_, h)| h))
        });
        if !host_is_local(host.as_deref()) || !origin_ok {
            return respond(
                reader.get_mut(),
                403,
                &err_json(403, "forbidden: not a local origin"),
            );
        }
    }

    // Console assets are public — the browser fetches them before it has any
    // token — so they are served ahead of the auth gate. The API (`/v1/*`)
    // never takes this path and stays authenticated.
    // A loopback peer address does not prove a local *origin*: a page on an
    // attacker's domain can rebind that domain's DNS to 127.0.0.1, at which
    // point it is same-origin with itself and can read our response body. The
    // bootstrap token is therefore gated on the client also addressing us by a
    // local name, which a rebound request cannot do.
    let local_origin = loopback_peer && host_is_local(host.as_deref());

    if method == "GET" && !path.starts_with("/v1/") {
        // Same rule as the auth gate: the token is dead once a key exists.
        let keyless = || {
            state
                .auth_root
                .as_deref()
                .is_some_and(|root| AuthRegistry::load(root).is_ok_and(|r| r.is_empty()))
        };
        let bootstrap = match state.bootstrap_token.as_deref() {
            Some(token) if local_origin && state.bootstrap_live(keyless()) => Some(token),
            _ => None,
        };
        if let Some(res) = serve_console(&path, bootstrap, accepts_zstd) {
            return Ok(respond_static(reader.get_mut(), &res)?);
        }
        if path == "/" {
            let hint = b"neleus-db is running, but the web console was not bundled \
                         in this build. Rebuild with the `console` feature.\n";
            return Ok(respond_raw(
                reader.get_mut(),
                200,
                "text/plain; charset=utf-8",
                hint,
            )?);
        }
    }

    let pack_upload = method == "POST" && path == "/v1/pack";
    let body_cap = if pack_upload {
        MAX_PACK_BODY
    } else if path == "/v1/runs/transcript" {
        MAX_TRANSCRIPT_BODY
    } else {
        MAX_JSON_BODY
    };
    if content_length > body_cap {
        return refuse(reader, 413, "request body too large", content_length);
    }

    // Authenticate before allocating/reading the body: an unauthenticated
    // client must never be able to make us buffer up to `body_cap` bytes
    // (4 GiB on /v1/pack) in memory.
    //
    // Fresh registry per request: revocation takes effect immediately. The
    // loopback bootstrap token authenticates as admin, but only from a loopback
    // peer — a leaked token is useless off-box.
    let principal = match &state.auth_root {
        None => None,
        Some(root) => {
            let registry = AuthRegistry::load(root)?;
            let bootstrap_live = state.bootstrap_live(registry.is_empty());
            match bearer.as_deref().and_then(|t| registry.authenticate(t)) {
                Some(p) => Some(p),
                None => match (&state.bootstrap_token, local_origin) {
                    // Dead once a key exists: keys can be added while we run.
                    (Some(bt), true) if bootstrap_live && bearer_matches(bearer.as_deref(), bt) => {
                        Some(Principal {
                            key_id: "bootstrap".into(),
                            role: Role::Admin,
                            tenant: None,
                            client_key: None,
                        })
                    }
                    _ => {
                        let said = "missing or invalid bearer token";
                        return refuse(reader, 401, said, content_length);
                    }
                },
            }
        }
    };

    // Body is read only after authentication succeeds. Grow as bytes actually
    // arrive rather than pre-allocating `Content-Length`, which on /v1/pack
    // would let one request claim 4 GiB it never sends.
    reader.get_mut().body_phase()?;
    let mut body = Vec::new();
    let mut staged: Option<StagedUpload> = None;
    // Same gate as the route: only an untenanted admin may make us stage 4 GiB.
    if pack_upload
        && principal
            .as_ref()
            .is_some_and(|p| !p.allows(Role::Admin) || p.tenant.is_some())
    {
        let said = "forbidden: pack upload requires an untenanted Admin key";
        return refuse(reader, 403, said, content_length);
    }
    // Same gate as the route: a key that cannot write is not read 64 MiB from.
    if path == "/v1/runs/transcript" && principal.as_ref().is_some_and(|p| !p.allows(Role::Writer))
    {
        let said = "forbidden: requires Writer role";
        return refuse(reader, 403, said, content_length);
    }
    let short_body = if pack_upload {
        // A pack upload is up to 4 GiB and its only consumer reads it back from
        // a file, so buffering it in memory first is pure overhead. Stream it.
        // Inside the root: beside it, it sits outside the encryption boundary.
        let dir = state.engine.db().root.join("meta");
        std::fs::create_dir_all(&dir)?;
        let tmp = dir.join(crate::atomic::build_temp_name("recv-pack")?);
        let mut f = std::fs::File::create(&tmp)
            .with_context(|| format!("staging pack upload at {}", tmp.display()))?;
        // Armed before the first operation that can fail with bytes on disk.
        staged = Some(StagedUpload(tmp));
        let written = std::io::copy(&mut reader.by_ref().take(content_length as u64), &mut f)?;
        f.sync_all()?;
        drop(f);
        written != content_length as u64
    } else if chunked {
        match read_chunked(reader, &mut body, body_cap) {
            Ok(true) => false,
            Ok(false) => {
                return respond(
                    reader.get_mut(),
                    413,
                    &err_json(413, "request body too large"),
                );
            }
            Err(_) => {
                return respond(
                    reader.get_mut(),
                    400,
                    &err_json(400, "malformed chunked body"),
                );
            }
        }
    } else {
        reader
            .by_ref()
            .take(content_length as u64)
            .read_to_end(&mut body)?;
        body.len() != content_length
    };
    if short_body {
        return respond(
            reader.get_mut(),
            400,
            &err_json(400, "request body shorter than Content-Length"),
        );
    }

    let request = Request {
        method,
        path,
        body,
        body_path: staged.as_ref().map(|s| s.0.clone()),
        principal,
        content_type,
        content_encoding,
        head: head_header,
        subject,
        time,
    };
    let routed = route(state, &request);
    // Reclaim before the response is written rather than at end of scope.
    drop(staged);
    let (status, content_type, payload): (u16, &str, Vec<u8>) = match routed {
        Ok(Response::Json(status, value)) => {
            (status, "application/json", value.to_string().into_bytes())
        }
        Ok(Response::Bytes(content_type, bytes)) => (200, content_type, bytes),
        Err(e) => {
            let (status, msg) = classify_error(&e);
            // A capture names nothing that can be missing: the fault is the
            // store's, and a sender keeps what a 5xx turned away.
            let status = match status {
                404 if CAPTURES.contains(&request.path.as_str()) => 500,
                status => status,
            };
            (
                status,
                "application/json",
                err_json(status, &msg).to_string().into_bytes(),
            )
        }
    };
    match &state.cors_origin {
        Some(origin) => respond_cors(reader.get_mut(), status, content_type, &payload, origin)?,
        None => respond_raw(reader.get_mut(), status, content_type, &payload)?,
    }
    Ok(())
}

/// Answer a request whose body is not wanted, then take what the client is
/// still sending for a while: closed with bytes unread, the connection is
/// reset and the answer can be lost with it.
fn refuse<S: Conn>(reader: &mut BufReader<S>, status: u16, msg: &str, unread: usize) -> Result<()> {
    respond(reader.get_mut(), status, &err_json(status, msg))?;
    let until = Instant::now() + REFUSAL_DRAIN;
    let mut left = unread.min(MAX_TRANSCRIPT_BODY);
    let mut buf = [0u8; 64 * 1024];
    while left > 0 {
        let within = until.saturating_duration_since(Instant::now());
        if within.is_zero() || reader.get_mut().read_within(within).is_err() {
            break;
        }
        match reader.read(&mut buf[..left.min(64 * 1024)]) {
            Ok(0) | Err(_) => break,
            Ok(n) => left -= n,
        }
    }
    Ok(())
}

fn classify_error(e: &anyhow::Error) -> (u16, String) {
    let msg = e.to_string();
    // Prefix classes first: "bad request: missing field" is a 400, not a 404.
    let status = if msg.starts_with("forbidden") {
        403
    } else if msg.starts_with("bad request") {
        400
    } else if msg.contains("not found") || msg.contains("missing") || msg.contains("has no commits")
    {
        404
    } else if msg.contains("invalid") || msg.contains("reference name") {
        400
    } else {
        500
    };
    (status, msg)
}

// Stable code + fix hint per status; policy_violation is split from a plain
// auth forbidden so clients can branch on it.
fn error_meta(status: u16, msg: &str) -> (&'static str, Option<&'static str>) {
    match status {
        400 => (
            "bad_request",
            Some("check the request fields and value types"),
        ),
        401 => (
            "unauthorized",
            Some("send `Authorization: Bearer <nlk_…>`; mint a key with `neleus-db auth add-key`"),
        ),
        403 if msg.contains("policy '") => (
            "policy_violation",
            Some(
                "satisfy the rule, or relax the policy to monitor mode with `neleus-db policy set`",
            ),
        ),
        403 => (
            "forbidden",
            Some("use a key whose role/tenant is permitted for this endpoint"),
        ),
        404 => ("not_found", None),
        413 => (
            "payload_too_large",
            Some("shrink the body (JSON ≤ 8 MiB, session file ≤ 64 MiB, pack ≤ 4 GiB)"),
        ),
        408 => (
            "request_timeout",
            Some("send the complete request headers within 30s"),
        ),
        431 => ("headers_too_large", None),
        503 => (
            "overloaded",
            Some("retry shortly; the connection cap was reached"),
        ),
        _ => ("internal", None),
    }
}

/// The neleus error envelope: `{ error, code, hint? }`.
fn err_json(status: u16, msg: &str) -> Value {
    let (code, hint) = error_meta(status, msg);
    match hint {
        Some(h) => json!({"error": msg, "code": code, "hint": h}),
        None => json!({"error": msg, "code": code}),
    }
}

enum Response {
    Json(u16, Value),
    Bytes(&'static str, Vec<u8>),
}

fn respond(stream: impl Write, status: u16, body: &Value) -> Result<()> {
    respond_raw(
        stream,
        status,
        "application/json",
        body.to_string().as_bytes(),
    )?;
    Ok(())
}

fn respond_cors(
    stream: impl Write,
    status: u16,
    content_type: &str,
    body: &[u8],
    origin: &str,
) -> std::io::Result<()> {
    respond_with_headers(
        stream,
        status,
        content_type,
        body,
        &format!(
            "access-control-allow-origin: {origin}\r\naccess-control-allow-headers: authorization, content-type, x-neleus-head, x-neleus-subject\r\naccess-control-allow-methods: GET, POST, OPTIONS\r\n"
        ),
    )
}

fn respond_raw(
    stream: impl Write,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    respond_with_headers(stream, status, content_type, body, "")
}

fn respond_static(stream: impl Write, res: &StaticResponse) -> std::io::Result<()> {
    let mut extra = format!("cache-control: {}\r\n", res.cache);
    if let Some(enc) = res.encoding {
        extra.push_str(&format!(
            "content-encoding: {enc}\r\nvary: accept-encoding\r\n"
        ));
    }
    respond_with_headers(stream, 200, res.content_type, &res.body, &extra)
}

fn respond_with_headers(
    mut stream: impl Write,
    status: u16,
    content_type: &str,
    body: &[u8],
    extra: &str,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    stream.write_all(
        format!(
            "HTTP/1.1 {status} {reason}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n{extra}connection: close\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    )?;
    stream.write_all(body)?;
    stream.flush()
}

// ---------- authorization helpers ----------

fn require(req: &Request, role: Role) -> Result<()> {
    if let Some(p) = &req.principal
        && !p.allows(role)
    {
        bail!("forbidden: requires {role:?} role");
    }
    Ok(())
}

/// Gate for endpoints below the tenancy boundary (blobs, packs, refs).
fn require_untenanted(req: &Request, role: Role) -> Result<()> {
    require(req, role)?;
    if req.principal.as_ref().is_some_and(|p| p.tenant.is_some()) {
        bail!("forbidden: endpoint is not available to tenant-scoped keys");
    }
    Ok(())
}

/// Tenant keys may only touch heads under their prefix.
fn scope_head<'a>(req: &Request, head: &'a str) -> Result<&'a str> {
    if let Some(p) = &req.principal
        && let Some(tenant) = &p.tenant
        && !head.starts_with(&format!("{tenant}/"))
    {
        bail!("forbidden: head must be under '{tenant}/' for this key");
    }
    Ok(head)
}

/// Pin a tenant key's filter to its partition.
fn scope_filter(req: &Request, mut filter: SearchFilter) -> SearchFilter {
    if let Some(p) = &req.principal
        && let Some(tenant) = &p.tenant
    {
        filter.tenant = Some(tenant.clone());
    }
    filter
}

fn principal_id(req: &Request) -> Option<String> {
    req.principal.as_ref().map(|p| format!("key:{}", p.key_id))
}

// ---------- routing ----------

/// A search body, and the client's signature on it. Signed bodies are
/// `{"request": "<exact JSON>", "signature": "<hex>"}`; an API key with a
/// client key accepts only those.
fn signed_search(req: &Request) -> Result<(Value, Option<crate::engine::SignedSearch>)> {
    let outer = parse_json(&req.body)?;
    let client_key = req.principal.as_ref().and_then(|p| p.client_key.as_deref());
    let Some(inner) = outer.get("request").and_then(Value::as_str) else {
        if client_key.is_some() {
            bail!("forbidden: this key's searches must be signed");
        }
        return Ok((outer, None));
    };
    let client =
        crate::signing::MlDsaVerifier::from_public_hex(client_key.ok_or_else(|| {
            anyhow!("bad request: no client key is registered for this API key")
        })?)?;
    let signature = hex::decode(str_field(&outer, "signature")?)
        .map_err(|_| anyhow!("bad request: signature is not hex"))?;
    let mu = client
        .verify_message(inner.as_bytes(), &signature)
        .map_err(|e| anyhow!("forbidden: request signature: {e}"))?;
    let v = parse_json(inner.as_bytes())?;
    if !v
        .get("nonce")
        .and_then(Value::as_str)
        .is_some_and(|n| n.len() >= 32)
    {
        bail!("bad request: a signed search needs a random 'nonce' of at least 32 characters");
    }
    Ok((
        v,
        Some(crate::engine::SignedSearch {
            body: inner.to_string(),
            mu,
            key_id: client.key_id(),
            signature,
        }),
    ))
}

fn parse_json(body: &[u8]) -> Result<Value> {
    serde_json::from_slice(body).map_err(|e| anyhow!("bad request: invalid JSON: {e}"))
}

fn str_field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("bad request: missing string field '{key}'"))
}

fn hash_field(v: &Value, key: &str) -> Result<Hash> {
    str_field(v, key)?
        .parse::<Hash>()
        .map_err(|e| anyhow!("bad request: field '{key}' is not a hash: {e}"))
}

fn b64_field(v: &Value, key: &str) -> Result<Vec<u8>> {
    use base64::Engine as _;
    let raw = str_field(v, key)?;
    base64::engine::general_purpose::STANDARD
        .decode(raw)
        .map_err(|e| anyhow!("bad request: field '{key}' is not base64: {e}"))
}

fn filter_from(v: &Value) -> Result<SearchFilter> {
    match v.get("filter") {
        None | Some(Value::Null) => Ok(SearchFilter::default()),
        Some(f) => serde_json::from_value(f.clone())
            .map_err(|e| anyhow!("bad request: invalid filter: {e}")),
    }
}

/// A read of the run history. Not a search of the corpus, so it leaves no
/// retrieval record.
fn runs_read(
    req: &Request,
    engine: &Engine,
    read: fn(&Engine, &str, &Value) -> Result<Value>,
) -> Result<Response> {
    require(req, Role::Reader)?;
    let v = parse_json(&req.body)?;
    let head = scope_head(req, str_field(&v, "head")?)?;
    Ok(Response::Json(200, read(engine, head, &v)?))
}

fn runs_write(
    state: &ServerState,
    req: &Request,
    write: impl FnOnce(&str, Option<&str>, &Value) -> Result<Value>,
) -> Result<Response> {
    require(req, Role::Writer)?;
    let v = parse_json(&req.body)?;
    let head = scope_head(req, str_field(&v, "head")?)?;
    let _w = state.write_guard();
    crate::policy::enforce_write(
        state.engine.db(),
        &crate::policy::WriteContext {
            op: "runs",
            head,
            principal: req.principal.as_ref().map(|p| p.key_id.as_str()),
            // A label or a dataset is not a run to ask provenance of.
            has_provenance: true,
        },
    )?;
    let written = crate::atomic::batched(|| write(head, principal_id(req).as_deref(), &v))?;
    Ok(Response::Json(200, written))
}

fn route(state: &ServerState, req: &Request) -> Result<Response> {
    // A CLI erasure must reach this process before it reads anything.
    state.engine.sync_erasure()?;
    let engine = &state.engine;
    let db = engine.db();

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/v1/health") => Ok(Response::Json(
            200,
            json!({"ok": true, "version": env!("CARGO_PKG_VERSION")}),
        )),

        ("GET", "/v1/refs") => {
            require_untenanted(req, Role::Reader)?;
            let heads: Vec<Value> = db
                .refs
                .list_heads()?
                .into_iter()
                .map(|(name, hash)| json!({"name": name, "commit": hash.to_string()}))
                .collect();
            let checkpoints: Vec<Value> = db
                .refs
                .list_checkpoints()?
                .into_iter()
                .map(|(name, hash)| json!({"name": name, "checkpoint": hash.to_string()}))
                .collect();
            Ok(Response::Json(
                200,
                json!({"heads": heads, "checkpoints": checkpoints}),
            ))
        }

        ("POST", "/v1/blobs") => {
            // Any writer, tenant-scoped or not: blobs are content-addressed and
            // deduped globally, and run capture (the flagship SDK flow) uploads
            // run content here with a tenant key. Reads stay untenanted.
            require(req, Role::Writer)?;
            let _w = state.write_guard();
            // No head to scope against; global rules (encryption at rest,
            // retention) apply regardless of the selector.
            gate_write(db, req, "blobs", "")?;
            // Salt a tenant's blobs in its own namespace, as its heads are.
            // Any other key names the head the content is for.
            let tenant = req.principal.as_ref().and_then(|p| p.tenant.as_deref());
            let hash = match (tenant, req.head.as_deref()) {
                (Some(t), _) => db.blob_store.for_head(&format!("{t}/")).put(&req.body)?,
                (None, Some(head)) => db.blob_store.for_head(head).put(&req.body)?,
                (None, None) => db.blob_store.put(&req.body)?,
            };
            Ok(Response::Json(200, json!({"hash": hash.to_string()})))
        }

        ("GET", path) if path.starts_with("/v1/blobs/") => {
            require_untenanted(req, Role::Reader)?;
            let hash: Hash = path["/v1/blobs/".len()..]
                .parse()
                .map_err(|e| anyhow!("bad request: invalid hash: {e}"))?;
            Ok(Response::Bytes(
                "application/octet-stream",
                db.blob_store.get(hash)?,
            ))
        }

        ("POST", "/v1/state/get") => {
            require(req, Role::Reader)?;
            let v = parse_json(&req.body)?;
            let head = scope_head(req, str_field(&v, "head")?)?;
            let key = b64_field(&v, "key")?;
            let root = db.resolve_state_root(head)?;
            use base64::Engine as _;
            let value = db
                .state_store
                .get(root, &key)?
                .map(|bytes| base64::engine::general_purpose::STANDARD.encode(bytes));
            Ok(Response::Json(
                200,
                json!({"root": root.to_string(), "value": value}),
            ))
        }

        ("POST", "/v1/state/set") => {
            require(req, Role::Writer)?;
            let v = parse_json(&req.body)?;
            let head = scope_head(req, str_field(&v, "head")?)?;
            let key = b64_field(&v, "key")?;
            let value = b64_field(&v, "value")?;
            let _w = state.write_guard();
            gate_write(db, req, "state", head)?;
            let root = db.state_set_at_head(head, &key, &value)?;
            Ok(Response::Json(200, json!({"root": root.to_string()})))
        }

        ("POST", "/v1/state/delete") => {
            require(req, Role::Writer)?;
            let v = parse_json(&req.body)?;
            let head = scope_head(req, str_field(&v, "head")?)?;
            let key = b64_field(&v, "key")?;
            let _w = state.write_guard();
            gate_write(db, req, "state", head)?;
            let root = db.state_del_at_head(head, &key)?;
            Ok(Response::Json(200, json!({"root": root.to_string()})))
        }

        ("POST", "/v1/state/prove") => {
            require(req, Role::Reader)?;
            let v = parse_json(&req.body)?;
            let head = scope_head(req, str_field(&v, "head")?)?;
            let key = b64_field(&v, "key")?;
            let root = db.resolve_state_root(head)?;
            let proof = db.state_store.proof(root, &key)?;
            use base64::Engine as _;
            let bundle = base64::engine::general_purpose::STANDARD
                .encode(crate::canonical::to_cbor(&proof)?);
            Ok(Response::Json(
                200,
                json!({"root": root.to_string(), "proof_cbor": bundle}),
            ))
        }

        ("POST", "/v1/documents") => {
            require(req, Role::Writer)?;
            let v = parse_json(&req.body)?;
            let head = scope_head(req, str_field(&v, "head")?)?;
            let source = str_field(&v, "source")?;
            // Caller-cut chunks, each with an optional vector; `text` is then
            // only the stored original.
            #[derive(serde::Deserialize)]
            struct ChunkIn {
                text: String,
                embedding: Option<Vec<f32>>,
            }
            let provided: Option<Vec<ChunkIn>> = match v.get("chunks") {
                None | Some(Value::Null) => None,
                Some(c) => Some(
                    serde_json::from_value(c.clone())
                        .map_err(|e| anyhow!("bad request: invalid chunks: {e}"))?,
                ),
            };
            let set = |k: &str| v.get(k).is_some_and(|x| !x.is_null());
            let chunk_size = v.get("chunk_size").and_then(Value::as_u64).unwrap_or(512) as usize;
            // Default the overlap to the window, so shrinking `chunk_size`
            // alone cannot fail the bound below on a value the caller never set.
            let overlap = v
                .get("overlap")
                .and_then(Value::as_u64)
                .map_or_else(|| 64.min(chunk_size / 2), |o| o as usize);
            // Chunking advances by `chunk_size - overlap`, so a near-equal pair
            // steps one byte at a time: an 8 MiB body would yield ~8M chunks,
            // one CAS entry each. Keeping the advance at half the window bounds
            // that at body_len / (MIN_CHUNK_SIZE / 2); provided chunks get the
            // same count bound.
            match &provided {
                Some(chunks) => {
                    if set("chunk_size") || set("overlap") {
                        bail!("bad request: chunk_size and overlap do not apply to 'chunks'");
                    }
                    if chunks.len() > req.body.len() / (MIN_CHUNK_SIZE / 2) {
                        bail!("bad request: too many chunks for this request size");
                    }
                    let with_vector = chunks.iter().filter(|c| c.embedding.is_some()).count();
                    if with_vector != 0 && with_vector != chunks.len() {
                        bail!("bad request: give every chunk an embedding or none");
                    }
                }
                None if chunk_size < MIN_CHUNK_SIZE || overlap > chunk_size / 2 => bail!(
                    "bad request: chunk_size must be at least {MIN_CHUNK_SIZE} and overlap at \
                     most half of it"
                ),
                None => {}
            }
            let mut metadata: Option<crate::manifest::ChunkMetadata> = match v.get("metadata") {
                None | Some(Value::Null) => None,
                Some(m) => Some(
                    serde_json::from_value(m.clone())
                        .map_err(|e| anyhow!("bad request: invalid metadata: {e}"))?,
                ),
            };
            // Ingested chunks always carry the tenant of a tenant key.
            if let Some(p) = &req.principal
                && let Some(tenant) = &p.tenant
            {
                let mut m = metadata.unwrap_or_default();
                m.tenant = Some(tenant.clone());
                metadata = Some(m);
            }
            let author = principal_id(req).unwrap_or_else(|| "server".into());
            let _w = state.write_guard();
            crate::policy::enforce_write(
                db,
                &crate::policy::WriteContext {
                    op: "documents",
                    head,
                    principal: req.principal.as_ref().map(|p| p.key_id.as_str()),
                    has_provenance: false,
                },
            )?;
            let (manifest, commit) = match provided {
                Some(chunks) => {
                    let original = match v.get("text").and_then(Value::as_str) {
                        Some(text) => text.to_string(),
                        None => chunks.iter().map(|c| c.text.as_str()).collect(),
                    };
                    let embedded = chunks.first().is_some_and(|c| c.embedding.is_some());
                    let (texts, vectors): (Vec<_>, Vec<_>) = chunks
                        .into_iter()
                        .map(|c| (c.text.into_bytes(), c.embedding.unwrap_or_default()))
                        .unzip();
                    engine
                        .put_document_chunks(
                            head,
                            source,
                            original.as_bytes(),
                            texts,
                            embedded.then_some(vectors),
                            metadata,
                            &author,
                        )
                        .map_err(|e| match e.to_string() {
                            m if m.starts_with("bad request") => e,
                            m => anyhow!("bad request: {m}"),
                        })?
                }
                None => engine.put_document(
                    head,
                    source,
                    str_field(&v, "text")?.as_bytes(),
                    crate::manifest::ChunkingSpec {
                        method: "fixed".into(),
                        chunk_size,
                        overlap,
                    },
                    metadata,
                    &author,
                )?,
            };
            Ok(Response::Json(
                200,
                json!({"manifest": manifest.to_string(), "commit": commit.to_string()}),
            ))
        }

        ("POST", "/v1/runs") => {
            require(req, Role::Writer)?;
            let v = parse_json(&req.body)?;
            let head = scope_head(req, str_field(&v, "head")?)?;
            let now = crate::clock::now_unix()?;
            let _w = state.write_guard();
            crate::policy::enforce_write(
                db,
                &crate::policy::WriteContext {
                    op: "runs",
                    head,
                    principal: req.principal.as_ref().map(|p| p.key_id.as_str()),
                    has_provenance: crate::runs::has_provenance(&v),
                },
            )?;
            let author = principal_id(req).unwrap_or_else(|| "server".into());
            let (manifest, commit) = crate::runs::put(engine, head, &author, &v, now)?;
            Ok(Response::Json(
                200,
                json!({"manifest": manifest.to_string(), "commit": commit.map(|c| c.to_string())}),
            ))
        }

        // OTLP/HTTP in its JSON encoding. Spans in the OpenTelemetry GenAI or
        // OpenInference dialect become runs; a batch is one commit.
        ("POST", "/v1/traces") => {
            require(req, Role::Writer)?;
            let json = req
                .content_type
                .as_deref()
                .is_some_and(|t| t.starts_with("application/json"));
            if !json || req.content_encoding.is_some() {
                return Ok(Response::Json(
                    415,
                    json!({"error": "send OTLP as uncompressed JSON: protocol http/json, compression none"}),
                ));
            }
            let head = scope_head(req, req.head.as_deref().unwrap_or("main"))?;
            let v = parse_json(&req.body)?;
            let _w = state.write_guard();
            let now = crate::clock::now_unix()?;
            let subject = req.subject.as_deref();
            let gate = |has_provenance| {
                crate::policy::enforce_write(
                    db,
                    &crate::policy::WriteContext {
                        op: "runs",
                        head,
                        principal: req.principal.as_ref().map(|p| p.key_id.as_str()),
                        has_provenance,
                    },
                )
            };
            // One write: an erasure sees the spans' blobs and their commit, or neither.
            let spans = crate::atomic::batched(|| {
                let spans = crate::ingest::from_otlp(db, head, subject, &v, now, gate)?;
                let author = principal_id(req).unwrap_or_else(|| "server".into());
                crate::runs::record(engine, head, &author, "otlp spans", &spans.runs, true)?;
                Ok(spans)
            })?;
            Ok(Response::Json(
                200,
                match spans.rejected {
                    0 => json!({}),
                    n => json!({"partialSuccess": {
                        "rejectedSpans": n.to_string(),
                        "errorMessage": spans.error,
                    }}),
                },
            ))
        }

        ("POST", "/v1/runs/hook") => {
            require(req, Role::Writer)?;
            let head = scope_head(req, req.head.as_deref().unwrap_or("main"))?;
            let event = parse_json(&req.body)?;
            let _w = state.write_guard();
            // The sender's time: the same event sent again builds the same run.
            let now = match &req.time {
                Some(seen) => seen
                    .parse()
                    .map_err(|_| anyhow!("bad request: x-neleus-time is not Unix seconds"))?,
                None => crate::clock::now_unix()?,
            };
            let gate = || gate_capture(db, req, head);
            let subject = req.subject.as_deref();
            let author = principal_id(req).unwrap_or_else(|| "server".into());
            let commit = crate::ingest::hook(engine, head, subject, &author, &event, now, gate)?;
            Ok(Response::Json(
                200,
                json!({"commit": commit.map(|c| c.to_string())}),
            ))
        }

        ("POST", "/v1/runs/transcript") => {
            require(req, Role::Writer)?;
            let head = scope_head(req, req.head.as_deref().unwrap_or("main"))?;
            {
                let _w = state.write_guard();
                gate_capture(db, req, head)?;
            }
            let text = String::from_utf8_lossy(&req.body);
            let lines: Vec<&str> = text.lines().collect();
            let author = principal_id(req).unwrap_or_else(|| "server".into());
            let subject = req.subject.as_deref();
            let mut seen = crate::ingest::Seen::default();
            let (mut added, mut unreadable, mut commit) = (0, 0, None);
            // The write lock is taken per part, and goes to whoever waits for
            // it in between: a long file does not hold up every other write.
            for part in lines.chunks(crate::ingest::PART_LINES) {
                let part = part.join("\n");
                let _w = state.write_guard();
                let found =
                    crate::ingest::import(engine, head, subject, &author, &part, &mut seen)?;
                added += found.added;
                unreadable += found.unreadable;
                commit = found.commit.or(commit);
            }
            let mut hooked: Vec<&String> =
                seen.hooked.iter().filter(|s| *s.1).map(|s| s.0).collect();
            hooked.sort();
            Ok(Response::Json(
                200,
                json!({
                    "added": added,
                    "hooked": hooked,
                    "unreadable": unreadable,
                    "commit": commit.map(|c| c.to_string()),
                }),
            ))
        }

        ("POST", "/v1/runs/list") => runs_read(req, engine, crate::runs::list),
        ("POST", "/v1/runs/show") => runs_read(req, engine, crate::runs::show),
        ("POST", "/v1/runs/stats") => runs_read(req, engine, crate::runs::stats),
        ("POST", "/v1/runs/diff") => runs_read(req, engine, crate::runs::diff),
        ("POST", "/v1/runs/fixture") => runs_read(req, engine, crate::runs::fixture),
        ("POST", "/v1/runs/datasets") => runs_read(req, engine, crate::runs::datasets),
        ("POST", "/v1/runs/export") => {
            require(req, Role::Reader)?;
            let v = parse_json(&req.body)?;
            let head = scope_head(req, str_field(&v, "head")?)?;
            Ok(Response::Bytes(
                "application/x-ndjson",
                crate::runs::export(engine, head, &v)?,
            ))
        }
        ("POST", "/v1/runs/report") => {
            require(req, Role::Reader)?;
            let v = parse_json(&req.body)?;
            let head = scope_head(req, str_field(&v, "head")?)?;
            let no_content = v
                .get("no_content")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let withhold = match v.get("withhold") {
                None | Some(Value::Null) => vec![],
                Some(w) => serde_json::from_value::<Vec<Hash>>(w.clone())
                    .map_err(|e| anyhow!("bad request: withhold: {e}"))?,
            };
            let report =
                crate::report::build(db, head, str_field(&v, "trace")?, no_content, &withhold)?;
            Ok(Response::Bytes(
                "text/html; charset=utf-8",
                crate::report::html(&report)?.into_bytes(),
            ))
        }
        ("POST", "/v1/runs/lesson") => {
            require(req, Role::Writer)?;
            let v = parse_json(&req.body)?;
            let head = scope_head(req, str_field(&v, "head")?)?;
            let _w = state.write_guard();
            gate_write(db, req, "documents", head)?;
            let author = principal_id(req).unwrap_or_else(|| "server".into());
            let tenant = req.principal.as_ref().and_then(|p| p.tenant.as_deref());
            let lesson =
                crate::atomic::batched(|| crate::runs::lesson(engine, head, &author, tenant, &v))?;
            Ok(Response::Json(200, lesson))
        }
        ("POST", "/v1/runs/label") => runs_write(state, req, |head, by, v| {
            crate::runs::label(engine, head, by, v)
        }),
        ("POST", "/v1/runs/dataset") => runs_write(state, req, |head, by, v| {
            crate::runs::dataset_create(engine, head, by.unwrap_or("server"), v)
        }),

        ("POST", "/v1/commits") => {
            require(req, Role::Writer)?;
            let v = parse_json(&req.body)?;
            let head = scope_head(req, str_field(&v, "head")?)?;
            let message = str_field(&v, "message")?;
            let author = principal_id(req).unwrap_or_else(|| "server".into());
            let manifests: Vec<Hash> = match v.get("manifests") {
                None | Some(Value::Null) => vec![],
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|i| {
                        i.as_str()
                            .ok_or_else(|| anyhow!("bad request: manifest not a string"))?
                            .parse::<Hash>()
                            .map_err(|e| anyhow!("bad request: invalid manifest hash: {e}"))
                    })
                    .collect::<Result<_>>()?,
                Some(_) => bail!("bad request: manifests must be an array"),
            };
            let _w = state.write_guard();
            crate::policy::enforce_write(
                db,
                &crate::policy::WriteContext {
                    op: "commits",
                    head,
                    principal: req.principal.as_ref().map(|p| p.key_id.as_str()),
                    has_provenance: false,
                },
            )?;
            let commit = engine.commit(head, &author, message, manifests)?;
            Ok(Response::Json(200, json!({"commit": commit.to_string()})))
        }

        ("POST", "/v1/search") => {
            require(req, Role::Reader)?;
            let (v, signed) = signed_search(req)?;
            let at = str_field(&v, "at")?;
            // Every search is recorded on a head, so `at` must name one; a past
            // commit is searched via `commit` and still recorded on `at`.
            if at.len() == 64 {
                bail!("bad request: 'at' must name a head; pass a commit hash as 'commit'");
            }
            scope_head(req, at)?;
            // Results are tenant-filtered below.
            let at_commit = match v.get("commit") {
                None | Some(Value::Null) => None,
                Some(_) => Some(hash_field(&v, "commit")?),
            };
            let mode = v.get("mode").and_then(Value::as_str).unwrap_or("hybrid");
            let top_k =
                (v.get("top_k").and_then(Value::as_u64).unwrap_or(10) as usize).min(MAX_TOP_K);
            let filter = scope_filter(req, filter_from(&v)?);
            let query = v.get("query").and_then(Value::as_str);
            if query.is_some_and(|q| q.len() > crate::engine::MAX_QUERY_BYTES) {
                bail!("bad request: query exceeds 64 KiB");
            }
            let embedding: Option<Vec<f32>> = match v.get("embedding") {
                None | Some(Value::Null) => None,
                Some(e) => Some(
                    serde_json::from_value(e.clone())
                        .map_err(|e| anyhow!("bad request: invalid embedding: {e}"))?,
                ),
            };
            let search_query = match mode {
                "semantic" => SearchQuery::Semantic(
                    query.ok_or_else(|| anyhow!("bad request: semantic mode needs 'query'"))?,
                ),
                "vector" => SearchQuery::Vector(
                    embedding
                        .as_deref()
                        .ok_or_else(|| anyhow!("bad request: vector mode needs 'embedding'"))?,
                ),
                "hybrid" => SearchQuery::Hybrid {
                    text: query,
                    embedding: embedding.as_deref(),
                },
                other => bail!("bad request: unknown mode '{other}'"),
            };

            // Recorded for every principal, readers included: an unrecorded
            // search is exactly what the gapless sequence cannot reveal. No
            // write lock: concurrent searches share one record commit, and the
            // commit itself is CAS-safe.
            gate_write(db, req, "search", at)?;
            let found = engine.search_with_request(
                at,
                at_commit,
                search_query,
                top_k,
                &filter,
                principal_id(req).as_deref(),
                signed,
            )?;
            let receipt = match &state.audit_signer {
                Some(s) => Some(crate::audit::issue_receipt(db, at, found.record, s)?),
                None => None,
            };
            let (commit, hits, audit_manifest) =
                (found.commit, found.hits, found.record.to_string());

            let hits_json: Vec<Value> = hits
                .iter()
                .map(|h| {
                    json!({
                        "chunk": h.chunk_hash.to_string(),
                        "score": h.score,
                        "preview": h.text_preview,
                    })
                })
                .collect();
            Ok(Response::Json(
                200,
                json!({
                    "commit": commit.to_string(),
                    "hits": hits_json,
                    "audit_manifest": audit_manifest,
                    "receipt": receipt,
                }),
            ))
        }

        ("POST", "/v1/proofs/chunk") => {
            require(req, Role::Reader)?;
            let v = parse_json(&req.body)?;
            let commit = hash_field(&v, "commit")?;
            let chunk = hash_field(&v, "chunk")?;
            let include = v
                .get("include_content")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            // The proof route takes an arbitrary (commit, chunk); with
            // include_content it returns raw chunk bytes. A tenant-scoped key
            // must not use it to read another tenant's content — deny the
            // content-bearing form, same as the untenanted /v1/blobs read.
            let tenant = req.principal.as_ref().is_some_and(|p| p.tenant.is_some());
            if include && tenant {
                bail!("forbidden: include_content proofs are not available to tenant-scoped keys");
            }
            // A tenant key proves only commits in the history of its own heads.
            if tenant {
                let head = match v.get("anchor_head") {
                    None | Some(Value::Null) => str_field(&v, "head").map_err(|_| {
                        anyhow!("bad request: tenant-scoped keys must name a 'head' for proofs")
                    })?,
                    Some(_) => str_field(&v, "anchor_head")?,
                };
                let tip = engine.resolve_commit(scope_head(req, head)?)?;
                if commit != tip && !crate::sync::is_ancestor(db, commit, tip)? {
                    bail!("forbidden: commit {commit} is not in the history of '{head}'");
                }
            }
            let proof = match v.get("anchor_head") {
                None | Some(Value::Null) => engine.prove(commit, chunk, include)?,
                Some(_) => {
                    let head = scope_head(req, str_field(&v, "anchor_head")?)?;
                    engine.prove_anchored(head, commit, chunk, include)?
                }
            };
            use base64::Engine as _;
            let bundle = base64::engine::general_purpose::STANDARD
                .encode(crate::canonical::to_cbor(&proof)?);
            Ok(Response::Json(200, json!({"proof_cbor": bundle})))
        }

        ("POST", "/v1/proofs/verify") => {
            require(req, Role::Reader)?;
            let v = parse_json(&req.body)?;
            use base64::Engine as _;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(str_field(&v, "proof_cbor")?)
                .map_err(|e| anyhow!("bad request: proof_cbor is not base64: {e}"))?;
            let proof: crate::retrieval_proof::ChunkProof = crate::canonical::from_cbor(&bytes)
                .map_err(|e| anyhow!("bad request: not a chunk proof: {e}"))?;
            match crate::retrieval_proof::verify_chunk_proof(&proof) {
                Ok(kind) => Ok(Response::Json(
                    200,
                    json!({
                        "valid": true,
                        "anchor": kind,
                        "checkpoint": proof.anchor_checkpoint().map(|h| h.to_string()),
                    }),
                )),
                Err(e) => Ok(Response::Json(
                    200,
                    json!({"valid": false, "error": e.to_string()}),
                )),
            }
        }

        ("POST", "/v1/sessions/append") => {
            require(req, Role::Writer)?;
            let v = parse_json(&req.body)?;
            let head = scope_head(req, str_field(&v, "head")?)?;
            let session_id = str_field(&v, "session_id")?;
            let content = str_field(&v, "content")?;
            let role = v.get("role").and_then(Value::as_str);
            let ttl_secs = v.get("ttl_secs").and_then(Value::as_u64);
            let _w = state.write_guard();
            gate_write(db, req, "sessions", head)?;
            let (seq, content_hash) =
                engine
                    .sessions()
                    .append(head, session_id, role, content.as_bytes(), ttl_secs)?;
            Ok(Response::Json(
                200,
                json!({"seq": seq, "content_hash": content_hash.to_string()}),
            ))
        }

        ("POST", "/v1/sessions/list") => {
            require(req, Role::Reader)?;
            let v = parse_json(&req.body)?;
            let head = scope_head(req, str_field(&v, "head")?)?;
            let session_id = str_field(&v, "session_id")?;
            let now = v
                .get("at")
                .and_then(Value::as_u64)
                .map(Some)
                .unwrap_or_else(|| Some(crate::clock::now_unix().unwrap_or(0)));
            let sessions = engine.sessions();
            let records = sessions.list(head, session_id, now)?;
            let out: Result<Vec<Value>> = records
                .iter()
                .map(|r| {
                    let content = sessions.content(r)?;
                    Ok(json!({
                        "seq": r.seq,
                        "role": r.role,
                        "created_at": r.created_at,
                        "expires_at": r.expires_at,
                        "content": String::from_utf8_lossy(&content),
                    }))
                })
                .collect();
            Ok(Response::Json(200, json!({"turns": out?})))
        }

        ("POST", "/v1/checkpoints") => {
            require(req, Role::Writer)?;
            let v = parse_json(&req.body)?;
            let head = scope_head(req, str_field(&v, "head")?)?;
            let _w = state.write_guard();
            gate_write(db, req, "checkpoints", head)?;
            let hash = engine
                .checkpoints()
                .create(head, state.audit_signer.as_ref())?;
            engine.checkpoints().announce(hash)?;
            Ok(Response::Json(200, json!({"checkpoint": hash.to_string()})))
        }

        ("POST", "/v1/checkpoints/witness") => {
            require(req, Role::Reader)?;
            let v = parse_json(&req.body)?;
            let head = scope_head(req, str_field(&v, "head")?)?;
            let since = match v.get("since").and_then(Value::as_str) {
                None => None,
                Some(s) => Some(s.parse().map_err(|e| anyhow!("bad request: since: {e}"))?),
            };
            let (hash, ext) = crate::witness::extend(db, head, since)?;
            Ok(Response::Json(
                200,
                json!({"checkpoint": hash.to_string(), "extension": hex::encode(crate::canonical::to_cbor(&ext)?)}),
            ))
        }

        ("POST", "/v1/checkpoints/cosign") => {
            require(req, Role::Writer)?;
            let v = parse_json(&req.body)?;
            let head = scope_head(req, str_field(&v, "head")?)?;
            let c: crate::witness::Cosignature =
                serde_json::from_value(v.get("cosignature").cloned().unwrap_or(Value::Null))
                    .map_err(|e| anyhow!("bad request: cosignature: {e}"))?;
            crate::witness::store_cosignature(db, head, &c)?;
            Ok(Response::Json(200, json!({"checkpoint": c.checkpoint})))
        }

        ("GET", "/v1/pack") => {
            require_untenanted(req, Role::Admin)?;
            let dir = db.root.join("meta");
            std::fs::create_dir_all(&dir)?;
            let tmp = dir.join(crate::atomic::build_temp_name("serve-pack")?);
            crate::pack::pack(&db.root, &tmp, true)?;
            let bytes = std::fs::read(&tmp);
            let _ = std::fs::remove_file(&tmp);
            Ok(Response::Bytes("application/octet-stream", bytes?))
        }

        ("POST", "/v1/pack") => {
            require_untenanted(req, Role::Admin)?;
            let tmp = req
                .body_path
                .clone()
                .ok_or_else(|| anyhow!("pack upload was not staged"))?;
            let _w = state.write_guard();
            gate_write(db, req, "pack", "")?;
            let report =
                crate::sync::merge_pack_file(db, &tmp, &|head| gate_write(db, req, "pack", head))?;
            Ok(Response::Json(
                200,
                json!({
                    "objects_added": report.objects_added,
                    "refs_updated": report.refs_updated,
                    "refs_skipped": report.refs_skipped,
                    "checkpoints_updated": report.checkpoints_updated,
                }),
            ))
        }

        ("GET", "/v1/compliance/summary") => {
            require_untenanted(req, Role::Reader)?;
            let now = crate::clock::now_unix()?;
            let month_ago = now.saturating_sub(30 * 24 * 3600);
            let mut heads = Vec::new();
            for (name, commit) in db.refs.list_heads()? {
                let chain = engine.checkpoints().verify_chain(&name, None, false);
                let records = crate::audit::collect(db, &name, month_ago, now).unwrap_or_default();
                let mut principals: Vec<&str> = records
                    .iter()
                    .filter_map(|r| r.principal.as_deref())
                    .collect();
                principals.sort_unstable();
                principals.dedup();
                heads.push(json!({
                    "name": name,
                    "commit": commit.to_string(),
                    "chain": match &chain {
                        Ok(c) => json!({
                            "intact": true,
                            "length": c.length,
                            "signed": c.signed,
                            "latest": c.latest.to_string(),
                        }),
                        Err(e) if e.to_string().contains("no checkpoints") =>
                            json!({"intact": null, "length": 0, "signed": 0}),
                        Err(e) => json!({"intact": false, "error": e.to_string()}),
                    },
                    "retrievals_30d": records.len(),
                    "principals_30d": principals,
                    "last_retrieval_at": records.first().map(|r| r.executed_at),
                }));
            }
            Ok(Response::Json(
                200,
                json!({
                    "generated_at": now,
                    "heads": heads,
                    "encryption_enabled": db.config.encryption.as_ref().is_some_and(|e| e.enabled),
                    "retention_min_secs": db.config.retention_min_secs,
                }),
            ))
        }

        ("POST", "/v1/audit/queries") => {
            require(req, Role::Reader)?;
            let v = parse_json(&req.body)?;
            let head = scope_head(req, str_field(&v, "head")?)?;
            let from = v.get("from").and_then(Value::as_u64).unwrap_or(0);
            let to = v.get("to").and_then(Value::as_u64).unwrap_or(u64::MAX);
            let records = crate::audit::collect(db, head, from, to)?;
            Ok(Response::Json(
                200,
                json!({"head": head, "from": from, "to": to, "records": records}),
            ))
        }

        ("POST", "/v1/audit/export") => {
            require(req, Role::Reader)?;
            let v = parse_json(&req.body)?;
            let head = scope_head(req, str_field(&v, "head")?)?;
            let from = v.get("from").and_then(Value::as_u64).unwrap_or(0);
            let to = v.get("to").and_then(Value::as_u64).unwrap_or(u64::MAX);
            let anchor = match v.get("anchor") {
                None | Some(Value::Null) => None,
                Some(_) => Some(hash_field(&v, "anchor")?),
            };
            // Signed when `--sign-key` is configured. Without it the bundle
            // carries only the unkeyed integrity footer: that detects corruption
            // and a careless edit, but anyone modifying the file recomputes it,
            // so an unsigned bundle is NOT evidence against its own exporter.
            let (bytes, _) = crate::audit::export_bytes(
                db,
                head,
                from,
                to,
                state.audit_signer.as_ref(),
                anchor,
            )?;
            Ok(Response::Bytes("application/octet-stream", bytes))
        }

        // ---- policy-as-code ----
        ("GET", "/v1/policy") => {
            require_untenanted(req, Role::Reader)?;
            let mut set = crate::policy::load(&db.root)?;
            // The webhook URL is a bearer secret (Slack/PagerDuty embed the
            // token in the path), so only an admin sees it. Under `--no-auth`
            // there is no principal and every caller is already admin, so
            // redacting there would only make the console's read-modify-write
            // of the policy set silently drop the webhook.
            let admin = req
                .principal
                .as_ref()
                .map_or(state.auth_root.is_none(), |p| p.role == Role::Admin);
            if !admin {
                set.webhook = None;
            }
            Ok(Response::Json(200, json!({"policy": set})))
        }

        // Replace the whole policy set (policy-as-code apply).
        ("POST", "/v1/policy") => {
            require_untenanted(req, Role::Admin)?;
            let set: crate::policy::PolicySet = serde_json::from_slice(&req.body)
                .map_err(|e| anyhow!("bad request: invalid policy json: {e}"))?;
            let _w = state.write_guard();
            let stored = crate::policy::store(&db.root, set)?;
            Ok(Response::Json(200, json!({"policy": stored})))
        }

        // Score every enabled policy against live head state.
        ("POST", "/v1/policy/evaluate") => {
            require_untenanted(req, Role::Reader)?;
            let head = parse_json(&req.body)
                .ok()
                .as_ref()
                .and_then(|v| v.get("head").and_then(Value::as_str).map(str::to_string));
            let report = crate::policy::evaluate(db, engine, head.as_deref())?;
            Ok(Response::Json(200, serde_json::to_value(report)?))
        }

        // Tamper-evident event feed (policy violations, enforcement actions).
        // `?since=<seq>` returns only newer events — the live-monitor cursor.
        ("GET", p) if p == "/v1/events" || p.starts_with("/v1/events?") => {
            require_untenanted(req, Role::Reader)?;
            let query = p.split_once('?').map(|(_, q)| q).unwrap_or("");
            let param = |k: &str| {
                query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix(&format!("{k}=")))
                    .and_then(|s| s.parse::<u64>().ok())
            };
            let since = param("since");
            let read = |db: &crate::db::Database| match since {
                Some(after) => crate::events::read_since(&db.root, after),
                None => crate::events::read(&db.root),
            };
            // Sampled before the read; an event landing between the two is
            // then caught by the read rather than hidden by a matching tip.
            let mut tip = crate::events::tip_seq(&db.root)?;
            let mut events = read(db)?;
            // Long-poll: hold the connection up to `wait` (≤30s) for new events.
            if let Some(wait) = param("wait").map(|w| w.min(30)) {
                let mut waited = 0;
                while events.is_empty() && waited < wait {
                    std::thread::sleep(Duration::from_secs(1));
                    waited += 1;
                    // Poll the tip, not the log: a full re-read per second cost
                    // O(log length) for as long as a console stayed connected.
                    let latest = crate::events::tip_seq(&db.root)?;
                    if latest != tip {
                        tip = latest;
                        events = read(db)?;
                    }
                }
            }
            // Opt-in: verify walks the whole log. Absent rather than `false`
            // when unasked, so "not checked" cannot read as "checked".
            let mut body = json!({ "events": events });
            if param("verify") == Some(1) {
                body["chain_verified"] = json!(crate::events::verify(&db.root).is_ok());
            }
            Ok(Response::Json(200, body))
        }

        // ---- erasure (GDPR right-to-be-forgotten) ----
        ("POST", "/v1/erasure") => {
            require_untenanted(req, Role::Admin)?;
            let v = parse_json(&req.body)?;
            let subject = str_field(&v, "subject")?;
            let reason = v.get("reason").and_then(Value::as_str).unwrap_or("request");
            let requested_by = req.principal.as_ref().map(|p| p.key_id.as_str());
            let _w = state.write_guard();
            gate_write(db, req, "erasure", "")?;
            let record = crate::erasure::erase_subject(
                engine,
                subject,
                crate::erasure::EraseOptions {
                    reason,
                    requested_by,
                    signer: state.audit_signer.as_ref(),
                },
            )?;
            record.announce(&db.root);
            Ok(Response::Json(200, serde_json::to_value(record)?))
        }

        ("GET", "/v1/erasure") => {
            require_untenanted(req, Role::Reader)?;
            let records: Vec<Value> = crate::events::read(&db.root)?
                .into_iter()
                .filter(|e| e.kind == "erasure")
                .map(|e| e.data)
                .collect();
            Ok(Response::Json(200, json!({"records": records})))
        }

        _ => Ok(Response::Json(404, err_json(404, "no such route"))),
    }
}

/// A throwaway CA and a leaf for `names`, as PEM files in `dir`:
/// `(ca, cert, key)`.
#[cfg(all(test, feature = "tls"))]
pub(crate) fn mint_cert(
    dir: &std::path::Path,
    names: &[&str],
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
    let issuer = Issuer::new(ca, ca_key);
    let key = KeyPair::generate().unwrap();
    let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
    let leaf = CertificateParams::new(names).unwrap();
    let cert_pem = leaf.signed_by(&key, &issuer).unwrap().pem();

    std::fs::create_dir_all(dir).unwrap();
    let paths = (
        dir.join("ca.pem"),
        dir.join("cert.pem"),
        dir.join("key.pem"),
    );
    std::fs::write(&paths.0, ca_pem).unwrap();
    std::fs::write(&paths.1, cert_pem).unwrap();
    std::fs::write(&paths.2, key.serialize_pem()).unwrap();
    paths
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::auth::add_key;
    use crate::db::Database;
    use crate::sync::http_request;

    #[test]
    fn only_loopback_names_count_as_local_origin() {
        for ok in [
            "localhost",
            "localhost:7117",
            "127.0.0.1",
            "127.0.0.1:7117",
            "127.1.2.3:80",
            "[::1]",
            "[::1]:7117",
        ] {
            assert!(host_is_local(Some(ok)), "{ok} should be local");
        }
        // A rebound attacker domain resolves to 127.0.0.1 but still sends its
        // own name in Host, which is what makes the token unreadable to it.
        for bad in [
            "evil.com",
            "evil.com:7117",
            "127.0.0.1.evil.com",
            "localhost.evil.com",
            "[dead::beef]:7117",
            "",
        ] {
            assert!(!host_is_local(Some(bad)), "{bad} should not be local");
        }
        assert!(!host_is_local(None), "absent Host is not local");
    }

    #[test]
    fn header_read_parses_then_stops_at_the_blank_line() {
        let raw = b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\nBODYBYTES";
        let mut r = BufReader::new(&raw[..]);
        let out = read_head(&mut r, Instant::now() + Duration::from_secs(5)).unwrap();
        let HeadRead::Complete(head) = out else {
            panic!("expected a complete header block")
        };
        assert_eq!(head, "GET /v1/health HTTP/1.1\r\nHost: localhost\r\n");
        // The body must be left unconsumed for the caller.
        let mut rest = Vec::new();
        r.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, b"BODYBYTES");
    }

    #[test]
    fn header_read_rejects_an_oversized_block() {
        let mut raw = b"GET / HTTP/1.1\r\n".to_vec();
        raw.extend_from_slice(b"X-Pad: ");
        raw.extend(std::iter::repeat_n(b'A', MAX_HEADER_BYTES));
        raw.extend_from_slice(b"\r\n\r\n");
        let mut r = BufReader::new(&raw[..]);
        let out = read_head(&mut r, Instant::now() + Duration::from_secs(5)).unwrap();
        assert!(matches!(out, HeadRead::TooLarge));
    }

    #[test]
    fn header_read_stops_at_the_deadline_mid_line() {
        // One byte at a time and never a newline: the shape `read_line` cannot
        // bound, because its internal loop resets the socket timeout on every
        // byte. Checking the deadline only between lines never fires here.
        struct Dribble;
        impl std::io::Read for Dribble {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                std::thread::sleep(Duration::from_millis(1));
                buf[0] = b'A';
                Ok(1)
            }
        }
        let started = Instant::now();
        let mut r = BufReader::with_capacity(1, Dribble);
        let out = read_head(&mut r, started + Duration::from_millis(60)).unwrap();
        assert!(matches!(out, HeadRead::TimedOut));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "deadline must bound a single unterminated line"
        );
    }

    #[test]
    fn bearer_compare_matches_only_exact_tokens() {
        assert!(bearer_matches(Some("nlk_abc"), "nlk_abc"));
        assert!(!bearer_matches(Some("nlk_abd"), "nlk_abc"));
        assert!(!bearer_matches(Some("nlk_ab"), "nlk_abc"));
        assert!(!bearer_matches(Some("nlk_abcd"), "nlk_abc"));
        assert!(!bearer_matches(None, "nlk_abc"));
    }

    fn start_server(tmp: &TempDir, no_auth: bool) -> (ServerHandle, String, Option<String>) {
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let token = if no_auth {
            None
        } else {
            Some(add_key(&root, "test", Role::Admin, None).unwrap())
        };
        let engine = Engine::open(&root).unwrap();
        let handle = start(
            engine,
            ServerConfig {
                addr: "127.0.0.1:0".into(),
                allow_remote: false,
                no_auth: false,
                cors_origin: None,
                bootstrap: false,
                audit_signing_key: None,
                ..ServerConfig::default()
            },
        )
        .unwrap();
        let url = format!("http://{}", handle.addr);
        (handle, url, token)
    }

    fn post_json(url: &str, path: &str, token: Option<&str>, body: serde_json::Value) -> Value {
        let raw = http_request(
            url,
            "POST",
            path,
            token,
            &[("content-type", "application/json")],
            Some(body.to_string().as_bytes()),
        )
        .unwrap();
        serde_json::from_slice(&raw).unwrap()
    }

    #[test]
    fn health_and_auth_gates() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, token) = start_server(&tmp, false);

        // Health works without auth? No — everything is behind auth.
        let unauthed = http_request(&url, "GET", "/v1/health", None, &[], None);
        assert!(unauthed.is_err(), "requests without token must be rejected");

        let ok = http_request(&url, "GET", "/v1/health", token.as_deref(), &[], None).unwrap();
        let v: Value = serde_json::from_slice(&ok).unwrap();
        assert_eq!(v["ok"], true);

        handle.shutdown();
    }

    // Two-way: every route arm is in docs/openapi.json and nothing else is.
    #[test]
    fn openapi_lists_exactly_the_served_routes() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let source = std::fs::read_to_string(root.join("src/server.rs")).unwrap();
        let mut served = std::collections::BTreeSet::new();
        for line in source.lines() {
            let Some(arm) = line.strip_prefix("        (\"") else {
                continue;
            };
            let (Some(method), Some(at)) = (arm.split('"').next(), arm.find("\"/v1/")) else {
                continue;
            };
            let path = arm[at + 1..].split('"').next().unwrap();
            let path = match path.strip_suffix('/') {
                Some(prefix) => format!("{prefix}/{{hash}}"),
                None => path.to_string(),
            };
            served.insert(format!("{method} {path}"));
        }
        let spec: Value =
            serde_json::from_slice(&std::fs::read(root.join("docs/openapi.json")).unwrap())
                .unwrap();
        let mut described = std::collections::BTreeSet::new();
        for (path, methods) in spec["paths"].as_object().unwrap() {
            for method in methods.as_object().unwrap().keys() {
                described.insert(format!("{} {path}", method.to_uppercase()));
            }
        }
        assert!(served.len() >= 30, "route arms not found: {served:?}");
        assert_eq!(served, described);
    }

    #[test]
    fn caller_cut_chunks_carry_vectors_into_search_and_proofs() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, token) = start_server(&tmp, false);
        let token = token.as_deref();
        let ingest = |body: Value| {
            http_request(
                &url,
                "POST",
                "/v1/documents",
                token,
                &[("content-type", "application/json")],
                Some(body.to_string().as_bytes()),
            )
        };

        let doc = post_json(
            &url,
            "/v1/documents",
            token,
            json!({"head": "main", "source": "kb.md", "chunks": [
                {"text": "cats purr when content", "embedding": [1.0, 0.0, 0.0]},
                {"text": "invoices are due in thirty days", "embedding": [0.0, 1.0, 0.0]},
            ]}),
        );
        let found = post_json(
            &url,
            "/v1/search",
            token,
            json!({"at": "main", "mode": "vector", "embedding": [0.1, 0.9, 0.0], "top_k": 1}),
        );
        assert_eq!(found["commit"], doc["commit"]);
        let hit = &found["hits"][0];
        assert!(
            hit["preview"].as_str().unwrap().contains("invoices"),
            "{found}"
        );
        let proof = post_json(
            &url,
            "/v1/proofs/chunk",
            token,
            json!({"commit": found["commit"], "chunk": hit["chunk"], "include_content": true}),
        );
        let verified = post_json(&url, "/v1/proofs/verify", token, proof);
        assert_eq!(verified["valid"], true, "{verified}");

        // Erasing a subject takes its text (one blob: the only chunk is also
        // the original) and its vector.
        post_json(
            &url,
            "/v1/documents",
            token,
            json!({"head": "main", "source": "u1.md", "metadata": {"subject": "u1"}, "chunks": [
                {"text": "ada lives on elm street", "embedding": [0.0, 0.0, 1.0]},
            ]}),
        );
        let nearest = |v: Value| {
            let body = json!({"at": "main", "mode": "vector", "embedding": v, "top_k": 1});
            post_json(&url, "/v1/search", token, body)["hits"][0]["preview"].to_string()
        };
        assert!(nearest(json!([0.0, 0.0, 1.0])).contains("elm street"));
        let erased = post_json(&url, "/v1/erasure", token, json!({"subject": "u1"}));
        assert_eq!(erased["blobs"].as_array().unwrap().len(), 2, "{erased}");
        assert!(!nearest(json!([0.0, 0.0, 1.0])).contains("elm street"));

        for (bad, why) in [
            (
                json!({"chunks": [{"text": "a", "embedding": [1.0]}, {"text": "b"}]}),
                "every chunk",
            ),
            (
                json!({"chunks": [{"text": "a", "embedding": [1.0, 0.0]}]}),
                "dimensions",
            ),
            (
                json!({"chunks": [{"text": "a"}], "chunk_size": 128}),
                "do not apply",
            ),
            (json!({"chunks": []}), "at least one chunk"),
        ] {
            let mut body = bad;
            body["head"] = json!("main");
            body["source"] = json!("bad.md");
            let refused = ingest(body).unwrap_err().to_string();
            assert!(
                refused.contains("400") && refused.contains(why),
                "{why}: {refused}"
            );
        }

        handle.shutdown();
    }

    #[test]
    fn end_to_end_ingest_search_prove_over_http() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, token) = start_server(&tmp, false);
        let token = token.as_deref();

        let doc = post_json(
            &url,
            "/v1/documents",
            token,
            serde_json::json!({
                "head": "main",
                "source": "kb.txt",
                "text": "rust is a systems programming language",
                "chunk_size": 128,
                "overlap": 0
            }),
        );
        assert!(doc["commit"].is_string(), "ingest failed: {doc}");

        let search = post_json(
            &url,
            "/v1/search",
            token,
            serde_json::json!({
                "at": "main",
                "mode": "semantic",
                "query": "rust systems",
                "top_k": 5
            }),
        );
        let hits = search["hits"].as_array().unwrap();
        assert!(!hits.is_empty());
        assert!(search["audit_manifest"].is_string());

        let long = "a ".repeat(crate::engine::MAX_QUERY_BYTES / 2 + 1);
        let oversized = http_request(
            &url,
            "POST",
            "/v1/search",
            token,
            &[("content-type", "application/json")],
            Some(
                serde_json::json!({"at": "main", "query": long})
                    .to_string()
                    .as_bytes(),
            ),
        );
        assert!(oversized.unwrap_err().to_string().contains("64 KiB"));

        // The same search, once its record cannot be written, must not serve hits.
        use std::fs;
        let ref_path = tmp.path().join("db/refs/records/main");
        let saved = fs::read(&ref_path).unwrap();
        fs::remove_file(&ref_path).unwrap();
        fs::create_dir_all(ref_path.join("blocked")).unwrap();
        let failed = http_request(
            &url,
            "POST",
            "/v1/search",
            token,
            &[("content-type", "application/json")],
            Some(
                serde_json::json!({"at": "main", "mode": "semantic", "query": "rust systems"})
                    .to_string()
                    .as_bytes(),
            ),
        );
        assert!(failed.is_err(), "search served with a failed record");
        fs::remove_dir_all(&ref_path).unwrap();
        fs::write(&ref_path, saved).unwrap();

        // A run may cite the search's record, but not an unrelated hash.
        let run = |retrievals: Value| {
            http_request(
                &url,
                "POST",
                "/v1/runs",
                token,
                &[("content-type", "application/json")],
                Some(
                    json!({"head": "main", "model": "m", "retrievals": retrievals})
                        .to_string()
                        .as_bytes(),
                ),
            )
        };
        assert!(run(json!([search["audit_manifest"]])).is_ok());
        assert!(run(json!([search["commit"]])).is_err());

        // Prove the top hit and verify it server-side.
        let proof = post_json(
            &url,
            "/v1/proofs/chunk",
            token,
            serde_json::json!({
                "commit": search["commit"],
                "chunk": hits[0]["chunk"],
                "include_content": true
            }),
        );
        let verdict = post_json(
            &url,
            "/v1/proofs/verify",
            token,
            serde_json::json!({"proof_cbor": proof["proof_cbor"]}),
        );
        assert_eq!(verdict["valid"], true, "{verdict}");

        handle.shutdown();
    }

    #[test]
    fn tenant_keys_are_hard_partitioned() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let admin = add_key(&root, "root", Role::Admin, None).unwrap();
        let acme = add_key(&root, "acme-key", Role::Writer, Some("acme")).unwrap();
        let engine = Engine::open(&root).unwrap();
        let handle = start(
            engine,
            ServerConfig {
                addr: "127.0.0.1:0".into(),
                allow_remote: false,
                no_auth: false,
                cors_origin: None,
                bootstrap: false,
                audit_signing_key: None,
                ..ServerConfig::default()
            },
        )
        .unwrap();
        let url = format!("http://{}", handle.addr);

        // Tenant ingests under its own head — works, tenant auto-stamped.
        let doc = post_json(
            &url,
            "/v1/documents",
            Some(&acme),
            serde_json::json!({
                "head": "acme/kb",
                "source": "acme.txt",
                "text": "acme internal secret roadmap details",
            }),
        );
        assert!(doc["commit"].is_string(), "{doc}");

        // Tenant cannot touch a foreign head.
        let foreign = http_request(
            &url,
            "POST",
            "/v1/state/set",
            Some(&acme),
            &[],
            Some(br#"{"head":"main","key":"aw==","value":"aw=="}"#),
        );
        assert!(foreign.is_err());

        // Tenant cannot reach below-the-boundary endpoints.
        let refs = http_request(&url, "GET", "/v1/refs", Some(&acme), &[], None);
        assert!(refs.is_err());

        // A DIFFERENT tenant searching the same commit gets nothing: its
        // key forces filter.tenant="rival", and acme-stamped chunks fail it.
        let rival = add_key(&root, "rival-key", Role::Writer, Some("rival")).unwrap();
        let commit = doc["commit"].as_str().unwrap();
        let rival_doc = post_json(
            &url,
            "/v1/documents",
            Some(&rival),
            serde_json::json!({"head": "rival/kb", "source": "r.txt", "text": "rival notes"}),
        );
        assert!(rival_doc["commit"].is_string(), "{rival_doc}");
        let cross = post_json(
            &url,
            "/v1/search",
            Some(&rival),
            serde_json::json!({
                "at": "rival/kb",
                "mode": "semantic",
                "query": "roadmap secret"
            }),
        );
        assert!(
            cross["hits"].as_array().unwrap().is_empty(),
            "tenant must never see another tenant's chunks: {cross}"
        );
        // Nor search acme's commit through its own head: not in its history.
        let foreign_commit = http_request(
            &url,
            "POST",
            "/v1/search",
            Some(&rival),
            &[],
            Some(
                serde_json::json!({"at": "rival/kb", "commit": commit, "query": "roadmap"})
                    .to_string()
                    .as_bytes(),
            ),
        );
        assert!(foreign_commit.is_err());

        // Proofs: a tenant names its own head, and the commit must be in it.
        let acme_chunk = post_json(
            &url,
            "/v1/search",
            Some(&acme),
            serde_json::json!({"at": "acme/kb", "mode": "semantic", "query": "roadmap"}),
        )["hits"][0]["chunk"]
            .clone();
        let prove = |key: &str, body: serde_json::Value| {
            http_request(
                &url,
                "POST",
                "/v1/proofs/chunk",
                Some(key),
                &[],
                Some(body.to_string().as_bytes()),
            )
        };
        assert!(
            prove(
                &acme,
                serde_json::json!({"head": "acme/kb", "commit": commit, "chunk": acme_chunk})
            )
            .is_ok()
        );
        assert!(
            prove(
                &rival,
                serde_json::json!({"commit": commit, "chunk": acme_chunk})
            )
            .is_err()
        );
        assert!(
            prove(
                &rival,
                serde_json::json!({"head": "rival/kb", "commit": commit, "chunk": acme_chunk})
            )
            .is_err()
        );

        // Raw blob uploads are salted in the caller's namespace.
        let upload = |key: &str| -> Value {
            serde_json::from_slice(
                &http_request(
                    &url,
                    "POST",
                    "/v1/blobs",
                    Some(key),
                    &[],
                    Some(b"same bytes"),
                )
                .unwrap(),
            )
            .unwrap()
        };
        assert_ne!(upload(&acme)["hash"], upload(&rival)["hash"]);
        assert_ne!(upload(&acme)["hash"], upload(&admin)["hash"]);
        assert_eq!(upload(&acme)["hash"], upload(&acme)["hash"]);

        // The admin (trust root, untenanted) can see everything, scoped or not.
        let scoped = post_json(
            &url,
            "/v1/search",
            Some(&admin),
            serde_json::json!({
                "at": "acme/kb",
                "mode": "semantic",
                "query": "roadmap",
                "filter": {"tenant": "acme"}
            }),
        );
        assert!(!scoped["hits"].as_array().unwrap().is_empty());

        handle.shutdown();
    }

    #[test]
    fn every_search_is_recorded() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, token) = start_server(&tmp, false);
        let reader = add_key(&tmp.path().join("db"), "reader", Role::Reader, None).unwrap();
        let doc = post_json(
            &url,
            "/v1/documents",
            token.as_deref(),
            serde_json::json!({"head": "main", "source": "kb", "text": "recorded policy text"}),
        );
        let commit = doc["commit"].as_str().unwrap();

        // A reader cannot opt out: each search lands in the head's chain.
        for body in [
            serde_json::json!({"at": "main", "mode": "semantic", "query": "policy"}),
            serde_json::json!({"at": "main", "commit": commit, "mode": "semantic", "query": "policy"}),
        ] {
            let res = post_json(&url, "/v1/search", Some(&reader), body);
            assert!(res["audit_manifest"].is_string(), "{res}");
        }
        let queries = post_json(
            &url,
            "/v1/audit/queries",
            token.as_deref(),
            serde_json::json!({"head": "main"}),
        );
        let mut seqs: Vec<u64> = queries["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["seq"].as_u64().unwrap())
            .collect();
        seqs.sort();
        assert_eq!(seqs, vec![0, 1]);

        // No head to record on, so a bare commit hash is refused.
        let bare = http_request(
            &url,
            "POST",
            "/v1/search",
            Some(&reader),
            &[("content-type", "application/json")],
            Some(
                serde_json::json!({"at": commit, "query": "policy"})
                    .to_string()
                    .as_bytes(),
            ),
        );
        assert!(bare.is_err());

        handle.shutdown();
    }

    #[test]
    fn compliance_and_audit_endpoints() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, token) = start_server(&tmp, false);
        let token = token.as_deref();

        post_json(
            &url,
            "/v1/documents",
            token,
            serde_json::json!({"head": "main", "source": "kb", "text": "auditable policy corpus text"}),
        );
        let search = post_json(
            &url,
            "/v1/search",
            token,
            serde_json::json!({"at": "main", "mode": "semantic", "query": "policy"}),
        );
        // An audited search commits its own record; no follow-up commit needed.
        assert!(search["audit_manifest"].is_string());
        post_json(
            &url,
            "/v1/checkpoints",
            token,
            serde_json::json!({"head": "main"}),
        );

        // Compliance summary: chain intact, one retrieval in window.
        let summary: Value = serde_json::from_slice(
            &http_request(&url, "GET", "/v1/compliance/summary", token, &[], None).unwrap(),
        )
        .unwrap();
        let head = &summary["heads"][0];
        assert_eq!(head["chain"]["intact"], true);
        assert!(head["retrievals_30d"].as_u64().unwrap() >= 1);

        // Audit queries return the recorded retrieval.
        let queries = post_json(
            &url,
            "/v1/audit/queries",
            token,
            serde_json::json!({"head": "main"}),
        );
        assert!(!queries["records"].as_array().unwrap().is_empty());

        // Export returns a bundle that the offline verifier accepts.
        let bundle = http_request(
            &url,
            "POST",
            "/v1/audit/export",
            token,
            &[("content-type", "application/json")],
            Some(br#"{"head":"main"}"#),
        )
        .unwrap();
        let path = tmp.path().join("dl.nelaudit");
        std::fs::write(&path, &bundle).unwrap();
        let report = crate::audit::verify_bundle(&path, None, false).unwrap();
        assert_eq!(report.retrievals, 1);
        // No --sign-key configured, so this bundle carries only the unkeyed
        // footer and must not pass as signed evidence.
        assert!(
            crate::audit::verify_bundle(&path, None, true).is_err(),
            "an unsigned bundle must fail when a signature is required"
        );

        handle.shutdown();
    }

    #[test]
    fn client_signed_searches_get_receipts_that_reconcile() {
        use crate::signing::{MlDsaSigner, MlDsaVerifier, generate_keypair_file};
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let admin = add_key(&root, "admin", Role::Admin, None).unwrap();
        let agent = add_key(&root, "agent", Role::Reader, None).unwrap();
        let client_key = tmp.path().join("client.key");
        let client_hex = generate_keypair_file(&client_key).unwrap();
        crate::auth::set_client_key(&root, "agent", &client_hex).unwrap();
        let server_key = tmp.path().join("server.key");
        let server_hex = generate_keypair_file(&server_key).unwrap();
        let handle = start(
            Engine::open(&root).unwrap(),
            ServerConfig {
                addr: "127.0.0.1:0".into(),
                allow_remote: false,
                no_auth: false,
                cors_origin: None,
                bootstrap: false,
                audit_signing_key: Some(server_key),
                ..ServerConfig::default()
            },
        )
        .unwrap();
        let url = format!("http://{}", handle.addr);
        post_json(
            &url,
            "/v1/documents",
            Some(&admin),
            json!({"head": "main", "source": "kb", "text": "alpha beta corpus"}),
        );
        let search = |body: &Value| {
            http_request(
                &url,
                "POST",
                "/v1/search",
                Some(&agent),
                &[],
                Some(body.to_string().as_bytes()),
            )
            .map(|raw| serde_json::from_slice::<Value>(&raw).unwrap())
        };
        let query = json!({"at": "main", "mode": "semantic", "query": "corpus"});
        assert!(
            search(&query).is_err(),
            "unsigned search by a client-keyed API key"
        );

        let request = json!({
            "at": "main", "mode": "semantic", "query": "corpus",
            "nonce": hex::encode([5u8; 16]),
        })
        .to_string();
        let signer = MlDsaSigner::from_seed_file(&client_key).unwrap();
        let envelope = json!({
            "request": request,
            "signature": hex::encode(signer.sign_bytes(request.as_bytes())),
        });
        let forged = json!({
            "request": request.replace("corpus", "alpha"),
            "signature": envelope["signature"],
        });
        assert!(search(&forged).is_err(), "request altered after signing");

        let served = search(&envelope).unwrap();
        let receipt: crate::audit::Receipt =
            serde_json::from_value(served["receipt"].clone()).unwrap();
        let server = MlDsaVerifier::from_public_hex(&server_hex).unwrap();
        let client = MlDsaVerifier::from_public_hex(&client_hex).unwrap();
        let (record, qm) = crate::audit::verify_receipt(&receipt, &server).unwrap();
        assert_eq!(served["audit_manifest"], record.to_string());
        assert_eq!(qm.hits.len(), served["hits"].as_array().unwrap().len());
        crate::signing::verify_request(qm.request.as_ref().unwrap(), &client).unwrap();

        let db = Database::open(&root).unwrap();
        let first = tmp.path().join("first.nelaudit");
        crate::audit::export(&db, "main", 0, u64::MAX, &first, None).unwrap();
        // Client signatures are checked with no receipts and no server key.
        let report =
            crate::audit::reconcile(&first, &[], None, std::slice::from_ref(&client)).unwrap();
        assert_eq!(report.requests_verified, 1);
        let report = crate::audit::reconcile(
            &first,
            std::slice::from_ref(&receipt),
            Some(&server),
            std::slice::from_ref(&client),
        )
        .unwrap();
        assert_eq!((report.not_covered, report.requests_verified), (0, 1));

        // The signature on a record of another query is refused; without the
        // signed bytes it counts as signed, not as tied to the record.
        let (entries, _, _) = crate::audit::read_bundle(&first).unwrap();
        let rebuilt = |name: &str, entries: Vec<(String, Vec<u8>)>| {
            let path = tmp.path().join(name);
            std::fs::write(&path, crate::audit::build_bundle(&entries, None)).unwrap();
            crate::audit::reconcile(&path, &[], None, std::slice::from_ref(&client))
        };
        let mut forged = qm.clone();
        forged.query_text = Some(forged.request.as_ref().unwrap().body);
        let mut with_forged: Vec<_> = entries.clone().into_iter().collect();
        with_forged.push((
            "objects/forged".into(),
            crate::canonical::to_cbor(&forged).unwrap(),
        ));
        let err = rebuilt("forged.nelaudit", with_forged).unwrap_err();
        assert!(err.to_string().contains("another query"), "{err}");
        let bare = entries
            .into_iter()
            .filter(|(name, _)| !name.starts_with("requests/"))
            .collect();
        let report = rebuilt("bare.nelaudit", bare).unwrap();
        assert_eq!((report.requests_verified, report.requests_unbound), (0, 1));

        // A repeated envelope is refused, and nothing is recorded for it.
        let err = search(&envelope).unwrap_err().to_string();
        assert!(
            err.contains("400") && err.contains("already served"),
            "{err}"
        );
        assert_eq!(crate::audit::chain(&db, "main").unwrap().len(), 1);

        // A receipt convicts a bundle that omits its record.
        let request = request.replace(&hex::encode([5u8; 16]), &hex::encode([6u8; 16]));
        let resigned = json!({
            "request": request,
            "signature": hex::encode(signer.sign_bytes(request.as_bytes())),
        });
        let later: crate::audit::Receipt =
            serde_json::from_value(search(&resigned).unwrap()["receipt"].clone()).unwrap();
        let err = crate::audit::reconcile(&first, &[receipt, later], Some(&server), &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("dropped a record"), "{err}");

        // A server that recorded one request twice is shown by its bundle.
        let (tip, mut again) = crate::audit::tip_record(&db, "main").unwrap().unwrap();
        again.log_spine = crate::audit::spine_after(tip, &again).unwrap();
        again.seq += 1;
        again.prev = Some(tip);
        let forged = db.manifest_store.put_manifest(&again).unwrap();
        db.refs.record_set("main", forged).unwrap();
        let second = tmp.path().join("second.nelaudit");
        crate::audit::export(&db, "main", 0, u64::MAX, &second, None).unwrap();
        let err = crate::audit::verify_bundle(&second, None, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("replayed"), "{err}");
        handle.shutdown();
    }

    #[test]
    fn witnesses_cosign_and_bundles_need_a_quorum() {
        use crate::signing::{MlDsaSigner, MlDsaVerifier, generate_keypair_file};
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let admin = add_key(&root, "admin", Role::Admin, None).unwrap();
        let server_key = tmp.path().join("server.key");
        let server_hex = generate_keypair_file(&server_key).unwrap();
        let handle = start(
            Engine::open(&root).unwrap(),
            ServerConfig {
                addr: "127.0.0.1:0".into(),
                audit_signing_key: Some(server_key),
                ..Default::default()
            },
        )
        .unwrap();
        let url = format!("http://{}", handle.addr);
        let token = Some(admin.as_str());
        post_json(
            &url,
            "/v1/documents",
            token,
            json!({"head": "main", "source": "kb", "text": "alpha beta corpus"}),
        );
        let advance = || {
            post_json(
                &url,
                "/v1/search",
                token,
                json!({"at": "main", "mode": "semantic", "query": "corpus"}),
            );
            post_json(&url, "/v1/checkpoints", token, json!({"head": "main"}));
        };
        let server = MlDsaVerifier::from_public_hex(&server_hex).unwrap();
        let witness = |name: &str| {
            let key = tmp.path().join(name);
            let hex = generate_keypair_file(&key).unwrap();
            (
                MlDsaSigner::from_seed_file(&key).unwrap(),
                hex,
                tmp.path().join(format!("{name}.state")),
            )
        };
        let witnesses = [witness("a.key"), witness("b.key")];
        let (_, outsider, _) = witness("c.key");
        // Two rounds: the second must extend what each witness cosigned first.
        for _ in 0..2 {
            advance();
            for (signer, _, state) in &witnesses {
                crate::witness::witness_round(&url, token, "main", state, signer, Some(&server))
                    .unwrap();
            }
        }

        let db = Database::open(&root).unwrap();
        let bundle = tmp.path().join("w.nelaudit");
        crate::audit::export(&db, "main", 0, u64::MAX, &bundle, None).unwrap();
        crate::audit::verify_bundle(&bundle, None, false).unwrap();
        let keys = |hexes: &[&str]| -> Vec<MlDsaVerifier> {
            hexes
                .iter()
                .map(|h| MlDsaVerifier::from_public_hex(h).unwrap())
                .collect()
        };
        let both = keys(&[&witnesses[0].1, &witnesses[1].1]);
        assert_eq!(
            crate::witness::check_witnesses(&bundle, &both, 2)
                .unwrap()
                .len(),
            2
        );
        let err = crate::witness::check_witnesses(&bundle, &keys(&[&witnesses[0].1, &outsider]), 2)
            .unwrap_err()
            .to_string();
        assert!(err.contains("1 of the 2"), "{err}");
        handle.shutdown();
    }

    #[test]
    fn configured_signing_key_makes_http_exports_verifiable() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let key = add_key(&root, "k", Role::Admin, None).unwrap();
        let token = Some(key.as_str());
        let key_path = tmp.path().join("audit.key");
        let public_hex = crate::signing::generate_keypair_file(&key_path).unwrap();

        let engine = Engine::open(&root).unwrap();
        let handle = start(
            engine,
            ServerConfig {
                addr: "127.0.0.1:0".into(),
                allow_remote: false,
                no_auth: false,
                cors_origin: None,
                bootstrap: false,
                audit_signing_key: Some(key_path),
                ..ServerConfig::default()
            },
        )
        .unwrap();
        let url = format!("http://{}", handle.addr);

        post_json(
            &url,
            "/v1/documents",
            token,
            serde_json::json!({"head": "main", "source": "kb", "text": "alpha beta corpus"}),
        );
        post_json(
            &url,
            "/v1/search",
            token,
            serde_json::json!({"at": "main", "mode": "semantic", "query": "corpus"}),
        );
        post_json(
            &url,
            "/v1/checkpoints",
            token,
            serde_json::json!({"head": "main"}),
        );

        let bundle = http_request(
            &url,
            "POST",
            "/v1/audit/export",
            token,
            &[("content-type", "application/json")],
            Some(br#"{"head":"main"}"#),
        )
        .unwrap();
        let path = tmp.path().join("signed.nelaudit");
        std::fs::write(&path, &bundle).unwrap();

        let report = crate::audit::verify_bundle(&path, Some(&public_hex), true)
            .expect("a server-signed bundle must verify under require_signature");
        let key_id = crate::signing::key_id(&hex::decode(&public_hex).unwrap());
        assert_eq!(
            report.bundle_key_id,
            Some(key_id.clone()),
            "bundle must name the signing key"
        );

        // Checkpoints made through the server are signed with the same key.
        assert_eq!(
            report.checkpoints_signed, 1,
            "server checkpoints must be signed"
        );

        // Commits made through the server carry its signature.
        assert!(report.commits_signed > 0, "server commits must be signed");
        assert_eq!(report.commit_keys, vec![key_id]);

        // Erasure records are signed with the same key.
        let erased = post_json(
            &url,
            "/v1/erasure",
            token,
            serde_json::json!({"subject": "nobody", "reason": "test"}),
        );
        let record: crate::erasure::ErasureRecord = serde_json::from_value(erased).unwrap();
        crate::erasure::verify_record(&record, &public_hex).expect("signed erasure record");

        handle.shutdown();
    }

    #[test]
    fn cors_preflight_answered_without_auth() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        add_key(&root, "k", Role::Admin, None).unwrap();
        let engine = Engine::open(&root).unwrap();
        let handle = start(
            engine,
            ServerConfig {
                addr: "127.0.0.1:0".into(),
                allow_remote: false,
                no_auth: false,
                cors_origin: Some("http://localhost:8089".into()),
                bootstrap: false,
                audit_signing_key: None,
                ..ServerConfig::default()
            },
        )
        .unwrap();
        let url = format!("http://{}", handle.addr);
        // OPTIONS carries no bearer token; must still succeed with CORS headers.
        let raw = http_request(&url, "OPTIONS", "/v1/compliance/summary", None, &[], None).unwrap();
        assert!(raw.is_empty(), "preflight body should be empty");
        handle.shutdown();
    }

    #[test]
    fn bootstrap_token_admits_loopback_and_serves_console() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        // No keys minted: the loopback bootstrap token must let serve start.
        let engine = Engine::open(&root).unwrap();
        let handle = start(
            engine,
            ServerConfig {
                addr: "127.0.0.1:0".into(),
                allow_remote: false,
                no_auth: false,
                cors_origin: None,
                bootstrap: true,
                audit_signing_key: None,
                ..ServerConfig::default()
            },
        )
        .unwrap();
        let url = format!("http://{}", handle.addr);
        let token = handle
            .bootstrap_token
            .clone()
            .expect("bootstrap token minted");

        // API stays gated: no token -> 401; bootstrap token -> admin.
        assert!(http_request(&url, "GET", "/v1/health", None, &[], None).is_err());
        let ok = http_request(&url, "GET", "/v1/health", Some(&token), &[], None).unwrap();
        assert!(!ok.is_empty());
        http_request(&url, "GET", "/v1/refs", Some(&token), &[], None).unwrap();

        // Console shell is public (no token) and carries the injected bootstrap.
        if !console_assets::ASSETS.is_empty() {
            let html = http_request(&url, "GET", "/", None, &[], None).unwrap();
            let html = String::from_utf8_lossy(&html);
            assert!(
                html.contains("__NELEUS_BOOTSTRAP__"),
                "served index.html must inject the bootstrap token on loopback"
            );
        }
        handle.shutdown();
    }

    #[test]
    fn bootstrap_token_dies_with_the_first_key() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let config = || ServerConfig {
            addr: "127.0.0.1:0".into(),
            ..ServerConfig::default()
        };
        let handle = start(Engine::open(&root).unwrap(), config()).unwrap();
        let url = format!("http://{}", handle.addr);
        let token = handle.bootstrap_token.clone().unwrap();
        http_request(&url, "GET", "/v1/refs", Some(&token), &[], None).unwrap();

        add_key(&root, "k", Role::Admin, None).unwrap();
        assert!(http_request(&url, "GET", "/v1/refs", Some(&token), &[], None).is_err());
        if !console_assets::ASSETS.is_empty() {
            let html = http_request(&url, "GET", "/", None, &[], None).unwrap();
            assert!(!String::from_utf8_lossy(&html).contains(&token));
        }
        // Removing the last key does not bring the token back.
        crate::auth::remove_key(&root, "k").unwrap();
        assert!(http_request(&url, "GET", "/v1/refs", Some(&token), &[], None).is_err());
        handle.shutdown();

        add_key(&root, "k", Role::Admin, None).unwrap();
        let handle = start(Engine::open(&root).unwrap(), config()).unwrap();
        assert!(handle.bootstrap_token.is_none());
        handle.shutdown();
    }

    #[test]
    fn a_non_loopback_bind_needs_tls_here_or_in_front() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        add_key(&root, "k", Role::Admin, None).unwrap();
        let config = || ServerConfig {
            addr: "0.0.0.0:0".into(),
            allow_remote: true,
            ..ServerConfig::default()
        };
        let refused = start(Engine::open(&root).unwrap(), config()).err().unwrap();
        let refused = refused.to_string();
        assert!(refused.contains("--tls-cert"), "{refused}");
        assert!(refused.contains("--tls-proxy"), "{refused}");

        let fronted = ServerConfig {
            tls_proxy: true,
            ..config()
        };
        start(Engine::open(&root).unwrap(), fronted)
            .unwrap()
            .shutdown();
        #[cfg(feature = "tls")]
        {
            let (_, cert, key) = mint_cert(tmp.path(), &["localhost"]);
            let tls = ServerConfig {
                tls: Some((cert, key)),
                ..config()
            };
            start(Engine::open(&root).unwrap(), tls).unwrap().shutdown();
        }
    }

    #[cfg(not(feature = "tls"))]
    #[test]
    fn a_certificate_pair_needs_the_tls_feature() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let config = ServerConfig {
            addr: "127.0.0.1:0".into(),
            tls: Some(("cert.pem".into(), "key.pem".into())),
            ..ServerConfig::default()
        };
        let refused = start(Engine::open(&root).unwrap(), config).err().unwrap();
        assert!(refused.to_string().contains("`tls` feature"), "{refused}");
    }

    /// A TLS server presenting `(cert, key)`: `(handle, admin token)`.
    #[cfg(feature = "tls")]
    fn start_tls(
        tmp: &TempDir,
        cert: &std::path::Path,
        key: &std::path::Path,
    ) -> (ServerHandle, String) {
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let token = add_key(&root, "test", Role::Admin, None).unwrap();
        let config = ServerConfig {
            addr: "127.0.0.1:0".into(),
            tls: Some((cert.to_path_buf(), key.to_path_buf())),
            ..ServerConfig::default()
        };
        (start(Engine::open(&root).unwrap(), config).unwrap(), token)
    }

    /// `GET /v1/health` over `url`, trusting the system's roots plus `ca`.
    #[cfg(feature = "tls")]
    fn health(url: &str, token: &str, ca: Option<&std::path::Path>) -> Result<Vec<u8>> {
        let within = Duration::from_secs(10);
        crate::sync::request(
            url,
            "GET",
            "/v1/health",
            Some(token),
            &[],
            None,
            within,
            None,
            ca,
        )
    }

    #[cfg(feature = "tls")]
    #[test]
    fn https_round_trips_and_checks_the_certificate() {
        let tmp = TempDir::new().unwrap();
        let (ca, cert, key) = mint_cert(&tmp.path().join("a"), &["localhost", "127.0.0.1"]);
        let (handle, token) = start_tls(&tmp, &cert, &key);
        let port = handle.addr.port();

        for host in ["localhost", "127.0.0.1"] {
            let url = format!("https://{host}:{port}");
            let body = health(&url, &token, Some(&ca)).unwrap();
            let v: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(v["ok"], true);
            // A refusal still arrives as a typed status.
            let err = health(&url, "nlk_wrong", Some(&ca)).unwrap_err();
            let status = err.downcast_ref::<crate::sync::HttpStatus>().unwrap();
            assert_eq!(status.status, 401);
        }

        // A body of several TLS records each way.
        let url = format!("https://localhost:{port}");
        let sent: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let within = Duration::from_secs(10);
        let send = |method: &str, path: &str, body: Option<&[u8]>| {
            crate::sync::request(
                &url,
                method,
                path,
                Some(&token),
                &[],
                body,
                within,
                None,
                Some(&ca),
            )
            .unwrap()
        };
        let stored: Value =
            serde_json::from_slice(&send("POST", "/v1/blobs", Some(&sent))).unwrap();
        let path = format!("/v1/blobs/{}", stored["hash"].as_str().unwrap());
        assert_eq!(send("GET", &path, None), sent);

        // Signed by a CA the client does not trust.
        let err = health(&url, &token, None).unwrap_err();
        assert!(format!("{err:#}").contains("UnknownIssuer"), "{err:#}");
        let (other_ca, ..) = mint_cert(&tmp.path().join("b"), &["localhost"]);
        assert!(health(&url, &token, Some(&other_ca)).is_err());
        handle.shutdown();
    }

    #[cfg(feature = "tls")]
    #[test]
    fn https_refuses_a_certificate_for_another_name() {
        let tmp = TempDir::new().unwrap();
        let (ca, cert, key) = mint_cert(tmp.path(), &["other.example"]);
        let (handle, token) = start_tls(&tmp, &cert, &key);
        let url = format!("https://127.0.0.1:{}", handle.addr.port());
        let err = health(&url, &token, Some(&ca)).unwrap_err();
        assert!(format!("{err:#}").contains("not valid for name"), "{err:#}");
        handle.shutdown();
    }

    #[cfg(feature = "tls")]
    #[test]
    fn plain_http_to_a_tls_listener_fails_without_an_answer() {
        let tmp = TempDir::new().unwrap();
        let (_, cert, key) = mint_cert(tmp.path(), &["localhost"]);
        let (handle, token) = start_tls(&tmp, &cert, &key);
        let url = format!("http://{}", handle.addr);
        let err = health(&url, &token, None).unwrap_err();
        assert!(err.downcast_ref::<crate::sync::HttpStatus>().is_none());
        handle.shutdown();
    }

    #[cfg(feature = "tls")]
    #[test]
    fn a_new_certificate_pair_is_served_without_a_restart() {
        let tmp = TempDir::new().unwrap();
        let (old_ca, old_cert, old_key) = mint_cert(&tmp.path().join("old"), &["localhost"]);
        let (new_ca, new_cert, new_key) = mint_cert(&tmp.path().join("new"), &["localhost"]);
        let (cert, key) = (tmp.path().join("cert.pem"), tmp.path().join("key.pem"));
        std::fs::copy(&old_cert, &cert).unwrap();
        std::fs::copy(&old_key, &key).unwrap();
        let (handle, token) = start_tls(&tmp, &cert, &key);
        let url = format!("https://localhost:{}", handle.addr.port());
        health(&url, &token, Some(&old_ca)).unwrap();

        // Stamps are set by hand: two writes can share one mtime tick.
        let written = std::fs::metadata(&cert).unwrap().modified().unwrap();
        let touch = |path: &std::path::Path, secs: u64| {
            let file = std::fs::File::options().write(true).open(path).unwrap();
            file.set_modified(written + Duration::from_secs(secs))
                .unwrap();
        };
        std::fs::copy(&new_cert, &cert).unwrap();
        std::fs::copy(&new_key, &key).unwrap();
        touch(&cert, 10);
        touch(&key, 10);
        health(&url, &token, Some(&new_ca)).unwrap();
        assert!(health(&url, &token, Some(&old_ca)).is_err());

        // A pair that does not load leaves the last good one in place.
        std::fs::write(&cert, "not a certificate").unwrap();
        touch(&cert, 20);
        health(&url, &token, Some(&new_ca)).unwrap();
        std::fs::copy(&old_cert, &cert).unwrap();
        touch(&cert, 30);
        health(&url, &token, Some(&new_ca)).unwrap();

        // A pair written in two steps inside one mtime tick: the half-written
        // one is read first, and the whole one must still be picked up.
        let tick = std::time::SystemTime::now();
        let stamp = |path: &std::path::Path| {
            let file = std::fs::File::options().write(true).open(path).unwrap();
            file.set_modified(tick).unwrap();
        };
        std::fs::write(&cert, "not a certificate").unwrap();
        stamp(&cert);
        stamp(&key);
        health(&url, &token, Some(&new_ca)).unwrap();
        std::fs::copy(&old_cert, &cert).unwrap();
        std::fs::copy(&old_key, &key).unwrap();
        stamp(&cert);
        stamp(&key);
        health(&url, &token, Some(&old_ca)).unwrap();
        handle.shutdown();
    }

    #[cfg(feature = "tls")]
    #[test]
    fn the_handshake_is_tls_1_3_with_the_hybrid_key_exchange() {
        let tmp = TempDir::new().unwrap();
        let (ca, cert, key) = mint_cert(tmp.path(), &["127.0.0.1"]);
        let tls = Tls::open(&cert, &key).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        // Never answered: only the handshake matters here.
        let client = std::thread::spawn(move || health(&url, "nlk_any", Some(&ca)).is_err());
        let (tcp, _) = listener.accept().unwrap();
        let stream = tls.accept(tcp, Instant::now() + HEADER_DEADLINE).unwrap();
        assert_eq!(
            stream.conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        let group = stream.conn.negotiated_key_exchange_group().unwrap();
        assert_eq!(group.name(), rustls::NamedGroup::X25519MLKEM768);
        drop(stream);
        assert!(client.join().unwrap());
    }

    #[cfg(feature = "tls")]
    #[test]
    fn a_handshake_past_its_deadline_is_dropped() {
        let tmp = TempDir::new().unwrap();
        let (_, cert, key) = mint_cert(tmp.path(), &["localhost"]);
        let tls = Tls::open(&cert, &key).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        // Connected and silent.
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, _) = listener.accept().unwrap();
        // Backstop: without the deadline this read would never return.
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let err = tls.accept(stream, Instant::now()).err().unwrap();
        let err = err.downcast_ref::<std::io::Error>().unwrap();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn a_chunked_body_is_read() {
        let tmp = TempDir::new().unwrap();
        let (handle, _, token) = start_server(&tmp, false);
        let send = |chunks: &str| {
            let mut s = TcpStream::connect(handle.addr).unwrap();
            let head = format!(
                "POST /v1/runs/list HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\n\
                 Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n",
                handle.addr,
                token.as_deref().unwrap()
            );
            s.write_all(head.as_bytes()).unwrap();
            s.write_all(chunks.as_bytes()).unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };
        let ok = send("8\r\n{\"head\":\r\n7;x=1\r\n\"main\"}\r\n0\r\n\r\n");
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        assert!(ok.contains("\"runs\":[]"), "{ok}");
        assert!(send("zz\r\n").starts_with("HTTP/1.1 400"));
        let huge = format!("{:x}\r\n", MAX_JSON_BODY + 1);
        assert!(send(&huge).starts_with("HTTP/1.1 413"));
        handle.shutdown();
    }

    #[test]
    fn no_auth_refuses_a_foreign_origin() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let handle = start(
            Engine::open(&root).unwrap(),
            ServerConfig {
                addr: "127.0.0.1:0".into(),
                no_auth: true,
                ..ServerConfig::default()
            },
        )
        .unwrap();
        let url = format!("http://{}", handle.addr);
        let get =
            |origin: &str| http_request(&url, "GET", "/v1/refs", None, &[("origin", origin)], None);
        assert!(get("http://evil.example").is_err());
        assert!(get("null").is_err());
        get(&url).unwrap();
        http_request(&url, "GET", "/v1/refs", None, &[], None).unwrap();
        handle.shutdown();
    }

    #[test]
    fn pack_body_cap_needs_an_admin_upload() {
        use std::io::{Read, Write};
        let tmp = TempDir::new().unwrap();
        let (handle, _url, _admin) = start_server(&tmp, false);
        let reader = add_key(&tmp.path().join("db"), "r", Role::Reader, None).unwrap();
        // Declares a body over the JSON cap and never sends it.
        let status = |method: &str| {
            let mut s = TcpStream::connect(handle.addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            write!(
                s,
                "{method} /v1/pack HTTP/1.1\r\nhost: localhost\r\n\
                 authorization: Bearer {reader}\r\ncontent-length: 9000000\r\n\r\n"
            )
            .unwrap();
            let mut head = [0u8; 12];
            s.read_exact(&mut head).unwrap();
            String::from_utf8_lossy(&head).into_owned()
        };
        assert_eq!(status("POST"), "HTTP/1.1 403");
        assert_eq!(status("GET"), "HTTP/1.1 413");
        handle.shutdown();
    }

    #[test]
    fn transcript_body_cap_needs_a_key_that_can_write() {
        use std::io::{Read, Write};
        let tmp = TempDir::new().unwrap();
        let (handle, _url, _admin) = start_server(&tmp, false);
        let reader = add_key(&tmp.path().join("db"), "r", Role::Reader, None).unwrap();
        // Declares a body over the JSON cap and never sends it.
        let mut s = TcpStream::connect(handle.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        write!(
            s,
            "POST /v1/runs/transcript HTTP/1.1\r\nhost: localhost\r\n\
             authorization: Bearer {reader}\r\ncontent-length: 9000000\r\n\r\n"
        )
        .unwrap();
        let mut head = [0u8; 12];
        s.read_exact(&mut head).unwrap();
        assert_eq!(String::from_utf8_lossy(&head), "HTTP/1.1 403");
        // The body never comes: the connection is closed, not waited on.
        s.set_read_timeout(Some(REFUSAL_DRAIN * 2)).unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).unwrap();
        handle.shutdown();
    }

    #[test]
    fn run_records_trace_fields_and_validates_parent_span() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, token) = start_server(&tmp, false);

        // Trace + handoff fields are accepted and the run commits.
        let ok = post_json(
            &url,
            "/v1/runs",
            token.as_deref(),
            serde_json::json!({
                "head": "main", "model": "gpt-4", "provider": "openai",
                "trace_id": "trace-1", "delegated_from": "planner-v1"
            }),
        );
        assert!(ok.get("manifest").is_some(), "run should commit: {ok}");

        // A malformed parent_span is a 400, not a silent drop.
        let bad = http_request(
            &url,
            "POST",
            "/v1/runs",
            token.as_deref(),
            &[],
            Some(br#"{"head":"main","model":"gpt-4","parent_span":"not-a-hash"}"#),
        );
        assert!(bad.is_err(), "invalid parent_span must be rejected");
        handle.shutdown();
    }

    #[test]
    fn run_history_is_read_only_through_the_callers_head() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let acme = add_key(&root, "acme-key", Role::Writer, Some("acme")).unwrap();
        let other = add_key(&root, "other-key", Role::Writer, Some("other")).unwrap();
        let handle = start(
            Engine::open(&root).unwrap(),
            ServerConfig {
                addr: "127.0.0.1:0".into(),
                allow_remote: false,
                no_auth: false,
                cors_origin: None,
                bootstrap: false,
                audit_signing_key: None,
                ..ServerConfig::default()
            },
        )
        .unwrap();
        let url = format!("http://{}", handle.addr);

        let made = post_json(
            &url,
            "/v1/runs",
            Some(&acme),
            serde_json::json!({
                "head": "acme/agent", "model": "m", "prompt": "p", "trace_id": "t9",
                "tool_calls": [{"tool": "crm", "input": {"id": 7}, "error": "timeout"}],
                "usage": {"input_tokens": 9, "output_tokens": 1},
            }),
        );
        let run = made["manifest"].as_str().unwrap();
        let listed = post_json(
            &url,
            "/v1/runs/list",
            Some(&acme),
            serde_json::json!({"head": "acme/agent", "status": "error"}),
        );
        assert_eq!(listed["runs"][0]["run"], run);
        assert_eq!(listed["runs"][0]["tool_calls"][0]["error"], "timeout");
        assert_eq!(listed["covered"]["commit"], made["commit"]);

        let body = serde_json::json!({"head": "acme/agent", "trace": "t9"}).to_string();
        let page = http_request(
            &url,
            "POST",
            "/v1/runs/report",
            Some(&acme),
            &[],
            Some(body.as_bytes()),
        )
        .unwrap();
        let report = crate::report::parse(std::str::from_utf8(&page).unwrap()).unwrap();
        assert_eq!(crate::report::verify(&report, None).unwrap().runs, 1);

        // A trace too large for one page is the caller's to narrow.
        let half = "a".repeat(600 << 10);
        let big = serde_json::json!({"head": "acme/agent", "model": "m", "trace_id": "big",
                                     "prompt": half, "output": half});
        post_json(&url, "/v1/runs", Some(&acme), big);
        let body = serde_json::json!({"head": "acme/agent", "trace": "big"}).to_string();
        let refused = http_request(
            &url,
            "POST",
            "/v1/runs/report",
            Some(&acme),
            &[],
            Some(body.as_bytes()),
        )
        .unwrap_err();
        assert!(refused.to_string().contains("400"), "{refused}");

        // An OTLP exporter posts spans with the same key; the head rides a header.
        let span = serde_json::json!({"resourceSpans": [{"scopeSpans": [{"spans": [{
            "traceId": "0A", "startTimeUnixNano": "5000000000", "endTimeUnixNano": "6000000000",
            "attributes": [
                {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                {"key": "gen_ai.provider.name", "value": {"stringValue": "openai"}},
                {"key": "gen_ai.request.model", "value": {"stringValue": "gpt-x"}},
            ],
        }]}]}]})
        .to_string();
        let otlp = |headers: &[(&str, &str)]| {
            http_request(
                &url,
                "POST",
                "/v1/traces",
                Some(&acme),
                headers,
                Some(span.as_bytes()),
            )
        };
        let json = ("content-type", "application/json");
        assert!(otlp(&[("content-type", "application/x-protobuf")]).is_err());
        assert!(otlp(&[json]).is_err(), "a tenant key may not write to main");
        assert_eq!(
            otlp(&[json, ("x-neleus-head", "acme/agent")]).unwrap(),
            b"{}"
        );
        let traced = post_json(
            &url,
            "/v1/runs/list",
            Some(&acme),
            serde_json::json!({"head": "acme/agent", "trace": "0a"}),
        );
        assert_eq!(traced["runs"][0]["model"], "gpt-x");
        assert!(traced["runs"][0]["recorded_at"].is_u64());

        // Another tenant can name neither the head nor, from its own head, the run.
        post_json(
            &url,
            "/v1/runs",
            Some(&other),
            serde_json::json!({"head": "other/agent", "model": "m"}),
        );
        for body in [
            serde_json::json!({"head": "acme/agent"}),
            serde_json::json!({"head": "other/agent", "run": run}),
        ] {
            let refused = http_request(
                &url,
                "POST",
                "/v1/runs/show",
                Some(&other),
                &[],
                Some(body.to_string().as_bytes()),
            );
            assert!(refused.is_err(), "{body}");
        }
        handle.shutdown();
    }

    #[test]
    fn a_write_holds_the_erase_lock_until_its_commit() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, token) = start_server(&tmp, false);
        let json = ("content-type", "application/json");
        let main = ("x-neleus-head", "main");
        let span = serde_json::json!({"resourceSpans": [{"scopeSpans": [{"spans": [{
            "traceId": "0A", "startTimeUnixNano": "5000000000", "endTimeUnixNano": "6000000000",
            "attributes": [
                {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                {"key": "gen_ai.provider.name", "value": {"stringValue": "openai"}},
                {"key": "gen_ai.request.model", "value": {"stringValue": "gpt-x"}},
            ],
        }]}]}]});
        let run = post_json(
            &url,
            "/v1/runs",
            token.as_deref(),
            serde_json::json!({"head": "main", "model": "m", "prompt": "what went wrong"}),
        );
        let step = serde_json::json!({
            "type": "user", "sessionId": "old", "timestamp": "2026-01-02T03:04:05.678Z",
            "message": {"role": "user", "content": "hello"},
        });
        let writes = [
            (
                "/v1/documents",
                vec![json],
                serde_json::json!({"head": "main", "source": "kb.md",
                                   "chunks": [{"text": "cats purr when content"}]}),
            ),
            (
                "/v1/runs",
                vec![json],
                serde_json::json!({"head": "main", "model": "m", "prompt": "summarise the notes"}),
            ),
            (
                "/v1/runs/hook",
                vec![main],
                serde_json::json!({"hook_event_name": "UserPromptSubmit",
                                   "session_id": "live", "prompt": "fix the test"}),
            ),
            ("/v1/traces", vec![json, main], span),
            // A session file is one step a line.
            ("/v1/runs/transcript", vec![main], step),
            (
                "/v1/runs/lesson",
                vec![json],
                serde_json::json!({"head": "main", "text": "check the logs first",
                                   "runs": [run["manifest"]]}),
            ),
        ];
        for (path, headers, body) in writes {
            let post = || {
                let body = body.to_string();
                http_request(
                    &url,
                    "POST",
                    path,
                    token.as_deref(),
                    &headers,
                    Some(body.as_bytes()),
                )
                .unwrap();
            };
            assert!(
                crate::erasure::held_until_commit(&tmp.path().join("db"), post),
                "{path} let go of the erase lock before its commit"
            );
        }
        // A session turn and a state value end on a state ref, not a commit.
        use base64::Engine as _;
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let long = vec![b'v'; crate::state::INLINE_VALUE_MAX + 1];
        let staged = [
            (
                "/v1/sessions/append",
                serde_json::json!({"head": "main", "session_id": "s", "content": "hi"}),
            ),
            (
                "/v1/state/set",
                serde_json::json!({"head": "main", "key": b64(b"k"), "value": b64(&long)}),
            ),
        ];
        for (path, body) in staged {
            let post = || {
                post_json(&url, path, token.as_deref(), body);
            };
            assert!(
                crate::erasure::held_until(&tmp.path().join("db"), "refs/.refs.lock", post),
                "{path} let go of the erase lock before its state ref"
            );
        }
        handle.shutdown();
    }

    #[test]
    fn a_merge_a_request_queues_runs_once_its_connection_is_closed() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, token) = start_server(&tmp, false);
        let packs = || {
            let dir = tmp.path().join("db").join("blobs").join("pack");
            let packs = std::fs::read_dir(dir).unwrap().map(|p| p.unwrap().path());
            packs
                .filter(|p| p.extension().is_some_and(|e| e == "pack"))
                .count()
        };
        for i in 0..crate::packstore::MERGE_AT + 4 {
            let body = serde_json::json!({"head": "main", "model": "m", "prompt": format!("p{i}")});
            let put = post_json(&url, "/v1/runs", token.as_deref(), body);
            assert!(put["commit"].is_string(), "{put}");
        }
        // No request ran the merge: each waited for its connection to close.
        let deadline = Instant::now() + Duration::from_secs(30);
        while packs() > crate::packstore::MERGE_AT && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(packs() <= crate::packstore::MERGE_AT, "{} packs", packs());
        handle.shutdown();
    }

    #[test]
    fn hook_events_and_session_files_post_as_runs() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, token) = start_server(&tmp, false);
        let t = token.as_deref();
        let post = |path: &str, body: &str| -> Value {
            let head = [("x-neleus-head", "main"), ("x-neleus-subject", "alice")];
            let raw = http_request(&url, "POST", path, t, &head, Some(body.as_bytes())).unwrap();
            serde_json::from_slice(&raw).unwrap()
        };
        let matched =
            |filter: Value| post_json(&url, "/v1/runs/list", t, filter)["matched"].clone();

        let event = serde_json::json!({"hook_event_name": "UserPromptSubmit",
                                       "session_id": "live", "prompt": "fix the test"});
        let hooked = post("/v1/runs/hook", &event.to_string());
        assert!(hooked["commit"].is_string(), "{hooked}");
        let ignored = serde_json::json!({"hook_event_name": "Notification", "session_id": "live"});
        assert!(post("/v1/runs/hook", &ignored.to_string())["commit"].is_null());
        assert_eq!(
            matched(serde_json::json!({"head": "main", "origin": "hook:claude-code"})),
            1
        );

        let line = |session: &str, kind: &str, message: Value| {
            serde_json::json!({"type": kind, "sessionId": session, "message": message,
                               "timestamp": "2026-01-02T03:04:05.678Z"})
            .to_string()
        };
        let asked = serde_json::json!({"role": "user", "content": "hello"});
        let said = serde_json::json!({"model": "m", "stop_reason": "end_turn",
                                      "content": [{"type": "text", "text": "done"}]});
        let file = [
            line("old", "user", asked.clone()),
            line("old", "assistant", said),
            line("live", "user", asked),
            "{ cut off".to_string(),
        ]
        .join("\n");
        let first = post("/v1/runs/transcript", &file);
        assert_eq!(first["added"], 2, "{first}");
        assert_eq!(first["hooked"], serde_json::json!(["live"]));
        assert_eq!(first["unreadable"], 1);
        assert!(first["commit"].is_string());
        let again = post("/v1/runs/transcript", &file);
        assert_eq!(again["added"], 0, "{again}");
        assert!(again["commit"].is_null());
        assert_eq!(
            matched(serde_json::json!({"head": "main", "trace": "old"})),
            2
        );
        // The header names whose data the hook's run and the file's runs hold.
        assert_eq!(
            matched(serde_json::json!({"head": "main", "subject": "alice"})),
            3
        );
        handle.shutdown();
    }

    #[test]
    fn the_write_lock_goes_to_whoever_was_waiting() {
        let lock = FairLock::default();
        let order = Mutex::new(Vec::new());
        std::thread::scope(|s| {
            let held = lock.lock();
            s.spawn(|| {
                let _held = lock.lock();
                order.lock().unwrap().push("waiter");
            });
            // Until the waiter has its ticket.
            while lock.turn.lock().unwrap().0 < 2 {
                std::thread::yield_now();
            }
            drop(held);
            let _again = lock.lock();
            order.lock().unwrap().push("holder");
        });
        assert_eq!(*order.lock().unwrap(), ["waiter", "holder"]);
    }

    #[test]
    fn a_store_fault_under_a_capture_is_not_a_404() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, token) = start_server(&tmp, false);
        let hook = |prompt: &str| {
            let event = serde_json::json!({"hook_event_name": "UserPromptSubmit",
                                           "session_id": "s", "prompt": prompt})
            .to_string();
            let sent = Some(event.as_bytes());
            http_request(&url, "POST", "/v1/runs/hook", token.as_deref(), &[], sent)
        };
        hook("one").unwrap();
        // The head's objects are gone: nothing the event names.
        let objects = tmp.path().join("db").join("objects");
        std::fs::remove_dir_all(&objects).unwrap();
        std::fs::create_dir(&objects).unwrap();
        let err = hook("two").unwrap_err();
        let status = err.downcast_ref::<crate::sync::HttpStatus>().unwrap();
        assert_eq!(status.status, 500, "{status}");
        handle.shutdown();
    }

    #[test]
    fn a_hook_time_that_is_not_a_number_is_refused() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, token) = start_server(&tmp, false);
        let event = serde_json::json!({"hook_event_name": "UserPromptSubmit",
                                       "session_id": "s", "prompt": "p"})
        .to_string();
        let named = [("x-neleus-time", "soon")];
        let sent = Some(event.as_bytes());
        let err = http_request(
            &url,
            "POST",
            "/v1/runs/hook",
            token.as_deref(),
            &named,
            sent,
        )
        .unwrap_err();
        let status = err.downcast_ref::<crate::sync::HttpStatus>().unwrap();
        assert_eq!(status.status, 400, "{status}");
        assert!(status.body.contains("x-neleus-time"), "{status}");
        handle.shutdown();
    }

    #[test]
    fn a_refusal_reaches_a_client_still_sending_its_body() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, admin) = start_server(&tmp, false);
        let reader = add_key(&tmp.path().join("db"), "r", Role::Reader, None).unwrap();
        let body = vec![b'\n'; 32 * 1024 * 1024];
        let status = |path: &str, token: &str| {
            let err = http_request(&url, "POST", path, Some(token), &[], Some(&body)).unwrap_err();
            match err.downcast_ref::<crate::sync::HttpStatus>() {
                Some(status) => status.status,
                None => panic!("{path}: {err:#}"),
            }
        };
        assert_eq!(status("/v1/runs/transcript", &reader), 403);
        assert_eq!(status("/v1/runs/hook", admin.as_deref().unwrap()), 413);
        assert_eq!(status("/v1/runs/transcript", "nlk_wrong"), 401);
        handle.shutdown();
    }

    #[test]
    fn a_session_file_stored_in_parts_keeps_a_call_with_its_result() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, token) = start_server(&tmp, false);
        let t = token.as_deref();
        let line = |kind: &str, message: Value| {
            serde_json::json!({"type": kind, "sessionId": "s", "message": message,
                               "timestamp": "2026-01-02T03:04:05.678Z"})
            .to_string()
        };
        let call =
            serde_json::json!({"type": "tool_use", "id": "c1", "name": "Read", "input": "a"});
        let result =
            serde_json::json!({"type": "tool_result", "tool_use_id": "c1", "content": "read"});
        let mut lines = vec![line(
            "assistant",
            serde_json::json!({"model": "m", "content": [call]}),
        )];
        // Rows that are not steps, enough to put the result in the next part.
        let filler = line("system", Value::Null);
        lines.extend(std::iter::repeat_n(filler, crate::ingest::PART_LINES));
        lines.push(line(
            "user",
            serde_json::json!({"role": "user", "content": [result]}),
        ));
        let body = lines.join("\n");
        let raw = http_request(
            &url,
            "POST",
            "/v1/runs/transcript",
            t,
            &[],
            Some(body.as_bytes()),
        )
        .unwrap();
        let found: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(found["added"], 1, "{found}");
        assert!(found["commit"].is_string(), "{found}");
        let tools = post_json(
            &url,
            "/v1/runs/list",
            t,
            serde_json::json!({"head": "main", "tool": "Read"}),
        );
        assert_eq!(tools["matched"], 1, "{tools}");
        handle.shutdown();
    }

    #[test]
    fn erasure_endpoint_shreds_subject_content() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, token) = start_server(&tmp, false);
        let t = token.as_deref();

        // Store an output blob and capture its hash.
        let blob = http_request(
            &url,
            "POST",
            "/v1/blobs",
            t,
            &[],
            Some(b"alice secret output"),
        )
        .unwrap();
        let blob: Value = serde_json::from_slice(&blob).unwrap();
        let out_hash = blob["hash"].as_str().unwrap().to_string();

        // A run tagged to subject "alice", referencing that output.
        post_json(
            &url,
            "/v1/runs",
            t,
            serde_json::json!({
                "head": "main", "model": "m", "provider": "openai",
                "subject": "alice", "prompt": "hi", "outputs": [out_hash]
            }),
        );
        let blob_path = format!("/v1/blobs/{out_hash}");
        assert!(
            http_request(&url, "GET", &blob_path, t, &[], None).is_ok(),
            "blob exists pre-erasure"
        );

        // Erase the subject; the response lists the shredded blobs.
        let rec = post_json(
            &url,
            "/v1/erasure",
            t,
            serde_json::json!({"subject": "alice"}),
        );
        assert!(
            rec["blobs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|h| h.as_str() == Some(out_hash.as_str())),
            "record must list the output: {rec}"
        );

        // The content is gone; the record is listed.
        assert!(
            http_request(&url, "GET", &blob_path, t, &[], None).is_err(),
            "blob must be shredded"
        );
        let list = http_request(&url, "GET", "/v1/erasure", t, &[], None).unwrap();
        assert!(String::from_utf8_lossy(&list).contains("alice"));
        handle.shutdown();
    }

    #[test]
    fn an_untenanted_key_stores_content_for_the_named_head() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, token) = start_server(&tmp, false);
        let t = token.as_deref();
        let upload = |headers: &[(&str, &str)]| {
            let raw = http_request(&url, "POST", "/v1/blobs", t, headers, Some(b"the answer"));
            let v: Value = serde_json::from_slice(&raw.unwrap()).unwrap();
            v["hash"].as_str().unwrap().to_string()
        };
        let shown = |hash: String| {
            let run = post_json(
                &url,
                "/v1/runs",
                t,
                serde_json::json!({"head": "acme/agent", "model": "m", "prompt": hash, "outputs": [hash]}),
            );
            let body = serde_json::json!({"head": "acme/agent", "run": run["manifest"]});
            post_json(&url, "/v1/runs/show", t, body)["outputs"][0]["text"].clone()
        };
        assert_eq!(
            shown(upload(&[("x-neleus-head", "acme/agent")])),
            "the answer"
        );
        assert!(shown(upload(&[])).is_null());

        let bad = br#"{"head": "a//b", "model": "m", "prompt": "p"}"#;
        let err = http_request(&url, "POST", "/v1/runs", t, &[], Some(bad)).unwrap_err();
        assert!(err.to_string().contains("400"), "{err}");
        handle.shutdown();
    }

    #[test]
    fn enforce_policy_blocks_write_and_logs_violation() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, token) = start_server(&tmp, false);

        // Apply an enforce policy: encryption at rest (a fresh db has none).
        http_request(
            &url,
            "POST",
            "/v1/policy",
            token.as_deref(),
            &[],
            Some(br#"{"policies":[{"id":"enc","rule":{"kind":"require-encryption-at-rest"},"mode":"enforce"}]}"#),
        )
        .unwrap();

        // The write must be refused (403 -> Err).
        let blocked = http_request(
            &url,
            "POST",
            "/v1/documents",
            token.as_deref(),
            &[],
            Some(br#"{"head":"main","source":"k","text":"x"}"#),
        );
        assert!(blocked.is_err(), "enforced policy must block the write");

        // ...and recorded in the tamper-evident event log.
        let events = http_request(&url, "GET", "/v1/events", token.as_deref(), &[], None).unwrap();
        let body = String::from_utf8_lossy(&events);
        assert!(
            body.contains("policy.violation"),
            "violation must be logged: {body}"
        );
        assert!(body.contains("\"enc\""));
        handle.shutdown();
    }

    /// The regression this guard exists for: a client that dies mid-upload
    /// unwinds past every explicit cleanup, and the temp carries the live
    /// server's PID, so `cleanup_orphan_temps` will not reclaim it either.
    #[test]
    fn an_interrupted_upload_is_unlinked_on_unwind() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(".recv-pack.tmp-1-2-3");
        std::fs::write(&path, b"partial upload").unwrap();

        let err = (|| -> Result<()> {
            let _staged = StagedUpload(path.clone());
            bail!("connection reset mid-copy")
        })();

        assert!(err.is_err());
        assert!(
            !path.exists(),
            "a staged upload must not survive the request that sent it"
        );
    }

    #[test]
    fn chain_verification_is_opt_in() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, token) = start_server(&tmp, false);
        let token = token.as_deref();
        crate::events::append(
            &tmp.path().join("db"),
            "test.event",
            serde_json::json!({"n": 1}),
        )
        .unwrap();

        let plain = http_request(&url, "GET", "/v1/events", token, &[], None).unwrap();
        let v: Value = serde_json::from_slice(&plain).unwrap();
        assert!(
            v.get("chain_verified").is_none(),
            "unchecked must be absent, never a verdict: {v}"
        );

        let asked = http_request(&url, "GET", "/v1/events?verify=1", token, &[], None).unwrap();
        let v: Value = serde_json::from_slice(&asked).unwrap();
        assert_eq!(v["chain_verified"], serde_json::json!(true));

        handle.shutdown();
    }

    /// The long poll waits on the tip rather than re-reading; it must still
    /// return an event that lands mid-wait.
    #[test]
    fn long_poll_returns_an_event_that_lands_while_waiting() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, token) = start_server(&tmp, false);
        let root = tmp.path().join("db");
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1500));
            crate::events::append(&root, "late.event", serde_json::json!({"n": 1})).unwrap();
        });

        let body = http_request(
            &url,
            "GET",
            "/v1/events?wait=10",
            token.as_deref(),
            &[],
            None,
        )
        .unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            v["events"].as_array().unwrap().len(),
            1,
            "tip polling must not miss a late event: {v}"
        );

        writer.join().unwrap();
        handle.shutdown();
    }

    /// Completed transfer only; the crash path is not observable from here.
    #[test]
    fn pack_transfer_leaves_nothing_beside_the_database() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, token) = start_server(&tmp, false);

        let source_root = tmp.path().join("source");
        let key = Database::open(tmp.path().join("db")).unwrap().config.secret;
        Database::init_with_secret(&source_root, &key, None).unwrap();
        let source = Database::open(&source_root).unwrap();
        source.blob_store.put(b"pushed payload").unwrap();
        crate::sync::push(&source, &url, token.as_deref()).unwrap();

        let strays: Vec<String> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n != "db" && n != "source")
            .collect();
        assert!(
            strays.is_empty(),
            "pack staging escaped the database root: {strays:?}"
        );

        handle.shutdown();
    }

    #[test]
    fn replication_pull_over_http() {
        let tmp = TempDir::new().unwrap();
        let (handle, url, token) = start_server(&tmp, false);
        let token = token.as_deref();

        post_json(
            &url,
            "/v1/documents",
            token,
            serde_json::json!({
                "head": "main",
                "source": "kb",
                "text": "replicated knowledge base"
            }),
        );

        // A second database clones the first via HTTP, then pulls again.
        let replica_root = tmp.path().join("replica");
        let report = crate::sync::clone(&replica_root, &url, token).unwrap();
        assert!(report.objects_added > 0);
        assert_eq!(report.refs_updated, vec!["main".to_string()]);
        let replica = Database::open(&replica_root).unwrap();
        assert!(
            crate::sync::pull(&replica, &url, token, &|_| Ok(()))
                .unwrap()
                .refs_updated
                .is_empty()
        );

        // Same boundary key, so a write lands on the same root on both sides.
        let primary = Database::open(tmp.path().join("db")).unwrap();
        assert_eq!(primary.config.secret, replica.config.secret);

        // The replica can answer the same query locally.
        let replica_engine = Engine::open(&replica_root).unwrap();
        let commit = replica_engine.resolve_commit("main").unwrap();
        let hits = replica_engine
            .search_semantic_unrecorded(commit, "replicated knowledge", 5, &SearchFilter::default())
            .unwrap();
        assert!(!hits.is_empty());

        handle.shutdown();
    }
}
