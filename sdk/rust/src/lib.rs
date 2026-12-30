//! Rust HTTP client for `neleus-db serve`.
//!
//! ```no_run
//! use neleus_client::{Client, SearchOpts};
//!
//! # fn main() -> Result<(), neleus_client::Error> {
//! let client = Client::new("http://127.0.0.1:7117", Some("nlk_…".into()));
//! let doc = client.put_document("main", "kb.md", "policy text", Default::default())?;
//! let res = client.search("main", SearchOpts { query: Some("policy".into()), ..Default::default() })?;
//! let proof = client.prove(&res.commit, &res.hits[0].chunk, true, None)?;
//! assert!(client.verify(&proof, &res.commit, &res.hits[0].chunk)?.valid);
//! # Ok(()) }
//! ```
//!
//! For the embedded, in-process engine (no server), depend on the
//! `neleus-db` crate and use `neleus_db::Engine` directly.

mod http;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ml_dsa::{MlDsa65, Seed, Signer, SigningKey};
use serde::Deserialize;
use serde_json::json;

use http::Http;

#[derive(Debug)]
pub enum Error {
    Url(String),
    Io(String),
    Protocol(String),
    Status {
        status: u16,
        message: String,
        code: Option<String>, // stable neleus code, e.g. policy_violation
        hint: Option<String>,
    },
    Json(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Url(s) => write!(f, "url error: {s}"),
            Error::Io(s) => write!(f, "io error: {s}"),
            Error::Protocol(s) => write!(f, "protocol error: {s}"),
            Error::Status { status, message, hint: Some(h), .. } => {
                write!(f, "HTTP {status}: {message} (fix: {h})")
            }
            Error::Status { status, message, .. } => write!(f, "HTTP {status}: {message}"),
            Error::Json(s) => write!(f, "json error: {s}"),
        }
    }
}
impl std::error::Error for Error {}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Json(e.to_string())
    }
}

// ---- response types ----

#[derive(Debug, Clone, Deserialize)]
pub struct Hit {
    pub chunk: String,
    pub score: f32,
    pub preview: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SearchResult {
    pub commit: String,
    pub hits: Vec<Hit>,
    pub audit_manifest: String,
    /// Server-signed receipt for the record, when the server has a key.
    #[serde(default)]
    pub receipt: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Verdict {
    pub valid: bool,
    pub anchor: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DocOpts {
    pub chunk_size: Option<usize>,
    pub overlap: Option<usize>,
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default)]
pub struct SearchOpts {
    pub mode: Option<String>,
    pub query: Option<String>,
    pub embedding: Option<Vec<f32>>,
    pub top_k: Option<usize>,
    pub filter: Option<serde_json::Value>,
    /// Past commit to search; the search is still recorded on `at`.
    pub commit: Option<String>,
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    s.len().is_multiple_of(2)
        .then(|| (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect())
        .flatten()
}

// neleus://[token@]host[:port][/path] -> (base url, token); neleuss:// is https; default port 7117.
fn parse_conn_str(conn: &str) -> Result<(String, Option<String>), Error> {
    let (scheme, rest) = match conn.strip_prefix("neleuss://") {
        Some(rest) => ("https", rest),
        None => (
            "http",
            conn.strip_prefix("neleus://")
                .ok_or_else(|| Error::Url(format!("not a neleus:// connection string: {conn}")))?,
        ),
    };
    let rest = rest.trim_end_matches('/');
    let (token, hostport) = match rest.split_once('@') {
        Some((t, h)) => ((!t.is_empty()).then(|| t.to_string()), h),
        None => (None, rest),
    };
    let (host, path) = hostport.split_at(hostport.find('/').unwrap_or(hostport.len()));
    let host = http::with_port(host, 7117);
    Ok((format!("{scheme}://{host}{path}"), token))
}

/// Texts in, one vector each out, in order.
pub type Embed = Box<dyn Fn(&[String]) -> Result<Vec<Vec<f32>>, Error> + Send + Sync>;

// By character, so a chunk never ends inside one.
fn split(text: &str, size: usize, overlap: usize) -> Result<Vec<String>, Error> {
    if overlap >= size {
        return Err(Error::Protocol("overlap must be smaller than chunk_size".into()));
    }
    let chars: Vec<char> = text.chars().collect();
    Ok((0..chars.len().saturating_sub(overlap).max(1))
        .step_by(size - overlap)
        .map(|i| chars[i..(i + size).min(chars.len())].iter().collect())
        .collect())
}

pub struct Client {
    http: Http,
    client_key: Option<SigningKey<MlDsa65>>,
    server_key: Option<String>,
    verifier: PathBuf,
    embed: Option<Embed>,
}

impl Client {
    pub fn new(url: &str, token: Option<String>) -> Self {
        Self::with_timeout(url, token, Duration::from_secs(600))
    }

    /// Sign every search with the ML-DSA-65 seed file from `neleus-db key generate`.
    pub fn with_client_key(mut self, seed_file: &Path) -> Result<Self, Error> {
        let raw = std::fs::read_to_string(seed_file).map_err(|e| Error::Io(e.to_string()))?;
        let seed: [u8; 32] = from_hex(raw.trim())
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::Protocol("client key must be a 32-byte hex seed".into()))?;
        self.client_key = Some(SigningKey::from_seed(&Seed::from(seed)));
        Ok(self)
    }

    /// Check every search's receipt under the server's public key (hex).
    pub fn with_server_key(mut self, public_hex: &str) -> Self {
        self.server_key = Some(public_hex.trim().to_string());
        self
    }

    /// With it, `put_document` stores a vector per chunk and `search` embeds
    /// the query.
    pub fn with_embedder(
        mut self,
        embed: impl Fn(&[String]) -> Result<Vec<Vec<f32>>, Error> + Send + Sync + 'static,
    ) -> Self {
        self.embed = Some(Box::new(embed));
        self
    }

    /// The `neleus-verify` binary; default `$NELEUS_VERIFY` or `neleus-verify` on PATH.
    pub fn with_verifier(mut self, bin: impl Into<PathBuf>) -> Self {
        self.verifier = bin.into();
        self
    }

    /// Build from a `neleus://[token@]host[:port]` string; `neleuss://` is
    /// the same over HTTPS.
    pub fn connect(conn_str: &str) -> Result<Self, Error> {
        let (url, token) = parse_conn_str(conn_str)?;
        Ok(Self::new(&url, token))
    }

    /// Also trust the CA certificates in this PEM file for `https://` URLs.
    #[cfg(feature = "tls")]
    pub fn with_ca_file(mut self, pem: &Path) -> Result<Self, Error> {
        self.http.add_ca_file(pem)?;
        Ok(self)
    }

    /// `url` is an `http://` or `https://` base URL or a connection string,
    /// whose token is used when `token` is `None`.
    pub fn with_timeout(url: &str, token: Option<String>, timeout: Duration) -> Self {
        let (url, token) = match parse_conn_str(url) {
            Ok((url, parsed)) => (url, token.or(parsed)),
            Err(_) => (url.to_string(), token),
        };
        Self {
            http: Http::new(&url, token, timeout),
            client_key: None,
            server_key: None,
            verifier: std::env::var_os("NELEUS_VERIFY")
                .map(PathBuf::from)
                .unwrap_or_else(|| "neleus-verify".into()),
            embed: None,
        }
    }

    // Runs `neleus-verify <args> <file holding input> --json`.
    fn run_verifier(&self, args: &[&str], input: &str) -> Result<serde_json::Value, Error> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let file = std::env::temp_dir().join(format!(
            "neleus-verify-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&file, input).map_err(|e| Error::Io(e.to_string()))?;
        let out = Command::new(&self.verifier).args(args).arg(&file).arg("--json").output();
        let _ = std::fs::remove_file(&file);
        let out = out.map_err(|e| Error::Io(format!("{}: {e}", self.verifier.display())))?;
        if out.stdout.is_empty() {
            return Err(Error::Protocol(String::from_utf8_lossy(&out.stderr).into_owned()));
        }
        Ok(serde_json::from_slice(&out.stdout)?)
    }

    // With a server key, the receipt must verify and name exactly what was served.
    fn check_receipt(&self, at: &str, res: SearchResult, signature: Option<&str>) -> Result<SearchResult, Error> {
        let Some(server) = &self.server_key else {
            return Ok(res);
        };
        let receipt = res.receipt.as_ref().ok_or_else(|| {
            Error::Protocol("search returned no receipt; start the server with --sign-key".into())
        })?;
        let v = self.run_verifier(&["--public-key", server, "--receipt"], &receipt.to_string())?;
        if v["valid"] != true {
            return Err(Error::Protocol(format!("receipt: {}", v["error"])));
        }
        let recorded: Vec<&str> = v["hits"]
            .as_array()
            .map(|a| a.iter().filter_map(|h| h["chunk"].as_str()).collect())
            .unwrap_or_default();
        let served: Vec<&str> = res.hits.iter().map(|h| h.chunk.as_str()).collect();
        if v["head"] != at
            || v["record"] != res.audit_manifest.as_str()
            || v["commit"] != res.commit.as_str()
            || recorded != served
            || signature.is_some_and(|s| v["request_signature"] != s)
        {
            return Err(Error::Protocol(
                "the server's receipt does not match what it served".into(),
            ));
        }
        Ok(res)
    }

    fn post<T: for<'de> Deserialize<'de>>(&self, path: &str, body: &serde_json::Value) -> Result<T, Error> {
        let raw = self
            .http
            .request("POST", path, Some("application/json"), Some(body.to_string().as_bytes()))?;
        Ok(serde_json::from_slice(&raw)?)
    }

    fn get<T: for<'de> Deserialize<'de>>(&self, path: &str) -> Result<T, Error> {
        let raw = self.http.request("GET", path, None, None)?;
        Ok(serde_json::from_slice(&raw)?)
    }

    // ---- core ----

    pub fn health(&self) -> Result<serde_json::Value, Error> {
        self.get("/v1/health")
    }

    pub fn blob_put(&self, bytes: &[u8]) -> Result<String, Error> {
        self.blob_put_at("main", bytes)
    }

    /// Store content for `head`; a run reads only content stored for its own.
    pub fn blob_put_at(&self, head: &str, bytes: &[u8]) -> Result<String, Error> {
        let raw = self.http.send(
            "POST",
            "/v1/blobs",
            Some("application/octet-stream"),
            Some(bytes),
            Some(head),
        )?;
        let v: serde_json::Value = serde_json::from_slice(&raw)?;
        Ok(v["hash"].as_str().unwrap_or_default().to_string())
    }

    /// Fetch a blob (e.g. a retrieved chunk's full text) by hash.
    pub fn blob_get(&self, hash: &str) -> Result<Vec<u8>, Error> {
        self.http.request("GET", &format!("/v1/blobs/{hash}"), None, None)
    }

    pub fn put_document(
        &self,
        head: &str,
        source: &str,
        text: &str,
        opts: DocOpts,
    ) -> Result<serde_json::Value, Error> {
        if let Some(embed) = &self.embed {
            // Cut here: the vectors must match the stored chunks.
            let chunks = split(text, opts.chunk_size.unwrap_or(512), opts.overlap.unwrap_or(64))?;
            let vectors = embed(&chunks)?;
            if vectors.len() != chunks.len() {
                return Err(Error::Protocol("embed returned a different number of vectors than texts".into()));
            }
            let chunks: Vec<_> = chunks
                .iter()
                .zip(&vectors)
                .map(|(text, embedding)| json!({"text": text, "embedding": embedding}))
                .collect();
            return self.post(
                "/v1/documents",
                &json!({"head": head, "source": source, "text": text, "chunks": chunks, "metadata": opts.metadata}),
            );
        }
        self.post(
            "/v1/documents",
            &json!({
                "head": head,
                "source": source,
                "text": text,
                // Omitted rather than defaulted here: the server derives
                // overlap from chunk_size, and 64 is invalid below 128.
                "chunk_size": opts.chunk_size,
                "overlap": opts.overlap,
                "metadata": opts.metadata,
            }),
        )
    }

    pub fn commit(&self, head: &str, message: &str, manifests: &[String]) -> Result<serde_json::Value, Error> {
        self.post("/v1/commits", &json!({"head": head, "message": message, "manifests": manifests}))
    }

    pub fn search(&self, at: &str, opts: SearchOpts) -> Result<SearchResult, Error> {
        let mode = opts.mode.unwrap_or_else(|| "hybrid".into());
        let embedding = match (&self.embed, &opts.query, opts.embedding) {
            (Some(embed), Some(query), None) if mode != "semantic" => {
                embed(std::slice::from_ref(query))?.into_iter().next()
            }
            (_, _, given) => given,
        };
        let mut body = json!({
            "at": at,
            "commit": opts.commit,
            "mode": mode,
            "query": opts.query,
            "embedding": embedding,
            "top_k": opts.top_k.unwrap_or(10),
            "filter": opts.filter,
        });
        let Some(key) = &self.client_key else {
            let res = self.post("/v1/search", &body)?;
            return self.check_receipt(at, res, None);
        };
        let mut nonce = [0u8; 16];
        ml_dsa::common::getrandom::fill(&mut nonce).map_err(|e| Error::Io(e.to_string()))?;
        body["nonce"] = json!(to_hex(&nonce));
        let request = body.to_string();
        let signature = to_hex(key.sign(request.as_bytes()).encode().as_slice());
        let res = self.post("/v1/search", &json!({"request": request, "signature": signature}))?;
        self.check_receipt(at, res, Some(&signature))
    }

    /// Tenant-scoped keys must name one of their heads and pass `include_content: false`.
    pub fn prove(&self, commit: &str, chunk: &str, include_content: bool, head: Option<&str>) -> Result<String, Error> {
        let mut body = json!({"commit": commit, "chunk": chunk, "include_content": include_content});
        if let Some(h) = head {
            body["head"] = json!(h);
        }
        let v: serde_json::Value = self.post("/v1/proofs/chunk", &body)?;
        Ok(v["proof_cbor"].as_str().unwrap_or_default().to_string())
    }

    /// Verify with `neleus-verify` that the proof shows `chunk` at `commit`.
    pub fn verify(&self, proof_cbor: &str, commit: &str, chunk: &str) -> Result<Verdict, Error> {
        let v = self.run_verifier(&["--chunk-proof"], proof_cbor)?;
        if v["valid"] == true && (v["commit"] != commit || v["chunk"] != chunk) {
            return Ok(Verdict {
                valid: false,
                anchor: None,
                error: Some("the proof is for another commit or chunk".into()),
            });
        }
        Ok(serde_json::from_value(v)?)
    }

    // ---- sessions ----

    pub fn session_append(
        &self,
        head: &str,
        session_id: &str,
        content: &str,
        role: Option<&str>,
        ttl_secs: Option<u64>,
    ) -> Result<serde_json::Value, Error> {
        self.post(
            "/v1/sessions/append",
            &json!({"head": head, "session_id": session_id, "content": content, "role": role, "ttl_secs": ttl_secs}),
        )
    }

    pub fn session_list(&self, head: &str, session_id: &str) -> Result<serde_json::Value, Error> {
        self.post("/v1/sessions/list", &json!({"head": head, "session_id": session_id}))
    }

    pub fn checkpoint(&self, head: &str) -> Result<String, Error> {
        let v: serde_json::Value = self.post("/v1/checkpoints", &json!({"head": head}))?;
        Ok(v["checkpoint"].as_str().unwrap_or_default().to_string())
    }

    // ---- audit ----

    /// Download a self-contained, offline-verifiable `.nelaudit` bundle.
    pub fn export_bundle(&self, head: &str, from: Option<u64>, to: Option<u64>) -> Result<Vec<u8>, Error> {
        let mut body = json!({"head": head});
        if let Some(f) = from {
            body["from"] = json!(f);
        }
        if let Some(t) = to {
            body["to"] = json!(t);
        }
        self.http.request(
            "POST",
            "/v1/audit/export",
            Some("application/json"),
            Some(body.to_string().as_bytes()),
        )
    }

    // ---- run history ----

    /// List runs, newest first. `filters` holds fields of `POST /v1/runs/list`,
    /// e.g. `json!({"status": "error"})`.
    pub fn runs(&self, head: &str, filters: serde_json::Value) -> Result<serde_json::Value, Error> {
        self.post("/v1/runs/list", &with_head(head, filters))
    }

    /// Totals and counts per group; `filters` may carry `group_by`.
    pub fn run_stats(&self, head: &str, filters: serde_json::Value) -> Result<serde_json::Value, Error> {
        self.post("/v1/runs/stats", &with_head(head, filters))
    }

    /// One run with its content (`{"run": ..}`) or a trace in order (`{"trace": ..}`).
    pub fn run_show(&self, head: &str, which: serde_json::Value) -> Result<serde_json::Value, Error> {
        self.post("/v1/runs/show", &with_head(head, which))
    }

    pub fn run_label(&self, head: &str, run: &str, label: &str) -> Result<serde_json::Value, Error> {
        self.post("/v1/runs/label", &json!({"head": head, "run": run, "label": label}))
    }

    pub fn lesson(&self, head: &str, text: &str, runs: &[String]) -> Result<serde_json::Value, Error> {
        self.post("/v1/runs/lesson", &json!({"head": head, "text": text, "runs": runs}))
    }

    // ---- run capture ----

    pub fn run(&self, provider: &str, model: &str) -> Run<'_> {
        Run {
            client: self,
            head: "main".into(),
            provider: provider.into(),
            model: model.into(),
            agent_id: None,
            prompt: None,
            system_prompt: None,
            inputs: Vec::new(),
            outputs: Vec::new(),
            retrieved: Vec::new(),
            message: None,
            trace_id: None,
            tool_calls: Vec::new(),
            usage: None,
            error: None,
        }
    }
}

fn with_head(head: &str, mut body: serde_json::Value) -> serde_json::Value {
    if !body.is_object() {
        body = json!({});
    }
    body["head"] = json!(head);
    body
}

/// Records one model invocation; `commit()` persists it as a `RunManifest`.
pub struct Run<'a> {
    client: &'a Client,
    head: String,
    provider: String,
    model: String,
    agent_id: Option<String>,
    prompt: Option<String>,
    system_prompt: Option<String>,
    inputs: Vec<Vec<u8>>,
    outputs: Vec<Vec<u8>>,
    retrieved: Vec<String>,
    message: Option<String>,
    trace_id: Option<String>,
    tool_calls: Vec<serde_json::Value>,
    usage: Option<serde_json::Value>,
    error: Option<String>,
}

impl Run<'_> {
    pub fn head(mut self, head: &str) -> Self {
        self.head = head.into();
        self
    }
    pub fn agent_id(mut self, id: &str) -> Self {
        self.agent_id = Some(id.into());
        self
    }
    pub fn prompt(mut self, text: &str) -> Self {
        self.prompt = Some(text.into());
        self
    }
    pub fn system_prompt(mut self, text: &str) -> Self {
        self.system_prompt = Some(text.into());
        self
    }
    pub fn retrieved_chunks(mut self, hashes: &[String]) -> Self {
        self.retrieved.extend_from_slice(hashes);
        self
    }
    /// Uploaded by `commit`, for the run's head.
    pub fn input(mut self, content: &[u8]) -> Result<Self, Error> {
        self.inputs.push(content.to_vec());
        Ok(self)
    }
    /// Uploaded by `commit`, for the run's head.
    pub fn output(mut self, content: &[u8]) -> Result<Self, Error> {
        self.outputs.push(content.to_vec());
        Ok(self)
    }
    pub fn message(mut self, msg: &str) -> Self {
        self.message = Some(msg.into());
        self
    }
    pub fn trace_id(mut self, id: &str) -> Self {
        self.trace_id = Some(id.into());
        self
    }
    /// One tool call. `error` is a short class, e.g. `"timeout"`.
    pub fn tool_call(
        mut self,
        tool: &str,
        input: serde_json::Value,
        output: serde_json::Value,
        error: Option<&str>,
        duration_ms: Option<u64>,
    ) -> Self {
        self.tool_calls.push(json!({
            "tool": tool, "input": input, "output": output,
            "error": error, "duration_ms": duration_ms,
        }));
        self
    }
    /// Token counts; `cost_micros` is millionths of a US dollar.
    pub fn usage(mut self, input_tokens: u64, output_tokens: u64, cost_micros: Option<u64>) -> Self {
        self.usage = Some(json!({
            "input_tokens": input_tokens, "output_tokens": output_tokens,
            "cost_micros": cost_micros,
        }));
        self
    }
    /// Mark the call itself as failed with a short class, e.g. `"rate_limit"`.
    pub fn error(mut self, kind: &str) -> Self {
        self.error = Some(kind.into());
        self
    }

    pub fn commit(self) -> Result<serde_json::Value, Error> {
        let put = |blobs: &[Vec<u8>]| -> Result<Vec<String>, Error> {
            let put = |b: &Vec<u8>| self.client.blob_put_at(&self.head, b);
            blobs.iter().map(put).collect()
        };
        let (inputs, outputs) = (put(&self.inputs)?, put(&self.outputs)?);
        self.client.post(
            "/v1/runs",
            &json!({
                "head": self.head,
                "model": self.model,
                "provider": self.provider,
                "prompt": self.prompt.unwrap_or_default(),
                "system_prompt": self.system_prompt,
                "inputs": inputs,
                "outputs": outputs,
                "retrieved_chunks": self.retrieved,
                "tool_calls": self.tool_calls,
                "usage": self.usage,
                "error": self.error,
                "trace_id": self.trace_id,
                "agent_id": self.agent_id,
                "message": self.message,
                "commit": true,
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    use super::*;

    #[test]
    fn new_takes_a_conn_str_and_the_argument_token_wins() {
        for (arg, sent) in [(None, "tok"), (Some("arg"), "arg")] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let conn = format!("neleus://tok@{}", listener.local_addr().unwrap());
            let peer = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut seen = [0u8; 1024];
                let n = stream.read(&mut seen).unwrap();
                let answer = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}";
                stream.write_all(answer.as_bytes()).unwrap();
                String::from_utf8_lossy(&seen[..n]).into_owned()
            });
            Client::new(&conn, arg.map(str::to_string))
                .health()
                .unwrap();
            let request = peer.join().unwrap();
            let header = format!("\r\nauthorization: Bearer {sent}\r\n");
            assert!(request.contains(&header), "{request}");
        }
    }

    #[test]
    fn conn_str_gives_url_and_token() {
        let parse = |s| parse_conn_str(s).unwrap();
        assert_eq!(
            parse("neleuss://tok@db.example:8443"),
            ("https://db.example:8443".into(), Some("tok".into()))
        );
        assert_eq!(
            parse("neleuss://db.example/"),
            ("https://db.example:7117".into(), None)
        );
        assert_eq!(
            parse("neleus://@db.example"),
            ("http://db.example:7117".into(), None)
        );
        // The port goes on the host, not after a path.
        assert_eq!(
            parse("neleuss://tok@db.example/base"),
            ("https://db.example:7117/base".into(), Some("tok".into()))
        );
        assert_eq!(
            parse("neleus://db.example:9000/base/"),
            ("http://db.example:9000/base".into(), None)
        );
        // A bare IPv6 address has colons and still no port.
        assert_eq!(parse("neleus://[::1]"), ("http://[::1]:7117".into(), None));
        assert_eq!(
            parse("neleuss://tok@[2001:db8::1]:9/base"),
            ("https://[2001:db8::1]:9/base".into(), Some("tok".into()))
        );
        assert!(parse_conn_str("https://db.example").is_err());
    }
}
