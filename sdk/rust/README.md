# neleus-client

Rust HTTP client for a `neleus-db serve` instance, over `http://` or
`https://`. Blocking sockets, no async runtime. For in-process use, depend on
`neleus-db` and use `neleus_db::Engine`.

```toml
[dependencies]
neleus-client = { path = "../neleus-db/sdk/rust" }
```

```rust
use neleus_client::{Client, DocOpts, SearchOpts};

let c = Client::connect("neleus://nlk_...@127.0.0.1:7117")?; // or Client::new(url, token)
c.put_document("main", "kb.md", "policy text", DocOpts::default())?;
let res = c.search("main", SearchOpts { query: Some("reset policy".into()), ..Default::default() })?;
let proof = c.prove(&res.commit, &res.hits[0].chunk, true, None)?;
assert!(c.verify(&proof, &res.commit, &res.hits[0].chunk)?.valid);
std::fs::write("q1.nelaudit", c.export_bundle("main", None, None)?)?;

c.run("anthropic", "claude-sonnet-4-6").head("main").prompt(&question)
    .output(reply.as_bytes())?.commit()?;
```

Methods: `health`, `blob_put`, `blob_put_at`, `blob_get`, `put_document`, `commit`, `search`,
`prove`, `verify`, `session_append`, `session_list`, `checkpoint`,
`export_bundle`, `run` (builder: `head`, `agent_id`, `trace_id`, `prompt`,
`system_prompt`, `retrieved_chunks`, `tool_call`, `usage`, `error`, `input`,
`output`, `message`, `commit`), `runs`, `run_stats`, `run_show`, `run_label`,
`lesson`.

Options, chained on the client: `with_server_key` (check each search
receipt), `with_client_key` (sign each search), `with_verifier` (path to
`neleus-verify`; default `$NELEUS_VERIFY`, else `PATH`),
`with_embedder` (store a vector per chunk and embed each query),
`with_ca_file` (trust the CA certificates in a PEM file as well).

## URLs and TLS

`Client::new` and `Client::with_timeout` take an `http://` or `https://`
base URL, or a connection string; `Client::connect` takes a connection
string only. A path in the base URL is kept in front of every route. The
timeout covers connecting as well as each read and write.

- `neleus://[token@]host[:port]` is plain HTTP.
- `neleuss://[token@]host[:port]` is HTTPS.

The default port is 7117 for a connection string, 80 for `http://` and 443
for `https://`. A token passed as an argument wins over the one in the string.

HTTPS is TLS 1.3 only, through rustls with the aws-lc-rs provider.

- Roots: the server's certificate must chain to the operating system's root
  store (read with `rustls-native-certs`, so `SSL_CERT_FILE` and
  `SSL_CERT_DIR` replace it when set) or to a CA added with `with_ca_file`,
  and must name the host in the URL. There is no switch to skip the check.
- Key exchange: the client prefers the post-quantum hybrid X25519MLKEM768 and
  falls back to a classical group when the server lacks it.
- Certificates: a public CA signs with RSA or ECDSA, so the proof of the
  server's identity is not post-quantum even when the key exchange is.

HTTPS is the default cargo feature `tls`. With `default-features = false` the
crate builds without rustls and an `https://` URL returns an error.

Test: `cargo build --bin neleus-verify` in the repo root, then `cargo test`
here (starts an in-process server).

Routes: [docs/http-api.md](../../docs/http-api.md).
