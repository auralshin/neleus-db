//! End-to-end: start a real `neleus-db serve` in-process and drive the
//! client against it across every surface.

use std::path::{Path, PathBuf};
use std::time::Duration;

use neleus_client::{Client, DocOpts, SearchOpts};
use neleus_db::auth::{Role, add_key};
use neleus_db::server::{ServerConfig, ServerHandle, start};
use neleus_db::{Database, Engine};
use serde_json::json;
use tempfile::TempDir;

struct Fixture {
    handle: Option<ServerHandle>,
    url: String,
    token: String,
    _tmp: TempDir,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            h.shutdown();
        }
    }
}

fn serve() -> Fixture {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("db");
    Database::init(&root).unwrap();
    let token = add_key(&root, "test", Role::Admin, None).unwrap();
    let engine = Engine::open(&root).unwrap();
    let handle = start(
        engine,
        ServerConfig {
            addr: "127.0.0.1:0".into(),
            allow_remote: false,
            no_auth: false,
            cors_origin: None,
            bootstrap: false,
            ..Default::default()
        },
    )
    .unwrap();
    let url = format!("http://{}", handle.addr);
    Fixture {
        handle: Some(handle),
        url,
        token,
        _tmp: tmp,
    }
}

fn client(f: &Fixture) -> Client {
    Client::with_timeout(&f.url, Some(f.token.clone()), Duration::from_secs(30)).with_verifier(verifier())
}

// The client verifies by running `neleus-verify`; `$NELEUS_VERIFY` or the repo's debug build.
fn verifier() -> PathBuf {
    let bin = std::env::var_os("NELEUS_VERIFY").map(PathBuf::from).unwrap_or_else(|| {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/neleus-verify")
    });
    assert!(
        bin.exists(),
        "{} missing: run `cargo build --bin neleus-verify` in the repo root first",
        bin.display()
    );
    bin
}

#[test]
fn embedder_stores_vectors_and_embeds_queries() {
    let f = serve();
    // One count per topic word, so related texts point the same way.
    let c = client(&f).with_embedder(|texts| {
        Ok(texts
            .iter()
            .map(|t| ["cat", "invoice", "street"].map(|w| t.matches(w).count() as f32 + 0.01).to_vec())
            .collect())
    });
    let text = "cats purr when content. invoices are due in thirty days.";
    let opts = DocOpts { chunk_size: Some(24), overlap: Some(0), ..Default::default() };
    c.put_document("main", "kb.md", text, opts).unwrap();

    let opts = SearchOpts {
        mode: Some("vector".into()),
        query: Some("unpaid invoice".into()),
        top_k: Some(1),
        ..Default::default()
    };
    let found = c.search("main", opts).unwrap();
    assert!(found.hits[0].preview.contains("invoices"), "{:?}", found.hits);
}

#[test]
fn signed_search_receipts_verify() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("db");
    Database::init(&root).unwrap();
    let admin = add_key(&root, "admin", Role::Admin, None).unwrap();
    let agent = add_key(&root, "agent", Role::Reader, None).unwrap();
    let client_key = tmp.path().join("client.key");
    let client_pub = neleus_db::signing::generate_keypair_file(&client_key).unwrap();
    neleus_db::auth::set_client_key(&root, "agent", &client_pub).unwrap();
    let server_key = tmp.path().join("server.key");
    let server_pub = neleus_db::signing::generate_keypair_file(&server_key).unwrap();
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
    Client::new(&url, Some(admin))
        .put_document("main", "kb.md", "signed requests make a second writer", DocOpts::default())
        .unwrap();
    let opts = || SearchOpts {
        query: Some("second writer".into()),
        mode: Some("semantic".into()),
        ..Default::default()
    };
    let signed = Client::new(&url, Some(agent.clone()))
        .with_client_key(&client_key)
        .unwrap()
        .with_server_key(&server_pub)
        .with_verifier(verifier());
    let res = signed.search("main", opts()).unwrap();
    assert!(!res.hits.is_empty() && res.receipt.is_some());
    assert!(Client::new(&url, Some(agent)).search("main", opts()).is_err());
    let other = add_key(&root, "other", Role::Reader, None).unwrap();
    let wrong = Client::new(&url, Some(other))
        .with_server_key(&client_pub)
        .with_verifier(verifier());
    assert!(wrong.search("main", opts()).is_err(), "receipt checked under the wrong key");
    handle.shutdown();
}

#[test]
fn health_and_ingest_search_prove_verify() {
    let f = serve();
    let c = client(&f);

    let health = c.health().unwrap();
    assert_eq!(health["ok"], true);

    let doc = c
        .put_document(
            "main",
            "kb.md",
            "Rust agents need verifiable per-jurisdiction audit trails for regulated retrieval.",
            DocOpts::default(),
        )
        .unwrap();
    assert!(doc["commit"].is_string());

    let res = c
        .search(
            "main",
            SearchOpts {
                query: Some("verifiable audit trails".into()),
                mode: Some("semantic".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(!res.hits.is_empty());
    assert!(!res.audit_manifest.is_empty());

    let proof = c.prove(&res.commit, &res.hits[0].chunk, true, None).unwrap();
    let verdict = c.verify(&proof, &res.commit, &res.hits[0].chunk).unwrap();
    assert!(verdict.valid, "{verdict:?}");
    assert_eq!(verdict.anchor.as_deref(), Some("doc"));
    let other = c.verify(&proof, &res.commit, &res.commit).unwrap();
    assert!(!other.valid, "a proof for another chunk passed");
}

#[test]
fn audit_surfaces() {
    let f = serve();
    let c = client(&f);

    c.put_document("main", "kb", "auditable policy corpus", DocOpts::default())
        .unwrap();
    let res = c
        .search(
            "main",
            SearchOpts {
                query: Some("policy".into()),
                mode: Some("semantic".into()),
                ..Default::default()
            },
        )
        .unwrap();
    let qm = res.audit_manifest;
    c.commit("main", "audit", &[qm]).unwrap();
    c.checkpoint("main").unwrap();

    // Export bundle verifies offline through the engine's verifier.
    let bundle = c.export_bundle("main", None, None).unwrap();
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("dl.nelaudit");
    std::fs::write(&path, &bundle).unwrap();
    let report = neleus_db::audit::verify_bundle(&path, None, false).unwrap();
    assert_eq!(report.retrievals, 1);
}

#[test]
fn run_capture_records_a_manifest() {
    let f = serve();
    let c = client(&f);

    let out = c
        .run("anthropic", "claude-sonnet-4-6")
        .head("acme/agent")
        .agent_id("reviewer-v1")
        .prompt("does this policy allow X?")
        .output(b"yes, under section 4")
        .unwrap()
        .commit()
        .unwrap();
    assert!(out["manifest"].is_string());
    assert!(out["commit"].is_string());
    let shown = c
        .run_show("acme/agent", serde_json::json!({"run": out["manifest"]}))
        .unwrap();
    assert_eq!(shown["outputs"][0]["text"], "yes, under section 4");
}

#[test]
fn run_history_lists_failures_and_labels_them() {
    let f = serve();
    let c = client(&f);
    let out = c
        .run("anthropic", "m")
        .trace_id("t1")
        .prompt("look it up")
        .tool_call("search", json!({"q": "x"}), json!(null), Some("timeout"), Some(30))
        .usage(12, 3, None)
        .commit()
        .unwrap();
    let run = out["manifest"].as_str().unwrap();

    let failed = c.runs("main", json!({"status": "error"})).unwrap();
    assert_eq!(failed["runs"][0]["run"], run);
    assert_eq!(failed["runs"][0]["flags"], json!(["tool_error"]));
    c.run_label("main", run, "wrong_answer").unwrap();
    let by_error = c.run_stats("main", json!({"group_by": "error"})).unwrap();
    assert_eq!(by_error["groups"][0]["key"], "timeout");
    let trace = c.run_show("main", json!({"trace": "t1"})).unwrap();
    assert_eq!(trace["runs"][0]["labels"], json!(["wrong_answer"]));
    assert_eq!(trace["runs"][0]["tool_calls"][0]["input"]["text"], r#"{"q":"x"}"#);
}

#[test]
fn sessions_round_trip() {
    let f = serve();
    let c = client(&f);

    c.session_append("main", "s1", "hello", Some("user"), Some(3600))
        .unwrap();
    let turns = c.session_list("main", "s1").unwrap();
    assert_eq!(turns["turns"].as_array().unwrap().len(), 1);
}

#[test]
fn bad_token_is_rejected() {
    let f = serve();
    let c = Client::new(&f.url, Some("nlk_wrong".into()));
    let err = c.health().unwrap_err();
    assert!(matches!(err, neleus_client::Error::Status { status: 401, .. }));
}
