//! Runs one operation `n` times for benches/tools/sync-count.sh, which
//! preloads a library that counts durability syscalls. Operations: `state`,
//! `search`, `record-new`, `commit-*`, `doc`, `hook`, `blob` (neleus in `full`
//! mode), `sqlite-wal`, `sqlite-rollback` (`synchronous=FULL`, `fullfsync=ON`).
//! `chunks` and `chunks-batched` time `n` chunks stored one put at a time.

use neleus_db::Database;
use neleus_db::engine::{Engine, SearchFilter, SearchQuery};
use neleus_db::manifest::{ChunkManifest, ChunkingSpec, MANIFEST_SCHEMA_VERSION};
use neleus_db::policy::{WriteContext, enforce_write};

fn neleus(root: &std::path::Path) -> Engine {
    Database::init(root).unwrap();
    let cfg_path = root.join("meta").join("config.json");
    let mut cfg: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
    cfg["durability"] = std::env::var("SYNC_COUNT_DURABILITY")
        .unwrap_or("full".into())
        .into();
    std::fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    Engine::open(root).unwrap()
}

// The policy gate every write route and CLI write runs first.
fn gate(db: &Database, op: &str, head: &str, principal: Option<&str>, has_provenance: bool) {
    let ctx = WriteContext {
        op,
        head,
        principal,
        has_provenance,
    };
    enforce_write(db, &ctx).unwrap();
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (op, n): (&str, usize) = (&args[1], args[2].parse().unwrap());
    let tmp = tempfile::TempDir::new().unwrap();
    let root = tmp.path().join("db");
    match op {
        "state" => {
            let engine = neleus(&root);
            engine
                .db()
                .state_set_at_head("main", b"warm", b"v")
                .unwrap();
            for i in 0..n {
                engine
                    .db()
                    .state_set_at_head("main", format!("k{i}").as_bytes(), b"payload-0123456789")
                    .unwrap();
            }
        }
        "search" | "record-new" => {
            let engine = neleus(&root);
            engine
                .put_document(
                    "main",
                    "kb",
                    b"vector retrieval latency corpus for counting syncs",
                    ChunkingSpec {
                        method: "fixed".into(),
                        chunk_size: 64,
                        overlap: 0,
                    },
                    None,
                    "bench",
                )
                .unwrap();
            let search = |text: &str| {
                engine
                    .search(
                        "main",
                        None,
                        SearchQuery::Semantic(text),
                        10,
                        &SearchFilter::default(),
                        None,
                    )
                    .unwrap()
            };
            search("retrieval latency");
            for i in 0..n {
                if op == "record-new" {
                    search(&format!("retrieval latency {i}"));
                } else {
                    search("retrieval latency");
                }
            }
        }
        "doc" => {
            let engine = neleus(&root);
            let put = |i: usize| {
                gate(engine.db(), "documents", "main", None, false);
                // 4500 bytes is 10 chunks at the route's default 512/64 cut.
                let mut text: String = (0..400).map(|j| format!("doc {i} line {j}\n")).collect();
                text.truncate(4500);
                let chunking = ChunkingSpec {
                    method: "fixed".into(),
                    chunk_size: 512,
                    overlap: 64,
                };
                engine
                    .put_document("main", "kb", text.as_bytes(), chunking, None, "server")
                    .unwrap();
            };
            put(n);
            for i in 0..n {
                put(i);
            }
        }
        "hook" => {
            drop(neleus(&root));
            let record = |i: usize| {
                // Each hook event is its own process, so the store is opened per event.
                let engine = Engine::open(&root).unwrap();
                let db = engine.db();
                let event = serde_json::json!({
                    "hook_event_name": "UserPromptSubmit",
                    "session_id": "sync-count",
                    "prompt": format!("prompt {i}"),
                });
                let now = neleus_db::clock::now_unix().unwrap();
                neleus_db::ingest::hook(&engine, "main", None, "hook", &event, now, || {
                    gate(db, "runs", "main", Some("cli"), true);
                    Ok(())
                })
                .unwrap()
                .unwrap();
            };
            record(n);
            for i in 0..n {
                record(i);
            }
        }
        "blob" => {
            let engine = neleus(&root);
            let db = engine.db();
            let put = |i: usize| {
                gate(db, "blobs", "", None, false);
                let mut bytes = vec![0u8; 4096];
                bytes[..8].copy_from_slice(&(i as u64).to_le_bytes());
                db.blob_store.put(&bytes).unwrap();
            };
            put(n);
            for i in 0..n {
                put(i);
            }
        }
        "chunks" | "chunks-batched" => {
            let engine = neleus(&root);
            let db = engine.db();
            let ingest = || {
                let manifests = (0..n)
                    .map(|i| {
                        let v: Vec<f32> = (0..1536).map(|d| (i * 31 + d) as f32).collect();
                        db.manifest_store.put_manifest(&ChunkManifest {
                            schema_version: MANIFEST_SCHEMA_VERSION,
                            chunk_text: db.blob_store.put(format!("chunk {i}").as_bytes())?,
                            start: 0,
                            end: 1,
                            embedding: Some(
                                db.blob_store
                                    .put(&neleus_db::canonical::to_cbor(&v).unwrap())?,
                            ),
                            metadata: None,
                        })
                    })
                    .collect::<anyhow::Result<_>>()?;
                db.create_commit_at_head("main", "bench", "chunks", manifests)
            };
            let start = std::time::Instant::now();
            match op {
                "chunks" => ingest(),
                _ => db.batch(ingest),
            }
            .unwrap();
            eprintln!("[{op}] {n} chunks in {:?}", start.elapsed());
        }
        "commit-empty" | "commit-manifest" | "commit-objects" => {
            let engine = neleus(&root);
            let db = engine.db();
            db.create_commit_at_head("main", "bench", "warm", vec![])
                .unwrap();
            let start = std::time::Instant::now();
            for i in 0..n {
                let manifests = if op != "commit-empty" {
                    let chunk = ChunkManifest {
                        schema_version: MANIFEST_SCHEMA_VERSION,
                        chunk_text: db.blob_store.put(format!("chunk {i}").as_bytes()).unwrap(),
                        start: 0,
                        end: 1,
                        embedding: None,
                        metadata: None,
                    };
                    vec![db.manifest_store.put_manifest(&chunk).unwrap()]
                } else {
                    vec![]
                };
                // commit-objects writes the same objects but indexes none.
                let listed = if op == "commit-objects" {
                    vec![]
                } else {
                    manifests
                };
                db.create_commit_at_head("main", "bench", "c", listed)
                    .unwrap();
            }
            if n > 0 {
                eprintln!("[time] {op} {:?}/op", start.elapsed() / n as u32);
            }
        }
        "sqlite-wal" | "sqlite-rollback" => {
            let conn = rusqlite::Connection::open(root.with_extension("sqlite")).unwrap();
            let mode = if op == "sqlite-wal" { "WAL" } else { "DELETE" };
            conn.pragma_update(None, "journal_mode", mode).unwrap();
            conn.pragma_update(None, "synchronous", "FULL").unwrap();
            conn.pragma_update(None, "fullfsync", true).unwrap();
            conn.execute_batch("CREATE TABLE kv (key BLOB PRIMARY KEY, value BLOB);")
                .unwrap();
            let mut stmt = conn
                .prepare("INSERT OR REPLACE INTO kv(key, value) VALUES (?1, ?2)")
                .unwrap();
            stmt.execute((b"warm".as_slice(), b"v".as_slice())).unwrap();
            for i in 0..n {
                stmt.execute((
                    format!("k{i}").into_bytes(),
                    b"payload-0123456789".as_slice(),
                ))
                .unwrap();
            }
        }
        other => panic!("unknown operation {other}"),
    }
}
