//! Subject-scoped erasure (GDPR right-to-erasure / storage limitation). Shreds a
//! data subject's content blobs while keeping the signed commitment chain intact:
//! the manifest hashes, commits, and checkpoints stay, so you can still prove an
//! event happened without revealing what it said.
//!
//! An erased blob is byte-identical to a tampered-away one. The signed
//! [`ErasureRecord`] is what makes the deletion *authorized* rather than tamper:
//! a missing blob covered by a valid record is legitimately erased; a missing
//! blob with no record is corruption. Records live in the hash-chained event log.

use std::collections::HashSet;
use std::path::Path;

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::canonical::{from_cbor, to_cbor};
use crate::db::Database;
use crate::engine::Engine;
use crate::hash::Hash;
use crate::manifest::{ChunkManifest, DocManifest, RunManifest};
use crate::signing::{MlDsaSigner, MlDsaVerifier};

pub const ERASURE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErasureRecord {
    pub schema_version: u32,
    pub subject: String,
    /// Content blobs physically shredded.
    pub blobs: Vec<Hash>,
    /// `request` | `ttl` | `account-closure`.
    pub reason: String,
    /// Always `physical`: overwritten best-effort, then unlinked. Encryption
    /// adds nothing here because per-blob keys derive from the master key.
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<String>,
    pub erased_at: u64,
    /// Key id of the authorizer's ML-DSA-65 key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_by: Option<String>,
    /// Hex ML-DSA-65 signature over the record with signature fields cleared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl ErasureRecord {
    fn unsigned_bytes(&self) -> Vec<u8> {
        let mut bare = self.clone();
        bare.signed_by = None;
        bare.signature = None;
        serde_json::to_vec(&bare).expect("ErasureRecord serializes")
    }
}

pub struct EraseOptions<'a> {
    pub reason: &'a str,
    pub requested_by: Option<&'a str>,
    pub signer: Option<&'a MlDsaSigner>,
}

/// Erase a subject's content. Shreds blobs referenced *only* by that subject's
/// runs, documents, and the retrievals that returned them (a blob shared with another subject — e.g. via dedup — is
/// kept), rebuilds the index if any shredded blob fed it, then appends a signed
/// record to the event log.
pub fn erase_subject(engine: &Engine, subject: &str, opts: EraseOptions) -> Result<ErasureRecord> {
    let db = engine.db();
    // Repack and GC rewrite packs; a shred racing them could be resurrected.
    let _maintenance = crate::lock::flock_exclusive(
        db.root.join("meta").join("maintenance.lock"),
        std::time::Duration::from_secs(30),
    )?;
    let scan = scan_subject_blobs(db, subject)?;
    let mut blobs: Vec<Hash> = scan.mine.difference(&scan.foreign).copied().collect();
    blobs.sort();

    let touched_index = blobs.iter().any(|b| scan.chunk_content.contains(b));

    let mut record = ErasureRecord {
        schema_version: ERASURE_SCHEMA_VERSION,
        subject: subject.to_string(),
        blobs: blobs.clone(),
        reason: opts.reason.to_string(),
        method: "physical".to_string(),
        requested_by: opts.requested_by.map(str::to_string),
        erased_at: crate::clock::now_unix()?,
        signed_by: None,
        signature: None,
    };
    if let Some(signer) = opts.signer {
        let sig = signer.sign_bytes(&record.unsigned_bytes());
        record.signed_by = Some(signer.key_id());
        record.signature = Some(hex::encode(sig));
    }
    // Before anything is shredded: `covers()` would not accept this record.
    if let Some(key) = &db.config.erasure_key {
        verify_record(&record, key)
            .map_err(|e| anyhow!("this database needs erasures signed by its erasure key: {e}"))?;
    }
    // Record before shredding and reindexing: a crash after the record leaves
    // blobs that `covers()` already treats as erased, never missing blobs with
    // no record; the rebuild relies on the same event to skip them.
    let event = serde_json::to_value(&record)?;
    engine.erase_blobs(&blobs, touched_index, || {
        crate::events::append(&db.root, "erasure", event).map(|_| ())
    })?;
    Ok(record)
}

impl ErasureRecord {
    /// Post this erasure to the policy webhook, if one is set. Blob hashes
    /// stay out; the event log has them.
    pub fn announce(&self, db_root: &Path) -> Option<std::thread::JoinHandle<()>> {
        crate::policy::notify_webhook(
            db_root,
            "erasure",
            self.erased_at,
            serde_json::json!({
                "subject": self.subject,
                "reason": self.reason,
                "requested_by": self.requested_by,
                "blobs": self.blobs.len(),
                "signed_by": self.signed_by,
            }),
        )
    }
}

/// True if some recorded erasure covers `hash` — i.e. the blob is legitimately
/// gone, not tampered. Verifiers use this to accept a missing blob.
pub fn covers(db: &Database, hash: Hash) -> Result<bool> {
    let needle = hash.to_string();
    for e in crate::events::read(&db.root)? {
        if e.kind != "erasure" {
            continue;
        }
        if let Some(blobs) = e.data.get("blobs").and_then(|b| b.as_array())
            && blobs.iter().any(|h| h.as_str() == Some(needle.as_str()))
        {
            let Some(key) = &db.config.erasure_key else {
                return Ok(true);
            };
            if serde_json::from_value(e.data).is_ok_and(|r| verify_record(&r, key).is_ok()) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Check every erasure record against `public_key_hex`; an unsigned one fails.
pub fn verify_all(db_root: &Path, public_key_hex: &str) -> Result<usize> {
    MlDsaVerifier::from_public_hex(public_key_hex)?;
    let mut checked = 0;
    for e in crate::events::read(db_root)? {
        if e.kind == "erasure" {
            verify_record(&serde_json::from_value(e.data)?, public_key_hex)?;
            checked += 1;
        }
    }
    Ok(checked)
}

/// Accept only erasures signed by `public_key_hex` from the next open on.
/// Refused while an earlier erasure does not verify under it.
pub fn set_key(db: &Database, public_key_hex: &str) -> Result<()> {
    verify_all(&db.root, public_key_hex)?;
    let mut config = db.config.clone();
    config.erasure_key = Some(public_key_hex.to_string());
    crate::atomic::write_atomic_private(
        &db.root.join("meta").join("config.json"),
        &serde_json::to_vec_pretty(&config)?,
    )
}

/// Verify an erasure record's authorization signature against a known public key.
pub fn verify_record(record: &ErasureRecord, public_key_hex: &str) -> Result<()> {
    let sig = record
        .signature
        .as_ref()
        .ok_or_else(|| anyhow!("erasure record is unsigned"))?;
    let sig = hex::decode(sig).map_err(|_| anyhow!("erasure signature is not hex"))?;
    MlDsaVerifier::from_public_hex(public_key_hex)?.verify_raw(&record.unsigned_bytes(), &sig)
}

/// A run's own content blobs (PII). Excludes `retrieved_chunks`: those are
/// shared knowledge-base chunks, not the subject's data.
fn content_blobs(run: &RunManifest) -> Vec<Hash> {
    let mut v = vec![run.prompt];
    if let Some(h) = run.system_prompt {
        v.push(h);
    }
    v.extend(run.inputs.iter().copied());
    v.extend(run.outputs.iter().copied());
    for call in &run.tool_calls {
        v.extend(call.input);
        v.extend(call.output);
    }
    v.extend(run.raw);
    v
}

fn decode_run_manifest(bytes: &[u8]) -> Option<RunManifest> {
    let rm: RunManifest = from_cbor(bytes).ok()?;
    (to_cbor(&rm).ok()? == bytes).then_some(rm)
}

fn decode_doc_manifest(bytes: &[u8]) -> Option<DocManifest> {
    let dm: DocManifest = from_cbor(bytes).ok()?;
    (to_cbor(&dm).ok()? == bytes).then_some(dm)
}

fn decode_chunk_manifest(bytes: &[u8]) -> Option<ChunkManifest> {
    let cm: ChunkManifest = from_cbor(bytes).ok()?;
    (to_cbor(&cm).ok()? == bytes).then_some(cm)
}

fn subject_of(meta: &Option<crate::manifest::ChunkMetadata>) -> Option<&str> {
    meta.as_ref().and_then(|m| m.subject.as_deref())
}

/// Subject blobs, partitioned for dedup-safe shredding.
#[derive(Default)]
struct Scan {
    /// This subject's content blobs.
    mine: HashSet<Hash>,
    /// Everyone else's content blobs; a blob here must not be shredded.
    foreign: HashSet<Hash>,
    /// Subset of `mine` that feeds the search index (chunk text/vectors), so
    /// the caller knows whether shredding requires an index rebuild.
    chunk_content: HashSet<Hash>,
}

/// Walk every head's history, partitioning the content blobs of runs, documents,
/// and standalone chunks into this subject's vs everyone else's.
fn scan_subject_blobs(db: &Database, subject: &str) -> Result<Scan> {
    let mut scan = Scan::default();
    let mut seen = HashSet::new();
    let mut classified = HashSet::new();
    for (_, tip) in db.refs.list_heads()? {
        let mut cursor = Some(tip);
        while let Some(c) = cursor {
            if !seen.insert(c) {
                break;
            }
            let commit = db.commit_store.get_commit(c)?;
            for &m in &commit.manifests {
                if !classified.insert(m) {
                    continue;
                }
                let Ok(bytes) = db.manifest_store.raw_manifest_bytes(m) else {
                    continue;
                };
                classify_manifest(&bytes, subject, &mut scan);
            }
            cursor = commit.parents.first().copied();
        }
    }
    // A commit that died between its two ref writes leaves its manifests in
    // the staged state with no commit listing them.
    let prefix = crate::db::MANIFEST_INDEX_PREFIX.as_bytes();
    for (head, tip) in db.refs.list_heads()? {
        let staged = match db.refs.state_get(&head)? {
            Some(root) => root,
            None => db.commit_store.get_commit(tip)?.state_root,
        };
        for (key, _) in db.state_store.scan_prefix(staged, prefix)? {
            let Some(Ok(m)) = std::str::from_utf8(&key[prefix.len()..])
                .ok()
                .map(str::parse::<Hash>)
            else {
                continue;
            };
            if classified.insert(m)
                && let Ok(bytes) = db.manifest_store.raw_manifest_bytes(m)
            {
                classify_manifest(&bytes, subject, &mut scan);
            }
        }
    }
    // A retrieval that returned the subject's chunks is about the subject, so
    // its query text and embedding are the subject's too.
    for (head, _) in db.refs.list_heads()? {
        let mut cursor = db.refs.record_get(&head)?;
        while let Some(m) = cursor {
            let qm = db.manifest_store.get_query_manifest(m)?;
            let mine = qm
                .hits
                .iter()
                .any(|h| scan.chunk_content.contains(&h.chunk));
            let dest = if mine {
                &mut scan.mine
            } else {
                &mut scan.foreign
            };
            dest.extend(qm.query_text.into_iter().chain(qm.query_embedding));
            dest.extend(qm.request.map(|r| r.body));
            cursor = qm.prev;
        }
    }
    Ok(scan)
}

fn classify_manifest(bytes: &[u8], subject: &str, scan: &mut Scan) {
    if let Some(run) = decode_run_manifest(bytes) {
        let mine = run.subject.as_deref() == Some(subject);
        for b in content_blobs(&run) {
            if mine {
                scan.mine.insert(b);
            } else {
                scan.foreign.insert(b);
            }
        }
        return;
    }
    if let Some(doc) = decode_doc_manifest(bytes) {
        let mine = subject_of(&doc.metadata) == Some(subject);
        let dest = if mine {
            &mut scan.mine
        } else {
            &mut scan.foreign
        };
        dest.insert(doc.original);
        let indexed = || doc.chunks.iter().chain(doc.embeddings.iter().flatten());
        dest.extend(indexed().copied());
        if mine {
            scan.chunk_content.extend(indexed().copied());
        }
        return;
    }
    if let Some(chunk) = decode_chunk_manifest(bytes) {
        let mine = subject_of(&chunk.metadata) == Some(subject);
        let blobs: Vec<Hash> = std::iter::once(chunk.chunk_text)
            .chain(chunk.embedding)
            .collect();
        if mine {
            scan.mine.extend(blobs.iter().copied());
            scan.chunk_content.extend(blobs);
        } else {
            scan.foreign.extend(blobs);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Engine;
    use crate::manifest::{MANIFEST_SCHEMA_VERSION, RunManifest};
    use crate::signing::generate_keypair_file;
    use tempfile::TempDir;

    fn run(subject: &str, prompt: Hash, out: Hash) -> RunManifest {
        RunManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            model: "m".into(),
            prompt,
            tool_calls: vec![],
            inputs: vec![],
            outputs: vec![out],
            started_at: 1,
            ended_at: 2,
            provider: None,
            system_prompt: None,
            model_parameters: None,
            retrieved_chunks: vec![],
            retrievals: vec![],
            sdk_version: None,
            agent_id: None,
            trace_id: None,
            parent_span: None,
            delegated_from: None,
            subject: Some(subject.into()),
            kind: None,
            error: None,
            usage: None,
            duration_ms: None,
            tools: None,
            origin: None,
            raw: None,
        }
    }

    #[test]
    fn erasure_key_gates_erasures_and_what_counts_as_erased() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let key = |name: &str| {
            let path = tmp.path().join(name);
            let public = generate_keypair_file(&path).unwrap();
            (MlDsaSigner::from_seed_file(&path).unwrap(), public)
        };
        let ((dpo, dpo_pub), (other, _)) = (key("dpo.key"), key("other.key"));
        set_key(&Database::open(&root).unwrap(), &dpo_pub).unwrap();

        let engine = Engine::open(&root).unwrap();
        let db = engine.db();
        let prompt = db.blob_store.put(b"prompt").unwrap();
        let out = db.blob_store.put(b"alice output").unwrap();
        let m = db
            .manifest_store
            .put_manifest(&run("alice", prompt, out))
            .unwrap();
        engine.commit("main", "t", "alice run", vec![m]).unwrap();
        let erase = |signer| {
            let opts = EraseOptions {
                reason: "request",
                requested_by: None,
                signer,
            };
            erase_subject(&engine, "alice", opts)
        };
        assert!(erase(None).is_err());
        assert!(erase(Some(&other)).is_err());
        assert!(
            db.blob_store.exists(out),
            "a refused erasure shreds nothing"
        );

        // An unsigned line in the log does not explain a missing blob.
        let forged = serde_json::json!({"blobs": [prompt.to_string()]});
        crate::events::append(&db.root, "erasure", forged).unwrap();
        assert!(!covers(db, prompt).unwrap());

        erase(Some(&dpo)).unwrap();
        assert!(!db.blob_store.exists(out));
        assert!(covers(db, out).unwrap());
        assert!(set_key(db, &key("late.key").1).is_err());
    }

    #[test]
    fn erase_shreds_unique_blobs_keeps_shared() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let engine = Engine::open(&root).unwrap();
        let db = engine.db();

        // `shared` is identical bytes for both subjects -> dedups to one blob.
        let shared = db.blob_store.put(b"shared prompt").unwrap();
        let a_out = db.blob_store.put(b"alice output").unwrap();
        let b_out = db.blob_store.put(b"bob output").unwrap();
        let ma = db
            .manifest_store
            .put_manifest(&run("alice", shared, a_out))
            .unwrap();
        let mb = db
            .manifest_store
            .put_manifest(&run("bob", shared, b_out))
            .unwrap();
        engine.commit("main", "t", "alice run", vec![ma]).unwrap();
        engine.commit("main", "t", "bob run", vec![mb]).unwrap();

        let rec = erase_subject(
            &engine,
            "alice",
            EraseOptions {
                reason: "request",
                requested_by: Some("dpo"),
                signer: None,
            },
        )
        .unwrap();

        assert!(
            !db.blob_store.exists(a_out),
            "alice's output must be shredded"
        );
        assert!(
            db.blob_store.exists(shared),
            "shared blob must survive (bob uses it)"
        );
        assert!(db.blob_store.exists(b_out), "bob's output is untouched");
        assert!(rec.blobs.contains(&a_out));
        assert!(!rec.blobs.contains(&shared));
        assert!(covers(db, a_out).unwrap());
        assert!(!covers(db, shared).unwrap());
    }

    #[test]
    fn erasure_record_signature_verifies() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let engine = Engine::open(&root).unwrap();
        let db = engine.db();

        let prompt = db.blob_store.put(b"p").unwrap();
        let out = db.blob_store.put(b"o").unwrap();
        let m = db
            .manifest_store
            .put_manifest(&run("u1", prompt, out))
            .unwrap();
        engine.commit("main", "t", "run", vec![m]).unwrap();

        let key = tmp.path().join("erase.key");
        let pubhex = generate_keypair_file(&key).unwrap();
        let signer = MlDsaSigner::from_seed_file(&key).unwrap();

        let rec = erase_subject(
            &engine,
            "u1",
            EraseOptions {
                reason: "request",
                requested_by: None,
                signer: Some(&signer),
            },
        )
        .unwrap();

        verify_record(&rec, &pubhex).unwrap();
        let other = generate_keypair_file(&tmp.path().join("other.key")).unwrap();
        assert!(verify_record(&rec, &other).is_err());
    }

    #[test]
    fn erase_shreds_chunk_content_and_purges_index() {
        use crate::engine::SearchFilter;
        use crate::manifest::{ChunkMetadata, ChunkingSpec};

        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let engine = Engine::open(&root).unwrap();

        let spec = || ChunkingSpec {
            method: "fixed".into(),
            chunk_size: 64,
            overlap: 0,
        };
        let meta = |s: &str| {
            Some(ChunkMetadata {
                subject: Some(s.into()),
                ..Default::default()
            })
        };

        let (adoc, _) = engine
            .put_document(
                "main",
                "kb",
                b"alice has a rare diabetes diagnosis",
                spec(),
                meta("alice"),
                "agent",
            )
            .unwrap();
        let (_, commit) = engine
            .put_document(
                "main",
                "kb",
                b"bob enjoys mountain hiking trips",
                spec(),
                meta("bob"),
                "agent",
            )
            .unwrap();
        let alice_chunk = engine
            .db()
            .manifest_store
            .get_doc_manifest(adoc)
            .unwrap()
            .chunks[0];

        // Before erasure: alice's chunk is indexed and retrievable.
        let hits = engine
            .search_hybrid_unrecorded(commit, Some("diabetes"), None, 5, &SearchFilter::default())
            .unwrap();
        assert!(
            hits.iter().any(|h| h.chunk_hash == alice_chunk),
            "alice indexed pre-erasure"
        );
        // Recorded searches: one returned alice's chunk, one did not.
        let about_alice = engine
            .search(
                "main",
                None,
                crate::engine::SearchQuery::Semantic("diabetes"),
                5,
                &SearchFilter::default(),
                None,
            )
            .unwrap()
            .record;
        let unrelated = engine
            .search(
                "main",
                None,
                crate::engine::SearchQuery::Semantic("mountain"),
                1,
                &SearchFilter::default(),
                None,
            )
            .unwrap()
            .record;
        let query_blob = |m| {
            engine
                .db()
                .manifest_store
                .get_query_manifest(m)
                .unwrap()
                .query_text
                .unwrap()
        };
        let (alice_q, other_q) = (query_blob(about_alice), query_blob(unrelated));

        erase_subject(
            &engine,
            "alice",
            EraseOptions {
                reason: "request",
                requested_by: None,
                signer: None,
            },
        )
        .unwrap();

        assert!(
            !engine.db().blob_store.exists(alice_chunk),
            "alice's chunk shredded"
        );
        assert!(covers(engine.db(), alice_chunk).unwrap());
        assert!(
            !engine.db().blob_store.exists(alice_q),
            "query that returned alice's chunk shredded"
        );
        assert!(
            engine.db().blob_store.exists(other_q),
            "unrelated query kept"
        );

        // Index purged: alice's term is gone; bob's content still searchable.
        let after = engine
            .search_hybrid_unrecorded(commit, Some("diabetes"), None, 5, &SearchFilter::default())
            .unwrap();
        assert!(
            after.iter().all(|h| h.chunk_hash != alice_chunk),
            "alice purged from index"
        );
        let bob = engine
            .search_hybrid_unrecorded(commit, Some("hiking"), None, 5, &SearchFilter::default())
            .unwrap();
        assert!(!bob.is_empty(), "bob's content survives erasure");
    }

    #[test]
    fn concurrent_reads_survive_erasure_reindex() {
        use crate::engine::SearchFilter;
        use crate::manifest::{ChunkMetadata, ChunkingSpec};

        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let engine = Engine::open(&root).unwrap();

        let spec = || ChunkingSpec {
            method: "fixed".into(),
            chunk_size: 64,
            overlap: 0,
        };
        // Several subjects so the rebuild deletes and regenerates many segments.
        let mut u3_doc = None;
        for i in 0..8 {
            let body = format!("subject {i} keeps a unique medical record number {i}{i}{i}");
            let (doc, _) = engine
                .put_document(
                    "main",
                    "kb",
                    body.as_bytes(),
                    spec(),
                    Some(ChunkMetadata {
                        subject: Some(format!("u{i}")),
                        ..Default::default()
                    }),
                    "agent",
                )
                .unwrap();
            if i == 3 {
                u3_doc = Some(doc);
            }
        }
        let u3_chunk = engine
            .db()
            .manifest_store
            .get_doc_manifest(u3_doc.unwrap())
            .unwrap()
            .chunks[0];
        let commit = engine.resolve_commit("main").unwrap();
        engine
            .search_hybrid_unrecorded(commit, Some("record"), None, 5, &SearchFilter::default())
            .unwrap();

        // Readers hammer search while one thread erases a subject (deleting +
        // rebuilding every segment). The index lock must keep each read
        // consistent — never a mid-delete "missing CAS object".
        std::thread::scope(|s| {
            s.spawn(|| {
                erase_subject(
                    &engine,
                    "u3",
                    EraseOptions {
                        reason: "request",
                        requested_by: None,
                        signer: None,
                    },
                )
                .unwrap();
            });
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..150 {
                        engine
                            .search_hybrid_unrecorded(
                                commit,
                                Some("record"),
                                None,
                                5,
                                &SearchFilter::default(),
                            )
                            .expect("search during erasure must not error");
                    }
                });
            }
        });

        // u3's content is gone; the surviving subjects still serve.
        let after = engine
            .search_hybrid_unrecorded(commit, Some("record"), None, 20, &SearchFilter::default())
            .unwrap();
        assert!(!after.is_empty(), "surviving subjects still searchable");
        assert!(after.iter().all(|h| h.chunk_hash != u3_chunk), "u3 purged");
        assert!(
            !engine.db().blob_store.exists(u3_chunk),
            "u3's chunk shredded"
        );
    }

    #[test]
    fn erasure_by_another_process_reaches_an_open_engine() {
        use crate::engine::SearchFilter;
        use crate::manifest::{ChunkMetadata, ChunkingSpec};

        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        // Two engines on one directory stand in for `serve` and the CLI.
        let server = Engine::open(&root).unwrap();
        let cli = Engine::open(&root).unwrap();

        let ingest = |subject: &str, text: &str| {
            let meta = ChunkMetadata {
                subject: Some(subject.into()),
                ..Default::default()
            };
            let spec = ChunkingSpec {
                method: "fixed".into(),
                chunk_size: 64,
                overlap: 0,
            };
            let (doc, commit) = server
                .put_document("main", "kb", text.as_bytes(), spec, Some(meta), "agent")
                .unwrap();
            let manifest = server.db().manifest_store.get_doc_manifest(doc).unwrap();
            (manifest.chunks[0], commit)
        };
        let find = |engine: &Engine, commit, q: &str| {
            engine
                .search_hybrid_unrecorded(commit, Some(q), None, 5, &SearchFilter::default())
                .unwrap()
        };
        let erase = |engine: &Engine, subject: &str| {
            let opts = EraseOptions {
                reason: "request",
                requested_by: None,
                signer: None,
            };
            erase_subject(engine, subject, opts).unwrap();
        };

        let (alice, _) = ingest("alice", "alice has a rare diabetes diagnosis");
        let (_, commit) = ingest("bob", "bob enjoys mountain hiking trips");
        assert!(!find(&server, commit, "diabetes").is_empty());
        server.db().blob_store.get(alice).unwrap();

        erase(&cli, "alice");

        assert!(
            find(&server, commit, "diabetes").is_empty(),
            "open engine still serves erased text"
        );

        // A later write and rebuild must not bring the text back.
        let (_, commit) = ingest("carol", "carol collects old stamps");
        assert!(
            server.db().blob_store.get(alice).is_err(),
            "open engine still has the erased blob"
        );
        erase(&server, "bob");
        let fresh = Engine::open(&root).unwrap();
        assert!(find(&fresh, commit, "diabetes").is_empty());
        for entry in std::fs::read_dir(root.join("index").join("segments")).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            assert!(!bytes.windows(8).any(|w| w == b"diabetes"));
        }
    }
}
