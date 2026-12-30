//! Subject-scoped erasure (GDPR right-to-erasure / storage limitation). Shreds a
//! data subject's content blobs while keeping the signed commitment chain intact:
//! the manifest hashes, commits, and checkpoints stay, so you can still prove an
//! event happened without revealing what it said.
//!
//! An erased blob is byte-identical to a tampered-away one. The signed
//! [`ErasureRecord`] is what makes the deletion *authorized* rather than tamper:
//! a missing blob covered by a valid record is legitimately erased; a missing
//! blob with no record is corruption. Records live in the hash-chained event log.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::blob_store::namespace;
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
        crate::lock::MAINTENANCE_WAIT,
    )?;
    // What an earlier erasure still owes comes first: this one's list would
    // replace it.
    let owed = owed(db)?;
    if !owed.is_empty() {
        engine.erase_blobs(db.blob_store.alone()?, &owed, true, || Ok(()))?;
    }
    // Before the scan: a write or search in flight has committed by now, so
    // the scan judges what it names, and none starts until the shred is done.
    let alone = db.blob_store.alone()?;
    let scan = scan_subject_blobs(db, subject)?;
    let mut blobs = Vec::new();
    for &b in scan.mine.difference(&scan.foreign) {
        // A run reads only blobs of its head's namespace, so it keeps no other.
        // Only a blob another subject's run names is read to find out.
        let kept = scan.named.get(&b).is_some_and(|heads| {
            db.blob_store.get_payload(b).map_or(true, |payload| {
                heads
                    .iter()
                    .any(|h| db.blob_store.for_head(h).owns(&payload))
            })
        });
        if !kept {
            blobs.push(b);
        }
    }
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
    engine.erase_blobs(alone, &blobs, touched_index, || {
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

/// The blobs named by the erasure records among `events` that this database
/// accepts, by the rule [`covers`] applies.
pub(crate) fn logged<'a>(
    db: &Database,
    events: impl IntoIterator<Item = &'a crate::events::Event>,
) -> HashSet<Hash> {
    let mut blobs = HashSet::new();
    for e in events.into_iter().filter(|e| e.kind == "erasure") {
        let Ok(record) = serde_json::from_value::<ErasureRecord>(e.data.clone()) else {
            continue;
        };
        let key = db.config.erasure_key.as_ref();
        if key.is_none_or(|key| verify_record(&record, key).is_ok()) {
            blobs.extend(record.blobs);
        }
    }
    blobs
}

fn pending(db_root: &Path) -> PathBuf {
    db_root.join("meta").join("erasure.pending")
}

/// The blobs an erasure under way at `db_root` listed, if one is.
pub(crate) fn listed(db_root: &Path) -> Result<Vec<Hash>> {
    match std::fs::read(pending(db_root)) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// List the blobs an erasure is about to remove. The list stays until the
/// erasure ends, so one that is killed can be finished.
pub(crate) fn list(db_root: &Path, blobs: &[Hash]) -> Result<()> {
    crate::atomic::write_atomic(&pending(db_root), &serde_json::to_vec(blobs)?)
}

pub(crate) fn unlist(db_root: &Path) -> Result<()> {
    match std::fs::remove_file(pending(db_root)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// What an erasure that was killed still owes: the blobs it listed that a
/// logged record names. A list written before its record vouches for nothing.
pub(crate) fn owed(db: &Database) -> Result<Vec<Hash>> {
    let listed = listed(&db.root)?;
    if listed.is_empty() {
        return Ok(listed);
    }
    let logged = logged(db, &crate::events::read(&db.root)?);
    Ok(listed.into_iter().filter(|b| logged.contains(b)).collect())
}

/// The blobs logged erasures name, in order, one still owed aside. The caller
/// holds the maintenance lock, so no erasure is under way.
pub(crate) fn named(db: &Database) -> Result<Vec<Hash>> {
    let owed = listed(&db.root)?;
    let mut named: Vec<Hash> = logged(db, &crate::events::read(&db.root)?)
        .into_iter()
        .filter(|b| !owed.contains(b))
        .collect();
    named.sort();
    Ok(named)
}

/// Finish an erasure a killed process left part-way. Skipped while another
/// process holds the maintenance lock: it is the one erasing, or a merge
/// that carries this out itself.
pub(crate) fn finish(db: &Database) -> Result<()> {
    if !pending(&db.root).exists() {
        return Ok(());
    }
    let Ok(_maintenance) = crate::lock::flock_exclusive(
        db.root.join("meta").join("maintenance.lock"),
        std::time::Duration::ZERO,
    ) else {
        return Ok(());
    };
    let owed = owed(db)?;
    if owed.is_empty() {
        unlist(&db.root)?;
        // Writes passed the listed ids over; they are free again.
        db.blob_store.reread();
        return Ok(());
    }
    Engine::new(db.clone()).erase_blobs(db.blob_store.alone()?, &owed, true, || Ok(()))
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
pub(crate) fn content_blobs(run: &RunManifest) -> Vec<Hash> {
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
    /// Blobs other subjects' runs name, with a head of each namespace naming it.
    named: HashMap<Hash, Vec<String>>,
    /// Subset of `mine` that feeds the search index (chunk text/vectors), so
    /// the caller knows whether shredding requires an index rebuild.
    chunk_content: HashSet<Hash>,
}

/// Walk every head's history, partitioning the content blobs of runs, documents,
/// and standalone chunks into this subject's vs everyone else's.
fn scan_subject_blobs(db: &Database, subject: &str) -> Result<Scan> {
    let mut scan = Scan::default();
    let mut seen = HashSet::new();
    // Per namespace: which one names a blob decides whether a run keeps it.
    let mut classified = HashSet::new();
    let heads = db.refs.list_heads()?;
    let space = |head: &str| {
        heads
            .iter()
            .position(|(h, _)| namespace(h) == namespace(head))
    };
    for (head, tip) in &heads {
        let space = space(head);
        let mut cursor = Some(*tip);
        while let Some(c) = cursor {
            if !seen.insert((space, c)) {
                break;
            }
            let commit = db.commit_store.get_commit(c)?;
            for &m in &commit.manifests {
                if !classified.insert((space, m)) {
                    continue;
                }
                let Ok(bytes) = db.manifest_store.raw_manifest_bytes(m) else {
                    continue;
                };
                classify_manifest(&bytes, subject, head, &mut scan);
            }
            cursor = commit.parents.first().copied();
        }
    }
    // A commit that died between its two ref writes leaves its manifests in
    // the staged state with no commit listing them.
    let prefix = crate::db::MANIFEST_INDEX_PREFIX.as_bytes();
    let mut walked = HashSet::new();
    for (head, tip) in &heads {
        let committed = db.commit_store.get_commit(*tip)?.state_root;
        let staged = db.refs.state_get(head)?.unwrap_or(committed);
        // A state value or a session turn has no subject: the blob it holds
        // stays, whoever else stored the same bytes.
        for root in [committed, staged] {
            let held = db.state_store.reachable_past(root, &mut walked)?;
            scan.foreign.extend(held);
        }
        for (key, _) in db.state_store.scan_prefix(staged, prefix)? {
            let Some(Ok(m)) = std::str::from_utf8(&key[prefix.len()..])
                .ok()
                .map(str::parse::<Hash>)
            else {
                continue;
            };
            if classified.insert((space(head), m))
                && let Ok(bytes) = db.manifest_store.raw_manifest_bytes(m)
            {
                classify_manifest(&bytes, subject, head, &mut scan);
            }
        }
    }
    // A manifest stored with its commit still to come is on the staged list.
    for (m, head, _) in db.refs.staged()? {
        if classified.insert((space(&head), m))
            && let Ok(bytes) = db.manifest_store.raw_manifest_bytes(m)
        {
            classify_manifest(&bytes, subject, &head, &mut scan);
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

fn classify_manifest(bytes: &[u8], subject: &str, head: &str, scan: &mut Scan) {
    if let Some(run) = decode_run_manifest(bytes) {
        let mine = run.subject.as_deref() == Some(subject);
        for b in content_blobs(&run) {
            if mine {
                scan.mine.insert(b);
                continue;
            }
            let heads = scan.named.entry(b).or_default();
            if !heads.iter().any(|h| namespace(h) == namespace(head)) {
                heads.push(head.to_string());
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

/// Whether `write` shares the erase lock from its first blob until its
/// commit. The commit is held back here, so a lock let go early shows free.
#[cfg(test)]
pub(crate) fn held_until_commit(root: &Path, write: impl FnOnce() + Send) -> bool {
    held_until(root, "meta/commit.lock", write)
}

/// [`held_until_commit`], for a write whose last step waits on `last`.
#[cfg(test)]
pub(crate) fn held_until(root: &Path, last: &str, write: impl FnOnce() + Send) -> bool {
    use std::time::{Duration, Instant};
    let lock = |name: &str| crate::lock::flock_exclusive(root.join(name), Duration::ZERO);
    let commit = lock(last).unwrap();
    std::thread::scope(|s| {
        let writer = s.spawn(write);
        let begun = Instant::now();
        let mut held: Option<Instant> = None;
        let kept = loop {
            let free = lock("blobs/erase.lock").is_ok();
            match held {
                Some(_) if free => break false,
                Some(since) if since.elapsed() > Duration::from_millis(100) => break true,
                None if !free => held = Some(Instant::now()),
                // Still running with the lock free: it waits to commit without it.
                None if writer.is_finished() || begun.elapsed() > Duration::from_secs(5) => {
                    break false;
                }
                _ => std::thread::sleep(Duration::from_micros(50)),
            }
        };
        drop(commit);
        writer.join().unwrap();
        kept
    })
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

    // A database holding one document of alice's, and the chunk's blob.
    fn with_alice(tmp: &TempDir) -> (Database, Engine, Hash) {
        use crate::manifest::{ChunkMetadata, ChunkingSpec};
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let db = Database::open(&root).unwrap();
        let engine = Engine::new(db.clone());
        let meta = ChunkMetadata {
            subject: Some("alice".into()),
            ..Default::default()
        };
        let chunking = ChunkingSpec {
            method: "fixed".into(),
            chunk_size: 64,
            overlap: 0,
        };
        let (doc, _) = engine
            .put_document(
                "main",
                "kb",
                b"alice likes hiking",
                chunking,
                Some(meta),
                "t",
            )
            .unwrap();
        let chunk = db.manifest_store.get_doc_manifest(doc).unwrap().chunks[0];
        (db, engine, chunk)
    }

    fn opts() -> EraseOptions<'static> {
        EraseOptions {
            reason: "request",
            requested_by: None,
            signer: None,
        }
    }

    // Erase alice with the record logged and the overwrite failing: what a
    // kill there leaves. False where the read-only bit cannot fail it (root).
    #[cfg(unix)]
    fn erasure_dies_after_its_record(db: &Database, engine: &Engine, chunk: Hash) -> bool {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return false;
        }
        let pack = crate::packstore::scan(&db.root.join("blobs"))
            .unwrap()
            .into_iter()
            .find(|p| p.entries.iter().any(|e| e.0 == chunk))
            .unwrap()
            .path;
        let mode = |m| std::fs::set_permissions(&pack, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o444);
        assert!(erase_subject(engine, "alice", opts()).is_err());
        assert!(covers(db, chunk).unwrap());
        // On disk still, and refused from the record on.
        assert!(db.blob_store.cas().exists(chunk) && !db.blob_store.exists(chunk));
        mode(0o644);
        true
    }

    // Copy every pack in `from` into `to`: a backup, or its restore.
    fn copy_packs(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for pack in std::fs::read_dir(from).unwrap() {
            let pack = pack.unwrap();
            std::fs::copy(pack.path(), to.join(pack.file_name())).unwrap();
        }
    }

    fn bobs(engine: &Engine) -> Hash {
        use crate::manifest::{ChunkMetadata, ChunkingSpec};
        let spec = ChunkingSpec {
            method: "fixed".into(),
            chunk_size: 64,
            overlap: 0,
        };
        let bob = ChunkMetadata {
            subject: Some("bob".into()),
            ..Default::default()
        };
        let (doc, _) = engine
            .put_document("main", "kb", b"alice likes hiking", spec, Some(bob), "t")
            .unwrap();
        let db = engine.db();
        db.manifest_store.get_doc_manifest(doc).unwrap().chunks[0]
    }

    #[test]
    fn a_blob_a_session_turn_or_a_state_value_holds_is_kept() {
        use crate::manifest::{ChunkMetadata, ChunkingSpec};
        let tmp = TempDir::new().unwrap();
        let (db, engine, chunk) = with_alice(&tmp);
        // A session turn with the words of alice's document.
        let sessions = engine.sessions();
        let (_, turn) = sessions
            .append("main", "s", None, b"alice likes hiking", None)
            .unwrap();
        assert_eq!(turn, chunk);
        // A second document of hers, and a state value of the same bytes.
        let long = vec![b'a'; crate::state::INLINE_VALUE_MAX + 1];
        let spec = ChunkingSpec {
            method: "fixed".into(),
            chunk_size: 4096,
            overlap: 0,
        };
        let hers = ChunkMetadata {
            subject: Some("alice".into()),
            ..Default::default()
        };
        let (doc, _) = engine
            .put_document("main", "kb", &long, spec, Some(hers), "t")
            .unwrap();
        let original = db.manifest_store.get_doc_manifest(doc).unwrap().original;
        db.state_set_at_head("main", b"notes", &long).unwrap();

        let record = erase_subject(&engine, "alice", opts()).unwrap();
        assert!(record.blobs.is_empty(), "{:?}", record.blobs);
        let turns = sessions.list("main", "s", None).unwrap();
        assert_eq!(
            db.blob_store.get(turns[0].content).unwrap(),
            b"alice likes hiking"
        );
        assert_eq!(db.blob_store.get(original).unwrap(), long);

        // Gone from the state, they no longer keep it.
        db.state_del_at_head("main", b"notes").unwrap();
        let record = erase_subject(&engine, "alice", opts()).unwrap();
        assert_eq!(record.blobs, [original]);
    }

    #[test]
    fn a_run_that_names_a_blob_an_erasure_took_is_refused() {
        use serde_json::json;
        let tmp = TempDir::new().unwrap();
        let (db, engine, _) = with_alice(&tmp);
        // Stored on its own, for a run to name later.
        let raw = db.blob_store.put(b"the answer").unwrap();
        let hers = json!({"model": "m", "prompt": "q", "output": "the answer", "subject": "alice"});
        crate::runs::put(&engine, "main", "t", &hers, 1).unwrap();
        let record = erase_subject(&engine, "alice", opts()).unwrap();
        assert!(record.blobs.contains(&raw));

        let run = |output: Hash, commit: bool| {
            let v = json!({"model": "m", "prompt": "p", "outputs": [output.to_string()],
                           "commit": commit});
            crate::runs::put(&engine, "main", "t", &v, 2)
        };
        let err = run(raw, true).unwrap_err().to_string();
        assert!(err.contains("an erasure took"), "{err}");
        // Nor by a commit of its own, from a process that saw no erasure.
        let (staged, _) = run(raw, false).unwrap();
        let other = Engine::open(&db.root).unwrap();
        let err = other.commit("main", "t", "late", vec![staged]).unwrap_err();
        assert!(err.to_string().contains("an erasure took"), "{err}");

        // Stored again it has a new id, and the run stands.
        let again = db.blob_store.put(b"the answer").unwrap();
        assert_ne!(again, raw);
        run(again, true).unwrap();
    }

    #[test]
    fn a_search_recorded_after_an_erasure_took_its_hit_is_refused() {
        use crate::engine::SearchFilter;
        let tmp = TempDir::new().unwrap();
        let (db, engine, chunk) = with_alice(&tmp);
        let commit = db.refs.head_get("main").unwrap().unwrap();
        let filter = SearchFilter::default();
        let hits = engine
            .search_semantic_unrecorded(commit, "hiking", 5, &filter)
            .unwrap();
        assert_eq!(hits[0].chunk_hash, chunk);
        let record = |hits: &[crate::engine::EngineHit]| {
            let text = Some("who likes hiking");
            engine.record_query_at_head(
                "main", commit, "semantic", text, None, 5, &filter, None, hits,
            )
        };
        erase_subject(&engine, "alice", opts()).unwrap();
        let stored = || {
            let packs = crate::packstore::scan(&db.root.join("blobs")).unwrap();
            packs.iter().map(|p| p.entries.len()).sum::<usize>()
        };
        let before = stored();

        let refused = record(&hits).unwrap_err().to_string();
        assert!(refused.contains("search again"), "{refused}");
        assert_eq!(db.refs.record_get("main").unwrap(), None);
        assert_eq!(stored(), before, "the query text was not stored");
        record(&[]).unwrap();
    }

    #[test]
    fn a_run_stored_for_a_later_commit_is_judged_by_an_erasure_in_between() {
        let tmp = TempDir::new().unwrap();
        let (db, engine, shared) = with_alice(&tmp);
        let stage = |prompt: &str, subject: &str| {
            let v = serde_json::json!({
                "model": "m", "prompt": prompt, "output": format!("{subject} hears"),
                "subject": subject, "commit": false,
            });
            let (run, commit) = crate::runs::put(&engine, "main", "t", &v, 1).unwrap();
            assert!(commit.is_none());
            (run, db.manifest_store.get_run_manifest(run).unwrap())
        };
        let (hers, her_run) = stage("alice asks", "alice");
        // Bob's prompt is the text of alice's document.
        let (his, his_run) = stage("alice likes hiking", "bob");
        assert_eq!(his_run.prompt, shared);

        let record = erase_subject(&engine, "alice", opts()).unwrap();
        let mut gone = vec![her_run.prompt, her_run.outputs[0]];
        gone.sort();
        let mut took = record.blobs.clone();
        took.sort();
        assert_eq!(took, gone, "her staged run goes, what bob's names stays");
        assert!(db.blob_store.exists(shared));

        engine.commit("main", "t", "his", vec![his]).unwrap();
        assert_eq!(
            db.blob_store.get(his_run.prompt).unwrap(),
            b"alice likes hiking"
        );
        // Hers names a prompt that is gone.
        assert!(engine.commit("main", "t", "hers", vec![hers]).is_err());
        assert!(!db.blob_store.exists(her_run.prompt));
    }

    #[test]
    fn a_copy_a_restore_brings_back_is_refused_and_pruned() {
        let tmp = TempDir::new().unwrap();
        let (db, engine, chunk) = with_alice(&tmp);
        let packs = db.root.join("blobs").join("pack");
        let backup = tmp.path().join("backup");
        copy_packs(&packs, &backup);
        erase_subject(&engine, "alice", opts()).unwrap();
        let back = |prune| {
            crate::gc::gc(&db, prune, crate::gc::MIN_GRACE)
                .unwrap()
                .erased_stored
        };
        assert!(back(false).is_empty());

        copy_packs(&backup, &packs);
        assert!(db.blob_store.cas().exists(chunk));
        // Not served by this handle, nor by one opened since.
        for store in [
            &db.blob_store,
            &Database::open(&db.root).unwrap().blob_store,
        ] {
            assert!(!store.exists(chunk));
            assert!(store.get(chunk).is_err() && store.get_payload(chunk).is_err());
        }
        assert_eq!(back(false), [chunk]);
        assert_eq!(back(true), [chunk]);
        assert!(!db.blob_store.cas().exists(chunk));
        assert!(back(false).is_empty());
    }

    #[test]
    fn text_stored_again_after_its_erasure_takes_a_new_id() {
        let tmp = TempDir::new().unwrap();
        let (db, engine, chunk) = with_alice(&tmp);
        erase_subject(&engine, "alice", opts()).unwrap();

        let again = bobs(&engine);
        assert_ne!(again, chunk);
        let main = db.blob_store.for_head("main");
        assert_eq!(main.get(again).unwrap(), b"alice likes hiking");
        assert!(main.owns(&main.get_payload(again).unwrap()));
        assert!(
            !db.blob_store
                .for_head("other/x")
                .owns(&main.get_payload(again).unwrap())
        );
        // The same id for the same text from here on, and a third after the next erasure.
        assert_eq!(bobs(&engine), again);
        erase_subject(&engine, "bob", opts()).unwrap();
        let third = bobs(&engine);
        assert!(third != again && third != chunk);
        assert!(main.owns(&main.get_payload(third).unwrap()));
    }

    #[cfg(unix)]
    #[test]
    fn a_write_after_a_killed_erasure_keeps_what_it_stored() {
        let tmp = TempDir::new().unwrap();
        let (db, engine, chunk) = with_alice(&tmp);
        // Killed with its list written and its record logged, nothing else done.
        let record = ErasureRecord {
            schema_version: ERASURE_SCHEMA_VERSION,
            subject: "alice".into(),
            blobs: vec![chunk],
            reason: "request".into(),
            method: "physical".into(),
            requested_by: None,
            erased_at: 1,
            signed_by: None,
            signature: None,
        };
        let alone = db.blob_store.alone().unwrap();
        list(&db.root, &[chunk]).unwrap();
        crate::events::append(&db.root, "erasure", serde_json::to_value(&record).unwrap()).unwrap();
        drop(alone);

        // Bob writes the same text before anything finishes the erasure.
        let again = bobs(&engine);
        assert_ne!(again, chunk);
        finish(&db).unwrap();
        assert!(!db.blob_store.cas().exists(chunk));
        assert_eq!(db.blob_store.get(again).unwrap(), b"alice likes hiking");
    }

    #[test]
    fn ids_a_dead_erasure_listed_without_a_record_are_free_again() {
        let tmp = TempDir::new().unwrap();
        let (db, engine, chunk) = with_alice(&tmp);
        let alone = db.blob_store.alone().unwrap();
        list(&db.root, &[chunk]).unwrap();
        drop(alone);

        // Passed over while its retry might still take it.
        let again = bobs(&engine);
        assert_ne!(again, chunk);
        finish(&db).unwrap();
        // Nothing was logged: alice's chunk stays, and its id is used again.
        assert!(db.blob_store.exists(chunk) && db.blob_store.exists(again));
        assert_eq!(bobs(&engine), chunk);
    }

    // The process the next test starts and kills: an erasure that stops for
    // good once its record is logged.
    #[test]
    fn dies_after_its_record() {
        let Some(root) = std::env::var_os("NELEUS_DIES_IN") else {
            return;
        };
        let root = std::path::PathBuf::from(root);
        let engine = Engine::open(&root).unwrap();
        let db = engine.db();
        let _maintenance = crate::lock::flock_exclusive(
            root.join("meta").join("maintenance.lock"),
            std::time::Duration::ZERO,
        )
        .unwrap();
        let alone = db.blob_store.alone().unwrap();
        let scan = scan_subject_blobs(db, "alice").unwrap();
        let mut blobs: Vec<Hash> = scan.mine.difference(&scan.foreign).copied().collect();
        blobs.sort();
        let mut record = ErasureRecord {
            schema_version: ERASURE_SCHEMA_VERSION,
            subject: "alice".into(),
            blobs: blobs.clone(),
            reason: "request".into(),
            method: "physical".into(),
            requested_by: None,
            erased_at: 1,
            signed_by: None,
            signature: None,
        };
        if let Some(key) = std::env::var_os("NELEUS_DIES_KEY") {
            let signer = MlDsaSigner::from_seed_file(Path::new(&key)).unwrap();
            record.signed_by = Some(signer.key_id());
            record.signature = Some(hex::encode(signer.sign_bytes(&record.unsigned_bytes())));
        }
        let event = serde_json::to_value(&record).unwrap();
        let logged = || -> Result<()> {
            crate::events::append(&db.root, "erasure", event)?;
            std::fs::write(root.join("logged"), b"")?;
            loop {
                std::thread::sleep(std::time::Duration::from_secs(60));
            }
        };
        engine.erase_blobs(alone, &blobs, true, logged).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn an_erasure_killed_as_a_process_is_finished_by_the_next_open() {
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};
        for keyed in [false, true] {
            let tmp = TempDir::new().unwrap();
            let (db, _engine, chunk) = with_alice(&tmp);
            let root = db.root.clone();
            let mut erasure = Command::new(std::env::current_exe().unwrap());
            erasure
                .args(["--exact", "erasure::tests::dies_after_its_record"])
                .env("NELEUS_DIES_IN", &root)
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if keyed {
                let key = tmp.path().join("dpo.key");
                set_key(&db, &generate_keypair_file(&key).unwrap()).unwrap();
                erasure.env("NELEUS_DIES_KEY", &key);
            }
            let mut erasure = erasure.spawn().unwrap();
            let begun = Instant::now();
            let logged = loop {
                if root.join("logged").exists() {
                    break true;
                }
                let ended = erasure.try_wait().unwrap().is_some();
                if ended || begun.elapsed() > Duration::from_secs(120) {
                    break false;
                }
                std::thread::sleep(Duration::from_millis(5));
            };
            let _ = erasure.kill();
            erasure.wait().unwrap();
            assert!(logged, "the erasure ended or hung before its record");
            // Listed and logged, nothing shredded yet, every lock let go.
            assert!(pending(&root).exists());
            assert!(db.blob_store.cas().exists(chunk));

            let reopened = Database::open(&root).unwrap();
            assert!(!reopened.blob_store.cas().exists(chunk), "keyed: {keyed}");
            assert!(!pending(&root).exists());
            assert!(covers(&reopened, chunk).unwrap());
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_erasure_killed_after_its_record_is_finished_by_the_next_open() {
        let tmp = TempDir::new().unwrap();
        let (db, engine, chunk) = with_alice(&tmp);
        if !erasure_dies_after_its_record(&db, &engine, chunk) {
            return;
        }

        let reopened = Database::open(&db.root).unwrap();
        assert!(!reopened.blob_store.exists(chunk));
        assert!(!db.root.join("meta").join("erasure.pending").exists());
    }

    #[test]
    fn an_erasure_waits_for_a_write_in_flight_and_judges_it() {
        use crate::manifest::{ChunkMetadata, ChunkingSpec};
        use std::time::Duration;
        let tmp = TempDir::new().unwrap();
        let (db, engine, shared) = with_alice(&tmp);
        let spec = || ChunkingSpec {
            method: "fixed".into(),
            chunk_size: 64,
            overlap: 0,
        };
        let of = |subject: &str| ChunkMetadata {
            subject: Some(subject.into()),
            ..Default::default()
        };
        // A second document of alice's, which bob has no part of.
        let (own, _) = engine
            .put_document(
                "main",
                "kb",
                b"alice lives in Lisbon",
                spec(),
                Some(of("alice")),
                "t",
            )
            .unwrap();
        let own = db.manifest_store.get_doc_manifest(own).unwrap().chunks[0];
        let turn = db.root.join("blobs").join("erase.turn.lock");
        let (put, seen) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        std::thread::scope(|s| {
            let (db, engine) = (&db, &engine);
            // Bob's document holds alice's first chunk; its commit is still to come.
            s.spawn(move || {
                crate::atomic::batched(|| {
                    let doc = db
                        .manifest_store
                        .put_doc_manifest_from_bytes_with_metadata(
                            &db.blob_store.for_head("main"),
                            "kb".into(),
                            b"alice likes hiking",
                            spec(),
                            None,
                            Some(of("bob")),
                        )?;
                    put.send(())?;
                    wait.recv()?;
                    engine.commit("main", "t", "bob", vec![doc])
                })
                .unwrap();
            });
            seen.recv().unwrap();
            let erased = s.spawn(move || erase_subject(engine, "alice", opts()));
            // Until the erasure waits its turn, or has not waited at all.
            let waiting = || crate::lock::flock_shared(&turn, Duration::ZERO).is_err();
            while !waiting() && !erased.is_finished() {
                std::thread::sleep(Duration::from_millis(1));
            }
            go.send(()).unwrap();
            let record = erased.join().unwrap().unwrap();
            assert_eq!(record.blobs, [own], "only what bob has no part of goes");
        });
        assert!(db.blob_store.exists(shared) && !db.blob_store.exists(own));
    }

    #[test]
    fn an_erasure_is_done_though_the_index_rebuild_after_it_fails() {
        use crate::manifest::ChunkingSpec;
        let tmp = TempDir::new().unwrap();
        let (db, engine, chunk) = with_alice(&tmp);
        let spec = || ChunkingSpec {
            method: "fixed".into(),
            chunk_size: 64,
            overlap: 0,
        };
        // A head whose index cannot be rebuilt: a chunk gone with no erasure on record.
        let (doc, _) = engine
            .put_document("other", "kb", b"unrelated words", spec(), None, "t")
            .unwrap();
        let lost = db.manifest_store.get_doc_manifest(doc).unwrap().chunks[0];
        let alone = db.blob_store.alone().unwrap();
        db.blob_store.shred(&[lost], true, &alone).unwrap();
        drop(alone);
        // Alice's chunk is shredded; the rebuild that fails after is not the erasure's.
        erase_subject(&engine, "alice", opts()).unwrap();
        assert!(!db.blob_store.exists(chunk));
        assert!(!db.root.join("meta").join("erasure.pending").exists());

        let again = bobs(&engine);
        finish(&db).unwrap();
        assert!(db.blob_store.exists(again));
    }

    #[cfg(unix)]
    #[test]
    fn a_repair_frees_an_erasure_a_damaged_pack_was_blocking() {
        use std::os::unix::fs::FileExt;
        let tmp = TempDir::new().unwrap();
        let (db, engine, chunk) = with_alice(&tmp);
        if !erasure_dies_after_its_record(&db, &engine, chunk) {
            return;
        }
        let pack = crate::packstore::scan(&db.root.join("blobs"))
            .unwrap()
            .into_iter()
            .find(|p| p.entries.iter().any(|e| e.0 == chunk))
            .unwrap()
            .path;
        // One byte of the tail's check of the index.
        let file = std::fs::File::options().write(true).open(&pack).unwrap();
        let at = file.metadata().unwrap().len() - 40;
        file.write_all_at(&[0xff], at).unwrap();

        let refused = Database::open(&db.root).unwrap_err();
        assert!(format!("{refused:#}").contains("damaged"), "{refused:#}");
        let found = Database::repair(&db.root, true).unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].complete && found[0].path == pack);

        let reopened = Database::open(&db.root).unwrap();
        assert!(!reopened.blob_store.exists(chunk));
        assert!(!pending(&db.root).exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_running_server_finishes_an_erasure_left_part_way() {
        let tmp = TempDir::new().unwrap();
        let (db, engine, chunk) = with_alice(&tmp);
        let server = crate::server::start(
            Engine::new(db.clone()),
            crate::server::ServerConfig {
                addr: "127.0.0.1:0".into(),
                no_auth: true,
                ..Default::default()
            },
        )
        .unwrap();
        if erasure_dies_after_its_record(&db, &engine, chunk) {
            let done = || !db.blob_store.exists(chunk) && !pending(&db.root).exists();
            let began = std::time::Instant::now();
            while !done() && began.elapsed() < std::time::Duration::from_secs(10) {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            assert!(done(), "the server left the erasure unfinished");
        }
        server.shutdown();
    }

    #[cfg(unix)]
    #[test]
    fn the_next_erasure_finishes_one_that_failed_before_it() {
        let tmp = TempDir::new().unwrap();
        let (db, engine, chunk) = with_alice(&tmp);
        if !erasure_dies_after_its_record(&db, &engine, chunk) {
            return;
        }

        // Same process, no reopen: bob's list must not replace alice's.
        erase_subject(&engine, "bob", opts()).unwrap();
        assert!(!db.blob_store.exists(chunk));
        assert!(!db.root.join("meta").join("erasure.pending").exists());
    }

    #[test]
    fn a_list_left_before_any_record_erases_nothing() {
        let tmp = TempDir::new().unwrap();
        let (db, _engine, chunk) = with_alice(&tmp);
        // Killed between listing the blobs and logging the record.
        let list = db.root.join("meta").join("erasure.pending");
        std::fs::write(&list, serde_json::to_vec(&[chunk]).unwrap()).unwrap();

        let reopened = Database::open(&db.root).unwrap();
        assert!(reopened.blob_store.exists(chunk));
        assert!(!list.exists());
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
    fn a_run_in_another_namespace_keeps_no_blob_from_erasure() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let engine = Engine::open(&root).unwrap();
        let db = engine.db();
        let write = |head: &str, v: serde_json::Value| {
            let run = crate::runs::build(db, head, &v, 1).unwrap();
            let blobs = (run.prompt, run.outputs.first().copied());
            crate::runs::record(&engine, head, "t", "m", &[run], false).unwrap();
            blobs
        };
        let alice =
            serde_json::json!({"model": "m", "prompt": "p", "output": "o", "subject": "alice"});
        let (prompt, Some(output)) = write("acme/a", alice) else {
            panic!("no output stored");
        };
        // A rival names both in a run it cannot read them through.
        let named = serde_json::json!([prompt.to_string(), output.to_string()]);
        write(
            "rival/a",
            serde_json::json!({"model": "m", "prompt": "mine", "inputs": named}),
        );
        // Acme's own run on another head can read the output it names.
        let named = serde_json::json!([output.to_string()]);
        write(
            "acme/b",
            serde_json::json!({"model": "m", "prompt": "bob", "inputs": named}),
        );

        let opts = EraseOptions {
            reason: "request",
            requested_by: None,
            signer: None,
        };
        let rec = erase_subject(&engine, "alice", opts).unwrap();
        assert!(rec.blobs.contains(&prompt) && !db.blob_store.exists(prompt));
        assert!(!rec.blobs.contains(&output) && db.blob_store.exists(output));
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
