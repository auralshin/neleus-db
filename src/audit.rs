//! Audit surface: collect retrieval audit records (QueryManifests reachable
//! from a head), export them as a self-contained signed bundle, and verify
//! that bundle offline.
//!
//! Bundle format (single file):
//!
//! ```text
//! magic "NELAUDIT" | u32 version | u32 entry_count
//! per entry: u32 name_len | name | u64 data_len | data
//! footer: 32-byte BLAKE3 over everything above
//! optional trailer: "SIG1" | u32 key_id_len | key_id | 3309-byte ML-DSA-65
//!                   signature over the footer hash
//! ```
//!
//! Entries: `meta.json`, `summary.txt`, `retrievals.jsonl`,
//! `objects/<hash>` (canonical commit + manifest bytes),
//! `checkpoints/<hash>` (the latest checkpoint; its Merkle root covers the
//! rest), `pinned/<hash>` (the retrieval record it pins), `boundary/<hash>`
//! (the records just before and after the window), `records_proof`
//! (consistency between the window's record log and the pinned one), and for
//! an anchored export `anchor/<hash>` + `anchor_proof` (consistency from the
//! anchor) + `anchor_records_proof`.
//!
//! The verifier needs no database and makes no network calls: every claim in
//! the bundle is re-derived from the carried bytes by hash equations.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use crate::canonical::{from_cbor, to_cbor};
use crate::checkpoint::{
    Checkpoint, CheckpointStore, checkpoint_leaf, verify_append_only, verify_commit_logged,
};
use crate::commit::{COMMIT_TAG, Commit};
use crate::db::Database;
use crate::hash::{Hash, hash_typed};
use crate::manifest::{MANIFEST_TAG, QueryManifest};
use crate::merkle::{
    ConsistencyProof, MerkleLeaf, MerkleProof, prove_consistency, prove_inclusion, root_from_spine,
    spine_append, verify_consistency,
};
use crate::signing::{MlDsaSigner, MlDsaVerifier, SIGNATURE_LEN};

const BUNDLE_MAGIC: &[u8; 8] = b"NELAUDIT";
const BUNDLE_VERSION: u32 = 4;
const SIG_MAGIC: &[u8; 4] = b"SIG1";
const CHECKPOINT_TAG: &[u8] = b"checkpoint:";
const RECORD_LEAF_TAG: &[u8] = b"record_leaf:";
const RECEIPT_TAG: &[u8] = b"receipt:";
const MAX_WALK: usize = 1_000_000;

/// Decoded bundle: named entries, integrity footer, optional (key_id, sig).
pub(crate) type DecodedBundle = (
    HashMap<String, Vec<u8>>,
    [u8; 32],
    Option<(String, Vec<u8>)>,
);

/// One retrieval audit record, resolved from a QueryManifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    /// QueryManifest hash.
    pub manifest: String,
    /// Commit root the query executed against.
    pub queried_commit: String,
    pub executed_at: u64,
    pub principal: Option<String>,
    pub mode: String,
    pub top_k: u32,
    pub filters: Option<String>,
    pub hits: Vec<AuditHit>,
    /// Position in the head's retrieval chain; a gap means a withheld record.
    #[serde(default)]
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditHit {
    pub chunk: String,
    pub score_micro: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleMeta {
    pub version: u32,
    pub head: String,
    /// Head tip commit at export time; ancestry in the bundle roots here.
    pub tip: String,
    pub from: u64,
    pub to: u64,
    pub generated_at: u64,
    pub retrievals: usize,
    /// Latest checkpoint hash for the head, when one exists.
    pub checkpoint_tip: Option<String>,
    pub tool_version: String,
}

#[derive(Debug, Clone)]
pub struct ExportSummary {
    pub retrievals: usize,
    pub commits: usize,
    pub checkpoints: usize,
    pub bytes: u64,
    pub signed: bool,
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub retrievals: usize,
    pub from: u64,
    pub to: u64,
    pub head: String,
    pub commits: usize,
    /// Checkpoints carried: the latest one, or none.
    pub checkpoints: usize,
    pub checkpoints_signed: usize,
    /// Commits in the checkpoint log the latest checkpoint's root covers.
    pub log_size: u64,
    /// Latest checkpoint digest; compare it with any anchor held out of band.
    pub checkpoint_tip: Option<String>,
    /// An anchor was given and its log is a prefix of the bundle's.
    pub anchored: bool,
    pub bundle_key_id: Option<String>,
    /// Carried commits whose own signature verified, and the keys that signed
    /// them; compare those keys with the principals you trust.
    pub commits_signed: usize,
    pub commit_keys: Vec<String>,
}

/// QueryManifest decode pinned by canonical round-trip, so other manifest
/// kinds cannot be misread as audit records.
pub(crate) fn decode_query_manifest(bytes: &[u8]) -> Option<QueryManifest> {
    let qm: QueryManifest = from_cbor(bytes).ok()?;
    (to_cbor(&qm).ok()? == bytes).then_some(qm)
}

/// Newest retrieval record on `head` and its manifest.
pub fn tip_record(db: &Database, head: &str) -> Result<Option<(Hash, QueryManifest)>> {
    let Some(tip) = db.refs.record_get(head)? else {
        return Ok(None);
    };
    let qm = decode_query_manifest(&db.manifest_store.raw_manifest_bytes(tip)?)
        .ok_or_else(|| anyhow!("record ref for '{head}' names a non-QueryManifest {tip}"))?;
    Ok(Some((tip, qm)))
}

/// Newest retrieval record on `head`: its hash, sequence number, and time.
/// The record ref is the chain's only pointer, so it cannot disagree with a
/// durable record.
pub fn query_tip(db: &Database, head: &str) -> Result<Option<(Hash, u64, u64)>> {
    Ok(tip_record(db, head)?.map(|(h, qm)| (h, qm.seq, qm.executed_at)))
}

/// Check that each hash names a record on `head`'s retrieval chain, before a
/// run cites it.
pub fn check_retrievals(db: &Database, head: &str, records: &[Hash]) -> Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    let (tip, tip_qm) =
        tip_record(db, head)?.ok_or_else(|| anyhow!("head '{head}' has no retrieval records"))?;
    for &r in records {
        let target = decode_query_manifest(&db.manifest_store.raw_manifest_bytes(r)?)
            .ok_or_else(|| anyhow!("{r} is not a retrieval record"))?;
        let (mut cur, mut qm) = (tip, tip_qm.clone());
        while qm.seq > target.seq {
            let Some(p) = qm.prev else { break };
            qm = decode_query_manifest(&db.manifest_store.raw_manifest_bytes(p)?)
                .ok_or_else(|| anyhow!("record chain of '{head}' reaches non-QueryManifest {p}"))?;
            cur = p;
        }
        if cur != r {
            bail!("{r} is not on head '{head}''s retrieval chain");
        }
    }
    Ok(())
}

/// Server-signed statement that `record` is on `head`'s retrieval chain,
/// returned with each search for the client to keep.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Receipt {
    pub head: String,
    /// Hex of the record's canonical bytes; their hash names the record.
    pub record: String,
    pub key_id: String,
    /// Hex ML-DSA-65 signature over the receipt payload.
    pub signature: String,
}

fn receipt_payload(head: &str, record: Hash) -> Result<Hash> {
    Ok(hash_typed(RECEIPT_TAG, &to_cbor(&(head, record))?))
}

pub fn issue_receipt(
    db: &Database,
    head: &str,
    record: Hash,
    signer: &MlDsaSigner,
) -> Result<Receipt> {
    let bytes = db.manifest_store.raw_manifest_bytes(record)?;
    Ok(Receipt {
        head: head.to_string(),
        record: hex::encode(bytes),
        key_id: signer.key_id(),
        signature: hex::encode(signer.sign_bytes(receipt_payload(head, record)?.as_bytes())),
    })
}

/// Check a receipt under the server's key; returns the record it names.
pub fn verify_receipt(receipt: &Receipt, server: &MlDsaVerifier) -> Result<(Hash, QueryManifest)> {
    let bytes = hex::decode(&receipt.record).map_err(|_| anyhow!("receipt record is not hex"))?;
    let record = hash_typed(MANIFEST_TAG, &bytes);
    let qm = decode_query_manifest(&bytes)
        .ok_or_else(|| anyhow!("receipt record {record} is not a QueryManifest"))?;
    if receipt.key_id != server.key_id() {
        bail!("receipt signed by {}, not the given key", receipt.key_id);
    }
    let sig =
        hex::decode(&receipt.signature).map_err(|_| anyhow!("receipt signature is not hex"))?;
    server
        .verify_raw(receipt_payload(&receipt.head, record)?.as_bytes(), &sig)
        .map_err(|e| anyhow!("receipt for {record}: {e}"))?;
    Ok((record, qm))
}

/// What [`reconcile`] checked.
#[derive(Debug, Clone, Serialize)]
pub struct ReconcileReport {
    pub receipts: usize,
    /// Receipts for another head or dated outside the bundle's window.
    pub not_covered: usize,
    /// Signature valid and the signed bytes name this record's search.
    pub requests_verified: usize,
    /// Signature valid, but the bundle lacks the signed bytes or the query
    /// (erased, or withheld), so it is not tied to the record.
    pub requests_unbound: usize,
    /// Signed requests whose client key was not given.
    pub requests_unverified: usize,
}

/// Check client receipts and request signatures against a bundle that
/// verified: a receipt dated inside the window must name a record the bundle
/// carries, and each signed request must verify under its client's key.
pub fn reconcile(
    bundle: &Path,
    receipts: &[Receipt],
    server: Option<&MlDsaVerifier>,
    clients: &[MlDsaVerifier],
) -> Result<ReconcileReport> {
    let (entries, _, _) = read_bundle(bundle)?;
    let meta: BundleMeta = serde_json::from_slice(
        entries
            .get("meta.json")
            .ok_or_else(|| anyhow!("missing meta.json"))?,
    )?;
    let mut report = ReconcileReport {
        receipts: receipts.len(),
        not_covered: 0,
        requests_verified: 0,
        requests_unbound: 0,
        requests_unverified: 0,
    };
    for r in receipts {
        let server = server.ok_or_else(|| anyhow!("receipts need the server's public key"))?;
        let (record, qm) = verify_receipt(r, server)?;
        if r.head != meta.head || qm.executed_at < meta.from || qm.executed_at > meta.to {
            report.not_covered += 1;
            continue;
        }
        if !entries.contains_key(&format!("objects/{record}")) {
            bail!(
                "record {record} (sequence {}) has a server-signed receipt but is missing from \
                 the bundle: the server dropped a record it signed for",
                qm.seq
            );
        }
    }
    for (name, bytes) in &entries {
        let Some(hex) = name.strip_prefix("objects/") else {
            continue;
        };
        let Some(qm) = decode_query_manifest(bytes) else {
            continue;
        };
        let Some(req) = &qm.request else {
            continue;
        };
        match clients.iter().find(|c| c.key_id() == req.key_id) {
            Some(c) => {
                crate::signing::verify_request(req, c).map_err(|e| {
                    anyhow!(
                        "record {hex} was recorded in a client's name without its signature: {e}"
                    )
                })?;
                let bound =
                    request_names_record(&entries, &meta.head, &qm, req, c).map_err(|e| {
                        anyhow!("record {hex} is not the search its client signed: {e}")
                    })?;
                if bound {
                    report.requests_verified += 1;
                } else {
                    report.requests_unbound += 1;
                }
            }
            None => report.requests_unverified += 1,
        }
    }
    Ok(report)
}

/// Content of a blob the bundle carries under `requests/`, checked against its id.
fn carried(entries: &HashMap<String, Vec<u8>>, blob: Hash) -> Result<Option<&[u8]>> {
    let Some(payload) = entries.get(&format!("requests/{blob}")) else {
        return Ok(None);
    };
    if crate::hash::hash_blob(payload) != blob {
        bail!("carried blob {blob} does not match its id");
    }
    Ok(payload.get(crate::blob_store::SALT_LEN..))
}

/// Do the bytes the client signed ask for the search `qm` records? `false`
/// when the bundle does not carry them.
fn request_names_record(
    entries: &HashMap<String, Vec<u8>>,
    head: &str,
    qm: &QueryManifest,
    req: &crate::manifest::SignedRequest,
    client: &MlDsaVerifier,
) -> Result<bool> {
    let Some(body) = carried(entries, req.body)? else {
        return Ok(false);
    };
    if client.verify_message(body, &req.signature)? != req.mu {
        bail!("the stored request is not what was signed");
    }
    let v: serde_json::Value = serde_json::from_slice(body)?;
    let field = |k: &str| v.get(k).filter(|x| !x.is_null());
    if field("at").and_then(|a| a.as_str()) != Some(head) {
        bail!("signed for another head");
    }
    if field("mode").map_or("hybrid", |m| m.as_str().unwrap_or("")) != qm.mode {
        bail!("signed for another mode");
    }
    if field("commit").is_some_and(|c| c.as_str() != Some(qm.commit.to_string().as_str())) {
        bail!("signed for another commit");
    }
    if let Some(h) = qm.query_text {
        let Some(text) = carried(entries, h)? else {
            return Ok(false);
        };
        if field("query").and_then(|q| q.as_str()).map(str::as_bytes) != Some(text) {
            bail!("signed for another query");
        }
    }
    if let Some(h) = qm.query_embedding {
        let Some(stored) = carried(entries, h)? else {
            return Ok(false);
        };
        let signed: Vec<f32> =
            serde_json::from_value(field("embedding").cloned().unwrap_or_default())?;
        if to_cbor(&signed)? != stored {
            bail!("signed for another embedding");
        }
    }
    Ok(true)
}

/// Leaf of a head's record log.
/// `proof` shows `cp`'s commit is the last leaf of its own log.
pub(crate) fn is_last_in_own_log(cp: &Checkpoint, proof: &MerkleProof) -> bool {
    u64::try_from(proof.index).ok() == Some(cp.sequence)
        && u64::try_from(proof.leaf_count).ok() == cp.sequence.checked_add(1)
        && verify_commit_logged(cp.log_root, cp.commit, proof)
}

/// The record a checkpoint pins, from bytes that must hash to `t`.
pub(crate) fn pinned_record(t: Hash, bytes: &[u8]) -> Result<QueryManifest> {
    if hash_typed(MANIFEST_TAG, bytes) != t {
        bail!("pinned record {t} bytes do not match its hash");
    }
    decode_query_manifest(bytes).ok_or_else(|| anyhow!("pinned object {t} is not a QueryManifest"))
}

pub fn record_leaf(record: Hash) -> MerkleLeaf {
    MerkleLeaf::new(RECORD_LEAF_TAG, record.as_bytes())
}

/// Spine over records `0..=qm.seq`: `record`'s own spine plus its leaf.
/// Rejects a spine whose width is not the popcount of its leaf count.
pub fn spine_after(record: Hash, qm: &QueryManifest) -> Result<Vec<Hash>> {
    let count = usize::try_from(qm.seq)?;
    if qm.log_spine.len() != count.count_ones() as usize {
        bail!(
            "record {record}: log spine does not match sequence {}",
            qm.seq
        );
    }
    Ok(spine_append(&qm.log_spine, count, record_leaf(record)))
}

/// Root and size of the record log ending at `record`.
pub fn log_after(record: Hash, qm: &QueryManifest) -> Result<(Hash, usize)> {
    let count = usize::try_from(qm.seq)?
        .checked_add(1)
        .ok_or_else(|| anyhow!("record {record}: sequence out of range"))?;
    Ok((root_from_spine(&spine_after(record, qm)?, count), count))
}

/// Every record on `head`'s chain, newest first.
/// Records of `head`, newest first.
pub(crate) fn chain(db: &Database, head: &str) -> Result<Vec<(Hash, QueryManifest)>> {
    let mut out = Vec::new();
    let mut cursor = db.refs.record_get(head)?;
    while let Some(m) = cursor {
        if out.len() >= MAX_WALK {
            bail!("record chain walk exceeded {MAX_WALK}");
        }
        let qm = decode_query_manifest(&db.manifest_store.raw_manifest_bytes(m)?)
            .ok_or_else(|| anyhow!("record chain of '{head}' reaches non-QueryManifest {m}"))?;
        cursor = qm.prev;
        out.push((m, qm));
    }
    Ok(out)
}

/// What re-running one record's search on a rebuilt index showed.
#[derive(Debug, Clone, Serialize)]
pub struct Replay {
    pub record: String,
    pub seq: u64,
    /// `None` when hits and scores match the record.
    pub mismatch: Option<String>,
}

/// Rebuild the index from canonical objects in a scratch directory and re-run
/// each record's search with its recorded query, filter and top-k. A match
/// shows the record is what this engine version returns for that commit.
pub fn replay(root: &Path, head: &str, only: Option<Hash>) -> Result<Vec<Replay>> {
    let db = Database::open(root)?;
    let mut records = chain(&db, head)?;
    records.reverse();
    if let Some(r) = only {
        records.retain(|(m, _)| *m == r);
        if records.is_empty() {
            bail!("record {r} is not on head '{head}''s chain");
        }
    }
    let scratch = root
        .join("meta")
        .join(crate::atomic::build_temp_name("replay")?);
    let engine = crate::engine::Engine::with_index_root(db, scratch.clone());
    let out = records
        .iter()
        .map(|(m, qm)| Replay {
            record: m.to_string(),
            seq: qm.seq,
            mismatch: replay_one(&engine, head, qm)
                .unwrap_or_else(|e| Some(format!("not replayable: {e}"))),
        })
        .collect();
    let _ = std::fs::remove_dir_all(&scratch);
    Ok(out)
}

fn replay_one(
    engine: &crate::engine::Engine,
    head: &str,
    qm: &QueryManifest,
) -> Result<Option<String>> {
    let k = usize::try_from(qm.top_k)?;
    if qm.params != crate::engine::search_params(&qm.mode, k) {
        return Ok(Some(format!(
            "recorded by engine {} with other parameters; not comparable",
            qm.params.engine
        )));
    }
    let blobs = engine.db().blob_store.for_head(head);
    let text = qm
        .query_text
        .map(|h| Ok::<_, anyhow::Error>(String::from_utf8(blobs.get(h)?)?))
        .transpose()?;
    let embedding = qm
        .query_embedding
        .map(|h| crate::engine::parse_embedding(&blobs.get(h)?))
        .transpose()?;
    let filter: crate::engine::SearchFilter = match &qm.filters {
        Some(f) => serde_json::from_str(f)?,
        None => Default::default(),
    };
    let hits = match (qm.mode.as_str(), &text, &embedding) {
        ("semantic", Some(t), _) => engine.search_semantic_unrecorded(qm.commit, t, k, &filter)?,
        ("vector", _, Some(e)) => engine.search_vector_unrecorded(qm.commit, e, k, &filter)?,
        ("hybrid", _, _) => engine.search_hybrid_unrecorded(
            qm.commit,
            text.as_deref(),
            embedding.as_deref(),
            k,
            &filter,
        )?,
        (m, _, _) => bail!("mode '{m}' without its query"),
    };
    let got: Vec<(Hash, i64)> = hits
        .iter()
        .map(|h| (h.chunk_hash, crate::engine::score_micro(h.score)))
        .collect();
    let want: Vec<(Hash, i64)> = qm.hits.iter().map(|h| (h.chunk, h.score_micro)).collect();
    Ok(
        (got != want).then(|| match got.iter().zip(&want).position(|(a, b)| a != b) {
            Some(i) => format!(
                "hit {i} differs: recorded {:?}, replay {:?}",
                want[i], got[i]
            ),
            None => format!(
                "recorded {} hits, replay returned {}",
                want.len(),
                got.len()
            ),
        }),
    )
}

fn audit_record(m: Hash, qm: &QueryManifest) -> AuditRecord {
    AuditRecord {
        manifest: m.to_string(),
        queried_commit: qm.commit.to_string(),
        executed_at: qm.executed_at,
        principal: qm.principal.clone(),
        mode: qm.mode.clone(),
        top_k: qm.top_k,
        filters: qm.filters.clone(),
        hits: qm
            .hits
            .iter()
            .map(|h| AuditHit {
                chunk: h.chunk.to_string(),
                score_micro: h.score_micro,
            })
            .collect(),
        seq: qm.seq,
        prev: qm.prev.map(|h| h.to_string()),
    }
}

/// Records on `head` executed in `[from, to]` (unix seconds, inclusive),
/// newest first.
pub fn collect(db: &Database, head: &str, from: u64, to: u64) -> Result<Vec<AuditRecord>> {
    Ok(chain(db, head)?
        .iter()
        .filter(|(_, qm)| qm.executed_at >= from && qm.executed_at <= to)
        .map(|(m, qm)| audit_record(*m, qm))
        .collect())
}

/// Export a self-contained audit bundle for `[from, to]`. With `signer`,
/// the bundle footer is ML-DSA-65-signed.
pub fn export(
    db: &Database,
    head: &str,
    from: u64,
    to: u64,
    out: &Path,
    signer: Option<&MlDsaSigner>,
) -> Result<ExportSummary> {
    export_inner(db, head, from, to, out, signer, None)
}

/// [`export`] plus a consistency proof from the checkpoint `anchor`, which an
/// auditor retained earlier, to the head's current checkpoint.
pub fn export_anchored(
    db: &Database,
    head: &str,
    from: u64,
    to: u64,
    out: &Path,
    signer: Option<&MlDsaSigner>,
    anchor: Hash,
) -> Result<ExportSummary> {
    export_inner(db, head, from, to, out, signer, Some(anchor))
}

fn export_inner(
    db: &Database,
    head: &str,
    from: u64,
    to: u64,
    out: &Path,
    signer: Option<&MlDsaSigner>,
    anchor: Option<Hash>,
) -> Result<ExportSummary> {
    let tip = db
        .refs
        .head_get(head)?
        .ok_or_else(|| anyhow!("head '{head}' has no commits"))?;
    let mut ordered = chain(db, head)?;
    ordered.reverse();
    if let Some((i, _)) = ordered
        .iter()
        .enumerate()
        .find(|(i, (_, qm))| qm.seq != *i as u64)
    {
        bail!("record chain of '{head}' is not gapless at position {i}");
    }
    let leaves: Vec<MerkleLeaf> = ordered.iter().map(|(m, _)| record_leaf(*m)).collect();
    // Times never decrease along the chain, so the window is one run of seqs.
    let win_lo = ordered.partition_point(|(_, qm)| qm.executed_at < from);
    let win_hi = ordered.partition_point(|(_, qm)| qm.executed_at <= to);
    let win_hi = win_hi.max(win_lo);
    // One boundary record on each side shows the window was not narrowed.
    let run_lo = win_lo.saturating_sub(1);
    let run_hi = (win_hi + 1).min(ordered.len());
    let records: Vec<AuditRecord> = ordered[win_lo..win_hi]
        .iter()
        .rev()
        .map(|(m, qm)| audit_record(*m, qm))
        .collect();

    // Ancestry objects: full first-parent chain from tip, so the verifier can
    // place the latest checkpoint's commit in the exported history.
    let mut objects: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut cursor = Some(tip);
    let mut commit_count = 0usize;
    while let Some(h) = cursor {
        let bytes = db.commit_store.raw_commit_bytes(h)?;
        let c: Commit = from_cbor(&bytes)?;
        objects.insert(h.to_string(), bytes);
        commit_count += 1;
        cursor = c.parents.first().copied();
        if commit_count > MAX_WALK {
            bail!("ancestry walk exceeded {MAX_WALK}");
        }
    }
    for record in &records {
        let m: Hash = record.manifest.parse()?;
        objects.insert(
            record.manifest.clone(),
            db.manifest_store.raw_manifest_bytes(m)?,
        );
    }
    // What a client signed, with the query it names, while not erased.
    let mut requests: BTreeMap<Hash, Vec<u8>> = BTreeMap::new();
    for (_, qm) in &ordered[win_lo..win_hi] {
        let Some(req) = &qm.request else {
            continue;
        };
        for blob in [Some(req.body), qm.query_text, qm.query_embedding] {
            if let Some(blob) = blob
                && let Ok(payload) = db.blob_store.get_payload(blob)
            {
                requests.insert(blob, payload);
            }
        }
    }

    // Size of the record log a checkpoint pins, checked against the chain.
    let pin_count = |cp: &Checkpoint| -> Result<usize> {
        let Some(t) = cp.query_tip else {
            return Ok(0);
        };
        let count = ordered.iter().position(|(m, _)| *m == t).ok_or_else(|| {
            anyhow!("checkpoint pins record {t}, which the chain of '{head}' lacks")
        })? + 1;
        Ok(count)
    };
    // Consistency between the record log of size `a` and the larger `b`.
    let records_proof = |a: usize, b: usize| -> Result<Vec<u8>> {
        let proof = prove_consistency(&leaves[..b], a)
            .ok_or_else(|| anyhow!("cannot prove record log {a} is a prefix of {b}"))?;
        to_cbor(&proof)
    };

    // Only the latest checkpoint: its Merkle root commits to every earlier
    // one, and an anchor is tied to it by a consistency proof, not a walk.
    let mut checkpoints: Vec<(String, Vec<u8>)> = Vec::new();
    let mut pinned: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut anchor_entries: Vec<(String, Vec<u8>)> = Vec::new();
    let checkpoint_tip = db.refs.checkpoint_get(head)?;
    let cp_leaves: Vec<MerkleLeaf> = CheckpointStore::new(db)
        .logged_commits(head)?
        .into_iter()
        .map(checkpoint_leaf)
        .collect();
    // A checkpoint's commit must be the last leaf of its own log root;
    // otherwise the root could describe a log the chain never recorded.
    let self_inclusion = |cp: &Checkpoint| -> Result<Vec<u8>> {
        let index = usize::try_from(cp.sequence)?;
        let proof = cp_leaves
            .get(..=index)
            .and_then(|l| prove_inclusion(l, index))
            .ok_or_else(|| anyhow!("checkpoint log shorter than sequence {index}"))?;
        to_cbor(&proof)
    };
    let mut tip_pin = None;
    if let Some(h) = checkpoint_tip {
        let bytes = db.object_store.get_typed_bytes(CHECKPOINT_TAG, h)?;
        let cp: Checkpoint = from_cbor(&bytes)?;
        let c = pin_count(&cp)?;
        if let Some(t) = cp.query_tip {
            pinned.insert(t.to_string(), db.manifest_store.raw_manifest_bytes(t)?);
            match run_hi.cmp(&c) {
                std::cmp::Ordering::Less => {
                    anchor_entries.push(("records_proof".into(), records_proof(run_hi, c)?))
                }
                std::cmp::Ordering::Greater => {
                    anchor_entries.push(("records_proof".into(), records_proof(c, run_hi)?))
                }
                std::cmp::Ordering::Equal => {}
            }
        }
        anchor_entries.push(("checkpoint_inclusion".into(), self_inclusion(&cp)?));
        checkpoints.push((h.to_string(), bytes));
        tip_pin = Some((cp, c));
    }
    if let Some(a) = anchor {
        let (tip_cp, c) = tip_pin
            .as_ref()
            .ok_or_else(|| anyhow!("head '{head}' has no checkpoint to anchor against"))?;
        let bytes = db.object_store.get_typed_bytes(CHECKPOINT_TAG, a)?;
        let acp: Checkpoint = from_cbor(&bytes)?;
        let old_count = usize::try_from(acp.sequence)?
            .checked_add(1)
            .ok_or_else(|| anyhow!("anchor {a}: sequence out of range"))?;
        let (old_root, new_root, proof) =
            CheckpointStore::new(db).prove_append_only(head, old_count)?;
        if acp.head != head || old_root != acp.log_root || new_root != tip_cp.log_root {
            bail!("anchor {a} is not in head '{head}''s checkpoint log");
        }
        let ca = pin_count(&acp)?;
        if let Some(t) = acp.query_tip {
            pinned.insert(t.to_string(), db.manifest_store.raw_manifest_bytes(t)?);
            if ca < *c {
                anchor_entries.push(("anchor_records_proof".into(), records_proof(ca, *c)?));
            }
        }
        anchor_entries.push(("anchor_inclusion".into(), self_inclusion(&acp)?));
        anchor_entries.push((format!("anchor/{a}"), bytes));
        anchor_entries.push(("anchor_proof".into(), to_cbor(&proof)?));
    }

    let meta = BundleMeta {
        version: BUNDLE_VERSION,
        head: head.to_string(),
        tip: tip.to_string(),
        from,
        to,
        generated_at: crate::clock::now_unix()?,
        retrievals: records.len(),
        checkpoint_tip: checkpoint_tip.map(|h| h.to_string()),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
    };

    let principals: BTreeSet<&str> = records
        .iter()
        .filter_map(|r| r.principal.as_deref())
        .collect();
    let summary = format!(
        "neleus-db audit bundle\n\
         head: {head}\n\
         period: {from}..{to} (unix seconds)\n\
         retrievals: {}\n\
         principals: {}\n\
         ancestry commits: {commit_count}\n\
         checkpoints: {}\n\
         tip: {tip}\n\
         generated_at: {}\n\
         verify with: neleus-verify <bundle> [--public-key <hex>]\n",
        records.len(),
        if principals.is_empty() {
            "-".to_string()
        } else {
            principals.into_iter().collect::<Vec<_>>().join(", ")
        },
        checkpoints.len(),
        meta.generated_at,
    );

    let mut jsonl = String::new();
    for r in &records {
        jsonl.push_str(&serde_json::to_string(r)?);
        jsonl.push('\n');
    }

    let mut entries: Vec<(String, Vec<u8>)> = vec![
        ("meta.json".into(), serde_json::to_vec_pretty(&meta)?),
        ("summary.txt".into(), summary.into_bytes()),
        ("retrievals.jsonl".into(), jsonl.into_bytes()),
    ];
    for (name, bytes) in objects {
        entries.push((format!("objects/{name}"), bytes));
    }
    for (name, bytes) in requests {
        entries.push((format!("requests/{name}"), bytes));
    }
    for (name, bytes) in &checkpoints {
        entries.push((format!("checkpoints/{name}"), bytes.clone()));
    }
    for (name, bytes) in &pinned {
        entries.push((format!("pinned/{name}"), bytes.clone()));
    }
    if let Some(tip) = checkpoint_tip {
        for (key, bytes) in crate::witness::cosignatures(db, tip)? {
            entries.push((format!("cosignatures/{key}"), bytes));
        }
    }
    entries.extend(anchor_entries);
    for (m, _) in ordered[run_lo..win_lo]
        .iter()
        .chain(&ordered[win_hi..run_hi])
    {
        entries.push((
            format!("boundary/{m}"),
            db.manifest_store.raw_manifest_bytes(*m)?,
        ));
    }

    let bundle = build_bundle(&entries, signer);
    File::create(out)
        .with_context(|| format!("creating bundle {}", out.display()))?
        .write_all(&bundle)?;
    Ok(ExportSummary {
        retrievals: records.len(),
        commits: commit_count,
        checkpoints: checkpoints.len(),
        bytes: bundle.len() as u64,
        signed: signer.is_some(),
    })
}

/// Bundle as bytes, staged through a temp file under `meta/` and unlinked.
pub fn export_bytes(
    db: &Database,
    head: &str,
    from: u64,
    to: u64,
    signer: Option<&MlDsaSigner>,
    anchor: Option<Hash>,
) -> Result<(Vec<u8>, ExportSummary)> {
    // Stage inside the database, not the shared temp dir: a PID-derived name in
    // /tmp is guessable, so a local attacker could pre-create it as a symlink
    // and redirect the bundle (or read it) on a multi-user host. Keep the exact
    // atomic-write temp name, nothing appended, so `pack` excludes it from
    // backups and `cleanup_orphan_temps` reclaims it if we die mid-export.
    let dir = db.root.join("meta");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(crate::atomic::build_temp_name("export")?);
    let outcome = export_inner(db, head, from, to, &path, signer, anchor).and_then(|summary| {
        let bytes = std::fs::read(&path)?;
        Ok((bytes, summary))
    });
    // Unlink on the error path too, or a failed export leaks a full bundle.
    let _ = std::fs::remove_file(&path);
    outcome
}

pub(crate) fn build_bundle(entries: &[(String, Vec<u8>)], signer: Option<&MlDsaSigner>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(BUNDLE_MAGIC);
    out.extend_from_slice(&BUNDLE_VERSION.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (name, data) in entries {
        out.extend_from_slice(&(name.len() as u32).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(data.len() as u64).to_le_bytes());
        out.extend_from_slice(data);
    }
    let footer = blake3::hash(&out);
    out.extend_from_slice(footer.as_bytes());

    if let Some(signer) = signer {
        let sig = signer.sign_bytes(footer.as_bytes());
        let key_id = signer.key_id();
        out.extend_from_slice(SIG_MAGIC);
        out.extend_from_slice(&(key_id.len() as u32).to_le_bytes());
        out.extend_from_slice(key_id.as_bytes());
        out.extend_from_slice(&sig);
    }
    out
}

pub(crate) fn read_bundle(path: &Path) -> Result<DecodedBundle> {
    let mut raw = Vec::new();
    File::open(path)
        .with_context(|| format!("opening bundle {}", path.display()))?
        .read_to_end(&mut raw)?;
    if raw.len() < 16 + 32 {
        bail!("bundle too short");
    }
    if &raw[0..8] != BUNDLE_MAGIC {
        bail!("not a neleus audit bundle (bad magic)");
    }
    let version = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    if version != BUNDLE_VERSION {
        bail!("unsupported bundle version {version}");
    }
    let count = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;

    // Lengths are untrusted: every slice bound is a checked add.
    let take = |p: &mut usize, n: usize| -> Result<&[u8]> {
        let end = p.checked_add(n).context("bundle length overflow")?;
        let s = raw.get(*p..end).context("bundle truncated")?;
        *p = end;
        Ok(s)
    };
    let mut entries = HashMap::new();
    let mut p = 16usize;
    for _ in 0..count {
        let name_len = u32::from_le_bytes(take(&mut p, 4)?.try_into()?) as usize;
        let name = String::from_utf8(take(&mut p, name_len)?.to_vec())?;
        let data_len = usize::try_from(u64::from_le_bytes(take(&mut p, 8)?.try_into()?))
            .context("bundle entry too large")?;
        let data = take(&mut p, data_len)?.to_vec();
        if entries.insert(name.clone(), data).is_some() {
            bail!("bundle carries entry '{name}' twice");
        }
    }

    let body_end = p;
    let footer: [u8; 32] = take(&mut p, 32).context("missing footer")?.try_into()?;
    let computed = blake3::hash(&raw[..body_end]);
    if computed.as_bytes() != &footer {
        bail!("bundle integrity check failed (corrupt or tampered)");
    }
    let mut trailer = None;
    if raw.len() > p {
        if take(&mut p, 4)? != SIG_MAGIC.as_slice() {
            bail!("unexpected trailing bytes after footer");
        }
        let key_len = u32::from_le_bytes(take(&mut p, 4)?.try_into()?) as usize;
        let key_id = String::from_utf8(take(&mut p, key_len)?.to_vec())?;
        let sig = take(&mut p, SIGNATURE_LEN)?.to_vec();
        trailer = Some((key_id, sig));
    }
    if p != raw.len() {
        bail!("unexpected trailing bytes after signature");
    }
    Ok((entries, footer, trailer))
}

/// Verify a bundle offline. With `public_key`, the bundle signature and
/// every signed checkpoint must verify under it; `require_signature` makes
/// an unsigned bundle an error.
pub fn verify_bundle(
    path: &Path,
    public_key: Option<&str>,
    require_signature: bool,
) -> Result<VerifyReport> {
    verify_inner(path, public_key, require_signature, None)
}

/// [`verify_bundle`], and check that the checkpoint `anchor` the auditor
/// retained is a prefix of the bundle's checkpoint log.
pub fn verify_bundle_anchored(
    path: &Path,
    public_key: Option<&str>,
    require_signature: bool,
    anchor: Hash,
) -> Result<VerifyReport> {
    verify_inner(path, public_key, require_signature, Some(anchor))
}

fn verify_inner(
    path: &Path,
    public_key: Option<&str>,
    require_signature: bool,
    anchor: Option<Hash>,
) -> Result<VerifyReport> {
    let (entries, footer, trailer) = read_bundle(path)?;

    let verifier = public_key.map(MlDsaVerifier::from_public_hex).transpose()?;
    let bundle_key_id = match (&trailer, &verifier) {
        (Some((key_id, sig)), Some(v)) => {
            if *key_id != v.key_id() {
                bail!("bundle is signed by {key_id}, not the given key");
            }
            v.verify_raw(&footer, sig)
                .map_err(|e| anyhow!("bundle signature: {e}"))?;
            Some(key_id.clone())
        }
        // Without a key the trailer is unchecked, so never report it as signed.
        (Some(_), None) if require_signature => {
            bail!("bundle is signed but no public key was given to check it")
        }
        (Some(_), None) => None,
        (None, _) if require_signature => bail!("bundle is unsigned"),
        (None, _) => None,
    };

    let meta: BundleMeta = serde_json::from_slice(
        entries
            .get("meta.json")
            .ok_or_else(|| anyhow!("missing meta.json"))?,
    )?;
    let jsonl = entries
        .get("retrievals.jsonl")
        .ok_or_else(|| anyhow!("missing retrievals.jsonl"))?;
    let records: Vec<AuditRecord> = String::from_utf8_lossy(jsonl)
        .lines()
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()?;
    if records.len() != meta.retrievals {
        bail!(
            "meta declares {} retrievals, jsonl carries {}",
            meta.retrievals,
            records.len()
        );
    }

    // Re-derive every object hash from carried bytes.
    let mut commits: HashMap<String, Commit> = HashMap::new();
    let mut commit_keys: Vec<String> = Vec::new();
    let mut manifest_objects: HashSet<String> = HashSet::new();
    for (name, bytes) in &entries {
        let Some(hex) = name.strip_prefix("objects/") else {
            continue;
        };
        let claimed: Hash = hex.parse()?;
        if hash_typed(COMMIT_TAG, bytes) == claimed {
            let commit: Commit = from_cbor(bytes)?;
            if let Some(key) = crate::signing::verify_commit_signature(&commit)
                .map_err(|e| anyhow!("commit {hex}: {e}"))?
            {
                commit_keys.push(key);
            }
            commits.insert(hex.to_string(), commit);
        } else if hash_typed(MANIFEST_TAG, bytes) == claimed {
            manifest_objects.insert(hex.to_string());
        } else {
            bail!("object {hex} matches neither commit nor manifest hash domain");
        }
    }

    // Tip ancestry: every commit in the bundle must be reachable from the
    // declared tip via first-parent links carried in the bundle.
    let mut reachable: HashSet<String> = HashSet::new();
    let mut cursor = Some(meta.tip.clone());
    while let Some(h) = cursor {
        let Some(c) = commits.get(&h) else {
            bail!("ancestry breaks at {h}: commit bytes not in bundle");
        };
        reachable.insert(h);
        cursor = c.parents.first().map(|p| p.to_string());
    }

    let mut window: HashMap<String, QueryManifest> = HashMap::new();
    let mut requests: HashSet<Vec<u8>> = HashSet::new();
    for r in &records {
        if r.executed_at < meta.from || r.executed_at > meta.to {
            bail!("record {} outside declared period", r.manifest);
        }
        let manifest_bytes = entries
            .get(&format!("objects/{}", r.manifest))
            .ok_or_else(|| anyhow!("manifest {} bytes missing", r.manifest))?;
        let claimed: Hash = r.manifest.parse()?;
        if hash_typed(MANIFEST_TAG, manifest_bytes) != claimed {
            bail!("manifest {} bytes do not match its hash", r.manifest);
        }
        let qm = decode_query_manifest(manifest_bytes)
            .ok_or_else(|| anyhow!("object {} is not a QueryManifest", r.manifest))?;
        // Compare every field the record claims. The jsonl is a rendering of
        // the manifest, which is the only hash-bound copy; anything left
        // uncompared here is a field an exporter can rewrite freely.
        if qm.executed_at != r.executed_at
            || qm.principal.as_deref() != r.principal.as_deref()
            || qm.mode != r.mode
            || qm.top_k != r.top_k
            || qm.filters.as_deref() != r.filters.as_deref()
            || qm.commit.to_string() != r.queried_commit
            || qm.seq != r.seq
            || qm.prev.map(|p| p.to_string()) != r.prev
            || qm.hits.len() != r.hits.len()
            || qm
                .hits
                .iter()
                .zip(&r.hits)
                .any(|(h, a)| h.chunk.to_string() != a.chunk || h.score_micro != a.score_micro)
        {
            bail!("jsonl record {} disagrees with its manifest", r.manifest);
        }
        if let Some(req) = &qm.request
            && !requests.insert(req.mu.clone())
        {
            bail!(
                "record {} repeats a signed request: the request was replayed",
                r.manifest
            );
        }
        if window.insert(r.manifest.clone(), qm).is_some() {
            bail!("record {} appears twice in retrievals.jsonl", r.manifest);
        }
    }

    // Export writes manifest bytes only for records inside the window, so a
    // carried QueryManifest with no matching line means the line was removed.
    let recorded: HashSet<&str> = records.iter().map(|r| r.manifest.as_str()).collect();
    for hex in &manifest_objects {
        if recorded.contains(hex.as_str()) {
            continue;
        }
        if let Some(bytes) = entries.get(&format!("objects/{hex}"))
            && decode_query_manifest(bytes).is_some()
        {
            bail!(
                "QueryManifest {hex} is carried by the bundle but has no line in \
                 retrievals.jsonl: the record was withheld from the index"
            );
        }
    }

    // Retrieval run: the window's records plus at most one boundary record on
    // each side, contiguous and prev-linked with non-decreasing times.
    struct Link {
        manifest: Hash,
        qm: QueryManifest,
        in_window: bool,
    }
    let mut run: Vec<Link> = Vec::new();
    for (m, qm) in window {
        run.push(Link {
            manifest: m.parse()?,
            qm,
            in_window: true,
        });
    }
    for (name, bytes) in &entries {
        let Some(hex) = name.strip_prefix("boundary/") else {
            continue;
        };
        let claimed: Hash = hex.parse()?;
        if hash_typed(MANIFEST_TAG, bytes) != claimed {
            bail!("boundary record {hex} bytes do not match its hash");
        }
        let qm = decode_query_manifest(bytes)
            .ok_or_else(|| anyhow!("boundary object {hex} is not a QueryManifest"))?;
        if qm.executed_at >= meta.from && qm.executed_at <= meta.to {
            bail!(
                "boundary record {hex} lies inside the window but has no line in retrievals.jsonl"
            );
        }
        run.push(Link {
            manifest: claimed,
            qm,
            in_window: false,
        });
    }
    run.sort_by_key(|l| l.qm.seq);
    for pair in run.windows(2) {
        let (a, b) = (&pair[0], &pair[1]);
        if b.qm.seq == a.qm.seq {
            bail!("duplicate retrieval sequence {}", a.qm.seq);
        }
        if b.qm.seq != a.qm.seq + 1 {
            bail!(
                "retrieval chain has a gap between sequence {} and {}: records were withheld \
                 from this bundle",
                a.qm.seq,
                b.qm.seq
            );
        }
        if b.qm.prev != Some(a.manifest) {
            bail!(
                "retrieval {} does not link to sequence {} ({})",
                b.qm.seq,
                a.qm.seq,
                a.manifest
            );
        }
        if b.qm.executed_at < a.qm.executed_at {
            bail!(
                "retrieval {} is timestamped before its predecessor",
                b.qm.seq
            );
        }
    }
    if let Some(first) = run.first() {
        let genesis = first.qm.seq == 0 && first.qm.prev.is_none();
        let before_window = !first.in_window && first.qm.executed_at < meta.from;
        if !genesis && !before_window {
            bail!(
                "retrieval chain starts at sequence {} without the record before the window: \
                 older records in the window may have been withheld",
                first.qm.seq
            );
        }
    }
    let ends_after_window = run
        .last()
        .is_some_and(|l| !l.in_window && l.qm.executed_at > meta.to);

    // Replay the run through the record log: each record's spine must be the
    // log so far, which gives the root of the log the run ends.
    let mut run_log: Option<(Hash, usize)> = None;
    if let Some(first) = run.first() {
        let mut count = usize::try_from(first.qm.seq)?;
        if first.qm.log_spine.len() != count.count_ones() as usize {
            bail!(
                "record {}: log spine does not match its sequence",
                first.manifest
            );
        }
        let mut spine = first.qm.log_spine.clone();
        for link in &run {
            if link.qm.log_spine != spine {
                bail!(
                    "record {} carries a log spine that disagrees with the chain",
                    link.manifest
                );
            }
            spine = spine_append(&spine, count, record_leaf(link.manifest));
            count += 1;
        }
        run_log = Some((root_from_spine(&spine, count), count));
    }

    // A pin outside the run must keep the chain's times non-decreasing, or a
    // forged record could sit between it and the window.
    let pin_in_order = |seq: u64, at: u64| match (run.first(), run.last()) {
        (Some(f), Some(l)) => {
            (seq >= f.qm.seq || at <= f.qm.executed_at)
                && (seq <= l.qm.seq || at >= l.qm.executed_at)
        }
        _ => true,
    };
    // Record log a carried checkpoint pins, from the pinned record's bytes.
    let pinned_log = |name: &str, cp: &Checkpoint| -> Result<Option<(Hash, usize)>> {
        let Some(t) = cp.query_tip else {
            return Ok(None);
        };
        let bytes = entries
            .get(&format!("pinned/{t}"))
            .ok_or_else(|| anyhow!("checkpoint {name} pins record {t}, whose bytes are missing"))?;
        let qm = pinned_record(t, bytes)?;
        if !pin_in_order(qm.seq, qm.executed_at) {
            bail!(
                "checkpoint {name} pins record {} out of time order with the bundle's chain: \
                 the record chain was truncated or rewritten",
                qm.seq
            );
        }
        Ok(Some(log_after(t, &qm)?))
    };
    // `small` is a prefix of `large`, by equality or a carried proof.
    let prefix_of = |small: (Hash, usize), large: (Hash, usize), entry: &str| -> Result<bool> {
        if small.1 == large.1 {
            return Ok(small.0 == large.0);
        }
        let proof: ConsistencyProof = from_cbor(
            entries
                .get(entry)
                .ok_or_else(|| anyhow!("record log proof '{entry}' missing"))?,
        )?;
        Ok(proof.old_count == small.1
            && proof.new_count == large.1
            && verify_consistency(small.0, large.0, &proof))
    };

    // A carried checkpoint's commit must be the last leaf of its own log.
    let check_checkpoint = |name: &str, cp: &Checkpoint, inclusion: &str| -> Result<()> {
        let proof: MerkleProof = from_cbor(
            entries
                .get(inclusion)
                .ok_or_else(|| anyhow!("checkpoint {name}: log inclusion proof missing"))?,
        )?;
        if !is_last_in_own_log(cp, &proof) {
            bail!("checkpoint {name}: its commit is not the last leaf of its log root");
        }
        Ok(())
    };

    // Latest checkpoint: hash, own log, signature, that it pins a commit
    // inside the exported history, and that the run agrees with the record
    // log it pins. A run ending below the pin must end past the window, or
    // its newest records could have been cut.
    let mut checkpoints_signed = 0usize;
    let mut tip_cp: Option<Checkpoint> = None;
    let mut tip_pin: Option<(Hash, usize)> = None;
    if let Some(h) = &meta.checkpoint_tip {
        let bytes = entries
            .get(&format!("checkpoints/{h}"))
            .ok_or_else(|| anyhow!("checkpoint {h} bytes missing"))?;
        let claimed: Hash = h.parse()?;
        if hash_typed(CHECKPOINT_TAG, bytes) != claimed {
            bail!("checkpoint {h} bytes do not match its hash");
        }
        let cp: Checkpoint = from_cbor(bytes)?;
        if cp.head != meta.head || !reachable.contains(&cp.commit.to_string()) {
            bail!(
                "checkpoint {h} pins commit {} outside the exported history",
                cp.commit
            );
        }
        check_checkpoint(h, &cp, "checkpoint_inclusion")?;
        tip_pin = pinned_log(h, &cp)?;
        if let Some(pin) = tip_pin {
            let Some(run_log) = run_log else {
                bail!("checkpoint {h} pins a retrieval record, but the bundle carries none");
            };
            let agrees = if run_log.1 < pin.1 {
                ends_after_window && prefix_of(run_log, pin, "records_proof")?
            } else {
                prefix_of(pin, run_log, "records_proof")?
            };
            if !agrees {
                bail!(
                    "checkpoint {h} pins a record log the bundle's chain does not match: \
                     the record chain was truncated or rewritten"
                );
            }
        }
        if let (Some(sig), Some(v)) = (&cp.signature, &verifier) {
            let payload = cp.payload_hash()?;
            v.verify_raw(payload.as_bytes(), sig)
                .map_err(|e| anyhow!("checkpoint {h}: {e}"))?;
            checkpoints_signed += 1;
        }
        tip_cp = Some(cp);
    }

    // Anchor: the auditor's retained checkpoint must be a prefix of this
    // checkpoint log, and the record log it pins a prefix of the latest one,
    // so no record at or below the anchor's pin can be edited and re-chained.
    if let Some(a) = anchor {
        let tip = tip_cp
            .as_ref()
            .ok_or_else(|| anyhow!("bundle carries no checkpoint to check anchor {a} against"))?;
        let bytes = entries
            .get(&format!("anchor/{a}"))
            .ok_or_else(|| anyhow!("bundle was not exported against anchor {a}"))?;
        if hash_typed(CHECKPOINT_TAG, bytes) != a {
            bail!("anchor {a} bytes do not match its hash");
        }
        let acp: Checkpoint = from_cbor(bytes)?;
        let proof: ConsistencyProof = from_cbor(
            entries
                .get("anchor_proof")
                .ok_or_else(|| anyhow!("anchor proof missing"))?,
        )?;
        let counts_match = u64::try_from(proof.old_count).ok() == acp.sequence.checked_add(1)
            && u64::try_from(proof.new_count).ok() == tip.sequence.checked_add(1);
        if acp.head != tip.head
            || !counts_match
            || !verify_append_only(acp.log_root, tip.log_root, &proof)
        {
            bail!(
                "anchor {a} is not a prefix of the bundle's checkpoint log: history was rewritten"
            );
        }
        // The checkpoint log only orders checkpoints; the commits they pin
        // must also sit on the exported line.
        if !reachable.contains(&acp.commit.to_string()) {
            bail!(
                "anchor {a} pins commit {} outside the exported history: history was rewritten",
                acp.commit
            );
        }
        check_checkpoint(&a.to_string(), &acp, "anchor_inclusion")?;
        if let Some(anchor_pin) = pinned_log(&a.to_string(), &acp)? {
            let extends = match tip_pin {
                Some(pin) => {
                    anchor_pin.1 <= pin.1 && prefix_of(anchor_pin, pin, "anchor_records_proof")?
                }
                None => false,
            };
            if !extends {
                bail!(
                    "anchor {a} pins a record log the bundle's log does not extend: \
                     records at or below the anchor were rewritten"
                );
            }
        }
    }

    Ok(VerifyReport {
        retrievals: records.len(),
        from: meta.from,
        to: meta.to,
        head: meta.head,
        commits: reachable.len(),
        checkpoints: usize::from(tip_cp.is_some()),
        checkpoints_signed,
        log_size: tip_cp.as_ref().map_or(0, |c| c.sequence + 1),
        checkpoint_tip: meta.checkpoint_tip.clone(),
        anchored: anchor.is_some(),
        bundle_key_id,
        commits_signed: commit_keys.len(),
        commit_keys: commit_keys
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;
    use crate::engine::{Engine, SearchFilter};
    use crate::signing::generate_keypair_file;

    fn db_with_audited_queries() -> (TempDir, Database, String) {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let engine = Engine::open(&root).unwrap();
        let (_, commit) = engine
            .put_document(
                "main",
                "kb.txt",
                b"alpha retrieval corpus with searchable words",
                crate::manifest::ChunkingSpec {
                    method: "fixed".into(),
                    chunk_size: 64,
                    overlap: 0,
                },
                None,
                "test",
            )
            .unwrap();
        for i in 0..3 {
            let hits = engine
                .search_semantic_unrecorded(commit, "retrieval corpus", 5, &SearchFilter::default())
                .unwrap();
            engine
                .record_query_at_head(
                    "main",
                    commit,
                    "semantic",
                    Some("retrieval corpus"),
                    None,
                    5,
                    &SearchFilter::default(),
                    Some(&format!("key:agent-{i}")),
                    &hits,
                )
                .unwrap();
        }
        let db = Database::open(&root).unwrap();
        (tmp, db, "main".to_string())
    }

    #[test]
    fn replay_reproduces_recorded_searches() {
        let (tmp, db, head) = db_with_audited_queries();
        let root = tmp.path().join("db");
        let replays = replay(&root, &head, None).unwrap();
        assert_eq!(replays.len(), 3);
        assert!(replays.iter().all(|r| r.mismatch.is_none()), "{replays:?}");
        assert!(
            !root
                .join("meta")
                .read_dir()
                .unwrap()
                .any(|e| { e.unwrap().file_name().to_string_lossy().contains("replay") })
        );

        // A record whose hits were not what the engine returns is reported.
        let (m, qm) = chain(&db, &head).unwrap().remove(0);
        let mut forged = qm.clone();
        forged.hits[0].score_micro += 1;
        let engine = Engine::open(&root).unwrap();
        let why = replay_one(&engine, &head, &forged).unwrap().unwrap();
        assert!(why.contains("hit 0 differs"), "{m}: {why}");
    }

    #[test]
    fn record_spines_give_the_log_root() {
        let (_tmp, db, head) = db_with_audited_queries();
        let mut ordered = chain(&db, &head).unwrap();
        ordered.reverse();
        let leaves: Vec<MerkleLeaf> = ordered.iter().map(|(m, _)| record_leaf(*m)).collect();
        for (i, (m, qm)) in ordered.iter().enumerate() {
            assert_eq!(
                log_after(*m, qm).unwrap(),
                (crate::merkle::root(&leaves[..=i]), i + 1)
            );
        }
    }

    #[test]
    fn record_chain_continues_across_handles_and_unrelated_commits() {
        let (tmp, db, head) = db_with_audited_queries();
        let root = tmp.path().join("db");
        let a = Engine::open(&root).unwrap();
        let b = Engine::open(&root).unwrap();
        let commit = db.refs.head_get(&head).unwrap().unwrap();
        let record = |e: &Engine| {
            e.record_query_at_head(
                &head,
                commit,
                "semantic",
                Some("q"),
                None,
                5,
                &SearchFilter::default(),
                None,
                &[],
            )
            .unwrap()
        };
        // Each handle has its own tip cache; the chain must not fork.
        record(&a);
        record(&b);
        db.create_commit_at_head(&head, "t", "unrelated", vec![])
            .unwrap();
        record(&a);
        let mut records = collect(&db, &head, 0, u64::MAX).unwrap();
        records.sort_by_key(|r| r.seq);
        let seqs: Vec<u64> = records.iter().map(|r| r.seq).collect();
        assert_eq!(seqs, vec![0, 1, 2, 3, 4, 5]);
        for w in records.windows(2) {
            assert_eq!(w[1].prev.as_deref(), Some(w[0].manifest.as_str()));
        }
    }

    #[test]
    fn concurrent_records_share_commits_and_stay_gapless() {
        let (tmp, db, head) = db_with_audited_queries();
        let engine = std::sync::Arc::new(Engine::open(tmp.path().join("db")).unwrap());
        let commit = db.refs.head_get(&head).unwrap().unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        std::thread::scope(|s| {
            for t in 0..8 {
                let (engine, barrier, head) = (engine.clone(), barrier.clone(), head.clone());
                s.spawn(move || {
                    barrier.wait();
                    for _ in 0..5 {
                        let p = format!("t{t}");
                        let f = SearchFilter::default();
                        engine
                            .record_query_at_head(
                                &head,
                                commit,
                                "semantic",
                                Some("q"),
                                None,
                                5,
                                &f,
                                Some(&p),
                                &[],
                            )
                            .unwrap();
                    }
                });
            }
        });
        let mut records = collect(&db, &head, 0, u64::MAX).unwrap();
        records.sort_by_key(|r| r.seq);
        assert_eq!(records.len(), 43);
        assert!(records.iter().enumerate().all(|(i, r)| r.seq == i as u64));
        for w in records.windows(2) {
            assert_eq!(w[1].prev.as_deref(), Some(w[0].manifest.as_str()));
        }
        // Records never touch data history, so chunk proofs stay O(writes).
        assert_eq!(db.refs.head_get(&head).unwrap(), Some(commit));
    }

    #[test]
    fn anchored_bundle_rejects_a_rewritten_commit_line() {
        let (tmp, db, head) = db_with_audited_queries();
        let store = CheckpointStore::new(&db);
        let base = db.refs.head_get(&head).unwrap().unwrap();
        db.create_commit_at_head(&head, "t", "kept", vec![])
            .unwrap();
        let anchor = store.create(&head, None).unwrap();
        // Reset below the anchor's commit and grow another line.
        db.refs.head_set(&head, base).unwrap();
        db.create_commit_at_head(&head, "t", "replacement", vec![])
            .unwrap();
        store.create(&head, None).unwrap();

        let out = tmp.path().join("rewritten.nelaudit");
        export_anchored(&db, &head, 0, u64::MAX, &out, None, anchor).unwrap();
        let err = verify_bundle_anchored(&out, None, false, anchor).unwrap_err();
        assert!(
            err.to_string().contains("outside the exported history"),
            "{err}"
        );
    }

    #[test]
    fn anchored_export_proves_the_log_only_grew() {
        let (tmp, db, head) = db_with_audited_queries();
        let store = CheckpointStore::new(&db);
        let anchor = store.create(&head, None).unwrap();
        db.create_commit_at_head(&head, "t", "later", vec![])
            .unwrap();
        let later = store.create(&head, None).unwrap();

        let out = tmp.path().join("anchored.nelaudit");
        export_anchored(&db, &head, 0, u64::MAX, &out, None, anchor).unwrap();
        let report = verify_bundle_anchored(&out, None, false, anchor).unwrap();
        assert!(report.anchored);
        assert_eq!(report.log_size, 2);
        assert_eq!(report.checkpoint_tip, Some(later.to_string()));

        // Wrong anchor, or a bundle exported without one, does not verify.
        assert!(verify_bundle_anchored(&out, None, false, later).is_err());
        let plain = tmp.path().join("plain.nelaudit");
        export(&db, &head, 0, u64::MAX, &plain, None).unwrap();
        verify_bundle(&plain, None, false).unwrap();
        assert!(verify_bundle_anchored(&plain, None, false, anchor).is_err());

        // A tampered consistency proof is caught even with a repaired footer.
        let (mut entries, _, _) = read_bundle(&out).unwrap();
        let mut proof: ConsistencyProof = from_cbor(&entries["anchor_proof"]).unwrap();
        proof.nodes.push(Hash::zero());
        entries.insert("anchor_proof".into(), to_cbor(&proof).unwrap());
        let forged = tmp.path().join("forged.nelaudit");
        let entries: Vec<(String, Vec<u8>)> = entries.into_iter().collect();
        fs::write(&forged, build_bundle(&entries, None)).unwrap();
        assert!(verify_bundle_anchored(&forged, None, false, anchor).is_err());

        // The exporter refuses an anchor from another log.
        let other_tmp = TempDir::new().unwrap();
        let other = other_tmp.path().join("db");
        Database::init(&other).unwrap();
        let other = Database::open(&other).unwrap();
        other
            .create_commit_at_head(&head, "t", "x", vec![])
            .unwrap();
        let foreign = CheckpointStore::new(&other).create(&head, None).unwrap();
        assert!(export_anchored(&db, &head, 0, u64::MAX, &out, None, foreign).is_err());
    }

    #[test]
    fn checkpoint_root_must_end_in_its_own_commit() {
        let (tmp, db, head) = db_with_audited_queries();
        CheckpointStore::new(&db).create(&head, None).unwrap();
        let out = tmp.path().join("b.nelaudit");
        export(&db, &head, 0, u64::MAX, &out, None).unwrap();
        verify_bundle(&out, None, false).unwrap();

        // Forge a checkpoint whose root covers a log that does not end in its
        // commit, give it a valid hash, and point the bundle at it.
        let (mut entries, _, _) = read_bundle(&out).unwrap();
        let mut meta: BundleMeta = serde_json::from_slice(&entries["meta.json"]).unwrap();
        let old = meta.checkpoint_tip.clone().unwrap();
        let mut cp: Checkpoint = from_cbor(&entries[&format!("checkpoints/{old}")]).unwrap();
        cp.log_root = crate::merkle::root(&[checkpoint_leaf(Hash::zero())]);
        let bytes = to_cbor(&cp).unwrap();
        let forged = hash_typed(CHECKPOINT_TAG, &bytes).to_string();
        entries.remove(&format!("checkpoints/{old}"));
        entries.insert(format!("checkpoints/{forged}"), bytes);
        meta.checkpoint_tip = Some(forged);
        entries.insert(
            "meta.json".into(),
            serde_json::to_vec_pretty(&meta).unwrap(),
        );
        let path = tmp.path().join("forged.nelaudit");
        let entries: Vec<(String, Vec<u8>)> = entries.into_iter().collect();
        fs::write(&path, build_bundle(&entries, None)).unwrap();
        let err = verify_bundle(&path, None, false).unwrap_err().to_string();
        assert!(err.contains("last leaf"), "{err}");
    }

    #[test]
    fn collect_finds_records_in_period() {
        let (_tmp, db, head) = db_with_audited_queries();
        let records = collect(&db, &head, 0, u64::MAX).unwrap();
        assert_eq!(records.len(), 3);
        assert!(records.iter().all(|r| r.principal.is_some()));

        let none = collect(&db, &head, 1, 2).unwrap();
        assert!(none.is_empty());
    }

    #[test]
    fn export_verify_roundtrip_signed() {
        let (tmp, db, head) = db_with_audited_queries();
        let key = tmp.path().join("audit.key");
        let public_hex = generate_keypair_file(&key).unwrap();
        let signer = MlDsaSigner::from_seed_file(&key).unwrap();

        let out = tmp.path().join("q.nelaudit");
        let summary = export(&db, &head, 0, u64::MAX, &out, Some(&signer)).unwrap();
        assert_eq!(summary.retrievals, 3);
        assert!(summary.signed);

        let report = verify_bundle(&out, Some(&public_hex), true).unwrap();
        assert_eq!(report.retrievals, 3);
        assert_eq!(report.head, head);
        assert!(report.bundle_key_id.unwrap().starts_with("ml-dsa-65:"));

        // Wrong key must fail.
        let other = tmp.path().join("other.key");
        let other_pub = generate_keypair_file(&other).unwrap();
        assert!(verify_bundle(&out, Some(&other_pub), true).is_err());
    }

    #[test]
    fn tampered_bundle_fails_verification() {
        let (tmp, db, head) = db_with_audited_queries();
        let out = tmp.path().join("q.nelaudit");
        export(&db, &head, 0, u64::MAX, &out, None).unwrap();

        let mut bytes = fs::read(&out).unwrap();
        // Corrupt the 32-byte integrity footer (the tail of an unsigned bundle).
        // A mid-file flip can land on a length field and desync the parser into
        // an unrelated error; footer corruption deterministically trips the
        // integrity check.
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&out, &bytes).unwrap();
        let err = verify_bundle(&out, None, false).unwrap_err();
        assert!(err.to_string().contains("integrity") || err.to_string().contains("truncated"));
    }

    #[test]
    fn unsigned_bundle_rejected_when_signature_required() {
        let (tmp, db, head) = db_with_audited_queries();
        let out = tmp.path().join("q.nelaudit");
        export(&db, &head, 0, u64::MAX, &out, None).unwrap();
        assert!(verify_bundle(&out, None, true).is_err());
        verify_bundle(&out, None, false).unwrap();
    }
}
