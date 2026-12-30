//! Garbage collection: reclaim objects unreachable from any ref.
//!
//! Marks from `refs/heads/*` commits, `refs/states/*` roots,
//! `refs/records/*` record chains, and `refs/checkpoints/*` chains, walking:
//!
//! ```text
//! commit ── parents ──▶ commit
//!   ├─ state_root ─▶ StateManifest ─▶ StateNode tree ─▶ value blob
//!   └─ manifests  ─▶ {Doc,Run,Chunk,Provenance}Manifest ─▶ blobs / nested objects
//! checkpoint ── prev ──▶ checkpoint
//!   └─ commit ─▶ (as above)
//! query ── prev ──▶ query        (retrieval audit chain)
//! ```
//!
//! Checkpoints are their own root: no commit references them, so omitting
//! them lets a prune reclaim the whole transparency log.
//!
//! Object and blob hashes share one reachable set — their hash-spaces are
//! disjoint, so a hash protects only the store that holds it. Fail-closed: a
//! manifest is classified only if its type round-trips byte-for-byte, else GC
//! aborts. A grace period skips objects newer than the run start. Pruning is
//! opt-in (`prune == false` reports without touching disk).

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, anyhow, bail};

use crate::canonical::{from_cbor, to_cbor};
use crate::db::Database;
use crate::hash::Hash;
use crate::lock::{FlockGuard, flock_exclusive, flock_shared};
use crate::manifest::{
    ChunkManifest, DatasetManifest, DocManifest, ManifestReferences, OutcomeManifest,
    QueryManifest, RunManifest, SummaryManifest,
};
use crate::packstore;
use crate::provenance::ProvenanceManifest;

/// The least grace a prune takes, ten reuse windows: a write reuses a stored
/// object from a pack up to one old and names it when its batch ends.
pub const MIN_GRACE: Duration = Duration::from_secs(10 * crate::cas::REUSE_AGE.as_secs());

/// A write this long past its first stored object checks [`in_time`] before
/// it names anything; a younger one names it well inside [`MIN_GRACE`].
pub(crate) const OLD: Duration = crate::cas::REUSE_AGE;

// A prune holds it alone; a write gone old shares it until it ends.
const WRITES_LOCK: &str = "gc.lock";
// Unix seconds: packs older than this may have lost what no ref named.
const CUTOFF: &str = "gc.cutoff";

fn cutoff(meta: &Path) -> Result<u64> {
    match fs::read_to_string(meta.join(CUTOFF)) {
        Ok(secs) => Ok(secs.trim().parse()?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e.into()),
    }
}

/// For a write that first stored or reused an object at `since` and is about
/// to name it: fails if a prune may have removed it, else keeps the next
/// prune out while the returned lock is held.
pub(crate) fn in_time(meta: &Path, since: SystemTime) -> Result<Option<FlockGuard>> {
    if !meta.is_dir() {
        return Ok(None);
    }
    let guard = flock_shared(meta.join(WRITES_LOCK), crate::lock::MAINTENANCE_WAIT)?;
    let since = since.duration_since(SystemTime::UNIX_EPOCH)?.as_secs();
    // What it reused sat in a pack up to a reuse window older.
    if cutoff(meta)? + crate::cas::REUSE_AGE.as_secs() > since {
        bail!(
            "this write ran so long that garbage collection may have removed what it stored; \
             run it again"
        );
    }
    Ok(Some(guard))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcStats {
    /// Distinct hashes reachable from the roots.
    pub reachable: usize,
    /// Unreachable objects — removed when `pruned`, otherwise candidates.
    pub unreachable: usize,
    /// Bytes the unreachable objects occupy (loose file len + packed data len).
    pub reclaimed_bytes: u64,
    /// Loose objects left in place because they are newer than the grace cutoff.
    pub skipped_recent: usize,
    /// `false` for a dry run.
    pub pruned: bool,
    /// Blobs an erasure took that the store held again, brought back by a
    /// restore or a peer. Shredded when `pruned`.
    pub erased_stored: Vec<Hash>,
}

/// Mark from refs, then sweep unreachable objects from both stores' packs. Dry
/// run unless `prune`. Held under `meta/maintenance.lock` (shared with every
/// other pack rewrite) so no two run at once.
pub fn gc(db: &Database, prune: bool, grace: Duration) -> Result<GcStats> {
    if prune && grace < MIN_GRACE {
        bail!(
            "the grace must be at least {} seconds to prune: a write under way may not have \
             named what it stored yet",
            MIN_GRACE.as_secs()
        );
    }
    collect(db, prune, grace)
}

// `gc` without the floor on the grace, for tests that prune at once.
pub(crate) fn collect(db: &Database, prune: bool, grace: Duration) -> Result<GcStats> {
    if prune {
        crate::atomic::outside("a prune")?;
    }
    let meta = db.root.join("meta");
    let _lock = flock_exclusive(meta.join("maintenance.lock"), Duration::from_secs(30))?;
    let start = SystemTime::now();
    // Recorded before the mark, and the lock held to the end: a write gone
    // old either named what it stored before this, or finds the cutoff.
    let writes = match prune {
        true => {
            let writes = flock_exclusive(meta.join(WRITES_LOCK), Duration::from_secs(30))?;
            let cut = start.checked_sub(grace).unwrap_or(SystemTime::UNIX_EPOCH);
            let cut = cut.duration_since(SystemTime::UNIX_EPOCH)?.as_secs() + 1;
            crate::atomic::write_atomic(
                &meta.join(CUTOFF),
                cut.max(cutoff(&meta)?).to_string().as_bytes(),
            )?;
            Some(writes)
        }
        false => None,
    };

    // Every pack, read now and loudly: an object the mark takes for absent
    // has its children swept.
    db.object_store.reload()?;
    db.blob_store.reload()?;
    // A staged manifest counts until the grace is up. Its listing stays as
    // long again, so a commit that comes too late finds it and fails, unless
    // its head holds the manifest by now. Read ahead of the heads: a commit
    // moves its head, then drops its listing.
    let fresh = start.checked_sub(grace).unwrap_or(SystemTime::UNIX_EPOCH);
    let forgotten = fresh.checked_sub(grace).unwrap_or(SystemTime::UNIX_EPOCH);
    let mut staged = Vec::new();
    db.refs.sift_staged(|manifest, head, at| {
        if at >= fresh {
            staged.push(manifest);
        }
        Ok(!prune || (at >= forgotten && !committed(db, head, manifest)?))
    })?;
    let reachable = mark_reachable(db, &staged)?;
    // Before the sweep: an event log that cannot be read stops gc here.
    let erased = crate::erasure::named(db)?;

    let mut stats = GcStats {
        reachable: reachable.len(),
        pruned: prune,
        ..Default::default()
    };
    // Same set sweeps both stores (disjoint hash-spaces).
    for store in ["objects", "blobs"] {
        if prune {
            packstore::clear_temps(&db.root.join(store).join(packstore::PACK_DIR))?;
        }
        let (n, bytes, skipped) =
            sweep_store(&db.root.join(store), &reachable, prune, start, grace)?;
        stats.unreachable += n;
        stats.reclaimed_bytes += bytes;
        stats.skipped_recent += skipped;
    }
    if prune {
        db.object_store.reload()?;
        db.blob_store.reload()?;
    }
    let back: Vec<Hash> = erased
        .iter()
        .copied()
        .filter(|b| db.blob_store.cas().exists(*b))
        .collect();
    // The list of them may be gone too, with what a restore put back.
    let unlisted = erased
        .iter()
        .any(|b| !db.blob_store.erased(*b).unwrap_or(false));
    if prune && (unlisted || !back.is_empty()) {
        // A write gone old may wait on the gc lock with the erase lock shared.
        drop(writes);
        let alone = db.blob_store.alone()?;
        db.blob_store.burn(&erased, &alone)?;
        db.blob_store.shred(&back, true, &alone)?;
    }
    stats.erased_stored = back;
    Ok(stats)
}

/// Walk the reachable DAG. Fails (pruning nothing) if any reachable object
/// can't be read or, for a manifest, classified.
// True if `head`'s newest commit indexes `manifest`.
fn committed(db: &Database, head: &str, manifest: Hash) -> Result<bool> {
    let Some(tip) = db.refs.head_get(head).ok().flatten() else {
        return Ok(false);
    };
    let root = db.commit_store.get_commit(tip)?.state_root;
    let key = crate::db::manifest_index_key(manifest);
    Ok(db.state_store.get(root, &key)?.is_some())
}

fn mark_reachable(db: &Database, staged: &[Hash]) -> Result<HashSet<Hash>> {
    let mut reach = HashSet::new();
    // State nodes already read. Apart from `reach`, which a manifest can put
    // any hash in: a node counts as read only once a state walk has read it.
    let mut walked = HashSet::new();
    for &manifest in staged {
        // One whose commit was refused may be gone already.
        if db.object_store.exists(manifest) {
            mark_manifest(db, manifest, &mut reach)?;
        }
    }

    // Empty state root is a structural constant; keep it live.
    mark_state(db, db.state_store.empty_root()?, &mut reach, &mut walked)?;

    // Walked first so the commits they pin seed the commit stack: a checkpoint
    // outlives its head, and a chain pointing at a swept commit fails to verify.
    let checkpoints = crate::checkpoint::CheckpointStore::new(db);
    let mut stack = collect_refs(&db.root.join("refs").join("heads"))?;
    let mut query_tips = collect_refs(&db.root.join("refs").join("records"))?;
    for tip in collect_refs(&db.root.join("refs").join("checkpoints"))? {
        let mut cursor = Some(tip);
        while let Some(hash) = cursor {
            if !reach.insert(hash) {
                break; // chain already walked from another tip
            }
            let cp = checkpoints
                .get(hash)
                .with_context(|| format!("gc: reading checkpoint {hash}"))?;
            stack.push(cp.commit);
            query_tips.extend(cp.query_tip);
            cursor = cp.prev;
        }
    }

    // Retrieval records: each head's record chain, plus anchored pins, which
    // keep a pinned chain intact even if its record ref is gone.
    for tip in query_tips {
        let mut cursor = Some(tip);
        while let Some(hash) = cursor {
            if reach.contains(&hash) {
                break;
            }
            // Fail closed: a sweep after a broken link would prune the rest
            // of the chain as unreachable.
            let bytes = db
                .manifest_store
                .raw_manifest_bytes(hash)
                .with_context(|| format!("gc fail-closed: record chain reaches missing {hash}"))?;
            let qm = exact_type::<QueryManifest>(&bytes).ok_or_else(|| {
                anyhow!("gc fail-closed: record chain reaches non-QueryManifest {hash}")
            })?;
            mark_manifest(db, hash, &mut reach)?;
            cursor = qm.prev;
        }
    }

    // Commits, transitively through parents.
    while let Some(commit_hash) = stack.pop() {
        if !reach.insert(commit_hash) {
            continue;
        }
        let commit = db
            .commit_store
            .get_commit(commit_hash)
            .with_context(|| format!("gc: reading commit {commit_hash}"))?;
        stack.extend(commit.parents.iter().copied());
        mark_state(db, commit.state_root, &mut reach, &mut walked)?;
        for manifest in &commit.manifests {
            mark_manifest(db, *manifest, &mut reach)?;
        }
    }

    // Staged state roots that no commit captured yet.
    let mut indexed = collect_refs(&db.root.join("refs").join("states"))?;
    for state_root in &indexed {
        mark_state(db, *state_root, &mut reach, &mut walked)?;
    }
    // A manifest a head's state indexes is live with no commit listing it: a
    // commit that died between its two ref writes leaves one behind, numbered
    // in the run lists.
    for tip in collect_refs(&db.root.join("refs").join("heads"))? {
        indexed.push(db.commit_store.get_commit(tip)?.state_root);
    }
    indexed.sort();
    indexed.dedup();
    let prefix = crate::db::MANIFEST_INDEX_PREFIX.as_bytes();
    for state_root in indexed {
        for (key, _) in db.state_store.scan_prefix(state_root, prefix)? {
            if let Some(Ok(manifest)) = std::str::from_utf8(&key[prefix.len()..])
                .ok()
                .map(str::parse::<Hash>)
            {
                mark_manifest(db, manifest, &mut reach)?;
            }
        }
    }

    Ok(reach)
}

fn mark_state(
    db: &Database,
    root: Hash,
    reach: &mut HashSet<Hash>,
    walked: &mut HashSet<Hash>,
) -> Result<()> {
    if reach.contains(&root) && db.object_store.exists(root) {
        return Ok(()); // already walked
    }
    let hashes = db
        .state_store
        .reachable_past(root, walked)
        .with_context(|| format!("gc: walking state root {root}"))?;
    reach.extend(hashes);
    Ok(())
}

/// Mark a referenced hash and walk what it points at. A raw blob terminates
/// (its `object_store.exists` is false); an object manifest is classified and
/// its references walked recursively, so a nested object (e.g. a `ChunkManifest`
/// carried in `RunManifest.retrieved_chunks`) gets its own children marked too.
fn mark_manifest(db: &Database, hash: Hash, reach: &mut HashSet<Hash>) -> Result<()> {
    if !reach.insert(hash) {
        return Ok(());
    }
    // Not an object: a raw blob (already marked) or a dangling link
    // (e.g. a zero run_manifest). Nothing to walk.
    if !db.object_store.exists(hash) {
        return Ok(());
    }

    let bytes = db
        .manifest_store
        .raw_manifest_bytes(hash)
        .with_context(|| format!("gc: reading manifest object {hash}"))?;

    let mut matched = false;
    if let Some(doc) = exact_type::<DocManifest>(&bytes) {
        for h in doc.referenced_blobs() {
            mark_manifest(db, h, reach)?;
        }
        matched = true;
    }
    if let Some(run) = exact_type::<RunManifest>(&bytes) {
        for h in run.referenced_blobs() {
            mark_manifest(db, h, reach)?;
        }
        matched = true;
    }
    if let Some(chunk) = exact_type::<ChunkManifest>(&bytes) {
        for h in chunk.referenced_blobs() {
            mark_manifest(db, h, reach)?;
        }
        matched = true;
    }
    if let Some(summary) = exact_type::<SummaryManifest>(&bytes) {
        for h in summary.referenced_blobs() {
            mark_manifest(db, h, reach)?;
        }
        matched = true;
    }
    // Referenced blobs include the returned chunks, so the evidence a retrieval
    // attests to outlives the record.
    if let Some(query) = exact_type::<QueryManifest>(&bytes) {
        for h in query.referenced_blobs() {
            mark_manifest(db, h, reach)?;
        }
        matched = true;
    }
    // Labels and datasets name runs their head already holds.
    if let Some(outcome) = exact_type::<OutcomeManifest>(&bytes) {
        mark_manifest(db, outcome.run, reach)?;
        matched = true;
    }
    if let Some(dataset) = exact_type::<DatasetManifest>(&bytes) {
        for h in dataset.runs {
            mark_manifest(db, h, reach)?;
        }
        matched = true;
    }
    if let Some(prov) = exact_type::<ProvenanceManifest>(&bytes) {
        matched = true;
        for record in &prov.records {
            for evidence in &record.evidence {
                mark_manifest(db, evidence.source_blob, reach)?;
            }
            mark_manifest(db, record.run_manifest, reach)?;
        }
    }

    if !matched {
        bail!(
            "gc refusing to prune: reachable manifest object {hash} did not round-trip as any \
             known manifest type (fail-closed); upgrade neleus-db or do not run --prune"
        );
    }
    Ok(())
}

/// Decode `bytes` as `T` only if `T` round-trips to the same bytes — guards a
/// future manifest variant from being read as a known type that drops blobs.
fn exact_type<T>(bytes: &[u8]) -> Option<T>
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    let value: T = from_cbor(bytes).ok()?;
    let reencoded = to_cbor(&value).ok()?;
    (reencoded == bytes).then_some(value)
}

/// Parse every ref hash under `dir` (recursive). Dotfiles (temps/locks) are
/// skipped; a non-dotfile that won't parse is corruption and aborts.
fn collect_refs(dir: &Path) -> Result<Vec<Hash>> {
    let mut out = Vec::new();
    collect_refs_into(dir, &mut out)?;
    Ok(out)
}

fn collect_refs_into(dir: &Path, out: &mut Vec<Hash>) -> Result<()> {
    let read_dir = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("gc: reading refs {}", dir.display())),
    };
    for entry in read_dir {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            collect_refs_into(&path, out)?;
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        // Skip atomic-write temps and lock files.
        if name.starts_with('.') {
            continue;
        }
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("gc: reading ref {}", path.display()))?;
        let hash = raw
            .trim()
            .parse::<Hash>()
            .with_context(|| format!("gc: ref {} is not a valid hash", path.display()))?;
        out.push(hash);
    }
    Ok(())
}

/// Sweep one CAS root. Returns `(unreachable, reclaimed_bytes, skipped_recent)`.
fn sweep_store(
    cas_root: &Path,
    reach: &HashSet<Hash>,
    prune: bool,
    start: SystemTime,
    grace: Duration,
) -> Result<(usize, u64, usize)> {
    // Rewrite packs to drop the dead objects, or just count them. A pack
    // younger than the grace holds objects that no ref reaches yet.
    let cutoff = start
        .checked_sub(grace)
        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
    if prune {
        packstore::rewrite_packs_keeping(cas_root, reach, cutoff)
    } else {
        packstore::packed_garbage(cas_root, reach, cutoff)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{ChunkManifest, ChunkingSpec, MANIFEST_SCHEMA_VERSION, RunManifest};
    use tempfile::TempDir;

    const NO_GRACE: Duration = Duration::from_secs(0);

    fn open_db(tmp: &TempDir) -> (std::path::PathBuf, Database) {
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let db = Database::open(&root).unwrap();
        (root, db)
    }

    // Move every pack `by` back in time.
    fn age_packs(root: &Path, by: Duration) {
        for store in ["objects", "blobs"] {
            let Ok(packs) = fs::read_dir(root.join(store).join(packstore::PACK_DIR)) else {
                continue;
            };
            for pack in packs {
                let pack = fs::File::options()
                    .write(true)
                    .open(pack.unwrap().path())
                    .unwrap();
                pack.set_modified(SystemTime::now() - by).unwrap();
            }
        }
    }

    #[test]
    fn a_prune_keeps_every_state_of_a_history_that_shares_nodes() {
        let tmp = TempDir::new().unwrap();
        let (root, db) = open_db(&tmp);
        let engine = crate::engine::Engine::new(db.clone());
        let keys: Vec<Vec<u8>> = (0..3000).map(|i| format!("k{i:05}").into_bytes()).collect();
        let pairs: Vec<(&[u8], &[u8])> = keys.iter().map(|k| (k.as_slice(), &b"v"[..])).collect();
        db.state_set_many_at_head("main", &pairs).unwrap();
        let mut states = Vec::new();
        for i in 0..12u8 {
            // A value too long for its node, and a session turn.
            let long = vec![i; crate::state::INLINE_VALUE_MAX + 1];
            db.state_set_at_head("main", format!("big{i}").as_bytes(), &long)
                .unwrap();
            let turn = format!("turn {i}");
            engine
                .sessions()
                .append("main", "s", None, turn.as_bytes(), None)
                .unwrap();
            let commit = db.create_commit_at_head("main", "t", "c", vec![]).unwrap();
            states.push(db.commit_store.get_commit(commit).unwrap().state_root);
        }

        collect(&db, true, NO_GRACE).unwrap();

        // Opened again: nothing is read from this handle's memory.
        let db = Database::open(&root).unwrap();
        for (i, state) in states.into_iter().enumerate() {
            let entries = db.state_store.scan_prefix(state, b"").unwrap();
            assert_eq!(entries.len(), 3000 + 2 * (i + 1), "state {i}");
            for (key, _) in entries.iter().filter(|(key, _)| !key.starts_with(b"k")) {
                let value = db.state_store.get(state, key).unwrap().unwrap();
                if key.starts_with(crate::session::SESSION_PREFIX.as_bytes()) {
                    let turn: crate::session::SessionRecord =
                        crate::canonical::from_cbor(&value).unwrap();
                    db.blob_store.get(turn.content).unwrap();
                }
            }
        }
    }

    #[test]
    fn a_prune_takes_no_grace_under_the_floor() {
        let tmp = TempDir::new().unwrap();
        let (_root, db) = open_db(&tmp);
        let err = gc(&db, true, MIN_GRACE - Duration::from_secs(1)).unwrap_err();
        assert!(err.to_string().contains("at least 600"), "{err}");
        gc(&db, false, NO_GRACE).unwrap();
        gc(&db, true, MIN_GRACE).unwrap();
    }

    #[test]
    fn a_write_a_prune_overtook_fails_instead_of_naming_what_is_gone() {
        let tmp = TempDir::new().unwrap();
        let (root, db) = open_db(&tmp);
        let named = crate::atomic::batched(|| {
            let state = db
                .state_store
                .set(db.state_store.empty_root()?, b"k", b"v")?;
            crate::atomic::seal()?;
            // As if the write then stalled for two graces before its ref.
            crate::atomic::backdate(MIN_GRACE * 2);
            age_packs(&root, MIN_GRACE * 2);
            let pruned =
                std::thread::scope(|s| s.spawn(|| gc(&db, true, MIN_GRACE)).join().unwrap())?;
            assert!(
                pruned.unreachable > 0,
                "the prune left what the write stored"
            );
            db.refs.state_set("main", state)
        });
        let err = named.unwrap_err().to_string();
        assert!(err.contains("garbage collection"), "{err}");
        assert_eq!(db.refs.state_get("main").unwrap(), None);

        // One that began after the prune is judged by its own age.
        crate::atomic::batched(|| {
            let state = db
                .state_store
                .set(db.state_store.empty_root()?, b"k", b"v")?;
            crate::atomic::seal()?;
            crate::atomic::backdate(OLD * 2);
            db.refs.state_set("main", state)
        })
        .unwrap();
        assert!(db.refs.state_get("main").unwrap().is_some());
    }

    #[test]
    fn a_staged_manifest_is_kept_for_the_grace_and_a_late_commit_fails() {
        use crate::engine::Engine;
        let tmp = TempDir::new().unwrap();
        let (root, _) = open_db(&tmp);
        let engine = Engine::open(&root).unwrap();
        let db = engine.db();
        let stage = |prompt: &str| {
            let v = serde_json::json!({"model": "m", "prompt": prompt, "commit": false});
            crate::runs::put(&engine, "main", "t", &v, 1).unwrap().0
        };
        let listing = |m: Hash| root.join("refs").join("staged").join(m.to_string());
        let listed_ago = |m: Hash, by: Duration| {
            let file = fs::File::options().write(true).open(listing(m)).unwrap();
            file.set_modified(SystemTime::now() - by).unwrap();
        };
        let (kept, late, lost) = (stage("kept"), stage("late"), stage("lost"));
        // Every pack is past the grace: only a fresh listing keeps what it names.
        age_packs(&root, MIN_GRACE * 3);
        listed_ago(late, MIN_GRACE + Duration::from_secs(5));
        listed_ago(lost, MIN_GRACE * 2 + Duration::from_secs(5));
        gc(db, true, MIN_GRACE).unwrap();
        let prompt = db.manifest_store.get_run_manifest(kept).unwrap().prompt;
        assert!(db.blob_store.exists(prompt));
        assert!(!db.object_store.exists(late) && !db.object_store.exists(lost));
        // The one a commit may still come for keeps its listing.
        assert!(listing(kept).exists() && listing(late).exists() && !listing(lost).exists());

        engine.commit("main", "t", "in time", vec![kept]).unwrap();
        assert!(!listing(kept).exists());
        let err = engine
            .commit("main", "t", "too late", vec![late])
            .unwrap_err();
        assert!(err.to_string().contains("garbage collection"), "{err}");

        // Listed again though its head holds it: the next prune drops the listing.
        assert_eq!(stage("kept"), kept);
        assert!(listing(kept).exists());
        gc(db, true, MIN_GRACE).unwrap();
        assert!(!listing(kept).exists() && db.object_store.exists(kept));
    }

    /// Regression: checkpoints are referenced by no commit, so a mark that
    /// walks only heads and states reclaims the entire transparency log and
    /// destroys the tamper-evidence it exists to provide.
    #[test]
    fn gc_preserves_the_checkpoint_chain() {
        use crate::checkpoint::CheckpointStore;

        let tmp = TempDir::new().unwrap();
        let (_root, db) = open_db(&tmp);
        db.create_commit_at_head("main", "a", "c1", vec![]).unwrap();
        let store = CheckpointStore::new(&db);
        let cp1 = store.create("main", None).unwrap();
        db.create_commit_at_head("main", "a", "c2", vec![]).unwrap();
        let cp2 = store.create("main", None).unwrap();

        collect(&db, true, NO_GRACE).unwrap();

        assert!(db.object_store.exists(cp1), "genesis checkpoint pruned");
        assert!(db.object_store.exists(cp2), "tip checkpoint pruned");
        assert_eq!(
            store.verify_chain("main", None, false).unwrap().length,
            2,
            "chain must still verify after a prune"
        );
    }

    /// Regression: retrieval records are referenced by no commit, only by the
    /// record ref and checkpoint pins, the same shape as the checkpoint bug.
    #[test]
    fn gc_preserves_the_record_chain() {
        use crate::checkpoint::CheckpointStore;
        use crate::engine::{Engine, SearchFilter, SearchQuery};

        let tmp = TempDir::new().unwrap();
        let (root, _) = open_db(&tmp);
        let engine = Engine::open(&root).unwrap();
        let spec = ChunkingSpec {
            method: "fixed".into(),
            chunk_size: 64,
            overlap: 0,
        };
        engine
            .put_document("main", "kb", b"searchable record corpus", spec, None, "t")
            .unwrap();
        let search = || {
            engine
                .search(
                    "main",
                    None,
                    SearchQuery::Semantic("searchable"),
                    5,
                    &SearchFilter::default(),
                    None,
                )
                .unwrap()
        };
        for _ in 0..3 {
            search();
        }
        CheckpointStore::new(engine.db())
            .create("main", None)
            .unwrap();
        for _ in 0..2 {
            search();
        }

        collect(engine.db(), true, NO_GRACE).unwrap();
        let records = crate::audit::collect(engine.db(), "main", 0, u64::MAX).unwrap();
        assert_eq!(records.len(), 5, "record chain pruned");

        // With the ref gone, the checkpoint's pin still keeps its records.
        std::fs::remove_file(root.join("refs").join("records").join("main")).unwrap();
        collect(engine.db(), true, NO_GRACE).unwrap();
        let cp = CheckpointStore::new(engine.db())
            .get(engine.db().refs.checkpoint_get("main").unwrap().unwrap())
            .unwrap();
        let mut cursor = cp.query_tip;
        let mut kept = 0;
        while let Some(h) = cursor {
            cursor = engine
                .db()
                .manifest_store
                .get_query_manifest(h)
                .unwrap()
                .prev;
            kept += 1;
        }
        assert_eq!(kept, 3, "pinned records pruned");
    }

    /// A checkpoint pins its commit even once the head has moved past it, so
    /// the commit it anchors must survive the sweep too.
    #[test]
    fn gc_keeps_commits_pinned_only_by_a_checkpoint() {
        use crate::checkpoint::CheckpointStore;

        let tmp = TempDir::new().unwrap();
        let (_root, db) = open_db(&tmp);
        let pinned = db
            .create_commit_at_head("main", "a", "pinned", vec![])
            .unwrap();
        let cp = CheckpointStore::new(&db).create("main", None).unwrap();

        // Move the head somewhere with no ancestry link to `pinned`.
        db.refs
            .head_set("main", db.state_store.empty_root().unwrap())
            .ok();
        let orphan = db
            .commit_store
            .create_commit(
                vec![],
                db.state_store.empty_root().unwrap(),
                vec![],
                "a".into(),
                "orphan".into(),
            )
            .unwrap();
        db.refs.head_set("main", orphan).unwrap();

        collect(&db, true, NO_GRACE).unwrap();

        assert!(db.object_store.exists(cp), "checkpoint pruned");
        assert!(
            db.object_store.exists(pinned),
            "commit referenced only by a checkpoint was pruned"
        );
    }

    /// Regression: the classifier is fail-closed, so a reachable manifest
    /// family it does not know aborts every prune.
    #[test]
    fn gc_classifies_query_and_summary_manifests() {
        use crate::manifest::{QueryHit, QueryManifest, SummaryManifest};

        let tmp = TempDir::new().unwrap();
        let (_root, db) = open_db(&tmp);
        let text = db.blob_store.put(b"chunk text").unwrap();
        let summary_text = db.blob_store.put(b"summary text").unwrap();

        let summary = db
            .manifest_store
            .put_manifest(&SummaryManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                summary_text,
                embedding: None,
                children: vec![text],
                level: 1,
                metadata: None,
            })
            .unwrap();
        let query = db
            .manifest_store
            .put_manifest(&QueryManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                commit: Hash::zero(),
                mode: "semantic".into(),
                query_text: None,
                query_embedding: None,
                top_k: 5,
                filters: None,
                principal: Some("cli".into()),
                executed_at: 1,
                hits: vec![QueryHit {
                    chunk: text,
                    score_micro: 1,
                }],
                seq: 0,
                prev: None,
                params: crate::manifest::SearchParams {
                    engine: "test".into(),
                    fetch: 10,
                    ef: 96,
                    rrf_k: 60,
                    exact_scan_limit: 1024,
                },
                log_spine: vec![],
                request: None,
            })
            .unwrap();
        db.create_commit_at_head("main", "t", "records", vec![summary, query])
            .unwrap();

        collect(&db, true, NO_GRACE).unwrap();

        for h in [summary, query, text, summary_text] {
            assert!(
                db.object_store.exists(h) || db.blob_store.exists(h),
                "pruned {h}"
            );
        }
    }

    #[test]
    fn prune_removes_a_dead_writers_temp_pack() {
        let tmp = TempDir::new().unwrap();
        let (root, db) = open_db(&tmp);
        let packs = root.join("objects").join(packstore::PACK_DIR);
        fs::create_dir_all(&packs).unwrap();
        let dead = packs.join(format!(".pack.tmp-{}-1-0", i32::MAX as u32));
        let live = packs.join(format!(".pack.tmp-{}-1-0", std::process::id()));
        fs::write(&dead, b"partial").unwrap();
        fs::write(&live, b"in flight").unwrap();

        gc(&db, false, NO_GRACE).unwrap();
        assert!(dead.exists(), "a dry run removed a file");

        collect(&db, true, NO_GRACE).unwrap();
        assert!(!dead.exists());
        assert!(live.exists());
    }

    #[test]
    fn unreachable_blob_is_pruned_reachable_survives() {
        let tmp = TempDir::new().unwrap();
        let (_root, db) = open_db(&tmp);

        // Reachable: referenced by a doc manifest inside a commit.
        let doc = db
            .manifest_store
            .put_doc_manifest_from_bytes(
                &db.blob_store,
                "src".into(),
                b"reachable-document-bytes",
                ChunkingSpec {
                    method: "fixed".into(),
                    chunk_size: 8,
                    overlap: 0,
                },
                Some(0),
            )
            .unwrap();
        let reachable_chunk = db.manifest_store.get_doc_manifest(doc).unwrap().chunks[0];
        let _ = db.state_set_at_head("main", b"k", b"v").unwrap();
        db.create_commit_at_head("main", "agent", "m", vec![doc])
            .unwrap();

        // Unreachable: a loose blob nothing points at.
        let orphan = db.blob_store.put(b"orphan-bytes-xyz").unwrap();

        let dry = gc(&db, false, NO_GRACE).unwrap();
        assert!(!dry.pruned);
        assert!(dry.unreachable >= 1, "orphan should be a candidate");

        let pruned = collect(&db, true, NO_GRACE).unwrap();
        assert!(pruned.pruned);
        assert!(pruned.unreachable >= 1);

        assert!(!db.blob_store.exists(orphan), "orphan must be gone");
        assert!(
            db.blob_store.exists(reachable_chunk),
            "reachable chunk kept"
        );
        assert_eq!(db.blob_store.get(reachable_chunk).unwrap().len(), 8);
    }

    #[test]
    fn grace_period_protects_recent_objects() {
        let tmp = TempDir::new().unwrap();
        let (_root, db) = open_db(&tmp);
        let orphan = db.blob_store.put(b"fresh-orphan").unwrap();

        // Large grace -> the just-written orphan is protected.
        let stats = gc(&db, true, Duration::from_secs(3600)).unwrap();
        assert!(stats.skipped_recent >= 1);
        assert!(db.blob_store.exists(orphan), "recent orphan must survive");
    }

    #[test]
    fn gc_prunes_packed_garbage_after_repack() {
        let tmp = TempDir::new().unwrap();
        let (root, db) = open_db(&tmp);

        let _ = db.state_set_at_head("main", b"k", b"v").unwrap();
        db.create_commit_at_head("main", "agent", "m", vec![])
            .unwrap();
        let orphan = db.blob_store.put(b"packed-orphan").unwrap();

        db.repack().unwrap();
        // Reopen so the handle sees the packs.
        let db = Database::open(&root).unwrap();
        assert!(db.blob_store.exists(orphan));

        let stats = collect(&db, true, NO_GRACE).unwrap();
        assert!(stats.unreachable >= 1, "packed orphan should be pruned");

        let db = Database::open(&root).unwrap();
        assert!(!db.blob_store.exists(orphan), "packed orphan must be gone");
        // The reachable commit + state are still readable.
        assert!(db.refs.head_get("main").unwrap().is_some());
        let sroot = db.resolve_state_root("main").unwrap();
        assert_eq!(
            db.state_store.get(sroot, b"k").unwrap(),
            Some(b"v".to_vec())
        );
    }

    #[test]
    fn fail_closed_on_a_broken_record_chain() {
        let tmp = TempDir::new().unwrap();
        let (_root, db) = open_db(&tmp);
        db.state_set_at_head("main", b"k", b"v").unwrap();
        // A record ref naming an object that is not a QueryManifest.
        let bogus = db
            .object_store
            .put_typed_bytes(b"manifest:", &to_cbor(&serde_json::json!({})).unwrap())
            .unwrap();
        db.refs.record_set("main", bogus).unwrap();
        let err = collect(&db, true, NO_GRACE).unwrap_err();
        assert!(err.to_string().contains("fail-closed"), "got: {err}");
    }

    #[test]
    fn fail_closed_on_unclassifiable_reachable_manifest() {
        // A commit referencing a "manifest" hash whose object is actually a raw
        // blob (round-trips as no known manifest type) must abort GC.
        let tmp = TempDir::new().unwrap();
        let (_root, db) = open_db(&tmp);

        // Store an object under the manifest tag that is not a valid manifest:
        // an empty CBOR map decodes as none of the known types.
        let bogus = db
            .object_store
            .put_typed_bytes(b"manifest:", &to_cbor(&serde_json::json!({})).unwrap())
            .unwrap();
        let _ = db.state_set_at_head("main", b"k", b"v").unwrap();
        // Force the bogus hash into a commit's manifest list. create_commit
        // validates existence (it exists), so this is accepted.
        db.create_commit_at_head("main", "agent", "m", vec![bogus])
            .unwrap();

        let err = collect(&db, true, NO_GRACE).unwrap_err();
        assert!(err.to_string().contains("fail-closed"), "got: {err}");
    }

    #[test]
    fn nested_chunk_manifest_in_retrieved_chunks_survives_prune() {
        // A RunManifest may carry a ChunkManifest *object* hash in
        // retrieved_chunks. GC must walk that nested object so its own
        // chunk_text/embedding blobs are not pruned out from under it.
        let tmp = TempDir::new().unwrap();
        let (_root, db) = open_db(&tmp);

        let chunk_text = db.blob_store.put(b"retrieved-chunk-text-payload").unwrap();
        let chunk_manifest = db
            .manifest_store
            .put_manifest(&ChunkManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                chunk_text,
                start: 0,
                end: 10,
                embedding: None,
                metadata: None,
            })
            .unwrap();

        let prompt = db.blob_store.put(b"the-prompt").unwrap();
        let run = db
            .manifest_store
            .put_manifest(&RunManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                model: "m".into(),
                prompt,
                tool_calls: vec![],
                inputs: vec![],
                outputs: vec![],
                started_at: 1,
                ended_at: 2,
                provider: None,
                system_prompt: None,
                model_parameters: None,
                // The object hash, not a raw blob.
                retrieved_chunks: vec![chunk_manifest],
                retrievals: vec![],
                sdk_version: None,
                agent_id: None,
                trace_id: None,
                parent_span: None,
                delegated_from: None,
                subject: None,
                kind: None,
                error: None,
                usage: None,
                duration_ms: None,
                tools: None,
                origin: None,
                raw: None,
            })
            .unwrap();

        let _ = db.state_set_at_head("main", b"k", b"v").unwrap();
        db.create_commit_at_head("main", "agent", "m", vec![run])
            .unwrap();

        collect(&db, true, NO_GRACE).unwrap();

        assert!(
            db.object_store.exists(chunk_manifest),
            "nested ChunkManifest object must survive"
        );
        // The discriminating assertion: fails unless GC walks the nested object.
        assert!(
            db.blob_store.exists(chunk_text),
            "nested ChunkManifest's chunk_text blob must survive prune"
        );
    }

    #[test]
    fn blob_reachable_only_through_ancestor_commit_survives_prune() {
        // Exercises parent traversal: a blob reachable only via an ancestor
        // commit (not the tip) must survive prune.
        let tmp = TempDir::new().unwrap();
        let (_root, db) = open_db(&tmp);

        let doc = db
            .manifest_store
            .put_doc_manifest_from_bytes(
                &db.blob_store,
                "src".into(),
                b"ancestor-only-document-body",
                ChunkingSpec {
                    method: "fixed".into(),
                    chunk_size: 8,
                    overlap: 0,
                },
                Some(0),
            )
            .unwrap();
        let b1 = db.manifest_store.get_doc_manifest(doc).unwrap().chunks[0];
        let _ = db.state_set_at_head("main", b"k", b"v1").unwrap();
        let c1 = db
            .create_commit_at_head("main", "agent", "c1", vec![doc])
            .unwrap();

        // C2 on top of C1, carrying no manifests. B1 is reachable ONLY via C1.
        let _ = db.state_set_at_head("main", b"k", b"v2").unwrap();
        let c2 = db
            .create_commit_at_head("main", "agent", "c2", vec![])
            .unwrap();
        assert_ne!(c1, c2);
        assert_eq!(db.refs.head_get("main").unwrap(), Some(c2));

        collect(&db, true, NO_GRACE).unwrap();

        assert!(
            db.blob_store.exists(b1),
            "blob reachable only through an ancestor commit must survive prune"
        );
        assert!(db.object_store.exists(c1), "ancestor commit retained");
        assert!(
            db.object_store.exists(doc),
            "ancestor commit's manifest retained"
        );
    }

    #[test]
    fn empty_db_gc_is_clean() {
        let tmp = TempDir::new().unwrap();
        let (_root, db) = open_db(&tmp);
        let stats = collect(&db, true, NO_GRACE).unwrap();
        assert_eq!(stats.unreachable, 0);
    }
}
