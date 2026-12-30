//! Resident retrieval engine over the canonical store.
//!
//! Layout: `index/segments/<hash>` immutable IndexSegment (CBOR, encrypted
//! if the DB is), `index/heads/<commit>` lists the segments serving that
//! commit. Index for a commit = manifests of its first-parent chain; each
//! commit adds a delta segment, chains past MERGE_THRESHOLD get merged.
//! All derived data: deleting `index/` loses nothing canonical.
//! Hits carry (commit, chunk_hash) -> upgradeable via retrieval_proof.

mod recorder;
pub mod segment;
pub(crate) mod vector;
pub mod writer;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::canonical::{from_cbor, to_cbor};
use crate::clock::now_unix;
use crate::commit::CommitHash;
use crate::db::Database;
use crate::encryption::EncryptionRuntime;
use crate::hash::{Hash, hash_typed};
use crate::lock::{FlockGuard, flock_exclusive, flock_shared};
use crate::manifest::{QueryHit, QueryManifest, SearchParams, SignedRequest};

pub use segment::{ChunkInput, IndexSegment, SearchFilter, SegmentHit};
pub use writer::WriteCoalescer;

const SEGMENT_TAG: &[u8] = b"index_segment:";
const HEAD_SCHEMA_VERSION: u32 = 3;

/// Merge a head's segment chain into one segment past this length.
const MERGE_THRESHOLD: usize = 8;

/// An erasure rebuild can hold the index lock this long.
const INDEX_LOCK_WAIT: Duration = Duration::from_secs(600);
/// Largest query text the server and MCP tool accept.
pub const MAX_QUERY_BYTES: usize = 64 * 1024;

/// RRF constant (standard value from the literature).
const RRF_K: f32 = 60.0;
/// Per-segment candidates per requested hit, before the cross-segment merge.
const SEGMENT_FETCH: usize = 2;
/// Candidates per requested hit fetched from each modality before fusion.
const FUSION_FETCH: usize = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SegmentSetManifest {
    schema_version: u32,
    commit: CommitHash,
    /// Oldest → newest. Newest wins on chunk-hash collisions.
    segments: Vec<Hash>,
    built_at: u64,
}

/// What [`Engine::search`] looks for: lexical, vector, or both fused.
#[derive(Debug, Clone, Copy)]
pub enum SearchQuery<'a> {
    Semantic(&'a str),
    Vector(&'a [f32]),
    Hybrid {
        text: Option<&'a str>,
        embedding: Option<&'a [f32]>,
    },
}

/// A recorded search: the commit searched, its hits, and the record's hash.
#[derive(Debug, Clone)]
pub struct Searched {
    pub commit: CommitHash,
    pub hits: Vec<EngineHit>,
    pub record: Hash,
}

#[derive(Debug, Clone, PartialEq)]
pub struct EngineHit {
    pub chunk_hash: Hash,
    pub score: f32,
    pub text_preview: String,
    pub commit: CommitHash,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndexStats {
    pub segments: usize,
    pub chunks: usize,
    pub chunks_with_embeddings: usize,
    pub unique_terms: usize,
    pub vector_dim: Option<usize>,
    pub hnsw_segments: usize,
}

/// Share behind `Arc`; caches are interior-mutable, reads take RwLock read locks.
pub struct Engine {
    db: Database,
    index_root: PathBuf,
    encryption: Option<Arc<EncryptionRuntime>>,
    segments: RwLock<HashMap<Hash, Arc<IndexSegment>>>,
    heads: RwLock<HashMap<CommitHash, Arc<Vec<Hash>>>>,
    /// Last erasure marker seen; a change means the caches may hold erased text.
    epoch: Mutex<Vec<u8>>,
    recorder: recorder::Recorder,
    served: Mutex<HashMap<String, Served>>,
    /// Per head, held by a signed search while it reads the records for `served`.
    reading_served: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    runs: RwLock<crate::runs::Cache>,
}

/// A client's verified signature on a search, and the exact bytes it covers.
#[derive(Debug, Clone)]
pub struct SignedSearch {
    pub body: String,
    pub mu: Vec<u8>,
    pub key_id: String,
    pub signature: Vec<u8>,
}

/// The signed requests on a head's record chain, up to `tip`.
#[derive(Default)]
struct Served {
    tip: Option<Hash>,
    mus: HashSet<Vec<u8>>,
}

impl Engine {
    pub fn new(db: Database) -> Self {
        let index_root = db.root.join("index");
        let encryption = db.encryption_runtime();
        Self {
            db,
            index_root,
            encryption,
            segments: RwLock::new(HashMap::new()),
            heads: RwLock::new(HashMap::new()),
            epoch: Mutex::new(Vec::new()),
            recorder: recorder::Recorder::default(),
            served: Mutex::default(),
            reading_served: Mutex::default(),
            runs: RwLock::default(),
        }
    }

    /// Decoded runs by hash; cleared when an erasure is seen.
    pub(crate) fn run_cache(&self) -> &RwLock<crate::runs::Cache> {
        &self.runs
    }

    /// Engine whose index lives at `index_root`, e.g. a scratch rebuild.
    pub fn with_index_root(db: Database, index_root: PathBuf) -> Self {
        Self {
            index_root,
            ..Self::new(db)
        }
    }

    /// Open a database and wrap it in a resident engine.
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self> {
        Ok(Self::new(Database::open(path)?))
    }

    /// Sign every commit this engine makes with `signer`.
    pub fn set_commit_signer(
        &mut self,
        signer: Arc<dyn crate::commit::CommitSigner + Send + Sync>,
    ) {
        self.db.commit_store.set_signer(signer);
    }

    pub fn db(&self) -> &Database {
        &self.db
    }

    /// Resolve `"main"`-style head names or 64-hex commit hashes to a commit.
    pub fn resolve_commit(&self, head_or_commit: &str) -> Result<CommitHash> {
        if head_or_commit.len() == 64
            && let Ok(hash) = head_or_commit.parse::<Hash>()
        {
            return Ok(hash);
        }
        self.db
            .refs
            .head_get(head_or_commit)?
            .ok_or_else(|| anyhow!("head '{head_or_commit}' has no commits"))
    }

    /// Create a commit and index it eagerly.
    pub fn commit(
        &self,
        head: &str,
        author: &str,
        message: &str,
        manifests: Vec<Hash>,
    ) -> Result<CommitHash> {
        crate::atomic::batched(|| {
            let commit = self
                .db
                .create_commit_at_head(head, author, message, manifests)?;
            self.ensure_indexed(commit)?;
            Ok(commit)
        })
    }

    /// [`Self::put_document`] for a document the caller already cut, with an
    /// optional vector per chunk. A head keeps one vector size.
    #[allow(clippy::too_many_arguments)]
    pub fn put_document_chunks(
        &self,
        head: &str,
        source: &str,
        original: &[u8],
        chunks: Vec<Vec<u8>>,
        embeddings: Option<Vec<Vec<f32>>>,
        metadata: Option<crate::manifest::ChunkMetadata>,
        author: &str,
    ) -> Result<(Hash, CommitHash)> {
        // The index drops vectors of another size without an error.
        if let (Some(new), Some(tip)) = (&embeddings, self.db.refs.head_get(head)?) {
            let stored = self.segment_set(tip)?.iter().find_map(|s| s.vector_dim);
            let dim = new.first().map_or(0, Vec::len);
            if stored.is_some_and(|d| d != dim) {
                return Err(anyhow!(
                    "bad request: embeddings have {dim} dimensions but head '{head}' stores {}",
                    stored.unwrap_or(0)
                ));
            }
        }
        crate::atomic::batched(|| {
            let manifest = self.db.manifest_store.put_doc_manifest_from_chunks(
                &self.db.blob_store.for_head(head),
                source.to_string(),
                original,
                chunks,
                embeddings,
                metadata,
            )?;
            let commit = self.commit(head, author, &format!("ingest {source}"), vec![manifest])?;
            Ok((manifest, commit))
        })
    }

    /// Chunk a document, store blobs + manifest, commit, index. Returns
    /// `(manifest_hash, commit_hash)`.
    pub fn put_document(
        &self,
        head: &str,
        source: &str,
        bytes: &[u8],
        chunking: crate::manifest::ChunkingSpec,
        metadata: Option<crate::manifest::ChunkMetadata>,
        author: &str,
    ) -> Result<(Hash, CommitHash)> {
        crate::atomic::batched(|| {
            let manifest = self
                .db
                .manifest_store
                .put_doc_manifest_from_bytes_with_metadata(
                    &self.db.blob_store.for_head(head),
                    source.to_string(),
                    bytes,
                    chunking,
                    None,
                    metadata,
                )?;
            let commit = self.commit(head, author, &format!("ingest {source}"), vec![manifest])?;
            Ok((manifest, commit))
        })
    }

    /// Group-commit writer for `head`: single-op writes coalesce into shared
    /// batches (one segment + one ref CAS per batch).
    pub fn coalescing_writer(&self, head: &str) -> writer::WriteCoalescer {
        writer::WriteCoalescer::new(
            self.db.clone(),
            head,
            writer::DEFAULT_MAX_BATCH,
            writer::DEFAULT_WINDOW,
        )
    }

    /// Prefetch pass: make the head's index segments and state objects
    /// cache-resident so first queries hit warm paths.
    pub fn warm(&self, head: &str) -> Result<()> {
        let commit = self.resolve_commit(head)?;
        let _ = self.segment_set(commit)?;
        let root = self.db.resolve_state_root(head)?;
        let _ = self.db.state_store.scan_prefix(root, b"")?;
        Ok(())
    }

    pub fn sessions(&self) -> crate::session::SessionStore<'_> {
        crate::session::SessionStore::new(&self.db)
    }

    pub fn checkpoints(&self) -> crate::checkpoint::CheckpointStore<'_> {
        crate::checkpoint::CheckpointStore::new(&self.db)
    }

    /// Upgrade a search hit to an offline-verifiable proof bundle.
    pub fn prove(
        &self,
        commit: CommitHash,
        chunk: Hash,
        include_content: bool,
    ) -> Result<crate::retrieval_proof::ChunkProof> {
        crate::retrieval_proof::prove_chunk(&self.db, commit, chunk, include_content)
    }

    /// [`Self::prove`] anchored in `head`'s latest checkpoint.
    pub fn prove_anchored(
        &self,
        head: &str,
        commit: CommitHash,
        chunk: Hash,
        include_content: bool,
    ) -> Result<crate::retrieval_proof::ChunkProof> {
        crate::retrieval_proof::prove_chunk_anchored(&self.db, head, commit, chunk, include_content)
    }

    // ---------- persistence ----------

    fn segment_path(&self, hash: Hash) -> PathBuf {
        self.index_root.join("segments").join(hash.to_string())
    }

    fn head_path(&self, commit: CommitHash) -> PathBuf {
        self.index_root.join("heads").join(commit.to_string())
    }

    fn encode(&self, plaintext: Vec<u8>, name: Hash) -> Result<Vec<u8>> {
        match &self.encryption {
            Some(rt) => rt.encrypt(&plaintext, name.as_bytes()),
            None => Ok(plaintext),
        }
    }

    fn decode(&self, raw: Vec<u8>, name: Hash) -> Result<Vec<u8>> {
        match &self.encryption {
            Some(rt) => rt.decrypt(&raw, name.as_bytes()),
            None => Ok(raw),
        }
    }

    fn write_segment(&self, seg: IndexSegment) -> Result<Hash> {
        let bytes = to_cbor(&seg)?;
        let hash = hash_typed(SEGMENT_TAG, &bytes);
        let path = self.segment_path(hash);
        if !path.exists() {
            fs::create_dir_all(path.parent().expect("segments dir"))?;
            crate::atomic::write_atomic(&path, &self.encode(bytes, hash)?)?;
        }
        self.segments
            .write()
            .expect("segment cache poisoned")
            .insert(hash, Arc::new(seg));
        Ok(hash)
    }

    fn load_segment(&self, hash: Hash) -> Result<Arc<IndexSegment>> {
        if let Some(seg) = self
            .segments
            .read()
            .expect("segment cache poisoned")
            .get(&hash)
        {
            return Ok(Arc::clone(seg));
        }
        let path = self.segment_path(hash);
        let raw = fs::read(&path)
            .with_context(|| format!("missing index segment {} at {}", hash, path.display()))?;
        let bytes = self.decode(raw, hash)?;
        if hash_typed(SEGMENT_TAG, &bytes) != hash {
            return Err(anyhow!("index segment {} failed integrity check", hash));
        }
        let seg: Arc<IndexSegment> = Arc::new(from_cbor(&bytes)?);
        if seg.schema_version != segment::SEGMENT_SCHEMA_VERSION {
            return Err(anyhow!(
                "index segment {hash} has schema {}, expected {}; delete index/ to rebuild",
                seg.schema_version,
                segment::SEGMENT_SCHEMA_VERSION
            ));
        }
        self.segments
            .write()
            .expect("segment cache poisoned")
            .insert(hash, Arc::clone(&seg));
        Ok(seg)
    }

    fn read_head(&self, commit: CommitHash) -> Result<Option<Arc<Vec<Hash>>>> {
        if let Some(set) = self.heads.read().expect("head cache poisoned").get(&commit) {
            return Ok(Some(Arc::clone(set)));
        }
        let path = self.head_path(commit);
        let raw = match fs::read(&path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let manifest: SegmentSetManifest = from_cbor(&self.decode(raw, commit)?)?;
        if manifest.schema_version != HEAD_SCHEMA_VERSION {
            return Ok(None); // stale derived data; rebuild
        }
        let set = Arc::new(manifest.segments);
        self.heads
            .write()
            .expect("head cache poisoned")
            .insert(commit, Arc::clone(&set));
        Ok(Some(set))
    }

    fn write_head(&self, commit: CommitHash, segments: Vec<Hash>) -> Result<()> {
        let manifest = SegmentSetManifest {
            schema_version: HEAD_SCHEMA_VERSION,
            commit,
            segments: segments.clone(),
            built_at: now_unix()?,
        };
        let path = self.head_path(commit);
        fs::create_dir_all(path.parent().expect("heads dir"))?;
        crate::atomic::write_atomic(&path, &self.encode(to_cbor(&manifest)?, commit)?)?;
        self.heads
            .write()
            .expect("head cache poisoned")
            .insert(commit, Arc::new(segments));
        Ok(())
    }

    // ---------- build ----------

    /// Cross-process: index readers and builders share it, erasure excludes them.
    fn lock_index(&self, exclusive: bool) -> Result<FlockGuard> {
        // The turnstile keeps a stream of readers from starving erasure.
        let _turn = flock_exclusive(self.index_root.join("turn.lock"), INDEX_LOCK_WAIT)?;
        let path = self.index_root.join("lock");
        if exclusive {
            flock_exclusive(path, INDEX_LOCK_WAIT)
        } else {
            flock_shared(path, INDEX_LOCK_WAIT)
        }
    }

    /// Drop every cache that can hold content if anyone has erased since last
    /// call. Long-lived callers that read blobs directly call this first.
    pub fn sync_erasure(&self) -> Result<()> {
        let path = self.index_root.join("epoch");
        let epoch = match fs::read(&path) {
            Ok(epoch) => epoch,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let mut seen = self.epoch.lock().expect("epoch poisoned");
        if *seen != epoch {
            self.heads.write().expect("head cache poisoned").clear();
            self.segments
                .write()
                .expect("segment cache poisoned")
                .clear();
            self.db.blob_store.forget();
            *self.runs.write().expect("run cache poisoned") = Default::default();
            *seen = epoch;
        }
        Ok(())
    }

    /// Build delta segments for any unindexed suffix of the first-parent chain.
    pub fn ensure_indexed(&self, commit: CommitHash) -> Result<()> {
        self.sync_erasure()?;
        if self.cached_segment_set(commit).is_some() {
            return Ok(());
        }
        let _lock = self.lock_index(false)?;
        self.sync_erasure()?;
        self.ensure_indexed_locked(commit)
    }

    fn ensure_indexed_locked(&self, commit: CommitHash) -> Result<()> {
        if self.read_head(commit)?.is_some() {
            return Ok(());
        }

        // Walk first parents until an indexed ancestor (or a root).
        let mut chain = vec![commit]; // newest first
        let mut base_segments: Vec<Hash> = Vec::new();
        let mut cursor = commit;
        loop {
            let c = self.db.commit_store.get_commit(cursor)?;
            let Some(&parent) = c.parents.first() else {
                break;
            };
            if let Some(set) = self.read_head(parent)? {
                base_segments = set.as_ref().clone();
                break;
            }
            chain.push(parent);
            cursor = parent;
        }

        // Manifests already covered by the base segments.
        let mut indexed: HashSet<Hash> = HashSet::new();
        for &seg_hash in &base_segments {
            indexed.extend(self.load_segment(seg_hash)?.built_from.iter().copied());
        }

        // Build oldest → newest.
        let mut segments = base_segments;
        for &c_hash in chain.iter().rev() {
            let c = self.db.commit_store.get_commit(c_hash)?;
            let new_manifests: Vec<Hash> = c
                .manifests
                .iter()
                .copied()
                .filter(|m| !indexed.contains(m))
                .collect();
            if !new_manifests.is_empty() {
                let inputs = self.ingest_manifests(&new_manifests)?;
                indexed.extend(new_manifests.iter().copied());
                // A commit can carry only manifests with nothing to index, such as a
                // recorded query, say. Writing an empty segment for one would
                // let read traffic grow the segment chain and trip a full merge
                // (and HNSW rebuild) every MERGE_THRESHOLD audited searches.
                if !inputs.is_empty() {
                    let seg = IndexSegment::build(new_manifests, inputs);
                    segments.push(self.write_segment(seg)?);
                }
            }
            if segments.len() > MERGE_THRESHOLD {
                segments = vec![self.merge_segments(&segments)?];
            }
            self.write_head(c_hash, segments.clone())?;
        }
        Ok(())
    }

    /// Shred erased blobs and, if any fed the index, rebuild every head so the
    /// derived copies of their text and vectors go too. `record` logs the
    /// erasure once the index lock is held, so a lock timeout logs nothing.
    /// `alone` shuts writes out until the shred is done.
    pub(crate) fn erase_blobs(
        &self,
        alone: crate::blob_store::Alone,
        blobs: &[Hash],
        reindex: bool,
        record: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let _lock = self.lock_index(true)?;
        // Listed before the record: an erasure killed from here on is
        // finished by the next process to open the database.
        crate::erasure::list(&self.db.root, blobs)?;
        record()?;
        // After the record: an id is refused only once an erasure is logged.
        self.db.blob_store.burn(blobs, &alone)?;
        // Index first, heads before the segments they name: a kill from here
        // on leaves no index built from these blobs, in memory or on disk.
        self.bump_epoch()?;
        if reindex {
            for sub in ["heads", "segments"] {
                let dir = self.index_root.join(sub);
                if dir.exists() {
                    std::fs::remove_dir_all(&dir)?;
                }
            }
        }
        self.db.blob_store.shred(blobs, true, &alone)?;
        // Again: a read since the first bump may have cached a blob now shredded.
        self.bump_epoch()?;
        // Nothing is owed now, and writes go on while the index is rebuilt:
        // one may store these bytes again, and a retry must not take them.
        crate::erasure::unlist(&self.db.root)?;
        drop(alone);
        if reindex {
            // The erasure is done: a head that cannot be indexed says so at
            // its next search.
            for (_, tip) in self.db.refs.list_heads().unwrap_or_default() {
                let _ = self.ensure_indexed_locked(tip);
            }
        }
        Ok(())
    }

    /// Delete index files that no head's newest indexed commit uses and that
    /// are older than `grace`. Returns (files, bytes); a dry run unless `prune`.
    pub fn prune_index(&self, prune: bool, grace: Duration) -> Result<(usize, u64)> {
        let _lock = self.lock_index(prune)?;
        self.sync_erasure()?;
        let mut keep: HashSet<String> = HashSet::new();
        for (_, tip) in self.db.refs.list_heads()? {
            let mut cursor = Some(tip);
            while let Some(c) = cursor {
                if let Some(set) = self.read_head(c)? {
                    keep.insert(c.to_string());
                    keep.extend(set.iter().map(Hash::to_string));
                    break;
                }
                cursor = self.db.commit_store.get_commit(c)?.parents.first().copied();
            }
        }
        let now = std::time::SystemTime::now();
        let (mut files, mut bytes) = (0, 0);
        // Heads before the segments they name.
        for sub in ["heads", "segments"] {
            let entries = match fs::read_dir(self.index_root.join(sub)) {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            for entry in entries {
                let entry = entry?;
                let meta = entry.metadata()?;
                let fresh = now
                    .duration_since(meta.modified()?)
                    .map_or(true, |age| age < grace);
                if fresh || keep.contains(entry.file_name().to_string_lossy().as_ref()) {
                    continue;
                }
                files += 1;
                bytes += meta.len();
                if prune {
                    fs::remove_file(entry.path())?;
                }
            }
        }
        // Another process may hold a head whose segments just went.
        if prune && files > 0 {
            self.bump_epoch()?;
        }
        Ok((files, bytes))
    }

    /// Tells every open engine, this one included, to drop its caches.
    fn bump_epoch(&self) -> Result<()> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        crate::atomic::write_atomic(&self.index_root.join("epoch"), &stamp.to_le_bytes())?;
        self.sync_erasure()
    }

    /// Compact a chain into one segment; newest entry wins per chunk hash.
    fn merge_segments(&self, segment_hashes: &[Hash]) -> Result<Hash> {
        let mut built_from: Vec<Hash> = Vec::new();
        let mut inputs: Vec<ChunkInput> = Vec::new();
        for &h in segment_hashes {
            // Oldest first, so IndexSegment::build's last-wins dedup keeps
            // the newest version of each chunk.
            let seg = self.load_segment(h)?;
            built_from.extend(seg.built_from.iter().copied());
            let mut emb_by_doc: HashMap<u32, Vec<f32>> = HashMap::new();
            for (i, &doc) in seg.vec_docs.iter().enumerate() {
                emb_by_doc.insert(doc, seg.vec_data[i].clone());
            }
            for (doc, chunk) in seg.chunks.iter().enumerate() {
                inputs.push(ChunkInput {
                    chunk_hash: chunk.chunk_hash,
                    text: chunk.text.clone(),
                    embedding: emb_by_doc.remove(&(doc as u32)),
                    meta: chunk.meta.clone(),
                });
            }
        }
        built_from.sort();
        built_from.dedup();
        self.write_segment(IndexSegment::build(built_from, inputs))
    }

    /// Manifests -> chunk inputs. Audit-only kinds (Run, Provenance) are skipped.
    fn ingest_manifests(&self, manifests: &[Hash]) -> Result<Vec<ChunkInput>> {
        let per_manifest =
            crate::par::parallel_map(manifests.to_vec(), |m| self.ingest_one_manifest(m));
        let mut inputs = Vec::new();
        for batch in per_manifest {
            inputs.extend(batch?);
        }
        Ok(inputs)
    }

    /// Read a content blob, returning `None` to skip it when it has been
    /// erased (gone + covered by an erasure record). A genuinely missing blob
    /// (corruption) still errors.
    fn read_unless_erased(&self, hash: Hash) -> Result<Option<Vec<u8>>> {
        match self.db.blob_store.get(hash) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) => {
                if crate::erasure::covers(&self.db, hash)? {
                    Ok(None)
                } else {
                    Err(e)
                }
            }
        }
    }

    fn ingest_one_manifest(&self, m: Hash) -> Result<Vec<ChunkInput>> {
        let mut inputs = Vec::new();
        for &m in [m].iter() {
            if let Ok(doc) = self.db.manifest_store.get_doc_manifest(m) {
                let vectors = doc.embeddings.as_deref().unwrap_or_default();
                let pairs: Vec<(Hash, Option<Hash>)> = doc
                    .chunks
                    .iter()
                    .enumerate()
                    .map(|(i, &chunk)| (chunk, vectors.get(i).copied()))
                    .collect();
                let fetched = crate::par::parallel_map(
                    pairs,
                    |(chunk_hash, vector)| -> Result<Option<ChunkInput>> {
                        let Some(bytes) = self.read_unless_erased(chunk_hash)? else {
                            return Ok(None);
                        };
                        let embedding = match vector {
                            Some(h) => self
                                .read_unless_erased(h)?
                                .map(|b| parse_embedding(&b))
                                .transpose()?,
                            None => None,
                        };
                        Ok(Some(ChunkInput {
                            chunk_hash,
                            text: String::from_utf8_lossy(&bytes).to_string(),
                            embedding,
                            meta: doc.metadata.clone(),
                        }))
                    },
                );
                for input in fetched {
                    if let Some(ci) = input? {
                        inputs.push(ci);
                    }
                }
                continue;
            }
            if let Ok(chunk) = self.db.manifest_store.get_chunk_manifest(m) {
                let Some(bytes) = self.read_unless_erased(chunk.chunk_text)? else {
                    continue;
                };
                let embedding = match chunk.embedding {
                    Some(h) => self
                        .read_unless_erased(h)?
                        .map(|b| parse_embedding(&b))
                        .transpose()?,
                    None => None,
                };
                inputs.push(ChunkInput {
                    chunk_hash: chunk.chunk_text,
                    text: String::from_utf8_lossy(&bytes).to_string(),
                    embedding,
                    meta: chunk.metadata.clone(),
                });
                continue;
            }
            if let Ok(summary) = self.db.manifest_store.get_summary_manifest(m) {
                let Some(bytes) = self.read_unless_erased(summary.summary_text)? else {
                    continue;
                };
                let embedding = match summary.embedding {
                    Some(h) => self
                        .read_unless_erased(h)?
                        .map(|b| parse_embedding(&b))
                        .transpose()?,
                    None => None,
                };
                inputs.push(ChunkInput {
                    chunk_hash: summary.summary_text,
                    text: String::from_utf8_lossy(&bytes).to_string(),
                    embedding,
                    meta: summary.metadata.clone(),
                });
                continue;
            }
        }
        Ok(inputs)
    }

    // ---------- query ----------

    fn segment_set(&self, commit: CommitHash) -> Result<Vec<Arc<IndexSegment>>> {
        self.sync_erasure()?;
        if let Some(set) = self.cached_segment_set(commit) {
            return Ok(set);
        }
        let _lock = self.lock_index(false)?;
        self.sync_erasure()?;
        self.ensure_indexed_locked(commit)?;
        let set = self
            .read_head(commit)?
            .ok_or_else(|| anyhow!("index build for {} produced no head manifest", commit))?;
        set.iter().map(|&h| self.load_segment(h)).collect()
    }

    /// Memory only, so it needs no lock.
    fn cached_segment_set(&self, commit: CommitHash) -> Option<Vec<Arc<IndexSegment>>> {
        let heads = self.heads.read().expect("head cache poisoned");
        let segments = self.segments.read().expect("segment cache poisoned");
        let set = heads.get(&commit)?;
        set.iter().map(|h| segments.get(h).cloned()).collect()
    }

    /// Merge per-segment results: newest segment wins per chunk, then sort.
    fn merge_hits(
        commit: CommitHash,
        per_segment: Vec<(Arc<IndexSegment>, Vec<SegmentHit>)>,
        top_k: usize,
    ) -> Vec<EngineHit> {
        let mut seen: HashSet<Hash> = HashSet::new();
        let mut out: Vec<EngineHit> = Vec::new();
        // Newest segment first: freshest chunk version wins, even when the
        // filter hid that version (re-ingested under new metadata).
        for (i, (seg, hits)) in per_segment.iter().enumerate().rev() {
            for hit in hits {
                let shadowed = per_segment[i + 1..]
                    .iter()
                    .any(|(newer, _)| newer.contains_chunk(hit.chunk_hash));
                if shadowed || !seen.insert(hit.chunk_hash) {
                    continue;
                }
                out.push(EngineHit {
                    chunk_hash: hit.chunk_hash,
                    score: hit.score,
                    text_preview: preview(seg.text_of(hit.doc)),
                    commit,
                });
            }
        }
        out.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.chunk_hash.cmp(&b.chunk_hash))
        });
        out.truncate(top_k);
        out
    }

    /// Search `head`, or the past commit `at`, and record the retrieval on
    /// `head`. This is the served path; the `*_unrecorded` searches leave no
    /// audit record.
    pub fn search(
        &self,
        head: &str,
        at: Option<CommitHash>,
        query: SearchQuery<'_>,
        top_k: usize,
        filter: &SearchFilter,
        principal: Option<&str>,
    ) -> Result<Searched> {
        self.search_with_request(head, at, query, top_k, filter, principal, None)
    }

    /// [`Self::search`], recording the client's signature on the request.
    /// A request already on the head's records is refused.
    #[allow(clippy::too_many_arguments)]
    pub fn search_with_request(
        &self,
        head: &str,
        at: Option<CommitHash>,
        query: SearchQuery<'_>,
        top_k: usize,
        filter: &SearchFilter,
        principal: Option<&str>,
        request: Option<SignedSearch>,
    ) -> Result<Searched> {
        // As a write, from before the lookup: an erasure waits for a search
        // under way and judges its record, and a search that starts later
        // finds nothing the erasure took.
        self.db.blob_store.writing(|| {
            if head.len() == 64 && head.parse::<Hash>().is_ok() {
                return Err(anyhow!(
                    "search must name a head to record on; pass a commit hash as `at`"
                ));
            }
            let tip = self.resolve_commit(head)?;
            // The record names `head`, so the searched commit must be in its history.
            let commit = match at {
                Some(c) if c != tip && !crate::sync::is_ancestor(&self.db, c, tip)? => {
                    return Err(anyhow!("commit {c} is not in the history of head '{head}'"));
                }
                Some(c) => c,
                None => tip,
            };
            let (mode, text, embedding, hits) = match query {
                SearchQuery::Semantic(q) => (
                    "semantic",
                    Some(q),
                    None,
                    self.search_semantic_unrecorded(commit, q, top_k, filter)?,
                ),
                SearchQuery::Vector(e) => (
                    "vector",
                    None,
                    Some(e),
                    self.search_vector_unrecorded(commit, e, top_k, filter)?,
                ),
                SearchQuery::Hybrid { text, embedding } => (
                    "hybrid",
                    text,
                    embedding,
                    self.search_hybrid_unrecorded(commit, text, embedding, top_k, filter)?,
                ),
            };
            if request.is_some() {
                // A long chain is read here, where only signed searches wait and
                // one read serves them all: in the batch, every recording on the
                // head would wait for it.
                let one = {
                    let mut heads = self.reading_served.lock().expect("read locks poisoned");
                    Arc::clone(heads.entry(head.to_string()).or_default())
                };
                let _one = one.lock().unwrap_or_else(|e| e.into_inner());
                self.note_served(head)?;
            }
            let record = self.record_at_head(
                head,
                recorder::Record {
                    commit,
                    mode: mode.to_string(),
                    query_text: text.map(str::to_string),
                    embedding: embedding.map(<[f32]>::to_vec),
                    top_k,
                    filter: filter.clone(),
                    principal: principal.map(str::to_string),
                    hits: hits.clone(),
                    request,
                },
            )?;
            Ok(Searched {
                commit,
                hits,
                record,
            })
        })
    }

    /// Top-`k` BM25 hits for `query` at `commit`, honoring `filter`. Leaves no
    /// audit record; served searches go through [`Self::search`].
    pub fn search_semantic_unrecorded(
        &self,
        commit: CommitHash,
        query: &str,
        top_k: usize,
        filter: &SearchFilter,
    ) -> Result<Vec<EngineHit>> {
        let segments = self.segment_set(commit)?;
        let fetch = top_k.saturating_mul(SEGMENT_FETCH).max(top_k);
        // One corpus for every segment. Scored per segment, idf is computed
        // against however many documents that delta happens to hold, and
        // `merge_hits` then sorts numbers from different scales against each
        // other: a hit from a three-document delta outranks a better hit from
        // the base it was appended to.
        let stats = segment::CorpusStats::gather(
            segments.iter().map(|s| s.as_ref()),
            &segment::query_terms(query),
            filter,
        );
        let per_segment = segments
            .into_iter()
            .map(|seg| {
                let hits = seg.bm25_with(query, fetch, filter, Some(&stats));
                (seg, hits)
            })
            .collect();
        Ok(Self::merge_hits(commit, per_segment, top_k))
    }

    /// Top-`k` nearest-vector (HNSW) hits for `embedding` at `commit`, honoring
    /// `filter`. Leaves no audit record.
    pub fn search_vector_unrecorded(
        &self,
        commit: CommitHash,
        embedding: &[f32],
        top_k: usize,
        filter: &SearchFilter,
    ) -> Result<Vec<EngineHit>> {
        let segments = self.segment_set(commit)?;
        let fetch = top_k.saturating_mul(SEGMENT_FETCH).max(top_k);
        let per_segment = segments
            .into_iter()
            .map(|seg| {
                let hits = seg.vector(embedding, fetch, filter);
                (seg, hits)
            })
            .collect();
        Ok(Self::merge_hits(commit, per_segment, top_k))
    }

    /// BM25 + vector fused with RRF; degrades to one modality if only one given.
    /// Leaves no audit record.
    pub fn search_hybrid_unrecorded(
        &self,
        commit: CommitHash,
        query: Option<&str>,
        embedding: Option<&[f32]>,
        top_k: usize,
        filter: &SearchFilter,
    ) -> Result<Vec<EngineHit>> {
        if query.is_none() && embedding.is_none() {
            return Err(anyhow!(
                "hybrid search needs a query, an embedding, or both"
            ));
        }
        let fetch = top_k.saturating_mul(FUSION_FETCH).max(top_k);
        // Index once, then run both modalities concurrently: reads over
        // immutable segments, so hybrid pays max(bm25, vector) not the sum.
        self.ensure_indexed(commit)?;
        let (semantic, vector) = std::thread::scope(|s| {
            let semantic = query.map(|q| {
                s.spawn(move || self.search_semantic_unrecorded(commit, q, fetch, filter))
            });
            let vector = embedding
                .map(|e| s.spawn(move || self.search_vector_unrecorded(commit, e, fetch, filter)));
            (
                semantic.map(|h| h.join().expect("semantic search panicked")),
                vector.map(|h| h.join().expect("vector search panicked")),
            )
        });
        let mut lists: Vec<Vec<EngineHit>> = Vec::new();
        if let Some(hits) = semantic {
            lists.push(hits?);
        }
        if let Some(hits) = vector {
            lists.push(hits?);
        }

        let mut fused: HashMap<Hash, EngineHit> = HashMap::new();
        for list in &lists {
            for (rank, hit) in list.iter().enumerate() {
                let rrf = 1.0 / (RRF_K + rank as f32 + 1.0);
                fused
                    .entry(hit.chunk_hash)
                    .and_modify(|h| h.score += rrf)
                    .or_insert_with(|| EngineHit {
                        score: rrf,
                        ..hit.clone()
                    });
            }
        }
        let mut out: Vec<EngineHit> = fused.into_values().collect();
        // Ties break on chunk hash: `HashMap` iteration order is randomized per
        // process, so score alone leaves equal-ranked hits in an arbitrary and
        // irreproducible order.
        out.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.chunk_hash.cmp(&b.chunk_hash))
        });
        out.truncate(top_k);
        Ok(out)
    }

    /// Stats over the segment set serving `commit`.
    pub fn index_stats(&self, commit: CommitHash) -> Result<IndexStats> {
        let segments = self.segment_set(commit)?;
        let mut stats = IndexStats {
            segments: segments.len(),
            ..IndexStats::default()
        };
        let mut terms: HashSet<&str> = HashSet::new();
        for seg in &segments {
            stats.chunks += seg.chunks.len();
            stats.chunks_with_embeddings += seg.vec_docs.len();
            stats.vector_dim = stats.vector_dim.or(seg.vector_dim);
            if seg.hnsw.is_some() {
                stats.hnsw_segments += 1;
            }
            terms.extend(seg.lexicon.keys().map(String::as_str));
        }
        stats.unique_terms = terms.len();
        Ok(stats)
    }

    // ---------- audit ----------

    /// Record a retrieval on `head`: chain it to the head's previous record,
    /// commit it so it is reachable, and advance the audit-chain tip.
    ///
    /// The sequence number is what makes omission detectable. Integrity alone
    /// cannot tell "no retrievals" from "retrievals withheld"; a gap can.
    /// Concurrent calls on one head share a commit.
    #[allow(clippy::too_many_arguments)]
    pub fn record_query_at_head(
        &self,
        head: &str,
        commit: CommitHash,
        mode: &str,
        query_text: Option<&str>,
        embedding: Option<&[f32]>,
        top_k: usize,
        filter: &SearchFilter,
        principal: Option<&str>,
        hits: &[EngineHit],
    ) -> Result<Hash> {
        let record = recorder::Record {
            commit,
            mode: mode.to_string(),
            query_text: query_text.map(str::to_string),
            embedding: embedding.map(<[f32]>::to_vec),
            top_k,
            filter: filter.clone(),
            principal: principal.map(str::to_string),
            hits: hits.to_vec(),
            request: None,
        };
        // The search was a call of its own: an erasure since may have taken
        // a hit, and the record of one is not stored after it.
        self.db.blob_store.writing(|| {
            let gone = |h: &&EngineHit| !self.db.blob_store.exists(h.chunk_hash);
            if let Some(hit) = hits.iter().find(gone) {
                return Err(anyhow!(
                    "hit {} is no longer stored; search again",
                    hit.chunk_hash
                ));
            }
            self.record_at_head(head, record)
        })
    }

    fn record_at_head(&self, head: &str, record: recorder::Record) -> Result<Hash> {
        // The erase lock before the queue: a leader that waited there for an
        // erasure would keep back a search the erasure is waiting for.
        self.db.blob_store.writing(|| {
            self.recorder
                .record(head, record, |batch| self.commit_records(head, batch))
        })
    }

    /// Bring `head`'s served requests up to its newest record.
    fn note_served(&self, head: &str) -> Result<()> {
        let tip = self.db.refs.record_get(head)?;
        let lock = || self.served.lock().expect("served requests poisoned");
        let known = lock().get(head).map(|s| s.tip);
        if known == Some(tip) {
            return Ok(());
        }
        let stop = known.flatten();
        let mut mus = Vec::new();
        let mut cursor = tip;
        while let Some(m) = cursor.filter(|m| Some(*m) != stop) {
            // Passed over, a request the record holds could be served again.
            let qm = self
                .db
                .manifest_store
                .get_query_manifest(m)
                .with_context(|| {
                    format!(
                        "signed searches on head '{head}' are refused: record {m} cannot be read"
                    )
                })?;
            mus.extend(qm.request.map(|r| r.mu));
            cursor = qm.prev;
        }
        let mut all = lock();
        let served = all.entry(head.to_string()).or_default();
        // Read to the first record, so this is the whole chain.
        if cursor.is_none() {
            served.mus.clear();
        }
        served.mus.extend(mus);
        served.tip = tip;
        Ok(())
    }

    /// Chain `batch` after the head's newest record and publish it with one
    /// record-ref update. Records stay off the head's commit history, so
    /// searching never lengthens the ancestry a chunk proof carries.
    fn commit_records(
        &self,
        head: &str,
        batch: &[recorder::Record],
    ) -> Result<Vec<Result<Hash, String>>> {
        crate::atomic::batched(|| {
            let done = self.chain_records(head, batch)?;
            // Waiting searches are answered on return, whatever batch the caller is in.
            crate::atomic::flush()?;
            Ok(done)
        })
    }

    fn chain_records(
        &self,
        head: &str,
        batch: &[recorder::Record],
    ) -> Result<Vec<Result<Hash, String>>> {
        let signed = batch.iter().any(|r| r.request.is_some());
        // A long chain is read before the lock, which every head's recorders share.
        if signed {
            self.note_served(head)?;
        }
        // Serialize the read-compute-commit of the audit tip across processes:
        // two recorders reading the same tip would mint the same sequence
        // number, which verify_bundle rejects as a duplicate.
        let _audit_lock = crate::lock::flock_exclusive(
            self.db.root.join(".audit.lock"),
            std::time::Duration::from_secs(10),
        )?;
        // Tip as (hash, seq, time, spine over records 0..=seq).
        let mut tip = match crate::audit::tip_record(&self.db, head)? {
            Some((h, qm)) => Some((
                h,
                qm.seq,
                qm.executed_at,
                crate::audit::spine_after(h, &qm)?,
            )),
            None => None,
        };
        if signed {
            self.note_served(head)?;
        }
        let mut all = self.served.lock().expect("served requests poisoned");
        let mut served = all.get_mut(head).filter(|_| signed);
        let mut fresh: HashSet<&[u8]> = HashSet::new();
        let blobs = self.db.blob_store.for_head(head);
        let mut outcomes = Vec::with_capacity(batch.len());
        let mut last = None;
        for r in batch {
            // Refused before it takes a sequence number or stores its text.
            if let (Some(req), Some(served)) = (&r.request, &served)
                && (served.mus.contains(&req.mu) || !fresh.insert(&req.mu))
            {
                outcomes.push(Err(
                    "bad request: this signed request was already served; sign a new one"
                        .to_string(),
                ));
                continue;
            }
            // Times never go backwards along the chain, so a time window
            // is a contiguous run of sequence numbers.
            let link = match tip.take() {
                Some((h, seq, at, spine)) => ChainLink {
                    seq: seq + 1,
                    prev: Some(h),
                    executed_at: now_unix()?.max(at),
                    log_spine: spine,
                },
                None => ChainLink {
                    seq: 0,
                    prev: None,
                    executed_at: now_unix()?,
                    log_spine: Vec::new(),
                },
            };
            let (seq, at) = (link.seq, link.executed_at);
            let spine = link.log_spine.clone();
            let m = self.build_query_manifest(
                &blobs,
                r.commit,
                &r.mode,
                r.query_text.as_deref(),
                r.embedding.as_deref(),
                r.top_k,
                &r.filter,
                r.principal.as_deref(),
                &r.hits,
                link,
                r.request.as_ref(),
            )?;
            let spine = crate::merkle::spine_append(
                &spine,
                usize::try_from(seq)?,
                crate::audit::record_leaf(m),
            );
            tip = Some((m, seq, at, spine));
            outcomes.push(Ok(m));
            last = Some(m);
        }
        if let Some(last) = last {
            self.db.refs.record_set(head, last)?;
            if let Some(served) = &mut served {
                served.tip = Some(last);
                served.mus.extend(fresh.into_iter().map(<[u8]>::to_vec));
            }
        }
        Ok(outcomes)
    }

    /// Bare, unchained QueryManifest object (`seq = 0`, no `prev`).
    /// Unreferenced and outside the audit chain: prefer
    /// [`Self::record_query_at_head`].
    #[allow(clippy::too_many_arguments)]
    pub fn record_query(
        &self,
        commit: CommitHash,
        mode: &str,
        query_text: Option<&str>,
        embedding: Option<&[f32]>,
        top_k: usize,
        filter: &SearchFilter,
        principal: Option<&str>,
        hits: &[EngineHit],
    ) -> Result<Hash> {
        self.build_query_manifest(
            &self.db.blob_store,
            commit,
            mode,
            query_text,
            embedding,
            top_k,
            filter,
            principal,
            hits,
            ChainLink {
                seq: 0,
                prev: None,
                executed_at: now_unix()?,
                log_spine: Vec::new(),
            },
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_query_manifest(
        &self,
        blobs: &crate::blob_store::BlobStore,
        commit: CommitHash,
        mode: &str,
        query_text: Option<&str>,
        embedding: Option<&[f32]>,
        top_k: usize,
        filter: &SearchFilter,
        principal: Option<&str>,
        hits: &[EngineHit],
        link: ChainLink,
        request: Option<&SignedSearch>,
    ) -> Result<Hash> {
        let query_text = match query_text {
            Some(q) => Some(blobs.put(q.as_bytes())?),
            None => None,
        };
        let query_embedding = match embedding {
            Some(e) => Some(blobs.put(&to_cbor(&e.to_vec())?)?),
            None => None,
        };
        let filters = if *filter == SearchFilter::default() {
            None
        } else {
            Some(serde_json::to_string(filter)?)
        };
        let request = match request {
            Some(s) => Some(SignedRequest {
                body: blobs.put(s.body.as_bytes())?,
                mu: s.mu.clone(),
                key_id: s.key_id.clone(),
                signature: s.signature.clone(),
            }),
            None => None,
        };
        let manifest = QueryManifest {
            schema_version: crate::manifest::MANIFEST_SCHEMA_VERSION,
            commit,
            mode: mode.to_string(),
            query_text,
            query_embedding,
            top_k: top_k as u32,
            filters,
            principal: principal.map(str::to_string),
            executed_at: link.executed_at,
            hits: hits
                .iter()
                .map(|h| QueryHit {
                    chunk: h.chunk_hash,
                    score_micro: score_micro(h.score),
                })
                .collect(),
            seq: link.seq,
            prev: link.prev,
            params: search_params(mode, top_k),
            log_spine: link.log_spine,
            request,
        };
        self.db.manifest_store.put_manifest(&manifest)
    }
}

/// Where a record sits in its head's chain.
struct ChainLink {
    seq: u64,
    prev: Option<Hash>,
    executed_at: u64,
    log_spine: Vec<Hash>,
}

/// Settings `mode` searches with at `top_k`, as recorded for replay.
/// A score as recorded: millionths, rounded.
pub(crate) fn score_micro(score: f32) -> i64 {
    (f64::from(score) * 1_000_000.0).round() as i64
}

pub(crate) fn search_params(mode: &str, top_k: usize) -> SearchParams {
    let per_hit = if mode == "hybrid" {
        FUSION_FETCH
    } else {
        SEGMENT_FETCH
    };
    SearchParams {
        engine: env!("CARGO_PKG_VERSION").to_string(),
        fetch: u32::try_from(top_k.saturating_mul(per_hit).max(top_k)).unwrap_or(u32::MAX),
        ef: vector::EF_SEARCH as u32,
        rrf_k: RRF_K as u32,
        exact_scan_limit: segment::EXACT_SCAN_LIMIT as u32,
    }
}

/// Decode an embedding blob: canonical CBOR `Vec<f32>`/`Vec<f64>` or a JSON
/// float array.
pub fn parse_embedding(bytes: &[u8]) -> Result<Vec<f32>> {
    if let Ok(v) = crate::canonical::from_cbor::<Vec<f32>>(bytes) {
        return Ok(v);
    }
    if let Ok(v64) = crate::canonical::from_cbor::<Vec<f64>>(bytes) {
        return Ok(v64.into_iter().map(|x| x as f32).collect());
    }
    if let Ok(v) = serde_json::from_slice::<Vec<f32>>(bytes) {
        return Ok(v);
    }
    if let Ok(v64) = serde_json::from_slice::<Vec<f64>>(bytes) {
        return Ok(v64.into_iter().map(|x| x as f32).collect());
    }
    Err(anyhow!(
        "embedding bytes are not supported (expected CBOR/JSON float array)"
    ))
}

fn preview(text: &str) -> String {
    let limit = 96;
    let mut out = text.trim().replace('\n', " ");
    if out.len() > limit {
        let mut cut = limit;
        while cut > 0 && !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::manifest::{ChunkManifest, ChunkMetadata, ChunkingSpec};

    fn test_db() -> (TempDir, Database) {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let db = Database::open(&root).unwrap();
        (tmp, db)
    }

    fn doc_manifest(db: &Database, text: &[u8]) -> Hash {
        db.manifest_store
            .put_doc_manifest_from_bytes_with_metadata(
                &db.blob_store,
                "src".into(),
                text,
                ChunkingSpec {
                    method: "fixed".into(),
                    chunk_size: 64,
                    overlap: 0,
                },
                Some(1),
                None,
            )
            .unwrap()
    }

    /// idf must come from the whole corpus, not one segment. A base commit whose
    /// documents all contain the term (idf near zero there) plus a tiny delta
    /// where the same term is rare (idf large there) is where per-segment
    /// scoring inverts the ranking: the merge sorts numbers from two scales.
    #[test]
    fn bm25_ranks_across_segments_on_one_corpus() {
        let (_tmp, db) = test_db();

        let mut base: Vec<Hash> = (0..399)
            .map(|i| doc_manifest(&db, format!("quark filler body number {i}").as_bytes()))
            .collect();
        base.push(doc_manifest(&db, b"quark quark quark quark quark"));
        db.create_commit_at_head("main", "agent", "base", base)
            .unwrap();

        let delta = vec![
            doc_manifest(&db, b"quark solo"),
            doc_manifest(&db, b"unrelated alpha"),
            doc_manifest(&db, b"unrelated beta"),
        ];
        let c2 = db
            .create_commit_at_head("main", "agent", "delta", delta)
            .unwrap();

        let engine = Engine::new(db);
        let hits = engine
            .search_semantic_unrecorded(c2, "quark", 5, &SearchFilter::default())
            .unwrap();
        assert!(!hits.is_empty());
        assert!(
            hits[0].text_preview.starts_with("quark quark"),
            "the term-dominated document must rank first; got {:?} at {:.5} \
             (per-segment idf would put the delta's lone mention on top)",
            hits[0].text_preview,
            hits[0].score
        );
    }

    fn commit_doc(db: &Database, head: &str, text: &[u8], meta: Option<ChunkMetadata>) -> Hash {
        let doc = db
            .manifest_store
            .put_doc_manifest_from_bytes_with_metadata(
                &db.blob_store,
                "src".into(),
                text,
                ChunkingSpec {
                    method: "fixed".into(),
                    chunk_size: 64,
                    overlap: 0,
                },
                Some(1),
                meta,
            )
            .unwrap();
        db.create_commit_at_head(head, "agent", "ingest", vec![doc])
            .unwrap()
    }

    /// Replay audits rebuild the index from scratch; the rebuild must equal
    /// the index served as commits arrived, merges included.
    #[test]
    fn rebuilt_index_matches_the_served_one() {
        let (tmp, db) = test_db();
        let root = db.root.clone();
        let engine = Engine::new(db);
        let f = SearchFilter::default();
        let mut tip = None;
        for i in 0..2 * MERGE_THRESHOLD + 3 {
            let text = format!("document {i} about topic{} and shared words", i % 3);
            let c = commit_doc(engine.db(), "main", text.as_bytes(), None);
            engine
                .search_semantic_unrecorded(c, "topic1", 5, &f)
                .unwrap();
            tip = Some(c);
        }
        let tip = tip.unwrap();
        let fresh =
            Engine::with_index_root(Database::open(&root).unwrap(), tmp.path().join("rebuilt"));
        let scores = |e: &Engine| -> Vec<(Hash, u32)> {
            e.search_semantic_unrecorded(tip, "topic1 shared", 10, &f)
                .unwrap()
                .iter()
                .map(|h| (h.chunk_hash, h.score.to_bits()))
                .collect()
        };
        assert_eq!(scores(&fresh), scores(&engine));
        assert_eq!(
            fresh.read_head(tip).unwrap(),
            engine.read_head(tip).unwrap()
        );
    }

    #[test]
    fn semantic_search_through_engine() {
        let (_tmp, db) = test_db();
        let commit = commit_doc(&db, "main", b"rust systems programming here", None);
        let engine = Engine::new(db);
        let hits = engine
            .search_semantic_unrecorded(commit, "rust systems", 5, &SearchFilter::default())
            .unwrap();
        assert!(!hits.is_empty());
        assert!(hits[0].score > 0.0);
        assert_eq!(hits[0].commit, commit);
    }

    #[test]
    fn index_accumulates_across_commits() {
        let (_tmp, db) = test_db();
        let _c1 = commit_doc(&db, "main", b"alpha document about rust", None);
        let c2 = commit_doc(&db, "main", b"beta document about python", None);
        let engine = Engine::new(db);

        // Both commits' knowledge is visible at c2.
        let rust = engine
            .search_semantic_unrecorded(c2, "rust", 5, &SearchFilter::default())
            .unwrap();
        let python = engine
            .search_semantic_unrecorded(c2, "python", 5, &SearchFilter::default())
            .unwrap();
        assert!(!rust.is_empty(), "ancestor commit's chunks must be indexed");
        assert!(!python.is_empty());
    }

    #[test]
    fn time_travel_excludes_future_knowledge() {
        let (_tmp, db) = test_db();
        let c1 = commit_doc(&db, "main", b"alpha document about rust", None);
        let _c2 = commit_doc(&db, "main", b"beta document about python", None);
        let engine = Engine::new(db);

        let at_c1 = engine
            .search_semantic_unrecorded(c1, "python", 5, &SearchFilter::default())
            .unwrap();
        assert!(
            at_c1.is_empty(),
            "querying an old commit must not see newer chunks"
        );
    }

    #[test]
    fn merge_compacts_long_chains() {
        let (_tmp, db) = test_db();
        let mut last = Hash::zero();
        for i in 0..(MERGE_THRESHOLD + 3) {
            let text = format!("document number {i} with shared corpus terms");
            last = commit_doc(&db, "main", text.as_bytes(), None);
        }
        let engine = Engine::new(db);
        engine.ensure_indexed(last).unwrap();
        let set = engine.read_head(last).unwrap().unwrap();
        assert!(
            set.len() <= MERGE_THRESHOLD,
            "chain of {} segments was never merged",
            set.len()
        );
        // All knowledge survives the merge.
        let hits = engine
            .search_semantic_unrecorded(last, "document number 0", 20, &SearchFilter::default())
            .unwrap();
        assert!(!hits.is_empty());
    }

    #[test]
    fn prune_keeps_what_the_tip_needs_and_old_commits_rebuild() {
        let (tmp, db) = test_db();
        let first = commit_doc(&db, "main", b"document number zero", None);
        let mut last = first;
        for i in 1..(MERGE_THRESHOLD + 3) {
            last = commit_doc(&db, "main", format!("document number {i}").as_bytes(), None);
        }
        let engine = Engine::new(db);
        let other = Engine::open(tmp.path().join("db")).unwrap();
        let search = |e: &Engine, at| {
            e.search_semantic_unrecorded(at, "zero", 5, &SearchFilter::default())
                .unwrap()
                .len()
        };
        assert_eq!(search(&engine, first), 1);
        // Holds the old commit's segment list, not the segments.
        other.ensure_indexed(first).unwrap();
        assert_eq!(search(&engine, last), 1);
        let count = |sub: &str| fs::read_dir(engine.index_root.join(sub)).unwrap().count();
        let before = (count("heads"), count("segments"));

        assert_eq!(
            engine
                .prune_index(true, Duration::from_secs(3600))
                .unwrap()
                .0,
            0
        );
        let (files, _) = engine.prune_index(false, Duration::ZERO).unwrap();
        assert_eq!((count("heads"), count("segments")), before);
        assert_eq!(engine.prune_index(true, Duration::ZERO).unwrap().0, files);
        let kept = engine.read_head(last).unwrap().unwrap().len();
        assert_eq!((count("heads"), count("segments")), (1, kept));
        assert_eq!(before.0 + before.1 - 1 - kept, files);

        assert_eq!(search(&engine, last), 1);
        // The other handle drops that list and rebuilds instead of failing.
        assert_eq!(search(&other, first), 1);
    }

    #[test]
    fn vector_and_hybrid_search() {
        let (_tmp, db) = test_db();
        let text_a = db.blob_store.put(b"vector chunk alpha").unwrap();
        let text_b = db.blob_store.put(b"vector chunk beta").unwrap();
        let emb_a = db
            .blob_store
            .put(&to_cbor(&vec![1.0f32, 0.0, 0.0]).unwrap())
            .unwrap();
        let emb_b = db
            .blob_store
            .put(&to_cbor(&vec![0.0f32, 1.0, 0.0]).unwrap())
            .unwrap();
        let m_a = db
            .manifest_store
            .put_manifest(&ChunkManifest {
                schema_version: 3,
                chunk_text: text_a,
                start: 0,
                end: 18,
                embedding: Some(emb_a),
                metadata: None,
            })
            .unwrap();
        let m_b = db
            .manifest_store
            .put_manifest(&ChunkManifest {
                schema_version: 3,
                chunk_text: text_b,
                start: 0,
                end: 17,
                embedding: Some(emb_b),
                metadata: None,
            })
            .unwrap();
        let commit = db
            .create_commit_at_head("main", "agent", "vectors", vec![m_a, m_b])
            .unwrap();

        let engine = Engine::new(db);
        let vec_hits = engine
            .search_vector_unrecorded(commit, &[1.0, 0.1, 0.0], 2, &SearchFilter::default())
            .unwrap();
        assert_eq!(vec_hits[0].chunk_hash, text_a);
        assert!(vec_hits[0].score > 0.9);

        let hybrid = engine
            .search_hybrid_unrecorded(
                commit,
                Some("alpha"),
                Some(&[1.0, 0.0, 0.0]),
                2,
                &SearchFilter::default(),
            )
            .unwrap();
        assert_eq!(hybrid[0].chunk_hash, text_a, "RRF must rank alpha first");
    }

    #[test]
    fn tenant_filter_applies_through_engine() {
        let (_tmp, db) = test_db();
        let meta = ChunkMetadata {
            tenant: Some("acme".into()),
            ..Default::default()
        };
        let _c1 = commit_doc(&db, "main", b"acme private knowledge", Some(meta));
        let c2 = commit_doc(&db, "main", b"public shared knowledge", None);
        let engine = Engine::new(db);

        let acme = SearchFilter {
            tenant: Some("acme".into()),
            ..Default::default()
        };
        let hits = engine
            .search_semantic_unrecorded(c2, "knowledge", 10, &acme)
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].text_preview.contains("acme"));
    }

    #[test]
    fn newer_restricted_copy_shadows_older_public_copy() {
        let (_tmp, db) = test_db();
        let _c1 = commit_doc(&db, "main", b"payroll policy text", None);
        let restricted = ChunkMetadata {
            acl: vec!["hr".into()],
            ..Default::default()
        };
        let c2 = commit_doc(&db, "main", b"payroll policy text", Some(restricted));
        let engine = Engine::new(db);
        let public = engine
            .search_semantic_unrecorded(c2, "payroll", 10, &SearchFilter::default())
            .unwrap();
        assert!(
            public.is_empty(),
            "restricted copy must shadow the public one"
        );
        let hr = SearchFilter {
            acl: vec!["hr".into()],
            ..Default::default()
        };
        let hits = engine
            .search_semantic_unrecorded(c2, "payroll", 10, &hr)
            .unwrap();
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn warm_query_uses_cache_not_disk() {
        let (_tmp, db) = test_db();
        let commit = commit_doc(&db, "main", b"cached corpus text", None);
        let engine = Engine::new(db);
        let _ = engine
            .search_semantic_unrecorded(commit, "cached", 5, &SearchFilter::default())
            .unwrap();

        // Nuke the on-disk index; the warm engine must still answer.
        fs::remove_dir_all(engine.index_root.join("segments")).unwrap();
        fs::remove_dir_all(engine.index_root.join("heads")).unwrap();
        let hits = engine
            .search_semantic_unrecorded(commit, "cached", 5, &SearchFilter::default())
            .unwrap();
        assert!(!hits.is_empty(), "warm query must be served from memory");
    }

    /// Rankings must be byte-reproducible across processes. `HashMap`
    /// iteration order is randomized per run, so a score-only sort leaves
    /// equal-scored hits in an arbitrary order.
    #[test]
    fn hybrid_ranking_is_deterministic_under_ties() {
        let (_tmp, db) = test_db();
        // Identical text and identical embeddings force exact score ties.
        let mut manifests = Vec::new();
        for i in 0..12 {
            let text = db
                .blob_store
                .put(format!("tied document {i} alpha beta").as_bytes())
                .unwrap();
            let emb = db
                .blob_store
                .put(&to_cbor(&vec![1.0f32, 0.0, 0.0]).unwrap())
                .unwrap();
            manifests.push(
                db.manifest_store
                    .put_manifest(&ChunkManifest {
                        schema_version: crate::manifest::MANIFEST_SCHEMA_VERSION,
                        chunk_text: text,
                        start: 0,
                        end: 8,
                        embedding: Some(emb),
                        metadata: None,
                    })
                    .unwrap(),
            );
        }
        let commit = db
            .create_commit_at_head("main", "agent", "ties", manifests)
            .unwrap();
        let engine = Engine::new(db);
        let filter = SearchFilter::default();

        let first: Vec<Hash> = engine
            .search_hybrid_unrecorded(
                commit,
                Some("alpha beta"),
                Some(&[1.0, 0.0, 0.0]),
                10,
                &filter,
            )
            .unwrap()
            .iter()
            .map(|h| h.chunk_hash)
            .collect();
        assert_eq!(first.len(), 10);
        for _ in 0..25 {
            let again: Vec<Hash> = engine
                .search_hybrid_unrecorded(
                    commit,
                    Some("alpha beta"),
                    Some(&[1.0, 0.0, 0.0]),
                    10,
                    &filter,
                )
                .unwrap()
                .iter()
                .map(|h| h.chunk_hash)
                .collect();
            assert_eq!(first, again, "hybrid ranking is not reproducible");
        }
    }

    #[test]
    fn a_write_ends_on_a_flush_and_shares_it() {
        use crate::atomic::{Flush, take_trace};
        let (_tmp, db) = test_db();
        let engine = Engine::new(db);
        let flushes = |what: &str| {
            let trace = take_trace();
            assert!(trace.len() > 1, "{what} synced nothing: {trace:?}");
            assert_eq!(trace.last(), Some(&Flush::Full), "{what}");
            trace.iter().filter(|k| **k == Flush::Full).count()
        };
        let cut = || ChunkingSpec {
            method: "fixed".into(),
            chunk_size: 64,
            overlap: 0,
        };
        take_trace();
        engine.db().state_set_at_head("main", b"k", b"v").unwrap();
        assert_eq!(flushes("a state write"), 1);
        engine
            .sessions()
            .append("main", "s", None, b"a turn", None)
            .unwrap();
        assert_eq!(flushes("a session turn"), 1);
        let doc = engine
            .db()
            .manifest_store
            .put_doc_manifest_from_bytes_with_metadata(
                &engine.db().blob_store,
                "src".into(),
                b"stored and not yet committed",
                cut(),
                Some(1),
                None,
            )
            .unwrap();
        assert_eq!(flushes("a document's objects"), 1);
        engine
            .db()
            .create_commit_at_head("main", "t", "m", vec![])
            .unwrap();
        assert_eq!(flushes("a commit"), 1);
        // Once as the head moves, once for the index built after it.
        engine.commit("main", "t", "m", vec![doc]).unwrap();
        assert_eq!(flushes("an indexed commit"), 2);
        engine
            .put_document("main", "src", b"auditable content", cut(), None, "t")
            .unwrap();
        assert_eq!(flushes("a document"), 2);
        let search = || {
            let query = SearchQuery::Semantic("auditable");
            engine.search("main", None, query, 5, &SearchFilter::default(), None)
        };
        search().unwrap();
        assert_eq!(flushes("a search record"), 1);
        // Searches waiting on the record are answered when it returns.
        crate::atomic::batched(|| {
            search()?;
            assert_eq!(flushes("a search record inside a batch"), 1);
            Ok(())
        })
        .unwrap();
        assert_eq!(take_trace(), []);
    }

    #[test]
    fn query_audit_record_roundtrips() {
        let (_tmp, db) = test_db();
        let commit = commit_doc(&db, "main", b"auditable content", None);
        let engine = Engine::new(db);
        let hits = engine
            .search_semantic_unrecorded(commit, "auditable", 5, &SearchFilter::default())
            .unwrap();
        let h = engine
            .record_query(
                commit,
                "semantic",
                Some("auditable"),
                None,
                5,
                &SearchFilter::default(),
                Some("key:test"),
                &hits,
            )
            .unwrap();
        let manifest = engine.db().manifest_store.get_query_manifest(h).unwrap();
        assert_eq!(manifest.commit, commit);
        assert_eq!(manifest.hits.len(), hits.len());
        assert_eq!(manifest.principal.as_deref(), Some("key:test"));
    }

    #[test]
    fn search_returns_no_hits_when_its_record_fails() {
        let (_tmp, db) = test_db();
        let commit = commit_doc(&db, "main", b"auditable content", None);
        // A directory where the record ref belongs makes recording fail.
        fs::create_dir_all(db.root.join("refs/records/main/blocked")).unwrap();
        let engine = Engine::new(db);
        let f = SearchFilter::default();
        let hits = engine
            .search_semantic_unrecorded(commit, "auditable", 5, &f)
            .unwrap();
        assert!(!hits.is_empty());
        let served = engine.search(
            "main",
            None,
            SearchQuery::Semantic("auditable"),
            5,
            &f,
            None,
        );
        assert!(
            served.is_err(),
            "a search whose record failed returned hits"
        );
    }

    fn signed(mu: u8) -> Option<SignedSearch> {
        Some(SignedSearch {
            body: format!("request {mu}"),
            mu: vec![mu; 64],
            key_id: "client".into(),
            signature: Vec::new(),
        })
    }

    #[test]
    fn a_repeated_signed_request_is_refused_and_stores_nothing() {
        let (_tmp, db) = test_db();
        commit_doc(&db, "main", b"auditable content", None);
        let root = db.root.clone();
        let engine = Engine::new(db);
        let f = SearchFilter::default();
        let search = |engine: &Engine, mu: u8| {
            let query = SearchQuery::Semantic("auditable");
            engine.search_with_request("main", None, query, 5, &f, None, signed(mu))
        };
        let first = search(&engine, 1).unwrap().record;
        let db = engine.db();
        let stored = db.manifest_store.get_query_manifest(first).unwrap();
        let body = stored.request.unwrap().body;
        // Erased, so a repeat that stored its text again would show.
        let alone = db.blob_store.alone().unwrap();
        db.blob_store.shred(&[body], true, &alone).unwrap();
        drop(alone);
        let err = search(&engine, 1).unwrap_err().to_string();
        assert!(err.starts_with("bad request"), "{err}");
        assert_eq!(db.refs.record_get("main").unwrap(), Some(first));
        assert!(!db.blob_store.exists(body), "a refused repeat stored text");

        // One that starts later reads the records; one already running reads
        // what another added since.
        let late = Engine::open(&root).unwrap();
        assert!(search(&late, 1).is_err());
        search(&engine, 2).unwrap();
        assert!(search(&late, 2).is_err());
        search(&late, 3).unwrap();
        assert!(search(&engine, 3).is_err());
    }

    #[test]
    fn a_record_waiting_for_an_erasure_leaves_the_record_lock_free() {
        let (_tmp, db) = test_db();
        commit_doc(&db, "main", b"auditable content", None);
        let engine = Engine::new(db);
        let audit = engine.db().root.join(".audit.lock");
        // As an erasure holds it, for longer than a recorder waits for the record lock.
        let alone = engine.db().blob_store.alone().unwrap();
        std::thread::scope(|s| {
            let searched = s.spawn(|| {
                let (query, f) = (SearchQuery::Semantic("auditable"), SearchFilter::default());
                engine.search("main", None, query, 5, &f, None)
            });
            // Long enough for the search to reach its record.
            std::thread::sleep(Duration::from_millis(200));
            let free = crate::lock::flock_exclusive(&audit, Duration::ZERO).is_ok();
            drop(alone);
            searched.join().unwrap().unwrap();
            assert!(
                free,
                "a record waited for an erasure with the record lock held"
            );
        });
    }

    // The mutex a signed search on `main` takes after its lookup, before its record.
    fn after_lookup(engine: &Engine) -> Arc<Mutex<()>> {
        let mut heads = engine.reading_served.lock().unwrap();
        Arc::clone(heads.entry("main".into()).or_default())
    }

    #[test]
    fn an_erasure_waits_for_a_search_under_way_and_judges_its_record() {
        use crate::erasure::{EraseOptions, erase_subject};
        let (_tmp, db) = test_db();
        let alice = ChunkMetadata {
            subject: Some("alice".into()),
            ..Default::default()
        };
        commit_doc(&db, "main", b"alice likes hiking", Some(alice));
        let engine = Engine::new(db);
        let db = engine.db();
        let turn = db.root.join("blobs").join("erase.turn.lock");
        let one = after_lookup(&engine);
        let paused = one.lock().unwrap();
        let found = std::thread::scope(|s| {
            let searched = s.spawn(|| {
                let (query, f) = (SearchQuery::Semantic("hiking"), SearchFilter::default());
                engine.search_with_request("main", None, query, 5, &f, None, signed(1))
            });
            // The search holds the mutex's handle once its lookup is done.
            while Arc::strong_count(&one) < 3 && !searched.is_finished() {
                std::thread::sleep(Duration::from_millis(1));
            }
            let erased = s.spawn(|| {
                let opts = EraseOptions {
                    reason: "request",
                    requested_by: None,
                    signer: None,
                };
                erase_subject(&engine, "alice", opts)
            });
            // Until the erasure waits its turn, or has not waited at all.
            let waiting = || crate::lock::flock_shared(&turn, Duration::ZERO).is_err();
            while !waiting() && !erased.is_finished() {
                std::thread::sleep(Duration::from_millis(1));
            }
            drop(paused);
            let found = searched.join().unwrap().unwrap();
            erased.join().unwrap().unwrap();
            found
        });
        let record = db.manifest_store.get_query_manifest(found.record).unwrap();
        let about_alice = [record.query_text.unwrap(), record.request.unwrap().body];
        assert!(!db.blob_store.exists(found.hits[0].chunk_hash));
        assert!(
            about_alice.iter().all(|&b| !db.blob_store.exists(b)),
            "a search that returned alice's chunk kept its query past her erasure"
        );
    }

    #[test]
    fn a_record_joins_its_queue_with_the_erase_lock_shared() {
        let (_tmp, db) = test_db();
        let commit = commit_doc(&db, "main", b"auditable content", None);
        let engine = Arc::new(Engine::new(db));
        let turn = engine.db().root.join("blobs").join("erase.turn.lock");
        let one = after_lookup(&engine);
        let paused = one.lock().unwrap();
        let (done, ended) = std::sync::mpsc::channel();
        // A search under way, which shares the erase lock.
        let searched = {
            let engine = Arc::clone(&engine);
            std::thread::spawn(move || {
                let (query, f) = (SearchQuery::Semantic("auditable"), SearchFilter::default());
                let found = engine.search_with_request("main", None, query, 5, &f, None, signed(1));
                done.send(found.is_ok())
            })
        };
        while Arc::strong_count(&one) < 3 && !searched.is_finished() {
            std::thread::sleep(Duration::from_millis(1));
        }
        // An erasure, which waits for the search.
        let erasing = {
            let engine = Arc::clone(&engine);
            std::thread::spawn(move || drop(engine.db().blob_store.alone()))
        };
        while crate::lock::flock_shared(&turn, Duration::ZERO).is_ok() && !erasing.is_finished() {
            std::thread::sleep(Duration::from_millis(1));
        }
        // A record made by hand, which waits for the erasure.
        let by_hand = {
            let e = Arc::clone(&engine);
            std::thread::spawn(move || {
                let f = SearchFilter::default();
                e.record_query_at_head("main", commit, "semantic", None, None, 5, &f, None, &[])
            })
        };
        // Long enough for it to join the queue, were it not to wait first.
        std::thread::sleep(Duration::from_millis(200));
        drop(paused);
        // Not joined first: were the three waiting on each other, that would hang.
        let ended = ended.recv_timeout(Duration::from_secs(5));
        assert_eq!(
            ended,
            Ok(true),
            "a search waited for a record that waited for the erasure"
        );
        searched.join().unwrap().unwrap();
        erasing.join().unwrap();
        by_hand.join().unwrap().unwrap();
    }

    #[test]
    fn a_repeat_fails_alone_in_its_batch() {
        let (_tmp, db) = test_db();
        let commit = commit_doc(&db, "main", b"auditable content", None);
        let engine = Engine::new(db);
        let record = |request| recorder::Record {
            commit,
            mode: "semantic".into(),
            query_text: Some("auditable".into()),
            embedding: None,
            top_k: 5,
            filter: SearchFilter::default(),
            principal: None,
            hits: Vec::new(),
            request,
        };
        engine.commit_records("main", &[record(signed(1))]).unwrap();
        let batch = [
            record(signed(1)),
            record(None),
            record(signed(2)),
            record(signed(2)),
        ];
        let done = engine.commit_records("main", &batch).unwrap();
        let landed: Vec<bool> = done.iter().map(Result::is_ok).collect();
        assert_eq!(landed, [false, true, true, false]);
        let (tip, newest) = crate::audit::tip_record(engine.db(), "main")
            .unwrap()
            .unwrap();
        assert_eq!((Ok(tip), newest.seq), (done[2].clone(), 2));
    }
}
