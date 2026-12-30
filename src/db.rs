use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::atomic::cleanup_orphan_temps;
use crate::blob_store::BlobStore;
use crate::clock::now_unix;
use crate::commit::CommitStore;
use crate::encryption::{EncryptionConfig, EncryptionRuntime};
use crate::hash::Hash;
use crate::lock::flock_exclusive;
use crate::manifest::ManifestStore;
use crate::object_store::ObjectStore;
use crate::packstore::PACK_DIR;
use crate::refs::RefsStore;
use crate::state::StateStore;
use crate::wal::{Wal, WalRecoveryReport};

// The store's format: bumped whenever objects are laid out another way.
const DB_CONFIG_SCHEMA_VERSION: u32 = 7;
/// A loser re-runs `op` (a copy-on-write path rebuild) per attempt, so 16 was
/// reachable with two competing writers.
const DEFAULT_CAS_RETRIES: usize = 64;

const CAS_BACKOFF_BASE: Duration = Duration::from_micros(50);
/// Bounds total backoff across the budget at roughly a quarter second.
const CAS_BACKOFF_CAP: Duration = Duration::from_millis(8);

/// Jittered exponential backoff; without it contending writers retry in
/// lockstep and burn the whole budget without either making progress.
fn cas_backoff(attempt: usize) {
    let window = CAS_BACKOFF_BASE
        .saturating_mul(1u32 << attempt.min(6))
        .min(CAS_BACKOFF_CAP);
    let mut b = [0u8; 4];
    // A failed draw costs jitter, not correctness.
    let r = match getrandom::getrandom(&mut b) {
        Ok(()) => u32::from_le_bytes(b),
        Err(_) => std::process::id(),
    };
    let nanos = (r as u64) % (window.as_nanos() as u64).max(1);
    std::thread::sleep(Duration::from_nanos(nanos));
}

/// State key under which a commit records that it introduced `manifest`.
pub fn manifest_index_key(manifest: Hash) -> Vec<u8> {
    format!("{MANIFEST_INDEX_PREFIX}{manifest}").into_bytes()
}

pub const MANIFEST_INDEX_PREFIX: &str = "__manifests__/";
/// Numbered append-only lists in a head's state: `<list>/n` holds the length,
/// `<list>/<seq>` each entry, so a state proof of both shows nothing is missing.
pub const LOG_PREFIX: &str = "__log__/";

fn log_key(list: &str, seq: u64) -> Vec<u8> {
    format!("{LOG_PREFIX}{list}/{seq:016x}").into_bytes()
}

fn log_len_key(list: &str) -> Vec<u8> {
    format!("{LOG_PREFIX}{list}/n").into_bytes()
}

/// The manifest index backs chunk proofs and session records name blobs the
/// session API serves, so only commits and the session store write them.
fn reject_reserved<'a>(keys: impl IntoIterator<Item = &'a [u8]>) -> Result<()> {
    for key in keys {
        for prefix in [
            MANIFEST_INDEX_PREFIX,
            LOG_PREFIX,
            crate::session::SESSION_PREFIX,
        ] {
            if key.starts_with(prefix.as_bytes()) {
                return Err(anyhow::anyhow!("state keys under '{prefix}' are reserved"));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct Database {
    pub root: PathBuf,
    pub blob_store: BlobStore,
    pub object_store: ObjectStore,
    pub manifest_store: ManifestStore,
    pub state_store: StateStore,
    pub commit_store: CommitStore,
    pub refs: RefsStore,
    pub wal: Wal,
    pub config: Config,
}

/// Outcome of [`Database::repack`]: per-store consolidation totals.
#[derive(Debug, Clone, Copy, Default)]
pub struct RepackSummary {
    pub blobs: crate::packstore::RepackStats,
    pub objects: crate::packstore::RepackStats,
}

impl RepackSummary {
    pub fn packed_objects(&self) -> usize {
        self.blobs.packed_objects + self.objects.packed_objects
    }

    pub fn merged_packs(&self) -> usize {
        self.blobs.merged_packs + self.objects.merged_packs
    }

    pub fn pack_bytes(&self) -> u64 {
        self.blobs.pack_bytes + self.objects.pack_bytes
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Config {
    pub schema_version: u32,
    pub hashing: String,
    pub created_at: u64,
    pub verify_on_read: bool,
    #[serde(default)]
    pub compression: Option<String>,
    #[serde(default)]
    pub encryption: Option<EncryptionConfig>,
    /// "full" (default: flush per write), "barrier" (ordered, not flushed), or
    /// "os" (no sync). See `atomic::Durability`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durability: Option<String>,
    /// Minimum record age in seconds before session GC may remove it, even
    /// when expired. Set to the audit retention window of your framework
    /// (HIPAA: 6y, SEC 17a-4: 6y, EU AI Act high-risk: lifetime + 10y).
    /// Canonical history (commits, manifests, audit records) is never
    /// touched by session GC regardless of this setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_min_secs: Option<u64>,
    /// Hex ML-DSA-65 public key. When set, only erasures signed by it are
    /// accepted or count as the reason a blob is gone (`erasure set-key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erasure_key: Option<String>,
    /// Hex 32-byte database secret. Keys state-tree boundaries and blob salts
    /// (separate derived keys); replicas must share it (`db init --replica-of`).
    pub secret: String,
}

impl Database {
    /// Create an empty database at `path`: directories, config, and the empty
    /// state root.
    pub fn init(path: impl AsRef<Path>) -> Result<()> {
        let secret = hex::encode(crate::encryption::utils::random_bytes(32)?);
        Self::init_with_secret(path, &secret, None)
    }

    /// [`Self::init`] with a given secret and encryption config, for a replica
    /// of an existing database.
    pub fn init_with_secret(
        path: impl AsRef<Path>,
        secret: &str,
        encryption: Option<EncryptionConfig>,
    ) -> Result<()> {
        parse_secret(secret)?;
        let root = path.as_ref();
        fs::create_dir_all(root).with_context(|| format!("failed creating {}", root.display()))?;
        fs::create_dir_all(root.join("blobs"))?;
        fs::create_dir_all(root.join("objects"))?;
        fs::create_dir_all(root.join("refs").join("heads"))?;
        fs::create_dir_all(root.join("refs").join("states"))?;
        fs::create_dir_all(root.join("index"))?;
        fs::create_dir_all(root.join("wal"))?;
        fs::create_dir_all(root.join("meta"))?;

        let cfg_path = root.join("meta").join("config.json");
        // Two first starts at once must agree on one secret.
        let init_lock = flock_exclusive(
            root.join("meta").join("recovery.lock"),
            Duration::from_secs(10),
        )?;
        if !cfg_path.exists() {
            let cfg = Config {
                schema_version: DB_CONFIG_SCHEMA_VERSION,
                hashing: "blake3".into(),
                created_at: now_unix()?,
                verify_on_read: true,
                compression: None,
                encryption,
                durability: None,
                retention_min_secs: None,
                erasure_key: None,
                secret: secret.to_string(),
            };
            let bytes = serde_json::to_vec_pretty(&cfg)?;
            crate::atomic::write_atomic_private(&cfg_path, &bytes)?;
        }
        drop(init_lock);

        let db = Self::open(root)?;
        let _ = db.state_store.empty_root()?;
        Ok(())
    }

    /// Open an existing database: acquire the recovery lock, load and validate
    /// config, replay the ref WAL, and sweep orphan atomic-write temp files.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let root = path.as_ref().to_path_buf();
        let cfg_path = root.join("meta").join("config.json");
        if !cfg_path.exists() {
            return Err(anyhow::anyhow!(
                "database not initialized at {}",
                root.display()
            ));
        }

        let recovery_lock = flock_exclusive(
            root.join("meta").join("recovery.lock"),
            Duration::from_secs(10),
        )?;

        let mut config = load_config(&cfg_path)?;
        // Generate the `master_salt` the first time an encryption-enabled
        // config is opened. Persisted before the runtime is built so the
        // very first encrypted write can decrypt on next open.
        let mut config_dirty = false;
        if let Some(enc) = config.encryption.as_mut()
            && enc.enabled
            && crate::encryption::ensure_master_salt(enc)?
        {
            config_dirty = true;
        }
        if config_dirty {
            let bytes = serde_json::to_vec_pretty(&config)?;
            crate::atomic::write_atomic_private(&cfg_path, &bytes)?;
        }

        match config.durability.as_deref() {
            None | Some("full") => crate::atomic::set_durability(crate::atomic::Durability::Full),
            Some("barrier") => crate::atomic::set_durability(crate::atomic::Durability::Barrier),
            Some("os") => crate::atomic::set_durability(crate::atomic::Durability::Os),
            Some(other) => {
                return Err(anyhow::anyhow!(
                    "unknown durability '{other}' (expected \"full\", \"barrier\", or \"os\")"
                ));
            }
        }

        let encryption = build_encryption_runtime(&config)?;
        let compress = config.compression.as_deref() == Some("zstd");
        let secret = parse_secret(&config.secret)?;
        let blob_store = BlobStore::with_runtime_options(
            root.join("blobs"),
            config.verify_on_read,
            compress,
            encryption.clone(),
            secret,
        );
        let object_store =
            ObjectStore::with_runtime_options(root.join("objects"), compress, encryption.clone());
        let wal = Wal::new(root.join("wal"));
        let refs = RefsStore::new(root.join("refs"), wal.clone());
        let state_store = StateStore::new(
            object_store.clone(),
            blob_store.clone(),
            secret.derive("neleus-db state boundary", b"").0,
        );
        let manifest_store = ManifestStore::new(object_store.clone());
        let commit_store = CommitStore::new(object_store.clone());

        blob_store.ensure_dir()?;
        object_store.ensure_dir()?;
        wal.ensure_dir()?;
        refs.ensure_dirs()?;

        let _report: WalRecoveryReport = wal.recover_refs(refs.root())?;

        // Remove orphan atomic-write temp files left by dead processes.
        // Recursive under refs (`feature/foo` namespaces create
        // subdirectories). Live PIDs (peers writing now, or our own) are
        // skipped. A dead writer's temp pack is overwritten first: it may be
        // one an erasure was retiring.
        for cas in ["blobs", "objects"] {
            crate::packstore::clear_temps(&root.join(cas).join(PACK_DIR))?;
        }
        let _ = cleanup_orphan_temps(&root.join("refs").join("heads"), true)?;
        let _ = cleanup_orphan_temps(&root.join("refs").join("states"), true)?;
        let _ = cleanup_orphan_temps(&root.join("refs").join("checkpoints"), true)?;
        let _ = cleanup_orphan_temps(&root.join("meta"), false)?;

        let db = Self {
            root,
            blob_store,
            object_store,
            manifest_store,
            state_store,
            commit_store,
            refs,
            wal,
            config,
        };
        // Outside the recovery lock: it may rebuild the index.
        drop(recovery_lock);
        crate::erasure::finish(&db).context("finishing an erasure that was interrupted")?;
        Ok(db)
    }

    pub fn resolve_state_root(&self, head: &str) -> Result<Hash> {
        if let Some(staged) = self.refs.state_get(head)? {
            return Ok(staged);
        }

        if let Some(commit_hash) = self.refs.head_get(head)? {
            let commit = self.commit_store.get_commit(commit_hash)?;
            return Ok(commit.state_root);
        }

        self.state_store.empty_root()
    }

    /// Set `key` to `value` in the head's staged state, returning the new state
    /// root. Retries under concurrent contention.
    pub fn state_set_at_head(&self, head: &str, key: &[u8], value: &[u8]) -> Result<Hash> {
        reject_reserved([key])?;
        self.apply_state_update_with_cas(head, |base_root| {
            self.state_store.for_head(head).set(base_root, key, value)
        })
    }

    pub fn state_del_at_head(&self, head: &str, key: &[u8]) -> Result<Hash> {
        reject_reserved([key])?;
        self.apply_state_update_with_cas(head, |base_root| self.state_store.del(base_root, key))
    }

    pub fn state_compact_at_head(&self, head: &str) -> Result<Hash> {
        self.apply_state_update_with_cas(head, |base_root| self.state_store.compact(base_root))
    }

    pub fn state_set_many_at_head(&self, head: &str, pairs: &[(&[u8], &[u8])]) -> Result<Hash> {
        reject_reserved(pairs.iter().map(|(k, _)| *k))?;
        self.apply_state_update_with_cas(head, |base_root| {
            self.state_store.for_head(head).set_many(base_root, pairs)
        })
    }

    /// Mixed sets/deletes in one new state version (see [`StateStore::write_many`]).
    pub fn state_write_many_at_head(
        &self,
        head: &str,
        ops: &[(&[u8], Option<&[u8]>)],
    ) -> Result<Hash> {
        reject_reserved(ops.iter().map(|(k, _)| *k))?;
        self.apply_state_update_with_cas(head, |base_root| {
            self.state_store.for_head(head).write_many(base_root, ops)
        })
    }

    pub fn state_del_many_at_head(&self, head: &str, keys: &[&[u8]]) -> Result<Hash> {
        reject_reserved(keys.iter().copied())?;
        self.apply_state_update_with_cas(head, |base_root| {
            self.state_store.del_many(base_root, keys)
        })
    }

    /// Store a manifest with `put` and list it as staged for `head`, for a
    /// commit to name later. One write: an erasure sees both or neither.
    pub fn stage_manifest(&self, head: &str, put: impl FnOnce() -> Result<Hash>) -> Result<Hash> {
        self.blob_store.writing(|| {
            let manifest = put()?;
            self.refs.stage(manifest, head)?;
            Ok(manifest)
        })
    }

    /// Run `write` on this thread as one write: the objects it stores go into
    /// one pack per store, and one flush ends it. Not all-or-nothing: what a
    /// failed one stored stays, unnamed. An erasure waits until it returns;
    /// an erasure, a prune or a key rotation inside it is refused.
    pub fn batch<T>(&self, write: impl FnOnce() -> Result<T>) -> Result<T> {
        self.blob_store.writing(write)
    }

    /// Commit `manifests` onto `head`, advancing the head ref. Fails loudly
    /// rather than silently rolling back a concurrent staged write. Each
    /// manifest is also indexed in the commit's state under
    /// [`manifest_index_key`], so a chunk proof is one state path, not a walk
    /// of every commit since the chunk was written.
    pub fn create_commit_at_head(
        &self,
        head: &str,
        author: &str,
        message: &str,
        manifests: Vec<Hash>,
    ) -> Result<Hash> {
        // Runs, labels and datasets are numbered as they are committed.
        let now = crate::clock::now_unix()?;
        let mut logged: Vec<(Hash, Vec<String>)> = Vec::new();
        for m in &manifests {
            if let Ok(bytes) = self
                .object_store
                .get_typed_bytes(crate::manifest::MANIFEST_TAG, *m)
            {
                let lists = crate::runs::lists_for(self, head, *m, &bytes)?;
                if !lists.is_empty() && !logged.iter().any(|(h, _)| h == m) {
                    logged.push((*m, lists));
                }
            }
        }
        crate::atomic::batched(|| {
            // One this batch did not store may be on the staged list: kept
            // by every prune whose cutoff came no later than its listing.
            let mut listed = Vec::new();
            for m in &manifests {
                if !self.object_store.cas().staged_here(*m)
                    && let Some(at) = self.refs.staged_at(*m)?
                {
                    crate::atomic::exposed_at(at + crate::cas::REUSE_AGE, &self.root.join("meta"));
                    listed.push(*m);
                }
            }
            let commit = self.commit_logged(head, author, message, manifests, &logged, now)?;
            for m in listed {
                // The commit stands; a prune drops a listing left behind.
                let _ = self.refs.unstage(m);
            }
            Ok(commit)
        })
    }

    pub fn log_len(&self, root: Hash, list: &str) -> Result<u64> {
        match self.state_store.get(root, &log_len_key(list))? {
            None => Ok(0),
            Some(b) => Ok(u64::from_be_bytes(b.as_slice().try_into().map_err(
                |_| anyhow::anyhow!("list '{list}' has a malformed length"),
            )?)),
        }
    }

    pub fn log_get(&self, root: Hash, list: &str, seq: u64) -> Result<Option<Vec<u8>>> {
        self.state_store.get(root, &log_key(list, seq))
    }

    /// State keys proving entry `seq` of `list` and the list's length.
    pub fn log_proof_keys(list: &str, seq: u64) -> (Vec<u8>, Vec<u8>) {
        (log_key(list, seq), log_len_key(list))
    }

    fn commit_logged(
        &self,
        head: &str,
        author: &str,
        message: &str,
        manifests: Vec<Hash>,
        logged: &[(Hash, Vec<String>)],
        now: u64,
    ) -> Result<Hash> {
        crate::atomic::batched(|| {
            // Ahead of the commit lock: this may wait for a prune to end.
            crate::atomic::in_time()?;
            let commit = self.commit_unflushed(head, author, message, manifests, logged, now)?;
            // The head has moved and is read at once, whatever batch the caller is in.
            crate::atomic::flush()?;
            Ok(commit)
        })
    }

    fn commit_unflushed(
        &self,
        head: &str,
        author: &str,
        message: &str,
        manifests: Vec<Hash>,
        logged: &[(Hash, Vec<String>)],
        now: u64,
    ) -> Result<Hash> {
        // A commit is two ref writes; another process between them would see
        // the state ref ahead of the head and take it for a staged write.
        let _commit_lock = flock_exclusive(
            self.root.join("meta").join("commit.lock"),
            Duration::from_secs(10),
        )?;
        for attempt in 0..DEFAULT_CAS_RETRIES {
            let parent = self.refs.head_get(head)?;
            let parents = parent.into_iter().collect::<Vec<_>>();

            // Capture the staged state ref so we can detect a concurrent
            // staged write between this snapshot and the ref-sync CAS below.
            // Derive `state_root` from the same snapshot rather than calling
            // `resolve_state_root` (which would re-read the ref and could
            // observe a peer's write, producing a spurious mismatch later).
            let staged_before = self.refs.state_get(head)?;
            let base_root = match staged_before {
                Some(s) => s,
                None => match parent {
                    Some(commit_hash) => self.commit_store.get_commit(commit_hash)?.state_root,
                    None => self.state_store.empty_root()?,
                },
            };
            let mut writes: Vec<(Vec<u8>, Vec<u8>)> = manifests
                .iter()
                .map(|m| (manifest_index_key(*m), Vec::new()))
                .collect();
            // Lengths come from the root this commit builds on, so two
            // writers cannot mint the same number. Each list maps to its next
            // number and the time of its newest entry.
            let mut tails: std::collections::BTreeMap<&str, (u64, u64)> = Default::default();
            for (manifest, lists) in logged {
                // A manifest the head already holds keeps its first number.
                if self
                    .state_store
                    .get(base_root, &manifest_index_key(*manifest))?
                    .is_some()
                {
                    continue;
                }
                for list in lists {
                    let tail = match tails.get_mut(list.as_str()) {
                        Some(t) => t,
                        None => {
                            let n = self.log_len(base_root, list)?;
                            let last = match n.checked_sub(1) {
                                Some(i) => match self.log_get(base_root, list, i)? {
                                    Some(e) => crate::runs::parse_entry(&e)?.1,
                                    None => 0,
                                },
                                None => 0,
                            };
                            tails.entry(list).or_insert((n, last))
                        }
                    };
                    // Times never go back along a list, whatever the clock does.
                    tail.1 = tail.1.max(now);
                    writes.push((log_key(list, tail.0), crate::runs::entry(*manifest, tail.1)));
                    tail.0 += 1;
                }
            }
            for (list, (n, _)) in tails {
                writes.push((log_len_key(list), n.to_be_bytes().to_vec()));
            }
            let state_root = if writes.is_empty() {
                base_root
            } else {
                let pairs: Vec<(&[u8], &[u8])> = writes
                    .iter()
                    .map(|(k, v)| (k.as_slice(), v.as_slice()))
                    .collect();
                self.state_store
                    .for_head(head)
                    .set_many(base_root, &pairs)?
            };
            let candidate = self.commit_store.create_commit(
                parents,
                state_root,
                manifests.clone(),
                author.to_string(),
                message.to_string(),
            )?;

            if !self
                .refs
                .state_compare_and_set(head, staged_before, state_root)?
            {
                // A staged write landed since the snapshot. Commits hold the
                // lock, so the next pass builds on it and overwrites nothing.
                cas_backoff(attempt);
                continue;
            }

            if self.refs.head_compare_and_set(head, parent, candidate)? {
                return Ok(candidate);
            }
            cas_backoff(attempt);
            // Head moved after we synced state. State ref now equals `state_root`,
            // so the next iteration's `staged_before` will be `Some(state_root)`
            // and the resolve will agree, making the next state CAS a no-op.
        }

        Err(anyhow::anyhow!(
            "concurrent update contention while creating commit for '{}'",
            head
        ))
    }

    fn resolve_base_root_for_state_update(
        &self,
        head: &str,
        expected_state: Option<Hash>,
    ) -> Result<Hash> {
        if let Some(root) = expected_state {
            return Ok(root);
        }

        if let Some(commit_hash) = self.refs.head_get(head)? {
            let commit = self.commit_store.get_commit(commit_hash)?;
            return Ok(commit.state_root);
        }

        self.state_store.empty_root()
    }

    pub(crate) fn apply_state_update_with_cas<F>(&self, head: &str, mut op: F) -> Result<Hash>
    where
        F: FnMut(Hash) -> Result<Hash>,
    {
        crate::atomic::batched(|| {
            for attempt in 0..DEFAULT_CAS_RETRIES {
                let expected_state = self.refs.state_get(head)?;
                let base_root = self.resolve_base_root_for_state_update(head, expected_state)?;
                let new_root = op(base_root)?;
                if self
                    .refs
                    .state_compare_and_set(head, expected_state, new_root)?
                {
                    return Ok(new_root);
                }
                cas_backoff(attempt);
            }

            Err(anyhow::anyhow!(
                "concurrent state update contention on head '{}', retry command",
                head
            ))
        })
    }

    /// Re-encrypt all blobs and objects with a new password.
    ///
    /// Holds an exclusive `meta/rotation.lock` while running, so a second
    /// rotation cannot race this one. Per file, decryption is attempted
    /// first with the OLD runtime: success → re-encrypt with the new. If
    /// old-key decrypt fails, the new runtime is tried; success means the
    /// file was already rotated in a previous interrupted run, so it's left
    /// alone. If both fail, the file is genuinely corrupt and the rotation
    /// aborts rather than silently skipping the failure.
    ///
    /// **Caller responsibility:** other `Database` handles opened before
    /// this call hold an `EncryptionRuntime` derived from the *old* master
    /// key. After rotation completes those handles can no longer decrypt
    /// anything on disk and must be dropped; reopen with the new password.
    /// File operations remain atomic during rotation, but cross-instance
    /// coherence is not provided.
    ///
    /// Returns the number of files re-encrypted under the new key (i.e.,
    /// excludes already-rotated files).
    pub fn rotate_encryption_key(&self, new_password: &str) -> Result<usize> {
        crate::atomic::outside("a key rotation")?;
        let enc_config = self
            .config
            .encryption
            .as_ref()
            .filter(|e| e.enabled)
            .ok_or_else(|| anyhow::anyhow!("encryption is not enabled; nothing to rotate"))?;

        if new_password.is_empty() {
            return Err(anyhow::anyhow!("new password cannot be empty"));
        }

        let old_runtime = self.encryption_runtime().ok_or_else(|| {
            anyhow::anyhow!(
                "rotate_encryption_key needs the current runtime; \
                     set NELEUS_DB_ENCRYPTION_PASSWORD"
            )
        })?;

        let new_runtime = Arc::new(EncryptionRuntime::from_config(
            enc_config.clone(),
            new_password.to_string(),
        )?);

        // Serialize concurrent rotations and block any reader that takes the
        // same lock. (Regular reads do not take this lock today, so this
        // primarily protects against two rotations racing.)
        let _rotation_lock = flock_exclusive(
            self.root.join("meta").join("rotation.lock"),
            Duration::from_secs(30),
        )?;
        // Rotation rewrites packs, as gc, erasure and merging do.
        let _maintenance = flock_exclusive(
            self.root.join("meta").join("maintenance.lock"),
            Duration::from_secs(30),
        )?;

        let mut count = 0usize;
        for dir in [self.root.join("blobs"), self.root.join("objects")] {
            count += crate::packstore::rewrite_packs_mapping(&dir, &|hash, raw| {
                reencrypt_bytes(raw, hash, &old_runtime, &new_runtime)
                    .with_context(|| format!("rotation aborted: {hash}"))
            })?;
        }
        self.blob_store.reload()?;
        self.object_store.reload()?;

        // The index is ciphertext under the old key: drop it, the next search
        // rebuilds it under the new one.
        for sub in ["heads", "segments"] {
            let dir = self.root.join("index").join(sub);
            if dir.exists() {
                fs::remove_dir_all(&dir)?;
            }
        }

        // Persist the config (algorithm/iterations unchanged; master_salt is
        // long-lived and must not be rotated together with the password —
        // otherwise old ciphertext on disk becomes unreadable).
        let cfg_path = self.root.join("meta").join("config.json");
        let bytes = serde_json::to_vec_pretty(&self.config)?;
        crate::atomic::write_atomic_private(&cfg_path, &bytes)?;

        Ok(count)
    }

    /// Merge the packs of `blobs/` and of `objects/` into one each, keeping one
    /// copy of every object. Crash-safe (the merged pack is flushed before any
    /// is removed) and held under `meta/maintenance.lock`, as every pack
    /// rewrite is.
    pub fn repack(&self) -> Result<RepackSummary> {
        let _lock = flock_exclusive(
            self.root.join("meta").join("maintenance.lock"),
            Duration::from_secs(30),
        )?;
        let blobs = crate::packstore::merge(&self.root.join("blobs"), true)?;
        let objects = crate::packstore::merge(&self.root.join("objects"), true)?;
        self.blob_store.reload()?;
        self.object_store.reload()?;
        Ok(RepackSummary { blobs, objects })
    }

    /// Report packs whose index cannot be read; with `apply`, rebuild each
    /// from the objects still whole in it. Takes the folder, not an open
    /// database: one with an erasure to finish does not open while the pack
    /// that erasure must rewrite is damaged.
    pub fn repair(root: &Path, apply: bool) -> Result<Vec<crate::packstore::Damage>> {
        check_format(root)?;
        let _lock = flock_exclusive(
            root.join("meta").join("maintenance.lock"),
            Duration::from_secs(30),
        )?;
        let mut found = crate::packstore::repair(&root.join("blobs"), apply)?;
        found.extend(crate::packstore::repair(&root.join("objects"), apply)?);
        Ok(found)
    }

    pub fn encryption_runtime(&self) -> Option<Arc<EncryptionRuntime>> {
        // Re-derive from stored config + env var (same as Database::open).
        let enc = self.config.encryption.as_ref().filter(|e| e.enabled)?;
        let password = std::env::var("NELEUS_DB_ENCRYPTION_PASSWORD").ok()?;
        EncryptionRuntime::from_config(enc.clone(), password)
            .ok()
            .map(Arc::new)
    }
}

pub fn init(path: impl AsRef<Path>) -> Result<()> {
    Database::init(path)
}

/// Refuse the database at `path` if another build's format, without opening it.
pub fn check_format(path: impl AsRef<Path>) -> Result<()> {
    load_config(&path.as_ref().join("meta").join("config.json")).map(|_| ())
}

/// The durability mode the database at `path` opens with.
pub fn durability(path: impl AsRef<Path>) -> Result<String> {
    let config = load_config(&path.as_ref().join("meta").join("config.json"))?;
    Ok(config.durability.unwrap_or_else(|| "full".into()))
}

/// Save the durability mode for the next open; a running process keeps its own.
pub fn set_durability(path: impl AsRef<Path>, mode: &str) -> Result<()> {
    if !matches!(mode, "full" | "barrier" | "os") {
        return Err(anyhow::anyhow!(
            "unknown durability '{mode}' (expected \"full\", \"barrier\", or \"os\")"
        ));
    }
    let meta = path.as_ref().join("meta");
    if !meta.join("config.json").exists() {
        return Err(anyhow::anyhow!(
            "database not initialized at {}",
            path.as_ref().display()
        ));
    }
    // An open may be writing the config's master salt.
    let _recovery_lock = flock_exclusive(meta.join("recovery.lock"), Duration::from_secs(10))?;
    let mut config = load_config(&meta.join("config.json"))?;
    config.durability = Some(mode.to_string());
    let bytes = serde_json::to_vec_pretty(&config)?;
    crate::atomic::write_atomic_private(&meta.join("config.json"), &bytes)
}

pub fn open(path: impl AsRef<Path>) -> Result<Database> {
    Database::open(path)
}

fn load_config(cfg_path: &Path) -> Result<Config> {
    let raw = fs::read(cfg_path)
        .with_context(|| format!("failed to read config {}", cfg_path.display()))?;
    let cfg: Config = serde_json::from_slice(&raw)
        .with_context(|| format!("failed to parse config {}", cfg_path.display()))?;
    if cfg.schema_version != DB_CONFIG_SCHEMA_VERSION {
        let other = if cfg.schema_version < DB_CONFIG_SCHEMA_VERSION {
            "an older"
        } else {
            "a newer"
        };
        return Err(anyhow::anyhow!(
            "{} was written by {other} build of neleus-db: its store is format {} and this build reads format {}",
            cfg_path.display(),
            cfg.schema_version,
            DB_CONFIG_SCHEMA_VERSION
        ));
    }
    Ok(cfg)
}

fn parse_secret(hex_key: &str) -> Result<crate::hash::Key> {
    hex::decode(hex_key)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .map(crate::hash::Key)
        .ok_or_else(|| anyhow::anyhow!("config secret must be 64 hex characters"))
}

fn build_encryption_runtime(config: &Config) -> Result<Option<Arc<EncryptionRuntime>>> {
    let Some(enc) = &config.encryption else {
        return Ok(None);
    };
    if !enc.enabled {
        return Ok(None);
    }

    let password = std::env::var("NELEUS_DB_ENCRYPTION_PASSWORD").with_context(
        || "encryption is enabled in config but NELEUS_DB_ENCRYPTION_PASSWORD is not set",
    )?;
    let runtime = EncryptionRuntime::from_config(enc.clone(), password)?;
    Ok(Some(Arc::new(runtime)))
}

/// `None` when `raw` already reads under the new key (an interrupted run).
fn reencrypt_bytes(
    raw: &[u8],
    hash: Hash,
    old_runtime: &EncryptionRuntime,
    new_runtime: &EncryptionRuntime,
) -> Result<Option<Vec<u8>>> {
    let plaintext = match old_runtime.decrypt(raw, hash.as_bytes()) {
        Ok(p) => p,
        Err(_) if new_runtime.decrypt(raw, hash.as_bytes()).is_ok() => return Ok(None),
        Err(_) => {
            return Err(anyhow::anyhow!(
                "{hash} decrypts with neither old nor new key (likely corrupted)"
            ));
        }
    };
    Ok(Some(new_runtime.encrypt(&plaintext, hash.as_bytes())?))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;
    use crate::hash::hash_blob;
    use crate::wal::{WalEntry, WalOp, WalPayload};

    #[test]
    fn init_creates_expected_layout() {
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        Database::init(&db_root).unwrap();

        assert!(db_root.join("blobs").exists());
        assert!(db_root.join("objects").exists());
        assert!(db_root.join("refs").join("heads").exists());
        assert!(db_root.join("index").exists());
        assert!(db_root.join("wal").exists());
        assert!(db_root.join("meta").join("config.json").exists());
    }

    #[test]
    fn manifest_index_keys_are_reserved() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let db = Database::open(&root).unwrap();
        let key = format!("{MANIFEST_INDEX_PREFIX}forged").into_bytes();
        assert!(db.state_set_at_head("main", &key, b"").is_err());
        assert!(db.state_del_at_head("main", &key).is_err());
        assert!(db.state_set_many_at_head("main", &[(&key, b"")]).is_err());
        assert!(
            db.state_write_many_at_head("main", &[(&key, None)])
                .is_err()
        );
        assert!(db.state_del_many_at_head("main", &[&key]).is_err());
        assert!(db.state_set_at_head("main", b"ok", b"v").is_ok());
    }

    #[test]
    fn open_after_init_works() {
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        Database::init(&db_root).unwrap();
        let db = Database::open(&db_root).unwrap();
        assert_eq!(db.root, db_root);
    }

    #[test]
    fn open_fails_without_init() {
        let tmp = TempDir::new().unwrap();
        assert!(Database::open(tmp.path()).is_err());
    }

    #[test]
    fn init_is_idempotent() {
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        Database::init(&db_root).unwrap();
        Database::init(&db_root).unwrap();
        assert!(db_root.join("meta").join("config.json").exists());
    }

    #[test]
    fn config_is_valid_json() {
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        Database::init(&db_root).unwrap();

        let raw = fs::read(db_root.join("meta").join("config.json")).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["hashing"], "blake3");
        assert_eq!(v["schema_version"], DB_CONFIG_SCHEMA_VERSION);
    }

    #[test]
    fn a_database_written_by_an_older_format_is_rejected_at_open() {
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        Database::init(&db_root).unwrap();

        // An older store lays its objects out another way; without this gate the DB
        // opens clean and dies on the first read with an unactionable error.
        let cfg_path = db_root.join("meta").join("config.json");
        let stamp = |version: u32| {
            let mut v: serde_json::Value =
                serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
            v["schema_version"] = serde_json::json!(version);
            fs::write(&cfg_path, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
            Database::open(&db_root).unwrap_err().to_string()
        };
        let older = stamp(DB_CONFIG_SCHEMA_VERSION - 1);
        assert!(older.contains("an older build"), "{older}");
        let newer = stamp(DB_CONFIG_SCHEMA_VERSION + 1);
        assert!(newer.contains("a newer build"), "{newer}");
    }

    #[test]
    fn interrupted_temp_write_does_not_corrupt_refs() {
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        Database::init(&db_root).unwrap();

        let db = Database::open(&db_root).unwrap();
        let stable = hash_blob(b"stable-commit");
        db.refs.head_set("main", stable).unwrap();

        let tmp_ref = db_root
            .join("refs")
            .join("heads")
            .join(".main.tmp-crash-simulated");
        fs::write(&tmp_ref, format!("{}\n", hash_blob(b"partial-commit"))).unwrap();

        let reopened = Database::open(&db_root).unwrap();
        let head = reopened.refs.head_get("main").unwrap();
        assert_eq!(head, Some(stable));
    }

    #[test]
    fn wal_recovery_replays_pending_ref_update() {
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        Database::init(&db_root).unwrap();

        let wal = Wal::new(db_root.join("wal"));
        let hash = hash_blob(b"recovered-commit");
        let entry = WalEntry {
            schema_version: 1,
            op: WalOp::RefHeadSet,
            payload: WalPayload::RefUpdate {
                name: "main".into(),
                hash,
                expected: None,
            },
        };
        let _p = wal.begin_entry(&entry).unwrap();

        let db = Database::open(&db_root).unwrap();
        assert_eq!(db.refs.head_get("main").unwrap(), Some(hash));
        assert!(db.wal.pending().unwrap().is_empty());
    }

    #[test]
    fn wal_recovery_rolls_back_bad_entries() {
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        Database::init(&db_root).unwrap();

        fs::write(db_root.join("wal").join("bad.wal"), b"not-cbor").unwrap();
        let db = Database::open(&db_root).unwrap();
        assert!(db.wal.pending().unwrap().is_empty());
    }

    #[test]
    fn high_level_state_set_and_get_work() {
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        Database::init(&db_root).unwrap();
        let db = Database::open(&db_root).unwrap();

        let root = db.state_set_at_head("main", b"k", b"v").unwrap();
        let read_root = db.resolve_state_root("main").unwrap();
        assert_eq!(root, read_root);
        assert_eq!(db.state_store.get(root, b"k").unwrap(), Some(b"v".to_vec()));
    }

    /// Regression for issue #4: orphan temp files under a nested ref
    /// namespace (e.g. `refs/heads/feature/`) must be cleaned up by
    /// `Database::open`. Previously the walk under refs/ wasn't recursive,
    /// so disk leaked once `feature/foo`-style names were allowed.
    #[test]
    fn open_cleans_orphan_temp_under_nested_ref_namespace() {
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        Database::init(&db_root).unwrap();

        let nested_dir = db_root.join("refs").join("heads").join("feature");
        fs::create_dir_all(&nested_dir).unwrap();
        let orphan = nested_dir.join(format!(".foo.tmp-{}-1-0", i32::MAX as u32));
        fs::write(&orphan, b"partial").unwrap();
        assert!(orphan.exists());

        let _db = Database::open(&db_root).unwrap();
        assert!(!orphan.exists(), "nested orphan temp survived open");
    }

    #[test]
    fn open_cleans_orphan_temp_in_a_pack_dir() {
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        Database::init(&db_root).unwrap();

        let pack_dir = db_root.join("blobs").join(PACK_DIR);
        fs::create_dir_all(&pack_dir).unwrap();
        let orphan = pack_dir.join(format!(".pack.tmp-{}-1-0", i32::MAX as u32));
        fs::write(&orphan, b"partial").unwrap();

        let _db = Database::open(&db_root).unwrap();
        assert!(!orphan.exists());
    }

    #[test]
    fn high_level_commit_updates_head() {
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        Database::init(&db_root).unwrap();
        let db = Database::open(&db_root).unwrap();

        let _ = db.state_set_at_head("main", b"k", b"v").unwrap();
        let commit = db
            .create_commit_at_head("main", "agent", "m1", vec![])
            .unwrap();
        assert_eq!(db.refs.head_get("main").unwrap(), Some(commit));
    }

    #[test]
    fn commit_preserves_latest_staged_state_sequential() {
        // Baseline: after staging v1 then v2, a commit must capture v2 — never
        // a previously-observed staged value.
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        Database::init(&db_root).unwrap();
        let db = Database::open(&db_root).unwrap();

        let s1 = db.state_set_at_head("main", b"k", b"v1").unwrap();
        let s2 = db.state_set_at_head("main", b"k", b"v2").unwrap();
        assert_ne!(s1, s2);

        let commit = db
            .create_commit_at_head("main", "agent", "m", vec![])
            .unwrap();

        assert_eq!(db.refs.state_get("main").unwrap(), Some(s2));
        let c = db.commit_store.get_commit(commit).unwrap();
        assert_eq!(c.state_root, s2);
        assert_eq!(
            db.state_store.get(c.state_root, b"k").unwrap(),
            Some(b"v2".to_vec())
        );
    }

    #[test]
    fn concurrent_staged_writes_never_silently_rolled_back() {
        // Regression for issue #2: a commit must not silently roll back staged
        // state. We run a writer that monotonically increases the stored value
        // and a committer that races against it, while a watcher samples the
        // state ref and flags any backwards movement. With the bug, the commit
        // path would CAS the state ref to a stale value, which the watcher
        // would observe as a decrease.
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        Database::init(&db_root).unwrap();
        let db = Arc::new(Database::open(&db_root).unwrap());

        let _ = db.state_set_at_head("main", b"k", b"0").unwrap();
        let _ = db
            .create_commit_at_head("main", "init", "init", vec![])
            .unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let writer_db = Arc::clone(&db);
        let writer_stop = Arc::clone(&stop);
        let writer = std::thread::spawn(move || {
            for i in 1..=150u32 {
                if writer_stop.load(Ordering::Relaxed) {
                    break;
                }
                let v = i.to_string();
                let _ = writer_db.state_set_at_head("main", b"k", v.as_bytes());
            }
        });

        let watcher_db = Arc::clone(&db);
        let watcher_stop = Arc::clone(&stop);
        let watcher = std::thread::spawn(move || {
            let mut last_seen: Option<u32> = None;
            let mut violations: Vec<(u32, u32)> = Vec::new();
            while !watcher_stop.load(Ordering::Relaxed) {
                let n = match watcher_db.refs.state_get("main") {
                    Ok(Some(root)) => match watcher_db.state_store.get(root, b"k") {
                        Ok(Some(val)) => std::str::from_utf8(&val)
                            .ok()
                            .and_then(|s| s.parse::<u32>().ok()),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(n) = n {
                    if let Some(prev) = last_seen
                        && n < prev
                    {
                        violations.push((prev, n));
                    }
                    last_seen = Some(n);
                }
            }
            violations
        });

        for _ in 0..150 {
            let _ = db.create_commit_at_head("main", "agent", "m", vec![]);
        }
        stop.store(true, Ordering::Relaxed);
        writer.join().unwrap();
        let violations = watcher.join().unwrap();

        assert!(
            violations.is_empty(),
            "state ref moved backwards (rollback bug): {:?}",
            violations
        );
    }

    // ---------- Issue #3: encryption rebuild ----------

    /// Serialize encryption tests that touch the global
    /// `NELEUS_DB_ENCRYPTION_PASSWORD` env var. Cargo runs tests in parallel
    /// by default and `std::env::set_var` is process-global.
    fn encryption_test_lock() -> std::sync::MutexGuard<'static, ()> {
        static M: std::sync::Mutex<()> = std::sync::Mutex::new(());
        M.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Build an encrypted DB from scratch: write an encryption-enabled config
    /// *before* the first open, so every object the DB writes (including the
    /// empty state root materialized by init) is encrypted under `password`.
    /// Returns the open Database; caller holds the encryption_test_lock for
    /// the duration.
    fn init_encrypted_db(path: &Path, password: &str) -> Database {
        use crate::encryption::EncryptionConfig;

        fs::create_dir_all(path.join("blobs")).unwrap();
        fs::create_dir_all(path.join("objects")).unwrap();
        fs::create_dir_all(path.join("refs").join("heads")).unwrap();
        fs::create_dir_all(path.join("refs").join("states")).unwrap();
        fs::create_dir_all(path.join("index")).unwrap();
        fs::create_dir_all(path.join("wal")).unwrap();
        fs::create_dir_all(path.join("meta")).unwrap();

        let cfg = Config {
            schema_version: DB_CONFIG_SCHEMA_VERSION,
            hashing: "blake3".into(),
            created_at: 0,
            verify_on_read: false,
            compression: None,
            encryption: Some(EncryptionConfig {
                enabled: true,
                algorithm: "aes-256-gcm".into(),
                ..EncryptionConfig::default()
            }),
            durability: None,
            retention_min_secs: None,
            erasure_key: None,
            secret: "07".repeat(32),
        };
        crate::atomic::write_atomic(
            &path.join("meta").join("config.json"),
            &serde_json::to_vec_pretty(&cfg).unwrap(),
        )
        .unwrap();
        // SAFETY: parallel tests touching this env var are serialized via
        // `encryption_test_lock`.
        unsafe { std::env::set_var("NELEUS_DB_ENCRYPTION_PASSWORD", password) };
        let db = Database::open(path).unwrap();
        // Materialize the empty state root under encryption.
        let _ = db.state_store.empty_root().unwrap();
        db
    }

    /// With encryption on, erasing a subject still overwrites and unlinks the
    /// envelope and purges the index; unlinking alone would destroy no key.
    #[test]
    fn encrypted_erasure_shreds_and_purges_index() {
        use crate::engine::{Engine, SearchFilter};
        use crate::erasure::{EraseOptions, covers, erase_subject};
        use crate::manifest::{ChunkMetadata, ChunkingSpec};

        let _guard = encryption_test_lock();
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        let engine = Engine::new(init_encrypted_db(&db_root, "erase-test-password"));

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

        // Indexed + retrievable before erasure.
        assert!(
            engine
                .search_hybrid_unrecorded(
                    commit,
                    Some("diabetes"),
                    None,
                    5,
                    &SearchFilter::default()
                )
                .unwrap()
                .iter()
                .any(|h| h.chunk_hash == alice_chunk),
            "alice indexed pre-erasure"
        );

        let rec = erase_subject(
            &engine,
            "alice",
            EraseOptions {
                reason: "request",
                requested_by: None,
                signer: None,
            },
        )
        .unwrap();

        assert_eq!(rec.method, "physical");
        assert!(rec.blobs.contains(&alice_chunk));
        assert!(
            !engine.db().blob_store.exists(alice_chunk),
            "envelope deleted"
        );
        assert!(covers(engine.db(), alice_chunk).unwrap());

        // Index purged for alice; bob still served.
        let after = engine
            .search_hybrid_unrecorded(commit, Some("diabetes"), None, 5, &SearchFilter::default())
            .unwrap();
        assert!(
            after.iter().all(|h| h.chunk_hash != alice_chunk),
            "alice purged"
        );
        assert!(
            !engine
                .search_hybrid_unrecorded(commit, Some("hiking"), None, 5, &SearchFilter::default())
                .unwrap()
                .is_empty(),
            "bob survives erasure"
        );
    }

    /// Issue #3: search index file must not contain plaintext chunk text
    /// when encryption is enabled. Previously the index was written via raw
    /// `write_atomic`, bypassing the encryption layer.
    #[test]
    fn search_index_is_encrypted_on_disk_when_encryption_enabled() {
        use crate::manifest::{ChunkingSpec, DocManifest};

        let _guard = encryption_test_lock();
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        let db = init_encrypted_db(&db_root, "index-test-password");

        // Add a doc manifest with distinctive plaintext.
        let needle = b"SECRET-NEEDLE-XYZZY-PLAINTEXT-CHUNK";
        let chunk_hash = db.blob_store.put(needle).unwrap();
        let original_hash = db.blob_store.put(needle).unwrap();
        let doc = DocManifest {
            schema_version: 1,
            source: "test".into(),
            created_at: 0,
            chunking: ChunkingSpec {
                method: "fixed".into(),
                chunk_size: needle.len(),
                overlap: 0,
            },
            chunks: vec![chunk_hash],
            original: original_hash,
            metadata: None,
            embeddings: None,
        };
        let manifest_hash = db.manifest_store.put_manifest(&doc).unwrap();

        let _ = db.state_set_at_head("main", b"seed", b"v").unwrap();
        let commit = db
            .create_commit_at_head("main", "agent", "m", vec![manifest_hash])
            .unwrap();
        let engine = crate::engine::Engine::new(db);
        engine.ensure_indexed(commit).unwrap();

        // Every on-disk index artifact (segments + head manifests) must be
        // ciphertext: scan them all for the plaintext needle.
        for dir in ["segments", "heads"] {
            let dir_path = db_root.join("index").join(dir);
            for entry in fs::read_dir(&dir_path).unwrap() {
                let raw = fs::read(entry.unwrap().path()).unwrap();
                assert!(
                    !raw.windows(needle.len()).any(|w| w == needle),
                    "plaintext chunk text leaked into index/{dir}"
                );
            }
        }

        // Reads through the engine still succeed.
        let hits = engine
            .search_semantic_unrecorded(
                commit,
                "SECRET NEEDLE",
                5,
                &crate::engine::SearchFilter::default(),
            )
            .unwrap();
        assert!(hits.iter().any(|h| h.chunk_hash == chunk_hash));
    }

    /// Issue #3: rotation must read what it wrote — pre-rotation blobs are
    /// decryptable with the new password after a successful rotation.
    #[test]
    fn rotate_encryption_key_preserves_round_trip() {
        let _guard = encryption_test_lock();
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        let db = init_encrypted_db(&db_root, "old-password");

        let h = db.blob_store.put(b"secret-payload").unwrap();
        assert_eq!(db.blob_store.get(h).unwrap(), b"secret-payload");

        let rotated = db.rotate_encryption_key("new-strong-password").unwrap();
        assert!(rotated > 0, "expected at least one file rotated");

        // Reopen with the new password.
        drop(db);
        // SAFETY: serialized via `encryption_test_lock`.
        unsafe { std::env::set_var("NELEUS_DB_ENCRYPTION_PASSWORD", "new-strong-password") };
        let db = Database::open(&db_root).unwrap();
        assert_eq!(db.blob_store.get(h).unwrap(), b"secret-payload");
    }

    #[test]
    fn search_works_after_rotation_and_the_config_stays_private() {
        use std::os::unix::fs::PermissionsExt;
        let _guard = encryption_test_lock();
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        let db = init_encrypted_db(&db_root, "old-password");
        let mode = fs::metadata(db_root.join("meta").join("config.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);

        let chunking = crate::manifest::ChunkingSpec {
            method: "fixed".into(),
            chunk_size: 64,
            overlap: 0,
        };
        let filter = crate::engine::SearchFilter::default();
        let engine = crate::engine::Engine::new(db);
        let (_, commit) = engine
            .put_document("main", "doc", b"rotate the needle", chunking, None, "t")
            .unwrap();
        let before = engine
            .search_semantic_unrecorded(commit, "needle", 5, &filter)
            .unwrap();
        assert_eq!(before.len(), 1);
        engine.db().rotate_encryption_key("new-password").unwrap();
        drop(engine);

        // SAFETY: serialized via `encryption_test_lock`.
        unsafe { std::env::set_var("NELEUS_DB_ENCRYPTION_PASSWORD", "new-password") };
        let engine = crate::engine::Engine::open(&db_root).unwrap();
        let after = engine
            .search_semantic_unrecorded(commit, "needle", 5, &filter)
            .unwrap();
        assert_eq!(after.len(), 1);
    }

    #[test]
    fn rotate_encryption_key_covers_packed_objects() {
        let _guard = encryption_test_lock();
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        let db = init_encrypted_db(&db_root, "old-password");
        let h = db.blob_store.put(b"packed-secret").unwrap();
        db.repack().unwrap();
        assert!(db.rotate_encryption_key("new-password").unwrap() > 0);
        drop(db);
        // SAFETY: serialized via `encryption_test_lock`.
        unsafe { std::env::set_var("NELEUS_DB_ENCRYPTION_PASSWORD", "new-password") };
        let db = Database::open(&db_root).unwrap();
        assert_eq!(db.blob_store.get(h).unwrap(), b"packed-secret");
    }

    #[test]
    fn init_with_secret_keeps_replica_encryption_config() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("replica");
        let enc = EncryptionConfig {
            enabled: false,
            algorithm: "chacha20-poly1305".into(),
            ..EncryptionConfig::default()
        };
        Database::init_with_secret(&root, &"07".repeat(32), Some(enc)).unwrap();
        let cfg = load_config(&root.join("meta").join("config.json")).unwrap();
        assert_eq!(cfg.encryption.unwrap().algorithm, "chacha20-poly1305");
    }

    /// Issue #3: rotation must fail loudly on a genuinely-corrupted file
    /// rather than silently skip it.
    #[test]
    fn rotate_encryption_key_aborts_on_corruption() {
        use crate::cas::CasStore;

        let _guard = encryption_test_lock();
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        let db = init_encrypted_db(&db_root, "old-password");

        let h = db.blob_store.put(b"victim").unwrap();
        // Stored ciphertext that decrypts with neither old nor new key.
        CasStore::new(db_root.join("blobs")).damage(h);

        let err = db.rotate_encryption_key("new-password").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("rotation aborted"),
            "expected rotation-abort error, got: {msg}"
        );
    }

    // ---------- repack / pack-aware reads ----------

    fn pack_count(cas_root: &Path) -> usize {
        crate::packstore::list_packs(cas_root).unwrap().len()
    }

    fn chunk(db: &Database, i: usize) -> Result<Hash> {
        db.manifest_store
            .put_manifest(&crate::manifest::ChunkManifest {
                schema_version: crate::manifest::MANIFEST_SCHEMA_VERSION,
                chunk_text: db.blob_store.put(format!("chunk {i}").as_bytes())?,
                start: 0,
                end: 1,
                embedding: None,
                metadata: None,
            })
    }

    #[test]
    fn a_batch_of_separate_puts_is_one_pack_a_store() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let db = Database::open(&root).unwrap();
        let (blobs, objects) = (root.join("blobs"), root.join("objects"));
        let before = (pack_count(&blobs), pack_count(&objects));

        let commit = db
            .batch(|| {
                let manifests = (0..20).map(|i| chunk(&db, i)).collect::<Result<_>>()?;
                // Staged, not yet a pack.
                assert_eq!(pack_count(&blobs), before.0);
                db.create_commit_at_head("main", "agent", "m", manifests)
            })
            .unwrap();
        assert_eq!(pack_count(&blobs), before.0 + 1);
        // The commit's refs each write what was staged before them.
        assert!(pack_count(&objects) <= before.1 + 2);

        let db = Database::open(&root).unwrap();
        assert_eq!(db.refs.head_get("main").unwrap(), Some(commit));
        let stored = db.commit_store.get_commit(commit).unwrap();
        assert_eq!(stored.manifests.len(), 20);
    }

    #[test]
    fn a_batch_that_fails_returns_its_error_and_keeps_what_it_stored() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let db = Database::open(&root).unwrap();
        let mut stored = None;
        let err = db
            .batch(|| {
                stored = Some(db.blob_store.put(b"kept")?);
                Err::<(), _>(anyhow::anyhow!("stopped"))
            })
            .unwrap_err();
        assert_eq!(err.to_string(), "stopped");
        assert_eq!(db.blob_store.get(stored.unwrap()).unwrap(), b"kept");
        // The thread is out of the batch: the next put is its own write.
        let packs = pack_count(&root.join("blobs"));
        db.blob_store.put(b"next").unwrap();
        assert_eq!(pack_count(&root.join("blobs")), packs + 1);
    }

    #[test]
    fn a_batch_refuses_what_removes_data() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let engine = crate::engine::Engine::open(&root).unwrap();
        let db = engine.db();
        let refused = |r: Result<()>| {
            let err = r.unwrap_err().to_string();
            assert!(err.contains("inside a write"), "{err}");
        };
        refused(db.batch(|| crate::gc::gc(db, true, crate::gc::MIN_GRACE).map(drop)));
        refused(db.batch(|| db.rotate_encryption_key("new").map(drop)));
        let opts = crate::erasure::EraseOptions {
            reason: "test",
            requested_by: None,
            signer: None,
        };
        refused(db.batch(|| crate::erasure::erase_subject(&engine, "s", opts).map(drop)));
        assert!(crate::gc::gc(db, true, crate::gc::MIN_GRACE).is_ok());
    }

    #[test]
    fn repack_consolidates_and_reads_survive() {
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        Database::init(&db_root).unwrap();
        let db = Database::open(&db_root).unwrap();

        let blob = db.blob_store.put(b"packed-payload").unwrap();
        let _ = db.state_set_at_head("main", b"k", b"v").unwrap();
        let commit = db
            .create_commit_at_head("main", "agent", "m", vec![])
            .unwrap();

        let summary = db.repack().unwrap();
        assert!(summary.packed_objects() > 0);
        assert!(summary.merged_packs() > 1);
        assert_eq!(pack_count(&db_root.join("blobs")), 1);
        assert_eq!(pack_count(&db_root.join("objects")), 1);

        // Reopen and read everything back through the pack-aware path.
        let db2 = Database::open(&db_root).unwrap();
        assert_eq!(db2.blob_store.get(blob).unwrap(), b"packed-payload");
        let root = db2.resolve_state_root("main").unwrap();
        assert_eq!(
            db2.state_store.get(root, b"k").unwrap(),
            Some(b"v".to_vec())
        );
        assert_eq!(db2.commit_store.get_commit(commit).unwrap().author, "agent");
    }

    #[test]
    fn a_write_is_one_pack_and_is_on_disk_before_its_ref() {
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        Database::init(&db_root).unwrap();
        let db = Database::open(&db_root).unwrap();
        let objects = db_root.join("objects");
        db.create_commit_at_head("main", "agent", "first", vec![])
            .unwrap();

        let before = pack_count(&objects);
        let _ = db.state_set_at_head("main", b"k", b"v").unwrap();
        assert_eq!(pack_count(&objects), before + 1);
        db.create_commit_at_head("main", "agent", "second", vec![])
            .unwrap();
        assert_eq!(pack_count(&objects), before + 2);

        // Inside a batch still open, another handle follows the refs to
        // objects it can read: the pack was written ahead of each ref.
        crate::atomic::batched(|| {
            let _ = db.state_set_at_head("main", b"k", b"v2")?;
            let commit = db.create_commit_at_head("main", "agent", "third", vec![])?;
            let other = Database::open(&db_root)?;
            assert_eq!(other.refs.head_get("main")?, Some(commit));
            assert_eq!(other.commit_store.get_commit(commit)?.message, "third");
            let root = other.resolve_state_root("main")?;
            assert_eq!(other.state_store.get(root, b"k")?, Some(b"v2".to_vec()));
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn a_commit_refuses_a_manifest_another_writer_has_only_staged() {
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        Database::init(&db_root).unwrap();
        let db = Database::open(&db_root).unwrap();
        let (staged, seen) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        std::thread::scope(|s| {
            let writer = &db;
            s.spawn(move || {
                crate::atomic::batched(|| {
                    let tag = crate::manifest::MANIFEST_TAG;
                    staged.send(writer.object_store.put_typed_bytes(tag, b"m")?)?;
                    wait.recv()?;
                    Ok(())
                })
                .unwrap();
            });
            let manifest = seen.recv().unwrap();
            let err = db
                .create_commit_at_head("main", "agent", "early", vec![manifest])
                .unwrap_err();
            assert!(
                format!("{err:#}").contains("not a stored manifest"),
                "{err:#}"
            );
            go.send(()).unwrap();
        });
    }

    #[test]
    fn opening_a_store_again_adds_no_pack() {
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        Database::init(&db_root).unwrap();
        let db = Database::open(&db_root).unwrap();
        db.create_commit_at_head("main", "agent", "first", vec![])
            .unwrap();
        // Past the age a stored copy is reused at, so a put would store again.
        let old = std::time::SystemTime::now() - Duration::from_secs(600);
        for pack in fs::read_dir(db_root.join("objects").join("pack")).unwrap() {
            let pack = fs::File::options()
                .write(true)
                .open(pack.unwrap().path())
                .unwrap();
            pack.set_modified(old).unwrap();
        }
        let before = pack_count(&db_root.join("objects"));

        let again = Database::open(&db_root).unwrap();
        let empty = again.state_store.empty_root().unwrap();
        assert!(again.object_store.exists(empty));
        assert_eq!(pack_count(&db_root.join("objects")), before);
    }

    #[test]
    fn a_put_soon_after_a_repack_adds_no_pack() {
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        Database::init(&db_root).unwrap();
        let db = Database::open(&db_root).unwrap();

        let blob = db.blob_store.put(b"dup").unwrap();
        db.repack().unwrap();

        let db2 = Database::open(&db_root).unwrap();
        let again = db2.blob_store.put(b"dup").unwrap();
        assert_eq!(again, blob);
        assert_eq!(pack_count(&db_root.join("blobs")), 1);
    }

    #[test]
    fn repack_preserves_encrypted_reads_and_packs_ciphertext() {
        let _guard = encryption_test_lock();
        let tmp = TempDir::new().unwrap();
        let db_root = tmp.path().join("neleus_db");
        let needle = b"SECRET-PACKED-PLAINTEXT-NEEDLE";
        let db = init_encrypted_db(&db_root, "pack-enc-pw");
        let h = db.blob_store.put(needle).unwrap();
        db.repack().unwrap();
        drop(db);

        // The pack holds verbatim ciphertext — no plaintext leaked.
        let pack_dir = db_root.join("blobs").join(crate::packstore::PACK_DIR);
        let pack = fs::read_dir(&pack_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some("pack"))
            .unwrap();
        let raw = fs::read(&pack).unwrap();
        assert!(
            !raw.windows(needle.len()).any(|w| w == needle),
            "plaintext leaked into pack file"
        );

        // SAFETY: serialized via encryption_test_lock.
        unsafe { std::env::set_var("NELEUS_DB_ENCRYPTION_PASSWORD", "pack-enc-pw") };
        let db = Database::open(&db_root).unwrap();
        assert_eq!(db.blob_store.get(h).unwrap(), needle);
    }
}
