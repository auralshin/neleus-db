use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};

use crate::cas::CasStore;
use crate::compression;
use crate::encryption::EncryptionRuntime;
use crate::hash::{Hash, Key, hash_blob};
use crate::lock::{FlockGuard, Kept, flock_exclusive};

/// Read-cache byte budget. Immutable content-addressed blobs can't go stale;
/// overflow clears. Cached plaintext stays in process memory (same trust
/// boundary as the master key).
const BLOB_CACHE_BUDGET_BYTES: usize = 64 * 1024 * 1024;
/// Larger blobs bypass the cache to protect the working set.
const BLOB_CACHE_MAX_ENTRY: usize = 1024 * 1024;
/// Stored payload is `salt || content`; the id hashes the whole payload.
pub const SALT_LEN: usize = 32;
const SALT_CONTEXT: &str = "neleus-db blob salt";

/// A write shares it from its first put until its batch ends; an erasure
/// holds it alone from its scan to its shred. So an erasure judges every
/// write that came before it, and none stores a blob while it runs.
const ERASE_LOCK: &str = "erase.lock";
/// An erasure holds it alone from when it starts to wait: a write that starts
/// meanwhile waits behind it, or a stream of writes would keep it out.
const ERASE_TURN: &str = "erase.turn.lock";
/// How long a write waits for an erasure, and an erasure for writes in flight.
const ERASE_WAIT: Duration = Duration::from_secs(600);
/// The ids logged erasures took, 32 bytes each, in the database's `meta`
/// folder beside its event log: none is stored or served again, so a copy a
/// restore or a peer brings back is told from new content.
const ERASED: &str = "erased";

// What erasures have taken, as this process last read it. The erase lock
// file grows whenever one starts or ends, so its length says when to read again.
#[derive(Debug)]
struct Erasures {
    // The pack listing the state was last checked against.
    listing: AtomicU64,
    // Nothing erased or listed: most stores, told without the lock.
    none: AtomicBool,
    state: RwLock<Erased>,
}

#[derive(Debug, Default)]
struct Erased {
    seen: Option<u64>,
    ids: HashSet<Hash>,
    // What an erasure that died had listed: its retry may still remove these.
    listed: HashSet<Hash>,
}

impl Default for Erasures {
    fn default() -> Self {
        Self {
            listing: AtomicU64::new(u64::MAX),
            none: AtomicBool::new(true),
            state: RwLock::default(),
        }
    }
}

// The erase lock and its turnstile as this process holds them: opened once,
// the lock shared while any thread's write is under way.
#[derive(Debug, Default)]
struct Gate {
    files: Option<(Kept, Kept)>,
    writers: HashSet<ThreadId>,
}

// One thread's share of the erase lock, let go once its batch has ended.
struct Writing {
    gate: Arc<Mutex<Gate>>,
    id: ThreadId,
}

impl Drop for Writing {
    fn drop(&mut self) {
        let mut gate = self.gate.lock().expect("erase lock poisoned");
        gate.writers.remove(&self.id);
        if gate.writers.is_empty()
            && let Some((lock, _)) = &gate.files
        {
            lock.unlock();
        }
    }
}

/// The erase lock held alone: every write under way has ended, and none
/// puts a blob until this is dropped.
pub(crate) struct Alone {
    _turn: FlockGuard,
    _lock: FlockGuard,
    path: PathBuf,
}

// Tell every store that shares the lock after this to read the erased ids again.
fn moved(lock: &Path) -> std::io::Result<()> {
    std::fs::OpenOptions::new()
        .append(true)
        .open(lock)?
        .write_all(&[0])
}

impl Drop for Alone {
    fn drop(&mut self) {
        let _ = moved(&self.path);
    }
}

#[derive(Debug, Default)]
struct BlobCache {
    map: HashMap<Hash, Arc<Vec<u8>>>,
    bytes: usize,
    /// Bumped by every erasure, so a read that began before one cannot put
    /// its plaintext back.
    generation: u64,
}

#[derive(Clone, Debug)]
pub struct BlobStore {
    pub root: PathBuf,
    cas: CasStore,
    verify_on_read: bool,
    compress: bool,
    encryption: Option<Arc<EncryptionRuntime>>,
    cache: Arc<RwLock<BlobCache>>,
    gate: Arc<Mutex<Gate>>,
    erasures: Arc<Erasures>,
    secret: Key,
    /// Salt key of the scope this handle writes into (see [`Self::for_head`]).
    salt_key: Key,
}

/// The part of a head before its first `/`, or `""`.
pub fn namespace(head: &str) -> &str {
    head.split_once('/').map_or("", |(s, _)| s)
}

// The last four bytes of a salt, where a later one holds its masked number.
fn tail(salt: &[u8]) -> u32 {
    u32::from_le_bytes(salt[SALT_LEN - 4..].try_into().expect("four bytes"))
}

impl BlobStore {
    /// Store keyed by an all-zero secret; for tests and tools without a database.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self::with_options(root, false)
    }

    pub fn with_options(root: impl Into<PathBuf>, verify_on_read: bool) -> Self {
        Self::with_runtime_options(root, verify_on_read, false, None, Key([0; 32]))
    }

    pub fn with_runtime_options(
        root: impl Into<PathBuf>,
        verify_on_read: bool,
        compress: bool,
        encryption: Option<Arc<EncryptionRuntime>>,
        secret: Key,
    ) -> Self {
        let root = root.into();
        Self {
            root: root.clone(),
            cas: CasStore::new(root),
            verify_on_read,
            compress,
            encryption,
            cache: Arc::new(RwLock::new(BlobCache::default())),
            gate: Arc::default(),
            erasures: Arc::default(),
            secret,
            salt_key: secret.derive(SALT_CONTEXT, b""),
        }
    }

    /// Handle that writes into `head`'s namespace (the part before the first
    /// `/`, e.g. a tenant). Identical content in two namespaces gets two ids,
    /// so one tenant cannot detect another's documents through dedup, and an
    /// id reveals nothing about short content without the database secret.
    pub fn for_head(&self, head: &str) -> Self {
        Self {
            salt_key: self.secret.derive(SALT_CONTEXT, namespace(head).as_bytes()),
            ..self.clone()
        }
    }

    /// Whether `payload` (`salt || content`) was written in this handle's
    /// namespace.
    pub fn owns(&self, payload: &[u8]) -> bool {
        if payload.len() < SALT_LEN {
            return false;
        }
        let (salt, content) = payload.split_at(SALT_LEN);
        let first = self.salt(content, 0);
        let n = tail(salt) ^ tail(&first);
        first == salt || (n > 0 && self.salt(content, n) == salt)
    }

    // The `n`th salt of `content`. The first is its keyed hash; one stored
    // again after an erasure ends in its number, masked: a proof shows the salt.
    fn salt(&self, content: &[u8], n: u32) -> [u8; SALT_LEN] {
        let first = *blake3::keyed_hash(&self.salt_key.0, content).as_bytes();
        if n == 0 {
            return first;
        }
        // Derived, not hashed: a keyed hash of `n` is the salt of a text.
        let key = self.salt_key.derive(SALT_CONTEXT, &n.to_le_bytes());
        let mut salt = *blake3::keyed_hash(&key.0, content).as_bytes();
        salt[SALT_LEN - 4..].copy_from_slice(&(n ^ tail(&first)).to_le_bytes());
        salt
    }

    // `content` as stored, with its id: the hash of the salted payload,
    // before compression and encryption. The caller shares the erase lock.
    fn sealed(&self, content: &[u8]) -> Result<(Hash, Vec<u8>)> {
        let mut payload = Vec::with_capacity(SALT_LEN + content.len());
        payload.extend_from_slice(&self.salt(content, 0));
        payload.extend_from_slice(content);
        let mut hash = hash_blob(&payload);
        // An erased id is never stored again: the content takes its next salt.
        let mut n = 0;
        while self.taken(hash) {
            n += 1;
            payload[..SALT_LEN].copy_from_slice(&self.salt(content, n));
            hash = hash_blob(&payload);
        }
        let framed = compression::frame(&payload, self.compress)?;
        let stored = match &self.encryption {
            Some(runtime) => runtime.encrypt(&framed, hash.as_bytes())?,
            None => framed,
        };
        Ok((hash, stored))
    }

    // Read what erasures have taken again if one ran since the last read:
    // `len` is the erase lock file's length now.
    fn refresh(&self, len: u64, listing: u64) -> Result<()> {
        let mut state = self.erasures.state.write().expect("erased ids poisoned");
        if state.seen != Some(len) {
            // A store on its own has no erasures.
            let db = self.root.parent().filter(|db| db.join("meta").is_dir());
            let ids = match db.map(|db| std::fs::read(db.join("meta").join(ERASED))) {
                Some(Ok(bytes)) => bytes,
                Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => Vec::new(),
            };
            let (ids, _) = ids.as_chunks::<32>();
            state.ids = ids.iter().map(|id| Hash::from_bytes(*id)).collect();
            state.listed = match db {
                Some(db) => crate::erasure::listed(db)?.into_iter().collect(),
                None => HashSet::new(),
            };
            state.seen = Some(len);
            let none = state.ids.is_empty() && state.listed.is_empty();
            self.erasures.none.store(none, Ordering::Release);
        }
        self.erasures.listing.store(listing, Ordering::Release);
        Ok(())
    }

    /// True if an erasure took `hash`: a copy the store holds came back since.
    /// Checked after the read it guards, so a pack listed during it counts.
    pub(crate) fn erased(&self, hash: Hash) -> Result<bool> {
        let listing = self.cas.listing();
        if self.erasures.listing.load(Ordering::Acquire) != listing {
            self.refresh(self.lock_len()?, listing)?;
        }
        Ok(!self.erasures.none.load(Ordering::Acquire)
            && self
                .erasures
                .state
                .read()
                .expect("erased ids poisoned")
                .ids
                .contains(&hash))
    }

    fn lock_len(&self) -> Result<u64> {
        match std::fs::metadata(self.root.join(ERASE_LOCK)) {
            Ok(lock) => Ok(lock.len()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(e.into()),
        }
    }

    /// The first of `hashes` no commit may name: an erasure took it, or one
    /// that died listed it. Exact for a thread that shares the erase lock.
    pub(crate) fn gone(&self, hashes: &[Hash]) -> Result<Option<Hash>> {
        let id = std::thread::current().id();
        let sharing = self.gate.lock().expect("erase lock poisoned");
        // One that shares the lock read them as its process came to.
        if !sharing.writers.contains(&id) {
            drop(sharing);
            self.refresh(self.lock_len()?, self.cas.listing())?;
        }
        Ok(hashes.iter().copied().find(|h| self.taken(*h)))
    }

    // True if a write must pass `hash` over: erased, or listed by an erasure
    // that died, whose retry removes every copy.
    fn taken(&self, hash: Hash) -> bool {
        if self.erasures.none.load(Ordering::Acquire) {
            return false;
        }
        let state = self.erasures.state.read().expect("erased ids poisoned");
        state.ids.contains(&hash) || state.listed.contains(&hash)
    }

    /// Keep the ids of a logged erasure out for good.
    pub(crate) fn burn(&self, hashes: &[Hash], _alone: &Alone) -> Result<()> {
        if hashes.is_empty() {
            return Ok(());
        }
        let meta = self
            .root
            .parent()
            .map(|db| db.join("meta"))
            .ok_or_else(|| anyhow!("{} has no database around it", self.root.display()))?;
        let path = meta.join(ERASED);
        let mut state = self.erasures.state.write().expect("erased ids poisoned");
        let created = !path.exists();
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&path)?;
        let mut held = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut held)?;
        // A torn id from a crash would shift every one after it.
        let (held, _) = held.as_chunks::<32>();
        file.set_len((held.len() * 32) as u64)?;
        // By what the file holds: another process may have added to it, and
        // a restore may have taken from it.
        let mut kept: HashSet<Hash> = held.iter().map(|id| Hash::from_bytes(*id)).collect();
        let mut new = Vec::new();
        for h in hashes {
            if kept.insert(*h) {
                new.extend_from_slice(h.as_bytes());
            }
        }
        state.ids.extend(kept);
        file.write_all(&new)?;
        crate::atomic::maybe_sync_file(&file)?;
        if created {
            crate::atomic::maybe_sync_dir(&meta)?;
        }
        self.erasures.none.store(false, Ordering::Release);
        // On the device before the shred: a copy that comes back is refused.
        crate::atomic::flush()
    }

    pub fn verify_on_read(&self) -> bool {
        self.verify_on_read
    }

    pub fn compress(&self) -> bool {
        self.compress
    }

    pub fn ensure_dir(&self) -> Result<()> {
        self.cas.ensure_dir()
    }

    /// Run `op` as a write: this thread shares the erase lock from here, not
    /// from its first put, until its batch ends. For a write that reads or
    /// queues before its first put.
    pub(crate) fn writing<T>(&self, op: impl FnOnce() -> Result<T>) -> Result<T> {
        crate::atomic::batched(|| {
            self.share()?;
            op()
        })
    }

    // Share the erase lock until this thread's batch ends. Waits out an
    // erasure, one still waiting its turn included.
    fn share(&self) -> Result<()> {
        let id = std::thread::current().id();
        let deadline = Instant::now() + ERASE_WAIT;
        loop {
            let mut gate = self.gate.lock().expect("erase lock poisoned");
            if gate.writers.contains(&id) {
                return Ok(());
            }
            if gate.files.is_none() {
                gate.files = Some((
                    Kept::open(self.root.join(ERASE_LOCK))?,
                    Kept::open(self.root.join(ERASE_TURN))?,
                ));
            }
            let shared = !gate.writers.is_empty();
            let free = gate.files.as_ref().is_some_and(|(lock, turn)| {
                let free = turn.try_shared();
                turn.unlock();
                free && (shared || lock.try_shared())
            });
            // No erasure runs while the lock is shared: what one took is read
            // as this process comes to share it.
            if free
                && !shared
                && let Some((lock, _)) = &gate.files
                && let Err(e) = lock
                    .len()
                    .and_then(|len| self.refresh(len, self.cas.listing()))
            {
                lock.unlock();
                return Err(e);
            }
            if free {
                gate.writers.insert(id);
                drop(gate);
                let mine = Writing {
                    gate: Arc::clone(&self.gate),
                    id,
                };
                crate::atomic::after(Box::new(move || drop(mine)));
                return Ok(());
            }
            drop(gate);
            if Instant::now() >= deadline {
                return Err(anyhow!(
                    "timed out waiting for an erasure in {} to finish",
                    self.root.display()
                ));
            }
            std::thread::sleep(Duration::from_micros(200));
        }
    }

    /// Have every store read the erased ids and the pending list again.
    pub(crate) fn reread(&self) {
        let _ = moved(&self.root.join(ERASE_LOCK));
    }

    /// Hold the erase lock alone, once every write under way has ended.
    pub(crate) fn alone(&self) -> Result<Alone> {
        let id = std::thread::current().id();
        let gate = self.gate.lock().expect("erase lock poisoned");
        if gate.writers.contains(&id) {
            return Err(anyhow!("an erasure cannot start inside a write"));
        }
        drop(gate);
        let path = self.root.join(ERASE_LOCK);
        let alone = Alone {
            _turn: flock_exclusive(self.root.join(ERASE_TURN), ERASE_WAIT)?,
            _lock: flock_exclusive(&path, ERASE_WAIT)?,
            path,
        };
        moved(&alone.path)?;
        Ok(alone)
    }

    pub fn put(&self, bytes: &[u8]) -> Result<Hash> {
        self.writing(|| {
            let (hash, stored) = self.sealed(bytes)?;
            self.cas.put_existing_hash(hash, &stored)?;
            Ok(hash)
        })
    }

    /// Bulk ingest: hash/compress/encrypt in parallel, then write once via
    /// the pack-first path (one pack + index above the CAS threshold instead
    /// of one loose file per blob).
    pub fn put_many(&self, blobs: Vec<Vec<u8>>) -> Result<Vec<Hash>> {
        self.writing(|| {
            let prepared = crate::par::parallel_map(blobs, |bytes| self.sealed(&bytes));
            let mut items = Vec::with_capacity(prepared.len());
            let mut hashes = Vec::with_capacity(prepared.len());
            for p in prepared {
                let (hash, stored) = p?;
                hashes.push(hash);
                items.push((hash, stored));
            }
            self.cas.put_many(items)?;
            Ok(hashes)
        })
    }

    pub fn get(&self, hash: Hash) -> Result<Vec<u8>> {
        Ok(self.get_arc(hash)?.as_ref().clone())
    }

    /// Cached read; first access pays disk + decrypt, rest are map lookups.
    pub fn get_arc(&self, hash: Hash) -> Result<Arc<Vec<u8>>> {
        self.refuse(hash)?;
        let generation = {
            let cache = self.cache.read().expect("blob cache poisoned");
            if let Some(bytes) = cache.map.get(&hash) {
                return Ok(Arc::clone(bytes));
            }
            cache.generation
        };
        let payload = self.read_payload(hash, self.verify_on_read)?;
        let bytes = Arc::new(payload[SALT_LEN..].to_vec());
        if bytes.len() <= BLOB_CACHE_MAX_ENTRY {
            let mut cache = self.cache.write().expect("blob cache poisoned");
            if cache.generation == generation {
                if cache.bytes + bytes.len() > BLOB_CACHE_BUDGET_BYTES {
                    cache.map.clear();
                    cache.bytes = 0;
                }
                cache.bytes += bytes.len();
                cache.map.insert(hash, Arc::clone(&bytes));
            }
        }
        Ok(bytes)
    }

    /// Stored `salt || content`, verified against `hash`: what a proof must
    /// carry so a verifier can recompute the id.
    pub fn get_payload(&self, hash: Hash) -> Result<Vec<u8>> {
        self.read_payload(hash, true)
    }

    // An erased blob the store holds again reads as one it does not hold.
    fn refuse(&self, hash: Hash) -> Result<()> {
        if self.erased(hash)? {
            return Err(anyhow!(
                "missing CAS object {} ({})",
                hash,
                self.root.display()
            ));
        }
        Ok(())
    }

    fn read_payload(&self, hash: Hash, verify: bool) -> Result<Vec<u8>> {
        let raw = self.cas.get(hash)?;
        self.refuse(hash)?;
        let after_decrypt = match &self.encryption {
            Some(runtime) => runtime.decrypt(&raw, hash.as_bytes())?,
            None => raw,
        };
        let payload = compression::unframe(&after_decrypt)?.into_owned();
        if payload.len() < SALT_LEN {
            return Err(anyhow!("blob {hash} is shorter than its salt"));
        }
        if verify {
            let computed = hash_blob(&payload);
            if computed != hash {
                return Err(anyhow!(
                    "blob hash mismatch for {} (computed {})",
                    hash,
                    computed
                ));
            }
        }
        Ok(payload)
    }

    /// Drop cached plaintext after another process shredded.
    pub(crate) fn forget(&self) {
        {
            let mut cache = self.cache.write().expect("blob cache poisoned");
            cache.map.clear();
            cache.bytes = 0;
            cache.generation += 1;
        }
    }

    pub(crate) fn cas(&self) -> &CasStore {
        &self.cas
    }

    /// Read every pack's index again; fails on one that cannot be read.
    pub fn reload(&self) -> Result<()> {
        self.cas.reload()
    }

    pub fn exists(&self, hash: Hash) -> bool {
        self.cas.exists(hash) && !self.erased(hash).unwrap_or(true)
    }

    /// Authorized erasure (GDPR): evict the plaintext cache for these blobs and
    /// shred their stored bytes. `physical` zero-overwrites before unlink,
    /// best-effort on COW filesystems and SSDs. See `CasStore::shred_many`.
    pub(crate) fn shred(&self, hashes: &[Hash], physical: bool, _alone: &Alone) -> Result<()> {
        {
            let mut cache = self.cache.write().expect("blob cache poisoned");
            cache.generation += 1;
            for h in hashes {
                if let Some(b) = cache.map.remove(h) {
                    cache.bytes = cache.bytes.saturating_sub(b.len());
                }
            }
        }
        self.cas.shred_many(hashes, physical)
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn a_store_that_shares_no_lock_reads_what_another_erased() {
        let dir = TempDir::new().unwrap();
        let blobs = dir.path().join("blobs");
        std::fs::create_dir(dir.path().join("meta")).unwrap();
        std::fs::create_dir(&blobs).unwrap();
        let (ours, theirs) = (BlobStore::new(&blobs), BlobStore::new(&blobs));
        let id = ours.put(b"x").unwrap();
        assert_eq!(theirs.gone(&[id]).unwrap(), None);
        let alone = ours.alone().unwrap();
        ours.burn(&[id], &alone).unwrap();
        drop(alone);
        assert_eq!(theirs.gone(&[id]).unwrap(), Some(id));
    }

    #[test]
    fn an_id_is_burned_by_what_the_file_holds() {
        let dir = TempDir::new().unwrap();
        let blobs = dir.path().join("blobs");
        let erased = dir.path().join("meta").join(ERASED);
        std::fs::create_dir(dir.path().join("meta")).unwrap();
        std::fs::create_dir(&blobs).unwrap();
        let bs = BlobStore::new(&blobs);
        let id = bs.put(b"x").unwrap();
        let alone = bs.alone().unwrap();
        bs.burn(&[id], &alone).unwrap();
        bs.burn(&[id], &alone).unwrap();
        assert_eq!(std::fs::read(&erased).unwrap(), id.as_bytes());
        // A restore put an older copy of the file back.
        std::fs::write(&erased, b"").unwrap();
        bs.burn(&[id], &alone).unwrap();
        assert_eq!(std::fs::read(&erased).unwrap(), id.as_bytes());
    }

    #[test]
    fn a_write_that_starts_while_an_erasure_waits_goes_after_it() {
        let dir = TempDir::new().unwrap();
        let bs = BlobStore::new(dir.path());
        let turn = dir.path().join(ERASE_TURN);
        let order = Mutex::new(Vec::new());
        let (put, seen) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        std::thread::scope(|s| {
            let (bs, order) = (&bs, &order);
            s.spawn(move || {
                crate::atomic::batched(|| {
                    bs.put(b"in flight")?;
                    // It would wait for its own write to end.
                    let refused = bs.alone().err().map(|e| e.to_string());
                    put.send(refused)?;
                    wait.recv()?;
                    Ok(())
                })
                .unwrap();
            });
            let refused = seen.recv().unwrap();
            let erasure = s.spawn(move || {
                let alone = bs.alone().unwrap();
                order.lock().unwrap().push("erasure");
                drop(alone);
            });
            // Until the erasure waits its turn.
            let began = Instant::now();
            while crate::lock::flock_shared(&turn, Duration::ZERO).is_ok()
                && began.elapsed() < Duration::from_secs(10)
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            let late = s.spawn(move || {
                bs.put(b"late").unwrap();
                order.lock().unwrap().push("write");
            });
            // Long enough for a write that does not wait to have finished.
            std::thread::sleep(Duration::from_millis(100));
            let early = order.lock().unwrap().clone();
            go.send(()).unwrap();
            erasure.join().unwrap();
            late.join().unwrap();
            assert_eq!(refused.unwrap(), "an erasure cannot start inside a write");
            assert!(early.is_empty(), "{early:?} did not wait");
        });
        assert_eq!(*order.lock().unwrap(), ["erasure", "write"]);
        // Both let go: the next erasure would not wait.
        let lock = dir.path().join(ERASE_LOCK);
        assert!(flock_exclusive(lock, Duration::ZERO).is_ok());
    }

    #[test]
    fn blob_put_get_roundtrip() {
        let dir = TempDir::new().unwrap();
        let bs = BlobStore::new(dir.path());
        bs.ensure_dir().unwrap();

        let h = bs.put(b"hello").unwrap();
        assert_eq!(bs.get(h).unwrap(), b"hello");
    }

    #[test]
    fn blob_dedup_same_hash() {
        let dir = TempDir::new().unwrap();
        let bs = BlobStore::new(dir.path());
        bs.ensure_dir().unwrap();

        let a = bs.put(b"same").unwrap();
        let b = bs.put(b"same").unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn blob_exists_false_for_missing() {
        let dir = TempDir::new().unwrap();
        let bs = BlobStore::new(dir.path());
        bs.ensure_dir().unwrap();
        let h = bs.put(b"x").unwrap();
        assert!(bs.exists(h));
        assert!(!bs.exists(crate::hash::hash_blob(b"missing")));
    }

    #[test]
    fn blob_hash_differs_by_content() {
        let dir = TempDir::new().unwrap();
        let bs = BlobStore::new(dir.path());
        bs.ensure_dir().unwrap();

        let a = bs.put(b"a").unwrap();
        let b = bs.put(b"b").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn blob_store_sharded_paths_created() {
        let dir = TempDir::new().unwrap();
        let bs = BlobStore::new(dir.path());
        bs.ensure_dir().unwrap();

        let h = bs.put(b"hello").unwrap();
        assert!(bs.exists(h));
    }

    #[test]
    fn namespaces_get_distinct_ids_and_ids_hide_content() {
        let dir = TempDir::new().unwrap();
        let bs = BlobStore::new(dir.path());
        bs.ensure_dir().unwrap();
        let (acme, rival) = (bs.for_head("acme/kb"), bs.for_head("rival/kb"));

        let a = acme.put(b"patient 4471 tested positive").unwrap();
        let r = rival.put(b"patient 4471 tested positive").unwrap();
        // No cross-tenant dedup, so no dedup side channel; dedup stays within one.
        assert_ne!(a, r);
        assert_eq!(
            a,
            bs.for_head("acme/other")
                .put(b"patient 4471 tested positive")
                .unwrap()
        );
        assert_ne!(a, bs.put(b"patient 4471 tested positive").unwrap());
        // The id is not a hash of the content, so guessing content does not confirm it.
        assert_ne!(a, hash_blob(b"patient 4471 tested positive"));

        assert_eq!(bs.get(a).unwrap(), b"patient 4471 tested positive");
        let payload = bs.get_payload(a).unwrap();
        assert_eq!(hash_blob(&payload), a);
        assert_eq!(&payload[SALT_LEN..], b"patient 4471 tested positive");
    }

    #[test]
    fn a_later_salt_shows_neither_its_number_nor_its_key() {
        let dir = TempDir::new().unwrap();
        let bs = BlobStore::new(dir.path());
        for n in [1, 2, u32::MAX] {
            let salt = bs.salt(b"text", n);
            assert!(bs.owns(&[&salt[..], b"text"].concat()));
            // A proof carries the salt: the number would tell of an erasure.
            assert!(!salt.ends_with(&n.to_le_bytes()), "{n}");
            // The salt of a text that spells the number is not its key.
            let key = bs.salt(&n.to_le_bytes(), 0);
            let guess = *blake3::keyed_hash(&key, b"text").as_bytes();
            assert_ne!(guess[..SALT_LEN - 4], salt[..SALT_LEN - 4], "{n}");
        }
    }

    #[test]
    fn verify_on_read_detects_tampering() {
        let dir = TempDir::new().unwrap();
        let bs = BlobStore::with_options(dir.path(), true);
        bs.ensure_dir().unwrap();

        let h = bs.put(b"stable").unwrap();
        CasStore::new(dir.path()).damage(h);
        assert!(bs.get(h).is_err());
    }
}
