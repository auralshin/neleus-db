use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::ThreadId;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, anyhow};

use crate::atomic::create_dir_durable;
use crate::hash::Hash;
use crate::packstore::{self, Found, Handles, Lookup, PACK_DIR, PackSet};

/// A stored object in a pack this young is reused as it is. An older one is
/// stored again: garbage collection may be rewriting its pack, and only a new
/// pack's age protects what no ref reaches yet. Well under gc's default grace.
pub(crate) const REUSE_AGE: Duration = Duration::from_secs(60);
/// Staged bytes a thread holds before it writes them as a pack early.
const STAGED_MAX: usize = if cfg!(test) { 1 << 20 } else { 64 << 20 };

type Staged = HashMap<Hash, Arc<Vec<u8>>>;

/// A content-addressed set of objects, each in a pack under `root/pack/`.
/// A put stages its object with the thread's batch; the batch writes what it
/// staged as one pack before any ref names it, and at its end.
#[derive(Clone, Debug)]
pub struct CasStore {
    root: PathBuf,
    // Loaded on first use, shared across clones, and brought up to date when
    // the pack directory changes.
    packs: Arc<RwLock<Option<PackSet>>>,
    handles: Arc<Handles>,
    // What each thread's batch has stored and not yet written, with its size.
    staged: Arc<Mutex<HashMap<ThreadId, (Staged, usize)>>>,
    // How often the pack directory was listed: packs may have come since.
    listed: Arc<AtomicU64>,
}

// Clears a thread's staged objects when its batch ends without writing them.
struct Mine {
    store: CasStore,
    id: ThreadId,
}

impl Drop for Mine {
    fn drop(&mut self) {
        self.store
            .staged
            .lock()
            .expect("staged objects poisoned")
            .remove(&self.id);
    }
}

fn young(age: SystemTime) -> bool {
    SystemTime::now()
        .duration_since(age)
        .map_or(true, |d| d < REUSE_AGE)
}

impl CasStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            packs: Arc::default(),
            handles: Arc::default(),
            staged: Arc::default(),
            listed: Arc::default(),
        }
    }

    pub(crate) fn listing(&self) -> u64 {
        self.listed.load(Ordering::Acquire)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn ensure_dir(&self) -> Result<()> {
        fs::create_dir_all(&self.root)
            .with_context(|| format!("failed creating CAS root {}", self.root.display()))?;
        Ok(())
    }

    // Bring the index up to date with the pack directory. `strict` also lists
    // it when its time is too recent to show a change; `reload` starts over
    // from a fresh listing.
    fn sync(&self, strict: bool, reload: bool) -> Result<()> {
        if !reload {
            let slot = self.packs.read().expect("pack index poisoned");
            if slot
                .as_ref()
                .is_some_and(|p| !p.changed(&self.root, strict))
            {
                return Ok(());
            }
        }
        let mut slot = self.packs.write().expect("pack index poisoned");
        self.listed.fetch_add(1, Ordering::Release);
        match slot.as_mut() {
            Some(packs) if !reload => packs.sync(&self.root),
            _ => {
                *slot = Some(PackSet::load(&self.root, false)?);
                Ok(())
            }
        }
    }

    /// Load and check every pack's index. Fails on a pack that cannot be
    /// read, so a caller about to remove data never takes a stored object for
    /// absent.
    pub fn reload(&self) -> Result<()> {
        self.handles.clear();
        self.listed.fetch_add(1, Ordering::Release);
        let whole = PackSet::load(&self.root, true)?;
        *self.packs.write().expect("pack index poisoned") = Some(whole);
        Ok(())
    }

    fn find(&self, hash: Hash) -> Result<Option<Found>> {
        loop {
            let slot = self.packs.read().expect("pack index poisoned");
            let (found, due) = match slot.as_ref() {
                Some(packs) => (packs.find(hash, &self.handles)?, packs.due()),
                None => (Lookup::Stale, false),
            };
            drop(slot);
            if due && let Some(packs) = self.packs.write().expect("pack index poisoned").as_mut() {
                packs.load_due()?;
            }
            match found {
                Lookup::Hit(found) => return Ok(Some(found)),
                Lookup::Miss => return Ok(None),
                Lookup::Stale => self.sync(false, true)?,
            }
        }
    }

    pub(crate) fn staged_here(&self, hash: Hash) -> bool {
        let id = std::thread::current().id();
        self.staged
            .lock()
            .expect("staged objects poisoned")
            .get(&id)
            .is_some_and(|(objects, _)| objects.contains_key(&hash))
    }

    /// True if `hash` was stored when this handle last listed its packs. For
    /// a caller that has just reloaded and checks many objects.
    pub(crate) fn indexed(&self, hash: Hash) -> Result<bool> {
        Ok(self.staged_here(hash) || self.find(hash)?.is_some())
    }

    /// True if `hash` is stored. Looks at the pack directory first, so a pack
    /// another process wrote or removed counts. An object another thread's
    /// batch has only staged does not: nothing may name it until it is written.
    pub fn exists(&self, hash: Hash) -> bool {
        self.staged_here(hash)
            || (self.sync(true, false).is_ok() && matches!(self.find(hash), Ok(Some(_))))
    }

    pub fn get(&self, hash: Hash) -> Result<Vec<u8>> {
        // The second pass lists the directory again: another process may have
        // written the object's pack, or moved the object to another.
        for again in [false, true] {
            if again {
                self.sync(true, false)?;
            }
            if let Some(found) = self.find(hash)? {
                let read = self.handles.read(&found).with_context(|| {
                    format!("reading object {hash} from {}", found.path.display())
                })?;
                if let Some(bytes) = read {
                    return Ok(bytes);
                }
                continue;
            }
            let staged = self.staged.lock().expect("staged objects poisoned");
            if let Some(bytes) = staged.values().find_map(|(objects, _)| objects.get(&hash)) {
                return Ok(bytes.to_vec());
            }
        }
        Err(anyhow!(
            "missing CAS object {} ({})",
            hash,
            self.root.display()
        ))
    }

    // True when a put of `hash` has nothing to write.
    fn held(&self, hash: Hash) -> Result<bool> {
        if self.staged_here(hash) {
            return Ok(true);
        }
        self.sync(false, false)?;
        match self.find(hash)? {
            Some(found) if young(found.age) => {
                crate::atomic::exposed(|| self.meta());
                // Its pack may be waiting on another batch's flush.
                let dir = self.root.join(PACK_DIR);
                crate::atomic::sync_reused(&dir)
                    .with_context(|| format!("failed syncing {}", dir.display()))?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn stage(&self, hash: Hash, bytes: Vec<u8>) -> Result<()> {
        let id = std::thread::current().id();
        let mut staged = self.staged.lock().expect("staged objects poisoned");
        let first = !staged.contains_key(&id);
        let (objects, size) = staged.entry(id).or_default();
        *size += bytes.len();
        objects.insert(hash, Arc::new(bytes));
        let size = *size;
        drop(staged);
        if first {
            let mine = Mine {
                store: self.clone(),
                id,
            };
            crate::atomic::before_naming(Box::new(move || mine.store.seal(mine.id)));
        }
        if size > STAGED_MAX {
            self.seal(id)?;
        }
        Ok(())
    }

    // Write a thread's staged objects as one pack. They read throughout:
    // staged until the index holds them.
    fn seal(&self, id: ThreadId) -> Result<()> {
        let mut items: Vec<(Hash, Arc<Vec<u8>>)> = self
            .staged
            .lock()
            .expect("staged objects poisoned")
            .get(&id)
            .map(|(objects, _)| objects.iter().map(|(h, b)| (*h, Arc::clone(b))).collect())
            .unwrap_or_default();
        if items.is_empty() {
            return Ok(());
        }
        items.sort_by_key(|i| i.0);
        let dir = self.root.join(PACK_DIR);
        create_dir_durable(&dir)
            .with_context(|| format!("failed creating pack dir {}", dir.display()))?;
        let sources = items.iter().map(|(h, b)| (*h, move || Ok(b.as_slice())));
        crate::atomic::exposed(|| self.meta());
        let written = packstore::write_pack(&dir, sources, None)?;
        self.handles.adopt(&written.pack.path, written.file);
        let packs = {
            let mut slot = self.packs.write().expect("pack index poisoned");
            slot.as_mut().map_or(0, |packs| {
                packs.wrote(&self.root, written.name, written.pack);
                packs.packs()
            })
        };
        if let Some((objects, size)) = self
            .staged
            .lock()
            .expect("staged objects poisoned")
            .get_mut(&id)
        {
            objects.clear();
            *size = 0;
        }
        if packs > packstore::MERGE_AT {
            let store = self.clone();
            crate::atomic::later(Box::new(move || store.tidy()));
        }
        Ok(())
    }

    // The database's `meta` folder, beside the store; a store on its own has none.
    fn meta(&self) -> Option<PathBuf> {
        let meta = self.root.parent()?.join("meta");
        meta.is_dir().then_some(meta)
    }

    // Merge this store's small packs unless other maintenance is running. A
    // write never fails on it; a store on its own is not tidied.
    fn tidy(&self) {
        let Some(meta) = self.meta() else {
            return;
        };
        // Whoever holds it is rewriting packs already.
        let Ok(_lock) = crate::lock::flock_exclusive(meta.join("maintenance.lock"), Duration::ZERO)
        else {
            return;
        };
        if packstore::merge(&self.root, false).is_ok() {
            let _ = self.sync(false, false);
        }
    }

    /// Store `bytes` under `hash`, treating the store as a content-addressed
    /// set: a put of an object already held writes nothing. Two writers of one
    /// hash may each store their own bytes (under encryption each has a fresh
    /// ciphertext); a read returns one of them whole.
    pub fn put_existing_hash(&self, hash: Hash, bytes: &[u8]) -> Result<()> {
        crate::atomic::batched(|| {
            if self.held(hash)? {
                return Ok(());
            }
            self.stage(hash, bytes.to_vec())
        })
    }

    pub fn put_many(&self, items: Vec<(Hash, Vec<u8>)>) -> Result<()> {
        crate::atomic::batched(|| {
            for (hash, bytes) in items {
                if !self.held(hash)? {
                    self.stage(hash, bytes)?;
                }
            }
            Ok(())
        })
    }

    pub fn put_and_hash<F>(&self, bytes: &[u8], hash_fn: F) -> Result<Hash>
    where
        F: Fn(&[u8]) -> Hash,
    {
        let hash = hash_fn(bytes);
        self.put_existing_hash(hash, bytes)?;
        Ok(hash)
    }

    pub fn verify_hash<F>(&self, bytes: &[u8], hash: Hash, hash_fn: F) -> Result<()>
    where
        F: Fn(&[u8]) -> Hash,
    {
        let computed = hash_fn(bytes);
        if computed != hash {
            return Err(anyhow!(
                "hash mismatch: expected {}, computed {}",
                hash,
                computed
            ));
        }
        Ok(())
    }

    /// Remove specific objects for authorized erasure (GDPR): every pack that
    /// holds one is rewritten without it. Deliberately deletes *reachable*
    /// content, the opposite of GC, so the caller must record a signed
    /// ErasureRecord and hold the maintenance lock.
    ///
    /// `physical` zero-overwrites each old pack before unlink, best-effort: on
    /// copy-on-write filesystems (APFS, Btrfs, ZFS) and on SSDs the original
    /// blocks may persist until reclaimed. Encryption does not change this:
    /// per-blob keys derive from the master key, so unlinking destroys no key.
    pub fn shred_many(&self, hashes: &[Hash], physical: bool) -> Result<()> {
        let targets: HashSet<Hash> = hashes.iter().copied().collect();
        if targets.is_empty() {
            return Ok(());
        }
        // A batch that has one staged must not write it out afterwards.
        for (objects, size) in self
            .staged
            .lock()
            .expect("staged objects poisoned")
            .values_mut()
        {
            objects.retain(|h, _| !targets.contains(h));
            *size = objects.values().map(|b| b.len()).sum();
        }
        // A writer that died mid-pack left its copy of the payload here.
        packstore::clear_temps(&self.root.join(PACK_DIR))?;
        // Named by what to drop, not what to keep: a keep-set from this
        // handle's index would take a pack written since for wholly dead.
        packstore::rewrite_packs_dropping(&self.root, &targets, physical)?;
        self.reload()
    }

    /// Flip the first stored byte of `hash` where it sits.
    #[cfg(test)]
    pub(crate) fn damage(&self, hash: Hash) {
        use std::os::unix::fs::FileExt;
        let found = self.find(hash).unwrap().expect("not stored");
        let f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(found.path.as_path())
            .unwrap();
        let mut byte = [0u8; 1];
        f.read_exact_at(&mut byte, found.offset).unwrap();
        byte[0] ^= 0xff;
        f.write_all_at(&byte, found.offset).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::atomic::Flush::{Barrier, Full, Plain};
    use crate::hash::hash_blob;

    fn store(tmp: &TempDir) -> CasStore {
        let cas = CasStore::new(tmp.path().join("cas"));
        cas.ensure_dir().unwrap();
        cas
    }

    fn many(n: usize) -> Vec<(Hash, Vec<u8>)> {
        (0..n)
            .map(|i| {
                let bytes = format!("object {i}").into_bytes();
                (hash_blob(&bytes), bytes)
            })
            .collect()
    }

    fn packs(cas: &CasStore) -> Vec<PathBuf> {
        packstore::scan(cas.root())
            .unwrap()
            .into_iter()
            .map(|p| p.path)
            .collect()
    }

    // Packs this handle looks up on disk.
    fn on_disk(cas: &CasStore) -> usize {
        let packs = cas.packs.read().unwrap();
        packs.as_ref().map_or(0, |p| p.on_disk())
    }

    fn backdate(cas: &CasStore) {
        let old = SystemTime::now() - Duration::from_secs(7200);
        for pack in packs(cas) {
            fs::File::open(pack).unwrap().set_modified(old).unwrap();
        }
    }

    #[test]
    fn cas_put_get_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let cas = store(&tmp);
        let h = cas.put_and_hash(b"abc", hash_blob).unwrap();
        assert_eq!(cas.get(h).unwrap(), b"abc");
        assert!(cas.exists(h));
        assert!(cas.get(hash_blob(b"nothing")).is_err());
    }

    #[test]
    fn a_lone_put_is_one_pack_and_one_flush() {
        let tmp = TempDir::new().unwrap();
        let cas = store(&tmp);
        cas.put_existing_hash(hash_blob(b"first"), b"first")
            .unwrap();
        crate::atomic::take_trace();

        cas.put_existing_hash(hash_blob(b"second"), b"second")
            .unwrap();
        assert_eq!(crate::atomic::take_trace(), [Barrier, Plain, Full]);
        assert_eq!(packs(&cas).len(), 2);
    }

    #[test]
    fn a_batch_writes_one_pack_and_reads_what_it_staged() {
        let tmp = TempDir::new().unwrap();
        let cas = store(&tmp);
        let items = many(3);
        let (first, _) = items[0];
        crate::atomic::take_trace();

        crate::atomic::batched(|| {
            cas.put_many(items.clone())?;
            cas.put_existing_hash(first, b"object 0")?;
            assert!(packs(&cas).is_empty());
            assert!(cas.exists(first));
            assert_eq!(cas.get(first)?, b"object 0");
            // Another thread reads it, and does not count it as stored.
            let other = cas.clone();
            let seen = std::thread::spawn(move || (other.get(first).is_ok(), other.exists(first)));
            assert_eq!(seen.join().unwrap(), (true, false));
            Ok(())
        })
        .unwrap();

        let trace = crate::atomic::take_trace();
        assert_eq!(trace.iter().filter(|f| **f == Barrier).count(), 1);
        assert_eq!(trace.iter().filter(|f| **f == Full).count(), 1);
        assert_eq!(packs(&cas).len(), 1);
        for (hash, bytes) in items {
            assert_eq!(CasStore::new(cas.root()).get(hash).unwrap(), bytes);
        }
    }

    #[test]
    fn a_seal_writes_the_pack_before_the_batch_ends() {
        let tmp = TempDir::new().unwrap();
        let cas = store(&tmp);
        let (a, b) = (hash_blob(b"a"), hash_blob(b"b"));
        crate::atomic::batched(|| {
            cas.put_existing_hash(a, b"a")?;
            crate::atomic::seal()?;
            assert_eq!(packs(&cas).len(), 1);
            assert!(CasStore::new(cas.root()).exists(a));
            cas.put_existing_hash(b, b"b")?;
            Ok(())
        })
        .unwrap();
        assert_eq!(packs(&cas).len(), 2);
        assert_eq!(cas.get(b).unwrap(), b"b");
    }

    #[test]
    fn staged_bytes_over_the_limit_are_written_early() {
        let tmp = TempDir::new().unwrap();
        let cas = store(&tmp);
        let items: Vec<(Hash, Vec<u8>)> = (0..5u8)
            .map(|i| {
                let bytes = vec![i; STAGED_MAX / 2];
                (hash_blob(&bytes), bytes)
            })
            .collect();
        crate::atomic::batched(|| {
            cas.put_many(items.clone())?;
            assert_eq!(packs(&cas).len(), 1);
            Ok(())
        })
        .unwrap();
        assert_eq!(packs(&cas).len(), 2);
        for (hash, bytes) in items {
            assert_eq!(cas.get(hash).unwrap(), bytes);
        }
    }

    #[test]
    fn a_batch_syncs_an_object_it_finds_already_stored() {
        let tmp = TempDir::new().unwrap();
        let cas = store(&tmp);
        let hash = hash_blob(b"held");
        cas.put_existing_hash(hash, b"held").unwrap();
        crate::atomic::take_trace();

        crate::atomic::batched(|| {
            cas.put_existing_hash(hash, b"held")?;
            assert_eq!(crate::atomic::take_trace(), [Plain]);
            Ok(())
        })
        .unwrap();
        assert_eq!(crate::atomic::take_trace(), [Full]);
        assert_eq!(packs(&cas).len(), 1);
    }

    #[test]
    fn a_bulk_put_of_stored_objects_flushes_once() {
        let tmp = TempDir::new().unwrap();
        let cas = store(&tmp);
        let items = many(4);
        cas.put_many(items.clone()).unwrap();
        crate::atomic::take_trace();

        cas.put_many(items).unwrap();
        assert_eq!(
            crate::atomic::take_trace(),
            [Plain, Plain, Plain, Plain, Full]
        );
        assert_eq!(packs(&cas).len(), 1);
    }

    #[test]
    fn an_object_in_an_old_pack_is_stored_again() {
        let tmp = TempDir::new().unwrap();
        let h = store(&tmp).put_and_hash(b"reused", hash_blob).unwrap();
        backdate(&store(&tmp));

        // Its old pack may be mid-rewrite by a collector: the new one holds it.
        let cas = store(&tmp);
        cas.put_existing_hash(h, b"reused").unwrap();
        assert_eq!(packs(&cas).len(), 2);
        cas.put_many(vec![(h, b"reused".to_vec())]).unwrap();
        assert_eq!(packs(&cas).len(), 2);
        assert_eq!(cas.get(h).unwrap(), b"reused");
    }

    #[test]
    fn a_dead_batch_leaves_nothing_staged() {
        let tmp = TempDir::new().unwrap();
        let cas = store(&tmp);
        let hash = hash_blob(b"left");
        let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::atomic::batched(|| -> Result<()> {
                cas.put_existing_hash(hash, b"left")?;
                panic!("killed before its pack")
            })
        }));
        assert!(died.is_err());
        assert!(!cas.exists(hash) && cas.get(hash).is_err());
        assert!(cas.staged.lock().unwrap().is_empty());
        assert!(packs(&cas).is_empty());
    }

    #[test]
    fn a_failed_batch_still_writes_what_it_stored() {
        let tmp = TempDir::new().unwrap();
        let cas = store(&tmp);
        let hash = hash_blob(b"kept");
        let failed = crate::atomic::batched(|| -> Result<()> {
            cas.put_existing_hash(hash, b"kept")?;
            Err(anyhow!("a later step failed"))
        });
        assert!(failed.is_err());
        assert_eq!(cas.get(hash).unwrap(), b"kept");
        assert!(crate::atomic::take_trace().contains(&Full));
    }

    #[test]
    fn a_lone_put_flushes_an_object_a_dead_batch_left() {
        let tmp = TempDir::new().unwrap();
        let cas = store(&tmp);
        let hash = hash_blob(b"left");
        let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::atomic::batched(|| -> Result<()> {
                cas.put_existing_hash(hash, b"left")?;
                crate::atomic::seal()?;
                panic!("killed before its flush")
            })
        }));
        assert!(died.is_err());
        let left = crate::atomic::take_trace();
        assert!(left.contains(&Barrier) && !left.contains(&Full), "{left:?}");

        cas.put_existing_hash(hash, b"left").unwrap();
        assert_eq!(crate::atomic::take_trace(), [Plain, Full]);
    }

    #[test]
    #[cfg(unix)]
    fn a_pack_is_read_through_the_handle_that_wrote_it() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        let cas = store(&tmp);
        let h = cas.put_and_hash(b"abc", hash_blob).unwrap();
        // A second open would be refused.
        let pack = packs(&cas).remove(0);
        fs::set_permissions(&pack, fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(cas.get(h).unwrap(), b"abc");
    }

    #[test]
    fn a_handle_sees_a_pack_another_handle_wrote() {
        let tmp = TempDir::new().unwrap();
        let reader = store(&tmp);
        let items = many(3);
        let (first, _) = items[0];
        let (second, _) = items[1];
        assert!(!reader.exists(first));
        assert!(reader.get(second).is_err());

        store(&tmp).put_many(items).unwrap();
        assert!(reader.exists(first));
        assert_eq!(reader.get(second).unwrap(), b"object 1");
    }

    #[test]
    fn a_handle_follows_an_object_to_the_pack_it_moved_to() {
        let tmp = TempDir::new().unwrap();
        let reader = store(&tmp);
        let items = many(4);
        for item in items.clone() {
            reader.put_many(vec![item]).unwrap();
        }
        assert_eq!(reader.get(items[0].0).unwrap(), b"object 0");

        let stats = packstore::merge(reader.root(), true).unwrap();
        assert_eq!(stats.merged_packs, 4);
        for (hash, bytes) in items {
            assert_eq!(reader.get(hash).unwrap(), bytes);
            assert!(reader.exists(hash));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_handle_searching_a_pack_on_disk_reads_through_its_loading() {
        let tmp = TempDir::new().unwrap();
        let items = many(40);
        store(&tmp).put_many(items.clone()).unwrap();

        // The pack is large enough to be searched; by the second pass it is loaded.
        let reader = store(&tmp);
        assert!(!reader.exists(hash_blob(b"absent")));
        assert_eq!(on_disk(&reader), 1);
        for _ in 0..2 {
            for (hash, bytes) in &items {
                assert!(reader.exists(*hash));
                assert_eq!(&reader.get(*hash).unwrap(), bytes);
            }
        }
        assert_eq!(on_disk(&reader), 0);
        assert!(!reader.exists(hash_blob(b"absent")));
    }

    #[cfg(unix)]
    #[test]
    fn a_handle_searching_a_pack_follows_what_an_erasure_kept() {
        let tmp = TempDir::new().unwrap();
        let items = many(40);
        let (target, _) = items[7];
        let (kept, _) = items[8];
        store(&tmp).put_many(items).unwrap();
        let reader = store(&tmp);
        assert!(reader.exists(target) && reader.exists(kept));
        assert_eq!(on_disk(&reader), 1);

        // The reader's open handle now reads zeros where the index was.
        store(&tmp).shred_many(&[target], true).unwrap();
        assert!(reader.exists(kept));
        assert_eq!(reader.get(kept).unwrap(), b"object 8");
        assert!(!reader.exists(target) && reader.get(target).is_err());
    }

    #[test]
    fn a_damaged_pack_fails_reads_instead_of_hiding_objects() {
        let tmp = TempDir::new().unwrap();
        let hash = store(&tmp).put_and_hash(b"stored", hash_blob).unwrap();
        let pack = packs(&store(&tmp)).remove(0);
        let len = fs::metadata(&pack).unwrap().len();
        fs::OpenOptions::new()
            .write(true)
            .open(&pack)
            .unwrap()
            .set_len(len - 1)
            .unwrap();

        let cas = store(&tmp);
        let err = cas.get(hash).unwrap_err();
        assert!(format!("{err:#}").contains("damaged"), "{err:#}");
        assert!(cas.reload().is_err());
        assert!(cas.put_existing_hash(hash, b"stored").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn an_erased_object_is_overwritten_in_its_pack() {
        let tmp = TempDir::new().unwrap();
        let cas = store(&tmp);
        let items = many(20);
        let (target, secret) = items[7].clone();
        let (kept, _) = items[8];
        cas.put_many(items).unwrap();
        let held = fs::File::open(packs(&cas).remove(0)).unwrap();

        cas.shred_many(&[target], true).unwrap();

        // The unlinked file's blocks, read through a handle opened before.
        let mut old = Vec::new();
        std::io::Read::read_to_end(&mut &held, &mut old).unwrap();
        assert!(!old.is_empty() && old.iter().all(|b| *b == 0));
        assert!(!old.windows(secret.len()).any(|w| w == secret));
        assert!(!cas.exists(target) && cas.get(target).is_err());
        assert_eq!(cas.get(kept).unwrap(), b"object 8");
    }

    #[test]
    fn shred_removes_every_copy_and_a_staged_one() {
        let tmp = TempDir::new().unwrap();
        let cas = store(&tmp);
        let hash = hash_blob(b"erase me");
        cas.put_existing_hash(hash, b"erase me").unwrap();
        backdate(&cas);
        store(&tmp).put_existing_hash(hash, b"erase me").unwrap();
        assert_eq!(packs(&cas).len(), 2);

        cas.shred_many(&[hash], true).unwrap();
        assert!(packs(&cas).is_empty() && !cas.exists(hash));

        crate::atomic::batched(|| {
            cas.put_existing_hash(hash, b"erase me")?;
            cas.shred_many(&[hash], true)
        })
        .unwrap();
        assert!(packs(&cas).is_empty() && !cas.exists(hash));
    }

    #[test]
    fn shred_removes_a_dead_writers_temp_of_the_blob() {
        let tmp = TempDir::new().unwrap();
        let cas = store(&tmp);
        let hash = hash_blob(b"erase me");
        cas.put_existing_hash(hash, b"erase me").unwrap();
        let orphan = cas
            .root()
            .join(PACK_DIR)
            .join(format!(".pack.tmp-{}-1-0", i32::MAX as u32));
        fs::write(&orphan, b"erase me").unwrap();

        cas.shred_many(&[hash], true).unwrap();
        assert!(!cas.exists(hash));
        assert!(!orphan.exists(), "the payload outlived its erasure");
    }

    #[test]
    fn a_write_merges_small_packs_once_there_are_many() {
        let tmp = TempDir::new().unwrap();
        let alone = store(&tmp);
        let items = many(packstore::MERGE_AT + 8);
        for item in items.clone() {
            alone.put_many(vec![item]).unwrap();
        }
        assert_eq!(packs(&alone).len(), items.len());

        // Beside a database's `meta`, where the maintenance lock lives.
        fs::create_dir_all(tmp.path().join("meta")).unwrap();
        let cas = store(&tmp);
        cas.put_existing_hash(hash_blob(b"one more"), b"one more")
            .unwrap();
        assert!(packs(&cas).len() < 8, "{} packs", packs(&cas).len());
        for (hash, bytes) in items {
            assert_eq!(cas.get(hash).unwrap(), bytes);
        }
    }

    #[test]
    fn a_held_maintenance_lock_puts_the_merge_off() {
        let tmp = TempDir::new().unwrap();
        fs::create_dir_all(tmp.path().join("meta")).unwrap();
        let _held = crate::lock::flock_exclusive(
            tmp.path().join("meta").join("maintenance.lock"),
            Duration::from_secs(1),
        )
        .unwrap();
        let cas = store(&tmp);
        let items = many(packstore::MERGE_AT + 4);
        for item in items.clone() {
            cas.put_many(vec![item]).unwrap();
        }
        assert_eq!(packs(&cas).len(), items.len());
    }

    #[test]
    fn cas_verify_hash_detects_mismatch() {
        let dir = TempDir::new().unwrap();
        let cas = CasStore::new(dir.path());
        let expected = hash_blob(b"a");
        assert!(cas.verify_hash(b"b", expected, hash_blob).is_err());
    }

    /// Concurrent writers for the same hash that supply *different* bytes (the
    /// case under encryption, where each writer produces a fresh ciphertext)
    /// each store a whole copy; a read returns one of them, never a mix.
    #[test]
    fn cas_concurrent_writers_with_different_bytes_converge() {
        use std::sync::Barrier;

        let dir = TempDir::new().unwrap();
        let cas = Arc::new(CasStore::new(dir.path()));
        cas.ensure_dir().unwrap();
        let target_hash = hash_blob(b"plaintext");

        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::new();
        for i in 0..8u8 {
            let cas = Arc::clone(&cas);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                // Distinct payload per thread, all sharing `target_hash`.
                let payload = vec![i; 64];
                cas.put_existing_hash(target_hash, &payload).unwrap();
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        assert!(cas.exists(target_hash));
        let stored = cas.get(target_hash).unwrap();
        let matches_a_writer = (0..8u8).any(|i| stored == vec![i; 64]);
        assert!(
            matches_a_writer,
            "stored bytes don't match any writer's input"
        );

        let leftovers: Vec<_> = fs::read_dir(dir.path().join(PACK_DIR))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .filter(|n| n.to_str().is_some_and(|n| n.contains(".tmp-")))
            .collect();
        assert!(leftovers.is_empty(), "temp file leaked: {leftovers:?}");
    }
}
