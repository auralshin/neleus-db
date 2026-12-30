//! Pack files: every object of a content-addressed (`CasStore`) root sits in one.
//!
//! ```text
//! pack/pack-<name>.pack   "NELPACK3" | u32 ver
//!                         per entry: 32B hash | u64 len | data
//!                         index, per entry, by hash: 32B hash | u64 offset | u64 len
//!                         fanout, per bucket: u32 entries in it and below
//!                         u64 index offset | u64 fanout offset
//!                         32B BLAKE3 of index and fanout
//!                         32B BLAKE3 over all of the above
//! ```
//!
//! The index is found from the tail alone. A hash's leading bits name its
//! bucket, and the fanout says where each bucket's entries lie, so a large
//! pack's index is read one bucket at a time. A pack is written under a temp name,
//! renamed into place and never changed after, and `<name>` is random: a path
//! names one file for good, and two packs may hold the same object. Bytes are
//! copied verbatim (below the crypto boundary), so no rewrite needs a password.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::hash::BuildHasher;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, anyhow, bail};
use blake3::Hasher;

use crate::atomic::{build_temp_name, maybe_sync_dir, maybe_sync_file};
use crate::hash::Hash;

const PACK_MAGIC: &[u8; 8] = b"NELPACK3";
const FORMAT_VERSION: u32 = 3;
const HEADER: u64 = 12;
const ENTRY: usize = 48;
const TAIL: u64 = 80;
/// Index entries a bucket holds on average.
const BUCKET: usize = 16;
/// A pack with a bucket over this is loaded, not searched: a peer can choose
/// hashes that share their leading bits.
const BUCKET_MAX: u32 = if cfg!(test) { 32 } else { 1024 };
/// Packs a store keeps open for reading.
#[cfg(unix)]
const OPEN_PACKS: usize = 16;
/// A directory time this close to its listing may hide a later change.
const RACY: Duration = Duration::from_secs(2);
/// A pack of at least this many objects keeps its index on disk: loading it
/// costs more than the lookups of a short process.
const SEARCH_FROM: u64 = if cfg!(test) { 8 } else { 1024 };
/// A searched pack's index is loaded once it has answered one lookup for
/// every this many of its objects: by then searching has cost what loading does.
const LOAD_PER: u64 = if cfg!(test) { 1 } else { 64 };
/// More packs than this in a store, and a write merges the small ones.
pub(crate) const MERGE_AT: usize = 32;

/// Subdirectory under a CAS root holding the packs.
pub const PACK_DIR: &str = "pack";

/// Summary of a single pack on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackInfo {
    pub id: String,
    pub entries: usize,
    pub bytes: u64,
}

/// Outcome of a [`merge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RepackStats {
    /// Objects in the merged pack.
    pub packed_objects: usize,
    /// Their bytes (excludes header, index and tail).
    pub pack_bytes: u64,
    /// Packs the merged one replaced.
    pub merged_packs: usize,
}

/// A pack whose index cannot be read, as [`repair`] found it.
#[derive(Debug, Clone)]
pub struct Damage {
    pub path: PathBuf,
    /// Why its index could not be read.
    pub why: String,
    /// Objects still whole in it.
    pub kept: usize,
    /// False when it ends before its index: objects past the cut are gone.
    pub complete: bool,
}

/// One pack's index, as read from disk.
#[derive(Debug)]
pub(crate) struct Pack {
    pub path: PathBuf,
    /// When its newest object was written: garbage collection's grace runs
    /// from here, and a rewrite carries it over.
    pub age: SystemTime,
    /// `(hash, offset, len)` of each object.
    pub entries: Vec<(Hash, u64, u64)>,
}

impl Pack {
    fn bytes(&self) -> u64 {
        self.entries.iter().map(|e| e.2).sum()
    }
}

/// Where an object is, and how old its pack is.
#[derive(Debug, Clone)]
pub(crate) struct Found {
    pub path: Arc<PathBuf>,
    pub offset: u64,
    pub len: u64,
    pub age: SystemTime,
}

pub(crate) enum Lookup {
    Hit(Found),
    Miss,
    /// Its pack is gone; another may hold it, and only a reload can tell.
    Stale,
}

// A pack's index can carry addresses a peer chose, so every byte of a key is
// folded with secrets of this process: no pack can be built to collide. Two
// multiplies, where the default hasher costs more than the rest of an insert.
#[derive(Debug, Clone, Copy)]
struct Folded([u64; 4]);

impl Default for Folded {
    fn default() -> Self {
        let secret = std::hash::RandomState::new();
        Self(std::array::from_fn(|i| secret.hash_one(i)))
    }
}

impl BuildHasher for Folded {
    type Hasher = Fold;
    fn build_hasher(&self) -> Fold {
        Fold(self.0, 0)
    }
}

struct Fold([u64; 4], u64);

impl std::hash::Hasher for Fold {
    fn write(&mut self, bytes: &[u8]) {
        // One whole key a call; a key fed in pieces would hash to nothing.
        debug_assert_eq!(bytes.len(), 32);
        let mul = |a: u64, b: u64| {
            let m = a as u128 * b as u128;
            (m >> 64) as u64 ^ m as u64
        };
        let (words, _) = bytes.as_chunks::<8>();
        for (i, pair) in words.chunks(2).enumerate() {
            let word = |j: usize| pair.get(j).map_or(0, |w| u64::from_le_bytes(*w));
            self.1 ^= mul(
                word(0) ^ self.0[2 * i % 4],
                word(1) ^ self.0[(2 * i + 1) % 4],
            );
        }
    }
    fn write_usize(&mut self, _: usize) {}
    fn finish(&self) -> u64 {
        self.1
    }
}

#[derive(Debug, Clone, Copy)]
struct Loc {
    slot: u32,
    offset: u64,
    len: u64,
}

#[derive(Debug)]
struct Slot {
    pack: Option<(Arc<PathBuf>, SystemTime)>,
    // Entries that point here; a slot is reused once its pack is gone and none do.
    refs: u32,
}

// A pack whose index is searched on disk.
#[derive(Debug)]
struct Searched {
    slot: u32,
    age: SystemTime,
    // Where its index starts, and how many entries it has.
    at: u64,
    count: u64,
    fanout: Vec<u32>,
    lookups: AtomicU64,
}

impl Searched {
    fn due(&self) -> bool {
        self.lookups.load(Relaxed).saturating_mul(LOAD_PER) >= self.count
    }
}

/// Index over a CAS root's packs, kept current by [`PackSet::sync`]: small
/// packs' entries in memory, large packs searched on disk until loaded.
#[derive(Debug, Default)]
pub(crate) struct PackSet {
    entries: HashMap<Hash, Loc, Folded>,
    // Newest first.
    searched: Vec<Searched>,
    // Set by a lookup once a searched pack is worth loading.
    due: AtomicBool,
    // Load and check every index, whatever its size.
    whole: bool,
    slots: Vec<Slot>,
    free: Vec<u32>,
    names: HashMap<OsString, u32>,
    // The directory's time, read before the listing this index reflects.
    seen: Option<SystemTime>,
    racy: bool,
}

impl PackSet {
    /// Every pack under `cas_root`. Fails on one that cannot be read: an
    /// index missing a pack would report stored objects as absent. `whole`
    /// loads and checks every index; without it a large pack's is checked
    /// only where a lookup reads it.
    pub(crate) fn load(cas_root: &Path, whole: bool) -> Result<Self> {
        let mut set = Self {
            whole,
            ..Self::default()
        };
        set.sync(cas_root)?;
        Ok(set)
    }

    /// True when the pack directory may differ from what was listed.
    /// `strict` also distrusts a time too recent to tell.
    pub(crate) fn changed(&self, cas_root: &Path, strict: bool) -> bool {
        dir_time(&cas_root.join(PACK_DIR)) != self.seen || (strict && self.racy)
    }

    /// List the directory again: index the packs that are new, drop the ones
    /// that left.
    pub(crate) fn sync(&mut self, cas_root: &Path) -> Result<()> {
        // A pack gone between a listing and its open may have been merged
        // into one that listing missed: list again.
        for _ in 0..8 {
            if self.list(cas_root)? {
                return Ok(());
            }
        }
        // Still moving: the next look lists again.
        self.seen = None;
        Ok(())
    }

    // False when a listed pack was gone by the time it was opened.
    fn list(&mut self, cas_root: &Path) -> Result<bool> {
        let dir = cas_root.join(PACK_DIR);
        let now = SystemTime::now();
        let seen = dir_time(&dir);
        let listed: HashSet<OsString> = pack_names(&dir)?.into_iter().collect();
        let gone: Vec<OsString> = self
            .names
            .keys()
            .filter(|n| !listed.contains(*n))
            .cloned()
            .collect();
        for name in gone {
            if let Some(slot) = self.names.remove(&name) {
                self.slots[slot as usize].pack = None;
                self.searched.retain(|s| s.slot != slot);
                self.release(slot, 0);
            }
        }
        let mut all = true;
        for name in listed {
            if self.names.contains_key(&name) {
                continue;
            }
            match open_pack(&dir.join(&name), !self.whole)?.map(|(index, _)| index) {
                Some(Index::Loaded(pack)) => self.add(name, pack),
                Some(Index::OnDisk {
                    path,
                    age,
                    at,
                    count,
                    fanout,
                }) => {
                    let slot = self.place(path, age);
                    self.names.insert(name, slot);
                    let lookups = AtomicU64::new(0);
                    self.searched.push(Searched {
                        slot,
                        age,
                        at,
                        count,
                        fanout,
                        lookups,
                    });
                    self.searched.sort_by_key(|s| std::cmp::Reverse(s.age));
                }
                None => all = false,
            }
        }
        self.seen = seen;
        self.racy = seen.is_some_and(|t| now.duration_since(t).map_or(true, |d| d < RACY));
        Ok(all)
    }

    /// Index a pack this process just wrote, without listing the directory:
    /// its new time is taken as seen. Another process's pack from the same
    /// moment shows on the next strict look, since the time is recent.
    pub(crate) fn wrote(&mut self, cas_root: &Path, name: OsString, pack: Pack) {
        self.add(name, pack);
        self.seen = dir_time(&cas_root.join(PACK_DIR));
        self.racy = true;
    }

    fn add(&mut self, name: OsString, pack: Pack) {
        if self.names.contains_key(&name) {
            return;
        }
        let slot = self.place(pack.path, pack.age);
        self.fill(slot, pack.entries);
        self.names.insert(name, slot);
    }

    fn place(&mut self, path: PathBuf, age: SystemTime) -> u32 {
        let slot = self.free.pop().unwrap_or_else(|| {
            self.slots.push(Slot {
                pack: None,
                refs: 0,
            });
            self.slots.len() as u32 - 1
        });
        self.slots[slot as usize].pack = Some((Arc::new(path), age));
        slot
    }

    fn fill(&mut self, slot: u32, entries: Vec<(Hash, u64, u64)>) {
        self.entries.reserve(entries.len());
        for (hash, offset, len) in entries {
            match self.entries.insert(hash, Loc { slot, offset, len }) {
                // Twice in one pack: the count stays.
                Some(old) if old.slot == slot => {}
                Some(old) => {
                    self.slots[slot as usize].refs += 1;
                    self.release(old.slot, 1);
                }
                None => self.slots[slot as usize].refs += 1,
            }
        }
    }

    fn release(&mut self, slot: u32, refs: u32) {
        let s = &mut self.slots[slot as usize];
        s.refs -= refs;
        if s.refs == 0 && s.pack.is_none() && !self.free.contains(&slot) {
            self.free.push(slot);
        }
    }

    pub(crate) fn find(&self, hash: Hash, handles: &Handles) -> Result<Lookup> {
        if let Some(loc) = self.entries.get(&hash) {
            return Ok(match &self.slots[loc.slot as usize].pack {
                Some((path, age)) => Lookup::Hit(Found {
                    path: Arc::clone(path),
                    offset: loc.offset,
                    len: loc.len,
                    age: *age,
                }),
                None => Lookup::Stale,
            });
        }
        #[cfg(unix)]
        for s in &self.searched {
            let Some((path, _)) = &self.slots[s.slot as usize].pack else {
                continue;
            };
            match self.search(s, path, hash, handles)? {
                Lookup::Miss => {}
                found => return Ok(found),
            }
        }
        #[cfg(not(unix))]
        let _ = handles;
        Ok(Lookup::Miss)
    }

    #[cfg(unix)]
    fn search(
        &self,
        s: &Searched,
        path: &Arc<PathBuf>,
        hash: Hash,
        handles: &Handles,
    ) -> Result<Lookup> {
        let buckets = s.fanout.len();
        let bucket = bucket_of(&hash, buckets);
        let from = bucket.checked_sub(1).map_or(0, |b| s.fanout[b]) as u64;
        let to = s.fanout[bucket] as u64;
        // With the entry on each side: they show the bucket is all here.
        let (lo, hi) = (from.saturating_sub(1), (to + 1).min(s.count));
        let Some(f) = handles.open(path)? else {
            return Ok(Lookup::Stale);
        };
        s.lookups.fetch_add(1, Relaxed);
        if s.due() {
            self.due.store(true, Relaxed);
        }
        let read = slice(&f.0, s.at + lo * ENTRY as u64, (hi - lo) * ENTRY as u64);
        let mut found = None;
        let sound = read.is_ok_and(|read| {
            read.as_chunks::<ENTRY>().0.iter().zip(lo..).all(|(e, i)| {
                let (h, offset, len) = entry(e);
                let held = bucket_of(&h, buckets);
                if i < from {
                    return held < bucket;
                }
                if i >= to {
                    return held > bucket;
                }
                if h == hash {
                    found = Some((offset, len));
                }
                held == bucket && within(offset, len, s.at)
            })
        });
        // An erasure zeroes a pack once its path is gone, and zeros are no
        // entries of this bucket: a bucket that reads sound is the pack's own.
        if !sound {
            return match handles.named(path, &f)? {
                true => Err(damaged(path, "an index entry is out of place")),
                false => Ok(Lookup::Stale),
            };
        }
        Ok(found.map_or(Lookup::Miss, |(offset, len)| {
            Lookup::Hit(Found {
                path: Arc::clone(path),
                offset,
                len,
                age: s.age,
            })
        }))
    }

    /// True once a searched pack has answered enough lookups to be loaded.
    pub(crate) fn due(&self) -> bool {
        self.due.load(Relaxed)
    }

    /// Load and check the index of every searched pack that is due.
    pub(crate) fn load_due(&mut self) -> Result<()> {
        *self.due.get_mut() = false;
        let mut i = 0;
        while i < self.searched.len() {
            let slot = self.searched[i].slot;
            let path = match &self.slots[slot as usize].pack {
                Some((path, _)) if self.searched[i].due() => Arc::clone(path),
                _ => {
                    i += 1;
                    continue;
                }
            };
            let loaded = read_index(&path)?;
            self.searched.remove(i);
            match loaded {
                Some(pack) => self.fill(slot, pack.entries),
                // Gone since it was listed: list again.
                None => self.seen = None,
            }
        }
        Ok(())
    }

    pub(crate) fn packs(&self) -> usize {
        self.names.len()
    }

    /// Packs whose index is still on disk.
    #[cfg(test)]
    pub(crate) fn on_disk(&self) -> usize {
        self.searched.len()
    }
}

// An open pack with the device and inode it was opened on.
#[cfg(unix)]
type Opened = Arc<(File, u64, u64)>;

/// The packs a store has open for reading.
#[derive(Debug, Default)]
pub(crate) struct Handles {
    #[cfg(unix)]
    open: std::sync::Mutex<HashMap<Arc<PathBuf>, Opened>>,
}

impl Handles {
    /// The pack at `path`, kept open. `None` when it is gone.
    #[cfg(unix)]
    fn open(&self, path: &Arc<PathBuf>) -> Result<Option<Opened>> {
        use std::os::unix::fs::MetadataExt;
        let mut open = self.open.lock().expect("pack handles poisoned");
        if let Some(f) = open.get(path) {
            return Ok(Some(Arc::clone(f)));
        }
        let f = match File::open(path.as_path()) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let at = f.metadata()?;
        let f = Arc::new((f, at.dev(), at.ino()));
        if open.len() >= OPEN_PACKS {
            open.clear();
        }
        open.insert(Arc::clone(path), Arc::clone(&f));
        Ok(Some(f))
    }

    /// Read the pack at `path` through `f`, the handle that wrote it.
    #[cfg(unix)]
    pub(crate) fn adopt(&self, path: &Path, f: File) {
        use std::os::unix::fs::MetadataExt;
        let Ok(at) = f.metadata() else {
            return;
        };
        let mut open = self.open.lock().expect("pack handles poisoned");
        if open.len() >= OPEN_PACKS {
            open.clear();
        }
        open.insert(
            Arc::new(path.to_path_buf()),
            Arc::new((f, at.dev(), at.ino())),
        );
    }

    #[cfg(not(unix))]
    pub(crate) fn adopt(&self, _: &Path, _: File) {}

    /// True while `path` still names the file `f` was opened on; a handle
    /// that fails this is dropped. A link count would miss a file kept open.
    #[cfg(unix)]
    fn named(&self, path: &Arc<PathBuf>, f: &Opened) -> Result<bool> {
        use std::os::unix::fs::MetadataExt;
        let named = match fs::metadata(path.as_path()) {
            Ok(now) => (now.dev(), now.ino()) == (f.1, f.2),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        if !named {
            self.open
                .lock()
                .expect("pack handles poisoned")
                .remove(path);
        }
        Ok(named)
    }

    /// The bytes at `found`, or `None` when its pack is gone.
    #[cfg(unix)]
    pub(crate) fn read(&self, found: &Found) -> Result<Option<Vec<u8>>> {
        use std::os::unix::fs::FileExt;
        let Some(f) = self.open(&found.path)? else {
            return Ok(None);
        };
        let mut buf = vec![0u8; found.len as usize];
        f.0.read_exact_at(&mut buf, found.offset)?;
        // Checked after the read: an erased pack leaves its path before it is
        // overwritten, so bytes read while the path still names this file are
        // the object's.
        Ok(self.named(&found.path, &f)?.then_some(buf))
    }

    #[cfg(not(unix))]
    pub(crate) fn read(&self, found: &Found) -> Result<Option<Vec<u8>>> {
        match File::open(found.path.as_path()) {
            Ok(f) => Ok(Some(slice(&f, found.offset, found.len)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub(crate) fn clear(&self) {
        #[cfg(unix)]
        self.open.lock().expect("pack handles poisoned").clear();
    }
}

fn dir_time(dir: &Path) -> Option<SystemTime> {
    fs::metadata(dir).and_then(|m| m.modified()).ok()
}

/// Names of the packs in `dir`; a temp is not one. None when it does not exist.
fn pack_names(dir: &Path) -> Result<Vec<OsString>> {
    let read_dir = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("reading pack dir {}", dir.display())),
    };
    let mut names = Vec::new();
    for entry in read_dir {
        let name = entry?.file_name();
        if name
            .to_str()
            .is_some_and(|n| n.starts_with("pack-") && n.ends_with(".pack"))
        {
            names.push(name);
        }
    }
    Ok(names)
}

#[cfg(unix)]
pub(crate) fn slice(f: &File, offset: u64, len: u64) -> Result<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let mut buf = vec![0u8; len as usize];
    f.read_exact_at(&mut buf, offset)?;
    Ok(buf)
}

#[cfg(not(unix))]
pub(crate) fn slice(mut f: &File, offset: u64, len: u64) -> Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    f.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; len as usize];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

/// A pack's index, loaded and checked. `None` when the file is gone.
fn read_index(path: &Path) -> Result<Option<Pack>> {
    Ok(open_index(path)?.map(|(pack, _)| pack))
}

/// [`read_index`] with the pack left open, for a caller that reads it next.
fn open_index(path: &Path) -> Result<Option<(Pack, File)>> {
    Ok(match open_pack(path, false)? {
        Some((Index::Loaded(pack), f)) => Some((pack, f)),
        _ => None,
    })
}

// A pack's index as a store takes it up.
enum Index {
    Loaded(Pack),
    // Left where it is: `count` entries at `at`, found through `fanout`.
    OnDisk {
        path: PathBuf,
        age: SystemTime,
        at: u64,
        count: u64,
        fanout: Vec<u32>,
    },
}

/// Open a pack and find its index from its tail. `lazy` leaves a large
/// pack's index on disk, unread. `None` when the file is gone.
fn open_pack(path: &Path, lazy: bool) -> Result<Option<(Index, File)>> {
    let f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("opening pack {}", path.display())),
    };
    match parse_index(&f, path, lazy && cfg!(unix)) {
        // Retired while it was read: an erasure is overwriting it.
        Err(_) if !names(path, &f) => Ok(None),
        parsed => parsed.map(|index| Some((index, f))),
    }
}

fn damaged(path: &Path, why: &str) -> anyhow::Error {
    anyhow!("pack {} is damaged: {why}", path.display())
}

fn entry(e: &[u8; ENTRY]) -> (Hash, u64, u64) {
    let word = |i: usize| u64::from_le_bytes(e[i..i + 8].try_into().unwrap());
    (
        Hash::from_bytes(e[0..32].try_into().unwrap()),
        word(32),
        word(40),
    )
}

// True when an object at `offset` lies between the header and the index.
fn within(offset: u64, len: u64, index_at: u64) -> bool {
    offset >= HEADER && offset.checked_add(len).is_some_and(|end| end <= index_at)
}

// The bucket of `hash` among `buckets`, a power of two: its leading bits.
fn bucket_of(hash: &Hash, buckets: usize) -> usize {
    let lead = u32::from_be_bytes(hash.as_bytes()[0..4].try_into().unwrap());
    ((lead as u64 * buckets as u64) >> 32) as usize
}

// For entries sorted by hash: how many lie in each bucket and below.
fn fanout_of(sorted: &[(Hash, u64, u64)]) -> Vec<u32> {
    let buckets = (sorted.len() / BUCKET).max(1).next_power_of_two();
    let mut fanout = vec![0u32; buckets];
    for (hash, _, _) in sorted {
        fanout[bucket_of(hash, buckets)] += 1;
    }
    let mut below = 0;
    for n in &mut fanout {
        below += *n;
        *n = below;
    }
    fanout
}

fn words(bytes: &[u8]) -> Vec<u32> {
    let (words, _) = bytes.as_chunks::<4>();
    words.iter().map(|w| u32::from_le_bytes(*w)).collect()
}

// True while `path` still names the open file.
fn names(path: &Path, f: &File) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let id = |m: &fs::Metadata| (m.dev(), m.ino());
        matches!((fs::metadata(path), f.metadata()), (Ok(a), Ok(b)) if id(&a) == id(&b))
    }
    #[cfg(not(unix))]
    {
        let _ = f;
        path.exists()
    }
}

fn parse_index(f: &File, path: &Path, lazy: bool) -> Result<Index> {
    let meta = f.metadata()?;
    let bad = |why: &str| damaged(path, why);
    let Some(body) = meta.len().checked_sub(TAIL).filter(|b| *b >= HEADER) else {
        return Err(bad("too short"));
    };
    let tail = slice(f, body, TAIL).map_err(|_| bad("unreadable tail"))?;
    let index_at = u64::from_le_bytes(tail[0..8].try_into().unwrap());
    let fanout_at = u64::from_le_bytes(tail[8..16].try_into().unwrap());
    let index_len = fanout_at
        .checked_sub(index_at)
        .filter(|n| index_at >= HEADER && fanout_at <= body && n % ENTRY as u64 == 0)
        .ok_or_else(|| bad("index out of range"))?;
    let buckets = (body - fanout_at) / 4;
    if (body - fanout_at) % 4 != 0 || !buckets.is_power_of_two() {
        return Err(bad("fanout out of range"));
    }
    let count = index_len / ENTRY as u64;
    if lazy && count >= SEARCH_FROM {
        let fanout =
            words(&slice(f, fanout_at, buckets * 4).map_err(|_| bad("unreadable fanout"))?);
        let mut below = 0;
        let even = fanout.iter().all(|n| {
            let held = n.checked_sub(below);
            below = *n;
            held.is_some_and(|h| h <= BUCKET_MAX)
        });
        // One that is not is loaded below, which also tells damage from skew.
        if even && below as u64 == count {
            return Ok(Index::OnDisk {
                path: path.to_path_buf(),
                age: meta.modified()?,
                at: index_at,
                count,
                fanout,
            });
        }
    }
    let both = slice(f, index_at, body - index_at).map_err(|_| bad("unreadable index"))?;
    if blake3::hash(&both).as_bytes() != &tail[16..48] {
        return Err(bad("index check failed"));
    }
    let (index, fanout) = both.split_at(index_len as usize);
    let mut entries: Vec<(Hash, u64, u64)> = Vec::with_capacity(index.len() / ENTRY);
    for e in index.as_chunks::<ENTRY>().0 {
        let (hash, offset, len) = entry(e);
        if entries.last().is_some_and(|last| last.0 > hash) {
            return Err(bad("index out of order"));
        }
        if !within(offset, len, index_at) {
            return Err(bad("an entry points outside it"));
        }
        entries.push((hash, offset, len));
    }
    if words(fanout) != fanout_of(&entries) {
        return Err(bad("fanout does not match the index"));
    }
    Ok(Index::Loaded(Pack {
        path: path.to_path_buf(),
        age: meta.modified()?,
        entries,
    }))
}

/// Every pack under `cas_root` as it is on disk now, by name.
pub(crate) fn scan(cas_root: &Path) -> Result<Vec<Pack>> {
    let dir = cas_root.join(PACK_DIR);
    let mut names = pack_names(&dir)?;
    names.sort();
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        if let Some(pack) = read_index(&dir.join(name))? {
            out.push(pack);
        }
    }
    Ok(out)
}

pub(crate) struct Written {
    pub name: OsString,
    pub pack: Pack,
    pub bytes: u64,
    /// The pack, still open.
    pub file: File,
}

/// Write the objects as one new pack. Each source is a thunk, so a rewrite
/// holds one object in memory at a time. `age` is the age the pack takes, set
/// before it is visible; none means now.
pub(crate) fn write_pack<I, F, B>(
    pack_dir: &Path,
    sources: I,
    age: Option<SystemTime>,
) -> Result<Written>
where
    I: IntoIterator<Item = (Hash, F)>,
    F: FnOnce() -> Result<B>,
    B: AsRef<[u8]>,
{
    let tmp = pack_dir.join(build_temp_name("pack")?);
    let written: Result<Written> = (|| {
        let mut w = BufWriter::new(
            OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&tmp)
                .with_context(|| format!("creating temp pack {}", tmp.display()))?,
        );
        let mut h = Hasher::new();
        let mut pos = 0u64;
        let mut bytes = 0u64;
        wh(&mut w, &mut h, &mut pos, PACK_MAGIC)?;
        wh(&mut w, &mut h, &mut pos, &FORMAT_VERSION.to_le_bytes())?;

        let mut entries: Vec<(Hash, u64, u64)> = Vec::new();
        for (hash, source) in sources {
            let data = source()?;
            let data = data.as_ref();
            let len = data.len() as u64;
            wh(&mut w, &mut h, &mut pos, hash.as_bytes())?;
            wh(&mut w, &mut h, &mut pos, &len.to_le_bytes())?;
            entries.push((hash, pos, len));
            wh(&mut w, &mut h, &mut pos, data)?;
            bytes += len;
        }
        if entries.is_empty() {
            bail!("a pack holds at least one object");
        }
        if u32::try_from(entries.len()).is_err() {
            bail!("a pack holds fewer than 2^32 objects");
        }
        let index_at = pos;
        // By hash, whatever order the objects came in: a bucket is a run of it.
        entries.sort_by_key(|e| e.0);
        let mut index = Vec::with_capacity(entries.len() * (ENTRY + 1));
        for (hash, offset, len) in &entries {
            index.extend_from_slice(hash.as_bytes());
            index.extend_from_slice(&offset.to_le_bytes());
            index.extend_from_slice(&len.to_le_bytes());
        }
        let fanout_at = index_at + index.len() as u64;
        for n in fanout_of(&entries) {
            index.extend_from_slice(&n.to_le_bytes());
        }
        wh(&mut w, &mut h, &mut pos, &index)?;
        wh(&mut w, &mut h, &mut pos, &index_at.to_le_bytes())?;
        wh(&mut w, &mut h, &mut pos, &fanout_at.to_le_bytes())?;
        wh(&mut w, &mut h, &mut pos, blake3::hash(&index).as_bytes())?;
        w.write_all(h.finalize().as_bytes())?;
        let f = w.into_inner().map_err(|e| anyhow!("flushing pack: {e}"))?;
        // Before the rename: a rewritten pack is never young, even briefly.
        if let Some(age) = age {
            f.set_times(fs::FileTimes::new().set_modified(age))?;
        }
        maybe_sync_file(&f)?;
        let age = f.metadata()?.modified()?;

        let mut id = [0u8; 16];
        getrandom::getrandom(&mut id).map_err(|e| anyhow!("no randomness to name a pack: {e}"))?;
        let name = OsString::from(format!("pack-{}.pack", hex::encode(id)));
        let path = pack_dir.join(&name);
        fs::rename(&tmp, &path).with_context(|| format!("finalizing pack {}", path.display()))?;
        maybe_sync_dir(pack_dir)?;
        Ok(Written {
            name,
            pack: Pack { path, age, entries },
            bytes,
            file: f,
        })
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written
}

/// Write `bytes` to `w`, fold into `h`, advance `pos`.
fn wh<W: Write>(w: &mut W, h: &mut Hasher, pos: &mut u64, bytes: &[u8]) -> Result<()> {
    w.write_all(bytes)?;
    h.update(bytes);
    *pos += bytes.len() as u64;
    Ok(())
}

fn open_to_overwrite(path: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .open(path)
        .with_context(|| format!("opening {} to overwrite it", path.display()))
}

/// Overwrite an open file with zeros. Best effort on copy-on-write
/// filesystems and SSDs, where the old blocks may outlive the overwrite.
fn zero_out(f: &mut File) -> Result<()> {
    let zeros = [0u8; 64 * 1024];
    let mut left = f.metadata()?.len();
    while left > 0 {
        let n = left.min(zeros.len() as u64) as usize;
        f.write_all(&zeros[..n])?;
        left -= n as u64;
    }
    maybe_sync_file(f)?;
    Ok(())
}

/// Overwrite an open file, then unlink it at `path`.
fn shred_file(mut f: File, path: &Path) -> Result<()> {
    zero_out(&mut f)?;
    drop(f);
    match fs::remove_file(path) {
        // Another process finished the same retired pack.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        done => done.with_context(|| format!("removing {}", path.display())),
    }
}

/// Starts the name of a pack being erased. Whoever finds one overwrites and
/// unlinks it, so a kill part-way never leaves it for good.
pub(crate) const RETIRED: &str = ".pack.dead-";

/// Unlink a pack; with `zero`, its handle from [`open_to_overwrite`],
/// overwrite it first.
fn remove_pack(path: &Path, zero: Option<File>) -> Result<()> {
    let Some(f) = zero else {
        return fs::remove_file(path).with_context(|| format!("removing {}", path.display()));
    };
    // Out of readers' sight first: no reader sees a pack half overwritten.
    let mut id = [0u8; 16];
    getrandom::getrandom(&mut id).map_err(|e| anyhow!("no randomness to retire a pack: {e}"))?;
    let dead = path.with_file_name(format!("{RETIRED}{}", hex::encode(id)));
    fs::rename(path, &dead).with_context(|| format!("retiring {}", path.display()))?;
    // The new name on disk before any zero: a power cut must not bring the
    // zeros back under the pack's own name.
    if let Some(dir) = path.parent() {
        maybe_sync_dir(dir)?;
    }
    shred_file(f, &dead)
}

/// Overwrite and remove what dead processes left in `pack_dir`: writers' temp
/// packs and packs an erasure had retired. Each may hold a copy of a payload.
/// Returns how many.
pub(crate) fn clear_temps(pack_dir: &Path) -> Result<usize> {
    let read_dir = match fs::read_dir(pack_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e).with_context(|| format!("reading {}", pack_dir.display())),
    };
    let mut cleared = 0;
    for entry in read_dir {
        let name = entry?.file_name();
        let Some(text) = name.to_str() else { continue };
        let retired = text.starts_with(RETIRED);
        let orphan = crate::atomic::parse_temp_pid(text)
            .is_some_and(|pid| !crate::lock::process_is_alive(pid));
        if !retired && !orphan {
            continue;
        }
        let path = pack_dir.join(&name);
        let gone = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
        // Another process may clear the same file first.
        let mut f = match OpenOptions::new().write(true).open(&path) {
            Ok(f) => f,
            Err(e) if gone(&e) => continue,
            Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
        };
        if retired {
            shred_file(f, &path)?;
        } else {
            // Off its path before a byte changes: a writer taken for dead
            // (another pid namespace) cannot publish what this overwrote.
            match fs::remove_file(&path) {
                Err(e) if gone(&e) => continue,
                done => done.with_context(|| format!("removing {}", path.display()))?,
            }
            zero_out(&mut f)?;
        }
        cleared += 1;
    }
    Ok(cleared)
}

/// Drop packed objects not in `live` (GC's prune). A fully-live pack is left
/// as-is; a partially-dead one is rewritten to keep only the live entries; a
/// fully-dead one is removed. Returns `(removed, bytes, skipped)`.
///
/// `cutoff` protects packs written too recently to be sure they are garbage: a
/// writer's new pack holds objects no ref reaches yet.
pub fn rewrite_packs_keeping(
    cas_root: &Path,
    live: &HashSet<Hash>,
    cutoff: SystemTime,
) -> Result<(usize, u64, usize)> {
    rewrite_packs(cas_root, Some(cutoff), false, |h| !live.contains(h))
}

/// Drop exactly `targets` from whichever packs hold them (authorized erasure),
/// every copy. `zero` overwrites each old pack before it is unlinked.
///
/// The survivors are worked out per pack from that pack's own index, so a pack
/// written concurrently keeps all of its objects.
pub fn rewrite_packs_dropping(
    cas_root: &Path,
    targets: &HashSet<Hash>,
    zero: bool,
) -> Result<(usize, u64)> {
    let (removed, bytes, _) = rewrite_packs(cas_root, None, zero, |h| targets.contains(h))?;
    Ok((removed, bytes))
}

fn rewrite_packs(
    cas_root: &Path,
    cutoff: Option<SystemTime>,
    zero: bool,
    is_dead: impl Fn(&Hash) -> bool,
) -> Result<(usize, u64, usize)> {
    let pack_dir = cas_root.join(PACK_DIR);
    let (mut removed, mut bytes, mut skipped) = (0usize, 0u64, 0usize);
    for pack in scan(cas_root)? {
        let (dead, mut live): (Vec<_>, Vec<_>) =
            pack.entries.iter().copied().partition(|e| is_dead(&e.0));
        if dead.is_empty() {
            continue;
        }
        // Report what the grace held back, or the caller reports "no
        // garbage" when there is garbage it merely declined to touch.
        if cutoff.is_some_and(|c| pack.age >= c) {
            skipped += dead.len();
            continue;
        }
        // Before anything is written: a pack that cannot be overwritten is
        // left whole, with nothing rewritten beside it.
        let old = zero.then(|| open_to_overwrite(&pack.path)).transpose()?;
        removed += dead.len();
        bytes += dead.iter().map(|e| e.2).sum::<u64>();
        if !live.is_empty() {
            live.sort_by_key(|e| e.0);
            let src = File::open(&pack.path)
                .with_context(|| format!("opening pack {}", pack.path.display()))?;
            let src = &src;
            let sources = live
                .into_iter()
                .map(|(h, offset, len)| (h, move || slice(src, offset, len)));
            // Survivors are exactly as old as they were.
            write_pack(&pack_dir, sources, Some(pack.age))?;
        }
        // The survivors' pack is on disk; a crash here leaves both, and only
        // a run over the same hashes drops the old one.
        remove_pack(&pack.path, old)?;
    }
    if removed > 0 {
        maybe_sync_dir(&pack_dir)?;
    }
    Ok((removed, bytes, skipped))
}

/// Per-entry transform for [`rewrite_packs_mapping`]; `None` keeps the bytes.
pub type EntryMap<'a> = &'a dyn Fn(Hash, &[u8]) -> Result<Option<Vec<u8>>>;

/// Rewrite every pack with `map` applied to each entry. Returns how many
/// entries changed. Untouched packs are left as they are.
pub fn rewrite_packs_mapping(cas_root: &Path, map: EntryMap<'_>) -> Result<usize> {
    let pack_dir = cas_root.join(PACK_DIR);
    let mut changed = 0usize;
    for pack in scan(cas_root)? {
        let f = File::open(&pack.path)
            .with_context(|| format!("opening pack {}", pack.path.display()))?;
        let (f, touched) = (&f, &std::cell::Cell::new(0usize));
        let mut entries = pack.entries;
        entries.sort_by_key(|e| e.0);
        // One object in memory at a time, whatever the pack's size.
        let sources = entries.into_iter().map(|(hash, offset, len)| {
            (hash, move || {
                let raw = slice(f, offset, len)?;
                Ok(match map(hash, &raw)? {
                    Some(mapped) => {
                        touched.set(touched.get() + 1);
                        mapped
                    }
                    None => raw,
                })
            })
        });
        let written = write_pack(&pack_dir, sources, Some(pack.age))?;
        if touched.get() == 0 {
            fs::remove_file(pack_dir.join(&written.name))?;
            continue;
        }
        changed += touched.get();
        remove_pack(&pack.path, None)?;
    }
    if changed > 0 {
        maybe_sync_dir(&pack_dir)?;
    }
    Ok(changed)
}

/// Dry-run counterpart to [`rewrite_packs_keeping`]: count packed objects not in
/// `live` without modifying any pack. Applies the same freshness protection, so
/// the dry run reports what a real prune would actually remove.
pub fn packed_garbage(
    cas_root: &Path,
    live: &HashSet<Hash>,
    cutoff: SystemTime,
) -> Result<(usize, u64, usize)> {
    let (mut count, mut bytes, mut skipped) = (0usize, 0u64, 0usize);
    for pack in scan(cas_root)? {
        for (hash, _, len) in &pack.entries {
            if live.contains(hash) {
                continue;
            }
            if pack.age >= cutoff {
                skipped += 1;
                continue;
            }
            count += 1;
            bytes += len;
        }
    }
    Ok((count, bytes, skipped))
}

/// How many of the smallest packs to merge so that each pack left is at least
/// twice everything smaller than it: an object is then rewritten a
/// logarithmic number of times. `sizes` ascend.
fn smallest_to_merge(sizes: &[u64]) -> usize {
    let mut split = (1..sizes.len())
        .rev()
        .find(|&i| sizes[i] < sizes[i - 1].saturating_mul(2))
        .map_or(0, |i| i + 1);
    let mut total: u64 = sizes[..split].iter().sum();
    while split < sizes.len() && sizes[split] < total.saturating_mul(2) {
        total += sizes[split];
        split += 1;
    }
    split
}

/// Merge packs under `cas_root` into one, keeping one copy of each object:
/// every pack when `all`, else the smallest ones. The caller holds the
/// maintenance lock.
pub fn merge(cas_root: &Path, all: bool) -> Result<RepackStats> {
    let pack_dir = cas_root.join(PACK_DIR);
    // Chosen by file size: only the packs that merge have their index read,
    // so upkeep costs what it merges, not what the store holds.
    let mut sized: Vec<(u64, PathBuf)> = Vec::new();
    for name in pack_names(&pack_dir)? {
        let path = pack_dir.join(name);
        if let Ok(meta) = fs::metadata(&path) {
            sized.push((meta.len(), path));
        }
    }
    sized.sort();
    let sizes: Vec<u64> = sized.iter().map(|s| s.0).collect();
    sized.truncate(if all {
        sizes.len()
    } else {
        smallest_to_merge(&sizes)
    });
    let mut packs = Vec::with_capacity(sized.len());
    let mut files = Vec::with_capacity(sized.len());
    for (_, path) in &sized {
        if let Some((pack, f)) = open_index(path)? {
            packs.push(pack);
            files.push(f);
        }
    }
    if packs.len() < 2 {
        return Ok(RepackStats::default());
    }
    let mut items: Vec<(Hash, usize, u64, u64)> = Vec::new();
    for (i, pack) in packs.iter().enumerate() {
        items.extend(pack.entries.iter().map(|&(h, o, l)| (h, i, o, l)));
    }
    items.sort_by_key(|i| i.0);
    items.dedup_by_key(|i| i.0);
    let files = &files;
    let sources = items
        .iter()
        .map(|&(h, i, offset, len)| (h, move || slice(&files[i], offset, len)));
    // The newest input's age: nothing in the merged pack is taken for older
    // than it is.
    let age = packs.iter().map(|p| p.age).max();
    let written = crate::atomic::batched(|| write_pack(&pack_dir, sources, age))?;
    // Flushed, so its inputs can go. Not synced: an input that comes back
    // after a power cut holds only copies.
    for pack in &packs {
        remove_pack(&pack.path, None)?;
    }
    Ok(RepackStats {
        packed_objects: written.pack.entries.len(),
        pack_bytes: written.bytes,
        merged_packs: packs.len(),
    })
}

/// List every pack under `cas_root`, sorted by id.
pub fn list_packs(cas_root: &Path) -> Result<Vec<PackInfo>> {
    let mut out: Vec<PackInfo> = scan(cas_root)?
        .iter()
        .map(|pack| PackInfo {
            id: pack
                .path
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| s.strip_prefix("pack-"))
                .unwrap_or("?")
                .to_string(),
            entries: pack.entries.len(),
            bytes: pack.bytes(),
        })
        .collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

type Salvaged = (Vec<(Hash, u64, u64)>, bool);

// The objects whole in a pack, read record by record without its index, and
// whether none is missing: the records end where a pack of that many objects
// and this size starts its index.
fn salvage(f: &File) -> Result<Salvaged> {
    let end = f.metadata()?.len();
    let index_at = match end.checked_sub(TAIL) {
        Some(body) if body >= HEADER => {
            u64::from_le_bytes(slice(f, body, 8)?.as_slice().try_into().unwrap())
        }
        _ => 0,
    };
    let index_of = |n: usize| {
        let buckets = (n / BUCKET).max(1).next_power_of_two();
        end.checked_sub(TAIL + (n * ENTRY + buckets * 4) as u64)
    };
    let mut entries: Vec<(Hash, u64, u64)> = Vec::new();
    let mut seen = HashSet::new();
    let mut pos = HEADER;
    loop {
        let reached = index_of(entries.len()) == Some(pos);
        // The tail agrees: what follows is the index, whatever it now reads as.
        if reached && pos == index_at {
            return Ok((entries, true));
        }
        let Some(at) = pos.checked_add(40).filter(|at| *at <= end) else {
            return Ok((entries, false));
        };
        let head = slice(f, pos, 40)?;
        let hash = Hash::from_bytes(head[0..32].try_into().unwrap());
        let len = u64::from_le_bytes(head[32..40].try_into().unwrap());
        // An index names only what the pack holds, and zeros are space that
        // was never written.
        if hash == Hash::zero() || !seen.insert(hash) {
            return Ok((entries, reached));
        }
        let Some(next) = at.checked_add(len).filter(|next| *next <= end) else {
            return Ok((entries, false));
        };
        entries.push((hash, at, len));
        pos = next;
    }
}

/// Report every pack under `cas_root` whose index cannot be read. With
/// `apply`, write the objects still whole in each as a new pack of the same
/// age and overwrite the old one. Their bytes are not judged: a read checks
/// each as before. The caller holds the maintenance lock.
pub fn repair(cas_root: &Path, apply: bool) -> Result<Vec<Damage>> {
    let dir = cas_root.join(PACK_DIR);
    let mut names = pack_names(&dir)?;
    names.sort();
    let mut found = Vec::new();
    for name in names {
        let path = dir.join(name);
        let Err(why) = read_index(&path) else {
            continue;
        };
        let f = File::open(&path).with_context(|| format!("opening pack {}", path.display()))?;
        let (entries, complete) = salvage(&f)?;
        if apply {
            let old = open_to_overwrite(&path)?;
            if !entries.is_empty() {
                let (f, age) = (&f, f.metadata()?.modified()?);
                let sources = entries
                    .iter()
                    .map(|&(h, offset, len)| (h, move || slice(f, offset, len)));
                write_pack(&dir, sources, Some(age))?;
            }
            // The rebuilt pack is on disk; a crash here leaves both, and the
            // next repair rebuilds it again.
            remove_pack(&path, Some(old))?;
        }
        found.push(Damage {
            path,
            why: why.to_string(),
            kept: entries.len(),
            complete,
        });
    }
    if apply && !found.is_empty() {
        maybe_sync_dir(&dir)?;
    }
    Ok(found)
}

/// Read a whole pack and check it end to end, returning the hashes it holds.
pub fn verify_pack(pack_path: &Path) -> Result<Vec<Hash>> {
    let all = fs::read(pack_path).with_context(|| format!("opening {}", pack_path.display()))?;
    if (all.len() as u64) < HEADER + TAIL {
        bail!("pack too short: {}", pack_path.display());
    }
    let (body, sum) = all.split_at(all.len() - 32);
    if blake3::hash(body).as_bytes() != sum {
        bail!("pack integrity check failed: {}", pack_path.display());
    }
    if &body[0..8] != PACK_MAGIC {
        bail!("not a neleus pack (bad magic): {}", pack_path.display());
    }
    let version = u32::from_le_bytes(body[8..12].try_into().unwrap());
    if version != FORMAT_VERSION {
        bail!(
            "unsupported pack version {version}: {}",
            pack_path.display()
        );
    }
    let pack =
        read_index(pack_path)?.ok_or_else(|| anyhow!("pack {} is gone", pack_path.display()))?;
    Ok(pack.entries.iter().map(|e| e.0).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::hash_blob;
    use tempfile::TempDir;

    /// Cutoff far enough ahead that no pack counts as fresh.
    fn no_grace() -> SystemTime {
        SystemTime::now() + Duration::from_secs(3600)
    }

    fn objects(names: &[&str]) -> Vec<(Hash, Vec<u8>)> {
        let mut items: Vec<(Hash, Vec<u8>)> = names
            .iter()
            .map(|n| (hash_blob(n.as_bytes()), n.as_bytes().to_vec()))
            .collect();
        items.sort_by_key(|i| i.0);
        items
    }

    fn pack_of(cas_root: &Path, names: &[&str], age: Option<SystemTime>) -> Written {
        let dir = cas_root.join(PACK_DIR);
        fs::create_dir_all(&dir).unwrap();
        let sources = objects(names).into_iter().map(|(h, b)| (h, move || Ok(b)));
        write_pack(&dir, sources, age).unwrap()
    }

    fn find(set: &PackSet, name: &str) -> Lookup {
        set.find(hash_blob(name.as_bytes()), &Handles::default())
            .unwrap()
    }

    fn read(set: &PackSet, name: &str) -> Option<Vec<u8>> {
        match find(set, name) {
            Lookup::Hit(found) => Handles::default().read(&found).unwrap(),
            _ => None,
        }
    }

    // Enough objects for a pack to be searched on disk.
    fn large() -> Vec<String> {
        (0..40).map(|i| format!("large {i}")).collect()
    }

    fn large_pack(cas_root: &Path) -> (Written, Vec<String>) {
        let names = large();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        (pack_of(cas_root, &refs, None), names)
    }

    // Rewrite a pack's index and fanout in place, with their check brought
    // up to date.
    fn reindex(path: &Path, change: impl Fn(&mut [u8], &mut [u8])) {
        let mut bytes = fs::read(path).unwrap();
        let body = bytes.len() - TAIL as usize;
        let at = u64::from_le_bytes(bytes[body..body + 8].try_into().unwrap()) as usize;
        let fanout = u64::from_le_bytes(bytes[body + 8..body + 16].try_into().unwrap()) as usize;
        let (index, table) = bytes[at..body].split_at_mut(fanout - at);
        change(index, table);
        let sum = *blake3::hash(&bytes[at..body]).as_bytes();
        bytes[body + 16..body + 48].copy_from_slice(&sum);
        fs::write(path, bytes).unwrap();
    }

    fn held(cas_root: &Path) -> Vec<Hash> {
        let mut all: Vec<Hash> = scan(cas_root)
            .unwrap()
            .iter()
            .flat_map(|p| p.entries.iter().map(|e| e.0))
            .collect();
        all.sort();
        all
    }

    #[test]
    fn a_pack_reads_back_through_its_tail() {
        let tmp = TempDir::new().unwrap();
        let written = pack_of(tmp.path(), &["a", "bb", "ccc"], None);
        assert_eq!(written.bytes, 6);

        let set = PackSet::load(tmp.path(), false).unwrap();
        assert_eq!(set.packs(), 1);
        for name in ["a", "bb", "ccc"] {
            assert_eq!(read(&set, name).unwrap(), name.as_bytes());
        }
        assert!(read(&set, "absent").is_none());

        let mut hashes = verify_pack(&written.pack.path).unwrap();
        hashes.sort();
        assert_eq!(hashes, held(tmp.path()));
    }

    #[test]
    fn equal_contents_get_packs_of_their_own() {
        let tmp = TempDir::new().unwrap();
        let a = pack_of(tmp.path(), &["a", "b"], None);
        let b = pack_of(tmp.path(), &["a", "b"], None);
        assert_ne!(a.name, b.name);
        assert_eq!(list_packs(tmp.path()).unwrap().len(), 2);
    }

    #[test]
    fn a_damaged_pack_is_refused_and_a_temp_is_ignored() {
        let tmp = TempDir::new().unwrap();
        let written = pack_of(tmp.path(), &["a", "b"], None);
        // A writer's half-written pack.
        let temp = tmp.path().join(PACK_DIR).join(".pack.tmp-1-2-3");
        fs::write(&temp, b"half").unwrap();
        assert_eq!(PackSet::load(tmp.path(), false).unwrap().packs(), 1);

        let mut bytes = fs::read(&written.pack.path).unwrap();
        let cut = bytes.len() - TAIL as usize - 8;
        bytes[cut] ^= 0xff;
        fs::write(&written.pack.path, &bytes).unwrap();
        let err = PackSet::load(tmp.path(), false).unwrap_err();
        assert!(err.to_string().contains("damaged"), "{err}");
        assert!(verify_pack(&written.pack.path).is_err());

        fs::write(&written.pack.path, &bytes[..40]).unwrap();
        assert!(PackSet::load(tmp.path(), false).is_err());
    }

    #[test]
    fn an_index_follows_packs_that_come_and_go() {
        let tmp = TempDir::new().unwrap();
        let first = pack_of(tmp.path(), &["a", "b"], None);
        let mut set = PackSet::load(tmp.path(), false).unwrap();

        pack_of(tmp.path(), &["b", "c"], None);
        assert!(set.changed(tmp.path(), true));
        set.sync(tmp.path()).unwrap();
        assert_eq!(read(&set, "c").unwrap(), b"c");

        // `b` now reads from the second pack; `a` was only in the first.
        fs::remove_file(&first.pack.path).unwrap();
        set.sync(tmp.path()).unwrap();
        assert_eq!(read(&set, "b").unwrap(), b"b");
        assert!(matches!(find(&set, "a"), Lookup::Stale));
        let fresh = PackSet::load(tmp.path(), false).unwrap();
        assert!(matches!(find(&fresh, "a"), Lookup::Miss));
    }

    #[test]
    fn a_copy_in_an_older_pack_is_found_after_the_newer_one_leaves() {
        let tmp = TempDir::new().unwrap();
        pack_of(tmp.path(), &["a"], None);
        let mut set = PackSet::load(tmp.path(), false).unwrap();
        let second = pack_of(tmp.path(), &["a"], None);
        set.sync(tmp.path()).unwrap();

        fs::remove_file(&second.pack.path).unwrap();
        set.sync(tmp.path()).unwrap();
        assert!(matches!(find(&set, "a"), Lookup::Stale));
        let set = PackSet::load(tmp.path(), false).unwrap();
        assert_eq!(read(&set, "a").unwrap(), b"a");
    }

    #[test]
    fn an_index_is_in_hash_order_whatever_order_the_objects_came_in() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join(PACK_DIR);
        fs::create_dir_all(&dir).unwrap();
        let mut items = objects(&["a", "b", "c", "d", "e"]);
        items.reverse();
        let sources = items.iter().map(|(h, b)| (*h, move || Ok(b.as_slice())));
        let written = write_pack(&dir, sources, None).unwrap();

        let held = held(tmp.path());
        assert_eq!(held.len(), 5);
        assert!(
            scan(tmp.path()).unwrap()[0]
                .entries
                .is_sorted_by_key(|e| e.0)
        );
        let set = PackSet::load(tmp.path(), false).unwrap();
        assert_eq!(read(&set, "d").unwrap(), b"d");

        // A lookup on disk would miss what an unsorted index holds.
        reindex(&written.pack.path, |index, _| {
            let (first, rest) = index.split_at_mut(ENTRY);
            first.swap_with_slice(&mut rest[..ENTRY]);
        });
        let err = PackSet::load(tmp.path(), false).unwrap_err();
        assert!(err.to_string().contains("out of order"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_fanout_that_disagrees_with_its_index_is_refused() {
        let tmp = TempDir::new().unwrap();
        let small = pack_of(tmp.path(), &["a", "b"], None);
        reindex(&small.pack.path, |_, fanout| fanout[0] ^= 1);
        let err = PackSet::load(tmp.path(), false).unwrap_err();
        assert!(err.to_string().contains("fanout does not match"), "{err}");
        fs::remove_file(&small.pack.path).unwrap();

        // One bucket's last entry counted to the next: a large pack is not
        // loaded, so the lookups that read either bucket say so.
        let (large, names) = large_pack(tmp.path());
        reindex(&large.pack.path, |_, fanout| fanout[0] -= 1);
        let set = PackSet::load(tmp.path(), false).unwrap();
        for name in &names {
            let found = set.find(hash_blob(name.as_bytes()), &Handles::default());
            let err = found.err().unwrap();
            assert!(err.to_string().contains("out of place"), "{name}: {err}");
        }
        let err = PackSet::load(tmp.path(), true).unwrap_err();
        assert!(err.to_string().contains("fanout does not match"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_large_pack_is_searched_on_disk_until_it_has_answered_enough() {
        let tmp = TempDir::new().unwrap();
        let (_, names) = large_pack(tmp.path());
        pack_of(tmp.path(), &["small"], None);
        let mut set = PackSet::load(tmp.path(), false).unwrap();
        // Only the small pack's entry is in memory.
        assert_eq!((set.entries.len(), set.searched.len()), (1, 1));

        for name in &names[..20] {
            assert_eq!(read(&set, name).unwrap(), name.as_bytes());
        }
        assert!(matches!(find(&set, "absent"), Lookup::Miss));
        assert_eq!(read(&set, "small").unwrap(), b"small");
        assert!(!set.due() && set.entries.len() == 1);

        for name in &names[20..] {
            assert_eq!(read(&set, name).unwrap(), name.as_bytes());
        }
        assert!(set.due());
        set.load_due().unwrap();
        assert_eq!((set.entries.len(), set.searched.len()), (41, 0));
        assert!(!set.due());
        for name in &names {
            assert_eq!(read(&set, name).unwrap(), name.as_bytes());
        }

        // Asked for whole, nothing is left on disk.
        let whole = PackSet::load(tmp.path(), true).unwrap();
        assert_eq!((whole.entries.len(), whole.searched.len()), (41, 0));
    }

    #[test]
    fn a_pack_whose_hashes_share_their_leading_bits_is_loaded() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join(PACK_DIR);
        fs::create_dir_all(&dir).unwrap();
        let hash = |i: u8| {
            let mut h = [7u8; 32];
            h[31] = i;
            Hash::from_bytes(h)
        };
        let sources = (0..40u8).map(|i| (hash(i), move || Ok(vec![i])));
        write_pack(&dir, sources, None).unwrap();

        let set = PackSet::load(tmp.path(), false).unwrap();
        assert_eq!((set.entries.len(), set.searched.len()), (40, 0));
        let Lookup::Hit(found) = set.find(hash(9), &Handles::default()).unwrap() else {
            panic!("not indexed");
        };
        assert_eq!(Handles::default().read(&found).unwrap().unwrap(), [9]);
    }

    #[cfg(unix)]
    #[test]
    fn a_searched_pack_that_was_erased_is_stale_not_a_miss() {
        let tmp = TempDir::new().unwrap();
        let (written, names) = large_pack(tmp.path());
        let set = PackSet::load(tmp.path(), false).unwrap();
        let handles = Handles::default();
        let lookup = |name: &str| set.find(hash_blob(name.as_bytes()), &handles).unwrap();
        assert!(matches!(lookup(&names[0]), Lookup::Hit(_)));

        // Zeros under a handle opened before: neither a hit nor a miss.
        let old = open_to_overwrite(&written.pack.path).unwrap();
        remove_pack(&written.pack.path, Some(old)).unwrap();
        for name in [names[0].as_str(), "absent"] {
            assert!(matches!(lookup(name), Lookup::Stale), "{name}");
        }
        assert!(matches!(
            set.find(hash_blob(b"absent"), &Handles::default()).unwrap(),
            Lookup::Stale
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_searched_packs_bad_entry_is_an_error_and_a_whole_load_checks_it() {
        let tmp = TempDir::new().unwrap();
        let (written, names) = large_pack(tmp.path());
        let target = hash_blob(names[3].as_bytes());
        let at = held(tmp.path()).iter().position(|h| *h == target).unwrap();
        // Its offset points before the pack's first object.
        reindex(&written.pack.path, |index, _| {
            index[at * ENTRY + 32..at * ENTRY + 40].fill(0)
        });

        let set = PackSet::load(tmp.path(), false).unwrap();
        let err = set.find(target, &Handles::default()).err().unwrap();
        assert!(err.to_string().contains("damaged"), "{err}");
        // The pack's other bucket still answers.
        let apart = |n: &&String| bucket_of(&hash_blob(n.as_bytes()), 2) != bucket_of(&target, 2);
        assert!(matches!(
            find(&set, names.iter().find(apart).unwrap()),
            Lookup::Hit(_)
        ));
        assert!(PackSet::load(tmp.path(), true).is_err());

        // A flipped byte the lookups never read: only a whole load sees it.
        let (other, _) = large_pack(tmp.path());
        fs::remove_file(&written.pack.path).unwrap();
        let mut bytes = fs::read(&other.pack.path).unwrap();
        let body = bytes.len() - TAIL as usize;
        let at = u64::from_le_bytes(bytes[body..body + 8].try_into().unwrap()) as usize;
        bytes[at + ENTRY - 1] ^= 0x40;
        fs::write(&other.pack.path, bytes).unwrap();
        assert!(PackSet::load(tmp.path(), false).is_ok());
        let err = PackSet::load(tmp.path(), true).unwrap_err();
        assert!(err.to_string().contains("index check failed"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn an_entry_in_the_wrong_bucket_fails_the_lookups_that_read_it() {
        let tmp = TempDir::new().unwrap();
        let (written, names) = large_pack(tmp.path());
        // The first and last entries change places: each bucket holds a stranger.
        reindex(&written.pack.path, |index, _| {
            let last = index.len() - ENTRY;
            let (first, rest) = index.split_at_mut(ENTRY);
            first.swap_with_slice(&mut rest[last - ENTRY..]);
        });
        let set = PackSet::load(tmp.path(), false).unwrap();
        assert_eq!(set.on_disk(), 1);
        let handles = Handles::default();
        for name in &names {
            let err = set
                .find(hash_blob(name.as_bytes()), &handles)
                .err()
                .unwrap();
            assert!(err.to_string().contains("out of place"), "{err}");
        }
    }

    #[test]
    fn index_keys_that_share_a_prefix_or_a_suffix_hash_apart() {
        let build = Folded::default();
        let mut a = [7u8; 32];
        let base = build.hash_one(Hash::from_bytes(a));
        for i in [0, 8, 16, 24, 31] {
            a[i] ^= 1;
            assert_ne!(build.hash_one(Hash::from_bytes(a)), base, "byte {i}");
            a[i] ^= 1;
        }
        // Another process draws other secrets.
        assert_ne!(Folded::default().hash_one(Hash::from_bytes(a)), base);
    }

    #[test]
    fn a_slot_is_reused_once_nothing_points_at_it() {
        let tmp = TempDir::new().unwrap();
        let mut set = PackSet::default();
        let mut last = pack_of(tmp.path(), &["a", "b"], None);
        set.sync(tmp.path()).unwrap();
        for _ in 0..20 {
            let next = pack_of(tmp.path(), &["a", "b"], None);
            set.sync(tmp.path()).unwrap();
            fs::remove_file(&last.pack.path).unwrap();
            set.sync(tmp.path()).unwrap();
            last = next;
        }
        assert_eq!(read(&set, "a").unwrap(), b"a");
        assert!(set.slots.len() <= 2, "{} slots", set.slots.len());
    }

    #[cfg(unix)]
    #[test]
    fn a_pack_that_left_its_path_is_not_read_from_the_old_handle() {
        let tmp = TempDir::new().unwrap();
        let written = pack_of(tmp.path(), &["a", "b"], None);
        let set = PackSet::load(tmp.path(), false).unwrap();
        let Lookup::Hit(found) = find(&set, "a") else {
            panic!("not indexed");
        };
        let handles = Handles::default();
        assert_eq!(handles.read(&found).unwrap().unwrap(), b"a");

        // Another file under the same name.
        let moved = tmp.path().join("moved");
        fs::rename(&written.pack.path, &moved).unwrap();
        fs::copy(&moved, &written.pack.path).unwrap();
        assert!(handles.read(&found).unwrap().is_none());

        fs::remove_file(&written.pack.path).unwrap();
        assert!(handles.read(&found).unwrap().is_none());
    }

    #[test]
    fn rewrite_packs_keeping_drops_dead_entries() {
        let tmp = TempDir::new().unwrap();
        pack_of(tmp.path(), &["keep-1", "keep-2", "dead-1", "dead-2"], None);
        let live: HashSet<Hash> = [hash_blob(b"keep-1"), hash_blob(b"keep-2")].into();

        let (removed, bytes, skipped) =
            rewrite_packs_keeping(tmp.path(), &live, no_grace()).unwrap();
        assert_eq!((removed, bytes, skipped), (2, 12, 0));
        let mut kept: Vec<Hash> = live.into_iter().collect();
        kept.sort();
        assert_eq!(held(tmp.path()), kept);
    }

    #[test]
    fn rewrite_packs_keeping_removes_fully_dead_pack() {
        let tmp = TempDir::new().unwrap();
        pack_of(tmp.path(), &["a", "b"], None);
        let (removed, _, _) =
            rewrite_packs_keeping(tmp.path(), &HashSet::new(), no_grace()).unwrap();
        assert_eq!(removed, 2);
        assert_eq!(fs::read_dir(tmp.path().join(PACK_DIR)).unwrap().count(), 0);
    }

    #[test]
    fn fresh_packs_are_protected_from_pruning() {
        let tmp = TempDir::new().unwrap();
        pack_of(tmp.path(), &["a", "b"], None);
        let cutoff = SystemTime::now() - Duration::from_secs(3600);

        let (removed, _, skipped) =
            rewrite_packs_keeping(tmp.path(), &HashSet::new(), cutoff).unwrap();
        assert_eq!((removed, skipped), (0, 2));
        assert_eq!(held(tmp.path()).len(), 2);
        assert_eq!(
            packed_garbage(tmp.path(), &HashSet::new(), cutoff).unwrap(),
            (0, 0, 2)
        );
    }

    #[test]
    fn a_rewrite_keeps_the_age_of_what_survives() {
        let tmp = TempDir::new().unwrap();
        let old = SystemTime::now() - Duration::from_secs(7200);
        pack_of(tmp.path(), &["keep", "dead"], Some(old));
        let live: HashSet<Hash> = [hash_blob(b"keep")].into();
        rewrite_packs_keeping(tmp.path(), &live, no_grace()).unwrap();

        let packs = scan(tmp.path()).unwrap();
        assert_eq!(packs.len(), 1);
        assert_eq!(packs[0].age, old);
        // Still old enough for a later prune with a grace.
        let cutoff = SystemTime::now() - Duration::from_secs(3600);
        let (removed, _, skipped) =
            rewrite_packs_keeping(tmp.path(), &HashSet::new(), cutoff).unwrap();
        assert_eq!((removed, skipped), (1, 0));
    }

    #[test]
    fn dropping_takes_every_copy_and_leaves_other_packs() {
        let tmp = TempDir::new().unwrap();
        pack_of(tmp.path(), &["target", "a"], None);
        pack_of(tmp.path(), &["target", "b"], None);
        let untouched = pack_of(tmp.path(), &["c"], None);

        let targets: HashSet<Hash> = [hash_blob(b"target")].into();
        let (removed, _) = rewrite_packs_dropping(tmp.path(), &targets, true).unwrap();
        assert_eq!(removed, 2);
        let mut left = vec![hash_blob(b"a"), hash_blob(b"b"), hash_blob(b"c")];
        left.sort();
        assert_eq!(held(tmp.path()), left);
        assert!(untouched.pack.path.exists());
        // No retired pack is left behind.
        assert_eq!(fs::read_dir(tmp.path().join(PACK_DIR)).unwrap().count(), 3);
    }

    #[test]
    fn a_dead_writers_temp_pack_is_cleared() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join(PACK_DIR);
        fs::create_dir_all(&dir).unwrap();
        let dead = dir.join(format!(".pack.tmp-{}-1-1", u32::MAX - 1));
        let live = dir.join(format!(".pack.tmp-{}-1-1", std::process::id()));
        fs::write(&dead, b"payload").unwrap();
        fs::write(&live, b"payload").unwrap();

        assert_eq!(clear_temps(&dir).unwrap(), 1);
        assert!(!dead.exists() && live.exists());
    }

    #[test]
    fn a_pack_an_erasure_left_retired_is_cleared_whoever_left_it() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join(PACK_DIR);
        let kept = pack_of(tmp.path(), &["kept"], None);
        // Killed after the rename, before the overwrite: no process to ask about.
        let retired = dir.join(format!("{RETIRED}00112233"));
        fs::write(&retired, b"payload").unwrap();

        assert_eq!(scan(tmp.path()).unwrap().len(), 1);
        assert_eq!(clear_temps(&dir).unwrap(), 1);
        assert!(!retired.exists() && kept.pack.path.exists());
    }

    #[test]
    fn a_pack_whose_index_is_damaged_is_rebuilt_from_its_objects() {
        let tmp = TempDir::new().unwrap();
        let hurt = pack_of(tmp.path(), &["a", "bb", "ccc"], None);
        let sound = pack_of(tmp.path(), &["d"], None);
        // One byte of its first entry, and the check no longer holds.
        let mut bytes = fs::read(&hurt.pack.path).unwrap();
        let body = bytes.len() - TAIL as usize;
        let at = u64::from_le_bytes(bytes[body..body + 8].try_into().unwrap()) as usize;
        bytes[at] ^= 0xff;
        fs::write(&hurt.pack.path, &bytes).unwrap();
        let old = SystemTime::now() - Duration::from_secs(7200);
        let file = File::options().write(true).open(&hurt.pack.path).unwrap();
        file.set_modified(old).unwrap();
        let age = file.metadata().unwrap().modified().unwrap();
        assert!(scan(tmp.path()).is_err());

        let found = repair(tmp.path(), false).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, hurt.pack.path);
        assert!(found[0].why.contains("damaged"), "{}", found[0].why);
        assert_eq!((found[0].kept, found[0].complete), (3, true));
        assert!(scan(tmp.path()).is_err(), "a report changed the store");

        assert_eq!(repair(tmp.path(), true).unwrap().len(), 1);
        let mut all = vec!["a", "bb", "ccc", "d"].into_iter();
        let set = PackSet::load(tmp.path(), true).unwrap();
        assert!(all.all(|name| read(&set, name).as_deref() == Some(name.as_bytes())));
        let packs = scan(tmp.path()).unwrap();
        assert_eq!(held(tmp.path()).len(), 4);
        assert!(packs.iter().any(|p| p.path == sound.pack.path));
        assert!(packs.iter().any(|p| p.age == age));
        // The old file is gone, not left retired.
        assert_eq!(fs::read_dir(tmp.path().join(PACK_DIR)).unwrap().count(), 2);
        assert!(repair(tmp.path(), true).unwrap().is_empty());
    }

    #[test]
    fn a_pack_with_no_tail_is_rebuilt_up_to_its_index() {
        let tmp = TempDir::new().unwrap();
        let hurt = pack_of(tmp.path(), &["a", "bb", "ccc"], None);
        let mut bytes = fs::read(&hurt.pack.path).unwrap();
        let tail = bytes.len() - TAIL as usize;
        bytes[tail..].fill(0xa5);
        fs::write(&hurt.pack.path, &bytes).unwrap();

        let found = repair(tmp.path(), true).unwrap();
        assert_eq!((found[0].kept, found[0].complete), (3, true));
        assert_eq!(held(tmp.path()).len(), 3);
    }

    #[test]
    fn a_pack_cut_short_keeps_the_objects_before_the_cut() {
        let tmp = TempDir::new().unwrap();
        let hurt = pack_of(tmp.path(), &["a", "bb", "ccc"], None);
        let whole = fs::read(&hurt.pack.path).unwrap();
        // Two records in: 12 of header, then 40 and the bytes for each.
        let first = objects(&["a", "bb", "ccc"]);
        let cut = 12 + 40 + first[0].1.len() + 40 + first[1].1.len();

        // Only the index and the tail never reached the disk: zeros.
        let mut torn = whole.clone();
        torn[cut + 40 + first[2].1.len()..].fill(0);
        fs::write(&hurt.pack.path, &torn).unwrap();
        let found = repair(tmp.path(), false).unwrap();
        assert_eq!((found[0].kept, found[0].complete), (3, true));

        // Cut after the third object's length, before its bytes.
        fs::write(&hurt.pack.path, &whole[..cut + 40]).unwrap();
        let found = repair(tmp.path(), false).unwrap();
        assert_eq!((found[0].kept, found[0].complete), (2, false));

        // The third object was never written either.
        torn[cut..].fill(0);
        fs::write(&hurt.pack.path, &torn).unwrap();
        let found = repair(tmp.path(), true).unwrap();
        assert_eq!((found[0].kept, found[0].complete), (2, false));
        assert_eq!(held(tmp.path()), vec![first[0].0, first[1].0]);

        // Nothing whole: the file goes and no pack takes its place.
        let empty = pack_of(tmp.path(), &["e"], None);
        fs::write(&empty.pack.path, b"half").unwrap();
        let found = repair(tmp.path(), true).unwrap();
        assert_eq!((found.len(), found[0].kept), (1, 0));
        assert_eq!(scan(tmp.path()).unwrap().len(), 1);
    }

    #[test]
    fn a_mapping_that_changes_nothing_leaves_the_pack_as_it_was() {
        let tmp = TempDir::new().unwrap();
        let first = pack_of(tmp.path(), &["a", "b"], None);

        assert_eq!(
            rewrite_packs_mapping(tmp.path(), &|_, _| Ok(None)).unwrap(),
            0
        );
        let packs = scan(tmp.path()).unwrap();
        assert_eq!(packs.len(), 1);
        assert_eq!(packs[0].path, first.pack.path);

        let upper = |_: Hash, raw: &[u8]| Ok(Some(raw.to_ascii_uppercase()));
        assert_eq!(rewrite_packs_mapping(tmp.path(), &upper).unwrap(), 2);
        let set = PackSet::load(tmp.path(), false).unwrap();
        assert_eq!(set.packs(), 1);
        assert_eq!(read(&set, "a"), Some(b"A".to_vec()));
    }

    #[test]
    fn only_packs_that_break_the_progression_merge() {
        assert_eq!(smallest_to_merge(&[]), 0);
        assert_eq!(smallest_to_merge(&[5]), 0);
        assert_eq!(smallest_to_merge(&[1, 2, 4, 8]), 0);
        assert_eq!(smallest_to_merge(&[1, 1]), 2);
        // 1+1 takes the 2 with it, then the 4; 100 is over twice their 8.
        assert_eq!(smallest_to_merge(&[1, 1, 2, 4, 100]), 4);
        assert_eq!(smallest_to_merge(&[1, 2, 100, 150]), 4);
    }

    #[test]
    fn a_merge_keeps_one_copy_and_the_newest_age() {
        let tmp = TempDir::new().unwrap();
        let old = SystemTime::now() - Duration::from_secs(7200);
        let newer = SystemTime::now() - Duration::from_secs(60);
        pack_of(tmp.path(), &["a", "b"], Some(old));
        pack_of(tmp.path(), &["b", "c"], Some(newer));
        let big = "x".repeat(1000);
        let large = pack_of(tmp.path(), &[&big], Some(old));

        let stats = merge(tmp.path(), false).unwrap();
        assert_eq!(
            stats,
            RepackStats {
                packed_objects: 3,
                pack_bytes: 3,
                merged_packs: 2
            }
        );
        let packs = scan(tmp.path()).unwrap();
        assert_eq!(packs.len(), 2);
        assert!(large.pack.path.exists());
        let merged = packs.iter().find(|p| p.path != large.pack.path).unwrap();
        assert_eq!(merged.age, newer);
        assert_eq!(held(tmp.path()).len(), 4);

        assert_eq!(merge(tmp.path(), false).unwrap(), RepackStats::default());
        assert_eq!(merge(tmp.path(), true).unwrap().merged_packs, 2);
        assert_eq!(scan(tmp.path()).unwrap().len(), 1);
        assert_eq!(held(tmp.path()).len(), 4);
    }
}
