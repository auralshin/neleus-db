use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow};

use crate::lock::process_is_alive;

/// Per-process counter for atomic-write temp file uniqueness. Combined with
/// pid + nanos in `{stem}.tmp-{pid}-{nanos}-{seq}`, this prevents collisions
/// between concurrent writers in the same process that share a wall-clock
/// nanosecond.
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Process-wide durability policy (config `durability`), applied per file and
/// per directory on every atomic write:
/// - full (default): flush to stable storage (`F_FULLFSYNC` on macOS), so a
///   write is power-loss durable before it is acknowledged.
/// - barrier: order writes without forcing them to storage (`F_BARRIERFSYNC`
///   on macOS, the class SQLite's WAL commit uses there); a power loss can drop
///   recent writes but not reorder them. Platforms without a barrier flush.
/// - os: no sync. Renames stay crash-of-process atomic, but a power loss can
///   drop or tear a just-acknowledged write.
///
/// Global because `write_atomic` has no config context; set at open. Defaults
/// to full so an unset config never silently trades away crash safety.
static DURABILITY: AtomicU8 = AtomicU8::new(Durability::Full as u8);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Durability {
    Os = 0,
    Barrier = 1,
    Full = 2,
}

pub fn set_durability(mode: Durability) {
    DURABILITY.store(mode as u8, Ordering::Relaxed);
}

/// What one sync asks of the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flush {
    Full,
    Barrier,
    Plain,
}

struct Batch {
    depth: u32,
    pending: bool,
    // One open handle per device the batch wrote to, for its flush; a
    // directory's where one was synced, since a file's may be of a lost temp.
    devices: Vec<(u64, bool, File)>,
    // Writes of what the batch has only staged, run before a ref names it.
    seals: Vec<Seal>,
    // Run once the batch has ended: a lock let go.
    after: Vec<Box<dyn FnOnce()>>,
    // Upkeep that removes data, run after those; on a thread that holds it
    // back, only when it says.
    later: Vec<Box<dyn FnOnce()>>,
    hold: bool,
    // When the batch first wrote or reused a stored object, and the `meta`
    // folder of its database.
    exposed: Option<(SystemTime, PathBuf)>,
    // It holds the gc lock: no prune runs until it ends.
    guarded: bool,
}

type Seal = Box<dyn FnOnce() -> Result<()>>;

thread_local! {
    static BATCH: std::cell::RefCell<Batch> = const {
        std::cell::RefCell::new(Batch {
            depth: 0,
            pending: false,
            devices: Vec::new(),
            seals: Vec::new(),
            after: Vec::new(),
            later: Vec::new(),
            hold: false,
            exposed: None,
            guarded: false,
        })
    };
    #[cfg(test)]
    static TRACE: std::cell::RefCell<Vec<Flush>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Run `op` as one durable unit on this thread. In `full` mode its file syncs
/// become barriers and its directory syncs plain fsyncs, and one device flush
/// follows before it returns: the flush persists everything synced before
/// it, where a flush per file persisted each alone. A batch opened inside
/// another ends on the outer one's flush. Only for writes that add; a step that removes
/// data must not run inside. Other threads sync as before.
pub fn batched<T>(op: impl FnOnce() -> Result<T>) -> Result<T> {
    struct Open;
    impl Drop for Open {
        fn drop(&mut self) {
            // Dropped outside the borrow: a seal's drop takes its store's lock.
            let dropped = BATCH.with(|b| {
                let mut b = b.borrow_mut();
                b.depth -= 1;
                (b.depth == 0).then(|| {
                    b.pending = false;
                    b.devices.clear();
                    b.exposed = None;
                    b.guarded = false;
                    // A merge queued by a batch that failed is not owed.
                    let later = match b.hold {
                        true => Vec::new(),
                        false => std::mem::take(&mut b.later),
                    };
                    (
                        std::mem::take(&mut b.seals),
                        std::mem::take(&mut b.after),
                        later,
                    )
                })
            });
            drop(dropped);
        }
    }
    BATCH.with(|b| b.borrow_mut().depth += 1);
    let open = Open;
    let out = op();
    let mut after = Vec::new();
    if BATCH.with(|b| b.borrow().depth) == 1 {
        // A failed batch is written and flushed too: what it stored may be reused.
        let ended = write_staged().and_then(|()| flush());
        if out.is_ok() {
            ended?;
        }
        after = BATCH.with(|b| {
            let mut b = b.borrow_mut();
            let mut after = std::mem::take(&mut b.after);
            if !b.hold {
                after.append(&mut b.later);
            }
            after
        });
    }
    drop(open);
    for upkeep in after {
        upkeep();
    }
    out
}

/// Have `write` run before this thread's batch names what it stored: at its
/// next ref write, or at its end.
pub(crate) fn before_naming(write: Seal) {
    BATCH.with(|b| b.borrow_mut().seals.push(write));
}

/// Have `upkeep` run once this thread's batch has ended and flushed.
pub(crate) fn after(upkeep: Box<dyn FnOnce()>) {
    BATCH.with(|b| b.borrow_mut().after.push(upkeep));
}

/// Have `upkeep` run after the batch's `after` hooks: slow work that needs
/// none of the batch's locks.
pub(crate) fn later(upkeep: Box<dyn FnOnce()>) {
    BATCH.with(|b| b.borrow_mut().later.push(upkeep));
}

/// Keep what this thread's batches queue with `later` until `run_held`, or
/// until the guard goes.
#[must_use]
pub(crate) fn hold_later() -> Held {
    BATCH.with(|b| b.borrow_mut().hold = true);
    Held
}

pub(crate) struct Held;

impl Drop for Held {
    fn drop(&mut self) {
        BATCH.with(|b| b.borrow_mut().hold = false);
        run_held();
    }
}

/// Run what this thread held back.
pub(crate) fn run_held() {
    let held = BATCH.with(|b| std::mem::take(&mut b.borrow_mut().later));
    for upkeep in held {
        upkeep();
    }
}

/// Write out what this thread's batch has only staged; a ref may name it after.
pub(crate) fn seal() -> Result<()> {
    write_staged()?;
    in_time()
}

/// True while this thread's batch holds objects it has yet to write.
pub(crate) fn staging() -> bool {
    BATCH.with(|b| !b.borrow().seals.is_empty())
}

fn write_staged() -> Result<()> {
    let seals = BATCH.with(|b| std::mem::take(&mut b.borrow_mut().seals));
    seals.into_iter().try_for_each(|write| write())
}

/// Note that this thread's batch now depends on a stored object no ref names
/// yet, in the database whose `meta` folder `beside` gives.
pub(crate) fn exposed(beside: impl FnOnce() -> Option<PathBuf>) {
    BATCH.with(|b| {
        let mut b = b.borrow_mut();
        if b.depth > 0
            && b.exposed.is_none()
            && let Some(meta) = beside()
        {
            b.exposed = Some((SystemTime::now(), meta));
        }
    });
}

/// Count this thread's batch as relying on objects an earlier write stored
/// at `since`.
pub(crate) fn exposed_at(since: SystemTime, meta: &Path) {
    let since = since.min(SystemTime::now());
    BATCH.with(|b| {
        let mut b = b.borrow_mut();
        if b.depth > 0 && b.exposed.as_ref().is_none_or(|(at, _)| since < *at) {
            b.exposed = Some((since, meta.to_path_buf()));
            b.guarded = false;
        }
    });
}

/// Before a ref names what this thread's batch stored: a batch old enough
/// for garbage collection to have reached it fails if one did, and keeps the
/// next one out until it ends. Called ahead of a lock with a short wait.
pub(crate) fn in_time() -> Result<()> {
    let old = BATCH.with(|b| {
        let b = b.borrow();
        let old = |(since, _): &&(SystemTime, PathBuf)| {
            !b.guarded && since.elapsed().is_ok_and(|age| age > crate::gc::OLD)
        };
        b.exposed.as_ref().filter(old).cloned()
    });
    if let Some((since, meta)) = old
        && let Some(guard) = crate::gc::in_time(&meta, since)?
    {
        BATCH.with(|b| b.borrow_mut().guarded = true);
        after(Box::new(move || drop(guard)));
    }
    Ok(())
}

/// Move this thread's batch back in time, as if it had been open that long.
#[cfg(test)]
pub(crate) fn backdate(by: std::time::Duration) {
    BATCH.with(|b| {
        if let Some((since, _)) = &mut b.borrow_mut().exposed {
            *since -= by;
        }
    });
}

/// Flush what this thread's batch has synced so far, at any depth. What a
/// failed flush covered stays owed to the next one.
pub(crate) fn flush() -> Result<()> {
    if !BATCH.with(|b| b.borrow().pending) || note(Flush::Full, false) {
        BATCH.with(|b| b.borrow_mut().pending = false);
        return Ok(());
    }
    BATCH.with(|b| {
        let mut b = b.borrow_mut();
        for (.., f) in &b.devices {
            f.sync_all().context("failed flushing a write batch")?;
        }
        b.pending = false;
        b.devices.clear();
        Ok(())
    })
}

fn batching() -> bool {
    BATCH.with(|b| b.borrow().depth > 0)
}

// `what` removes data: its syncs must each reach the disk.
pub(crate) fn outside(what: &str) -> Result<()> {
    match batching() {
        true => Err(anyhow!("{what} cannot run inside a write")),
        false => Ok(()),
    }
}

// The sync a file or directory gets now, and whether a batch's flush covers it.
fn plan(dir: bool) -> Option<(Flush, bool)> {
    match DURABILITY.load(Ordering::Relaxed) {
        m if m == Durability::Full as u8 => Some(match (batching(), dir) {
            (false, _) => (Flush::Full, false),
            // A file's bytes are ordered ahead of the rename that names it.
            (true, false) => (Flush::Barrier, true),
            (true, true) => (Flush::Plain, true),
        }),
        m if m == Durability::Barrier as u8 => Some((Flush::Barrier, false)),
        _ => None,
    }
}

// True when no syscall follows: unit tests cannot observe power loss, and
// syncing would only slow them down.
fn note(kind: Flush, batched: bool) -> bool {
    if batched {
        BATCH.with(|b| b.borrow_mut().pending = true);
    }
    #[cfg(test)]
    TRACE.with(|t| t.borrow_mut().push(kind));
    #[cfg(not(test))]
    let _ = kind;
    cfg!(test)
}

#[cfg(test)]
pub(crate) fn take_trace() -> Vec<Flush> {
    TRACE.with(|t| std::mem::take(&mut *t.borrow_mut()))
}

fn issue(f: &File, kind: Flush, batched: bool, dir: bool) -> std::io::Result<()> {
    match kind {
        Flush::Full => f.sync_all()?,
        Flush::Plain => plain(f)?,
        Flush::Barrier => match barrier(f) {
            // A volume without barriers gets the flush it had outside a batch.
            Err(e) if batched && no_barrier(&e) => f.sync_all()?,
            other => other?,
        },
    }
    if batched { hold(f, dir) } else { Ok(()) }
}

#[cfg(target_os = "macos")]
fn no_barrier(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENOTSUP | libc::EINVAL | libc::ENOTTY)
    )
}

#[cfg(not(target_os = "macos"))]
fn no_barrier(_: &std::io::Error) -> bool {
    false
}

#[cfg(target_os = "macos")]
fn barrier(f: &File) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: the fd is valid for the lifetime of `f`.
    if unsafe { libc::fcntl(f.as_raw_fd(), libc::F_BARRIERFSYNC) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn barrier(f: &File) -> std::io::Result<()> {
    f.sync_all()
}

// To the drive without asking it to empty its cache; `sync_all` asks.
#[cfg(target_os = "macos")]
fn plain(f: &File) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: the fd is valid for the lifetime of `f`.
    if unsafe { libc::fsync(f.as_raw_fd()) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn plain(f: &File) -> std::io::Result<()> {
    f.sync_all()
}

// Elsewhere every sync already reaches the device, so no flush is owed.
#[cfg(target_os = "macos")]
fn hold(f: &File, dir: bool) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let dev = f.metadata()?.dev();
    BATCH.with(|b| {
        let mut b = b.borrow_mut();
        match b.devices.iter_mut().find(|d| d.0 == dev) {
            Some(held) if dir && !held.1 => *held = (dev, true, f.try_clone()?),
            Some(_) => {}
            None => b.devices.push((dev, dir, f.try_clone()?)),
        }
        Ok(())
    })
}

#[cfg(not(target_os = "macos"))]
fn hold(_: &File, _: bool) -> std::io::Result<()> {
    Ok(())
}

pub(crate) fn maybe_sync_file(f: &File) -> std::io::Result<()> {
    match plan(false) {
        Some((kind, batched)) if !note(kind, batched) => issue(f, kind, batched, false),
        _ => Ok(()),
    }
}

pub(crate) fn maybe_sync_dir(path: &Path) -> std::io::Result<()> {
    match plan(true) {
        Some((kind, batched)) if !note(kind, batched) => {
            issue(&File::open(path)?, kind, batched, true)
        }
        _ => Ok(()),
    }
}

/// An object found already stored may be one whose writer has not flushed
/// yet: sync its directory and end on a flush, the open batch's or one here.
/// Its bytes were synced before it was named. Nothing is owed where a batch
/// puts nothing off.
pub(crate) fn sync_reused(dir: &Path) -> std::io::Result<()> {
    let deferring = cfg!(any(test, target_os = "macos"))
        && DURABILITY.load(Ordering::Relaxed) == Durability::Full as u8;
    if !deferring {
        return Ok(());
    }
    batched(|| Ok(maybe_sync_dir(dir)?)).map_err(std::io::Error::other)
}

/// Build a unique temp filename of the shape `.{stem}.tmp-{pid}-{nanos}-{seq}`.
pub(crate) fn build_temp_name(stem: &str) -> Result<String> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let pid = std::process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    Ok(format!(".{stem}.tmp-{pid}-{nanos}-{seq}"))
}

/// `create_dir_all` whose new entries are durable: every directory from the
/// first one created downward is synced, so a crash cannot drop a new shard
/// or ref directory along with the file just published into it.
pub(crate) fn create_dir_durable(path: &Path) -> std::io::Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    let mut created = vec![path.to_path_buf()];
    while let Some(parent) = created.last().and_then(|p| p.parent()) {
        if parent.as_os_str().is_empty() || parent.is_dir() {
            break;
        }
        created.push(parent.to_path_buf());
    }
    fs::create_dir_all(path)?;
    if let Some(base) = created.last().and_then(|p| p.parent())
        && !base.as_os_str().is_empty()
    {
        maybe_sync_dir(base)?;
    }
    for dir in created.iter().rev() {
        maybe_sync_dir(dir)?;
    }
    Ok(())
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_mode(path, bytes, None)
}

/// Owner-only from creation: the temp file carries the mode through the rename.
pub fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_mode(path, bytes, Some(0o600))
}

fn write_atomic_mode(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<()> {
    let parent = path.parent().ok_or_else(|| {
        anyhow!(
            "cannot write atomic file without parent: {}",
            path.display()
        )
    })?;
    // A bare file name has an empty parent: the current directory.
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    create_dir_durable(parent)
        .with_context(|| format!("failed creating parent dir {}", parent.display()))?;

    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow!("invalid file name: {}", path.display()))?
        .to_string_lossy();

    let tmp_path = parent.join(build_temp_name(&file_name)?);

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut f = opts
        .open(&tmp_path)
        .with_context(|| format!("failed creating temp file {}", tmp_path.display()))?;
    f.write_all(bytes)
        .with_context(|| format!("failed writing temp file {}", tmp_path.display()))?;
    maybe_sync_file(&f)
        .with_context(|| format!("failed syncing temp file {}", tmp_path.display()))?;

    fs::rename(&tmp_path, path).with_context(|| {
        format!(
            "failed renaming temp file {} -> {}",
            tmp_path.display(),
            path.display()
        )
    })?;

    maybe_sync_dir(parent)
        .with_context(|| format!("failed syncing parent dir {}", parent.display()))?;

    Ok(())
}

/// Parse a temp filename of the form `.{stem}.tmp-{pid}-{nanos}-{seq}` and
/// return the PID. Used by the orphan cleanup pass; returns `None` for
/// unrelated dotfiles or temp files we did not produce.
pub(crate) fn parse_temp_pid(name: &str) -> Option<u32> {
    let inner = name.strip_prefix('.')?;
    let idx = inner.find(".tmp-")?;
    let suffix = &inner[idx + ".tmp-".len()..];
    let parts: Vec<&str> = suffix.split('-').collect();
    if parts.len() != 3 {
        return None;
    }
    let pid: u32 = parts[0].parse().ok()?;
    parts[1].parse::<u128>().ok()?;
    parts[2].parse::<u64>().ok()?;
    Some(pid)
}

/// Walk `root` (recursively if `recursive`) and remove `.{stem}.tmp-{pid}-{nanos}`
/// files whose PID is no longer alive. Returns the count of files removed.
///
/// Safe to call without holding a lock: every active writer has the current
/// process's PID in its temp filename and `process_is_alive` returns true for
/// any live PID we can signal. Files we don't recognize (no `.tmp-` infix) are
/// left untouched.
pub fn cleanup_orphan_temps(root: &Path, recursive: bool) -> Result<usize> {
    if !root.exists() {
        return Ok(0);
    }

    let mut removed = 0usize;
    let entries =
        fs::read_dir(root).with_context(|| format!("failed reading dir {}", root.display()))?;

    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        // A concurrent peer's atomic write may rename a temp away between
        // `read_dir` and our `file_type` call. Treat NotFound as benign.
        let file_type = match entry.file_type() {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(e).context(format!("failed stat'ing {}", path.display()));
            }
        };

        if file_type.is_dir() {
            if recursive {
                removed += cleanup_orphan_temps(&path, recursive)?;
            }
            continue;
        }
        if !file_type.is_file() {
            continue;
        }

        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(pid) = parse_temp_pid(name) else {
            continue;
        };

        if process_is_alive(pid) {
            continue;
        }

        match fs::remove_file(&path) {
            Ok(()) => removed += 1,
            // Another writer raced us; safe to ignore.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).context(format!("failed removing {}", path.display())),
        }
    }

    Ok(removed)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn atomic_write_roundtrip() {
        let dir = TempDir::new().unwrap();
        let p = dir.path().join("x.txt");
        write_atomic(&p, b"hello").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"hello");
    }

    #[test]
    fn a_batch_orders_its_writes_and_flushes_once() {
        use Flush::{Barrier, Full, Plain};
        let dir = TempDir::new().unwrap();
        let file = |name: &str| dir.path().join(name);
        take_trace();
        write_atomic(&file("a"), b"1").unwrap();
        assert_eq!(take_trace(), [Full, Full]);

        batched(|| {
            write_atomic(&file("b"), b"2")?;
            batched(|| write_atomic(&file("c"), b"3"))?;
            assert_eq!(take_trace(), [Barrier, Plain, Barrier, Plain]);
            Ok(())
        })
        .unwrap();
        assert_eq!(take_trace(), [Full]);

        batched(|| {
            batched(|| {
                write_atomic(&file("d"), b"4")?;
                flush()
            })?;
            assert_eq!(take_trace(), [Barrier, Plain, Full]);
            Ok(())
        })
        .unwrap();
        assert_eq!(take_trace(), [], "nothing was left to flush");
    }

    #[test]
    fn a_failed_batch_is_flushed_and_ends() {
        use Flush::{Barrier, Full, Plain};
        let dir = TempDir::new().unwrap();
        take_trace();
        let failed: Result<()> = batched(|| {
            write_atomic(&dir.path().join("a"), b"1")?;
            Err(anyhow!("refused"))
        });
        assert!(failed.is_err());
        assert_eq!(take_trace(), [Barrier, Plain, Full]);
        write_atomic(&dir.path().join("b"), b"2").unwrap();
        assert_eq!(take_trace(), [Full, Full]);
    }

    #[test]
    fn held_upkeep_waits_for_its_thread() {
        use std::cell::RefCell;
        use std::rc::Rc;
        std::thread::spawn(|| {
            let ran = Rc::new(RefCell::new(Vec::new()));
            let note = |what: &'static str| {
                let ran = Rc::clone(&ran);
                Box::new(move || ran.borrow_mut().push(what)) as Box<dyn FnOnce()>
            };
            let batch = || {
                batched(|| {
                    later(note("merge"));
                    after(note("release"));
                    Ok(())
                })
                .unwrap()
            };
            batch();
            assert_eq!(*ran.borrow(), ["release", "merge"]);

            ran.borrow_mut().clear();
            let held = hold_later();
            batch();
            assert_eq!(*ran.borrow(), ["release"]);
            run_held();
            assert_eq!(*ran.borrow(), ["release", "merge"]);
            batch();
            drop(held);
            assert_eq!(ran.borrow()[2..], ["release", "merge"]);
            batch();
            assert_eq!(
                ran.borrow().len(),
                6,
                "nothing is held once the guard is gone"
            );
        })
        .join()
        .unwrap();
    }

    #[test]
    fn upkeep_a_failed_batch_queued_does_not_run_in_the_next() {
        use std::cell::Cell;
        use std::rc::Rc;
        std::thread::spawn(|| {
            let merged = Rc::new(Cell::new(false));
            let merge = Rc::clone(&merged);
            let failed: Result<()> = batched(|| {
                later(Box::new(move || merge.set(true)));
                before_naming(Box::new(|| Err(anyhow!("disk full"))));
                Ok(())
            });
            assert!(failed.is_err());
            batched(|| Ok(())).unwrap();
            assert!(!merged.get());
        })
        .join()
        .unwrap();
    }

    #[test]
    fn atomic_write_overwrites_file() {
        let dir = TempDir::new().unwrap();
        let p = dir.path().join("x.txt");
        write_atomic(&p, b"v1").unwrap();
        write_atomic(&p, b"v2").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"v2");
    }

    /// The current temp-file pattern is `.{stem}.tmp-{pid}-{nanos}-{seq}`. An
    /// orphan with this real shape must not corrupt the visible content.
    #[test]
    fn leftover_real_pattern_tmp_does_not_affect_data() {
        let dir = TempDir::new().unwrap();
        let p = dir.path().join("x.txt");
        write_atomic(&p, b"stable").unwrap();

        let parent = p.parent().unwrap();
        let tmp = parent.join(".x.txt.tmp-1-2-3");
        fs::write(&tmp, b"partial").unwrap();

        assert_eq!(fs::read(&p).unwrap(), b"stable");
    }

    #[test]
    fn parse_temp_pid_recognizes_real_pattern() {
        assert_eq!(super::parse_temp_pid(".x.txt.tmp-42-123456-7"), Some(42));
        // Sharded CAS filenames (no dot in stem) work too.
        assert_eq!(super::parse_temp_pid(".abcdef.tmp-7-1-0"), Some(7));
        // Unrelated dotfiles are not touched.
        assert_eq!(super::parse_temp_pid(".DS_Store"), None);
        assert_eq!(super::parse_temp_pid("regular.txt"), None);
        assert_eq!(super::parse_temp_pid(".x.txt.tmp-notanum-1-0"), None);
        // Old 3-part shape (pre-seq) no longer matches — those orphans
        // would have been left from a previous neleus-db version; they
        // don't block writes and will eventually be cleaned by hand.
        assert_eq!(super::parse_temp_pid(".x.txt.tmp-42-123456"), None);
    }

    #[test]
    fn cleanup_orphan_temps_removes_only_dead_pid_temps() {
        let dir = TempDir::new().unwrap();
        write_atomic(&dir.path().join("real.txt"), b"x").unwrap();
        // Dead PID — should be removed.
        let dead = dir
            .path()
            .join(format!(".real.txt.tmp-{}-1-0", i32::MAX as u32));
        fs::write(&dead, b"orphan").unwrap();
        // Live PID (our own) — must be preserved.
        let live = dir
            .path()
            .join(format!(".real.txt.tmp-{}-2-0", std::process::id()));
        fs::write(&live, b"live").unwrap();
        // Unrelated dotfile — must be preserved.
        let unrelated = dir.path().join(".keep-this");
        fs::write(&unrelated, b"k").unwrap();

        let removed = super::cleanup_orphan_temps(dir.path(), false).unwrap();
        assert_eq!(removed, 1);
        assert!(!dead.exists());
        assert!(live.exists());
        assert!(unrelated.exists());
    }
}
