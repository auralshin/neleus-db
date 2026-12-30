use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, anyhow};

use crate::atomic::write_atomic;
use crate::hash::Hash;
use crate::lock::flock_exclusive;
use crate::wal::{Wal, WalOp};

#[derive(Clone, Debug)]
pub struct RefsStore {
    root: PathBuf,
    wal: Wal,
}

impl RefsStore {
    pub fn new(root: impl Into<PathBuf>, wal: Wal) -> Self {
        Self {
            root: root.into(),
            wal,
        }
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        for dir in [
            self.heads_dir(),
            self.states_dir(),
            self.checkpoints_dir(),
            self.records_dir(),
        ] {
            crate::atomic::create_dir_durable(&dir)?;
        }
        Ok(())
    }

    pub fn head_get(&self, name: &str) -> Result<Option<Hash>> {
        validate_ref_name(name)?;
        read_hash(self.head_path(name))
    }

    pub fn head_set(&self, name: &str, hash: Hash) -> Result<()> {
        validate_ref_name(name)?;
        self.ensure_dirs()?;
        crate::atomic::seal()?;

        let _lock = flock_exclusive(self.root.join(".refs.lock"), Duration::from_secs(10))?;
        let previous = read_hash(self.head_path(name))?;
        let entry = Wal::make_ref_entry(WalOp::RefHeadSet, name, previous, hash);
        let wal_path = self.wal.begin_entry(&entry)?;

        write_atomic(&self.head_path(name), format!("{hash}\n").as_bytes())?;
        self.wal.end(&wal_path)?;
        Ok(())
    }

    pub fn head_compare_and_set(
        &self,
        name: &str,
        expected: Option<Hash>,
        new_hash: Hash,
    ) -> Result<bool> {
        self.compare_and_set(
            name,
            expected,
            new_hash,
            WalOp::RefHeadSet,
            self.head_path(name),
        )
    }

    pub fn state_get(&self, name: &str) -> Result<Option<Hash>> {
        validate_ref_name(name)?;
        read_hash(self.state_path(name))
    }

    pub fn state_set(&self, name: &str, hash: Hash) -> Result<()> {
        validate_ref_name(name)?;
        self.ensure_dirs()?;
        crate::atomic::seal()?;

        let _lock = flock_exclusive(self.root.join(".refs.lock"), Duration::from_secs(10))?;
        // No WAL for staging refs: the write below is rename-atomic, and an
        // interrupted UNacknowledged staging update is simply retried. Head
        // and checkpoint refs keep WAL intent-replay (head_set).
        write_atomic(&self.state_path(name), format!("{hash}\n").as_bytes())?;
        Ok(())
    }

    pub fn state_compare_and_set(
        &self,
        name: &str,
        expected: Option<Hash>,
        new_hash: Hash,
    ) -> Result<bool> {
        self.compare_and_set(
            name,
            expected,
            new_hash,
            WalOp::RefStateSet,
            self.state_path(name),
        )
    }

    /// Latest checkpoint object hash for a head (transparency-log spine).
    pub fn checkpoint_get(&self, name: &str) -> Result<Option<Hash>> {
        validate_ref_name(name)?;
        read_hash(self.checkpoint_path(name))
    }

    pub fn checkpoint_compare_and_set(
        &self,
        name: &str,
        expected: Option<Hash>,
        new_hash: Hash,
    ) -> Result<bool> {
        self.compare_and_set(
            name,
            expected,
            new_hash,
            WalOp::RefCheckpointSet,
            self.checkpoint_path(name),
        )
    }

    /// Newest retrieval record for a head. The record chain lives here, off
    /// the head's commit history, so searching never lengthens data history.
    pub fn record_get(&self, name: &str) -> Result<Option<Hash>> {
        validate_ref_name(name)?;
        read_hash(self.record_path(name))
    }

    /// The single commit point for a batch of records: the manifests are
    /// synced ahead of it, so an interrupted write loses only unacknowledged ones.
    pub fn record_set(&self, name: &str, hash: Hash) -> Result<()> {
        validate_ref_name(name)?;
        self.ensure_dirs()?;
        crate::atomic::seal()?;
        let _lock = flock_exclusive(self.root.join(".refs.lock"), Duration::from_secs(10))?;
        write_atomic(&self.record_path(name), format!("{hash}\n").as_bytes())?;
        Ok(())
    }

    /// List `manifest` as stored for `head` with its commit still to come, so
    /// an erasure or a prune in between judges it like a committed one.
    pub fn stage(&self, manifest: Hash, head: &str) -> Result<()> {
        validate_ref_name(head)?;
        crate::atomic::create_dir_durable(&self.staged_dir())?;
        crate::atomic::seal()?;
        let _lock = flock_exclusive(self.root.join(".refs.lock"), Duration::from_secs(10))?;
        write_atomic(
            &self.staged_dir().join(manifest.to_string()),
            head.as_bytes(),
        )
    }

    /// When `manifest` was listed as staged, if it is.
    pub fn staged_at(&self, manifest: Hash) -> Result<Option<SystemTime>> {
        match fs::metadata(self.staged_dir().join(manifest.to_string())) {
            Ok(listing) => Ok(Some(listing.modified()?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Drop every staged listing `keep` turns down. No listing is written
    /// meanwhile, so one judged old is not one just listed again.
    pub fn sift_staged(
        &self,
        mut keep: impl FnMut(Hash, &str, SystemTime) -> Result<bool>,
    ) -> Result<()> {
        let _lock = flock_exclusive(self.root.join(".refs.lock"), Duration::from_secs(10))?;
        for (manifest, head, at) in self.staged()? {
            if !keep(manifest, &head, at)? {
                self.unstage(manifest)?;
            }
        }
        Ok(())
    }

    /// Every staged manifest, with its head and when it was listed.
    pub fn staged(&self) -> Result<Vec<(Hash, String, SystemTime)>> {
        let entries = match fs::read_dir(self.staged_dir()) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut staged = Vec::new();
        for entry in entries {
            let entry = entry?;
            // A write under way has a temp file here.
            let Some(Ok(manifest)) = entry.file_name().to_str().map(str::parse::<Hash>) else {
                continue;
            };
            match fs::read_to_string(entry.path()) {
                Ok(head) => staged.push((manifest, head, entry.metadata()?.modified()?)),
                // A commit took it off since the listing.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        staged.sort();
        Ok(staged)
    }

    /// Take `manifest` off the staged list: a commit names it.
    pub fn unstage(&self, manifest: Hash) -> Result<()> {
        match fs::remove_file(self.staged_dir().join(manifest.to_string())) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// Every `(name, hash)` under `refs/records/`, sorted by name.
    pub fn list_records(&self) -> Result<Vec<(String, Hash)>> {
        list_refs(&self.records_dir())
    }

    /// Every `(name, hash)` under `refs/heads/`, sorted by name.
    pub fn list_heads(&self) -> Result<Vec<(String, Hash)>> {
        list_refs(&self.heads_dir())
    }

    /// Every `(name, hash)` under `refs/checkpoints/`, sorted by name.
    pub fn list_checkpoints(&self) -> Result<Vec<(String, Hash)>> {
        list_refs(&self.checkpoints_dir())
    }

    pub fn root(&self) -> &PathBuf {
        &self.root
    }

    fn heads_dir(&self) -> PathBuf {
        self.root.join("heads")
    }

    fn states_dir(&self) -> PathBuf {
        self.root.join("states")
    }

    fn staged_dir(&self) -> PathBuf {
        self.root.join("staged")
    }

    fn checkpoints_dir(&self) -> PathBuf {
        self.root.join("checkpoints")
    }

    fn records_dir(&self) -> PathBuf {
        self.root.join("records")
    }

    fn record_path(&self, name: &str) -> PathBuf {
        self.records_dir().join(name)
    }

    fn checkpoint_path(&self, name: &str) -> PathBuf {
        self.checkpoints_dir().join(name)
    }

    fn head_path(&self, name: &str) -> PathBuf {
        self.heads_dir().join(name)
    }

    fn state_path(&self, name: &str) -> PathBuf {
        self.states_dir().join(name)
    }

    fn compare_and_set(
        &self,
        name: &str,
        expected: Option<Hash>,
        new_hash: Hash,
        wal_op: WalOp,
        path: PathBuf,
    ) -> Result<bool> {
        validate_ref_name(name)?;
        self.ensure_dirs()?;
        // What the batch stored is on disk before a ref can name it. With a
        // pack still to write, checked first without the lock: a lost race
        // writes none.
        if crate::atomic::staging() && read_hash(path.clone())? != expected {
            return Ok(false);
        }
        crate::atomic::seal()?;

        let _lock = flock_exclusive(self.root.join(".refs.lock"), Duration::from_secs(10))?;
        let current = read_hash(path.clone())?;
        if current != expected {
            return Ok(false);
        }
        // Already at the target: a rewrite would only add a durable write.
        if current == Some(new_hash) {
            return Ok(true);
        }

        // No WAL for head or staging refs: the write is flushed before its
        // caller is answered, so replay could only complete an update nobody
        // was told succeeded, at two extra fsyncs per commit. Checkpoint refs keep it.
        if matches!(wal_op, WalOp::RefCheckpointSet) {
            let entry = Wal::make_ref_entry(wal_op, name, expected, new_hash);
            let wal_path = self.wal.begin_entry(&entry)?;
            write_atomic(&path, format!("{new_hash}\n").as_bytes())?;
            self.wal.end(&wal_path)?;
        } else {
            write_atomic(&path, format!("{new_hash}\n").as_bytes())?;
        }
        Ok(true)
    }
}

pub fn head_get(store: &RefsStore, name: &str) -> Result<Option<Hash>> {
    store.head_get(name)
}

pub fn head_set(store: &RefsStore, name: &str, hash: Hash) -> Result<()> {
    store.head_set(name, hash)
}

/// Recursively enumerate ref files under `dir` as `(name, hash)` pairs.
/// Nested namespaces (`feature/foo`) come back with their full name.
fn list_refs(dir: &PathBuf) -> Result<Vec<(String, Hash)>> {
    fn walk(base: &PathBuf, dir: &PathBuf, out: &mut Vec<(String, Hash)>) -> Result<()> {
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                walk(base, &path, out)?;
                continue;
            }
            let Ok(rel) = path.strip_prefix(base) else {
                continue;
            };
            let name = rel.to_string_lossy().to_string();
            // Skip temp files and anything that fails validation.
            if validate_ref_name(&name).is_err() {
                continue;
            }
            if let Some(h) = read_hash(path.clone())? {
                out.push((name, h));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

pub(crate) fn read_hash(path: PathBuf) -> Result<Option<Hash>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("failed reading ref file {}", path.display()))?;
    let h = raw.trim().parse::<Hash>()?;
    Ok(Some(h))
}

/// A tenant name is one ref path component: it prefixes head names as
/// `<tenant>/<head>`, so it must be a valid single-segment ref name.
pub fn validate_tenant(name: &str) -> Result<()> {
    if name.contains('/') {
        return Err(anyhow!("tenant name cannot contain '/': {name}"));
    }
    validate_ref_name(name)
}

/// Maximum number of `/`-separated components in a ref name. Caps directory
/// depth created under `refs/heads/` and `refs/states/`.
const MAX_REF_DEPTH: usize = 5;

/// Whitelist-based ref-name validation. Mirrors a strict subset of git's
/// refspec rules (`git check-ref-format`):
///
/// - non-empty
/// - characters limited to `A-Za-z0-9_-/.`
/// - no leading `-` (avoids confusion with CLI flags)
/// - no leading or trailing `/`
/// - no consecutive `/`
/// - at most `MAX_REF_DEPTH` `/`-separated components
/// - no `..` substring (path traversal)
/// - no trailing `.` and no `.lock` suffix (mirrors git)
pub(crate) fn validate_ref_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(anyhow!("reference name cannot be empty"));
    }
    if name.starts_with('/') || name.ends_with('/') {
        return Err(anyhow!("reference name has leading/trailing '/': {name}"));
    }
    if name.starts_with('-') {
        return Err(anyhow!("reference name cannot start with '-': {name}"));
    }
    // No component may begin with '.' (git convention) — also filters
    // atomic-write temp files (`.{stem}.tmp-…`) from ref listings.
    if name.split('/').any(|c| c.starts_with('.')) {
        return Err(anyhow!(
            "reference name component cannot start with '.': {name}"
        ));
    }
    if name.contains("..") || name.contains("//") || name.contains('\0') {
        return Err(anyhow!("unsafe reference name: {name}"));
    }
    if name.ends_with('.') || name.ends_with(".lock") {
        return Err(anyhow!("reference name has reserved suffix: {name}"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '/' | '.'))
    {
        return Err(anyhow!(
            "reference name contains disallowed characters: {name}"
        ));
    }
    let depth = name.split('/').count();
    if depth > MAX_REF_DEPTH {
        return Err(anyhow!(
            "reference name exceeds max depth {} (got {}): {name}",
            MAX_REF_DEPTH,
            depth,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::hash::hash_blob;

    fn store(tmp: &TempDir) -> RefsStore {
        let wal = Wal::new(tmp.path().join("wal"));
        RefsStore::new(tmp.path().join("refs"), wal)
    }

    #[test]
    fn head_set_get_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let h = hash_blob(b"x");
        s.head_set("main", h).unwrap();
        assert_eq!(s.head_get("main").unwrap(), Some(h));
    }

    #[test]
    fn list_heads_skips_atomic_temp_orphans() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let h = hash_blob(b"x");
        s.head_set("main", h).unwrap();
        // A crashed writer's orphan temp (partial bytes) sits next to the ref;
        // listing must skip it, not choke parsing it as a hash.
        let orphan = tmp
            .path()
            .join("refs")
            .join("heads")
            .join(".main.tmp-1-2-0");
        std::fs::write(&orphan, b"deadbeef-partial").unwrap();
        assert_eq!(s.list_heads().unwrap(), vec![("main".to_string(), h)]);
    }

    #[test]
    fn head_get_missing_returns_none() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        assert_eq!(s.head_get("main").unwrap(), None);
    }

    #[test]
    fn state_set_get_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let h = hash_blob(b"state");
        s.state_set("main", h).unwrap();
        assert_eq!(s.state_get("main").unwrap(), Some(h));
    }

    #[test]
    fn invalid_ref_name_rejected() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let h = hash_blob(b"x");
        assert!(s.head_set("../bad", h).is_err());
    }

    /// Regression for issue #4: ref-name validator rejects a known-bad set.
    #[test]
    fn validate_ref_name_rejects_unsafe_inputs() {
        for bad in [
            "",
            "/leading",
            "trailing/",
            "double//slash",
            "../escape",
            "ab..cd",
            "with\0null",
            "-flag-like",
            "trailing.",
            "ends.lock",
            "has spaces",
            "weird~char",
            "weird?char",
            "weird*char",
            "a/b/c/d/e/f",           // depth 6 > MAX_REF_DEPTH
            ".main.tmp-1234-5678-0", // atomic-write temp at the root
            "feature/.x.tmp-9-9-0",  // atomic-write temp in a namespace
            ".hidden",               // leading-dot component
        ] {
            assert!(
                super::validate_ref_name(bad).is_err(),
                "validator must reject: {bad:?}"
            );
        }
    }

    #[test]
    fn validate_ref_name_accepts_canonical_names() {
        for good in [
            "main",
            "dev",
            "feature/foo",
            "release/v1.0",
            "user_42/topic-x",
            "a/b/c/d/e", // depth 5 == MAX_REF_DEPTH
        ] {
            assert!(
                super::validate_ref_name(good).is_ok(),
                "validator must accept: {good:?}"
            );
        }
    }

    /// Creating a ref with a `/` produces a subdirectory under refs/heads/.
    /// This is the intended git-style namespacing; verify it still works
    /// post-tightening.
    #[test]
    fn slash_in_ref_name_creates_subdirectory() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let h = hash_blob(b"x");
        s.head_set("feature/foo", h).unwrap();
        assert!(tmp.path().join("refs/heads/feature/foo").exists());
        assert_eq!(s.head_get("feature/foo").unwrap(), Some(h));
    }

    #[test]
    fn free_functions_delegate() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let h = hash_blob(b"x");
        super::head_set(&s, "main", h).unwrap();
        assert_eq!(super::head_get(&s, "main").unwrap(), Some(h));
    }

    #[test]
    fn wal_cleanup_after_ref_set() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        s.head_set("main", hash_blob(b"x")).unwrap();
        let wal = Wal::new(tmp.path().join("wal"));
        assert!(wal.pending().unwrap().is_empty());
    }

    #[test]
    fn head_overwrite_works() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let a = hash_blob(b"a");
        let b = hash_blob(b"b");
        s.head_set("main", a).unwrap();
        s.head_set("main", b).unwrap();
        assert_eq!(s.head_get("main").unwrap(), Some(b));
    }

    #[test]
    fn state_ref_missing_returns_none() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        assert_eq!(s.state_get("dev").unwrap(), None);
    }

    #[test]
    fn state_compare_and_set_succeeds_on_match() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let a = hash_blob(b"a");
        let b = hash_blob(b"b");
        s.state_set("main", a).unwrap();
        let ok = s.state_compare_and_set("main", Some(a), b).unwrap();
        assert!(ok);
        assert_eq!(s.state_get("main").unwrap(), Some(b));
    }

    #[test]
    fn head_compare_and_set_fails_on_mismatch() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let a = hash_blob(b"a");
        let b = hash_blob(b"b");
        s.head_set("main", a).unwrap();
        let ok = s.head_compare_and_set("main", Some(b), b).unwrap();
        assert!(!ok);
        assert_eq!(s.head_get("main").unwrap(), Some(a));
    }
}
