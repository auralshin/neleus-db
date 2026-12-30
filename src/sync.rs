//! Git-style push/pull over the whole-DB pack format. Objects are immutable
//! and self-identifying, so merge = copy what's missing; refs fast-forward
//! only (no force-push — divergence is reported, never overwritten).
//! Transport: blocking HTTP/1.1 to a `serve` peer, over TLS for `https://`.
//! Encrypted DBs replicate ciphertext verbatim, so both sides need the same
//! encryption config and boundary key (checked before any copy).

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};

use crate::commit::CommitHash;
use crate::db::Database;
use crate::hash::Hash;

/// Cap on ancestry walks during fast-forward checks.
const MAX_ANCESTRY_WALK: usize = 100_000;
/// Cap on HTTP response bodies (a full DB pack can be large).
const MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Connect, read and write timeout of `http_request`.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergeReport {
    pub objects_added: usize,
    pub refs_updated: Vec<String>,
    pub refs_skipped: Vec<String>,
    pub checkpoints_updated: Vec<String>,
    pub records_updated: Vec<String>,
}

/// Merge a remote tree: copy missing blobs/objects, fast-forward heads,
/// adopt checkpoint tips whose chain contains ours, and take the peer's event
/// log, erasures and cosignatures. Refused when both sides hold search records
/// or events the other lacks. states/wal/index and the rest of meta stay local.
/// `gate` runs before each ref is adopted, with the head it belongs to.
pub fn merge_tree(
    db: &Database,
    remote_root: &Path,
    gate: &dyn Fn(&str) -> Result<()>,
) -> Result<MergeReport> {
    // Encryption compatibility gate: ciphertext is keyed by master_salt.
    let remote_cfg_path = remote_root.join("meta").join("config.json");
    let remote_cfg: serde_json::Value =
        serde_json::from_slice(&fs::read(&remote_cfg_path).with_context(|| {
            format!("remote tree has no config at {}", remote_cfg_path.display())
        })?)?;
    // Before its packs are read: one another build laid out is not damaged.
    crate::db::check_format(remote_root).map_err(|e| anyhow!("refusing to merge: {e}"))?;
    let local_cfg = serde_json::to_value(&db.config)?;
    // Trees cut under different keys share no nodes and break canonical roots.
    if remote_cfg.get("secret") != local_cfg.get("secret") {
        bail!(
            "refusing to merge: database secrets differ (create the replica with \
             `db init --replica-of <url>`)"
        );
    }
    if remote_cfg.get("encryption") != local_cfg.get("encryption") {
        bail!(
            "refusing to merge: encryption configs differ (replication requires \
             identical master_salt/algorithm so ciphertext stays readable)"
        );
    }

    let mut report = MergeReport::default();

    // Held to the end: garbage collection must not prune an object this
    // merge found stored before the ref that reaches it is adopted.
    let _maintenance = crate::lock::flock_exclusive(
        db.root.join("meta").join("maintenance.lock"),
        crate::lock::MAINTENANCE_WAIT,
    )?;
    // Blobs an erasure in either log took are never copied: the peer is
    // behind, has not finished, or got one back from a restore. The same
    // content stored again since has another id.
    let mut erased_here = crate::erasure::logged(db, &crate::events::read(&db.root)?);
    erased_here.extend(crate::erasure::logged(
        db,
        &crate::events::read(remote_root)?,
    ));
    for (store, local) in [
        ("blobs", db.blob_store.cas()),
        ("objects", db.object_store.cas()),
    ] {
        // Objects this side lacks, copied verbatim from the peer's packs. The
        // address is taken from the pack's index and not re-derived: these
        // bytes are below the crypto boundary, so re-hashing would need the
        // master key and the object's type tag. A hostile peer can therefore
        // land bytes under an address they do not hash to; reads are what
        // reject them (typed object reads always re-derive, and
        // `verify_on_read` covers blobs), so never treat a merge as
        // attestation. Pack names differ between sides, so objects are
        // compared, not files.
        local.reload()?;
        let added = crate::atomic::batched(|| {
            let mut added = 0usize;
            for pack in crate::packstore::scan(&remote_root.join(store))? {
                let mut src = None;
                for &(hash, offset, len) in &pack.entries {
                    if erased_here.contains(&hash) || local.indexed(hash)? {
                        continue;
                    }
                    let f = match &src {
                        Some(f) => f,
                        None => src.insert(File::open(&pack.path)?),
                    };
                    local.put_existing_hash(hash, &crate::packstore::slice(f, offset, len)?)?;
                    added += 1;
                }
            }
            Ok(added)
        })?;
        report.objects_added += added;
    }

    // Objects merged first so ancestry walks resolve locally.
    let remote_refs = crate::refs::RefsStore::new(
        remote_root.join("refs"),
        crate::wal::Wal::new(remote_root.join("wal")),
    );

    // One side records searches and logs events; the other follows. Checked
    // before any ref moves.
    const RECREATE: &str = "a replica follows one primary and must not serve searches; \
                            recreate it with `db init --replica-of <url>`";
    for (name, theirs) in remote_refs.list_records()? {
        if let Some(ours) = db.refs.record_get(&name)?
            && !record_chain_contains(db, theirs, ours)?
            && !record_chain_contains(db, ours, theirs)?
        {
            bail!("refusing to merge: head '{name}' has search records on both sides ({RECREATE})");
        }
    }
    let events = crate::events::missing(&db.root, remote_root)
        .map_err(|e| anyhow!("refusing to merge: {e} ({RECREATE})"))?;
    let mut erased: Vec<Hash> = Vec::new();
    let mut held = false;
    // Every pack, read now: a blob taken for absent would not be shredded.
    db.blob_store.reload()?;
    for e in events.iter().filter(|e| e.kind == "erasure") {
        let record: crate::erasure::ErasureRecord = serde_json::from_value(e.data.clone())?;
        if let Some(key) = &db.config.erasure_key {
            crate::erasure::verify_record(&record, key).map_err(|e| {
                anyhow!("refusing to merge: the peer logged an erasure this database's erasure key did not sign: {e}")
            })?;
        }
        held |= record.blobs.iter().any(|b| db.blob_store.exists(*b));
        erased.extend(record.blobs);
    }
    // An erasure killed after its record: this merge holds the lock the
    // retry at open would need, so it carries it out.
    let owed = crate::erasure::owed(db)?;
    held |= !owed.is_empty();
    erased.extend(owed);
    // Events before the checkpoints that pin them, and before any gate can
    // log one of its own. A peer's erasure is carried out here too, or this
    // side would keep what it erased; ids it does not hold are still kept
    // out, so a later copy is refused.
    if erased.is_empty() {
        crate::events::extend(&db.root, &events)?;
        crate::erasure::unlist(&db.root)?;
    } else {
        crate::engine::Engine::new(db.clone()).erase_blobs(
            db.blob_store.alone()?,
            &erased,
            held,
            || crate::events::extend(&db.root, &events),
        )?;
    }

    for (name, remote_hash) in remote_refs.list_heads()? {
        // Every ref moves only from the value the decision was made on: a
        // local writer landing in between keeps its write and we skip.
        match db.refs.head_get(&name)? {
            None => {
                gate(&name)?;
                if db.refs.head_compare_and_set(&name, None, remote_hash)? {
                    report.refs_updated.push(name);
                } else {
                    report.refs_skipped.push(name);
                }
            }
            Some(local_hash) if local_hash == remote_hash => {}
            Some(local_hash) => {
                if is_ancestor(db, local_hash, remote_hash)? {
                    // Refuse to fast-forward over locally staged, uncommitted
                    // writes: advancing the state ref to the remote root would
                    // silently drop them (create_commit_at_head guards the same
                    // way). A staged ref that still matches the local commit's
                    // state has no pending work and is safe to advance.
                    let local_state = db.commit_store.get_commit(local_hash)?.state_root;
                    let staged = db.refs.state_get(&name)?;
                    if matches!(staged, Some(s) if s != local_state) {
                        report.refs_skipped.push(name);
                        continue;
                    }
                    gate(&name)?;
                    // Read the commit before the head names it.
                    let commit = db.commit_store.get_commit(remote_hash)?;
                    if !db
                        .refs
                        .head_compare_and_set(&name, Some(local_hash), remote_hash)?
                    {
                        report.refs_skipped.push(name);
                        continue;
                    }
                    // Keep the staged-state ref in step so the next commit
                    // builds on the merged state; a concurrent local writer
                    // that re-staged meanwhile reconciles in its own CAS loop.
                    db.refs
                        .state_compare_and_set(&name, staged, commit.state_root)?;
                    report.refs_updated.push(name);
                } else {
                    report.refs_skipped.push(name);
                }
            }
        }
    }

    // Checkpoints: adopt remote tip when our tip is inside its chain.
    let checkpoints = crate::checkpoint::CheckpointStore::new(db);
    for (name, remote_cp) in remote_refs.list_checkpoints()? {
        let local_cp = db.refs.checkpoint_get(&name)?;
        let adopt = match local_cp {
            None => true,
            Some(l) if l == remote_cp => continue,
            Some(l) => checkpoint_chain_contains(&checkpoints, remote_cp, l)?,
        };
        if adopt {
            gate(&name)?;
        }
        if adopt
            && db
                .refs
                .checkpoint_compare_and_set(&name, local_cp, remote_cp)?
        {
            report.checkpoints_updated.push(name);
        } else {
            report.refs_skipped.push(format!("checkpoint:{name}"));
        }
    }

    crate::witness::adopt_cosignatures(db, remote_root)?;

    // Record chains: adopt the remote tip when our tip is in its prev chain.
    // Recorders hold `.audit.lock` across read-tip, build, set; so must this.
    let _audit_lock = crate::lock::flock_exclusive(
        db.root.join(".audit.lock"),
        std::time::Duration::from_secs(10),
    )?;
    for (name, remote_tip) in remote_refs.list_records()? {
        match db.refs.record_get(&name)? {
            Some(local) if local == remote_tip => {}
            Some(local) if !record_chain_contains(db, remote_tip, local)? => {
                report.refs_skipped.push(format!("records:{name}"));
            }
            _ => {
                gate(&name)?;
                db.refs.record_set(&name, remote_tip)?;
                report.records_updated.push(name);
            }
        }
    }

    Ok(report)
}

/// Merge a pack file (the `db pack` format) into `db` via a staging unpack.
pub fn merge_pack_file(
    db: &Database,
    pack_file: &Path,
    gate: &dyn Fn(&str) -> Result<()>,
) -> Result<MergeReport> {
    // Inside the root: a sibling puts an incoming peer's whole unpacked tree
    // outside the encryption boundary. `pack` skips temp-named dirs.
    let dir = db.root.join("meta");
    fs::create_dir_all(&dir)?;
    let staging = dir.join(crate::atomic::build_temp_name("merge-staging")?);
    if staging.exists() {
        fs::remove_dir_all(&staging)?;
    }
    crate::pack::unpack(pack_file, &staging, true)?;
    let result = merge_tree(db, &staging, gate);
    let _ = fs::remove_dir_all(&staging);
    result
}

/// Refs where a pack holds history `db` lacks. Nothing is merged: copying the
/// pack's objects in would bring back content erased here.
pub fn pack_missing_history(db: &Database, pack_file: &Path) -> Result<Vec<String>> {
    let staging = db
        .root
        .join("meta")
        .join(crate::atomic::build_temp_name("check-staging")?);
    let result =
        crate::pack::unpack(pack_file, &staging, true).and_then(|_| missing_history(db, &staging));
    let _ = fs::remove_dir_all(&staging);
    result
}

fn missing_history(db: &Database, remote_root: &Path) -> Result<Vec<String>> {
    let remote = crate::refs::RefsStore::new(
        remote_root.join("refs"),
        crate::wal::Wal::new(remote_root.join("wal")),
    );
    let checkpoints = crate::checkpoint::CheckpointStore::new(db);
    let mut missing = Vec::new();
    for (name, theirs) in remote.list_heads()? {
        let held = match db.refs.head_get(&name)? {
            Some(ours) => ours == theirs || is_ancestor(db, theirs, ours)?,
            None => false,
        };
        if !held {
            missing.push(name);
        }
    }
    for (name, theirs) in remote.list_checkpoints()? {
        let held = match db.refs.checkpoint_get(&name)? {
            Some(ours) => checkpoint_chain_contains(&checkpoints, ours, theirs)?,
            None => false,
        };
        if !held {
            missing.push(format!("checkpoint:{name}"));
        }
    }
    for (name, theirs) in remote.list_records()? {
        let held = match db.refs.record_get(&name)? {
            Some(ours) => record_chain_contains(db, ours, theirs)?,
            None => false,
        };
        if !held {
            missing.push(format!("records:{name}"));
        }
    }
    Ok(missing)
}

/// Is `ancestor` reachable from `descendant` through any parent edges?
pub(crate) fn is_ancestor(
    db: &Database,
    ancestor: CommitHash,
    descendant: CommitHash,
) -> Result<bool> {
    let mut queue = vec![descendant];
    // Hash links cannot loop, so the history's length bounds the walk.
    let mut seen = std::collections::HashSet::new();
    while let Some(hash) = queue.pop() {
        if hash == ancestor {
            return Ok(true);
        }
        if !seen.insert(hash) {
            continue;
        }
        let commit = db.commit_store.get_commit(hash)?;
        queue.extend(commit.parents);
    }
    Ok(false)
}

fn record_chain_contains(db: &Database, tip: Hash, needle: Hash) -> Result<bool> {
    let record = |hash| {
        db.manifest_store
            .get_query_manifest(hash)
            .with_context(|| format!("reading record {hash}"))
    };
    // `seq` bounds the walk: below the needle's, it cannot be there. A needle
    // not held here (a pack's tip) is searched for along the whole chain.
    let floor = record(needle).map_or(0, |qm| qm.seq);
    let mut cursor = Some(tip);
    while let Some(hash) = cursor {
        if hash == needle {
            return Ok(true);
        }
        let qm = record(hash)?;
        if qm.seq <= floor {
            break;
        }
        cursor = qm.prev;
    }
    Ok(false)
}

fn checkpoint_chain_contains(
    store: &crate::checkpoint::CheckpointStore,
    tip: Hash,
    needle: Hash,
) -> Result<bool> {
    let mut cursor = Some(tip);
    let mut steps = 0usize;
    while let Some(hash) = cursor {
        if hash == needle {
            return Ok(true);
        }
        steps += 1;
        if steps > MAX_ANCESTRY_WALK {
            bail!("checkpoint chain walk exceeded {MAX_ANCESTRY_WALK}");
        }
        cursor = store.get(hash)?.prev;
    }
    Ok(false)
}

// ---------- transport ----------

/// Fetch the remote's pack and merge locally.
pub fn pull(
    db: &Database,
    remote_url: &str,
    token: Option<&str>,
    gate: &dyn Fn(&str) -> Result<()>,
) -> Result<MergeReport> {
    let body = http_request(remote_url, "GET", "/v1/pack", token, &[], None)?;
    let dir = db.root.join("meta");
    fs::create_dir_all(&dir)?;
    let tmp = dir.join(crate::atomic::build_temp_name("pull")?);
    fs::write(&tmp, &body)?;
    let result = merge_pack_file(db, &tmp, gate);
    let _ = fs::remove_file(&tmp);
    result
}

/// Create a database at `path` as a replica of a remote peer: adopt its
/// boundary key, then merge its pack.
pub fn clone(path: &Path, remote_url: &str, token: Option<&str>) -> Result<MergeReport> {
    let body = http_request(remote_url, "GET", "/v1/pack", token, &[], None)?;
    let meta = path.join("meta");
    fs::create_dir_all(&meta)?;
    let tmp = meta.join(crate::atomic::build_temp_name("clone")?);
    fs::write(&tmp, &body)?;
    let result = clone_pack(path, &tmp);
    let _ = fs::remove_file(&tmp);
    result
}

/// Create a database at `path` from a peer's pack file.
pub fn clone_pack(path: &Path, pack_file: &Path) -> Result<MergeReport> {
    let meta = path.join("meta");
    fs::create_dir_all(&meta)?;
    let staging = meta.join(crate::atomic::build_temp_name("clone-staging")?);
    let result = (|| {
        crate::pack::unpack(pack_file, &staging, true)?;
        let remote_cfg: serde_json::Value =
            serde_json::from_slice(&fs::read(staging.join("meta").join("config.json"))?)?;
        let key = remote_cfg
            .get("secret")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("remote config has no secret"))?;
        let encryption = match remote_cfg.get("encryption") {
            Some(v) => serde_json::from_value(v.clone())?,
            None => None,
        };
        Database::init_with_secret(path, key, encryption)?;
        if let Some(erasure_key) = remote_cfg.get("erasure_key").and_then(|k| k.as_str()) {
            crate::erasure::set_key(&Database::open(path)?, erasure_key)?;
        }
        // A fresh replica has no policies yet.
        merge_tree(&Database::open(path)?, &staging, &|_| Ok(()))
    })();
    let _ = fs::remove_dir_all(&staging);
    result
}

/// Pack the local DB and POST it; remote merges fast-forward-only.
pub fn push(db: &Database, remote_url: &str, token: Option<&str>) -> Result<String> {
    // Inside the root so `cleanup_orphan_temps` reclaims it; `pack` skips
    // temp-named files, so it cannot capture itself.
    let dir = db.root.join("meta");
    fs::create_dir_all(&dir)?;
    let tmp = dir.join(crate::atomic::build_temp_name("push")?);
    crate::pack::pack(&db.root, &tmp, true)?;
    let body = fs::read(&tmp);
    let _ = fs::remove_file(&tmp);
    let response = http_request(
        remote_url,
        "POST",
        "/v1/pack",
        token,
        &[("content-type", "application/octet-stream")],
        Some(&body?),
    )?;
    Ok(String::from_utf8_lossy(&response).to_string())
}

/// A non-2xx answer. A request that never got one fails with another error.
#[derive(Debug)]
pub struct HttpStatus {
    pub status: u16,
    pub body: String,
}

impl std::fmt::Display for HttpStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "remote returned HTTP {}: {}", self.status, self.body)
    }
}

impl std::error::Error for HttpStatus {}

/// Minimal HTTP/1.1 client; `base_url` is `http://` or `https://`, then
/// `host[:port][/prefix]`.
pub fn http_request(
    base_url: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<Vec<u8>> {
    http_request_within(base_url, method, path, token, extra_headers, body, TIMEOUT)
}

/// `http_request` with `timeout` on the connect and on each read and write.
pub fn http_request_within(
    base_url: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<Vec<u8>> {
    request(
        base_url,
        method,
        path,
        token,
        extra_headers,
        body,
        timeout,
        None,
        ca_file().as_deref(),
    )
}

/// `http_request` that ends by `until`, the name lookup aside.
pub fn http_request_until(
    base_url: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
    until: Instant,
) -> Result<Vec<u8>> {
    let ca = ca_file();
    request(
        base_url,
        method,
        path,
        token,
        extra_headers,
        body,
        TIMEOUT,
        Some(until),
        ca.as_deref(),
    )
}

fn left(until: Instant) -> std::io::Result<Duration> {
    match until.checked_duration_since(Instant::now()) {
        Some(left) if !left.is_zero() => Ok(left),
        _ => Err(std::io::ErrorKind::TimedOut.into()),
    }
}

/// A socket whose reads and writes all end by `until`, when one is set.
struct Timed {
    tcp: TcpStream,
    until: Option<Instant>,
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(until) = self.until {
            self.tcp.set_read_timeout(Some(left(until)?))?;
        }
        self.tcp.read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(until) = self.until {
            self.tcp.set_write_timeout(Some(left(until)?))?;
        }
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

/// `host[:port]` with `port` added when it names none. A bracketed IPv6
/// address holds colons of its own.
pub(crate) fn with_port(host_port: &str, port: u16) -> String {
    let named = match host_port.strip_prefix('[') {
        Some(v6) => v6.contains("]:"),
        None => host_port.contains(':'),
    };
    match named {
        true => host_port.to_string(),
        false => format!("{host_port}:{port}"),
    }
}

/// The host of `host[:port]`, an IPv6 address without its brackets.
#[cfg(any(test, feature = "tls"))]
fn host_of(host_port: &str) -> &str {
    match host_port.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(v6),
        None => host_port.rsplit_once(':').map_or(host_port, |(h, _)| h),
    }
}

/// `NELEUS_CA_FILE`: a PEM file of roots trusted on top of the system's.
pub(crate) fn ca_file() -> Option<PathBuf> {
    std::env::var_os("NELEUS_CA_FILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// `http_request_within` with the extra roots passed in, ending by `until`
/// when one is set.
#[allow(clippy::too_many_arguments)]
pub(crate) fn request(
    base_url: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
    until: Option<Instant>,
    ca: Option<&Path>,
) -> Result<Vec<u8>> {
    // Either would end the request line or a header early and start another.
    let values = extra_headers.iter().map(|(_, v)| *v);
    if values
        .chain([path])
        .chain(token)
        .any(|v| v.contains(['\r', '\n']))
    {
        bail!("the request path, token or a header holds a line break");
    }
    let (tls, rest) = match (
        base_url.strip_prefix("https://"),
        base_url.strip_prefix("http://"),
    ) {
        (Some(rest), _) => (true, rest),
        (_, Some(rest)) => (false, rest),
        _ => bail!("only http:// and https:// URLs are supported (got {base_url})"),
    };
    #[cfg(not(feature = "tls"))]
    {
        let _ = ca;
        if tls {
            bail!(
                "https:// URLs need the `tls` feature, which this build leaves out (got {base_url})"
            );
        }
    }
    let rest = rest.trim_end_matches('/');
    let (host_port, prefix) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    let addr = with_port(host_port, if tls { 443 } else { 80 });

    let lookup = |name: &str| {
        name.to_socket_addrs()
            .map(|found| found.collect::<Vec<_>>())
    };
    let found = match until {
        None => lookup(&addr),
        // The system's lookup takes no time limit, so it is waited for from here.
        Some(until) => {
            let (done, wait) = std::sync::mpsc::channel();
            let name = addr.clone();
            std::thread::spawn(move || done.send(lookup(&name)));
            wait.recv_timeout(left(until)?)
                .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
        }
    };
    let mut stream = None;
    let mut failed = None;
    for resolved in found.with_context(|| format!("resolving {addr}"))? {
        let within = match until {
            Some(until) => left(until).map(|left| left.min(timeout)),
            None => Ok(timeout),
        };
        match within.and_then(|within| TcpStream::connect_timeout(&resolved, within)) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => failed = Some(e),
        }
    }
    let stream = match (stream, failed) {
        (Some(s), _) => s,
        (None, Some(e)) => return Err(e).with_context(|| format!("connecting to {addr}")),
        (None, None) => bail!("connecting to {addr}: no address"),
    };
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let stream = Timed { tcp: stream, until };

    let mut req =
        format!("{method} {prefix}{path} HTTP/1.1\r\nhost: {host_port}\r\nconnection: close\r\n");
    if let Some(token) = token {
        req.push_str(&format!("authorization: Bearer {token}\r\n"));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!(
        "content-length: {}\r\n\r\n",
        body.map_or(0, |b| b.len())
    ));
    #[cfg(feature = "tls")]
    if tls {
        let host = host_of(host_port);
        return exchange(tls_connect(stream, host, &addr, ca)?, &req, body, &addr);
    }
    exchange(stream, &req, body, &addr)
}

/// Handshake as a client: TLS 1.3, the provider's key-exchange order, the
/// system's roots plus those in `ca`.
#[cfg(feature = "tls")]
fn tls_connect(
    mut tcp: Timed,
    host: &str,
    addr: &str,
    ca: Option<&Path>,
) -> Result<rustls::StreamOwned<rustls::ClientConnection, Timed>> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, ServerName};

    // Read once: loading the system's store costs more than a request.
    static SYSTEM: std::sync::OnceLock<rustls::RootCertStore> = std::sync::OnceLock::new();
    let mut roots = SYSTEM
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            roots
        })
        .clone();
    if let Some(path) = ca {
        let certs = CertificateDer::pem_file_iter(path)
            .and_then(|certs| certs.collect::<Result<Vec<_>, _>>())
            .map_err(|e| anyhow!("reading NELEUS_CA_FILE {}: {e}", path.display()))?;
        if roots.add_parsable_certificates(certs).0 == 0 {
            bail!(
                "NELEUS_CA_FILE {} holds no usable certificate",
                path.display()
            );
        }
    }
    // Left to the handshake, this reads as an unknown issuer.
    if roots.is_empty() {
        bail!(
            "no trusted root certificates on this system: name a PEM file of roots in NELEUS_CA_FILE"
        );
    }
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        // Named: a dependant turning on rustls's `tls12` must not add TLS 1.2.
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string())
        .map_err(|_| anyhow!("{host} is not a name a certificate can be checked against"))?;
    let mut conn = rustls::ClientConnection::new(std::sync::Arc::new(config), name)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp)
            .with_context(|| format!("TLS handshake with {addr}"))?;
    }
    Ok(rustls::StreamOwned::new(conn, tcp))
}

/// Send one request and read the answer to the end of the stream.
fn exchange<S: Read + Write>(
    mut stream: S,
    req: &str,
    body: Option<&[u8]>,
    addr: &str,
) -> Result<Vec<u8>> {
    // A server that refuses a request before its body is in stops reading:
    // the write fails, and the answer is still there to read.
    let mut send = || {
        stream.write_all(req.as_bytes())?;
        if let Some(body) = body {
            stream.write_all(body)?;
        }
        stream.flush()
    };
    let sent = send();

    let mut raw = Vec::new();
    // A TLS peer that closes without close_notify; the framing decides below.
    let cut = match stream.take(MAX_RESPONSE_BYTES).read_to_end(&mut raw) {
        Ok(_) => false,
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => true,
        Err(e) => return Err(sent.err().unwrap_or(e).into()),
    };

    let header_end = match (find_header_end(&raw), sent) {
        (Some(end), _) => end,
        (None, Err(e)) => return Err(e.into()),
        (None, Ok(())) => bail!("malformed HTTP response from {addr}"),
    };
    let head = String::from_utf8_lossy(&raw[..header_end]);
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| anyhow!("malformed HTTP status line"))?;
    let header = |name: &str| {
        head.lines().skip(1).find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
        })
    };
    let chunked =
        header("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let mut body = raw[header_end + 4..].to_vec();
    if chunked {
        let mut decoded = Vec::new();
        crate::server::read_chunked(&mut &body[..], &mut decoded, usize::MAX)
            .map_err(|_| anyhow!("malformed chunked response from {addr}"))?;
        body = decoded;
    } else {
        // A close ends the answer only where no length says otherwise.
        let short = match header("content-length").and_then(|v| v.parse::<usize>().ok()) {
            Some(length) => body.len() < length,
            None => cut,
        };
        if short {
            bail!("{addr} closed the connection mid-response");
        }
    }
    if !(200..300).contains(&status) {
        let body = String::from_utf8_lossy(&body[..body.len().min(512)]).into_owned();
        return Err(HttpStatus { status, body }.into());
    }
    Ok(body)
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::checkpoint::CheckpointStore;

    fn test_db(tmp: &TempDir, name: &str) -> Database {
        let root = tmp.path().join(name);
        Database::init_with_secret(&root, &"07".repeat(32), None).unwrap();
        Database::open(&root).unwrap()
    }

    #[test]
    fn a_refusal_is_typed_and_a_silent_peer_times_out() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let peer = std::thread::spawn(move || {
            let (mut refused, _) = listener.accept().unwrap();
            let mut seen = [0u8; 1024];
            let _ = refused.read(&mut seen);
            let answer = "HTTP/1.1 404 Not Found\r\ncontent-length: 4\r\n\r\nnope";
            refused.write_all(answer.as_bytes()).unwrap();
            drop(refused);
            // Accepted and never answered.
            let (silent, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_secs(2));
            drop(silent);
        });

        let err = http_request(&url, "GET", "/x", None, &[], None).unwrap_err();
        let status = err.downcast_ref::<HttpStatus>().expect("typed status");
        assert_eq!((status.status, status.body.as_str()), (404, "nope"));

        let short = Duration::from_millis(200);
        let started = std::time::Instant::now();
        let err = http_request_within(&url, "GET", "/x", None, &[], None, short).unwrap_err();
        assert!(err.downcast_ref::<HttpStatus>().is_none());
        assert!(started.elapsed() < Duration::from_secs(1), "{err}");
        peer.join().unwrap();
    }

    #[test]
    fn a_request_given_an_end_stops_there_however_the_peer_drips() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let peer = std::thread::spawn(move || {
            let (mut slow, _) = listener.accept().unwrap();
            // Each byte arrives well inside the time left, and they never end.
            for _ in 0..30 {
                if slow.write_all(b"H").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let started = Instant::now();
        let until = started + Duration::from_millis(400);
        assert!(http_request_until(&url, "GET", "/x", None, &[], None, until).is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
        peer.join().unwrap();
    }

    #[test]
    fn a_base_url_path_prefix_is_kept() {
        let (url, peer) = crate::alert::capture_one();
        http_request(&format!("{url}/"), "GET", "/v1/x", None, &[], None).unwrap();
        let request = peer.join().unwrap();
        assert!(
            request.starts_with("GET /hook/v1/x HTTP/1.1\r\n"),
            "{request}"
        );
    }

    #[test]
    fn a_chunked_response_is_decoded() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let peer = std::thread::spawn(move || {
            for answer in [
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                 4\r\nabcd\r\n3;x=1\r\nefg\r\n0\r\n\r\n",
                "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n4\r\nabcd\r\n",
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut seen = [0u8; 1024];
                let _ = stream.read(&mut seen);
                stream.write_all(answer.as_bytes()).unwrap();
            }
        });
        let body = http_request(&url, "GET", "/x", None, &[], None).unwrap();
        assert_eq!(body, b"abcdefg");
        // No last chunk: the peer closed early.
        assert!(http_request(&url, "GET", "/x", None, &[], None).is_err());
        peer.join().unwrap();
    }

    #[test]
    fn a_plain_response_shorter_than_its_length_is_refused() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let peer = std::thread::spawn(move || {
            for answer in [
                "HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nfull",
                "HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nhalf",
                "HTTP/1.1 200 OK\r\n\r\nto the close",
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut seen = [0u8; 1024];
                let _ = stream.read(&mut seen);
                stream.write_all(answer.as_bytes()).unwrap();
            }
        });
        let get = || http_request(&url, "GET", "/x", None, &[], None);
        assert_eq!(get().unwrap(), b"full");
        assert!(get().is_err());
        assert_eq!(get().unwrap(), b"to the close");
        peer.join().unwrap();
    }

    #[test]
    fn a_line_break_in_the_path_token_or_a_header_is_refused_unsent() {
        // Nothing listens: a request that got as far as connecting fails otherwise.
        let url = "http://127.0.0.1:1";
        for (path, token, value) in [
            ("/x\r\ny", None, "u"),
            ("/x", Some("t\nu"), "u"),
            ("/x", None, "u\r\nx-neleus-head: other"),
        ] {
            let named = [("x-neleus-subject", value)];
            let err = http_request(url, "GET", path, token, &named, None).unwrap_err();
            assert!(err.to_string().contains("line break"), "{err}");
        }
    }

    #[cfg(feature = "tls")]
    #[test]
    fn a_tls_close_without_close_notify_is_judged_by_the_framing() {
        let tmp = TempDir::new().unwrap();
        let (ca, cert, key) = crate::server::mint_cert(tmp.path(), &["127.0.0.1"]);
        let config = crate::server::tls_config(&cert, &key).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let peer = std::thread::spawn(move || {
            for answer in [
                "HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nfull",
                "HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nhalf",
            ] {
                let (tcp, _) = listener.accept().unwrap();
                let conn = rustls::ServerConnection::new(config.clone()).unwrap();
                let mut stream = rustls::StreamOwned::new(conn, tcp);
                let mut seen = [0u8; 1024];
                let _ = stream.read(&mut seen);
                stream.write_all(answer.as_bytes()).unwrap();
            }
        });
        let get = || request(&url, "GET", "/x", None, &[], None, TIMEOUT, None, Some(&ca));
        assert_eq!(get().unwrap(), b"full");
        assert!(get().is_err());
        peer.join().unwrap();
    }

    #[cfg(not(feature = "tls"))]
    #[test]
    fn https_needs_the_tls_feature() {
        let err = http_request("https://127.0.0.1:1", "GET", "/x", None, &[], None).unwrap_err();
        assert!(err.to_string().contains("`tls` feature"), "{err}");
    }

    #[test]
    fn merge_refuses_a_different_secret() {
        let tmp = TempDir::new().unwrap();
        let a = test_db(&tmp, "a");
        let other = tmp.path().join("other");
        Database::init(&other).unwrap();
        let err = merge_tree(&a, &other, &|_| Ok(())).unwrap_err().to_string();
        assert!(err.contains("secrets differ"), "{err}");
    }

    #[test]
    fn merge_refuses_a_peer_another_build_wrote() {
        let tmp = TempDir::new().unwrap();
        let a = test_db(&tmp, "a");
        let b = test_db(&tmp, "b");
        a.create_commit_at_head("main", "agent", "c1", vec![])
            .unwrap();
        // A pack as an older build laid it out.
        for pack in crate::packstore::scan(&a.root.join("objects")).unwrap() {
            fs::write(pack.path, b"NELPACK1 and what followed").unwrap();
        }
        let path = a.root.join("meta").join("config.json");
        let mut config: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        config["schema_version"] = 5.into();
        fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();

        let err = merge_tree(&b, &a.root, &|_| Ok(()))
            .unwrap_err()
            .to_string();
        assert!(err.contains("an older build"), "{err}");
    }

    #[test]
    fn merge_copies_objects_and_fast_forwards() {
        let tmp = TempDir::new().unwrap();
        let a = test_db(&tmp, "a");
        let b = test_db(&tmp, "b");

        let _ = a.state_set_at_head("main", b"k", b"v1").unwrap();
        let c1 = a
            .create_commit_at_head("main", "agent", "c1", vec![])
            .unwrap();

        let report = merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        assert!(report.objects_added > 0);
        assert_eq!(report.refs_updated, vec!["main".to_string()]);
        let b = Database::open(&b.root).unwrap();
        assert_eq!(b.refs.head_get("main").unwrap(), Some(c1));
        let root = b.resolve_state_root("main").unwrap();
        assert_eq!(b.state_store.get(root, b"k").unwrap(), Some(b"v1".to_vec()));

        // Advance A and merge again: fast-forward.
        let _ = a.state_set_at_head("main", b"k", b"v2").unwrap();
        let c2 = a
            .create_commit_at_head("main", "agent", "c2", vec![])
            .unwrap();
        let report = merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        assert_eq!(report.refs_updated, vec!["main".to_string()]);
        assert_eq!(b.refs.head_get("main").unwrap(), Some(c2));
    }

    #[test]
    fn merge_copies_the_objects_missing_whatever_pack_holds_them() {
        let tmp = TempDir::new().unwrap();
        let a = test_db(&tmp, "a");
        let b = test_db(&tmp, "b");

        let _ = a.state_set_at_head("main", b"k", b"v1").unwrap();
        let c1 = a
            .create_commit_at_head("main", "agent", "c1", vec![])
            .unwrap();

        let report = merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        assert!(report.objects_added > 0);
        let names: Vec<String> = fs::read_dir(b.root.join("objects").join("pack"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.iter().all(|n| !n.contains(".tmp-")), "{names:?}");

        // Repacked, the same objects sit under other names on each side.
        a.repack().unwrap();
        b.repack().unwrap();
        let again = merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        assert_eq!(again.objects_added, 0);

        // One new object beside the ones already held: only it is copied.
        let extra = a.object_store.put_typed_bytes(b"x:", b"extra").unwrap();
        a.repack().unwrap();
        let more = merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        assert_eq!(more.objects_added, 1);
        assert!(b.object_store.exists(extra));
        let b = Database::open(&b.root).unwrap();
        assert_eq!(b.refs.head_get("main").unwrap(), Some(c1));
        let root = b.resolve_state_root("main").unwrap();
        assert_eq!(b.state_store.get(root, b"k").unwrap(), Some(b"v1".to_vec()));
    }

    #[test]
    fn divergent_heads_are_skipped_not_overwritten() {
        let tmp = TempDir::new().unwrap();
        let a = test_db(&tmp, "a");
        let b = test_db(&tmp, "b");

        let _ = a.state_set_at_head("main", b"k", b"a").unwrap();
        a.create_commit_at_head("main", "a", "ca", vec![]).unwrap();
        let _ = b.state_set_at_head("main", b"k", b"b").unwrap();
        let local_head = b.create_commit_at_head("main", "b", "cb", vec![]).unwrap();

        let report = merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        assert_eq!(report.refs_skipped, vec!["main".to_string()]);
        assert!(report.refs_updated.is_empty());
        assert_eq!(b.refs.head_get("main").unwrap(), Some(local_head));
    }

    #[test]
    fn pack_roundtrip_merge() {
        let tmp = TempDir::new().unwrap();
        let a = test_db(&tmp, "a");
        let b = test_db(&tmp, "b");

        let _ = a.state_set_at_head("main", b"key", b"value").unwrap();
        let c1 = a
            .create_commit_at_head("main", "agent", "c1", vec![])
            .unwrap();

        let pack_path = tmp.path().join("a.pack");
        crate::pack::pack(&a.root, &pack_path, true).unwrap();
        let report = merge_pack_file(&b, &pack_path, &|_| Ok(())).unwrap();
        assert!(report.objects_added > 0);
        assert_eq!(b.refs.head_get("main").unwrap(), Some(c1));
    }

    #[test]
    fn an_event_logged_by_the_gate_does_not_strand_the_peers_events() {
        let tmp = TempDir::new().unwrap();
        let (a, b) = (test_db(&tmp, "a"), test_db(&tmp, "b"));
        let c1 = a.create_commit_at_head("main", "t", "c1", vec![]).unwrap();
        crate::events::append(&a.root, "policy.violation", serde_json::json!({})).unwrap();

        let gate = |_: &str| {
            crate::events::append(&b.root, "policy.violation", serde_json::json!({}))?;
            Ok(())
        };
        merge_tree(&b, &a.root, &gate).unwrap();
        assert_eq!(b.refs.head_get("main").unwrap(), Some(c1));
        assert_eq!(crate::events::read(&b.root).unwrap().len(), 2);
    }

    #[test]
    fn a_pull_refused_by_policy_can_be_pulled_again() {
        let tmp = TempDir::new().unwrap();
        let (a, b) = (test_db(&tmp, "a"), test_db(&tmp, "b"));
        let c1 = a.create_commit_at_head("main", "t", "c1", vec![]).unwrap();
        let policy = serde_json::json!({
            "id": "enc", "rule": {"kind": "require-encryption-at-rest"}, "mode": "enforce"
        });
        crate::policy::upsert(&b.root, serde_json::from_value(policy).unwrap()).unwrap();
        let gate = |head: &str| {
            let ctx = crate::policy::WriteContext {
                op: "pack",
                head,
                principal: Some("cli"),
                has_provenance: false,
            };
            crate::policy::enforce_write(&b, &ctx)
        };
        assert!(merge_tree(&b, &a.root, &gate).is_err());

        crate::events::append(&a.root, "policy.violation", serde_json::json!({})).unwrap();
        crate::policy::remove(&b.root, "enc").unwrap();
        merge_tree(&b, &a.root, &gate).unwrap();
        assert_eq!(b.refs.head_get("main").unwrap(), Some(c1));
    }

    #[test]
    fn a_replica_follows_the_audit_trail_and_a_fork_is_refused() {
        use crate::engine::{Engine, SearchFilter, SearchQuery};
        use crate::manifest::{ChunkMetadata, ChunkingSpec};

        let tmp = TempDir::new().unwrap();
        let (a, b) = (test_db(&tmp, "a"), test_db(&tmp, "b"));
        let primary = Engine::new(a.clone());
        let meta = ChunkMetadata {
            subject: Some("alice".into()),
            ..Default::default()
        };
        let chunking = ChunkingSpec {
            method: "fixed".into(),
            chunk_size: 64,
            overlap: 0,
        };
        let (doc, _) = primary
            .put_document(
                "main",
                "kb",
                b"alice has diabetes",
                chunking,
                Some(meta),
                "t",
            )
            .unwrap();
        let chunk = a.manifest_store.get_doc_manifest(doc).unwrap().chunks[0];
        let search = |e: &Engine, query| {
            let q = SearchQuery::Semantic(query);
            e.search("main", None, q, 5, &SearchFilter::default(), None)
                .unwrap()
        };
        search(&primary, "hiking");
        crate::events::append(&a.root, "policy.violation", serde_json::json!({})).unwrap();
        let cp = CheckpointStore::new(&a).create("main", None).unwrap();
        let witness = crate::signing::MlDsaSigner::from_seed_file(&{
            let k = tmp.path().join("w.key");
            crate::signing::generate_keypair_file(&k).unwrap();
            k
        })
        .unwrap();
        let cosignature = crate::witness::cosign(cp, &witness).unwrap();
        crate::witness::store_cosignature(&a, "main", &cosignature).unwrap();

        merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        assert_eq!(
            b.refs.record_get("main").unwrap(),
            a.refs.record_get("main").unwrap()
        );
        assert_eq!(
            crate::events::tip(&b.root).unwrap(),
            crate::events::tip(&a.root).unwrap()
        );
        CheckpointStore::new(&b)
            .verify_chain("main", None, false)
            .unwrap();
        assert_eq!(crate::witness::cosignatures(&b, cp).unwrap().len(), 1);
        assert!(b.blob_store.exists(chunk));

        // An erasure on the primary is carried out on the replica.
        let opts = crate::erasure::EraseOptions {
            reason: "request",
            requested_by: None,
            signer: None,
        };
        crate::erasure::erase_subject(&primary, "alice", opts).unwrap();
        search(&primary, "hiking");
        // A pack ahead of us is reported, with its newest record not held here.
        let pack = tmp.path().join("a.pack");
        crate::pack::pack(&a.root, &pack, true).unwrap();
        let ahead = pack_missing_history(&b, &pack).unwrap();
        assert!(ahead.contains(&"records:main".to_string()), "{ahead:?}");
        merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        assert!(!b.blob_store.exists(chunk));
        assert_eq!(
            b.refs.record_get("main").unwrap(),
            a.refs.record_get("main").unwrap()
        );
        // The primary taking the replica's tree is a no-op.
        merge_tree(&a, &b.root, &|_| Ok(())).unwrap();

        // A search on the replica forks the record log: nothing moves after it.
        search(&Engine::new(b.clone()), "here");
        search(&primary, "there");
        a.create_commit_at_head("main", "agent", "later", vec![])
            .unwrap();
        let head = b.refs.head_get("main").unwrap();
        let err = merge_tree(&b, &a.root, &|_| Ok(())).unwrap_err();
        assert!(
            err.to_string().contains("search records on both sides"),
            "{err}"
        );
        assert_eq!(b.refs.head_get("main").unwrap(), head);
    }

    #[cfg(unix)]
    #[test]
    fn an_interrupted_merge_still_carries_out_the_erasure() {
        use crate::engine::Engine;
        use crate::manifest::{ChunkMetadata, ChunkingSpec};
        use std::os::unix::fs::PermissionsExt;
        // Root writes through the read-only bit this test fails the shred with.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let tmp = TempDir::new().unwrap();
        let (a, b) = (test_db(&tmp, "a"), test_db(&tmp, "b"));
        let primary = Engine::new(a.clone());
        let meta = ChunkMetadata {
            subject: Some("alice".into()),
            ..Default::default()
        };
        let chunking = ChunkingSpec {
            method: "fixed".into(),
            chunk_size: 64,
            overlap: 0,
        };
        let (doc, _) = primary
            .put_document(
                "main",
                "kb",
                b"alice likes hiking",
                chunking,
                Some(meta),
                "t",
            )
            .unwrap();
        let chunk = a.manifest_store.get_doc_manifest(doc).unwrap().chunks[0];
        merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        let opts = crate::erasure::EraseOptions {
            reason: "request",
            requested_by: None,
            signer: None,
        };
        crate::erasure::erase_subject(&primary, "alice", opts).unwrap();

        let file = crate::packstore::scan(&b.root.join("blobs"))
            .unwrap()
            .into_iter()
            .find(|p| p.entries.iter().any(|e| e.0 == chunk))
            .unwrap()
            .path;
        let mode = |m| fs::set_permissions(&file, fs::Permissions::from_mode(m)).unwrap();
        mode(0o444);
        assert!(merge_tree(&b, &a.root, &|_| Ok(())).is_err());
        assert!(b.blob_store.cas().exists(chunk) && !b.blob_store.exists(chunk));
        // `b` logged the erasure and still holds the blob: a merge from it
        // must not hand the blob back.
        merge_tree(&a, &b.root, &|_| Ok(())).unwrap();
        assert!(!Database::open(&a.root).unwrap().blob_store.exists(chunk));
        mode(0o644);
        merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        assert!(!b.blob_store.exists(chunk));
    }

    // A document of alice's on `db`: its engine and the chunk's blob.
    fn alices(db: &Database) -> (crate::engine::Engine, Hash) {
        use crate::manifest::{ChunkMetadata, ChunkingSpec};
        let engine = crate::engine::Engine::new(db.clone());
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
        (engine, chunk)
    }

    fn erase_alice(engine: &crate::engine::Engine) {
        let opts = crate::erasure::EraseOptions {
            reason: "request",
            requested_by: None,
            signer: None,
        };
        crate::erasure::erase_subject(engine, "alice", opts).unwrap();
    }

    #[test]
    fn a_peer_that_is_behind_does_not_bring_back_an_erased_blob() {
        let tmp = TempDir::new().unwrap();
        let (a, b) = (test_db(&tmp, "a"), test_db(&tmp, "b"));
        let (primary, chunk) = alices(&a);
        merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        erase_alice(&primary);
        assert!(b.blob_store.exists(chunk));

        // `b` has not seen the erasure yet and still holds the blob.
        merge_tree(&a, &b.root, &|_| Ok(())).unwrap();
        assert!(!Database::open(&a.root).unwrap().blob_store.exists(chunk));
    }

    #[test]
    fn a_refused_merge_leaves_no_erased_blob_behind() {
        let tmp = TempDir::new().unwrap();
        let (a, b) = (test_db(&tmp, "a"), test_db(&tmp, "b"));
        let (primary, chunk) = alices(&a);
        merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        erase_alice(&primary);
        // `b` logged an event of its own where `a` logged the erasure: logs
        // of one length that differ.
        crate::events::append(&b.root, "note", serde_json::json!({})).unwrap();

        assert!(merge_tree(&a, &b.root, &|_| Ok(())).is_err());
        assert!(!Database::open(&a.root).unwrap().blob_store.exists(chunk));
    }

    #[test]
    fn text_stored_again_after_its_erasure_replicates_under_its_new_id() {
        let tmp = TempDir::new().unwrap();
        let (a, b) = (test_db(&tmp, "a"), test_db(&tmp, "b"));
        let (primary, chunk) = alices(&a);
        merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        erase_alice(&primary);
        merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        assert!(!Database::open(&b.root).unwrap().blob_store.exists(chunk));

        let again = alices(&a).1;
        assert_ne!(again, chunk);
        merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        let b = Database::open(&b.root).unwrap();
        assert!(b.blob_store.exists(again) && !b.blob_store.exists(chunk));
        // And on `b` the text takes the same new id: it knows the erasure too.
        assert_eq!(alices(&b).1, again);
    }

    #[test]
    fn a_copy_a_restore_brought_back_is_not_replicated() {
        let tmp = TempDir::new().unwrap();
        let (a, b) = (test_db(&tmp, "a"), test_db(&tmp, "b"));
        let (primary, chunk) = alices(&a);
        let (packs, backup) = (a.root.join("blobs").join("pack"), tmp.path().join("bak"));
        let copy = |from: &Path, to: &Path| {
            fs::create_dir_all(to).unwrap();
            for pack in fs::read_dir(from).unwrap() {
                let pack = pack.unwrap();
                fs::copy(pack.path(), to.join(pack.file_name())).unwrap();
            }
        };
        copy(&packs, &backup);
        merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        erase_alice(&primary);
        merge_tree(&b, &a.root, &|_| Ok(())).unwrap();

        // Both logs hold the erasure; `a` gets the old packs back.
        copy(&backup, &packs);
        assert!(
            Database::open(&a.root)
                .unwrap()
                .blob_store
                .cas()
                .exists(chunk)
        );
        merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        let b = Database::open(&b.root).unwrap();
        assert!(!b.blob_store.cas().exists(chunk));
    }

    #[test]
    fn a_peers_erasure_reaches_a_blob_packed_since_the_index_was_read() {
        use crate::engine::Engine;
        use crate::manifest::{ChunkMetadata, ChunkingSpec};
        let tmp = TempDir::new().unwrap();
        let (a, b) = (test_db(&tmp, "a"), test_db(&tmp, "b"));
        let primary = Engine::new(a.clone());
        let meta = ChunkMetadata {
            subject: Some("alice".into()),
            ..Default::default()
        };
        let chunking = ChunkingSpec {
            method: "fixed".into(),
            chunk_size: 64,
            overlap: 0,
        };
        let (doc, _) = primary
            .put_document(
                "main",
                "kb",
                b"alice likes hiking",
                chunking,
                Some(meta),
                "t",
            )
            .unwrap();
        let chunk = a.manifest_store.get_doc_manifest(doc).unwrap().chunks[0];
        merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        // `b` reads its pack index; another process then moves the blob to
        // another pack.
        assert!(!b.blob_store.exists(crate::hash::hash_blob(b"absent")));
        Database::open(&b.root)
            .unwrap()
            .blob_store
            .put(b"other")
            .unwrap();
        let moved = crate::packstore::merge(&b.root.join("blobs"), true).unwrap();
        assert!(moved.merged_packs > 1);

        let opts = crate::erasure::EraseOptions {
            reason: "request",
            requested_by: None,
            signer: None,
        };
        crate::erasure::erase_subject(&primary, "alice", opts).unwrap();
        merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        let reopened = Database::open(&b.root).unwrap();
        assert!(!reopened.blob_store.exists(chunk));
    }

    #[test]
    fn a_bare_ipv6_address_takes_the_default_port() {
        assert_eq!(with_port("[::1]", 80), "[::1]:80");
        assert_eq!(with_port("[::1]:9", 80), "[::1]:9");
        assert_eq!(with_port("db.example", 443), "db.example:443");
        assert_eq!(with_port("db.example:9", 443), "db.example:9");
        assert_eq!(host_of("[2001:db8::1]:9"), "2001:db8::1");
        assert_eq!(host_of("[::1]"), "::1");
        assert_eq!(host_of("db.example:9"), "db.example");
        assert_eq!(host_of("db.example"), "db.example");
    }

    #[test]
    fn checkpoint_chains_fast_forward() {
        let tmp = TempDir::new().unwrap();
        let a = test_db(&tmp, "a");
        let b = test_db(&tmp, "b");

        a.create_commit_at_head("main", "agent", "c1", vec![])
            .unwrap();
        let cps = crate::checkpoint::CheckpointStore::new(&a);
        cps.create("main", None).unwrap();
        merge_tree(&b, &a.root, &|_| Ok(())).unwrap();

        a.create_commit_at_head("main", "agent", "c2", vec![])
            .unwrap();
        let cp2 = cps.create("main", None).unwrap();
        let report = merge_tree(&b, &a.root, &|_| Ok(())).unwrap();
        assert_eq!(report.checkpoints_updated, vec!["main".to_string()]);
        assert_eq!(b.refs.checkpoint_get("main").unwrap(), Some(cp2));
    }
}
