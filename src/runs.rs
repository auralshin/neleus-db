//! Runs as a queryable history. Every committed run, label and dataset takes
//! the next number in a list kept in its head's state, so an answer names the
//! commit and the numbers it covers.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize, de::DeserializeOwned, de::IgnoredAny};
use serde_json::{Value, json};

use crate::blob_store::{BlobStore, SALT_LEN, namespace};
use crate::canonical::{from_cbor, to_cbor};
use crate::db::{Database, manifest_index_key};
use crate::engine::Engine;
use crate::hash::Hash;
use crate::manifest::{
    DatasetManifest, DocManifest, MANIFEST_SCHEMA_VERSION, OutcomeManifest, QueryManifest,
    RunManifest, ToolCallRef, Usage,
};

pub const RUNS: &str = "run";
const DATASETS: &str = "dataset";
const MAX_TOOL_CALLS: usize = 1024;
const MAX_HASHES: usize = 1024;
const MAX_NAME: usize = 256;
const MAX_LIST: u64 = 1000;
/// Bytes of one blob returned by `show`.
const TEXT_CAP: usize = 64 * 1024;
const FIXTURE_CAP: usize = if cfg!(test) { 1 << 20 } else { 64 << 20 };
const INFO_CACHE_CAP: usize = if cfg!(test) { 4 } else { 200_000 };
const MAX_CORPUS_WALK: usize = 10_000;
const MAX_LESSON_RUNS: usize = 16;

pub fn trace_list(trace: &str) -> String {
    format!("t/{}", hex::encode(trace))
}

pub fn label_list(run: Hash) -> String {
    format!("o/{run}")
}

pub(crate) fn entry(hash: Hash, at: u64) -> Vec<u8> {
    [hash.0.as_slice(), &at.to_be_bytes()].concat()
}

pub fn parse_entry(bytes: &[u8]) -> Result<(Hash, u64)> {
    if bytes.len() != 40 {
        bail!("malformed list entry");
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&bytes[..32]);
    let at = u64::from_be_bytes(bytes[32..].try_into().expect("8 bytes"));
    Ok((Hash(hash), at))
}

fn exact<T: Serialize + DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    let value: T = from_cbor(bytes).ok()?;
    (to_cbor(&value).ok()? == bytes).then_some(value)
}

// One pass over a manifest of any type, to pick which type to decode.
#[derive(Deserialize)]
struct Probe {
    #[serde(default)]
    model: Option<IgnoredAny>,
    #[serde(default)]
    label: Option<IgnoredAny>,
    #[serde(default)]
    dataset: Option<IgnoredAny>,
}

/// The lists manifest `hash` joins when `head` first commits it. A run or
/// dataset made on another head is refused.
pub(crate) fn lists_for(
    db: &Database,
    head: &str,
    hash: Hash,
    bytes: &[u8],
) -> Result<Vec<String>> {
    let Ok(probe) = from_cbor::<Probe>(bytes) else {
        return Ok(Vec::new());
    };
    if probe.model.is_some()
        && let Some(run) = exact::<RunManifest>(bytes)
    {
        let blobs = db.blob_store.for_head(head);
        // Checked while the prompt is stored: an erased run shows no owner.
        let other = foreign(&blobs, &run) || own(&blobs, run.prompt).is_none();
        // A blob stored on its own is nobody's until a commit names it.
        let gone = db.blob_store.gone(&crate::erasure::content_blobs(&run))?;
        if other || gone.is_some() {
            let held = match db.refs.head_get(head)? {
                Some(tip) => on_head(db, db.commit_store.get_commit(tip)?.state_root, hash)?,
                None => false,
            };
            if held {
                return Ok(Vec::new());
            }
            match gone {
                Some(blob) if !other => bail!(
                    "bad request: run {hash} names blob {blob}, which an erasure took; \
                     store its content again"
                ),
                _ => bail!("bad request: run {hash} was not written for head '{head}'"),
            }
        }
        let mut out = vec![RUNS.to_string()];
        out.extend(run.trace_id.as_deref().map(trace_list));
        return Ok(out);
    }
    if probe.label.is_some()
        && let Some(outcome) = exact::<OutcomeManifest>(bytes)
    {
        return Ok(vec![label_list(outcome.run)]);
    }
    if probe.dataset.is_some()
        && let Some(set) = exact::<DatasetManifest>(bytes)
    {
        // Its runs cannot vouch for an empty dataset; the commit it was cut at can.
        let here = match db.refs.head_get(head)? {
            Some(tip) => set.commit == tip || crate::sync::is_ancestor(db, set.commit, tip)?,
            None => false,
        };
        if !here {
            bail!("bad request: dataset {hash} was not made on head '{head}'");
        }
        return Ok(vec![DATASETS.to_string()]);
    }
    Ok(Vec::new())
}

/// Content of a blob written in `blobs`' namespace. Hashes a caller names are
/// read only this way, so a run cannot be used to read another tenant's data.
pub(crate) fn own(blobs: &BlobStore, hash: Hash) -> Option<Vec<u8>> {
    let mut payload = blobs.get_payload(hash).ok()?;
    blobs.owns(&payload).then(|| payload.split_off(SALT_LEN))
}

/// A run whose own blobs were written in another namespace belongs to
/// another tenant. Erased blobs say nothing.
fn foreign(blobs: &BlobStore, run: &RunManifest) -> bool {
    [
        Some(run.prompt),
        run.system_prompt,
        run.model_parameters,
        run.tools,
        run.raw,
    ]
    .into_iter()
    .flatten()
    .any(|h| blobs.get_payload(h).is_ok_and(|p| !blobs.owns(&p)))
}

/// Whether a write carries where its content came from, for the policy gate.
pub fn has_provenance(v: &Value) -> bool {
    let filled = |key: &str| {
        v.get(key)
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
    };
    v.get("provider").and_then(Value::as_str).is_some()
        || filled("inputs")
        || filled("retrieved_chunks")
}

// ---------- writing ----------

fn opt_str(v: &Value, key: &str) -> Result<Option<String>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.len() <= MAX_NAME => Ok(Some(s.clone())),
        Some(Value::String(_)) => bail!("bad request: {key} exceeds {MAX_NAME} bytes"),
        Some(_) => bail!("bad request: {key} must be a string"),
    }
}

fn opt_u64(v: &Value, key: &str) -> Result<Option<u64>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(n) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| anyhow!("bad request: {key} must be a non-negative integer")),
    }
}

fn opt_hash(v: &Value, key: &str) -> Result<Option<Hash>> {
    match opt_str(v, key)? {
        None => Ok(None),
        Some(s) => Ok(Some(
            s.parse()
                .map_err(|e| anyhow!("bad request: invalid {key}: {e}"))?,
        )),
    }
}

fn hashes(v: &Value, key: &str) -> Result<Vec<Hash>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Array(items)) if items.len() > MAX_HASHES => {
            bail!("bad request: more than {MAX_HASHES} entries in {key}")
        }
        Some(Value::Array(items)) => items
            .iter()
            .map(|i| {
                i.as_str()
                    .ok_or_else(|| anyhow!("bad request: {key} entry not a string"))?
                    .parse::<Hash>()
                    .map_err(|e| anyhow!("bad request: invalid hash in {key}: {e}"))
            })
            .collect(),
        Some(_) => bail!("bad request: {key} must be an array"),
    }
}

/// Text is stored as given; any other JSON as its compact encoding.
fn text_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// A run from its JSON form; content is stored as blobs under `head`.
pub fn build(db: &Database, head: &str, v: &Value, now: u64) -> Result<RunManifest> {
    let blobs = db.blob_store.for_head(head);
    let put = |key: &str| -> Result<Option<Hash>> {
        match v.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(x) => Ok(Some(blobs.put(text_of(x).as_bytes())?)),
        }
    };
    let kind = opt_str(v, "kind")?;
    let model = match (opt_str(v, "model")?, &kind) {
        (Some(m), _) => m,
        (None, Some(_)) => String::new(),
        (None, None) => bail!("bad request: missing string field 'model'"),
    };
    let model_parameters = match v.get("model_parameters") {
        None | Some(Value::Null) => None,
        Some(params) => {
            // Sorted keys: identical parameter sets share one blob.
            let canonical: BTreeMap<String, Value> = serde_json::from_value(params.clone())
                .map_err(|e| anyhow!("bad request: model_parameters: {e}"))?;
            Some(blobs.put(serde_json::to_string(&canonical)?.as_bytes())?)
        }
    };
    let mut tool_calls = Vec::new();
    if let Some(calls) = v.get("tool_calls").filter(|c| !c.is_null()) {
        let calls = calls
            .as_array()
            .ok_or_else(|| anyhow!("bad request: tool_calls must be an array"))?;
        if calls.len() > MAX_TOOL_CALLS {
            bail!("bad request: more than {MAX_TOOL_CALLS} tool calls");
        }
        for c in calls {
            let io = |key: &str| -> Result<Option<Hash>> {
                match c.get(key) {
                    None | Some(Value::Null) => Ok(None),
                    Some(x) => Ok(Some(blobs.put(text_of(x).as_bytes())?)),
                }
            };
            tool_calls.push(ToolCallRef {
                tool: opt_str(c, "tool")?
                    .ok_or_else(|| anyhow!("bad request: tool call without 'tool'"))?,
                input: io("input")?,
                output: io("output")?,
                error: opt_str(c, "error")?,
                duration_ms: opt_u64(c, "duration_ms")?,
            });
        }
    }
    let usage = match v.get("usage") {
        None | Some(Value::Null) => None,
        Some(u) => Some(Usage {
            input_tokens: opt_u64(u, "input_tokens")?.unwrap_or(0),
            output_tokens: opt_u64(u, "output_tokens")?.unwrap_or(0),
            cached_tokens: opt_u64(u, "cached_tokens")?,
            cost_micros: opt_u64(u, "cost_micros")?,
        }),
    };
    // It names a state key and is printed by the report verifier.
    let trace_id = opt_str(v, "trace_id")?.filter(|t| !t.is_empty());
    if trace_id
        .as_deref()
        .is_some_and(|t| t.chars().any(char::is_control))
    {
        bail!("bad request: trace_id holds a control character");
    }
    let retrievals = hashes(v, "retrievals")?;
    crate::audit::check_retrievals(db, head, &retrievals)
        .map_err(|e| anyhow!("bad request: {e}"))?;
    let mut inputs = hashes(v, "inputs")?;
    inputs.extend(put("messages")?);
    let mut outputs = hashes(v, "outputs")?;
    outputs.extend(put("output")?);
    Ok(RunManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        model,
        prompt: blobs.put(
            v.get("prompt")
                .filter(|p| !p.is_null())
                .map(text_of)
                .unwrap_or_default()
                .as_bytes(),
        )?,
        tool_calls,
        inputs,
        outputs,
        started_at: opt_u64(v, "started_at")?.unwrap_or(now),
        ended_at: opt_u64(v, "ended_at")?.unwrap_or(now),
        provider: opt_str(v, "provider")?,
        system_prompt: put("system_prompt")?,
        model_parameters,
        retrieved_chunks: hashes(v, "retrieved_chunks")?,
        retrievals,
        sdk_version: opt_str(v, "sdk_version")?,
        agent_id: opt_str(v, "agent_id")?,
        trace_id,
        parent_span: opt_hash(v, "parent_span")?,
        delegated_from: opt_str(v, "delegated_from")?,
        subject: opt_str(v, "subject")?,
        kind,
        error: opt_str(v, "error")?,
        usage,
        duration_ms: opt_u64(v, "duration_ms")?,
        tools: put("tools")?,
        origin: None,
        raw: None,
    })
}

fn on_head(db: &Database, root: Hash, manifest: Hash) -> Result<bool> {
    Ok(db
        .state_store
        .get(root, &manifest_index_key(manifest))?
        .is_some())
}

/// Store `runs` and commit them in one commit. `skip_known` leaves out runs
/// the head already holds, so a re-sent import adds nothing.
pub fn record(
    engine: &Engine,
    head: &str,
    author: &str,
    message: &str,
    runs: &[RunManifest],
    skip_known: bool,
) -> Result<(Vec<Hash>, Option<Hash>)> {
    let db = engine.db();
    let root = match db.refs.head_get(head)? {
        Some(tip) if skip_known => Some(db.commit_store.get_commit(tip)?.state_root),
        _ => None,
    };
    crate::atomic::batched(|| {
        let mut all = Vec::with_capacity(runs.len());
        let mut fresh = Vec::new();
        for run in runs {
            let hash = db.manifest_store.put_manifest(run)?;
            all.push(hash);
            let known = match root {
                Some(root) => on_head(db, root, hash)?,
                None => false,
            };
            if !known && !fresh.contains(&hash) {
                fresh.push(hash);
            }
        }
        let commit = if fresh.is_empty() {
            None
        } else {
            Some(engine.commit(head, author, message, fresh)?)
        };
        Ok((all, commit))
    })
}

/// [`build`] a run and [`record`] it, or with `"commit": false` list it as
/// staged, as one write: an erasure sees its blobs and its commit or
/// listing, or neither.
pub fn put(
    engine: &Engine,
    head: &str,
    author: &str,
    v: &Value,
    now: u64,
) -> Result<(Hash, Option<Hash>)> {
    let db = engine.db();
    crate::atomic::batched(|| {
        let run = build(db, head, v, now)?;
        if !v.get("commit").and_then(Value::as_bool).unwrap_or(true) {
            let hash = db.manifest_store.put_manifest(&run)?;
            db.refs.stage(hash, head)?;
            return Ok((hash, None));
        }
        let message = match v.get("message").and_then(Value::as_str) {
            Some(m) => m.to_string(),
            None => format!("{} run", run.model),
        };
        let (hashes, commit) = record(engine, head, author, &message, &[run], false)?;
        Ok((hashes[0], commit))
    })
}

/// Put a label on a run the head holds.
pub fn label(engine: &Engine, head: &str, by: Option<&str>, v: &Value) -> Result<Value> {
    let db = engine.db();
    let view = View::open(db, head, &Value::Null)?;
    let run = opt_hash(v, "run")?.ok_or_else(|| anyhow!("bad request: missing 'run'"))?;
    lone(engine, &view, run)?;
    let label = opt_str(v, "label")?
        .filter(|l| !l.is_empty())
        .ok_or_else(|| anyhow!("bad request: missing 'label'"))?;
    let outcome = OutcomeManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        run,
        label: label.clone(),
        by: by.map(str::to_string),
        labelled_at: crate::clock::now_unix()?,
    };
    let hash = db.manifest_store.put_manifest(&outcome)?;
    let commit = engine.commit(
        head,
        by.unwrap_or("server"),
        &format!("label {label}"),
        vec![hash],
    )?;
    Ok(json!({"outcome": hash.to_string(), "commit": commit.to_string()}))
}

// ---------- reading ----------

/// A head's committed state at one commit.
struct View {
    commit: Option<Hash>,
    root: Option<Hash>,
    blobs: BlobStore,
    scope: String,
}

impl View {
    /// The head's tip, or `commit` when it is on the head's history.
    fn open(db: &Database, head: &str, v: &Value) -> Result<Self> {
        let (blobs, scope) = (db.blob_store.for_head(head), namespace(head).to_string());
        let Some(tip) = db.refs.head_get(head)? else {
            return Ok(Self {
                commit: None,
                root: None,
                blobs,
                scope,
            });
        };
        let commit = match opt_hash(v, "commit")? {
            Some(c) if c != tip && !crate::sync::is_ancestor(db, c, tip)? => {
                bail!("bad request: commit {c} is not on head '{head}'")
            }
            Some(c) => c,
            None => tip,
        };
        Ok(Self {
            commit: Some(commit),
            root: Some(db.commit_store.get_commit(commit)?.state_root),
            blobs,
            scope,
        })
    }

    /// A retrieval record made in this namespace; another tenant's is not read.
    fn record(&self, db: &Database, hash: Hash) -> Option<QueryManifest> {
        let record: QueryManifest = db.manifest_store.get_manifest(hash).ok()?;
        own(&self.blobs, record.query_text.or(record.query_embedding)?)?;
        Some(record)
    }

    fn len(&self, db: &Database, list: &str) -> Result<u64> {
        match self.root {
            Some(root) => db.log_len(root, list),
            None => Ok(0),
        }
    }

    fn at(&self, db: &Database, list: &str, seq: u64) -> Result<(Hash, u64)> {
        let root = self.root.ok_or_else(|| anyhow!("empty head"))?;
        let bytes = db
            .log_get(root, list, seq)?
            .ok_or_else(|| anyhow!("list '{list}' is missing entry {seq}"))?;
        parse_entry(&bytes)
    }

    /// Runs are readable only through a head that holds them.
    fn require(&self, db: &Database, run: Hash) -> Result<()> {
        match self.root {
            Some(root) if on_head(db, root, run)? => Ok(()),
            _ => bail!("not found: {run} is not on this head"),
        }
    }

    fn labels(&self, db: &Database, run: Hash) -> Result<Vec<String>> {
        let list = label_list(run);
        let mut labels = Vec::new();
        for i in 0..self.len(db, &list)? {
            let (hash, _) = self.at(db, &list, i)?;
            let label = db
                .manifest_store
                .get_manifest::<OutcomeManifest>(hash)?
                .label;
            if !labels.contains(&label) {
                labels.push(label);
            }
        }
        Ok(labels)
    }

    fn covered(&self, lo: u64, total: u64) -> Value {
        json!({
            "commit": self.commit.map(|c| c.to_string()),
            "runs_at_commit": total,
            "from_seq": lo,
            "to_seq": total,
        })
    }
}

/// What a run's record says about it, computed once per run.
pub struct Info {
    pub run: RunManifest,
    /// Namespace this was read in.
    scope: String,
    flags: Vec<&'static str>,
    /// Chunks it was given: named directly or returned by its searches.
    chunks: Vec<Hash>,
}

/// Runs read so far, by hash.
#[derive(Default)]
pub struct Cache {
    runs: HashMap<Hash, Arc<Info>>,
    /// Size at which the runs no query holds are next dropped.
    full_at: usize,
}

fn call_key(c: &ToolCallRef) -> Option<(&str, Hash)> {
    c.input.map(|i| (c.tool.as_str(), i))
}

fn info(engine: &Engine, view: &View, hash: Hash) -> Result<Arc<Info>> {
    if let Some(i) = engine
        .run_cache()
        .read()
        .expect("run cache poisoned")
        .runs
        .get(&hash)
        && i.scope == view.scope
    {
        return Ok(Arc::clone(i));
    }
    let db = engine.db();
    let run = db.manifest_store.get_run_manifest(hash)?;
    if foreign(&view.blobs, &run) {
        bail!("not found: {hash} is not on this head");
    }
    let mut flags = Vec::new();
    if run.error.is_some() {
        flags.push("run_error");
    }
    if run.tool_calls.iter().any(|c| c.error.is_some()) {
        flags.push("tool_error");
    }
    if run
        .tool_calls
        .iter()
        .any(|c| c.error.is_none() && c.output.is_none())
    {
        flags.push("no_result");
    }
    let mut seen = HashSet::new();
    if run
        .tool_calls
        .iter()
        .filter_map(call_key)
        .any(|k| !seen.insert(k))
    {
        flags.push("repeated_call");
    }
    if let [.., a, b, c] = run.tool_calls.as_slice()
        && call_key(a).is_some()
        && call_key(a) == call_key(b)
        && call_key(b) == call_key(c)
    {
        flags.push("loop_end");
    }
    let mut chunks = run.retrieved_chunks.clone();
    let mut zero_hits = false;
    for r in &run.retrievals {
        // An erased or pruned record says nothing either way.
        if let Some(record) = view.record(db, *r) {
            zero_hits |= record.hits.is_empty();
            chunks.extend(record.hits.iter().map(|h| h.chunk));
        }
    }
    if zero_hits {
        flags.push("zero_hits");
    }
    let made = Arc::new(Info {
        run,
        scope: view.scope.clone(),
        flags,
        chunks,
    });
    let mut cache = engine.run_cache().write().expect("run cache poisoned");
    if cache.runs.len() >= cache.full_at.max(INFO_CACHE_CAP) {
        // A query over more runs than the cap holds them, so it finds them again.
        cache.runs.retain(|_, held| Arc::strong_count(held) > 1);
        cache.full_at = 2 * cache.runs.len();
    }
    cache.runs.insert(hash, Arc::clone(&made));
    Ok(made)
}

/// `info` of each run, reading those not cached side by side.
fn infos(engine: &Engine, view: &View, runs: &[Hash]) -> Result<Vec<Arc<Info>>> {
    let cached: Vec<Option<Arc<Info>>> = {
        let cache = engine.run_cache().read().expect("run cache poisoned");
        let hit = |h| cache.runs.get(h).filter(|i| i.scope == view.scope);
        let hit = |h| hit(h).cloned();
        runs.iter().map(hit).collect()
    };
    let missing = runs.iter().zip(&cached).filter(|(_, c)| c.is_none());
    let missing: Vec<Hash> = missing.map(|(h, _)| *h).collect();
    let mut read = crate::par::parallel_map(missing, |h| info(engine, view, h)).into_iter();
    let filled = cached.into_iter().map(|c| match c {
        Some(i) => Ok(i),
        None => read.next().expect("one read per miss"),
    });
    filled.collect()
}

struct Row {
    seq: u64,
    hash: Hash,
    /// When it was committed.
    at: u64,
    /// When it happened: the run's own start, capped at `at`.
    step: u64,
    info: Arc<Info>,
    /// A call here repeats one in another run of the same trace.
    repeats_in_trace: bool,
}

impl Row {
    fn flags(&self) -> Vec<&'static str> {
        let mut f = self.info.flags.clone();
        if self.repeats_in_trace && !f.contains(&"repeated_call") {
            f.push("repeated_call");
        }
        f
    }

    fn failed(&self) -> bool {
        let run = &self.info.run;
        run.error.is_some() || run.tool_calls.iter().any(|c| c.error.is_some())
    }

    fn tokens(&self) -> u64 {
        self.info
            .run
            .usage
            .as_ref()
            .map_or(0, |u| u.input_tokens.saturating_add(u.output_tokens))
    }
}

/// Every key a run query reads. A caller that builds queries from typed
/// input can refuse the rest, so a typo is not a wider query.
pub const QUERY_KEYS: &[&str] = &[
    "from",
    "to",
    "trace",
    "agent",
    "model",
    "provider",
    "subject",
    "kind",
    "origin",
    "delegated_from",
    "tool",
    "error",
    "status",
    "flag",
    "label",
    "chunk",
    "prompt",
    "system_prompt",
    "text",
    "limit",
    "after",
    "order",
    "commit",
    "bucket",
    "expect_every",
];

#[derive(Default)]
struct Filter {
    from: Option<u64>,
    to: Option<u64>,
    trace: Option<String>,
    agent: Option<String>,
    model: Option<String>,
    provider: Option<String>,
    subject: Option<String>,
    kind: Option<String>,
    origin: Option<String>,
    delegated_from: Option<String>,
    tool: Option<String>,
    error: Option<String>,
    status: Option<String>,
    flag: Option<String>,
    label: Option<String>,
    chunk: Option<Hash>,
    prompt: Option<Hash>,
    system_prompt: Option<Hash>,
    text: Vec<String>,
}

impl Filter {
    fn parse(v: &Value) -> Result<Self> {
        let status = opt_str(v, "status")?;
        if status.as_deref().is_some_and(|s| s != "ok" && s != "error") {
            bail!("bad request: status must be 'ok' or 'error'");
        }
        Ok(Self {
            from: opt_u64(v, "from")?,
            to: opt_u64(v, "to")?,
            trace: opt_str(v, "trace")?,
            agent: opt_str(v, "agent")?,
            model: opt_str(v, "model")?,
            provider: opt_str(v, "provider")?,
            subject: opt_str(v, "subject")?,
            kind: opt_str(v, "kind")?,
            origin: opt_str(v, "origin")?,
            delegated_from: opt_str(v, "delegated_from")?,
            tool: opt_str(v, "tool")?,
            error: opt_str(v, "error")?,
            status,
            flag: opt_str(v, "flag")?,
            label: opt_str(v, "label")?,
            chunk: opt_hash(v, "chunk")?,
            prompt: opt_hash(v, "prompt")?,
            system_prompt: opt_hash(v, "system_prompt")?,
            text: opt_str(v, "text")?
                .map(|t| {
                    t.to_lowercase()
                        .split_whitespace()
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    fn matches(&self, engine: &Engine, view: &View, row: &Row) -> Result<bool> {
        let run = &row.info.run;
        let is = |want: &Option<String>, have: &Option<String>| {
            want.is_none() || want.as_deref() == have.as_deref()
        };
        let plain = (self.model.is_none() || self.model.as_deref() == Some(run.model.as_str()))
            && is(&self.agent, &run.agent_id)
            && is(&self.provider, &run.provider)
            && is(&self.subject, &run.subject)
            && is(&self.kind, &run.kind)
            && is(&self.origin, &run.origin)
            && is(&self.delegated_from, &run.delegated_from)
            && self
                .tool
                .as_ref()
                .is_none_or(|t| run.tool_calls.iter().any(|c| &c.tool == t))
            && self.error.as_ref().is_none_or(|e| {
                run.error.as_ref() == Some(e)
                    || run.tool_calls.iter().any(|c| c.error.as_ref() == Some(e))
            })
            && self
                .status
                .as_ref()
                .is_none_or(|s| (s == "error") == row.failed())
            && self
                .flag
                .as_ref()
                .is_none_or(|f| row.flags().contains(&f.as_str()))
            && self.chunk.is_none_or(|c| row.info.chunks.contains(&c))
            && self.prompt.is_none_or(|p| run.prompt == p)
            && self
                .system_prompt
                .is_none_or(|p| run.system_prompt == Some(p));
        if !plain {
            return Ok(false);
        }
        if let Some(label) = &self.label
            && !view.labels(engine.db(), row.hash)?.contains(label)
        {
            return Ok(false);
        }
        if !self.text.is_empty() {
            // Erased content matches nothing.
            let mut missing: Vec<&String> = self.text.iter().collect();
            for h in content_blobs(run) {
                if missing.is_empty() {
                    break;
                }
                if let Some(bytes) = own(&view.blobs, h) {
                    let text = String::from_utf8_lossy(&bytes).to_lowercase();
                    missing.retain(|t| !text.contains(t.as_str()));
                }
            }
            return Ok(missing.is_empty());
        }
        Ok(true)
    }
}

fn content_blobs(run: &RunManifest) -> Vec<Hash> {
    let mut v = vec![run.prompt];
    v.extend(run.system_prompt);
    v.extend(run.inputs.iter().copied());
    v.extend(run.outputs.iter().copied());
    for c in &run.tool_calls {
        v.extend(c.input);
        v.extend(c.output);
    }
    v
}

/// Every matching run in the order committed, with the first number examined
/// and the list's length.
fn collect(engine: &Engine, view: &View, f: &Filter) -> Result<(Vec<Row>, u64, u64)> {
    let db = engine.db();
    let trace = f.trace.as_deref().map(trace_list);
    let list = trace.as_deref().unwrap_or(RUNS);
    let total = view.len(db, list)?;
    // Recorded times never decrease along a list and a step is never later
    // than its record, so nothing recorded before `from` can match. A step
    // before `to` can be recorded at any later time.
    let mut lo = 0;
    if let Some(t) = f.from {
        let mut end = total;
        while lo < end {
            let mid = lo + (end - lo) / 2;
            if view.at(db, list, mid)?.1 < t {
                lo = mid + 1;
            } else {
                end = mid;
            }
        }
    }
    let listed = (lo..total).map(|seq| view.at(db, list, seq));
    let listed = listed.collect::<Result<Vec<_>>>()?;
    let hashes: Vec<Hash> = listed.iter().map(|(hash, _)| *hash).collect();
    let mut rows = Vec::new();
    for ((seq, (hash, at)), info) in (lo..total).zip(listed).zip(infos(engine, view, &hashes)?) {
        let step = info.run.started_at.min(at);
        // Left out here, so repeats are counted inside the window only.
        if f.from.is_some_and(|t| step < t) || f.to.is_some_and(|t| step > t) {
            continue;
        }
        rows.push(Row {
            seq,
            hash,
            at,
            step,
            info,
            repeats_in_trace: false,
        });
    }
    let mut calls: HashMap<(&str, &str, Hash), u32> = HashMap::new();
    for row in &rows {
        if let Some(t) = &row.info.run.trace_id {
            for (tool, input) in row.info.run.tool_calls.iter().filter_map(call_key) {
                *calls.entry((t, tool, input)).or_default() += 1;
            }
        }
    }
    let repeats: Vec<bool> = rows
        .iter()
        .map(|row| {
            row.info.run.trace_id.as_ref().is_some_and(|t| {
                row.info
                    .run
                    .tool_calls
                    .iter()
                    .filter_map(call_key)
                    .any(|(tool, input)| calls[&(t.as_str(), tool, input)] > 1)
            })
        })
        .collect();
    drop(calls);
    let mut kept = Vec::new();
    for (mut row, repeats) in rows.into_iter().zip(repeats) {
        row.repeats_in_trace = repeats;
        if f.matches(engine, view, &row)? {
            kept.push(row);
        }
    }
    Ok((kept, lo, total))
}

fn row_json(db: &Database, view: &View, row: &Row) -> Result<Value> {
    let run = &row.info.run;
    Ok(json!({
        "seq": row.seq,
        "run": row.hash.to_string(),
        "recorded_at": row.at,
        "model": run.model,
        "provider": run.provider,
        "kind": run.kind,
        "agent_id": run.agent_id,
        "trace_id": run.trace_id,
        "parent_span": run.parent_span.map(|h| h.to_string()),
        "delegated_from": run.delegated_from,
        "subject": run.subject,
        "origin": run.origin,
        "started_at": run.started_at,
        "ended_at": run.ended_at,
        "duration_ms": run.duration_ms,
        "error": run.error,
        "usage": run.usage.as_ref().map(|u| json!({
            "input_tokens": u.input_tokens,
            "output_tokens": u.output_tokens,
            "cached_tokens": u.cached_tokens,
            "cost_micros": u.cost_micros,
        })),
        "prompt": run.prompt.to_string(),
        "system_prompt": run.system_prompt.map(|h| h.to_string()),
        "tool_calls": run.tool_calls.iter().map(|c| json!({
            "tool": c.tool,
            "input": c.input.map(|h| h.to_string()),
            "output": c.output.map(|h| h.to_string()),
            "error": c.error,
            "duration_ms": c.duration_ms,
        })).collect::<Vec<_>>(),
        "retrievals": run.retrievals.iter().map(|h| h.to_string()).collect::<Vec<_>>(),
        "flags": row.flags(),
        "labels": view.labels(db, row.hash)?,
    }))
}

/// `{from?, to?, trace?, <filters>, limit?, after?, order?}` -> matching runs
/// by when each happened,
/// newest first unless `order` is `"asc"`.
pub fn list(engine: &Engine, head: &str, v: &Value) -> Result<Value> {
    let db = engine.db();
    let view = View::open(db, head, v)?;
    let (mut rows, lo, total) = collect(engine, &view, &Filter::parse(v)?)?;
    let matched = rows.len();
    rows.sort_by_key(|r| (r.step, r.seq));
    if v.get("order").and_then(Value::as_str) != Some("asc") {
        rows.reverse();
    }
    // `after` is the `seq` of the last row of the previous page.
    if let Some(cursor) = opt_u64(v, "after")? {
        let last = rows
            .iter()
            .position(|r| r.seq == cursor)
            .ok_or_else(|| anyhow!("bad request: 'after' is not the seq of a matching run"))?;
        rows.drain(..=last);
    }
    let limit = opt_u64(v, "limit")?.unwrap_or(100).clamp(1, MAX_LIST) as usize;
    let more = rows.len() > limit;
    rows.truncate(limit);
    Ok(json!({
        "head": head,
        "covered": view.covered(lo, total),
        "matched": matched,
        "more": more,
        "runs": rows.iter().map(|r| row_json(db, &view, r)).collect::<Result<Vec<_>>>()?,
    }))
}

/// One JSON line per matching run, oldest first; with `content`, each line
/// carries the run's text. Every line names its `subject`, so a later
/// erasure says which lines of a copy to drop.
pub fn export(engine: &Engine, head: &str, v: &Value) -> Result<Vec<u8>> {
    let db = engine.db();
    let view = View::open(db, head, v)?;
    let (mut rows, ..) = collect(engine, &view, &Filter::parse(v)?)?;
    rows.sort_by_key(|r| (r.step, r.seq));
    let content = v.get("content").and_then(Value::as_bool).unwrap_or(false);
    let mut out = Vec::new();
    for row in &rows {
        let line = match content {
            true => detail(db, &view, row)?,
            false => row_json(db, &view, row)?,
        };
        serde_json::to_writer(&mut out, &line)?;
        out.push(b'\n');
    }
    Ok(out)
}

/// `{text, runs}` -> a searchable document of type `lesson` that names the
/// runs it was drawn from and carries their subject, so erasing the subject
/// withdraws the lesson too.
pub fn lesson(
    engine: &Engine,
    head: &str,
    author: &str,
    tenant: Option<&str>,
    v: &Value,
) -> Result<Value> {
    let view = View::open(engine.db(), head, &Value::Null)?;
    let text = v
        .get("text")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| anyhow!("bad request: missing 'text'"))?;
    let sources = hashes(v, "runs")?;
    if sources.is_empty() || sources.len() > MAX_LESSON_RUNS {
        bail!("bad request: name 1 to {MAX_LESSON_RUNS} runs the lesson comes from");
    }
    let mut subject: Option<String> = None;
    for run in &sources {
        match (&subject, &lone(engine, &view, *run)?.info.run.subject) {
            (Some(a), Some(b)) if a != b => {
                bail!("bad request: a lesson may draw on one subject's runs; split it")
            }
            (None, Some(b)) => subject = Some(b.clone()),
            _ => {}
        }
    }
    let names: Vec<String> = sources.iter().map(|h| h.to_string()).collect();
    let (manifest, commit) = engine.put_document(
        head,
        &format!("lesson:{}", names.join(",")),
        text.as_bytes(),
        crate::manifest::ChunkingSpec {
            method: "fixed".into(),
            chunk_size: 512,
            overlap: 64,
        },
        Some(crate::manifest::ChunkMetadata {
            tenant: tenant.map(str::to_string),
            doc_type: Some("lesson".into()),
            subject: subject.clone(),
            ..Default::default()
        }),
        author,
    )?;
    Ok(json!({
        "manifest": manifest.to_string(),
        "commit": commit.to_string(),
        "subject": subject,
    }))
}

#[derive(Default)]
struct Tally {
    runs: u64,
    errors: u64,
    tool_calls: u64,
    tool_errors: u64,
    input_tokens: u64,
    output_tokens: u64,
    cached_tokens: u64,
    cost_micros: u64,
    duration_ms: u64,
}

impl Tally {
    fn add_run(&mut self, row: &Row) {
        let run = &row.info.run;
        self.runs += 1;
        self.errors += u64::from(row.failed());
        self.tool_calls += run.tool_calls.len() as u64;
        self.tool_errors += run.tool_calls.iter().filter(|c| c.error.is_some()).count() as u64;
        if let Some(u) = &run.usage {
            let add = |sum: &mut u64, n: u64| *sum = sum.saturating_add(n);
            add(&mut self.input_tokens, u.input_tokens);
            add(&mut self.output_tokens, u.output_tokens);
            add(&mut self.cached_tokens, u.cached_tokens.unwrap_or(0));
            add(&mut self.cost_micros, u.cost_micros.unwrap_or(0));
        }
        self.duration_ms = self
            .duration_ms
            .saturating_add(run.duration_ms.unwrap_or(0));
    }

    fn json(&self, key: &str) -> Value {
        json!({
            "key": key,
            "runs": self.runs,
            "errors": self.errors,
            "tool_calls": self.tool_calls,
            "tool_errors": self.tool_errors,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cached_tokens": self.cached_tokens,
            "cost_micros": self.cost_micros,
            "duration_ms": self.duration_ms,
        })
    }
}

/// `{<filters>, group_by?, bucket?, expect_every?}` -> totals, counts per group,
/// repeated calls, runs far above the median size, and silent stretches.
pub fn stats(engine: &Engine, head: &str, v: &Value) -> Result<Value> {
    let db = engine.db();
    let view = View::open(db, head, v)?;
    let filter = Filter::parse(v)?;
    let (rows, lo, total) = collect(engine, &view, &filter)?;
    let group_by = opt_str(v, "group_by")?;
    let bucket = opt_u64(v, "bucket")?.filter(|b| *b > 0);
    let mut totals = Tally::default();
    let mut groups: BTreeMap<(Option<u64>, String), Tally> = BTreeMap::new();
    for row in &rows {
        totals.add_run(row);
        let run = &row.info.run;
        let none = || "(none)".to_string();
        let keys: Vec<String> = match group_by.as_deref() {
            None if bucket.is_none() => continue,
            None => vec!["(all)".to_string()],
            Some("model") => vec![run.model.clone()],
            Some("provider") => vec![run.provider.clone().unwrap_or_else(none)],
            Some("agent") => vec![run.agent_id.clone().unwrap_or_else(none)],
            Some("trace") => vec![run.trace_id.clone().unwrap_or_else(none)],
            Some("subject") => vec![run.subject.clone().unwrap_or_else(none)],
            Some("delegated_from") => vec![run.delegated_from.clone().unwrap_or_else(none)],
            Some("kind") => vec![run.kind.clone().unwrap_or_else(|| "model".into())],
            Some("origin") => vec![run.origin.clone().unwrap_or_else(none)],
            Some("prompt") => vec![run.prompt.to_string()],
            Some("system_prompt") => {
                vec![run.system_prompt.map_or_else(none, |h| h.to_string())]
            }
            Some("flag") => row.flags().iter().map(|f| f.to_string()).collect(),
            Some("label") => view.labels(db, row.hash)?,
            Some("error") => {
                let mut e: Vec<String> = run.error.iter().cloned().collect();
                e.extend(run.tool_calls.iter().filter_map(|c| c.error.clone()));
                e.sort();
                e.dedup();
                e
            }
            Some("tool") => {
                let mut t: Vec<String> = run.tool_calls.iter().map(|c| c.tool.clone()).collect();
                t.sort();
                t.dedup();
                t
            }
            Some(other) => bail!("bad request: cannot group by '{other}'"),
        };
        for name in keys {
            let start = bucket.map(|b| row.step / b * b);
            let tally = groups.entry((start, name.clone())).or_default();
            if group_by.as_deref() == Some("tool") {
                // Per tool, count its own calls rather than the run's.
                let mine = run.tool_calls.iter().filter(|c| c.tool == name);
                tally.runs += 1;
                for c in mine {
                    tally.tool_calls += 1;
                    tally.tool_errors += u64::from(c.error.is_some());
                    tally.duration_ms =
                        tally.duration_ms.saturating_add(c.duration_ms.unwrap_or(0));
                }
                tally.errors += u64::from(
                    run.tool_calls
                        .iter()
                        .any(|c| c.tool == name && c.error.is_some()),
                );
            } else {
                tally.add_run(row);
            }
        }
    }

    // The same tool with the same input more than once in a trace or a run.
    let mut calls: HashMap<(Option<&str>, Hash, &str, Hash), u64> = HashMap::new();
    for row in &rows {
        let run = &row.info.run;
        for (tool, input) in run.tool_calls.iter().filter_map(call_key) {
            let scope = match &run.trace_id {
                Some(t) => (Some(t.as_str()), Hash([0; 32])),
                None => (None, row.hash),
            };
            *calls.entry((scope.0, scope.1, tool, input)).or_default() += 1;
        }
    }
    let repeated_calls: u64 = calls.values().filter(|n| **n > 1).map(|n| n - 1).sum();

    let mut sizes: Vec<u64> = rows.iter().map(Row::tokens).filter(|t| *t > 0).collect();
    sizes.sort_unstable();
    let median = sizes
        .get(sizes.len().saturating_sub(1) / 2)
        .copied()
        .unwrap_or(0);
    let outliers: Vec<Value> = rows
        .iter()
        .filter(|r| median > 0 && r.tokens() >= median.saturating_mul(10))
        .map(|r| json!({"run": r.hash.to_string(), "seq": r.seq, "tokens": r.tokens()}))
        .collect();

    // Stretches longer than `expect_every` with no matching run.
    let mut gaps = Vec::new();
    if let Some(every) = opt_u64(v, "expect_every")?.filter(|e| *e > 0) {
        let (Some(from), Some(to)) = (filter.from, filter.to) else {
            bail!("bad request: expect_every needs 'from' and 'to'");
        };
        let mut steps: Vec<u64> = rows.iter().map(|r| r.step).collect();
        steps.sort_unstable();
        let mut last = from;
        for at in steps.into_iter().chain([to]) {
            if at.saturating_sub(last) > every {
                gaps.push(json!({"from": last, "to": at}));
            }
            last = at;
        }
    }

    Ok(json!({
        "head": head,
        "covered": view.covered(lo, total),
        "totals": totals.json("(all)"),
        "groups": groups
            .iter()
            .map(|((start, key), t)| {
                let mut group = t.json(key);
                if let Some(start) = start {
                    group["bucket"] = json!(start);
                }
                group
            })
            .collect::<Vec<_>>(),
        "repeated_calls": repeated_calls,
        "median_tokens": median,
        "outliers": outliers,
        "gaps": gaps,
    }))
}

fn blob_json(blobs: &BlobStore, hash: Hash) -> Value {
    match own(blobs, hash) {
        Some(bytes) => {
            let cut = bytes.len().min(TEXT_CAP);
            json!({
                "hash": hash.to_string(),
                "text": String::from_utf8_lossy(&bytes[..cut]),
                "truncated": bytes.len() > cut,
            })
        }
        // Erased, or not stored under this head.
        None => json!({"hash": hash.to_string(), "text": null}),
    }
}

fn detail(db: &Database, view: &View, row: &Row) -> Result<Value> {
    let run = &row.info.run;
    let mut out = row_json(db, view, row)?;
    let blob = |h: Hash| blob_json(&view.blobs, h);
    out["prompt"] = blob(run.prompt);
    out["system_prompt"] = run.system_prompt.map_or(Value::Null, blob);
    out["tools"] = run.tools.map_or(Value::Null, blob);
    out["model_parameters"] = run.model_parameters.map_or(Value::Null, blob);
    out["inputs"] = run.inputs.iter().map(|h| blob(*h)).collect();
    out["outputs"] = run.outputs.iter().map(|h| blob(*h)).collect();
    out["tool_calls"] = run
        .tool_calls
        .iter()
        .map(|c| {
            json!({
                "tool": c.tool,
                "input": c.input.map_or(Value::Null, blob),
                "output": c.output.map_or(Value::Null, blob),
                "error": c.error,
                "duration_ms": c.duration_ms,
            })
        })
        .collect();
    out["retrieved_chunks"] = run.retrieved_chunks.iter().map(|h| h.to_string()).collect();
    out["retrievals"] = run
        .retrievals
        .iter()
        .map(|r| match view.record(db, *r) {
            Some(q) => json!({
                "record": r.to_string(),
                "commit": q.commit.to_string(),
                "query": q.query_text.map_or(Value::Null, blob),
                "hits": q.hits.iter().map(|h| h.chunk.to_string()).collect::<Vec<_>>(),
            }),
            None => json!({"record": r.to_string()}),
        })
        .collect();
    Ok(out)
}

fn lone(engine: &Engine, view: &View, hash: Hash) -> Result<Row> {
    view.require(engine.db(), hash)?;
    Ok(Row {
        seq: 0,
        hash,
        at: 0,
        step: 0,
        info: info(engine, view, hash)?,
        repeats_in_trace: false,
    })
}

/// `{run}` -> one run with its content; `{trace}` -> every run of the trace in
/// order, with the trace's length at this commit.
pub fn show(engine: &Engine, head: &str, v: &Value) -> Result<Value> {
    let db = engine.db();
    let view = View::open(db, head, v)?;
    if let Some(run) = opt_hash(v, "run")? {
        let mut out = detail(db, &view, &lone(engine, &view, run)?)?;
        // A run given by hash has no place in a list.
        for key in ["seq", "recorded_at"] {
            out.as_object_mut().expect("object").remove(key);
        }
        return Ok(out);
    }
    let trace =
        opt_str(v, "trace")?.ok_or_else(|| anyhow!("bad request: give 'run' or 'trace'"))?;
    let filter = Filter {
        trace: Some(trace.clone()),
        ..Filter::default()
    };
    let (rows, lo, total) = collect(engine, &view, &filter)?;
    Ok(json!({
        "head": head,
        "trace": trace,
        "covered": view.covered(lo, total),
        "runs": rows.iter().map(|r| detail(db, &view, r)).collect::<Result<Vec<_>>>()?,
    }))
}

/// Sources of the head's own documents committed after `old` up to `new`.
fn corpus_changes(
    db: &Database,
    blobs: &BlobStore,
    old: Hash,
    new: Hash,
) -> Result<Option<Vec<String>>> {
    let (old, new) = if crate::sync::is_ancestor(db, old, new)? {
        (old, new)
    } else if crate::sync::is_ancestor(db, new, old)? {
        (new, old)
    } else {
        return Ok(None);
    };
    let mut sources = Vec::new();
    let mut cursor = new;
    for _ in 0..MAX_CORPUS_WALK {
        if cursor == old {
            sources.sort();
            sources.dedup();
            return Ok(Some(sources));
        }
        let commit = db.commit_store.get_commit(cursor)?;
        for m in &commit.manifests {
            if let Ok(bytes) = db.manifest_store.raw_manifest_bytes(*m)
                && let Some(doc) = exact::<DocManifest>(&bytes)
                && blobs
                    .get_payload(doc.original)
                    .is_ok_and(|p| blobs.owns(&p))
            {
                sources.push(doc.source);
            }
        }
        match commit.parents.first() {
            Some(p) => cursor = *p,
            None => break,
        }
    }
    Ok(None)
}

/// `{a, b}` -> what differs between two runs, the first difference in the
/// order a cause is usually looked for, and what the corpus gained between
/// the commits they searched.
pub fn diff(engine: &Engine, head: &str, v: &Value) -> Result<Value> {
    let db = engine.db();
    let view = View::open(db, head, &Value::Null)?;
    let get = |key: &str| -> Result<Row> {
        let hash = opt_hash(v, key)?.ok_or_else(|| anyhow!("bad request: missing '{key}'"))?;
        lone(engine, &view, hash)
    };
    let (ra, rb) = (get("a")?, get("b")?);
    let (a, b) = (&ra.info.run, &rb.info.run);
    let h = |x: Option<Hash>| x.map(|h| h.to_string());
    let mut fields = Vec::new();
    let mut note = |name: &str, x: Value, y: Value| {
        if x != y {
            fields.push(json!({"field": name, "a": x, "b": y}));
        }
    };
    note("model", json!(a.model), json!(b.model));
    note("provider", json!(a.provider), json!(b.provider));
    note(
        "system_prompt",
        json!(h(a.system_prompt)),
        json!(h(b.system_prompt)),
    );
    note("tools", json!(h(a.tools)), json!(h(b.tools)));
    note(
        "model_parameters",
        json!(h(a.model_parameters)),
        json!(h(b.model_parameters)),
    );
    note(
        "prompt",
        json!(a.prompt.to_string()),
        json!(b.prompt.to_string()),
    );
    let (ca, cb): (HashSet<_>, HashSet<_>) = (
        ra.info.chunks.iter().collect(),
        rb.info.chunks.iter().collect(),
    );
    let only = |x: &HashSet<&Hash>, y: &HashSet<&Hash>| {
        let mut v: Vec<String> = x.difference(y).map(|h| h.to_string()).collect();
        v.sort();
        v
    };
    note("chunks", json!(only(&ca, &cb)), json!(only(&cb, &ca)));
    let calls = |r: &RunManifest| -> Vec<Value> {
        r.tool_calls
            .iter()
            .map(|c| json!({"tool": c.tool, "input": h(c.input), "output": h(c.output), "error": c.error}))
            .collect()
    };
    let (ta, tb) = (calls(a), calls(b));
    let first_call = ta
        .iter()
        .zip(&tb)
        .position(|(x, y)| x != y)
        .or((ta.len() != tb.len()).then_some(ta.len().min(tb.len())));
    if let Some(i) = first_call {
        note(
            "tool_calls",
            json!({"index": i, "call": ta.get(i)}),
            json!({"index": i, "call": tb.get(i)}),
        );
    }
    note("error", json!(a.error), json!(b.error));
    drop(note);

    let searched = |r: &RunManifest| {
        r.retrievals
            .iter()
            .filter_map(|q| view.record(db, *q))
            .map(|q| q.commit)
            .next_back()
    };
    let corpus = match (searched(a), searched(b)) {
        (Some(x), Some(y)) if x != y => json!({
            "a_commit": x.to_string(),
            "b_commit": y.to_string(),
            "documents_added": corpus_changes(db, &view.blobs, x, y)?,
        }),
        _ => Value::Null,
    };
    Ok(json!({
        "a": ra.hash.to_string(),
        "b": rb.hash.to_string(),
        "first_difference": fields.first().map(|f| f["field"].clone()),
        "differences": fields,
        "corpus": corpus,
    }))
}

// ---------- datasets and fixtures ----------

/// `{name, <filters>}` -> a fixed list of the runs matching now.
pub fn dataset_create(engine: &Engine, head: &str, author: &str, v: &Value) -> Result<Value> {
    let db = engine.db();
    let name = opt_str(v, "name")?
        .filter(|n| !n.is_empty())
        .ok_or_else(|| anyhow!("bad request: missing 'name'"))?;
    let view = View::open(db, head, v)?;
    let commit = view
        .commit
        .ok_or_else(|| anyhow!("bad request: head '{head}' has no commits"))?;
    let (rows, ..) = collect(engine, &view, &Filter::parse(v)?)?;
    let mut filter = v.clone();
    if let Some(o) = filter.as_object_mut() {
        o.remove("name");
        o.remove("head");
    }
    let dataset = DatasetManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        dataset: name.clone(),
        commit,
        runs: rows.iter().map(|r| r.hash).collect(),
        filter: Some(filter.to_string()),
        created_at: crate::clock::now_unix()?,
    };
    let hash = db.manifest_store.put_manifest(&dataset)?;
    let made = engine.commit(head, author, &format!("dataset {name}"), vec![hash])?;
    Ok(json!({
        "dataset": hash.to_string(),
        "name": name,
        "runs": dataset.runs.len(),
        "commit": made.to_string(),
    }))
}

/// `{}` -> every dataset on the head; `{dataset}` -> its runs.
pub fn datasets(engine: &Engine, head: &str, v: &Value) -> Result<Value> {
    let db = engine.db();
    let view = View::open(db, head, v)?;
    // A dataset of runs this head cannot read is another tenant's.
    let readable = |d: &DatasetManifest| d.runs.iter().all(|r| lone(engine, &view, *r).is_ok());
    if let Some(hash) = opt_hash(v, "dataset")? {
        view.require(db, hash)?;
        let d: DatasetManifest = db.manifest_store.get_manifest(hash)?;
        if !readable(&d) {
            bail!("not found: {hash} is not on this head");
        }
        return Ok(json!({
            "dataset": hash.to_string(),
            "name": d.dataset,
            "commit": d.commit.to_string(),
            "filter": d.filter,
            "created_at": d.created_at,
            "runs": d.runs.iter().map(|h| h.to_string()).collect::<Vec<_>>(),
        }));
    }
    let mut out = Vec::new();
    for seq in 0..view.len(db, DATASETS)? {
        let (hash, at) = view.at(db, DATASETS, seq)?;
        let d: DatasetManifest = db.manifest_store.get_manifest(hash)?;
        if !readable(&d) {
            continue;
        }
        out.push(json!({
            "dataset": hash.to_string(),
            "name": d.dataset,
            "runs": d.runs.len(),
            "recorded_at": at,
        }));
    }
    Ok(json!({"head": head, "datasets": out}))
}

/// `{run}` -> the run as a test case: what went in, each tool's recorded
/// answer to serve as a mock, and what came out.
pub fn fixture(engine: &Engine, head: &str, v: &Value) -> Result<Value> {
    let db = engine.db();
    let view = View::open(db, head, &Value::Null)?;
    let hash = opt_hash(v, "run")?.ok_or_else(|| anyhow!("bad request: missing 'run'"))?;
    let row = lone(engine, &view, hash)?;
    let run = &row.info.run;
    // A hash named many times is returned each time.
    let sent = std::cell::Cell::new(0usize);
    let text = |h: Hash| -> Value {
        match own(&view.blobs, h) {
            Some(b) => {
                sent.set(sent.get().saturating_add(b.len()));
                match sent.get() > FIXTURE_CAP {
                    true => Value::Null,
                    false => json!(String::from_utf8_lossy(&b)),
                }
            }
            None => Value::Null,
        }
    };
    let out = json!({
        "run": hash.to_string(),
        "model": run.model,
        "input": {
            "system_prompt": run.system_prompt.map_or(Value::Null, text),
            "prompt": text(run.prompt),
            "tools": run.tools.map_or(Value::Null, text),
            "inputs": run.inputs.iter().map(|h| text(*h)).collect::<Vec<_>>(),
        },
        "tool_mocks": run.tool_calls.iter().map(|c| json!({
            "tool": c.tool,
            "input": c.input.map_or(Value::Null, text),
            "output": c.output.map_or(Value::Null, text),
            "error": c.error,
        })).collect::<Vec<_>>(),
        "recorded_output": run.outputs.iter().map(|h| text(*h)).collect::<Vec<_>>(),
        "flags": row.flags(),
        "labels": view.labels(db, hash)?,
    });
    if sent.get() > FIXTURE_CAP {
        bail!(
            "bad request: the run's content is larger than {} MiB",
            FIXTURE_CAP >> 20
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn engine(tmp: &TempDir) -> Engine {
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        Engine::open(&root).unwrap()
    }

    fn write(e: &Engine, v: Value) -> Hash {
        let run = build(e.db(), "main", &v, 100).unwrap();
        record(e, "main", "t", "run", &[run], false).unwrap().0[0]
    }

    #[test]
    fn a_run_put_holds_the_erase_lock_until_its_commit() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let v = json!({"model": "m", "prompt": "summarise the notes"});
        let write = || {
            let (_, commit) = put(&e, "main", "t", &v, 1).unwrap();
            assert!(commit.is_some());
        };
        assert!(crate::erasure::held_until_commit(&e.db().root, write));
    }

    #[test]
    fn a_lesson_holds_the_erase_lock_until_its_commit() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let run = write(&e, json!({"model": "m", "prompt": "what went wrong"}));
        let v = json!({"text": "check the logs first", "runs": [run.to_string()]});
        let write = || {
            lesson(&e, "main", "t", None, &v).unwrap();
        };
        assert!(crate::erasure::held_until_commit(&e.db().root, write));
    }

    #[test]
    fn a_query_over_more_runs_than_the_cache_cap_keeps_them_cached() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let fill = |head: &str| -> Vec<Hash> {
            let step = |i| {
                let v = json!({"kind": "prompt", "prompt": format!("{head} {i}")});
                let run = build(e.db(), head, &v, 100).unwrap();
                record(&e, head, "t", "run", &[run], false).unwrap().0[0]
            };
            (0..5 * INFO_CACHE_CAP).map(step).collect()
        };
        let cached = |runs: &[Hash]| {
            let cache = e.run_cache().read().unwrap();
            runs.iter().filter(|h| cache.runs.contains_key(h)).count()
        };
        let (main, other) = (fill("main"), fill("other"));
        list(&e, "main", &json!({})).unwrap();
        assert_eq!(cached(&main), main.len());

        // Over the cap, the runs no query holds make room.
        list(&e, "other", &json!({})).unwrap();
        assert_eq!((cached(&other), cached(&main)), (other.len(), 0));
    }

    #[test]
    fn lists_windows_and_buckets_go_by_when_a_step_happened() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        // Committed out of time order, as old sessions imported late are.
        let step = |name: &str, at: u64| {
            let v = json!({"kind": "prompt", "prompt": name, "trace_id": "t", "started_at": at});
            write(&e, v).to_string()
        };
        let (c, a, b1, b2) = (
            step("c", 7200),
            step("a", 100),
            step("b1", 3700),
            step("b2", 3700),
        );
        // Dated after it was recorded: it counts at the time of its record.
        let late = step("late", u64::MAX);
        let page = |v: Value| -> (Vec<String>, Value) {
            let out = list(&e, "main", &v).unwrap();
            let runs = out["runs"].as_array().unwrap();
            let last = runs.last().map_or(Value::Null, |r| r["seq"].clone());
            let hashes = runs.iter().map(|r| r["run"].as_str().unwrap().to_string());
            (hashes.collect(), last)
        };
        let only = |v: Value| page(v).0;
        let by_time = [&a, &b1, &b2, &c, &late].map(String::clone);

        // Equal times keep the order they were committed in.
        assert_eq!(only(json!({"order": "asc"})), by_time);
        let mut newest_first = by_time.to_vec();
        newest_first.reverse();
        assert_eq!(only(json!({})), newest_first);

        assert_eq!(only(json!({"to": 100})), [a.as_str()]);
        assert_eq!(
            only(json!({"from": 3700, "to": 3700})),
            [b2.as_str(), b1.as_str()]
        );
        assert_eq!(only(json!({"from": 3701, "to": 7200})), [c.as_str()]);
        assert_eq!(only(json!({"from": 7201})), [late.as_str()]);
        assert_eq!(only(json!({"from": u64::MAX})), [""; 0]);

        // Pages follow the same order and return every run once.
        for order in ["asc", "desc"] {
            let (mut seen, mut after) = page(json!({"order": order, "limit": 2}));
            while !after.is_null() {
                let (more, last) = page(json!({"order": order, "limit": 2, "after": after}));
                seen.extend(more);
                after = last;
            }
            let want = match order {
                "asc" => by_time.to_vec(),
                _ => newest_first.clone(),
            };
            assert_eq!(seen, want);
        }
        let stray = list(&e, "main", &json!({"to": 100, "after": 0})).unwrap_err();
        assert!(stray.to_string().starts_with("bad request"), "{stray}");

        let hourly = stats(&e, "main", &json!({"bucket": 3600, "to": 7200})).unwrap();
        let buckets: Vec<(u64, u64)> = hourly["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| (g["bucket"].as_u64().unwrap(), g["runs"].as_u64().unwrap()))
            .collect();
        assert_eq!(buckets, [(0, 1), (3600, 2), (7200, 1)]);
        let quiet = json!({"from": 0, "to": 10_000, "expect_every": 3000});
        assert_eq!(
            stats(&e, "main", &quiet).unwrap()["gaps"],
            json!([{"from": 100, "to": 3700}, {"from": 3700, "to": 7200}])
        );

        let exported = export(&e, "main", &json!({})).unwrap();
        let lines: Vec<Value> = String::from_utf8(exported)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let exported: Vec<&str> = lines.iter().map(|l| l["run"].as_str().unwrap()).collect();
        assert_eq!(exported, by_time);

        // A repeat outside the window is not counted against a run inside it.
        let call = |at: u64| {
            let calls = json!([{"tool": "lookup", "input": "x", "output": "y"}]);
            write(
                &e,
                json!({"kind": "tool", "trace_id": "r", "started_at": at, "tool_calls": calls}),
            );
        };
        call(50);
        call(9000);
        let flags = |v: Value| list(&e, "main", &v).unwrap()["runs"][0]["flags"].clone();
        assert_eq!(flags(json!({"trace": "r", "to": 60})), json!([]));
        assert_eq!(flags(json!({"trace": "r"})), json!(["repeated_call"]));

        // A trace keeps the order its records were committed in.
        let trace = show(&e, "main", &json!({"trace": "t"})).unwrap();
        let shown: Vec<&str> = trace["runs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["run"].as_str().unwrap())
            .collect();
        assert_eq!(shown, [&c, &a, &b1, &b2, &late]);
    }

    #[test]
    fn runs_are_numbered_filtered_counted_and_compared() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let good = write(
            &e,
            json!({
                "model": "m1", "prompt": "refund order 7", "agent_id": "support", "trace_id": "t1",
                "output": "refunded",
                "tool_calls": [{"tool": "lookup", "input": {"order": 7}, "output": "found", "duration_ms": 40}],
                "usage": {"input_tokens": 100, "output_tokens": 20, "cost_micros": 900},
            }),
        );
        let bad = write(
            &e,
            json!({
                "model": "m2", "prompt": "refund order 9", "agent_id": "support", "trace_id": "t2",
                "tool_calls": [
                    {"tool": "lookup", "input": {"order": 9}, "error": "timeout"},
                    {"tool": "lookup", "input": {"order": 9}},
                    {"tool": "refund", "input": "9", "output": "ok"},
                ],
                "usage": {"input_tokens": 5000, "output_tokens": 0},
            }),
        );
        // The same call again in another record of the same trace.
        write(
            &e,
            json!({"kind": "tool", "trace_id": "t1",
                   "tool_calls": [{"tool": "lookup", "input": {"order": 7}, "output": "found"}]}),
        );
        label(
            &e,
            "main",
            Some("key:qa"),
            &json!({"run": bad.to_string(), "label": "wrong_answer"}),
        )
        .unwrap();

        let all = list(&e, "main", &json!({"order": "asc"})).unwrap();
        assert_eq!(all["covered"]["runs_at_commit"], 3);
        assert_eq!(all["covered"]["to_seq"], 3);
        let seqs: Vec<u64> = all["runs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["seq"].as_u64().unwrap())
            .collect();
        assert_eq!(seqs, [0, 1, 2]);
        assert_eq!(
            all["runs"][1]["flags"],
            json!(["tool_error", "no_result", "repeated_call"])
        );
        assert_eq!(all["runs"][1]["labels"], json!(["wrong_answer"]));
        // Repeats across records of one trace are found too.
        assert_eq!(all["runs"][0]["flags"], json!(["repeated_call"]));

        let only = |v: Value| -> Vec<String> {
            list(&e, "main", &v).unwrap()["runs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["run"].as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(only(json!({"status": "error"})), [bad.to_string()]);
        assert_eq!(only(json!({"error": "timeout"})), [bad.to_string()]);
        assert_eq!(only(json!({"flag": "no_result"})), [bad.to_string()]);
        assert_eq!(only(json!({"label": "wrong_answer"})), [bad.to_string()]);
        assert_eq!(only(json!({"text": "ORDER 7 refund"})), [good.to_string()]);
        assert_eq!(only(json!({"trace": "t1"})).len(), 2);
        assert_eq!(only(json!({"tool": "refund", "model": "m1"})).len(), 0);
        assert_eq!(only(json!({"to": 1})).len(), 0);
        assert_eq!(only(json!({"from": 1, "limit": 2})).len(), 2);

        let by_tool = stats(&e, "main", &json!({"group_by": "tool"})).unwrap();
        let lookup = &by_tool["groups"][0];
        assert_eq!(
            (
                &lookup["key"],
                &lookup["tool_calls"],
                &lookup["tool_errors"]
            ),
            (&json!("lookup"), &json!(4), &json!(1))
        );
        assert_eq!(by_tool["totals"]["cost_micros"], 900);
        let hourly = stats(&e, "main", &json!({"bucket": 3600, "status": "error"})).unwrap();
        assert_eq!(hourly["groups"][0]["runs"], 1);
        assert_eq!(hourly["groups"][0]["bucket"].as_u64().unwrap() % 3600, 0);
        assert_eq!(by_tool["repeated_calls"], 2);
        assert_eq!(by_tool["outliers"][0]["run"], bad.to_string());

        let d = diff(
            &e,
            "main",
            &json!({"a": good.to_string(), "b": bad.to_string()}),
        )
        .unwrap();
        assert_eq!(d["first_difference"], "model");
        assert!(
            d["differences"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["field"] == "tool_calls")
        );

        let shown = show(&e, "main", &json!({"run": good.to_string()})).unwrap();
        assert_eq!(shown["tool_calls"][0]["output"]["text"], "found");
        assert_eq!(shown["outputs"][0]["text"], "refunded");
        let trace = show(&e, "main", &json!({"trace": "t1"})).unwrap();
        assert_eq!(trace["covered"]["runs_at_commit"], 2);

        let lines = export(&e, "main", &json!({})).unwrap();
        assert_eq!(lines.iter().filter(|b| **b == b'\n').count(), 3);

        let made = dataset_create(
            &e,
            "main",
            "t",
            &json!({"name": "failures", "status": "error"}),
        )
        .unwrap();
        assert_eq!(made["runs"], 1);
        let listed = datasets(&e, "main", &json!({})).unwrap();
        assert_eq!(listed["datasets"][0]["name"], "failures");
        let fx = fixture(&e, "main", &json!({"run": bad.to_string()})).unwrap();
        assert_eq!(fx["tool_mocks"][2]["output"], "ok");

        assert!(show(&e, "main", &json!({"run": Hash([9; 32]).to_string()})).is_err());
        // Labels go on runs only.
        let dataset = made["dataset"].as_str().unwrap();
        assert!(label(&e, "main", None, &json!({"run": dataset, "label": "x"})).is_err());

        // Nothing the history reads is garbage.
        crate::gc::collect(e.db(), true, std::time::Duration::ZERO).unwrap();
        let after = show(&e, "main", &json!({"run": bad.to_string()})).unwrap();
        assert_eq!(after["tool_calls"][2]["output"]["text"], "ok");
        assert_eq!(after["labels"], json!(["wrong_answer"]));
    }

    #[test]
    fn erasing_a_subject_removes_its_tool_calls() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let run = write(
            &e,
            json!({"model": "m", "prompt": "p", "subject": "alice",
                   "tool_calls": [{"tool": "crm", "input": "alice@example.com", "output": "vip"}]}),
        );
        let opts = crate::erasure::EraseOptions {
            reason: "request",
            requested_by: None,
            signer: None,
        };
        crate::erasure::erase_subject(&e, "alice", opts).unwrap();
        let shown = show(&e, "main", &json!({"run": run.to_string()})).unwrap();
        assert!(shown["tool_calls"][0]["input"]["text"].is_null());
        assert!(shown["tool_calls"][0]["output"]["text"].is_null());
        assert_eq!(
            list(&e, "main", &json!({"text": "vip"})).unwrap()["matched"],
            0
        );
    }

    #[test]
    fn a_past_commit_answers_as_it_stood() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let v = json!({"model": "m", "prompt": "one"});
        let run = build(e.db(), "main", &v, 1).unwrap();
        let (_, first) = record(&e, "main", "t", "m", &[run], false).unwrap();
        write(&e, json!({"model": "m", "prompt": "two"}));

        let then = list(&e, "main", &json!({"commit": first.unwrap().to_string()})).unwrap();
        assert_eq!(then["covered"]["runs_at_commit"], 1);
        assert_eq!(
            list(&e, "main", &json!({})).unwrap()["covered"]["runs_at_commit"],
            2
        );
        let elsewhere = Hash([7; 32]).to_string();
        assert!(list(&e, "main", &json!({"commit": elsewhere})).is_err());
    }

    #[test]
    fn a_run_committed_twice_is_listed_once() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let run = build(e.db(), "main", &json!({"model": "m", "prompt": "p"}), 5).unwrap();
        let (hashes, _) = record(&e, "main", "t", "m", std::slice::from_ref(&run), false).unwrap();
        record(&e, "main", "t", "m", &[run], false).unwrap();
        e.commit("main", "t", "again", vec![hashes[0], hashes[0]])
            .unwrap();
        assert_eq!(
            list(&e, "main", &json!({})).unwrap()["covered"]["runs_at_commit"],
            1
        );
    }

    #[test]
    fn another_tenants_run_and_content_stay_unreadable() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let secret = e
            .db()
            .blob_store
            .for_head("acme/a")
            .put(b"acme secret")
            .unwrap();
        let v = json!({"model": "m", "prompt": "acme prompt"});
        let run = build(e.db(), "acme/a", &v, 1).unwrap();
        let acme_run = record(&e, "acme/a", "t", "m", &[run], false).unwrap().0[0];

        // Naming acme's blob in a run of one's own shows nothing of it.
        let v = json!({"model": "m", "prompt": "mine", "inputs": [secret.to_string()]});
        let run = build(e.db(), "rival/a", &v, 1).unwrap();
        let mine = record(&e, "rival/a", "t", "m", &[run], false).unwrap().0[0];
        let shown = show(&e, "rival/a", &json!({"run": mine.to_string()})).unwrap();
        assert!(shown["inputs"][0]["text"].is_null(), "{shown}");
        assert_eq!(
            list(&e, "rival/a", &json!({"text": "secret"})).unwrap()["matched"],
            0
        );

        // Acme's run cannot be committed onto one's own head, listed or shown.
        e.commit("rival/a", "t", "steal", vec![acme_run])
            .unwrap_err();
        assert_eq!(
            list(&e, "rival/a", &json!({})).unwrap()["covered"]["runs_at_commit"],
            1
        );
        assert!(show(&e, "rival/a", &json!({"run": acme_run.to_string()})).is_err());
        assert!(show(&e, "acme/a", &json!({"run": acme_run.to_string()})).is_ok());

        // Nor can acme's datasets, the empty one included.
        let set = |v: Value| -> Hash {
            let made = dataset_create(&e, "acme/a", "t", &v).unwrap();
            made["dataset"].as_str().unwrap().parse().unwrap()
        };
        let full = set(json!({"name": "acme set"}));
        let empty = set(json!({"name": "acme plans", "label": "none"}));
        for stolen in [full, empty] {
            e.commit("rival/a", "t", "steal", vec![stolen]).unwrap_err();
            let named = json!({"dataset": stolen.to_string()});
            let err = datasets(&e, "rival/a", &named).unwrap_err();
            assert!(!err.to_string().contains(&acme_run.to_string()), "{err}");
        }
        let listed = datasets(&e, "rival/a", &json!({})).unwrap();
        assert_eq!(listed["datasets"], json!([]));
        let kept = datasets(&e, "acme/a", &json!({})).unwrap();
        assert_eq!(kept["datasets"][0]["name"], "acme set");
        assert_eq!(kept["datasets"][1]["name"], "acme plans");
    }

    #[test]
    fn an_erased_run_stays_with_the_head_that_wrote_it() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let v =
            json!({"model": "m", "prompt": "acme prompt", "subject": "alice", "agent_id": "bot"});
        let run = build(e.db(), "acme/a", &v, 1).unwrap();
        let acme_run = record(&e, "acme/a", "t", "m", &[run], false).unwrap().0[0];
        let mine = build(
            e.db(),
            "rival/a",
            &json!({"model": "m", "prompt": "mine"}),
            1,
        )
        .unwrap();
        record(&e, "rival/a", "t", "m", &[mine], false).unwrap();
        let opts = crate::erasure::EraseOptions {
            reason: "request",
            requested_by: None,
            signer: None,
        };
        crate::erasure::erase_subject(&e, "alice", opts).unwrap();

        // With its content gone the run no longer shows whose it was.
        let named = json!({"run": acme_run.to_string()});
        e.commit("rival/a", "t", "steal", vec![acme_run])
            .unwrap_err();
        assert!(show(&e, "rival/a", &named).is_err());
        assert!(
            label(
                &e,
                "rival/a",
                None,
                &json!({"run": acme_run.to_string(), "label": "x"})
            )
            .is_err()
        );
        let listed = list(&e, "rival/a", &json!({})).unwrap();
        assert_eq!(listed["covered"]["runs_at_commit"], 1);

        // Its own head keeps the record, and can commit it again.
        assert_eq!(show(&e, "acme/a", &named).unwrap()["agent_id"], "bot");
        e.commit("acme/a", "t", "again", vec![acme_run]).unwrap();
        let listed = list(&e, "acme/a", &json!({})).unwrap();
        assert_eq!(listed["covered"]["runs_at_commit"], 1);
    }

    #[test]
    fn a_run_numbered_by_an_unfinished_commit_is_kept_and_erasable() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let db = e.db();
        write(&e, json!({"model": "m", "prompt": "first"}));
        // A commit that wrote the state ref and died before the head ref.
        let v = json!({"model": "m", "prompt": "orphan", "subject": "alice"});
        let orphan = db
            .manifest_store
            .put_manifest(&build(db, "main", &v, 1).unwrap())
            .unwrap();
        let staged = db.refs.state_get("main").unwrap();
        let (at, len) = Database::log_proof_keys(RUNS, 1);
        let index = crate::db::manifest_index_key(orphan);
        let pairs: [(&[u8], &[u8]); 3] = [
            (&index, &[]),
            (&at, &entry(orphan, 100)),
            (&len, &2u64.to_be_bytes()),
        ];
        let root = db
            .state_store
            .for_head("main")
            .set_many(staged.unwrap(), &pairs)
            .unwrap();
        assert!(db.refs.state_compare_and_set("main", staged, root).unwrap());
        write(&e, json!({"model": "m", "prompt": "third"}));

        crate::gc::collect(db, true, std::time::Duration::ZERO).unwrap();
        let fresh = Engine::open(tmp.path().join("db")).unwrap();
        assert_eq!(list(&fresh, "main", &json!({})).unwrap()["matched"], 3);

        let opts = crate::erasure::EraseOptions {
            reason: "request",
            requested_by: None,
            signer: None,
        };
        crate::erasure::erase_subject(&fresh, "alice", opts).unwrap();
        let shown = show(&fresh, "main", &json!({"run": orphan.to_string()})).unwrap();
        assert!(shown["prompt"]["text"].is_null(), "{shown}");
    }

    #[test]
    fn a_trace_id_is_printable_or_absent() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let v = json!({"model": "m", "prompt": "p", "trace_id": "a\u{1b}[2Kb"});
        assert!(build(e.db(), "main", &v, 1).is_err());
        let v = json!({"model": "m", "prompt": "p", "trace_id": ""});
        assert_eq!(build(e.db(), "main", &v, 1).unwrap().trace_id, None);
    }

    #[test]
    fn a_null_prompt_is_an_empty_prompt() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let run = write(&e, json!({"model": "m", "prompt": null}));
        let shown = show(&e, "main", &json!({"run": run.to_string()})).unwrap();
        assert_eq!(shown["prompt"]["text"], "");
    }

    #[test]
    fn a_label_given_twice_counts_its_run_once() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let run = write(&e, json!({"model": "m", "prompt": "p"}));
        for by in ["ann", "bo"] {
            let v = json!({"run": run.to_string(), "label": "wrong", "note": by});
            label(&e, "main", Some(by), &v).unwrap();
        }
        let s = stats(&e, "main", &json!({"group_by": "label"})).unwrap();
        assert_eq!(s["groups"][0]["runs"], 1, "{s}");
        let listed = list(&e, "main", &json!({})).unwrap();
        assert_eq!(listed["runs"][0]["labels"], json!(["wrong"]));
    }

    #[test]
    fn huge_counts_do_not_break_stats() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        for _ in 0..2 {
            write(
                &e,
                json!({"model": "m", "prompt": "p", "duration_ms": u64::MAX,
                    "tool_calls": [{"tool": "t", "duration_ms": u64::MAX}],
                    "usage": {"input_tokens": u64::MAX, "output_tokens": u64::MAX,
                        "cached_tokens": u64::MAX, "cost_micros": u64::MAX}}),
            );
            write(
                &e,
                json!({"model": "m", "prompt": "q", "duration_ms": u64::MAX,
                "tool_calls": [{"tool": "t", "duration_ms": u64::MAX}],
                "usage": {"input_tokens": u64::MAX, "output_tokens": u64::MAX,
                    "cached_tokens": u64::MAX, "cost_micros": u64::MAX}}),
            );
        }
        let s = stats(&e, "main", &json!({"group_by": "tool"})).unwrap();
        assert_eq!(s["totals"]["input_tokens"], u64::MAX);
        assert_eq!(s["groups"][0]["duration_ms"], u64::MAX);
    }

    #[test]
    fn a_run_names_a_bounded_number_of_hashes() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let h = e.db().blob_store.for_head("main").put(b"x").unwrap();
        let many = vec![h.to_string(); MAX_HASHES + 1];
        let v = json!({"model": "m", "prompt": "p", "inputs": many});
        assert!(build(e.db(), "main", &v, 1).is_err());
    }

    #[test]
    fn an_erasure_reaches_runs_already_read() {
        use crate::engine::{SearchFilter, SearchQuery};
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let alice = write(&e, json!({"model": "m", "prompt": "p", "subject": "alice"}));
        let v = json!({"text": "refunds over 500 need a manager", "runs": [alice.to_string()]});
        lesson(&e, "main", "t", None, &v).unwrap();
        let query = SearchQuery::Hybrid {
            text: Some("refunds manager"),
            embedding: None,
        };
        let found = e
            .search("main", None, query, 5, &SearchFilter::default(), None)
            .unwrap();
        let chunk = found.hits[0].chunk_hash.to_string();
        write(
            &e,
            json!({"model": "m", "prompt": "uses it", "retrievals": [found.record.to_string()]}),
        );
        let matched = || list(&e, "main", &json!({"chunk": chunk})).unwrap()["matched"].clone();
        assert_eq!(matched(), 1);
        let opts = crate::erasure::EraseOptions {
            reason: "request",
            requested_by: None,
            signer: None,
        };
        crate::erasure::erase_subject(&e, "alice", opts).unwrap();
        e.sync_erasure().unwrap();
        assert_eq!(matched(), 0);
    }

    #[test]
    fn a_lesson_is_searchable_and_erased_with_its_subject() {
        use crate::engine::{SearchFilter, SearchQuery};
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let alice = write(&e, json!({"model": "m", "prompt": "p", "subject": "alice"}));
        let bob = write(&e, json!({"model": "m", "prompt": "q", "subject": "bob"}));
        let both = json!({"text": "x", "runs": [alice.to_string(), bob.to_string()]});
        assert!(lesson(&e, "main", "t", None, &both).is_err());

        let v = json!({"text": "refunds over 500 need a manager", "runs": [alice.to_string()]});
        assert_eq!(
            lesson(&e, "main", "t", None, &v).unwrap()["subject"],
            "alice"
        );
        let find = || {
            let query = SearchQuery::Hybrid {
                text: Some("refunds manager"),
                embedding: None,
            };
            let filter = SearchFilter {
                doc_type: Some("lesson".into()),
                ..Default::default()
            };
            e.search("main", None, query, 5, &filter, None)
                .unwrap()
                .hits
                .len()
        };
        assert_eq!(find(), 1);
        let opts = crate::erasure::EraseOptions {
            reason: "request",
            requested_by: None,
            signer: None,
        };
        crate::erasure::erase_subject(&e, "alice", opts).unwrap();
        assert_eq!(find(), 0);
    }

    #[test]
    fn a_resent_import_adds_nothing() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let run = build(e.db(), "main", &json!({"model": "m", "prompt": "p"}), 5).unwrap();
        let (_, first) = record(&e, "main", "t", "m", std::slice::from_ref(&run), true).unwrap();
        let (_, again) = record(&e, "main", "t", "m", &[run], true).unwrap();
        assert!(first.is_some() && again.is_none());
        assert_eq!(
            list(&e, "main", &json!({})).unwrap()["covered"]["runs_at_commit"],
            1
        );
    }
}
