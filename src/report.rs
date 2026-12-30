//! A trace as one HTML file that reads as a timeline and checks offline.
//! The file embeds its record: the commit, a state proof of the trace's
//! length and of every entry, each run's bytes and the content included. The
//! visible page is rebuilt from that record on verify, so it cannot say more
//! than the record does.

use std::collections::BTreeMap;

use anyhow::{Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};

use crate::canonical::{from_cbor, to_cbor};
use crate::commit::{COMMIT_TAG, Commit, CommitVerifier};
use crate::db::Database;
use crate::hash::{Hash, hash_blob, hash_typed};
use crate::manifest::{MANIFEST_TAG, RunManifest};
use crate::runs::{parse_entry, trace_list};
use crate::signing::MlDsaVerifier;
use crate::state::{StateOutcome, StateProof};

const FORMAT: &str = "neleus-report/1";
const OPEN: &str = "<script type=\"application/json\" id=\"record\">";
const CLOSE: &str = "</script>";
// A hash named many times is shown each time, so the page can outgrow the file.
const PAGE_CAP: usize = if cfg!(test) { 1 << 20 } else { 256 << 20 };

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    recorded_at: u64,
    run: String,
    /// The run's stored bytes.
    manifest: String,
    proof: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    format: String,
    trace: String,
    commit: String,
    commit_bytes: String,
    /// State proof of the trace's length at the commit.
    length_proof: String,
    entries: Vec<Entry>,
    /// Stored bytes of each included blob, by hash.
    blobs: BTreeMap<String, String>,
}

pub struct Checked {
    pub trace: String,
    pub commit: Hash,
    pub runs: usize,
    pub signed: bool,
    pub content_included: usize,
    pub content_withheld: usize,
}

fn content(run: &RunManifest) -> Vec<Hash> {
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

/// Every run of `trace` on `head` as of its newest commit. `withhold` leaves
/// out named blobs; `no_content` leaves out all of them.
pub fn build(
    db: &Database,
    head: &str,
    trace: &str,
    no_content: bool,
    withhold: &[Hash],
) -> Result<Report> {
    let tip = db
        .refs
        .head_get(head)?
        .ok_or_else(|| anyhow!("head '{head}' has no commits"))?;
    let commit_bytes = db.commit_store.raw_commit_bytes(tip)?;
    let root = db.commit_store.get_commit(tip)?.state_root;
    let list = trace_list(trace);
    let n = db.log_len(root, &list)?;
    if n == 0 {
        bail!("not found: head '{head}' holds no run of trace '{trace}'");
    }
    let prove = |key: &[u8]| -> Result<String> {
        Ok(B64.encode(to_cbor(&db.state_store.proof(root, key)?)?))
    };
    let mut entries = Vec::new();
    let mut blobs = BTreeMap::new();
    let own = db.blob_store.for_head(head);
    for seq in 0..n {
        let (key, _) = Database::log_proof_keys(&list, seq);
        let value = db
            .log_get(root, &list, seq)?
            .ok_or_else(|| anyhow!("trace '{trace}' is missing entry {seq}"))?;
        let (run, recorded_at) = parse_entry(&value)?;
        let manifest = db.manifest_store.raw_manifest_bytes(run)?;
        if !no_content {
            for blob in content(&from_cbor(&manifest)?) {
                // Erased content, and content of another namespace, is absent.
                if !withhold.contains(&blob)
                    && !blobs.contains_key(&blob.to_string())
                    && let Ok(payload) = own.get_payload(blob)
                    && own.owns(&payload)
                {
                    blobs.insert(blob.to_string(), B64.encode(payload));
                }
            }
        }
        entries.push(Entry {
            recorded_at,
            run: run.to_string(),
            manifest: B64.encode(manifest),
            proof: prove(&key)?,
        });
    }
    Ok(Report {
        format: FORMAT.into(),
        trace: trace.into(),
        commit: tip.to_string(),
        commit_bytes: B64.encode(commit_bytes),
        length_proof: prove(&Database::log_proof_keys(&list, 0).1)?,
        entries,
        blobs,
    })
}

fn b64(field: &str, s: &str) -> Result<Vec<u8>> {
    B64.decode(s).map_err(|_| anyhow!("{field} is not base64"))
}

fn proved(proof: &str, root: Hash, key: &[u8], value: &[u8], what: &str) -> Result<()> {
    let proof: StateProof = from_cbor(&b64(what, proof)?)?;
    if proof.outcome != StateOutcome::Found(hash_blob(value)) || !proof.verify(root, key) {
        bail!("{what} is not in the commit's state");
    }
    Ok(())
}

fn runs_of(report: &Report) -> Result<Vec<(Hash, RunManifest)>> {
    report
        .entries
        .iter()
        .map(|e| {
            let run: Hash = e.run.parse()?;
            Ok((run, from_cbor(&b64("manifest", &e.manifest)?)?))
        })
        .collect()
}

/// Check a report against nothing but itself, and `public_key` when given.
pub fn verify(report: &Report, public_key: Option<&str>) -> Result<Checked> {
    if report.format != FORMAT {
        bail!("unsupported report format '{}'", report.format);
    }
    let commit_hash: Hash = report.commit.parse()?;
    let commit_bytes = b64("commit_bytes", &report.commit_bytes)?;
    if hash_typed(COMMIT_TAG, &commit_bytes) != commit_hash {
        bail!("commit bytes do not hash to {commit_hash}");
    }
    let commit: Commit = from_cbor(&commit_bytes)?;
    // The signature covers the decoded commit, the id covers the bytes.
    if to_cbor(&commit)? != commit_bytes {
        bail!("commit bytes are not in canonical form");
    }
    let signed = commit.signature.is_some();
    match public_key {
        Some(key) => {
            let expected = commit.unsigned_payload_hash()?;
            if !signed || commit.payload_hash != Some(expected) {
                bail!("commit {commit_hash} is not signed");
            }
            MlDsaVerifier::from_public_hex(key)?
                .verify(commit_hash, &commit, expected)
                .map_err(|e| anyhow!("commit {commit_hash}: {e}"))?;
        }
        None => {
            crate::signing::verify_commit_signature(&commit)?;
        }
    }

    let list = trace_list(&report.trace);
    let n = report.entries.len() as u64;
    proved(
        &report.length_proof,
        commit.state_root,
        &Database::log_proof_keys(&list, 0).1,
        &n.to_be_bytes(),
        "the trace's length",
    )?;
    let runs = runs_of(report)?;
    let mut included = 0;
    let mut withheld = 0;
    let mut named = std::collections::BTreeSet::new();
    for (seq, (entry, (run, manifest))) in report.entries.iter().zip(&runs).enumerate() {
        let value = [run.0.as_slice(), &entry.recorded_at.to_be_bytes()].concat();
        let key = Database::log_proof_keys(&list, seq as u64).0;
        proved(&entry.proof, commit.state_root, &key, &value, "an entry")?;
        if hash_typed(MANIFEST_TAG, &b64("manifest", &entry.manifest)?) != *run {
            bail!("run {run} does not match its bytes");
        }
        if manifest.trace_id.as_deref() != Some(report.trace.as_str()) {
            bail!("run {run} belongs to another trace");
        }
        for blob in content(manifest) {
            match report.blobs.get(&blob.to_string()) {
                Some(payload) if hash_blob(&b64("blob", payload)?) == blob => included += 1,
                Some(_) => bail!("content {blob} does not match its hash"),
                None => withheld += 1,
            }
            named.insert(blob.to_string());
        }
    }
    if report.blobs.keys().any(|k| !named.contains(k)) {
        bail!("the file carries content no record names");
    }
    Ok(Checked {
        trace: report.trace.clone(),
        commit: commit_hash,
        runs: runs.len(),
        signed,
        content_included: included,
        content_withheld: withheld,
    })
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The file: a timeline for a reader and the record for a verifier.
pub fn html(report: &Report) -> Result<String> {
    let shown = std::cell::Cell::new(0usize);
    let text = |h: Hash| -> String {
        match report.blobs.get(&h.to_string()).map(|p| B64.decode(p)) {
            Some(Ok(payload)) if payload.len() >= crate::blob_store::SALT_LEN => {
                shown.set(shown.get().saturating_add(payload.len()));
                if shown.get() > PAGE_CAP {
                    return String::new();
                }
                esc(&String::from_utf8_lossy(
                    &payload[crate::blob_store::SALT_LEN..],
                ))
            }
            _ => format!("<i>not included ({h})</i>"),
        }
    };
    let mut body = String::new();
    for (i, (entry, (run, m))) in report.entries.iter().zip(runs_of(report)?).enumerate() {
        let what = match (&m.kind, m.model.is_empty()) {
            (Some(k), _) => esc(k),
            (None, false) => format!("model {}", esc(&m.model)),
            (None, true) => "run".into(),
        };
        body.push_str(&format!(
            "<section><h2>{}. {what}</h2><p class=meta>recorded at {} · run {run}{}{}</p>",
            i + 1,
            entry.recorded_at,
            m.agent_id
                .as_ref()
                .map(|a| format!(" · agent {}", esc(a)))
                .unwrap_or_default(),
            m.error
                .as_ref()
                .map(|e| format!(" · <b>failed: {}</b>", esc(e)))
                .unwrap_or_default(),
        ));
        if let Some(h) = m.system_prompt {
            body.push_str(&format!("<h3>System prompt</h3><pre>{}</pre>", text(h)));
        }
        if m.kind.is_none() || m.kind.as_deref() == Some("prompt") {
            body.push_str(&format!("<h3>Prompt</h3><pre>{}</pre>", text(m.prompt)));
        }
        for h in &m.inputs {
            body.push_str(&format!("<h3>Input</h3><pre>{}</pre>", text(*h)));
        }
        for c in &m.tool_calls {
            body.push_str(&format!(
                "<h3>Tool: {}{}</h3>",
                esc(&c.tool),
                c.error
                    .as_ref()
                    .map(|e| format!(" — <b>failed: {}</b>", esc(e)))
                    .unwrap_or_default()
            ));
            if let Some(h) = c.input {
                body.push_str(&format!("<pre>{}</pre>", text(h)));
            }
            match c.output {
                Some(h) => body.push_str(&format!("<pre class=out>{}</pre>", text(h))),
                None if c.error.is_none() => body.push_str("<p><b>No result recorded.</b></p>"),
                None => {}
            }
        }
        for h in &m.outputs {
            body.push_str(&format!("<h3>Output</h3><pre class=out>{}</pre>", text(*h)));
        }
        body.push_str("</section>");
    }
    if shown.get() > PAGE_CAP {
        bail!(
            "bad request: the report's content is larger than {} MiB",
            PAGE_CAP >> 20
        );
    }
    let record = serde_json::to_string(report)?.replace("</", "<\\/");
    Ok(format!(
        "<!doctype html><html lang=en><meta charset=utf-8><title>Trace {trace}</title>\
<style>body{{font:15px/1.5 system-ui,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#111}}\
pre{{background:#f4f4f5;padding:.6rem;white-space:pre-wrap;word-break:break-word;border-radius:4px}}\
pre.out{{background:#eef6ee}}section{{border-top:1px solid #ddd;margin-top:1.2rem}}\
.meta{{color:#555;font-size:13px;word-break:break-all}}h3{{font-size:14px;margin:.8rem 0 .2rem}}</style>\
<h1>Trace {trace}</h1>\
<p>{n} records as of commit <code>{commit}</code>. \
This page carries its own record. Check it with <code>neleus-verify --report &lt;this file&gt;</code>: \
it confirms these are all the records of the trace at that commit, unchanged. \
Whose database the commit belongs to is shown only by its signature. \
Nothing here shows the agent was right.</p>{body}{OPEN}{record}{CLOSE}</html>\n",
        trace = esc(&report.trace),
        commit = report.commit,
        n = report.entries.len(),
    ))
}

/// The record inside a report file; the page around it must be the one the
/// record renders to.
pub fn parse(file: &str) -> Result<Report> {
    let start = file
        .find(OPEN)
        .ok_or_else(|| anyhow!("no record in this file"))?
        + OPEN.len();
    let end = file[start..]
        .find(CLOSE)
        .ok_or_else(|| anyhow!("the record is cut short"))?;
    let report: Report = serde_json::from_str(&file[start..start + end])
        .map_err(|e| anyhow!("the record does not decode: {e}"))?;
    if html(&report)? != file {
        bail!("the page does not match its record");
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Engine;
    use serde_json::json;
    use tempfile::TempDir;

    #[test]
    fn a_report_checks_offline_and_rejects_edits() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let e = Engine::open(&root).unwrap();
        for (prompt, trace) in [
            ("delete the <prod> db", "t1"),
            ("other", "t2"),
            ("confirm", "t1"),
        ] {
            let v = json!({"model": "m", "prompt": prompt, "trace_id": trace,
                "tool_calls": [{"tool": "shell", "input": "rm -rf", "output": "done"}]});
            let run = crate::runs::build(e.db(), "main", &v, 1).unwrap();
            crate::runs::record(&e, "main", "t", "m", &[run], false).unwrap();
        }
        let report = build(e.db(), "main", "t1", false, &[]).unwrap();
        let file = html(&report).unwrap();
        assert!(file.contains("delete the &lt;prod&gt; db"));

        let checked = verify(&parse(&file).unwrap(), None).unwrap();
        assert_eq!((checked.runs, checked.content_withheld), (2, 0));

        // Changed words on the page, a dropped record, a changed record.
        assert!(parse(&file.replace("confirm", "decline")).is_err());
        let mut short = report.clone();
        short.entries.pop();
        assert!(verify(&short, None).is_err());
        let mut swapped = report.clone();
        swapped.entries.swap(0, 1);
        assert!(verify(&swapped, None).is_err());
        let mut edited = report.clone();
        let (hash, payload) = edited
            .blobs
            .iter()
            .next()
            .map(|(k, v)| (k.clone(), v.clone()))
            .unwrap();
        let mut bytes = B64.decode(payload).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        edited.blobs.insert(hash, B64.encode(bytes));
        assert!(verify(&edited, None).is_err());

        // Content left out is counted, not hidden.
        let bare = build(e.db(), "main", "t1", true, &[]).unwrap();
        let checked = verify(&parse(&html(&bare).unwrap()).unwrap(), None).unwrap();
        assert_eq!(checked.content_included, 0);
        assert!(checked.content_withheld > 0);
        assert!(build(e.db(), "main", "nope", false, &[]).is_err());

        // Bytes no record names, and a commit re-encoded under a new id.
        let mut padded = report.clone();
        padded.blobs.insert("junk".into(), "!!".into());
        assert!(verify(&padded, None).is_err());
        let mut renamed = report.clone();
        let mut bytes = B64.decode(&renamed.commit_bytes).unwrap();
        assert_eq!(bytes[0] & 0xe0, 0xa0, "a commit is a CBOR map");
        bytes[0] += 1;
        bytes.extend_from_slice(&[0x61, b'z', 0x00]);
        renamed.commit = hash_typed(COMMIT_TAG, &bytes).to_string();
        renamed.commit_bytes = B64.encode(bytes);
        let err = verify(&renamed, None).err().unwrap().to_string();
        assert!(err.contains("canonical"), "{err}");
    }

    #[test]
    fn a_page_has_a_size_limit() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let e = Engine::open(&root).unwrap();
        let big = e.db().blob_store.put(&vec![b'a'; 300 << 10]).unwrap();
        let v = json!({"model": "m", "prompt": "p", "trace_id": "t", "inputs": vec![big.to_string(); 5]});
        let run = crate::runs::build(e.db(), "main", &v, 1).unwrap();
        let out = crate::runs::record(&e, "main", "t", "m", &[run], false).unwrap();
        let err = html(&build(e.db(), "main", "t", false, &[]).unwrap()).unwrap_err();
        assert!(err.to_string().contains("larger than"), "{err}");
        let err =
            crate::runs::fixture(&e, "main", &json!({"run": out.0[0].to_string()})).unwrap_err();
        assert!(err.to_string().contains("larger than"), "{err}");
    }

    #[test]
    fn the_page_shows_every_piece_the_file_carries() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let e = Engine::open(&root).unwrap();
        let v = json!({"model": "m", "prompt": "p", "trace_id": "t",
            "system_prompt": "be terse", "messages": [{"role": "user", "content": "earlier turn"}]});
        let run = crate::runs::build(e.db(), "main", &v, 1).unwrap();
        crate::runs::record(&e, "main", "t", "m", &[run], false).unwrap();
        let file = html(&build(e.db(), "main", "t", false, &[]).unwrap()).unwrap();
        let page = &file[..file.find(OPEN).unwrap()];
        assert!(page.contains("be terse") && page.contains("earlier turn"));
    }
}
