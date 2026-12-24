//! Witnesses: an independent party fetches a head's latest checkpoint,
//! checks it extends the last one it cosigned (checkpoint log and record
//! log), and cosigns it. Verifiers then require a quorum of cosignatures on
//! a bundle's checkpoint, so a split view needs every witness in a quorum to lie.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use crate::audit::{BundleMeta, chain, is_last_in_own_log, log_after, pinned_record, record_leaf};
use crate::canonical::{from_cbor, to_cbor};
use crate::checkpoint::{
    CHECKPOINT_TAG, Checkpoint, CheckpointStore, checkpoint_leaf, verify_append_only,
};
use crate::db::Database;
use crate::hash::{Hash, hash_typed};
use crate::merkle::{
    ConsistencyProof, MerkleLeaf, MerkleProof, prove_consistency, prove_inclusion,
    verify_consistency,
};
use crate::signing::{MlDsaSigner, MlDsaVerifier};

const COSIGNATURE_TAG: &[u8] = b"cosignature:";
/// Witness keys kept per checkpoint.
const MAX_COSIGNATURES: usize = 32;

/// A head's latest checkpoint and the proofs that it extends an older one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Extension {
    #[serde(with = "serde_bytes")]
    pub checkpoint: Vec<u8>,
    /// The checkpoint's commit is the last leaf of its own log.
    pub inclusion: MerkleProof,
    /// Bytes of the record the checkpoint pins.
    #[serde(default, with = "serde_bytes")]
    pub pin: Option<Vec<u8>>,
    pub since: Option<Base>,
}

/// The checkpoint the witness cosigned last, and consistency from it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Base {
    #[serde(with = "serde_bytes")]
    pub checkpoint: Vec<u8>,
    #[serde(default, with = "serde_bytes")]
    pub pin: Option<Vec<u8>>,
    pub log_proof: ConsistencyProof,
    pub records_proof: Option<ConsistencyProof>,
}

/// A witness's signature on a checkpoint it checked, at the witness's time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cosignature {
    pub checkpoint: String,
    pub time: u64,
    /// Hex ML-DSA-65 public key of the witness.
    pub public_key: String,
    /// Hex signature over the cosignature payload.
    pub signature: String,
}

/// Prove `head`'s latest checkpoint extends checkpoint `since`. Never
/// creates one, so every witness cosigns the same checkpoint.
pub fn extend(db: &Database, head: &str, since: Option<Hash>) -> Result<(Hash, Extension)> {
    let hash = db
        .refs
        .checkpoint_get(head)?
        .ok_or_else(|| anyhow!("head '{head}' has no checkpoint for witnesses to cosign"))?;
    let bytes = db.object_store.get_typed_bytes(CHECKPOINT_TAG, hash)?;
    let cp: Checkpoint = from_cbor(&bytes)?;
    let n = usize::try_from(cp.sequence)? + 1;
    // A concurrent checkpoint may have extended the log; prove against ours.
    let leaves: Vec<MerkleLeaf> = CheckpointStore::new(db)
        .logged_commits(head)?
        .into_iter()
        .take(n)
        .map(checkpoint_leaf)
        .collect();
    let inclusion = prove_inclusion(&leaves, n - 1)
        .ok_or_else(|| anyhow!("checkpoint log of '{head}' shorter than {n}"))?;
    let pin_bytes = |cp: &Checkpoint| {
        cp.query_tip
            .map(|t| db.manifest_store.raw_manifest_bytes(t))
            .transpose()
    };
    let since = match since {
        None => None,
        Some(a) => {
            let base = db.object_store.get_typed_bytes(CHECKPOINT_TAG, a)?;
            let acp: Checkpoint = from_cbor(&base)?;
            let old = usize::try_from(acp.sequence)? + 1;
            if acp.head != head || old > n {
                bail!("bad request: checkpoint {a} is not in head '{head}''s log");
            }
            let log_proof = prove_consistency(&leaves, old)
                .ok_or_else(|| anyhow!("cannot prove checkpoint log {old} is a prefix of {n}"))?;
            let records_proof = match (pin_count(db, &acp)?, pin_count(db, &cp)?) {
                (Some(a), Some(b)) if a < b => {
                    let mut records = chain(db, head)?;
                    records.reverse();
                    let leaves: Vec<MerkleLeaf> = records
                        .iter()
                        .take(b)
                        .map(|(m, _)| record_leaf(*m))
                        .collect();
                    prove_consistency(&leaves, a)
                }
                _ => None,
            };
            Some(Base {
                pin: pin_bytes(&acp)?,
                checkpoint: base,
                log_proof,
                records_proof,
            })
        }
    };
    Ok((
        hash,
        Extension {
            pin: pin_bytes(&cp)?,
            checkpoint: bytes,
            inclusion,
            since,
        },
    ))
}

fn pin_count(db: &Database, cp: &Checkpoint) -> Result<Option<usize>> {
    cp.query_tip
        .map(|t| {
            let qm = pinned_record(t, &db.manifest_store.raw_manifest_bytes(t)?)?;
            Ok(usize::try_from(qm.seq)? + 1)
        })
        .transpose()
}

/// Record log a checkpoint pins, from the pinned record's bytes.
fn pinned_log(cp: &Checkpoint, bytes: Option<&[u8]>) -> Result<Option<(Hash, usize)>> {
    let Some(t) = cp.query_tip else {
        return Ok(None);
    };
    let bytes = bytes.ok_or_else(|| anyhow!("pinned record {t} is missing"))?;
    Ok(Some(log_after(t, &pinned_record(t, bytes)?)?))
}

/// Check that `ext` shows a checkpoint of `head` extending `since` in both
/// logs. With no `since` (first contact) the checkpoint is taken as seen.
pub fn verify_extension(
    ext: &Extension,
    head: &str,
    since: Option<Hash>,
    server: Option<&MlDsaVerifier>,
) -> Result<Hash> {
    let hash = hash_typed(CHECKPOINT_TAG, &ext.checkpoint);
    let cp: Checkpoint = from_cbor(&ext.checkpoint)?;
    if cp.head != head {
        bail!("checkpoint {hash} is for head '{}', not '{head}'", cp.head);
    }
    if !is_last_in_own_log(&cp, &ext.inclusion) {
        bail!("checkpoint {hash}: its commit is not the last leaf of its log root");
    }
    if let Some(v) = server {
        let sig = cp
            .signature
            .as_ref()
            .ok_or_else(|| anyhow!("checkpoint {hash} is unsigned"))?;
        v.verify_raw(cp.payload_hash()?.as_bytes(), sig)
            .map_err(|e| anyhow!("checkpoint {hash}: {e}"))?;
    }
    let pin = pinned_log(&cp, ext.pin.as_deref())?;
    let Some(a) = since else {
        return Ok(hash);
    };
    let base = ext
        .since
        .as_ref()
        .ok_or_else(|| anyhow!("no proof that checkpoint {hash} extends {a}"))?;
    if hash_typed(CHECKPOINT_TAG, &base.checkpoint) != a {
        bail!("base checkpoint bytes do not match {a}");
    }
    let acp: Checkpoint = from_cbor(&base.checkpoint)?;
    let lp = &base.log_proof;
    if acp.head != head
        || u64::try_from(lp.old_count).ok() != acp.sequence.checked_add(1)
        || u64::try_from(lp.new_count).ok() != cp.sequence.checked_add(1)
        || !verify_append_only(acp.log_root, cp.log_root, lp)
    {
        bail!("checkpoint {hash} does not extend {a}: the checkpoint log was rewritten");
    }
    let extends = match (pinned_log(&acp, base.pin.as_deref())?, pin) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(old), Some(new)) if old.1 == new.1 => old.0 == new.0,
        (Some(old), Some(new)) => base.records_proof.as_ref().is_some_and(|rp| {
            rp.old_count == old.1 && rp.new_count == new.1 && verify_consistency(old.0, new.0, rp)
        }),
    };
    if !extends {
        bail!(
            "checkpoint {hash} pins a record log that does not extend {a}'s: records were rewritten"
        );
    }
    Ok(hash)
}

fn cosignature_payload(checkpoint: &str, time: u64) -> Result<Hash> {
    Ok(hash_typed(COSIGNATURE_TAG, &to_cbor(&(checkpoint, time))?))
}

pub fn cosign(checkpoint: Hash, signer: &MlDsaSigner) -> Result<Cosignature> {
    let checkpoint = checkpoint.to_string();
    let time = crate::clock::now_unix()?;
    let payload = cosignature_payload(&checkpoint, time)?;
    Ok(Cosignature {
        public_key: signer.public_key_hex(),
        signature: hex::encode(signer.sign_bytes(payload.as_bytes())),
        checkpoint,
        time,
    })
}

/// Check `c`'s signature; returns the witness's key id.
pub fn verify_cosignature(c: &Cosignature) -> Result<String> {
    let witness = MlDsaVerifier::from_public_hex(&c.public_key)?;
    let sig = hex::decode(&c.signature).map_err(|_| anyhow!("cosignature is not hex"))?;
    witness.verify_raw(cosignature_payload(&c.checkpoint, c.time)?.as_bytes(), &sig)?;
    Ok(witness.key_id())
}

/// Keep a valid cosignature of one of `head`'s checkpoints, one per witness.
pub fn store_cosignature(db: &Database, head: &str, c: &Cosignature) -> Result<()> {
    let checkpoint: Hash = c
        .checkpoint
        .parse()
        .map_err(|e| anyhow!("bad request: checkpoint: {e}"))?;
    let cp: Checkpoint = from_cbor(
        &db.object_store
            .get_typed_bytes(CHECKPOINT_TAG, checkpoint)
            .map_err(|_| anyhow!("bad request: unknown checkpoint {checkpoint}"))?,
    )?;
    if cp.head != head {
        bail!("bad request: checkpoint {checkpoint} is not on head '{head}'");
    }
    let key_id = verify_cosignature(c).map_err(|e| anyhow!("bad request: cosignature: {e}"))?;
    let dir = db.root.join("cosignatures").join(checkpoint.to_string());
    crate::atomic::create_dir_durable(&dir)?;
    let name = key_id.trim_start_matches("ml-dsa-65:");
    if !dir.join(name).exists() && fs::read_dir(&dir)?.count() >= MAX_COSIGNATURES {
        bail!("bad request: checkpoint {checkpoint} already has {MAX_COSIGNATURES} cosignatures");
    }
    crate::atomic::write_atomic(&dir.join(name), &serde_json::to_vec(c)?)
}

/// Keep a peer tree's valid cosignatures of checkpoints held here.
pub fn adopt_cosignatures(db: &Database, remote_root: &Path) -> Result<()> {
    let Ok(dirs) = fs::read_dir(remote_root.join("cosignatures")) else {
        return Ok(());
    };
    let store = CheckpointStore::new(db);
    for dir in dirs {
        let Ok(files) = fs::read_dir(dir?.path()) else {
            continue;
        };
        for file in files {
            let Ok(c) = serde_json::from_slice::<Cosignature>(&fs::read(file?.path())?) else {
                continue;
            };
            if let Ok(cp) = c.checkpoint.parse().and_then(|h| store.get(h)) {
                // A peer's junk must not block the merge.
                let _ = store_cosignature(db, &cp.head, &c);
            }
        }
    }
    Ok(())
}

/// Stored cosignatures of `checkpoint`, as (witness fingerprint, JSON bytes).
pub fn cosignatures(db: &Database, checkpoint: Hash) -> Result<Vec<(String, Vec<u8>)>> {
    let dir = db.root.join("cosignatures").join(checkpoint.to_string());
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut out = Vec::new();
    for e in entries {
        let e = e?;
        out.push((
            e.file_name().to_string_lossy().into_owned(),
            fs::read(e.path())?,
        ));
    }
    out.sort();
    Ok(out)
}

/// Key ids among `witnesses` that cosigned the bundle's latest checkpoint;
/// fewer than `quorum` is an error. Run after the bundle itself verified.
pub fn check_witnesses(
    bundle: &Path,
    witnesses: &[MlDsaVerifier],
    quorum: usize,
) -> Result<Vec<String>> {
    let (entries, _, _) = crate::audit::read_bundle(bundle)?;
    let meta: BundleMeta = serde_json::from_slice(
        entries
            .get("meta.json")
            .ok_or_else(|| anyhow!("missing meta.json"))?,
    )?;
    let tip = meta
        .checkpoint_tip
        .ok_or_else(|| anyhow!("bundle carries no checkpoint for witnesses to cosign"))?;
    let wanted: BTreeSet<String> = witnesses.iter().map(MlDsaVerifier::key_id).collect();
    let mut by = BTreeSet::new();
    for (name, bytes) in &entries {
        if !name.starts_with("cosignatures/") {
            continue;
        }
        let Ok(c) = serde_json::from_slice::<Cosignature>(bytes) else {
            continue;
        };
        if c.checkpoint == tip
            && let Ok(key_id) = verify_cosignature(&c)
            && wanted.contains(&key_id)
        {
            by.insert(key_id);
        }
    }
    if by.len() < quorum {
        bail!(
            "checkpoint {tip} has {} of the {quorum} witness cosignatures required",
            by.len()
        );
    }
    Ok(by.into_iter().collect())
}

/// Witness state: the checkpoint cosigned last for one head of one peer.
#[derive(Debug, Serialize, Deserialize)]
struct WitnessState {
    url: String,
    head: String,
    checkpoint: String,
}

/// One witness round against a `serve` peer: fetch `head`'s latest
/// checkpoint, check it extends the one in `state`, record it, cosign it.
pub fn witness_round(
    url: &str,
    token: Option<&str>,
    head: &str,
    state: &Path,
    signer: &MlDsaSigner,
    server: Option<&MlDsaVerifier>,
) -> Result<Hash> {
    let since = match fs::read(state) {
        Ok(raw) => {
            let s: WitnessState = serde_json::from_slice(&raw)?;
            if s.url != url || s.head != head {
                bail!(
                    "{} is the state for {} '{}'",
                    state.display(),
                    s.url,
                    s.head
                );
            }
            Some(s.checkpoint.parse::<Hash>()?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let post = |path: &str, body: serde_json::Value| -> Result<serde_json::Value> {
        let raw = crate::sync::http_request(
            url,
            "POST",
            path,
            token,
            &[("content-type", "application/json")],
            Some(body.to_string().as_bytes()),
        )?;
        Ok(serde_json::from_slice(&raw)?)
    };
    let v = post(
        "/v1/checkpoints/witness",
        serde_json::json!({"head": head, "since": since.map(|h| h.to_string())}),
    )?;
    let ext: Extension = from_cbor(
        &hex::decode(
            v["extension"]
                .as_str()
                .ok_or_else(|| anyhow!("server sent no extension"))?,
        )
        .map_err(|_| anyhow!("extension is not hex"))?,
    )?;
    let hash = verify_extension(&ext, head, since, server)?;
    // Saved before cosigning: a crash must not let a later round extend an older base.
    let s = WitnessState {
        url: url.into(),
        head: head.into(),
        checkpoint: hash.to_string(),
    };
    crate::atomic::write_atomic(state, &serde_json::to_vec_pretty(&s)?)?;
    post(
        "/v1/checkpoints/cosign",
        serde_json::json!({"head": head, "cosignature": cosign(hash, signer)?}),
    )?;
    Ok(hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Engine, SearchFilter, SearchQuery};
    use tempfile::TempDir;

    fn search(engine: &Engine, q: &str) {
        let f = SearchFilter::default();
        engine
            .search("main", None, SearchQuery::Semantic(q), 3, &f, None)
            .unwrap();
    }

    #[test]
    fn witness_accepts_extensions_and_rejects_rewrites() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        let engine = Engine::open(&root).unwrap();
        engine
            .put_document(
                "main",
                "a.md",
                b"witnesses cosign checkpoints",
                crate::manifest::ChunkingSpec {
                    method: "fixed".into(),
                    chunk_size: 64,
                    overlap: 0,
                },
                None,
                "test",
            )
            .unwrap();
        search(&engine, "witness");
        let db = engine.db();
        let store = CheckpointStore::new(db);
        let first = store.create("main", None).unwrap();
        let (h, ext) = extend(db, "main", None).unwrap();
        assert_eq!(verify_extension(&ext, "main", None, None).unwrap(), h);
        assert_eq!(h, first);

        search(&engine, "cosign");
        search(&engine, "checkpoint");
        let second = store.create("main", None).unwrap();
        let (h, ext) = extend(db, "main", Some(first)).unwrap();
        assert_eq!(h, second);
        verify_extension(&ext, "main", Some(first), None).unwrap();

        // A rewritten record log no longer extends the cosigned one.
        let mut forged = ext.clone();
        let base = forged.since.as_mut().unwrap();
        base.records_proof.as_mut().unwrap().nodes[0] = hash_typed(b"forged:", b"");
        let err = verify_extension(&forged, "main", Some(first), None).unwrap_err();
        assert!(err.to_string().contains("records were rewritten"), "{err}");
        assert!(verify_extension(&ext, "main", Some(second), None).is_err());

        let signer = crate::signing::MlDsaSigner::from_seed_file(&{
            let k = tmp.path().join("w.key");
            crate::signing::generate_keypair_file(&k).unwrap();
            k
        })
        .unwrap();
        let c = cosign(second, &signer).unwrap();
        store_cosignature(db, "main", &c).unwrap();
        assert_eq!(cosignatures(db, second).unwrap().len(), 1);
        let mut bad = c.clone();
        bad.time += 1;
        assert!(store_cosignature(db, "main", &bad).is_err());

        // The cap counts witness keys; a held key can still re-sign.
        let dir = db.root.join("cosignatures").join(second.to_string());
        for i in 1..MAX_COSIGNATURES {
            fs::write(dir.join(format!("filler{i}")), b"{}").unwrap();
        }
        store_cosignature(db, "main", &c).unwrap();
        let other = crate::signing::MlDsaSigner::from_seed_file(&{
            let k = tmp.path().join("x.key");
            crate::signing::generate_keypair_file(&k).unwrap();
            k
        })
        .unwrap();
        let err = store_cosignature(db, "main", &cosign(second, &other).unwrap()).unwrap_err();
        assert!(err.to_string().contains("already has"), "{err}");
    }
}
