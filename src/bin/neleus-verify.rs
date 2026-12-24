//! Standalone verifier. No database, no network: every claim is re-derived
//! from the bytes given. Hand this binary to an auditor or an SDK.
//!
//! ```text
//! neleus-verify <bundle> [--public-key <hex>] [--require-signature] [--anchor <checkpoint>]
//!               [--receipts <jsonl> --public-key <hex>] [--client-key <hex>]...
//!               [--witness <hex>... [--quorum <n>]] [--json]
//! neleus-verify --receipt <json> --public-key <hex> [--json]
//! neleus-verify --chunk-proof <cbor> [--public-key <hex>] [--json]
//! ```
//!
//! A chunk proof file holds the CBOR bytes or their base64, as servers send.
//! `--quorum` defaults to every `--witness` given.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Result, anyhow};
use neleus_db::audit::{self, Receipt};
use neleus_db::signing::MlDsaVerifier;
use serde_json::{Value, json};

const USAGE: &str = "usage: neleus-verify <bundle> [--public-key <hex>] [--require-signature] \
[--anchor <checkpoint>] [--receipts <jsonl>] [--client-key <hex>]... \
[--witness <hex>... [--quorum <n>]] [--json]\n       \
neleus-verify --receipt <json> --public-key <hex> [--json]\n       \
neleus-verify --chunk-proof <cbor> [--public-key <hex>] [--anchor <checkpoint>] [--json]\n       \
neleus-verify --report <html> [--public-key <hex>] [--json]";

#[derive(Default)]
struct Args {
    bundle: Option<PathBuf>,
    public_key: Option<String>,
    require_signature: bool,
    anchor: Option<String>,
    receipts: Option<PathBuf>,
    clients: Vec<String>,
    witnesses: Vec<String>,
    quorum: Option<String>,
    receipt: Option<PathBuf>,
    chunk_proof: Option<PathBuf>,
    report: Option<PathBuf>,
    json: bool,
}

fn main() -> ExitCode {
    let mut args = Args::default();
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut value = || {
            it.next().ok_or_else(|| {
                eprintln!("{arg} needs a value");
                ExitCode::from(2)
            })
        };
        let parsed = match arg.as_str() {
            "--public-key" => value().map(|v| args.public_key = Some(v)),
            "--anchor" => value().map(|v| args.anchor = Some(v)),
            "--receipts" => value().map(|v| args.receipts = Some(v.into())),
            "--client-key" => value().map(|v| args.clients.push(v)),
            "--witness" => value().map(|v| args.witnesses.push(v)),
            "--quorum" => value().map(|v| args.quorum = Some(v)),
            "--receipt" => value().map(|v| args.receipt = Some(v.into())),
            "--chunk-proof" => value().map(|v| args.chunk_proof = Some(v.into())),
            "--report" => value().map(|v| args.report = Some(v.into())),
            "--require-signature" => {
                args.require_signature = true;
                Ok(())
            }
            "--json" => {
                args.json = true;
                Ok(())
            }
            "--help" | "-h" => {
                eprintln!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            other if args.bundle.is_none() && !other.starts_with("--") => {
                args.bundle = Some(other.into());
                Ok(())
            }
            other => {
                eprintln!("unexpected argument: {other}\n{USAGE}");
                Err(ExitCode::from(2))
            }
        };
        if let Err(code) = parsed {
            return code;
        }
    }

    let outcome = if let Some(path) = &args.report {
        if args.bundle.is_some()
            || args.anchor.is_some()
            || args.receipts.is_some()
            || args.quorum.is_some()
            || !args.clients.is_empty()
            || !args.witnesses.is_empty()
        {
            eprintln!("--report takes only --public-key, --require-signature and --json\n{USAGE}");
            return ExitCode::from(2);
        }
        report(path, args.public_key.as_deref(), args.require_signature)
    } else if let Some(path) = &args.chunk_proof {
        chunk_proof(path, args.public_key.as_deref(), args.anchor.as_deref())
    } else if let Some(path) = &args.receipt {
        receipt(path, args.public_key.as_deref())
    } else if args.bundle.is_some() {
        bundle(&args)
    } else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match outcome {
        Ok((report, text)) => {
            if args.json {
                println!("{report}");
            } else {
                println!("{}", plain(&text, true));
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            if args.json {
                println!("{}", json!({"valid": false, "error": e.to_string()}));
            } else {
                eprintln!("INVALID: {}", plain(&e.to_string(), false));
            }
            ExitCode::FAILURE
        }
    }
}

/// Text for a terminal: a file under check must not move the cursor or
/// start a line of its own.
fn plain(s: &str, lines: bool) -> String {
    s.chars()
        .map(|c| match c {
            '\n' if lines => c,
            c if c.is_control() => '?',
            c => c,
        })
        .collect()
}

fn report(
    path: &PathBuf,
    public_key: Option<&str>,
    require_signature: bool,
) -> Result<(Value, String)> {
    let file = std::fs::read_to_string(path)?;
    let checked = neleus_db::report::verify(&neleus_db::report::parse(&file)?, public_key)?;
    if require_signature && !checked.signed {
        return Err(anyhow::anyhow!("the commit is not signed"));
    }
    let (status, signature) = match (checked.signed, public_key) {
        (true, Some(_)) => ("verified", "signed by the given key"),
        (true, None) => (
            "unchecked",
            "signed, by a key not checked: pass --public-key to tie it to a database",
        ),
        (false, _) => (
            "none",
            "not signed: the file agrees with itself, but nothing ties it to a database",
        ),
    };
    Ok((
        json!({
            "valid": true,
            "trace": checked.trace,
            "commit": checked.commit.to_string(),
            "records": checked.runs,
            "signed": checked.signed,
            "signature": status,
            "content_included": checked.content_included,
            "content_withheld": checked.content_withheld,
        }),
        format!(
            "VALID: all {} records of trace {} as of commit {}, unchanged.\n  \
             commit: {signature}\n  content: {} included, {} left out",
            checked.runs,
            plain(&checked.trace, false),
            checked.commit,
            checked.content_included,
            checked.content_withheld
        ),
    ))
}

fn verifier(public_key: Option<&str>) -> Result<Option<MlDsaVerifier>> {
    public_key.map(MlDsaVerifier::from_public_hex).transpose()
}

fn chunk_proof(
    path: &PathBuf,
    public_key: Option<&str>,
    anchor: Option<&str>,
) -> Result<(Value, String)> {
    use base64::Engine as _;
    let raw = std::fs::read(path)?;
    let proof: neleus_db::ChunkProof = neleus_db::canonical::from_cbor(&raw)
        .or_else(|_| {
            let bytes = base64::engine::general_purpose::STANDARD.decode(raw.trim_ascii())?;
            neleus_db::canonical::from_cbor(&bytes)
        })
        .map_err(|e| anyhow!("not a chunk proof: {e}"))?;
    let kind = neleus_db::retrieval_proof::verify_chunk_proof_with(
        &proof,
        verifier(public_key)?.as_ref(),
    )?;
    let checkpoint = proof.anchor_checkpoint().map(|h| h.to_string());
    if let Some(a) = anchor
        && checkpoint.as_deref() != Some(a)
    {
        anyhow::bail!(
            "proof is anchored in {}, not the given checkpoint {a}",
            checkpoint.as_deref().unwrap_or("no checkpoint")
        );
    }
    Ok((
        json!({
            "valid": true,
            "anchor": kind,
            "checkpoint": checkpoint,
            "commit": proof.commit.to_string(),
            "chunk": proof.chunk_hash.to_string(),
        }),
        format!(
            "VERIFIED: chunk {} in {kind} {}",
            proof.chunk_hash, proof.manifest_hash
        ),
    ))
}

fn receipt(path: &PathBuf, public_key: Option<&str>) -> Result<(Value, String)> {
    let server = verifier(public_key)?.ok_or_else(|| anyhow!("--receipt needs --public-key"))?;
    let receipt: Receipt = serde_json::from_slice(&std::fs::read(path)?)?;
    let (record, qm) = audit::verify_receipt(&receipt, &server)?;
    let hits: Vec<Value> = qm
        .hits
        .iter()
        .map(|h| json!({"chunk": h.chunk.to_string(), "score_micro": h.score_micro}))
        .collect();
    Ok((
        json!({
            "valid": true,
            "head": receipt.head,
            "record": record.to_string(),
            "seq": qm.seq,
            "commit": qm.commit.to_string(),
            "executed_at": qm.executed_at,
            "hits": hits,
            "request_signature": qm.request.as_ref().map(|r| hex::encode(&r.signature)),
        }),
        format!(
            "VERIFIED: receipt for record {record}, sequence {} on head '{}', {} hits",
            qm.seq,
            receipt.head,
            qm.hits.len()
        ),
    ))
}

fn bundle(args: &Args) -> Result<(Value, String)> {
    let path = args.bundle.as_ref().expect("checked by caller");
    let key = args.public_key.as_deref();
    let report = match args.anchor.as_deref() {
        None => audit::verify_bundle(path, key, args.require_signature)?,
        Some(a) => audit::verify_bundle_anchored(
            path,
            key,
            args.require_signature,
            a.parse().map_err(|e| anyhow!("invalid --anchor: {e}"))?,
        )?,
    };
    let reconciled = if args.receipts.is_none() && args.clients.is_empty() {
        None
    } else {
        let server = verifier(key)?;
        let receipts = match &args.receipts {
            None => Vec::new(),
            Some(_) if server.is_none() => anyhow::bail!("--receipts needs --public-key"),
            Some(file) => std::fs::read_to_string(file)?
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(serde_json::from_str)
                .collect::<Result<Vec<Receipt>, _>>()?,
        };
        let clients = args
            .clients
            .iter()
            .map(|c| MlDsaVerifier::from_public_hex(c))
            .collect::<Result<Vec<_>>>()?;
        Some(audit::reconcile(
            path,
            &receipts,
            server.as_ref(),
            &clients,
        )?)
    };

    let witnessed = if args.witnesses.is_empty() && args.quorum.is_none() {
        None
    } else {
        let witnesses = args
            .witnesses
            .iter()
            .map(|w| MlDsaVerifier::from_public_hex(w))
            .collect::<Result<Vec<_>>>()?;
        let quorum = match &args.quorum {
            None => witnesses.len(),
            Some(q) => q.parse().map_err(|e| anyhow!("invalid --quorum: {e}"))?,
        };
        if quorum == 0 || quorum > witnesses.len() {
            anyhow::bail!(
                "--quorum must be between 1 and the {} --witness keys given",
                witnesses.len()
            );
        }
        Some(neleus_db::witness::check_witnesses(
            path, &witnesses, quorum,
        )?)
    };

    let signed = match &report.bundle_key_id {
        Some(key) => format!("signed by {key}"),
        None => "unsigned".to_string(),
    };
    let mut text = format!(
        "VERIFIED: {} retrievals on head '{}', {} — chain intact across {} commits, checkpoint log of {} ({}){}, period {}..{}",
        report.retrievals,
        report.head,
        signed,
        report.commits,
        report.log_size,
        report.checkpoint_tip.as_deref().unwrap_or("none"),
        if report.anchored {
            ", extends the given anchor"
        } else {
            ""
        },
        report.from,
        report.to,
    );
    if !report.commit_keys.is_empty() {
        text.push_str(&format!(
            "\n{} signed commits, by: {}",
            report.commits_signed,
            report.commit_keys.join(", ")
        ));
    }
    if let Some(w) = &witnessed {
        text.push_str(&format!(
            "\ncosigned by {} witnesses: {}",
            w.len(),
            w.join(", ")
        ));
    }
    if let Some(r) = &reconciled {
        text.push_str(&format!(
            "\nreceipts: {} checked, {} outside the bundle; signed requests: {} verified, {} signed but not tied to their record, {} without a given client key",
            r.receipts - r.not_covered,
            r.not_covered,
            r.requests_verified,
            r.requests_unbound,
            r.requests_unverified
        ));
    }
    Ok((
        json!({
            "valid": true,
            "retrievals": report.retrievals,
            "head": report.head,
            "from": report.from,
            "to": report.to,
            "commits": report.commits,
            "checkpoints": report.checkpoints,
            "checkpoints_signed": report.checkpoints_signed,
            "checkpoint_tip": report.checkpoint_tip,
            "log_size": report.log_size,
            "anchored": report.anchored,
            "bundle_key_id": report.bundle_key_id,
            "commits_signed": report.commits_signed,
            "commit_keys": report.commit_keys,
            "reconcile": reconciled,
            "witnesses": witnessed,
        }),
        text,
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn printed_text_carries_no_control_characters() {
        assert_eq!(super::plain("a\x1b[2J\r\nb\t", false), "a?[2J??b?");
        assert_eq!(super::plain("a\x1b\nb", true), "a?\nb");
    }
}
