//! CLI dispatch coverage: drives the `neleus-db` binary, exercising main.rs
//! end to end. Tests of a server URL start a `serve` child on loopback.

use std::io::Write;
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_neleus-db")
}

fn ok(args: &[&str]) -> Output {
    let out = Command::new(bin()).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "command {args:?} failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

#[test]
fn cli_command_dispatch_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();

    ok(&["db", "init", dbs]);

    // ML-DSA-65 key; capture its public key from the JSON output (std string parse).
    let keyf = tmp.path().join("k.key");
    let keys = keyf.to_str().unwrap();
    let kout = ok(&["--db", dbs, "key", "generate", "--out", keys, "--json"]);
    let pubhex = String::from_utf8_lossy(&kout.stdout)
        .split("\"public_key\": \"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("public_key in output")
        .to_string();
    assert_eq!(pubhex.len(), 2 * 1952);

    // policy-as-code: apply, list, evaluate, remove-missing (no-op).
    let polf = tmp.path().join("p.json");
    std::fs::write(
        &polf,
        br#"{"policies":[{"id":"enc","rule":{"kind":"require-encryption-at-rest"},"mode":"monitor"}]}"#,
    )
    .unwrap();
    ok(&["--db", dbs, "policy", "set", polf.to_str().unwrap()]);
    ok(&["--db", dbs, "policy", "list"]);
    ok(&["--db", dbs, "policy", "eval"]);
    ok(&["--db", dbs, "policy", "rm", "--id", "does-not-exist"]);

    // erasure: signed request, list shows the subject, verify the signature.
    ok(&[
        "--db",
        dbs,
        "erasure",
        "request",
        "--subject",
        "u-1",
        "--sign-key",
        keys,
    ]);
    let list = ok(&["--db", dbs, "erasure", "list"]);
    assert!(String::from_utf8_lossy(&list.stdout).contains("u-1"));
    ok(&["--db", dbs, "erasure", "verify", "--public-key", &pubhex]);

    // event log: the erasure appended an event; the chain verifies.
    ok(&["--db", dbs, "events", "list"]);
    ok(&["--db", dbs, "events", "verify"]);

    // An unsigned erasure record fails verification.
    ok(&["--db", dbs, "erasure", "request", "--subject", "u-2"]);
    let out = Command::new(bin())
        .args(["--db", dbs, "erasure", "verify", "--public-key", &pubhex])
        .output()
        .unwrap();
    assert!(!out.status.success(), "unsigned erasure record must fail");
}

fn json_str(out: &Output, key: &str) -> String {
    String::from_utf8_lossy(&out.stdout)
        .split(&format!("\"{key}\": \""))
        .nth(1)
        .and_then(|s| s.split('"').next())
        .unwrap_or_else(|| panic!("key {key} missing in output"))
        .to_string()
}

#[test]
fn cli_pipeline_ingest_search_prove_audit() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    let docf = tmp.path().join("doc.txt");
    std::fs::write(
        &docf,
        b"compliance policy reset daily; audit logs and governance matter",
    )
    .unwrap();

    ok(&["db", "init", dbs]);

    // ingest -> manifest, commit to a head, build the index.
    let put = ok(&[
        "--db",
        dbs,
        "manifest",
        "put-doc",
        "--source",
        "kb",
        "--file",
        docf.to_str().unwrap(),
        "--chunk-size",
        "24",
        "--json",
    ]);
    let mh = json_str(&put, "manifest_hash");
    ok(&[
        "--db",
        dbs,
        "commit",
        "new",
        "--head",
        "main",
        "--author",
        "tester",
        "--message",
        "ingest",
        "--manifest",
        &mh,
    ]);
    // Listed until its commit, for an erasure in between.
    assert_eq!(
        std::fs::read_dir(db.join("refs/staged")).unwrap().count(),
        0
    );
    ok(&["--db", dbs, "index", "build", "--head", "main"]);
    ok(&["--db", dbs, "log", "main"]);

    // search, then prove a hit and verify it offline.
    let res = ok(&[
        "--db",
        dbs,
        "search",
        "hybrid",
        "--head",
        "main",
        "--query",
        "compliance",
        "--top-k",
        "2",
        "--json",
    ]);
    let chunk = json_str(&res, "chunk_hash");
    let proof = tmp.path().join("p.cbor");
    ok(&[
        "--db",
        dbs,
        "proof",
        "chunk",
        "--head",
        "main",
        "--chunk",
        &chunk,
        "--include-content",
        "--out",
        proof.to_str().unwrap(),
    ]);
    ok(&[
        "--db",
        dbs,
        "proof",
        "verify-chunk",
        proof.to_str().unwrap(),
    ]);

    // A proof is checked where there is no database, whatever the default store.
    let nowhere = TempDir::new().unwrap();
    for url in [None, Some("http://127.0.0.1:9")] {
        let mut alone = neleus(&nowhere.path().join("config.json"));
        alone
            .current_dir(nowhere.path())
            .envs(url.map(|u| ("NELEUS_URL", u)));
        let checked = alone.args(["proof", "verify-chunk"]).arg(&proof).output();
        assert!(text(&passed(checked.unwrap())).contains("VALID"));
    }

    // The standalone verifier: an unanchored proof does not satisfy --anchor.
    let verify = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_neleus-verify"))
            .args(args)
            .output()
            .unwrap()
    };
    let proof_s = proof.to_str().unwrap();
    assert!(verify(&["--chunk-proof", proof_s]).status.success());
    assert!(
        !verify(&["--chunk-proof", proof_s, "--anchor", &chunk])
            .status
            .success()
    );

    // transparency chain.
    ok(&["--db", dbs, "checkpoint", "new", "--head", "main"]);
    ok(&["--db", dbs, "checkpoint", "verify", "--head", "main"]);

    // keyed state.
    let valf = tmp.path().join("v.bin");
    std::fs::write(&valf, b"value-bytes").unwrap();
    ok(&[
        "--db",
        dbs,
        "state",
        "set",
        "main",
        "userkey",
        valf.to_str().unwrap(),
    ]);
    ok(&["--db", dbs, "state", "get", "main", "userkey"]);

    // audit surface.
    ok(&["--db", dbs, "audit", "log", "--head", "main"]);
}

#[test]
fn cli_storage_session_audit_surfaces() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    ok(&["db", "init", dbs]);

    // blob put/get roundtrip + object inspect.
    let bf = tmp.path().join("b.bin");
    std::fs::write(&bf, b"raw blob bytes").unwrap();
    let bput = ok(&["--db", dbs, "blob", "put", bf.to_str().unwrap(), "--json"]);
    let bhash = json_str(&bput, "hash");
    let bget = tmp.path().join("b.out");
    ok(&["--db", dbs, "blob", "get", &bhash, bget.to_str().unwrap()]);
    assert_eq!(std::fs::read(&bget).unwrap(), b"raw blob bytes");
    ok(&["--db", dbs, "object", "inspect", &bhash]);

    // run manifest -> commit to head main.
    let pf = tmp.path().join("prompt.txt");
    std::fs::write(&pf, b"summarize the policy").unwrap();
    let run = ok(&[
        "--db",
        dbs,
        "manifest",
        "put-run",
        "--model",
        "gpt-4",
        "--prompt-file",
        pf.to_str().unwrap(),
        "--provider",
        "openai",
        "--json",
    ]);
    let rh = json_str(&run, "manifest_hash");
    ok(&[
        "--db",
        dbs,
        "commit",
        "new",
        "--head",
        "main",
        "--author",
        "t",
        "--message",
        "run",
        "--manifest",
        &rh,
    ]);

    // session memory.
    ok(&[
        "--db",
        dbs,
        "session",
        "append",
        "--head",
        "main",
        "--session-id",
        "s1",
        "--role",
        "user",
        "--content",
        "hello",
    ]);
    ok(&[
        "--db",
        dbs,
        "session",
        "list",
        "--head",
        "main",
        "--session-id",
        "s1",
    ]);

    // pack / repack / packs / gc (dry-run).
    let pack = tmp.path().join("dump.pack");
    ok(&["--db", dbs, "db", "pack", pack.to_str().unwrap()]);
    ok(&["--db", dbs, "db", "packs"]);
    ok(&["--db", dbs, "db", "repack"]);
    ok(&["--db", dbs, "db", "gc"]);
    // A prune refuses a grace a write under way could outlast; a dry run takes any.
    let gc = |args: &[&str]| {
        let args = [&["--db", dbs, "db", "gc"][..], args].concat();
        Command::new(bin()).args(args).output().unwrap()
    };
    let refused = gc(&["--prune", "--grace-secs", "599"]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("at least 600"));
    assert!(gc(&["--grace-secs", "0"]).status.success());
    assert!(gc(&["--prune", "--grace-secs", "600"]).status.success());

    // audit bundle export + offline verify.
    let bundle = tmp.path().join("a.nelaudit");
    ok(&[
        "--db",
        dbs,
        "audit",
        "export",
        "--head",
        "main",
        "--out",
        bundle.to_str().unwrap(),
    ]);
    ok(&["--db", dbs, "audit", "verify", bundle.to_str().unwrap()]);

    // The standalone verifier checks client signatures without receipts.
    let keyf = tmp.path().join("c.key");
    ok(&["key", "generate", "--out", keyf.to_str().unwrap()]);
    let client = std::fs::read_to_string(tmp.path().join("c.key.pub")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_neleus-verify"))
        .args([bundle.to_str().unwrap(), "--client-key", client.trim()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("signed requests: 0 verified"));
}

#[test]
fn db_repair_rebuilds_a_pack_whose_index_cannot_be_read() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    ok(&["db", "init", dbs]);
    let file = tmp.path().join("b.bin");
    std::fs::write(&file, b"raw blob bytes").unwrap();
    let hash = json_str(
        &ok(&["--db", dbs, "blob", "put", file.to_str().unwrap(), "--json"]),
        "hash",
    );

    // One byte of the tail's check of the index, in the only blob pack.
    let dir = db.join("blobs").join("pack");
    let pack = std::fs::read_dir(&dir).unwrap().next().unwrap().unwrap();
    let mut bytes = std::fs::read(pack.path()).unwrap();
    let at = bytes.len() - 40;
    bytes[at] ^= 0xff;
    std::fs::write(pack.path(), &bytes).unwrap();

    let out = tmp.path().join("b.out");
    let get = |out: &std::path::Path| {
        let args = ["--db", dbs, "blob", "get", &hash, out.to_str().unwrap()];
        Command::new(bin()).args(args).output().unwrap()
    };
    let refused = get(&out);
    assert!(!refused.status.success());
    assert!(text(&refused).contains("damaged"), "{}", text(&refused));

    // A report alone changes nothing.
    let report = ok(&["--db", dbs, "db", "repair"]);
    let said = String::from_utf8_lossy(&report.stdout).into_owned();
    assert!(said.contains("would keep 1 objects"), "{said}");
    assert!(!get(&out).status.success());

    let applied = ok(&["--db", dbs, "db", "repair", "--apply"]);
    let said = String::from_utf8_lossy(&applied.stdout).into_owned();
    assert!(said.contains("kept 1 objects"), "{said}");
    assert!(get(&out).status.success());
    assert_eq!(std::fs::read(&out).unwrap(), b"raw blob bytes");
    let after = ok(&["--db", dbs, "db", "repair", "--json"]);
    let after: serde_json::Value = serde_json::from_slice(&after.stdout).unwrap();
    assert_eq!(after["damaged"], serde_json::json!([]));
}

#[test]
fn a_bare_output_file_name_lands_in_the_current_directory() {
    let tmp = TempDir::new().unwrap();
    let out = Command::new(bin())
        .current_dir(tmp.path())
        .args(["key", "generate", "--out", "k.key"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(tmp.path().join("k.key").exists());
    assert!(tmp.path().join("k.key.pub").exists());
}

#[test]
fn cli_rejects_bad_invocation() {
    let out = Command::new(bin())
        .arg("definitely-not-a-command")
        .output()
        .unwrap();
    assert!(!out.status.success(), "unknown subcommand must fail");
}

#[test]
fn runs_and_hook_commands_refuse_what_they_cannot_honour() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    ok(&["db", "init", dbs]);
    let run = |bin: &str, args: &[&str]| Command::new(bin).args(args).output().unwrap();
    let neleus = |args: &[&str]| run(bin(), args);
    let verify = |args: &[&str]| run(env!("CARGO_BIN_EXE_neleus-verify"), args);

    let runf = tmp.path().join("run.json");
    std::fs::write(&runf, br#"{"model":"m","prompt":"p","trace_id":"t1"}"#).unwrap();
    ok(&["--db", dbs, "runs", "put", "--file", runf.to_str().unwrap()]);

    // A mistyped filter is an error, not every run.
    let typo = neleus(&["--db", dbs, "runs", "list", "--where", "statsu=error"]);
    assert!(!typo.status.success());

    // An unsigned report passes on its own and fails when a signature is required.
    let report = tmp.path().join("t1.html");
    let reports = report.to_str().unwrap();
    ok(&[
        "--db", dbs, "runs", "report", "--trace", "t1", "--out", reports,
    ]);
    assert!(verify(&["--report", reports]).status.success());
    let required = verify(&["--report", reports, "--require-signature"]);
    assert_eq!(required.status.code(), Some(1));
    let anchored = verify(&["--report", reports, "--anchor", "00"]);
    assert_eq!(anchored.status.code(), Some(2));

    // A signed commit makes the report pass the signature check, for its key only.
    let key = tmp.path().join("k");
    let keys = key.to_str().unwrap();
    ok(&["key", "generate", "--out", keys]);
    ok(&[
        "--db",
        dbs,
        "commit",
        "new",
        "--head",
        "main",
        "--author",
        "a",
        "--message",
        "m",
        "--sign-key",
        keys,
    ]);
    ok(&[
        "--db", dbs, "runs", "report", "--trace", "t1", "--out", reports,
    ]);
    let public = std::fs::read_to_string(tmp.path().join("k.pub")).unwrap();
    let signed = verify(&[
        "--report",
        reports,
        "--public-key",
        public.trim(),
        "--require-signature",
    ]);
    assert!(signed.status.success(), "{signed:?}");
    let other = "00".repeat(public.trim().len() / 2);
    let wrong = verify(&["--report", reports, "--public-key", &other]);
    assert_eq!(wrong.status.code(), Some(1));

    // A settings file of another shape is refused whole and left as it was.
    let settings = tmp.path().join("settings.json");
    let settingss = settings.to_str().unwrap();
    std::fs::write(&settings, br#"{"hooks":[],"keep":1}"#).unwrap();
    let odd = neleus(&["--db", dbs, "hook", "install", "--settings", settingss]);
    assert_eq!(odd.status.code(), Some(1));
    assert_eq!(
        std::fs::read(&settings).unwrap(),
        br#"{"hooks":[],"keep":1}"#
    );

    // Installing twice changes nothing the second time, and keeps what was there.
    std::fs::write(&settings, br#"{"keep":1}"#).unwrap();
    ok(&["--db", dbs, "hook", "install", "--settings", settingss]);
    let once = std::fs::read(&settings).unwrap();
    assert!(String::from_utf8_lossy(&once).contains("\"keep\": 1"));
    ok(&["--db", dbs, "hook", "install", "--settings", settingss]);
    assert_eq!(std::fs::read(&settings).unwrap(), once);
}

#[test]
fn mcp_creates_a_missing_database_but_not_over_other_files() {
    let tmp = TempDir::new().unwrap();
    let mcp = |db: &std::path::Path| {
        Command::new(bin())
            .args(["--db", db.to_str().unwrap(), "mcp"])
            .output()
            .unwrap()
    };

    let db = tmp.path().join("new").join("db");
    let first = mcp(&db);
    assert!(first.status.success(), "{first:?}");
    // stdout carries only protocol messages.
    assert!(first.stdout.is_empty(), "{first:?}");
    let config = std::fs::read(db.join("meta").join("config.json")).unwrap();
    assert!(mcp(&db).status.success());
    let kept = std::fs::read(db.join("meta").join("config.json")).unwrap();
    assert_eq!(kept, config);

    // A database that lost its config must not get a new secret.
    std::fs::remove_file(db.join("meta").join("config.json")).unwrap();
    assert!(!mcp(&db).status.success());
    assert!(!db.join("meta").join("config.json").exists());
}

// One prompt event on stdin. The hook exits 0 whether or not it recorded.
fn feed(hook: Command, session: &str) {
    feed_prompt(hook, session, "fix the test");
}

// As `feed`, with the prompt given; returns what the hook wrote to stderr.
fn feed_prompt(mut hook: Command, session: &str, prompt: &str) -> String {
    let mut child = hook
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let event = format!(
        r#"{{"hook_event_name":"UserPromptSubmit","session_id":"{session}","prompt":"{prompt}"}}"#
    );
    child
        .stdin
        .take()
        .unwrap()
        .write_all(event.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stderr).unwrap()
}

#[test]
fn hook_signs_sessions_with_a_key() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    ok(&["db", "init", dbs]);
    let neleus = |args: &[&str]| Command::new(bin()).args(args).output().unwrap();
    let verify = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_neleus-verify"))
            .args(args)
            .output()
            .unwrap()
    };
    let hook = |extra: &[&str], session: &str| {
        let mut cmd = Command::new(bin());
        cmd.args(["--db", dbs, "hook"]).args(extra);
        feed(cmd, session)
    };
    let report = tmp.path().join("r.html");
    let reports = report.to_str().unwrap();
    let export = |trace: &str| {
        neleus(&[
            "--db", dbs, "runs", "report", "--trace", trace, "--out", reports,
        ])
    };

    // Without a key the session is recorded and its report is unsigned.
    hook(&[], "s1");
    assert!(export("s1").status.success());
    let unsigned = verify(&["--report", reports, "--require-signature"]);
    assert_eq!(unsigned.status.code(), Some(1));

    // With a key the report passes the signature check, for that key only.
    let key = tmp.path().join("k");
    let keys = key.to_str().unwrap();
    ok(&["key", "generate", "--out", keys]);
    let public = std::fs::read_to_string(tmp.path().join("k.pub")).unwrap();
    hook(&["--sign-key", keys], "s2");
    assert!(export("s2").status.success());
    let signed = verify(&[
        "--report",
        reports,
        "--public-key",
        public.trim(),
        "--require-signature",
    ]);
    assert!(signed.status.success(), "{signed:?}");
    let other = "00".repeat(public.trim().len() / 2);
    let wrong = verify(&["--report", reports, "--public-key", &other]);
    assert_eq!(wrong.status.code(), Some(1));

    // A key that cannot be read records nothing, signed or not.
    let missing = tmp.path().join("gone");
    hook(&["--sign-key", missing.to_str().unwrap()], "s3");
    assert!(!export("s3").status.success());

    // Install puts the key in every hook command, once.
    let settings = tmp.path().join("settings.json");
    let settingss = settings.to_str().unwrap();
    let count = |needle: &str| {
        std::fs::read_to_string(&settings)
            .unwrap()
            .matches(needle)
            .count()
    };
    ok(&["--db", dbs, "hook", "install", "--settings", settingss]);
    assert_eq!((count(" hook --head "), count("--sign-key")), (5, 0));
    let install = [
        "--db",
        dbs,
        "hook",
        "--sign-key",
        keys,
        "install",
        "--settings",
        settingss,
    ];
    // Over an unsigned install the commands are replaced, not doubled.
    ok(&install);
    assert_eq!((count(" hook --head "), count("--sign-key")), (5, 5));
    let once = std::fs::read(&settings).unwrap();
    ok(&install);
    assert_eq!(std::fs::read(&settings).unwrap(), once);

    // The installed command, run the way the agent runs it, signs as well.
    let root: serde_json::Value = serde_json::from_slice(&once).unwrap();
    let command = root["hooks"]["Stop"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    let mut sh = Command::new("sh");
    sh.args(["-c", command]);
    feed(sh, "s4");
    assert!(export("s4").status.success());
    let installed = verify(&[
        "--report",
        reports,
        "--public-key",
        public.trim(),
        "--require-signature",
    ]);
    assert!(installed.status.success(), "{installed:?}");

    // An unreadable key fails the install and leaves the file as it was.
    let bad = neleus(&[
        "--db",
        dbs,
        "hook",
        "--sign-key",
        missing.to_str().unwrap(),
        "install",
        "--settings",
        settingss,
    ]);
    assert_eq!(bad.status.code(), Some(1));
    assert_eq!(std::fs::read(&settings).unwrap(), once);
    // Installing without a key takes the key out again.
    ok(&["--db", dbs, "hook", "install", "--settings", settingss]);
    assert_eq!((count(" hook --head "), count("--sign-key")), (5, 0));
}

#[test]
fn a_hook_installed_with_a_subject_records_runs_erasure_reaches() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    ok(&["db", "init", dbs]);
    let settings = tmp.path().join("settings.json");
    let settingss = settings.to_str().unwrap();
    let install = |extra: &[&str]| -> String {
        let tail = ["install", "--settings", settingss];
        let args = [&["--db", dbs, "hook"][..], extra, &tail[..]].concat();
        ok(&args);
        std::fs::read_to_string(&settings).unwrap()
    };
    // The subject joins the command already there and leaves with the next install.
    assert_eq!(install(&[]).matches("--subject").count(), 0);
    let named = install(&["--subject", "user-1"]);
    let count = |needle: &str| named.matches(needle).count();
    assert_eq!(
        (count(" hook --head "), count("--subject 'user-1'")),
        (5, 5)
    );
    assert_eq!(install(&[]).matches("--subject").count(), 0);

    let root: serde_json::Value = serde_json::from_str(&named).unwrap();
    let command = root["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    let mut sh = Command::new("sh");
    sh.args(["-c", command]);
    feed(sh, "s1");
    let prompt = || -> serde_json::Value {
        let shown = ok(&["--db", dbs, "runs", "show", "--trace", "s1", "--json"]);
        let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap();
        assert_eq!(shown["runs"][0]["subject"], "user-1");
        shown["runs"][0]["prompt"]["text"].clone()
    };
    assert_eq!(prompt(), "fix the test");
    ok(&["--db", dbs, "erasure", "request", "--subject", "user-1"]);
    assert!(prompt().is_null());
}

#[test]
fn hook_import_reads_session_files_once() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    ok(&["db", "init", dbs]);
    let neleus = |args: &[&str]| Command::new(bin()).args(args).output().unwrap();
    let import = |extra: &[&str], path: &std::path::Path| {
        let mut args = vec!["--db", dbs, "hook"];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["import", path.to_str().unwrap()]);
        String::from_utf8(ok(&args).stdout).unwrap()
    };
    let prompt = |session: &str, second: u32| {
        format!(
            r#"{{"type":"user","sessionId":"{session}","timestamp":"2026-01-02T03:04:{second:02}.000Z","message":{{"role":"user","content":"step {second}"}}}}"#
        )
    };
    let tip = || {
        let listed = ok(&["--db", dbs, "runs", "list", "--json"]);
        let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
        listed["covered"]["commit"].as_str().unwrap().to_string()
    };
    let steps = |trace: &str| {
        let shown = ok(&["--db", dbs, "runs", "show", "--trace", trace, "--json"]);
        let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap();
        shown["runs"].as_array().unwrap().len()
    };

    // Only session files directly in the folder are read.
    let dir = tmp.path().join("sessions");
    std::fs::create_dir_all(dir.join("s1").join("subagents")).unwrap();
    let session = dir.join("s1.jsonl");
    let half = r#"{"type":"user","sessionId":"s1","mess"#;
    let lines = format!("{}\n{}\n{half}", prompt("s1", 5), prompt("s1", 6));
    std::fs::write(&session, lines).unwrap();
    std::fs::write(
        dir.join("s1").join("subagents").join("a.jsonl"),
        prompt("sub", 7),
    )
    .unwrap();
    std::fs::write(dir.join("notes.txt"), prompt("notes", 8)).unwrap();
    let first = import(&[], &dir);
    assert!(first.starts_with("2 runs added from 1 files;"), "{first}");
    assert!(first.ends_with("1 lines unreadable\n"), "{first}");
    assert_eq!((steps("s1"), steps("sub"), steps("notes")), (2, 0, 0));

    // The same files again add no commit.
    let before = tip();
    assert!(import(&[], &dir).starts_with("0 runs added"));
    assert_eq!(tip(), before);

    // A file that grew adds its new steps, signed when a key is given.
    let key = tmp.path().join("k");
    ok(&["key", "generate", "--out", key.to_str().unwrap()]);
    let lines = format!(
        "{}\n{}\n{}\n",
        prompt("s1", 5),
        prompt("s1", 6),
        prompt("s1", 9)
    );
    std::fs::write(&session, lines).unwrap();
    let grown = import(&["--sign-key", key.to_str().unwrap()], &session);
    assert!(grown.starts_with("1 runs added"), "{grown}");
    let report = tmp.path().join("r.html");
    ok(&[
        "--db",
        dbs,
        "runs",
        "report",
        "--trace",
        "s1",
        "--out",
        report.to_str().unwrap(),
    ]);
    let public = std::fs::read_to_string(tmp.path().join("k.pub")).unwrap();
    let signed = Command::new(env!("CARGO_BIN_EXE_neleus-verify"))
        .args(["--report", report.to_str().unwrap()])
        .args(["--public-key", public.trim(), "--require-signature"])
        .output()
        .unwrap();
    assert!(signed.status.success(), "{signed:?}");

    // A session the hook already recorded is left out.
    let mut hook = Command::new(bin());
    hook.args(["--db", dbs, "hook"]);
    feed(hook, "live");
    let live = tmp.path().join("live.jsonl");
    std::fs::write(&live, prompt("live", 5)).unwrap();
    let left_out = import(&[], &live);
    assert!(
        left_out.starts_with("0 runs added from 1 files; 1 sessions left out"),
        "{left_out}"
    );

    // A path with no session files is an error, as is a key that cannot be read.
    let empty = tmp.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    for path in [&empty, &tmp.path().join("gone.jsonl")] {
        let bad = neleus(&["--db", dbs, "hook", "import", path.to_str().unwrap()]);
        assert_eq!(bad.status.code(), Some(1));
    }
    std::fs::write(&live, prompt("s2", 5)).unwrap();
    let gone = tmp.path().join("gone.key");
    let keyless = neleus(&[
        "--db",
        dbs,
        "hook",
        "--sign-key",
        gone.to_str().unwrap(),
        "import",
        live.to_str().unwrap(),
    ]);
    assert_eq!(keyless.status.code(), Some(1));
    assert_eq!(steps("s2"), 0);
}

// A child that takes no store settings from the caller's shell or home.
fn neleus(config: &std::path::Path) -> Command {
    let mut cmd = Command::new(bin());
    cmd.env("NELEUS_CONFIG", config)
        .env_remove("NELEUS_URL")
        .env_remove("NELEUS_DB")
        .env_remove("NELEUS_DB_TOKEN");
    cmd
}

fn text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
}

fn passed(out: Output) -> Output {
    assert!(out.status.success(), "{}", text(&out));
    out
}

struct Served {
    child: std::process::Child,
    url: String,
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// Held from picking a port until `serve` has bound it, so that no two tests
// are handed the same one.
static PORTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn pick_port() -> (u16, std::sync::MutexGuard<'static, ()>) {
    let picking = PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    (listener.local_addr().unwrap().port(), picking)
}

fn serve_new(db: &str, extra: &[&str]) -> Served {
    let (port, _picking) = pick_port();
    serve(db, port, extra)
}

// `serve` on a loopback port, returned once it takes connections.
fn serve(db: &str, port: u16, extra: &[&str]) -> Served {
    let addr = format!("127.0.0.1:{port}");
    let child = Command::new(bin())
        .args(["--db", db, "serve", "--addr", &addr])
        .args(extra)
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let served = Served {
        child,
        url: format!("http://{addr}"),
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while std::net::TcpStream::connect(&addr).is_err() {
        assert!(std::time::Instant::now() < deadline, "serve did not start");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    served
}

#[test]
fn the_store_is_the_first_of_flag_env_config_and_default() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.json");
    let found = |args: &[&str], env: &[(&str, &str)]| -> (String, String) {
        let mut cmd = neleus(&config);
        cmd.args(args).args(["use", "--json"]).envs(env.to_vec());
        let v: serde_json::Value =
            serde_json::from_slice(&passed(cmd.output().unwrap()).stdout).unwrap();
        let place = v["url"].as_str().or(v["db"].as_str()).unwrap().to_string();
        (place, v["source"].as_str().unwrap().to_string())
    };
    let both = [("NELEUS_URL", "neleus://envhost"), ("NELEUS_DB", "/env/db")];

    assert_eq!(found(&[], &[]), ("./neleus_db".into(), "default".into()));
    std::fs::write(&config, br#"{"db":"/saved/db"}"#).unwrap();
    let (place, source) = found(&[], &[]);
    assert_eq!(place, "/saved/db");
    assert!(source.starts_with("config file"), "{source}");
    std::fs::write(&config, br#"{"db":"/saved/db","url":"http://saved:1"}"#).unwrap();
    assert_eq!(found(&[], &[]).0, "http://saved:1");
    assert_eq!(
        found(&[], &both[1..]),
        ("/env/db".into(), "NELEUS_DB".into())
    );
    // A connection string without a port gets the one `serve` defaults to.
    assert_eq!(
        found(&[], &both),
        ("http://envhost:7117".into(), "NELEUS_URL".into())
    );
    assert_eq!(
        found(&["--url", "neleus://flaghost/base/"], &both).0,
        "http://flaghost:7117/base"
    );
    // A bare IPv6 address has colons and still no port.
    assert_eq!(
        found(&["--url", "neleus://[::1]"], &both).0,
        "http://[::1]:7117"
    );
    assert_eq!(
        found(&["--url", "neleuss://[2001:db8::1]:9/base"], &both).0,
        "https://[2001:db8::1]:9/base"
    );
    assert_eq!(
        found(&["--db", "/flag/db"], &both),
        ("/flag/db".into(), "--db".into())
    );
    assert_eq!(
        found(
            &["--db", "/flag/db", "--url", "neleuss://flaghost:9"],
            &both
        ),
        ("https://flaghost:9".into(), "--url".into())
    );
}

#[test]
fn the_saved_token_goes_only_to_the_server_it_was_saved_for() {
    use std::io::Read;
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.json");
    std::fs::write(
        &config,
        br#"{"url":"neleus://saved","token":"saved-token"}"#,
    )
    .unwrap();
    let asked = |name: bool| -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut seen = Vec::new();
            let mut buf = [0u8; 4096];
            // The body is `{"head":"main"}`: read to its end, then answer.
            while !seen.ends_with(b"}") {
                let n = stream.read(&mut buf).unwrap();
                seen.extend_from_slice(&buf[..n]);
            }
            let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}";
            stream.write_all(answer).unwrap();
            String::from_utf8_lossy(&seen).to_lowercase()
        });
        let mut cmd = neleus(&config);
        if name {
            std::fs::write(
                &config,
                format!(r#"{{"url":"neleus://127.0.0.1:{port}","token":"saved-token"}}"#),
            )
            .unwrap();
        } else {
            cmd.args(["--url", &format!("http://127.0.0.1:{port}")]);
        }
        passed(cmd.args(["runs", "list", "--json"]).output().unwrap());
        peer.join().unwrap()
    };
    let other = asked(false);
    assert!(!other.contains("saved-token"), "{other}");
    assert!(!other.contains("authorization"), "{other}");
    assert!(asked(true).contains("authorization: bearer saved-token"));
}

#[cfg(feature = "tls")]
#[test]
fn a_neleuss_url_reaches_a_server_with_a_certificate() {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.json");
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    passed(neleus(&config).args(["db", "init", dbs]).output().unwrap());

    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    let cert = leaf.signed_by(&key, &Issuer::new(ca, ca_key)).unwrap();
    let file = |name: &str, pem: String| {
        std::fs::write(tmp.path().join(name), pem).unwrap();
        tmp.path().join(name).to_str().unwrap().to_string()
    };
    let (ca, cert, key) = (
        file("ca.pem", ca_pem),
        file("cert.pem", cert.pem()),
        file("key.pem", key.serialize_pem()),
    );

    let served = serve_new(dbs, &["--no-auth", "--tls-cert", &cert, "--tls-key", &key]);
    let url = served.url.replace("http://", "neleuss://");
    let list = |trusted: bool| {
        let mut cmd = neleus(&config);
        if trusted {
            cmd.env("NELEUS_CA_FILE", &ca);
        }
        let asked = ["--url", &url, "runs", "list", "--json"];
        cmd.args(asked).output().unwrap()
    };
    let found: serde_json::Value = serde_json::from_slice(&passed(list(true)).stdout).unwrap();
    assert_eq!(found["matched"], 0, "{found}");
    let refused = list(false);
    assert!(!refused.status.success());
    assert!(text(&refused).contains("certificate"), "{}", text(&refused));

    // A machine with no root store says so, not that the issuer is unknown.
    let none = file("none.pem", String::new());
    let mut bare = neleus(&config);
    bare.env("SSL_CERT_FILE", &none).env_remove("SSL_CERT_DIR");
    let asked = ["--url", &url, "runs", "list", "--json"];
    let said = text(&bare.args(asked).output().unwrap());
    assert!(said.contains("no trusted root certificates"), "{said}");
    assert!(said.contains("NELEUS_CA_FILE"), "{said}");
}

#[test]
fn use_saves_shows_and_clears_the_default_store_without_printing_a_token() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("conf").join("config.json");
    let run = |args: &[&str]| neleus(&config).args(args).output().unwrap();
    let saved = || -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap()
    };

    let out = passed(run(&["use", "neleus://sekret@127.0.0.1:7117"]));
    assert!(!text(&out).contains("sekret"), "{}", text(&out));
    assert_eq!(
        saved(),
        serde_json::json!({"url": "http://127.0.0.1:7117", "token": "sekret"})
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&config).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let shown = text(&passed(run(&["use"])));
    assert!(shown.contains("http://127.0.0.1:7117"), "{shown}");
    assert!(shown.contains("config file"), "{shown}");
    assert!(!shown.contains("sekret"), "{shown}");

    // A URL of another shape is refused without repeating what it carried.
    for bad in [
        "ftp://sekret@host",
        "http://sekret@host:1",
        "neleus://sekret@",
    ] {
        let out = run(&["use", bad]);
        assert_eq!(out.status.code(), Some(1), "{bad}");
        assert!(!text(&out).contains("sekret"), "{}", text(&out));
    }
    assert_eq!(saved()["token"], "sekret");

    // A folder replaces the server and its token.
    let folder = tmp.path().join("db");
    passed(run(&["use", folder.to_str().unwrap()]));
    assert_eq!(saved(), serde_json::json!({"db": folder.to_str().unwrap()}));

    passed(run(&["use", "--clear"]));
    assert!(!config.exists());
    assert!(text(&passed(run(&["use"]))).contains("./neleus_db"));
    passed(run(&["use", "--clear"]));
}

#[test]
fn a_folder_command_refuses_a_url_default() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.json");
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    let run = |args: &[&str]| neleus(&config).args(args).output().unwrap();
    passed(run(&["use", "http://127.0.0.1:9"]));

    // Commands that read no store are not held up.
    passed(run(&["db", "init", dbs]));
    passed(run(&[
        "key",
        "generate",
        "--out",
        tmp.path().join("k").to_str().unwrap(),
    ]));

    let refused = neleus(&config)
        .current_dir(tmp.path())
        .args(["events", "list"])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert!(text(&refused).contains("--db"), "{}", text(&refused));
    assert!(!tmp.path().join("neleus_db").exists());
    passed(run(&["--db", dbs, "events", "list"]));
}

#[test]
fn db_durability_shows_and_saves_the_mode() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.json");
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    let run = |args: &[&str]| neleus(&config).args(args).output().unwrap();
    passed(run(&["db", "init", dbs]));
    let saved = || -> serde_json::Value {
        let raw = std::fs::read(db.join("meta").join("config.json")).unwrap();
        serde_json::from_slice(&raw).unwrap()
    };
    let secret = saved()["secret"].clone();

    let shown = passed(run(&["--db", dbs, "db", "durability"]));
    assert_eq!(String::from_utf8_lossy(&shown.stdout), "full\n");
    passed(run(&["--db", dbs, "db", "durability", "os"]));
    assert_eq!(saved()["durability"], "os");
    assert_eq!(saved()["secret"], secret);
    let shown = passed(run(&["--db", dbs, "db", "durability"]));
    assert_eq!(String::from_utf8_lossy(&shown.stdout), "os\n");
    // The database still opens, in the saved mode.
    passed(run(&["--db", dbs, "events", "list"]));

    let bad = run(&["--db", dbs, "db", "durability", "fast"]);
    assert_eq!(bad.status.code(), Some(1));
    assert_eq!(saved()["durability"], "os");

    passed(run(&["use", "http://127.0.0.1:9"]));
    let refused = run(&["db", "durability"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(text(&refused).contains("--db"), "{}", text(&refused));
}

#[test]
fn runs_commands_print_the_same_over_a_url() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.json");
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    passed(neleus(&config).args(["db", "init", dbs]).output().unwrap());
    let served = serve_new(dbs, &["--no-auth"]);
    let folder = |args: &[&str]| {
        let out = neleus(&config)
            .args(["--db", dbs, "runs"])
            .args(args)
            .output();
        passed(out.unwrap()).stdout
    };
    let url = |args: &[&str]| {
        let mut cmd = neleus(&config);
        cmd.args(["--url", &served.url, "runs"]).args(args);
        passed(cmd.current_dir(tmp.path()).output().unwrap()).stdout
    };
    let json = |raw: &[u8]| -> serde_json::Value { serde_json::from_slice(raw).unwrap() };

    // One run written each way; both are read back each way.
    let runf = tmp.path().join("run.json");
    let runfs = runf.to_str().unwrap();
    std::fs::write(
        &runf,
        br#"{"model":"m","prompt":"first","trace_id":"t1",
            "tool_calls":[{"tool":"fetch","input":"u","error":"timeout"}]}"#,
    )
    .unwrap();
    let first = json(&folder(&["put", "--file", runfs]));
    std::fs::write(&runf, br#"{"model":"m","prompt":"second","trace_id":"t1"}"#).unwrap();
    let second = json(&url(&["put", "--file", runfs]));
    let (a, b) = (
        first["manifest"].as_str().unwrap(),
        second["manifest"].as_str().unwrap(),
    );
    assert!(second["commit"].is_string(), "{second}");

    let out = tmp.path().join("out");
    let outs = out.to_str().unwrap();
    let reads: [&[&str]; 11] = [
        &["list"],
        &["list", "--where", "status=error"],
        &["show", "--trace", "t1"],
        &["show", "--run", a, "--json"],
        &["stats", "--group-by", "tool"],
        &["diff", a, b],
        &["fixture", a],
        &["dataset"],
        &["export", "--content", "--out", outs],
        &["report", "--trace", "t1", "--out", outs],
        &["report", "--trace", "t1", "--no-content", "--out", outs],
    ];
    for args in reads {
        let here = folder(args);
        let written = std::fs::read(&out).ok();
        let there = url(args);
        assert_eq!(
            String::from_utf8_lossy(&there),
            String::from_utf8_lossy(&here),
            "{args:?}"
        );
        assert!(!here.is_empty(), "{args:?}");
        assert_eq!(std::fs::read(&out).ok(), written, "{args:?}");
    }
    assert_eq!(json(&url(&["list"]))["matched"], 2);
    // A mistyped filter is refused before anything is sent.
    let typo = neleus(&config)
        .args([
            "--url",
            "http://127.0.0.1:9",
            "runs",
            "list",
            "--where",
            "statsu=error",
        ])
        .output()
        .unwrap();
    assert!(text(&typo).contains("statsu"), "{}", text(&typo));

    // Writes over a URL land in the folder.
    url(&["label", a, "wrong_answer"]);
    assert_eq!(
        json(&folder(&["list", "--where", "label=wrong_answer"]))["matched"],
        1
    );
    let fixed = json(&url(&[
        "dataset",
        "--name",
        "errors",
        "--where",
        "status=error",
    ]));
    let listed = folder(&["dataset"]);
    assert!(
        String::from_utf8_lossy(&listed).contains("errors"),
        "{fixed}"
    );
    let lesson = json(&url(&["lesson", "--text", "fetch times out", "--run", a]));
    assert!(lesson["commit"].is_string(), "{lesson}");

    // What the server refuses comes back as the command's error.
    let missing = neleus(&config)
        .args([
            "--url",
            &served.url,
            "runs",
            "show",
            "--run",
            &"0".repeat(64),
        ])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(1));
    assert!(!tmp.path().join("neleus_db").exists());
}

#[test]
fn mcp_answers_tools_over_a_url() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.json");
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    passed(neleus(&config).args(["db", "init", dbs]).output().unwrap());
    let runf = tmp.path().join("run.json");
    std::fs::write(&runf, br#"{"model":"m","prompt":"p","trace_id":"t1"}"#).unwrap();
    let put = ["--db", dbs, "runs", "put", "--file", runf.to_str().unwrap()];
    passed(neleus(&config).args(put).output().unwrap());
    let served = serve_new(dbs, &["--no-auth"]);

    let call = |id: u32, name: &str, args: serde_json::Value| {
        serde_json::json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": name, "arguments": args}})
        .to_string()
    };
    let lines = [
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.to_string(),
        call(2, "runs_list", serde_json::json!({"trace": "t1"})),
        call(
            3,
            "add_document",
            serde_json::json!({"source": "kb.md", "text": "refunds take thirty days"}),
        ),
        call(4, "search", serde_json::json!({"query": "refunds"})),
        call(
            5,
            "session_append",
            serde_json::json!({"session_id": "s", "content": "hello"}),
        ),
        call(6, "session_list", serde_json::json!({"session_id": "s"})),
        call(7, "run_show", serde_json::json!({"run": "0".repeat(64)})),
    ];
    let mut child = neleus(&config)
        .current_dir(tmp.path())
        .args(["--url", &served.url, "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin
        .write_all((lines.join("\n") + "\n").as_bytes())
        .unwrap();
    drop(stdin);
    let out = passed(child.wait_with_output().unwrap());
    let replies: Vec<serde_json::Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 7);
    let answer = |i: usize| -> (serde_json::Value, bool) {
        let result = &replies[i]["result"];
        let said = result["content"][0]["text"].as_str().unwrap();
        (
            serde_json::from_str(said).unwrap_or_else(|_| serde_json::json!(said)),
            result["isError"].as_bool().unwrap(),
        )
    };
    assert_eq!(replies[0]["result"]["tools"].as_array().unwrap().len(), 9);
    let (listed, failed) = answer(1);
    assert!(!failed && listed["matched"] == 1, "{listed}");
    let (added, failed) = answer(2);
    assert!(!failed && added["commit"].is_string(), "{added}");
    let (found, failed) = answer(3);
    assert!(!failed, "{found}");
    assert_eq!(found["commit"], added["commit"]);
    assert!(found["record"].is_string(), "{found}");
    assert!(
        found["hits"][0]["preview"]
            .as_str()
            .unwrap()
            .contains("thirty days")
    );
    assert!(!answer(4).1);
    assert_eq!(answer(5).0["turns"][0]["content"], "hello");
    // A refusal from the server is the tool's error.
    assert!(answer(6).1);
    // Nothing was opened or created on this side.
    assert!(!tmp.path().join("neleus_db").exists());
}

#[test]
fn hook_events_go_to_a_url_and_wait_in_a_queue_while_it_is_down() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("conf").join("config.json");
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    passed(neleus(&config).args(["db", "init", dbs]).output().unwrap());
    let (port, picking) = pick_port();
    let url = format!("http://127.0.0.1:{port}");
    let hook = |extra: &[&str], session: &str, prompt: &str| {
        let mut cmd = neleus(&config);
        cmd.args(["--url", &url, "hook"]).args(extra);
        feed_prompt(cmd, session, prompt)
    };
    let prompts = |trace: &str| -> Vec<String> {
        let show = ["--db", dbs, "runs", "show", "--trace", trace, "--json"];
        let shown = passed(neleus(&config).args(show).output().unwrap());
        let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap();
        let runs = shown["runs"].as_array().unwrap().iter();
        runs.map(|r| r["prompt"]["text"].as_str().unwrap().to_string())
            .collect()
    };
    let queued = || -> Vec<String> {
        let Ok(dir) = std::fs::read_dir(config.parent().unwrap().join("queue")) else {
            return vec![];
        };
        dir.map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
            .flat_map(|p| {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = std::fs::metadata(&p).unwrap().permissions().mode();
                    assert_eq!(mode & 0o777, 0o600);
                }
                let lines = std::fs::read_to_string(p).unwrap();
                lines.lines().map(str::to_string).collect::<Vec<_>>()
            })
            .collect()
    };

    // Nothing listens yet: the events are kept, in the order they came.
    hook(&[], "s1", "one");
    hook(&[], "s1", "two");
    let waiting = queued();
    assert_eq!(waiting.len(), 2, "{waiting:?}");
    assert!(waiting[0].contains("\"one\"") && waiting[1].contains("\"two\""));
    // A full queue takes no more.
    let queue = config.parent().unwrap().join("queue");
    let files = std::fs::read_dir(&queue)
        .unwrap()
        .map(|e| e.unwrap().path());
    let main: Vec<_> = files
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    assert_eq!(main.len(), 1);
    let held = std::fs::OpenOptions::new()
        .write(true)
        .open(&main[0])
        .unwrap();
    let (was, full) = (held.metadata().unwrap().len(), 64 * 1024 * 1024);
    held.set_len(full).unwrap();
    let said = hook(&[], "s1", "too many");
    assert!(said.contains("full") && said.lines().count() == 1, "{said}");
    assert_eq!(held.metadata().unwrap().len(), full);
    held.set_len(was).unwrap();
    // Another head waits in a queue of its own.
    hook(&["--head", "other"], "s1", "elsewhere");
    assert_eq!(queued().len(), 3);
    // Hooks running at once each keep their event.
    let at_once = |session: &'static str| {
        let hooks: Vec<_> = (0..6)
            .map(|i| {
                std::thread::spawn({
                    let (config, url) = (config.clone(), url.clone());
                    move || {
                        let mut cmd = neleus(&config);
                        cmd.args(["--url", &url, "hook"]);
                        feed_prompt(cmd, session, &format!("at once {i}"))
                    }
                })
            })
            .collect();
        hooks.into_iter().for_each(|h| drop(h.join().unwrap()));
    };
    at_once("s2");
    assert_eq!(queued().len(), 9);

    let _served = serve(dbs, port, &["--no-auth"]);
    drop(picking);
    hook(&[], "s1", "three");
    assert_eq!(prompts("s1"), ["one", "two", "three"]);
    assert_eq!(prompts("s2").len(), 6);
    assert_eq!(queued().len(), 1);
    // An event the server would not take is neither sent nor kept.
    let said = hook(&[], "s3", &"x".repeat(9 * 1024 * 1024));
    assert!(
        said.contains("8 MiB") && said.lines().count() == 1,
        "{said}"
    );
    // With the server up, each is sent once and none is left behind.
    at_once("s3");
    let mut sent = prompts("s3");
    sent.sort();
    assert_eq!(
        sent,
        (0..6).map(|i| format!("at once {i}")).collect::<Vec<_>>()
    );
    assert_eq!(queued().len(), 1);

    // The server signs its own commits, so a key here is refused.
    let key = tmp.path().join("k");
    let keys = key.to_str().unwrap();
    passed(
        neleus(&config)
            .args(["key", "generate", "--out", keys])
            .output()
            .unwrap(),
    );
    let said = hook(&["--sign-key", keys], "s1", "four");
    assert!(said.contains("--sign-key"), "{said}");
    assert_eq!(prompts("s1").len(), 3);
    let session = tmp.path().join("s.jsonl");
    std::fs::write(&session, b"").unwrap();
    let sessions = session.to_str().unwrap();
    let settings = tmp.path().join("settings.json");
    let installs: [&[&str]; 2] = [
        &["install", "--settings", settings.to_str().unwrap()],
        &["import", sessions],
    ];
    for command in installs {
        let mut cmd = neleus(&config);
        cmd.args(["--url", &url, "hook", "--sign-key", keys])
            .args(command);
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{command:?}");
        assert!(text(&out).contains("--sign-key"), "{}", text(&out));
    }
    assert!(!settings.exists());
}

#[test]
fn a_hook_event_the_server_refuses_is_not_queued() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("conf").join("config.json");
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    passed(neleus(&config).args(["db", "init", dbs]).output().unwrap());
    let add = [
        "--db", dbs, "--json", "auth", "add-key", "--id", "w", "--role", "writer",
    ];
    let token = json_str(
        &passed(neleus(&config).args(add).output().unwrap()),
        "token",
    );
    let served = serve_new(dbs, &[]);
    let hook = |token: Option<&str>, prompt: &str| {
        let mut cmd = neleus(&config);
        cmd.args(["--url", &served.url, "hook"]);
        if let Some(token) = token {
            cmd.env("NELEUS_DB_TOKEN", token);
        }
        feed_prompt(cmd, "s1", prompt)
    };
    let steps = || {
        let show = ["--db", dbs, "runs", "show", "--trace", "s1", "--json"];
        let shown = neleus(&config).args(show).output().unwrap();
        let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap_or_default();
        shown["runs"].as_array().map_or(0, Vec::len)
    };
    let queue = config.parent().unwrap().join("queue");
    let waiting = || {
        let files = std::fs::read_dir(&queue)
            .unwrap()
            .map(|e| e.unwrap().path());
        files
            .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
            .count()
    };

    // A key held to one tenant may not write this head.
    let add = [
        "--db", dbs, "--json", "auth", "add-key", "--id", "t", "--role", "writer", "--tenant",
        "acme",
    ];
    let held = json_str(
        &passed(neleus(&config).args(add).output().unwrap()),
        "token",
    );
    let said = hook(Some(&held), "refused");
    assert_eq!(said.lines().count(), 1, "{said}");
    assert!(said.contains("403"), "{said}");
    assert!(!said.contains(&held), "{said}");
    assert_eq!((steps(), waiting()), (0, 0));

    // A wrong token is the caller's to fix: the event waits for the right one.
    hook(Some("wrong"), "early");
    assert_eq!((steps(), waiting()), (0, 1));

    // The token is read from the environment, or from the saved default.
    assert_eq!(hook(Some(&token), "from env"), "");
    assert_eq!(steps(), 2);
    let conn = format!(
        "neleus://{token}@{}",
        served.url.trim_start_matches("http://")
    );
    passed(neleus(&config).args(["use", &conn]).output().unwrap());
    let mut saved = neleus(&config);
    saved.arg("hook").current_dir(tmp.path());
    assert_eq!(feed_prompt(saved, "s1", "from config"), "");
    assert_eq!((steps(), waiting()), (3, 0));
    assert!(!tmp.path().join("neleus_db").exists());
}

#[test]
fn hook_import_over_a_url_adds_what_folder_mode_adds() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.json");
    let (here, there) = (tmp.path().join("here"), tmp.path().join("there"));
    let (heres, theres) = (here.to_str().unwrap(), there.to_str().unwrap());
    for db in [heres, theres] {
        passed(neleus(&config).args(["db", "init", db]).output().unwrap());
    }
    let served = serve_new(theres, &["--no-auth"]);

    let line = |session: &str, kind: &str, second: u32, message: serde_json::Value| {
        serde_json::json!({"type": kind, "sessionId": session, "message": message,
            "timestamp": format!("2026-01-02T03:04:{second:02}.000Z")})
        .to_string()
    };
    let ask = |session: &str, second: u32| {
        line(
            session,
            "user",
            second,
            serde_json::json!({"role": "user", "content": "hello"}),
        )
    };
    let call = serde_json::json!({"model": "m", "content": [
        {"type": "tool_use", "id": "c1", "name": "Read", "input": {"file": "a"}}]});
    let result = serde_json::json!({"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "c1", "content": "text of a"}]});
    let dir = tmp.path().join("sessions");
    std::fs::create_dir(&dir).unwrap();
    let first = [
        ask("old", 1),
        line("old", "assistant", 2, call),
        line("old", "user", 3, result),
        "{ cut off".to_string(),
        ask("live", 4),
    ];
    std::fs::write(dir.join("a.jsonl"), first.join("\n")).unwrap();
    std::fs::write(
        dir.join("b.jsonl"),
        [ask("live", 5), ask("new", 6)].join("\n"),
    )
    .unwrap();
    let dirs = dir.to_str().unwrap();

    // Each store's hook recorded the session named `live`.
    let mut hooks = [neleus(&config), neleus(&config)];
    hooks[0].args(["--db", heres, "hook"]);
    hooks[1].args(["--url", &served.url, "hook"]);
    for hook in hooks {
        feed(hook, "live");
    }

    let import = |store: [&str; 2]| {
        let args = [store[0], store[1], "hook", "import", dirs];
        String::from_utf8(passed(neleus(&config).args(args).output().unwrap()).stdout).unwrap()
    };
    let folder = import(["--db", heres]);
    assert_eq!(
        folder,
        "3 runs added from 2 files; 1 sessions left out (recorded by the hook); 1 lines unreadable\n"
    );
    assert_eq!(import(["--url", &served.url]), folder);
    let tools = |db: &str| {
        let list = ["--db", db, "runs", "list", "--where", "tool=Read"];
        let listed = passed(neleus(&config).args(list).output().unwrap());
        let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
        listed["matched"].clone()
    };
    assert_eq!((tools(heres), tools(theres)), (1.into(), 1.into()));

    // The same files again add nothing.
    let again = import(["--url", &served.url]);
    assert!(
        again.starts_with("0 runs added from 2 files; 1 sessions left out"),
        "{again}"
    );
}

#[test]
fn a_subject_given_to_the_hook_reaches_a_url() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.json");
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    passed(neleus(&config).args(["db", "init", dbs]).output().unwrap());
    let served = serve_new(dbs, &["--no-auth"]);
    let hook = |subject: &str| {
        let mut cmd = neleus(&config);
        cmd.args(["--url", &served.url, "hook", "--subject", subject]);
        cmd
    };
    assert_eq!(feed_prompt(hook("user-1"), "s1", "typed"), "");
    let file = tmp.path().join("s2.jsonl");
    let line = r#"{"type":"user","sessionId":"s2","timestamp":"2026-01-02T03:04:05.678Z","message":{"role":"user","content":"filed"}}"#;
    std::fs::write(&file, line).unwrap();
    passed(hook("user-2").arg("import").arg(&file).output().unwrap());

    let subject = |trace: &str| {
        let show = ["--db", dbs, "runs", "show", "--trace", trace, "--json"];
        let shown = passed(neleus(&config).args(show).output().unwrap());
        let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap();
        shown["runs"][0]["subject"].clone()
    };
    assert_eq!(
        (subject("s1"), subject("s2")),
        ("user-1".into(), "user-2".into())
    );
}

#[test]
fn hook_install_over_a_url_writes_no_token() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.json");
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    passed(neleus(&config).args(["db", "init", dbs]).output().unwrap());
    let add = [
        "--db", dbs, "--json", "auth", "add-key", "--id", "w", "--role", "writer",
    ];
    let token = json_str(
        &passed(neleus(&config).args(add).output().unwrap()),
        "token",
    );
    let served = serve_new(dbs, &[]);
    let host = served.url.trim_start_matches("http://");
    let settings = tmp.path().join("settings.json");
    let settingss = settings.to_str().unwrap();
    let install = |url: &str| {
        let mut cmd = neleus(&config);
        cmd.env("NELEUS_DB_TOKEN", &token);
        cmd.args(["--url", url, "hook", "install", "--settings", settingss]);
        cmd.output().unwrap()
    };

    // A token in the URL would end up in the settings file.
    let refused = install(&format!("neleus://{token}@{host}"));
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        text(&refused).contains("neleus-db use"),
        "{}",
        text(&refused)
    );
    assert!(!text(&refused).contains(&token));
    assert!(!settings.exists());

    passed(install(&served.url));
    let once = std::fs::read_to_string(&settings).unwrap();
    assert_eq!(
        once.matches(&format!("--url '{}' hook --head ", served.url))
            .count(),
        5
    );
    assert!(!once.contains(&token) && !once.contains("--db"), "{once}");
    passed(install(&format!("neleus://{host}")));
    assert_eq!(std::fs::read_to_string(&settings).unwrap(), once);

    // The installed command records, with the token saved by `use`.
    passed(
        neleus(&config)
            .args(["use", &format!("neleus://{token}@{host}")])
            .output()
            .unwrap(),
    );
    let root: serde_json::Value = serde_json::from_str(&once).unwrap();
    let command = root["hooks"]["Stop"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    let mut sh = Command::new("sh");
    sh.args(["-c", command])
        .env("NELEUS_CONFIG", &config)
        .env_remove("NELEUS_DB_TOKEN");
    feed(sh, "s1");
    assert_eq!(steps(&config, dbs, "main", "s1").len(), 1);
}

#[test]
fn a_hook_that_cannot_find_its_store_still_exits_0() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.json");
    std::fs::write(&config, b"{ not json").unwrap();
    let mut hook = neleus(&config);
    hook.arg("hook").current_dir(tmp.path());
    let said = feed_prompt(hook, "s1", "typed");
    assert!(said.contains("config.json"), "{said}");

    let mut hook = neleus(&tmp.path().join("none.json"));
    hook.arg("hook")
        .env("NELEUS_URL", "ftp://host")
        .current_dir(tmp.path());
    let said = feed_prompt(hook, "s1", "typed");
    assert!(said.contains("NELEUS_URL"), "{said}");

    // A command someone runs by hand still fails aloud.
    let settings = tmp.path().join("settings.json");
    let install = ["hook", "install", "--settings", settings.to_str().unwrap()];
    let out = neleus(&config).args(install).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(!tmp.path().join("neleus_db").exists());
}

// The queue files under `conf/queue` beside the config file.
fn queue_files(config: &std::path::Path) -> Vec<std::path::PathBuf> {
    let Ok(dir) = std::fs::read_dir(config.parent().unwrap().join("queue")) else {
        return vec![];
    };
    dir.map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect()
}

// The runs of trace `trace` on `head`, oldest first; none when the head is empty.
fn steps(config: &std::path::Path, db: &str, head: &str, trace: &str) -> Vec<serde_json::Value> {
    let show = [
        "--db", db, "runs", "--head", head, "show", "--trace", trace, "--json",
    ];
    let shown = neleus(config).args(show).output().unwrap();
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap_or_default();
    shown["runs"].as_array().cloned().unwrap_or_default()
}

#[test]
fn a_queued_hook_event_keeps_its_time_and_is_stored_once() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("conf").join("config.json");
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    passed(neleus(&config).args(["db", "init", dbs]).output().unwrap());
    let (port, picking) = pick_port();
    let url = format!("http://127.0.0.1:{port}");
    let hook = |prompt: &str| {
        let mut cmd = neleus(&config);
        cmd.args(["--url", &url, "hook"]);
        feed_prompt(cmd, "s1", prompt)
    };

    // Nothing listens: the event waits with the time the hook saw it.
    hook("one");
    let files = queue_files(&config);
    assert_eq!(files.len(), 1);
    let line = std::fs::read_to_string(&files[0]).unwrap();
    let (seen, event) = line.trim_end().split_once('\t').expect("time, tab, event");
    assert!(seen.parse::<u64>().is_ok(), "{seen}");
    // Moved back, so the time kept is told apart from the time sent.
    let at = "1767225600";
    std::fs::write(&files[0], format!("{at}\t{event}\n")).unwrap();

    let _served = serve(dbs, port, &["--no-auth"]);
    drop(picking);
    // The server took the event and the hook never heard: it is sent again.
    let named = [("x-neleus-head", "main"), ("x-neleus-time", at)];
    let body = Some(event.as_bytes());
    neleus_db::sync::http_request(&url, "POST", "/v1/runs/hook", None, &named, body).unwrap();
    hook("two");

    let runs = steps(&config, dbs, "main", "s1");
    let prompts: Vec<&str> = runs
        .iter()
        .map(|r| r["prompt"]["text"].as_str().unwrap())
        .collect();
    assert_eq!(prompts, ["one", "two"]);
    assert_eq!(runs[0]["started_at"], 1_767_225_600u64);
    assert!(queue_files(&config).is_empty());
}

#[test]
fn hook_import_over_a_url_first_sends_what_the_hook_queued() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("conf").join("config.json");
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    passed(neleus(&config).args(["db", "init", dbs]).output().unwrap());
    let (port, picking) = pick_port();
    let url = format!("http://127.0.0.1:{port}");
    let mut hook = neleus(&config);
    hook.args(["--url", &url, "hook"]);
    feed(hook, "live");
    assert_eq!(queue_files(&config).len(), 1);

    let _served = serve(dbs, port, &["--no-auth"]);
    drop(picking);
    let file = tmp.path().join("live.jsonl");
    let line = r#"{"type":"user","sessionId":"live","timestamp":"2026-01-02T03:04:05.678Z","message":{"role":"user","content":"fix the test"}}"#;
    std::fs::write(&file, line).unwrap();
    let import = ["--url", &url, "hook", "import", file.to_str().unwrap()];
    let out = passed(neleus(&config).args(import).output().unwrap());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "0 runs added from 1 files; 1 sessions left out (recorded by the hook); 0 lines unreadable\n"
    );
    assert_eq!(steps(&config, dbs, "main", "live").len(), 1);
    assert!(queue_files(&config).is_empty());
}

#[test]
fn a_line_break_in_the_head_or_subject_is_refused_before_it_is_sent() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("conf").join("config.json");
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    passed(neleus(&config).args(["db", "init", dbs]).output().unwrap());
    let served = serve_new(dbs, &["--no-auth"]);
    let second_header = "u\r\nx-neleus-head: other";

    let mut hook = neleus(&config);
    hook.args(["--url", &served.url, "hook", "--subject", second_header]);
    let said = feed_prompt(hook, "s1", "typed");
    assert!(
        said.contains("line break") && said.lines().count() == 1,
        "{said}"
    );
    let on = |head: &str| steps(&config, dbs, head, "s1").len();
    assert_eq!((on("main"), on("other")), (0, 0));
    assert!(queue_files(&config).is_empty());

    let settings = tmp.path().join("settings.json");
    let mut install = neleus(&config);
    install.args(["--url", &served.url, "hook", "--subject", second_header]);
    install.args(["install", "--settings", settings.to_str().unwrap()]);
    let out = install.output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(!settings.exists());
}

#[test]
fn a_queue_line_cut_short_costs_only_its_own_event() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("conf").join("config.json");
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    passed(neleus(&config).args(["db", "init", dbs]).output().unwrap());
    let (port, picking) = pick_port();
    let url = format!("http://127.0.0.1:{port}");
    let hook = |prompt: &str| {
        let mut cmd = neleus(&config);
        cmd.args(["--url", &url, "hook"]);
        feed_prompt(cmd, "s1", prompt)
    };

    // A hook stopped mid-write: the line ends inside a character, with no end.
    hook("caf\u{e9}");
    let files = queue_files(&config);
    let held = std::fs::OpenOptions::new()
        .write(true)
        .open(&files[0])
        .unwrap();
    held.set_len(held.metadata().unwrap().len() - 4).unwrap();
    hook("two");

    let _served = serve(dbs, port, &["--no-auth"]);
    drop(picking);
    let said = hook("three");
    assert_eq!(said.lines().count(), 1, "{said}");
    let runs = steps(&config, dbs, "main", "s1");
    let prompts: Vec<&str> = runs
        .iter()
        .map(|r| r["prompt"]["text"].as_str().unwrap())
        .collect();
    assert_eq!(prompts, ["two", "three"]);
    assert!(queue_files(&config).is_empty());
}

#[test]
fn mcp_proves_a_chunk_over_a_url_for_a_key_held_to_one_tenant() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.json");
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    passed(neleus(&config).args(["db", "init", dbs]).output().unwrap());
    let add = [
        "--db", dbs, "--json", "auth", "add-key", "--id", "t", "--role", "writer", "--tenant",
        "acme",
    ];
    let token = json_str(
        &passed(neleus(&config).args(add).output().unwrap()),
        "token",
    );
    let served = serve_new(dbs, &[]);
    // One tool call per process; the tool's answer and whether it failed.
    let call = |name: &str, args: serde_json::Value| -> (serde_json::Value, bool) {
        let line = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": args}});
        let mut child = neleus(&config)
            .current_dir(tmp.path())
            .env("NELEUS_DB_TOKEN", &token)
            .args(["--url", &served.url, "mcp", "--head", "acme/main"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(format!("{line}\n").as_bytes()).unwrap();
        drop(stdin);
        let out = passed(child.wait_with_output().unwrap());
        let reply: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let said = reply["result"]["content"][0]["text"].as_str().unwrap();
        (
            serde_json::from_str(said).unwrap_or_else(|_| serde_json::json!(said)),
            reply["result"]["isError"].as_bool().unwrap(),
        )
    };
    let document = serde_json::json!({"source": "kb.md", "text": "refunds take thirty days"});
    let (added, failed) = call("add_document", document);
    assert!(!failed, "{added}");
    let (found, failed) = call("search", serde_json::json!({"query": "refunds"}));
    assert!(!failed, "{found}");
    let asked = serde_json::json!({"commit": found["commit"], "chunk": found["hits"][0]["chunk"]});
    let (proof, failed) = call("prove_chunk", asked);
    assert!(!failed, "{proof}");

    use base64::Engine as _;
    let cbor = base64::engine::general_purpose::STANDARD
        .decode(proof["proof_cbor"].as_str().unwrap())
        .unwrap();
    let file = tmp.path().join("proof.cbor");
    std::fs::write(&file, cbor).unwrap();
    let verify = ["proof", "verify-chunk", file.to_str().unwrap()];
    passed(neleus(&config).args(verify).output().unwrap());
}

#[test]
fn a_tool_call_in_one_session_file_does_not_take_a_result_from_the_next() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.json");
    let (here, there) = (tmp.path().join("here"), tmp.path().join("there"));
    let (heres, theres) = (here.to_str().unwrap(), there.to_str().unwrap());
    for db in [heres, theres] {
        passed(neleus(&config).args(["db", "init", db]).output().unwrap());
    }
    let served = serve_new(theres, &["--no-auth"]);
    let line = |kind: &str, second: u32, block: serde_json::Value| {
        serde_json::json!({"type": kind, "sessionId": "s", "message": {"content": [block]},
            "timestamp": format!("2026-01-02T03:04:{second:02}.000Z")})
        .to_string()
    };
    let call = serde_json::json!({"type": "tool_use", "id": "c1", "name": "Read", "input": "a"});
    let result = serde_json::json!({"type": "tool_result", "tool_use_id": "c1", "content": "read"});
    let dir = tmp.path().join("sessions");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("a.jsonl"), line("assistant", 1, call)).unwrap();
    std::fs::write(dir.join("b.jsonl"), line("user", 2, result)).unwrap();

    for store in [["--db", heres], ["--url", &served.url]] {
        let import = [store[0], store[1], "hook", "import", dir.to_str().unwrap()];
        let out = passed(neleus(&config).args(import).output().unwrap());
        let said = String::from_utf8(out.stdout).unwrap();
        assert!(
            said.starts_with("0 runs added from 2 files"),
            "{store:?}: {said}"
        );
    }
}

#[test]
fn a_hook_event_answered_404_waits_in_the_queue() {
    use std::io::Read;
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("conf").join("config.json");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut seen = Vec::new();
        let mut buf = [0u8; 4096];
        // The event is one flat JSON object: read to its end, then answer.
        while !seen.ends_with(b"}") {
            let n = stream.read(&mut buf).unwrap();
            seen.extend_from_slice(&buf[..n]);
        }
        let body = r#"{"error":"no such route","code":"not_found"}"#;
        let head = "HTTP/1.1 404 Not Found\r\ncontent-length";
        write!(stream, "{head}: {}\r\n\r\n{body}", body.len()).unwrap();
    });
    let mut hook = neleus(&config);
    hook.args(["--url", &url, "hook"]);
    let said = feed_prompt(hook, "s1", "typed");
    peer.join().unwrap();
    // The URL does not lead to the route: the event is not at fault.
    assert!(said.contains("queued") && said.contains("404"), "{said}");
    assert_eq!(queue_files(&config).len(), 1);
}

#[test]
fn a_folder_command_takes_neleus_db_when_neleus_url_names_the_store() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.json");
    let db = tmp.path().join("db");
    let dbs = db.to_str().unwrap();
    passed(neleus(&config).args(["db", "init", dbs]).output().unwrap());
    let events = |folder: Option<&str>| {
        let mut cmd = neleus(&config);
        cmd.env("NELEUS_URL", "http://127.0.0.1:9")
            .current_dir(tmp.path());
        if let Some(folder) = folder {
            cmd.env("NELEUS_DB", folder);
        }
        cmd.args(["events", "list"]).output().unwrap()
    };
    passed(events(Some(dbs)));

    // The saved folder serves too; with none named it still stops.
    std::fs::write(&config, format!(r#"{{"db":{dbs:?}}}"#)).unwrap();
    passed(events(None));
    std::fs::remove_file(&config).unwrap();
    let refused = events(None);
    assert_eq!(refused.status.code(), Some(1));
    assert!(text(&refused).contains("NELEUS_DB"), "{}", text(&refused));
    assert!(!tmp.path().join("neleus_db").exists());
}
