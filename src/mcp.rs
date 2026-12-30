//! MCP server over stdio: newline-delimited JSON-RPC 2.0. Tools act on one
//! head through the in-process engine or a server's routes, so a search here
//! is recorded like any other. Nothing but protocol messages may be written
//! to the output.

use std::io::{BufRead, Write};

use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};

use crate::engine::{Engine, SearchFilter, SearchQuery};
use crate::hash::Hash;
use crate::manifest::ChunkingSpec;
use crate::policy::{WriteContext, enforce_write};
use crate::remote::{Server, on_head};

/// Stateless revision: each request names its version in `_meta`.
const PROTOCOL_VERSION: &str = "2026-07-28";
/// `initialize` handshake revisions, newest first; an unknown client version gets the newest.
const HANDSHAKE_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const PRINCIPAL: &str = "mcp";
const MAX_TOP_K: u64 = 50;

const META: &str = "io.modelcontextprotocol/";
/// The tool list is fixed for the life of the process.
const LIST_TTL_MS: u64 = 3_600_000;

/// Serve until `input` closes.
pub fn serve(engine: &Engine, head: &str, input: impl BufRead, output: impl Write) -> Result<()> {
    serve_with(head, input, output, &|name, args| {
        engine.sync_erasure()?;
        call(engine, head, name, args)
    })
}

/// `serve`, with each tool answered by the matching route of `server`.
pub fn serve_remote(
    server: &Server,
    head: &str,
    input: impl BufRead,
    output: impl Write,
) -> Result<()> {
    serve_with(head, input, output, &|name, args| {
        call_remote(server, head, name, args)
    })
}

type Call<'a> = &'a dyn Fn(&str, &Value) -> Result<Value>;

fn serve_with(head: &str, input: impl BufRead, mut output: impl Write, call: Call) -> Result<()> {
    // A pack merge a call queues runs once its reply is out.
    let _held = crate::atomic::hold_later();
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => handle(head, &msg, call),
            Err(e) => Some(error(Value::Null, -32700, &format!("parse error: {e}"))),
        };
        if let Some(reply) = reply {
            writeln!(output, "{reply}")?;
            output.flush()?;
        }
        crate::atomic::run_held();
    }
    Ok(())
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn server_info() -> Value {
    json!({"name": "neleus-db", "version": env!("CARGO_PKG_VERSION")})
}

fn instructions(head: &str) -> String {
    format!(
        "Verifiable memory on head '{head}'. Every search is recorded in a tamper-evident \
         log; keep the `record` and `commit` a search returns with any answer built on it."
    )
}

// `None` for notifications, which take no reply.
fn handle(head: &str, msg: &Value, call: Call) -> Option<Value> {
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        return Some(error(Value::Null, -32600, "invalid request"));
    };
    let id = msg.get("id")?.clone();
    let params = msg.get("params").unwrap_or(&Value::Null);
    let field = |name: &str| params["_meta"].get(format!("{META}{name}"));
    let stateless = field("protocolVersion").is_some()
        || matches!(method, "server/discover" | "subscriptions/listen");
    if stateless {
        let Some(asked) = field("protocolVersion").and_then(Value::as_str) else {
            return Some(error(id, -32602, "_meta needs a protocolVersion string"));
        };
        if asked != PROTOCOL_VERSION {
            let mut reply = error(id, -32022, "unsupported protocol version");
            reply["error"]["data"] = json!({"supported": [PROTOCOL_VERSION], "requested": asked});
            return Some(reply);
        }
        if !field("clientCapabilities").is_some_and(Value::is_object) {
            return Some(error(id, -32602, "_meta needs a clientCapabilities object"));
        }
    }
    let mut result = match method {
        "server/discover" => json!({
            "supportedVersions": [PROTOCOL_VERSION],
            "capabilities": {"tools": {}},
            "instructions": instructions(head),
        }),
        // Nothing here ever changes, so the stream opens with no notification types.
        "subscriptions/listen" => {
            return Some(json!({
                "jsonrpc": "2.0",
                "method": "notifications/subscriptions/acknowledged",
                "params": {
                    "_meta": {format!("{META}subscriptionId"): id},
                    "notifications": {},
                },
            }));
        }
        "initialize" if !stateless => {
            let asked = params.get("protocolVersion").and_then(Value::as_str);
            let version = HANDSHAKE_VERSIONS
                .iter()
                .find(|v| Some(**v) == asked)
                .unwrap_or(&HANDSHAKE_VERSIONS[0]);
            json!({
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": server_info(),
                "instructions": instructions(head),
            })
        }
        "ping" if !stateless => json!({}),
        "tools/list" => json!({"tools": tools()}),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").unwrap_or(&Value::Null);
            if !tools().iter().any(|t| t["name"] == name) {
                return Some(error(id, -32602, &format!("unknown tool '{name}'")));
            }
            let (text, failed) = match call(name, args) {
                Ok(v) => (v.to_string(), false),
                Err(e) => (e.to_string(), true),
            };
            json!({"content": [{"type": "text", "text": text}], "isError": failed})
        }
        other => return Some(error(id, -32601, &format!("method '{other}' not found"))),
    };
    if stateless {
        result["resultType"] = json!("complete");
        result["_meta"] = json!({format!("{META}serverInfo"): server_info()});
        if matches!(method, "server/discover" | "tools/list") {
            result["ttlMs"] = json!(LIST_TTL_MS);
            result["cacheScope"] = json!("public");
        }
    }
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

fn tools() -> Vec<Value> {
    let tool = |name: &str,
                title: &str,
                read_only: bool,
                description: &str,
                properties: Value,
                required: &[&str]| {
        json!({
            "name": name,
            "title": title,
            "description": description,
            "inputSchema": {"type": "object", "properties": properties, "required": required},
            "annotations": {
                "title": title,
                "readOnlyHint": read_only,
                "destructiveHint": false,
                "openWorldHint": false,
            },
        })
    };
    let text = |description: &str| json!({"type": "string", "description": description});
    vec![
        tool(
            "search",
            "Search documents",
            // Not read-only: every search appends a record.
            false,
            "Search stored documents by keywords. The search is recorded. Returns matching \
             chunks with their text, plus the `commit` searched and the `record` hash that \
             proves this search happened.",
            json!({
                "query": text("Words to search for."),
                "top_k": {"type": "integer", "description": "Results to return (default 5, max 50)."},
                "commit": text("Search this past commit instead of the newest."),
                "doc_type": text("Only documents of this type, e.g. `lesson`."),
            }),
            &["query"],
        ),
        tool(
            "add_document",
            "Add a document",
            false,
            "Store a document so later searches can find it. Returns the new `commit`.",
            json!({
                "source": text("Name or origin of the document, e.g. a file name or URL."),
                "text": text("The document's full text."),
            }),
            &["source", "text"],
        ),
        tool(
            "prove_chunk",
            "Prove a search result",
            true,
            "Make an offline-checkable proof that a chunk was stored at a commit. Returns \
             base64 `proof_cbor` for `neleus-verify --chunk-proof <file>`.",
            json!({
                "commit": text("Commit hash from a search result."),
                "chunk": text("Chunk hash from a search result."),
                "anchor": {"type": "boolean", "description": "Tie the proof to the head's latest checkpoint."},
            }),
            &["commit", "chunk"],
        ),
        tool(
            "session_append",
            "Save a session turn",
            false,
            "Save one turn of conversation memory under a session id.",
            json!({
                "session_id": text("Session to append to."),
                "content": text("What to remember."),
                "role": text("Who said it: user, assistant, tool, summary."),
                "ttl_secs": {"type": "integer", "description": "Forget after this many seconds."},
            }),
            &["session_id", "content"],
        ),
        tool(
            "session_list",
            "Read a session",
            true,
            "Read back a session's saved turns, oldest first.",
            json!({"session_id": text("Session to read.")}),
            &["session_id"],
        ),
        tool(
            "lesson_add",
            "Save a lesson",
            false,
            "Store a lesson learned from past runs so later searches with `doc_type` \
             `lesson` find it. Erasing the runs' subject removes the lesson.",
            json!({
                "text": text("The lesson, in a sentence or two."),
                "runs": {"type": "array", "items": {"type": "string"},
                         "description": "Hashes of the runs it was drawn from (1 to 16)."},
            }),
            &["text", "runs"],
        ),
        tool(
            "runs_list",
            "List agent runs",
            true,
            "List recorded agent runs, newest first, with their tool calls, errors, token use \
             and flags. Every filter is optional.",
            json!({
                "status": text("`ok` or `error` (the call or one of its tool calls failed)."),
                "tool": text("Only runs that called this tool."),
                "error": text("Only runs with this error class, e.g. `timeout`."),
                "flag": text("One of: run_error, tool_error, no_result, repeated_call, loop_end, zero_hits."),
                "agent": text("Only this agent."),
                "trace": text("Only this trace (one task or session)."),
                "label": text("Only runs carrying this label."),
                "text": text("Words that must all appear in the run's prompt, output or tool data."),
                "from": {"type": "integer", "description": "Happened at or after this Unix time."},
                "to": {"type": "integer", "description": "Happened at or before this Unix time."},
                "limit": {"type": "integer", "description": "Runs to return (default 100, max 1000)."},
            }),
            &[],
        ),
        tool(
            "runs_stats",
            "Summarize agent runs",
            true,
            "Count recorded runs: totals, counts per group, repeated tool calls, unusually \
             large runs. Takes the filters of `runs_list`.",
            json!({
                "group_by": text("tool, error, agent, model, flag, label, trace, subject, prompt or kind."),
                "bucket": {"type": "integer", "description": "Also split by time, in seconds per bucket."},
                "status": text("`ok` or `error`."),
                "tool": text("Only runs that called this tool."),
                "agent": text("Only this agent."),
                "from": {"type": "integer", "description": "Happened at or after this Unix time."},
                "to": {"type": "integer", "description": "Happened at or before this Unix time."},
            }),
            &[],
        ),
        tool(
            "run_show",
            "Show a run",
            true,
            "Read one run in full (prompt, tool inputs and outputs, output), or every run of \
             a trace in order. Give `run` or `trace`.",
            json!({
                "run": text("Run hash from `runs_list`."),
                "trace": text("Trace id."),
            }),
            &[],
        ),
    ]
}

fn text_arg<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("'{key}' is required and must be a string"))
}

fn hash_arg(args: &Value, key: &str) -> Result<Hash> {
    text_arg(args, key)?
        .parse()
        .map_err(|e| anyhow!("'{key}' is not a hash: {e}"))
}

fn call(engine: &Engine, head: &str, name: &str, args: &Value) -> Result<Value> {
    let db = engine.db();
    let gate = |op: &'static str| {
        enforce_write(
            db,
            &WriteContext {
                op,
                head,
                principal: Some(PRINCIPAL),
                has_provenance: false,
            },
        )
    };
    match name {
        "search" => {
            let query = text_arg(args, "query")?;
            if query.len() > crate::engine::MAX_QUERY_BYTES {
                bail!("'query' exceeds 64 KiB");
            }
            let top_k = args.get("top_k").and_then(Value::as_u64).unwrap_or(5);
            let commit = match args.get("commit") {
                None | Some(Value::Null) => None,
                Some(_) => Some(hash_arg(args, "commit")?),
            };
            gate("search")?;
            let found = engine.search(
                head,
                commit,
                SearchQuery::Hybrid {
                    text: Some(query),
                    embedding: None,
                },
                top_k.clamp(1, MAX_TOP_K) as usize,
                &SearchFilter {
                    doc_type: args
                        .get("doc_type")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    ..Default::default()
                },
                Some(PRINCIPAL),
            )?;
            let blobs = db.blob_store.for_head(head);
            let hits = found
                .hits
                .iter()
                .map(|h| {
                    Ok(json!({
                        "chunk": h.chunk_hash.to_string(),
                        "score": h.score,
                        "text": String::from_utf8_lossy(&blobs.get(h.chunk_hash)?),
                    }))
                })
                .collect::<Result<Vec<Value>>>()?;
            Ok(json!({
                "head": head,
                "commit": found.commit.to_string(),
                "record": found.record.to_string(),
                "hits": hits,
            }))
        }
        "add_document" => {
            let (source, text) = (text_arg(args, "source")?, text_arg(args, "text")?);
            gate("documents")?;
            let spec = ChunkingSpec {
                method: "fixed".into(),
                chunk_size: 512,
                overlap: 64,
            };
            let (manifest, commit) =
                engine.put_document(head, source, text.as_bytes(), spec, None, PRINCIPAL)?;
            Ok(json!({"manifest": manifest.to_string(), "commit": commit.to_string()}))
        }
        "prove_chunk" => {
            let (commit, chunk) = (hash_arg(args, "commit")?, hash_arg(args, "chunk")?);
            let tip = engine.resolve_commit(head)?;
            if commit != tip && !crate::sync::is_ancestor(db, commit, tip)? {
                bail!("commit {commit} is not in the history of head '{head}'");
            }
            let proof = if args.get("anchor").and_then(Value::as_bool) == Some(true) {
                engine.prove_anchored(head, commit, chunk, true)?
            } else {
                engine.prove(commit, chunk, true)?
            };
            use base64::Engine as _;
            let proof_cbor = base64::engine::general_purpose::STANDARD
                .encode(crate::canonical::to_cbor(&proof)?);
            Ok(json!({"proof_cbor": proof_cbor}))
        }
        "session_append" => {
            let (session, content) = (text_arg(args, "session_id")?, text_arg(args, "content")?);
            gate("sessions")?;
            let (seq, content_hash) = engine.sessions().append(
                head,
                session,
                args.get("role").and_then(Value::as_str),
                content.as_bytes(),
                args.get("ttl_secs").and_then(Value::as_u64),
            )?;
            Ok(json!({"seq": seq, "content_hash": content_hash.to_string()}))
        }
        "session_list" => {
            let sessions = engine.sessions();
            let now = crate::clock::now_unix()?;
            let turns = sessions
                .list(head, text_arg(args, "session_id")?, Some(now))?
                .iter()
                .map(|r| {
                    Ok(json!({
                        "seq": r.seq,
                        "role": r.role,
                        "created_at": r.created_at,
                        "content": String::from_utf8_lossy(&sessions.content(r)?),
                    }))
                })
                .collect::<Result<Vec<Value>>>()?;
            Ok(json!({"turns": turns}))
        }
        "lesson_add" => {
            gate("documents")?;
            crate::runs::lesson(engine, head, PRINCIPAL, None, args)
        }
        "runs_list" => crate::runs::list(engine, head, args),
        "runs_stats" => crate::runs::stats(engine, head, args),
        "run_show" => crate::runs::show(engine, head, args),
        other => bail!("unknown tool '{other}'"),
    }
}

fn call_remote(server: &Server, head: &str, name: &str, args: &Value) -> Result<Value> {
    let (path, body) = match name {
        "search" => {
            let query = text_arg(args, "query")?;
            let top_k = args.get("top_k").and_then(Value::as_u64).unwrap_or(5);
            let body = json!({
                "at": head,
                "query": query,
                "mode": "hybrid",
                "top_k": top_k.clamp(1, MAX_TOP_K),
                "commit": args.get("commit"),
                "filter": {"doc_type": args.get("doc_type")},
            });
            // The route answers with a preview of each chunk, not its text.
            let found = server.post_json("/v1/search", &body)?;
            return Ok(json!({
                "head": head,
                "commit": found["commit"],
                "record": found["audit_manifest"],
                "hits": found["hits"],
            }));
        }
        "add_document" => {
            let (source, text) = (text_arg(args, "source")?, text_arg(args, "text")?);
            ("/v1/documents", json!({"source": source, "text": text}))
        }
        "prove_chunk" => {
            let anchor = args.get("anchor").and_then(Value::as_bool) == Some(true);
            let ask = |content: bool| {
                let body = json!({
                    "commit": text_arg(args, "commit")?,
                    "chunk": text_arg(args, "chunk")?,
                    "include_content": content,
                    "anchor_head": anchor.then_some(head),
                });
                server.post_json("/v1/proofs/chunk", &on_head(head, &body))
            };
            // A key held to one tenant is refused the chunk's text; the proof
            // stands without it.
            return ask(true).or_else(|e| match e.to_string().starts_with("forbidden") {
                true => ask(false),
                false => Err(e),
            });
        }
        "session_append" => {
            let body = json!({
                "session_id": text_arg(args, "session_id")?,
                "content": text_arg(args, "content")?,
                "role": args.get("role"),
                "ttl_secs": args.get("ttl_secs"),
            });
            ("/v1/sessions/append", body)
        }
        "session_list" => {
            let body = json!({"session_id": text_arg(args, "session_id")?});
            ("/v1/sessions/list", body)
        }
        "lesson_add" => ("/v1/runs/lesson", args.clone()),
        "runs_list" => ("/v1/runs/list", args.clone()),
        "runs_stats" => ("/v1/runs/stats", args.clone()),
        "run_show" => ("/v1/runs/show", args.clone()),
        other => bail!("tool '{other}' needs a local folder: start with --db"),
    };
    server.post_json(path, &on_head(head, &body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;
    use tempfile::TempDir;

    fn engine() -> (TempDir, Engine) {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        (tmp, Engine::open(&root).unwrap())
    }

    // One reply per request that carries an id.
    fn run(engine: &Engine, lines: &[String]) -> Vec<Value> {
        let mut out = Vec::new();
        serve(engine, "main", lines.join("\n").as_bytes(), &mut out).unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn call_tool(engine: &Engine, name: &str, args: Value) -> (Value, bool) {
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": args}});
        let result = run(engine, &[req.to_string()]).remove(0)["result"].take();
        let text = result["content"][0]["text"].as_str().unwrap();
        let failed = result["isError"].as_bool().unwrap();
        (
            serde_json::from_str(text).unwrap_or_else(|_| json!(text)),
            failed,
        )
    }

    #[test]
    fn a_merge_a_call_queues_runs_once_its_reply_is_out() {
        use std::cell::RefCell;
        use std::rc::Rc;
        struct Out(Rc<RefCell<Vec<&'static str>>>);
        impl Write for Out {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.0.borrow_mut().push("reply");
                Ok(())
            }
        }
        let seen = Rc::new(RefCell::new(Vec::new()));
        let call: Call = &|_, _| {
            let seen = Rc::clone(&seen);
            crate::atomic::batched(|| {
                crate::atomic::later(Box::new(move || seen.borrow_mut().push("merge")));
                Ok(json!({}))
            })
        };
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "session_list", "arguments": {}}});
        let lines = format!("{req}\n{req}\n");
        serve_with("main", lines.as_bytes(), Out(Rc::clone(&seen)), call).unwrap();
        assert_eq!(*seen.borrow(), ["reply", "merge", "reply", "merge"]);
    }

    #[test]
    fn handshake_lists_tools_and_ignores_notifications() {
        let (_tmp, engine) = engine();
        let init = |v: &str| {
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": v}})
            .to_string()
        };
        let replies = run(
            &engine,
            &[
                init("2025-03-26"),
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.into(),
                init("1999-01-01"),
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.into(),
                "not json".into(),
                r#"{"jsonrpc":"2.0","id":3,"method":"resources/list"}"#.into(),
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"drop"}}"#.into(),
            ],
        );
        assert_eq!(replies.len(), 6);
        assert_eq!(replies[0]["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(
            replies[1]["result"]["protocolVersion"],
            HANDSHAKE_VERSIONS[0]
        );
        let names: Vec<&str> = replies[2]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "search",
                "add_document",
                "prove_chunk",
                "session_append",
                "session_list",
                "lesson_add",
                "runs_list",
                "runs_stats",
                "run_show"
            ]
        );
        let read_only: Vec<&str> = replies[2]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|t| t["annotations"]["readOnlyHint"] == true)
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            read_only,
            [
                "prove_chunk",
                "session_list",
                "runs_list",
                "runs_stats",
                "run_show"
            ]
        );
        assert_eq!(replies[3]["error"]["code"], -32700);
        assert_eq!(replies[4]["error"]["code"], -32601);
        assert_eq!(replies[5]["error"]["code"], -32602);
    }

    #[test]
    fn stateless_requests_need_no_handshake() {
        let (_tmp, engine) = engine();
        let ask = |method: &str, mut params: Value, meta: Value| {
            params["_meta"] = meta;
            let req = json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": params});
            run(&engine, &[req.to_string()]).remove(0)
        };
        let meta = json!({
            "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientCapabilities": {},
        });

        let found = ask("server/discover", json!({}), meta.clone());
        assert_eq!(
            found["result"]["supportedVersions"],
            json!([PROTOCOL_VERSION])
        );
        let listed = ask("tools/list", json!({}), meta.clone());
        for reply in [&found, &listed] {
            let result = &reply["result"];
            assert_eq!(result["resultType"], "complete");
            assert_eq!(result["cacheScope"], "public");
            assert!(result["ttlMs"].is_u64());
            let server = &result["_meta"]["io.modelcontextprotocol/serverInfo"];
            assert_eq!(server["name"], "neleus-db");
        }
        let call = json!({"name": "session_list", "arguments": {"session_id": "s"}});
        let called = ask("tools/call", call, meta.clone());
        assert_eq!(called["result"]["resultType"], "complete");
        assert_eq!(called["result"]["isError"], false);

        let ack = ask("subscriptions/listen", json!({}), meta.clone());
        assert_eq!(ack["method"], "notifications/subscriptions/acknowledged");
        assert_eq!(
            ack["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"],
            7
        );

        for gone in ["initialize", "ping"] {
            let reply = ask(gone, json!({}), meta.clone());
            assert_eq!(reply["error"]["code"], -32601, "{gone}");
        }
        let mut old = meta.clone();
        old["io.modelcontextprotocol/protocolVersion"] = json!("1900-01-01");
        let refused = ask("tools/list", json!({}), old);
        assert_eq!(refused["error"]["code"], -32022);
        assert_eq!(
            refused["error"]["data"],
            json!({"supported": [PROTOCOL_VERSION], "requested": "1900-01-01"})
        );
        let version_only = json!({"io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION});
        for bad in [json!({}), version_only] {
            let reply = ask("server/discover", json!({}), bad);
            assert_eq!(reply["error"]["code"], -32602);
        }
    }

    #[test]
    fn a_search_is_recorded_and_its_hit_proves() {
        let (_tmp, engine) = engine();
        let (added, failed) = call_tool(
            &engine,
            "add_document",
            json!({"source": "kb.md", "text": "refunds are issued within thirty days"}),
        );
        assert!(!failed, "{added}");
        let (found, failed) = call_tool(&engine, "search", json!({"query": "refunds"}));
        assert!(!failed, "{found}");
        assert_eq!(found["commit"], added["commit"]);
        assert!(
            found["hits"][0]["text"]
                .as_str()
                .unwrap()
                .contains("thirty days")
        );
        let (record, qm) = crate::audit::tip_record(engine.db(), "main")
            .unwrap()
            .unwrap();
        assert_eq!(found["record"], record.to_string());
        assert_eq!(qm.principal.as_deref(), Some(PRINCIPAL));

        let (proved, failed) = call_tool(
            &engine,
            "prove_chunk",
            json!({"commit": found["commit"], "chunk": found["hits"][0]["chunk"]}),
        );
        assert!(!failed, "{proved}");
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(proved["proof_cbor"].as_str().unwrap())
            .unwrap();
        let proof: crate::ChunkProof = crate::canonical::from_cbor(&bytes).unwrap();
        crate::verify_chunk_proof(&proof).unwrap();

        let (why, failed) = call_tool(&engine, "search", json!({}));
        assert!(failed && why.as_str().unwrap().contains("'query'"), "{why}");
    }

    #[test]
    fn session_turns_round_trip() {
        let (_tmp, engine) = engine();
        for content in ["first", "second"] {
            let args = json!({"session_id": "s1", "content": content, "role": "user"});
            assert!(!call_tool(&engine, "session_append", args).1);
        }
        let (listed, failed) = call_tool(&engine, "session_list", json!({"session_id": "s1"}));
        assert!(!failed, "{listed}");
        let said: Vec<&str> = listed["turns"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["content"].as_str().unwrap())
            .collect();
        assert_eq!(said, ["first", "second"]);
    }

    #[test]
    fn an_agent_can_read_the_run_history() {
        let (_tmp, engine) = engine();
        let v = json!({"model": "m", "prompt": "p", "trace_id": "t",
                       "tool_calls": [{"tool": "fetch", "input": "u", "error": "timeout"}]});
        let run = crate::runs::build(engine.db(), "main", &v, 1).unwrap();
        crate::runs::record(&engine, "main", "t", "m", &[run], false).unwrap();

        let (listed, failed) = call_tool(&engine, "runs_list", json!({"status": "error"}));
        assert!(!failed, "{listed}");
        assert_eq!(listed["runs"][0]["tool_calls"][0]["error"], "timeout");
        let (counted, _) = call_tool(&engine, "runs_stats", json!({"group_by": "error"}));
        assert_eq!(counted["groups"][0]["key"], "timeout");
        let (shown, _) = call_tool(&engine, "run_show", json!({"trace": "t"}));
        assert_eq!(shown["runs"][0]["tool_calls"][0]["input"]["text"], "u");

        let run = listed["runs"][0]["run"].clone();
        let lesson = json!({"text": "fetch times out on large pages", "runs": [run]});
        assert!(!call_tool(&engine, "lesson_add", lesson).1);
        let query = json!({"query": "fetch large pages", "doc_type": "lesson"});
        let (found, _) = call_tool(&engine, "search", query);
        assert_eq!(found["hits"].as_array().unwrap().len(), 1, "{found}");
        let (none, _) = call_tool(
            &engine,
            "search",
            json!({"query": "fetch", "doc_type": "faq"}),
        );
        assert!(none["hits"].as_array().unwrap().is_empty());
    }
}
