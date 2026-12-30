//! Other tools' records as runs: Claude Code hook events and session files,
//! and OTLP spans. Each run keeps what it was made from in `raw`.

use std::collections::HashMap;

use anyhow::Result;
use serde_json::{Map, Value, json};

use crate::db::Database;
use crate::engine::Engine;
use crate::hash::Hash;
use crate::manifest::RunManifest;
use crate::runs;

// A batch is stored under the server's write lock.
const MAX_SPANS: usize = 1024;
/// Lines of a session file the server stores under one hold of that lock.
pub const PART_LINES: usize = 1024;

fn finish(
    db: &Database,
    head: &str,
    v: &Value,
    origin: &str,
    source: &Value,
    now: u64,
) -> Result<RunManifest> {
    crate::atomic::batched(|| {
        let mut run = runs::build(db, head, v, now)?;
        run.origin = Some(origin.to_string());
        run.raw = Some(
            db.blob_store
                .for_head(head)
                .put(source.to_string().as_bytes())?,
        );
        Ok(run)
    })
}

/// One Claude Code hook event as a run; `None` for events that add nothing.
/// `gate` runs before anything is stored.
pub fn from_hook(
    db: &Database,
    head: &str,
    subject: Option<&str>,
    event: &Value,
    now: u64,
    gate: impl FnOnce() -> Result<()>,
) -> Result<Option<RunManifest>> {
    let tool = |extra: Value| {
        let mut call = json!({
            "tool": event["tool_name"].as_str().unwrap_or("unknown"),
            "input": event["tool_input"],
            "duration_ms": event["duration_ms"].as_u64(),
        });
        call.as_object_mut()
            .expect("object")
            .extend(extra.as_object().expect("object").clone());
        json!({"kind": "tool", "tool_calls": [call]})
    };
    let mut v = match event["hook_event_name"].as_str() {
        Some("UserPromptSubmit") => json!({"kind": "prompt", "prompt": event["prompt"]}),
        Some("PostToolUse") => tool(json!({"output": event["tool_response"]})),
        Some("PostToolUseFailure") => {
            let class = match event["is_interrupt"].as_bool() {
                Some(true) => "interrupted",
                _ => "error",
            };
            tool(json!({"output": event["error"], "error": class}))
        }
        Some("Stop" | "SubagentStop") => {
            json!({"kind": "end", "output": event["last_assistant_message"]})
        }
        _ => return Ok(None),
    };
    v["trace_id"] = event["session_id"].clone();
    v["agent_id"] = match event["agent_type"].as_str() {
        Some(sub) => json!(format!("claude-code/{sub}")),
        None => json!("claude-code"),
    };
    v["provider"] = json!("anthropic");
    v["subject"] = json!(subject);
    if event["model"].is_string() {
        v["model"] = event["model"].clone();
    }
    gate()?;
    finish(db, head, &v, "hook:claude-code", event, now).map(Some)
}

// `2026-01-02T03:04:05.678Z` as Unix seconds.
fn unix_secs(ts: &str) -> Option<u64> {
    let n = |at: usize, len: usize| ts.get(at..at + len)?.parse::<u64>().ok();
    let (y, m, d) = (n(0, 4)?, n(5, 2)?, n(8, 2)?);
    if !ts.ends_with('Z') || y < 1970 || !(1..=12).contains(&m) || d == 0 {
        return None;
    }
    // Years counted from March, so the leap day falls last.
    let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
    let days = y * 365 + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + d - 1 - 719_468;
    Some(days * 86_400 + n(11, 2)? * 3600 + n(14, 2)? * 60 + n(17, 2)?)
}

/// [`from_hook`] and the commit of its run, with one flush for both.
pub fn hook(
    engine: &Engine,
    head: &str,
    subject: Option<&str>,
    author: &str,
    event: &Value,
    now: u64,
    gate: impl FnOnce() -> Result<()>,
) -> Result<Option<Hash>> {
    crate::atomic::batched(|| {
        let Some(run) = from_hook(engine.db(), head, subject, event, now, gate)? else {
            return Ok(None);
        };
        Ok(runs::record(engine, head, author, "claude-code hook", &[run], true)?.1)
    })
}

/// Tool calls waiting for their result: id to block, time and model.
pub type Calls = HashMap<String, (Value, u64, Value)>;

pub struct Transcript {
    pub runs: Vec<RunManifest>,
    /// Lines that are not JSON, steps without a session id or a time, and
    /// steps the store refuses.
    pub unreadable: u64,
}

/// The prompts, finished tool calls and turn ends of a Claude Code session
/// file as runs, timed by the file so a second import builds the same runs.
/// `calls` holds the tool calls still waiting for a result, so a file read in
/// parts pairs them as one read would. `skip` names sessions to leave out.
pub fn from_transcript(
    db: &Database,
    head: &str,
    subject: Option<&str>,
    text: &str,
    calls: &mut Calls,
    mut skip: impl FnMut(&str) -> Result<bool>,
) -> Result<Transcript> {
    let mut out = Transcript {
        runs: Vec::new(),
        unreadable: 0,
    };
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(e) = serde_json::from_str::<Value>(line) else {
            out.unreadable += 1;
            continue;
        };
        let assistant = match e["type"].as_str() {
            Some("assistant") => true,
            Some("user") => false,
            _ => continue,
        };
        // Subagent rows, injected context and compaction summaries are not steps.
        if ["isSidechain", "isMeta", "isCompactSummary"]
            .iter()
            .any(|k| e[*k] == true)
        {
            continue;
        }
        let (Some(session), Some(at)) = (
            e["sessionId"].as_str(),
            e["timestamp"].as_str().and_then(unix_secs),
        ) else {
            out.unreadable += 1;
            continue;
        };
        if skip(session)? {
            continue;
        }
        let message = &e["message"];
        let blocks = |kind: &'static str| {
            let all = message["content"].as_array().into_iter().flatten();
            all.filter(move |b| b["type"] == kind)
        };
        let words = || match &message["content"] {
            Value::String(s) => Some(s.clone()),
            _ => {
                let parts: Vec<&str> = blocks("text").filter_map(|b| b["text"].as_str()).collect();
                (!parts.is_empty()).then(|| parts.join("\n"))
            }
        };
        // A step and what it was made from, when that is more than this line.
        let mut steps: Vec<(Value, Option<Value>)> = Vec::new();
        if assistant {
            for b in blocks("tool_use") {
                if let (Some(id), true) = (b["id"].as_str(), b["name"].is_string()) {
                    calls.insert(id.to_string(), (b.clone(), at, message["model"].clone()));
                }
            }
            if message["stop_reason"] == "end_turn"
                && e["isApiErrorMessage"] != true
                && let Some(said) = words()
            {
                let end = json!({"kind": "end", "output": said, "model": message["model"]});
                steps.push((end, None));
            }
        } else if blocks("tool_result").next().is_some() {
            for r in blocks("tool_result") {
                // A result whose call is not in the file cannot name its tool.
                let Some((call, started, model)) =
                    r["tool_use_id"].as_str().and_then(|id| calls.remove(id))
                else {
                    continue;
                };
                let tool = json!({
                    "kind": "tool",
                    "model": model,
                    "started_at": started,
                    "tool_calls": [{
                        "tool": call["name"],
                        "input": call["input"],
                        "output": r["content"],
                        "error": (r["is_error"] == true).then_some("error"),
                    }],
                });
                steps.push((tool, Some(json!({"tool_use": call, "result": e}))));
            }
        // Rows the app wrote itself carry a `rowSource` or another origin.
        } else if e["rowSource"].is_null()
            && e["origin"]["kind"].as_str().is_none_or(|k| k == "human")
            && let Some(prompt) = words()
        {
            steps.push((json!({"kind": "prompt", "prompt": prompt}), None));
        }
        for (mut v, source) in steps {
            v["trace_id"] = json!(session);
            v["agent_id"] = json!("claude-code");
            v["provider"] = json!("anthropic");
            v["subject"] = json!(subject);
            let source = source.as_ref().unwrap_or(&e);
            match finish(db, head, &v, "import:claude-code", source, at) {
                Ok(run) => out.runs.push(run),
                // Refused for what it holds; a storage fault still ends the import.
                Err(e) if e.to_string().starts_with("bad request") => out.unreadable += 1,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(out)
}

/// Hand a session file to `send` in parts of at most `limit` bytes. A part
/// opens with the earlier lines whose tool calls are unanswered: a call pairs
/// only with a result in the same text. Returns the lines longer than `limit`.
pub fn split_transcript<'a>(
    text: &'a str,
    limit: usize,
    mut send: impl FnMut(&[&'a str]) -> Result<()>,
) -> Result<u64> {
    // Lines with unanswered tool calls, oldest first, and the ids waited on.
    let mut open: Vec<(&str, Vec<String>)> = Vec::new();
    let mut part: Vec<&str> = Vec::new();
    let (mut size, mut too_long) = (0, 0);
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        if line.len() > limit {
            too_long += 1;
            continue;
        }
        if !part.is_empty() && size + line.len() + 1 > limit {
            send(&part)?;
            // The oldest go when the waiting lines leave this one no room.
            let mut carried: usize = open.iter().map(|(l, _)| l.len() + 1).sum();
            while carried + line.len() + 1 > limit && !open.is_empty() {
                carried -= open.remove(0).0.len() + 1;
            }
            part = open.iter().map(|(l, _)| *l).collect();
            size = carried;
        }
        part.push(line);
        size += line.len() + 1;

        // The rows `from_transcript` reads calls and results from.
        let Ok(e) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let skipped = ["isSidechain", "isMeta", "isCompactSummary"]
            .iter()
            .any(|k| e[*k] == true);
        let timed = e["timestamp"].as_str().and_then(unix_secs).is_some();
        if skipped || !e["sessionId"].is_string() || !timed {
            continue;
        }
        let blocks = |kind: &'static str| {
            let all = e["message"]["content"].as_array().into_iter().flatten();
            all.filter(move |b| b["type"] == kind)
        };
        let ids = |found: Vec<Option<&str>>| -> Vec<String> {
            found.into_iter().flatten().map(str::to_string).collect()
        };
        let (asked, answered) = match e["type"].as_str() {
            Some("assistant") => {
                let calls = blocks("tool_use").filter(|b| b["name"].is_string());
                (ids(calls.map(|b| b["id"].as_str()).collect()), Vec::new())
            }
            Some("user") => {
                let results = blocks("tool_result").map(|b| b["tool_use_id"].as_str());
                (Vec::new(), ids(results.collect()))
            }
            _ => continue,
        };
        // A call id used again replaces the earlier call.
        for (_, waiting) in &mut open {
            waiting.retain(|id| !asked.contains(id) && !answered.contains(id));
        }
        open.retain(|(_, waiting)| !waiting.is_empty());
        if !asked.is_empty() {
            open.push((line, asked));
        }
    }
    if !part.is_empty() {
        send(&part)?;
    }
    Ok(too_long)
}

fn any_value(v: &Value) -> Value {
    if let Some(i) = v.get("intValue") {
        return match i.as_str().map(str::parse::<i64>) {
            Some(Ok(n)) => json!(n),
            _ => i.clone(),
        };
    }
    if let Some(list) = v.pointer("/arrayValue/values").and_then(Value::as_array) {
        return list.iter().map(any_value).collect();
    }
    if let Some(list) = v.pointer("/kvlistValue/values") {
        return Value::Object(attributes(list));
    }
    ["stringValue", "boolValue", "doubleValue", "bytesValue"]
        .iter()
        .find_map(|k| v.get(*k))
        .cloned()
        .unwrap_or(Value::Null)
}

fn attributes(list: &Value) -> Map<String, Value> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(|kv| Some((kv["key"].as_str()?.to_string(), any_value(kv.get("value")?))))
        .collect()
}

// 64-bit fields arrive as decimal strings or as numbers.
fn nanos(v: &Value) -> u64 {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(0)
}

/// Text of the last user message: GenAI `parts`, or OpenInference's
/// flattened `llm.input_messages.<i>.message.*`.
fn last_user_text(a: &Map<String, Value>) -> Value {
    let messages = match a.get("gen_ai.input.messages") {
        Some(Value::String(s)) => serde_json::from_str(s).unwrap_or(Value::Null),
        Some(v) => v.clone(),
        None => Value::Null,
    };
    if let Some(m) = messages
        .as_array()
        .into_iter()
        .flatten()
        .rev()
        .find(|m| m["role"] == "user")
    {
        let text: Vec<&str> = m["parts"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| p["type"] == "text")
            .filter_map(|p| p["content"].as_str())
            .collect();
        return json!(text.join("\n"));
    }
    let last = a
        .iter()
        .filter(|(_, role)| *role == "user")
        .filter_map(|(k, _)| {
            k.strip_prefix("llm.input_messages.")?
                .strip_suffix(".message.role")?
                .parse::<u32>()
                .ok()
        })
        .max();
    match last {
        Some(i) => a
            .get(&format!("llm.input_messages.{i}.message.content"))
            .cloned()
            .unwrap_or(Value::Null),
        None => Value::Null,
    }
}

/// A span in the OpenTelemetry GenAI or OpenInference dialect as a run's
/// JSON form and its origin; `None` for any other span.
fn span_json(span: &Value, service: &Value) -> Option<(Value, &'static str)> {
    let a = attributes(&span["attributes"]);
    let text = |keys: &[&str]| -> Value {
        keys.iter()
            .find_map(|k| a.get(*k).filter(|v| v.is_string()))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let first = |keys: &[&str]| -> Value {
        keys.iter()
            .find_map(|k| a.get(*k))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let count = |keys: &[&str]| keys.iter().find_map(|k| a.get(*k).and_then(Value::as_u64));

    let (origin, kind) = if let Some(op) = a.get("gen_ai.operation.name").and_then(Value::as_str) {
        let kind = match op {
            "chat" | "generate_content" | "text_completion" => None,
            "execute_tool" => Some("tool".to_string()),
            "invoke_agent" | "invoke_workflow" | "create_agent" => Some("agent".to_string()),
            other => Some(other.to_string()),
        };
        ("otlp:gen_ai", kind)
    } else if let Some(k) = a.get("openinference.span.kind").and_then(Value::as_str) {
        let kind = match k {
            "LLM" => None,
            other => Some(other.to_lowercase()),
        };
        ("otlp:openinference", kind)
    } else if a.contains_key("gen_ai.request.model") {
        // Emitters older than `gen_ai.operation.name`.
        ("otlp:gen_ai", None)
    } else {
        return None;
    };

    let (start, end) = (
        nanos(&span["startTimeUnixNano"]),
        nanos(&span["endTimeUnixNano"]),
    );
    let duration_ms = end.saturating_sub(start) / 1_000_000;
    let failed = span["status"]["code"] == 2 || span["status"]["code"] == "STATUS_CODE_ERROR";
    let error = match a.get("error.type").and_then(Value::as_str) {
        Some(e) => json!(e),
        None if failed => json!("error"),
        None => Value::Null,
    };
    let agent = match text(&["gen_ai.agent.name", "gen_ai.agent.id", "agent.name"]) {
        Value::Null => service.clone(),
        named => named,
    };
    let mut v = json!({
        "kind": kind,
        "model": text(&["gen_ai.request.model", "gen_ai.response.model", "llm.model_name"]),
        "provider": text(&["gen_ai.provider.name", "gen_ai.system", "llm.provider", "llm.system"]),
        "agent_id": agent,
        "subject": text(&["user.id"]),
        "trace_id": span["traceId"].as_str().map(str::to_lowercase),
        "started_at": start / 1_000_000_000,
        "ended_at": end / 1_000_000_000,
        "duration_ms": duration_ms,
    });
    if kind.as_deref() == Some("tool") {
        let name = match text(&["gen_ai.tool.name", "tool.name"]) {
            Value::Null => span["name"].clone(),
            named => named,
        };
        v["tool_calls"] = json!([{
            "tool": name,
            "input": first(&["gen_ai.tool.call.arguments", "input.value"]),
            "output": first(&["gen_ai.tool.call.result", "output.value"]),
            "error": error,
            "duration_ms": duration_ms,
        }]);
        return Some((v, origin));
    }
    v["error"] = error;
    v["prompt"] = last_user_text(&a);
    v["system_prompt"] = first(&["gen_ai.system_instructions"]);
    v["messages"] = first(&["gen_ai.input.messages", "input.value"]);
    v["output"] = first(&["gen_ai.output.messages", "output.value"]);
    v["tools"] = match a.get("gen_ai.tool.definitions") {
        Some(defs) => defs.clone(),
        None => {
            // BTreeMap order is not index order past 9, but it is stable.
            let schemas: Vec<&Value> = a
                .iter()
                .filter(|(k, _)| k.starts_with("llm.tools.") && k.ends_with(".tool.json_schema"))
                .map(|(_, schema)| schema)
                .collect();
            match schemas.is_empty() {
                true => Value::Null,
                false => json!(schemas),
            }
        }
    };
    let input = count(&[
        "gen_ai.usage.input_tokens",
        "gen_ai.usage.prompt_tokens",
        "llm.token_count.prompt",
    ]);
    let output = count(&[
        "gen_ai.usage.output_tokens",
        "gen_ai.usage.completion_tokens",
        "llm.token_count.completion",
    ]);
    let cost = a.get("llm.cost.total").and_then(Value::as_f64);
    if input.is_some() || output.is_some() || cost.is_some() {
        v["usage"] = json!({
            "input_tokens": input,
            "output_tokens": output,
            "cached_tokens": count(&[
                "gen_ai.usage.cache_read.input_tokens",
                "llm.token_count.prompt_details.cache_read",
            ]),
            "cost_micros": cost.map(|usd| (usd * 1e6).round() as u64),
        });
    }
    Some((v, origin))
}

pub struct Spans {
    pub runs: Vec<RunManifest>,
    /// Spans in a known dialect that could not be stored, and why the first failed.
    pub rejected: u64,
    pub error: Option<String>,
    /// Every model call names its provider.
    pub has_provenance: bool,
}

/// What importing one session file added.
pub struct Imported {
    pub added: u64,
    pub unreadable: u64,
    pub commit: Option<Hash>,
}

/// What an import carries from one text to the next.
#[derive(Default)]
pub struct Seen {
    /// Per session, whether the hook recorded it.
    pub hooked: HashMap<String, bool>,
    calls: Calls,
}

impl Seen {
    /// A tool call pairs only with a result in its own file.
    pub fn next_file(&mut self) {
        self.calls.clear();
    }
}

/// Record a session file's steps on `head` in one commit. Sessions the hook
/// recorded are left out; `seen` remembers which, and the open tool calls.
pub fn import(
    engine: &Engine,
    head: &str,
    subject: Option<&str>,
    author: &str,
    text: &str,
    seen: &mut Seen,
) -> Result<Imported> {
    let Seen { hooked, calls } = seen;
    // An empty time window: only the count is read.
    let count = || -> Result<u64> {
        let none = runs::list(engine, head, &json!({"from": u64::MAX}))?;
        Ok(none["covered"]["runs_at_commit"].as_u64().unwrap_or(0))
    };
    let before = count()?;
    let (found, commit) = crate::atomic::batched(|| {
        let found = from_transcript(engine.db(), head, subject, text, calls, |session| {
            if let Some(known) = hooked.get(session) {
                return Ok(*known);
            }
            let query = json!({"trace": session, "origin": "hook:claude-code", "limit": 1});
            let known = runs::list(engine, head, &query)?["matched"] != 0;
            hooked.insert(session.to_string(), known);
            Ok(known)
        })?;
        let (_, commit) = runs::record(
            engine,
            head,
            author,
            "claude-code import",
            &found.runs,
            true,
        )?;
        Ok((found, commit))
    })?;
    Ok(Imported {
        added: count()? - before,
        unreadable: found.unreadable,
        commit,
    })
}

/// The AI spans of an OTLP/JSON `ExportTraceServiceRequest` as runs. Spans
/// in no known dialect are passed over. A span's subject is its `user.id`,
/// else its resource's, else `subject`. `gate` is told whether every span
/// names its kind or provider, and runs before anything is stored.
pub fn from_otlp(
    db: &Database,
    head: &str,
    subject: Option<&str>,
    body: &Value,
    now: u64,
    gate: impl FnOnce(bool) -> Result<()>,
) -> Result<Spans> {
    let mut parsed = Vec::new();
    for resource in body["resourceSpans"].as_array().into_iter().flatten() {
        let mut named = attributes(&resource["resource"]["attributes"]);
        let mut name = |key: &str| named.remove(key).filter(Value::is_string);
        let service = name("service.name").unwrap_or(Value::Null);
        let user = name("user.id").unwrap_or(json!(subject));
        let spans = resource["scopeSpans"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|scope| scope["spans"].as_array().into_iter().flatten());
        for span in spans {
            if let Some((mut v, origin)) = span_json(span, &service) {
                if v["subject"].is_null() {
                    v["subject"] = user.clone();
                }
                parsed.push((v, origin, span));
            }
        }
    }
    if parsed.len() > MAX_SPANS {
        anyhow::bail!("bad request: more than {MAX_SPANS} AI spans in one request");
    }
    let mut out = Spans {
        runs: Vec::new(),
        rejected: 0,
        error: None,
        has_provenance: parsed
            .iter()
            .all(|(v, ..)| v["kind"].is_string() || v["provider"].is_string()),
    };
    gate(out.has_provenance)?;
    crate::atomic::batched(|| {
        for (v, origin, span) in parsed {
            match finish(db, head, &v, origin, span, now) {
                Ok(run) => out.runs.push(run),
                Err(e) => {
                    out.rejected += 1;
                    out.error.get_or_insert(e.to_string());
                }
            }
        }
        Ok(())
    })?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Engine;
    use tempfile::TempDir;

    fn engine(tmp: &TempDir) -> Engine {
        let root = tmp.path().join("db");
        Database::init(&root).unwrap();
        Engine::open(&root).unwrap()
    }

    fn files(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .map(|p| if p.is_dir() { files(&p) } else { 1 })
            .sum()
    }

    #[test]
    fn a_refused_write_stores_nothing() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let before = files(&tmp.path().join("db"));
        let event =
            json!({"hook_event_name": "UserPromptSubmit", "session_id": "s", "prompt": "secret"});
        let no = || Err(anyhow::anyhow!("policy violation"));
        assert!(from_hook(e.db(), "main", None, &event, 1, no).is_err());
        let body = json!({"resourceSpans": [{"scopeSpans": [{"spans": [{"traceId": "ab", "attributes": [
            {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
            {"key": "gen_ai.request.model", "value": {"stringValue": "m"}}]}]}]}]});
        assert!(from_otlp(e.db(), "main", None, &body, 1, |_| no()).is_err());
        assert_eq!(files(&tmp.path().join("db")), before);
        assert_eq!(
            from_otlp(e.db(), "main", None, &body, 1, |_| Ok(()))
                .unwrap()
                .runs
                .len(),
            1
        );
    }

    #[test]
    fn a_request_carries_a_bounded_number_of_spans() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let span = json!({"traceId": "ab", "attributes": [
            {"key": "gen_ai.request.model", "value": {"stringValue": "m"}},
            {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}}]});
        let body =
            json!({"resourceSpans": [{"scopeSpans": [{"spans": vec![span; MAX_SPANS + 1]}]}]});
        let err = from_otlp(e.db(), "main", None, &body, 1, |_| Ok(()))
            .err()
            .unwrap();
        assert!(err.to_string().starts_with("bad request"), "{err}");
    }

    #[test]
    fn a_capture_shares_its_flushes() {
        use crate::atomic::{Flush, take_trace};
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        // Once as the head moves, once for the index built after it.
        let flushes = || {
            let trace = take_trace();
            assert_eq!(trace.last(), Some(&Flush::Full));
            trace.iter().filter(|k| **k == Flush::Full).count()
        };
        let prompt = |text: &str| json!({"hook_event_name": "UserPromptSubmit", "session_id": "s", "prompt": text});
        take_trace();
        hook(&e, "main", None, "hook", &prompt("one"), 1, || Ok(())).unwrap();
        assert_eq!(flushes(), 2);

        let step = |text: &str| {
            json!({"type": "user", "sessionId": "f", "uuid": text, "timestamp": "2026-01-02T03:04:05.000Z",
                   "message": {"role": "user", "content": text}})
            .to_string()
        };
        let file = [step("two"), step("three")].join("\n");
        let found = import(&e, "main", None, "import", &file, &mut Seen::default()).unwrap();
        assert_eq!((found.added, flushes()), (2, 2));

        let span = |id: &str| {
            json!({"traceId": id, "attributes": [
                {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                {"key": "gen_ai.request.model", "value": {"stringValue": "m"}}]})
        };
        let body =
            json!({"resourceSpans": [{"scopeSpans": [{"spans": [span("ab"), span("cd")]}]}]});
        let spans = from_otlp(e.db(), "main", None, &body, 1, |_| Ok(())).unwrap();
        assert_eq!((spans.runs.len(), flushes()), (2, 1));
        runs::record(&e, "main", "otlp", "spans", &spans.runs, true).unwrap();
        assert_eq!(flushes(), 2);
    }

    #[test]
    fn hook_events_become_one_trace() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let events = [
            json!({"hook_event_name": "UserPromptSubmit", "session_id": "s1", "prompt": "fix the test"}),
            json!({"hook_event_name": "PreToolUse", "session_id": "s1", "tool_name": "Bash"}),
            json!({"hook_event_name": "PostToolUse", "session_id": "s1", "tool_name": "Bash",
                   "tool_input": {"command": "cargo test"}, "tool_response": {"stdout": "ok"},
                   "tool_use_id": "t1", "duration_ms": 900, "model": "claude-x"}),
            json!({"hook_event_name": "PostToolUseFailure", "session_id": "s1", "tool_name": "Edit",
                   "tool_input": {"file_path": "a.rs"}, "tool_use_id": "t2", "error": "file not found"}),
            json!({"hook_event_name": "Stop", "session_id": "s1", "last_assistant_message": "done"}),
        ];
        for event in &events {
            if let Some(run) = from_hook(e.db(), "main", None, event, 10, || Ok(())).unwrap() {
                runs::record(&e, "main", "hook", "hook", &[run], true).unwrap();
            }
        }
        let trace = runs::show(&e, "main", &json!({"trace": "s1"})).unwrap();
        let rows = trace["runs"].as_array().unwrap();
        let kinds: Vec<&str> = rows.iter().map(|r| r["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds, ["prompt", "tool", "tool", "end"]);
        assert_eq!(rows[0]["prompt"]["text"], "fix the test");
        assert_eq!(
            rows[1]["tool_calls"][0]["input"]["text"],
            r#"{"command":"cargo test"}"#
        );
        assert_eq!(rows[1]["model"], "claude-x");
        assert_eq!(rows[2]["tool_calls"][0]["error"], "error");
        assert_eq!(rows[2]["tool_calls"][0]["output"]["text"], "file not found");
        assert_eq!(rows[3]["outputs"][0]["text"], "done");
        assert_eq!(rows[3]["origin"], "hook:claude-code");
    }

    #[test]
    fn a_session_file_becomes_prompts_tools_and_ends() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let row = |kind: &str, second: u32, message: Value, extra: Value| {
            let mut row = json!({"type": kind, "sessionId": "s1", "message": message,
                                 "timestamp": format!("2026-01-02T03:04:{second:02}.678Z")});
            row.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            row.to_string()
        };
        let said = |text: &str, stop: &str| json!({"model": "claude-x", "stop_reason": stop, "content": [{"type": "text", "text": text}]});
        let call = |id: &str, tool: &str, input: Value| {
            json!({"model": "claude-x", "stop_reason": "tool_use",
                   "content": [{"type": "tool_use", "id": id, "name": tool, "input": input}]})
        };
        let result = |id: &str, content: &str, failed: bool| json!({"content": [{"type": "tool_result", "tool_use_id": id, "content": content, "is_error": failed}]});
        let typed = |text: &str| json!({"role": "user", "content": text});
        let none = json!({});
        let lines = [
            json!({"type": "queue-operation", "sessionId": "s1", "content": "x"}).to_string(),
            row(
                "user",
                5,
                typed("fix the test"),
                json!({"origin": {"kind": "human"}}),
            ),
            row("user", 5, typed("injected"), json!({"isMeta": true})),
            row(
                "user",
                5,
                typed("summary"),
                json!({"isCompactSummary": true}),
            ),
            row(
                "user",
                5,
                typed("a task ended"),
                json!({"origin": {"kind": "task-notification"}}),
            ),
            row(
                "user",
                5,
                typed("[interrupted]"),
                json!({"rowSource": "harness"}),
            ),
            row(
                "assistant",
                6,
                call("t1", "Bash", json!({"command": "cargo test"})),
                none.clone(),
            ),
            row("user", 9, result("t1", "ok", false), none.clone()),
            row(
                "assistant",
                10,
                call("t2", "Edit", json!({"file_path": "a.rs"})),
                none.clone(),
            ),
            row(
                "user",
                11,
                result("t2", "file not found", true),
                none.clone(),
            ),
            row(
                "assistant",
                12,
                call("t3", "Bash", json!({"command": "sleep 9"})),
                none.clone(),
            ),
            row(
                "user",
                12,
                result("t9", "no such call", false),
                none.clone(),
            ),
            row("assistant", 13, said("looking", "tool_use"), none.clone()),
            row(
                "assistant",
                14,
                said("subagent done", "end_turn"),
                json!({"isSidechain": true}),
            ),
            row("assistant", 15, said("done", "end_turn"), none.clone()),
            json!({"type": "user", "sessionId": "s1", "message": typed("no time")}).to_string(),
            r#"{"type":"assistant","sessionId":"s1","mess"#.to_string(),
        ]
        .join("\n");

        let found = from_transcript(e.db(), "main", None, &lines, &mut Calls::new(), |_| {
            Ok(false)
        })
        .unwrap();
        assert_eq!(found.unreadable, 2);
        let at: Vec<(u64, u64)> = found
            .runs
            .iter()
            .map(|r| (r.started_at, r.ended_at))
            .collect();
        let t = 1_767_323_040;
        assert_eq!(
            at,
            [
                (t + 5, t + 5),
                (t + 6, t + 9),
                (t + 10, t + 11),
                (t + 15, t + 15)
            ]
        );
        assert_eq!(unix_secs("2024-02-29T23:59:59.000Z"), Some(1_709_251_199));
        assert_eq!(unix_secs("2024-03-01T00:00:00.000Z"), Some(1_709_251_200));

        let record = |runs: &[RunManifest]| {
            runs::record(&e, "main", "import", "import", runs, true)
                .unwrap()
                .1
        };
        assert!(record(&found.runs).is_some());
        let trace = runs::show(&e, "main", &json!({"trace": "s1"})).unwrap();
        let rows = trace["runs"].as_array().unwrap();
        let kinds: Vec<&str> = rows.iter().map(|r| r["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds, ["prompt", "tool", "tool", "end"]);
        assert_eq!(rows[0]["prompt"]["text"], "fix the test");
        assert_eq!(rows[1]["tool_calls"][0]["tool"], "Bash");
        assert_eq!(
            rows[1]["tool_calls"][0]["input"]["text"],
            r#"{"command":"cargo test"}"#
        );
        assert_eq!(rows[1]["tool_calls"][0]["output"]["text"], "ok");
        assert_eq!(rows[1]["model"], "claude-x");
        assert_eq!(rows[2]["tool_calls"][0]["error"], "error");
        assert_eq!(rows[2]["tool_calls"][0]["output"]["text"], "file not found");
        assert_eq!(rows[3]["outputs"][0]["text"], "done");
        assert_eq!(rows[3]["origin"], "import:claude-code");

        // The session is found at its own date, not the date of the import.
        let matched = |v: Value| runs::list(&e, "main", &v).unwrap()["matched"].clone();
        assert_eq!(matched(json!({"from": t, "to": t + 20})), 4);
        assert_eq!(matched(json!({"from": t + 21})), 0);

        // The same file again builds the same runs, so nothing is committed.
        let again = from_transcript(e.db(), "main", None, &lines, &mut Calls::new(), |_| {
            Ok(false)
        })
        .unwrap();
        assert!(record(&again.runs).is_none());
        let skipped = from_transcript(e.db(), "main", None, &lines, &mut Calls::new(), |s| {
            Ok(s == "s1")
        })
        .unwrap();
        assert!(skipped.runs.is_empty());
    }

    fn kv(key: &str, value: Value) -> Value {
        json!({"key": key, "value": value})
    }

    #[test]
    fn captured_runs_name_a_subject_that_erasure_reaches() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let event =
            json!({"hook_event_name": "UserPromptSubmit", "session_id": "s", "prompt": "typed"});
        let hooked = from_hook(e.db(), "main", Some("alice"), &event, 1, || Ok(())).unwrap();
        let line =
            json!({"type": "user", "sessionId": "s2", "timestamp": "2026-01-02T03:04:05.678Z",
                          "message": {"role": "user", "content": "filed"}})
            .to_string();
        let filed = from_transcript(
            e.db(),
            "main",
            Some("alice"),
            &line,
            &mut Calls::new(),
            |_| Ok(false),
        )
        .unwrap();
        // A span names its own user, else its resource's, else the caller's.
        let span = |user: Option<&str>| {
            let mut attributes = vec![
                kv("gen_ai.operation.name", json!({"stringValue": "chat"})),
                kv("gen_ai.request.model", json!({"stringValue": "m"})),
            ];
            attributes.extend(user.map(|u| kv("user.id", json!({"stringValue": u}))));
            json!({"traceId": "ab", "attributes": attributes})
        };
        let body = json!({"resourceSpans": [
            {"resource": {"attributes": [kv("user.id", json!({"stringValue": "bob"}))]},
             "scopeSpans": [{"spans": [span(Some("alice")), span(None)]}]},
            {"scopeSpans": [{"spans": [span(None)]}]},
        ]});
        let spans = from_otlp(e.db(), "main", Some("carol"), &body, 1, |_| Ok(())).unwrap();
        let subjects: Vec<_> = spans.runs.iter().map(|r| r.subject.as_deref()).collect();
        assert_eq!(subjects, [Some("alice"), Some("bob"), Some("carol")]);

        let mut all: Vec<RunManifest> = hooked.into_iter().chain(filed.runs).collect();
        all.extend(spans.runs);
        let (hashes, _) = runs::record(&e, "main", "t", "m", &all, true).unwrap();
        let opts = crate::erasure::EraseOptions {
            reason: "request",
            requested_by: None,
            signer: None,
        };
        crate::erasure::erase_subject(&e, "alice", opts).unwrap();
        let prompt = |i: usize| {
            let shown = runs::show(&e, "main", &json!({"run": hashes[i].to_string()})).unwrap();
            shown["prompt"]["text"].clone()
        };
        assert_eq!([prompt(0), prompt(1)], [Value::Null, Value::Null]);
    }

    #[test]
    fn otlp_spans_in_both_dialects_become_runs() {
        let tmp = TempDir::new().unwrap();
        let e = engine(&tmp);
        let messages = json!({"arrayValue": {"values": [{"kvlistValue": {"values": [
            kv("role", json!({"stringValue": "user"})),
            kv("parts", json!({"arrayValue": {"values": [{"kvlistValue": {"values": [
                kv("type", json!({"stringValue": "text"})),
                kv("content", json!({"stringValue": "weather in Paris?"})),
            ]}}]}})),
        ]}}]}});
        let body = json!({"resourceSpans": [{
            "resource": {"attributes": [kv("service.name", json!({"stringValue": "trip-bot"}))]},
            "scopeSpans": [{"spans": [
                {"traceId": "AB12", "spanId": "01", "name": "chat gpt-x",
                 "startTimeUnixNano": "1700000000000000000", "endTimeUnixNano": "1700000002500000000",
                 "attributes": [
                    kv("gen_ai.operation.name", json!({"stringValue": "chat"})),
                    kv("gen_ai.provider.name", json!({"stringValue": "openai"})),
                    kv("gen_ai.request.model", json!({"stringValue": "gpt-x"})),
                    kv("gen_ai.usage.input_tokens", json!({"intValue": "120"})),
                    kv("gen_ai.usage.output_tokens", json!({"intValue": 30})),
                    kv("gen_ai.input.messages", messages),
                 ]},
                {"traceId": "AB12", "spanId": "02", "name": "execute_tool get_weather",
                 "startTimeUnixNano": 1700000001000000000u64, "endTimeUnixNano": 1700000001040000000u64,
                 "status": {"code": 2},
                 "attributes": [
                    kv("gen_ai.operation.name", json!({"stringValue": "execute_tool"})),
                    kv("gen_ai.tool.name", json!({"stringValue": "get_weather"})),
                    kv("gen_ai.tool.call.arguments", json!({"kvlistValue": {"values": [
                        kv("location", json!({"stringValue": "Paris"}))]}})),
                    kv("error.type", json!({"stringValue": "timeout"})),
                 ]},
                {"traceId": "AB12", "spanId": "03", "name": "llm",
                 "startTimeUnixNano": "1700000003000000000", "endTimeUnixNano": "1700000004000000000",
                 "attributes": [
                    kv("openinference.span.kind", json!({"stringValue": "LLM"})),
                    kv("llm.model_name", json!({"stringValue": "claude-y"})),
                    kv("llm.provider", json!({"stringValue": "anthropic"})),
                    kv("llm.token_count.prompt", json!({"intValue": "7"})),
                    kv("llm.cost.total", json!({"doubleValue": 0.0021})),
                    kv("llm.input_messages.0.message.role", json!({"stringValue": "user"})),
                    kv("llm.input_messages.0.message.content", json!({"stringValue": "and Rome?"})),
                    kv("output.value", json!({"stringValue": "sunny"})),
                 ]},
                {"traceId": "AB12", "spanId": "04", "name": "GET /health", "attributes": [
                    kv("http.request.method", json!({"stringValue": "GET"}))]},
            ]}],
        }]});
        let spans = from_otlp(e.db(), "main", None, &body, 1, |_| Ok(())).unwrap();
        assert_eq!(
            (spans.runs.len(), spans.rejected, spans.has_provenance),
            (3, 0, true)
        );
        let (_, first) = runs::record(&e, "main", "otlp", "otlp", &spans.runs, true).unwrap();
        // A re-sent batch adds nothing.
        let again = from_otlp(e.db(), "main", None, &body, 99, |_| Ok(())).unwrap();
        let (_, second) = runs::record(&e, "main", "otlp", "otlp", &again.runs, true).unwrap();
        assert!(first.is_some() && second.is_none());

        let trace = runs::show(&e, "main", &json!({"trace": "ab12"})).unwrap();
        let rows = trace["runs"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["model"], "gpt-x");
        assert_eq!(rows[0]["agent_id"], "trip-bot");
        assert_eq!(rows[0]["prompt"]["text"], "weather in Paris?");
        assert_eq!(rows[0]["usage"]["input_tokens"], 120);
        assert_eq!(rows[0]["duration_ms"], 2500);
        assert_eq!(rows[0]["started_at"], 1_700_000_000);
        assert_eq!(rows[1]["tool_calls"][0]["tool"], "get_weather");
        assert_eq!(rows[1]["tool_calls"][0]["error"], "timeout");
        assert_eq!(
            rows[1]["tool_calls"][0]["input"]["text"],
            r#"{"location":"Paris"}"#
        );
        assert_eq!(rows[2]["prompt"]["text"], "and Rome?");
        assert_eq!(rows[2]["usage"]["cost_micros"], 2100);
        assert_eq!(rows[2]["outputs"][0]["text"], "sunny");
        assert_eq!(rows[2]["origin"], "otlp:openinference");
    }

    #[test]
    fn a_session_file_sent_in_parts_keeps_tool_calls_with_their_results() {
        let line = |kind: &str, second: u32, message: Value| {
            json!({"type": kind, "sessionId": "s", "message": message,
                   "timestamp": format!("2026-01-02T03:04:{second:02}.000Z")})
            .to_string()
        };
        let call = |id: &str, second: u32| {
            let block = json!({"type": "tool_use", "id": id, "name": "Read", "input": {"n": id}});
            line(
                "assistant",
                second,
                json!({"model": "m", "content": [block]}),
            )
        };
        let result = |id: &str, second: u32| {
            let block = json!({"type": "tool_result", "tool_use_id": id, "content": "read"});
            line("user", second, json!({"role": "user", "content": [block]}))
        };
        let ask = |second: u32| line("user", second, json!({"role": "user", "content": "hi"}));
        let lines = [
            ask(1),
            call("never", 2),
            call("late", 3),
            ask(4),
            ask(5),
            "{ cut off".to_string(),
            ask(6),
            result("late", 7),
            ask(8),
            call("near", 9),
            result("near", 10),
        ];
        let long = ask(11).replace("hi", &"long ".repeat(200));
        let text = format!("{}\n{long}\n", lines.join("\n"));
        // What each recorded tool call was asked.
        let tools = |e: &Engine| -> Vec<String> {
            let shown = runs::show(e, "main", &json!({"trace": "s"})).unwrap();
            let runs = shown["runs"].as_array().unwrap().iter();
            runs.filter(|r| r["kind"] == "tool")
                .map(|r| r["tool_calls"][0]["input"]["text"].to_string())
                .collect()
        };

        let (whole_tmp, parts_tmp) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        let (whole, parts) = (engine(&whole_tmp), engine(&parts_tmp));
        let all = import(&whole, "main", None, "t", &text, &mut Seen::default()).unwrap();
        assert_eq!((all.added, all.unreadable), (8, 1));
        assert_eq!(tools(&whole).len(), 2, "{:?}", tools(&whole));
        assert!(tools(&whole)[0].contains("late"), "{:?}", tools(&whole));

        // A step the store refuses is counted, and the rest of the file lands.
        let bad_tmp = TempDir::new().unwrap();
        let bad = engine(&bad_tmp);
        let refused = ask(12).replace(r#""sessionId":"s""#, r#""sessionId":"s\u0001""#);
        assert_ne!(refused, ask(12));
        let with_bad = format!("{refused}\n{text}");
        let found = import(&bad, "main", None, "t", &with_bad, &mut Seen::default()).unwrap();
        assert_eq!((found.added, found.unreadable), (8, 2));

        // A line at a time with what was seen carried over, as the server
        // stores a long file: a call still meets its result.
        let lone_tmp = TempDir::new().unwrap();
        let lone = engine(&lone_tmp);
        let mut seen = Seen::default();
        for line in text.lines() {
            import(&lone, "main", None, "t", line, &mut seen).unwrap();
        }
        assert_eq!(tools(&lone), tools(&whole));

        // Room for the two waiting calls and one more line, so `late` is
        // answered several parts after it was asked.
        let limit = 2 * call("never", 2).len() + result("late", 7).len() + 3;
        let (mut added, mut unreadable, mut sent) = (0, 0, 0);
        let too_long = split_transcript(&text, limit, |part| {
            let body = part.join("\n");
            assert!(body.len() <= limit, "{} > {limit}", body.len());
            let found = import(&parts, "main", None, "t", &body, &mut Seen::default())?;
            added += found.added;
            unreadable += found.unreadable;
            sent += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(tools(&parts), tools(&whole));
        assert_eq!((added, unreadable, too_long), (7, 1, 1));
        assert!(sent > 2, "{sent}");

        // With no room to carry a waiting line, every line still goes out once.
        let mut once = Vec::new();
        let tight = call("never", 2).len() + 1;
        split_transcript(&text, tight, |part| {
            once.extend(part.iter().map(|l| l.to_string()));
            Ok(())
        })
        .unwrap();
        let short: Vec<String> = lines.iter().filter(|l| l.len() <= tight).cloned().collect();
        assert_eq!(once, short);
    }
}
