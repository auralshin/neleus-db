//! Other tools' records as runs: Claude Code hook events and OTLP spans.
//! Each run keeps what it was made from in `raw`.

use anyhow::Result;
use serde_json::{Map, Value, json};

use crate::db::Database;
use crate::manifest::RunManifest;
use crate::runs;

// A batch is stored under the server's write lock.
const MAX_SPANS: usize = 1024;

fn finish(
    db: &Database,
    head: &str,
    v: &Value,
    origin: &str,
    source: &Value,
    now: u64,
) -> Result<RunManifest> {
    let mut run = runs::build(db, head, v, now)?;
    run.origin = Some(origin.to_string());
    run.raw = Some(
        db.blob_store
            .for_head(head)
            .put(source.to_string().as_bytes())?,
    );
    Ok(run)
}

/// One Claude Code hook event as a run; `None` for events that add nothing.
/// `gate` runs before anything is stored.
pub fn from_hook(
    db: &Database,
    head: &str,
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
    if event["model"].is_string() {
        v["model"] = event["model"].clone();
    }
    gate()?;
    finish(db, head, &v, "hook:claude-code", event, now).map(Some)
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

/// The AI spans of an OTLP/JSON `ExportTraceServiceRequest` as runs. Spans
/// in no known dialect are passed over. `gate` is told whether every span
/// names its kind or provider, and runs before anything is stored.
pub fn from_otlp(
    db: &Database,
    head: &str,
    body: &Value,
    now: u64,
    gate: impl FnOnce(bool) -> Result<()>,
) -> Result<Spans> {
    let mut parsed = Vec::new();
    for resource in body["resourceSpans"].as_array().into_iter().flatten() {
        let service = attributes(&resource["resource"]["attributes"])
            .remove("service.name")
            .filter(Value::is_string)
            .unwrap_or(Value::Null);
        let spans = resource["scopeSpans"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|scope| scope["spans"].as_array().into_iter().flatten());
        for span in spans {
            if let Some((v, origin)) = span_json(span, &service) {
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
    for (v, origin, span) in parsed {
        match finish(db, head, &v, origin, span, now) {
            Ok(run) => out.runs.push(run),
            Err(e) => {
                out.rejected += 1;
                out.error.get_or_insert(e.to_string());
            }
        }
    }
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
        assert!(from_hook(e.db(), "main", &event, 1, no).is_err());
        let body = json!({"resourceSpans": [{"scopeSpans": [{"spans": [{"traceId": "ab", "attributes": [
            {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
            {"key": "gen_ai.request.model", "value": {"stringValue": "m"}}]}]}]}]});
        assert!(from_otlp(e.db(), "main", &body, 1, |_| no()).is_err());
        assert_eq!(files(&tmp.path().join("db")), before);
        assert_eq!(
            from_otlp(e.db(), "main", &body, 1, |_| Ok(()))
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
        let err = from_otlp(e.db(), "main", &body, 1, |_| Ok(()))
            .err()
            .unwrap();
        assert!(err.to_string().starts_with("bad request"), "{err}");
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
            if let Some(run) = from_hook(e.db(), "main", event, 10, || Ok(())).unwrap() {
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

    fn kv(key: &str, value: Value) -> Value {
        json!({"key": key, "value": value})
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
        let spans = from_otlp(e.db(), "main", &body, 1, |_| Ok(())).unwrap();
        assert_eq!(
            (spans.runs.len(), spans.rejected, spans.has_provenance),
            (3, 0, true)
        );
        let (_, first) = runs::record(&e, "main", "otlp", "otlp", &spans.runs, true).unwrap();
        // A re-sent batch adds nothing.
        let again = from_otlp(e.db(), "main", &body, 99, |_| Ok(())).unwrap();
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
}
