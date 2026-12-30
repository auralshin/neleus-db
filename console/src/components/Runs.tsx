import { useState } from "react";
import type { Conn, RunRow, RunDetail } from "../lib/api";
import { fmtTime, download } from "../lib/api";
import { Pill, short } from "./ui";

// Run history: what agents did, what failed, and one trace step by step.
export function Runs({ conn, onStatus }: { conn: Conn; onStatus: (m: string, err?: boolean) => void }) {
  const [head, setHead] = useState("main");
  const [status, setStatus] = useState("");
  const [tool, setTool] = useState("");
  const [text, setText] = useState("");
  const [rows, setRows] = useState<RunRow[] | null>(null);
  const [covered, setCovered] = useState("");
  const [trace, setTrace] = useState<{ id: string; runs: RunDetail[] } | null>(null);

  async function load() {
    try {
      const filters: Record<string, string> = {};
      if (status) filters.status = status;
      if (tool) filters.tool = tool;
      if (text) filters.text = text;
      const d = await conn.runs(head, filters);
      setRows(d.runs);
      setTrace(null);
      setCovered(
        d.covered.commit
          ? `${d.matched} of ${d.covered.runs_at_commit} runs match, as of commit ${short(d.covered.commit)}.`
          : "This head has no commits.",
      );
      onStatus(`Loaded ${d.runs.length} run(s).`);
    } catch (e) {
      onStatus((e as Error).message, true);
    }
  }

  async function open(id: string) {
    try {
      const d = await conn.trace(head, id);
      setTrace({ id, runs: d.runs });
    } catch (e) {
      onStatus((e as Error).message, true);
    }
  }

  async function report() {
    if (!trace) return;
    try {
      download(await conn.traceReport(head, trace.id), `trace-${trace.id}.html`);
      onStatus("Report downloaded. Check it with `neleus-verify --report <file>`.");
    } catch (e) {
      onStatus((e as Error).message, true);
    }
  }

  return (
    <section className="panel glass">
      <div className="controls">
        <label>Head<input value={head} onChange={(e) => setHead(e.target.value)} spellCheck={false} /></label>
        <label>Status<input value={status} onChange={(e) => setStatus(e.target.value)} placeholder="ok / error" /></label>
        <label>Tool<input value={tool} onChange={(e) => setTool(e.target.value)} spellCheck={false} /></label>
        <label>Text<input value={text} onChange={(e) => setText(e.target.value)} /></label>
        <button className="btn btn-primary btn-sm" onClick={load}>Load</button>
      </div>
      <p className="hint">
        {covered || "Every recorded model call and tool call on a head, newest first. Pick a row with a trace to see it step by step."}
      </p>
      <div className="table-scroll">
        <table className="grid">
          <thead>
            <tr><th>When</th><th>What</th><th>Agent</th><th>Tools</th><th>Tokens</th><th>Flags</th><th>Trace</th></tr>
          </thead>
          <tbody>
            {rows === null ? (
              <tr><td colSpan={7} className="empty">Load a head to see its runs.</td></tr>
            ) : rows.length === 0 ? (
              <tr><td colSpan={7} className="empty">No runs match.</td></tr>
            ) : (
              rows.map((r) => (
                <tr key={r.run}>
                  <td>{fmtTime(Math.min(r.started_at, r.recorded_at))}</td>
                  <td>{r.kind ?? r.model}</td>
                  <td>{r.agent_id ?? "—"}</td>
                  <td>{r.tool_calls.map((c) => c.tool).join(", ") || "—"}</td>
                  <td>{r.usage ? r.usage.input_tokens + r.usage.output_tokens : "—"}</td>
                  <td>
                    {r.error && <Pill status="fail">{r.error}</Pill>}{" "}
                    {r.flags.map((f) => <Pill key={f} status="warn">{f}</Pill>)}{" "}
                    {r.labels.map((l) => <Pill key={l} status="none">{l}</Pill>)}
                  </td>
                  <td>
                    {r.trace_id ? (
                      <button className="btn btn-glass btn-sm" onClick={() => open(r.trace_id!)}>{short(r.trace_id)}</button>
                    ) : "—"}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {trace && (
        <>
          <h3 className="panel-title">Trace {trace.id}</h3>
          <div className="controls">
            <button className="btn btn-glass btn-sm" onClick={report}>Download report</button>
          </div>
          <div className="table-scroll">
            <table className="grid">
              <thead>
                <tr><th>#</th><th>When</th><th>Step</th><th>Detail</th></tr>
              </thead>
              <tbody>
                {trace.runs.map((r, i) => (
                  <tr key={r.run}>
                    <td>{i + 1}</td>
                    <td>{fmtTime(Math.min(r.started_at, r.recorded_at))}</td>
                    <td>
                      {r.kind ?? r.model} {r.error && <Pill status="fail">{r.error}</Pill>}
                    </td>
                    <td>
                      {(r.kind === null || r.kind === "prompt") && <div>{clip(r.prompt.text)}</div>}
                      {r.tool_calls.map((c, j) => (
                        <div key={j}>
                          <code className="mono">{c.tool}</code>({clip(c.input?.text)}) →{" "}
                          {c.error ? <Pill status="fail">{c.error}</Pill> : c.output ? clip(c.output.text) : <Pill status="warn">no result</Pill>}
                        </div>
                      ))}
                      {r.outputs.map((o, j) => <div key={j}>{clip(o.text)}</div>)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}

function clip(text: string | null | undefined): string {
  if (text == null) return "(not stored)";
  return text.length > 240 ? text.slice(0, 240) + "…" : text;
}
