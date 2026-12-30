// neleus-db TypeScript SDK — a typed client for `neleus-db serve`.
// Works in Node 18+ (global fetch) and browsers. No runtime dependencies.

export type SearchMode = "semantic" | "vector" | "hybrid";

export interface Filter {
  tenant?: string;
  doc_type?: string;
  language?: string;
  acl?: string[];
  at?: number;
}

export interface Hit {
  chunk: string;
  score: number;
  preview: string;
}

// Server-signed statement that a search's record is on the head's chain.
export interface Receipt {
  head: string;
  record: string;
  key_id: string;
  signature: string;
}

export interface SearchResult {
  commit: string;
  hits: Hit[];
  audit_manifest: string;
  receipt?: Receipt | null;
}

export interface AuditRecord {
  manifest: string;
  queried_commit: string;
  executed_at: number;
  principal: string | null;
  mode: string;
  top_k: number;
  filters: string | null;
  hits: { chunk: string; score_micro: number }[];
}

export interface SessionTurn {
  seq: number;
  role: string | null;
  created_at: number;
  expires_at: number | null;
  content: string;
}

export class NeleusError extends Error {
  /** Stable neleus error code, e.g. `"policy_violation"`. Branch on this. */
  code?: string;
  /** Server-supplied hint on how to fix it. */
  hint?: string;
  /** HTTP status. */
  status?: number;
  constructor(message: string, info: { code?: string; hint?: string; status?: number } = {}) {
    super(message);
    this.name = "NeleusError";
    this.code = info.code;
    this.hint = info.hint;
    this.status = info.status;
  }
}

export interface ClientOptions {
  /** Bearer token (the `nlk_…` value from `auth add-key`). */
  token?: string;
  /** Per-request timeout in ms (default 600_000). */
  timeoutMs?: number;
  /** Override fetch (e.g. node-fetch on older Node). Defaults to global fetch. */
  fetch?: typeof fetch;
  /** ML-DSA-65 seed hex (`neleus-db key generate`); signs every search. Node only. */
  clientKey?: string;
  /** Server public key hex; every search's receipt must verify under it. Node only. */
  serverKey?: string;
  /** `neleus-verify` binary; default `$NELEUS_VERIFY` or `neleus-verify` on PATH. */
  verifyBin?: string;
  /** With it, `putDocument` stores a vector per chunk and `search` embeds the query. */
  embed?: Embed;
}

/** Texts in, one vector each out, in order. */
export type Embed = (texts: string[]) => Promise<number[][]> | number[][];

/** An `embed` callback for any OpenAI-compatible `/embeddings` endpoint. */
export function openAIEmbedder(opts: { model: string; baseUrl?: string; apiKey?: string; fetch?: typeof fetch }): Embed {
  const url = `${(opts.baseUrl ?? "https://api.openai.com/v1").replace(/\/+$/, "")}/embeddings`;
  const key = opts.apiKey ?? (globalThis as any).process?.env?.OPENAI_API_KEY;
  return async (texts) => {
    const res = await (opts.fetch ?? fetch)(url, {
      method: "POST",
      headers: { "content-type": "application/json", ...(key ? { authorization: `Bearer ${key}` } : {}) },
      body: JSON.stringify({ model: opts.model, input: texts }),
    });
    if (!res.ok) throw new NeleusError(`embeddings request failed: ${res.status}`, { status: res.status });
    const { data } = (await res.json()) as { data: { index: number; embedding: number[] }[] };
    return data.sort((a, b) => a.index - b.index).map((d) => d.embedding);
  };
}

// By code point, so a chunk never ends inside a character.
function split(text: string, size: number, overlap: number): string[] {
  if (overlap < 0 || overlap >= size) throw new NeleusError("overlap must be smaller than chunkSize");
  const chars = Array.from(text);
  const out: string[] = [];
  for (let i = 0; i < Math.max(chars.length - overlap, 1); i += size - overlap) {
    out.push(chars.slice(i, i + size).join(""));
  }
  return out;
}

// Node-only modules load on demand, so the client still loads in browsers.
const node = (name: string): Promise<any> => import(`node:${name}`);

// Optional peer: with @opentelemetry/api installed, a search tags the active span.
const OTEL: string = "@opentelemetry/api";
let otel: Promise<any> | undefined;

// Seed-only PKCS#8 header for an ML-DSA-65 private key.
const MLDSA65_SEED_PKCS8 = "3034020100300b060960864801650304031204228020";

const toHex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

function fromHex(s: string): Uint8Array {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

async function runVerifier(bin: string, args: string[], input: string): Promise<any> {
  const [cp, fs, os, path] = await Promise.all([node("child_process"), node("fs"), node("os"), node("path")]);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "neleus-verify-"));
  try {
    const file = path.join(dir, "input");
    fs.writeFileSync(file, input);
    const r = cp.spawnSync(bin, [...args, file, "--json"], { encoding: "utf8" });
    if (!r.stdout) throw new NeleusError(`${bin}: ${r.error?.message ?? r.stderr}`);
    return JSON.parse(r.stdout);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

export class Client {
  private url: string;
  private token?: string;
  private timeoutMs: number;
  private fetchImpl: typeof fetch;
  private clientKey?: string;
  private embed?: Embed;
  private serverKey?: string;
  private verifyBin?: string;

  constructor(url: string, opts: ClientOptions = {}) {
    this.clientKey = opts.clientKey?.trim();
    this.embed = opts.embed;
    this.serverKey = opts.serverKey?.trim();
    this.verifyBin = opts.verifyBin;
    this.url = url.replace(/\/$/, "");
    this.token = opts.token;
    this.timeoutMs = opts.timeoutMs ?? 600_000;
    const f = opts.fetch ?? (globalThis.fetch as typeof fetch | undefined);
    if (!f) throw new NeleusError("no fetch available; pass opts.fetch (Node < 18)");
    this.fetchImpl = f;
  }

  private async req(method: string, path: string, body?: unknown, raw?: BodyInit, head?: string): Promise<Response> {
    const headers: Record<string, string> = {};
    if (head) headers["x-neleus-head"] = head;
    if (this.token) headers.authorization = `Bearer ${this.token}`;
    let payload: BodyInit | undefined = raw;
    if (body !== undefined) {
      headers["content-type"] = "application/json";
      payload = JSON.stringify(body);
    } else if (raw !== undefined) {
      headers["content-type"] = "application/octet-stream";
    }
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), this.timeoutMs);
    try {
      const res = await this.fetchImpl(this.url + path, {
        method,
        headers,
        body: payload,
        signal: ctrl.signal,
      });
      if (!res.ok) {
        let msg = `HTTP ${res.status}`;
        let code: string | undefined;
        let hint: string | undefined;
        try {
          const b = (await res.json()) as { error?: string; code?: string; hint?: string };
          msg = b.error || msg;
          code = b.code;
          hint = b.hint;
        } catch {
          /* non-json */
        }
        throw new NeleusError(hint ? `${msg} — fix: ${hint}` : msg, { code, hint, status: res.status });
      }
      return res;
    } finally {
      clearTimeout(t);
    }
  }

  private async json<T>(method: string, path: string, body?: unknown): Promise<T> {
    return (await (await this.req(method, path, body)).json()) as T;
  }

  // ---- core ----

  health(): Promise<{ ok: boolean; version: string }> {
    return this.json("GET", "/v1/health");
  }

  async blobGet(hash: string): Promise<Uint8Array> {
    const res = await this.req("GET", `/v1/blobs/${hash}`);
    return new Uint8Array(await res.arrayBuffer());
  }

  /** Convenience: full UTF-8 text of a blob (e.g. a retrieved chunk). */
  async chunkText(hash: string): Promise<string> {
    return new TextDecoder().decode(await this.blobGet(hash));
  }

  /** `head` is the head the content is for; a run reads only content stored for its own. */
  async blobPut(bytes: Uint8Array | string, head?: string): Promise<string> {
    const data = typeof bytes === "string" ? new TextEncoder().encode(bytes) : bytes;
    const res = await this.req("POST", "/v1/blobs", undefined, data as BodyInit, head);
    return ((await res.json()) as { hash: string }).hash;
  }

  async putDocument(
    head: string,
    source: string,
    text: string,
    opts: { chunkSize?: number; overlap?: number; metadata?: Filter & Record<string, unknown> } = {},
  ): Promise<{ manifest: string; commit: string }> {
    if (this.embed) {
      // Cut here: the vectors must match the stored chunks.
      const chunks = split(text, opts.chunkSize ?? 512, opts.overlap ?? 64);
      const vectors = await this.embed(chunks);
      if (vectors.length !== chunks.length) throw new NeleusError("embed returned a different number of vectors than texts");
      return this.json("POST", "/v1/documents", {
        head,
        source,
        text,
        chunks: chunks.map((c, i) => ({ text: c, embedding: vectors[i] })),
        metadata: opts.metadata ?? null,
      });
    }
    return this.json("POST", "/v1/documents", {
      head,
      source,
      text,
      // Omitted rather than defaulted here: the server derives overlap from
      // chunk_size, and 64 is invalid below 128.
      chunk_size: opts.chunkSize ?? null,
      overlap: opts.overlap ?? null,
      metadata: opts.metadata ?? null,
    });
  }

  commit(head: string, message: string, manifests: string[] = []): Promise<{ commit: string }> {
    return this.json("POST", "/v1/commits", { head, message, manifests });
  }

  async search(
    at: string,
    opts: { query?: string; embedding?: number[]; mode?: SearchMode; topK?: number; filter?: Filter; commit?: string } = {},
  ): Promise<SearchResult> {
    const mode = opts.mode ?? "hybrid";
    const embedQuery = this.embed && opts.query != null && !opts.embedding && mode !== "semantic";
    const body = {
      at,
      commit: opts.commit ?? null,
      mode,
      query: opts.query ?? null,
      embedding: embedQuery ? (await this.embed!([opts.query!]))[0] : (opts.embedding ?? null),
      top_k: opts.topK ?? 10,
      filter: opts.filter ?? null,
    };
    if (!this.clientKey) return this.tagSpan(at, await this.checkReceipt(at, await this.json("POST", "/v1/search", body)));
    const crypto = await node("crypto");
    const request = JSON.stringify({ ...body, nonce: toHex(crypto.randomBytes(16)) });
    const key = crypto.createPrivateKey({
      key: fromHex(MLDSA65_SEED_PKCS8 + this.clientKey),
      format: "der",
      type: "pkcs8",
    });
    const signature = toHex(crypto.sign(null, new TextEncoder().encode(request), key));
    return this.tagSpan(at, await this.checkReceipt(at, await this.json("POST", "/v1/search", { request, signature }), signature));
  }

  private async tagSpan(at: string, res: SearchResult): Promise<SearchResult> {
    otel ??= import(OTEL).catch(() => null);
    (await otel)?.trace?.getActiveSpan?.()?.setAttributes({
      "neleus.head": at,
      "neleus.commit": res.commit,
      "neleus.record": res.audit_manifest,
    });
    return res;
  }

  // With `serverKey`, the receipt must verify and name exactly what was served.
  private async checkReceipt(at: string, res: SearchResult, signature?: string): Promise<SearchResult> {
    if (!this.serverKey) return res;
    if (!res.receipt) throw new NeleusError("search returned no receipt; start the server with --sign-key");
    const v = await runVerifier(this.verifier(), ["--public-key", this.serverKey, "--receipt"], JSON.stringify(res.receipt));
    if (!v.valid) throw new NeleusError(`receipt: ${v.error}`);
    const recorded = (v.hits as { chunk: string }[]).map((h) => h.chunk).join();
    if (
      v.head !== at ||
      v.record !== res.audit_manifest ||
      v.commit !== res.commit ||
      recorded !== res.hits.map((h) => h.chunk).join() ||
      (signature !== undefined && v.request_signature !== signature)
    ) {
      throw new NeleusError("the server's receipt does not match what it served");
    }
    return res;
  }

  private verifier(): string {
    return this.verifyBin ?? (globalThis as any).process?.env?.NELEUS_VERIFY ?? "neleus-verify";
  }

  // Tenant-scoped keys must name one of their heads and pass includeContent = false.
  async prove(commit: string, chunk: string, includeContent = true, head?: string): Promise<string> {
    const r = await this.json<{ proof_cbor: string }>("POST", "/v1/proofs/chunk", {
      commit,
      chunk,
      include_content: includeContent,
      ...(head === undefined ? {} : { head }),
    });
    return r.proof_cbor;
  }

  /** Verify with `neleus-verify` that the proof shows `chunk` at `commit` (Node only). */
  async verify(
    proofCbor: string,
    commit: string,
    chunk: string,
  ): Promise<{ valid: boolean; anchor?: string; checkpoint?: string; error?: string }> {
    const v = await runVerifier(this.verifier(), ["--chunk-proof"], proofCbor);
    if (v.valid && (v.commit !== commit || v.chunk !== chunk)) {
      return { valid: false, error: "the proof is for another commit or chunk" };
    }
    return v;
  }

  // ---- state ----

  async stateGet(head: string, key: Uint8Array): Promise<Uint8Array | null> {
    const r = await this.json<{ value: string | null }>("POST", "/v1/state/get", {
      head,
      key: b64(key),
    });
    return r.value ? unb64(r.value) : null;
  }

  stateSet(head: string, key: Uint8Array, value: Uint8Array): Promise<{ root: string }> {
    return this.json("POST", "/v1/state/set", { head, key: b64(key), value: b64(value) });
  }

  // ---- sessions ----

  sessionAppend(
    head: string,
    sessionId: string,
    content: string,
    opts: { role?: string; ttlSecs?: number } = {},
  ): Promise<{ seq: number; content_hash: string }> {
    return this.json("POST", "/v1/sessions/append", {
      head,
      session_id: sessionId,
      content,
      role: opts.role ?? null,
      ttl_secs: opts.ttlSecs ?? null,
    });
  }

  async sessionList(head: string, sessionId: string): Promise<SessionTurn[]> {
    const r = await this.json<{ turns: SessionTurn[] }>("POST", "/v1/sessions/list", {
      head,
      session_id: sessionId,
    });
    return r.turns;
  }

  // ---- checkpoints ----

  async checkpoint(head: string): Promise<string> {
    const r = await this.json<{ checkpoint: string }>("POST", "/v1/checkpoints", { head });
    return r.checkpoint;
  }

  // ---- audit ----

  async auditQueries(head: string, from?: number, to?: number): Promise<AuditRecord[]> {
    return (await this.json<{ records: AuditRecord[] }>("POST", "/v1/audit/queries", { head, ...range(from, to) })).records;
  }

  /** Download a self-contained `.nelaudit` bundle (tamper-evident, offline-verifiable). */
  async exportBundle(head: string, from?: number, to?: number): Promise<Uint8Array> {
    const res = await this.req("POST", "/v1/audit/export", { head, ...range(from, to) });
    return new Uint8Array(await res.arrayBuffer());
  }

  // ---- run history ----

  /** List runs, newest first. `filters` are the fields of `POST /v1/runs/list`. */
  async runs(head: string, filters: Record<string, unknown> = {}): Promise<any> {
    return this.json("POST", "/v1/runs/list", { head, ...filters });
  }
  async runStats(head: string, groupBy?: string, filters: Record<string, unknown> = {}): Promise<any> {
    return this.json("POST", "/v1/runs/stats", { head, group_by: groupBy ?? null, ...filters });
  }
  /** One run with its content (`run`), or every run of a trace in order (`trace`). */
  async runShow(head: string, which: { run?: string; trace?: string }): Promise<any> {
    return this.json("POST", "/v1/runs/show", { head, ...which });
  }
  async runLabel(head: string, run: string, label: string): Promise<{ outcome: string; commit: string }> {
    return this.json("POST", "/v1/runs/label", { head, run, label });
  }
  async lesson(head: string, text: string, runs: string[]): Promise<any> {
    return this.json("POST", "/v1/runs/lesson", { head, text, runs });
  }

  // ---- run capture ----

  /** Begin recording one model invocation. Call `.commit()` (or use `withRun`) to persist. */
  run(opts: RunOptions): Run {
    return new Run(this, opts);
  }
}

export interface RunOptions {
  head?: string;
  provider: string;
  model: string;
  agentId?: string;
  modelParameters?: Record<string, unknown>;
  sdkVersion?: string;
  author?: string;
  message?: string;
  traceId?: string;
  subject?: string;
}

export interface ToolCall {
  tool: string;
  input?: unknown;
  output?: unknown;
  /** Short error class, e.g. "timeout". */
  error?: string;
  durationMs?: number;
}

export interface Usage {
  inputTokens: number;
  outputTokens: number;
  cachedTokens?: number;
  /** Millionths of a US dollar. */
  costMicros?: number;
}

export class Run {
  private inputs: string[] = [];
  private outputs: string[] = [];
  private retrieved: string[] = [];
  private systemPrompt?: string;
  private promptText?: string;
  private toolCalls: Record<string, unknown>[] = [];
  private tokens?: Usage;
  private failure?: string;
  private startedAt = Math.floor(Date.now() / 1000);

  constructor(private client: Client, private opts: RunOptions) {}

  systemPromptText(text: string): this {
    this.systemPrompt = text;
    return this;
  }
  prompt(text: string): this {
    this.promptText = text;
    return this;
  }
  retrievedChunks(hashes: string[]): this {
    this.retrieved.push(...hashes);
    return this;
  }
  toolCall(call: ToolCall): this {
    this.toolCalls.push({
      tool: call.tool,
      input: call.input ?? null,
      output: call.output ?? null,
      error: call.error ?? null,
      duration_ms: call.durationMs ?? null,
    });
    return this;
  }
  usage(usage: Usage): this {
    this.tokens = usage;
    return this;
  }
  /** Mark the call itself as failed with a short class, e.g. "rate_limit". */
  error(kind: string): this {
    this.failure = kind;
    return this;
  }
  /** `error(kind)`, unless a class is already set. */
  failedAs(kind: string): this {
    this.failure ??= kind;
    return this;
  }
  async input(content: string): Promise<this> {
    this.inputs.push(await this.client.blobPut(content, this.opts.head));
    return this;
  }
  async output(content: string): Promise<this> {
    this.outputs.push(await this.client.blobPut(content, this.opts.head));
    return this;
  }

  /** Persist the RunManifest and commit it. Returns `{ manifest, commit }`. */
  async commit(): Promise<{ manifest: string; commit: string | null }> {
    return this.client["json"]("POST", "/v1/runs", {
      head: this.opts.head ?? "main",
      model: this.opts.model,
      provider: this.opts.provider,
      prompt: this.promptText ?? "",
      system_prompt: this.systemPrompt ?? null,
      model_parameters: this.opts.modelParameters ?? null,
      inputs: this.inputs,
      outputs: this.outputs,
      retrieved_chunks: this.retrieved,
      tool_calls: this.toolCalls,
      usage: this.tokens
        ? {
            input_tokens: this.tokens.inputTokens,
            output_tokens: this.tokens.outputTokens,
            cached_tokens: this.tokens.cachedTokens ?? null,
            cost_micros: this.tokens.costMicros ?? null,
          }
        : null,
      error: this.failure ?? null,
      trace_id: this.opts.traceId ?? null,
      subject: this.opts.subject ?? null,
      agent_id: this.opts.agentId ?? null,
      sdk_version: this.opts.sdkVersion ?? null,
      started_at: this.startedAt,
      ended_at: Math.floor(Date.now() / 1000),
      message: this.opts.message ?? `${this.opts.provider}/${this.opts.model} run`,
      author: this.opts.author ?? "agent",
      commit: true,
    });
  }
}

/** Run `fn` with a `Run`, then commit. A throw is recorded as the run's error and rethrown. */
export async function withRun(
  client: Client,
  opts: RunOptions,
  fn: (run: Run) => Promise<void>,
): Promise<{ manifest: string; commit: string | null }> {
  const run = client.run(opts);
  try {
    await fn(run);
  } catch (e) {
    // The caller's error wins over a failed commit; a class the caller set wins over the thrown one's.
    await run.failedAs(e instanceof Error ? e.constructor.name : "error").commit().catch(() => {});
    throw e;
  }
  return run.commit();
}

function range(from?: number, to?: number): Record<string, number> {
  const out: Record<string, number> = {};
  if (from !== undefined) out.from = from;
  if (to !== undefined) out.to = to;
  return out;
}

// btoa/atob are global in Node 18+ and browsers (typed via the DOM lib).
function b64(bytes: Uint8Array): string {
  let s = "";
  for (const byte of bytes) s += String.fromCharCode(byte);
  return btoa(s);
}

function unb64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const DEFAULT_PORT = 7117;

/** Parse `neleus://[token@]host[:port][/path]` (or `neleuss://` for TLS) into `{ url, token }`. */
export function parseConnString(conn: string): { url: string; token?: string } {
  let proto: string;
  let rest: string;
  if (conn.startsWith("neleuss://")) {
    proto = "https";
    rest = conn.slice("neleuss://".length);
  } else if (conn.startsWith("neleus://")) {
    proto = "http";
    rest = conn.slice("neleus://".length);
  } else {
    throw new NeleusError(`not a neleus connection string: ${conn}`, { code: "bad_request" });
  }
  rest = rest.replace(/\/$/, "");
  let token: string | undefined;
  const at = rest.indexOf("@");
  if (at >= 0) {
    token = rest.slice(0, at) || undefined;
    rest = rest.slice(at + 1);
  }
  const slash = rest.indexOf("/");
  const host = slash < 0 ? rest : rest.slice(0, slash);
  // A bracketed IPv6 address holds colons of its own.
  const port = host.includes(host.startsWith("[") ? "]:" : ":") ? "" : `:${DEFAULT_PORT}`;
  return { url: `${proto}://${host}${port}${rest.slice(host.length)}`, token };
}

// connStr: a neleus:// string, an http(s):// base URL, or undefined -> $NELEUS_URL.
export function connect(connStr?: string, opts: ClientOptions = {}): Client {
  const env = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process
    ?.env?.NELEUS_URL;
  const conn = connStr ?? env;
  if (conn && (conn.startsWith("neleus://") || conn.startsWith("neleuss://"))) {
    const { url, token } = parseConnString(conn);
    return new Client(url, { ...opts, token: opts.token ?? token });
  }
  return new Client(conn ?? `http://127.0.0.1:${DEFAULT_PORT}`, opts);
}
