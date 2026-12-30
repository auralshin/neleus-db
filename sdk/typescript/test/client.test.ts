// End-to-end tests. Spawns a real `neleus-db serve` against a temp DB and
// drives the built client against it. Build the binary first:
//   (cd ../.. && cargo build --release)
// then:
//   npm run build && node --test
//
// If the binary is missing the suite skips with a clear message rather than
// failing — so `npm test` stays green on a checkout without a Rust build.

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync, existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import { Client, openAIEmbedder, parseConnString, withRun } from "../dist/index.js";

const BIN = process.env.NELEUS_BIN ?? join(import.meta.dirname, "../../../target/release/neleus-db");
process.env.NELEUS_VERIFY ??= join(BIN, "../neleus-verify");
const available = existsSync(BIN) && existsSync(process.env.NELEUS_VERIFY);

let server: ChildProcess | undefined;
let url = "";
let token = "";
let dbDir = "";
let agentToken = "";
let clientKey = "";
let serverKey = "";
let clientPub = "";

before(async () => {
  if (!available) return;
  dbDir = mkdtempSync(join(tmpdir(), "neleus-ts-"));
  const db = join(dbDir, "db");
  run(["--db", db, "db", "init", db]);
  const out = run(["--db", db, "--json", "auth", "add-key", "--id", "ts", "--role", "admin"]);
  token = JSON.parse(out).token;
  const keyFile = (name: string) => {
    const file = join(dbDir, name);
    return { file, pub: JSON.parse(run(["--db", db, "--json", "key", "generate", "--out", file])).public_key };
  };
  const client = keyFile("client.key");
  clientKey = readFileSync(client.file, "utf8").trim();
  clientPub = client.pub;
  const signing = keyFile("server.key");
  serverKey = signing.pub;
  const agent = run(["--db", db, "--json", "auth", "add-key", "--id", "agent", "--role", "reader", "--client-key", client.pub]);
  agentToken = JSON.parse(agent).token;

  const port = 7300 + Math.floor(Math.random() * 400);
  url = `http://127.0.0.1:${port}`;
  server = spawn(BIN, ["--db", db, "serve", "--addr", `127.0.0.1:${port}`, "--sign-key", signing.file], { stdio: "ignore" });
  await waitFor(async () => {
    try {
      await new Client(url, { token }).health();
      return true;
    } catch {
      return false;
    }
  });
});

after(() => {
  server?.kill();
  if (dbDir) rmSync(dbDir, { recursive: true, force: true });
});

function run(args: string[]): string {
  const r = spawnSync(BIN, args, { encoding: "utf8" });
  if (r.status !== 0) throw new Error(`neleus-db ${args.join(" ")}: ${r.stderr}`);
  return r.stdout;
}

async function waitFor(pred: () => Promise<boolean>, ms = 5000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (await pred()) return;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("server did not become ready");
}

const maybe = (name: string, fn: () => Promise<void>) =>
  test(name, { skip: available ? false : "release binary not built (see file header)" }, fn);

maybe("an embedder stores vectors and embeds queries", async () => {
  // Stands in for an OpenAI-compatible /embeddings endpoint: one count per topic word.
  const fake = createServer((req, res) => {
    let body = "";
    req.on("data", (d) => (body += d));
    req.on("end", () => {
      const { input, model } = JSON.parse(body) as { input: string[]; model: string };
      assert.equal(req.url, "/v1/embeddings");
      assert.equal(req.headers.authorization, "Bearer k");
      assert.equal(model, "m");
      const data = input
        .map((t, index) => ({ index, embedding: ["cat", "invoice", "street"].map((w) => t.split(w).length - 0.99) }))
        .reverse();
      res.end(JSON.stringify({ data }));
    });
  });
  await new Promise<void>((r) => fake.listen(0, "127.0.0.1", r));
  const port = (fake.address() as { port: number }).port;
  try {
    const embed = openAIEmbedder({ model: "m", baseUrl: `http://127.0.0.1:${port}/v1/`, apiKey: "k" });
    const c = new Client(url, { token, embed });
    const text = "cats purr when content. invoices are due in thirty days.";
    await c.putDocument("emb", "kb.md", text, { chunkSize: 24, overlap: 0 });
    const res = await c.search("emb", { query: "unpaid invoice", mode: "vector", topK: 1 });
    assert.match(res.hits[0].preview, /invoices/);
  } finally {
    fake.close();
  }
});

maybe("ingest, search, prove, verify", async () => {
  const c = new Client(url, { token });
  const doc = await c.putDocument("main", "kb.md", "TypeScript agents need verifiable audit trails.");
  assert.ok(doc.commit);

  const res = await c.search("main", { query: "verifiable audit", mode: "semantic" });
  assert.ok(res.hits.length > 0);
  assert.ok(res.audit_manifest);

  const proof = await c.prove(res.commit, res.hits[0].chunk);
  const verdict = await c.verify(proof, res.commit, res.hits[0].chunk);
  assert.equal(verdict.valid, true);
  assert.equal(verdict.anchor, "doc");
  assert.equal((await c.verify(proof, res.commit, doc.commit)).valid, false);
});

maybe("signed searches return receipts that verify", async () => {
  const c = new Client(url, { token });
  await c.putDocument("main", "kb.md", "Signed requests make the client a second writer.");
  const agent = new Client(url, { token: agentToken, clientKey, serverKey });
  const res = await agent.search("main", { query: "second writer", mode: "semantic" });
  assert.ok(res.hits.length > 0);
  assert.ok(res.receipt);
  // The agent's key requires signatures, so an unsigned search is refused.
  await assert.rejects(new Client(url, { token: agentToken }).search("main", { query: "writer" }));
  // A receipt checked under the wrong key is rejected.
  await assert.rejects(new Client(url, { token, serverKey: clientPub }).search("main", { query: "writer" }));
});

maybe("audit export bundle", async () => {
  const c = new Client(url, { token });
  await c.putDocument("comp", "kb", "auditable corpus");
  const res = await c.search("comp", { query: "auditable", mode: "semantic" });
  await c.commit("comp", "audit", [res.audit_manifest]);
  await c.checkpoint("comp");

  const bundle = await c.exportBundle("comp");
  assert.ok(bundle.byteLength > 0);
  // bundle starts with the NELAUDIT magic
  assert.equal(new TextDecoder().decode(bundle.slice(0, 8)), "NELAUDIT");
});

maybe("run capture records a manifest", async () => {
  const c = new Client(url, { token });
  const run = c.run({ head: "main", provider: "anthropic", model: "claude-sonnet-4-6", agentId: "rev" });
  run.prompt("question");
  await run.output("answer");
  const out = await run.commit();
  assert.ok(out.manifest);
});

maybe("run history lists failures and labels them", async () => {
  const c = new Client(url, { token });
  const run = c.run({ head: "hist", provider: "anthropic", model: "m", traceId: "t1" });
  run.prompt("look it up");
  run.toolCall({ tool: "search", input: { q: "x" }, error: "timeout", durationMs: 30 });
  run.usage({ inputTokens: 12, outputTokens: 3 });
  const { manifest } = await run.commit();

  const failed = await c.runs("hist", { status: "error" });
  assert.equal(failed.runs[0].run, manifest);
  assert.deepEqual(failed.runs[0].flags, ["tool_error"]);
  await c.runLabel("hist", manifest, "wrong_answer");
  const byError = await c.runStats("hist", "error");
  assert.equal(byError.groups[0].key, "timeout");
  const trace = await c.runShow("hist", { trace: "t1" });
  assert.deepEqual(trace.runs[0].labels, ["wrong_answer"]);
  assert.equal(trace.runs[0].tool_calls[0].input.text, '{"q":"x"}');
});

maybe("a run on a prefixed head reads back the content it stored", async () => {
  const c = new Client(url, { token });
  const run = c.run({ head: "acme/agent", provider: "anthropic", model: "m" });
  await run.input("the question");
  await run.output("the answer");
  const { manifest } = await run.commit();
  const shown = await c.runShow("acme/agent", { run: manifest });
  assert.equal(shown.inputs[0].text, "the question");
  assert.equal(shown.outputs[0].text, "the answer");
});

maybe("a throw inside withRun is saved under its class, or the one already set", async () => {
  const c = new Client(url, { token });
  class RateLimit extends Error {}
  const opts = { head: "thrown", provider: "anthropic", model: "m" };
  await assert.rejects(() => withRun(c, opts, async () => { throw new RateLimit(); }), RateLimit);
  await assert.rejects(
    () => withRun(c, opts, async (run) => { run.prompt("second").error("quota"); throw new RateLimit(); }),
    RateLimit,
  );
  const byError = await c.runStats("thrown", "error");
  assert.deepEqual(byError.groups.map((g: { key: string }) => g.key).sort(), ["RateLimit", "quota"]);
});

maybe("session round-trip", async () => {
  const c = new Client(url, { token });
  await c.sessionAppend("main", "s1", "hello", { role: "user", ttlSecs: 3600 });
  const turns = await c.sessionList("main", "s1");
  assert.equal(turns.length, 1);
  assert.equal(turns[0].content, "hello");
});

maybe("bad token is rejected", async () => {
  const c = new Client(url, { token: "nlk_wrong" });
  await assert.rejects(() => c.health(), /invalid bearer token/);
});

test("the default port goes on the host, not after a path", () => {
  assert.deepEqual(parseConnString("neleuss://tok@db.example/base"), {
    url: "https://db.example:7117/base",
    token: "tok",
  });
  assert.deepEqual(parseConnString("neleus://db.example:9000/base/"), {
    url: "http://db.example:9000/base",
    token: undefined,
  });
  assert.deepEqual(parseConnString("neleus://db.example"), {
    url: "http://db.example:7117",
    token: undefined,
  });
  // A bare IPv6 address has colons and still no port.
  assert.deepEqual(parseConnString("neleus://[::1]"), {
    url: "http://[::1]:7117",
    token: undefined,
  });
  assert.deepEqual(parseConnString("neleuss://tok@[2001:db8::1]:9/base"), {
    url: "https://[2001:db8::1]:9/base",
    token: "tok",
  });
});

test("a line break in the head is refused unsent", async () => {
  // Nothing listens: a request that got as far as connecting fails otherwise.
  const c = new Client("http://127.0.0.1:1");
  await assert.rejects(() => c.blobPut(new Uint8Array([1]), "main\r\nx-neleus-head: other"), TypeError);
});
