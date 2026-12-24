# @neleus/client

TypeScript HTTP client for a `neleus-db serve` instance. Node 18+ or
browsers, no runtime dependencies. Signing searches (`clientKey`) needs Node
24.6+; `verify` and receipt checks need Node and the `neleus-verify` binary.

```bash
npm install @neleus/client
```

```ts
import { connect, withRun } from "@neleus/client";

const c = connect("neleus://nlk_...@127.0.0.1:7117"); // or new Client(url, { token })
await c.putDocument("main", "kb.md", "policy text", { metadata: { acl: ["group:hr"] } });
const res = await c.search("main", { query: "reset policy" });
const proof = await c.prove(res.commit, res.hits[0].chunk);
const { valid } = await c.verify(proof, res.commit, res.hits[0].chunk);
const bundle = await c.exportBundle("main"); // .nelaudit bytes

await withRun(c, { provider: "anthropic", model: "claude-sonnet-4-6" }, async (run) => {
  run.prompt(question).retrievedChunks(res.hits.map((h) => h.chunk));
  await run.output(reply);
});
```

Methods: `health`, `blobPut`, `blobGet`, `chunkText`, `putDocument`,
`commit`, `search` (`{ query, embedding, mode, topK, filter, commit }`),
`prove`, `verify`, `stateGet`, `stateSet`, `sessionAppend`, `sessionList`,
`checkpoint`, `auditQueries`, `exportBundle`, `run` (builder: `prompt`,
`toolCall`, `usage`, `error`, `input`, `output`), `runs`, `runStats`,
`runShow`, `runLabel`, `lesson`. `withRun` records a throw as the run's error
and rethrows. Errors throw
`NeleusError` with `.code`, `.hint`, `.status`.

Embeddings: `new Client(url, { token, embed })` stores a vector per chunk in
`putDocument` and embeds the query in `search`. `embed` is any
`(texts: string[]) => number[][]`; `openAIEmbedder({ model, baseUrl?, apiKey? })`
calls an OpenAI-compatible `/embeddings` endpoint.

With `@opentelemetry/api` installed (Node), `search` sets `neleus.head`,
`neleus.commit` and `neleus.record` on the active span.

Test: `npm run build && npm test` (needs `cargo build --release` at the repo
root, or `NELEUS_BIN`).

Routes: [docs/http-api.md](../../docs/http-api.md).
