# HTTP API

`neleus-db serve` exposes the engine over HTTP/1.1. A machine-readable
description is in [openapi.json](openapi.json) (OpenAPI 3.1); a test keeps its
route list equal to the server's.

```bash
neleus-db --db ./db auth add-key --id app --role admin   # token printed once
neleus-db --db ./db serve --addr 127.0.0.1:7117
```

- Binds loopback by default. Non-loopback needs `--allow-remote`, minted
  keys, and TLS: `--tls-cert` and `--tls-key` make the listener HTTPS only
  (TLS 1.3), or `--tls-proxy` states that a proxy in front terminates it.
- Auth is required unless `--no-auth` (loopback only; requests must name a
  loopback `Host`, and a browser `Origin` must be local or the `--cors-origin`).
- `--cors-origin <origin>` enables CORS; preflight skips auth.
- Limits: headers 64 KiB (sent within 30 s), JSON body 8 MiB, session file
  (`/v1/runs/transcript`) 64 MiB, pack upload 4 GiB, `top_k` at most 1000, 256 connections.

## Console

Non-`/v1/*` GETs serve the embedded console. On loopback, while the database
has no API keys, the server injects a per-process bootstrap admin token,
accepted only from loopback peers (`--no-bootstrap` disables it). A proxy on
the same host makes every client a loopback peer: add a key or pass
`--no-bootstrap` before exposing one. Builds without assets serve a "not bundled"
note at `/`.

## Auth

`Authorization: Bearer nlk_...`. Roles: `reader < writer < admin`. Keys are
reloaded per request, so revocation is immediate.

Tenant keys (`auth add-key --tenant acme`):

- may only name heads under `acme/`;
- have every search filter forced to `tenant = acme`;
- cannot use routes marked "untenanted" below.

## Conventions

- Time fields are unix seconds. Binary fields (`key`, `value`, `proof_cbor`)
  are base64.
- `head` names a head. History reads also accept a 64-hex commit hash, except
  `/v1/search`, where `at` must be a head and a past commit goes in `commit`.

## Routes

### Health and refs

- `GET /v1/health` (any key): `{ ok, version }`
- `GET /v1/refs` (reader, untenanted): `{ heads: [{ name, commit }], checkpoints: [{ name, checkpoint }] }`

### Documents, commits, runs (writer)

- `POST /v1/documents`: `{ head, source, text?, chunks?, chunk_size?, overlap?, metadata? }` -> `{ manifest, commit }`
- `POST /v1/commits`: `{ head, message, manifests? }` -> `{ commit }`. Each hash in `manifests` must be a stored manifest. A run whose prompt was stored under another tenant prefix, a run that names a blob an erasure took, or a dataset made on another head, is refused with 400.
- `POST /v1/runs`: see below -> `{ manifest, commit }`

`documents`: `chunk_size` default 512, minimum 64; `overlap` default
`min(64, chunk_size / 2)`, maximum `chunk_size / 2`. `metadata` is
`{ tenant?, doc_type?, language?, valid_from?, valid_to?, expires_at?, acl?[], subject? }`;
a tenant key overrides `tenant`.

`documents` with `chunks: [{ text, embedding? }]` stores the caller's own
chunks instead of cutting `text` (which is then only kept as the original;
default: the chunks joined). Give every chunk an `embedding` or none. All
vectors on a head must have the same length; a different length is a 400.
`chunk_size` and `overlap` do not apply. This is the only route that stores
vectors, so `vector` and `hybrid` search match only documents ingested this
way. With 1536-dimension vectors the 8 MiB body limit fits about 400 chunks.

`runs` fields: `head`, `model` (required); `prompt?`, `system_prompt?`,
`model_parameters?` (object), `inputs?[]`, `outputs?[]`,
`retrieved_chunks?[]` (hashes), `retrievals?[]` (record hashes on `head`'s
chain; others are a 400), `provider?`, `sdk_version?`, `agent_id?`,
`trace_id?`, `parent_span?` (run manifest hash), `delegated_from?`,
`subject?`, `started_at?`, `ended_at?` (default now), `commit?` (bool,
default true; `false` returns `commit: null` and keeps the manifest for a
`POST /v1/commits` within the garbage collection grace), `message?` (default
`"<model> run"`). Also `tool_calls?[]` (`{ tool, input?, output?, error?,
duration_ms? }`), `usage?` (`{ input_tokens, output_tokens, cached_tokens?,
cost_micros? }`), `error?` (a short class), `duration_ms?`, `tools?` (tool
definitions), `messages?` and `output?` (stored, then added to `inputs` and
`outputs`), and `kind?` (`tool`, `prompt`, `agent`, `end`; with it `model` is
optional).

### Run history

Explained in [runs.md](runs.md). Every body takes `head`; `list`, `show`,
`stats`, `export` and `datasets` also take `commit` to answer as of a past
commit. Reads are not searches and leave no retrieval record. `from`, `to`,
list order and `bucket` go by when a run happened (`started_at`), not when it
was committed; `after` is the `seq` of the last run of the page before.

- `POST /v1/runs/list` (reader): filters, `limit?`, `after?`, `order?` -> `{ head, covered, matched, more, runs[] }`
- `POST /v1/runs/show` (reader): `{ run }` or `{ trace }` -> the run, or `{ trace, covered, runs[] }`, with content
- `POST /v1/runs/stats` (reader): filters, `group_by?`, `bucket?`, `expect_every?` -> `{ covered, totals, groups[], repeated_calls, median_tokens, outliers[], gaps[] }`
- `POST /v1/runs/diff` (reader): `{ a, b }` -> `{ first_difference, differences[], corpus }`
- `POST /v1/runs/export` (reader): filters, `content?` -> JSON lines
- `POST /v1/runs/fixture` (reader): `{ run }` -> `{ input, tool_mocks[], recorded_output[] }`
- `POST /v1/runs/datasets` (reader): `{}` or `{ dataset }` -> datasets, or one dataset's runs
- `POST /v1/runs/report` (reader): `{ trace, no_content?, withhold?[] }` -> an HTML file for `neleus-verify --report`; 400 when its content is over 256 MiB
- `POST /v1/runs/label` (writer): `{ run, label }` -> `{ outcome, commit }`
- `POST /v1/runs/dataset` (writer): `{ name }` plus filters -> `{ dataset, name, runs, commit }`
- `POST /v1/runs/lesson` (writer): `{ text, runs[] }` -> `{ manifest, commit, subject }`
- `POST /v1/traces` (writer): OTLP/HTTP traces as JSON, up to 1024 AI spans; head from the `x-neleus-head` header (default `main`); a span with no `user.id` takes its subject from `x-neleus-subject` -> `{}` or `{ partialSuccess }`
- `POST /v1/runs/hook` (writer): one Claude Code hook event as JSON; head from `x-neleus-head`, subject from `x-neleus-subject`, the run's time from `x-neleus-time` (Unix seconds, default now; anything else is a 400), so an event sent again with the same time is stored once -> `{ commit }` (`null` when the event adds nothing)
- `POST /v1/runs/transcript` (writer): one Claude Code session file (JSON lines, up to 64 MiB), stored 1024 lines at a time, each one commit; head from `x-neleus-head`, subject from `x-neleus-subject` -> `{ added, hooked[], unreadable, commit }` (`commit` is the last one made). `hooked` names sessions left out because the hook recorded them; sending a file again adds nothing

### Blobs

- `POST /v1/blobs` (writer): raw bytes -> `{ hash }`. A key with no tenant names the head the content is for in `x-neleus-head` (default `main`); a run shows only content stored for its own head's prefix. It belongs to nobody until a commit names it: garbage collection keeps it for the grace, and an erasure takes it when it is the subject's content, after which a run that names it is a 400 (store it again for a new hash)
- `GET /v1/blobs/<hash>` (reader, untenanted): raw bytes

Tenant-key uploads are salted in the tenant namespace.

### State

- `POST /v1/state/get` (reader): `{ head, key }` -> `{ root, value }` (`value` null if absent)
- `POST /v1/state/set` (writer): `{ head, key, value }` -> `{ root }`
- `POST /v1/state/delete` (writer): `{ head, key }` -> `{ root }`
- `POST /v1/state/prove` (reader): `{ head, key }` -> `{ root, proof_cbor }`

### Search and proofs (reader)

- `POST /v1/search`: `{ at, commit?, mode?, query?, embedding?, top_k?, filter? }` -> `{ commit, hits: [{ chunk, score, preview }], audit_manifest, receipt? }`
- `POST /v1/proofs/chunk`: `{ commit, chunk, include_content?, head?, anchor_head? }` -> `{ proof_cbor }`
- `POST /v1/proofs/verify`: `{ proof_cbor }` -> `{ valid, anchor, checkpoint }` or `{ valid: false, error }`

`search`:

- Always recorded on `at`; `audit_manifest` is the record hash.
- `commit` must be in the history of `at`.
- `mode`: `semantic` (needs `query`), `vector` (needs `embedding`), `hybrid`
  (default).
- `top_k` default 10.
- `filter`: `{ tenant?, doc_type?, language?, acl?[], at? }`.

`proofs/chunk`:

- `anchor_head` adds inclusion in that head's latest checkpoint.
- Tenant keys must pass `head` (or `anchor_head`), and `commit` must be in
  that head's history.
- Tenant keys cannot use `include_content`.

`query` is at most 64 KiB.

Signed searches: a key with a client key must send
`{ request: "<search JSON with a nonce of 32+ chars>", signature: "<hex ML-DSA-65 over request>" }`.
The request bytes are kept with the record, and erased with its query.
A signed request already served on that head is refused with 400, so a retry
is signed again with a new nonce.
`receipt` (`{ head, record, key_id, signature }`) is present when `serve` has
`--sign-key`.

### Sessions and checkpoints

- `POST /v1/sessions/append` (writer): `{ head, session_id, content, role?, ttl_secs? }` -> `{ seq, content_hash }`
- `POST /v1/sessions/list` (reader): `{ head, session_id, at? }` -> `{ turns: [{ seq, role, created_at, expires_at, content }] }`
- `POST /v1/checkpoints` (writer): `{ head }` -> `{ checkpoint }`
- `POST /v1/checkpoints/witness` (reader): `{ head, since? }` -> `{ checkpoint, extension }` (hex CBOR: the latest checkpoint and proofs it extends `since`)
- `POST /v1/checkpoints/cosign` (writer): `{ head, cosignature: { checkpoint, time, public_key, signature } }` -> `{ checkpoint }`. A checkpoint keeps at most 32 witness keys.

`sessions/list` hides turns expired at `at` (default now).

### Audit

- `GET /v1/compliance/summary` (reader, untenanted): `{ generated_at, heads[], encryption_enabled, retention_min_secs }`
- `POST /v1/audit/queries` (reader): `{ head, from?, to? }` -> `{ head, from, to, records[] }`
- `POST /v1/audit/export` (reader): `{ head, from?, to?, anchor? }` -> bundle bytes

Each `heads[]` entry: `{ name, commit, chain, retrievals_30d, principals_30d, last_retrieval_at }`.
`anchor` is a retained checkpoint hash; the bundle adds a consistency proof
from it.

Bundles are signed only when the server runs with `--sign-key <seed>`.
Unsigned bundles carry only an unkeyed BLAKE3 footer, which an editor can
recompute.

### Replication (admin, untenanted)

- `GET /v1/pack`: pack bytes for the whole DB
- `POST /v1/pack`: pack bytes -> `{ objects_added, refs_updated, refs_skipped, checkpoints_updated }`

Uploads merge fast-forward only.

### Erasure (untenanted)

- `POST /v1/erasure` (admin): `{ subject, reason? }` -> the erasure record
- `GET /v1/erasure` (reader): `{ records[] }`

`reason`: `request` (default), `ttl`, `account-closure`. Content is shredded;
commit hashes stay intact. The record is signed with the server's audit
signing key when `--sign-key` is set.

### Policy and events (untenanted)

- `GET /v1/policy` (reader): `{ policy }` (`webhook` hidden from non-admins)
- `POST /v1/policy` (admin): a `PolicySet` (replaces the set) -> `{ policy }`
- `POST /v1/policy/evaluate` (reader): `{ head? }` -> `{ generated_at, pass, warn, fail, statuses[] }`
- `GET /v1/events` (reader): `?since=<seq>`, `?wait=<secs>` (max 30), `?verify=1` -> `{ events[], chain_verified? }`

`chain_verified` appears only with `?verify=1`; it walks the whole log.

`enforce` policies gate the write routes (`documents`, `runs`, `commits`,
`blobs`, `state/set`, `state/delete`, `sessions/append`, `checkpoints`,
`pack`) and `search`. `traces`, `runs/label` and `runs/dataset` are gated as
`runs`; `runs/lesson` as `documents`. A blocked write returns 403 `policy_violation` and is
logged. See [policy.md](policy.md).

## Errors

Body: `{ error, code, hint? }`. Branch on `code`.

| HTTP | `code` | Cause |
|---|---|---|
| 400 | `bad_request` | Malformed body or value. |
| 401 | `unauthorized` | Missing or invalid token. |
| 403 | `forbidden` | Role or tenant not permitted. |
| 403 | `policy_violation` | Blocked by an `enforce` policy. |
| 404 | `not_found` | No such head, commit, or route. |
| 408 | `request_timeout` | Headers not complete within 30 s. |
| 413 | `payload_too_large` | Body over the limit. |
| 431 | `headers_too_large` | Headers over 64 KiB. |
| 503 | `overloaded` | Connection cap reached. |
| 5xx | `internal` | Server error. |
