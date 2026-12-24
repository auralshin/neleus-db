# Repository Instructions

## Project

neleus-db is a local-first, content-addressed (Merkle-DAG) database for AI
agents: cryptographic proofs, immutable versioning, retrieval audit, and a
policy engine that monitors and enforces compliance rules at write time. The
server is std-only HTTP (no async runtime, no in-process TLS) and `serve`
bundles a web console into the binary.

Key modules: `src/engine/` (BM25 + vector retrieval), `src/state.rs` (state +
proofs), `src/commit.rs` / `src/manifest.rs` (commits, manifests),
`src/server.rs` (HTTP + embedded console), `src/policy.rs` (policy-as-code +
enforcement), `src/events.rs` (tamper-evident event log), `src/audit.rs`
(retrieval records, audit bundles), `src/checkpoint.rs` + `src/merkle.rs`
(checkpoint log with RFC 6962 roots), `src/cas.rs` (content-addressed object
files), `src/sync.rs` (replication), `src/s3.rs` (S3 remote through the
`aws` CLI), `src/mcp.rs` (MCP server over stdio), `src/runs.rs` (run history:
lists, filters, stats, labels, datasets), `src/ingest.rs` (Claude Code hook
events and OTLP spans as runs), `src/report.rs` (single-file trace reports).
UI source in `console/`, SDKs in
`sdk/{python,typescript,rust,python-native}`. `tests/adversarial.rs` pins what
verification detects, including seeded tamper-injection trials.

## Invariants

- The server and CLI record every search on a head; there is no opt-out. A
  past commit is searched with `commit` (HTTP) / `--at` (CLI), still recorded
  on the head. Library callers record too via `Engine::search`; only the
  explicit `search_*_unrecorded` methods skip it.
- Retrieval records live off the data head: `refs/records/<head>` names the
  newest record, and each record carries a gapless `seq` + `prev`. A batch
  writes its manifests, then one record-ref update commits it, so searches
  never add commits to data history. Each
  checkpoint pins the newest record (`query_tip`); bundles verified against an
  anchor reject truncation or re-chaining at or below the anchor's pin.
- Bundle verification checks each carried checkpoint's commit is the last
  leaf of its own log root (`checkpoint_inclusion` / `anchor_inclusion`).
- One per-database `secret` in `meta/config.json` derives the state-tree
  boundary key and the blob salt keys. Replicas must share it: create them
  with `db init --replica-of <url>`; merges with different secrets are refused.
- Blobs are stored as `salt || content`; the id hashes the whole payload and
  the salt is keyed by the head's namespace (`BlobStore::for_head`), so ids
  differ across tenants and cannot be confirmed from content alone. Proofs
  carry the payload; `ChunkProof::chunk_content` strips the salt.
- Concurrent recordings on a head group-commit (`engine/recorder.rs`).
- Each record carries `log_spine`, the Merkle spine over records `0..seq`, so
  the record log's root follows from any one record. Audit bundles carry the
  window, one boundary record on each side, and `records_proof` (consistency
  to the latest checkpoint's pin); `--anchor` adds `anchor_records_proof` and
  the checkpoint-log consistency proof from a retained checkpoint. Bundles
  also carry the latest checkpoint's witness cosignatures.
- Every signature is ML-DSA-65 (FIPS 204): commits, checkpoints, bundles,
  erasure records, receipts, witness cosignatures. Client-keyed API keys must
  sign each search; the record stores the request's µ, and a repeated µ in a
  bundle is rejected as a replay. Chunk proofs are one commit plus a state path to the manifest's
  `__manifests__/` index key; they can carry an inclusion anchor
  (`prove_chunk_anchored`).
- A document's vectors come only from the caller: `/v1/documents` with
  `chunks` stores one per chunk in `DocManifest.embeddings` (absent when none,
  so text-only manifests hash as before). One vector length per head.
- Tenant-scoped vector queries use the tenant's own graph or an exact scan,
  never the shared graph.
- Durability (`full` | `barrier` | `os`, default `full`) is process-wide, set
  at `Database::open`. `full` issues `F_FULLFSYNC` on macOS, `barrier` issues
  `F_BARRIERFSYNC` (SQLite's class there), `os` no sync. CAS objects publish with a no-replace rename (hard-link
  fallback); head and staging refs are `write_atomic` without WAL; checkpoint
  refs keep WAL.
- BM25 statistics are scoped to what the caller may see.
- Every commit numbers the runs, labels and datasets it introduces in lists
  under `__log__/` in the head's state (`Database::create_commit_at_head`); a
  manifest the head already holds is not numbered again and list times never
  go back. Run queries answer "as of commit X" from those lists and are not
  recorded as searches.
- Run reads take content only from blobs salted for the head's namespace
  (`runs::own`), and refuse a run whose own blobs belong to another.
- Derived run flags are computed on read, never stored in the hashed record.
- A commit is two ref writes (state ref, then head ref) and holds
  `meta/commit.lock` across both; a staged state write that lands inside it
  is built on, not refused. Garbage collection and erasure also read the
  manifests a head's state indexes, for a commit that died between the two.
- Unit tests skip fsync (`cfg!(test)` in `atomic.rs`); the lib suite runs in
  about 20 s.

## Commands

- Build: `cargo build` (the default `console` feature embeds `console/dist`).
- Test: `cargo test` (lib units + `tests/` integration).
- Build the console UI: `npm --prefix console ci && npm --prefix console run build`.
- Run: `cargo run -- db init ./db` then `cargo run -- --db ./db serve --open`.
- Lint/format: `cargo fmt`, `cargo clippy`.
- Node-less / API-only build: `cargo build --no-default-features`.
- Adversarial + tamper report: `cargo test --test adversarial -- --nocapture --test-threads=1`.
- Benchmarks (`os`): `NELEUS_BENCH_DURABILITY=os cargo bench --bench compare_sql --bench state --bench scale --bench verifiability`.
- Benchmarks (compliance: fsync + encryption, writes only):
  `NELEUS_BENCH_DURABILITY=full NELEUS_BENCH_ENCRYPT=1 NELEUS_BENCH_WRITES_ONLY=1 cargo bench --bench compare_sql --bench scale -- 'point_set|semantic_recorded|coalesced' --warm-up-time 1 --measurement-time 3 --sample-size 10`.

## Scope

These instructions apply to the whole repository unless a more specific
`AGENTS.md` exists in a subdirectory.

## Hard Rules

- Greenfield: no backward-compatibility shims or format migrations. Replace old
  formats outright.
- Comments are terse and one-line. No narrative docstrings, no usage examples in
  comments, no "like library X" comparisons. Document only the non-obvious why.

## Change Discipline

- Make the smallest change that satisfies the request.
- Do not solve assumed issues. If a problem is adjacent but not requested,
  report it separately instead of changing behavior.
- Do not leave TODOs, stubs, placeholder behavior, or partial implementations
  unless the user explicitly asks for them. If something cannot be completed,
  say what is incomplete and why.
- Preserve existing public behavior unless the requested change requires
  changing it.
- Prefer existing local patterns over new abstractions.
- Avoid broad formatting, renames, or refactors unless they are necessary for
  the requested work.

## Build And Generated Files

- Build scripts should be deterministic and quiet on success.
- Use `cargo:warning` only for actionable build problems, not normal status
  reporting.
- Generated files must clearly identify their generator and should not require
  manual edits.
- Do not require Node, npm, network access, or external tools during a Rust
  build unless the feature or command being used explicitly requires them.
- If a feature depends on prebuilt assets, degrade clearly when assets are
  missing and document the command needed to produce them.
- Prefer build-time work only when it reduces runtime dependencies, startup
  cost, or packaging complexity.

## Comments And Documentation

- Comments should explain invariants, non-obvious constraints, or tradeoffs.
- Do not comment obvious code.
- Keep file headers short. Prefer targeted comments near the code that needs
  context.
- Remove stale comments when behavior changes.
- Avoid marketing language, vague claims, and duplicated explanations.

## Code Minimalism

- Keep functions and data structures direct unless an abstraction removes real
  duplication or makes an invariant clearer.
- Prefer explicit errors over silent fallback when a failure would hide corrupt
  inputs, missing files, or an incomplete build.
- Avoid adding dependencies unless they materially simplify the implementation
  or improve correctness.
- Keep configuration surface small. Add options only when there is a real user
  need.

## Verification

- Run the narrowest useful check for the files changed.
- For Rust changes, prefer `cargo check` and targeted tests before broader test
  suites.
- If a repo-wide formatter or test suite fails because of unrelated existing
  issues, do not fix them opportunistically. Report the failure and the relevant
  unrelated scope.

## Working rules

- Read the code paths a change touches before editing; confirm the fix fits
  existing invariants (durability, CAS, sequence chains) instead of probing by
  trial runs.
- Fix first, then verify once: targeted tests for the changed module, then the
  full suite a single time. Do not re-run suites between small edits.
- Benchmarks: run only what a cited number needs (Criterion name filters);
  reads do not change with fsync, so compliance runs cover writes and recorded
  searches only. Set durability from init, never mid-process. Re-run a suite
  only if code it exercises changed. One run at a time, idle machine, no edits
  while a suite runs.

## Benchmarks

- Run only what a cited number needs. Use Criterion name filters, e.g.
  `cargo bench --bench compare_sql -- 'point_set|recorded'`.
- Two configurations: `os` (default runs) and compliance
  (`NELEUS_BENCH_DURABILITY=full NELEUS_BENCH_ENCRYPT=1`). Reads do not change
  with fsync, so compliance runs cover writes and recorded searches only.
- Compliance runs add `NELEUS_BENCH_WRITES_ONLY=1` (skips index builds, uses
  pack-first setup) and short timing:
  `--warm-up-time 1 --measurement-time 3 --sample-size 10`.
- Set durability from init (`benches/common`); do not switch it mid-process.
- Re-run a suite only if code it exercises changed; one `cargo bench`
  invocation per mode (`--bench a --bench b`).
- Benchmark one run at a time on an otherwise idle machine; never edit code
  while a suite is running.
