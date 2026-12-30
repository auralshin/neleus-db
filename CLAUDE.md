# Repository Instructions

## Project

neleus-db is a local-first, content-addressed (Merkle-DAG) database for AI
agents: cryptographic proofs, immutable versioning, retrieval audit, and a
policy engine that monitors and enforces compliance rules at write time. The
server is blocking HTTP on std sockets and threads (no async runtime), with
TLS 1.3 through rustls for `serve --tls-cert/--tls-key` and for `https://`
peers and webhooks (the `tls` feature, on by default), and `serve` bundles a
web console into the binary.

Key modules: `src/engine/` (BM25 + vector retrieval), `src/state.rs` (state +
proofs), `src/commit.rs` / `src/manifest.rs` (commits, manifests),
`src/server.rs` (HTTP + embedded console), `src/policy.rs` (policy-as-code +
enforcement), `src/events.rs` (tamper-evident event log), `src/audit.rs`
(retrieval records, audit bundles), `src/checkpoint.rs` + `src/merkle.rs`
(checkpoint log with RFC 6962 roots), `src/cas.rs` (content-addressed object
files), `src/sync.rs` (replication), `src/s3.rs` (S3 remote through the
`aws` CLI), `src/mcp.rs` (MCP server over stdio), `src/runs.rs` (run history:
lists, filters, stats, labels, datasets), `src/ingest.rs` (Claude Code hook
events and session files, and OTLP spans, as runs), `src/report.rs` (single-file trace reports),
`src/remote.rs` (a `serve` URL as the store for `runs`, `hook` and `mcp`; the
saved default; the hook's queue).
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
  carry the payload; `ChunkProof::chunk_content` strips the salt. Content
  whose id an erasure took is stored under its next salt, which ends in its
  number, masked so that a proof does not show it (`BlobStore::sealed`,
  `owns`).
- Concurrent recordings on a head group-commit (`engine/recorder.rs`).
- Each record carries `log_spine`, the Merkle spine over records `0..seq`, so
  the record log's root follows from any one record. Audit bundles carry the
  window, one boundary record on each side, and `records_proof` (consistency
  to the latest checkpoint's pin); `--anchor` adds `anchor_records_proof` and
  the checkpoint-log consistency proof from a retained checkpoint. Bundles
  also carry the latest checkpoint's witness cosignatures.
- Every signature is ML-DSA-65 (FIPS 204): commits, checkpoints, bundles,
  erasure records, receipts, witness cosignatures. Client-keyed API keys must
  sign each search; the record stores the request's µ, a request whose µ is
  already on the head's records is refused (`Engine::commit_records`), and a
  repeated µ in a bundle is rejected as a replay. Chunk proofs are one commit plus a state path to the manifest's
  `__manifests__/` index key; they can carry an inclusion anchor
  (`prove_chunk_anchored`).
- A document's vectors come only from the caller: `/v1/documents` with
  `chunks` stores one per chunk in `DocManifest.embeddings` (absent when none,
  so text-only manifests hash as before). One vector length per head.
- Tenant-scoped vector queries use the tenant's own graph or an exact scan,
  never the shared graph.
- Durability (`full` | `barrier` | `os`, default `full`) is process-wide, set
  at `Database::open`. `full` issues `F_FULLFSYNC` on macOS, `barrier` issues
  `F_BARRIERFSYNC` (SQLite's class there), `os` no sync. In `full` on macOS a
  write that only adds runs as one batch (`atomic::batched`): a barrier per
  file, a plain fsync per directory, one `F_FULLFSYNC` before it returns.
  A head or record ref is flushed as it moves, whatever batch it is in.
  Steps that remove data stay outside a batch; an event-log entry is flushed
  at once; a put that finds its object stored syncs the pack directory
  and ends on a flush. Head and staging refs are `write_atomic` without WAL;
  checkpoint refs keep WAL.
- Every object lives in a pack (`blobs/pack/`, `objects/pack/`): one file with
  its index at the end, a random name, never changed after. A put stages its
  object with the thread's batch; the batch writes one pack per store before
  any ref write (`atomic::seal`) and at its end, so a ref never names an
  unwritten object. Two packs may hold one object, and under encryption two
  ciphertexts of it. A stored copy is reused only from a pack under a minute
  old (`REUSE_AGE`), else stored again: gc's grace runs from a pack's age.
  `gc::gc` refuses a prune with a grace under `gc::MIN_GRACE`. A prune holds
  `meta/gc.lock` alone and records its cutoff in `meta/gc.cutoff` before it
  marks; a batch older than `gc::OLD` shares the lock before a ref write and
  fails if the cutoff passed what it stored (`atomic::in_time`). A younger
  batch takes no lock: the grace covers it.
  Past `MERGE_AT` packs a write merges the smallest, after its batch's
  `after` hooks (`atomic::later`); a server connection thread holds the merge
  back until its connection is closed, the MCP server until its reply is out
  (`atomic::hold_later`), and a batch that fails drops the one it queued.
  Every pack rewrite (gc, erasure, rotation, merge) holds
  `meta/maintenance.lock`, an export shares it, and a replication merge holds
  it from its copy to its last ref; an erasure, a replication merge and an
  export wait `lock::MAINTENANCE_WAIT` for it.
- A write shares `blobs/erase.lock` from its first blob put until its batch
  ends (`BlobStore::writing`); an erasure holds it alone from its scan to its
  shred (`BlobStore::alone`), taking `erase.turn.lock` first so a write that
  starts meanwhile waits behind it. So an erasure judges every write that
  stored and committed in one batch, and no blob is stored while it runs:
  a write that stores and commits does both in one batch (`runs::put`,
  `ingest::hook`, `Engine::put_document`; a library caller's own with
  `Database::batch`). A recorded search shares it from
  before its lookup (`Engine::search_with_request`): an erasure judges the
  record of a search under way, and a later search finds nothing it took.
  Lock order: maintenance, erase, then index, `.audit.lock` or `commit.lock`;
  a blob is never first put under a lock with a shorter wait. A record
  shares the lock before it joins its head's queue (`Engine::record_at_head`),
  so a thread that shares it never waits on one that does not.
- A manifest stored without a commit is listed in `refs/staged/<manifest>` in
  the batch that stores it (`Database::stage_manifest`, `runs::put` with
  `commit: false`). An erasure judges what the list names. Gc keeps a listed
  manifest for the grace, and a prune drops a listing once its head's newest
  commit holds the manifest or it is twice the grace old; a commit of a
  listed manifest fails if a prune's cutoff passed the listing. A blob stored
  alone is nobody's until a commit names it: a commit refuses a run that
  names one an erasure took (`BlobStore::gone`), and
  `Engine::record_query_at_head` a record whose hit is no longer stored.
- The erasure scan keeps a blob that a head's committed or staged state holds
  as a value or a session turn; older states keep nothing. The scan and gc's
  mark read each state node once over all the states they walk
  (`StateStore::reachable_past`), not once per state.
- `db repair` (`packstore::repair`) rebuilds a pack whose index cannot be
  read from the records in it, without opening the database: an erasure owed
  on that pack stops the open. It carries bytes over unjudged; reads check
  them as before. `schema_version` in `meta/config.json` is the store's
  format, bumped whenever objects are laid out another way.
- A pack's index is sorted by hash and ends in a fanout over leading hash
  bits. A store loads the index of a small pack when it lists it; one of
  `SEARCH_FROM` objects or more stays on disk, read a bucket at a time
  (`PackSet::search`) and loaded after one lookup per `LOAD_PER` objects. A
  bucket counts only if every entry belongs to it and points inside the pack,
  and the entry on each side belongs to another: zeros from an erasure make
  the pack stale, anything else damaged. `reload`
  (gc, erasure, merges) and `scan` load and check every index whole.
- BM25 statistics are scoped to what the caller may see.
- Every commit numbers the runs, labels and datasets it introduces in lists
  under `__log__/` in the head's state (`Database::create_commit_at_head`); a
  manifest the head already holds is not numbered again and list times never
  go back. Run queries answer "as of commit X" from those lists and are not
  recorded as searches.
- Run reads take content only from blobs salted for the head's namespace
  (`runs::own`), and refuse a run whose own blobs belong to another. A commit
  refuses a run whose prompt is not stored in its head's namespace, and a
  dataset cut on another head (`runs::lists_for`); erasure lets a run keep
  only blobs of its own head's namespace.
- Derived run flags are computed on read, never stored in the hashed record.
- A commit is two ref writes (state ref, then head ref) and holds
  `meta/commit.lock` across both; a staged state write that lands inside it
  is built on, not refused. Garbage collection and erasure also read the
  manifests a head's state indexes, for a commit that died between the two.
- An erasure lists its blobs in `meta/erasure.pending` before it logs its
  record, adds their ids to `meta/erased` once it is logged
  (`BlobStore::burn`), and removes the list once they are shredded. An id in
  `meta/erased`, or on the list of an erasure that died, is never stored
  again, and a read refuses a copy the store holds. The erase lock file grows
  whenever an erasure starts or ends: a store reads both files again when it
  next shares the lock, and a read when the pack listing changed.
  `Database::open`, the next erasure, a merge and a running server
  (`server::finish_erasures`) finish what a killed one owes: the listed blobs
  a logged record names (`erasure::owed`). A merge never copies a blob an
  erasure in either log took, and burns the ids of the erasures it adopts;
  `db gc --prune` shreds a copy that came back.
- A store keeps the packs it reads or wrote open (`Handles`) and refuses a
  read whose path no longer names the open file, so an object another process
  moved or erased is looked up again, never read from the old handle. An erased pack leaves
  its path for a `.pack.dead-` name before it is overwritten, and any process
  that finds that name finishes the overwrite. `exists` lists the pack directory when
  its time changed; gc, erasure and merges reload every index first and fail
  on a pack they cannot read.
- The run cache drops only runs no query holds (`Arc::strong_count`), so a
  query over more runs than `INFO_CACHE_CAP` finds them cached again.
- The saved config token is sent only to the saved config URL. A hook event a
  server turns away with 401, 404, 408 or 429 stays queued; another 4xx drops it.
  A queued event carries the time it was seen (`x-neleus-time`), so one sent
  twice builds the same run and is stored once.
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
