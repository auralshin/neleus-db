# Benchmarks

Machine: Apple M3 Pro, 18 GB, macOS 27.3, APFS, rustc 1.100.1. Each figure
is the median of three runs of `benches/tools/run-all.sh`, which also writes
the raw Criterion estimates and a min/max summary. The machine was in use
during these runs (load average 3.8–18, median 5.5).

Configurations:

- **Fast**: `durability: os`, no encryption.
- **Compliance**: `durability: full` (`F_FULLFSYNC`) with AES-256-GCM.
- **Barrier**: `F_BARRIERFSYNC` with encryption.

Corpus: 10,000 text chunks (BM25), 5,000 of them with 128-dim embeddings,
10,000 KV pairs.

## Microbenchmarks

| Operation | Fast | Compliance |
|---|---|---|
| Point get (warm) | 0.50 µs | |
| BM25 top-10 | 178 µs | |
| Vector top-10 (HNSW, 5k × 128d) | 291 µs | |
| Hybrid top-10 (RRF) | 506 µs | |
| Point set, single writer | 1.51 ms | 8.2 ms (7.5–8.5) |
| Point set, 8 coalesced writers (per op) | 0.39 ms | 1.35 ms (1.15–1.35) |
| Point set, barrier | | 3.4 ms (3.0–3.5) |
| BM25 top-10, recorded | 1.39 ms | 8.7 ms (7.3–8.7) |
| Hybrid top-10, recorded | 1.73 ms | not measured |
| BM25 top-10, recorded, 8 concurrent (per search) | 0.29 ms | 2.1 ms (2.1–2.3) |
| BM25 top-10, recorded, barrier | | 4.2 ms (3.7–6.0) |
| Agent turn (recorded hybrid search + run commit + memory write) | 7.8 ms (6.4–8.0) | 50 ms (49–51) |

Reads do not depend on durability, so compliance runs cover writes and
recorded searches only. Hybrid search runs both modalities on separate
threads over immutable segments.

A fast write issues no flush, so its time is file-system calls. On this
machine an `open` of an existing file takes about 60 µs, a create 90 µs, a
`rename` 160–210 µs and an `unlink` 85 µs, against 3 µs for a `stat`. A state
write creates and renames one pack and one ref, opens the ref and its lock,
and later costs one open and one unlink when its pack is merged. The fast
write rows scale with those costs.

**SQLite reference.** For orientation only, the same corpus in the macOS
system SQLite (3.54.0, rusqlite, WAL, FTS5) on the same machine: point get
3.34 µs, FTS5 top-10 762 µs, insert 26.4 µs with `synchronous=NORMAL` and
191 µs with `synchronous=FULL` + `fullfsync`. SQLite's `fullfsync` issues
`F_BARRIERFSYNC`, so that last figure is barrier-class. Stock SQLite has no
ANN index, so it has no vector or hybrid figure.

## Durability syscalls per operation

From `sh benches/tools/sync-count.sh 200`: the mean of 200 operations on a
new store, `full` durability, no encryption.

| Operation | `F_FULLFSYNC` | `F_BARRIERFSYNC` | `fsync` |
|---|---|---|---|
| neleus state write | 1.0 | 2.0 | 2.0 |
| neleus recorded search, query seen before | 1.0 | 2.0 | 3.0 |
| neleus recorded search, new query | 1.1 | 3.1 | 3.1 |
| neleus commit, no manifests | 1.0 | 2.0 | 2.0 |
| neleus ten-chunk document | 2.1 | 6.2 | 6.2 |
| neleus hook event | 2.1 | 5.1 | 5.1 |
| neleus blob put | 1.0 | 1.0 | 1.0 |
| SQLite insert, WAL | 0 | 1.0 | 0 |
| SQLite insert, rollback journal | 0 | 3.0 | 1.0 |

A write is one batch: its objects go into one pack per store (a barrier for
the file, a plain `fsync` for the pack directory), each ref is a barrier and
a plain `fsync`, and a device flush ends it. A commit flushes as its head
moves and again after the index built for it, hence two for a document or a
hook event. The fractions are merges: past 32 packs a write merges the
smallest ones, which is one more barrier, `fsync` and flush. The coalescer
shares one commit among concurrent writers and writes each changed node once.

## Manifest index cost

Each commit that introduces manifests indexes them in its state, which keeps
chunk proofs constant-size. A commit introducing one chunk manifest, against
one writing the same objects without indexing: `full` durability 19.3 →
21.5 ms, fast 2.32 → 2.94 ms. An empty commit costs 7.8 ms / 1.49 ms. The cost
is per commit, not per manifest. From `examples/sync_count` (`commit-objects`,
`commit-manifest`, `commit-empty`), 200 commits each, no encryption.

## Scale

`cargo bench --bench scale`, fast.

| Component | Result |
|---|---|
| BLAKE3 hash-only, 101k chunks, 1 thread | 17.4 ms |
| Bulk document ingest, 100k chunks (pack-first) | 0.37 s (~3.7 µs/chunk) |
| Per-chunk-manifest ingest, 10k chunks with 1536d embeddings | 21.3 s (~2.1 ms/chunk) |
| BM25 index build, 100k chunks | 0.70 s |
| HNSW build, 10k × 1536d (SQ8, batched parallel) | 2.46 s |
| BM25 top-10 over 100k chunks (synthetic, dense-corpus worst case) | 1.48 ms |
| Vector top-10, 10k × 1536d (SQ8 traversal, f32 rerank) | 422 µs |

At 256 dims and above, HNSW build and traversal use SQ8 codes and rerank an
oversampled candidate set in f32.

The per-chunk row stores each chunk with three separate writes (text,
embedding, manifest). Each is its own pack, which a later merge reads and
removes, so a write outside a batch costs about 0.7 ms here. The bulk row
stores a whole document as one batch: one pack per store.

The same loop inside `Database::batch` takes 0.70 s for the 10k chunks
(0.70–0.75 s over three runs, against 18.9–20.2 s outside it in the same
sitting). With `full` durability and no encryption, 500 chunks take 43 ms
against 8.8 s (one run each). Source: `sync_count chunks-batched 10000` and
`chunks 10000`, with `SYNC_COUNT_DURABILITY=os` for the fast figures.

## Public datasets

`cargo bench --bench datasets`, data from `benches/tools/fetch-datasets.sh`.
These rows are from an earlier run; this pass did not repeat them.

| BEIR dataset | nDCG@10 | p50 latency |
|---|---|---|
| SciFact (5.2k docs) | 0.664 | 118 µs |
| FiQA (57.6k docs) | 0.232 | 1.10 ms |

The BEIR authors report 0.665 and 0.236 for BM25 on these datasets. For
reference, SQLite FTS5 with the query terms ORed scores 0.668 and 0.234.

| NYTimes-256 (290k, ANN-Benchmarks) ef | 40 | 80 | 160 | 320 | 640 |
|---|---|---|---|---|---|
| recall@10 | 0.714 | 0.792 | 0.852 | 0.897 | 0.925 |
| p50 latency | 0.46 ms | 0.74 ms | 1.24 ms | 2.26 ms | 4.54 ms |

The default beam (ef = 96 for top-10) gives recall@10 ≈ 0.80 on NYTimes.
Raise ef where recall matters.

## Proof size and verification

`cargo bench --bench state`, fast.

| Artifact | Size | Generate | Verify (offline) |
|---|---|---|---|
| State inclusion proof (100 keys) | 1.6–3.1 KB | 3.3 µs (2.2–4.7) | 7.7 µs (6.1–10.2) |
| State non-inclusion proof (100 keys) | 0.5–1.4 KB | 0.7 µs (0.4–2.0) | 2.9 µs (2.7–5.5) |
| Chunk proof (content included) | 9.0 KB | 656 µs | 21 µs |
| Audit bundle (64 retrievals, unsigned) | 185 KB | 1.79 ms (export) | 1.40 ms |
| Audit bundle (64 retrievals, signed bundle + checkpoint) | 195 KB | | 1.6 ms |

- A state proof is one root-to-leaf path. Tree shape depends on the database
  secret: over 60 fresh databases holding the same 1,000 keys, one key's proof
  ranged from 1.2 to 6.9 KB (median ~4 KB, depth 2–4).
- A chunk proof is one commit plus one state path to the manifest's
  `__manifests__/` index key: 1.6 KB after 0, 100 or 1,000 searches and after
  100 or 1,000 later writes.
- Verification needs no database and no network.

## Auditor cost

`cargo bench --bench verifiability`, fast.

| Chain length J | 1 | 10 | 100 | 1,000 | 10,000 |
|---|---|---|---|---|---|
| Walk the checkpoint chain | 44 µs | 143 µs | 1.29 ms | 13.7 ms | 150 ms |

Verifiers do not walk the chain. Against a 10,000-checkpoint log, an inclusion
proof is 956 B (2.6 µs) and a consistency proof 5,000 → 10,000 is 826 B
(2.9 µs). Appending a checkpoint costs ~1.4 ms.

| Retrievals R | 1 | 8 | 64 | 512 |
|---|---|---|---|---|
| Bundle bytes | 3,554 | 23,239 | 186,359 | 1,536,469 |
| Per retrieval | 3,554 B | 2,905 B | 2,912 B | 3,001 B |
| In-process verify | 55 µs | 253 µs | 1.42 ms | 11.1 ms |
| Cold `neleus-verify` process | 22.2 ms* | 4.36 ms | 6.69 ms | 18.0 ms |

\*Includes the binary's first load. Extrapolated: 1M retrievals ≈ 2.8 GiB and
≈ 22 s to verify. A 1,000-key state proof verifies store-free in 15–18 µs,
against 1.4–2.0 ms through a freshly opened database.

## Tenant timing

BM25 statistics are scoped to the caller, and tenant queries read only their
tenant's postings. A tenant's filtered BM25 query (1,000 own documents) takes
42.2–43.1 µs whether another tenant holds 0, 10,000 or 100,000 documents
(30 batches × 200 queries, three runs). Within a run the three medians are
within 1.4% of each other, and a permutation test separates neither pair in
every run: 0 from 100,000 gives p = 0.0001, 0.13, 0.11, and 10,000 from
100,000 gives p = 0.02, 0.0001, 0.13.

## Adversarial evaluation

`cargo test --test adversarial -- --nocapture --test-threads=1`. Twelve
attacks by an operator who controls storage and serving code. Each outcome is
asserted, including the one that succeeds.

| Attack | Detected | By |
|---|---|---|
| Forge a commit into an anchored log | yes | log root |
| Replay a log proof at another index | yes | index bound into the proof |
| Rewrite history below an anchor | yes | consistency proof |
| Truncate the log | yes | root mismatch |
| Show two verifiers divergent histories | if anchors compared | anchor comparison |
| Withhold a record from a bundle | yes | sequence gap |
| **Serve retrievals, record none** | **no** | an empty log is a valid log |
| Swap content into a chunk proof | yes | blob hash |
| Graft another state's path onto a chunk proof | yes | state root |
| Replay a state proof at another root | yes | root bound into the proof |
| Claim a present key is absent | yes | leaf inspection |
| Reattach erased content | yes | erasure flag |

Seeded tamper injection (200 trials per class, 25 records, anchor after record
20): every edit, drop (including a window's oldest records), duplicate, swap,
truncation, or re-chain at or below the anchor's pin is rejected. Changes
confined to records after the anchor are accepted, as in any anchored log. The
untouched control never alarms.

## Reproducing

```bash
benches/tools/run-all.sh bench-results/<date> 3      # every configuration, 3 runs
python3 benches/tools/summarize.py bench-results/<date>
benches/tools/sync-count.sh                          # durability syscalls per op
benches/tools/fetch-datasets.sh <dir>                # BEIR + ANN-Benchmarks data
NELEUS_BENCH_DATA=<dir> cargo bench --bench datasets
```

Run on an otherwise idle machine, one suite at a time.
