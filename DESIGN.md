# Design

## Planes

- **Canonical**: blobs, typed DAG-CBOR objects, manifests, state, commits,
  checkpoints, and retrieval records. Immutable, content-addressed, hashed into
  identity.
- **Serving**: retrieval indexes under `index/` (`engine::Engine`). Derived
  and rebuildable; deleting `index/` with no process on the database costs
  warm-up time, not data.

## On-disk layout

```text
<db_root>/
  blobs/pack/, objects/pack/    pack files, each holding objects and their index
  refs/heads/<name>             head commit
  refs/states/<name>            staged state root
  refs/staged/<manifest>        manifest stored for a later commit, and its head
  refs/checkpoints/<name>       newest checkpoint
  refs/records/<name>           newest retrieval record
  index/segments/<hash>         immutable index segments
  index/heads/<commit>          segment set serving a commit
  wal/                          ref WAL
  meta/config.json              config, including the database secret
  meta/events.jsonl             hash-chained event log
  meta/erased                   blob ids erasures took
  meta/auth.json, policy.json   API keys, policies
```

Every object is written into a pack. A write stages its objects in memory and
writes them as one pack per store, before any ref names them: one file, with
the index at its end, under a random name, never changed after. The index is
sorted by hash and followed by a table that says where the entries for each
run of leading hash bits lie. A store loads a small pack's index when it first
sees the pack. A large pack's index stays on disk, where a lookup reads the
one run its hash falls in, and is loaded only after enough lookups to repay
the cost: a process that starts, does a little and exits pays for the packs
it finds, not for the objects in them. A put of an
object already in a pack younger than a minute writes nothing; an older copy
is stored again, because only a new pack's age protects an unreferenced object
from garbage collection. Past 32 packs in a store a write merges the smallest
ones, so the count stays logarithmic in the data; `db repack` merges them all.
A server runs that merge once the request's answer is sent and its connection
closed, clear of the request's locks; the MCP server runs it once its reply
is written.
Garbage collection, erasure, key rotation and merging rewrite packs under
`meta/maintenance.lock`; an export holds it shared, and a replication merge
holds it until its refs are adopted. An erasure, a replication merge and an
export wait ten minutes for it, so one that arrives behind a pack merge
waits it out. A write shares `blobs/erase.lock` from
its first blob until it has committed, and a recorded search from before its
lookup until its record is stored; an erasure holds it alone from its scan to
its shred: it judges every write and search before it, and none stores a
blob while it runs. A manifest stored for a later commit is listed under
`refs/staged`: an erasure judges what the list names, and garbage collection
keeps it for the grace. A prune holds `meta/gc.lock` alone and records its
cutoff in `meta/gc.cutoff`; a write that has run for over a minute shares the
lock before each ref write and fails if the cutoff passed what it stored. A
younger write takes no lock, so the grace must outlast any pause of a writing
process, such as a suspended process or a paused container.
A store refuses to read from a pack it finds damaged, and
the error names the file: in `os` mode, which syncs nothing, a power cut can
leave one. An index is checked whole when it is loaded, and by `db packs`,
garbage collection, erasure and merges; before that, a lookup in a large pack
checks the entries it reads. `db repair` rebuilds a pack whose index cannot be
read from the objects still whole in it; it carries their bytes over as they
are, and reads check them as before. `schema_version` in `meta/config.json` is
the store's format: a database another build laid out differently is refused
when it is opened.

## Content addressing

Objects are DAG-CBOR (`canonical.rs`) hashed with BLAKE3 under a domain tag,
so objects of different kinds cannot share a hash: `blob:`, `manifest:`,
`manifest_leaf:`, `state_node:`, `commit:`, `commit_payload:`, `checkpoint:`,
`checkpoint_payload:`, `checkpoint_leaf:`, `merkle_node:`, `merkle_root:`,
`index_segment:`.

```text
H_blob     = blake3("blob:" || salt || content)
H_manifest = blake3("manifest:" || dag_cbor(manifest))
H_node     = blake3("state_node:" || dag_cbor(node))
H_commit   = blake3("commit:" || dag_cbor(commit))
```

## Secret and salted blobs

`meta/config.json` holds a random 32-byte `secret`. It derives the state-tree
boundary key and the blob salt keys.

A blob is stored as `salt || content`; its id hashes the whole payload. The
salt is a keyed hash of the content under a key for the head's namespace (the
head name before the first `/`, see `BlobStore::for_head`). The same content in
two tenants gets two ids, and an id cannot be confirmed from content without
the secret. Proofs carry the payload; `ChunkProof::chunk_content` strips the
salt.

An id an erasure took is recorded in `meta/erased` and is never stored or
served again. The same content stored later takes its next salt, a keyed hash
under a key for that number, so its id is new and a copy of the old one that a
restore or a peer brings back is told apart from it. That salt ends in its
number, masked by the end of the first salt: a proof, which carries the salt,
does not show that a copy was erased before.

Replicas must share the secret (`db init --replica-of <url>`). Sync refuses to
merge databases whose secrets or encryption configs differ. A merge also takes
the peer's search records, event log and cosignatures and carries out the
erasures it logged; it is refused when both sides hold records or events the
other lacks.

## State

State is a prolly tree keyed by raw key. A key is a boundary at level `L` when
the leading zero bits of `keyed_hash(boundary_key, key)`, divided by 5, exceed
`L` (average fanout 32). The key is secret, so writers cannot grind keys into
one huge leaf. Boundaries depend only on the key, so equal key sets have equal
roots regardless of write order.

```text
StateManifest { schema_version, root: Option<Hash> }
StateNode { level, items: Leaf([(key, Inline(bytes) | Value(blob))])
                        | Branch([(last_key, child)]) }
```

Values up to 512 bytes are inline; larger ones are blobs. Writes copy the
root-to-leaf path and re-chunk locally. Deletes remove the entry; there are no
tombstones.

A `StateProof` is the node path from the root to the leaf that holds the key
or would hold it, plus `Found` or `Missing`. The verifier re-hashes each node,
checks routing by `last_key`, and inspects the leaf. Its size is the tree
height.

## Manifests

Schema version 7. `DocManifest` (document, chunking spec, chunk hashes,
optional vector per chunk),
`ChunkManifest` (text, byte range, optional embedding and metadata),
`SummaryManifest`, `RunManifest` (one step of an agent: prompt, outputs, tool
calls with their errors and timing, token use, retrieved chunks, and trace
lineage; model identity is as declared by the caller), `OutcomeManifest` (a
label on a run), `DatasetManifest` (a fixed list of runs), and `QueryManifest`
(one retrieval record).

`ChunkMetadata` carries tenant, doc type, language, validity window,
expiration, and ACL tags. An empty ACL is public; otherwise the caller's ACL
filter must overlap it.

## Commits and signing

```text
Commit { schema_version, parents, timestamp, author, message,
         state_root, manifests, signature?, payload_hash? }
```

A signature covers `commit_payload:` over the commit with `signature` and
`payload_hash` cleared. The signature carries its ML-DSA-65 public key, and
`key_id` must be that key's hash, so offline verifiers check signed commits
without a store. A server started with
a signing key signs every commit it makes.

A commit that introduces manifests writes a `__manifests__/<hash>` key for each
into its state.

The same commit numbers each new run, label and dataset in a list kept in
state: `__log__/<list>/n` holds the length and `__log__/<list>/<seq>` holds
`manifest hash || recorded-at`. Lists are `run`, `t/<hex trace id>` (one per
trace), `o/<run hash>` (labels of a run) and `dataset`. A manifest the head
already holds is not numbered again, and recorded-at never goes back along a
list. A commit refuses a run whose prompt was not stored under its head's
tenant prefix, and a dataset made on another head. State proofs of the length
key and of each entry show a list is whole as of a commit; that is what a
trace report carries.

## Retrieval record chain

The server and CLI record every search; there is no opt-out. Library callers
record through `Engine::search`; only `search_*_unrecorded` skips it. Searching
a past commit (`commit` over HTTP, `--at` in the CLI) still records on the head.

`refs/records/<head>` names the newest `QueryManifest`. Each record carries a
gapless `seq` and a `prev` link. A batch writes its manifests, then one ref
update commits it, so searches never add commits to data history. Concurrent
recordings on a head group-commit (`engine/recorder.rs`). A `seq` gap shows a
withheld record; nothing can show a search that was never recorded.

## Checkpoints

`refs/checkpoints/<head>` names the newest checkpoint in a per-head hash chain:

```text
Checkpoint { schema_version, prev, head, commit, sequence, created_at,
             signature?, key_id?, log_root, log_spine, query_tip?, event_tip? }
```

- `log_root` is an RFC 6962 Merkle root over every checkpointed commit, with
  the leaf count sealed in. `log_spine` makes each append O(log J).
- `prove_commit_logged` (inclusion) and `prove_append_only` (consistency) give
  O(log J) offline proofs. `verify_chain` walks the whole chain.
- `query_tip` pins the newest retrieval record and `event_tip` the newest event,
  so truncation below a held checkpoint is detectable.

## Chunk proofs

```text
commit -> state path to "__manifests__/<manifest>" -> manifest -> chunk payload
```

The prover searches ancestry for the introducing manifest, but the proof
carries only the queried commit and one state path, so it does not grow with
history. `prove_chunk_anchored` adds a checkpoint, its inclusion proof for a
logged commit, and the first-parent path from that commit to the proof's
commit.

## Audit bundles

`audit` exports a head's record chain over a time window as a `NELAUDIT` file:
named entries, a BLAKE3 footer, and an optional ML-DSA-65 signature over it.

- `meta.json`, `summary.txt`, `retrievals.jsonl`
- `objects/<hash>`: commit and manifest bytes
- `checkpoints/<hash>`: the latest checkpoint only, with
  `checkpoint_inclusion` showing its commit is the last leaf of its log root
- `pinned/<hash>`: the record that checkpoint pins
- `boundary/<hash>`: the record just before and just after the window. Each
  record's `log_spine` gives the record log's root, so `records_proof`
  (consistency from the window's log to the checkpoint's pin, or back) shows
  the window is complete without the records between
- `cosignatures/<witness>`: witness cosignatures of the latest checkpoint
- `requests/<blob>`: for client-signed searches in the window, the signed
  request bytes and the query blobs they name, unless erased
- with `--anchor`: `anchor/<hash>`, `anchor_inclusion`, `anchor_proof`, and
  `anchor_records_proof` from the retained checkpoint's pin

Verification needs no database or network. Against an anchor, truncation or
re-chaining at or below the anchor's pin is rejected. A repeated signed
request (same µ) is rejected as a replay; the server refuses one that is
already on the head's records, before it takes a sequence number.

## Receipts and witnesses

A server with a signing key returns a receipt with each search: the record's
bytes and the head, signed. A client keeps its receipts and later checks them
against a bundle (`neleus-verify --receipts`); a record missing from the
bundle, or different from the receipt, fails. API keys with a client public
key must sign each search request; the record keeps that signature, the
request's µ and a blob of the signed bytes. With the client's key a verifier
checks those bytes name the record's head, mode, pinned commit and query.

A witness (`neleus-db witness`) fetches a head's latest checkpoint, checks it
extends the one it cosigned last in both logs, and posts a cosignature.
Witnesses never create checkpoints, so all of them cosign the same one.
`neleus-verify --witness <key>... --quorum k` requires `k` cosignatures on
the bundle's checkpoint.

## Replay audit

`audit replay` rebuilds the index from canonical objects in a scratch
directory and re-runs each record's search with its recorded query, filter
and top-k. Equal hits and scores show the record is what this engine version
returns at that commit. HNSW levels and BM25 idf use integer and basic IEEE
arithmetic only, so a rebuild should give the same bytes on every OS;
`tests/golden.rs` pins a segment's hash and scores, and CI on Linux checks
the pins taken on macOS.

## Erasure

`erase_subject` shreds blobs referenced only by one subject's runs, documents,
and the retrievals that returned them; shared blobs are kept, but a run keeps
only blobs stored under its own head's tenant prefix. Blobs are overwritten
and deleted; encryption does not add a crypto-shred, because
per-blob keys derive from the master key. Manifests, commits, and
checkpoints stay, so the chain still verifies. A signed `ErasureRecord` in the
event log marks the deletion as authorized rather than tampering. A chunk proof
for erased content sets `content_erased` and carries no bytes. If a shredded
blob fed the index, the index is deleted before the shred and every head is
rebuilt after it. The blobs are listed on disk before the record is logged,
so an erasure killed part-way is finished when the database is next opened,
or by a server already running on it, and a merge never copies back a blob
this side erased from a peer that has not caught up.

## Retrieval engine

`index/heads/<commit>` lists the segments covering a commit's first-parent
ancestry. Each commit adds a delta segment; chains longer than 8 merge. A
segment holds chunk rows, metadata columns, BM25 postings, vectors (SQ8 codes
at 256 dims and above), and an HNSW graph above 1,024 vectors.

Modes are BM25, vector (HNSW or exact scan), and hybrid by reciprocal rank
fusion. Filters (tenant, doc type, language, ACL, validity) apply before
scoring; filters narrower than 1,024 rows use exact scan.

Tenant isolation: BM25 statistics cover only what the caller may see, tenant
queries read only that tenant's postings, and tenant vector queries use the
tenant's own graph or an exact scan, never the shared graph.

## Server and auth

`server` is blocking HTTP/1.1 on std sockets and threads, loopback by default.
With `--tls-cert` and `--tls-key` it speaks TLS 1.3 only (rustls); the same
library carries `https://` peers and webhooks.
Headers, bodies, connections, and top-k are bounded; mutations take a
single-writer lock. `serve` embeds the web console. API keys (`nlk_`) are
stored as BLAKE3 hashes in `meta/auth.json`. Roles are
`reader < writer < admin`. A tenant-bound key reaches only that tenant's heads,
and its search filter is forced to that tenant.

## Durability

`durability` is process-wide, set at `Database::open`: `full` (default,
`F_FULLFSYNC` on macOS), `barrier` (`F_BARRIERFSYNC` on macOS, full sync
elsewhere), or `os` (no sync).

In `full` on macOS a write that only adds (a commit, a state write, a batch of
search records, a document, a captured run) is one batch: each file gets
`F_BARRIERFSYNC` before the rename that names it, each directory a plain
`fsync`, and one `F_FULLFSYNC` follows before the call returns. The barriers
keep a name from reaching the disk ahead of its bytes and a ref ahead of what
it points at; the final flush is what makes the write durable. A library
caller groups its own writes the same way with `Database::batch`: separate
puts inside it share one pack per store, written before the first ref that
names them or once 64 MiB is staged. A commit
flushes as soon as its head has moved, before the index for it is built, so
readers never see a head long before it is durable. A put that
finds its object already stored syncs the pack directory and ends on a
flush as well, since the first writer may not have flushed yet. Erasure,
garbage collection and key rotation are not batched and flush per file; a
replication merge copies its objects as one batch; merging packs flushes the
merged pack once before it removes any, and an event-log entry is flushed as soon as it is appended. On
other platforms every sync already reaches the device, so nothing is deferred.

A pack is published by renaming its temp file; two packs may hold the same
object, and under encryption two ciphertexts of it.
Commits move heads by compare-and-set. Head, staging, and record refs use
`write_atomic` (temp file plus rename) without a WAL; checkpoint refs and
sync's head writes go through the WAL, replayed on open. An interrupted write
leaves only unreachable objects.

## Encryption and integrity

Optional AES-256-GCM or ChaCha20-Poly1305 over blobs, objects, and index
segments. The master key comes from Argon2id (`m=19456 KiB, t=2, p=1`) at
open; per-object keys from HKDF. Compression is optional `zstd`. With
`verify_on_read`, reads re-hash bytes under the expected tag.

## Other components

- **Session memory**: `__session__/` keys. `session gc` deletes expired
  records older than `retention_min_secs`.
- **Event log**: hash-chained; holds policy violations, enforcement actions,
  and erasure records.
- **Sync**: push/pull over packs; refs fast-forward only, divergence is
  reported.
- **GC**: marks from heads, states, record chains, and checkpoints. `db pack` /
  `db unpack` give a single-file backup.
