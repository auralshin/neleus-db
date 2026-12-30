# Retention and erasure

Erasure removes a data subject's content while keeping the hashes, manifests,
commits, and checkpoints that commit to it. You can still prove that a run or
document existed at a commit without being able to read it.

## Tagging

Content is erasable per subject only if it was tagged when written:

- runs: `subject` on `POST /v1/runs` (Python `neleus.run(subject=...)`);
  captured runs: `hook --subject`, the `x-neleus-subject` header, or a span's
  `user.id`
- documents and chunks: `metadata.subject`

Use an opaque id. The subject id survives erasure in manifests and in the
erasure record.

## Running it

```bash
neleus-db --db ./db erasure request --subject user-123 [--reason request] [--sign-key k.key]
neleus-db --db ./db erasure list
neleus-db --db ./db erasure verify --public-key <hex>
neleus-db --db ./db erasure set-key --public-key <hex>
```

After `set-key`, an erasure must be signed by that key, and a missing blob
counts as erased only when a record signed by it names the blob.

HTTP: `POST /v1/erasure { subject, reason? }` (admin, untenanted) and
`GET /v1/erasure`. The record is signed when `serve` runs with `--sign-key`.

## What is removed

neleus walks the first-parent history of every head and collects:

- a run's prompt, system prompt, inputs, and outputs
- a document's original bytes and chunk blobs
- a standalone chunk's text and embedding
- the query text and embedding of any retrieval record whose hits include
  the subject's chunks, and the client-signed request bytes of that record

Blobs also referenced by another subject's content (through dedup) are kept.
So is a blob a session turn or a state value holds, in the committed or the
staged state of any head: neither carries a subject.
A run keeps only blobs stored under its own head's prefix: one that names
another tenant's blob cannot read it and does not hold it back.
The rest are rewritten out of every pack that holds them, and each old pack
is renamed aside, overwritten with zeros and deleted; a pack left renamed by
a process that died is finished by the next one to open the database. The
method is always `physical`. Encryption does not turn this
into a crypto-shred: per-blob keys derive from the master key, so deleting the
envelope destroys no key. If chunk content was removed,
every head's index is rebuilt so the terms and vectors are gone too.

An erasure and the writes around it do not overlap. A write shares
`blobs/erase.lock` from the first blob it stores until it has committed, and
an erasure holds that lock alone from before it looks for the subject's blobs
until it has removed them. A write already under way finishes first, so the
erasure sees its commit: a chunk that write shares with the subject is kept,
and what it stored for the subject goes with the rest. A write that starts
while an erasure waits or runs goes after it, then stores its content again.
A search shares the lock from before it looks anything up until its record is
stored. One already under way answers first, and the erasure then takes its
query with the rest if its hits include the subject's chunks; one that starts
while an erasure waits or runs goes after it and returns nothing the erasure
removed. A write or search that waits this way gives up with an error after
ten minutes. This covers a write that stores and commits in one step: a
document, a run, a hook event, a session file, a batch of spans, a lesson, a
session turn, a state value.

A manifest stored for a later commit (`POST /v1/runs` with `commit: false`,
`manifest put-doc`, `manifest put-run`) is listed under `refs/staged` in the
same step, and an erasure reads that list: it judges the manifest as it would
a committed one. A blob stored on its own (`POST /v1/blobs`, `blob put`)
belongs to nobody until a commit names it, so an erasure takes it when it is
the subject's content. A commit then refuses a run that names it, with 400
over HTTP: store the content again and name the new hash. A library caller
that searches with a `search_*_unrecorded` method and records the result
itself is refused the record when an erasure has taken one of its hits since.

An `ErasureRecord` (subject, blob hashes, reason, method, requester, time,
optional ML-DSA-65 signature) is appended to the event log. The next checkpoint
pins it, so a later rewrite of the log is detectable.

The blobs are listed in `meta/erasure.pending` before the record is logged.
Once it is logged their ids go into `meta/erased`, and the list is removed
when the blobs are gone. An id in `meta/erased` is never stored or served
again: the same content stored later gets a new id, and a copy of the old one
that turns up in the store reads as missing. An erasure that is killed
after its record is finished by the next process to open the database, by
the next erasure, by the next merge, or by a server already running on the
folder, which looks for one every 30 seconds. A server that fails to finish
one says so on its error output and waits twice as long before each further
attempt, up to an hour. A list with no record behind it erases nothing.
A write made between the kill and the retry passes over the listed ids, so
the retry removes only what the erasure listed.

## What stays

- every manifest, commit, checkpoint, and retrieval record, so history and
  `seq` chains still verify
- non-content fields: subject id, model, provider, agent id, principal,
  timestamps, document `source` name, chunk metadata
- blob hashes, listed in the erasure record

Keep personal data out of these fields.

## Proofs after erasure

A blob that is missing and listed in an erasure record counts as erased. A
missing blob with no record is still an error. A chunk proof requested with
content for an erased chunk is returned with `content_erased` set and no
bytes; it still verifies the commit-to-manifest path, and a proof that sets
`content_erased` but carries bytes is rejected.

## Limits

- The subject is matched across all heads and tenants. Erasure cannot be
  scoped to one tenant, and tenant keys cannot call it.
- Session turns and state values are never erased. Only a head's current
  state keeps a blob: one that only an older commit's state holds goes with
  the subject's content, and that turn or value then reads as erased there.
- Summary manifests and content reachable only through a merge's second
  parent are not scanned.
- It does not check `retention_min_secs`, retention policies, or legal holds.
- It does not reach backups, packs, or proofs already exported. A replica
  carries out the erasures it pulls, and a merge never copies a blob that an
  erasure in either side's log took. A copy that comes back into the store,
  from a restored pack file or from a peer, reads as missing: `db gc` counts
  such copies (`--json` lists them as `erased_stored`) and `db gc --prune`
  removes them. Restoring the whole folder from a backup taken before an
  erasure brings the content back and loses the record of the erasure:
  request it again.
- Scheduled retention (a per-scope TTL sweep with floors and legal holds) is
  designed but not built.
