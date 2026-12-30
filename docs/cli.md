# CLI reference

Two binaries: `neleus-db` and `neleus-verify`. Global flags: `--db <path>`,
`--url <url>`, `--json`. `neleus-db <group> <cmd> --help` is authoritative.

## Which store a command uses

A store is a database folder, or the URL of a `serve` instance. The first of
these that is set names it:

1. `--url <url>`
2. `--db <path>`
3. env `NELEUS_URL`
4. env `NELEUS_DB`
5. the config file: its `url`, else its `db`
6. `./neleus_db`

A URL is `http://host[:port]`, `https://host[:port]`, or a connection string
`neleus://[token@]host[:port]` (`neleuss://` for HTTPS; port 7117 when none is
given). A path after the host is kept as a prefix of every route. `runs`, `hook` and `mcp` work on a URL. Every other command works on a
folder: when the store is a URL it takes `--db`. Without one it takes env
`NELEUS_DB`, else the config file's `db`, unless the URL came from `--url`.
With no folder to take, it stops. An IPv6 address goes in brackets,
`neleus://[::1]`. `db init`, `key generate` and `witness` read no store.

The token for a URL is the first of: the one in a `neleus://token@...` URL,
env `NELEUS_DB_TOKEN`, the config file's `token`. The config file's token is
sent only to the config file's own `url`.

The config file is the path in env `NELEUS_CONFIG`, else
`$XDG_CONFIG_HOME/neleus/config.json`, else `~/.config/neleus/config.json`: a
JSON object with optional `url`, `token` and `db`, readable by its owner only.

- `use <path-or-url>`: Save the default store in the config file. A token in a `neleus://` URL is saved as `token` and is not printed. A new default replaces the old one, token included.
- `use`: Print the store commands use now and what named it. Never prints the token.
- `use --clear`: Remove the config file.

## db

- `db init <path> [--replica-of <url>] [--token-env <VAR>]`: Create a database; `--replica-of` clones a `serve` peer or an `s3://` pack and adopts its secret.
- `db reencrypt [--new-password-env <VAR>]`: Rotate the encryption password (default env `NELEUS_DB_NEW_ENCRYPTION_PASSWORD`).
- `db pack <out> [--compress]`: Export to one file; `--compress` uses zstd.
- `db unpack <input> [--force] [--verify-only]`: Restore from a pack, or only check it.
- `db repack`: Merge each store's packs into one. Writes do this for small packs on their own.
- `db packs`: List pack files.
- `db repair [--apply]`: Report pack files whose index cannot be read; with `--apply`, rebuild each from the objects still whole in it and overwrite the old file. It works on a database that no longer opens. A pack reported as cut short has lost the objects past the cut: `db pull` from a peer that holds them brings them back.
- `db gc [--prune] [--grace-secs <n>]`: Report unreachable objects and index files no head's newest indexed commit uses; delete with `--prune`. Grace default 3600. A later search at an old commit, or `audit replay`, rebuilds the index for that history. `--prune` also removes temp files left in the object folders by writers that died. `--prune` refuses a grace under 600. A write still running when a prune's cutoff passes what it stored fails with an error instead of naming what is gone: run it again. That check is made as the write goes: do not prune with a grace shorter than a writing process may stay paused (a suspended process, a paused container). A manifest stored for a later commit (`manifest put-doc`, `manifest put-run`, a run with `commit: false`) is kept for the grace, and a commit that names it after a prune has passed it fails the same way. A blob stored on its own (`blob put`) is kept only while its pack is younger than the grace: name it in a commit before then. The report also counts blobs an erasure took that the store holds again, brought back by a restored pack file or a peer (`--json` lists them as `erased_stored`); `--prune` removes them.
- `db pull --remote <url> [--token-env <VAR>]`: Pull objects and fast-forward refs from a peer.
- `db push --remote <url> [--token-env <VAR>]`: Push to a peer (fast-forward only).
- `db durability [full|barrier|os]`: Print the durability mode, or save one in the database's config. A saved mode applies the next time the database is opened; a running `serve` keeps its mode until restarted.

`--token-env` defaults to `NELEUS_DB_TOKEN`; the remote needs an admin key.

Replication is one-way. The receiving side also takes the sender's search
records, event log and witness cosignatures, and carries out erasures the
sender logged. A replica is a standby: a merge is refused once both sides hold
search records or events the other lacks, and the replica must then be
recreated with `db init --replica-of`. Keep policies off a replica: a violation
it logs is an event the sender lacks. Content erased on the sender since the
replica's last pull stays on the replica until its next pull. A merge carries
out the sender's erasures without the `erasure` policy gate; set an erasure key
(`erasure set-key`) so only signed ones are accepted.

S3 remotes: `<url>` may be `s3://<bucket>/<object key>` for `--replica-of`,
`pull` and `push`. They run the `aws` CLI (v2, with `put-object --if-match`),
which supplies credentials, region and, through `AWS_ENDPOINT_URL`, other
S3-compatible stores.

- The remote is one pack object of at most 5 GB.
- `push` refuses while the bucket holds history this database lacks (`pull`
  first), then replaces the object only if it has not changed since it was
  read. A lost race fails with "changed during the push"; run it again.
- `pull` copies in what the bucket holds, including content erased here since
  the last push. After an erasure, push before anyone pulls, and note that
  bucket versioning keeps the erased content in old object versions.
- The pack contains the database secret and everything under `meta/`. Anyone
  who can read the object is a database admin; restrict the bucket and turn on
  bucket encryption.

## blob, object

- `blob put <file> [--head <h>]`: Store bytes, print the hash. `--head` (default `main`) picks the namespace that salts the id; use the tenant head for tenant data.
- `blob get <hash> <out-file>`: Write bytes for a hash.
- `object inspect <hash>`: Decode an object and report its type.

## manifest

- `manifest put-doc --source <s> --file <f> --chunk-size <n>`: Chunk a file and store a `DocManifest`.
- `manifest put-run --model <m> --prompt-file <f>`: Record one model call as a `RunManifest`.

`put-doc` flags: `--head <h>` (default `main`; salts chunk ids by the head's namespace), `--overlap <n>` (default 0), `--tenant <t>`, `--doc-type <t>`,
`--language <l>`, `--valid-from <unix>`, `--valid-to <unix>`,
`--expires-at <unix>`, `--acl <tag>` (repeatable).

`put-run` flags: `--head <h>` (default `main`), `--provider <p>`, `--system-prompt-file <f>`,
`--params-json <f>`, `--param k=v` (repeatable, numbers and bools inferred),
`--retrieved-chunk <hash>` (repeatable), `--retrieval <record>` (repeatable; a
search record this run used), `--io-hashes in:<hash>|out:<hash>` (repeatable), `--sdk-version <v>`, `--agent-id <id>`, `--started-at <unix>`,
`--ended-at <unix>` (both default to now).

## state

- `state set <head> <key> <value-file>`: Write a value.
- `state get <head> <key> [--out-file <p>]`: Read a value.
- `state del <head> <key>`: Delete a key.
- `state set-many <head> <entries-file>`: Batch write; JSON `[{"key": "...", "value_base64": "..."}]`.
- `state del-many <head> <keys-file>`: Batch delete; JSON `["k1", "k2"]`.
- `state compact <head>`: No-op; the tree is always canonical. Prints the state root.

`set`, `get`, `del` take `--key-encoding utf8|hex|base64` (default `utf8`).

## commit, log, proof

- `commit new --head <h> --author <a> --message <m> [--manifest <hash>]... [--sign-key <seed>]`: Create a commit, optionally ML-DSA-65-signed.
- `commit verify <hash> --public-key <hex>`: Verify a signed commit.
- `log <head>`: Walk commit history.
- `proof state <head> <key> [--key-encoding ...]`: Membership or non-membership proof.
- `proof chunk --head <h> --chunk <hash> [--include-content] [--anchor-head <h>] [--out <file>]`: Chunk proof bundle. `--head` is a head or commit; `--anchor-head` adds inclusion in that head's latest checkpoint; without `--out`, prints base64 JSON.
- `proof verify-chunk <input>`: Verify a CBOR bundle from `proof chunk --out`; exit 1 if invalid. Needs no database.

## index, search

- `index build --head <h>`: Build the index (also built lazily on first query).
- `index stats --head <h>`: Segment, chunk, term, and vector counts.
- `search semantic --head <h> (--query <q> | --query-file <f>)`: BM25.
- `search vector --head <h> --embedding-file <f>`: HNSW vector search.
- `search hybrid --head <h> [--query <q> | --query-file <f>] [--embedding-file <f>]`: BM25 + vector, RRF-fused.

Search flags: `--at <commit>` (search a past commit), `--top-k <n>` (default
10), `--tenant <t>`, `--doc-type <t>`, `--language <l>`, `--acl <tag>`
(repeatable), `--valid-at <unix>`.

Every search is recorded on `--head`, including `--at` searches. The record
hash is printed.

## key, checkpoint

- `key generate --out <file>`: Write an ML-DSA-65 seed (0600) and the public key hex to `<file>.pub`; print the key id.
- `checkpoint new --head <h> [--sign-key <seed>]`: Append a checkpoint.
- `checkpoint verify --head <h> [--public-key <hex>] [--require-signatures]`: Verify the chain to genesis.
- `witness --url <u> --head <h> --key <seed> --state <file> [--server-key <hex>] [--token-env <var>]`: Cosign the peer's latest checkpoint after checking it extends the one in `--state`.

## runs, hook

Explained in [runs.md](runs.md). `runs` takes `--head <h>` (default `main`)
before the subcommand; `--where key=value` repeats. With a URL as the store,
each `runs` subcommand calls the matching `/v1/runs` route and prints what it
prints on a folder; the server names the author of what is written.

- `runs put --file <json>`: Record a run from the fields of `POST /v1/runs`; `-` reads stdin.
- `runs list [--where ...]`: List runs by when each happened, newest first.
- `runs show (--run <hash> | --trace <id>)`: One run, or a trace as a timeline; `--json` for the full record.
- `runs stats [--group-by <field>] [--where ...]`: Totals and counts per group.
- `runs diff <a> <b>`: What differs between two runs.
- `runs label <run> <label>`: Put a label on a run.
- `runs dataset [--name <n> [--where ...]] [--show <hash>]`: Fix the matching runs as a dataset; without `--name`, list datasets or show one.
- `runs fixture <run>`: A run as a test case.
- `runs export --out <file> [--content] [--where ...]`: Matching runs as JSON lines.
- `runs report --trace <id> --out <file> [--no-content] [--withhold <hash>]...`: A trace as one HTML file that `neleus-verify --report` checks.
- `runs lesson --text <s> --run <hash>...`: Store a lesson drawn from runs.
- `hook [--head <h>] [--subject <id>] [--sign-key <file>]`: Record one Claude Code hook event from stdin. Always exits 0. With a key, the commit is signed; a key that cannot be read records nothing. With a subject, `erasure request --subject` reaches the run.
- `hook [--subject <id>] [--sign-key <file>] install [--settings <file>]`: Add the hook to a Claude Code settings file (default `.claude/settings.local.json`), or rewrite the one already there for this database and head.
- `hook [--head <h>] [--subject <id>] [--sign-key <file>] import <path>`: Import Claude Code session files as runs: one `.jsonl` file, or the ones directly inside a folder. Importing again adds only what is new.

With a URL as the store, `hook` posts the event to the server, `hook install`
writes commands that carry `--url` and no token, and `hook import` uploads the
files. `--sign-key` is refused: the server signs its own commits. See
[runs.md](runs.md) for the queue that holds events while the server cannot be
reached.

## session

- `session append --head <h> --session-id <id> [--role <r>] (--content <s> | --content-file <f>) [--ttl-secs <n>]`: Append a turn. Roles: `user`, `assistant`, `tool`, `summary`, ...
- `session list --head <h> --session-id <id> [--include-expired]`: List turns, oldest first.
- `session gc --head <h>`: Remove expired records.

## audit

- `audit log --head <h> [--from <unix>] [--to <unix>]`: List retrieval records.
- `audit export --head <h> --out <file> [--from] [--to] [--sign-key <seed>] [--anchor <checkpoint>]`: Write a `.nelaudit` bundle; `--anchor` adds a consistency proof from a retained checkpoint. Reads the head's whole record log; so does witnessing.
- `audit verify <input> [--public-key <hex>] [--require-signature] [--anchor <checkpoint>]`: Verify a bundle offline, same as `neleus-verify`.
- `audit replay --head <h> [--record <hash>]`: Rebuild the index from scratch and re-run recorded searches; exits 1 if any differ.

`--from`/`--to` default to the full history.

## policy, events

- `policy list`: Print the policy set.
- `policy set <file>`: Replace the set from JSON `{"policies":[{"id","rule","mode"}]}`.
- `policy rm --id <id>`: Remove one policy.
- `policy eval [--head <h>]`: Evaluate enabled policies against live state.
- `events list [--since <seq>]`: List violation and enforcement events.
- `events verify`: Verify the event hash chain.

`enforce` policies also gate server writes. See [policy.md](policy.md).

## erasure

- `erasure request --subject <id> [--reason request|ttl|account-closure] [--sign-key <seed>]`: Shred the subject's content; commit hashes stay intact.
- `erasure list`: List erasure records.
- `erasure verify --public-key <hex>`: Check every erasure record's signature; an unsigned record fails.
- `erasure set-key --public-key <hex>`: From the next open on, accept only erasures signed by this key, and treat a missing blob as erased only when such a record names it. Refused while an earlier erasure does not verify under the key. Replicas made with `--replica-of` copy it.

Blobs are overwritten with zeros and unlinked; the overwrite is best-effort on
copy-on-write filesystems and SSDs. Encryption at rest does not strengthen
this: per-blob keys derive from the master key, so deleting a file destroys no
key, and backups and replicas keep their copies.

## mcp

- `mcp [--head <h>]`: Serve this database to an MCP client over stdio (default head `main`). Creates the database if `--db` is missing or an empty directory.

Tools: `search` (keywords, optional `doc_type`; recorded like every search,
returns `commit` and `record`), `add_document`, `prove_chunk` (base64 proof
for `neleus-verify --chunk-proof`), `session_append`, `session_list`,
`lesson_add`, `runs_list`, `runs_stats`, `run_show`. Calls run as
principal `mcp` and pass through write policies. The process opens the
database directly; no `serve` is needed. Speaks MCP 2026-07-28, and 2025-11-25
back to 2024-11-05 for clients that open with `initialize`. Client config:

```json
{ "mcpServers": { "neleus": { "command": "neleus-db", "args": ["--db", "/path/to/db", "mcp"] } } }
```

With a URL as the store (`"args": ["--url", "http://host:7117", "mcp"]`, token
in `NELEUS_DB_TOKEN` or saved with `use`), the same tools call the server's
routes and nothing is opened or created locally. Calls then run as the token's
key, and `search` returns a short `preview` of each chunk in place of its
`text`.

## serve, auth

- `serve`: Start the HTTP server and bundled console.
- `auth add-key --id <id> --role reader|writer|admin [--tenant <t>] [--client-key <hex>]`: Mint an API token (printed once); `--tenant` pins it to `<tenant>/`; `--client-key` requires every search by it to be signed by that ML-DSA-65 key.
- `auth remove-key --id <id>`: Revoke a key.
- `auth list-keys`: List key metadata.

`serve` flags:

- `--addr <a>`: Bind address (default `127.0.0.1:7117`).
- `--allow-remote`: Allow non-loopback binds; requires auth keys and either `--tls-cert`/`--tls-key` or `--tls-proxy`.
- `--tls-cert <pem>`, `--tls-key <pem>`: Certificate chain and private key (both or neither). The listener then speaks HTTPS only (TLS 1.3); a changed pair is picked up without a restart.
- `--tls-proxy`: TLS is terminated in front of the listener.
- `--no-auth`: Disable auth (loopback only).
- `--no-bootstrap`: Do not mint the loopback bootstrap admin token (minted only while no API key exists).
- `--cors-origin <origin>`: Set `Access-Control-Allow-Origin`; `*` allows any.
- `--open`: Open the console in a browser.
- `--sign-key <seed>`: Sign audit bundles exported over HTTP and return a signed receipt with each search.

Routes: [http-api.md](http-api.md).

## neleus-verify

```
neleus-verify <bundle> [--public-key <hex>] [--require-signature] [--anchor <checkpoint>]
              [--receipts <jsonl>] [--client-key <hex>]... [--witness <hex>... [--quorum <n>]] [--json]
neleus-verify --receipt <json> --public-key <hex> [--json]
neleus-verify --chunk-proof <file> [--public-key <hex>] [--anchor <checkpoint>] [--json]
neleus-verify --report <html> [--public-key <hex>] [--json]
```

`--report` checks a trace report from `runs report`: the page matches its
record, the record holds every run of the trace as of its commit, and the
content matches its hashes. See [runs.md](runs.md).

`--receipts` checks saved receipts against the bundle; `--client-key` checks
signed requests by those clients, with or without receipts: each signature
must verify, and the signed bytes the bundle carries must name the record's
head, mode, pinned commit and query. A request whose bytes were erased is
counted apart, as signed but not tied to its record. `--quorum`
defaults to every `--witness`. With `--chunk-proof`, `--anchor` requires the
proof to be anchored in that checkpoint.

Needs no database or network. Prints `VERIFIED: ...` (`VALID: ...` for a
report) and exits 0, or `INVALID: ...` and exits 1; a usage error exits 2.
`--report` takes only `--public-key`, `--require-signature` and `--json`. The report includes `commits_signed` and
`commit_keys` (keys that signed carried commits); compare those with the keys
you trust.
