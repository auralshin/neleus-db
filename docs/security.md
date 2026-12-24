# Security

## Threat model

- **Disk thief**: encryption at rest.
- **Network attacker**: a TLS proxy in front of `serve` (none built in).
- **Other tenant**: tenant-pinned keys.
- **Insider rewriting history or dropping records**: detectable through signed
  commits, checkpoints, and offline proofs, if the verifier holds a checkpoint
  hash or public key from outside the database.
- **Server that drops a search's record**: with `serve --sign-key` each search
  returns a signed receipt for its record. A client that requires receipts
  (`server_key` in the SDKs) and keeps them can show a record is missing from
  a bundle (`neleus-verify --receipts`). A caller with no receipts cannot: an
  empty log is a valid log.
- **Server showing auditors different histories**: witnesses cosign each
  checkpoint after checking it extends the last one they saw
  (`neleus-db witness`, `neleus-verify --witness ... --quorum <n>`).
- **Forged or replayed search**: a key added with `--client-key` must sign
  every search. The signed bytes are kept with the record, so
  `neleus-verify --client-key` checks they name its head, mode and query; a
  bundle with the same signed request twice is rejected. Hits are covered by
  receipts, not by the client's signature. Bundles therefore carry the text of
  client-signed requests until it is erased.
- **Quantum attacker**: neleus's own signatures are ML-DSA-65 (FIPS 204) and
  its proofs are hash-based (BLAKE3). The TLS proxy and the `aws` CLI use
  whatever their own transport offers.
- **Abusive client**: body limits (8 MiB JSON), 256 connections, `top_k` ≤ 1000,
  `query` ≤ 64 KiB, 32 witness keys per checkpoint.

## Encryption at rest

Enable with `"encryption": {"enabled": true, "algorithm": "aes-256-gcm"}` in
`meta/config.json` (or `chacha20-poly1305`) and set
`NELEUS_DB_ENCRYPTION_PASSWORD`. Opening fails if the password is missing.

- The master key is Argon2id (19 MiB, t=2, p=1) over the password and a random
  `master_salt` stored in config. Each write gets a fresh salt and nonce and a
  one-time HKDF-SHA256 key.
- Encrypted: blobs, objects (manifests, state, commits, checkpoints), and index
  files.
- Not encrypted: `refs/` and `wal/` (ref names, hashes, key lengths),
  `meta/events.jsonl` (policy violations and erasure records, including subject
  ids), `meta/policy.json`, `meta/auth.json` (token hashes only), and
  `meta/config.json`, which holds the database `secret`. Head names (tenant
  names) appear in file paths. Use full-disk encryption if these matter.
- `db reencrypt` re-encrypts blobs and objects under a new password
  (`NELEUS_DB_NEW_ENCRYPTION_PASSWORD`) and drops the index, which the next
  search rebuilds. Run it with the server stopped.
- Keys and passwords are zeroized on drop; plaintext returned to callers is not.

## Transport

`serve` has no TLS. It binds loopback by default. A non-loopback bind needs
`--allow-remote` and configured keys (`--no-auth` is refused). Put a TLS proxy
in front for any real network. A proxy on the same host reaches `serve` as a
loopback peer, so give the database an API key (or pass `--no-bootstrap`)
first: the loopback bootstrap admin token exists only while there are no keys.

## Auth and tenancy

- Tokens are `nlk_<hex>` 32-byte secrets minted with `auth add-key` (CLI
  only). Only the BLAKE3 hash is stored (`meta/auth.json`, mode 0600) and
  compared in constant time. Keys reload per request, so revocation is
  immediate.
- Roles: `reader < writer < admin`.
- A key added with `--client-key <hex>` must sign each search with that
  ML-DSA-65 key; its unsigned searches are refused.
- A tenant key (`--tenant acme`) may only name heads under `acme/`, its
  searches are forced to `tenant=acme`, and its blob uploads are salted in the
  `acme` namespace. It cannot use untenanted routes (raw blob reads, refs,
  packs, policy, events, erasure, compliance summary). Its chunk proofs must
  name a head under its prefix, prove a commit in that head's history, and omit
  content.
- Tenant vector queries use the tenant's own graph or an exact scan, never a
  shared graph.
- ACL tags filter chunks within a tenant before scoring: an empty chunk ACL is
  public, otherwise the request needs a matching tag. The tags come from the
  request's `filter.acl`, not from the key, so ACLs are a retrieval filter for
  a trusted caller, not an access boundary between keys.

## Tamper evidence

See [concepts.md](concepts.md#verifiability) for the mechanisms. Limits:

- Commits are signed only when a signer is set (`commit new --sign-key`,
  `serve --sign-key`, `Engine::set_commit_signer`). Checkpoints are signed only
  by `checkpoint new --sign-key`, by `POST /v1/checkpoints` on a server started
  with `--sign-key`, or by the library.
- Anyone with write access to the directory can rebuild an unsigned chain (or
  a signed one, if the key sits on the same host), so keep a checkpoint hash
  or public key outside the database.
- An unsigned audit bundle shows corruption, not edits by whoever exported it.

## Durability

Set `durability` in `meta/config.json`; it applies process-wide from open.

- `full` (default): file and directory sync per write, `F_FULLFSYNC` on macOS.
  Writes survive power loss once acknowledged.
- `barrier`: `F_BARRIERFSYNC` on macOS (keeps write order, may lose the newest
  writes on power loss). Full sync elsewhere.
- `os`: no sync. Survives a process crash, not power loss.

In every mode objects publish by atomic rename and torn objects fail their
hash, so weaker modes lose recent writes, not integrity.

## Reporting

Report vulnerabilities privately to the maintainer, not in a public issue. See
[../CONTRIBUTING.md](../CONTRIBUTING.md).
