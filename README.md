<div align="center">

<img src="docs/assets/logo.png" alt="Neleus DB logo" width="72">

# Neleus DB

**Your AI agents forget. Neleus remembers.**<br>
Long-term memory for AI agents. Local, free and open source.

[![crates.io](https://img.shields.io/crates/v/neleus-db?style=flat-square&labelColor=091014&color=ffb547)](https://crates.io/crates/neleus-db)
[![CI](https://img.shields.io/github/actions/workflow/status/auralshin/neleus-db/ci.yml?branch=main&style=flat-square&labelColor=091014&label=ci)](https://github.com/auralshin/neleus-db/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT_or_Apache--2.0-5ee6d6?style=flat-square&labelColor=091014)](#license)

[Website](https://neleusdb.xyz) · [Getting started](docs/getting-started.md) · [Connect an agent](#connect-an-agent) · [Docs](docs/README.md)

</div>

Every new chat, your agent starts from zero. Neleus DB gives it a memory that
lasts: your documents, past conversations, and the lessons it saved from earlier
work. You can also look back at what it did, what it read and where it went wrong,
instead of guessing.

It all stays on your own machine, and it connects to Claude, Cursor, VS Code or any
other MCP client. And when someone asks "how do you know?", you have the receipts:
every search is recorded in a tamper-evident log, and any result can be exported as
a proof that verifies offline.

## Quick start

```bash
cargo install neleus-db
neleus-db db init ./agent_db
alias ndb='neleus-db --db ./agent_db'

ndb manifest put-doc --source policy.md --file policy.md --chunk-size 512   # prints <manifest>
ndb commit new --head main --author me --message "add policy" --manifest <manifest>
ndb search hybrid --head main --query "refund approval"                     # prints <chunk>

ndb proof chunk --head main --chunk <chunk> --include-content --out hit.proof
ndb proof verify-chunk hit.proof                                            # VALID
```

`hit.proof` can be checked anywhere: `neleus-db proof verify-chunk hit.proof` needs
no database, and neither does the standalone `neleus-verify --chunk-proof hit.proof`.

`ndb serve --open` starts the HTTP API and web console at `http://127.0.0.1:7117/`.

## Connect an agent

Any MCP client (Claude, Cursor, VS Code) can use the database directly; no
server is needed, and the database is created on first start. Config for Claude
and Cursor:

```json
{ "mcpServers": { "neleus": { "command": "neleus-db", "args": ["--db", "/path/to/agent_db", "mcp"] } } }
```

| Tools | What the agent can do |
|---|---|
| `search`, `add_document` | Find and store knowledge |
| `prove_chunk` | Export an offline proof of a result |
| `session_append`, `session_list` | Keep conversation memory |
| `runs_list`, `runs_stats`, `run_show`, `lesson_add` | Review its past runs and save lessons |

Each `search` returns a `commit` and a `record` hash. Keep both with the answer
to show later what it was based on.

MCP registry name: `mcp-name: io.github.auralshin/neleus-db`

To record Claude Code sessions as runs, use `neleus-db --db ./agent_db hook install`.
Put `--subject <id>` before `install` if those runs must be erasable later.

## Choose an interface

| You have | Use |
|---|---|
| An MCP client | [`neleus-db mcp`](docs/cli.md#mcp) |
| A shell or script | [CLI](docs/cli.md); add `--json` for machine-readable output |
| Python | [`python-native`](sdk/python-native) (embedded) or [`python`](sdk/python) (HTTP) |
| TypeScript | [`typescript`](sdk/typescript) (HTTP) |
| Rust | [`neleus-db` crate](https://docs.rs/neleus-db) (embedded) or [`rust`](sdk/rust) (HTTP) |
| Any other language | [HTTP API](docs/http-api.md), [OpenAPI spec](docs/openapi.json) |
| OpenTelemetry traces | [`POST /v1/traces`](docs/runs.md#opentelemetry) |

## What you get

- **Search:** BM25, HNSW vectors, or both, with tenant, ACL, and time filters.
- **History:** content-addressed commits. Search any past version with `--at`.
- **Proofs:** state, chunk, and audit-bundle proofs, checked by the standalone `neleus-verify`.
- **Signatures:** post-quantum ML-DSA-65 on commits, checkpoints, and audit bundles.
- **Control:** write-time policies, access roles, tenant isolation, erasure, and encryption at rest.
- **Speed:** hybrid search over 10,000 chunks in 506 µs, or 1.73 ms recorded, with disk sync off. [Benchmarks](BENCHMARKS.md)

## Learn more

[Concepts](docs/concepts.md) · [Integration](INTEGRATION.md) · [Run history](docs/runs.md) · [Policies](docs/policy.md) · [Security](docs/security.md) · [Design](DESIGN.md) · [Contributing](CONTRIBUTING.md) · [llms.txt](https://neleusdb.xyz/llms.txt)

## License

[Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
