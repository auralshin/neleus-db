use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

use anyhow::{Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use clap::{Parser, Subcommand, ValueEnum};
use neleus_db::canonical::from_cbor;
use neleus_db::clock::now_unix;
use neleus_db::commit::Commit;
use neleus_db::db::Database;
use neleus_db::hash::Hash;
use neleus_db::manifest::{
    ChunkManifest, ChunkingSpec, DocManifest, MANIFEST_SCHEMA_VERSION, RunManifest,
};
use neleus_db::state::{StateManifest, StateNode};

#[derive(Debug, Parser)]
#[command(name = "neleus-db")]
#[command(about = "Local-first Merkle Agent DB")]
struct Cli {
    /// Database folder. Without it or `--url`: `NELEUS_URL`, `NELEUS_DB`, the
    /// default saved by `use`, then `./neleus_db`.
    #[arg(long, global = true)]
    db: Option<PathBuf>,

    /// Server URL of a `serve` instance, for `runs`, `hook` and `mcp`:
    /// `http(s)://host[:port]` or `neleus(s)://[token@]host[:port]`.
    #[arg(long, global = true)]
    url: Option<String>,

    #[arg(long, global = true, default_value_t = false)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    Db {
        #[command(subcommand)]
        command: DbCommands,
    },
    Blob {
        #[command(subcommand)]
        command: BlobCommands,
    },
    Manifest {
        #[command(subcommand)]
        command: ManifestCommands,
    },
    State {
        #[command(subcommand)]
        command: StateCommands,
    },
    Commit {
        #[command(subcommand)]
        command: CommitCommands,
    },
    Index {
        #[command(subcommand)]
        command: IndexCommands,
    },
    Search {
        #[command(subcommand)]
        command: SearchCommands,
    },
    Log {
        head: String,
    },
    Proof {
        #[command(subcommand)]
        command: ProofCommands,
    },
    Object {
        #[command(subcommand)]
        command: ObjectCommands,
    },
    /// Serve the database over HTTP (the same engine as embedded use).
    Serve {
        /// Bind address. Non-loopback requires --allow-remote, auth keys, and
        /// --tls-cert/--tls-key or --tls-proxy.
        #[arg(long, default_value = "127.0.0.1:7117")]
        addr: String,
        /// Permit binding non-loopback addresses.
        #[arg(long)]
        allow_remote: bool,
        /// PEM certificate chain. With --tls-key the listener speaks HTTPS
        /// only; a changed pair is picked up without a restart.
        #[arg(long, requires = "tls_key")]
        tls_cert: Option<PathBuf>,
        /// PEM private key for --tls-cert.
        #[arg(long, requires = "tls_cert")]
        tls_key: Option<PathBuf>,
        /// TLS is terminated in front of this listener.
        #[arg(long)]
        tls_proxy: bool,
        /// Disable authentication (loopback-only development escape hatch).
        #[arg(long)]
        no_auth: bool,
        /// Allow browser clients from this origin (Access-Control-Allow-Origin),
        /// e.g. http://localhost:5173 for the dev console. "*" allows any. The
        /// bundled console is same-origin and needs no CORS.
        #[arg(long)]
        cors_origin: Option<String>,
        /// Open the bundled console in a browser once the server is up.
        #[arg(long)]
        open: bool,
        /// Require minted API keys even on loopback (disable the auto bootstrap
        /// admin token).
        #[arg(long)]
        no_bootstrap: bool,
        /// ML-DSA-65 seed file (see `key generate`) used to sign audit bundles
        /// exported over HTTP. Without it those bundles carry only the unkeyed
        /// integrity footer, which anyone editing the file can recompute.
        #[arg(long)]
        sign_key: Option<PathBuf>,
    },
    /// API-key management for server mode (CLI-only by design).
    Auth {
        #[command(subcommand)]
        command: AuthCommands,
    },
    /// Policy-as-code: monitor and enforce compliance rules.
    Policy {
        #[command(subcommand)]
        command: PolicyCommands,
    },
    /// Tamper-evident policy/enforcement event log.
    Events {
        #[command(subcommand)]
        command: EventsCommands,
    },
    /// Subject-scoped erasure (GDPR right-to-be-forgotten).
    Erasure {
        #[command(subcommand)]
        command: ErasureCommands,
    },
    /// ML-DSA-65 signing-key management.
    Key {
        #[command(subcommand)]
        command: KeyCommands,
    },
    /// Transparency-log checkpoints over a head's history.
    Checkpoint {
        #[command(subcommand)]
        command: CheckpointCommands,
    },
    /// Serve this database to an MCP client over stdio (search, add
    /// document, prove, session memory), all on one head. Creates the database
    /// if the path is missing or empty.
    Mcp {
        #[arg(long, default_value = "main")]
        head: String,
    },
    /// Cosign a `serve` peer's latest checkpoint of a head after checking it
    /// extends the one cosigned last (kept in --state). Run it on a schedule.
    Witness {
        /// Peer base URL, e.g. http://127.0.0.1:7117
        #[arg(long)]
        url: String,
        #[arg(long)]
        head: String,
        /// This witness's ML-DSA-65 seed file.
        #[arg(long)]
        key: PathBuf,
        /// File holding the checkpoint cosigned last; created on first run.
        #[arg(long)]
        state: PathBuf,
        /// Server public key hex; checkpoints must be signed by it.
        #[arg(long)]
        server_key: Option<String>,
        /// Env var holding the bearer token (a writer key on the peer).
        #[arg(long, default_value = "NELEUS_DB_TOKEN")]
        token_env: String,
    },
    /// Episodic session memory with TTL.
    Session {
        #[command(subcommand)]
        command: SessionCommands,
    },
    /// Retrieval audit: list, export, and verify.
    Audit {
        #[command(subcommand)]
        command: AuditCommands,
    },
    /// Record a Claude Code hook event read from stdin as a run. Wire it up
    /// with `hook install`.
    Hook {
        #[arg(long, default_value = "main")]
        head: String,
        /// Sign each recorded commit with this ML-DSA-65 seed file.
        #[arg(long)]
        sign_key: Option<PathBuf>,
        /// Whose data the runs hold, so erasing that subject reaches them.
        #[arg(long)]
        subject: Option<String>,
        #[command(subcommand)]
        command: Option<HookCommands>,
    },
    /// Run history: record, list, show, count, compare, label, export.
    Runs {
        #[arg(long, default_value = "main")]
        head: String,
        #[command(subcommand)]
        command: RunsCommands,
    },
    /// Save a folder or a server URL as the default store; without one, print
    /// the store commands use and what named it.
    Use {
        #[arg(conflicts_with = "clear")]
        store: Option<String>,
        /// Forget the saved default.
        #[arg(long)]
        clear: bool,
    },
}

#[derive(Debug, Subcommand)]
enum HookCommands {
    /// Add the hook to a Claude Code settings file.
    Install {
        #[arg(long, default_value = ".claude/settings.local.json")]
        settings: PathBuf,
    },
    /// Import Claude Code session files as runs: one `.jsonl` file, or those
    /// directly inside a folder.
    Import { path: PathBuf },
}

#[derive(Debug, Subcommand)]
enum RunsCommands {
    /// Record a run from JSON (the fields of `POST /v1/runs`); `-` reads stdin.
    Put {
        #[arg(long)]
        file: PathBuf,
    },
    /// List runs, newest first. Filters: `--where key=value`, e.g.
    /// `status=error`, `tool=search`, `agent=…`, `flag=repeated_call`, `from=<unix>`.
    List {
        #[arg(long = "where")]
        filters: Vec<String>,
    },
    /// One run with its content, or every run of a trace in order.
    Show {
        #[arg(long, conflicts_with = "trace")]
        run: Option<String>,
        #[arg(long)]
        trace: Option<String>,
    },
    /// Totals and counts per `--group-by` (tool, error, agent, model, flag, ...).
    Stats {
        #[arg(long)]
        group_by: Option<String>,
        #[arg(long = "where")]
        filters: Vec<String>,
    },
    /// What differs between two runs.
    Diff { a: String, b: String },
    /// Put a label on a run, e.g. `resolved` or `wrong_answer`.
    Label { run: String, label: String },
    /// Matching runs as JSON lines, oldest first.
    Export {
        #[arg(long = "where")]
        filters: Vec<String>,
        /// Include each run's text, not only its hashes.
        #[arg(long)]
        content: bool,
        #[arg(long)]
        out: PathBuf,
    },
    /// Fix the matching runs as a named dataset; without `--name`, list
    /// datasets or show one.
    Dataset {
        #[arg(long)]
        name: Option<String>,
        #[arg(long, conflicts_with = "name")]
        show: Option<String>,
        #[arg(long = "where")]
        filters: Vec<String>,
    },
    /// A run as a test case: inputs, recorded tool answers, recorded output.
    Fixture { run: String },
    /// Store a lesson drawn from runs as a searchable document of type `lesson`.
    Lesson {
        #[arg(long)]
        text: String,
        #[arg(long = "run", required = true)]
        runs: Vec<String>,
    },
    /// A trace as one HTML file that `neleus-verify --report` checks offline.
    Report {
        #[arg(long)]
        trace: String,
        #[arg(long)]
        out: PathBuf,
        /// Leave out all prompts, tool data and outputs.
        #[arg(long)]
        no_content: bool,
        /// Leave out one piece of content, by hash. Repeatable.
        #[arg(long)]
        withhold: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum AuditCommands {
    /// List retrieval audit records (QueryManifests) on a head.
    Log {
        #[arg(long)]
        head: String,
        /// Unix seconds, inclusive. Defaults to the full history.
        #[arg(long, default_value_t = 0)]
        from: u64,
        #[arg(long, default_value_t = u64::MAX)]
        to: u64,
    },
    /// Export a self-contained, optionally signed audit bundle.
    Export {
        #[arg(long)]
        head: String,
        #[arg(long, default_value_t = 0)]
        from: u64,
        #[arg(long, default_value_t = u64::MAX)]
        to: u64,
        /// Output file (convention: .nelaudit).
        #[arg(long)]
        out: PathBuf,
        /// ML-DSA-65 seed file; signs the bundle footer.
        #[arg(long)]
        sign_key: Option<PathBuf>,
        /// Checkpoint hash an auditor retained; adds a consistency proof to it.
        #[arg(long)]
        anchor: Option<String>,
    },
    /// Rebuild the index from scratch and re-run recorded searches; reports
    /// any record whose hits or scores differ.
    Replay {
        #[arg(long)]
        head: String,
        /// One record; every record on the head when omitted.
        #[arg(long)]
        record: Option<String>,
    },
    /// Verify a bundle offline (same checks as the neleus-verify binary).
    Verify {
        input: PathBuf,
        #[arg(long)]
        public_key: Option<String>,
        #[arg(long)]
        require_signature: bool,
        /// Retained checkpoint hash the bundle's log must extend.
        #[arg(long)]
        anchor: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum AuthCommands {
    /// Mint an API key. The token is printed ONCE and never stored.
    AddKey {
        #[arg(long)]
        id: String,
        /// reader | writer | admin
        #[arg(long)]
        role: String,
        /// Pin the key to a tenant (hard partition under '<tenant>/').
        #[arg(long)]
        tenant: Option<String>,
        /// Client ML-DSA-65 public key (hex); every search by this key must
        /// then be signed by that client.
        #[arg(long)]
        client_key: Option<String>,
    },
    RemoveKey {
        #[arg(long)]
        id: String,
    },
    ListKeys,
}

#[derive(Debug, Subcommand)]
enum PolicyCommands {
    /// Print the current policy set.
    List,
    /// Replace the whole policy set from a JSON file (policy-as-code apply).
    Set {
        /// Path to a JSON file: {"policies":[{"id":...,"rule":{...},"mode":...}]}
        file: PathBuf,
    },
    /// Remove one policy by id.
    Rm {
        #[arg(long)]
        id: String,
    },
    /// Evaluate every enabled policy against live state.
    Eval {
        /// Restrict to a single head.
        #[arg(long)]
        head: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum EventsCommands {
    /// List recorded events (optionally only those after a sequence number).
    List {
        #[arg(long)]
        since: Option<u64>,
    },
    /// Verify the event chain is intact (tamper-evident).
    Verify,
}

#[derive(Debug, Subcommand)]
enum ErasureCommands {
    /// Shred a subject's content; keeps the signed commitment chain.
    Request {
        #[arg(long)]
        subject: String,
        /// request | ttl | account-closure.
        #[arg(long, default_value = "request")]
        reason: String,
        /// ML-DSA-65 seed file to authorize the erasure record.
        #[arg(long)]
        sign_key: Option<PathBuf>,
    },
    /// List recorded erasure records.
    List,
    /// Verify every erasure record against a public key; an unsigned one fails.
    Verify {
        #[arg(long)]
        public_key: String,
    },
    /// Accept only erasures signed by this public key from now on.
    SetKey {
        #[arg(long)]
        public_key: String,
    },
}

#[derive(Debug, Subcommand)]
enum KeyCommands {
    /// Generate an ML-DSA-65 keypair: the seed at `--out`, the public key hex
    /// at `<out>.pub`.
    Generate {
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum CheckpointCommands {
    /// Append a checkpoint for the head's current commit.
    New {
        #[arg(long)]
        head: String,
        /// Sign the checkpoint with this ML-DSA-65 seed file.
        #[arg(long)]
        sign_key: Option<PathBuf>,
    },
    /// Verify the full checkpoint chain back to genesis.
    Verify {
        #[arg(long)]
        head: String,
        /// Verify signatures against this hex public key.
        #[arg(long)]
        public_key: Option<String>,
        /// Fail on any unsigned checkpoint.
        #[arg(long)]
        require_signatures: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SessionCommands {
    Append {
        #[arg(long)]
        head: String,
        #[arg(long)]
        session_id: String,
        /// user | assistant | tool | summary | ...
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        content: Option<String>,
        #[arg(long)]
        content_file: Option<PathBuf>,
        /// Expire this turn after N seconds.
        #[arg(long)]
        ttl_secs: Option<u64>,
    },
    List {
        #[arg(long)]
        head: String,
        #[arg(long)]
        session_id: String,
        /// Include expired records (replay view).
        #[arg(long)]
        include_expired: bool,
    },
    /// Physically remove expired session records and compact.
    Gc {
        #[arg(long)]
        head: String,
    },
}

#[derive(Debug, Subcommand)]
enum DbCommands {
    Init {
        path: PathBuf,
        /// Create a replica of this `serve` peer or `s3://bucket/key` pack
        /// (adopts its boundary key).
        #[arg(long)]
        replica_of: Option<String>,
        /// Env var holding the bearer token for `--replica-of`.
        #[arg(long, default_value = "NELEUS_DB_TOKEN")]
        token_env: String,
    },
    /// Re-encrypt all blobs and objects with a new password.
    /// The new password is read from the environment variable given by --new-password-env.
    /// The current password must still be set in NELEUS_DB_ENCRYPTION_PASSWORD.
    Reencrypt {
        #[arg(long, default_value = "NELEUS_DB_NEW_ENCRYPTION_PASSWORD")]
        new_password_env: String,
    },
    /// Export the database (--db) into a single self-contained pack file.
    /// Cold copy: quiesce writers (or open the DB once) before packing.
    Pack {
        /// Destination pack file.
        out: PathBuf,
        /// zstd-compress the pack stream (smaller for plaintext databases).
        #[arg(long)]
        compress: bool,
    },
    /// Restore a database directory (--db) from a pack file.
    Unpack {
        /// Source pack file.
        input: PathBuf,
        /// Overwrite the target directory if it already exists.
        #[arg(long)]
        force: bool,
        /// Check the pack's integrity and structure without writing anything.
        #[arg(long)]
        verify_only: bool,
    },
    /// Merge each store's pack files into one, keeping one copy of every
    /// object. Crash-safe: the merged pack is on disk before any is removed.
    Repack,
    /// List the internal pack files under blobs/ and objects/.
    Packs,
    /// Report pack files whose index cannot be read. Dry-run by default: pass
    /// --apply to rebuild each from the objects still whole in it.
    Repair {
        /// Rebuild the damaged packs (default: report only).
        #[arg(long)]
        apply: bool,
    },
    /// Reclaim objects unreachable from any ref. Dry-run by default — pass
    /// --prune to actually delete.
    Gc {
        /// Delete unreachable objects (default: report only).
        #[arg(long)]
        prune: bool,
        /// Protect objects modified within this many seconds of the run start;
        /// at least 600 with --prune.
        #[arg(long, default_value_t = 3600)]
        grace_secs: u64,
    },
    /// Pull missing objects + fast-forward refs from a remote `serve` peer
    /// or an S3 pack.
    Pull {
        /// Remote base URL, e.g. http://127.0.0.1:7117, or s3://bucket/key
        #[arg(long)]
        remote: String,
        /// Env var holding the bearer token (admin key on the remote).
        #[arg(long, default_value = "NELEUS_DB_TOKEN")]
        token_env: String,
    },
    /// Push this database to a remote `serve` peer or an S3 pack
    /// (fast-forward only).
    Push {
        /// Remote base URL, e.g. http://127.0.0.1:7117, or s3://bucket/key
        #[arg(long)]
        remote: String,
        /// Env var holding the bearer token (admin key on the remote).
        #[arg(long, default_value = "NELEUS_DB_TOKEN")]
        token_env: String,
    },
    /// Print the durability mode, or save one: full, barrier or os. A saved
    /// mode applies from the next open.
    Durability { mode: Option<String> },
}

#[derive(Debug, Subcommand)]
enum BlobCommands {
    Put {
        file: PathBuf,
        /// Head whose namespace salts the blob id.
        #[arg(long, default_value = "main")]
        head: String,
    },
    Get {
        hash: String,
        out_file: PathBuf,
    },
}

// PutRun carries many optional string fields; boxing here adds complexity with no runtime
// benefit since ManifestCommands is instantiated exactly once per CLI invocation.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
enum ManifestCommands {
    PutDoc {
        /// Head whose namespace salts the chunk ids.
        #[arg(long, default_value = "main")]
        head: String,
        #[arg(long)]
        source: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        chunk_size: usize,
        #[arg(long, default_value_t = 0)]
        overlap: usize,
        /// Tenant stamp applied to every chunk.
        #[arg(long)]
        tenant: Option<String>,
        #[arg(long)]
        doc_type: Option<String>,
        #[arg(long)]
        language: Option<String>,
        /// Unix seconds the chunks become retrievable.
        #[arg(long)]
        valid_from: Option<u64>,
        /// Unix seconds the chunks stop being retrievable.
        #[arg(long)]
        valid_to: Option<u64>,
        /// Unix seconds the chunks expire.
        #[arg(long)]
        expires_at: Option<u64>,
        /// ACL tag required to retrieve these chunks; may be repeated.
        #[arg(long = "acl")]
        acl: Vec<String>,
    },
    PutRun {
        /// Head whose namespace salts the blob ids.
        #[arg(long, default_value = "main")]
        head: String,
        #[arg(long)]
        model: String,
        #[arg(long)]
        prompt_file: PathBuf,
        #[arg(long = "io-hashes")]
        io_hashes: Vec<String>,
        /// AI provider name, e.g. `anthropic` or `openai`.
        #[arg(long)]
        provider: Option<String>,
        /// File containing the system prompt bytes.
        #[arg(long)]
        system_prompt_file: Option<PathBuf>,
        /// JSON file with model sampling parameters, e.g. `{"temperature": 0.2}`.
        #[arg(long)]
        params_json: Option<PathBuf>,
        /// Individual model parameter as `key=value`; may be repeated.
        /// Numbers and booleans are type-inferred; anything else is stored as a string.
        #[arg(long = "param")]
        params: Vec<String>,
        /// Hash of a chunk blob retrieved from the knowledge base for this run; may be repeated.
        #[arg(long = "retrieved-chunk")]
        retrieved_chunks: Vec<String>,
        /// Hash of a retrieval record this run consumed; may be repeated.
        #[arg(long = "retrieval")]
        retrievals: Vec<String>,
        /// SDK version string, e.g. `anthropic-python/0.40.0`.
        #[arg(long)]
        sdk_version: Option<String>,
        /// Logical agent name or version, e.g. `policy-reviewer-v1`.
        #[arg(long)]
        agent_id: Option<String>,
        /// Unix timestamp for run start; defaults to the time of this call.
        #[arg(long)]
        started_at: Option<u64>,
        /// Unix timestamp for run end; defaults to the time of this call.
        #[arg(long)]
        ended_at: Option<u64>,
    },
}

#[derive(Debug, Subcommand)]
enum StateCommands {
    Set {
        head: String,
        key: String,
        value_file: PathBuf,
        #[arg(long, default_value = "utf8")]
        key_encoding: KeyEncoding,
    },
    Get {
        head: String,
        key: String,
        #[arg(long, default_value = "utf8")]
        key_encoding: KeyEncoding,
        #[arg(long)]
        out_file: Option<PathBuf>,
    },
    Del {
        head: String,
        key: String,
        #[arg(long, default_value = "utf8")]
        key_encoding: KeyEncoding,
    },
    Compact {
        head: String,
    },
    /// Apply multiple key-value writes in one segment from a JSON file.
    /// The file must be a JSON array: [{"key": "<utf8>", "value_base64": "<base64>"}]
    SetMany {
        head: String,
        entries_file: PathBuf,
    },
    /// Delete multiple keys in one new state version from a JSON file.
    /// The file must be a JSON array of UTF-8 key strings: ["key1", "key2"]
    DelMany {
        head: String,
        keys_file: PathBuf,
    },
}

#[derive(Debug, Clone, ValueEnum)]
enum KeyEncoding {
    Utf8,
    Hex,
    Base64,
}

#[derive(Debug, Subcommand)]
enum CommitCommands {
    New {
        #[arg(long)]
        head: String,
        #[arg(long)]
        author: String,
        #[arg(long)]
        message: String,
        #[arg(long = "manifest")]
        manifests: Vec<String>,
        /// Sign the commit with this ML-DSA-65 seed file.
        #[arg(long)]
        sign_key: Option<PathBuf>,
    },
    /// Verify a signed commit against an ML-DSA-65 public key.
    Verify {
        hash: String,
        #[arg(long)]
        public_key: String,
    },
}

#[derive(Debug, Subcommand)]
enum IndexCommands {
    Build {
        #[arg(long)]
        head: String,
    },
    Stats {
        #[arg(long)]
        head: String,
    },
}

#[derive(Debug, Subcommand)]
enum ObjectCommands {
    /// Inspect a raw object by hash, attempting to decode it as known types.
    Inspect { hash: String },
}

/// Metadata/temporal filter flags shared by every search mode.
#[derive(Debug, Clone, clap::Args)]
struct FilterArgs {
    /// Only chunks stamped with this tenant.
    #[arg(long)]
    tenant: Option<String>,
    #[arg(long)]
    doc_type: Option<String>,
    #[arg(long)]
    language: Option<String>,
    /// ACL tag the caller holds; may be repeated.
    #[arg(long = "acl")]
    acl: Vec<String>,
    /// Validity instant (unix seconds). Filters valid_from/valid_to/expires_at.
    #[arg(long)]
    valid_at: Option<u64>,
}

impl FilterArgs {
    fn into_filter(self) -> neleus_db::SearchFilter {
        neleus_db::SearchFilter {
            tenant: self.tenant,
            doc_type: self.doc_type,
            language: self.language,
            acl: self.acl,
            at: self.valid_at,
        }
    }
}

#[derive(Debug, Subcommand)]
enum SearchCommands {
    Semantic {
        /// Head the search is recorded on.
        #[arg(long)]
        head: String,
        /// Commit to search instead of the head tip (time-travel queries).
        #[arg(long)]
        at: Option<String>,
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        query_file: Option<PathBuf>,
        #[arg(long, default_value_t = 10)]
        top_k: usize,
        #[command(flatten)]
        filter: FilterArgs,
    },
    Vector {
        /// Head the search is recorded on.
        #[arg(long)]
        head: String,
        /// Commit to search instead of the head tip (time-travel queries).
        #[arg(long)]
        at: Option<String>,
        #[arg(long)]
        embedding_file: PathBuf,
        #[arg(long, default_value_t = 10)]
        top_k: usize,
        #[command(flatten)]
        filter: FilterArgs,
    },
    /// BM25 + vector fused with Reciprocal Rank Fusion.
    Hybrid {
        /// Head the search is recorded on.
        #[arg(long)]
        head: String,
        /// Commit to search instead of the head tip (time-travel queries).
        #[arg(long)]
        at: Option<String>,
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        query_file: Option<PathBuf>,
        #[arg(long)]
        embedding_file: Option<PathBuf>,
        #[arg(long, default_value_t = 10)]
        top_k: usize,
        #[command(flatten)]
        filter: FilterArgs,
    },
}

#[derive(Debug, Subcommand)]
enum ProofCommands {
    State {
        head: String,
        key: String,
        #[arg(long, default_value = "utf8")]
        key_encoding: KeyEncoding,
    },
    /// Prove a chunk was in the retrievable corpus at a commit.
    Chunk {
        /// Head name or commit hash the retrieval ran against.
        #[arg(long)]
        head: String,
        /// Chunk hash (from a search hit).
        #[arg(long)]
        chunk: String,
        /// Embed the chunk content in the bundle.
        #[arg(long)]
        include_content: bool,
        /// Anchor the proof in this head's latest checkpoint.
        #[arg(long)]
        anchor_head: Option<String>,
        /// Write the CBOR proof bundle here (default: stdout as base64 JSON).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify a chunk-proof bundle fully offline.
    VerifyChunk {
        /// CBOR proof bundle produced by `proof chunk --out`.
        input: PathBuf,
        /// Require the commit to be signed under this ML-DSA-65 public key (hex).
        #[arg(long)]
        public_key: Option<String>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let Cli {
        db,
        url,
        json: json_output,
        command,
    } = cli;
    let (db_path, server) = match &command {
        Commands::Use { .. } => (PathBuf::new(), None),
        _ => match locate(url.as_deref(), db.as_deref(), &command) {
            Ok(found) => found,
            // An observer: a failure here must not stop or steer the agent.
            Err(e) if matches!(command, Commands::Hook { command: None, .. }) => {
                eprintln!("neleus-db hook: {e:#}");
                return Ok(());
            }
            Err(e) => return Err(e),
        },
    };

    match command {
        Commands::Db { command } => match command {
            DbCommands::Init {
                path,
                replica_of,
                token_env,
            } => {
                match replica_of {
                    Some(remote) if remote.starts_with(neleus_db::s3::SCHEME) => {
                        neleus_db::s3::clone(&path, &remote, "aws")?;
                    }
                    Some(remote) => {
                        let token = std::env::var(&token_env).ok();
                        neleus_db::sync::clone(&path, &remote, token.as_deref())?;
                    }
                    None => Database::init(path.clone())?,
                }
                emit(
                    json_output,
                    serde_json::json!({"status": "ok", "path": path}),
                    "initialized",
                )?;
            }
            DbCommands::Reencrypt { new_password_env } => {
                let new_password = std::env::var(&new_password_env)
                    .map_err(|_| anyhow!("environment variable {new_password_env} is not set"))?;
                let db = Database::open(&db_path)?;
                let count = db.rotate_encryption_key(&new_password)?;
                emit(
                    json_output,
                    serde_json::json!({"status": "ok", "files_reencrypted": count}),
                    &format!("reencrypted {count} files"),
                )?;
            }
            DbCommands::Pack { out, compress } => {
                let stats = neleus_db::pack::pack(&db_path, &out, compress)?;
                emit(
                    json_output,
                    serde_json::json!({"status": "ok", "pack": out, "entries": stats.entries, "bytes": stats.bytes, "compressed": compress}),
                    &format!(
                        "packed {} files ({} bytes) -> {}",
                        stats.entries,
                        stats.bytes,
                        out.display()
                    ),
                )?;
            }
            DbCommands::Unpack {
                input,
                force,
                verify_only,
            } => {
                if verify_only {
                    let stats = neleus_db::pack::verify(&input)?;
                    emit(
                        json_output,
                        serde_json::json!({"status": "ok", "verified": input, "entries": stats.entries, "bytes": stats.bytes}),
                        &format!(
                            "verified {} ({} entries, {} stored bytes)",
                            input.display(),
                            stats.entries,
                            stats.bytes
                        ),
                    )?;
                } else {
                    let stats = neleus_db::pack::unpack(&input, &db_path, force)?;
                    emit(
                        json_output,
                        serde_json::json!({"status": "ok", "db": db_path, "entries": stats.entries, "bytes": stats.bytes}),
                        &format!(
                            "unpacked {} files ({} bytes) -> {}",
                            stats.entries,
                            stats.bytes,
                            db_path.display()
                        ),
                    )?;
                }
            }
            DbCommands::Repack => {
                let db = Database::open(&db_path)?;
                let s = db.repack()?;
                emit(
                    json_output,
                    serde_json::json!({
                        "status": "ok",
                        "packed_objects": s.packed_objects(),
                        "merged_packs": s.merged_packs(),
                        "pack_bytes": s.pack_bytes(),
                    }),
                    &format!(
                        "repacked {} objects ({} bytes) from {} packs",
                        s.packed_objects(),
                        s.pack_bytes(),
                        s.merged_packs()
                    ),
                )?;
            }
            DbCommands::Packs => {
                neleus_db::db::check_format(&db_path)?;
                let mut groups = serde_json::Map::new();
                let mut lines = Vec::new();
                for store in ["blobs", "objects"] {
                    let packs = neleus_db::packstore::list_packs(&db_path.join(store))?;
                    let list: Vec<_> = packs
                        .iter()
                        .map(|p| serde_json::json!({"id": p.id, "entries": p.entries, "bytes": p.bytes}))
                        .collect();
                    for p in &packs {
                        lines.push(format!(
                            "{store}/pack-{} {} objects ({} bytes)",
                            p.id, p.entries, p.bytes
                        ));
                    }
                    groups.insert(store.to_string(), serde_json::Value::Array(list));
                }
                let text = if lines.is_empty() {
                    "no pack files".to_string()
                } else {
                    lines.join("\n")
                };
                emit(
                    json_output,
                    serde_json::json!({"status": "ok", "packs": groups}),
                    &text,
                )?;
            }
            DbCommands::Repair { apply } => {
                let found = Database::repair(&db_path, apply)?;
                let list: Vec<_> = found
                    .iter()
                    .map(|d| {
                        serde_json::json!({
                            "pack": d.path.display().to_string(),
                            "reason": d.why,
                            "objects": d.kept,
                            "complete": d.complete,
                        })
                    })
                    .collect();
                let lines: Vec<String> = found
                    .iter()
                    .map(|d| {
                        format!(
                            "{}: {} {} objects{}",
                            d.why,
                            if apply { "kept" } else { "would keep" },
                            d.kept,
                            if d.complete {
                                ""
                            } else {
                                "; it is cut short, so any past the cut are gone"
                            }
                        )
                    })
                    .collect();
                let text = if lines.is_empty() {
                    "no damaged packs".to_string()
                } else {
                    lines.join("\n")
                };
                emit(
                    json_output,
                    serde_json::json!({"status": "ok", "applied": apply, "damaged": list}),
                    &text,
                )?;
            }
            DbCommands::Gc { prune, grace_secs } => {
                let engine = neleus_db::engine::Engine::open(&db_path)?;
                let grace = std::time::Duration::from_secs(grace_secs);
                let stats = neleus_db::gc::gc(engine.db(), prune, grace)?;
                let (index_files, index_bytes) = engine.prune_index(prune, grace)?;
                let erased_stored = match (stats.erased_stored.len(), stats.pruned) {
                    (0, _) => String::new(),
                    (n, true) => format!(
                        "; removed {n} blobs an erasure took that a restore or a peer \
                         brought back (--json lists them)"
                    ),
                    (n, false) => format!(
                        "; {n} blobs an erasure took are stored again, brought back by a \
                         restore or a peer: --prune removes them (--json lists them)"
                    ),
                };
                emit(
                    json_output,
                    serde_json::json!({
                        "status": "ok",
                        "pruned": stats.pruned,
                        "reachable": stats.reachable,
                        "unreachable": stats.unreachable,
                        "reclaimed_bytes": stats.reclaimed_bytes,
                        "skipped_recent": stats.skipped_recent,
                        "index_files": index_files,
                        "index_bytes": index_bytes,
                        "erased_stored": stats.erased_stored.iter().map(|b| b.to_string()).collect::<Vec<_>>(),
                    }),
                    &format!(
                        "{} {} unreachable objects ({} bytes), {} reachable, {} protected by grace; \
                         {index_files} unused index files ({index_bytes} bytes){erased_stored}",
                        if stats.pruned {
                            "pruned"
                        } else {
                            "would prune"
                        },
                        stats.unreachable,
                        stats.reclaimed_bytes,
                        stats.reachable,
                        stats.skipped_recent
                    ),
                )?;
            }
            DbCommands::Pull { remote, token_env } => {
                let token = std::env::var(&token_env).ok();
                let db = Database::open(&db_path)?;
                let gate = |head: &str| enforce_cli_write(&db, "pack", head, false);
                let report = if remote.starts_with(neleus_db::s3::SCHEME) {
                    neleus_db::s3::pull(&db, &remote, "aws", &gate)?
                } else {
                    neleus_db::sync::pull(&db, &remote, token.as_deref(), &gate)?
                };
                emit(
                    json_output,
                    serde_json::json!({
                        "objects_added": report.objects_added,
                        "refs_updated": report.refs_updated,
                        "refs_skipped": report.refs_skipped,
                        "checkpoints_updated": report.checkpoints_updated,
                    }),
                    &format!(
                        "pulled {} objects, {} refs updated, {} skipped (diverged)",
                        report.objects_added,
                        report.refs_updated.len(),
                        report.refs_skipped.len()
                    ),
                )?;
            }
            DbCommands::Push { remote, token_env } => {
                let token = std::env::var(&token_env).ok();
                let db = Database::open(&db_path)?;
                if remote.starts_with(neleus_db::s3::SCHEME) {
                    neleus_db::s3::push(&db, &remote, "aws")?;
                    emit(
                        json_output,
                        serde_json::json!({"pushed": remote}),
                        &format!("pushed to {remote}"),
                    )?;
                } else {
                    let response = neleus_db::sync::push(&db, &remote, token.as_deref())?;
                    emit(
                        json_output,
                        serde_json::from_str(&response)
                            .unwrap_or_else(|_| serde_json::json!({"response": response})),
                        &response,
                    )?;
                }
            }
            DbCommands::Durability { mode } => {
                if let Some(mode) = &mode {
                    neleus_db::db::set_durability(&db_path, mode)?;
                }
                let mode = neleus_db::db::durability(&db_path)?;
                emit(json_output, serde_json::json!({"durability": mode}), &mode)?;
            }
        },
        Commands::Blob { command } => {
            let db = Database::open(&db_path)?;
            match command {
                BlobCommands::Put { file, head } => {
                    enforce_cli_write(&db, "blobs", &head, false)?;
                    let bytes = fs::read(file.clone())?;
                    let h = db.blob_store.for_head(&head).put(&bytes)?;
                    emit(
                        json_output,
                        serde_json::json!({"hash": h.to_string(), "bytes": bytes.len(), "file": file}),
                        &h.to_string(),
                    )?;
                }
                BlobCommands::Get { hash, out_file } => {
                    let h: Hash = hash.parse()?;
                    let bytes = db.blob_store.get(h)?;
                    fs::write(out_file.clone(), bytes)?;
                    emit(
                        json_output,
                        serde_json::json!({"hash": h.to_string(), "out_file": out_file}),
                        "ok",
                    )?;
                }
            }
        }
        Commands::Manifest { command } => {
            let db = Database::open(&db_path)?;
            match command {
                ManifestCommands::PutDoc {
                    head,
                    source,
                    file,
                    chunk_size,
                    overlap,
                    tenant,
                    doc_type,
                    language,
                    valid_from,
                    valid_to,
                    expires_at,
                    acl,
                } => {
                    enforce_cli_write(&db, "documents", &head, false)?;
                    let bytes = fs::read(file.clone())?;
                    let metadata = neleus_db::manifest::ChunkMetadata {
                        tenant,
                        doc_type,
                        language,
                        valid_from,
                        valid_to,
                        expires_at,
                        acl,
                        subject: None,
                    };
                    let h = db.stage_manifest(&head, || {
                        db.manifest_store.put_doc_manifest_from_bytes_with_metadata(
                            &db.blob_store.for_head(&head),
                            source,
                            &bytes,
                            ChunkingSpec {
                                method: "fixed".into(),
                                chunk_size,
                                overlap,
                            },
                            None,
                            Some(metadata),
                        )
                    })?;
                    emit(
                        json_output,
                        serde_json::json!({"manifest_hash": h.to_string(), "source_file": file}),
                        &h.to_string(),
                    )?;
                }
                ManifestCommands::PutRun {
                    head,
                    model,
                    prompt_file,
                    io_hashes,
                    provider,
                    system_prompt_file,
                    params_json,
                    params,
                    retrieved_chunks,
                    retrievals,
                    sdk_version,
                    agent_id,
                    started_at,
                    ended_at,
                } => {
                    let (inputs, outputs) = parse_io_hashes(&io_hashes)?;
                    let retrieved_chunk_hashes = retrieved_chunks
                        .iter()
                        .map(|s| s.parse::<Hash>())
                        .collect::<Result<Vec<_>, _>>()?;
                    let has_provenance = provider.is_some()
                        || !inputs.is_empty()
                        || !retrieved_chunk_hashes.is_empty();
                    enforce_cli_write(&db, "runs", &head, has_provenance)?;
                    let retrievals = retrievals
                        .iter()
                        .map(|s| s.parse::<Hash>())
                        .collect::<Result<Vec<_>, _>>()?;
                    neleus_db::audit::check_retrievals(&db, &head, &retrievals)?;
                    let blobs = db.blob_store.for_head(&head);
                    let prompt = blobs.put(&fs::read(prompt_file.clone())?)?;

                    let system_prompt = system_prompt_file
                        .map(|p| blobs.put(&fs::read(p)?))
                        .transpose()?;

                    let model_parameters =
                        build_model_parameters_blob(&blobs, params_json, &params)?;

                    let now = now_unix()?;
                    let run = RunManifest {
                        schema_version: MANIFEST_SCHEMA_VERSION,
                        model,
                        prompt,
                        tool_calls: vec![],
                        inputs,
                        outputs,
                        started_at: started_at.unwrap_or(now),
                        ended_at: match ended_at {
                            Some(t) => t,
                            None => now_unix()?,
                        },
                        provider,
                        system_prompt,
                        model_parameters,
                        retrieved_chunks: retrieved_chunk_hashes,
                        retrievals,
                        sdk_version,
                        agent_id,
                        trace_id: None,
                        parent_span: None,
                        delegated_from: None,
                        subject: None,
                        kind: None,
                        error: None,
                        usage: None,
                        duration_ms: None,
                        tools: None,
                        origin: None,
                        raw: None,
                    };
                    let h = db.stage_manifest(&head, || db.manifest_store.put_manifest(&run))?;
                    emit(
                        json_output,
                        serde_json::json!({"manifest_hash": h.to_string(), "prompt_file": prompt_file}),
                        &h.to_string(),
                    )?;
                }
            }
        }
        Commands::State { command } => {
            let db = Database::open(&db_path)?;
            match command {
                StateCommands::Set {
                    head,
                    key,
                    value_file,
                    key_encoding,
                } => {
                    let key_bytes = decode_key(&key, &key_encoding)?;
                    let value = fs::read(value_file.clone())?;
                    enforce_cli_write(&db, "state", &head, false)?;
                    let new_root = db.state_set_at_head(&head, &key_bytes, &value)?;
                    emit(
                        json_output,
                        serde_json::json!({"state_root": new_root.to_string(), "head": head}),
                        &new_root.to_string(),
                    )?;
                }
                StateCommands::Get {
                    head,
                    key,
                    key_encoding,
                    out_file,
                } => {
                    let key_bytes = decode_key(&key, &key_encoding)?;
                    let root = resolve_state_root(&db, &head)?;
                    match db.state_store.get(root, &key_bytes)? {
                        Some(value) => {
                            if let Some(path) = out_file.clone() {
                                fs::write(path.clone(), &value)?;
                                emit(
                                    json_output,
                                    serde_json::json!({
                                        "state_root": root.to_string(),
                                        "head": head,
                                        "key_base64": BASE64.encode(&key_bytes),
                                        "out_file": path,
                                        "bytes": value.len()
                                    }),
                                    "ok",
                                )?;
                            } else if json_output {
                                emit(
                                    json_output,
                                    serde_json::json!({
                                        "state_root": root.to_string(),
                                        "head": head,
                                        "key_base64": BASE64.encode(&key_bytes),
                                        "value_base64": BASE64.encode(&value)
                                    }),
                                    "",
                                )?;
                            } else {
                                match String::from_utf8(value.clone()) {
                                    Ok(s) => println!("{s}"),
                                    Err(_) => println!("0x{}", to_hex(&value)),
                                }
                            }
                        }
                        None => return Err(anyhow!("key not found")),
                    }
                }
                StateCommands::Del {
                    head,
                    key,
                    key_encoding,
                } => {
                    enforce_cli_write(&db, "state", &head, false)?;
                    let key_bytes = decode_key(&key, &key_encoding)?;
                    let new_root = db.state_del_at_head(&head, &key_bytes)?;
                    emit(
                        json_output,
                        serde_json::json!({"state_root": new_root.to_string(), "head": head}),
                        &new_root.to_string(),
                    )?;
                }
                StateCommands::Compact { head } => {
                    enforce_cli_write(&db, "state", &head, false)?;
                    let compacted = db.state_compact_at_head(&head)?;
                    emit(
                        json_output,
                        serde_json::json!({"state_root": compacted.to_string(), "head": head}),
                        &compacted.to_string(),
                    )?;
                }
                StateCommands::SetMany { head, entries_file } => {
                    #[derive(serde::Deserialize)]
                    struct Entry {
                        key: String,
                        value_base64: String,
                    }
                    let raw = fs::read(entries_file)?;
                    let entries: Vec<Entry> = serde_json::from_slice(&raw)?;
                    let decoded: Vec<(Vec<u8>, Vec<u8>)> = entries
                        .iter()
                        .map(|e| {
                            let v = BASE64.decode(e.value_base64.as_bytes())?;
                            Ok((e.key.as_bytes().to_vec(), v))
                        })
                        .collect::<Result<_>>()?;
                    let pairs: Vec<(&[u8], &[u8])> = decoded
                        .iter()
                        .map(|(k, v)| (k.as_slice(), v.as_slice()))
                        .collect();
                    enforce_cli_write(&db, "state", &head, false)?;
                    let new_root = db.state_set_many_at_head(&head, &pairs)?;
                    emit(
                        json_output,
                        serde_json::json!({"state_root": new_root.to_string(), "head": head, "count": pairs.len()}),
                        &new_root.to_string(),
                    )?;
                }
                StateCommands::DelMany { head, keys_file } => {
                    let raw = fs::read(keys_file)?;
                    let key_strs: Vec<String> = serde_json::from_slice(&raw)?;
                    let key_bytes: Vec<Vec<u8>> =
                        key_strs.iter().map(|s| s.as_bytes().to_vec()).collect();
                    let keys: Vec<&[u8]> = key_bytes.iter().map(|k| k.as_slice()).collect();
                    enforce_cli_write(&db, "state", &head, false)?;
                    let new_root = db.state_del_many_at_head(&head, &keys)?;
                    emit(
                        json_output,
                        serde_json::json!({"state_root": new_root.to_string(), "head": head, "count": keys.len()}),
                        &new_root.to_string(),
                    )?;
                }
            }
        }
        Commands::Commit { command } => {
            let db = Database::open(&db_path)?;
            match command {
                CommitCommands::New {
                    head,
                    author,
                    message,
                    manifests,
                    sign_key,
                } => {
                    let manifest_hashes = manifests
                        .into_iter()
                        .map(|m| m.parse::<Hash>())
                        .collect::<Result<Vec<_>, _>>()?;
                    enforce_cli_write(&db, "commits", &head, false)?;
                    let commit_hash = match sign_key {
                        None => {
                            db.create_commit_at_head(&head, &author, &message, manifest_hashes)?
                        }
                        Some(key_path) => {
                            let mut db = db.clone();
                            db.commit_store.set_signer(std::sync::Arc::new(
                                neleus_db::signing::MlDsaSigner::from_seed_file(&key_path)?,
                            ));
                            db.create_commit_at_head(&head, &author, &message, manifest_hashes)?
                        }
                    };
                    // Index eagerly so the next query is warm.
                    let engine = neleus_db::Engine::new(db);
                    engine.ensure_indexed(commit_hash)?;
                    emit(
                        json_output,
                        serde_json::json!({"commit_hash": commit_hash.to_string(), "head": head}),
                        &commit_hash.to_string(),
                    )?;
                }
                CommitCommands::Verify { hash, public_key } => {
                    let h: Hash = hash.parse()?;
                    let verifier = neleus_db::signing::MlDsaVerifier::from_public_hex(&public_key)?;
                    db.commit_store.verify_commit_with(h, &verifier)?;
                    emit(
                        json_output,
                        serde_json::json!({"commit": h.to_string(), "verified": true}),
                        "signature valid",
                    )?;
                }
            }
        }
        Commands::Index { command } => {
            let engine = neleus_db::Engine::open(&db_path)?;
            match command {
                IndexCommands::Build { head } => {
                    let commit = engine.resolve_commit(&head)?;
                    engine.ensure_indexed(commit)?;
                    emit(
                        json_output,
                        serde_json::json!({"head": head, "commit": commit.to_string(), "indexed": true}),
                        &format!("indexed {commit}"),
                    )?;
                }
                IndexCommands::Stats { head } => {
                    let commit = engine.resolve_commit(&head)?;
                    let stats = engine.index_stats(commit)?;
                    emit(
                        json_output,
                        serde_json::json!({
                            "head": head,
                            "commit": commit.to_string(),
                            "segments": stats.segments,
                            "chunks": stats.chunks,
                            "chunks_with_embeddings": stats.chunks_with_embeddings,
                            "unique_terms": stats.unique_terms,
                            "vector_dim": stats.vector_dim,
                            "hnsw_segments": stats.hnsw_segments,
                        }),
                        &format!(
                            "segments={} chunks={} terms={} embeddings={} vector_dim={:?} hnsw={}",
                            stats.segments,
                            stats.chunks,
                            stats.unique_terms,
                            stats.chunks_with_embeddings,
                            stats.vector_dim,
                            stats.hnsw_segments,
                        ),
                    )?;
                }
            }
        }
        Commands::Search { command } => {
            let engine = neleus_db::Engine::open(&db_path)?;
            match command {
                SearchCommands::Semantic {
                    head,
                    at,
                    query,
                    query_file,
                    top_k,
                    filter,
                } => {
                    enforce_cli_write(engine.db(), "search", &head, false)?;
                    let q = resolve_query_text(query, query_file)?;
                    let found = engine.search(
                        &head,
                        parse_at(&head, at.as_deref())?,
                        neleus_db::SearchQuery::Semantic(&q),
                        top_k,
                        &filter.into_filter(),
                        Some("cli"),
                    )?;
                    emit_hits(json_output, "semantic", &head, &found)?;
                }
                SearchCommands::Vector {
                    head,
                    at,
                    embedding_file,
                    top_k,
                    filter,
                } => {
                    enforce_cli_write(engine.db(), "search", &head, false)?;
                    let bytes = fs::read(embedding_file)?;
                    let query_vec = neleus_db::engine::parse_embedding(&bytes)?;
                    let found = engine.search(
                        &head,
                        parse_at(&head, at.as_deref())?,
                        neleus_db::SearchQuery::Vector(&query_vec),
                        top_k,
                        &filter.into_filter(),
                        Some("cli"),
                    )?;
                    emit_hits(json_output, "vector", &head, &found)?;
                }
                SearchCommands::Hybrid {
                    head,
                    at,
                    query,
                    query_file,
                    embedding_file,
                    top_k,
                    filter,
                } => {
                    enforce_cli_write(engine.db(), "search", &head, false)?;
                    let q = match (&query, &query_file) {
                        (None, None) => None,
                        _ => Some(resolve_query_text(query, query_file)?),
                    };
                    let embedding = embedding_file
                        .map(|p| -> Result<Vec<f32>> {
                            neleus_db::engine::parse_embedding(&fs::read(p)?)
                        })
                        .transpose()?;
                    let found = engine.search(
                        &head,
                        parse_at(&head, at.as_deref())?,
                        neleus_db::SearchQuery::Hybrid {
                            text: q.as_deref(),
                            embedding: embedding.as_deref(),
                        },
                        top_k,
                        &filter.into_filter(),
                        Some("cli"),
                    )?;
                    emit_hits(json_output, "hybrid", &head, &found)?;
                }
            }
        }
        Commands::Log { head } => {
            let db = Database::open(&db_path)?;
            let mut cursor = resolve_head_commit(&db, &head)?;
            let mut commits = Vec::new();

            loop {
                let commit = db.commit_store.get_commit(cursor)?;
                commits.push((cursor, commit.clone()));
                if let Some(parent) = commit.parents.first().copied() {
                    cursor = parent;
                } else {
                    break;
                }
            }

            if json_output {
                let json = commits
                    .iter()
                    .map(|(hash, c)| {
                        serde_json::json!({
                            "hash": hash.to_string(),
                            "author": c.author,
                            "timestamp": c.timestamp,
                            "state_root": c.state_root.to_string(),
                            "message": c.message,
                            "parents": c.parents.iter().map(|h| h.to_string()).collect::<Vec<_>>()
                        })
                    })
                    .collect::<Vec<_>>();
                println!("{}", serde_json::to_string_pretty(&json)?);
            } else {
                for (hash, commit) in commits {
                    println!("commit {hash}");
                    println!("author {}", commit.author);
                    println!("timestamp {}", commit.timestamp);
                    println!("state_root {}", commit.state_root);
                    println!("message {}", commit.message);
                    println!();
                }
            }
        }
        Commands::Proof { command } => match command {
            ProofCommands::State {
                head,
                key,
                key_encoding,
            } => {
                let db = Database::open(&db_path)?;
                let key_bytes = decode_key(&key, &key_encoding)?;
                let root = resolve_state_root(&db, &head)?;
                let proof = db.state_store.proof(root, &key_bytes)?;
                let verified = db.state_store.verify_proof(root, &key_bytes, &proof);
                let out = serde_json::json!({
                    "root_hash": root.to_string(),
                    "key": BASE64.encode(&key_bytes),
                    "proof": proof,
                    "verified": verified,
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            }
            ProofCommands::Chunk {
                head,
                chunk,
                include_content,
                anchor_head,
                out,
            } => {
                let engine = neleus_db::Engine::open(&db_path)?;
                let commit = engine.resolve_commit(&head)?;
                let chunk_hash: Hash = chunk.parse()?;
                let proof = match anchor_head {
                    Some(h) => engine.prove_anchored(&h, commit, chunk_hash, include_content)?,
                    None => engine.prove(commit, chunk_hash, include_content)?,
                };
                let bytes = neleus_db::canonical::to_cbor(&proof)?;
                match out {
                    Some(path) => {
                        fs::write(&path, &bytes)?;
                        emit(
                            json_output,
                            serde_json::json!({
                                "proof": path,
                                "commit": commit.to_string(),
                                "chunk": chunk_hash.to_string(),
                                "bytes": bytes.len(),
                            }),
                            &format!("wrote {} byte proof to {}", bytes.len(), path.display()),
                        )?;
                    }
                    None => {
                        println!(
                            "{}",
                            serde_json::json!({
                                "commit": commit.to_string(),
                                "chunk": chunk_hash.to_string(),
                                "proof_cbor": BASE64.encode(&bytes),
                            })
                        );
                    }
                }
            }
            ProofCommands::VerifyChunk { input, public_key } => {
                let bytes = fs::read(&input)?;
                let proof: neleus_db::ChunkProof = from_cbor(&bytes)?;
                let verifier = public_key
                    .as_deref()
                    .map(neleus_db::signing::MlDsaVerifier::from_public_hex)
                    .transpose()?;
                match neleus_db::retrieval_proof::verify_chunk_proof_with(&proof, verifier.as_ref())
                {
                    Ok(kind) => emit(
                        json_output,
                        serde_json::json!({
                            "valid": true,
                            "anchor": kind,
                            "checkpoint": proof.anchor_checkpoint().map(|h| h.to_string()),
                            "commit": proof.commit.to_string(),
                            "chunk": proof.chunk_hash.to_string(),
                        }),
                        &format!(
                            "VALID: chunk {} was reachable from commit {} (via a {} manifest){}",
                            proof.chunk_hash,
                            proof.commit,
                            kind,
                            match proof.anchor_checkpoint() {
                                Some(c) => format!("; commit is in checkpoint {c}'s log"),
                                None => String::new(),
                            }
                        ),
                    )?,
                    Err(e) => {
                        emit(
                            json_output,
                            serde_json::json!({"valid": false, "error": e.to_string()}),
                            &format!("INVALID: {e}"),
                        )?;
                        std::process::exit(1);
                    }
                }
            }
        },
        Commands::Serve {
            addr,
            allow_remote,
            tls_cert,
            tls_key,
            tls_proxy,
            no_auth,
            cors_origin,
            open,
            no_bootstrap,
            sign_key,
        } => {
            let engine = neleus_db::Engine::open(&db_path)?;
            let tls = tls_cert.zip(tls_key);
            let (http, neleus) = match tls {
                Some(_) => ("https", "neleuss"),
                None => ("http", "neleus"),
            };
            let handle = neleus_db::server::start(
                engine,
                neleus_db::server::ServerConfig {
                    addr,
                    allow_remote,
                    no_auth,
                    cors_origin,
                    bootstrap: !no_bootstrap,
                    audit_signing_key: sign_key.clone(),
                    tls,
                    tls_proxy,
                },
            )?;
            let url = format!("{http}://{}/", handle.addr);
            eprintln!(
                "neleus-db {} — ready (Ctrl-C to stop)",
                env!("CARGO_PKG_VERSION")
            );
            eprintln!();
            eprintln!("  Console             {url}");
            match &handle.bootstrap_token {
                Some(tok) => {
                    eprintln!("  Connection string   {neleus}://{tok}@{}", handle.addr);
                    eprintln!();
                    eprintln!(
                        "  Paste it into any SDK, e.g.  neleus.connect(\"{neleus}://…\")  /  export NELEUS_URL=…"
                    );
                    eprintln!(
                        "  This loopback token is admin and resets on restart. For apps/CI mint a"
                    );
                    eprintln!("  durable key:  neleus-db auth add-key --id app --role writer");
                }
                None => {
                    eprintln!("  Connection string   {neleus}://<token>@{}", handle.addr);
                    eprintln!(
                        "  Use an API key:     neleus-db auth add-key --id app --role writer"
                    );
                }
            }
            eprintln!();
            if let (Some(_), Some(key)) = (&handle.audit_public_key, &sign_key) {
                let pub_path = neleus_db::signing::public_key_path(key);
                eprintln!("  Audit exports       signed (ML-DSA-65)");
                eprintln!(
                    "  Verify them with    neleus-verify <bundle> --public-key \"$(cat {})\" \\",
                    pub_path.display()
                );
                eprintln!("                        --require-signature");
            } else {
                eprintln!(
                    "  Audit exports       UNSIGNED: integrity footer only, which anyone editing"
                );
                eprintln!(
                    "                      the bundle can recompute. Pass --sign-key <seed> to sign."
                );
            }
            if open && let Err(e) = open_browser(&url) {
                eprintln!("  could not open browser: {e}");
            }
            // Foreground server: park until killed.
            loop {
                std::thread::park();
            }
        }
        Commands::Auth { command } => match command {
            AuthCommands::AddKey {
                id,
                role,
                tenant,
                client_key,
            } => {
                let role: neleus_db::auth::Role = role.parse()?;
                if let Some(pk) = &client_key {
                    neleus_db::signing::MlDsaVerifier::from_public_hex(pk)?;
                }
                let token = neleus_db::auth::add_key(&db_path, &id, role, tenant.as_deref())?;
                if let Some(pk) = &client_key {
                    neleus_db::auth::set_client_key(&db_path, &id, pk)?;
                }
                emit(
                    json_output,
                    serde_json::json!({"id": id, "token": token, "role": format!("{role:?}"), "tenant": tenant}),
                    &format!("token (shown once, store it now): {token}"),
                )?;
            }
            AuthCommands::RemoveKey { id } => {
                let removed = neleus_db::auth::remove_key(&db_path, &id)?;
                emit(
                    json_output,
                    serde_json::json!({"id": id, "removed": removed}),
                    if removed { "removed" } else { "no such key" },
                )?;
            }
            AuthCommands::ListKeys => {
                let keys = neleus_db::auth::list_keys(&db_path)?;
                let rows: Vec<_> = keys
                    .iter()
                    .map(|(id, role, tenant)| {
                        serde_json::json!({"id": id, "role": format!("{role:?}"), "tenant": tenant})
                    })
                    .collect();
                let text = keys
                    .iter()
                    .map(|(id, role, tenant)| {
                        format!(
                            "{id} role={role:?} tenant={}",
                            tenant.as_deref().unwrap_or("-")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                emit(
                    json_output,
                    serde_json::json!({"keys": rows}),
                    if text.is_empty() { "no keys" } else { &text },
                )?;
            }
        },
        Commands::Policy { command } => match command {
            PolicyCommands::List => {
                let set = neleus_db::policy::load(&db_path)?;
                let text = if set.policies.is_empty() {
                    "no policies".to_string()
                } else {
                    set.policies
                        .iter()
                        .map(|p| {
                            format!(
                                "{:<20} {:<28} mode={:?} severity={:?} enabled={}",
                                p.id,
                                p.rule.id(),
                                p.mode,
                                p.severity,
                                p.enabled
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                emit(json_output, serde_json::to_value(&set)?, &text)?;
            }
            PolicyCommands::Set { file } => {
                let set: neleus_db::policy::PolicySet =
                    serde_json::from_slice(&fs::read(&file)?)
                        .map_err(|e| anyhow!("invalid policy json: {e}"))?;
                let stored = neleus_db::policy::store(&db_path, set)?;
                emit(
                    json_output,
                    serde_json::to_value(&stored)?,
                    &format!("applied {} polic(ies)", stored.policies.len()),
                )?;
            }
            PolicyCommands::Rm { id } => {
                let (_, removed) = neleus_db::policy::remove(&db_path, &id)?;
                emit(
                    json_output,
                    serde_json::json!({"id": id, "removed": removed}),
                    if removed { "removed" } else { "no such policy" },
                )?;
            }
            PolicyCommands::Eval { head } => {
                let engine = neleus_db::Engine::open(&db_path)?;
                let report = neleus_db::policy::evaluate(engine.db(), &engine, head.as_deref())?;
                let text = if report.statuses.is_empty() {
                    "no policies to evaluate".to_string()
                } else {
                    let mut lines: Vec<String> = report
                        .statuses
                        .iter()
                        .map(|s| {
                            format!(
                                "[{:?}] {:<20} {:<24} head={:<12} {}",
                                s.status, s.policy_id, s.rule, s.head, s.detail
                            )
                        })
                        .collect();
                    lines.push(format!(
                        "— {} pass / {} warn / {} fail",
                        report.pass, report.warn, report.fail
                    ));
                    lines.join("\n")
                };
                emit(json_output, serde_json::to_value(&report)?, &text)?;
            }
        },
        Commands::Events { command } => match command {
            EventsCommands::List { since } => {
                let events = match since {
                    Some(after) => neleus_db::events::read_since(&db_path, after)?,
                    None => neleus_db::events::read(&db_path)?,
                };
                let text = if events.is_empty() {
                    "no events".to_string()
                } else {
                    events
                        .iter()
                        .map(|e| format!("#{} {} {}", e.seq, e.kind, e.data))
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                emit(json_output, serde_json::json!({"events": events}), &text)?;
            }
            EventsCommands::Verify => {
                let count = neleus_db::events::verify(&db_path)?;
                emit(
                    json_output,
                    serde_json::json!({"verified": true, "events": count}),
                    &format!("chain intact: {count} event(s)"),
                )?;
            }
        },
        Commands::Erasure { command } => match command {
            ErasureCommands::Request {
                subject,
                reason,
                sign_key,
            } => {
                let engine = neleus_db::engine::Engine::open(&db_path)?;
                enforce_cli_write(engine.db(), "erasure", "", false)?;
                let signer = match &sign_key {
                    Some(p) => Some(neleus_db::MlDsaSigner::from_seed_file(p)?),
                    None => None,
                };
                let record = neleus_db::erasure::erase_subject(
                    &engine,
                    &subject,
                    neleus_db::erasure::EraseOptions {
                        reason: &reason,
                        requested_by: Some("cli"),
                        signer: signer.as_ref(),
                    },
                )?;
                emit(
                    json_output,
                    serde_json::to_value(&record)?,
                    &format!(
                        "erased {} blob(s) for subject '{subject}' ({})",
                        record.blobs.len(),
                        record.method
                    ),
                )?;
                await_webhook(record.announce(&db_path));
            }
            ErasureCommands::List => {
                let records: Vec<_> = neleus_db::events::read(&db_path)?
                    .into_iter()
                    .filter(|e| e.kind == "erasure")
                    .map(|e| e.data)
                    .collect();
                let text = records
                    .iter()
                    .map(|r| {
                        format!(
                            "subject={} blobs={} reason={} method={}",
                            r.get("subject").and_then(|v| v.as_str()).unwrap_or("?"),
                            r.get("blobs")
                                .and_then(|v| v.as_array())
                                .map_or(0, |a| a.len()),
                            r.get("reason").and_then(|v| v.as_str()).unwrap_or("?"),
                            r.get("method").and_then(|v| v.as_str()).unwrap_or("?"),
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                emit(
                    json_output,
                    serde_json::json!({"records": records}),
                    if text.is_empty() {
                        "no erasure records"
                    } else {
                        &text
                    },
                )?;
            }
            ErasureCommands::Verify { public_key } => {
                let checked = neleus_db::erasure::verify_all(&db_path, &public_key)?;
                emit(
                    json_output,
                    serde_json::json!({"verified": true, "signed_records": checked}),
                    &format!("verified {checked} signed erasure record(s)"),
                )?;
            }
            ErasureCommands::SetKey { public_key } => {
                neleus_db::erasure::set_key(&Database::open(&db_path)?, &public_key)?;
                emit(
                    json_output,
                    serde_json::json!({"status": "ok"}),
                    "erasure key set; restart any running server",
                )?;
            }
        },
        Commands::Key { command } => match command {
            KeyCommands::Generate { out } => {
                let public_hex = neleus_db::signing::generate_keypair_file(&out)?;
                let pub_path = neleus_db::signing::public_key_path(&out);
                let key_id = neleus_db::signing::key_id(&hex::decode(&public_hex)?);
                emit(
                    json_output,
                    serde_json::json!({
                        "key_file": out,
                        "public_key_file": pub_path,
                        "key_id": key_id,
                        "public_key": public_hex,
                    }),
                    &format!(
                        "key id: {key_id}\npublic key written to {}\nseed written to {}",
                        pub_path.display(),
                        out.display()
                    ),
                )?;
            }
        },
        Commands::Mcp { head } => {
            if let Some(server) = &server {
                let (input, output) = (std::io::stdin().lock(), std::io::stdout().lock());
                return neleus_db::mcp::serve_remote(server, &head, input, output);
            }
            // Only a missing or empty path: a database that lost its config must still fail.
            let fresh = match std::fs::read_dir(&db_path) {
                Ok(mut entries) => entries.next().is_none(),
                Err(e) => e.kind() == std::io::ErrorKind::NotFound,
            };
            if fresh {
                Database::init(&db_path)?;
                eprintln!("created database at {}", db_path.display());
            }
            let engine = neleus_db::Engine::open(&db_path)?;
            neleus_db::mcp::serve(
                &engine,
                &head,
                std::io::stdin().lock(),
                std::io::stdout().lock(),
            )?;
        }
        Commands::Witness {
            url,
            head,
            key,
            state,
            server_key,
            token_env,
        } => {
            let token = std::env::var(&token_env).ok();
            let signer = neleus_db::signing::MlDsaSigner::from_seed_file(&key)?;
            let server = server_key
                .as_deref()
                .map(neleus_db::signing::MlDsaVerifier::from_public_hex)
                .transpose()?;
            let hash = neleus_db::witness::witness_round(
                &url,
                token.as_deref(),
                &head,
                &state,
                &signer,
                server.as_ref(),
            )?;
            emit(
                json_output,
                serde_json::json!({"head": head, "checkpoint": hash.to_string(), "key_id": signer.key_id()}),
                &format!("cosigned checkpoint {hash} of '{head}'"),
            )?;
        }
        Commands::Checkpoint { command } => {
            let db = Database::open(&db_path)?;
            let store = neleus_db::CheckpointStore::new(&db);
            match command {
                CheckpointCommands::New { head, sign_key } => {
                    enforce_cli_write(&db, "checkpoints", &head, false)?;
                    let signer = sign_key
                        .map(|p| neleus_db::signing::MlDsaSigner::from_seed_file(&p))
                        .transpose()?;
                    let hash = store.create(&head, signer.as_ref())?;
                    emit(
                        json_output,
                        serde_json::json!({"head": head, "checkpoint": hash.to_string(), "signed": signer.is_some()}),
                        &hash.to_string(),
                    )?;
                    await_webhook(store.announce(hash)?);
                }
                CheckpointCommands::Verify {
                    head,
                    public_key,
                    require_signatures,
                } => {
                    let verifier = public_key
                        .map(|p| neleus_db::signing::MlDsaVerifier::from_public_hex(&p))
                        .transpose()?;
                    let report =
                        store.verify_chain(&head, verifier.as_ref(), require_signatures)?;
                    emit(
                        json_output,
                        serde_json::json!({
                            "head": head,
                            "length": report.length,
                            "signed": report.signed,
                            "latest": report.latest.to_string(),
                            "genesis": report.genesis.to_string(),
                        }),
                        &format!(
                            "chain valid: {} checkpoints ({} signed), latest {}",
                            report.length, report.signed, report.latest
                        ),
                    )?;
                }
            }
        }
        Commands::Audit { command } => {
            let db = Database::open(&db_path)?;
            match command {
                AuditCommands::Log { head, from, to } => {
                    let records = neleus_db::audit::collect(&db, &head, from, to)?;
                    if json_output {
                        println!("{}", serde_json::to_string_pretty(&records)?);
                    } else {
                        for r in &records {
                            println!(
                                "{} {} {} top_k={} hits={} principal={}",
                                r.executed_at,
                                r.mode,
                                &r.manifest[..16],
                                r.top_k,
                                r.hits.len(),
                                r.principal.as_deref().unwrap_or("-")
                            );
                        }
                        if records.is_empty() {
                            println!("no audit records in period");
                        }
                    }
                }
                AuditCommands::Export {
                    head,
                    from,
                    to,
                    out,
                    sign_key,
                    anchor,
                } => {
                    let signer = sign_key
                        .map(|p| neleus_db::signing::MlDsaSigner::from_seed_file(&p))
                        .transpose()?;
                    let s = match anchor {
                        Some(a) => neleus_db::audit::export_anchored(
                            &db,
                            &head,
                            from,
                            to,
                            &out,
                            signer.as_ref(),
                            a.parse::<Hash>()
                                .map_err(|e| anyhow!("invalid --anchor: {e}"))?,
                        )?,
                        None => {
                            neleus_db::audit::export(&db, &head, from, to, &out, signer.as_ref())?
                        }
                    };
                    emit(
                        json_output,
                        serde_json::json!({
                            "bundle": out,
                            "retrievals": s.retrievals,
                            "commits": s.commits,
                            "checkpoints": s.checkpoints,
                            "bytes": s.bytes,
                            "signed": s.signed,
                        }),
                        &format!(
                            "exported {} retrievals ({} bytes, {}) -> {}",
                            s.retrievals,
                            s.bytes,
                            if s.signed { "signed" } else { "unsigned" },
                            out.display()
                        ),
                    )?;
                }
                AuditCommands::Replay { head, record } => {
                    let record = record
                        .map(|r| {
                            r.parse::<Hash>()
                                .map_err(|e| anyhow!("invalid --record: {e}"))
                        })
                        .transpose()?;
                    let replays = neleus_db::audit::replay(&db_path, &head, record)?;
                    let differ = replays.iter().filter(|r| r.mismatch.is_some()).count();
                    let mut text = format!(
                        "{} of {} records replay to the same hits and scores",
                        replays.len() - differ,
                        replays.len()
                    );
                    for r in replays.iter().filter(|r| r.mismatch.is_some()) {
                        text.push_str(&format!(
                            "\nrecord {} (seq {}): {}",
                            r.record,
                            r.seq,
                            r.mismatch.as_deref().unwrap_or_default()
                        ));
                    }
                    emit(
                        json_output,
                        serde_json::json!({"replayed": replays.len(), "differ": differ, "records": replays}),
                        &text,
                    )?;
                    if differ > 0 {
                        std::process::exit(1);
                    }
                }
                AuditCommands::Verify {
                    input,
                    public_key,
                    require_signature,
                    anchor,
                } => {
                    let anchor = anchor
                        .map(|a| {
                            a.parse::<Hash>()
                                .map_err(|e| anyhow!("invalid --anchor: {e}"))
                        })
                        .transpose()?;
                    let verified = match anchor {
                        Some(a) => neleus_db::audit::verify_bundle_anchored(
                            &input,
                            public_key.as_deref(),
                            require_signature,
                            a,
                        ),
                        None => neleus_db::audit::verify_bundle(
                            &input,
                            public_key.as_deref(),
                            require_signature,
                        ),
                    };
                    match verified {
                        Ok(r) => emit(
                            json_output,
                            serde_json::json!({
                                "valid": true,
                                "retrievals": r.retrievals,
                                "head": r.head,
                                "commits": r.commits,
                                "checkpoints": r.checkpoints,
                                "checkpoints_signed": r.checkpoints_signed,
                                "checkpoint_tip": r.checkpoint_tip,
                                "log_size": r.log_size,
                                "anchored": r.anchored,
                                "bundle_key_id": r.bundle_key_id,
                                "commits_signed": r.commits_signed,
                                "commit_keys": r.commit_keys,
                            }),
                            &format!(
                                "VERIFIED: {} retrievals on head '{}', chain intact across {} commits, checkpoint log of {} ({}){}",
                                r.retrievals,
                                r.head,
                                r.commits,
                                r.log_size,
                                r.checkpoint_tip.as_deref().unwrap_or("none"),
                                if r.anchored {
                                    ", extends the given anchor"
                                } else {
                                    ""
                                },
                            ),
                        )?,
                        Err(e) => {
                            emit(
                                json_output,
                                serde_json::json!({"valid": false, "error": e.to_string()}),
                                &format!("INVALID: {e}"),
                            )?;
                            std::process::exit(1);
                        }
                    }
                }
            }
        }
        Commands::Hook {
            head,
            sign_key,
            subject,
            command,
        } => {
            let store = (db_path.as_path(), server.as_ref());
            let subject = subject.as_deref();
            let sign_key = match (&server, sign_key.as_deref()) {
                (Some(_), Some(_)) => Err(anyhow!(
                    "--sign-key does not apply to a server URL: the server signs its own commits"
                )),
                (_, key) => Ok(key),
            };
            match command {
                Some(HookCommands::Install { settings }) => {
                    hook_install(store, &head, subject, sign_key?, &settings)?
                }
                Some(HookCommands::Import { path }) => {
                    hook_import(store, &head, subject, sign_key?, &path)?
                }
                // An observer: a failure here must not stop or steer the agent.
                None => {
                    let recorded = sign_key.and_then(|key| match &server {
                        Some(server) => hook_send(server, &head, subject),
                        None => hook_record(&db_path, &head, subject, key),
                    });
                    if let Err(e) = recorded {
                        eprintln!("neleus-db hook: {e:#}");
                    }
                }
            }
        }
        Commands::Runs { head, command } => match &server {
            Some(server) => run_runs_at(server, &head, json_output, command)?,
            None => run_runs(&db_path, &head, json_output, command)?,
        },
        Commands::Use { store, clear } => {
            use neleus_db::remote::Store;
            if clear {
                neleus_db::remote::clear_default()?;
                return emit(json_output, serde_json::json!({"cleared": true}), "cleared");
            }
            let (store, source) = match store {
                Some(store) => (neleus_db::remote::save_default(&store)?, None),
                None => {
                    let found = neleus_db::remote::resolve(url.as_deref(), db.as_deref())?;
                    (found.store, Some(found.source))
                }
            };
            let (kind, key, place) = match &store {
                Store::Server(server) => ("server", "url", server.url.clone()),
                Store::Folder(path) => ("folder", "db", path.display().to_string()),
            };
            let text = match &source {
                Some(source) => format!("{kind} {place} ({source})"),
                None => format!("saved {kind} {place}"),
            };
            emit(
                json_output,
                serde_json::json!({"store": kind, key: place, "source": source}),
                &text,
            )?;
        }
        Commands::Session { command } => {
            let db = Database::open(&db_path)?;
            let sessions = neleus_db::SessionStore::new(&db);
            match command {
                SessionCommands::Append {
                    head,
                    session_id,
                    role,
                    content,
                    content_file,
                    ttl_secs,
                } => {
                    let bytes = match (content, content_file) {
                        (Some(c), None) => c.into_bytes(),
                        (None, Some(p)) => fs::read(p)?,
                        _ => {
                            return Err(anyhow!(
                                "provide exactly one of --content or --content-file"
                            ));
                        }
                    };
                    enforce_cli_write(&db, "sessions", &head, false)?;
                    let (seq, content_hash) =
                        sessions.append(&head, &session_id, role.as_deref(), &bytes, ttl_secs)?;
                    emit(
                        json_output,
                        serde_json::json!({"session_id": session_id, "seq": seq, "content_hash": content_hash.to_string()}),
                        &format!("turn {seq} appended"),
                    )?;
                }
                SessionCommands::List {
                    head,
                    session_id,
                    include_expired,
                } => {
                    let now = if include_expired {
                        None
                    } else {
                        Some(now_unix()?)
                    };
                    let records = sessions.list(&head, &session_id, now)?;
                    if json_output {
                        let rows: Result<Vec<_>> = records
                            .iter()
                            .map(|r| {
                                let content = sessions.content(r)?;
                                Ok(serde_json::json!({
                                    "seq": r.seq,
                                    "role": r.role,
                                    "created_at": r.created_at,
                                    "expires_at": r.expires_at,
                                    "content": String::from_utf8_lossy(&content),
                                }))
                            })
                            .collect();
                        println!("{}", serde_json::to_string_pretty(&rows?)?);
                    } else {
                        for r in &records {
                            let content = sessions.content(r)?;
                            println!(
                                "[{}] {}: {}",
                                r.seq,
                                r.role.as_deref().unwrap_or("-"),
                                String::from_utf8_lossy(&content)
                            );
                        }
                        if records.is_empty() {
                            println!("no turns");
                        }
                    }
                }
                SessionCommands::Gc { head } => {
                    enforce_cli_write(&db, "sessions", &head, false)?;
                    let removed = sessions.gc(&head, now_unix()?)?;
                    emit(
                        json_output,
                        serde_json::json!({"head": head, "removed": removed}),
                        &format!("removed {removed} expired records"),
                    )?;
                }
            }
        }
        Commands::Object { command } => {
            let db = Database::open(&db_path)?;
            match command {
                ObjectCommands::Inspect { hash } => {
                    let h: Hash = hash.parse()?;
                    let out = inspect_object(&db, h)?;
                    println!("{}", serde_json::to_string_pretty(&out)?);
                }
            }
        }
    }

    std::io::stdout().flush()?;
    Ok(())
}

/// The folder a command works on, or the server for the commands that take one.
fn locate(
    url: Option<&str>,
    db: Option<&std::path::Path>,
    command: &Commands,
) -> Result<(PathBuf, Option<neleus_db::remote::Server>)> {
    use neleus_db::remote::Store;
    let takes_server = matches!(
        command,
        Commands::Runs { .. } | Commands::Hook { .. } | Commands::Mcp { .. }
    );
    let reads_no_store = matches!(
        command,
        Commands::Key { .. }
            | Commands::Witness { .. }
            | Commands::Proof {
                command: ProofCommands::VerifyChunk { .. }
            }
            | Commands::Db {
                command: DbCommands::Init { .. }
                    | DbCommands::Unpack {
                        verify_only: true,
                        ..
                    }
            }
    );
    // `witness` has a `--url` of its own, which is not a store.
    if reads_no_store {
        return Ok((db.map(PathBuf::from).unwrap_or_default(), None));
    }
    match (neleus_db::remote::resolve(url, db)?.store, db) {
        (Store::Folder(path), _) => Ok((path, None)),
        (Store::Server(server), db) if takes_server => {
            Ok((db.map(PathBuf::from).unwrap_or_default(), Some(server)))
        }
        (Store::Server(_), Some(db)) => Ok((db.to_path_buf(), None)),
        // A `--url` given to this command is not passed over for a folder.
        (Store::Server(server), None) => match neleus_db::remote::folder()? {
            Some(folder) if url.is_none() => Ok((folder, None)),
            _ => Err(anyhow!(
                "this command works on a local folder, and the store is the server {}; pass --db <folder> or set NELEUS_DB",
                server.url
            )),
        },
    }
}

fn resolve_state_root(db: &Database, head: &str) -> Result<Hash> {
    db.resolve_state_root(head)
}

fn resolve_head_commit(db: &Database, head: &str) -> Result<Hash> {
    db.refs
        .head_get(head)?
        .ok_or_else(|| anyhow!("head '{head}' not found"))
}

fn resolve_query_text(query: Option<String>, query_file: Option<PathBuf>) -> Result<String> {
    match (query, query_file) {
        (Some(q), None) => Ok(q),
        (None, Some(path)) => Ok(String::from_utf8_lossy(&fs::read(path)?).to_string()),
        (Some(_), Some(_)) => Err(anyhow!("provide either --query or --query-file, not both")),
        (None, None) => Err(anyhow!("provide one of --query or --query-file")),
    }
}

/// Best-effort open of `url` in the platform browser; never blocks the server.
fn open_browser(url: &str) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    let mut cmd = std::process::Command::new("open");
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "start", ""]);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = std::process::Command::new("xdg-open");
    cmd.arg(url).spawn().map(|_| ())
}

/// `--param` flags override `--params-json` keys; sorted before hashing so equal
/// parameter sets hash identically. Returns `None` when both sources are empty.
fn build_model_parameters_blob(
    blobs: &neleus_db::BlobStore,
    params_json: Option<PathBuf>,
    params: &[String],
) -> Result<Option<Hash>> {
    if params_json.is_none() && params.is_empty() {
        return Ok(None);
    }

    let mut map: BTreeMap<String, serde_json::Value> = BTreeMap::new();

    if let Some(path) = params_json {
        let raw = fs::read(path)?;
        let obj: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(&raw)
            .map_err(|e| anyhow!("--params-json must be a JSON object: {e}"))?;
        map.extend(obj);
    }

    for kv in params {
        let (key, raw_val) = kv
            .split_once('=')
            .ok_or_else(|| anyhow!("--param must be key=value, got: {kv}"))?;
        let value: serde_json::Value = serde_json::from_str(raw_val)
            .unwrap_or_else(|_| serde_json::Value::String(raw_val.to_string()));
        map.insert(key.to_string(), value);
    }

    let json_bytes = serde_json::to_vec(&map)?;
    Ok(Some(blobs.put(&json_bytes)?))
}

fn parse_io_hashes(values: &[String]) -> Result<(Vec<Hash>, Vec<Hash>)> {
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();

    for raw in values {
        let (kind, value) = raw
            .split_once(':')
            .ok_or_else(|| anyhow!("--io-hashes entries must be in:<hash> or out:<hash>"))?;
        let hash: Hash = value.parse()?;
        match kind {
            "in" => inputs.push(hash),
            "out" => outputs.push(hash),
            _ => {
                return Err(anyhow!(
                    "unsupported io kind '{kind}'; expected in:<hash> or out:<hash>"
                ));
            }
        }
    }

    Ok((inputs, outputs))
}

fn decode_key(key: &str, enc: &KeyEncoding) -> Result<Vec<u8>> {
    match enc {
        KeyEncoding::Utf8 => Ok(key.as_bytes().to_vec()),
        KeyEncoding::Hex => Ok(hex::decode(key)?),
        KeyEncoding::Base64 => Ok(BASE64.decode(key.as_bytes())?),
    }
}

/// Apply enforce-mode policies to a local write, mirroring the server routes so
/// filesystem access cannot bypass compliance rules. The local operator is the
/// principal.
// Bounded: a scheduled command must not hang on a dead webhook.
fn await_webhook(posted: Option<std::thread::JoinHandle<()>>) {
    let Some(posted) = posted else { return };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !posted.is_finished() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

const HOOK_EVENTS: [&str; 5] = [
    "UserPromptSubmit",
    "PostToolUse",
    "PostToolUseFailure",
    "Stop",
    "SubagentStop",
];

// With a bad key this fails, so nothing is stored unsigned in its place.
fn hook_engine(
    db_path: &std::path::Path,
    sign_key: Option<&std::path::Path>,
) -> Result<neleus_db::Engine> {
    let signer = sign_key
        .map(neleus_db::signing::MlDsaSigner::from_seed_file)
        .transpose()?;
    let mut engine = neleus_db::Engine::open(db_path)?;
    if let Some(signer) = signer {
        engine.set_commit_signer(std::sync::Arc::new(signer));
    }
    Ok(engine)
}

fn hook_record(
    db_path: &std::path::Path,
    head: &str,
    subject: Option<&str>,
    sign_key: Option<&std::path::Path>,
) -> Result<()> {
    let engine = hook_engine(db_path, sign_key)?;
    let event: serde_json::Value = serde_json::from_reader(std::io::stdin())?;
    let db = engine.db();
    let now = neleus_db::clock::now_unix()?;
    let gate = || enforce_cli_write(db, "runs", head, true);
    neleus_db::ingest::hook(&engine, head, subject, "hook", &event, now, gate)?;
    Ok(())
}

fn hook_send(server: &neleus_db::remote::Server, head: &str, subject: Option<&str>) -> Result<()> {
    let event: serde_json::Value = serde_json::from_reader(std::io::stdin())?;
    neleus_db::remote::hook(server, head, subject, &event)
}

fn hook_import(
    (db_path, server): (&std::path::Path, Option<&neleus_db::remote::Server>),
    head: &str,
    subject: Option<&str>,
    sign_key: Option<&std::path::Path>,
    path: &std::path::Path,
) -> Result<()> {
    let mut files = match path.is_dir() {
        true => fs::read_dir(path)?
            .map(|entry| Ok(entry?.path()))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "jsonl"))
            .collect(),
        false => vec![path.to_path_buf()],
    };
    if files.is_empty() {
        return Err(anyhow!("no .jsonl session files in {}", path.display()));
    }
    // Oldest first, so commits follow the order the sessions ran in.
    files.sort_by_key(|p| fs::metadata(p).and_then(|m| m.modified()).ok());
    let (added, left_out, unreadable) = match server {
        Some(server) => neleus_db::remote::import(server, head, subject, &files)?,
        None => {
            let engine = hook_engine(db_path, sign_key)?;
            enforce_cli_write(engine.db(), "runs", head, true)?;
            let mut seen = neleus_db::ingest::Seen::default();
            let (mut added, mut unreadable) = (0, 0);
            for file in &files {
                let bytes = fs::read(file).map_err(|e| anyhow!("{}: {e}", file.display()))?;
                let text = String::from_utf8_lossy(&bytes);
                let found =
                    neleus_db::ingest::import(&engine, head, subject, "import", &text, &mut seen)?;
                added += found.added;
                unreadable += found.unreadable;
                seen.next_file();
            }
            let left_out = seen.hooked.values().filter(|known| **known).count();
            (added, left_out, unreadable)
        }
    };
    println!(
        "{added} runs added from {} files; {left_out} sessions left out (recorded by the hook); {unreadable} lines unreadable",
        files.len(),
    );
    Ok(())
}

fn hook_install(
    (db_path, server): (&std::path::Path, Option<&neleus_db::remote::Server>),
    head: &str,
    subject: Option<&str>,
    sign_key: Option<&std::path::Path>,
    settings: &std::path::Path,
) -> Result<()> {
    let quote = |p: &std::path::Path| -> Result<String> {
        let p = p.to_str().ok_or_else(|| anyhow!("path is not UTF-8"))?;
        if p.contains('\'') {
            return Err(anyhow!("path contains a quote: {p}"));
        }
        Ok(format!("'{p}'"))
    };
    let store = match server {
        // The settings file is read by more than its owner.
        Some(server) if server.token_in_url => {
            return Err(anyhow!(
                "the server URL carries a token, and a hook command must not: save it with \
                 `neleus-db use <url>` or set NELEUS_DB_TOKEN, then pass the URL without it"
            ));
        }
        // Either would end its request header early and start another.
        Some(_)
            if [Some(head), subject]
                .iter()
                .flatten()
                .any(|v| v.contains(['\r', '\n'])) =>
        {
            return Err(anyhow!("--head and --subject take no line break"));
        }
        Some(server) => format!("--url {}", quote(std::path::Path::new(&server.url))?),
        None => format!("--db {}", quote(&fs::canonicalize(db_path)?)?),
    };
    let base = format!(
        "{} {store} hook --head {}",
        quote(&std::env::current_exe()?)?,
        quote(std::path::Path::new(head))?
    );
    let mut command = base.clone();
    // Both checked here because the hook itself fails silently.
    if let Some(subject) = subject {
        if subject.len() > 256 {
            return Err(anyhow!("subject exceeds 256 bytes"));
        }
        command += &format!(" --subject {}", quote(std::path::Path::new(subject))?);
    }
    if let Some(key) = sign_key {
        neleus_db::signing::MlDsaSigner::from_seed_file(key)?;
        command += &format!(" --sign-key {}", quote(&fs::canonicalize(key)?)?);
    }
    let flagged = format!("{base} --");
    let mut root: serde_json::Value = match fs::read_to_string(settings) {
        Ok(text) => serde_json::from_str(&text)
            .map_err(|e| anyhow!("{} is not valid JSON: {e}", settings.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::json!({}),
        Err(e) => return Err(e.into()),
    };
    if !root.is_object() || !(root["hooks"].is_null() || root["hooks"].is_object()) {
        return Err(anyhow!(
            "{} does not hold a settings object with a 'hooks' object",
            settings.display()
        ));
    }
    let (mut added, mut updated) = (0, 0);
    for event in HOOK_EVENTS {
        let groups = &mut root["hooks"][event];
        if groups.is_null() {
            *groups = serde_json::json!([]);
        }
        let groups = groups
            .as_array_mut()
            .ok_or_else(|| anyhow!("hooks.{event} is not a list"))?;
        // An earlier install for this store and head is rewritten in place:
        // a second hook would record each event twice, one copy unsigned.
        let mut found = false;
        for hook in groups
            .iter_mut()
            .filter_map(|g| g.get_mut("hooks")?.as_array_mut())
            .flatten()
        {
            let ours = hook["command"]
                .as_str()
                .is_some_and(|c| c == base || c.starts_with(&flagged));
            if ours {
                found = true;
                if hook["command"] != command.as_str() {
                    hook["command"] = serde_json::json!(command);
                    updated += 1;
                }
            }
        }
        if found {
            continue;
        }
        // Background, so a slow disk never holds the agent up.
        groups.push(serde_json::json!({"hooks": [
            {"type": "command", "command": command, "timeout": 10, "async": true}
        ]}));
        added += 1;
    }
    if added + updated > 0 {
        if let Some(dir) = settings.parent() {
            fs::create_dir_all(dir)?;
        }
        // Whole or not at all: a cut-off settings file would break the agent.
        let target = fs::canonicalize(settings).unwrap_or_else(|_| settings.to_path_buf());
        let tmp = target.with_extension("neleus-tmp");
        let mut file = fs::File::create(&tmp)?;
        file.write_all((serde_json::to_string_pretty(&root)? + "\n").as_bytes())?;
        file.sync_all()?;
        if let Ok(meta) = fs::metadata(&target) {
            fs::set_permissions(&tmp, meta.permissions())?;
        }
        fs::rename(&tmp, &target)?;
    }
    println!(
        "{added} hooks added, {updated} updated in {}",
        settings.display()
    );
    Ok(())
}

/// `key=value` pairs as a JSON object; times and counts become numbers.
fn where_json(filters: &[String]) -> Result<serde_json::Value> {
    let mut out = serde_json::Map::new();
    for f in filters {
        let (k, v) = f
            .split_once('=')
            .ok_or_else(|| anyhow!("--where takes key=value, got '{f}'"))?;
        if !neleus_db::runs::QUERY_KEYS.contains(&k) {
            return Err(anyhow!("--where does not know '{k}'"));
        }
        let numeric = ["from", "to", "limit", "after", "bucket", "expect_every"].contains(&k);
        let value = match v.parse::<u64>() {
            Ok(n) if numeric => serde_json::json!(n),
            _ => serde_json::json!(v),
        };
        out.insert(k.to_string(), value);
    }
    Ok(serde_json::Value::Object(out))
}

/// A trace as text: one block per record, tool calls indented.
fn print_timeline(v: &serde_json::Value) {
    let text = |b: &serde_json::Value| -> String {
        let line: String = b["text"]
            .as_str()
            .unwrap_or("(not stored)")
            .chars()
            .take(160)
            .collect();
        line.replace('\n', " ")
    };
    let runs = match v["runs"].as_array() {
        Some(runs) => runs.clone(),
        None => vec![v.clone()],
    };
    if let Some(c) = v.get("covered") {
        println!(
            "trace {}: {} records as of commit {}",
            v["trace"].as_str().unwrap_or(""),
            c["runs_at_commit"],
            c["commit"].as_str().unwrap_or("")
        );
    }
    for (i, r) in runs.iter().enumerate() {
        let what = match (r["kind"].as_str(), r["model"].as_str()) {
            (Some(k), _) => k.to_string(),
            (None, Some(m)) => format!("model {m}"),
            _ => "run".into(),
        };
        let run = r["run"].as_str().unwrap_or("");
        let flags: Vec<&str> = r["flags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| f.as_str())
            .collect();
        println!("\n{}. {what}  {}", i + 1, &run[..run.len().min(12)]);
        if let Some(e) = r["error"].as_str() {
            println!("    FAILED: {e}");
        }
        if !flags.is_empty() {
            println!("    flags: {}", flags.join(", "));
        }
        if r["kind"].is_null() || r["kind"] == "prompt" {
            println!("    prompt: {}", text(&r["prompt"]));
        }
        for c in r["tool_calls"].as_array().into_iter().flatten() {
            let status = match c["error"].as_str() {
                Some(e) => format!("FAILED: {e}"),
                None if c["output"].is_null() => "no result".into(),
                None => text(&c["output"]),
            };
            println!(
                "    tool {}({}) -> {status}",
                c["tool"].as_str().unwrap_or(""),
                text(&c["input"])
            );
        }
        for o in r["outputs"].as_array().into_iter().flatten() {
            println!("    output: {}", text(o));
        }
    }
}

fn run_runs(
    db_path: &std::path::Path,
    head: &str,
    json_output: bool,
    command: RunsCommands,
) -> Result<()> {
    use neleus_db::runs;
    use serde_json::json;
    let engine = neleus_db::Engine::open(db_path)?;
    let db = engine.db();
    let print = |v: serde_json::Value| -> Result<()> {
        println!("{}", serde_json::to_string_pretty(&v)?);
        Ok(())
    };
    match command {
        RunsCommands::Put { file } => {
            let text = if file.as_os_str() == "-" {
                std::io::read_to_string(std::io::stdin())?
            } else {
                fs::read_to_string(&file)?
            };
            let v: serde_json::Value = serde_json::from_str(&text)?;
            enforce_cli_write(db, "runs", head, runs::has_provenance(&v))?;
            let author = v["author"].as_str().unwrap_or("cli");
            let now = neleus_db::clock::now_unix()?;
            let (manifest, commit) = runs::put(&engine, head, author, &v, now)?;
            print(
                json!({"manifest": manifest.to_string(), "commit": commit.map(|c| c.to_string())}),
            )
        }
        RunsCommands::List { filters } => print(runs::list(&engine, head, &where_json(&filters)?)?),
        RunsCommands::Show { run, trace } => {
            let shown = runs::show(&engine, head, &json!({"run": run, "trace": trace}))?;
            if json_output {
                return print(shown);
            }
            print_timeline(&shown);
            Ok(())
        }
        RunsCommands::Report {
            trace,
            out,
            no_content,
            withhold,
        } => {
            let withhold = withhold
                .iter()
                .map(|h| h.parse())
                .collect::<Result<Vec<Hash>>>()?;
            let report = neleus_db::report::build(db, head, &trace, no_content, &withhold)?;
            fs::write(&out, neleus_db::report::html(&report)?)?;
            print(json!({"out": out, "trace": trace}))
        }
        RunsCommands::Stats { group_by, filters } => {
            let mut v = where_json(&filters)?;
            v["group_by"] = json!(group_by);
            print(runs::stats(&engine, head, &v)?)
        }
        RunsCommands::Diff { a, b } => print(runs::diff(&engine, head, &json!({"a": a, "b": b}))?),
        RunsCommands::Label { run, label } => {
            enforce_cli_write(db, "runs", head, true)?;
            let v = json!({"run": run, "label": label});
            print(runs::label(&engine, head, Some("cli"), &v)?)
        }
        RunsCommands::Export {
            filters,
            content,
            out,
        } => {
            let mut v = where_json(&filters)?;
            v["content"] = json!(content);
            let lines = runs::export(&engine, head, &v)?;
            fs::write(&out, &lines)?;
            print(json!({"out": out, "bytes": lines.len()}))
        }
        RunsCommands::Dataset {
            name,
            show,
            filters,
        } => match name {
            Some(name) => {
                enforce_cli_write(db, "runs", head, true)?;
                let mut v = where_json(&filters)?;
                v["name"] = json!(name);
                print(runs::dataset_create(&engine, head, "cli", &v)?)
            }
            None => print(runs::datasets(&engine, head, &json!({"dataset": show}))?),
        },
        RunsCommands::Fixture { run } => print(runs::fixture(&engine, head, &json!({"run": run}))?),
        RunsCommands::Lesson {
            text,
            runs: sources,
        } => {
            enforce_cli_write(db, "documents", head, false)?;
            let v = json!({"text": text, "runs": sources});
            print(runs::lesson(&engine, head, "cli", None, &v)?)
        }
    }
}

/// `run_runs` against a server: each subcommand is one route, printed alike.
fn run_runs_at(
    server: &neleus_db::remote::Server,
    head: &str,
    json_output: bool,
    command: RunsCommands,
) -> Result<()> {
    use serde_json::json;
    let ask = |path: &str, fields: serde_json::Value| -> Result<serde_json::Value> {
        server.post_json(path, &neleus_db::remote::on_head(head, &fields))
    };
    let save = |path: &str, fields: serde_json::Value, out: &PathBuf| -> Result<usize> {
        let bytes = server.post(path, &neleus_db::remote::on_head(head, &fields))?;
        fs::write(out, &bytes)?;
        Ok(bytes.len())
    };
    let answer = match command {
        RunsCommands::Put { file } => {
            let text = if file.as_os_str() == "-" {
                std::io::read_to_string(std::io::stdin())?
            } else {
                fs::read_to_string(&file)?
            };
            ask("/v1/runs", serde_json::from_str(&text)?)?
        }
        RunsCommands::List { filters } => ask("/v1/runs/list", where_json(&filters)?)?,
        RunsCommands::Show { run, trace } => {
            let shown = ask("/v1/runs/show", json!({"run": run, "trace": trace}))?;
            if !json_output {
                print_timeline(&shown);
                return Ok(());
            }
            shown
        }
        RunsCommands::Report {
            trace,
            out,
            no_content,
            withhold,
        } => {
            let fields = json!({"trace": trace, "no_content": no_content, "withhold": withhold});
            save("/v1/runs/report", fields, &out)?;
            json!({"out": out, "trace": trace})
        }
        RunsCommands::Stats { group_by, filters } => {
            let mut v = where_json(&filters)?;
            v["group_by"] = json!(group_by);
            ask("/v1/runs/stats", v)?
        }
        RunsCommands::Diff { a, b } => ask("/v1/runs/diff", json!({"a": a, "b": b}))?,
        RunsCommands::Label { run, label } => {
            ask("/v1/runs/label", json!({"run": run, "label": label}))?
        }
        RunsCommands::Export {
            filters,
            content,
            out,
        } => {
            let mut v = where_json(&filters)?;
            v["content"] = json!(content);
            let bytes = save("/v1/runs/export", v, &out)?;
            json!({"out": out, "bytes": bytes})
        }
        RunsCommands::Dataset {
            name,
            show,
            filters,
        } => match name {
            Some(name) => {
                let mut v = where_json(&filters)?;
                v["name"] = json!(name);
                ask("/v1/runs/dataset", v)?
            }
            None => ask("/v1/runs/datasets", json!({"dataset": show}))?,
        },
        RunsCommands::Fixture { run } => ask("/v1/runs/fixture", json!({"run": run}))?,
        RunsCommands::Lesson {
            text,
            runs: sources,
        } => ask("/v1/runs/lesson", json!({"text": text, "runs": sources}))?,
    };
    println!("{}", serde_json::to_string_pretty(&answer)?);
    Ok(())
}

fn enforce_cli_write(db: &Database, op: &str, head: &str, has_provenance: bool) -> Result<()> {
    neleus_db::policy::enforce_write(
        db,
        &neleus_db::policy::WriteContext {
            op,
            head,
            principal: Some("cli"),
            has_provenance,
        },
    )
}

/// `--at` as a commit; `head` must name a head because every search is
/// recorded on it.
fn parse_at(head: &str, at: Option<&str>) -> Result<Option<Hash>> {
    if head.len() == 64 && head.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(anyhow!(
            "'--head' must name a head; pass a commit hash with '--at'"
        ));
    }
    at.map(|c| {
        c.parse::<Hash>()
            .map_err(|e| anyhow!("invalid '--at' commit: {e}"))
    })
    .transpose()
}

fn emit_hits(json_output: bool, mode: &str, head: &str, found: &neleus_db::Searched) -> Result<()> {
    let (commit, hits, audit_manifest) = (found.commit, &found.hits, found.record);
    if json_output {
        let json = serde_json::json!({
            "mode": mode,
            "head": head,
            "commit": commit.to_string(),
            "audit_manifest": audit_manifest.to_string(),
            "hits": hits.iter().map(|h| {
                serde_json::json!({
                    "chunk_hash": h.chunk_hash.to_string(),
                    "score": h.score,
                    "text_preview": h.text_preview,
                })
            }).collect::<Vec<_>>()
        });
        println!("{}", serde_json::to_string_pretty(&json)?);
    } else {
        for (idx, hit) in hits.iter().enumerate() {
            println!("{}. {} score={:.6}", idx + 1, hit.chunk_hash, hit.score);
            println!("   {}", hit.text_preview);
        }
        if hits.is_empty() {
            println!("no results");
        }
        println!("recorded: {audit_manifest}");
    }
    Ok(())
}

fn emit(json_output: bool, json_value: serde_json::Value, text: &str) -> Result<()> {
    if json_output {
        println!("{}", serde_json::to_string_pretty(&json_value)?);
    } else if !text.is_empty() {
        println!("{text}");
    }
    Ok(())
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Decode an object by hash, trying each known typed structure.
fn inspect_object(db: &Database, hash: Hash) -> Result<serde_json::Value> {
    if db.blob_store.exists(hash) {
        let bytes = db.blob_store.get(hash)?;
        let text = String::from_utf8(bytes.clone()).ok();
        return Ok(serde_json::json!({
            "kind": "blob",
            "hash": hash.to_string(),
            "bytes": bytes.len(),
            "utf8": text,
            "hex_preview": to_hex(&bytes[..bytes.len().min(64)]),
        }));
    }

    if db.object_store.exists(hash) {
        let raw = db.object_store.get_bytes(hash)?;

        if let Ok(obj) = from_cbor::<Commit>(&raw) {
            return Ok(serde_json::json!({
                "kind": "commit",
                "hash": hash.to_string(),
                "object": obj,
            }));
        }
        if let Ok(obj) = from_cbor::<DocManifest>(&raw) {
            return Ok(serde_json::json!({
                "kind": "doc_manifest",
                "hash": hash.to_string(),
                "object": obj,
            }));
        }
        if let Ok(obj) = from_cbor::<RunManifest>(&raw) {
            return Ok(serde_json::json!({
                "kind": "run_manifest",
                "hash": hash.to_string(),
                "object": obj,
            }));
        }
        if let Ok(obj) = from_cbor::<ChunkManifest>(&raw) {
            return Ok(serde_json::json!({
                "kind": "chunk_manifest",
                "hash": hash.to_string(),
                "object": obj,
            }));
        }
        if let Ok(obj) = from_cbor::<StateManifest>(&raw) {
            return Ok(serde_json::json!({
                "kind": "state_manifest",
                "hash": hash.to_string(),
                "object": obj,
            }));
        }
        if let Ok(obj) = from_cbor::<StateNode>(&raw) {
            return Ok(serde_json::json!({
                "kind": "state_node",
                "hash": hash.to_string(),
                "object": obj,
            }));
        }

        return Ok(serde_json::json!({
            "kind": "unknown_object",
            "hash": hash.to_string(),
            "bytes": raw.len(),
            "hex_preview": to_hex(&raw[..raw.len().min(64)]),
        }));
    }

    Err(anyhow!("hash {} not found in blob or object store", hash))
}
