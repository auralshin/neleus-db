"""
neleus — Python client for neleus-db agent run capture and retrieval.

Two transports, same API:

- HTTP (preferred): point at a `neleus-db serve` instance. One persistent
  process, microsecond-warm queries, no per-call process spawn.
- CLI (fallback): shells out to the neleus-db binary per call. Works with
  zero infrastructure, but pays process-spawn latency on every operation.

Run capture:

    with neleus.run(
        url="neleus://nlk_...@127.0.0.1:7117",
        provider="anthropic", model="claude-sonnet-4-6",
        agent_id="policy-reviewer-v1",
        model_parameters={"max_tokens": 1024, "temperature": 0.0},
    ) as run:
        run.system_prompt("You are a policy reviewer.")
        run.prompt(user_question)
        run.retrieved_chunks(chunk_hashes)
        response = anthropic_client.messages.create(...)
        run.output(response.content[0].text)
    # auto-commits: inputs, outputs, and retrieved chunks are now
    # content-addressed and provably linked.

Retrieval (HTTP only):

    client = neleus.connect("neleus://nlk_...@127.0.0.1:7117")
    hits = client.search("main", query="reset policy", top_k=5)
    proof = client.prove(hits["commit"], hits["hits"][0]["chunk"])
    hit = hits["hits"][0]["chunk"]
    assert client.verify(proof, hits["commit"], hit)["valid"]
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional

try:  # optional: links searches and runs to the caller's active span
    from opentelemetry import trace as _otel
except ImportError:
    _otel = None

DEFAULT_PORT = 7117


def _span_trace_id() -> Optional[str]:
    if _otel is None:
        return None
    ctx = _otel.get_current_span().get_span_context()
    return format(ctx.trace_id, "032x") if ctx.is_valid else None


class NeleusError(Exception):
    """A neleus-db call failed. Carries the server's `code`, `hint`, `status`."""

    def __init__(self, message: str, *, code: Optional[str] = None,
                 hint: Optional[str] = None, status: Optional[int] = None):
        super().__init__(message)
        self.code = code
        self.hint = hint
        self.status = status


class PolicyViolation(NeleusError): ...  # code=policy_violation
class Unauthorized(NeleusError): ...     # code=unauthorized
class Forbidden(NeleusError): ...        # code=forbidden
class NotFound(NeleusError): ...         # code=not_found
class BadRequest(NeleusError): ...       # code=bad_request


_CODE_EXC = {
    "policy_violation": PolicyViolation,
    "unauthorized": Unauthorized,
    "forbidden": Forbidden,
    "not_found": NotFound,
    "bad_request": BadRequest,
}


def _raise_http(status: int, path: str, detail: str) -> None:
    """Parse the `{error, code, hint}` envelope and raise the typed exception."""
    code = hint = None
    msg = detail
    try:
        body = json.loads(detail)
        msg = body.get("error", detail)
        code = body.get("code")
        hint = body.get("hint")
    except Exception:
        pass
    text = f"{path} -> HTTP {status}: {msg}" + (f"\n  fix: {hint}" if hint else "")
    raise _CODE_EXC.get(code, NeleusError)(text, code=code, hint=hint, status=status)


def _parse_conn_str(conn: str) -> tuple[str, Optional[str]]:
    """neleus://[<token>@]<host>[:<port>][/<path>] -> (base_url, token). `neleuss://` = TLS."""
    if conn.startswith("neleuss://"):
        proto, rest = "https", conn[len("neleuss://"):]
    elif conn.startswith("neleus://"):
        proto, rest = "http", conn[len("neleus://"):]
    else:
        raise NeleusError(
            f"not a neleus connection string: {conn!r} (expected neleus://[token@]host[:port])"
        )
    rest = rest.rstrip("/")
    token: Optional[str] = None
    if "@" in rest:
        token, rest = rest.split("@", 1)
        token = token or None
    host, slash, path = rest.partition("/")
    # A bracketed IPv6 address holds colons of its own.
    if ("]:" if host.startswith("[") else ":") not in host:
        host = f"{host}:{DEFAULT_PORT}"
    return f"{proto}://{host}{slash}{path}", token


def _split(text: str, size: int, overlap: int) -> list[str]:
    if not 0 <= overlap < size:
        raise NeleusError("overlap must be smaller than chunk_size")
    return [text[i:i + size] for i in range(0, max(len(text) - overlap, 1), size - overlap)]


def openai_embedder(model: str, *, base_url: str = "https://api.openai.com/v1",
                    api_key: Optional[str] = None):
    """An `embed` callback for any OpenAI-compatible `/embeddings` endpoint.

    `api_key` defaults to `$OPENAI_API_KEY`; local servers usually need none.
    """
    key = api_key or os.environ.get("OPENAI_API_KEY")
    headers = {"content-type": "application/json"}
    if key:
        headers["authorization"] = f"Bearer {key}"

    def embed(texts: list[str]) -> list[list[float]]:
        req = urllib.request.Request(
            base_url.rstrip("/") + "/embeddings", headers=headers,
            data=json.dumps({"model": model, "input": texts}).encode(),
        )
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = json.load(resp)["data"]
        return [d["embedding"] for d in sorted(data, key=lambda d: d["index"])]

    return embed


def connect(conn_str: Optional[str] = None, *, token: Optional[str] = None,
            embed=None) -> "Client":
    # conn_str: a neleus:// string, an http(s):// base URL, or None -> $NELEUS_URL.
    conn_str = conn_str or os.environ.get("NELEUS_URL")
    if not conn_str:
        url = f"http://127.0.0.1:{DEFAULT_PORT}"
    elif conn_str.startswith(("neleus://", "neleuss://")):
        url, parsed = _parse_conn_str(conn_str)
        token = token or parsed
    else:
        url = conn_str
    return Client(url, token=token, embed=embed)


# --------------------------------------------------------------------------- #
# transports


class HttpTransport:
    """Talks to `neleus-db serve` over HTTP/1.1 (stdlib only)."""

    def __init__(self, url: str, token: Optional[str] = None, timeout: float = 600.0):
        self.url = url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def request(self, method: str, path: str, body: Optional[dict] = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            self.url + path, data=data, method=method,
            headers={"content-type": "application/json"},
        )
        if self.token:
            req.add_header("authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:
            _raise_http(e.code, path, e.read().decode(errors="replace"))
        except urllib.error.URLError as e:
            raise NeleusError(f"cannot reach neleus-db at {self.url}: {e.reason}") from e

    def blob_put(self, content: bytes, head: str = "main") -> str:
        req = urllib.request.Request(
            self.url + "/v1/blobs", data=content, method="POST",
            headers={"content-type": "application/octet-stream", "x-neleus-head": head},
        )
        if self.token:
            req.add_header("authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read())["hash"]
        except urllib.error.HTTPError as e:
            _raise_http(e.code, "/v1/blobs", e.read().decode(errors="replace"))
        except urllib.error.URLError as e:
            raise NeleusError(f"cannot reach neleus-db at {self.url}: {e.reason}") from e

    def put_run(self, fields: dict) -> tuple[str, Optional[str]]:
        out = self.request("POST", "/v1/runs", fields)
        return out["manifest"], out.get("commit")


class CliTransport:
    """Shells out to the neleus-db binary; pays process spawn per call."""

    def __init__(self, db: str):
        self.db = db

    def cli(self, args: list[str]) -> dict:
        cmd = ["neleus-db", "--db", self.db, "--json"] + args
        try:
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.PIPE)
            return json.loads(out) if out.strip() else {}
        except subprocess.CalledProcessError as e:
            raise NeleusError(
                f"neleus-db failed (exit {e.returncode}): {e.stderr.strip()}"
            ) from e
        except FileNotFoundError as e:
            raise NeleusError(
                "neleus-db binary not found on PATH; build with `cargo build --release`"
            ) from e

    def blob_put(self, content: bytes, head: str = "main") -> str:
        with tempfile.NamedTemporaryFile() as f:
            f.write(content)
            f.flush()
            return self.cli(["blob", "put", f.name, "--head", head])["hash"]

    def put_run(self, fields: dict) -> tuple[str, Optional[str]]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "run.json"
            path.write_text(json.dumps(fields))
            out = self.cli(["runs", "--head", fields["head"], "put", "--file", str(path)])
        return out["manifest"], out.get("commit")


# --------------------------------------------------------------------------- #
# retrieval client (HTTP)


def _run_verifier(binary: str, args: list[str], data: str) -> dict:
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "input"
        path.write_text(data)
        try:
            r = subprocess.run([binary, *args, str(path), "--json"],
                               capture_output=True, text=True)
        except FileNotFoundError as e:
            raise NeleusError(
                f"{binary} not found; build it with `cargo build --release` "
                "or set NELEUS_VERIFY"
            ) from e
    if not r.stdout.strip():
        raise NeleusError(f"{binary} failed: {r.stderr.strip()}")
    return json.loads(r.stdout)


class Client:
    """Search, sessions, and proofs against a `neleus-db serve` instance.

    With `server_key` (the server's public key hex) every search's receipt is
    checked locally by `neleus-verify`. This SDK cannot sign requests.

    With `embed` (a function from a list of texts to one vector each, such as
    `openai_embedder(...)`), `put_document` stores a vector per chunk and
    `search` embeds the query.
    """

    def __init__(self, url: str, token: Optional[str] = None, *,
                 server_key: Optional[str] = None, verifier: Optional[str] = None,
                 embed=None):
        self._embed = embed
        self._t = HttpTransport(url, token)
        self._server_key = server_key.strip() if server_key else None
        self._verifier = verifier or os.environ.get("NELEUS_VERIFY", "neleus-verify")

    # chunk_size/overlap default server-side: it derives overlap from
    # chunk_size, and 64 is invalid below 128.
    def put_document(
        self, head: str, source: str, text: str, *,
        chunk_size: Optional[int] = None, overlap: Optional[int] = None,
        metadata: Optional[dict] = None,
    ) -> dict:
        body = {"head": head, "source": source, "text": text, "metadata": metadata}
        if self._embed is None:
            body.update(chunk_size=chunk_size, overlap=overlap)
        else:
            # Cut here, in characters: the vectors must match the stored chunks.
            chunks = _split(text, chunk_size or 512, 64 if overlap is None else overlap)
            vectors = self._embed(chunks)
            if len(vectors) != len(chunks):
                raise NeleusError("embed returned a different number of vectors than texts")
            body["chunks"] = [{"text": c, "embedding": list(v)} for c, v in zip(chunks, vectors)]
        return self._t.request("POST", "/v1/documents", body)

    def search(
        self, at: str, *, query: Optional[str] = None,
        embedding: Optional[list[float]] = None, mode: str = "hybrid",
        top_k: int = 10, filter: Optional[dict] = None, commit: Optional[str] = None,
    ) -> dict:
        if (embedding is None and query is not None and self._embed is not None
                and mode != "semantic"):
            embedding = list(self._embed([query])[0])
        res = self._t.request("POST", "/v1/search", {
            "at": at, "commit": commit, "mode": mode, "query": query, "embedding": embedding,
            "top_k": top_k, "filter": filter,
        })
        if self._server_key is not None:
            self._check_receipt(res, at)
        if _otel is not None:
            _otel.get_current_span().set_attributes({
                "neleus.head": at, "neleus.commit": res["commit"],
                "neleus.record": res["audit_manifest"],
            })
        return res

    def _check_receipt(self, res: dict, at: str) -> None:
        receipt = res.get("receipt")
        if receipt is None:
            raise NeleusError("search returned no receipt; start the server with --sign-key")
        v = _run_verifier(self._verifier, ["--public-key", self._server_key, "--receipt"],
                          json.dumps(receipt))
        if not v.get("valid"):
            raise NeleusError(f"receipt: {v.get('error')}")
        recorded = [h["chunk"] for h in v["hits"]]
        if (v["head"] != at or v["record"] != res["audit_manifest"]
                or v["commit"] != res["commit"] or recorded != [h["chunk"] for h in res["hits"]]):
            raise NeleusError("the server's receipt does not match what it served")

    def prove(
        self, commit: str, chunk: str, *, include_content: bool = True,
        head: Optional[str] = None,
    ) -> str:
        # Tenant-scoped keys must name one of their heads and pass include_content=False.
        body = {"commit": commit, "chunk": chunk, "include_content": include_content}
        if head is not None:
            body["head"] = head
        out = self._t.request("POST", "/v1/proofs/chunk", body)
        return out["proof_cbor"]

    def verify(self, proof_cbor: str, commit: str, chunk: str) -> dict:
        """Verify with `neleus-verify` that the proof shows `chunk` at `commit`."""
        v = _run_verifier(self._verifier, ["--chunk-proof"], proof_cbor)
        if v.get("valid") and (v.get("commit"), v.get("chunk")) != (commit, chunk):
            return {"valid": False, "error": "the proof is for another commit or chunk"}
        return v

    def session_append(
        self, head: str, session_id: str, content: str, *,
        role: Optional[str] = None, ttl_secs: Optional[int] = None,
    ) -> dict:
        return self._t.request("POST", "/v1/sessions/append", {
            "head": head, "session_id": session_id, "content": content,
            "role": role, "ttl_secs": ttl_secs,
        })

    def session_list(self, head: str, session_id: str) -> list[dict]:
        out = self._t.request("POST", "/v1/sessions/list", {
            "head": head, "session_id": session_id,
        })
        return out["turns"]

    def state_get(self, head: str, key: bytes) -> Optional[bytes]:
        import base64
        out = self._t.request("POST", "/v1/state/get", {
            "head": head, "key": base64.b64encode(key).decode(),
        })
        return base64.b64decode(out["value"]) if out.get("value") else None

    def state_set(self, head: str, key: bytes, value: bytes) -> str:
        import base64
        out = self._t.request("POST", "/v1/state/set", {
            "head": head,
            "key": base64.b64encode(key).decode(),
            "value": base64.b64encode(value).decode(),
        })
        return out["root"]

    def checkpoint(self, head: str) -> str:
        return self._t.request("POST", "/v1/checkpoints", {"head": head})["checkpoint"]

    def health(self) -> dict:
        return self._t.request("GET", "/v1/health")

    # Run history. `filters` are the fields of `POST /v1/runs/list`, e.g.
    # {"status": "error", "tool": "search", "from": 1700000000}.
    def runs(self, head: str, filters: Optional[dict] = None) -> dict:
        return self._t.request("POST", "/v1/runs/list", {"head": head, **(filters or {})})

    def run_stats(self, head: str, group_by: Optional[str] = None,
                  filters: Optional[dict] = None) -> dict:
        return self._t.request("POST", "/v1/runs/stats",
                               {"head": head, "group_by": group_by, **(filters or {})})

    def run_show(self, head: str, *, run: Optional[str] = None,
                 trace: Optional[str] = None) -> dict:
        return self._t.request("POST", "/v1/runs/show",
                               {"head": head, "run": run, "trace": trace})

    def run_label(self, head: str, run: str, label: str) -> dict:
        return self._t.request("POST", "/v1/runs/label",
                               {"head": head, "run": run, "label": label})

    def lesson(self, head: str, text: str, runs: list[str]) -> dict:
        return self._t.request("POST", "/v1/runs/lesson",
                               {"head": head, "text": text, "runs": runs})


# --------------------------------------------------------------------------- #
# run capture


class AgentRun:
    """Records one model invocation for audit and replay. Use :func:`run`."""

    def __init__(self, *, transport: Any, head: str, provider: str, model: str,
                 agent_id: Optional[str], model_parameters: Optional[dict],
                 sdk_version: Optional[str], commit_message: Optional[str],
                 author: str, trace_id: Optional[str] = None,
                 parent_span: Optional[str] = None,
                 delegated_from: Optional[str] = None,
                 subject: Optional[str] = None) -> None:
        self._t = transport
        self._head = head
        self._provider = provider
        self._model = model
        self._agent_id = agent_id
        self._model_parameters = model_parameters
        self._sdk_version = sdk_version
        self._commit_message = commit_message or f"{provider}/{model} run"
        self._author = author
        # trace_id groups runs across agent handoffs and model switches;
        # parent_span is the parent run's manifest hash (a verifiable span edge).
        self._trace_id = trace_id or _span_trace_id()
        self._parent_span = parent_span
        self._delegated_from = delegated_from
        self._subject = subject

        self._system_prompt: Optional[str] = None
        self._prompt: Optional[str] = None
        self._input_hashes: list[str] = []
        self._output_hashes: list[str] = []
        self._retrieved_chunk_hashes: list[str] = []
        self._tool_calls: list[dict] = []
        self._usage: Optional[dict] = None
        self._error: Optional[str] = None
        self._started_at: int = 0
        self._aborted = False
        self._manifest_hash: Optional[str] = None
        self._commit_hash: Optional[str] = None

    def __enter__(self) -> "AgentRun":
        self._started_at = int(time.time())
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        if exc_type is None:
            if not self._aborted:
                self.commit()
            return False
        # A failed call is recorded too, with the exception's class as its error.
        if self._aborted or not issubclass(exc_type, Exception):
            return False
        if self._error is None:
            self._error = exc_type.__name__
        try:
            self.commit()
        except Exception:
            pass  # the caller's exception wins
        return False

    def system_prompt(self, text: str | bytes) -> "AgentRun":
        self._system_prompt = _to_str(text)
        return self

    def prompt(self, text: str | bytes) -> "AgentRun":
        self._prompt = _to_str(text)
        return self

    def input(self, content: str | bytes) -> "AgentRun":
        """Store an input blob immediately; partial runs stay recoverable."""
        self._input_hashes.append(self._t.blob_put(_to_bytes(content), self._head))
        return self

    def output(self, content: str | bytes) -> "AgentRun":
        self._output_hashes.append(self._t.blob_put(_to_bytes(content), self._head))
        return self

    def retrieved_chunks(self, chunk_hashes: list[str]) -> "AgentRun":
        """Link retrieved chunk hashes: closes the RAG audit loop."""
        self._retrieved_chunk_hashes.extend(chunk_hashes)
        return self

    def tool_call(self, tool: str, input: Any = None, output: Any = None, *,
                  error: Optional[str] = None,
                  duration_ms: Optional[int] = None) -> "AgentRun":
        """Record one tool call. `error` is a short class, e.g. "timeout"."""
        self._tool_calls.append({
            "tool": tool, "input": input, "output": output,
            "error": error, "duration_ms": duration_ms,
        })
        return self

    def usage(self, input_tokens: int = 0, output_tokens: int = 0, *,
              cached_tokens: Optional[int] = None,
              cost_micros: Optional[int] = None) -> "AgentRun":
        """Token counts; `cost_micros` is millionths of a US dollar."""
        self._usage = {
            "input_tokens": input_tokens, "output_tokens": output_tokens,
            "cached_tokens": cached_tokens, "cost_micros": cost_micros,
        }
        return self

    def error(self, kind: str) -> "AgentRun":
        """Mark the call itself as failed with a short class, e.g. "rate_limit"."""
        self._error = kind
        return self

    def abort(self) -> None:
        """Suppress the auto-commit on __exit__."""
        self._aborted = True

    def commit(self, *, message: Optional[str] = None) -> str:
        """Persist the RunManifest + commit. Returns the manifest hash."""
        manifest, commit = self._t.put_run({
            "head": self._head,
            "model": self._model,
            "provider": self._provider,
            "prompt": self._prompt or "",
            "system_prompt": self._system_prompt,
            "model_parameters": self._model_parameters,
            "inputs": self._input_hashes,
            "outputs": self._output_hashes,
            "retrieved_chunks": self._retrieved_chunk_hashes,
            "tool_calls": self._tool_calls,
            "usage": self._usage,
            "error": self._error,
            "agent_id": self._agent_id,
            "trace_id": self._trace_id,
            "parent_span": self._parent_span,
            "delegated_from": self._delegated_from,
            "subject": self._subject,
            "sdk_version": self._sdk_version,
            "started_at": self._started_at or int(time.time()),
            "ended_at": int(time.time()),
            "message": message or self._commit_message,
            "author": self._author,
            "commit": True,
        })
        self._manifest_hash = manifest
        self._commit_hash = commit
        return manifest

    @property
    def manifest_hash(self) -> Optional[str]:
        return self._manifest_hash

    @property
    def commit_hash(self) -> Optional[str]:
        return self._commit_hash


def run(
    *,
    provider: str,
    model: str,
    db: Optional[str] = None,
    url: Optional[str] = None,
    token: Optional[str] = None,
    head: str = "main",
    agent_id: Optional[str] = None,
    model_parameters: Optional[dict] = None,
    sdk_version: Optional[str] = None,
    commit_message: Optional[str] = None,
    author: str = "agent",
    trace_id: Optional[str] = None,
    parent_span: Optional[str] = None,
    delegated_from: Optional[str] = None,
    subject: Optional[str] = None,
) -> AgentRun:
    """Context manager capturing one model invocation.

    Pass `url=` (+ `token=`) for the HTTP transport against `neleus-db serve`,
    or `db=` for the CLI transport against a local database directory.

    `trace_id` groups runs of one task across agent handoffs and model switches;
    `parent_span` is the parent run's manifest hash; `delegated_from` is the
    agent that handed off. Trace fields apply to the HTTP transport.
    """
    if url and db:
        raise NeleusError("pass either url= (HTTP) or db= (CLI), not both")
    if url and url.startswith(("neleus://", "neleuss://")):
        url, parsed = _parse_conn_str(url)
        token = token or parsed
    if url:
        transport: Any = HttpTransport(url, token)
    elif db:
        transport = CliTransport(db)
    else:
        raise NeleusError("pass url= (HTTP) or db= (CLI)")
    return AgentRun(
        transport=transport, head=head, provider=provider, model=model,
        agent_id=agent_id, model_parameters=model_parameters,
        sdk_version=sdk_version, commit_message=commit_message, author=author,
        trace_id=trace_id, parent_span=parent_span, delegated_from=delegated_from,
        subject=subject,
    )


def _to_bytes(value: str | bytes) -> bytes:
    return value.encode() if isinstance(value, str) else value


def _to_str(value: str | bytes) -> str:
    return value if isinstance(value, str) else value.decode()
