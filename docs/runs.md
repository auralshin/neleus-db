# Run history

A run is one recorded step of an agent: a model call, a tool call, a prompt,
or the end of a turn. Runs are committed like everything else, so they are
immutable and content-addressed. This page covers getting runs in, asking
questions about them, and handing a trace to someone else.

## What a run holds

`model`, `provider`, `prompt`, `system_prompt`, `tools` (the tool definitions
offered), `tool_calls` (each with `tool`, `input`, `output`, `error`,
`duration_ms`), `usage` (`input_tokens`, `output_tokens`, `cached_tokens`,
`cost_micros`), `error`, `duration_ms`, `agent_id`, `trace_id`, `subject`,
and the retrieval records it used. `kind` is unset for a model call and
`tool`, `prompt`, `agent` or `end` for the other steps.

`error` is a short class such as `timeout` or `rate_limit`, not a message.
`cost_micros` is millionths of a US dollar and is stored as sent; there is no
price table.

Runs that share a `trace_id` form a trace: one task or session.

## Getting runs in

| From | How |
|---|---|
| Your own code | `POST /v1/runs`, `neleus-db runs put --file run.json`, or an SDK's run builder |
| Claude Code | `neleus-db --db <db> hook install` |
| An OpenTelemetry exporter | point it at `POST /v1/traces` |

### Claude Code

```bash
neleus-db --db ./agent_db hook install
```

This adds a command hook for `UserPromptSubmit`, `PostToolUse`,
`PostToolUseFailure`, `Stop` and `SubagentStop` to
`.claude/settings.local.json` (`--settings <path>` for another file). Each
event becomes one run in the trace named by the session id. The hook runs in
the background, prints nothing and always exits 0, so it cannot block or steer
the agent. Token counts are not in hook events and are not recorded.

Each run also keeps the event it came from, which names the working directory
and the transcript path. `show`, exports and reports leave it out. Hook runs
name no subject, so erasing a subject does not reach them.

### OpenTelemetry

`POST /v1/traces` accepts OTLP/HTTP in its JSON encoding:

```bash
export OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://127.0.0.1:7117/v1/traces
export OTEL_EXPORTER_OTLP_PROTOCOL=http/json
export OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer%20<token>,x-neleus-head=main"
```

Spans that follow the OpenTelemetry GenAI conventions (`gen_ai.*`) or
OpenInference (`openinference.span.kind`) become runs; other spans are passed
over. One request is one commit, and a span sent twice is stored once. The
OTLP trace id becomes the `trace_id`. Each run keeps the span it came from.

Protobuf and compressed bodies get a 415: set the protocol to `http/json` and
compression to none. A request may carry up to 1024 AI spans. Message content
appears only if the instrumentation is set to capture it. Spans name no
subject, so erasing a subject does not reach them.

## Asking questions

Every query names a head and answers as of one commit of it: the head's newest,
or `commit` for a past one. The answer says so:

```json
"covered": { "commit": "9f2c…", "runs_at_commit": 1840, "from_seq": 0, "to_seq": 1840 }
```

Runs are numbered in the order they were committed, in the head's own state.
`runs_at_commit` is how many there were at that commit, and `from_seq..to_seq`
is the range the query read. A run the head already holds is not numbered
twice.

```bash
neleus-db runs list --where status=error --where tool=search
neleus-db runs stats --group-by error --where from=1767225600
neleus-db runs show --trace <trace id>
neleus-db runs diff <run a> <run b>
```

Filters match exactly: `status` (`ok` or `error`), `tool`, `error`, `flag`,
`label`, `agent`, `model`, `provider`, `subject`, `kind`, `origin`, `trace`,
`chunk`, `prompt`, `system_prompt`, `from`, `to` (Unix seconds of recording).
`text` takes words that must all appear in the run's prompt, outputs or tool
data; it reads the content of every run in range, so narrow the range first.

Flags are worked out when you ask, from what the run recorded:

| Flag | Meaning |
|---|---|
| `run_error` | the call itself failed |
| `tool_error` | a tool call failed |
| `no_result` | a tool call has neither an output nor an error |
| `repeated_call` | the same tool was called with the same input again, in the run or its trace |
| `loop_end` | the run's last three tool calls are identical |
| `zero_hits` | a search the run used returned nothing |

`stats` returns totals, counts per `group_by` (`tool`, `error`, `agent`,
`model`, `flag`, `label`, `trace`, `subject`, `prompt`, `system_prompt`,
`kind`, `origin`, `provider`, `delegated_from`), `repeated_calls`, runs whose
token count is at least ten times the median (`outliers`), and, with
`expect_every` (seconds, with `from` and `to`), stretches of the window with
no matching run (`gaps`). `bucket` (seconds) splits the counts by time, for a
failure rate per hour or day.

`diff` compares two runs field by field and names the first difference in the
order a cause is usually looked for: model, provider, system prompt, tool
definitions, parameters, prompt, chunks retrieved, tool calls, error. When
the two runs searched different commits it lists the documents added between
them.

These queries read the run history, not the corpus. They are not searches and
leave no retrieval record.

## Labels, datasets, test cases

```bash
neleus-db runs label <run> wrong_answer
neleus-db runs dataset --name refund-failures --where status=error --where tool=refund
neleus-db runs fixture <run>
```

A label is a committed record that names a run; a run can carry several. A
dataset is a named, fixed list of the runs that matched a filter at one
commit. `fixture` returns a run as a test case: what went in, each tool's
recorded answer to serve as a mock, and what came out.

## Handing a trace to someone else

```bash
neleus-db runs report --trace <trace id> --out incident.html
neleus-verify --report incident.html [--public-key <hex>]
```

The report is one HTML file. It reads as a step-by-step page and carries its
own record: the commit, a state proof of how many records the trace had at
that commit, a proof of each one, and the content. `neleus-verify` needs only
the file. It rebuilds the page from the record and rejects any difference, so
the page cannot say more than the record does.

What a valid report shows: these are all the records of that trace as of that
commit, in order, unchanged. What it does not show: that the agent was right,
or that everything the agent did was recorded. Whose database the commit came
from is shown only by the commit's signature; an unsigned report shows that
the file agrees with itself. Check a signed one with `--public-key`.

`--no-content` leaves out all prompts, tool data and outputs; `--withhold
<hash>` leaves out one piece. The verifier counts what was left out, and
`--require-signature` fails a report whose commit is unsigned. The page shows
every piece the file carries: system prompt, prompt, inputs, tool data and
outputs.

The proofs are paths through the head's state, and each step of a path holds
its neighbours. So a report also carries a little of what sits beside the
trace: other traces' ids, run hashes and times, and on a small head other
state keys with their short values. `--no-content` does not remove these, and
the commit itself names its author, message and manifests.

## Lessons

```bash
neleus-db runs lesson --text "Refunds over 500 need a manager." --run <run>
```

A lesson is a document of type `lesson` whose source names the runs it came
from (1 to 16). It is searched like any document; filter with
`doc_type: "lesson"`. It carries the subject of its runs, so erasing that
subject removes the lesson. A lesson may draw on one subject's runs only.
The text is yours to write: the database does not call a model.

## Exports

`runs export --out runs.jsonl [--content]` writes one JSON line per matching
run. Every line names its `subject`, so after an erasure you know which lines
of a copy to drop.

## Tenants and erasure

Run queries follow the same rule as search: a tenant key reads only heads
under its prefix. Content that a run names by hash (`inputs`, `outputs`) is
shown only if it was stored under the same prefix as the run's head; content
sent inline always is. The SDKs store a run's inputs and outputs for its head.
Calling `POST /v1/blobs` yourself with a key that has no tenant, name the head
in `x-neleus-head`.

Erasing a subject shreds the prompts, outputs, tool inputs and outputs of its
runs. The runs stay in the history with their content gone, and `text` filters
no longer match them. Only runs written with a `subject` are reached; runs
from the Claude Code hook and from OTLP have none.

## Limits

- 1024 tool calls per run, and 1024 hashes in each of `inputs`, `outputs`,
  `retrievals` and `retrieved_chunks`; names and error classes up to 256 bytes.
- `list` returns up to 1000 runs per call; page with `after`.
- `show` returns the first 64 KiB of each piece of content. A fixture
  returns up to 64 MiB in all, and a report page shows up to 256 MiB.
- The order of a trace is the order its records were committed. OTLP spans
  arrive as they end, so a parent span follows its children, and hook events
  that overlap commit in the order they finish.
