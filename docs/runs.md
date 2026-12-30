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
| Claude Code sessions already on disk | `neleus-db --db <db> hook import <path>` |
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

To sign each recorded commit, name an ML-DSA-65 seed file (see `key
generate`) before `install`:

```bash
neleus-db --db ./agent_db hook --sign-key ./agent.key install
```

A report of that session then passes `neleus-verify --report --public-key`.
Running `install` again rewrites the hook already there, with or without a
key. A report carries the head's newest commit, so an unsigned commit made
later, such as `runs label` from the CLI, leaves the next report unsigned. The
agent runs as the same user and can read the key file: the signature shows
the record came from that key's holder and has not changed since, not that
the agent could not have written it.

Each run also keeps the event it came from, which names the working directory
and the transcript path. `show`, exports and reports leave it out.

Hook runs name no subject unless you give one, and erasing a subject reaches
only runs that name it:

```bash
neleus-db --db ./agent_db hook --subject user-123 install
```

`hook --subject <id> import <path>` does the same for session files. Use the
same subject each time: a session recorded again under another subject is
stored a second time.

### Claude Code sessions already on disk

```bash
neleus-db --db ./agent_db hook import ~/.claude/projects/<project folder>
```

`<path>` is one session `.jsonl` file or a folder; in a folder only the
session files directly inside it are read, so subagent files are not. Each
prompt, each finished tool call and each end of a turn becomes one run in the
trace named by its session id, with the time the file gives. A tool call
with no result yet, thinking and server-side tools are left out, and so are
token counts and the rows the app writes itself, such as slash commands and
interruptions. Add `--sign-key <file>` before `import` to sign the commits.

Each file is one commit. Importing again adds only what is new, so a session
that is still running can be imported more than once. A session the hook has
recorded on the head is left out whole, and the command says how many were.
A line that is not JSON, a step with no session id or time, and a step the
store refuses are counted as unreadable; the rest of the file is still
imported.
Lists, `from`, `to` and time buckets place an imported run at the time the
file gives, not the time of the import. Each run keeps the lines it came
from, which name the working directory; `show`, exports and reports leave
them out.

The session file format is Claude Code's own and is not published. This was
checked against files written by the desktop app, versions 2.1.215 to
2.1.358, and not against files written by the terminal CLI.

### Capturing to a server

`hook` and `hook import` also write to a `serve` instance. Name it with
`--url`, or save it once with `use` (see [cli.md](cli.md)):

```bash
neleus-db use neleus://<token>@host:7117
neleus-db --url http://host:7117 hook install
neleus-db hook import ~/.claude/projects/<project folder>
```

`install` writes the URL into each hook command and never a token: it stops
if the URL it is given carries one. The hook reads the token from the config
file `use` wrote, or from `NELEUS_DB_TOKEN`. `--sign-key` is refused with a
URL, because the server signs its own commits. `--subject` is sent in the
`x-neleus-subject` header.

One hook run is given 5 seconds in all. When the server cannot
be reached, times out or answers with a 5xx, the event waits in a queue file
and the hook still exits 0. The next event first sends what is waiting, oldest
first, and stops at the first one that cannot be sent. An event turned away for its token
(401), for load (408, 429) or with a 404 waits too, with one line on stderr: a
404 means the URL does not lead to this route, as with an older server. An
event the
server refuses with any other 4xx is dropped with one line on stderr, and so
is an event over 8 MiB, which is never sent. There is one queue file per
server URL, head and subject, in `queue/` beside the config file, readable by
its owner only. A
queue holds at most 64 MiB; past that, new events are dropped with one line on
stderr.

A waiting event keeps the time the hook saw it, sent in the `x-neleus-time`
header, so an event that is sent twice is stored once. As with a folder, two
events of one session that match in every field and are seen in the same
second are one run. A line that a stopped hook left half-written in the queue
is dropped with one line on stderr. A `--head` or `--subject` holding a line
break is refused.

`hook import` first sends the events waiting for the same head and subject,
and stops if one is left: a session is not stored once from its file and again
from the hook. It then uploads each session file and prints the same summary.
A file over 64 MiB is sent in parts; a part also carries the earlier lines
whose tool calls have no result yet, so a call and its result still meet. The
server stores what it is sent 1024 lines at a time, each one commit, and a
write that is waiting goes in between two of them, so other writes are not
held up for the whole file. A single line over 64 MiB is
counted as unreadable. A request that fails stops the import with an error;
run it again to continue.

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
appears only if the instrumentation is set to capture it.

A span's subject is its `user.id` attribute, else its resource's `user.id`,
else the request's `x-neleus-subject` header. A span with none of them names
no subject, and erasing a subject does not reach it.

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
`chunk`, `prompt`, `system_prompt`, `from`, `to` (Unix seconds).
`text` takes words that must all appear in the run's prompt, outputs or tool
data; it reads the content of every run in range, so narrow the range first.

Time means when a run happened: its `started_at`. `from`, `to`, the order of
`list` and `export`, `bucket` and `expect_every` all go by it, so a session
imported today is found at its own date. `started_at` is what the sender
said; `recorded_at` is the database's clock at the commit, and a run dated
later than it was recorded counts at `recorded_at`. Runs with the same time
keep the order they were committed in. To page, pass `after` the `seq` of the
last run of the page before, with the same filters; name a `commit` to keep
pages steady while new runs arrive.

A query with `from` skips everything committed before it. A query with only
`to` reads every run's record, because an old step can be committed at any
later time.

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
in `x-neleus-head`. A commit refuses a run whose prompt was stored under
another prefix, and a dataset made on another head. It also refuses a run
that names a blob an erasure took: content you stored yourself and had not
yet named in a commit goes with a subject whose content is the same bytes.
Store it again and name the new hash.

Erasing a subject shreds the prompts, outputs, tool inputs and outputs of its
runs. The runs stay in the history with their content gone, and `text` filters
no longer match them. Only runs written with a `subject` are reached; runs
from the Claude Code hook, from imported session files and from OTLP have one
only if it was given when they were captured (see Getting runs in).

## Limits

- 1024 tool calls per run, and 1024 hashes in each of `inputs`, `outputs`,
  `retrievals` and `retrieved_chunks`; names and error classes up to 256 bytes.
- `list` returns up to 1000 runs per call; page with `after`.
- `show` returns the first 64 KiB of each piece of content. A fixture
  returns up to 64 MiB in all, and a report page shows up to 256 MiB.
- The order of a trace is the order its records were committed. OTLP spans
  arrive as they end, so a parent span follows its children, and hook events
  that overlap commit in the order they finish.
