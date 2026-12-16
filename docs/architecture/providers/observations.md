# Provider Observations

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

Turn requests also accept an optional synchronous `onObservation` consumer.
`src/agents/observations.js` owns the strict public
`normalizeProviderObservation` contract; native mapping stays in each provider.
Consumers receive frozen, payload-free records once an attempt is sealed, with
request-local `attempt` and `turn` ordinals (each bounded to three),
`kind: primary|recovery|compaction`, `outcome: completed|failed|incomplete`, and
`accounting: missing|incomplete|reported`. These are diagnostic observations,
not workflow state, progress, retry decisions, or proof of an effect. Without a
consumer, response shapes and execution selections are unchanged.

## True-Command Receipt Sidecar

A receipt-aware producer may call `onObservation(record, sidecar)` with a
transient `{ trueCommandReceipt }` beside the unchanged native record; Codex
and legacy producers pass none. `normalizeTrueCommandReceipt` accepts `null` or
exactly `{ result, stages, otherOutput }`: `result` is `succeeded`, `exit_125`,
`failed_other`, `missing` or `inconclusive`; `stages` holds at most four ordered
`COMMAND_REFUSAL_STAGES` entries and is nonempty only for `exit_125`; and
`otherOutput` may be true only for `exit_125` or `failed_other`. It returns a
frozen copy. The receipt never becomes a native record field, so
`normalizeProviderObservation` still rejects a record that carries it.

The Runner binds a sidecar first-record-wins to the native record it accepts
for that `attempt:turn` key, in the same step. A duplicate callback for an
accepted key leaves both unchanged, even when only the duplicate supplies a
receipt. A rejected record drops its sidecar, and an invalid sidecar on an
accepted record counts as `inconclusive`. The receipt reports only what the
provider returned; it proves neither a refusal predicate nor its writer.
[Terminal activity summary](../state/observations.md#true-command-summary)

## Claude True-Command Receipt

Claude produces the receipt from the result of its unique foreground Bash
`true` use. All receipt evidence comes only from records bound to the session
established by init; pre-init and foreign records are never evidence. Receipt
tracking never throws and never changes progress, tracking limits, protocol
outcomes or failures, and it retains no result text, prose or other input.

Only a complete assistant message, with role `assistant` and a message ID, can
establish the candidate: a `Bash` use whose record input has `command: "true"`
and no `run_in_background` other than `false`. Every identifiable `tool_use`
and `tool_result` in an assistant or user record, including one in a malformed
message, still records conflict evidence for its ID in a map bounded to 16,384
IDs. A same-session `task_started` records background evidence regardless of
the progress window. The candidate input is reduced to a digest of its
iterative sorted-key canonical JSON, bounded to depth 32 and 4,096 UTF-16
units. A sticky inconclusive state follows when the map overflows, a
fingerprint fails, the candidate ID already has evidence, a second Bash `true`
use appears, a Bash `true` use has any `run_in_background` value other than
absent or `false`, a Bash `true` use sits in a malformed message, a
same-session `task_started` names the candidate ID before, during or after the
progress window, or a later use of the candidate ID is not an identical replay
in a complete message. A `task_started` for another ID does not by itself
disqualify the candidate, subject to the evidence-map bound. Identical
replays, before or after the result, change nothing; changed input, name or
framing does.

Only a complete user message can classify the candidate's result; one in
another message, or a second result, is inconclusive. A non-error result with
string or all-text content is `succeeded`. An error result of at most 4,096
units is split into nonempty lines whose first line must be `Exit code <n>`:
125 gives `exit_125` with up to four ordered exact refusal markers, and any
other line sets `otherOutput`; another code gives `failed_other`, whose
`otherOutput` reports any following line, markers included. Any other shape is
inconclusive, and markers in other results are never read.

The receipt is conclusive only when the adapter accepted a normally exited
terminal: a validated success after its fork and continuation checks, a
lineage-checked Claude error result after process success, or the same error
result after an integer exit code from 1 to 255 without a signal. The finished
stream must also hold a terminal payload whose session matches the
lineage-checked session. Truncated, signalled, denied, invalid or missing
terminals never qualify. Without acceptance, an observed candidate or conflict reports
`inconclusive`, which takes precedence over `null`; `null` means no Bash `true`
use was seen, and `missing` means an accepted candidate had no result.

## Observation Contract and Native Mapping

`last` and `cumulative` are separate nullable snapshots; `cumulativeScope` is
`thread` or `attempt`. Each snapshot contains nullable `inputTokens`,
`cachedInputTokens`, `cacheWriteInputTokens`, `outputTokens`,
`reasoningOutputTokens`, and `totalTokens`. `contextCapacity` is separately
nullable. All numeric evidence must be nonnegative safe integers. Unknown
values remain null, including unavailable totals; snapshots are never summed.
`inputIncludesCached` and nullable `outputIncludesReasoning` preserve provider
inclusion rules: cached input and reasoning are never added again to inclusive
input/output counters. `commandCompletions` and `compactions` count deduplicated
observed facts, each bounded to 16,384; `factsIncomplete` marks rejected excess
facts. Retirement-generated progress never increments observed completions.

Codex maps public `thread/tokenUsage/updated` notifications. `last` describes
the last model request and `total` is cumulative thread usage, including cached
input within input and reasoning within output. Private exact thread/turn IDs
route up to 1,024 pre-reply facts and matching late usage, including earlier
turns in the same attempt, until sealing after transport shutdown. Compaction
binds to the adapter-validated completion identity, discards mismatching
provisional facts, and retains failed or interrupted compaction usage as
incomplete accounting without confirming successful compaction. Successful
confirmation and its native item count as one fact. Duplicate terminal frames
cannot revise the first correlated outcome.
Thread-cumulative snapshots must respect turn order; matching late earlier-turn
usage remains acceptable within the surrounding accepted totals. Last-request
counters cannot exceed their corresponding cumulative counters. Unrelated,
stale, malformed, unsafe numeric, and regressing cumulative evidence is rejected.
`reported` requires usage observed after a successful terminal notification;
earlier-only or failed-turn usage remains `incomplete`, and absent valid usage
is `missing`. Even a reported snapshot does not establish historical failed
response accounting. Internal compaction and retry turns retain distinct ordinals.

Claude rejects observation facts outside the selected continuation or fork
lineage. It maps its session-checked terminal result's `usage` to attempt-cumulative
input, cache-read, cache-creation, and output counters. Input excludes cache
counters; separate reasoning and total usage remain unknown. A single model's
reported context window may supply capacity; multiple models do not imply one
aggregate capacity. Successful terminal usage is `reported`; failed accounting
is incomplete. Bash tool results, correlated background task completions, and
validated compaction boundaries supply bounded facts. Neither provider exposes
native identities, model keys, commands, payloads, diagnostics, or timestamps in
observations. Consumer failures are redacted and cannot replace an established
protocol, ownership, isolation, permission, cleanup, or effect failure.
During Codex shutdown, bounded protocol parsing continues to collect matching
observation facts without dispatching progress or retaining more notifications.
Late server requests and malformed frames fail inside the client; subsequent
frames cannot replace the first protocol failure. Proven process retirement
clears outstanding progress even when shutdown reports a protocol error.

The installed Codex CLI 0.163.0 public schema was inspected using model-free
`app-server generate-json-schema`: `turn/start` has no numeric generation-budget
field. Context-window and effort controls are not generation-budget controls.
The [official model contract](https://developers.openai.com/api/docs/models/gpt-6.1-sol)
lists a 128,000 maximum output-token ceiling; it does not establish a Codex
override or an effective service cap for this execution. The reviewed source
context supplied that ceiling; live documentation retrieval was unavailable
during implementation. Effective output limits and historical failed-turn usage
remain unknown. No output-budget option or byte-to-token conversion is added.
