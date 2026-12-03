# Polishing Workflow And Candidate Convergence

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

## Combined Review

Combined mode uses independent Worker/Reviewer bootstrap discovery and
reconciliation, all active roles, and independent source checkpoint forks.
Unresolved bootstrap or validation-migration disagreement pauses for explicit
retry without Arbiter. Independent remains the default and recommended mode.

After `POLISH`, Worker `CHECK_AND_FIX` and a separate read-only `CLEAN_CONFIRM`
must converge before independent `REVIEW`. Durable `primaryFindings` retain
self-findings for direct fixing; they never replace independent findings or
enter dispute/override/arbitration routes. Candidate confirmation and independent
approval bind the same fingerprint. `FINALIZE` follows, then independent Reviewer
`CONFIRM` covers the formatter's result and validation evidence before `HANDOFF`.

Independent findings retain the full fix, dispute, withdrawal, exact override,
and fresh finding-arbitration workflow. Content-changing repairs restart primary
convergence and invalidate dependent approval; unchanged resolution can reuse
current finalization only after both candidate gates reconverge. Neither primary
exhaustion nor non-finding failures permit arbitration. Corrections use existing
bounded ledgers and counters, including exact-once interrupted correction charging.
Every agent still lacks index authority. The runner alone stages the accepted
handoff and never creates a polishing commit. Proved empty accepted results
complete directly from terminal confirmation with their original index bytes.
See [the completion gate](handoff.md#handoff-and-completion-gate).

State version 13 adds `primaryFindings`. The version-12 leased migration initializes
it empty and preserves saved mode, budgets, approvals, and completed handoff
recovery. Missing legacy mode remains independent.

## Workflow

The explicit persisted states are:

```text
CLARIFY
BOOTSTRAP
POLISH
REVIEW
CHECK_AND_FIX
CLEAN_CONFIRM
FINALIZE
CONFIRM
RESOLVE_FINDINGS
HANDOFF
WAITING_FOR_USER
DONE
FAILED
```

`CHECK_AND_FIX` and `CLEAN_CONFIRM` are lazy and combined primary-convergence states.
`REVIEW` is the independent candidate-review state, while `CONFIRM` owns
the mode-specific terminal read-only confirmation. Only runner-owned transition
code advances the workflow.

### Polish

The Worker starts a fresh work checkpoint with the validated inputs, current
change-set fingerprint, resolved context, active blockers, and bounded decision
history. It receives workspace-write access and brings the whole existing
change set to a correct, idiomatic, minimal result, follows the task and project
conventions, and performs a concise self-review. Finding fixes reuse this
checkpoint. The Worker may add or remove safe workspace content when
correctness requires it. It must not stage or unstage changes, alter the index
or other Git metadata, create a commit, change `HEAD` or refs, reconfigure
remotes or Git identity, or perform a remote write. The runner owns final
staging after candidate convergence, finalization, and the distinct terminal
confirmation pass.
The complete and recovery prompt for each Worker and Reviewer checkpoint treats
project `.agents` changes as authorized only when the user's task explicitly
requires them; otherwise the role neither makes nor approves those changes.
Compatible continuation turns inherit this responsibility from their native
session without repeating it. A violation follows the ordinary finding-and-fix
path and never reopens user questions.

Polishing, lazy or combined `CHECK_AND_FIX`, and finding-resolution prompts
receive only the exact command text selected in persisted `trustedValidation.commands`.
The bounded projection accompanies complete, continued, reconstructed, and
correction requests and is an empty array for an empty selection. It does not
reload configuration, expose executable vectors or provider settings, or repeat
the complete validation inventory. Inventory-reporting and `NOT_RUN`
instructions remain in their existing bootstrap and finalization contexts.

Established required-check execution and attestation belong exclusively to
`FINALIZE`. Selected runner-trusted commands never execute inside agent turns.
Their agent-sandbox limitations must not cause `BLOCKED` or prevent applicable
content repairs and semantic review; the runner executes the persisted exact
vectors during `FINALIZE`. Explicit owner and timing assignments bind
validation work by its actual purpose, scope and evidence rather than its
label, so these turns neither run nor claim work reserved for another owner or
later checkpoint. Permitted source inspection and focused development tests
stay development evidence even when they overlap a reserved check, which still
runs in full under its owner.

An external environment constraint affecting nondelegated work pauses at
`POLISH` without discarding safe Worker changes. Any stale candidate,
finalization, and terminal-confirmation results are invalidated before the pause.

The initial report is flat. Plain text is single-line, nonblank after
trimming, at most 4,000 UTF-16 code units, and free of U+0000–U+001F,
U+007F–U+009F, U+2028 and U+2029. Inactive strings are `""` and inactive
arrays are `[]`.

- `COMPLETED` carries only a nonblank concise Markdown `summary` of at most
  20,000 UTF-16 code units; ordinary newlines are allowed, but NUL, U+2028 and
  U+2029 are not.
- `BLOCKED` carries a plain-text `reason` and 1–32 plain-text `evidence`
  entries.
- `VALIDATION_POLICY_BLOCKED` carries a plain-text `reason` and exactly three
  ordered plain-text `evidence` entries.
- `PRODUCT_DECISION_REQUIRED` carries plain-text `question` and `whyBlocked`,
  1–32 plain-text `evidence` entries and at most 16 plain-text `options`.

The schema adds only anchored negated-class `pattern` keywords with `\uXXXX`
escapes and keeps its existing `maxLength` and `maxItems` bounds. The OpenAI
Structured Outputs subset used by Codex lists `pattern`, which the
adapter-owned Codex allowlist accepts without lookaround or backreferences.
Anthropic's structured outputs support simple patterns without backreferences,
lookaround or word boundaries, and Claude Code `--json-schema` validates the
final result against the unchanged forwarded schema. Length keywords are not
shared, because Anthropic lists `minLength` and `maxLength` as unsupported, so
POLISH gains none. These rules stay in guidance and the deterministic
normalizer, which remains authoritative: status-dependent rules, since Codex
rejects root `anyOf` and conditional keywords; nonblank checks after
JavaScript `trim()`, since a provider `\s` need not match it; and UTF-16
length bounds.

When that normalizer rejects a returned report, the run fails terminally with
one bounded `worker/polishing` field and constraint, such as `evidence` and
`empty-array`, and CLI/MCP evidence `polishing: evidence (empty-array).`. No
rejected value is retained, and field and constraint pairs the normalizer
cannot emit reduce to `result/semantic-contract`, including when a saved run
is read. Except for the one restatement below, there is no resume action,
retry or restatement.
Missing results and provider structured-output failures keep their existing
classification and retry routes.

#### Completion-report restatement

One narrow rejection may be restated once. All of these must hold: the
rejected report is from the first ordinary `POLISH` invocation
(`polishStarted` was `false` before the turn and no availability retry
intervened); the writable turn settled normally, retired and recorded its
session; no repair is pending (`pendingCorrection` is false, `polishSummary`
is `null`, findings and previous findings are empty, there is no stagnation
direction, `fixRounds` is zero and no restatement record exists); no source
session was supplied; the report passed the exact-field, size and status
checks with status `COMPLETED`; and its bounded diagnostic is one of
`summary/concise-markdown-up-to-20000-characters`, `reason/empty-string`,
`question/empty-string`, `whyBlocked/empty-string`, `options/empty-array` or
`evidence/empty-array`. Every other rejection, status, checkpoint, legacy run,
provider or permission failure, malformed envelope and missing report keeps
the terminal handling above.

Before offering, the workflow re-proves the frozen context without publishing:
a non-reporting configuration check, strict input inspection, an unchanged
index fingerprint and repository baseline, unchanged frozen guidance and a
readable effective validation infrastructure. Any failed proof keeps the
original terminal `FAILED` with its diagnostic. Otherwise one transition pauses
with `polish_report_rejected`, the bounded diagnostic and `resumeState`
`POLISH`, and records an `offered` restatement bound to the infrastructure
fingerprint and a binding fingerprint of the inputs, counters, settings,
guidance, trusted validation, repository baseline and Worker configuration.
Edits, the index and counters are unchanged; nothing is accepted or staged.

The only action is the null resume of that exact offer; any other action, and
any action for another pause over an offered or consumed record, is rejected.
An operator pause over the offer restores it without authorizing it, and the
Runner defers its pre-workflow provider probes for this resume. Entry order is
fixed: a canceled run returns, an operator stop reconciles, a terminal run
returns, then the offer is consumed or an already consumed attempt is settled,
and only then does the existing flow run. A `settled` record is inert and later
ordinary work, including a writable `POLISH` after a product decision, runs
under it unchanged.

Consumption first runs the bound scope check, then durably records the
`consumed` record at an unpaused `POLISH` checkpoint, and only then runs the
deferred dispatch probes for each active non-Arbiter role. Ownership and
configuration failures propagate; authentication and output exhaustion pause
for `POLISH`; a recoverable failure pauses as `backend_unavailable`; any other
probe failure runs the bound scope check and then fails with the retained
diagnostic. Every later resume of those pauses settles the consumed attempt and
never dispatches.

The bound scope check has three outcomes. It checks, in order, project
configuration (recording refusal evidence while the consumed attempt holds its
turn), inputs, the repository with its index and controls, frozen guidance and
the offered infrastructure fingerprint. Each failed safety check publishes its
existing stop and returns `false`; a configuration refusal throws the existing
configuration error. Only after all pass does it compare the binding
fingerprint: a mismatch throws the terminal report failure with the retained
diagnostic, otherwise it returns `true`. A `false` result ends report handling:
no dispatch, classification, further scope check or failure follows, so a
published stop is never replaced by `FAILED`. Existing turn cleanup still
retires a started turn after an acknowledged stop.

The restatement is one fresh read-only Worker invocation limited to a single
native turn. Its turn start publishes `startedAfter` in the same write that
records the turn, the bound scope check runs immediately before the adapter
call, and no catalog, authentication, output-exhaustion, availability or
inactivity disposition applies. Once the call is attempted, an inconclusive
Git comparison keeps the turn active for recovery. A verified repository
write publishes `read_only_agent_mutated_repository` together with retirement.
A valid `COMPLETED` report, re-checked after retirement, settles the record and enters
the ordinary candidate checkpoint with all existing gates; anything else,
including a provider failure, missing result or unusable session, fails
terminally once with the retained diagnostic. The child is recorded under a
fixed restatement context and never becomes the Worker's continued session.

A consumed attempt that is resumed or recovered is never dispatched again. Owned
execution must already be retired. Recovery reconciles an active turn read-only
and checks frozen inputs, guidance, and infrastructure before retiring it.
Verified drift publishes its safety stop in the retirement event, including
when a configuration guard's outcome remains unknown. If recovery cannot
complete reconciliation, it keeps the active turn and guard evidence for a
later retry. A published safety stop retains its reason and evidence through
configuration handling and operator reconciliation, even after the original
drift is corrected. After quiescent reconciliation, cancellation may retire
the turn while keeping an interrupted guard's outcome unknown. Without an
existing stop, recorded configuration refusal evidence publishes
`project_configuration_changed`. The bound scope check precedes the terminal
report failure when there is no recorded refusal.
