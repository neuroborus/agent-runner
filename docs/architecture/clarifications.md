# Clarification Lifecycle

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

Execution state version 44 and polishing version 24 persist `clarificationRoot`.
New runs freeze the configuration-owned infrastructure root (the canonical target
without selected configuration), and derive
`<artifactPath>/agent-runner/<run-id>/clarifications.md`. Every transcript read,
creation, append/recovery, editor authorization, answer, freeze, compatibility
check and product decision uses that same confinement owner. Public CLI/MCP
projections retain the exact transcript path without configuration contents.

Explicit migrations preserve the legacy repository root, transcript, pending
append/edit authorization, hashes, receipts, workspace policy and consumed
allowances. A legacy run paused before preflight keeps a null selection until
Git discovery supplies its original repository root; current configuration never
relocates it. Runner verifies the owner against protected configuration or the
legacy repository; pipeline validators bind the derived transcript and pending
edit without reading configuration protection. Git baselines allow only the
transcript actually inside their worktree; external transcripts add no target Git
exemption. Custom directory policies keep
only their exact declared artifact exemption. External operations reuse the
infrastructure lease alongside target exclusion, retain configuration identity
and ancestry checks and confined real parents, and cannot overlap task, state,
configuration, output or Git/provider controls, including their aliased targets.
Every transcript operation inspects controls from both the target workspace and
frozen infrastructure owner, and revalidates enclosing-worktree ignored/untracked
status through the existing workspace and Git owners. Answer previews remain
read-only; submission and cold append recovery hold the existing leases.
A descriptor's `clarificationFreezeReacquisition: true` (Polishing only) lets
the Git READY freeze and refreeze precheck reacquire controls once. After stop
and configuration checks, the first pass records both owners' route evidence; a
controls-only listing race keeps that owner's partial evidence and protected
paths and stops the pass. The existing overlap check then runs on those paths
before any retry, followed by another stop and configuration check, one fresh
bound traversal of every owner, the overlap check over all collected paths and
the unchanged ignored/untracked check. Either success path ends with a final
stop check before the freeze. A repeated race, binding change or other guard
failure is terminal and carries a fixed `clarificationCheck` label; stop and
configuration failures keep their routes, and the freeze runs at most once
without other effects. The Runner passes the guarded-use stop check as the
neutral `beforeUse` hook.
A descriptor's `clarificationBootstrapReacquisition: true` (Plan Execution only)
grants the same single bound retry to a Git transcript read only when the
workflow passes the explicit internal routing argument
`{ controlReacquisition: "bootstrap" }`, which the Runner strips before calling
the transcript service. Plan Execution passes it only for the pre-turn read of
the frozen transcript in `BOOTSTRAP`, decided from its current checkpoint. The
hook order is the same: stop, first pass, overlap check, stop and configuration
recheck, bound retry, ignored/untracked check and a final stop check before the
single read. The unfrozen compatibility read before a refreeze, the freeze,
other reads, stop reconciliation, directory runs, plan authoring, audit,
previews, submissions and other transcript operations keep the single-pass
precheck.
This grants only Runner transcript effects, never provider outputs,
parent writes, staging or commit authority.

Every pipeline starts with an explicit, pipeline-owned `CLARIFY` state. Its
primary agent studies the task and repository read-only, then returns `READY`,
structured questions whose answers could materially change the required
behavior, scope, or planned work, or a pipeline-owned blocking outcome.
`--clarify` opens the text editor before that turn so the user can add context
proactively; otherwise the editor opens only when the agent asks a question.

The fixed protocol limit is three agent question rounds for every pipeline.
Empty artifacts and authorized editor closes without changes consume no round.
Exhaustion pauses instead of extending the dialogue indefinitely; this is an
ambiguity-resolution bound, not a configurable duration or workflow budget.

The root runtime owns the common mechanics under `src/clarifications/` behind
its public `index.js`: creating the `clarifications.md` artifact, invoking
`$VISUAL` or `$EDITOR`, appending question rounds, and hashing the result.
Pipelines own the artifact location, prompt, round limit, transition out of
`CLARIFY`, and safe re-entry after an exceptional product decision. This is a
bounded preparation protocol, not a general chat or dialogue engine.

Audit state version 10 journals question appends through the clarification
service's existing `persistAppend` callback before transcript replacement.
Its closed nullable intent binds exact normalized questions, round, prior/result
hashes and checkpoint settlement data. Before replay it verifies protected
non-transcript inputs, workspace/control ownership and checkpoint bindings,
then accepts only prior bytes or the exact journaled result. `resultHash`
reconciles an already completed replacement without duplicating it or invoking
another role. Verified readback precedes one atomic hash/round/editor-request
publication that retires intent and clears accepted correction/recovery feedback;
only then may an editor open. Interrupted replacement or publication retains
proof for supported resume, while unexpected edits remain non-resumable.
The descriptor migrates legacy absence to null without inferring append
authority. Audit operator-stop reconciliation only inspects this proof and
retains intent; it never appends, creates an editor window or accepts an answer.
Existing init and coding settlement append owners remain independent.

Plan-authoring state version 9 applies the same journal-before-replacement
protocol to question rounds and supported product decisions. Its closed intent
binds normalized payload, numbering, prior/result hashes, original checkpoint,
pipeline/input/accounting/lineage fingerprint and Arbiter settlement marker.
Recovery precedes interrupted-turn transcript inspection and role dispatch,
retains commit/custom selection and directory guards, and publishes hash,
once-only accounting and the editor request atomically with intent retirement.
Product decisions preserve existing draft/review invalidation and consecutive
stagnation reset without renewing cumulative revision or arbitration allowances.
Legacy absence migrates to null without authority. Stop reconciliation only
verifies proof; unsafe input remains blocking and transient read/write failures
retain bounded resumable diagnostics. Editor authorization stays separate from
append intent, including unanswered material-window renewal.

Plan-execution state version 43 extends that contract to question rounds and
supported nonsettlement product decisions, without competing with
`writableResult.productDecision`. Its closed intent retains normalized payload,
number, prior/result hashes, the producing checkpoint fingerprint, suspended
state, inspected validation infrastructure, lineage requirements and any
arbitration report required for settlement.
Protected inputs, repository/controls and applicable custom accepted-output
bindings precede replay; verified readback precedes atomic hash/count/editor
publication with the established invalidations and once-only report retention.
Recovery precedes interrupted-turn inspection and fresh role work. Legacy
absence migrates to null without authority. Bounded read/write interruption
retains resumable intent, while changed inputs/bytes/controls remain
non-resumable. Operator stops only inspect append proof and retain intent;
existing writable-result and commit effects keep their independent ownership.

Execution's terminal `CONFIRM` product-decision route retains finalization
evidence while preparing the append that suspends to `IMPLEMENT`. Append
inspection measures the deduplicated established and retained-finalization
infrastructure inventories before intent creation/replay and after transcript
readback, before editor authority. Ignored finalized-only files therefore remain
protected even when ordinary content snapshots are unchanged. Measurement uses
the existing fingerprint owner, including selected-file composition and
ordinary/legacy domains, independently of the finalization evidence tuple.
Missing or changed infrastructure retains the original intent and accounting
under the existing validation-infrastructure safety pause. No state shape or
version changes, and recovery never rebinds an old intent to observed bytes.

Audit, plan-authoring and plan-execution compare the service's returned hash
with the durable append intent's `resultHash` before publication. A mismatch
persists the owning non-resumable rejection (`input_changed` for audit,
`clarifications_changed` for authoring/execution), retaining the complete intent,
prior hashes, checkpoint, counters and unsettled work without editor authority.
Fresh workflow or cold Runner/store recovery and verification-only stops keep
that rejection even when later bytes match the prior or result hash. This uses
the existing strict intent and pause contracts without a state-version change;
transient I/O and unknown publication failures retain their existing policies.

Polishing state version 23 extends the same protocol to question rounds and
supported product decisions outside `resolutionCorrection.productDecision`.
Its pipeline-owned closed intent retains exact normalized payload, prior/result
hashes, next numbering, producing checkpoint fingerprint, safe re-entry state,
inspected infrastructure and optional arbitration report. Replay verifies
protected inputs, repository/content/controls, frozen guidance and applicable
infrastructure, including additions in retained finalization evidence, before
accepting prior or exact result bytes. Verified readback precedes atomic
hash/count/work-invalidation/editor publication and intent retirement, retaining
the existing correction and arbitration accounting rules.
Recovery precedes interrupted-turn inspection and fresh role work; stop handling
only verifies proof and retains intent. Legacy absence migrates to null without
authority. Bounded transient append diagnostics remain resumable, while proven
input/control drift remains non-resumable. Finding-resolution settlement and
runner-owned handoff keep their independent effect ownership.

For an already-published pending append, the service renders the saved question round
or product decision and tests the valid separators at the end of the prior
transcript. It requires the prior prefix to match the saved hash and the
regenerated complete transcript to equal the current bytes. A matching result
hash alone grants no editor authorization. Polishing verifies the live
infrastructure before replay and matches a stagnation append to its saved
decision intent.

New appends preserve a leading UTF-8 byte-order mark. A legacy append that
removed the mark can recover when the prior hash includes that mark and the
legacy rendering matches the exact saved result bytes.

The transcript reader retains its existing error codes and 1 MiB limit. Its
size, regular-file/single-link and UTF-8 decoding guards add optional
`constraint` metadata of `file_size`, `isolated_regular_file` or
`invalid_encoding`, respectively. Path resolution also tags a positively observed
link, directory or shared-inode transcript with `isolated_regular_file` under its
existing `ERR_UNSAFE_CLARIFICATION_PATH` code. These tags grant no edit, retry
or continuation authority.

`writeEditAnswers` accepts an optional Runner-owned `inspectRead` callback. It
wraps only the initial transcript inspection and the confined replacement
recheck, before any write. Answer validation, replacement effects and post-write
readback remain outside that callback. Callers without it retain the existing
error and exact-hash replay behavior.

Bound answer presentations are optional and pipeline-selected. `appendQuestionRound`
accepts an `instance` that wraps the unchanged round rendering in unique
`agent-runner:round` delimiters. `prepareEdit`, `previewEditAnswers` and
`writeEditAnswers` accept `answerRound` with `{ instance, number, questions }`.
Preparation verifies the exact unanswered presentation in the accepted pre-window
bytes and passes `{ content, outsideRound, contextAnchor }` to the persistence
callback. Selector evidence uses the leading text before the first presentation.
The anchor records the length and hash of the exact historical span starting
there. The span ends after the active opening marker in a bound window and at
the end of the accepted transcript in an unbound window. The transcript and its
hash retain the original bytes.
Answers replace only its slots. Answer hashes cover the raw bytes and preserve
a leading byte-order mark. A legacy journaled hash of the unmarked answered bytes
still replays a changed answer. A legacy proactive no-op keeps the file unwritten
and records its raw-byte hash in the run receipt. Otherwise `writeEditAnswers`
requires a confined readback matching the journaled response hash.

On an interrupted legacy no-op, MCP may correlate the raw-byte receipt with the
journaled decoded-text digest only on retry of the same action. The receipt must
be at the submission revision for the same pending, empty proactive request
and authorization. Runner verifies one exact submission event and permits
only supported migrations before and after it that preserve the input binding.
It checks the resulting journal head against the current status projection.
A confined read must match the raw-byte receipt and pre-editor hash and prove
that removing the leading
byte-order mark yields the journaled digest. This comparison has no transcript
write or receipt publication effect. MCP saves the durable receipt's hash and
the verified continuation revision when submission returns or when it recovers
that receipt.

Read-only `readEditAnswers` verifies canonical paths and an expected close hash.
It returns in-memory content, slot and outside evidence for the same unique
instance and structure. If a bound presentation is missing, replaced or
ambiguous, all selector evidence is null. A slot containing rendered round
structure is ambiguous regardless of line endings. Text outside the slots
qualifies as Context only when the saved historical span matches at its
boundary. Text past the verified span and active presentation can flag
uncertain choices but grants no selection authority. For a changed unbound
answer window, `readEditAnswers` accepts the saved round number and questions
without an instance. Only the matching unmarked round's answer text can flag
uncertain choices. Missing or ambiguous matches withhold all selector evidence.
Complete copied
presentations supply no selector evidence. A malformed delimiter after a
verified span does not invalidate the leading Context. Untouched markers are
null slots. `pristine` identifies the pre-window hash of an empty or template
transcript. `acceptEdit` accepts an optional `expectedHash` and rejects a
different confined snapshot with `ERR_CLARIFICATIONS_CHANGED` before
consumption. Unbound callers keep the last-marker behavior.

Appends check the exact rendered byte size against the 1 MiB limit before
journaling a result hash. Overflow fails with `ERR_INVALID_CLARIFICATION` and
constraint `append_capacity`. If a result hash is already journaled, overflow
is reported only after verifying the prior bytes and exact result hash.

A descriptor may expose `structuredInput(run)`. It returns the slot binding
that Runner passes to preview and write, or null to require an authorized editor
close. MCP omits the pending input in that case. For an unbound legacy request,
Runner recovers a missing receipt only on retry of the same journaled
`run_respond` action with matching arguments, request and pending authorization.
MCP passes the key and its own begun handle. The state store's
`holdActionIntent` verifies the exact handle and its current lease and exposes
immutable acquisition facts. The handle must have reopened an existing intent
whose context already held the same response hash. The lease stays held through
receipt persistence.

The original request revision must be current, or every later journal event
must equal the complete normalized state derived from its predecessor by
supported pipeline and envelope migrations. Under the action, run and workspace
leases, the confined transcript must match the journaled response hash and differ
from the pre-editor hash. Runner then records the missing receipt once without
writing the file or evaluating selectors.

When the directory workspace guard rejects inspection, Runner can check the
exact submitted transcript through its confined parent without opening the file.
A positively observed isolation failure settles the same
`ERR_CLARIFICATIONS_CHANGED` blocker as a rejected close, even if the guard
encountered an alias first. The request, response and authorization stay bound.
MCP status and wait treat a saved `workspace_changed` or `project_configuration_changed`
blocker as settled even with a retained receipt. Later configuration drift
cannot replace a saved workspace blocker.

Before the first clarification turn, the runner creates the Markdown artifact
when missing and otherwise preserves its existing transcript. Keep the format
intentionally simple: the runner appends questions without rewriting prior
content. An existing empty clarification artifact is valid and must not be
replaced with a template. Closing an authorized editor without changes is also
valid. Both cases require no user text and do not consume an agent question
round. Unanswered questions already appended by an agent still require a
response.

During an authorized editor window, the resulting user edit is accepted as new
clarification input and invalidates every dependent result. Changes outside an
authorized editor window remain unexpected input changes.

MCP never launches `$VISUAL` or `$EDITOR`. It projects a pending edit as a
structured request with a stable ID, kind, identified questions and options,
rationale, artifact path, and run revision. An empty answer set is valid only
for optional proactive clarification. `run_respond` requires exactly one
non-empty answer for every identified question, preserves the supplied text,
and rejects stale or already answered requests. Editing the artifact externally
and calling `run_resume` remains available. A controlling agent answers from
explicit user context or asks the user; it must not invent a material product
decision.

```markdown
# Clarifications

## Context

<!-- Optional user context. -->

## Round 1

### Q1

Question text.

Why it matters: concise impact on scope, behavior, or planned work.

### A1

<!-- Write the answer here. -->
```

Product-decision pauses append a separate `## Product Decision N` section with
the question, concrete options when available, blocking evidence, and a user
decision field. After the authorized editor closes, the runner persists the new
artifact hash before re-entry. Store no model chain-of-thought or full agent
transcript.

Before opening the editor or pausing for an answer, persist the suspended
pipeline state, pending editor action, and last accepted artifact hash. Resume
accepts an edit only for that pending action and returns to the pipeline-owned
safe re-entry state. The authorization is one-shot and is consumed when the
editor closes or a resumed edit is accepted.

Repository-local clarification artifacts may be created only after
`git check-ignore` confirms the target repository ignores their resolved paths.
The runner never edits target ignore rules automatically.

When clarification closes, the runner freezes the artifact hash. Normal work
prompts prohibit further questions. An agent may return the structured
`PRODUCT_DECISION_REQUIRED` outcome only when progress is impossible without a
material product decision that existing task, plan, repository, conventions,
and clarification evidence cannot resolve. The runner pauses for the user and
invalidates dependent work after the answer; it never invents the requirement.
If the decision invalidates completed commits or the validated plan, the runner
requires a revised plan and a new execution run instead of rewriting history.
