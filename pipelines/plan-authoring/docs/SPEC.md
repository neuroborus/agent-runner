# Plan Authoring Pipeline — Specification

## Goal

Create a deterministic, reviewable `plan.md` of the explicitly selected kind.
Commit execution consumes validated commit plans unchanged. Custom authoring
produces criterion-driven plans consumed by explicitly selected custom execution,
which settles reviewed results without staging or committing.

## Inputs And Artifacts

The pipeline receives a workspace, `task.md`, and optional `context.md`.
The explicit `planKind` selects `commit` (default, requiring Git) or `custom`
(criterion-driven, valid in an ordinary directory). It manages two declared artifacts in the task directory:

```text
task/
├── clarifications.md
└── plan.md
```

`clarifications.md` is the durable user/agent question-and-answer transcript in
the common Markdown format defined by the root runtime. `plan.md` is the final
validated plan of the selected kind. Drafts and review state live under the runner's external
state directory.

Project content remains read-only except for these two resolved artifact paths,
even when the task directory is inside the target repository. Agents never
write either artifact directly: the runner creates or appends clarification
rounds, the user answers through a text editor, and the runner writes the final
plan atomically. No other tracked or untracked file, index entry, commit, or ref
may change.

The descriptor selects a Git workspace without an exclusive lease for commit
plans, or a directory workspace with an exclusive canonical exclusion lease
for custom plans. The root resolves configuration and explicit overrides before
Git inspection. A missing repository, task wording, criteria alone or a draft's
format never selects custom. Commit plans retain ignored-artifact and all Git
guards. Repository-contained custom authoring shares the enclosing worktree's
canonical lease and grants no Git effects.

CLI `--plan-kind commit|custom`, `--criteria <file>`, repeated `--source
<reference>` and `--output <path>` map to MCP `planKind`, `criteriaPath`,
`sourceReferences` and `outputPaths` and the identically named descriptor settings.
Root configuration, project overlay and explicit run overrides retain their
normal precedence. Relative paths resolve from the frozen canonical workspace.
Filesystem discovery first checks the requested directory for project
configuration, allowing that file to select custom without expanding the
workspace. When no local selection exists and preliminary settings select
commit, discovery retains the repository-root configuration fallback. Only
commit selection canonicalizes the workspace to the repository root; a selected
local configuration stays bound to its exact file. Custom configurations remain
confined to their selected directory workspace.
A criteria file accepts ordinary Markdown, including an empty file requiring
clarification; a supplied file must exist. Criteria may instead be supplied in
`task.md` or authorized clarification answers. Commit criteria supplement fixed
coding and safety requirements without changing kind.

Local sources and criteria are confined read declarations, disjoint from the
authoring artifact paths and pinned by content,
identity and real ancestors. URLs remain references with empty retrieval
permissions; unavailable evidence stays explicit. Intended outputs are frozen
plan data and never writable authoring roots. Only the two task-owned artifacts
may change through the runner. Artifact destinations must be disjoint from
declared criteria, sources and resolved configuration. Overlap checks use the
final merged configuration at workspace binding, after preliminary lifecycle
selection. Directory bindings also reject overlaps with protected inputs,
infrastructure and control paths before publication. Resume neither reloads
selections nor adopts changed inputs. Directory workflows use the existing
workspace drift guards; commit authoring additionally fingerprints declared
read trees around turns without traversing unrelated Git content or ignored
dependencies.
Execution separately confines and freezes output authority; authoring declarations
alone grant no execution permissions.

## Configuration

The pipeline descriptor declares the `planner`, `reviewer`, and on-demand
`arbiter` roles and owns these settings:

```text
mode = independent
planKind = commit
criteriaPath = null
sourceReferences = []
outputPaths = []
maxRevisionRounds = 20
preferredCommitLineLimit = 900
stagnationWindowRounds = 3
```

`mode` accepts `independent`, `lazy`, and `combined`. Missing values resolve to
`independent`, which remains the default and recommended mode because the
separate Plan Reviewer provides genuinely independent semantic review, at the
cost of more provider context and tokens. `lazy` is an explicit
lower-consumption choice that uses only the Planner and does not provide
independent review. It is never selected automatically. `combined` is an
explicit choice that adds Planner convergence and clean confirmation before the
complete independent Reviewer gate. It resolves Planner, Reviewer, and on-demand
Arbiter with independent checkpoint isolation. All three pipeline descriptors support combined review; each owns its
workflow and gate requirements.

`preferredCommitLineLimit` applies only to commit planning and must be a positive safe integer. Planner and Plan
Reviewer prefer each proposed commit to stay within that anticipated additions
plus deletions target, including tests and documentation; smaller cohesive
commits are welcome. A larger commit remains valid when the plan states a
concise reason identifying the coherent change that cannot be split safely.
This is a heuristic, never a hard maximum, structural validation rule, or
execution diff limit. It changes neither the plan artifact contract nor model
turn timing. Draft, revision, independent review, self-review, correction, and
recovery prompts carry the persisted target. CLI pipeline listing and MCP
pipeline metadata expose its descriptor-owned default.

Values may be overridden under `pipelines.plan-authoring` in the runner's
versioned `.agent-runner.json` contract or its safe project overlay. Role
objects live under
`pipelines.plan-authoring.roles` and may contain optional string `backend`,
trusted `profile`, backend-specific `model`, decimal `contextSize`, and portable
`effort` selections. The root runtime applies the shared precedence rules
documented in [`docs/ARCHITECTURE.md`](../../../docs/ARCHITECTURE.md); this
pipeline owns only its roles, setting validation, and defaults. The root loads
an optional ignored `LOCAL_ARTIFACTS/agent-runner.json`, or an explicitly
selected integrated or target-bound external project file under the root
configuration contract, and permits it to select only runner-trusted
profiles and safe execution and pipeline values. CLI/MCP values win over the
project overlay, which wins over runner-root values. Explicit `--mode` or MCP
`run_start.mode` wins over both configuration sources. All configured role
objects are validated, but lazy mode resolves, probes, persists, and invokes
only the Planner. Reviewer and Arbiter configuration remains untouched for a
later independent run and is not exposed through lazy-run state. Resolved roles
and settings are persisted and not reloaded on resume.
Effort accepts only `current|low|medium|high|xhigh|max`, independently of model IDs.
The shared root resolver applies role override → run override → project role →
project `defaultEffort` → runner role → runner `defaultEffort` → `current`.
CLI `--effort` and descriptor-derived `--<role>-effort` map to MCP
`run_start.effort` and `roleOverrides.<role>.effort` through the same runner
contract. Both reject values outside the portable enum before dispatch; MCP
intents bind the selections and detached continuations reuse saved effort.
Validate all configured vocabulary, but resolve and persist only active roles;
native translation stays in provider adapters. Every role turn carries saved explicit
effort, including recovery; `current` omits the request override.
Common envelope version 8 requires saved active-role effort. Legacy missing
values migrate to `current` under the run lease without provider activity,
configuration reload, or changes to progress and session evidence. Public
status and activity omit these provider-private values.

When a project configuration supplied those values, the root runner persists
its protection record and checks it before recovery and around every provider
turn. Drift produces the non-resumable `project_configuration_changed` safety
pause before this pipeline can continue. Complete and recovery role envelopes
explicitly prohibit modifying the resolved project configuration.

On Linux, every Claude role that performs a read-only turn requires the
adapter's fixed, model-free read-only policy proof. The adapter prefers full
native isolation and tries Claude's weaker parent invocation only for a
recognized nested-user-namespace denial. The authenticated provider-private
launcher validates and strengthens that invocation, then executes the pinned
real bubblewrap once so the command crosses one effective boundary while the
provider stays outside. The exact proof follows the same launcher path and
covers network, Unix sockets, credentials, workspace and Git writes, and
outside writes with bounded model-free execution, no profile, authentication,
or model call, and no retained native diagnostic. A failed proof remains an
early provider-neutral unsupported backend. The persisted read-only policy
receipt must match on resume. The independent local-commit executor proof is
not required by this pipeline.

A configured runner artifact root does not affect this pipeline. Its task-owned
`clarifications.md` and `plan.md` remain beside `task.md`.

CLI overrides use `--planner`, `--reviewer`, and `--arbiter`, with corresponding
derived profile, model, context-size, and effort flags. Run-wide `--profile`,
`--model`, `--context-size`, and `--effort` defaults apply below role-specific
CLI values. `--mode`
selects the descriptor setting. A new run may also use
`--fork-from <backend>:<session-id>` and optional separate
`--fork-profile <trusted-alias>` when the Planner and, in independent or
combined mode, Reviewer match the source. Known source profiles supply those roles' `current`
profile; unknown source profiles require `current` and omit the native
override. In independent and combined modes, each Planner and
Reviewer checkpoint's first eligible turn forks the source independently and
every Arbiter remains fresh. In lazy mode, the source is forked exactly once
into the logical Planner for the entire run. Later checkpoints continue that
child when compatible or reconstruct the Planner without another source fork.
`resume` uses the persisted lineage and one-time marker without another flag.
MCP leaves the source unset unless the user deliberately selects a compatible
current session after being offered a fresh start. It includes the known
trusted profile with that choice, or offers only `current` inheritance when the
profile is unknown. Prefer a fresh start for a long, multi-topic, or uncertain
session, especially when independent mode would fork its complete context more
than once.

Active role turns carry the Runner-owned [session naming context](../../../docs/product/PROVIDER_MODEL.md#sessions-and-context).
The creation acknowledgement records a verified new child at this pipeline's
existing logical context key before a naming diagnosis or metadata failure is
returned; the eventual response does not record it twice. Naming diagnoses grant
no retry, source fork, replacement,
owner cycle or workflow/effect authority. Continuation preserves historical sessions.

## Persistent Run State

Each structured role result permits exactly 2 MiB (2,097,152 bytes) of
serialized UTF-8 JSON; one-byte overflow is rejected. This is byte headroom,
not a token budget. Semantic text, item, path, inventory, dispute, and correction
bounds remain unchanged. New size diagnostics use `maximum-2-mebibytes` while
historical `maximum-256-kibibytes` records remain valid. Rejected output is never
retained. The root owns larger state/recovery containers and complete segmented
journal recovery; see [the enclosing budgets](../../../docs/ARCHITECTURE.md#structured-result-headroom).

The root run store persists this pipeline outside the project and task
directories using the common contract in
[`docs/ARCHITECTURE.md`](../../../docs/ARCHITECTURE.md). Its versioned envelope
records canonical inputs, resolved active-role configuration, resolved pipeline
settings including mode, the initial repository baseline, hashes, revision
and clarification counters, pause state, optional source-session reference and
resolved profile, direct child role/session IDs with accepted-input and
pipeline-checkpoint context keys, and opaque plan-authoring state.
Drafts, findings, correction-round snapshots, stagnation evidence, the primary
clean-confirmation fingerprint, one-time lazy source-fork marker, and bounded
checkpoint correction ledger and pending marker remain pipeline-owned
structured data in the external run state rather than task artifacts. A
correction record contains only attempt `1`, its `CHECK_AND_FIX` or
`CLEAN_CONFIRM` phase, the exact draft fingerprint, and bounded Planner
field-and-constraint diagnostics; rejected output is never persisted.
For a terminal role failure, the pause may also retain the finite adapter
diagnostic class normalized by the root agent boundary. It retains no native
message, provider response, prompt, command, transcript, credential, or process
cause, and CLI/MCP status derives its explanation from the class
deterministically. Since state version 11, a typed terminal Reviewer permission
denial of an unapproved `REVIEW` draft adds `role: "reviewer"`, valid only with
settled custody, no active turn or latest observation, and intact `REVIEW`
invariants. `FAILED` is non-resumable: after ownership cleanup, resume returns it
without a provider probe, configuration replacement or workflow invocation.

Every transition appends and syncs its complete write-ahead event before
atomically replacing `state.json`; `progress.md` is a derived public projection.
Recovery advances lagging state from the last complete event, removes only an
incomplete final fragment, and regenerates progress. A mutating run or resume
must hold the per-run execution lease, while status remains read-only and
lock-free. The pipeline creates concise public activity messages only from
validated structured role results and deterministic runner outcomes. Never
persist raw model transcripts, chain-of-thought, credentials, or unhashed
remote or identity data.

Common run-envelope version 3 adds nullable bounded active provider role and
phase. The runner persists a `turn-started` write-ahead transition immediately
before each Planner, Reviewer, or Arbiter invocation and clears it only after
the read-only repository guard reconciles the turn. Version-1 and version-2
envelopes project null activity until the next mutating continuation persists
the explicit runtime migration. If execution stops first, lock-free MCP status
and timed-out wait combine the retained activity with the absence of a live
execution owner to report interruption, even before stale lease recovery;
resume reconstructs the same checkpoint request
from durable inputs without depending on the native session. Same-host status
reads check owner process liveness immediately without changing the lease
staleness threshold used for exclusive acquisition and recovery.
Before replaying an ownerless interrupted turn, resume revalidates the canonical
project and task paths, `task.md`, optional `context.md`, the accepted
clarification hash, and the persisted repository baseline. Because every
provider turn is read-only, any content, index, history/ref, remote, or Git
identity drift is rejected before a new turn starts. A safe recovery uses the
complete reconstructed prompt in a fresh native session; its `turn-started`
transition replaces the retained marker, which remains durable until the normal
post-turn read-only reconciliation completes.

`CHECK_AND_FIX` and `CLEAN_CONFIRM` are durable checkpoints, not transient
prompt labels. A turn-start event is persisted before invocation; its accepted
result, revised draft or findings, fingerprint, and round accounting are
committed in one transition. Resume either reconstructs an unfinished request
exactly once or continues from an already advanced checkpoint without replaying
the effect or counting the round twice. Provider structured-output failures and
deterministic checkpoint-contract failures first persist one pending correction
attempt, then reconstruct the complete draft-bound request in a fresh read-only
Planner session with the original schema. Interruption preserves that marker.
A claimed clean confirmation that mutates the repository is rejected by the
read-only guard, and a correction or confirmation whose draft fingerprint no
longer matches its inspected candidate cannot advance.

The descriptor projects each pause as bounded public data for both CLI and MCP:
its finite reason, optional validated bounded error code, a deterministic
explanation, empty evidence except for redacted lazy-correction or finite
role-scoped Reviewer/Arbiter field-and-constraint violations or the attributed
Reviewer failure's fixed role, class and preserved-draft lines, a validated retry
state when present, and only the applicable input-response or null-resume
action. It never projects the stored input request itself, authorization
metadata, question snapshots, revision counters, prompts, transcripts, native
output, or raw standard error; the root's separate pending-input projection owns
the identified questions. It does not expose inactive role configuration or
provider-private data.
CLI status and MCP status, wait, and activity expose the persisted resolved
mode, while `pipelines_list` exposes the descriptor-owned values, default, and
recommendation.

Versions 2 and 3 are owned by [Plan-Authoring Migrations](../../../docs/architecture/migrations/plan-authoring.md).
Lock-free status may project a migration in memory; only a mutating
continuation persists it under the per-run lease.

Pipeline state version 4 adds `preferredCommitLineLimit` to non-null settings.
Its ordered version-3 migration supplies 900 without reloading runner or project
configuration and preserves null preflight settings. It leaves workflow
position, drafts, evidence, counters, source lineage, pending corrections, and
terminal outcomes unchanged. Status may project the migration without writing;
resume persists it under the existing per-run lease before agent work. New runs
persist the resolved value at creation and resume never re-resolves it.

Pipeline state version 5 enables combined mode. The ordered version-4 migration
preserves saved independent/lazy modes and all progress, counters, approvals,
correction scopes, source lineage, artifacts, and terminal outcomes. Missing
mode defaults to independent; unsupported legacy values fail closed. No
configuration is reloaded, role is replayed, or artifact is written. Lock-free
projection may migrate in memory; continuation persists under the existing lease.

Pipeline state version 6 admits the fixed `authentication_required` pause. The
ordered version-5 migration initializes the nullable provider-neutral
source-fork recovery marker to `null` while preserving saved workflow content,
session lineage, and correction accounting. It neither reloads configuration
nor infers a native child, and it prevents older readers from accepting the
expanded durable vocabulary as version 5.

Pipeline state version 7 adds the frozen plan-kind/input settings and agreed
result criterion catalog. The ordered version-6 migration selects `commit`,
null criteria path and empty source/output declarations and criteria, preserving
progress, drafts, counters, sessions, artifacts and approvals without reloading
configuration or granting directory authority. Null preflight settings stay null.
Default commit inputs retain their existing session-context keys, including
pending source-fork recovery bindings; adding selection metadata cannot refork
the source or invalidate an unfinished checkpoint.

Pipeline state version 8 persists new custom baselines in the closed compact
form: schema version, workspace and project paths equal to the run project,
empty output paths, a non-negative entry count, the entry digest, both
fingerprints and exactly the clarification and plan artifact exemptions. Any
unknown, scope or link-resolution field fails closed. The identity version-7
migration rewrites no state; legacy full baselines keep their representation
and exact comparison, and a version-7 runtime refuses compact baselines as
skew. Authoring never refreshes its baseline, so no capacity limit remains.

Pipeline state version 9 adds the closed nullable `pendingClarificationAppend`
record. The ordered version-8 migration initializes legacy absence to `null`,
without inferring append ownership or changing settings, declarations, drafts,
provenance, counters, source lineage or editor authorization. An intent retains
its kind, exact normalized questions or product decision, next round/decision
number, prior/result hashes and checkpoint. The checkpoint binds the original
workflow state, a deterministic fingerprint of pipeline state, input hashes,
counters and source lineage, and the existing or newly consumed Arbiter marker.
Unknown fields, noncanonical payloads, competing editor windows, stale numbers,
changed checkpoint bindings and unsupported re-entry states reject.
Versions 10 and 11 are owned by [Plan-Authoring Migrations](../../../docs/architecture/migrations/plan-authoring.md).

## Operator Pause And Cancellation

The runner's durable stop protocol applies to every role, checkpoint, and mode.
An accepted request aborts only registered execution. The runner contains
owned processes in private PID namespaces. A runner nested inside the
runner-trusted validation namespace uses an owned session when that sandbox
denies another PID namespace, without widening the enclosing sandbox. It waits
for owned containment teardown, including detached descendants, before repository
reconciliation. The runner keeps its
execution lease and any held worktree lease until the pipeline's read-only
reconciliation path has accounted for the interrupted turn. That path cannot
invoke providers, trusted checks, or artifact writes. It revalidates frozen
inputs and the original access contract, preserves existing artifacts and safe
partial content, and retains unsafe input or repository changes as blockers.
It never rolls back content or changes Git controls.

Shared-host supervision and owner-loss recovery associate processes through
owned-session membership, a matching launch token or observed owned ancestry.
Available parent links continue through inaccessible environments, and observed
association survives later evidence loss. Unassociated processes neither block
progress nor receive signals because metadata is unreadable, their session is
newer or their cgroup is shared. Historical ancestry and control-group fields
remain strictly validated but optional; new launches store null values. Required
supervisor identity and namespace, live-owner exclusion, bounded inspection and
journaled retirement remain mandatory. Recovery never signals persisted host
PIDs. Shared-host discovery cannot prove absence against arbitrary same-user
processes hiding all ancestry and token evidence; see the
[safety contract](../../../docs/product/SAFETY_MODEL.md#inputs-artifacts-and-state).

A completed operator pause uses `WAITING_FOR_USER`, `operator_paused`, and a
null resume action. Its private checkpoint preserves the reconciled workflow
position, logical turn, and preceding pause. Resuming an already paused
checkpoint restores its blockers and pending editor authorization without
consuming them. Session reconstruction uses frozen roles, mode, settings, and
source lineage; an interrupted role does not refork its source. `CANCELED` is
terminal and inspectable, and every resume path rejects it. A settled pause
accepts only a fresh cancellation at its current revision; until reconciliation
validation accepts that pending cancellation over the preserved pause checkpoint,
which reconciliation wraps once as `operator_canceled` without provider work.

Every planning turn remains repository-read-only. Stop reconciliation requires
an unchanged baseline and preserves the durable draft and declared artifacts.
A read-only mutation remains a blocker after an operator pause is lifted.
For a pending clarification append, reconciliation verifies protected inputs,
workspace/controls and prior-or-exact-result transcript proof, retaining intent
and accounting. It never appends, creates or opens an editor window, or accepts
an answer. Rejected proof remains non-resumable on later reconciliation.

## Clarification

Custom clarification uses the same bounded read-only loop and returns an
additional `criteria` array: READY requires nonempty stable `id`/observable
`condition` pairs derived from user requirements; QUESTIONS carries `criteria: []`.
An empty READY catalog routes to a material criteria question before drafting.
Missing criteria cannot advance. Normalize criterion conditions through the shared
contract before freezing the catalog with the clarification hash. Before closing
clarification, the serialized declarations and required step scaffold/references
must fit the unchanged 100,000-character draft limit with 4,000 characters left
for step content. Oversized declarations are rejected before freezing; per-item
limits alone do not establish a usable draft budget.
Canonical publication must also fit that draft limit; serialization expansion
is a deterministic correction finding rather than an invalid state transition.
Distinguish plan-quality criteria from result acceptance criteria, reusing
shared supplied conditions. Later drafting and every review/correction prompt
carry the frozen selection. Custom prompts apply coding conventions only when
the user selected them and review completeness, feasible order, criterion
satisfaction and absence of contradictions.

Before the first Planner turn in `CLARIFY`, the runner ensures the clarification
artifact exists without overwriting an existing transcript. The Planner studies
the task, existing clarifications, repository instructions, relevant
architecture, tests, and Git history in read-only mode.
It returns structured `READY` or all currently actionable questions whose
answers could materially change required behavior, scope, or commit boundaries.
It must use repository evidence instead of asking about ordinary technical
choices.

```json
{
  "status": "READY",
  "questions": []
}
```

or:

```json
{
  "status": "QUESTIONS",
  "questions": [
    {
      "question": "Which externally visible behavior is required?",
      "whyItMatters": "The answer changes the commit boundaries."
    }
  ]
}
```

`--clarify` opens `$VISUAL`, falling back to `$EDITOR`, before the first Planner
turn so the user can add context proactively. Without the flag, the phase still
runs and opens the editor only when questions exist. If no editor can be opened
or the process is non-interactive, persist `WAITING_FOR_USER` with
`clarification_answers_required` and print the artifact path.

An empty clarification artifact and closing the proactive editor without
changes are valid and do not consume an agent question round. The Planner still
runs and may return `READY`; only unanswered questions appended by the Planner
require user input.

Append each question round to `clarifications.md`, open the editor for answers,
then let the Planner reread the complete transcript. The fixed clarification
protocol permits at most three agent question rounds; it is not a configurable
workflow budget. Reaching the limit pauses with
`clarification_limit_reached` rather than starting with unresolved questions.
When the Planner returns `READY`, persist the artifact path and hash and close
clarification. The hash becomes a run input checked on resume.

Before opening the editor or entering `WAITING_FOR_USER`, persist the suspended
state, pending editor action, and last accepted artifact hash. An edit made
through that authorized editor window is accepted as new clarification input
and invalidates dependent work; any edit outside an authorized window pauses
with `clarifications_changed`.

Before replacing the transcript for questions or a supported product decision,
the runner journals the append through the injected clarification service's
`persistAppend` callback. Resume handles that intent before interrupted-turn
transcript inspection or fresh role work. It revalidates frozen non-transcript
inputs, repository/directory controls and checkpoint bindings, then recognizes
only the prior bytes or the exact persisted result. `resultHash` verifies an
already completed replacement; it never adopts a guessed hash or invokes the
producing role again. Unexpected bytes remain non-resumable.

After verified readback and unchanged protected bindings, one transition
publishes the new transcript hash, once-only numbering, structured input request
and one-shot editor authorization while clearing append intent. Only then may
an editor open. Product-decision publication performs the existing draft/review
invalidation and consecutive-stagnation reset, preserving cumulative revision
and correction counts and the consumed Arbiter allowance. Intent survives lost
replacement, readback or publication acknowledgements without native-session
dependence. Read/write interruptions pause with bounded
`clarification_append_interrupted` diagnostics and a null resume action; unsafe
paths, malformed transcripts and protected-input drift retain blocking proof.
An unchanged material-answer close renews only its editor window, without
another append, question charge or role turn. An empty proactive close remains
valid without consuming a round.

A service-readback hash different from the durable intent's `resultHash`
persists `clarifications_changed` before publication or editor preparation.
Retain the complete intent, prior hashes, checkpoint, accounting and unsettled
work. Reconstruction and verification-only stop settlement preserve this
rejection even when later transcript bytes match the prior or result hash;
neither match restores replay authority.

Through MCP, the root runtime never opens an editor. It exposes the same pending
authorization as a structured request with identified questions and accepts an
empty response for optional proactive clarification or one exact answer per
Planner question through `run_respond`. The controlling agent may answer from
explicit user context and otherwise asks the user. A material product decision
must come from explicit user context. An external artifact edit followed by
`run_resume` uses the same authorization and remains valid.

After `CLARIFY`, agents must not ask questions during normal work. They may
return structured `PRODUCT_DECISION_REQUIRED` only when all of these are true:

- the answer changes observable behavior, a business rule, data, security, or material scope;
- multiple incompatible choices are reasonable;
- the task, repository, conventions, and prior clarifications do not resolve the choice;
- continuing would invent a requirement or create substantial rework risk.

```json
{
  "status": "PRODUCT_DECISION_REQUIRED",
  "question": "Which behavior should the product expose?",
  "options": ["Option A", "Option B"],
  "whyBlocked": "Both behaviors are valid but incompatible.",
  "evidence": ["task.md does not select either behavior"]
}
```

That outcome enters `WAITING_FOR_USER` and appends the question, options, and
evidence to the same artifact. The user edits the transcript in the authorized
editor window. The runner persists the updated artifact hash, and the edit
invalidates dependent analysis, drafts, and reviews; resume returns to
`ANALYZE`. It also starts a new consecutive-stagnation window and discards
diagnostic evidence tied to the prior inputs without resetting cumulative
revision counters or allowing a second Arbiter.

## Workflow

```text
independent:
CLARIFY → ANALYZE → DRAFT → REVIEW → VALIDATE → WRITE_PLAN → DONE
                         │
                         ▼
                       REVISE ────────────┘

combined:
CLARIFY → ANALYZE → DRAFT → CHECK_AND_FIX
CHECK_AND_FIX ── changed ──▶ CHECK_AND_FIX
CHECK_AND_FIX ── unchanged ──▶ CLEAN_CONFIRM
CLEAN_CONFIRM ── findings ──▶ CHECK_AND_FIX
CLEAN_CONFIRM ── CLEAN ──▶ REVIEW
REVIEW ── findings ──▶ REVISE → CHECK_AND_FIX
REVIEW ── approved ──▶ VALIDATE → WRITE_PLAN → DONE
VALIDATE ── invalid ──▶ CHECK_AND_FIX
invalid Reviewer/Arbiter result ──▶ WAITING_FOR_USER ── null retry ──▶ REVIEW/REVISE

lazy:
CLARIFY → ANALYZE → DRAFT → CHECK_AND_FIX
CHECK_AND_FIX ── changed ──▶ CHECK_AND_FIX
CHECK_AND_FIX ── unchanged ──▶ CLEAN_CONFIRM
CLEAN_CONFIRM ── findings ──▶ CHECK_AND_FIX
CLEAN_CONFIRM ── CLEAN ──▶ VALIDATE → WRITE_PLAN → DONE
invalid lazy result ── first failure ──▶ fresh correction at same checkpoint
invalid correction ──▶ WAITING_FOR_USER ── null retry ──▶ same checkpoint

Questions before work remain in CLARIFY.
Blocking product decisions after work starts → WAITING_FOR_USER → ANALYZE
Unsafe, ambiguous, or exhausted paths       → WAITING_FOR_USER
Unrecoverable internal failure              → FAILED
```

Independent mode is unchanged: the Planner and Plan Reviewer study the
finalized inputs, repository instructions, relevant architecture, tests, and
Git history independently, and the Reviewer checks scope, ordering, atomic
commit boundaries, dependencies, acceptance criteria, and commit-subject
validity. Planner clarification and planning are separate checkpoints;
correction turns reuse the planning checkpoint. The first eligible turn of each
checkpoint forks a compatible supplied source directly, neither role continues
the source in place or forks from the other role, and every on-demand Arbiter
starts fresh.

Lazy mode uses the Planner alone for clarification, analysis, drafting, fixing,
and confirmation. It never resolves or invokes Reviewer or Arbiter. A supplied
source session is forked once on the first eligible Planner turn for the entire
run. The durable one-time marker prevents reforking after interruption or
context reconstruction; a compatible child may continue, otherwise a fresh
native session reconstructs the same logical Planner from durable state. An
eligible transient failure without availability evidence at `spawn` or
`initialize` before a child exists
restores that marker in the same atomic `backend_unavailable` transition; later
fork checkpoints fail without a resumable availability pause because an
unrecorded native child may exist. All agent turns remain repository-read-only.
Draft changes occur only in external runner state and the runner remains the
sole writer of the final artifact.

Keep role prompts short. Their mandatory English cores are:

```text
Planner draft:
Write a concise commit-by-commit plan for the requested changes. Keep the plan idiomatic and minimal, follow the project's conventions, and ensure it contains no contradictions.

Plan Reviewer:
Review the plan and verify that it is correct, idiomatic, minimal, consistent with the project's conventions, and free of contradictions.

Lazy check/fix:
Review the plan and verify that it is correct, idiomatic, minimal, consistent with the project's conventions, and free of contradictions. If you find any problems, fix the plan idiomatically and minimally, following the project's conventions.

Lazy clean confirmation:
Review the plan using the same criteria without editing it. Return CLEAN only when there are no problems; otherwise return concrete findings.

Planner finding resolution:
For each finding below, fix the plan idiomatically and minimally, following the project's conventions.

Stagnation Arbiter:
Diagnose why the plan revision loop is not converging and choose the minimal valid next direction using the provided schema.

Every role:
Produce this turn's result yourself as the authorized role. Do not delegate, spawn subagents, or use multi-agent collaboration.
```

The complete and recovery prompt for each Planner and Plan Reviewer checkpoint
treats project `.agents` changes as in scope only when the user's task
explicitly requires them; otherwise the role neither proposes nor approves
those changes. Compatible continuation turns inherit this responsibility from
their native session without repeating it. A violation is a plan finding, not a
user question.

The pipeline may append finalized inputs, access restrictions, output schemas,
the concise shared plan format, and the common product-decision instructions.
First, forked, fresh, and context-invalidated turns receive that complete
durable context. A compatible role continuation receives only its current
instruction and state delta; the complete prompt remains attached for adapter
recovery after unavailable continuation or failed compaction.
Codex locally rejects incompatible response schemas with terminal
`ERR_INVALID_CODEX_SCHEMA`. A valid native `other` failure with bounded,
structured non-transient HTTP client evidence becomes terminal
`ERR_CODEX_TURN_FAILED` / `turn_bad_request`. Neither is an output-correction or
backend-availability failure. Opaque `turn_other` retains one fresh
reconstruction outside source forks before the next failure propagates. Explicit
overload uses the runner's durable availability policy. Turn-item policy, protocol, and isolation
auditing and the model-reroute guard take precedence, and native error details
are discarded; the adapter owns recognition and recovery.
Recognized native output exhaustion remains a terminal failure with the shared
`output_exhausted` disposition and bypasses automatic replay, compaction, availability,
quota, and output-correction recovery. The
[provider model](../../../docs/product/PROVIDER_MODEL.md#normalized-failures-and-recovery)
owns its recognition and evidence limits.
Claude classifies structured permission, HTTP status, result subtype, and
terminal-reason fields before bounded native-text matching. Only finite
allowlisted backend, capability, configuration, usage, provider, expected-tool
permission, and harmless read-only execution failures are resumable. A Bash
denial is an expected-tool capability failure only for a positively recognized
safe repository inspection; all other Bash denials fail closed. Structured API-error
recovery requires an explicit transient HTTP status, while non-transient client
statuses and an unqualified structured `api_error` are terminal. An
unclassified valid read-only result or process failure may use this path only
after the repository guard proves the turn remained read-only. A normalized
`authentication_required` disposition enters the fixed durable
reauthentication pause after that guard; other authentication evidence,
unexposed-tool and unclassified-Bash permission denials whose refusal cause is
unknown, legacy `permission_forbidden_operation` records, protocol failures,
and isolation failures remain terminal (see the
[provider permission classes](../../../docs/product/PROVIDER_MODEL.md#normalized-failures-and-recovery)). Denied input and native provider text are discarded.
These denials grant no retry, resume or disposition, even after a provider
retry. A Reviewer denial of an unapproved `REVIEW` draft settles atomically only
after leased validation of the exact Reviewer turn and settled custody, retiring
its own active observation and keeping draft, counters and recovery records;
otherwise nothing is appended and the interrupted `REVIEW` checkpoint remains.
Explicit native transport, overload, model-busy, and server availability use the
injected runner coordinator after repository reconciliation. The exact role and
logical checkpoint survive five-second exponential backoff capped by the frozen
policy, with indefinite repeats at the ceiling. Scheduling and start are durable
and immediately visible; overdue recovery dispatches once. A successful provider
response resets the episode before output validation. A normalized authentication-
required response instead retires the superseded episode before its distinct
operator pause. Partial output, partial writes, session changes, resume, and
restart do not reset it. Safe partial
content and pending corrections survive; stale approvals are invalidated and the
same correction is not charged again. Source forks are never replayed. An
abortable wait retains exclusive ownership and honors immediate/deferred stops.
A qualifying explicit-model catalog miss pauses at the current read-only
checkpoint as `backend_unavailable`. Resume reconstructs the same frozen
request without a source refork or changes to the draft and review budgets.
Admission and journal replay preserve the saved authoring state and counters
from resume acceptance through the matching turn start.
See the [catalog recovery contract](../../../docs/ARCHITECTURE.md#explicit-model-catalog-recovery).

See the common [availability contract](../../../docs/ARCHITECTURE.md#durable-availability-episodes).
The root agent boundary normalizes those finite adapter-owned classes before
workflow code sees the failure. In particular, Codex collaboration activity
despite disabled multi-agent support remains terminal
`operation_multi_agent`; it is not an environment blocker and is not retried.
An explicit rate, quota, credit, or spend-limit rejection is not retried through
compaction, a fresh session, or provider fallback. Persist
`backend_unavailable` with the current authoring state and resume by
reconstructing the complete durable request after availability returns; do not
require the failed native session. When the normalized failure proves eligible
transient pre-effect launch recovery, also persist only its strict
`launchRecovery: { failureClass, checkpoint }` projection. Resume, cancellation,
and operator-pause restoration follow the common state contract. This uses the
current pipeline state and common run envelope without an additional migration.
The authentication pause contains only `authentication_required`,
`ERR_AUTHENTICATION_REQUIRED`, and the current authoring state. It has no
automatic retry or delay. Null resume after reauthentication reconstructs the
same role request from frozen inputs and preserved session lineage; no native
diagnostic enters state or public projection. If that failed request was the
source-session fork, normalized no-effect evidence permits the fork to be
retried. Possible-effect evidence instead persists only the role and logical
context key, resumes that role in a fresh session without reforking, and clears
the marker after the child session is durably recorded.
The pause and source-fork state are persisted atomically with active-turn
retirement, so interruption cannot lose the authentication checkpoint after
clearing the turn.
If publication was interrupted before the pause was saved, authentication
during fresh recovery still preserves the earlier unrecorded source fork.
The planning checkpoint is seeded from the validated inputs and its current
draft, blockers, and bounded correction history. A product-decision edit
invalidates it before planning resumes.
In independent mode, the Reviewer returns structured actionable findings
instead of editing the draft. When findings exist, the pipeline sends them to
the Planner together with the finding-resolution core. The Planner returns a
revised draft, and the independent Reviewer checks it again. Neither role
writes repository or artifact files directly.

In lazy mode, every draft enters a writable-to-state `CHECK_AND_FIX` Planner
turn using the complete review core. A `CHANGED` result must contain the revised
draft and loops through another check/fix pass. An unchanged result is not
sufficient: it enters a separate repository-read-only `CLEAN_CONFIRM` Planner
turn over the exact draft fingerprint. That strict result is `CLEAN`, concrete
findings, or the narrowly allowed product-decision outcome. Findings return to
`CHECK_AND_FIX`; there is no dispute or arbitration path. Only a mutation-free
`CLEAN` result with the unchanged draft fingerprint advances to deterministic
shared plan validation and atomic writing. Deterministic validation issues also
return to `CHECK_AND_FIX`, and any draft change clears confirmation evidence.

In combined mode, the same primary convergence loop precedes independent
review. A primary `CLEAN` records only the inspected draft fingerprint, not
Reviewer approval. Reviewer findings route to `REVISE`; the accepted draft
clears both approvals and restarts `CHECK_AND_FIX`, even if its text is unchanged.
Reviewer reconsideration may retain primary confirmation while the same draft
is unchanged. Deterministic failures return directly to primary fixing. Neither
self-confirmation findings nor structural exhaustion can invoke an Arbiter.

An invalid provider or deterministic `CHECK_AND_FIX` or `CLEAN_CONFIRM` result
does not consume revision or correction budgets, retain the rejected result, or
advance accepted progress. The pipeline reduces the failure to bounded
field-and-constraint diagnostics and permits one automatic fresh-session,
repository-read-only replacement using the same schema and the complete durable
draft context. Only a replacement that passes the original contract and exact
draft-fingerprint guard rejoins the ordinary route. A repeated invalid result
pauses with the pending phase and draft scope intact, redacted diagnostics, and
an explicit null retry. Resume reconstructs the same correction without
recounting its automatic attempt, replaying accepted progress, or writing
`plan.md` early.

A completed independent Reviewer or Arbiter result that fails normalization pauses
at once, without automatic correction, as `review_output_invalid` (`REVIEW`) or
`arbitration_output_invalid` (`REVISE`) with at most 32 finite diagnostics, changing
no draft, budget or allowance. Only a valid restored checkpoint is admitted; lost
pause or resume acknowledgements never become `FAILED`.

The pipeline owns strict schemas for clarification readiness, Planner drafts or
blocking product decisions, Reviewer approval or stable-ID findings, and
stagnation directions. Fields that do not apply to the selected status remain
present and empty so every object schema is strict and deterministic. The
pipeline validates status-specific invariants after adapter validation.
Reviewer and Arbiter prompts state the enforced text and list bounds.

For commit plans, only the Planner proposes the exact subject in each commit heading. The shared
`@agent-runner/commit-plan` package parses and validates every proposed subject
and plan deterministically; neither the Reviewer, Arbiter, runner, nor execution
pipeline generates or rewrites a subject.

The initial draft does not consume the revision budget. In independent mode,
each completed Planner revision followed by review, and when approved
deterministic validation, that returns to revision is one blocked correction
round. In lazy and combined modes, each valid completed `CHECK_AND_FIX` turn
consumes one revision round, while a valid confirmation finding or deterministic validation
rejection after that turn records one blocked correction round. Invalid
checkpoint output consumes neither counter; its accepted replacement charges
the ordinary successful turn exactly once. Combined Planner `REVISE` work also
consumes one revision round; the subsequent convergence passes keep their own
ordinary charges. Reviewer and confirmation turns do not consume revision rounds.
Persist exact finding IDs,
validation issues, and the draft fingerprint as bounded diagnostic evidence.
Finding-ID changes are evidence rather than a reason to reset the counter; do
not use fuzzy matching or heuristic progress scores.

In independent and combined modes, after `stagnationWindowRounds` consecutive blocked
correction rounds, invoke the fresh read-only Arbiter for independent finding resolution
(`REVISE` with Reviewer findings); one valid outcome consumes its single allowance, and
each offered null resume after a rejected result permits one fresh read-only retry,
consuming nothing unless valid. Give it only the current draft, compact correction
history, current blockers, finalized inputs, and repository evidence. Its strict result
may continue revision, request a plan restructure, require Reviewer reconsideration of
the current findings, or require a product decision. It can never approve a plan, waive
deterministic validation, edit a draft, or reset a budget. Reject a
finding-reconsideration direction unless it names exactly the currently open finding
IDs. A second full blocked window pauses with `plan_revision_not_converging`; a second
stagnation arbitration is forbidden. Lazy mode has no Arbiter and pauses at the first
full blocked window with the same non-convergence reason.
Structural exhaustion pauses without arbitration in every mode; the Arbiter
cannot resolve deterministic plan validation failures.

`maxRevisionRounds` defaults to `20`. When no further revision is authorized,
pause with `plan_revision_limit_reached` and do not write `plan.md`. Arbitration
does not reset or bypass this limit, and lazy mode never treats budget
exhaustion as a clean result.

Custom drafts use the exact format owned by
[`@agent-runner/custom-plan`](../../../packages/custom-plan/README.md): fenced
JSON declaration, contiguous ordinary `Step` titles, scoped work, expected
results and criterion references. All modes retain structured drafts, bounded
correction, and their selected independent/convergence gates. The runner verifies
criteria, inputs and outputs match the frozen catalog/source/output selection
exactly. Unknown kinds, mismatched formats or changed declarations cannot
publish: deterministic issues return to correction. Analysis-only plans may have
no output files or diff. Agents never write the plan.
Frozen output selectors stay unchanged even when infeasible. Absent directory
outputs require a trailing `/` and existing parents; prose grants no kind or
parent writes. Exact-file outputs require enforceable execution-backend support.
Planner and Plan Reviewer report infeasibility rather than rewriting declarations;
the [custom-plan contract](../../../packages/custom-plan/README.md) owns the limits.

The final artifact must pass its selected shared plan contract's validation
before Runner canonically serializes and writes it atomically. This pipeline never changes Git history,
creates a commit, pushes, or changes remote configuration or Git identity.
Immediately before every agent turn and the final write, re-read and compare the
persisted hashes of `task.md`, optional `context.md`, and accepted
`clarifications.md`. Unauthorized drift pauses and invalidates dependent drafts
and reviews. Preserve the preflight repository snapshot as the run baseline,
compare it before and after every agent turn and around the final write, and
also wrap each turn in its own full snapshot check. Custom runs persist the
bounded read-only projection of a complete directory inspection: entry count,
ordered entry digest and fingerprints with the exact artifact exemptions, never
a per-entry array, so baseline size stays independent of the workspace tree.
Every comparison still inspects the complete directory. Any other repository
mutation pauses instead of advancing. Before creating any repository-local
clarification transcript, require `git check-ignore` evidence that its resolved
path is ignored and untracked, including custom authoring. Ordinary-directory
artifacts outside Git repositories require no Git inspection.

### Action-free ownership recovery

The common Runner attempt/recovery surfaces retain nullable platform-validated
`ownershipDiagnostic` evidence independently of native sessions. The shared
[ownership diagnostic contract](../../../docs/ARCHITECTURE.md#bounded-ownership-failure-diagnostics)
owns its vocabulary, persistence compatibility and CLI/MCP projections. This
pipeline adds no diagnostic policy, retry, checkpoint or effect authority.

A provider turn that returns `ERR_EXECUTION_PROCESS_UNVERIFIABLE` or
`ERR_EXECUTION_PROCESS_ACTIVE` retains its active-turn marker and checkpoint.
Do not reconcile or accept its output while process ownership is unresolved,
or turn that action-free failure into terminal `internal_failure`. Shared runner
resume proves process retirement under the exclusive run lease before ordinary
interrupted-turn input and read-only Git reconciliation. The Planner or review
turn then repeats at its saved checkpoint with fresh evidence.

CLI exact-revision resume and MCP action-free resume use that same recovery path.
MCP journals child-correlated admission and readiness, waits through bounded
state/ownership notifications, and retains retryable intents across disconnect
or server restart. These acknowledgements confer no workflow or content approval.

## Implementation ownership

The private `src/review-policy.js` module owns pure decisions for primary
convergence, independent review, session scope, correction accounting, and
arbitration eligibility. It maps `independent`, `lazy`, and `combined` modes;
these internal decisions are not separate settings or persisted fields.
`workflow-contract.js` uses the same policy to validate checkpoint eligibility,
confirmation evidence, and session lineage. `workflow.js` retains turn execution,
repository and input guards, durable transitions, and the final plan writer.

Draft acceptance clears findings, validation and review evidence, pending output
correction, and canonical output before routing to the next review checkpoint.
It retains the bounded correction ledger: returning to an earlier draft
fingerprint cannot obtain another automatic correction for the same phase.
Blocked-round accounting counts each completed revision at most once. Revision
exhaustion takes precedence over stagnation; a pending output correction remains
the same attempt. Only independent review can request the one fresh Arbiter.
Persisted `lazy*` correction field names remain stable and are reused for
combined primary convergence. The one-time source-fork marker remains lazy-only.
No large turn implementation moves into the policy module.

## V1 Boundaries

- Use explicit JavaScript workflow logic, not a workflow DSL.
- Keep Planner and Plan Reviewer prompts pipeline-specific.
- Preserve independent Planner/Reviewer/Arbiter behavior when mode is omitted,
  and keep lazy mode primary-only with bounded check/fix and clean-confirm
  checkpoints.
- Keep target-repository agent turns read-only.
- Keep clarification and revision budgets finite, apply the resolved
  `maxRevisionRounds`, and pause rather than accepting unresolved input or an
  invalid plan.
- Apply safe project role and setting overrides without relocating task-owned
  artifacts under the runner artifact root.
- Keep MCP source-session fields additive and unset until the user deliberately
  selects a fork.
- Do not turn clarifications into an open-ended chat after work begins.
- Do not automatically start plan execution after authoring completes.
- Keep MCP start, wait, response, and detached-process behavior in the root
  runtime; this pipeline continues to own the same states and transitions.
- Cover mode validation and precedence, active-role probes, exactly one lazy
  source fork across checkpoints and resume, a changed pass followed by a
  genuinely clean confirmation, confirmation findings, mutation and fingerprint
  rejection, deterministic-validation return, budget exhaustion, version-1
  migration to `independent`, and version-2 lazy-correction initialization
  without reviving terminal runs.
- Cover provider and deterministic lazy-checkpoint correction, exhaustion,
  interruption and explicit retry, repository mutation, draft-fingerprint
  drift, counter accounting, artifact gating, and public redaction.
- Cover blocked provider activity, interrupted-owner projection, and resumed
  request reconstruction with fake adapters and external temporary state,
  including input drift, read-only mutation rejection, fresh recovery context,
  and retained activity until reconciliation.
- Cover finite redacted Claude classification, durable reconstruction of a
  failed read-only request, and terminal authentication, unexposed-tool, and
  unclassified-Bash permission boundaries without retaining native provider text,
  plus the attributed Reviewer settlement and its provider-free cold resume.
- Cover redacted terminal adapter diagnostics, including forbidden delegated
  turns, through durable state and the shared CLI/MCP pause projection.
- Cover rejected Reviewer/Arbiter results, forged pauses and lost acknowledgements.

## Adapter environment recovery

The root supplies adapter-owned resource journaling and cleanup. Unresolved
cleanup uncertainty (`ERR_EXECUTION_RESOURCE_UNVERIFIABLE`) preserves the exact
active checkpoint without accepting a provider result or fingerprint. The root
retires owned processes and verifies/removes the allocation before another
turn or trusted check. Fully cleaned pre-launch preparation failures use the
existing safe provider pause and not-started launch proof, including source-fork
recovery. Pipeline recovery then performs its existing repository
and effect reconciliation. A stronger provider failure retains its class;
retained-resource evidence prevents turn settlement over unfinished cleanup.
Terminal provider failures remain durably failed after cleanup; only safe
ownership uncertainty permits checkpoint continuation.
No agent receives cleanup authority and no ignore/fingerprint exception hides
scaffolding. Read-only mutation, containment failure, and ambiguous consumed
effects keep their existing precedence. Only bounded environment class/stage
and trusted command identity/outcome evidence may be retained, not diagnostics.

## Output-exhausted checkpoints

The pipeline consumes only the normalized `output_exhausted` disposition after
process/resource retirement and repository reconciliation. It enters
`WAITING_FOR_USER` with the exact closed pause `{ reason: "output_exhausted",
code: "ERR_OUTPUT_EXHAUSTED", resumeState, role, checkpoint }`. The checkpoint
is the complete logical phase/access/checkpoint key, not a native identifier.
CLI/MCP expose a bounded explanation, suspended-role/checkpoint evidence, and
one explicit null resume action. Repeated exhaustion pauses again; it never
starts writable replay, backoff, compaction, or malformed-output correction.
An operator may explicitly retry the saved checkpoint or start a new run with
smaller work units; retry does not replenish automatic recovery allowances.

Accepted progress, findings, pending correction attempts, and session lineage
survive. Possible source-fork effects retain the existing compatibility-named
`authenticationSourceForkRecovery` role/context marker; only no-effect evidence
may restore an unused lazy fork. Safety, ownership, authentication, review,
and ordinary availability policies retain their separate precedence.

Every turn remains repository-read-only. The inspected repository must be
unchanged before pausing; a mutation takes the existing safety-failure path.
Accepted drafts and correction attempts survive without accepting partial output
as a replacement draft or consuming an output-correction attempt.

## Provider inactivity recovery

The common [inactivity contract](../../../docs/ARCHITECTURE.md#provider-inactivity-deadlines)
applies to every role turn. The frozen root/project
`providerInactivityTimeoutMs` defaults to 1800000 milliseconds, validates the
strict range 1–2147483647, and has no CLI/MCP override. Legacy common state
migrates to that default without configuration reload; pipeline versions and
saved settings are unchanged. Only validated semantic progress resets the
watchdog; an aggregate owned-command count suspends it until all commands
complete. Keepalives and process liveness are ignored.

The runner journals an expiry and role/checkpoint/attempt/configuration/content
marker before aborting the invocation. This pipeline reconciles its repository
boundary before requesting a fresh reconstruction. It retains the same logical
checkpoint and complete durable prompt, never reforks the source, and preserves
partial-content correction accounting while invalidating stale approvals.
Native fresh fallback and inactivity share one durably consumed allowance.
Common-envelope version 20 distinguishes `reconstructionRevision` from proven
`expiryRevision`. Generic and legacy reconstruction markers consume the same
allowance but establish no timeout proof and cannot relax correction budgets.
Public recovery adds `expiryProven`; unproven reconstruction is labeled as such.
An interrupted consumed reconstruction without expiry proof pauses with
`ERR_PROVIDER_RECONSTRUCTION_EXHAUSTED`, rather than claiming inactivity.
Repeated expiry pauses as `backend_unavailable` / `ERR_PROVIDER_INACTIVE`.
Restart preserves the allowance; an offered explicit resume attempts the same
checkpoint once without replenishing automatic recovery. A returned provider
response clears recovery only with matching repository reconciliation, atomically
with any safe content/counter update and before structured-output validation.

Availability backoff, authentication, usage limits, operator stops, and trusted
command deadlines remain separate. Commit readiness may retry only with existing
pre-executor proof and Git verification; the constrained executor and runner-owned
handoff are excluded. Ambiguous effects retain precedence. CLI/MCP publish the
same bounded expiry/reconstruction/recovery activity and status; a client
disconnect changes observation only.
