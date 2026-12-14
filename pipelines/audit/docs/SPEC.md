# Audit — Discovery, Finding Verification and Report Contract

## Status and ownership

`pipelines/audit/` owns strict structured findings, the canonical classification
and default criterion catalog, deterministic English Markdown rendering, and a
descriptor-owned read-only discovery and finding-verification lifecycle. It
is registered for CLI and STDIO MCP use. All three modes retain their separate
discovery and finding-batch gates; only Runner publishes reports. Independent
is the default and recommended mode, and lazy is explicit opt-in.

The private workspace uses native ESM, Node.js `>=24 <25`, the standard library,
and `node:test`. Its public `src/index.js` exposes `AUDIT_CATALOG`,
`normalizeAuditReport`, `AuditReportValidationError`, `renderAuditReport`, and
the discovery/verification descriptor, state and workflow contracts described
below.
It imports neither root runtime capabilities nor another pipeline. Report
semantics belong here; filesystem publication and snapshot inspection remain
Runner-owned. Rendering returns text without reading sources, writing files,
invoking providers, or granting Git or retrieval authority.

## Read-only discovery lifecycle

The exported `auditPipeline` descriptor is a root dependency in the static
registry. It selects a directory workspace and
exclusive canonical workspace lease, allowing the same filesystem inspection
capability for Git repositories and ordinary directories. Auditor and finding
Reviewer access is read-only; lazy resolves and invokes only the Auditor. The
descriptor owns `mode` (default and recommended `independent`; explicit `lazy`
or `combined`) and `maxDiscoveryPasses` (default 20, positive integer
capped at 20 and frozen at creation). The separate
`maxFindingRecheckPasses` setting has the same default and finite cap.
The lifecycle imports no root capability or other pipeline.

The descriptor also owns `sourceScope` (`directory`, the default, or `git`) and
`excludePaths` (default `[]`). CLI `--source-scope` and repeatable `--exclude-path`,
and MCP `sourceScope`/`excludePaths`, use ordinary configuration precedence and
freeze before preparation. Discovery validates individual values; the combined
scope/exclusion constraint uses the effective project overlay and overrides
before admission, rather than a provisional runner/override combination.
Exclusions are distinct literal workspace-relative
paths (at most 256, each at most 4,096 characters), without absolute paths,
empty/dot/dot-dot components or control characters; there is no glob interpretation. They require
directory scope. Whole-directory capture includes ignored content; excluded
leaves and descendants stay opaque during control discovery, hashing and provider
preparation. Required inputs, configuration, task/artifact paths, controls and link
dependencies cannot overlap exclusions. Exclusions grant no access or storage authority.

Explicit Git scope resolves the worktree root only after configuration selects
it, while retaining the directory lifecycle, canonical exclusion and read-only
permissions. Runner uses the Git-owned complete source selector: unchanged and
ignored tracked files, dirty/deleted tracked paths and non-ignored untracked
sources. It journals the membership/provenance fingerprint and file-only
inspection declarations (up to 10,000 roots through both provider normalizers)
before capture, rechecks them around capture and on
reconstruction, and rejects drift without adopting new membership. Selection and
source bytes bind snapshots, provider preparation/receipts, all role context,
finding verification and report publication. Providers receive filesystem
declarations, never Git interpretation or effects. Ordinary-directory audits
require no Git invocation.

Clarification can narrow semantic coverage but cannot expand that frozen source
boundary or remove its exclusions; a changed selection requires a new run.
CLI status displays source scope/exclusions; MCP `auditSource` also exposes the
nullable Git selection fingerprint. New reports show the frozen source scope
and literal exclusions separately from semantic scope and exclusions.

The descriptor selects deferred workspace preparation. Admission resolves and
freezes configuration, roles, task/context evidence and canonical exclusion
before recursive control discovery or capture. Runner publishes the durable run
ID while the workflow remains in `CLARIFY` with `workspacePreparation` pending;
there is no accepted workspace binding or provider authority yet. Execution owns
the run lease before the canonical workspace lease and captures from those frozen
declarations with traversal cancellation. Only verified complete publication
clears preparation. Required directory capabilities are validated before native
role work. Other pipelines retain their existing preparation lifecycle.

CLI creation activity identifies the pending run and its status/pause/cancel
commands. MCP `run_start` returns after correlated detached readiness under both
leases, without waiting for capture. Status exposes nullable
`workspacePreparation: {status: "pending"}` separately from process custody.
Observation and wait cancellation cannot start or stop capture. Pause/cancel
settlement retires owned work and preserves the frozen pending record without
capturing sources, invoking roles or publishing a report. A pause resumes the
same frozen preparation; cancellation is terminal. Interrupted capture is
discarded, and ownerless resume reacquires exclusion before recapture. Exact-key
receipt recovery never launches a second owner. Legacy completed preparation
and workspace bindings do not schedule capture.

`runAuditDiscovery` consumes existing injected runner workspace, clarification,
adapter, session-lineage and state-transition capabilities. The runner owns
confinement, ignored repository-local artifacts, external atomic/journaled state,
leases, provider enforcement and retirement. The lifecycle writes no files or
Git state directly. The public `runAudit` lifecycle coordinates report publication
through a confined Runner effect. The descriptor declares task-owned
`clarifications.md`, `audit.md` and `.audit.md.tmp` as exact mutable Runner
artifacts. Long-lived snapshots exclude those paths; task/context and source
content remain protected, while explicit transcript hashes reject edits outside
an authorized window. Per-turn provider enforcement remains read-only.
Claude native initialization uses adapter-owned startup storage before tool
isolation, preserving ordinary-directory sources and their complete snapshot;
see the [provider lifecycle](../../../docs/product/PROVIDER_MODEL.md).

Active role turns carry the Runner-owned [session naming context](../../../docs/product/PROVIDER_MODEL.md#sessions-and-context).
The creation acknowledgement records a verified new child at this pipeline's
existing logical context key before a naming diagnosis or metadata failure is
returned; the eventual response does not record it twice. Naming diagnoses grant
no retry, source fork, replacement,
owner cycle or workflow/effect authority. Continuation preserves historical sessions.

Every new run starts in `CLARIFY`. The Auditor resolves complete `scope`,
`references`, `exclusions` and `criteria` lists from the task, context and
clarification artifact. Scope and criteria are nonempty; references/exclusions
may be empty. Inspect the agreed workspace, including unchanged content, unless
dirty-only inspection was explicitly requested. References authorize neither
retrieval nor writes nor access outside the runner's declared read boundary.
Structured `READY` freezes these declarations and the clarification hash;
`QUESTIONS` uses the common three-question-round limit; `BLOCKED` suspends scope
resolution. Use repository evidence for questions it can answer and ask only
material questions. Empty
artifacts and authorized editor closes without changes are valid. Question
rounds charge only actual question batches, and a one-shot edit authorization
is persisted before waiting and consumed on accepted resume. Unexpected input
or clarification changes block discovery; ordinary questions end at freeze.

State version 12 retains the workspace baseline, frozen declarations and their
hash, clarification hash/rounds/pending edit, logical source-fork consumption
and unrecorded fork context, structured report/fingerprint, versioned finding
ledger, versioned pending batch, discovery/recheck histories and accepted-batch
receipts. The descriptor migration from version 1 initializes the recheck
budget/history and pending-batch version without manufacturing acceptance or
changing discovery provenance. Version-1 snapshots retain their Auditor-only
frozen role configuration. Lazy verification continues that Auditor; independent
runs without a frozen Reviewer pause at `VERIFY_FINDINGS` with
`audit_reviewer_required` before reserving or invoking any recheck. Their pending
evidence remains intact across resume; independently reviewed findings require
a new run, without resolving or adding roles to the old snapshot. The migration
is consumed through the existing leased Runner migration boundary, never by
writing state directly. The ordered version-2 migration adds an empty
`sourceForkContexts` list for combined logical-owner fork consumption; it changes
no existing history, roles, budgets, batch versions or approval. Combined had no
invocable lifecycle in prior versions. Task/context hashes remain in the common envelope.
The version-9 migration adds nullable `pendingClarificationAppend` only for
legacy absence; a preexisting field is rejected rather than inferred or adopted.
The closed question intent retains normalized questions, the next round,
prior/result hashes and the CLARIFY checkpoint's logical context, snapshot and
correction/output-recovery settlement fingerprint. It cannot coexist with an
editor window, frozen declarations or an active turn. Legacy null grants no
append authority, and audit adds no product-decision path.
Report and pending-batch bindings pin the inspected content snapshot. Each
history entry retains its ordinal, logical session context, outcome, report
binding and candidate IDs. Actual opaque child identities/lineage use the
runner's session records; no provider conversations or native diagnostics enter
audit state.
Session context keys use the run store's SHA-256 format and bind task/context
hashes, the source snapshot and logical checkpoint. Independent discovery also
binds frozen declarations; lazy retains one key across clarification and passes.
Combined derives cycle ordinals and passes within each cycle from preserved
history prefixes: only `clean` closes a series. Thus reservations, interruptions,
invalid output, findings and report corrections remain part of the same cycle.
These histories are the durable cycle record, rather than independently mutable
freshness counters. Session keys bind that logical owner; a new native child
cannot reset its first-pass opportunity.

Lazy uses one logical Auditor across clarification and discovery. A deliberately
supplied source is forked at most once, with consumption persisted before
invocation. Continue a known child, or reconstruct the same logical owner from
frozen inputs and accumulated findings without reforking. Independent gives
every discovery pass a fresh Auditor (and its own source fork when deliberately
supplied), receiving frozen task/context/clarification text, resolved declarations,
structured report context and compact accumulated findings rather than preceding
conversations. Reconstruction never
manufactures a completed pass or freshness proof.
Accumulated findings retain evidence, concrete examples, impact/severity rationale,
classification and optional recommendations so fresh Auditors can assess their
consistency and return material corrections under the existing finding/cause IDs.

Every clarification/discovery/recheck invocation first establishes its logical checkpoint
with the existing Runner inactivity coordinator. Classified availability uses
the existing durable backoff, while inactivity retains its shared reconstruction
allowance; both recover the same reserved pass without renewing its budget.
Authentication and output exhaustion persist their distinct operator pauses
atomically with turn retirement. A possibly created source child is never forked
again at that checkpoint. Authentication can restore an unused fork only from
validated no-effect evidence; exhaustion reconstructs without another source fork.
Provider-neutral structured-output failures pause as invalid output after
read-only reconciliation; discovery records an invalid pass before resuming at
a new ordinal. Terminal provider safety failures propagate after reconciliation and
persist `FAILED`, which cannot resume discovery or verification. A pending batch
and its interrupted recheck remain valid preserved evidence in this terminal state.
The terminal `pause` retains exactly `reason: "internal_failure"`, its bounded
code and optional `diagnosticClass` from the normalized agent boundary. The
common run envelope validates class membership against the provider registry;
audit validates the terminal disposition and rejects additional fields or a class
on another pause/state. Legacy classless failures stay classless without migration
or inferred causes. No native messages, causes or rejected output are saved.
The same transition publishes a fixed `runner/audit/failed` activity containing
only the code and optional class. CLI status and MCP status/wait expose that class
as bounded pause evidence. Only `isolation_workspace_policy` establishes guidance
to resolve provider/workspace compatibility before a separately authorized new
audit; it identifies no particular path, setting or underlying environment cause.
Other classes provide evidence without guessed corrective guidance, and a generic
code alone establishes no class. Terminal projection offers no resume action.
The descriptor declares `FAILED` in `workflow.nonResumableStates`. After required
ownership reconciliation, Runner returns that terminal state before workspace
preparation, provider capability probes or workflow invocation. Configuration
recovery and continuation preserve its `FAILED` disposition and diagnostic evidence
even if the protected configuration changed or disappeared;
they neither replace it with a configuration pause nor accept the changed inputs.
Observation, reconstruction and a terminal continuation perform no provider work,
discovery, finding verification or report publication. Diagnosis grants no same-run audit
resumption, budget renewal, acceptance, source changes or isolation bypass.
The baseline uses the common `repositoryBaseline` binding so successful recovery
can retire its evidence against the same unchanged workspace.

A qualifying explicit-model catalog miss pauses as `backend_unavailable`.
The running discovery or recheck reservation is retained for an explicit resume
at the same checkpoint, with the same budgets and source bindings. Owner loss
after accepting the resume and before recording the turn start retains that
reservation. Admission and journal replay reject a replacement or already
settled pass, including a recheck for a different findings batch.

`DISCOVER` reserves a numbered `running` pass durably before invocation.
Reservations, interrupted launches, invalid outputs and incomplete passes all
consume the same finite run-wide budget. An interrupted reservation becomes
`interrupted` on reconstruction without a classified recovery checkpoint, and the
next invocation reserves a new ordinal; no new cycle or child can reset the count.
Exhaustion remains durably paused in
`WAITING_FOR_USER` with `discovery_limit_reached`; inspection/resume preserves
that checkpoint without additional provider work or allowance.

A finding-producing `COMPLETE` pass may finish one coherent, usable batch before
the entire agreed scope is inspected. Later passes continue discovery after that
batch passes its mode-required verification. `COMPLETE` describes the usable pass
result, not exhaustive discovery, finding acceptance or audit completion. The
existing result and collection constraints apply without an additional numeric
batch bound, quota or configuration setting.

Use targeted source reads and concise supported evidence and examples while
retaining the required rationale and exact bindings. Propose only new findings
or material revisions under existing finding/cause IDs; do not echo accumulated
findings or generate the entire report in every response. Each complete pass
returns structured `candidates`, complete current `limitations` and explicitly
unverified `hypotheses`, plus substantive `reportCorrections`. Retain prior
limitations and hypotheses unless substantively corrected. All content remains
bound to the supplied exact snapshot.

A no-finding clean result still requires complete agreed-scope inspection, no
candidates, no substantive correction and unchanged report content. New report
content requires another pass even if corrections were omitted. Use `INCOMPLETE`
for unfinished, unusable pass work, rather than merely because later passes must
continue scope inspection. Its candidates and report changes are not adopted.
Malformed, interrupted, incomplete or stale-snapshot output never supplies clean
evidence. Source or frozen-input drift rejects the result and remains blocking.

Role schemas share the audit-owned ID, text-length and collection constraints,
required nonempty collections, catalog values and closed records. Instructions
also require normalized text-list uniqueness, report-local ID/cause uniqueness,
single-line titles/locations and exact-copy snapshot/report/batch fingerprints.
Discovery must copy the supplied snapshot fingerprint, never recompute it.
Portable schemas cannot express all cross-field or normalization rules;
deterministic normalization remains authoritative.

Clarification, discovery and recheck role results share the two-MiB serialized UTF-8
limit, independently of the enclosing store's 100,000-character string and
10,000-item collection limits. Clarification questions additionally retain the
shared service's 32-item and 4,000-character text limits. Oversized,
unserializable or malformed output is invalid and cannot enter frozen inputs,
report content or the finding ledger. Proposed report/ledger updates also preserve
collection limits, the complete run's 32-MiB ceiling and the escaped report's
32-MiB publication bound before acceptance. Overflow records an invalid pass and
pauses resumably with the prior ledger/report intact, without publishing an
impossible intent; retries retain both consumed pass budgets.
Unsettled execution-process or storage ownership propagates to Runner
reconciliation without retiring the
active turn or reclassifying its reserved pass as an ordinary interruption.

Exact normalized duplicate candidates share one ledger entry; conflicting IDs
or causes are invalid rather than silently merged. Material revisions preserve
finding/cause IDs and increment the ledger version. Exact previously recorded
duplicates create no new pending batch, but their discovery pass remains
finding-producing. A later rejection likewise cannot retrospectively change
discovery history. New or revised entries enter a snapshot/report-bound pending
batch at `VERIFY_FINDINGS`, which blocks all further discovery across resume.
Discovery hypotheses must use IDs outside the finding ledger and current
candidates. A new recheck addition must use an ID outside the discovery
hypotheses. `identity-mismatch` identifies the indexed hypothesis or addition
ID field and provides fixed correction guidance without the rejected value.
A finding's hypothesis disposition retains the finding's own ID.
Only confirmed dispositions in accepted batches may later supply report
findings. Discovery retains structured report context and a versioned ledger;
the public lifecycle projects only current accepted versions into confirmed sections.

`DISCOVERY_CLEAN` records clean discovery evidence only: it is not public audit
completion, finding acceptance or permission to publish. The lifecycle returns
at that checkpoint without a redundant unchanged-response turn. The separate
finding gate and public mode-specific completion/publication consume
these bindings without changing historical outcomes or renewing either budget.

## Workspace snapshot races

Version 11 admits audit-owned `auditSnapshotRace` diagnostics. The identity
migration from version 10 keeps existing pause dispositions, including code-less
workspace stops and code-only failures. Common envelope version 29 provides
the compatibility barrier. Audit uses no common `pause.snapshotRace` field.

- An adapter capture failure uses `FAILED` with exactly
  `{reason: "internal_failure", code: "ERR_WORKSPACE_SNAPSHOT_RACE", auditSnapshotRace}`.
  Its guard is `runner-adapter` and its checkpoint is
  `adapter-before-invocation` or `adapter-after-read-only`.
- A baseline race around a turn uses `WAITING_FOR_USER` with exactly
  `{reason: "workspace_changed", resumeState, code: "ERR_WORKSPACE_SNAPSHOT_RACE", auditSnapshotRace}`.
  Its guard is `audit-workflow` and its checkpoint is
  `audit-pre-turn-baseline` or `audit-post-turn-baseline`. The saved checkpoint
  identifies clarification, discovery or finding verification.
- Each diagnostic has exactly the required `guard` and `checkpoint`, with
  optional `workspaceGuard`, `scopes` and `turnResult`. Workspace values come
  from the closed [inspection vocabularies](../../../docs/architecture/workspace-inspection.md#snapshot-race-evidence).
  When present, scopes are nonempty, sorted and unique. Only a post-invocation
  adapter capture can record `turnResult` as `completed` or `failed`.

A pre-turn baseline race settles the reservation and stop in one validated
transition. If model-catalog reconstruction retains an earlier turn, that
turn and its reservation stay intact. A post-turn baseline race retires the
turn and settles the reservation and stop in one event without completing
provider recovery. Discovery and recheck reservations become interrupted.
Clarification carries no reservation and clears output recovery when present.
Baseline checks for clarification append, edit and the resume boundary keep
their existing code-less pauses.

After a clean post-turn baseline check, the existing structured-output,
inactivity, availability and recoverable dispositions still take precedence
over terminal race handling. For a terminal race, Runner reads frozen inputs
without writing. Verified input drift or pending-append interruption keeps
its input pause in the same unreconciled retirement. An unrelated input-read
failure does not replace the race. Ownership failures or a rejected settlement
write propagate. Otherwise one event retires the turn, interrupts its open
observations, settles the reservation and saves the failure and activity.
A race without recognized adapter labels keeps only the common error code.
No discarded response is accepted, retried or used as recovery proof.
Accepted findings, report bytes, publication receipts and bindings stay intact.

An operator pause or cancellation preserves the exact baseline blocker under
`operatorResume` with its suspended state `WAITING_FOR_USER`. The outer state
is `WAITING_FOR_USER` for pause or `CANCELED` for cancellation. The blocker
survives later configuration drift and inspection failures. A pending stop
still reconciles. CLI and MCP refuse resume of a direct or operator-retained
pause before changing state, with
“A workspace snapshot race prevented a valid snapshot; this audit cannot resume.”

Public status and wait use static checkpoint-specific text, show unavailable
evidence explicitly and identify a retained blocker beneath the operator stop.
Pre-invocation failure has no turn result. Post-turn capture failure distinguishes
a discarded completed response, a failed turn and an unavailable turn result.
Baseline checkpoints identify whether invocation was blocked or acceptance
prevented. Receipt retention appears only after verified publication. A code-only
race has an unknown cause. Activity reports the bounded guard, checkpoint,
workspace guard and scopes when labeled. No diagnostic exposes inspected paths
or raw errors or offers continuation.

## Explicit output-exhaustion reconstruction

Recognized output exhaustion still pauses for an explicit null-action resume;
there is no automatic replay or partial-output acceptance. Audit atomically saves
nullable `outputRecovery` with that pause and active-turn retirement. Its closed
record contains `phase` (`clarify`, `discovery`, `recheck`), `number` (question round
or reserved pass ordinal), `contextKey` and `retiredChildren` (a prefix length in
the existing append-only common child lineage). Native IDs stay only in common
lineage. Validation binds the intent to the exact current phase, logical context,
reservation and pause role/checkpoint. It grants no new inspection or write authority.

Resume preserves the intent before clearing the pause or launching work. It
excludes the retired prefix from session selection and result acceptance and
starts fresh native context without a source fork. A subsequently acknowledged
replacement can continue after response loss; every recovery request carries
complete frozen inputs, current ledger/batch versions and dispositions, accepted
receipt references, discovery/recheck histories and correction feedback. Compact
output-pressure guidance requests targeted reads and concise usable batches,
while complete rechecks must still decide every exact entry. Old receipts cannot
approve pending revisions; hypotheses and rejected dispositions stay distinct.

Recovery retains the same original running reservation through interruption,
availability backoff and the existing inactivity allowance. Repeated exhaustion
advances the retired prefix and pauses again for explicit retry. Native replacement
never closes a logical cycle, resets clean-first eligibility, renews either budget,
reforks a source or changes mode/model/effort. Ordinary invalid/incomplete outcomes
retain their existing accounting. If an invalid identity arrived before any
replacement acknowledgement, retirement survives rejection and binds the next
ordinary correction reservation so a retired child cannot become selectable again.
Accepted or rejected results otherwise settle recovery atomically with their
durable outcome. Safety/input drift takes precedence; terminal dispositions stay inert.

The leased version-7 migration to version 8 initializes intent only for a genuine
legacy `WAITING_FOR_USER` output-exhaustion pause with a matching role/checkpoint
and unsettled reservation (or clarification round). Inconsistent legacy evidence
fails migration. Absence elsewhere becomes null without inventing failed turns,
freshness or allowances. Settings, bindings, histories, accepted receipts, pending
versions/dispositions and publication bytes remain unchanged. CLI/MCP expose the
same redacted explanation of explicit fresh-context reconstruction. Common-envelope
shape and generic adapter output-exhaustion normalization remain unchanged.

Version 9 captures new baselines through the Runner's bounded directory
baseline. It retains snapshot scope, both fingerprints, the frozen source
selection and excluded artifact paths, and replaces per-entry evidence with an
entry count and an ordered-entry digest, so protected control trees of any size
stay within the unchanged state limits. Drift guards recompute the same complete
filtered equality, including protected controls. The identity version-8
migration keeps null and legacy full baselines with their exact comparison and
changes no bindings, budgets or histories; a version-8 runtime refuses version-9
state as version skew rather than misreading compact baselines.

For an uncaptured legacy admission, the root leased migration rebinds only the
preparation's state fingerprint after validating the original binding. Frozen
declarations, source selection, input evidence, roles and budgets stay identical;
both representations remain journaled. Adding the nullable recovery default
cannot authorize capture or change the agreed scope.

## Combined discovery cycles

Combined continues the initial Auditor from clarification through its discovery
series. A clean primary always starts a fresh Auditor, including when the primary
was clean on its first pass. Each successor inspects the same frozen scope with
compact accumulated findings and accepted dispositions, without preceding
conversations. If its first discovery pass is clean, it supplies the combined
`DISCOVERY_CLEAN` gate. Otherwise, keep that Auditor until its own series is clean,
then create another fresh Auditor. Later cleanliness closes only that series.

Finding-producing passes, exact duplicates, report-only corrections and invalid,
incomplete or interrupted reservations all retain their non-clean provenance.
Rejected candidates never retrospectively clean discovery. Every new/material
batch suspends discovery for the separate verification policy below; accepting
it resumes the discovering Auditor, without closing or replacing that owner.

Combined source forks are isolated per logical Auditor or finding Reviewer.
Persist consumption in `sourceForkContexts` before invocation, even before a
child is known. Continue or reconstruct the same owner without reforking; only
existing validated no-effect recovery can restore that key's unused fork.
Reconstruction, replacement and new batches never reset either run-wide budget.
Discovery and finding review share only the pure history-derived cycle-position
rule; their distinct starting owners and acceptance rules remain audit-owned.

## Finding-batch verification

`VERIFY_FINDINGS` requires a distinct read-only recheck of every new or materially
revised batch, in every supported mode. Exact unchanged duplicate candidates
create no batch. A pending batch binds its discovery pass, source snapshot,
structured report fingerprint, monotonically increasing batch version, exact
ledger entry versions and proposed dispositions. Recheck requests include frozen
inputs, compact accumulated findings and prior decisions, including rejected
claims. Responses echo the exact snapshot, report and batch fingerprints;
stale responses cannot approve a later version.

A complete recheck decides every current batch entry exactly once; concise
evidence never permits omitting a decision. Each closed
decision contains `id`, `kind`, nonempty supported `rationale`, `finding`,
`targetId` and `hypothesis`. Unused payloads must be null:

- `confirm` retains the finding unchanged.
- `correct` carries a complete corrected finding, preserving finding/cause IDs.
  Material content changes increment its ledger version.
- `reject` retains an evidence-based dismissal in decision history, without
  deleting the candidate or rewriting discovery cleanliness. Subsequent rechecks
  assess unsupported dismissals as well as supported findings.
- `merge` names a distinct retained finding. Correct the target to consolidate
  supporting locations, evidence and examples. Targets enter the batch if needed
  and must remain confirmed or corrected; chains and dismissed targets fail.
- `hypothesis` carries the original ID, title, evidence and explicit uncertainty
  in the report's unverified hypothesis shape; it is never a confirmed finding.

Rechecks assess scope/criterion relevance, evidence, concrete examples, impact,
severity/category, overlap and recommendations when present. `additions` can
introduce new findings or material revisions to other ledger findings; exact
unchanged repeats are ignored. Added/revised entries themselves require recheck.
No response can silently remove a batch member. All updates are adopted together,
and partial, malformed or interrupted output cannot approve a batch.

Lazy continues the discovering Auditor's logical session until the exact batch
and dispositions are unchanged. Reconstruction reuses frozen evidence and never
reforks its consumed source. Independent starts a fresh finding Reviewer for
each recheck, including every pass after a substantive correction. Each fresh
Reviewer receives complete structured evidence without prior conversations;
its own source fork is isolated from discovery. Changes to entries, dispositions
or their rationale increment the batch version and require another distinct
recheck. Agreeing with a disposition preserves its exact text/payload. A first
review with only confirmations is clean immediately, as is unchanged review of
previously added entries; neither requires a redundant confirmation turn.
Combined first rechecks with the discovering Auditor until the exact batch and
dispositions are unchanged, then starts a fresh finding Reviewer. A clean first
Reviewer pass accepts that batch immediately. If a Reviewer corrects anything,
adds findings, or returns invalid/incomplete output, retain it through its own
series until clean, then replace it. Acceptance requires a later fresh Reviewer's
clean first pass. An interrupted reservation also consumes that first-pass
opportunity. Neither the Auditor's clean recheck nor a correcting Reviewer's later
clean recheck creates an acceptance receipt or releases pending verification.
Rechecks resume the same exact batch/version after interruption; changes still
invalidate approval and require verification themselves, including additions.

A write-ahead recheck reservation records ordinal, logical session key,
discovery pass, batch version/fingerprint, snapshot/report bindings and outcome.
Complete decisions remain in history even after rejection is reversed. The
finite run-wide `maxFindingRecheckPasses` budget charges reservations,
interruptions, invalid and incomplete responses, across all batches, cycles and
sessions. Classified provider recovery retries the original reservation using
existing policies; unclassified interruption charges it and reserves a new pass.
`finding_recheck_limit_reached` preserves the pending batch and exhausted history
on resume, without provider work or renewed allowances. Invalid/incomplete
rechecks pause resumably at verification rather than discovering more findings.
Source/input drift remains blocking and unsettled execution ownership propagates.

Only a mode-eligible clean distinct recheck creates an accepted-batch receipt bound to its exact
entries, dispositions and recheck evidence, then releases `DISCOVER`. A material
later revision leaves historical receipts intact but requires a new pending
version; earlier acceptance cannot approve it. Discovery receives accepted
dispositions with version references so rejected and uncertain claims remain
visible. Recheck cleanliness accepts only that batch: it cannot clean a discovery
pass, complete a discovery cycle or finish the audit. Recheck cleanliness alone cannot publish complete status. The public lifecycle
projects exact acceptance into the report as described below.

## Criteria and classification

`src/catalog.js` is the single classification source. Its ordered severity and
category entries supply allowed values, validation, sorting, and the compact
report map. Severity describes impact and realistic likelihood; one primary
category describes the dominant problem. Neither determines the other.
Consumers use this catalog for classification reference text instead of
maintaining another copy of its definitions.

The catalog also supplies default criteria: correctness; established conventions
and minimalism; architecture; homogeneity; security; reliability; validation and
documentation; and demonstrated performance/resource cost. Apply only relevant
criteria and include agreed task-specific criteria without inventing project
rules. Equivalent interfaces should provide compatible guarantees; different
contracts may justify different implementations. Require concrete coverage needs
for test/documentation findings and demonstrated resource problems for performance
findings. Subjective style, speculative optimization, gratuitous refactoring, and
finding quotas are invalid. No findings is a valid result and proves no universal
security guarantee.

Homogeneity is classified as Consistency and structural minimalism as
Architecture. Nit is reserved for minor defects grounded in an established
convention; it cannot disguise a behavioral or safety defect. A Security finding
is not automatically Critical. Structural validation accepts severity and category
independently; relevance, supporting evidence, and realistic severity assignment
remain semantic obligations.

## Structured report

All records are closed plain objects. Required fields cannot be omitted or null.
Lists are arrays, including when empty. Text must be nonempty and free of control
characters except tabs and line breaks in prose. Normalization trims prose edges
and converts CRLF/CR to LF; titles and locations must be single-line. Text lists
reject duplicate normalized entries. No raw transcripts, credentials, invented
observations, or unrelated private context belong in a report.

| Field         | Contract                                                                                            |
| ------------- | --------------------------------------------------------------------------------------------------- |
| `scope`       | Nonempty list describing the agreed inspected scope and exclusions                                  |
| `snapshot`    | Exact `{fingerprint, description}`; fingerprint is a lowercase 64-character SHA-256 content binding |
| `criteria`    | Nonempty list of the relevant criteria actually applied, including agreed task-specific rules       |
| `findings`    | Confirmed findings only, possibly empty                                                             |
| `limitations` | Coverage limitations, unavailable checks, and other evidence gaps, possibly empty                   |
| `hypotheses`  | Explicitly unverified claims, possibly empty                                                        |

The snapshot fingerprint is supplied by the caller's inspection capability.
Validation checks its syntax, not the existence or freshness of that evidence.
The caller must bind content to its inspected snapshot and enforce acceptance
before presenting findings as confirmed. Rendering does not establish audit
completion or turn unsupported content into verified evidence.

Each finding requires:

- `id`: stable report-local lowercase kebab-case ID, starting with a letter,
  at most 64 characters. Keep it across title, classification, and evidence
  corrections; sorting never renumbers it.
- `causeId`: a stable key with the same syntax identifying the underlying cause.
  Consolidate shared causes into one finding retaining all affected `locations`,
  supporting `evidence`, and applicable `examples`. Duplicate cause keys are
  rejected rather than silently choosing between conflicting accounts. Semantic
  review must also detect shared causes assigned different keys.
- `title`, one catalog `severity`, one catalog `category`, nonempty `locations`
  and `evidence` lists, `impact`, and `severityRationale`. Evidence supports the
  claim; the rationale explains impact and realistic likelihood.
- A nonempty `examples` list. Every example labels its `basis` exactly
  `observed` or `code-derived`. Unexecuted scenarios must use code-derived;
  never invent reproduction results or error messages.

A behavioral example has `kind: "behavioral"`, `basis`, `conditions`, `action`,
`expected`, and `actual`. It identifies concrete conditions/input, the relevant
action, and expected versus observed or derived behavior. A non-behavioral example
has `kind: "non-behavioral"`, `basis`, `material`, `rule`, and `violation`: cite
specific structure, a fragment, or a document and the established rule it
violates, without inventing a runtime failure. Mixed or incomplete shapes fail.

`recommendation` is optional nonempty text. Omit it when no supported useful
guidance is needed; no placeholder or explanation is required. When present it
is subject to the same evidence and relevance obligations as the finding.

A hypothesis contains exactly `id`, `title`, `evidence` (which may be empty),
and nonempty `uncertainty`. It has no severity/category or confirmed-finding
shape. IDs are unique across confirmed findings and hypotheses. A claim lacking
a supported concrete example stays unverified. Do not run unsafe or costly
checks merely to manufacture an example.

`normalizeAuditReport` validates and returns a detached, deeply frozen content
copy. Invalid input throws `AuditReportValidationError` with code
`ERR_INVALID_AUDIT_REPORT` and a path-based `issues` list without raw input
values. Recognized semantic role failures retain the existing `AuditWorkflowError`
and `ERR_INVALID_AUDIT_STATE` identity. Both expose immutable `diagnostics` with
one fail-fast `{field, code}` entry. Codes and explanatory issue text come from
the finite audit-owned vocabulary in `src/diagnostics.js`; fields resolve only
through the owning schemas (`report`, `clarification`, `discovery`, `recheck`),
with numeric indices from 0 through 9999 and at most 256 field characters.
Unknown locations/codes fall back to `result`/`invalid-result`; unknown keys,
rejected values, native messages and causes are never copied. Size/serialization
failures use the `result` location.

Invalid clarification, discovery and finding-recheck results pause at their owning
checkpoint. State version 6 adds nullable `correctionFeedback`; the version-5
migration initializes it to null without changing saved evidence, roles, frozen
inputs, histories, receipts or budgets. A rejection atomically records the invalid
pass outcome (when reserved), pause and feedback. Feedback contains only the phase,
rejected round/pass number, logical context key, exact snapshot/report/batch
bindings and the bounded canonical diagnostics above. Structured-output or other
invalid results without recognized semantic details use `result`/`invalid-result`;
native error text and rejected output are never retained.

Resume supplies feedback only to the matching clarification, discovery or recheck
request, alongside fixed instructions to return a complete corrected result using
the current request's bindings. A further rejection replaces feedback; successful
validation clears it, including for an incomplete result. Persisted validation
rejects stale bindings, unsupported diagnostics or feedback without its invalid
history entry. No feedback can create acceptance, cleanliness, freshness or an
allowance: ordinary reservation, session, correction and finite-budget rules still
apply. Clarification feedback consumes no question round. Legacy invalid results
without diagnostics retain their original supported resume behavior.

The version-6 migration to version 7 preserves frozen settings and all saved
bindings, baselines, modes, findings, receipts, rejection history and both finite
budgets byte-for-byte. Missing source settings retain whole-directory semantics
and historical report bytes; migration creates neither inspection evidence nor
a new capture. Pending legacy preparation retains its original input fingerprint.
New runs persist the resolved source settings. Common envelope version 26 owns
the optional durable Git selection; older envelopes cannot carry it.

The descriptor projects fixed corrective guidance and bounded evidence strings
with the checkpoint, finite diagnostic code, schema field and constraint through
the existing CLI/MCP `pause` surface. Its null resume action requests another role
result within the remaining budget; it cannot edit frozen input or open a general
chat channel. These diagnostics carry no finding acceptance or publication authority.

## Rendering

`renderAuditReport` validates its input and returns the English `audit.md`
content with a trailing LF. The report contains a finding-count summary, scope,
snapshot binding, applied criteria, one compact classification map, confirmed
findings, and separate limitations/unverified hypotheses. Zero findings retains
all sections and explicitly says there are no confirmed findings.

Findings sort by catalog severity order, then report-local ID using code-unit
comparison independent of locale. Locations and hypothesis IDs use the same
locale-independent ordering; scope, criteria, evidence, examples, and limitations
retain supplied order. IDs and source arrays are never mutated. The renderer
uses no clock, randomness, filesystem, or environment-dependent collation.
Plain source text is escaped against Markdown/HTML injection; prose line breaks
become `<br>` without creating report sections or active links.

Agents consume and review structured content with necessary classification
context. They neither generate the static map nor review its prose as a report
correction. Map generation requires no provider turn and remains independently
testable from the catalog. A rendered report is not permission to publish it,
change audited sources, stage, commit, create issues, or retrieve references.

## Public completion and publication

The common Runner attempt/recovery surfaces retain nullable platform-validated
`ownershipDiagnostic` evidence independently of native sessions. The shared
[ownership diagnostic contract](../../../docs/ARCHITECTURE.md#bounded-ownership-failure-diagnostics)
owns its vocabulary, persistence compatibility and CLI/MCP projections. This
pipeline adds no diagnostic policy, retry, checkpoint or effect authority.

Use `agent-run run audit --project <workspace> --task <task-dir>` or MCP
`run_start` with `pipelineId: "audit"`. The descriptor exposes Auditor and finding
Reviewer configuration, mode and finite budgets through pipeline metadata;
lazy resolves only the Auditor. Every agent turn remains read-only. No Arbiter,
commit, staging, source repair, retrieval or automatic issue creation is authorized.

CLI `--clarify` and MCP `proactiveClarification` persist an optional editor window
before the first Auditor turn. An unchanged optional close or empty MCP answer set
is valid and consumes no question round. Material questions persist identified
`q1` through `qN` requests and their one-shot edit authorization before opening the
CLI editor or waiting in MCP. MCP never opens an editor. Answers are accepted
through the shared response boundary or an authorized external edit and resume;
unchanged material answers retain the pending request without another model turn
or question round. Closing clarification freezes its accepted transcript hash.

Question append intent is persisted through the shared clarification service's
`persistAppend` callback before transcript replacement. Recovery first verifies
unchanged task/context inputs, workspace content/controls and checkpoint bindings;
only the exact prior bytes or journaled `resultHash` may precede replay. It never
adopts an observed hash or invokes the producing role again. Intent survives
replacement, readback and publication interruption. After verified readback,
one atomic transition publishes the resulting hash, once-only round accounting,
cleared correction/output-recovery state, edit authorization and structured
request while retiring intent. The editor opens only after that transition.
Read/write interruptions project bounded `clarification_append_interrupted`
diagnostics with null-action resume; unauthorized bytes and protected-input or
workspace drift remain non-resumable. Operator-stop reconciliation verifies
append proof and retains intent without appending, preparing/opening an editor
or accepting an answer. Report publication remains independently owned.

If the service returns a hash different from the durable intent's `resultHash`,
persist `input_changed` before any publication or editor preparation. Retain
the complete intent, prior hashes, checkpoint, accounting and unsettled work.
This rejection survives reconstruction and verification-only stop settlement,
even if later transcript bytes match the prior or result hash; neither match
restores replay authority.

Runner publishes `<task-dir>/audit.md` atomically after accepted structured report,
ledger or disposition updates. An initial report is marked **In progress**.
Only current ledger versions with exact accepted-batch receipts and confirm/correct
dispositions appear as confirmed. Pending revisions remove the earlier confirmed
version until accepted; pending candidates and hypotheses are explicitly unverified.
Rejected and merged decisions remain in durable state. Limitations and unavailable
checks remain visible; neither zero nor Critical findings prevent completion.
Report-quality corrections alter structured report content and never audited sources.

State version 4 adds `publication: {pending, published, temporary}` through the leased
version-3 migration, preserving all earlier roles, history and budgets. Each
publication binding carries source snapshot, projected report fingerprint, rendered
content hash and completion flag. Persist the exact intent before writing; verify
readback and unchanged frozen inputs/source before the receipt. Resume settles a
recorded publication custody before any further discovery. A lost acknowledgement
reconciles without a provider turn only from the journaled `prepared` identity
at `audit.md` with no remaining temporary. Unexpected report edits, unsafe
paths, substituted ancestors or conflicting temporaries fail closed and remain
preserved. Legacy bindings lacking declared report paths gain no new write authority.
State version 5 adds the selected proactive-clarification boolean and its completion
flag. The version-4 migration defaults to no proactive request, preserving existing
clarification progress, discovery history, roles, publication and both budgets.
Legacy material edits without structured requests retain external edit/resume support.

Before saving a new intent, the Runner compares the current binding with the last
published one. Equal snapshot and report fingerprints and completion with a
different rendered hash mean the current runtime cannot reproduce the saved
rendering: the audit pauses as `audit_report_rendering_changed`
(`ERR_AUDIT_REPORT_RENDERING_CHANGED`) before artifact inspection or provider
work. This includes cold resume and completed legacy audits. The receipt must
still bind the exact completed projection and snapshot. Rendering refusal
retains the saved receipt, report and suspended checkpoint. Newly accepted
projections and completion changes publish normally from the prior destination
hash.

The Runner anchors replacement to the bound real parent directory, journals the
temporary's identity and `writing` phase before writing `.audit.md.tmp`, syncs its
bytes, journals `prepared`, renames it atomically, syncs the parent and verifies
destination bytes, identity and continued temporary absence while the parent
directory stays unchanged. A bounded read on the pinned parent serializes with
entry mutations before the closing native sample of its isolated readback watch
queue. The sample must find no notification and the Runner then revalidates the
binding. Only a complete, consistent closing sample delivered before the observer
exits is authoritative; an observer error, exit or malformed sample before it
refuses the receipt generically.
Both paths must already be ignored and untracked when repository-local; the
Runner never edits ignore rules. The publisher accepts only exact declared
artifacts and bounded report text (32 MiB); agents cannot call it. It writes only
from the expected destination hash and allocates exclusively only when neither the
temporary nor its record exists. Recovery may rewrite an exact owned `writing`
temporary in place or rename an exact owned `prepared` temporary whose bytes match
the intent. Desired destination bytes that differ from the expected baseline are
accepted only with the recorded `prepared` identity at the destination and no
temporary; equal expected and desired hashes with neither temporary nor record
give a verified no-write receipt. The publisher never removes a temporary.
Partial or empty temporaries whose custody is missing or invalid, missing
recorded custody, substituted temporaries, desired destination bytes off the
baseline without the recorded `prepared` identity and changed prepared bytes
remain preserved and pause as `audit_report_temporary_conflict`
(`ERR_WORKSPACE_REPORT_TEMPORARY_CONFLICT`), including proven exclusive-create
collisions, post-open disappearance and a readback notification for the
temporary alone after parent and ancestor guards pass.
Destinations matching neither hash, changed during readback or lost at a
post-open path lookup remain `audit_report_changed` after drift checks.
Unsafe paths, drift and unrelated I/O keep their own outcomes.
Source snapshots exclude only the declared artifacts; per-turn
read-only guards still include every artifact.

When a saved intent has no recorded temporary custody, recovery retires only
the intent. It requires the destination's last verified bytes, or continued
absence if there is no receipt, and an absent temporary. The pinned parent
watch starts before the first destination lookup. Destination reads bracket
temporary absence and verify bytes and identity or continued absence. The
parent must remain stable through the closing watch sample, followed by
revalidated bindings. The prior receipt and destination remain untouched.
An unrecorded temporary or off-baseline intended bytes refuse custody. Any
other destination change, including disappearance after publication, refuses
the report. Refusal preserves the pending intent and both artifact paths.

A publication refusal saves the active workflow state as `resumeState`, or keeps
the existing pause's saved checkpoint when the refusal occurs during resume, so
durable state retains the suspended checkpoint. The rendering and custody pauses
expose no continuation: projected `resumeState` is null, actions are empty and
null-action resume is rejected with the specific reason. CLI and MCP explain that
the saved rendering cannot be reproduced or that temporary custody cannot be
verified, and direct the operator to preserve `audit.md` and any remaining
`.audit.md.tmp` before a new audit.

Complete publication requires the selected clean-discovery gate, no pending
verification, and unchanged source, task, clarification and report bindings. Lazy
and independent finish on an eligible clean discovery pass; independent requires
no redundant unchanged-response turn. Combined requires a fresh successor's clean
first pass. Only a verified complete report receipt advances to `DONE`.
Interrupted publication remains a resumable checkpoint. A completed resume verifies
content and report bytes without model work or replaying publication. CLI status
and MCP `auditReport` expose the path, publication status/hash, counts and consumed
pass totals without provider-private content.

### Legacy report identity overlap

Audit state 11 migrates by identity to 12 under the leased common-envelope
migration. Existing overlaps and dispositions retain their historical
projection. Completed runs only verify their exact published receipt.

Unfinished runs settle or retire pending publication intent before ledger work.
With no intent, rendering incompatibility takes precedence. Recovery then
requires the same guarded destination baseline and temporary absence before
any role turn. When cold resume must settle publication intent or recover an
overlap, it probes only when another role turn is needed, before reserving a
pass or starting the turn. An unsupported probe leaves the saved batch and
remaining budget available for resume. Verification of completed audits
requires no provider probes. The exact pending finding batch, if any, is
verified first.
While a discovery hypothesis shares a ledger ID, no new report publication or
completion is allowed. Normal read-only discovery corrects the hypothesis and
superseding publication uses the last verified hash. Lazy and independent runs
can reopen `DISCOVERY_CLEAN` within the original budget. All consumed passes,
retry receipts and exhaustion retain their original meaning.

After combined clean-first discovery closes, `audit_report_identity_conflict`
holds the exact `DISCOVERY_CLEAN` checkpoint, including under an operator stop.
Saving or loading the pause requires envelope 31, audit state 12, an overlapping
hypothesis and finding ID, an eligible successor and preceding clean pass
both bound to the current report, and settled verification, turn and
publication state. Configuration drift and
stop reconciliation retain this blocker. CLI and MCP expose only a fresh audit
in a separate task directory, preserving the original report in either workspace
kind.

Optional checks run only within their existing authorized isolated read boundary,
with the same snapshot guards; this workflow invokes no arbitrary check or extra
permission based on a finding. Missing evidence is a report limitation, never an
invented pass. Findings require a separately authorized workflow for fixes. Critical
project findings are successful audit results, not unexpected Runner issues.
