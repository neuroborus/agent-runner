# Runner Composition Coverage

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

Fast `pipelines/plan-execution/test/writable-result.test.js` owns durable checkpoint
policy with lightweight fixtures and no provider or dependency installation:
read-only restatement, explicit retry authorization, unchanged content, blocker
ownership, unstarted registration recovery, legacy baseline reconciliation, custom
criterion/output bindings and mode routing. Its slow interruption owner is
[writable-result recovery](../../pipelines/plan-execution/docs/testing.md#writable-result-recovery). `test/runner-effects.slow.test.js` additionally
owns real journal reconstruction preserving an earlier accepted commit and the
candidate through exhausted result recovery, without a duplicate charge or
commit. Changes to this lifecycle require that slow suite and the complete slow
release gate; focused policy coverage does not attest those gates.
The same slow Runner/store/Git suite owns the two-step combined changed-BLOCKED
pause and cold null-action continuation: accepted first commit, retained candidate
and finding reports, once-only repair charge, renewed primary and independent
gates, distinct terminal confirmation and exactly one second commit. Fast
`pipelines/plan-execution/test/combined-review.test.js` owns the distinct
unchanged-BLOCKED and pending-output-correction cleanup branches.
That slow suite also owns real journal reconstruction of a lost polishing
writable finding-resolution report: one invalid read-only restatement, the
explicit null retry, a once-only writable call and fix charge, and the staged
handoff. Slow `pipelines/polishing/test/resolution-correction.slow.test.js` owns the
policy matrix. Changes to this lifecycle require [both slow suites](slow-gates.md#suite-inventory)
and the complete slow release gate; focused fast coverage attests none of them.
Operator-stop slow fixtures retain separate prepared and invoked checkpoints:
native containment starts from proven unstarted work, while interrupted effects
resume read-only and keep their consumed accounting.

## Interrupted finding repair continuation

The combined finding-repair regression in
`test/runner-operator-stops.slow.test.js` stops an owned resolution before repair
completion, cold-loads the settled journal and inspects the dirty candidate
read-only. It preserves the earlier accepted commit, original blockers, frozen
inputs/configuration, pending checks and once-only correction accounting.
Controlled authorization and invocation acknowledgement losses distinguish a
reusable unstarted reservation from a consumed invocation requiring reconciliation,
retirement and explicit read-only recovery. A newly authorized repair still passes
primary convergence, independent candidate review, finalization and distinct
terminal confirmation before one exact second commit. No sleep, polling, model
or surviving native session supplies correctness. The slow polishing
`resolution-recovery` journal fixture additionally cold-loads its distinct
repair-required/authorized checkpoints and retains unfinished history in terminal
reconstruction. These development regressions do not replace the complete slow
gate, separate exact-artifact package-install check or operator acceptance.

## Deferred workspace preparation

Fast `test/runner-preparation.test.js` owns bounded creation/boundary and
project-overlay validation through real state and workspace services. Slow
`test/runner-preparation.slow.test.js` owns CLI identity before held traversal,
durable cancellation before capture or Git membership selection can grant provider
access, and opaque-exclusion audit completion with issue capture and real-adapter
normalization (`npm run test:slow -- test/runner-preparation.slow.test.js`). Fast
`test/state/workspace-preparation.test.js` owns journaled selection, publication,
and canonical or overlapping lease exclusion. Fast
`test/workspace/inspection.test.js` owns traversal cancellation, handle cleanup,
and protected-scope traversal.

Slow `test/runner-audit-recovery.slow.test.js` owns frozen-input reconstruction,
refusal to adopt incomplete capture or substituted inputs, pending legacy
migration, and refusal to replace a legacy report without publication evidence.
Its independent Git audit starts through MCP detached acknowledgement and
records both provider policies. It carries the bounded baseline from held
clarification through cold completion with unchanged configuration and budgets.
The exact file-only membership includes unchanged, ignored-tracked, dirty,
deleted and non-ignored untracked paths. Read-only probes and turns receive that
scope, and prompts preserve the selection fingerprint across resume. Git state
stays unchanged, and later membership drift blocks another probe or turn.
The lazy large-control-tree case separately covers the baseline size regression.
Slow `test/mcp/control-plane.slow.test.js` owns detached readiness before capture
and cold lost-receipt repair after disconnect without redispatch. Controlled
events propagate early outcomes and settle held work on teardown.

The fast ordinary-directory completion case proves opaque
exclusions, frozen public/report context and deliberate directory-origin issue
capture. Its issue control-discovery fixture declares an ordinary origin
independently of the temporary parent's controls; the issue-reporting suite
retains real enclosing-Git discovery and rejection coverage.
Audit publication coverage separately preserves completed legacy report bytes,
acceptance receipts and histories. Existing workspace/provider suites retain
control/input/link confinement, corruption and read-only effect denial. CLI,
configuration and MCP tests cover field mapping, precedence and strict settings.
Admission coverage includes a project scope override that makes CLI exclusions
valid despite a different runner default, while invalid final combinations and
individual paths still reject before traversal or probing. The directory
completion case passes Runner's request through both real adapters' normalization
and filesystem preparation, using a controlled CLI-capability failure before any
provider invocation; relative exclusions never enter storage protection. Over
the shared workspace service, the Codex suite crosses 256 inspection roots
through scoped receipt preparation and rejects a directory substituted for the
final file-only root; the Claude suite retains its own receipt binding and policy
rejection. Coverage retains the 10,000 inspection-root bound and the 256-path
bounds on other declarations. The final integrated change requires the complete
slow gate; these cases attest no unrun slow or opt-in live-provider acceptance.

Slow polishing `recovery-effects.slow.test.js` owns the lazy clean-confirmation
cold null retry through a reopened run store: its bounded candidate-review
diagnostic and the latest accepted changed and unchanged check/fix summaries in
the next primary requests and saved state. Fast polishing
`convergence-and-review` keeps the in-memory lazy null retry.

Fast polishing `finalization-diagnostics.test.js` owns valid controls and bounded
field/constraint rejection details, ordered check identities, exact commands,
trusted placeholders, status consistency, evidence and inactive fields. It
composes combined correction reconstruction, unchanged budgets and fingerprint
scope, latest-violation terminal CLI/MCP evidence, and redaction of unknown
diagnostic-like inputs. Slow `recovery` retains interruption during correction, and
fast `convergence-and-review` retains content-scope reset and read-only mutation
coverage. These focused model-free development tests do not replace the
Runner-owned fast, complete slow and distinct package-install FINALIZE checks
or subsequent operator-owned native and installed acceptance.

Fast polishing `polish-diagnostics.test.js` owns the initial `POLISH` schema
patterns and synthetic subset conformance, valid outcome controls, fixed
field/constraint rejections without rejected values, and the pair allowlist
reducing unknown identities to `result/semantic-contract`. Its real-Git,
disk-backed case fails a rejected report terminally with safe Worker edits
retained, the index and `HEAD` unchanged, and no later turn, then reopens the
store for redacted CLI/MCP evidence. A saved unknown pair stays readable
through public Runner status with generic evidence, no resume action and
unchanged journal bytes; legacy diagnostic-free failures still project none.
The Runner-owned Codex schema preflight case uses a fake transport and is not
native provider acceptance.

Fast polishing `polish-report-restatement.test.js` covers the completion-report
restatement policy. Memory fixtures and a focused real-Git offer case cover
late offer proofs, deferred probe dispositions, fail-closed outcomes, scope
stops, binding mismatches, contamination, and transition policy. A controlled
inactivity deadline uses the actual coordinator. A memory case runs a later
writable `POLISH` under a settled record after a product decision and interruption.

Slow polishing `polish-report-restatement.slow.test.js` covers real Runner and
durable store composition, including deferred Runner probes and adapter-entry
and adapter-exit refusal evidence that survives a lost retirement
acknowledgement and restored configuration. A catalog rejection with exit drift
skips catalog retry. The queued refusal read receives an injected failure during
a consumed attempt, and both ordinary `POLISH` guards avoid the read and retain
their configuration error. Detached MCP retry and settlement after refusals at
admission and custody cleanup preserve the single Worker call. Pending stops
retain refusal evidence through failed cleanup, and a cold cancellation
preserves an unknown guard outcome. Input and contamination stops keep
precedence through configuration drift, operator stop and resume. Lost
consumption and child-session acknowledgements settle with zero and one total
Worker calls, respectively. Live-store and cold-replay cases cover valid report
proof, candidate binding, renewal and settlement rejection, retained safety
pauses, and direct legacy migration.

Fast `test/state/configuration-refusal.test.js` owns the reserved refusal
marker, its custody preconditions, replay certification of the exact canonical
activity, `inspectActiveTurnStart` and detached-dispatch retryability. Slow
`test/mcp/control-plane.slow.test.js` proves that refusal evidence written by
a detached child during admission or cleanup keeps the same idempotency key
retryable. `test/runner-stagnation-effects.slow.test.js` keeps legacy
polishing fixtures on the current descriptor version.

Slow polishing `resolution-correction` owns finding-resolution report recovery
in independent and combined modes: one fresh read-only restatement after an
invalid, lost or interrupted report, once-only fix charges, operator-stop
settlement, blocked, product-decision, drift and exhaustion stops, and the
explicit null retry. Slow `resolution-recovery` owns the blocked cold retry,
lost-acknowledgement and [cold repair continuation](#interrupted-finding-repair-continuation) fixtures.
Fast `contracts-and-migrations` owns the version-20 checkpoint validator, migration,
diagnostic allowlist and `UNFINISHED` envelope; the [inventory](slow-gates.md#suite-inventory) gives slow invocations.

Fast `test/git/repository-safety.test.js` owns the read-only snapshot-change
label normalizer and real-Git `readOnlyChanges` classification;
`test/state/persistence.test.js` owns durable label validation, including
operator-retained pauses; and `test/pipeline-registry.test.js` owns composed
and uncomposed contamination evidence. Independent polishing `mode-routing` and
execution `clarification-and-bootstrap` own the fast guard-to-pause path, cold
reload, activity and unchanged clearing; slow `handoff-recovery` owns the lazy
real-Git terminal confirmation; `test/runner-custom-execution.test.js` owns the
Git-free unavailable stop.

Fast `pipelines/audit/test/report.test.js` owns the pure audit report contract:
strict evidence/examples and classification values, shared-cause consolidation,
stable severity/ID ordering, optional recommendations, separate uncertainty,
zero findings, safe catalog-derived Markdown, and bounded sanitized semantic
diagnostics. Discovery/recheck fixtures verify role-field locations and exact
fingerprint rejection; the Codex schema compatibility fixture includes audit.
Report tests use no providers, processes, Git repositories or temporary storage.
Fast `pipelines/audit/test/discovery.test.js` owns frozen scope, read-only discovery,
lazy/independent session isolation, duplicate/revised candidates, pending-batch
blocking, invalid/incomplete output, drift, write-ahead interruption and finite
exhaustion recovery using injected root capabilities. It also covers the two-MiB
role-result limit, complete frozen inputs/findings in fresh discovery prompts and
propagation of unsettled execution ownership.
Discovery also covers persisted clarification/discovery correction feedback,
replacement, checkpoint confinement and rejection of unsafe diagnostics.
Its incomplete-work regression retains an already accepted batch, report,
limitations and uncertainty across reload without adopting proposed revisions.
Fast `pipelines/audit/test/clarification-append.test.js` owns injected append-intent,
replacement and editor-publication interruption, repeated recovery, verification-only
stops, strict payload/checkpoint validation and legacy absence. The slow
ordinary-directory case in `test/runner-audit.slow.test.js` exercises real transcript
replacement and fresh clarification-service reconstruction without role replay.
These focused tests do not attest cold Runner-journal or slow release coverage.
Fast `pipelines/audit/test/verification.test.js` owns all five finding dispositions,
fresh independent versus continuing lazy rechecks, review additions, retained
rejections, version invalidation, stale/malformed/incomplete output, interrupted
reservations, exact acceptance recovery, Auditor-only legacy migration/resume
without fabricated approval or role expansion, and run-wide recheck exhaustion.
It shares discovery's injected effect-free fixtures through the pipeline's test
support index. The coherent-batch fixture proves successive discovery batches
each block more discovery until verified, a complete recheck cannot omit one
entry from a multi-entry batch, and acceptance cannot establish clean discovery.
Public confirmed counts remain tied to exact accepted receipts. These
ordinary-gate regressions add no slow-suite requirement.
Recheck feedback coverage preserves pending dispositions and prior rejection
history across lazy/independent resume and the version-5 migration; combined
coverage keeps an invalid Reviewer's original clean-first accounting.
Fast `pipelines/audit/test/output-recovery.test.js` owns audit retirement intent,
fresh native selection after explicit exhaustion resume, serialized reload before
launch, acknowledged replacement continuity, retired-identity rejection, exact
pending verification and old-version invalidation, and version-7 migration
acceptance/rejection without changing report bytes or dispositions. Its injected
fixtures exercise the complete combined finding gate; missing and incomplete
decisions never add confirmed results. These policy fixtures do not attest real
journal interruptions or live-provider behavior. Persisted audit recovery and
compatibility metadata changes require the complete `npm run test:slow` release
gate after `npm run check`, including existing orchestration, CLI/MCP, state,
release-pack and installation coverage. Selected Runner-trusted commands remain
reserved for the dedicated finalization boundary.

Cold clarification-append coverage uses the real transcript service, store and
Runner, with fresh instances after each interruption. The audit recovery suite
owns failed initial intent publication, durable intent/editor events ahead of
snapshot replacement, and legacy absence versus unsupported append ownership
with unavailable capabilities in an ordinary directory. Runner effects owns
execution readback loss, polishing editor-publication loss and nonsettlement
execution decisions. CLI workflows owns authoring reconstruction and one
event-synchronized owned Runner process loss after replacement/readback; that
case proves dead-owner lease recovery without normal exception cleanup. MCP
workflows owns recovered polishing decisions and idempotent answer publication;
control-plane coverage owns rejection of changed transcript, task and Git controls
before replay with matching sanitized CLI/status/wait projections. Runner
operator stops owns verification-only pause/cancel settlement for prior and
result bytes, including delayed stop dispatch. These distinct cases span the
three modes without duplicating the pipeline policy matrices. They assert exact
bytes, once-only accounting and no producing-role replay, use no sleeps or live
providers, and never edit canonical state to manufacture recovery evidence.
Audit recovery and Runner orchestration additionally own durable service-readback
rejection: a finite native replacement callback restores prior bytes before the
real service's readback. Repeated uncached store/service/Runner reconstruction
at prior and result bytes and real verification-only stop settlement preserve
intent, checkpoint, accounting and redacted CLI/MCP projections without replay
or editor authority. Orchestration covers authoring questions and execution
decisions; the owning fast workflow fixtures separately cover reconstruction
policy, including authoring decisions and execution questions. Workflow-only
reconstruction is not cold journal evidence.
Fast execution `clarification-and-bootstrap` also owns the terminal `CONFIRM`
product-decision append checkpoint with actual producing role results: changed
and missing ignored finalized-only infrastructure blocks replay, and drift after
readback blocks editor authority. Its unchanged control protects selected-file
composition, deduplicated inventories and once-only settlement separately from
the retained finalization tuple. Runner orchestration owns focused cold
store/service/Runner reconstruction through the same route, interrupted by a
finite service callback after durable intent but before replacement. Repeated
reconstruction retains rejected intent, accounting and redacted status/wait
projections, or settles unchanged bytes once without producing-role replay.
Existing init and coding settlement coverage retains its owners. Changes to this
cross-capability lifecycle retain the affected [slow owners](slow-gates.md) and the complete
slow release gate; focused development cases do not attest those gates or the
separate package-install requirement.

## Explicit-model catalog recovery

Catalog recovery coverage uses an injected App Server for lookup and effect
classification, state persistence for exact receipt binding and migration, and
a memory Git fixture for the implementation reservation, first-use no-effect drift,
and legacy CLI/MCP projections. [Provider coverage](providers.md#explicit-model-catalog-misses)
owns adapter classification and [state coverage](state.md#explicit-model-catalog-recovery)
owns receipt, admission and replay binding. Init coverage rebuilds the same
logical read-only reservation after temporary inspection failure and owner loss.
Both coding pipelines require a writable catalog pause to carry a no-effect
rejection bound to the failed provider attempt for the current invocation.
Read-only review and confirmation pauses reject a completed-only, generic,
mismatched or other-phase attempt and replaced hashes, counters or reservation
in the first pause, and require the current invocation's recorded rejection.
A later review miss cannot replace the captured infrastructure fingerprint, and
no review pause, resume or retry start can drop accepted work reports or prior
finding decisions or, in plan execution, replace custom criterion evidence.
The regressions reject a generic failure at the matching checkpoint, a
completed attempt even if another failure follows, another checkpoint and a
failure with possible effects. They recover the exact checkpoint after a valid
miss. A previous attempt at the same checkpoint cannot guard a later turn.
Slow `test/integration/availability-cold-recovery.slow.test.js` uses disk-backed journal and
lease recovery with fixture Git: cold resume and stop preserve both pipelines' original
baselines, reservations, and counters on drift after a recorded no-effect rejection, and a
cold terminal `CONFIRM` catalog retry pauses on ignored infrastructure drift (run `npm run test:slow -- test/integration/availability-cold-recovery.slow.test.js`). With the
same recovery, slow `test/integration/availability-stop-restatement.slow.test.js` rejects or retains a catalog restatement during stop: cancel and drift settle at reconciliation, and retry
resumes from the operator pause and continues the same catalog restatement (run `npm run test:slow -- test/integration/availability-stop-restatement.slow.test.js`).
Slow `test/runner-catalog-journal.slow.test.js` owns the disk-backed catalog journal matrices: reservation, proof, correction, guidance and scope
admission and replay, COMMIT stop proofs and validation-migration arbitration (run `npm run test:slow -- test/runner-catalog-journal.slow.test.js`).
The read-only restatement regressions reject generic, stale or mismatched
attempts and preserve the candidate, frozen inputs, consumed reservation and
recovery accounting from the first catalog pause through dispatch.
Slow `test/runner-availability.slow.test.js` owns the Runner catalog retry and binding regressions, with fast
`test/integration/availability.test.js` as their composed witness. Slow `test/runner-audit.slow.test.js` owns
retained audit reservations; the [suite inventory](slow-gates.md#suite-inventory) gives both invocations.
Fast plan-execution `writable-result` and slow polishing `resolution-correction` cover read-only restatement
continuations after authentication, output exhaustion and availability backoff; the slow suite adds inactivity.
It also owns lost acknowledgements when polishing publishes or retires a reconciled finding resolution, including
a no-effect miss with spent reconstruction; the [suite inventory](slow-gates.md#suite-inventory) gives its invocation.
Fast `test/integration/availability.test.js` covers a lost acknowledgement when both coding pipelines
resume a catalog retry after an environment pause, a plan-execution catalog miss during
validation-migration Arbiter correction, reloading the same disagreement and correction
without repeating reconciliation, and polishing owner loss after resume acceptance in the
saved migration phase. Slow `test/integration/availability-workflows.slow.test.js` owns the workflow matrices (run `npm run test:slow -- test/integration/availability-workflows.slow.test.js`).
Both coding pipelines pause on live validation-infrastructure drift before dispatching a saved candidate-review
correction, preserving it and its allowance, and reject drift on initial candidate-review catalog retry before
dispatch, during settlement, and after owner loss, with unchanged Git content. Initial `CLEAN_CONFIRM` pauses on
ignored infrastructure drift during the pause, before provider invocation, and during the retried turn, while the
independent candidate review inspects its own scope after the Worker settles a catalog retry. Both retry exact
partial-write checkpoints in every mode without recounting and, in lazy mode, keep a charged correction across
owner loss during a delay or response reset.
Plan-execution restatement recovery distinguishes the current journaled expiry
from a stale expiry, and tests both remaining and spent reconstruction allowances.
Version-27 coverage also tests recovery of the missing invocation marker across
the writable-result migration, with stale and mismatched expiries rejected.
Both coding pipelines also verify those distinctions when a pause is accepted
after the expiry and before turn settlement. The Runner inactivity regression
preserves that failed-attempt evidence when a distinct availability failure
races watchdog expiry. Plan-execution stop settlement also verifies an expiry
from an intentionally retained provider episode.
Fast plan execution preserves the allowance across authentication with stale expiry evidence;
the slow expiry matrix recovers after a lost acknowledgement of reconstruction authorization.
The catalog-resume reconstruction regression reloads a retained first expiry,
requires the current provider observation, and rejects replay against the
pre-reconciliation fingerprint. A native fresh request consumes the allowance
once without replacing the read-only reservation.
Fast plan execution and slow polishing cover the advertised exhaustion pause and subsequent
read-only retry after a catalog miss during a continued repair with a spent restatement allowance.
Slow polishing `resolution-correction` covers a first watchdog expiry racing a no-effect catalog miss with
the ready acknowledgement lost; cold recovery keeps the unspent reconstruction.
The same suite covers loss before and after atomic backoff publication,
after terminal rejection retires the turn, and with current or stale watchdog
expiry evidence, including lost acknowledgements of first-expiry retirement
and reconstruction authorization. A live reconciled-turn retry rejects an expiry
that predates the restatement marker or observed other content. It also covers
live inactivity exhaustion and retained availability backoff after output
exhaustion, with loss of the resume acknowledgement before either continuation starts.
Authentication retires backoff and inactivity preserves the consumed attempt.
Slow `resolution-recovery` legacy fixtures migrate common version 27 and
polishing version 24 together. Journal replay resumes the existing backoff after its bound
restatement retired and rejects it after a later invocation. Watchdog recovery
uses the certified provider attempt during cold resume and operator-stop
settlement, and rejects stale or mismatched expiry.
Runner orchestration covers completion and source-fork eligibility.
Runner effects covers cold restatement and retained provider episodes,
including backoff progression after narrative reconstruction. It verifies that
configuration drift after a proven no-effect miss preserves the original
writable reservation in either coding pipeline. It also distinguishes a
journaled model receipt with a lost acknowledgement from an unconfirmed receipt
that requires read-only recovery of completed writes. Runner operator stops
covers the race before commit proof publication, including a later catalog miss
after a pre-executor availability retry. It also protects the original candidate
when stop interrupts a proven no-effect writable miss in either coding pipeline.

## Audit composition

Fast `pipelines/audit/test/combined.test.js` owns initially clean and
finding-producing fresh discovery cycles, duplicate and report-only corrections,
same-Auditor batch convergence, correcting Reviewer continuity/additions and
clean-first replacement. Injected capabilities cover invalid/incomplete output,
interrupted reservations, lost-child reconstruction without reforking, rejected
premature acceptance and both finite run-wide budgets across replacement/resume.
Slow `test/runner-audit.slow.test.js` owns audit composition with the existing confined
workspace/clarification services and persisted session contract: authorized
transcript edits preserve discovery, while source drift blocks it under compact
and migrated legacy full baselines. Compact directory baselines exempt only
declared artifacts and reject undeclared exemptions; output baselines return the
filtered snapshot and its projection from one inspection. The
[suite inventory](slow-gates.md#suite-inventory) gives its policy cases and invocation.
The fast composition owners are the `pipelines/audit/test/` suites `discovery`,
`verification`, `combined`, `clarification-append`, `publication`, `output-recovery`
and `report`, with `test/runner-audit-publication.test.js`, `test/runner-inactivity.test.js`,
`test/runner-provider-policy.test.js`, `test/integration/inactivity.test.js` and
`test/integration/authentication-required.test.js`.
Fast `pipelines/audit/test/publication.test.js` owns escaped report-size rejection
before ledger acceptance and resumable retry, exact confirmed/pending projection,
zero/Critical findings, all-mode completion, lost publication acknowledgement with
its journaled prepared custody, completion binding, and rendering-change and
custody pauses that keep a suspended checkpoint, with injected effects. Its fast
proofs include
`interrupted publication settles its exact intent before any additional model turn`
and `unreproducible rendering and temporary custody refusals keep the suspended checkpoint`.
Fast `test/runner-audit-publication.test.js` retains
`exclusive report temporary creation failure preserves the destination and leaves no custody`,
`report readback observer ignores adverse parent runtime options`,
`artifact inspection rejects special-file substitution and growing reads before publication`, and
`audit owns the same closed workspace race vocabularies as workspace inspection`.
The [audit publication slow gates](slow-gates.md#audit-publication) own exact
filesystem custody and interrupted writes. Slow
`test/runner-audit-publication.slow.test.js` also owns public Runner/CLI metadata
and MCP report projection for Git and ordinary directories. The directory case
reloads the failed run and checks matching CLI status, MCP status/wait and activity
without replaying discovery or report publication on terminal continuation.
Unexpected provider probes and agent turns are rejected after terminal failure.
Changed and missing protected configuration preserve the exact terminal run,
diagnosis and revision without provider or report-publication calls
(`npm run test:slow -- test/runner-audit-publication.slow.test.js`). The slow
`test/mcp/control-plane.slow.test.js` suite owns actual audit MCP start/respond
with optional and material clarification and persisted interactive CLI editor
windows. These real journal/action/lease cases remain outside the fast gate. The
existing slow CLI/MCP workflow, control-plane, runner and state-stop suites retain
durable shared-runtime ownership; focused audit tests replace none of them.

## Custom authoring composition

Fast `test/runner-authoring.test.js` owns public custom-authoring composition:
configured selection before Git, read-only provider declarations, frozen criteria
and source bindings, source-drift recovery, non-Git commit rejection, artifact
separation under effective project overrides, configuration/artifact collisions
without byte replacement, protected controls, implicit root lookup from a commit
subdirectory, explicit and globally configured custom scope, and both non-widening
rejections before probes or turns. The review-transport pause append binds its
diagnostic class, draft and paused-review turn start, and projects operator
pause and cancel. `test/runner-configuration.test.js` owns the relative external
selector, lazy mode and exact frozen path and scope.
Slow `test/runner-authoring.slow.test.js` covers integrated commit root lookup,
custom scope, canonical lease and frozen bindings under both selectors. Ignored
links pass, source drift prevents publication, and an unignored clarification
blocks transcript and turns until ignored, then the reviewed plan publishes.
Combined mode publishes the exact plan alone, with compact baseline exemptions
and empty entries and link resolutions. MCP start recovery retains the reserved
custom workspace and exact idempotency after kind defaults change. Cold Reviewer
permission settlement survives observation write failure and lost acknowledgement
in one event, with provider-free resume, configuration drift and CLI/MCP status.
Git-backed transport covers pause and CLI/MCP status, lost start
acknowledgement, pre-dispatch draft and input drift, and supervised, missing or
reconciled custody. From the shared paused review, cold reload rejects rewritten
histories as `ERR_INVALID_EVENT_LOG`: an unrelated child, substituted post-start
draft or fabricated approval (each caused by `ERR_REVIEW_TRANSPORT_BINDING`), or
a substituted observation checkpoint or status. Live unrelated-child records,
fabricated approval transitions, draft substitution at turn start or finish
(transcript and counters kept) and a pause that disagrees with its start after a
legal predecessor draft change reject with that binding code. A stale Reviewer
session returns `ERR_INVALID_PLAN_AUTHORING_OUTPUT` without approval, lineage
change or plan. After a lost retry acknowledgement, the durable Reviewer
reservation resumes once with the model-free fixture Reviewer, reaches `DONE`
and publishes the exact plan
(`npm run test:slow -- test/runner-authoring.slow.test.js`).
Pipeline-owned `workflow.test.js` covers all three
custom authoring gates, missing criteria, declaration correction and legacy
commit defaults with fake effects. Its regressions cover canonical criterion
publication, aggregate serialized declaration budgets before freezing, and correctable canonical draft expansion,
plus rejected custom Reviewer and Arbiter results that pause with finite evidence and resume without spending the Arbiter allowance.
Directory-baseline cases reject unknown, scope, link-resolution and malformed
compact fields, resume a legacy full baseline through its unchanged guards with
and without drift, and keep the identity version-7 migration lossless.

Fast `test/runner-custom-execution.test.js` starts policy cases from a validated
created-run fixture and uses in-memory transitions and lightweight workspace
effects. It covers sequential analysis and output steps in all three modes,
chained receipts, criterion-bound gates, bounded output correction,
workspace-byte and semantic-result fingerprints, and drift rejection.
Unselected external-guidance labels in custom bootstrap and finalization
inventories receive bounded field diagnostics before workspace inspection.
Focused real admission covers a project commit-kind override of a runner
custom default before plan parsing, exact-file output authority, and canonical
exclusion with untouched Git controls for a repository-contained workspace.
Focused reconstruction coverage rejects writable provider-policy drift before
another turn while preserving startup receipts, accepted results and permissions.
The same fast owner distinguishes missing slashless rejection (no preparation or
writable calls) from a backend proving absent exact-file creation. A
mixed-directory witness rejects a missing parent before preparing any root, and
preparation cannot adopt content added before its identity checkpoint.
`test/runner-directory.test.js` checks the configured
descriptor readiness route against every root before preparation; adapter owners
inspect exact Codex permission and Claude mount projections and reject missing
unprepared roots before native work. The configured readiness route also rejects
nonliteral output roots for both backends before probes, creation or invocation.
Existing shape, parent, control and symlink witnesses retain their owners.
Its lightweight workspace matches real capture: complete unfiltered identity,
no synthetic missing-root entry and the real output projection. It stops an
injected legacy full baseline above state capacity with
`ERR_CUSTOM_BASELINE_CAPACITY` and no further provider turn.
`test/runner-custom-execution-recovery.slow.test.js` owns Combined
result-only repair and semantic-only finalization failures that keep
their issues across reconstruction and require result repair and fresh combined
gates without invented checks. Interruptions prepare missing outputs after
ledger initialization, retain the compact baseline with the published output
identity and advance a published result without another implementation or
confirmation. Its outage case settles step 1, pauses step 2 at the first trusted
`IMPLEMENT` preflight with the accepted receipt, dispatches no provider turn or
check inspection and verifies that `ACCEPT` is an invalid pause target. It also
owns slash-directory preparation, the compact prepared-root record, existing-root
preparation after an authorized clarification edit without a drift stop,
compatible decisions and rejection of unauthorized drift or invalidated results.
Its Independent inventory-change stop covers a provider reset, same-key MCP
continuation and receipt repair, and direct, restored and wrapped status. Run with
`npm run test:slow -- test/runner-custom-execution-recovery.slow.test.js`.
Pipeline-local `custom-results.test.js` reconciliation rejects a structurally
valid receipt with stale validation evidence, retaining the pending ledger and cursor.
`test/runner-custom-execution.slow.test.js` keeps a durable lazy candidate-review
diagnostic through its cold null retry. Run it with the acceptance file as
`npm run test:slow -- test/runner-custom-execution.slow.test.js test/runner-custom-execution-acceptance.slow.test.js`
when changing public custom selection, directory role probing, custom
orchestration, settlement, or candidate-review correction diagnostics and recovery.
`test/runner-custom-execution-acceptance.slow.test.js` owns real leased
authoring-to-execution composition and accepted-result recovery without Git.
Its single trusted-outage case reopens fresh Runner instances and stores on one
real journal after persisted pending and accepted second-step receipts, then
completes. Each cold interval preserves the journal prefix; pending publication,
promotion and cursor advancement occur once in order without replaying provider
or trusted-validation calls or charging the counters again.
`test/runner-effects.slow.test.js` owns the consumed and already published
second Git commit cases, preserving the first SHA and original-step mapping
through verification-only recovery with zero trusted calls or provider turns.
The fast pipeline `commit-safety.test.js` owns the one-step authorization gate
and verification-only recovery policy. The pipeline's slow
`commit-effects.slow.test.js` owns the corresponding native Git scenarios,
including interrupted and staged effects and unauthorized commits and control
changes. See [commit safety and native effects](../../pipelines/plan-execution/docs/testing.md#commit-safety-and-native-effects).
`test/runner-orchestration.slow.test.js` keeps the prepared-commit capability
pause control.

Model-free snapshot-race regressions cover transient directory edits with an
equal compact recapture, failed capture after read-only invocation and two
existing-root preflight guards before intent. The original custom slow file
also covers publisher registration and retirement, activity readback after
detached readiness, stop precedence and failed diagnostic publication.

Cold readback covers an accepted catalog retry, a journaled turn, a suspended
clarification edit and pending output intent. It checks lost acknowledgement of
the combined turn retirement and blocker, retention of a validation-policy
pause, and a full capture race after metadata inspection of a terminal failure.
CLI and MCP retain the primary configuration blocker and secondary race labels
after a clean retry of a journaled turn without custody.

Custody cases cover lost cleanup acknowledgement, exact preparation journal
bindings under current and predecessor envelopes, a race in the leased custody
recheck after a clean initial inspection, and clean retries with a
predecessor's process and resource still recorded. The clean retry retires
custody before migration, retains the blocker and any stop receipt, and
dispatches no role. Cold replay rejects a blocker event that also changes the
checkpoint version or an unrelated field, with or without custody, introduces
custody after a quiescent predecessor or drops pending output intent during the
identity migration. It accepts a historical version-46 migration followed by
custody retirement. An exclusion-key mismatch keeps custody recorded.

Stop cases cover a race during cancellation reconciliation and while reopening
a settled pause, a pending pause that retains the race after clean
reconciliation, verified workspace drift alongside a race, configuration
blocker precedence, and cancellation of a settled pause with a legacy blocker
of unknown cause. Lost acknowledgement of a predecessor upgrade retains the
race, accepted stop receipt and pending output intent through a clean retry.

The acceptance file's combined authoring-to-execution case owns the real flow:
it interrupts after prepared identity and compact baseline (no `entries`)
publication; cold readback verifies that identity and journaled promotion
before implementation with startup policies and counters intact. The next
interruption retries only terminal confirmation with validation-policy guidance,
keeping the writable policy, both receipts and consumed budgets without replay.
No custom lifecycle builds a high-cardinality tree. Pipeline `plan-authoring`
`workflow.test.js` owns the authoring baseline shape; `plan-execution`
`custom-results.test.js` owns accepted output paths and fingerprints, and its
injected `custom-workspace.test.js` boundary owns compact state above the array
limit with counts and descendant digests. The fast custom execution file owns
the legacy capacity stop. A minimal durable case in the original custom slow
file accepts a step-1 output, pauses on the step-2 implementation outage and
changes a frozen input. Its cold resume pauses with `workspace_changed` and
`ERR_WORKSPACE_DRIFT`, no provider turn, equal accepted receipts and unchanged
output bytes. The pure result-checkpoint suite rejects stale clarification
approvals; execution contract tests retain legacy finalization/trusted-check
defaults in every mode, accept only the legacy full or closed compact custom
baseline and keep the identity version-41 migration lossless. The fast
pipeline-owned `custom-workspace.test.js` injects in-memory complete/projection
pairs to cover exact missing- and existing-root preparation, rejected remainder,
output, identity and root drift, interrupted reconciliation, unchanged legacy
entry comparison and the legacy capacity stop.
The existing root orchestration, effect, stop and CLI/MCP slow suites retain their
separate guarantees and remain applicable to their documented boundaries.

## Shared plan contracts

Fast `packages/custom-plan/test/custom-plan.test.js` owns the pure custom-plan
contract: analysis/output plans, immutable parsing, canonical round trips,
closed declarations, explicit kind compatibility, sequential steps and complete
criterion references. It needs no Git, provider, command execution or temporary
storage. Commit-plan syntax remains covered by its separate package suites.

## Directory lifecycle

Read the [Runner directory lifecycle coverage](runner-directory.md).

## Effective plan revision

The fast execution `effective-plan.test.js` suite owns flat revision validation,
completed provenance, versioned finding payloads and inherited ownership,
maximum-sized finding batches, logical stop mapping, mode-specific
plan approval, stale scope/check rejection and idempotent interrupted acceptance.
It also covers unchanged-text reproposals after binding changes and persisted
lineage proposal limits, including historical grants across step advancement.
It uses pure policy plus one lightweight execution-state fixture. Version-29
migration adds empty authority without inferring approval or touching pending
effects; the durable legacy-migration and runner-orchestration suites own
persisted migration composition.

## Writable native loss

Fast Codex adapter tests cover the transport classes, direct child exit
evidence, supervised target and launcher distinctions, cleanup ordering,
catalog precedence and propagation through native turn recovery. Fast Runner
observations test the descriptor opt-in and actual request access. CLI and MCP
control-plane tests cover redacted public diagnoses.

Slow MCP workflow tests cover a cold read-only authoring failure, both writable
loss timings, rejected and unacknowledged writes, cold settlement before
capability preflight, and ordinary interruption when both writes are absent.
They verify retained content and exact repository control, invalidated
approvals, failed-check retention for a reservation-backed finding repair, and
once-only correction accounting. Runner operator-stop tests cover a held
loss across abort, a rejected observation append, and restoration of the
underlying `FAILED` checkpoint without a second writable invocation.

## Refinement progress publication

Its progress cases also cover proposed/accepted/executing/completed refinement,
atomic justification, exact original headings, display labels, measurements and
verified child SHAs without mutating authority, original Markdown body preservation,
and deferred legacy progress until size settings migrate. Fast `runner-plan-progress.test.js`
owns confined publication, interrupted replacement, missing/stale regeneration,
ownership/link/ignore rejection, ancestor substitution during ignore checks
without redirected writes or leaked temporaries, and inert manual Markdown
claims. Its real-Git cases cover `inspectPathMetadata` index-only and HEAD-only
tracking, literal ignore checks, ancestor gitlinks and embedded repositories,
collapsed sparse indexes and the object-free legacy fallback. Controlled
overlapping publications cover serialization, stale-revision suppression,
same-revision retry and consumed-commit deferral. CLI and MCP unit
suites cover the shared projection and current-snapshot activity revision.
The slow Runner orchestration suite additionally proves interruption after
durable state publication, deferral of artifact failures throughout consumed
COMMIT, and regeneration after verified commit settlement without duplicate
commit effects or changing the frozen plan. Progress ownership conflicts also
cover durable pause/cancel settlement and run/worktree lease release, including
reconciliation initiated during run-lease release, without overwriting the
conflicting file or invoking an agent.

The fast execution `revision-validation.test.js` suite owns accepted-revision
and exact-replacement bindings, mode-required complete role inventories,
additive commands/reports and future applicability, unchanged correspondence,
stale schedules and implementation evidence, interrupted bounded units and
version-30 migration without fabricated proof. It also covers confirmed amendment
command/infrastructure omissions on acceptance and reload, and rejects inherited
assignment omissions while their owning unit can still be corrected. Pure policy
and controlled bootstrap effects keep these cases deterministic. Durable legacy migrations,
effect recovery and Runner orchestration remain separate slow-tier obligations;
focused source tests do not establish their acceptance.

Slow `pipelines/plan-execution/test/replacement-assessment.slow.test.js` covers
strict-store recovery of pending assessments and saved overflow receipts, with
reason withholding and empty proposals in progress. See the
[execution testing guide](../../pipelines/plan-execution/docs/testing.md#replacement-execution).

Strict append and cold replay of historical finding dispositions and the
full-batch terminal override belong to
`pipelines/plan-execution/test/replacement-findings.slow.test.js`. It retains
returning-finding behavior at capacity and rejection of forged dispositions.
It also verifies that distinct same-ID candidate and terminal grants survive
cold final commit verification without renewing consumed authority. Genuine
legacy receipts survive migration while unsupported downgrades fail at append
and cold replay. The same suite verifies legacy content-grant payload binding,
replays the recorded disposition for an evicted evidence grant and rejects its
forged history, and preserves the consumed commit's saved terminal review after
an exhausted terminal evidence override and missing-evidence refusals. The [execution testing guide](../../pipelines/plan-execution/docs/testing.md#replacement-execution)
owns the targeted invocation.

`pipelines/plan-execution/test/replacement-answers.slow.test.js` owns answer
lifecycles: compatible resume on Worker requests in lazy and combined modes and
on Reviewer requests after a Worker receipt in independent and combined modes,
interrupted decision appends, archival drift and correction-grown splits.
Cancellation settlement and cold replay cover both compatibility-receipt sides,
blocked `IMPLEMENT` and resumed `CHECK_AND_FIX`, retain predecessor envelopes
and refuse forged implementation pause versions. It also owns sibling-dispute
resume, lineage repair count and migration, and the amended-sibling answer. The [execution testing guide](../../pipelines/plan-execution/docs/testing.md#replacement-execution)
owns the targeted invocation.

`pipelines/plan-execution/test/replacement-repair.slow.test.js` owns stop
settlement and cold replay of the released fingerprint-free `IMPLEMENT` repair
pause from envelopes 30 and 31. It rejects forged changes to the current
suspended phase and verifies that a grant retries only the read-only proposal
with spent allowances intact and no commit effects. The exhausted `REVIEW`
history preserves exact proposals, stops and migration through cold replay.
It rejects forged bindings and version pairs 31/49 and 33/47 for direct and
operator-retained pauses at append and cold stop admission without changing
state, journal or action files. The restored checkpoint admits only the
read-only proposal retry under the explicit grant. The
[execution testing guide](../../pipelines/plan-execution/docs/testing.md#replacement-execution)
owns the targeted invocation.

The fast execution `replacement-execution.test.js` suite owns new-run
activation, assessment admission including the exact threshold and overflow fit
refusal with exact-reservation retry, all-mode replacement gates, preserved
source reconstruction, injected confirmation, completed-step mapping, consumed
commit verification without replay, correction isolation from later unsplit
steps, bounded references for large cumulative captures, versioned sibling
decisions, same-ID switching without relabel or renewal, bounded projections for
repeated grants, step-local shared-ID correction and dispute decisions, and two
explicit grants on distinct same-ID payloads. It covers revision-discovery
capacity and product decisions, atomic-lineage primary repair counts, owned-finding
rename refusal, and interrupted clarification-bound plan rejection before new
effects. Combined revision selection retains exact amendment proof and retires
both roles' work units without certifying or publishing an inventory change.
Other cases cover read-only contamination, ordered output-exhaustion
reconstruction, and unchanged and malformed repair drafts with a valid retry.
It retains spent-allowance precedence and redaction, exhausted `REVIEW` grant
eligibility with unchanged content, spent rounds and zero restoration or commit
effects, and disabled legacy migration. Drift cases retain historical inventories
after revision preparation, including pending restoration. The slow
`replacement-finding-flows.slow.test.js` suite owns versioned-decision reload,
full-batch deferred dispute settlement, same-ID and evidence-override acceptance
and refusal, and interrupted mixed fix/dispute reconstruction. The
`pipelines/plan-execution/test/replacement-restoration.slow.test.js` suite owns
ordered restore admission, interruption, ready rebinding and guidance-drift
lifecycles with injected preservation and commit effects. The fast state
`preservation.test.js` suite covers verified manifest/blob references for saved
binary/deleted content, late index drift and new or changed restoration
authority during stop reconciliation. The state `preservation.slow.test.js`
suite owns native restoration, cold journal recovery and receipt replay. See
[unfinished-work preservation coverage](state.md#unfinished-work-preservation)
for the durable recovery and record volume suites. The slow runner-orchestration
suite owns real leased preservation, restart after restoration publication, and
immediate pause/cancel recovery after a path write. The slow state operator-stop
suite owns deferred logical-boundary admission, recovery and settlement across
verified children, including unborn baselines, and legacy boundary admission
and journal replay before migration.
These additions retain the existing exact slow commands and full
slow gate; focused checks do not replace their required acceptance.
The provider suites cover exact-file admission without model turns: Codex keeps
root reads separate from temporary write exclusions, and Claude rejects binary
sources hidden by the selected runner-boundary command masks. The runner policy
suite checks admission forwarding after immutable policy-receipt validation.

## Finalization

The fast `pipelines/init/test/proposals.test.js` suite owns the pure
proposal contract: both placements across all modes, unchanged read-only
bindings, selection conflicts, frozen live-configuration protection, preserved
skills and discovered controls, directory/file distinctions, merged guidance
byte-limit rejection before proposal acceptance, frozen clarification
selection, one-shot clarification edits, approval invalidation and bounded revisions.
One focused shared-service case covers append receipts, structured answers and
unchanged answer windows without consuming additional question rounds.
A placement conflict after three consumed rounds persists the canonical
`clarification_limit` blocker, rejects action-free resume for it and for legacy
records that retained `placement_conflict`, and keeps an unexhausted conflict
resumable.
The fast `pipelines/init/test/selectors.test.js` suite covers selector
attribution, fixed-size summaries, bound slots, selector-shaped question text,
per-kind outside comparison and count bounds, unknown legacy and pristine
baselines, explicit conflicts, and non-canonical paths. It also covers saved
state bounds, receipt-instance binding, correction and shortening transitions,
stale closes, transient correction recovery, and older answered rounds copied
outside or moved into a slot. Copied answers and answers exposed by a moved
closing marker contribute no selector. A whitespace-only active layout change
withholds evidence. An apparent selector after an unmatched marker requires
correction. The Runner close also verifies that proven Context survives a later
malformed marker. The fast `test/clarifications/answer-rounds.test.js` suite
covers bound slots, outside evidence, untouched or ambiguous presentations,
removal of the newest repeated round, receipt-bound readback, byte-order-mark
answers and no-ops, isolation constraints, pristine proof and append capacity
before journaling or on proof of a prior oversized result.
`test/runner-init-clarification.slow.test.js` covers selector-shaped questions,
durable large baselines, positive slot and outside-Context selection, corrections
with stale requests and shortening near capacity. It covers submitted transcript drift,
including symlink and hard-link rejection at the workspace guard and a snapshot
that encounters an in-scope alias first. The request, receipt and authorization
are preserved. CLI status and MCP status/wait retain the blocker after
owner exit and later configuration drift. Legacy coverage includes reopened
action and migration proof, immutable acquisition facts, rejection of fresh or
fabricated handles and changed bytes, and recovery of an MCP legacy no-op after
the raw-byte receipt is durable, with and without a persisted migration before
submission. The latter checks digest and request mismatches, byte-order mark and
file identity preservation, and one submission. Malformed requests and jointly
redirected task bindings fail before projection, transcript access or receipt
publication. Cold reloads cover settled and journaled unmarked appends, a legacy
placement window without an answer marker, and a selector in a changed legacy
answer followed by a copy of an earlier round. The latter preserves the edited
bytes and reopens fresh slots before Planner work without charging another round.
Regressions keep unusable unselected siblings out of placement inspection and
protect exact task artifacts when their directory also contains setup destinations.
Injected read-only capabilities cover actual document hashing and configuration
substitution, including placement edits with unchanged destinations and additive
reinspection that preserves prior input, destination and ancestor identities,
without filesystem publication or provider activity. A focused workspace case
injects directory creation and ancestor replacement between the absence probe,
bound inspection and first snapshot to reject newly occupied external roots.
It also accepts an absent sibling covered by an enclosing task-tree snapshot.
The proposal suite also keeps external finalization references limited to the
target's finalization skills, without invoking unrelated inventoried skills.
That proposal suite establishes no CLI/MCP setup, durable publication or native-provider acceptance.

It also owns actual finite semantic-validator categories, diagnosis redaction,
original reservation/input binding checks, replacement/clearing of corrective
feedback, callback-code nonrecognition and null-initializing legacy migration,
including pending editor authorization. Configuration/guidance recognition uses
their public boundaries; no rejected payload enters the finite diagnosis.

Fast `pipelines/init/test/inspection-failure.test.js` owns finite inspection
constraints, complete over-capacity document rejection, redaction, strict pause
validation, trusted bounded-file constraint mapping and narrow transient recovery
policy, without filesystem/provider work. It rejects clarification drift both at
an init catalog pause and after durable resume acceptance. Clarification
lifecycle coverage checks the existing transcript-size guard's constraint;
configuration loading coverage checks the regular-file guard while preserving
its existing read-error code.

Fast `test/workspace/setup-proof.test.js` constructs complete snapshots beyond
10,000 entries to prove compact persistence, exact publication allowances,
deferred-temporary absence, missing-coverage rejection and source/input/control/
link drift protection. `pipelines/init/test/inspection-proof.test.js` owns bounded
role projection in both placements, beyond-cap source and selected-input drift,
explicit destination evidence, additive reinspection, and authentic version-1
hash/approval migration without renewed accounting. These pure fixtures create
no source files or provider turns. Proof-version changes require the ordinary
gate, both init publication slow suites, the registered Init lifecycle files,
orchestration, state persistence/journal compatibility and release-pack coverage;
the focused fixtures replace none of those gates.

`pipelines/init/test/integrated-publication.slow.test.js` owns real-Git ignore
semantics and durable multi-resource publication through the public workspace
capability: absent resources, preserved skills/settings and negations, custom
artifact roots, verification-only reruns, file and artifact-directory substitution
rejection, input and frozen-clarification drift, missing closed transcripts,
lost file-receipt recovery, ignore protection on resumed
effects and lease loss after directory allocation. A bare repository occupying
the conventional provider root rejects setup before any prerequisite write. Its
controlled directory publisher and isolated fixtures use no providers. These
full snapshots, fsyncs and Git effects belong to the complete slow tier; pure
proposal policy remains fast. This establishes only integrated prerequisite
preparation, not guidance, CLI/MCP registration or setup-completion acceptance.

`pipelines/init/test/external-publication.slow.test.js` owns sibling preparation
through the same public workspace effects: canonical-path name separation for
neighboring projects, occupied/wrong-target roots, explicit nondefault selectors,
custom artifacts, preserved skills/settings, lost root receipts and identity
substitution. It rejects ancestor provider storage and canonical alias targets
before publication intents or writes and rechecks them during recovery.
It verifies subsequent configuration/finalization selection and
unchanged Git and ordinary-directory targets, with no ignore inspection or
provider activity. Run it when changing external init publication or its confined
resource policy. Both publication suites belong to the complete slow tier.
The external suite also injects complete large-source evidence around real
publication effects, proving bounded durable baselines and rejection of changes
beyond the former inspection cap before effects. Lost-root-receipt recovery
covers both compact records and real version-1 bindings through migration,
preserving identities, accepted approvals and accounting.

The [registered Init lifecycle files](slow-gates.md#init-lifecycle) own registered
lifecycle composition: both placements' terminal provider failures, including early
clarification/proposal, review/self-confirmation, repairs over prepared baselines and
failed terminal confirmation retaining publication. Controlled failures cover exact
reservation retirement, strict state reload, registry normalization/redaction, consumed
fork/revision/reconstruction accounting, disposition precedence, failed retirement,
callback persistence, outcome writes and activity publication. A foreground CLI
case holds a real shared MCP wait through provider rejection and owner release;
fresh/held waits and status share the durable unsuccessful diagnosis. These
cases use model-free adapters and events without sleeps. Fast proposal tests own
matching reservation/terminal shape policy and legacy absence; registry tests own
boundary-only safe diagnosis. Fast session-naming coverage preserves Runner
callback errors through wrapped/swallowed native failures. These focused cases
do not attest unrun Runner-owned or live-provider checks. These files also cover
both placements in independent mode with rerun reuse and downstream consumption;
the fast proposal mode matrix and the retained external lazy and combined
reconstruction cases own lazy and combined completion, including lazy
Reviewer-child absence. They also cover proven unused source-fork recovery
without repeating possible effects, guidance-last publication, distinct
terminal confirmation, CLI/MCP setup projections, repeatable guidance,
resumable rejection of an unsupported configuration version and invalid
placement-specific procedures before publication (fast proposal tests own
lexical guidance and configuration rejection),
persisted semantic feedback across resume/reconstruction with matching CLI/MCP
status, fresh/held waits, activity and role requests, callback/persistence code
collisions, and terminal-feedback fingerprint binding with preserved publication,
renewed proposal gates and actual procedure repairs after terminal findings,
atomic replacement of existing local guidance, pending ignore publication,
enclosing-worktree lease reuse, failed infrastructure-lease release across
same-run resume and stop settlement, lost prerequisite receipts,
intervening guidance edits, authorized pre-closure read-scope extension, and
retired terminal-turn recovery with identity-sensitive provider receipts, frozen
backend authority, and identical-byte guide substitution after a lost acknowledgement.
These files also own stop settlement during reserved proposal turns and clarification
windows, pre-provider inspection rejection with zero provider/publication effects,
durable CLI/MCP status/wait diagnoses, start and exact-key ownerless resume receipt
replay, stale/live-owner rejection, transient unchanged-input recovery, post-turn
and additive reinspection rejection, and one-time inspection/stop races before
and during a reserved turn, including canonical
ownership acquisition after a recovery diagnosis. Further cases cover
editor authorization, authorized close and runtime adapter preparation/verification
rejection, initial oversized transcripts, and bounded/non-file configuration rejection during
additive reinspection without accepting partial evidence or publishing resources.
Append pre-read failures cover question and product-decision diagnosis and
same-request resume without duplicate sections or renewed accounting; write-error
interruption cases retain exact journaled replacement recovery. A fail-once
proactive preparation case requires authorization and an unchanged close before
provider work. The pure shared-clarification case checks that proactive completion
and the pending authorization are recorded together. Initial task/context read
failures retain an unstarted durable pause and verify single initial capture on
unchanged-input resume. Prepared-configuration read rejection retains verified
prerequisite receipts and resumes only guidance and terminal confirmation.
A returned directory-verification failure after prerequisite publication over
existing guidance crosses normalization into a durable diagnosis with trusted
`ERR_GUIDANCE_STORAGE` metadata, preserving accepted receipts, selection and
approvals before guidance/terminal recovery; focused guidance and Init
inspection-failure tests own control-inspection and native directory-open
classification. A selected integrated configuration
disappearing between discovery and loading retains the prior inspection and
produces a non-resumable diagnosis without provider or publication effects.
Foreground admission coverage observes the diagnosis while both execution and
workspace owners remain held, then checks release and resume; input-submission
coverage rejects acknowledgement of unwritten answers after canonical
validation, complete source-proof or clarification pre-read rejection.
Shared clarification coverage separates initial/replacement reads from write and
post-write readback failures, preserving bytes and exact answer replay. Blocked
and exhausted init checkpoints retain their original diagnosis through failed
recovery, reload and rejected resume; pure validation rejects an inspection
pause over their state. Placement-conflict clarification exhaustion, canonical
or legacy, projects no resume state or next action through CLI status and MCP
status/wait and rejects action-free resume before another probe, provider turn,
authorization or publication, retaining accounting and effects. Publication
preparation read rejection retains approvals without reserving an effect.
Proposal-policy source-read rejection remains distinct from invalid provider
content; persistent inspection rejection during stop settlement retains diagnosis.
They retain interrupted question/decision publication, structured decision answers
with frozen selections and renewed gates, and concrete CLI/MCP blocker projections.
Successful provider-requested reconstruction during proposal and inactivity
reconstruction during terminal confirmation settle without reforking; an
interrupted second inactivity attempt retains consumption and produces a
resumable CLI/MCP pause before another provider invocation. Managed
guidance coverage verifies the exact finalization path and preserved local text;
the fast proposal suite also verifies metadata replacement when a rerun changes that path.
The fast clarification lifecycle suite owns exact append-hash replay and intervening-edit
rejection for both shared append operations; the pure proposal suite covers exceptional decision
contracts at every post-closure proposal gate. The Init lifecycle files use neutral directories,
fake providers and a controlled directory publisher; the workspace tests retain native
publication safety ownership. Run all four [Init lifecycle files](slow-gates.md#init-lifecycle)
for Init lifecycle, setup lease or guidance integration changes, in addition to the affected
prerequisite suites. Provider/native-platform acceptance remains opt-in. Init inspection-stop
changes select `test/runner-init-recovery.slow.test.js`, and after a submitted answer also
`test/runner-init-clarification.slow.test.js`; they also affect CLI/MCP workflow and
control-plane slow coverage, release packing and separate installed-package acceptance; the
complete slow gate remains required for integrated acceptance.

## Audit publication

Slow `test/runner-audit-publication.slow.test.js` snapshot races distinguish
adapter control discovery and capture from the post-turn baseline, preserve report
bytes and receipts across reload, and match the pause in CLI status and MCP
status/wait. The adapter races end in terminal failure with matching public
activity. Only the baseline race pauses; it refuses CLI and MCP resume and reconciles
operator pause and cancel through later inspection failures and configuration drift.
Audit policy fixtures exercise input-drift precedence, unreconciled retirement and
propagation of ownership and settlement failures. Shared journal and public CLI
changes also require the affected [slow coverage](slow-gates.md).

Read the [current contract](#runner-composition-coverage).

## Custom execution composition

Read the [current contract](#runner-composition-coverage).

## Custom decision recovery

Read the [current contract](#runner-composition-coverage).

## Output preflight

Read the [current contract](finalization.md#finalization-applicability).

## MCP recovery diagnostics

Read the [current contract](state.md#state-and-journal-coverage).
The many-segment journal overflow and preparation-custody cases behind those
diagnostics run in the [focused state slow check](slow-gates.md#state-journal-replay).
Fast `test/mcp/control-plane.test.js` owns first resume receipt certification when
publication races its proof read, together with flush denial and journal growth.
Slow `test/mcp/control-plane.slow.test.js` owns the plan-execution post-commit
action-free resume, with one launch and owner and unchanged Git history.

## CLI recovery diagnostics

Read the [current contract](#runner-composition-coverage).

## Polishing Stagnation Recovery

`test/runner-stagnation-effects.slow.test.js` injects acknowledgement loss at
turn start, retirement, atomic availability backoff and decision publication.
It checks exactly which journaled attempts can resume, including legacy catalog
reservations and unrelated or stale observations. Append recovery tests verify
v25 rebinding and require the normalized decision and prior transcript hash
before one editor authorization. CLI and MCP consume the same descriptor pause
evidence and null retry action.
