# Polishing Testing Coverage

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

## Testing

Workflow policy tests use fake adapters with injected in-memory run-state and
repository effects. Their repository double models content fingerprints,
Git-control state, and handoff transitions deterministically while keeping task
inputs and validation-path fixtures confined to isolated temporary directories.
Shared builders are exposed only through `test/support/index.js`, and the
workflow suite is split by contracts and migrations, bootstrap, convergence and
review, recovery, and handoff.

Fast `test/handoff.test.js` covers the injected handoff decisions: unavailable
completion proof prevents any `HANDOFF` transition or stage call, ref-change
diagnosis takes precedence over simultaneous index drift, and the same content
fingerprint binds approval, finalization, terminal confirmation, and staging.
It also verifies one lazy Worker source fork and one staging call.

Run `npm run test:slow -- pipelines/polishing/test/handoff-recovery.slow.test.js`
when changing native staging, index or hidden-path guards, saved handoff
settlement, the pre-add validation and guidance guards, or lazy
terminal-confirmation repository mutation or handoff refusal. The suite verifies
whitespace repair before the first index write, a single stage of the accepted
content, and formatter binding with unchanged HEAD. Independent and lazy
handoffs stage the complete mixed change set without leaving unstaged edits or
changing HEAD. The suite also covers hidden and index-only task-input
rejection, both hidden candidate flags, simultaneous native HEAD and index
drift, preserved index bytes on refused or recovered effects, and late
validation and guidance drift after reopening state. It also proves that a
native `git add` during replacement `FINALIZE` pauses without evidence or
handoff, and that a version-10 migrated untouched `HANDOFF` stages once and then
settles `complete` with no role replay. Its lazy real-Git terminal confirmation
pauses on a repository mutation, survives cold reload and never stages or
reaches `HANDOFF`; fast `test/mode-routing.test.js` keeps the independent case.

Slow `test/recovery.slow.test.js` covers terminal diagnostic disposition,
repository-mutation precedence over provider recovery, invalidation of stale
evidence after partial edits, correction accounting across replay, trusted
delegation across interrupted checkpoints, and clarification-append recovery.
These policy controls inject repository and run-state effects. Run
`npm run test:slow -- pipelines/polishing/test/recovery.slow.test.js` when
changing them. Fast `test/convergence-and-review.test.js`, `test/handoff.test.js`
and `test/mode-routing.test.js` keep correction, drift and stop-reconciliation
witnesses. Root `test/integration/inactivity.test.js` and
`test/integration/authentication-required.test.js` keep writable recovery in both
coding pipelines, and plan-execution `recovery.test.js` keeps the analogous
interruption and provider-failure policy.

Run `npm run test:slow -- pipelines/polishing/test/recovery-effects.slow.test.js`
when changing persisted `FINALIZE` diagnostics, interrupted writable-turn
recovery, read-only mutation guards, Git-control or index drift checks, or
correction replay under a reacquired run lease. This suite reopens the run
store to verify redacted status and activity for classified and unclassified
failures without accepting finalization. It also checks that owner loss
preserves safe partial edits, refuses index or control drift before dispatch,
and preserves correction charges when a lost report is reconstructed read-only.
It owns the cold lazy clean-confirmation null retry through a reopened store:
the bounded diagnostic, accepted check/fix summaries, attempt and fix-round
accounting, and redaction of persisted files. It also owns real-Git read-only
content, ref, remote, and identity mutation detection, and the Codex-routed
finalization correction that leaves a real index unchanged under a scripted
adapter. Fast `test/convergence-and-review.test.js` keeps the in-memory
Claude-routed correction, the in-memory lazy null retry, and injected read-only
rejection. Fast `test/handoff.test.js` keeps injected writable drift, and root
`test/git/repository-safety.test.js` keeps native ref, remote, and identity
classification.

Run `npm run test:slow -- pipelines/polishing/test/resolution-recovery.slow.test.js`
when changing finding-resolution repair authorization or publication
acknowledgements, blocked restatement cold reload or retry, or version-27
restatement backoff or watchdog journal replay. The suite reopens the real run
store after a lost repair authorization or invocation, reconciliation,
retirement, session or restatement acknowledgement: unstarted authority survives,
and consumed authority recovers read-only with one fix charge. It also
retries a cold-reloaded blocked restatement once and migrates common version 27
journals for backoff resume or rejection and watchdog cold, stop, mismatched and
stale recovery.

Run `npm run test:slow -- pipelines/polishing/test/resolution-correction.slow.test.js`
when changing finding-resolution report restatement, unfinished-repair
continuation, or their injected drift, operator-stop, catalog, backoff and
watchdog policy; that suite owns the policy matrix. Fast
`test/contracts-and-migrations.test.js` owns the strict recovery-only
`UNFINISHED` envelope and the restatement checkpoint bindings. Fast
`test/convergence-and-review.test.js`, root
`test/integration/authentication-required.test.js` and
`test/integration/availability.test.js`, and plan-execution
`writable-result.test.js` keep the composed resolution, provider-recovery and
restatement witnesses.

Fast `test/historical-validation.test.js` keeps the in-memory historical
validation coverage: independent and lazy disclosure matrices, the full
blocked-only matrix, arbitration and stagnation history, and the strict report
normalizers. Product-decision and adjudication representatives cover each kind
and direction once: independent rows own the finding and bootstrap decisions and
the WITHDRAW and REVIEWER_CORRECT directions; combined rows own stagnation and
the WORKER_CORRECT acknowledgement loss. Policy-stop rows cover each phase once
and each mode at least once. Both tiers share their case runners through
`test/support/index.js`. Run
`npm run test:slow -- pipelines/polishing/test/historical-validation-recovery.slow.test.js`
when changing historical work-report retention or policy-stop publication
across a reopened run store. Its combined cases reopen the real run store after
blocked `RESOLVE_FINDINGS` restatement and after FINALIZE-only, accepted FIX and
terminal validation disclosures. Recovered state equals the published record
after acknowledgement or publication loss, and disclosures reach later prompts
through repair, retry and reconstruction without check credit. An independent
case proves that a policy stop published before a lost acknowledgement gets no
retry and no replacement failure. The suite also owns the combined
primary-history `workReports` reload, the version-21 migration that initializes
missing reports as empty, and a trusted placeholder disclosure through a blocked
receipt and its Runner replacement.

Run `npm run test:slow -- pipelines/polishing/test/review-transport.slow.test.js`
for settled native Reviewer loss, journaled reservation across lost
acknowledgements, completed and operator-interrupted observations without a
disposition, preflight refusal before dispatch, output correction with its
retained Git-mode binding, custody refusal and candidate drift.
The [reader fence suite](../../../docs/testing/slow-gates.md#polishing-review-transport-retry)
covers predecessor refusal before a stop or resume write.

Real run-store and Git services remain mandatory where persistence or repository
behavior is the subject. Keep focused cases for journals, interrupted recovery,
index ownership, staging, and handoff serial within their integration files.
Root state, Git, and cross-capability integration suites continue to own proof
of atomic files, journals, leases, recovery, filesystem durability, snapshot
semantics, and handoff behavior. Cover at least:

- dirty and clean preflight;
- staged, unstaged, deleted, and non-ignored untracked change membership;
- dirty tracked, non-ignored untracked, ignored untracked, and clean tracked
  task-input paths;
- default, configured, and legacy artifact roots plus ignored clarification
  creation and unauthorized clarification changes;
- empty and unchanged proactive clarification behavior;
- bounded questions and answer resume;
- independent Worker/Reviewer bootstrap and deliberate MCP source-session
  forks;
- omitted-mode preservation of independent probes, forks, review, disputes,
  arbitration, and completion gates;
- lazy primary-only probes and turns, exactly one Worker source fork across
  clarification, bootstrap, work, convergence, and resume, and no Reviewer or
  Arbiter invocation;
- reconciliation, arbitration, and product-decision pauses;
- stable runner derivation across conflicting role IDs, cross-role repeated
  commands and paths, role-only entries, trusted commands, and attempted
  reconciliation inventory invention;
- 256/257-item role boundaries, disjoint 512-item derived inventories and
  513-item rejection, semantic infrastructure classification, unchanged byte bounds,
  persistence, finalization round trips, infrastructure fingerprinting, and
  strict bounded capacity exhaustion;
- duplicate IDs or commands, multiline commands, missing files, directories,
  symlink aliases, successful bounded correction, interrupted reconstruction,
  validation-migration correction including interrupted Arbiter recovery, and
  repeated invalid bootstrap output;
- cached-diff fingerprints, index mutation and inspection, implicit
  worktree-versus-index checks, alternate indexes, and commit preparation in
  bootstrap, validation migration, and finalization, including corrected and
  repeated-invalid producing-role results;
- frozen explicit, automatic, none, and fallback finalization guidance,
  first-safe automatic selection, early explicit blockers, stable-content
  resume, drift rejection without correction accounting, no added provider
  turn, mandatory inventory capacity and omission correction, `BLOCKED`,
  `PASS`, and `FAIL` routes, interruption before and during the
  read-only correction, strict redaction, content-fingerprint reset, and
  repeated-invalid terminal behavior; phase-specific request text and access
  for normal, semantic-recovery and correction requests, read-only correction
  `BLOCKED` with reserved trusted checks, and resume of the ordinary or pending
  replacement request;
- read-only mutation plus ref, remote, and identity guards;
- initial `POLISH` report patterns, valid outcome controls, fixed
  field/constraint rejections, and a durable terminal failure that keeps safe
  Worker edits, the index and counters while projecting redacted CLI/MCP
  evidence after recovery;
- the completion-report restatement: the eligibility table, the offer and its
  late proofs, deferred probe dispositions, success with `startedAfter` in the
  turn-start write, the lazy child's continuation, fail-closed outcomes,
  scope stops that retire the started turn, binding mismatches, contamination
  with retirement, transition policy, version-27 migration and digest stability,
  operator-stop projections, the refusal recovery scan, and a settled record
  under a later writable `POLISH` in the fast tier. The slow tier owns real-Runner
  [dispatch, custody, live-store and cold-replay boundaries](../../../docs/testing/runner.md#runner-composition-coverage);
- durable transitions, interrupted turns, and journal recovery;
- action-free owner-loss continuation, input and Git-control drift rejection,
  read-only replay guards, preserved partial Worker content with rejected index drift,
  evidence invalidation, exact-once correction accounting, and activity-marker
  continuity;
- blocked provider activity plus lease-aware running, interrupted, and idle MCP
  projection;
- successful polishing, independent candidate review before finalization,
  formatter fingerprint changes, terminal Reviewer approval and findings,
  finalization failures, fixes, disputes, arbitration, stagnation, budgets,
  overrides, and complete gate invalidation;
- lazy changed and unchanged check/fix passes, candidate clean confirmation
  before finalization, distinct terminal clean confirmation, findings from both
  confirmations routed to fixing, required full reconvergence, matching-
  evidence reuse, change-triggered re-finalization, mutation and fingerprint
  rejection, bounded no-progress, and additional fix rounds;
- provider and deterministic lazy-checkpoint correction, repeated-invalid
  exhaustion and null retry, public redaction, fresh sessions, writable content
  and index reconciliation, exact-once budgets, fingerprint drift, gate and
  handoff preservation;
- interruption at candidate review, both lazy candidate checkpoints,
  finalization, terminal confirmation, and handoff without replay, double
  counting, duplicate staging, or a second source fork;
- automatic discovery, explicit skill selection, skill-less fallback, invalid
  explicit paths requiring a new run, and matching finalization/review
  fingerprints;
- canonical-worktree conflicts across independently identified polishing or
  plan-execution runs, detached MCP retry, and same-host stale recovery;
- compatible legacy migration, incompatible reader and detached-child
  rejection, and disconnects that leave durable state unchanged;
- every supported legacy version migrating through state version 18 to safe
  candidate convergence while preserving paused and terminal runs without
  replaying `HANDOFF`;
- explicit model catalog recovery preserves the selected role and checkpoint
  after a qualifying miss, including read-only candidate review and candidate
  clean confirmation. `POLISH` and `CHECK_AND_FIX` retries preserve the frozen
  input hashes, candidate, pending correction and fix-round accounting from the
  first pause through the matching turn start.
  A lazy Worker catalog miss during writable `RESOLVE_FINDINGS` keeps the
  original blockers, authorized fix budget and spent counters through retry.
  Initial publication of a writable retry, or of a read-only candidate review,
  clean confirmation or terminal confirmation retry, retires the exact
  invocation of that phase, keeps the frozen inputs, reservation, any captured
  infrastructure fingerprint and review history, and matches
  the no-effect catalog rejection recorded on that invocation's failed provider
  attempt. Reconciled read-only restatement retains
  its separate checkpoint.
  Candidate-review retries preserve frozen input hashes, spent counters, and
  the configured and additional fix rounds from resume acceptance through turn
  start. The catalog pause records the inspected validation infrastructure
  fingerprint even on initial turns. The retry checks it before dispatch and
  through result settlement, including after interruption, and preserves any
  pending correction on drift.
  Successful combined-mode clean confirmation retires the Worker retry scope
  before independent candidate review inspects its own scope. The
  `backend_unavailable` pause retains any reconciled finding report checkpoint.
  Workspace drift during any proven no-effect lookup pauses with the saved
  baseline and findings intact on cold resume and during operator stop
  settlement, including a first-use miss without a completion receipt.
  A miss during native recovery, a proven no-effect miss on a reconstructed
  original, or one that settles after a first watchdog expiry journaled during
  the same invocation is recorded on the reconciled finding report. A restarted Runner
  can enter its read-only restatement under the original recovery episode and
  its spent allowance even if acknowledgement of reconciliation was lost.
  A qualifying pre-invocation miss on its read-only restatement retires the turn
  only with the read-only no-effect rejection recorded on its exact failed
  attempt. Publication, explicit resume and dispatch preserve the frozen inputs,
  reconciled candidate, consumed reservation, counters and any retained provider
  episode. An earlier backoff or watchdog expiry cannot authorize another
  invocation after the retried turn loses its result.
  An operator pause accepted after the rejection was journaled preserves the
  consumed restatement after verifying its repository, inputs, guidance and
  validation scope. Dispatch still requires explicit resume.
- finding-resolution report restatement in both independent-review modes:
  invalid and lost reports, interrupted publication, operator stops, blocked
  and product-decision outcomes, drift, exhaustion, explicit retry, and
  once-only fix charges;
- [cold repair continuation](../../../docs/testing/runner.md#interrupted-finding-repair-continuation)
  for unfinished finding-resolution reports and journaled repair authorization;
- sandbox, IPC, loopback, process-isolation, missing-service, and permission
  blockers for nondelegated work, including fingerprint-aware preservation
  and resume while another command is selected for trusted execution;
- delegated repairs and candidate convergence in both modes, with persisted
  exact command text in every affected writable checkpoint, continued and
  reconstructed requests, and lazy corrections; empty selections and exact
  matching without unrelated configuration or repeated inventories; trusted
  execution only during `FINALIZE`;
- successful, blocked, failed, non-allowlisted, fingerprint-drifting, mutating,
  and resumed runner-trusted checks with the durable selected snapshot;
- source-projection discovery, correction, migration, execution in every mode,
  content-change invalidation, evidence recovery, and matching handoff binding
  without duplicating root sandbox or Git-materialization proofs;
- finite redacted Claude failure classification, durable read-only request
  reconstruction, writable usage/provider reconciliation, and terminal
  authentication, unexposed-tool, unclassified-Bash, and ambiguous writable
  boundaries;
- non-delegating role prompts plus terminal, redacted, durable, and publicly
  projected forbidden-collaboration diagnostics;
- actual Codex workspace-write and Claude Git-directory/`git add` access
  envelopes, content-only added and updated files, successful and recovered
  runner handoffs, version-5 complete, untouched, and contaminated handoff
  migration, correction turns that leave the index unchanged for both
  backends, and every staging postcondition;
- literal empty and stageable completion, index-byte preservation and split
  storage, helper-free Git evidence, late content and control drift, frozen
  scope drift, saved effects and verified whitespace, journal interruption
  before and after append, v27/v28 migration and replay, and public completion
  dispositions;
- immediate operator pause accepted during real Runner handoff preparation,
  with the original index preserved, in `test/handoff-recovery.slow.test.js`;
- the invariant that `HEAD` never changes and completion never commits.

Root tests cover workspace imports and metadata, static registration,
configuration, runner behavior, CLI/MCP projections, applicable resume actions,
idempotent detached continuation, and regressions for existing pipelines.

Additional terminal-recovery coverage includes both modes, evidence-only and
mixed rejection, unchanged-inventory insufficiency, exact replacement inventory,
separate malformed-output budgets, durable retry reservation and exhaustion,
provider and interruption recovery, scope drift, formatter-bound whole and
partial overrides, trusted receipt acceptance, inventory-order recovery with Runner
execution after the Worker returns, safe CLI/MCP projections, strict version-10 migration, and
handoff blocked until replacement finalization and fresh confirmation pass.
Slow `test/finalization-recovery.slow.test.js` owns this injected workflow policy;
run `npm run test:slow -- pipelines/polishing/test/finalization-recovery.slow.test.js`
when changing it. `test/handoff-recovery.slow.test.js` owns its native
replacement-finalization index restriction and version-10 migrated handoff
settlement. Fast `test/contracts-and-migrations.test.js` owns the terminal
evidence-classification envelope and strict version-10 migration validation of
the recovery metadata. Fast `test/finalization-diagnostics.test.js`,
`test/gate-evidence.test.js` and `test/handoff.test.js`, with plan-execution
`finalization-recovery.test.js` and `trusted-finalization-retry.test.js`, keep
the correction, evidence-binding and single-retry admission witnesses.
Plan-execution `finalization-recovery.slow.test.js` owns the remaining
semantic-retry workflows.

Stagnation tests cover route precedence, independent and combined correction,
bounded diagnostic replacement, output exhaustion, drift in finalization-only
infrastructure, and recovery through durable attempt and decision publication.
The [Runner stagnation effects coverage](../../../docs/testing/runner.md#polishing-stagnation-recovery)
owns cold catalog, availability, migration, and editor authorization cases.
