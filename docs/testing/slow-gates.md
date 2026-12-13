# Slow and Release Gates

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

## Exact-artifact package installation

`test/package-install.slow.test.js` owns actual offline installation of the exact
inspected candidate tarball into a new private prefix outside the checkout. It
checks installed bytes/modes, Node metadata, real private workspace imports,
the executable on PATH, CLI help/version, MCP initialize/list-tools/read-only
discovery and transport-EOF shutdown. The installed processes use only bundled
dependencies, with no checkout module resolution, workspace links, inherited
Node overrides, personal settings or live providers. The test consumes the [candidate installation](../user/candidates.md#isolated-candidate-installation)
vector and the server commands from both client-registration examples;
it never invokes clients or writes their registration. Delayed guidance remains
complete after moving only the fixture's outer package, and shutdown retires the
fixture admission without creating a run or project artifacts.
All home, XDG configuration/state/data, npm/Node cache and smoke storage is
private and disposable under the declared scratch/cache capabilities. Every
owned child is awaited before the existing descriptor-bound runtime fixture
cleanup restores only its own directories' write/search access and removes them.
No active controller, existing global/native link or publication is changed. This suite
proves local Linux installation/protocol acceptance, not live-provider or new
native-platform support. Required coverage is never satisfied by an unrun or
failed invocation; complete slow includes it and replaces no separately selected
`npm run test:slow -- test/package-install.slow.test.js` requirement.
Release CI may supply `AGENT_RUNNER_RELEASE_CANDIDATE` pointing to its exact
candidate receipt. That path verifies the archive/manifest, source commit and
lock identity and installs a private copy of the verified byte snapshot, without
repacking or reducing assertions.
Both the separate package-install command and complete slow still run. An unset
variable retains fresh candidate assembly for ordinary local validation.

## Audit recovery

Slow `test/runner-audit-recovery.slow.test.js` owns actual cold journal reloads
across exhaustion retirement, pause clearing before launch and acknowledged-child
response loss. Combined directory coverage imports exercised version-7 evidence
through the store creation boundary and proves migration preserves pending
revisions, rejected/hypothesis dispositions, receipts, correction feedback,
report bytes, original reservations and finite budgets. Missing or incomplete
decisions add no confirmation; only the complete selected gate accepts current
versions. Lazy Git-scope coverage composes availability and controlled inactivity
with repeated exhaustion without another source fork or inactive-role work.
A Git-scope case with more than 10,000 synthetic files beneath the fixture
control directory reproduces the bounded-baseline regression through deferred
capture, provider-policy recording and continuation past the first CLARIFY
transition; snapshots of that tree take seconds each, so it stays in this tier.
Independent coverage retains finding-Reviewer separation and matching redacted
CLI status and MCP status/wait explanations, null-action recovery and inert
completion. Separate failure/cancellation cases retain terminal dispositions
after exhaustion without new provider work or report publication on cold resume.
Deferred preparation recovery covers frozen inputs, incomplete capture refusal,
legacy admission migration and independent Git-scope continuation with the
same file-only membership, role policies, bounded baseline and budgets.
Snapshot-race coverage replays the pre-turn, post-turn and terminal audit
settlements from the journal after loss of state publication and checks
failure before append. Shared retirement/journal and envelope changes also
select Runner effects, legacy confirmation and migration, and detached MCP
and CLI workflow coverage through the inventory below.
Provider responses, clocks and interruption boundaries are injected.
Legacy fixtures supply historical persisted records, and provider work is model-free.
Run `npm run test:slow -- test/runner-audit-recovery.slow.test.js` when changing
audit recovery, migration, native selection, persisted audit baselines or their
public projections. The complete slow release gate includes it automatically;
it replaces no existing or separately selected Runner-trusted check.
Changes spanning deferred audit preparation and detached receipt recovery also
select `test/mcp/control-plane.slow.test.js`.

## Suite inventory

| Suite                                                                     | Distinct observable guarantee                                                                                                                                                                                                                                                | Run when changing                                                                                                                                                                                                                     |
| ------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `test/agents/claude-launcher.slow.test.js`                                | Generated shell refusal leaves no payload marker, authenticated launch executes the payload, exact x64 and arm64 filter bytes survive serialization, tampering and setup failure fail closed, and capability-gated fallback probes enforce direct seccomp with real syscalls | Claude shell authentication or launcher selection, fallback filter generation and admission, or direct seccomp execution                                                                                                              |
| `test/agents/claude-descriptors.slow.test.js`                             | Both launcher policies pass only the authenticated info socket, reject invalid descriptor provenance, and await verified process retirement before fixture removal                                                                                                           | Claude sandbox descriptor passage, producer authentication, or retirement of the producer, launcher and held process                                                                                                                  |
| `test/agents/claude-storage-lifecycle.slow.test.js`                       | Both policies preserve workspace bytes through model-free native initialization, and owner recovery refuses replacement storage before retiring the recorded allocation under synthetic mount evidence                                                                       | Claude native initialization, identity-bound storage retirement and recovery, or pre-deletion mount evidence                                                                                                                          |
| `test/agents/claude-storage.slow.test.js`                                 | Real-mount namespace witnesses refuse bind aliases and file and directory mounts in owned custody, and keep literal temporary directory and cwd receipts under both policies                                                                                                 | Claude real-mount storage custody, or private cwd or temporary directory receipts                                                                                                                                                     |
| `test/git/polishing-handoff-effects.slow.test.js`                         | Native saved effects settle without another add, and literal completion and staging proofs guard index bytes, hidden entries, conversion, missing objects and late drift, including large blobs and command limits                                                           | Native polishing handoff recovery, staged hygiene, literal completion, index storage, effective attributes or excludes, object availability, path kinds or modes, or the pre-add drift and stop guards                                |
| `test/runtime-pinning.slow.test.js`                                       | Running and detached synthetic applications retain the complete pinned payload after outer replacement; drift blocks another launch                                                                                                                                          | Startup/bootstrap, runtime manifests or storage, delayed resources, Node identity, detached launch                                                                                                                                    |
| `test/release-pack.slow.test.js`                                          | Actual npm tarball matches the complete assembled production application, real dependencies, modes and resources                                                                                                                                                             | Release assembly, file allowlists, lock closure, package metadata or runtime resources                                                                                                                                                |
| `test/package-install.slow.test.js`                                       | Exact inspected bytes install outside the checkout and expose pinned CLI/MCP behavior with complete teardown                                                                                                                                                                 | Packaging/release gates, candidate installation/activation, installed CLI/MCP update contracts, or final provider/operator installation acceptance                                                                                    |
| `test/integration/cli-workflows.slow.test.js`                             | Root CLI composition produces one plan artifact, one exact-subject commit, and one uncommitted handoff                                                                                                                                                                       | CLI projection or root plan-authoring, plan-execution, polishing, real-Git commit, or handoff composition                                                                                                                             |
| `test/integration/mcp-workflows.slow.test.js`                             | A detached MCP workflow continues through durable runner state after the requesting client is replaced                                                                                                                                                                       | MCP-to-runner workflow composition, detached continuation, client replacement, or cross-capability durable state                                                                                                                      |
| `test/integration/availability-cold-recovery.slow.test.js`                | Disk-backed journals and reacquired leases preserve both coding pipelines' candidate, baselines, reservations and counters across cold stop or resume after a recorded writable catalog rejection, and pause a cold terminal `CONFIRM` retry on infrastructure drift         | Catalog retry reservations or rejection evidence, cold catalog resume, operator-stop reconciliation of catalog pauses, or validation-infrastructure drift during catalog recovery                                                     |
| `test/integration/availability-stop-restatement.slow.test.js`             | Cold disk-backed stop of a catalog restatement settles cancel and drift at reconciliation; retry resumes from the operator pause and continues the same restatement, and drift before or during dispatch or after cold backoff pauses with the reservation intact            | Read-only catalog restatement bindings, stop requests or reconciliation, operator pause restoration, or availability backoff during restatement recovery                                                                              |
| `test/guidance/publication.slow.test.js`                                  | An independent Node publisher is refused by the worktree lease at the prepared boundary and its stale retry is rejected; interruption at every durable publication phase reconciles on retry without a second replacement or remnants                                        | Guidance publication leases, phases, intents or receipts, or interrupted publication reconciliation                                                                                                                                   |
| `test/mcp/control-plane.slow.test.js`                                     | Detached STDIO dispatch preserves protocol cleanliness and exactly owned durable intents and receipts. Audit start acknowledges before capture and repairs a lost receipt after disconnect without redispatch.                                                               | MCP STDIO, detached starts or stops, audit preparation readiness, action receipts, disconnects, waits, restart or version skew, or execution-owner contention                                                                         |
| `test/runner-orchestration.slow.test.js`                                  | Root orchestration preserves configuration, sessions, migrations, trusted snapshots, and worktree order                                                                                                                                                                      | Runner configuration or source sessions, runtime migration, trusted preflight snapshots, worktree serialization, or root service wiring                                                                                               |
| `test/runner-configuration-recovery.slow.test.js`                         | Real-store freeze and frozen Reviewer reads preserve bounded retry, stop precedence, Git state and transcript bytes. Cold recovery rejects changed controls and retains exact ownership, migration and path projection coverage                                              | Clarification control bindings, freeze, frozen bootstrap read prechecks, append or answer recovery, frozen ownership, migration or public projections                                                                                 |
| `test/runner-operator-stops.slow.test.js`                                 | Runner stops settle owned processes and raced commit or handoff effects, owner-loss Claude cleanup proceeds under proving synthetic mount rows, and cold continuation preserves unfinished finding repairs                                                                   | Runner operator stops, process settlement or containment, commit or handoff races, execution-storage cleanup, or interrupted finding repair and partial-content resume                                                                |
| `test/runner-effects.slow.test.js`                                        | Commit effects, changed-BLOCKED progress and polishing finding-resolution checkpoints retain once-only accounting across reconstruction; execution stagnation-output pauses retry explicitly and continue after a lost resume acknowledgement with the spent correction      | Runner Git/state effect dispatch, commit authorization or verification, deferred settlement, consumed-effect recovery, blocked/finding-resolution checkpoint publication, or execution stagnation-output pause and resume publication |
| `test/runner-audit-recovery.slow.test.js`                                 | Cold audit reconstruction preserves frozen preparation, Git inspection scope, pending verification, provenance, budgets and bounded baselines across replacement and migration.                                                                                              | Deferred audit capture or Git membership, audit output recovery, persisted migration or baselines, native selection, availability/inactivity composition or public recovery projections                                               |
| `test/runner-audit-publication.slow.test.js`                              | Runner-owned audits publish confined Git and ordinary-directory reports with matching CLI and MCP status. Adapter snapshot races fail terminally with matching activity; the baseline race refuses resume and reconciles operator pause or cancel                            | Public audit report publication or projection, terminal audit diagnostics, snapshot-race dispositions, or audit resume refusal and operator stop reconciliation                                                                       |
| `test/runner-authoring.slow.test.js`                                      | Configured combined custom authoring reaches DONE with only its plan and compact baseline, MCP start recovery keeps a reserved custom workspace idempotent, and a cold Reviewer permission settlement stays terminal                                                         | Custom-authoring publication or baselines, MCP start idempotency or workspace reservation, or terminal permission settlement and its public projections                                                                               |
| `test/runner-preparation.slow.test.js`                                    | Durable audit preparation exposes CLI identity before held traversal, cancels before capture or Git membership publication, and keeps excluded trees opaque through completion and issue capture                                                                             | Deferred audit preparation, traversal cancellation, Git source selection, exclusion policy or real-adapter normalization of prepared scope                                                                                            |
| `test/runner-directory-recovery.slow.test.js`                             | Owned publication retires the recorded process and preserves arriving roots. Competing leases, process-only recovery and Claude and Codex custody preserve effect and replay boundaries; contradictory Claude mount evidence retains bytes, record and leases.               | Directory publication, overlapping or legacy lease ownership, process-only recovery, referenced Claude storage or its mount evidence, or Codex scratch clearance and live status                                                      |
| `test/runner-directory-lifecycle.slow.test.js`                            | Interrupted directory output work resumes from the durable store with frozen selection and configuration, an enclosing repository's canonical lease refuses resume until released, and operator pause resumes or cancels without Git                                         | Directory turn reconstruction, canonical worktree lease keys or contention, or directory stop reconciliation, resume or cancellation                                                                                                  |
| `test/runner-directory-custody.slow.test.js`                              | Cross-owner recovery retires recorded processes and resources before drift blocks; same-Runner trusted cleanup retains allocations and both leases across control or configuration drift; a cold Codex allocation intent holds its run and excludes foreign work             | Directory drift retirement, trusted-validation allocation cleanup or lease retention, or Codex allocation intent and its storage custody projection                                                                                   |
| `test/runner-init.slow.test.js`                                           | Both placements complete with selector projections and repeatable guidance; terminal adapter failures keep exact bindings and one CLI/MCP diagnosis; dispositions and settlement keep precedence; reconstruction settles or pauses without reforking                         | Cases in this file, Init placement completion, terminal provider or adapter failure handling, disposition precedence, terminal settlement and retirement, or proposal/terminal reconstruction                                         |
| `test/runner-init-setup.slow.test.js`                                     | Setup reuses or releases its enclosing-worktree and infrastructure leases, keeps invalid-content and terminal-feedback diagnoses, merges guidance atomically, repairs procedures and reconciles root-resume ignore and prerequisite receipts without adopting edits          | Cases in this file, setup content validation, setup or infrastructure lease reuse and release, guidance publication or merge, terminal-feedback repair, or root-resume prerequisite and ignore reconciliation                         |
| `test/runner-init-clarification.slow.test.js`                             | Init questions and decisions survive interrupted publication, blockers project through CLI and MCP, selector provenance and transcript bounds hold, and legacy response, no-op and append receipts migrate on the same journaled action                                      | Cases in this file, Init clarification questions or decisions, selector provenance, transcript bounds or drift, post-submission inspection failures or stops, or legacy response and append receipt migration                         |
| `test/runner-init-recovery.slow.test.js`                                  | Early inspection and read rejections pause before provider or publication effects, later ones keep verified receipts and block further effects, stops settle reserved turns and clarification windows, and ownerless and launch recovery restore only unused source forks    | Cases in this file, Init inspection-failure diagnosis, operator stop settlement, ownerless or launch recovery including source-fork restoration, or pre-provider and preparation read rejection                                       |
| `test/state/operator-stops.slow.test.js`                                  | State journals preserve bounded replay, stop publication, leases, ownership transfer, process identity, and races; large retained results survive capacity migration, interrupted segment rotation, and sealed-history rejection                                             | State actions or journals, publication boundaries, leases, process identity, worktree ownership transfer, or stop concurrency                                                                                                         |
| `test/state/journal-checkpoints.slow.test.js`                             | Many-segment overflow reads, interrupted publication and recovery establish missing proof, prove unread ranges and keep progress atomic; monitored warm/oversized registration, overflow custody reconciliation and stop-disposition prefix proof survive independent leases | Journal overflow certification, publication interruption or progress publication; preparation custody registration, reconciliation or stop-disposition proof; or their shared fixtures                                                |
| `test/state/preservation.slow.test.js`                                    | Real checked replacements, interrupted restoration, cold migration and journal replay preserve saved work and refuse unsafe effects                                                                                                                                          | Preservation effects, interrupted record publication, storage or Git-control substitution, or durable restoration recovery                                                                                                            |
| `test/state/preservation-volume.slow.test.js`                             | Real restoration preserves logarithmic checkpoint bounds, exact per-record reads and writes, metadata bounds, record immutability, and restored bytes across the 2/4/8/16-path matrix                                                                                        | Restoration record layout, checkpoint dependencies, or record I/O bounds                                                                                                                                                              |
| `pipelines/plan-execution/test/commit-effects.slow.test.js`               | Real per-step commits, interrupted adapter results, configuration drift after verification, staged executor failure, unauthorized history and remote mutations, forbidden-trailer HEAD preservation across resume, and staged partial-turn reconstruction to `DONE`          | Plan-execution native commit effects, consumed-authorization recovery, Git-control mutation detection during a turn, or interrupted writable-turn reconstruction with staged content                                                  |
| `pipelines/plan-execution/test/legacy-confirmation-recovery.slow.test.js` | Journal-proven legacy confirmation reconciles one real commit through rejection, crash, and lease cases                                                                                                                                                                      | Plan-execution legacy confirmation eligibility or proof, journal publication boundaries, verified commit recovery, or execution leases                                                                                                |
| `pipelines/plan-execution/test/legacy-migrations.slow.test.js`            | Authentic persisted migration history carries legacy confirmation proof into the current contract; a real-Git consumed legacy commit settles before step-2 evidence; cold 31/47 and pending-clarification migrations keep terminal overrides                                 | Persisted plan-execution migration composition involving confirmation proof, inventories, implementation evidence, consumed legacy commit settlement, historical events, or terminal finding-override dispositions                    |
| `pipelines/plan-execution/test/replacement-assessment.slow.test.js`       | Cold strict-store replay settles the same pending checkpoint and binding once. An invalid result pauses with the reservation byte-equal and no rejected payload. A saved overflow continues unsplit with its receipt intact and no invocation or publication.                | Pending size assessment reservations, cold continuation, invalid-output pauses or decision settlement                                                                                                                                 |
| `pipelines/plan-execution/test/replacement-findings.slow.test.js`         | Append and cold replay retain returning findings at capacity, accept full-batch grants, and reject forged dispositions. Same-ID grants verify commits without renewal. Legacy migration preserves exact grants, recorded dispositions, and saved terminal review.            | Historical finding dispositions, bounded working decisions, retained override replay, legacy finding migration, or consumed-commit recovery with retained finding receipts                                                            |
| `pipelines/plan-execution/test/replacement-answers.slow.test.js`          | Exact answer cancellation settlement survives cold replay across compatibility, implementation and resumed repair checkpoints. Historical envelopes replay and forged implementation pause versions fail closed.                                                             | Replacement answer cancellation, pause version checks, or settlement and replay before and after compatibility                                                                                                                        |
| `pipelines/plan-execution/test/replacement-repair.slow.test.js`           | Legacy IMPLEMENT and exhausted REVIEW pauses survive stop, migration and cold replay. Forged bindings and version floors fail closed without durable writes. A grant retries only the read-only proposal with spent allowances intact and no commit effects.                 | Replacement repair pause binding, version floors, legacy migration or recovery                                                                                                                                                        |
| `pipelines/polishing/test/handoff-recovery.slow.test.js`                  | Native staging binds repaired and formatted content to unchanged HEAD, preserves index bytes on refusal, and prioritizes ref drift. With hooks configured, recovery verifies complete effects, revalidates untouched effects, and rejects partial effects without repair     | Native staging or whitespace, task-input and hidden candidate guards, ref/index drift, hook isolation, legacy handoff migration, effect settlement, or validation and guidance drift before add                                       |
| `pipelines/polishing/test/recovery-effects.slow.test.js`                  | Reopened runs preserve redacted terminal diagnostics without acceptance, recover safe partial edits under a reacquired lease, reject index or control drift, and avoid duplicate correction charges and writable dispatch                                                    | Persisted polishing `FINALIZE` diagnostics, owner-loss recovery, read-only or interrupted writable-turn index or control guards, or durable correction replay                                                                         |
| `pipelines/polishing/test/resolution-recovery.slow.test.js`               | Reopened runs keep unstarted repair authority or recover consumed authority read-only with one fix charge after lost acknowledgements, retry a blocked restatement once, and replay common version 27 backoff and watchdog journals                                          | Finding-resolution repair authorization or publication acknowledgements, blocked restatement cold reload or retry, or version-27 restatement backoff or watchdog journal replay                                                       |

## State journal replay

The [state coverage map](state.md#journal-certification-and-observation)
describes the real-store proofs that complement fast projection eviction
tests. Select `npm run test:slow -- test/state/operator-stops.slow.test.js`
for a plan step that changes the slow journal replay cases or their shared
fixture, and for the state journal and operator-stop contracts in the inventory
above. Apply it only to affected steps, including steps that move those
replay cases between tiers. It also applies to steps that change the large
retained-result rotation case, `test/state/persistence-support.js`, or the
shared `largeFinalizationResult`, `sizeEvidenceResult` or
`STRUCTURED_RESULT_BYTES` generator in `test/support/structured-results.js`,
whose serialized size decides whether that case reaches rotation and
oversized-state rejection. Directory-only fixture changes leave this
focused check unselected. Select
`npm run test:slow -- test/state/journal-checkpoints.slow.test.js` for steps
that change the slow many-segment overflow, interrupted-publication or preparation
custody cases or `test/state/preparation-custody-support.js`. A change to
`test/state/journal-checkpoint-support.js` selects
`npm run test:slow -- test/state/operator-stops.slow.test.js test/state/journal-checkpoints.slow.test.js`.

## Affected runs and release gate

Polishing `pipelines/polishing/test/polish-report-restatement.slow.test.js`
owns real Runner and journal coverage for completion-report restatement.
It applies to changes in report settlement, refusal and cancellation recovery,
or restatement transition certification. The complete slow tier discovers it.

Run the affected slow coverage once before handing off a change to the listed
contracts. After the ordinary `npm run check` gate, run the complete
`npm run test:slow` tier as the release gate. A documentation-only or unrelated
policy edit does not require replaying all durable workflow matrices. Record
exactly which tier/files ran; an unrun slow check is not a pass. Do not move a
test to this tier merely because it fails or has a slow fixture: first remove
redundant setup and use lightweight effects for policy. Pure migration
validation remains in the fast tier.

## Fixture discipline

MCP control-plane and Runner orchestration fixtures race expected events against
their owning operations so early fulfillment or rejection propagates instead of
leaving an event wait pending. Teardown settles held operations, callbacks and
leases even after an assertion fails. Provider-activity teardown retires its
synthetic process, observation and active turn under the currently held lease,
including after replacement acquisition. Injected failures preserve the original
error and prove fresh lease acquisition. The existing protected-configuration
stop race and stop/recovery assertions remain unchanged; these fixture corrections
change no production lifecycle or inspection diagnosis.

The state operator-stop suite's interrupted checkpoint matrix also verifies
atomic retirement of active observations before publication, alongside the
saved stop outcome and exact receipt replay.

## Runtime pinning

Read the [current contract](runtime.md#runtime-release-and-update-coverage).

## Release packing

Read the [current contract](runtime.md#runtime-release-and-update-coverage).

## MCP control plane

Read the [current contract](runner.md#runner-composition-coverage).

## Custom execution

Read the [current contract](runner.md#runner-composition-coverage).

## Runner effects and operator stops

Read the [current contract](runner.md#runner-composition-coverage).

## Init lifecycle

The four Init lifecycle rows in the [inventory](#suite-inventory) apply
independently. Select the union of the affected rows and run it as one
`npm run test:slow -- …` vector in the order `test/runner-init.slow.test.js`,
`test/runner-init-setup.slow.test.js`, `test/runner-init-clarification.slow.test.js`,
`test/runner-init-recovery.slow.test.js`. A case-only edit selects only the files
whose cases it changes. A change to `test/support/runner-init.js`, an Init
lifecycle, setup lease or guidance integration change, a proof-version change, or
a change that independently affects every row selects all four. The complete slow
tier discovers all four, and none replaces another selected check. Read the
[case details](runner.md#finalization).

## Runner orchestration

Read the [current contract](finalization.md#finalization-applicability).
