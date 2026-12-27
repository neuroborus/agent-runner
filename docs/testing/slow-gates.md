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

The check parses JSON from a child import probe's piped stdout and uses both
stdin and stdout pipes for the installed MCP exchange. On unchanged source,
the recorded run in a Linux Codex workspace-write Worker failed when the import
probe exited zero and left stdout empty. For the evidence and exact trusted
command selection, see the [Codex child STDIO fallback](../user/trusted-validation.md#codex-child-stdio-fallback).

Release CI may supply `AGENT_RUNNER_RELEASE_CANDIDATE` pointing to its exact
candidate receipt. That path verifies the archive/manifest, source commit and
lock identity and installs a private copy of the verified byte snapshot, without
repacking or reducing assertions.
Both the separate package-install command and complete slow still run. An unset
variable retains fresh candidate assembly for ordinary local validation.

## Windows offline-installed runtime package

`test/windows-package-install.slow.test.js` installs the exact receipt
candidate offline on Windows x64 with the shared
[install helpers](#exact-artifact-package-installation) and verifies the
installed package bytes through held anchors, including attributed refusals
of changed packages and proved host self-retirement before any rollback or
cleanup. It skips unless the host is `win32`/`x64` and, on Windows, fails
without `AGENT_RUNNER_RELEASE_CANDIDATE`. A skip on Linux or any other host
earns no credit; only the operator's
[native acceptance](windows-runtime-package-acceptance.md) does.

When changing the shared install helpers, run
`npm run test:slow -- test/package-install.slow.test.js test/windows-package-install.slow.test.js`
as Linux validation, where the Windows file skips. Never run the Windows suite
through `npm run test:slow`: the launcher replaces `TEMP` and `TMP` with its
own directory and removes it recursively, so a retained fixture would leave
the suite's custody. Windows operators use the direct `node --test` command in
the acceptance procedure, with the owned NTFS temporary directory.

## Windows installed startup

`test/windows-installed-startup.slow.test.js` covers the generated npm shim,
live Job-member identity and retirement, and an asynchronous installed MCP
exchange on the exact offline candidate. The supervising operator runs it
directly on the reviewed Windows checkout with the declared lab directory.
The test rejects a slow-launcher temporary directory to preserve uncertain
fixtures. Linux skips earn no native acceptance credit. Keep this proof
separate from the package inspection and sealed publication receipts.
[Installed startup qualification](../user/development.md#qualify-installed-windows-startup)

## Audit publication

`test/runner-audit-publication.slow.test.js` owns
`artifact publication reconciles only proven custody and preserves refused files`.
The matrix uses real confined replacement and readback to prove prepared-custody
recovery, inert equal-hash receipts, and safe refusal of edits and substituted
entries. It retains the separate-watcher race with matching destination identity
and preserved temporary bytes, delayed notifications at the closing directory
read, destination disappearance with drift precedence, observer reply handling,
and unrelated descriptor errors. The refused scenarios preserve the assertion
that the publisher has issued only the initial rename before testing user edits
and symlinks.

`test/runner-audit-recovery.slow.test.js` owns
`interrupted report writes resume accepted discovery and preserve unproven custody`.
All four variants use real artifact I/O to prove no replay of accepted discovery
after an owned partial write, substituted temporary, missing writing custody, or
prepared destination substitute. The three refusals preserve the saved checkpoint,
publication record and destination bytes.

Run both owners for changes to publication custody or interrupted writes:

```bash
npm run test:slow -- test/runner-audit-publication.slow.test.js test/runner-audit-recovery.slow.test.js
```

The [fast publication witnesses](runner.md#audit-composition) cover focused failure
and policy contracts.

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
select both Runner effects suites, legacy confirmation and migration, and
detached MCP and CLI workflow coverage through the inventory below.
Provider responses, clocks and interruption boundaries are injected.
Legacy fixtures supply historical persisted records, and provider work is model-free.
Run `npm run test:slow -- test/runner-audit-recovery.slow.test.js` when changing
audit recovery, migration, native selection, persisted audit baselines or their
public projections. The complete slow release gate includes it automatically;
it replaces no existing or separately selected Runner-trusted check.
Changes spanning deferred audit preparation and detached receipt recovery also
select `test/mcp/control-plane.slow.test.js`.

## Suite inventory

| Suite                                                                                              | Distinct observable guarantee                                                                                                                                                                                                                                                                                                                                                                                                                             | Run when changing                                                                                                                                                                                                                     |
| -------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `test/agents/claude-launcher.slow.test.js`                                                         | Generated shell authentication and refusal stages, fallback directory-probe payloads, output substitution at admission, HOME/config scaffolding, batched fallback argument refusals before bubblewrap, Git mount ordering and refusal vectors under both policies, exact x64 and arm64 filter bytes, tampering and seccomp setup refusal, capability-gated real-syscall proofs, and native and fallback directory output-only projection                  | Claude shell authentication, refusal stages or launcher selection, directory probes, output admission or output-only projection, HOME/config scaffolding, Git mounts, fallback arguments, filter admission, or direct seccomp         |
| `test/agents/claude-descriptors.slow.test.js`                                                      | Both launcher policies pass only the authenticated info socket, reject invalid descriptor provenance, and await verified process retirement before fixture removal                                                                                                                                                                                                                                                                                        | Claude sandbox descriptor passage, producer authentication, or retirement of the producer, launcher and held process                                                                                                                  |
| `test/agents/claude-storage-lifecycle.slow.test.js`                                                | Both policies preserve workspace bytes through model-free native initialization, and owner recovery refuses replacement storage before retiring the recorded allocation under synthetic mount evidence. Directory turns retain storage, bytes and record, refusing recovery while a changed control references it or cannot be inspected; the same owner cleans up after restoration. Read-only drift after failure prevents reconstruction               | Claude native initialization, identity-bound storage retirement and recovery, pre-deletion mount evidence, control inspection or referenced-storage retention during directory retirement, or read-only directory drift               |
| `test/agents/claude-storage.slow.test.js`                                                          | Real-mount namespace witnesses refuse bind aliases and file and directory mounts in owned custody, and keep literal temporary directory and cwd receipts under both policies                                                                                                                                                                                                                                                                              | Claude real-mount storage custody, or private cwd or temporary directory receipts                                                                                                                                                     |
| `test/agents/claude-windows-read.slow.test.js` and `test/agents/claude-native-policy.slow.test.js` | Linux loading with native opt-ins unset. The separate [Windows Claude read witness](windows-claude-read-acceptance.md) attests scoped read and loopback compatibility after reviewed commit settlement.                                                                                                                                                                                                                                                   | The scoped Windows Claude read witness or the shared native Messages stub                                                                                                                                                             |
| `test/agents/codex-directory-lifecycle.slow.test.js`                                               | Codex probes bind a 257-root strict-files selection and reject its selected file replaced by a directory without processes; input, configuration, control and read-only output mutations reject with the isolation diagnostic after one process, cleaning writable storage once and allocating none for read-only access                                                                                                                                  | Codex scoped strict-files inspection capacity, protected directory mutation verification, or its [shared fixtures](#shared-fixture-selection)                                                                                         |
| `test/agents/codex-windows.slow.test.js`                                                           | Injected native effects prove Windows Codex probe admission, held-image binding, capability and profile caching, workspace snapshot checks, explicit MXC and shell policy, MCP discovery retries, thread selection, and binding retirement or retained custody without fresh reconstruction. This is no native acceptance credit                                                                                                                          | Run `npm run test:slow -- test/agents/codex-windows.slow.test.js` for Windows Codex admission, launch, policy or binding retirement, or its [shared fixtures](#shared-fixture-selection)                                              |
| `test/git/polishing-handoff-effects.slow.test.js`                                                  | Native saved effects settle without another add, and literal completion and staging proofs guard index bytes, hidden entries, conversion, missing objects and late drift, including large blobs and command limits                                                                                                                                                                                                                                        | Native polishing handoff recovery, staged hygiene, literal completion, index storage, effective attributes or excludes, object availability, path kinds or modes, or the pre-add drift and stop guards                                |
| `test/git/local-commit-effects.slow.test.js`                                                       | Every incomplete, mismatched or semantic index row and every post-staging content or control drift row rejects with its exact finding; converted full staging is refused by original and reconstructed verifiers with an unchanged staged snapshot, and same-size wrong blobs fail behind a clean cached stat                                                                                                                                             | Commit verifier index, staging-drift, conversion or stat-cache handling, or `test/git/local-commit-fixture.js`                                                                                                                        |
| `test/workspace/inspection-routes.slow.test.js`                                                    | A clean linked worktree's metadata listing race retries to controls equal to the undisturbed query, and its pointers bind the resolved gitdir and commondir directory identities; pre-read, post-selection, alias-hop, between-attempt and listing-only substitutions report `binding_changed`, and an ignored sibling write passes                                                                                                                       | Controls-only reacquisition, control binding or classification in `src/workspace`, or `test/workspace/inspection-route-support.js`                                                                                                    |
| `test/runtime-pinning.slow.test.js`                                                                | Running and detached synthetic applications retain the complete pinned payload after outer replacement; drift blocks another launch                                                                                                                                                                                                                                                                                                                       | Startup/bootstrap, runtime manifests or storage, delayed resources, Node identity, detached launch                                                                                                                                    |
| `test/release-pack.slow.test.js`                                                                   | Actual npm tarball matches the complete assembled production application, real dependencies, modes and resources                                                                                                                                                                                                                                                                                                                                          | Release assembly, file allowlists, lock closure, package metadata or runtime resources                                                                                                                                                |
| `test/package-install.slow.test.js`                                                                | Exact inspected bytes install outside the checkout and expose pinned CLI/MCP behavior with complete teardown                                                                                                                                                                                                                                                                                                                                              | Packaging/release gates, candidate installation/activation, installed CLI/MCP update contracts, or final provider/operator installation acceptance                                                                                    |
| `test/windows-package-install.slow.test.js`                                                        | On Windows x64 only, the exact candidate installs offline and its on-disk package verifies through held anchors, with attributed refusals and proved host self-retirement; skips elsewhere earn no credit                                                                                                                                                                                                                                                 | Shared install helpers, installed runtime package inspection or its Windows capture, or native Windows package acceptance                                                                                                             |
| `test/integration/cli-workflows.slow.test.js`                                                      | Root CLI composition produces one plan artifact, one exact-subject commit, and one uncommitted handoff                                                                                                                                                                                                                                                                                                                                                    | CLI projection or root plan-authoring, plan-execution, polishing, real-Git commit, or handoff composition                                                                                                                             |
| `test/integration/mcp-workflows.slow.test.js`                                                      | A detached MCP workflow continues through durable runner state after the requesting client is replaced                                                                                                                                                                                                                                                                                                                                                    | MCP-to-runner workflow composition, detached continuation, client replacement, or cross-capability durable state                                                                                                                      |
| `test/integration/availability-cold-recovery.slow.test.js`                                         | Disk-backed journals and reacquired leases preserve both coding pipelines' candidate, baselines, reservations and counters across cold stop or resume after a recorded writable catalog rejection, and pause a cold terminal `CONFIRM` retry on infrastructure drift                                                                                                                                                                                      | Catalog retry reservations or rejection evidence, cold catalog resume, operator-stop reconciliation of catalog pauses, or validation-infrastructure drift during catalog recovery                                                     |
| `test/integration/availability-stop-restatement.slow.test.js`                                      | Cold disk-backed stop of a catalog restatement settles cancel and drift at reconciliation; retry resumes from the operator pause and continues the same restatement, and drift before or during dispatch or after cold backoff pauses with the reservation intact                                                                                                                                                                                         | Read-only catalog restatement bindings, stop requests or reconciliation, operator pause restoration, or availability backoff during restatement recovery                                                                              |
| `test/integration/availability-workflows.slow.test.js`                                             | Injected-provider workflow matrices reject both coding pipelines' validation-infrastructure drift around review and initial `CLEAN_CONFIRM` catalog retries, distinguish plan-execution restatement expiry evidence, retry exact partial-write checkpoints in every mode and keep a charged lazy correction across owner loss without recounting                                                                                                          | Catalog retry drift checks, restatement expiry evidence, partial-write availability retry or owner loss during availability backoff                                                                                                   |
| `test/runner-catalog-journal.slow.test.js`                                                         | Disk-backed append, admission and replay reject replaced or wrong current catalog reservations, proof, correction, guidance or scope at audit discovery, COMMIT and both coding pipelines' review, confirmation and finalization; COMMIT stops journal a retry after proof publication or verification interruption; validation-migration arbitration rejects redirected resumes across version-46 migration and cold restart                             | Catalog pause or resume journal binding, catalog reservations or COMMIT stop proofs, validation-migration arbitration catalog retry, or its [shared fixtures](#shared-fixture-selection)                                              |
| `test/runner-availability.slow.test.js`                                                            | Catalog retries in both coding pipelines, plan-authoring and Init keep their checkpoint, evidence and accounting across owner loss, restatement, migration and watchdog reconstruction. Availability backoff survives restart and deadline interruption, resets only on a provider response, retries writable or COMMIT work only with effect or non-start proof, and yields to stops, dispositions and unsafe Git                                        | Run `npm run test:slow -- test/runner-availability.slow.test.js` for catalog retry eligibility or binding, or availability scheduling, settlement or stops, or its [shared fixtures](#shared-fixture-selection)                       |
| `test/guidance/publication.slow.test.js`                                                           | An independent Node publisher is refused by the worktree lease at the prepared boundary and its stale retry is rejected; interruption at every durable phase reconciles on retry without a second replacement or remnants; cold recovery keeps legacy targets and Git-subdirectory receipts, refuses identical foreign content, post-rename replacement, redirected reservations and expected-hash tamper, and returns published receipts after drift     | Guidance publication leases, phases, intents or receipts, interrupted publication reconciliation, or legacy and cold intent recovery                                                                                                  |
| `test/guidance/external-infrastructure.slow.test.js`                                               | External publication recovers interrupted writes, prepares and renames; unpublished intents reject configuration, ancestor, target and root substitution; published intents keep their original receipt; placements share the target lease, different targets contend for the external destination lease, and enclosed directory-bound infrastructure reuses the worktree lease                                                                           | External publication recovery, pinned intent identity, external or directory-bound lease sharing, or `test/guidance/support/external.js`                                                                                              |
| `test/mcp/control-plane.slow.test.js`                                                              | Detached STDIO dispatch preserves protocol cleanliness and exactly owned durable intents and receipts. Audit start acknowledges before capture and repairs a lost receipt after disconnect without redispatch. A plan-execution action-free resume after a verified commit returns its first receipt with one launch, one owner and unchanged Git history.                                                                                                | MCP STDIO, detached starts, stops or post-commit plan-execution resume, recovery-dispatch proof inspection, audit preparation readiness, action receipts, disconnects, waits, restart or version skew, or execution-owner contention  |
| `test/runner-orchestration.slow.test.js`                                                           | Root orchestration preserves configuration, sessions, migrations, trusted snapshots, and worktree order                                                                                                                                                                                                                                                                                                                                                   | Runner configuration or source sessions, runtime migration, trusted preflight snapshots, worktree serialization, or root service wiring                                                                                               |
| `test/runner-configuration-recovery.slow.test.js`                                                  | Real-store freeze and frozen Reviewer reads preserve bounded retry, stop precedence, Git state and transcript bytes. Cold recovery rejects changed controls and retains exact ownership, migration and path projection coverage                                                                                                                                                                                                                           | Clarification control bindings, freeze, frozen bootstrap read prechecks, append or answer recovery, frozen ownership, migration or public projections                                                                                 |
| `test/runner-operator-stops.slow.test.js`                                                          | Runner stops settle owned processes and raced commit or handoff effects, owner-loss Claude cleanup proceeds under proving synthetic mount rows, and cold continuation preserves unfinished finding repairs                                                                                                                                                                                                                                                | Runner operator stops, process settlement or containment, commit or handoff races, execution-storage cleanup, or interrupted finding repair and partial-content resume                                                                |
| `test/runner-effects.slow.test.js`                                                                 | Commit effects, changed-BLOCKED progress and polishing finding-resolution checkpoints retain once-only accounting across reconstruction                                                                                                                                                                                                                                                                                                                   | Runner Git/state effect dispatch, commit authorization or verification, deferred settlement, consumed-effect recovery, or blocked/finding-resolution checkpoint publication                                                           |
| `test/runner-stagnation-effects.slow.test.js`                                                      | Polishing stagnation keeps its reservation and charge across cold loss and stops, honors only the exact backoff boundary, rejects an invalid backoff replay, migrates v25 state and recovers decision append with one editor authorization; plan execution consumes a product answer by retiring unowned reconsideration before compatibility, retries a spent stagnation-output correction explicitly and continues after a lost resume acknowledgement  | Polishing stagnation recovery, availability backoff, v25 state migration, decision append or editor authorization, or plan-execution product-answer consumption, stagnation-output pause handling, or resume publication and recovery |
| `test/runner-audit-recovery.slow.test.js`                                                          | Cold audit reconstruction preserves frozen preparation, Git inspection scope, pending verification, provenance, budgets and bounded baselines across replacement and migration.                                                                                                                                                                                                                                                                           | Deferred audit capture or Git membership, audit output recovery, persisted migration or baselines, native selection, availability/inactivity composition or public recovery projections                                               |
| `test/runner-audit-publication.slow.test.js`                                                       | Runner-owned audits publish confined Git and ordinary-directory reports with matching CLI and MCP status. Adapter snapshot races fail terminally with matching activity; the baseline race refuses resume and reconciles operator pause or cancel                                                                                                                                                                                                         | Public audit report publication or projection, terminal audit diagnostics, snapshot-race dispositions, or audit resume refusal and operator stop reconciliation                                                                       |
| `test/runner-audit.slow.test.js`                                                                   | Real confined workspace and clarification services keep authorized edits and block drift. Actual inactivity, availability, disposition and transition policies over in-memory storage, without provider or Git processes, cover reconstruction, source forks, pauses, terminal classes, text limits, snapshot races and matching redacted CLI/MCP evidence. A real store keeps a catalog-retry reservation through a pre-turn race                        | Run `npm run test:slow -- test/runner-audit.slow.test.js` for audit composition, pauses, baselines or race settlement, or its [shared fixtures](#shared-fixture-selection)                                                            |
| `test/runner-authoring.slow.test.js`                                                               | Combined custom authoring reaches DONE with only its plan and compact baseline; MCP start recovery keeps a reserved workspace idempotent; cold Reviewer permission settlement stays terminal; both subdirectory selectors keep their scope and canonical lease; source drift publishes no plan; an unignored clarification fails before any turn; review-transport history, resume substitutions and fabricated approvals stay bound to the paused review | Authoring publication or baselines, MCP start replay or reservation, permission settlement or projections, subdirectory scope, source drift, ignored clarifications, review-transport binding, journal replay or resume substitution  |
| `test/runner-custom-execution-recovery.slow.test.js`                                               | Combined custom execution keeps exact receipts, counters and resume outcomes through result-only and semantic-only repair, compatible, unauthorized or invalidating decisions, interrupted output preparation and publication, and a trusted outage                                                                                                                                                                                                       | Custom result repair, clarification decision reconciliation, output preparation, accepted-result publication or outage recovery                                                                                                       |
| `test/runner-preparation.slow.test.js`                                                             | Durable audit preparation exposes CLI identity before held traversal, cancels before capture or Git membership publication, and keeps excluded trees opaque through completion and issue capture                                                                                                                                                                                                                                                          | Deferred audit preparation, traversal cancellation, Git source selection, exclusion policy or real-adapter normalization of prepared scope                                                                                            |
| `test/runner-directory-recovery.slow.test.js`                                                      | Owned publication retires the recorded process and preserves arriving roots. Competing leases, process-only recovery and Claude and Codex custody preserve effect and replay boundaries; contradictory Claude mount evidence retains bytes, record and leases.                                                                                                                                                                                            | Directory publication, overlapping or legacy lease ownership, process-only recovery, referenced Claude storage or its mount evidence, or Codex scratch clearance and live status                                                      |
| `test/runner-directory-lifecycle.slow.test.js`                                                     | Interrupted output work resumes with frozen selection and configuration. Canonical leases block resume until released, and pauses resume or cancel without Git. Cached writable readiness refuses a replacement file before dispatch and preserves saved bindings and bytes. Clarification drift preserves the transcript, run and edit authorization. Task roots freeze undeclared content; new runs bind current provider policy.                       | Directory reconstruction, canonical lease contention, stop/resume or cancellation, paused cached writable readiness, clarification submission drift, coincident or ancestor task roots, or foreground provider-policy binding         |
| `test/runner-directory-custody.slow.test.js`                                                       | Cross-owner recovery retires recorded processes and resources before drift blocks; same-Runner trusted cleanup retains allocations and both leases across control or configuration drift; a cold Codex allocation intent holds its run and excludes foreign work                                                                                                                                                                                          | Directory drift retirement, trusted-validation allocation cleanup or lease retention, or Codex allocation intent and its storage custody projection                                                                                   |
| `test/runner-volatile-absence.slow.test.js`                                                        | Certified prior-boot storage clears on ordinary directory and Git resumes without legacy recovery, sampling and replaying bound controls that include external Git metadata, and saved work continues once. Present or ineligible allocations reach the legacy cleanup owner, an unavailable Git control route retains the allocation, and racing operator stops keep that cleanup                                                                        | Run `npm run test:slow -- test/runner-volatile-absence.slow.test.js` for volatile-absence resume, control sampling or legacy recovery routing, or its [shared fixtures](#shared-fixture-selection)                                    |
| `test/runner-init.slow.test.js`                                                                    | Both placements complete with selector projections and repeatable guidance; terminal adapter failures keep exact bindings and one CLI/MCP diagnosis; dispositions and settlement keep precedence; reconstruction settles or pauses without reforking                                                                                                                                                                                                      | Cases in this file, Init placement completion, terminal provider or adapter failure handling, disposition precedence, terminal settlement and retirement, or proposal/terminal reconstruction                                         |
| `test/runner-init-setup.slow.test.js`                                                              | Setup reuses or releases its enclosing-worktree and infrastructure leases, keeps invalid-content and terminal-feedback diagnoses, merges guidance atomically, repairs procedures and reconciles root-resume ignore and prerequisite receipts without adopting edits                                                                                                                                                                                       | Cases in this file, setup content validation, setup or infrastructure lease reuse and release, guidance publication or merge, terminal-feedback repair, or root-resume prerequisite and ignore reconciliation                         |
| `test/runner-init-clarification.slow.test.js`                                                      | Init questions and decisions survive interrupted publication, blockers project through CLI and MCP, selector provenance and transcript bounds hold, and legacy response, no-op and append receipts migrate on the same journaled action                                                                                                                                                                                                                   | Cases in this file, Init clarification questions or decisions, selector provenance, transcript bounds or drift, post-submission inspection failures or stops, or legacy response and append receipt migration                         |
| `test/runner-init-recovery.slow.test.js`                                                           | Early inspection and read rejections pause before provider or publication effects, later ones keep verified receipts and block further effects, stops settle reserved turns and clarification windows, and ownerless and launch recovery restore only unused source forks                                                                                                                                                                                 | Cases in this file, Init inspection-failure diagnosis, operator stop settlement, ownerless or launch recovery including source-fork restoration, or pre-provider and preparation read rejection                                       |
| `test/state/operator-stops.slow.test.js`                                                           | State journals preserve bounded replay, stop publication, leases, ownership transfer, process identity, and races; large retained results survive capacity migration, interrupted segment rotation, and sealed-history rejection                                                                                                                                                                                                                          | State actions or journals, publication boundaries, leases, process identity, worktree ownership transfer, or stop concurrency                                                                                                         |
| `test/state/journal-checkpoints.slow.test.js`                                                      | One-shot overflow retry and raced consumed-prefix extension share one history and prove exact pages, tails, cursors and read-only bytes. Separate overflow cases prove unread ranges, unavailable evidence and atomic progress. Monitored warm/oversized registration retains volume and hashing checks alongside overflow custody reconciliation and the stop-disposition prefix proof                                                                   | Journal overflow certification, publication interruption or progress publication; preparation custody registration, reconciliation or stop-disposition proof; or their shared fixtures                                                |
| `test/state/preservation.slow.test.js`                                                             | Real checked replacements, interrupted restoration, cold migration and journal replay preserve saved work and refuse unsafe effects                                                                                                                                                                                                                                                                                                                       | Preservation effects, interrupted record publication, storage or Git-control substitution, or durable restoration recovery                                                                                                            |
| `test/state/preservation-volume.slow.test.js`                                                      | Real restoration preserves logarithmic checkpoint bounds, exact per-record reads and writes, metadata bounds, record immutability, and restored bytes across the 2/4/8/16-path matrix                                                                                                                                                                                                                                                                     | Restoration record layout, checkpoint dependencies, or record I/O bounds                                                                                                                                                              |
| `pipelines/plan-execution/test/bootstrap-capacity.slow.test.js`                                    | Both roles submit the same 256 commands and paths with the maximum Unicode Worker summary and reach implementation after deduplication and the frozen guidance fit check. A disjoint 512 inventory adds frozen guidance by one Reviewer correction, rejects a finalization amendment at 513 catalog commands and reaches `DONE` with verified finalization bound to the guidance fingerprint                                                              | Plan-execution bootstrap or catalog capacity, the summary bound, inventory deduplication, frozen guidance derivation, or finalization amendment limits                                                                                |
| `pipelines/plan-execution/test/commit-effects.slow.test.js`                                        | Real per-step commits, interrupted adapter results, configuration drift after verification, staged executor failure, unauthorized history and remote mutations, forbidden-trailer HEAD preservation across resume, and staged partial-turn reconstruction to `DONE`                                                                                                                                                                                       | Plan-execution native commit effects, consumed-authorization recovery, Git-control mutation detection during a turn, or interrupted writable-turn reconstruction with staged content                                                  |
| `pipelines/plan-execution/test/correction-recovery.slow.test.js`                                   | Finalization correction is reconstructed read-only after process loss before the first and during the second correction. Corrected terminal confirmation persists its product decision with the settled correction, and a withdrawn rejected validation finding restarts review and finalization. Independent and combined runs recover inventory order while Runner executes after each Worker return                                                    | Finalization or terminal-confirmation correction persistence, interruption reconstruction, product-decision routing, withdrawn validation findings, or independent or combined inventory-order recovery                               |
| `pipelines/plan-execution/test/historical-recovery.slow.test.js`                                   | Combined primary history survives containment and reconstruction. Summary-only, FINALIZE-only and accepted FIX disclosures reach later and reconstructed requests in every mode without check credit. Terminal evidence survives rejection, repair and later steps through two staged acknowledgement losses; validation migration and trusted placeholder receipt replacement keep it. Policy-stop and blocked-only rows complete the fast matrix        | Plan-execution work-report retention, disclosure carry-over, terminal validation evidence, validation-migration history, trusted placeholder replacement, policy-stop precedence, or blocked-only retries                             |
| `pipelines/plan-execution/test/legacy-confirmation-recovery.slow.test.js`                          | Journal-proven legacy confirmation reconciles one real commit through rejection, crash, and lease cases                                                                                                                                                                                                                                                                                                                                                   | Plan-execution legacy confirmation eligibility or proof, journal publication boundaries, verified commit recovery, or execution leases                                                                                                |
| `pipelines/plan-execution/test/legacy-migrations.slow.test.js`                                     | Authentic persisted migration history carries legacy confirmation proof into the current contract; a real-Git consumed legacy commit settles before step-2 evidence; cold 31/47 and pending-clarification migrations keep terminal overrides                                                                                                                                                                                                              | Persisted plan-execution migration composition involving confirmation proof, inventories, implementation evidence, consumed legacy commit settlement, historical events, or terminal finding-override dispositions                    |
| `pipelines/plan-execution/test/replacement-assessment.slow.test.js`                                | Cold strict-store replay settles the same pending checkpoint and binding once. An invalid result pauses with the reservation byte-equal and no rejected payload. A saved overflow continues unsplit with its receipt intact and no invocation or publication. Progress withholds the reason and lists no proposed replacements.                                                                                                                           | Pending size assessment reservations, cold continuation, invalid-output pauses or decision settlement                                                                                                                                 |
| `pipelines/plan-execution/test/replacement-findings.slow.test.js`                                  | Append and cold replay retain returning findings at capacity, accept full-batch grants, and reject forged dispositions. Same-ID grants verify commits without renewal. Legacy migration preserves exact grants, recorded dispositions, and saved terminal review. An exhausted terminal evidence override migrates and refuses missing evidence.                                                                                                          | Historical finding dispositions, bounded working decisions, retained override replay, legacy finding migration, terminal evidence overrides, or consumed-commit recovery with retained receipts                                       |
| `pipelines/plan-execution/test/replacement-finding-flows.slow.test.js`                             | Versioned decisions survive replacement execution, interrupted compatibility and strict reload without sibling activation. Full batches keep spent rounds when deferred disputes return UPHOLD or WITHDRAW. Same-ID findings need their own override after an answer, and evidence rejections and unchanged repairs keep exact candidate overrides. Mixed fix/dispute payloads survive 32 overrides and interrupted independent/combined reconstruction.  | Replacement finding decision carry-over, deferred dispute settlement, same-ID or evidence overrides, or mixed fix/dispute reconstruction                                                                                              |
| `pipelines/plan-execution/test/replacement-answers.slow.test.js`                                   | Compatible answers in all modes keep exact read-only turns and rebind validation; lost append receipts recover once, archival drift keeps inventories and correction-grown splits keep spent corrections. Cancellation survives cold replay at compatibility, implementation and repair checkpoints; old envelopes replay, forged pause versions fail closed, sibling disputes resume, repair counts migrate and amended siblings refresh evidence.       | Replacement answer rebinding, append recovery, archival drift, correction-grown answers, cancellation, pause version checks, sibling-dispute or repair-count recovery, amended-sibling answers, or replay around compatibility        |
| `pipelines/plan-execution/test/replacement-repair.slow.test.js`                                    | Legacy IMPLEMENT and exhausted REVIEW pauses survive stop, migration and cold replay. Forged bindings and version floors fail closed without durable writes. A grant retries only the read-only proposal with spent allowances intact and no commit effects.                                                                                                                                                                                              | Replacement repair pause binding, version floors, legacy migration or recovery                                                                                                                                                        |
| `pipelines/plan-execution/test/replacement-restoration.slow.test.js`                               | Injected preservation and commit effects keep one restore intent and candidate bytes across admission stops, replay nothing after ordered interruptions, bind validation at ready, keep the prior binding on a receipt, fingerprint or snapshot failure, and keep the receipt through stops and guidance pauses, renewing no corrections. Real storage and Git effects stay in `test/state/preservation*.slow.test.js` and `commit-effects.slow.test.js`. | Replacement restore admission, interrupted restoration or commit recovery, validation rebinding at ready, finalization guidance drift after restoration, or correction accounting across restoration                                  |
| `pipelines/plan-execution/test/stagnation-recovery.slow.test.js`                                   | Injected stagnation arbitration keeps a mixed dispute through rework, terminal reconsideration inside confirmation, rework across a fix-budget wait and resume, a recurring-stagnation pause with its correction diagnostics, a rejected explicit retry, malformed envelopes, non-output and field diagnostics and first-call or correction-time provider failures. The real-store retry stays in `test/runner-stagnation-effects.slow.test.js`.          | Stagnation arbitration routing, rework, budget waits, recurrence, retry rejection or stagnation output-failure handling                                                                                                               |
| `pipelines/plan-execution/test/trusted-delegation-recovery.slow.test.js`                           | Injected independent IMPLEMENT and RESOLVE_FINDINGS and lazy IMPLEMENT, CHECK_AND_FIX and RESOLVE_FINDINGS stop blocked or interrupted, plus partial blocked resolution, keeping exact delegated command bytes in normal and recovery prompts and FINALIZE-only injected calls. Partial repair bytes are checked at the pause; resume checks completion, the frozen snapshot and call accounting. No real trusted command runs.                           | Delegated-command prompts or trusted delegation across blocked or interrupted writable recovery                                                                                                                                       |
| `pipelines/plan-execution/test/writable-result-recovery.slow.test.js`                              | Injected product decisions survive five IMPLEMENT and RESOLVE_FINDINGS publication faults with exact receipt and transcript and no writable replay; consumed read-only restatement survives output exhaustion; four interruption boundaries neither replay a writable turn nor renew accounting; lost session publication keeps the retired checkpoint.                                                                                                   | Writable-result publication, interruption recovery, product-decision settlement or restatement output exhaustion                                                                                                                      |
| `pipelines/polishing/test/handoff-recovery.slow.test.js`                                           | Native staging binds repaired and formatted content to unchanged HEAD, preserves index bytes on refusal, and prioritizes ref drift. With hooks configured, recovery verifies complete effects, revalidates untouched effects, and rejects partial effects without repair. Lazy terminal confirmation refuses repository mutation and handoff                                                                                                              | Native staging/whitespace, task-input/hidden-candidate guards, ref/index drift, hook isolation, legacy handoff migration, effect settlement, pre-add validation/guidance drift or lazy terminal-confirmation mutation/handoff refusal |
| `pipelines/polishing/test/historical-validation-recovery.slow.test.js`                             | Reopened run stores keep the published record after acknowledgement or publication loss. An independent published policy stop gets no retry or replacement failure. Combined blocked, FINALIZE-only, FIX and terminal disclosures reach later prompts without check credit; combined `workReports` survive reload, Runner receipt replacement keeps the history, and version-21 migration initializes missing reports as empty                            | Historical work-report retention, policy-stop publication, primary-history migration, or trusted placeholder evidence across a reopened run store                                                                                     |
| `pipelines/polishing/test/recovery-effects.slow.test.js`                                           | Reopened runs preserve redacted terminal diagnostics without acceptance, recover safe partial edits under a reacquired lease, reject index or control drift, and avoid duplicate correction charges and writable dispatch                                                                                                                                                                                                                                 | Persisted polishing `FINALIZE` diagnostics, owner-loss recovery, read-only or interrupted writable-turn index or control guards, or durable correction replay                                                                         |
| `pipelines/polishing/test/resolution-recovery.slow.test.js`                                        | Reopened runs keep unstarted repair authority or recover consumed authority read-only with one fix charge after lost acknowledgements, retry a blocked restatement once, and replay common version 27 backoff and watchdog journals                                                                                                                                                                                                                       | Finding-resolution repair authorization or publication acknowledgements, blocked restatement cold reload or retry, or version-27 restatement backoff or watchdog journal replay                                                       |

### Shared fixture selection

A change to one of these shared fixtures selects its slow consumers as one
invocation. A suite's own row still applies to changes in its contract, and the
complete slow tier discovers every listed suite.

- `test/agents/codex-fixture.js`:
  `npm run test:slow -- test/agents/codex-directory-lifecycle.slow.test.js test/agents/codex-windows.slow.test.js`
- `test/agents/codex-windows-fixture.js`:
  `npm run test:slow -- test/agents/codex-windows.slow.test.js`
- `test/support/runner-availability.js`:
  `npm run test:slow -- test/runner-catalog-journal.slow.test.js test/runner-availability.slow.test.js`
- `test/support/runner-directory.js`:
  `npm run test:slow -- test/runner-directory-recovery.slow.test.js test/runner-directory-lifecycle.slow.test.js test/runner-directory-custody.slow.test.js test/runner-volatile-absence.slow.test.js`
- `test/support/availability.js`:
  `npm run test:slow -- pipelines/polishing/test/resolution-recovery.slow.test.js test/integration/availability-stop-restatement.slow.test.js test/integration/availability-workflows.slow.test.js test/runner-audit-recovery.slow.test.js test/runner-custom-execution-recovery.slow.test.js test/runner-effects.slow.test.js test/runner-operator-stops.slow.test.js test/runner-stagnation-effects.slow.test.js test/runner-audit.slow.test.js`
- `test/support/authentication.js`:
  `npm run test:slow -- test/runner-orchestration.slow.test.js test/runner-audit.slow.test.js`
- `test/support/inactivity.js`, also re-exported as `attachInactivity` by
  `test/support/index.js`:
  `npm run test:slow -- test/integration/availability-workflows.slow.test.js test/runner-audit.slow.test.js`
- `test/support/model-catalog.js`:
  `npm run test:slow -- pipelines/polishing/test/polish-report-restatement.slow.test.js test/integration/availability-cold-recovery.slow.test.js test/integration/availability-stop-restatement.slow.test.js test/integration/availability-workflows.slow.test.js test/runner-catalog-journal.slow.test.js test/runner-custom-execution.slow.test.js test/runner-effects.slow.test.js test/runner-operator-stops.slow.test.js test/runner-orchestration.slow.test.js test/runner-stagnation-effects.slow.test.js test/runner-availability.slow.test.js test/runner-audit.slow.test.js`
- `test/support/output-exhaustion.js`, used directly and, through
  `replacement-workflow.js`, `replacement-answer-checkpoints.js` and
  `replacement-finding-checkpoints.js` in `pipelines/plan-execution/test/support/`,
  by the replacement suites:
  `npm run test:slow -- pipelines/plan-execution/test/replacement-answers.slow.test.js pipelines/plan-execution/test/replacement-assessment.slow.test.js pipelines/plan-execution/test/replacement-finding-flows.slow.test.js pipelines/plan-execution/test/replacement-findings.slow.test.js pipelines/plan-execution/test/replacement-repair.slow.test.js pipelines/plan-execution/test/replacement-restoration.slow.test.js pipelines/plan-execution/test/writable-result-recovery.slow.test.js test/runner-audit-recovery.slow.test.js test/runner-effects.slow.test.js test/runner-orchestration.slow.test.js test/runner-availability.slow.test.js test/runner-audit.slow.test.js`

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
that change the many-segment overflow retry or raced extension, other slow
overflow or interrupted-publication cases, preparation custody cases, or
`test/state/preparation-custody-support.js`. The fast retained-page retry and
warm/cold consumed-prefix cases remain in `test/state/journal-checkpoints.test.js`.
A change to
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

A step that changes public custom selection, directory role probing, custom
orchestration, settlement, or candidate-review correction diagnostics and
recovery selects both slow files as the single vector
`npm run test:slow -- test/runner-custom-execution.slow.test.js test/runner-custom-execution-acceptance.slow.test.js`.
Other custom execution changes keep their existing selection. The complete slow
tier discovers both files, and neither replaces another separately selected check.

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

## Authoring review transport retry

The ordinary gate is `npm run check` followed by `git diff --check HEAD`.
The authorized commit boundary runs `git diff --cached --check`. The minimum
affected slow batch covers Git-backed CLI retry and drift, MCP projection,
shared orchestration and stops, reader skew, and package compatibility metadata.

```bash
npm run test:slow -- test/runner-authoring.slow.test.js test/integration/cli-workflows.slow.test.js test/runner-orchestration.slow.test.js test/runner-operator-stops.slow.test.js test/state/operator-stops.slow.test.js test/state/codex-reader-barrier.slow.test.js test/release-pack.slow.test.js
```

These fixtures use model-free providers. Release acceptance retains the full
slow tier and exact-candidate checks.

## Polishing review transport retry

Use the [Polishing-owned slow regression](../../pipelines/polishing/docs/testing.md)
for changes to candidate Reviewer transport eligibility, settlement or
reconstruction. For changes to the compatibility fence, run
`npm run test:slow -- test/state/codex-reader-barrier.slow.test.js`. It
checks both a current and a lagging snapshot with the version-28 reader.
Keep the ordinary and staged gates at their assigned checkpoints.
