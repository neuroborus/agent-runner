# State and Journal Coverage

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

## Workspace preparation

Fast `test/state/workspace-preparation.test.js` owns bounded pending admission,
frozen declarations/inputs/identities, complete binding publication, interrupted
capture and write-ahead recovery, replacement ownership, stale capture rejection,
and concurrent pause/cancel settlement. Cold recovery rejects discarded
absent-input evidence and missing parent bindings for absent nested inputs;
replacement of a retained input parent blocks recapture. It uses isolated ordinary directories,
controlled callbacks and process identities with real journal/lease publication;
no providers, sleeps or host process census. Legacy version-24 migration retains
completed bindings without manufacturing preparation. Common-envelope changes
also retain state persistence/operator-stop, affected orchestration and legacy
migration slow coverage and release-pack validation; these focused fixtures do
not replace those gates or prove pipeline activation.

The same state suite owns one-time Git membership publication before capture,
malformed-selection rejection, lost publication recovery without reselection and
journal substitution rejection. The optional selection uses common envelope 26;
compatibility changes also require the release-pack slow check.

The state preparation suite also owns leased pipeline-migration rebinding of
the admission state fingerprint across cold reload. It preserves all source,
input, policy, role and accounting declarations and rejects attempted changes,
including workflow advancement or rebinding without increasing the version.
The legacy pending-audit case in `test/runner-audit-recovery.slow.test.js`
exercises a common-envelope version-25, audit version-6 run through the current
audit migrations, including the nullable recovery defaults, before capture.
These focused cases retain the complete slow release gate for persisted/lifecycle
changes.

## Unfinished-work preservation

The fast state `preservation.test.js` suite owns unfinished-work capture and
checked restoration through the public state/Git boundaries. Isolated
repositories cover binary/link/mode/deletion round trips, mixed-index
preservation, and operator-stop reconciliation. A changed target is refused
with unchanged workspace bytes and saved work. The original authority settles
the intent and replays its receipt without another workspace write or record
publication. The late-control case changes the fixture index at
`path-prepared` and verifies refusal before replacement, with unfinished
workspace bytes and verified saved work intact. The focused
`assertPreservationContinuity` case covers runner-only publication of one record
per journal transition and rejects unrelated state changes in the same
transition.

`test/state/preservation.slow.test.js` covers real parent permissions and
checked file/directory and symlink/directory replacements in both directions,
including empty replacement directories. It covers interrupted capture and
restoration, cancellation retention, future work after a child commit,
storage and Git-control substitution, destination edits during final blob
reads and cold version-22 migration without invented authority. Capture-record
substitution during prepared-file publication is rejected before replacement.
Recovery cases include interrupted parent sync after replacement or deletion,
temporary creation before identity publication and interrupted writes after
identity publication, with content and inode substitution rejection. Parent
creation is covered before and after durable identity publication, including a
failed blob read before temporary preparation. The public-store resume test
counts eight real journal appends for a fresh, uninterrupted two-file
`after` restore, excluding setup, interruption and replay.

`test/state/preservation-volume.slow.test.js` owns the volume matrix. It shares
one 16-source capture and uses real Git restoration and durable record I/O
with in-memory publication. For N of 2, 4, 8 and 16 it
proves `3N + 2` publication calls, operation data stored only in the intent,
logarithmic checkpoint and batch bounds, exact per-record bytes read and
written, aggregate byte and metadata bounds, earlier-record immutability and
restored workspace bytes. Run
`npm run test:slow -- test/state/preservation-volume.slow.test.js` for changes
to restoration record layout, checkpoint dependencies, or record I/O bounds.
For changes spanning durable recovery and record volume, select both with
`npm run test:slow -- test/state/preservation.slow.test.js test/state/preservation-volume.slow.test.js`.

The real RunStore also checks a same-byte rewrite of a newly published
checkpoint after the journal append and before state replacement. The live
restore stops before further writes, and a cold reopen recovers by the
journaled hash. Journaled batch settlement and completion receipt replay also
use the real RunStore. Receipt replay rejects substitution during the linked
intent read and returns the original result without reapplying effects.

The injected publication harness keeps real Git and record I/O for rewrites
of a predecessor, a just-published receipt and a receipt at the `restored`
boundary, and for intent, head and batch substitutions. It verifies that
pending effects stop and recovery succeeds. Five prepared-storage substitution
cases use distinct saved paths from one capture and verify rejection before
replacement and successful retry after reopening the store. Other restoration
coverage includes intent-only deletion recovery, refused and changed candidate
publications, a changed missing-parent checkpoint rejected before parent
creation, legacy v1 recovery, intent pin checks on both sides of publication,
retention of a refused batch, and malformed checkpoint rejection.

`repository-safety.test.js` covers the pure `assertGitSnapshot` validator. The slow
`runner-orchestration.slow.test.js` suite covers public Runner resume with
unsettled and settled version-22 preparation custody before envelope migration
and pending-stop settlement, without new agent or check work.
Preserved replacement execution consumes these primitives only after reviewed
revision acceptance and complete capability discovery. Common envelope/journal
changes also require the affected durable state, effect,
stop, migration and MCP workflow suites in the [slow coverage inventory](slow-gates.md); focused probes do not
replace those gates.

The fast state `journal-checkpoints.test.js` suite owns namespace certification:
real repeated choosing/ready claims during controlled directory observations
must preserve unchanged-prefix reuse, while cold reads validate every event.
It counts durable event decoding rather than timing or optimistic read attempts.
Controlled segment publication during suffix validation proves that recognized
namespace changes require canonical proof or rejection. Existing adjacent cases
retain segmented growth, replacement, restored-mtime tamper, cache eviction,
partial-tail recovery, publication interruption and complete projection coverage.
Journal changes also require the state/operator-stop and legacy-confirmation
slow coverage, plus the affected MCP workflow and control-plane composition
in the [slow coverage inventory](slow-gates.md); focused namespace fixtures do not replace those durable gates.
The same fast suite drives production projection collection in memory at the
1,024-record and 1 MiB UTF-8 byte limits, separately and in one mixed activity
sequence. It checks the cursor immediately before eviction and the exact
retained activities and last evicted revision after each crossing. Its real
store cases retain checkpoint entry and combined-byte eviction. Historical
tampering with snapshot rollback, partial tails, and legacy/redaction
equivalence retain their original-prefix checks. The dedicated entry-retention
case checks zero decodes for the most recent run and a canonical decode for the
evicted run. A controlled historical edit during lagging-snapshot matching
also proves that canonical validation cannot replace the original publication
certificate. A one-shot file-handle hook awaits a real lease-owner transition
after a drain's stream opens. The fast retained-page case returns the exact two
records and cursor.
The slow overflow counterpart also verifies the exact tail. The real MCP wait
and Runner status path exercises two publications in successive drains
for a new warm wait and a held wait with cold activity proof, preserving the
watcher wake in the held case. Separate cold full-scan and recertification waits
prove exact revision progress and reach `WAITING_FOR_USER` without timing out.
The recertification case also verifies exact MCP activity revisions and cursor
and cold CLI status.
Three raced drains require one more certified extension before returning typed
retryable exhaustion. A same-length restored-mtime prefix edit beside a real
publication still rejects, including during the third drain after a nested
reader caches the edited history. Unavailable proof during that continuation
also rejects. The fast MCP control-plane suite checks the typed structured tool
error for both observation tools, without automatic retries or code-based
classification of an unproved failure. A negative table proves that
runtime version skew, malformed state, a hard-linked state file and injected
`EIO` and `TypeError` failures found by the extension propagate instead of the
original read error. The two injected faults share one leased writer and each
asserts the original error object's identity. The fast post-open overflow
hard-link case proves unavailable evidence.

## Journal certification and observation

`test/state/operator-stops.slow.test.js` owns the complete three-row
`bounded public projections preserve overflowed history, gaps, segments, and exact progress`
case and `checkpoint byte overflow falls back to complete validation`.
These real-store cases retain warm, cold and evicted replay, exact certified
pages and cursors, complete progress, segment rollover and partial tails,
concurrent publication, and complete-prefix decode and normalization counts.
The same slow suite's bounded-heap case also covers overflowed projections,
complete progress, old cursors and repeated transitions across segments.
It also owns the large retained-result case that crosses capacity migration,
interrupted segment rotation and sealed-history rejection, while fast
`test/state/persistence.test.js` keeps durable validation, replay, projection
and migration coverage.
See the [focused state slow check](slow-gates.md#state-journal-replay) for
applicability.

`test/state/journal-checkpoints.slow.test.js` owns the many-segment real-store
cases for monitored oversized registration, missing evidence before/during/after
streaming, and repeated real control claims during overflow reads. Its one-shot
retry and raced capture, recertification and extension share a seeded overflow
history with a fresh observer per schedule. Each asserts its publication count,
the exact early page and cursor, the schedule-local tail and cursor, and
unchanged canonical bytes after the last owner publication. Separate early-limit
cases prove unread ranges. Atomic progress and callback failure, and
interrupted publication that clears callback-populated projections before
recovery, retain their exact decode and normalization counts and their
original-prefix checks.

Retirement settlement coverage checks the patch allowlist, stop and custody
error order, active-turn matching, validation before append, and unchanged
unpatched retirement. Envelope 28 replay and leased migration preserve saved
audit pauses. Forward-version audit status, stop requests and cold resume
refuse before any state or event write.

Full-scan certification cases retain consumed-byte capture evidence when a
lease-owner publication follows the actual read, and when append or a small
legal rotation follows decoding during semantic validation. The fast cold
single-append case checks the two-record page and its exact cursor, while
dedicated retention and slow oversized replay cases exercise unretained
checkpoints.
Both certified and full-scan starts retain the three-drain exhaustion bound.
Additional controlled owner publications during capture, canonical recertification
and extension exercise the fast warm and cold consumed-prefix cases and the
slow overflow schedule. Exact activities and cursors bind the raced extension
to its certified endpoint even when canonical state is already later. Repeated
raced extensions exhaust the existing bound only after that proof. Observations
leave all canonical journal, state and progress bytes unchanged. Original-prefix
and newly consumed extension edits, file controls, hard links, namespace gaps
and a newly sealed incomplete tail remain strict rejections. The real MCP
activity/wait, Runner and cold CLI status consumers share these fixtures without
sleeps, polling or providers.
Custody-inspection hooks publish a complete reservation after a proved extension
capture. Fast cases cover initial capture, warm reuse, cold settlement and a
fresh cold observer that reloads to a live reservation. The slow overflow page
must still drain its unread prefix. Exact pages and cursors remain paired, and
canonical journal, state, progress and custody bytes stay unchanged after owner
publication. Repeated reservation/settlement preserves the three-drain
bound, and another reservation at the once-only reload is refused. Distinct
orphan and rolled-back custody survive unrelated advancement; edits to original
or newly consumed bytes, changed controls and an unsafe hard link cannot obtain
a replacement proof.
Shared MCP activity and new/held waits consume the repaired schedule through real
Runner/store calls, with exact progress consumption and a controlled client
deadline rather than a fabricated terminal run.
Activity edits with restored mtime at equal and advanced endpoints,
file/directory replacement, namespace gaps and changed file controls cannot be
certified by a later valid scan. Recovery and append reject a captured endpoint
superseded by publication without changing canonical bytes. These callback-controlled cases establish
the repaired contract, not the unavailable historical stack. The affected
state/operator-stop, Runner operator-stop, legacy confirmation/migration,
MCP control-plane, CLI/MCP workflow, orchestration, effect-recovery and
release-pack slow checks remain required at finalization.

The fast state `recovery-failures.test.js` suite owns the public state boundary
for pre-lease and pre-readiness diagnostic publication, interrupted publication,
exact dispatch/child correlation, immutable retries, absent historical causes and
redaction. It does not establish detached launcher or CLI/MCP projection behavior.
The fast MCP control-plane suite owns exit/signal forwarding and structured,
redacted tool-error projection, including unavailable causes and failed journal
inspection after child exit or control-plane replacement. Retry regressions cover
both resume lease checks and stop status/ownership checks before dispatch,
retaining correlated causes without receipt completion or a replacement child.
The fast state safety suite covers exact context-derived action reads without
mutation or weakened tool/argument matching. The CLI suite
owns safe explanations at execution-lease and state-recovery failures. The slow
MCP control-plane suite composes the real launcher, IPC admission, CLI diagnostic
publication, restart with unknown exit facts, ownership exclusion and identical-key
receipt recovery. It retains the existing STDIO protocol-cleanliness coverage.

## Writable native loss

Fast state observation and persistence tests cover exact turn/attempt binding,
status and access restrictions, legacy absence, envelope-29 rejection of the
new field, immutable private evidence and writes during a pending stop. They
verify that guarded retirement validates the carried proof before append and
records it with `FAILED`, and that the 29→30 migration preserves the saved
audit snapshot-race pause. Forward skew refuses status, stop and resume before
writing state.

The fast `writable-loss-migration.test.js` fixtures append a registered
execution migration under lease and replay it over a lagging snapshot with
either a pending scratch proof or a recorded attempt proof. Pure comparisons
reject process and resource substitution during an identity migration. An
altered inventory leaves even an incomplete journal tail untouched. The slow
`codex-reader-barrier.slow.test.js` suite checks both the envelope-31 reader and
the base reader that understands the target tuple. At current and lagging
snapshot positions, both readers refuse load, stop, and resume while preserving
state, journal, progress, and directory membership. The version-12 authoring
reader also refuses a replay containing the state-13 scoped App Server events.
Both current and lagging snapshot positions hit the same-envelope fence before
load, stop or resume can change state, journal or progress bytes.

## Explicit-model catalog recovery

Fast regressions cover journal recovery between resume acceptance and turn
start. Admission and replay reject a turn that bypasses resume acceptance or
supplies a mismatched checkpoint, phase or reservation, including an authoring
draft or revision budget or an init revision budget.
Slow `test/runner-catalog-journal.slow.test.js` owns the disk-backed journal
matrix whose admission and replay reject a replaced candidate-review step,
correction scope or infrastructure scope, changed candidate-review fix
accounting, COMMIT step, or audit pass or budget, and whose turn-start admission
rejects a substituted COMMIT authorization (run
`npm run test:slow -- test/runner-catalog-journal.slow.test.js`). Its journal
rejects a COMMIT catalog pause backed only by a model receipt or an unproven
authorization and preserves verified retirement through operator-stop settlement.
The fast journal regressions reject an initial IMPLEMENT pause without
verified retirement of its active invocation or with a changed baseline.
Admission and replay also reject changes to frozen input hashes, the
candidate, or spent fix rounds on initial `CHECK_AND_FIX` pause publication.
The journal rejects replacement of the saved candidate-review infrastructure
scope in a later review pause. Admission and replay also reject replacing the saved candidate,
correction or spent fix budget during a `CHECK_AND_FIX` catalog retry in either
coding pipeline or a polishing `POLISH` catalog retry.
State persistence covers rejecting receipts without a completed attempt for the
current invocation at admission and replay. Execution clarification tests
cover recovery of a pending append from versions 43 and 45 and rejection of
invalid original proof or a changed append intent. The slow catalog journal
owner also rejects a redirected resume or a changed validation-migration
arbitration checkpoint and preserves a paused COMMIT reservation through migration.
State tests cover a deferred stop recorded before a plan-execution restatement
starts, for both catalog retry admission and atomic availability scheduling.
In both coding pipelines, atomic backoff admission and replay reject a failed
provider attempt at a different checkpoint, and accept a matching failed
attempt at a retained checkpoint. Watchdog regressions reject a mismatched
provider checkpoint in state admission and replay, cold plan-execution
recovery, and polishing stop settlement. State replay also rejects a writable
reservation substituted before the labeled read-only turn starts.
[Runner coverage](runner.md#explicit-model-catalog-recovery) owns the composed
pipeline and slow-suite regressions.

## Preparation custody

Fast preparation custody regressions in `test/state/journal-checkpoints.test.js`
use minimal durable history for the monitored service/executor/supervisor path.
Cold registration reacquires the lease and checks zero historical reads,
normalizations and publications during registration. The fast cases retain
nullable execution and polishing targets, delayed stop observation, queued
publication, deadlines and cancellation, including supervisor exit before
attachment's first identity check. Both compact admission race orders remain.
Competing interrupted stop acceptance preserves the log, denies attachment and
lease release, and settles successfully. Failed retirement preserves the exact
partial bytes and custody before the replacement race. Replacement and tail
completion each refuse the raced repair and settle the exact endpoint on retry.
Distinct cold interruption endpoints and orphan custody after canonical rollback
remain covered. Existing journal tamper/rollback/rotation, full result and
process-custody proofs remain required. Runner orchestration covers preparation
retirement and canonical settlement in both pipelines before pending-stop
completion after owner replacement. The warm and oversized monitored rows
retain journal volume and hashing proofs in `test/state/journal-checkpoints.slow.test.js`,
alongside the overflow custody-activity row and the stop-disposition prefix proof
beside other live reservations. These cases share
`test/state/preparation-custody-support.js` with the fast suite. This lifecycle
affects every slow-suite row in the [slow coverage inventory](slow-gates.md),
plus the complete slow release gate. The operator's post-install saved-case
acceptance remains separate.

## Observation publication

Read the [current contract](#state-and-journal-coverage).

## Recovery diagnostics

Read the [current contract](#state-and-journal-coverage).

## Action-read safety

Read the [current contract](#state-and-journal-coverage).

## Windows private state preflight, fixture and receipt

The fast state safety suite proves private-storage cleanup precedence through
injected cleanups and an in-memory driver whose paths are absent from the
ordinary filesystem. The read and preparation cases bind no scope; the
publication case binds one to the driver. A simulated lost host keeps the
original failure and cause through preparation, held-record and self-opened
stable-read closes, and through the discard after a parent flush lost during
atomic or exclusive publication. Stable and held reads bind names only through
the driver's handles. The runtime admission suite proves reserved publication
and the managed runtime action store on the same kind of driver: binding,
size and schema refusals before preparation, the exact pin, sync and flush
order, pre-effect binding and record refusals, single-pin rollback after a
durable predecessor, no-effect and uncertain reservation outcomes,
successor-stage retention, retirement phases, and caller identity and
handle precedence in the managed store. It also drives the managed runtime
projection protocol with an in-memory projection, as described in
[runtime admission](runtime.md#runtime-admission). The fast cases in
`test/state/ordinary-actions.test.js` cover independently rebound scopes,
effect-free preflight and reads, exact identity refusals, settlement and
receipt replay, lease cleanup precedence, interrupted publication and
custody recovery, and the busy release behind its own lost claim while other
blockers keep the bounded wait, on the in-memory driver. Fast
`test/platform/windows-state-storage.test.js` drives the Windows adapter over
a fake state host. A deep explicit root binds across contiguous identity
slices whose vector exceeds the production frame limit, and a final-slice
mismatch refuses with no create or flush. Malformed slices refuse, and a
total other than the path depth refuses after one slice. A delete-pending
bound root or ancestor refuses as unsafe, and the persisted decimal binding
values stay exact. Roots outside their base refuse, read-only opens create
nothing, and parent preparation keeps its order. Fast
`test/platform/windows-filesystem.test.js` drives held state observation over
a fake host. It covers strict decoding, chunk bounds and short replies, early
EOF and trailing data, the cap refusal before any read, host refusals, and
retired receipts that disagree across a reread. The fake state host also
drives the startup projection through an oversized reservation, a same-file
terminal mismatch, a busy second reservation probe followed by projection
disappearance with the original parent still held, and disagreement between
the predecessor's retired observation and retired-read receipt. These cases
earn no native Windows credit.

The supervising operator runs this acceptance at the full, verified commit SHA
after the one-step execution reaches `DONE`. For runs that must hold follow-on
steps for acceptance, request a revision-bound `after-current-commit` pause
while the state step is selected and use its verified commit SHA after
settlement.

Use a clean checkout at that SHA, Windows build 26300 on native x64, an NTFS
lab volume and Node 24. Use the same Node and PowerShell settings for every
selection. Record PowerShell and Node versions, architecture and build, the
filesystem, and evidence that the test process runs in the operator's genuine
interactive, unelevated session. Use the existing session and token. No extra
sign-in or provider is needed.

Create an exclusively owned disposable directory on the lab NTFS volume.
Verify its owner and ACL, including that the parent cannot grant another
ordinary account replacement authority. Point `TEMP` and `TMP` in the
test shell at the disposable directory and confirm Node's `os.tmpdir()`
selects it. Keep permanent state, application preferences, the regular profile,
and the operator journal outside the fixture. The tests create their own
state roots beneath it. The lab volume must support local NTFS transactions
under that token. Preserve the shell's original settings.

The twelve literal selectors below define the full acceptance inventory.
Run applicable selections sequentially. Full acceptance requires 32 passes
across the twelve invocations (5, 5, 4, 1, 1, 6, 1, 1, 4, 1, 1, 2) within the
existing case limits, with zero selected skips or cancellations and a zero
exit status for each invocation. The first nine invocations account for the
28 baseline passes.

At the exact successor SHA for the projection and owner witness split, run
only `Windows private state settles an interrupted runtime projection`
and `Windows private state admits and releases a real runtime owner`. Each
must pass once within 240 seconds. At the exact SHA that prepares private
state parents, run the ninth selector and the targeted restricted-token
selector after the block. Each of their cases must pass within 240 seconds.
At the exact SHA that adds held read-only state observation, run only the
tenth selector. At the exact SHA that adds the held startup projection
observer, run only the eleventh selector. Each selected case must pass within
240 seconds.

At the exact SHA that routes ordinary actions through managed custody, run the
twelfth selector first and then the scoped runtime action selector following
the ordinary action witnesses below. For other scoped changes, run the affected
selections at the new SHA.
Credit earlier cases only where their prior outcomes, cleanup, and involved
test and production source still bind. Keep those original receipts at their
own SHAs.

```powershell
node --test --test-reporter=spec --test-name-pattern='^(?:Windows anchors allow the root and descendants|Windows anchors refuse aliases|Windows anchors refuse reparse points without following them|Windows anchors detect a rebound name|Windows anchors retire their handles)$' test/platform/windows-filesystem.test.js
node --test --test-reporter=spec --test-name-pattern='^(?:Windows private state grants exactly one durable execution lease|Windows private state retains unacknowledged lease publication across reopen|Windows private state reclaims abandoned leases and serializes worktree release|Windows private state refuses unsafe root and file bindings|Windows private state protects artifact and directory publication)$' test/state/safety.test.js
node --test --test-reporter=spec --test-name-pattern='^(?:Windows private state refuses buffered registration on journal flush failure|Windows private state refuses live journal and snapshot substitutions|Windows private state replays synced buffered registration after snapshot interruption|Windows private state certifies interrupted configuration refusal)$' test/state/journal-checkpoints.test.js
node --test --test-reporter=spec --test-name-pattern='^Windows private state refuses configuration intent rebinding and editing$' test/state/journal-checkpoints.test.js
node --test --test-reporter=spec --test-name-pattern='^Windows private state reuses certified configuration refusal$' test/state/journal-checkpoints.test.js
node --test --test-reporter=spec --test-name-pattern='^(?:Windows private state settles an interrupted runtime action receipt|Windows private state settles unconfirmed runtime action reservations|Windows private state settles an interrupted runtime projection intent|Windows private state retires a runtime projection reservation after its receipt|Windows private state refuses unproved runtime projections|Windows private state refuses a runtime projection without its reservation)$' test/state/runtime-admission.test.js
node --test --test-reporter=spec --test-name-pattern='^Windows private state settles an interrupted runtime projection$' test/state/runtime-admission.test.js
node --test --test-reporter=spec --test-name-pattern='^Windows private state admits and releases a real runtime owner$' test/state/runtime-admission.test.js
node --test --test-reporter=spec --test-name-pattern='^(?:Windows private state prepares missing parents below the base|Windows private state adopts only a verified root winner|Windows private state refuses lost or substituted parents after binding|Windows private state confirms parent setup before lease effects)$' test/state/safety.test.js
node --test --test-reporter=spec --test-name-pattern='^Windows private state observes a held predecessor across replacement$' test/platform/windows-filesystem.test.js
node --test --test-reporter=spec --test-name-pattern='^Windows startup projection observes replacement and reservations$' test/state/runtime-admission.test.js
node --test --test-reporter=spec --test-name-pattern='^(?:Windows private state settles an interrupted ordinary action receipt|Windows private state settles an interrupted ordinary stop receipt)$' test/state/ordinary-actions.test.js
```

The targeted restricted-token selector reruns one case of the second selector
through the changed reopen path. It does not change the full inventory.

```powershell
node --test --test-reporter=spec --test-name-pattern='^Windows private state refuses unsafe root and file bindings$' test/state/safety.test.js
```

The five anchor cases cover root and descendant access, alias and reparse
refusal, rebound-name detection, and handle retirement. The five lease and
safety cases cover the following native obligations.

- `Windows private state grants exactly one durable execution lease` checks
  contention, marker and lease delete witnesses, wait and owner observations,
  reacquisition with an authorized artifact write, and pinned reconciliation
  and release after interrupted publication.
- `Windows private state retains unacknowledged lease publication across reopen`
  checks that reopening still refuses a claimant and preserves the
  unacknowledged reservation's bytes and identity.
- `Windows private state reclaims abandoned leases and serializes worktree release`
  checks equal-byte lease substitution refusal by identity, restoration and
  successful reclaim, and the mutation ticket held during worktree release.
- `Windows private state refuses unsafe root and file bindings` checks
  restricted-token denial and ordinary reopen, hard links and alternate
  streams, ACLs, case aliases and junctions, root and run rebinding, mutation
  authority pins, and saved-task overlap.
- `Windows private state protects artifact and directory publication` checks
  artifact substitution and tampering, directory flush refusal with no nested
  publication, and held-parent publication with both parent flushes.

The ninth selector covers private state parents below the configured base.
Each case starts from a fresh fixture root.

- `Windows private state prepares missing parents below the base` checks that
  a read-only open neither creates nor flushes. A natively refused parent
  flush after an exclusive parent creation leaves that parent behind. A fresh
  host then flushes its parent before the next parent and the root are
  created, each flushing its held parent. An ancestor grant above the base
  refuses before any creation.
- `Windows private state adopts only a verified root winner` creates a root
  winner between the absent open and the exclusive create. A protected
  account-only winner reaches the parent flush next. An inherited winner
  refuses with no flush and no further state request.
- `Windows private state refuses lost or substituted parents after binding`
  pauses a writable open after its host starts, outside the host's bounds and
  before the store gate, while `readRuntime()` binds the root, then removes
  the root. Both the second read and the released writable open refuse with
  `ERR_UNSAFE_STATE_ROOT` and no effect. Cleanup always releases and settles
  the paused open. The original root
  restored beneath a substituted parent also refuses reads and run creation
  with no effect.
- `Windows private state confirms parent setup before lease effects` checks
  that a missing run is effect-free and that a refused setup flush is the only
  effect of a lease attempt. The retry confirms setup once, before its first
  claim write.

The tenth selector covers
[held read-only state observation](../architecture/windows-runtime-startup.md#held-read-only-state-observation).
`Windows private state observes a held predecessor across replacement` creates
a fresh private root below `os.tmpdir()` and a private directory beneath it
held through `state-open`. There it captures the predecessor's
identity and bytes through ordinary observation. It then publishes a successor
through `state-replace` while that observation still holds the predecessor. It
verifies the successor's identity and bytes at the published name and requires
ordinary observation on the old anchor to refuse the rebound name as `changed`.
Retired observation on that anchor must then return the original identity and
the captured bytes. Both observations are released and the session close
retires the host before the bound fixture is removed.

The earlier state-parent receipt stays at
`9b1fa464342d9da1761e586a2701302330081e6f`. The held-predecessor receipt at
`60ddc7bdbb544fcb5c4cfe132894e941bc87bb28` records one pass and zero skips,
verified fixture cleanup and preservation of the original journal. Its
operator receipt SHA-256 is
`0519018f1f22caba01de562ced4ec85466451efa29649e0f973e1e5415894180`.
The `windows-adapter` gate requires exactly one non-skipped pass of
`Windows private state observes a held predecessor across replacement` from
its existing full-file invocation of `test/platform/windows-filesystem.test.js`.
Hosted CI acceptance requires a separate hosted receipt.

The eleventh selector, `Windows startup projection observes replacement and reservations`,
verifies replacement and refuses a still-linked predecessor. It pauses the
real writer at reservation retirement while the successor remains pinned.
A first-probe hit sends no projection open. A first-probe miss lets the
observer read the exact pinned successor before the second probe yields
pending. Request and reply evidence binds the read to the writer's held
identity and confirms the pin remains held until pending is observed.

The four journal cases and the two individually selected cases cover the
following native obligations. The interrupted certification and certified reuse
cases each retain a 240-second limit.

- `Windows private state refuses buffered registration on journal flush failure`
  checks initial journal and lease pins, flush refusal and recovery, and sealed
  segment custody during append and partial-tail repair.
- `Windows private state refuses live journal and snapshot substitutions`
  checks equal-byte journal name substitution, an equivalent in-place journal
  rewrite, and oversized snapshot drift after append, with recovery and
  clearance of the synced registrations.
- `Windows private state replays synced buffered registration after snapshot interruption`
  interrupts the child's native host at snapshot replacement and checks cold
  read-only observation, journal and snapshot name substitution, and exact
  replay through a pinned journal.
- `Windows private state certifies interrupted configuration refusal` checks
  byte-identical intent survival through a native host interruption and blocked
  turn completion after a cold reopen. Recovery pins the upgraded intent at
  snapshot replacement, journals the exact refusal at the next revision for
  the same turn, and removes the intent.
- `Windows private state refuses configuration intent rebinding and editing`
  checks equal-byte intent substitution and in-place editing, the exact
  persisted intent bytes after both refusals, and blocked turn completion.
- `Windows private state reuses certified configuration refusal` records a
  refusal for the active turn, then verifies that recovery pins the journal
  during intent removal, preserves its bytes, and allows turn completion.

Managed runtime action and projection publication and runtime owner admission
each retain a 240-second per-case limit.
`Windows private state settles an interrupted runtime action receipt` stops a
child's host at the parent flush after its receipt replacement, then checks
pending observation, caller and equal-byte substitution refusals, and cold
recovery that syncs the reopened receipt before retiring the reservation. It
checks receipt pinning, existing-only recovery with an adopted hash, and
settled caller conflicts.
`Windows private state settles unconfirmed runtime action reservations` checks
an unconfirmed retirement that keeps the child's first failure without
republication. After a host lost at the reservation's flush, mismatched
callers refuse without rolling back, and cold recovery rolls back the
reservation while keeping its recorded successor temporary. Native ordering
assertions pair each file flush or name change with the next parent flush of
the same host.

The projection cases and the owner case each start from a fresh root.

- `Windows private state settles an interrupted runtime projection` stops a
  child's host at the parent flush after its first projection publication,
  then checks effect-free pending refusal and equal-byte substitution refusal.
  Origin recovery completes the child's receipt and retires the projection
  reservation under that receipt's pin before the next publication. The child's
  retry returns its settled receipt without a new revision. Each recovered
  reservation removal must list a witness whose exact anchor its own host
  synced and paired with a verified parent flush. The receipt-held sync after
  it must come from a handle that host reopened after the receipt replacement.
- `Windows private state admits and releases a real runtime owner` uses a
  bound private root and verified cleanup without creating a run or acquiring
  its lease. It checks that an unavailable owner identity refuses before any
  storage effect and leaves the admission directory absent. Production
  admission records the real PID, `namespace: null`, native boot and start
  identity, and a completed admission receipt at revision 1. Release returns
  the exact admitted ID with status `released` and leaves an empty user list
  and a completed release receipt at revision 2. Installed startup rejects a
  malformed manifest through the held capture for both the populated state
  root and a relative sentinel. The capture retires before reporting the
  refusal. Direct selection refuses the sentinel as non-canonical. No
  state-host requests are sent by those checks.
- `Windows private state settles an interrupted runtime projection intent`
  recovers a child's interrupted planned intent after one publication. The
  intent records the prior revision, its reservation remains, no projection
  reservation exists and the prior revision stays readable. The next
  application syncs and retires the intent's reservation before it publishes
  from that intent's revision.
- `Windows private state retires a runtime projection reservation after its receipt`
  starts from a child whose receipt completed while the projection
  reservation remained. It refuses an edited receipt proof without effect and
  keeps the first failure of a host lost at the receipt's directory flush,
  whose new claims appear in both the projection and the action directories.
  A refused flush after the reservation removal is unconfirmed and never
  republished: exactly the projection and receipt syncs precede the removal
  with its injected flush failure, and the projection and receipt keep their
  bytes and identities. The next retry proves the exact receipt without a
  receipt effect.
- `Windows private state refuses unproved runtime projections` checks that,
  after one fully retired publication, an account-private equal-byte
  substitute projection with its own identity and then two edited receipts
  each block a new action. The substitute refusal records no tracked frame or
  action directory and leaves the substitute unchanged. The original
  projection is restored by identity and verified with its exact bytes and
  identity.
- `Windows private state refuses a runtime projection without its reservation`
  completes one action, stops the next action's host at the parent flush
  after its projection publication, and removes only the projection
  reservation. Without a completed receipt, its own action and every other
  action are refused with no tracked frame and no new action directory. The
  interrupted intent and the published projection keep their bytes and
  identities.

The ordinary action witnesses each have a 240-second limit.

- `Windows private state settles an interrupted ordinary action receipt`
  checks that a plain read from a bare root leaves state absent and issues no
  mutation or creating open. A child loses one host after receipt replacement
  and reports the host loss and the busy release. After verified exit, the
  successor, reservation, lease, claim and ticket retain their bytes and
  identities through effect-free conflict and pending reads. The parent's
  first acquisition reclaims dead custody and syncs the successor before
  witnessed reservation removal. Replay returns the original receipt without
  creating another intent.
- `Windows private state settles an interrupted ordinary stop receipt` keeps
  the nested receipt-write host loss as the first failure and the accepted stop
  in the outer journal. After verified child exit, same-key retry reclaims
  dead custody and returns the original key-bound receipt at the same revision.

Both ordinary cases verify child, host and fixture retirement. At the
ordinary routing SHA, limit native acceptance to these two cases followed by
the two runtime action cases named in this scoped selector. Windows MCP,
product, detached and workflow admission stay closed. Installed
`run_start`, `run_wait` and EOF-resume acceptance is outside these witnesses.

```powershell
node --test --test-reporter=spec --test-name-pattern='^(?:Windows private state settles an interrupted runtime action receipt|Windows private state settles unconfirmed runtime action reservations)$' test/state/runtime-admission.test.js
```

Record each exact title, outcome and elapsed time, every invocation's exit
status and selected skip and cancellation counts, and the full SHA and
preflight evidence in a separate private receipt. Verify that the original
operator journal and custody are unchanged and record that verification in the
receipt.
Verify that the operator-owned scheduled tasks used for the selectors have
been unregistered. Record that proof alongside native handle and child-process
retirement and fixture cleanup.
Distinguish an acceptance invocation interrupted before completion from a
completed case that verified an injected native host interruption. Keep native,
scheduler, stop and timing receipts private and external to Runner validation
and review.
Record supplemental anchor results and repeat lease timings separately from
the exact selector results.

In the private timing recipe, keep the 13-marker comparison on the original
contention title through first reacquisition. Measure the moved tail and its
teardown under the abandoned-lease and worktree-release title. If a regrouped
case times out, isolate and time its necessary paths with genuine setup,
custody transitions, release and verified cleanup. Split further only when
cumulative independent work explains the timeout. A necessary path proven to
exceed 240 seconds in isolation requires a separate reviewed performance change
in the owning Windows adapter or portable capability, preserving identities
and refusal reasons.

The fixtures verify the original private root and bind each entry before
removal. Check that the lab directory is empty and remove only the owned
disposable root after retirement. If ownership or retirement is uncertain,
retain the affected fixture and record the missing proof. Keep the prior
30-case Job receipt scoped to its own SHA and record this result separately.
