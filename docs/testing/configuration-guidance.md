# Configuration and Guidance Coverage

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

Fast `test/runner-configuration.test.js` owns integrated ignore rejection
and reserved and aliased provider-control rejection from both target and
infrastructure owners.
The workspace inspection suite owns absent nested control-name reservation;
the Runner regression rejects such transcripts before parent creation or role work.
Runner migration tests bind frozen roots to their protected resource owner.
Pipeline contract tests own strict saved roots and
preflight absence; `step-policy.test.js` owns custom artifact selection without
output authority. Existing configuration and clarification suites retain confined
identity, symlink, ancestor substitution and unauthorized-edit rejection. The
combined external product-decision case in `test/runner-effects.slow.test.js`
extends its existing append-replacement witness with creation, authorized answer
and freeze, and cold recovery without target artifacts or duplicate accounting.
It remains part of the complete slow gate, with no additional workflow matrix.

## Effort

Effort coverage in `test/config/effort.test.js`, `test/agents/effort.test.js`,
the provider suites, CLI/MCP tests and pipeline workflow fixtures includes
explicit `max`, unsupported native-tier refusal and unchanged legacy `xhigh`
translation. State persistence covers cold journal reads, and
`test/runner-orchestration.slow.test.js` covers resume with frozen `max`
instead of reloading changed configuration. These cases use no live providers.

## User settings

Fast `test/config/user-settings.test.js` owns deterministic user-location mapping,
legacy fallback, invalid/unsafe path rejection, private exact-byte migration,
permissions, conflict/no-op behavior, competing publication, interruption remnants and settings survival
across replaced installations and development links. It uses isolated settings
and actual confined filesystem effects, never personal configuration or a live
controller. Existing configuration tests retain project precedence and authority;
runner configuration tests retain frozen-resume coverage. CLI tests own early
migration dispatch and argument validation without creating a runner.

## External configuration

Fast `test/config/external-infrastructure.test.js` covers explicit target/root
bindings, relative resources, placement conflicts, unchanged integrated
discovery, and external configuration/target substitution without target writes.
State persistence covers strict protection-record reloads; authoring composition
also proves external custom selection before Git, frozen-configuration pauses,
exact external selectors from Git subdirectories and rejection of custom scope
widening.

## External guidance

Fast `test/guidance/external-infrastructure.test.js` owns selected infrastructure
guidance for Git and ordinary directories: complete common/local reads without
creation, ordinary-directory admission, external updates with unchanged target
controls, competing placements, wrong-target bindings and worktree-bound
selectors from Git subdirectories. Pointer-resolved Git metadata, including
nested control dependencies and state-ancestor pointers, and canonical ancestor
provider alias targets cannot become external publication destinations.
Existing guidance content, editor and publication suites retain integrated ignore,
byte-limit and inode-provenance coverage. In these suites and MCP guidance
coverage, only cases whose asserted outcome depends on Git use a Git workspace,
and every other case selects an ordinary directory; the retained Git witnesses are
absent bootstrap reads, non-ignored and tracked targets, temporary destinations,
read reinspection, MCP destination rejection, subdirectory configuration rebasing,
legacy-selector receipt identity, project removal through a Git-service hook, the
provider-control alias in Git, execution ownership, concurrent CLI writers and
one successful whole-document editor publication. The content-and-safety suite
owns absent bootstrap reads without ignore rules, strict edit/update rejection,
deleted tracked guidance and appearance/disappearance during read reinspection. It
also covers finite read-failure classification across guidance normalization, with
unknown corruption, recovery and mutation failures retaining their existing handling.
Native document/directory-open and returned pinned-directory verification failures
exercise the actual guidance helpers, including transient rejection, vanished
resources and unknown I/O codes. Descriptor-close failures retain unclassified
cleanup handling.
MCP guidance coverage compares CLI/MCP bootstrap reads with complete unchanged source/control
snapshots and no local or state creation. The content-and-safety suite also owns
integrated guidance beside an internal provider-control directory alias in Git
and ordinary directories, protected rejection after retargeting that alias to the
destination, and the controls diagnostic for an escaping alias. Slow publication tests also cover legacy
worktree-relative receipt recovery from Git subdirectories, including incomplete
published intents. Current external actions reject changed selector identities
rather than adopting legacy resolution. MCP guidance tests cover the same
selection through its thin transport.

Slow `test/guidance/publication.slow.test.js` owns the independent two-process
publication refusal and interruption at every durable publication phase. It also
owns cold recovery: legacy integrated destinations, one legacy Git-subdirectory
published intent completed and replayed from a reopened store without
configuration reload, prepared intents refusing another writer's identical
content, post-rename same-content replacement, published-intent receipts after
later edits and configuration drift, reservations resisting redirect, and saved
expected-hash tamper. Run
`npm run test:slow -- test/guidance/publication.slow.test.js` when changing
guidance publication leases, phases, intents or receipts. Fast
`test/guidance/publication.test.js` keeps atomic replacement with null-hash
absence and empty content, ownership exclusion and retry, completed receipt
replay and key conflict, and pre-publication configuration and content drift for
writes and unchanged requests.

Slow `test/guidance/external-infrastructure.slow.test.js` owns external
publication recovery from partial writes, prepared files and unacknowledged
renames; restart rejection of configuration, ancestor, target and root
substitution for unpublished intents; original-receipt completion of published
intents after configuration changes; target lease sharing across placements
and stale writers; external-destination lease contention between different
targets sharing external guidance; directory-bound targets inside a worktree
that keep their binding and share its execution exclusion; and reuse of the
enclosing worktree lease, without a second lease, for directory-bound
infrastructure inside that worktree. Run
`npm run test:slow -- test/guidance/external-infrastructure.slow.test.js` when
changing external publication recovery, pinned intent identity, external or
directory-bound lease sharing, or `test/guidance/support/external.js`.

## Bounded read constraints

Fast configuration loading and clarification lifecycle coverage own the existing
bounded-file guards' finite constraint metadata while retaining their error
codes. Configuration coverage also distinguishes explicit missing-file metadata
from valid implicit absence. These read-contract fixtures establish no init pause/resume behavior or
live-provider acceptance. Guidance integration changes also require all four
[registered Init lifecycle files](slow-gates.md#init-lifecycle); runtime-resource
changes retain release-pack coverage.

## Runner configuration

Fast `test/runner-configuration.test.js` covers relative external selectors in
polishing and external project commit selections overriding runner custom
defaults from Git subdirectories in authoring and execution.
An injected frozen-input precheck failure leaves the Reviewer applicability unit
pending without dispatch and retains the failure label. Workspace inspection
owns timestamp-only reacquisition and changed bindings, clarification lifecycle
owns guarded reads and transcript bytes, and pipeline contract suites own
label and phase validation.

Slow `test/runner-configuration-recovery.slow.test.js` owns real-store
clarification control races, frozen external ownership with CLI and MCP path
projection, and exact legacy pending-editor migration. Cold answer preview and
submission reject newly aliased controls and changed external ignore rules
before reading or mutation. A cold append resume retains intent, accounting and
transcript bytes without replay when a provider alias appears after admission.
The lazy clarification-freeze table drives real Polishing and Plan Execution
runs with perturbed listing-guard stats after the clarification turn retires.
One transient race freezes once. Bound-owner changes, repeated races, overlap
found before the retry, removed ignore rules and stops accepted during a raced
or clean first traversal prevent freezing. Every case keeps Git state and
transcript bytes unchanged. Plan Execution keeps its single-pass, unlabeled
freeze outcome. Polishing contract coverage owns the persisted label validation
and projected guidance.
The independent Plan Execution bootstrap table arms after the Reviewer discovery
catalog is durable. The targeted project `.git` listing really creates and
removes an ordinary lock while the listing guard's second descriptor stat is
pinned to a timestamp-only change, so filesystem timestamp resolution cannot
decide the case. One transient race leads to one guarded read and exactly one
applicability request for the saved Reviewer unit before an accepted stop.
Repeated races, a binding changed between attempts, overlap found before the
retry and a stop accepted during the raced first traversal never perform the
guarded read or dispatch a provider turn, and keep Git state and transcript
bytes unchanged. The first three fail with their label; the stop pauses without
one. The repeated-race case also projects its label and guidance through CLI and
MCP without the project path.

Run `npm run test:slow -- test/runner-configuration-recovery.slow.test.js`
when changing transcript freeze, frozen bootstrap read prechecks, clarification
append or answer recovery, frozen ownership or migration, or their public
projections. The [complete slow tier](slow-gates.md#affected-runs-and-release-gate)
discovers it.

## Selected finalization guidance

The fast configuration finalization-file suite owns confined reads and file,
target and ancestor substitution. `test/runner-finalization.test.js` composes
both coding pipelines with exact sibling/external file reads, frozen resume and
legacy selection preservation using lightweight effects. It also covers repository
validation and external guidance sharing a relative path without losing either
inventory identity or repository fingerprint input. Existing provider
suites own exact-read admission and command mounts. These cases do not replace
the durable migration, runner and [handoff coverage](slow-gates.md).

## Clarification append recovery

Read [Runner configuration](#runner-configuration).
