# Provider Coverage

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

## Claude bounded read service

Fast [Claude read tool tests](../../test/agents/claude-read-tool.test.js) drive
the [private service](../architecture/providers/claude-read-tool.md) over in-memory
stdio. They cover the exact tool list and grant, redacted refusals, first
protocol failure, request slots during cancellation, and bounded output.

## Session naming

Fast `test/session-naming.test.js` owns strict Runner naming context, the full
existing run UUID across providers/pipelines/modes, inactive roles and creation
acknowledgement ordering. Provider fixtures prove native child acknowledgement
without live model calls. Codex fixtures additionally cover exact UUID prefixes,
bounded Unicode descriptions, acknowledgement/naming/turn ordering, direct fork
lineage, inherited titles, unchanged continuation, fresh reconstruction, redacted
metadata rejection and transport loss before model or commit effects. Runner
coverage retains the known child and full request through a backend pause without
retry accounting. The installed Codex 0.164.0 stable generated protocol schema
confirmed `ThreadSetNameParams`, `ThreadSetNameResponse` and `thread/name/set`;
this model-free schema inspection is not live naming acceptance. The opt-in Codex
smoke verifies naming only when explicitly enabled. Focused durable
authoring/audit cases cover bounded journaled diagnoses, unchanged retry/usage
accounting and known-child recovery without another source fork or owner cycle.
Coverage retains acknowledged children through authentication/output dispositions,
excludes commit-readiness children from Worker reuse and bounds concurrent diagnoses.
These checks add no retrospective naming or native acceptance claim. Existing
common and custom-execution slow assignments remain unchanged.

Claude's model-free fixtures cover the same full UUID and Unicode bound, exact
`--name` support, fresh/fork/continuation arguments, fresh reconstruction,
unchanged compaction and source lineage, acknowledgement before bounded receipts,
and metadata rejection with either a validated result or stream initialization.
They reject replacement launches and constrained commit effects after metadata
failure, and preserve permission, interruption and accounting boundaries.
Installed Claude Code 2.1.316 help advertises `-n, --name <name>`; help inspection
is not a live naming acceptance claim. Both provider smoke tests remain opt-in.
The shared context matrix retains every registered pipeline/mode and active role
on both providers, excluding inactive roles. Common slow coverage, exact package
installation and Agent custom-execution assignments remain required; no predecessor
gate evidence satisfies the final feature's current validation.

## Terminal failure classification

Fast `test/agents/claude.test.js` owns the exact terminal `protocol_*` class,
failure record, retry and single turn call for each malformed-stream, failed-exit,
observer and lineage rejection, including unchanged local-commit `not_started`
proof, while replayed completed-session init and accepted streams stay accepted.
`test/agents/registry.test.js` owns bounded boundary messages and rejection of
unregistered classes and native text; `test/cli.test.js` owns the printed line.
Slow `pipelines/polishing/test/recovery.slow.test.js` covers terminal diagnostic
disposition with injected effects; run
`npm run test:slow -- pipelines/polishing/test/recovery.slow.test.js` when
changing it. Fast `pipelines/plan-execution/test/recovery.test.js` keeps the
analogous terminal provider-failure policy. Slow
`pipelines/polishing/test/recovery-effects.slow.test.js` owns reopened
`FINALIZE` diagnostics in status and activity, including classified and
unclassified failures with provider text redacted, no accepted finalization
or finalized fingerprint, no staging, and no retry or resume action. Run it
when changing persisted polishing finalization diagnostics or their public
projection.
Codex and Claude tests prove that a `singleNativeTurn` request rejects a
non-boolean flag and makes exactly one native turn after context exhaustion,
an interruption or unavailable continuation, without compaction or
fresh-session recovery.

## Permission failure classification

Fast `test/agents/claude.test.js` owns the guard's exact safe Git inspections
and required-check matches, distinct lexical and malformed refusals, mixed
denial precedence in both orders, and local-commit `not_started` proof.
Its finished-stream case owns cache lookup, including wrong session, tool or
ID, late delivery, invalid codes, duplicates, conflicts and overflow. Its adapter
turns keep matched `memory_paused` and later result-session mismatch on completed
and failed exits, subagent events, mixed versus uniform reasons, unexposed tools,
malformed entries, required checks with and without a reason, and a safe
inspection beside a reason. Every row checks redaction across progress,
observations and normalized failures; matched `memory_paused` and subagent events
also prove that both streams reported. The registry, persistence, slow polishing
recovery and CLI tests own terminal registration, legacy loading, cold pause and
the printed line.

Slow `test/agents/claude-permissions.slow.test.js` owns the remaining completed-exit
turns: every other public native-reason class, conflicting initialization,
protocol corruption, continuation and fork lineage, and denial ID ownership.
Run `npm run test:slow -- test/agents/claude-permissions.slow.test.js` when changing
permission-denial classification or stream reason binding.

## Availability failure classification

Fast `test/agents/claude.test.js` exercises transport aliases and
status-to-reason mapping through `claudeAvailabilityReason`, which alone owns the
overload and model-busy mappings. Local-commit adapter turns retain text and
structured transport, server unavailability, structured rejection precedence,
quota and permission denial before model busy, bounded diagnostics and a
failed-exit usage limit. Numeric 501 stays recoverable without a specific
reason, while string 503 rejects the request. Expired-token text with a
transport error stays terminal without a structured status, while numeric 503
keeps it recoverable without a specific reason. Each readiness refusal checks
the public classification and COMMIT `not_started` record with
`effectStarted: false`, zero effect admissions and only the executor
capability probe. The interrupted workspace-write cases retain ambiguous
effects with and without a parseable result.

Fast `test/agents/codex.test.js` separates HTTP lookalike classification on a
single native turn from the bounded opaque recovery path. Fresh read-only and
continued writable cases cover prompt fallback, durable reconstruction and
writable storage retirement. Failed-turn item audits retain policy and protocol
precedence over opaque recovery, structured HTTP rejection and explicit
availability. The second-failure cases cover redacted opaque, terminal and
availability outcomes after one reconstruction.

## Explicit-model catalog misses

Focused adapter and COMMIT policy tests distinguish malformed RPC envelopes,
invalid and capped catalog pages, and unsupported effort from unrelated
pre-executor rejections. Repeated or unmatched catalog replies and malformed
shutdown output cannot establish catalog absence. The adapter rejects reroutes
with request IDs and reroutes during App Server shutdown before attestation or
commit execution. It also rejects thread model conflicts while accepting catalog
aliases. Shutdown reroutes invalidate provisional misses and prevent native
fresh-thread recovery while preserving provider availability classification.
An unsuccessful provider exit prevents catalog retry, attestation, and commit
execution, even when stdout drains successfully. An interrupted drain,
unsuccessful exit, or exit before the next catalog page keeps the lookup
terminal as `model_catalog_invalid`. [Runner coverage](runner.md#explicit-model-catalog-recovery)
owns composed retry and pause regressions.

## Restricted-host launchers

Fast `test/agents/claude.test.js` covers shell proof admission with injected
outcomes, access-specific fallback proof and its reuse across directory checks,
unsupported architectures, and redacted launcher refusal without another turn.
Its stream cases parse refusal stages, and `test/agents/observations.test.js`
owns their normalization. The launch-vector fixtures retain one user namespace,
no fallback Claude helper, provider connectivity, environment scrubbing, and the
complete command-isolation argument contract.
Run `npm run test:slow -- test/agents/claude-launcher.slow.test.js` for changes to
shell authentication, refusal stages, directory-probe payloads, launcher-admission
output checks, HOME/config scaffolding, Git mount ordering, projection and
refusals, fallback argument validation, filter serialization or admission, and
direct seccomp execution.
Its argument matrix shares one generated fallback launcher per
access mode, retaining one adapter rejection per mode. Each fresh vector
requires exit 125, the fixed diagnostic where specified, no payload marker,
and an unchanged bubblewrap log after the three initial probes.

A missing tmpfs target nested in an accepted `/etc` tmpfs must run with a
bubblewrap vector equal to the cover alone, leave the target absent on the host,
and keep the host's `/tmp/claude` state. The same fixture checks that two admitted
outside tmpfs remounts reach bubblewrap in the producer's order immediately
before the device and namespace operations. The refusal matrix covers malformed, repeated, aliased,
unmatched, discarded, displaced, unproved and misplaced remounts. Each
nested-refusal vector without its target reaches bubblewrap: an aliased
workspace file mask before the cover, that mask after it, a later `/etc`
rebind, and a cover on the checkout root. A
capability-gated Linux case runs real bubblewrap to show the nested path
absent, the cover's host entries hidden, and the path creatable and writable
inside the namespace only. Five matrix rows refuse with
`mount_tmpfs_in_tmpfs`: a nested target whose spellings differ through the
checkout's tracked `.claude/skills` link beneath a checkout-root cover, a cover
preceded by the unlanded aliased mask or followed by a host rebind, and a
rebind or aliased mask after the discarded target. Temporary storage inside the
checkout uses a sibling copy of that link and its root as the cover, because a
checkout-root cover would enclose the fixture project. A checkout inside a
Runner-private tree omits the alias row and its precondition with a
diagnostic. The suite compares every x64 and arm64 BPF instruction, rejects
tampering before bubblewrap starts, and refuses
access when setup fails. Its "projects native and fallback directory commands
onto declared outputs only" case runs the generated launcher against fake
bubblewrap and selects this suite for directory command projection changes.
Access-policy coverage also proves that one compound `git status`,
`git branch --show-current`, `git branch -a`, `git remote -v`, `git tag --list`,
`git log`, `git cat-file`, `git diff --check HEAD`, and `ls` inspection succeeds
under every access policy while index, branch, tag, remote, configuration,
identity-bearing commit, and push mutations fail; the read-only sandbox also
denies workspace writes, and local-commit readiness uses that policy.
Workspace-write settings share the autonomous envelope with no `Bash(...)` rule
or root-relative `Edit(/.git…)` entry and exactly the absolute protected-directory
Edit denials; declared-directory workspace-write keeps its Git-subcommand
denials, and a protected Git path with a rule metacharacter fails before any
turn starts.
Fast Git mount coverage resolves the generated launcher through the turn's
`PATH` and runs Claude's producer vector for read-only preparation. The native
read-only arm proves that ordinary source files stay unwritable and immovable,
and the slow fallback read-only scaffolding case proves the same for the
fallback. That slow case also keeps the Git status, listing and fingerprint
unchanged when bubblewrap creates absent HOME/config mount targets, under both
launchers and access modes. "isolates fallback commands without blocking Claude
transport" remains the fast fallback launcher witness. One workspace-write turn
per launcher proves source writability and rename behavior. Git metadata, nested
controls, restored settings, selected inputs, and external paths stay
unwritable. Protected workspace files cannot be replaced through a movable
ancestor, each selected input resolves to its own host file, and unprotected
notes stay movable beside pinned controls.
The fast and slow suites replay bubblewrap vectors through an independent
mount model. A later mount hides earlier mounts at or beneath its destination,
and mount points cannot be renamed or unlinked. The slow suite exercises a
nested restriction hidden by the workspace grant, an ancestor pin placed after
a selected-file protection, and an earlier file mask followed by a read-only
ancestor. It requires refusal before bubblewrap for enclosing or hidden
unsupported mounts, a tmpfs hiding protections, a same-destination bind removing
a mask, weakened restrictions, symlinked controls, and absent native mount
targets.

A temporary managed-settings directory proves that an administrator
`bwrapPath`, policy helper, or invalid drop-in leaves every access unavailable
before any isolation proof starts. The fast probe requires `['-c', 'exit 0']`
without the shell proof and admits otherwise proved access only on exit 125.
The slow launcher suite models a non-file override by removing the shell proof
as Claude's credential denial would. The generated shell refuses the command
without writing its payload marker, permits Claude's unsandboxed use, and runs
the payload through the authenticated launcher.
A slow refusal-stage case runs both launchers and the generated shell for a
directory turn. It requires each refusal's exact fixed stderr line, exit 125
behind a closed stderr reader, a passed-through status 0 with empty stderr, and
only shared vocabulary stages in the generated sources.
The slow directory-probe case runs both fallback probes through the generated
launcher and fake bubblewrap, then executes each emitted payload against its own
mount topology. Fast directory receipts are injected for both isolation modes
and require one fallback probe per access mode after artifact and output
changes. The slow admission case hard-links an exact output after capture and
requires both launchers to exit 125 before bubblewrap starts, while fast
coverage keeps substitution during storage allocation. A read-only fallback turn
proves that Claude's existing owner-only temporary self-bind follows the private
`/tmp` and `/run` mounts while no other allocation path is bound, and that the
descriptor bind keeps the validated directory when the path is substituted
afterward; a substituted symlink and a regular file at that destination exit
before bubblewrap starts.

Run `npm run test:slow -- test/agents/claude-descriptors.slow.test.js` for
Claude sandbox descriptor passage, producer authentication, or process
retirement changes. An authenticated producer stand-in runs both generated
launchers against controlled bubblewrap with Claude's end and info sockets as
descriptors 5 and 6. Bubblewrap must receive only the info socket, as descriptor
3 natively and after the filter and retained bind descriptors under the
fallback, without `--sync-fd`. The info record must reach the producer, and
the end must arrive only after bubblewrap has exited. Killing the launcher
while bubblewrap still runs must still close the end descriptor. The
supervisor registers the still-running bubblewrap before that kill and
signals it only under its recorded identity, including during failure cleanup.
After stderr closes, its process state must show it exiting or gone before
the launcher and fixtures are removed. Uncertain retirement retains those
fixtures. Producer completion and stderr EOF waits have deadlines. The
supervisor also records producer and launcher identities and kills all
verified owners before awaiting their shared stderr during failure cleanup.

Older programs omitting both options still run without forwarding any socket.
A closed, standard, non-canonical, swapped, shared, repeated or unpaired
descriptor, an unsupported descriptor option, a regular file, the launcher's
own Node control channel or an unrelated process's live control channel
relayed as the info descriptor,
a relay of both endpoints whose peers belong to an enclosing supervisor
without the producer proof, a proof-bearing process that does not match the
configured producer file, a copied foreign interpreter running the pinned script,
an interpreter evaluating code with that script path as ordinary argument data,
and a pair beside a control channel or another inherited socket must exit
before bubblewrap starts while the producer descriptors end. The same
socket-table rule rejects named, listening and non-Unix sockets. Host socket
policy may forbid constructing those sockets in the fixture.
Running the pinned shebang script through its pinned interpreter must still
pass the producer gate, covering both direct and `/usr/bin/env` shebangs.

Fast `test/agents/claude.test.js` injects process and timer events through the
shared descriptor fixture to prove bounded stalled-producer and EOF failure
while retaining unverified owners.

The slow launcher suite runs capability-gated read-only and workspace-write
fallback probes on Linux with installed bubblewrap, confirming source changes
and pinned-control denial with actual syscalls. The separate installed and live
gates are covered in the [Claude native evidence map](native-acceptance.md#claude-native-evidence-map).

After the finalized commit is installed, the supervising agent
starts a fresh real Claude lazy plan-authoring run and requires preflight to
advertise read-only, workspace-write, and local-commit access plus a provider
response before dependent provider work continues.

## Native initialization and storage custody

Run `npm run test:slow -- test/agents/claude-storage-lifecycle.slow.test.js` for
changes to Claude's native startup directory, allocation retirement, or owner
recovery. A stand-in uses the adapter's launch options under both policies to
check workspace isolation and storage lifetime. The fixtures use fake bubblewrap,
an injected temporary parent, and simulated unavailable mount evidence.
Recovery refuses a substituted allocation and keeps its contents and custody
record. After process retirement, recovery removes the restored allocation.
Its "retains retiring directory turns when current controls reference storage
or cannot be inspected" case keeps completed, failed and malformed-control
allocations when a changed control references the storage or a malformed
control cannot be inspected, and selects this suite for directory retirement
changes. This suite owns the control-reference, byte preservation and
owner-recovery proofs that complement fast directory drift coverage. It also owns
the read-only output mutation row, which requires the workspace-policy diagnosis
after one failed continuation, no fresh session and retired launcher storage.
Fast coverage keeps the workspace-write row.

Run `npm run test:slow -- test/agents/claude-storage.slow.test.js` for changes to
real-mount storage custody or Claude's temporary storage and cwd receipts.
The capability-gated Linux tests use real mounts in a private namespace.
The custody fixtures refuse bind aliases and file and directory mounts.
The receipt test runs both generated launchers with a literal Claude `TMPDIR`.
It requires a parent-readable cwd receipt, unchanged project bytes, and a
hidden restricted-host launcher.

Fast `test/agents/claude.test.js` retains injected storage refusal and cleanup
disposition, along with failure precedence, redaction, session lineage, mount
vectors, and capacity. The fixture uses the test-only `storageEvidence` option
to simulate an unavailable mount table. The adapter rejects invalid options
at construction and retains the allocation and its record when an injected
reader reports contradictory evidence after a turn.

Fast `test/agents/claude-storage-tree.test.js` checks pre-deletion mount evidence
using synthetic rows and injected `fdinfo` text. It covers per-binding `proved`
and `unavailable` evidence, proof through the effective descriptor row for a
mounted exclusion, and refusals that need no mount table. It also checks known
overlaps alongside unavailable bindings, opaque exact-path roots on any
device, and refusals when evidence is lost or gained on recheck.

Fast `test/agents/claude-storage.test.js` checks that recovery refusals keep
bytes and records under both evidence classes and that removal forwards its
evidence readers. `test/support/claude-storage-evidence.js` provides shared
readers and the recovery registry fixture. The separate installed and live
acceptance remains opt-in.

Slow `test/runner-volatile-absence.slow.test.js` owns ordinary Runner resume over
[verified volatile absence](../architecture/providers/claude-storage.md#verified-volatile-absence):
control sampling, legacy recovery routing and racing operator stops. Run
`npm run test:slow -- test/runner-volatile-absence.slow.test.js` when changing
them. Fast `test/state/persistence.test.js` owns the journal certificate and its
refusals in its `volatile absence` cases, and `test/agents/claude-storage-tree.test.js`
owns mount evidence.

## Settings capacity

Fast `test/platform/owned-process.test.js` owns the auxv capacity parser and a
model-free native boundary: with proven aggregate headroom, an owned vector at
capacity launches, one byte over fails with `E2BIG`, and a control with the same
footprint split below the per-string limit succeeds. It skips with a stated reason
only for unknown capacity or missing headroom. Fast `test/agents/claude.test.js`
owns settings measured from the serialized payload on the unowned route. It
calibrates padding from the read-only directory turn that leaves missing
artifact and state exclusions absent. The capacity cases retain the same
declarations and environment shape. They prove the 131,071-byte limit with
protected-root denials, one byte over with settled and removed storage, and
the pre-allocation lower bound. Both refusals launch zero provider turns and
report only byte counts. The same file owns the fixture-only owned route and
its `{}` control, unknown capacity, route selection, option validation and
local-commit `not_started` proof with zero effect admissions and only the
executor capability probe. The registry, stop-retention, commit-safety and
provider-policy tests own registration, reduced COMMIT stop evidence, protected
non-retryable pause publication and one-call `FAILED` CLI/MCP parity. The slow
`test/runner-effects.slow.test.js` variant owns interrupted publication and cold
recovery through the real store. Native Claude acceptance remains opt-in.

## Directory policies and scoped adapters

Read the [current contract](workspace-git.md#workspace-and-git-coverage).

Slow `test/agents/codex-windows.slow.test.js` covers Windows Codex probe admission,
image-bound execution, startup profile caching, directory snapshot checks,
and binding retirement with injected native effects. Run
`npm run test:slow -- test/agents/codex-windows.slow.test.js` when changing them.
Exact-SHA native acceptance follows the
[Windows Codex procedure](windows-codex-acceptance.md).

Fast `test/agents/codex-windows.test.js` keeps the Linux null-resolver cases:
probes stay on the bare CLI route, and launches carry no executable binding or
MXC override. Fast `test/platform/windows-provider-executable.test.js` owns image
binding and the portable resolver, and fast `test/agents/codex.test.js` owns the
App Server profile, shell and thread policy.

## Exact-file admission

Read the [current contract](runner.md#runner-composition-coverage).

## Codex response schemas

Fast `test/agents/codex.test.js` checks every Runner-owned pipeline response
schema without a turn: shared request normalization preserves it and the Codex
schema validator accepts it. One App Server turn per schema module sends that
module's largest schema and proves the `outputSchema` wiring. The same file owns
rejection of incompatible schemas before provider activity.

## Runner callback failures

Read the [current contract](#provider-coverage).
