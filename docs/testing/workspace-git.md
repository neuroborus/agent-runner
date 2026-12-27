# Workspace and Git Coverage

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

## Polishing handoff

Fast `test/git/polishing-handoff.test.js` uses isolated real-Git fixtures with
ignored hooks and a fixture-local Git recorder. It checks exact staging of
additions, modifications and deletions with unchanged HEAD and no hook
execution, read-only inspection, empty and partial-effect refusal, and
whitespace rejection before staging. Tracked hygiene treats exclusions as
exact paths. An allowed directory name cannot exempt a leaf, and an excluded
leaf under a replaced tracked file leaves sibling hygiene active.

Run `npm run test:slow -- test/git/polishing-handoff-effects.slow.test.js`
when changing native recovery, saved staging or late hygiene, literal completion
or unborn repositories, split-index or stat-cache handling, hidden entries,
conversion or effective attributes and excludes, object or tree loss, symlinks
or modes, or the final checks for drift and stops before staging. This suite
verifies completed recovery without another `add` and keeps the large-blob,
command-limit and missing-promised-object fixtures. The suites use no
live-project hooks, network or live providers.

`test/git/repository-safety.test.js` owns fingerprint and Git-control drift
coverage. Authorized commit-hook refusal remains in `test/git/local-commit.test.js`.

Fast `test/git/local-commit.test.js` keeps the exact positive, detached-HEAD and
relocation semantics, the issue/consume gate, durable consume failure,
full-staging recognition, the owner-execute index mismatch, and message,
trailer, remote, identity, parent, merge, fingerprint, branch and post-commit
index rejections. Its hygiene or hook refusal test owns unchanged HEAD and an
unchanged snapshot after refusal. Run
`npm run test:slow -- test/git/local-commit-effects.slow.test.js` when changing
the commit verifier's index, staging-drift, conversion or stat-cache handling,
or `test/git/local-commit-fixture.js`. That suite keeps every incomplete,
mismatched and semantic index row and every post-staging content and control
drift row with its exact rejection and reported effect, converted full staging
refused by original and reconstructed verifiers with an unchanged staged
snapshot and a refused consumed replay, and same-size wrong blobs behind a
clean cached stat.

The [Polishing tests](../../pipelines/polishing/docs/testing.md) own workflow
effect routing and legacy handoff recovery.

## Directory inspection

The pure fast suite `test/workspace/paths.test.js` covers literal ancestry,
deduplication, root dominance and exact sorted compaction results.
The fast `test/workspace/inspection.test.js` suite owns the filesystem-only
directory boundary: non-Git snapshots, enclosing and nested controls for the
workspace and external reads, Git pointer/shared and bare metadata, pointer
dependencies nested in protected controls, aliases hidden by dot segments,
redundant reads, protected output overlap, state-control exclusion through
workspace and unrelated state ancestors (including workspace metadata targets) and
provider aliases without added reads, nested state-only metadata pointers and
cycles, canonical workspace targets and writable intermediary dependencies of
ancestor provider aliases, protected cross-control skill links, content/identity drift,
unrelated sibling creation during alias resolution and routing-directory replacement,
escaping intermediate links, mutable hops across writable boundaries, hard links,
special files, exact UTF-8 filenames, undecodable names and deterministic
read/ancestor races. It also owns bounded internal provider-control directory
aliases: canonical target protection, full-inspection alias-binding rejection,
control-specific escaping, dangling, cyclic, file, FIFO, parent, Git-metadata,
Git-link and state-overlap rejections, and target replacement during resolution.
Scoped fixtures reject reads of excluded/unselected trees through both ordinary
and descriptor paths, preserve protected inputs/controls and required link
dependencies, bind reconstructed selections and routing identities, and cancel
discovery/file hashing with verified handle closure and bounded anonymous progress.
Its controls-only reacquisition table uses a real repository with hooked
descriptor stats, listings and resolutions. The fast
`test/workspace/inspection.test.js` keeps the transient-lock retry to controls
equal to the undisturbed query, the size, link and realpath terminals, the
bare-parent probe-to-use replacement, the between-attempt refs replacement and
the separate short-circuit guard of default queries and full inspection. The
slow `test/workspace/inspection-routes.slow.test.js` owns the remaining rows:
a clean linked worktree's metadata listing race retries to controls equal to the
undisturbed query, and its pointers bind the resolved gitdir and commondir
directory identities, never the pointer file; gitdir/commondir substitutions
before their reads, pre-read and post-selection replacements (including a nested
control first opened through its parent listing and a later pointer to an
already visited replacement), alias hops, between-attempt routing, transcript
and commondir changes and a listing-only commondir report `binding_changed`;
an ignored sibling write passes. Both share
`test/workspace/inspection-route-support.js`. Select
`npm run test:slow -- test/workspace/inspection-routes.slow.test.js` for steps
that change those rows, controls-only reacquisition or that support module.
Real captures prove compact baselines detect source and control drift and that
output baselines derive absent roots only from covered directory ancestors,
reject blocking file ancestors, uncovered roots, lexically equivalent output
roots, sparse output arrays and selected or excluded snapshots, keep remainder
digests across output-only changes and reject `allowOutputs` or malformed
partitions in the compact guard.
`test/workspace/output-directory.test.js` retains ordinary output preparation and
scoped output authority independently of source selection.

Run `node scripts/measure-path-compaction.js --enable` for an opt-in, model-free
comparison of the former and current helpers on increasing counts of distinct
resolved leaves. The diagnostic checks exact result equality and separately
times complete inspection and snapshot on a temporary fixture. The comparison
applies only to the helpers. The fixture timings describe the current workspace
service on that fixture.

Temporary directories and injected filesystem effects need neither Git nor live
providers. Workflow/provider integration remains separately owned as those
consumers land. Fast `test/agents/codex.test.js` owns the public adapter's
directory request/probe contract, access-specific receipts without Git or commit
preparation, native output-only permissions, protected-write rejection, effective
policy substitution, literal-path rejection for glob syntax, reconstruction,
observations and attempt retirement. `config/read` fixtures carry explicit
nullable permission defaults from Codex 0.167.0 and the nullable `transparent_tcp`
setting from 0.171.0 through launch, selection, continuation, fork and
reconstruction. They retain legacy omitted defaults and reject unknown fields,
non-null overrides (including both `transparent_tcp` Boolean values), inheritance,
changed grants and scope. The suite uses ordinary temporary directories and
model-free transport fixtures. Fast mutation coverage keeps the source,
selected-file replacement and reported-only arms. Slow
`test/agents/codex-directory-lifecycle.slow.test.js` reuses the shared
`test/agents/codex-fixture.js` transport for the 257-root strict-files capacity
witness with its selected-file replacement rejection, and for the input,
configuration, control and read-only output mutation arms. Run
`npm run test:slow -- test/agents/codex-directory-lifecycle.slow.test.js` when
changing scoped strict-files inspection capacity, protected directory mutation
verification or `test/agents/codex-fixture.js`. Live provider/platform
acceptance remains separate. Fast `test/agents/claude.test.js`
also owns Git-free directory proofs, injected access-specific immutable receipts
with fallback probe reuse, output substitution during allocation, missing nested
artifact/state exclusions, post-failure mutation guards, reconstruction and
unsupported isolation. The full failed continuation cases cover equal-byte
replacement of a selected file during workspace-write in the fast suite and
output mutation during read-only access in the
[slow storage suite](providers.md#native-initialization-and-storage-custody).
Each verifies the `isolation_workspace_policy` diagnosis, one incomplete observation,
one provider turn, no fresh session authorization and retired launcher storage.
Focused `prepareDirectoryPolicy().verify()` cases cover input, external source
and control mutations under workspace-write, backed by the workspace inspection
suite's snapshot and drift checks. Full adapter cases retain frozen-policy
reconstruction and unretired continuation and compaction. The
[slow launcher suite](providers.md#restricted-host-launchers) owns native and fallback
output-only command projection, protected external read mounts and rejected
write mounts, execution of the fallback probe payload against its emitted mount
topology, output substitution at launcher admission, and the real fallback
probes that use direct seccomp to permit Git inspection and deny mutation or
writes outside the selected access, including pinned controls.
The operator-owned [post-install Claude acceptance](native-acceptance.md) remains separate.
The [slow storage suite](providers.md#native-initialization-and-storage-custody)
retains allocations for completed and failed turns when changed control pointers
reference storage or cannot be inspected. Under the same scope, the same owner
can clean up after restoring controls, even with a missing input, without
replaying the turn. The suite also owns controlled 2.1.317-style initialization
through the adapter's actual launch options before the tool launcher under both
policies. It proves unchanged ordinary-directory sources, controls and selected
inputs, private mode-0700 atomic staging, separate command cwd, continuation and
retained allocations pending process retirement. It covers missing controls and
existing user bookkeeping using model-free fixtures. Storage custody coverage
also checks that recovery preserves a replacement allocation and retires only
the recorded identity. Changes to startup projection, private cwd or temporary
storage, or identity-bound retirement select this suite.

Scoped public-adapter fixtures use malformed control pointers and dangling links
inside excluded and unselected trees to reject unrestricted preparation or
verification. They bind receipts to inspection roots and exclusions, preserve
frozen scope through reconstruction despite caller mutation, reject selected
file replacement and reject protected exclusions. Scoped mount preparation uses the
verified workspace binding even when capture omits that root. Omitted-scope
fixtures retain the existing native initialization and whole-directory
contracts.

Inspection coverage injects transient listing, file, parent and control-set
changes at their actual filesystem checks. It asserts the hook fired and
only closed guard and declaration scope values leave the workspace service.
It also covers an unrelated external sibling and an unmarked race.

## Repository boundaries

Fast `test/source-boundaries.test.js` owns source index, dependency-direction
and provider-isolation boundaries. Its source walks cover the root runtime and
exactly the root manifest's `workspaces` declarations. A synthetic temporary
root proves that an undeclared hidden directory is not walked, declared regular
workspaces still are, and an explicitly declared hidden workspace is discovered
and strictly validated; run it when changing workspace layout or declarations.

## Change measurement

The fast Git `change-measurement.test.js` suite owns staging-independent text
counts and separate binary paths, mixed staging, ignored files, index-hidden
changes, raw newline handling, link confinement, path replacements, exact size
inputs and stale-candidate rejection. It uses isolated repositories through the
public Git service; measurement itself runs no tests or agents and changes no
index or history. Adding this unused capability does not change workflow,
migration or effect ownership and requires no durable slow workflow matrix.

## Git source selection

The fast Git `source-selection.test.js` suite owns complete HEAD/index and
non-ignored untracked membership, missing tracked paths, index-hidden worktree
content, ignored-tree non-visitation through workspace capture, unchanged Git
controls/index bytes, literal names, links, unsupported recursive boundaries,
unborn/non-Git directories and controlled membership publication races. It uses
isolated repositories and the public Git/workspace services without providers.
Controlled file and missing-leaf replacements at handoff, discovery and capture
assert zero descendant reads, including reconstructed declarations and absolute
links entering a selected missing root replaced during capture. Valid absolute
file links retain root dependency evidence. Provider
receipt fixtures separately bind the optional file-only constraint and reject
malformed declarations before activity.
This capability does not activate pipeline scope selection or change run state;
workflow and durable preparation coverage remains with their owning changes.

## Read-only change diagnostics

Read the [current contract](runner.md#runner-composition-coverage).

## Setup proofs

Read the [current contract](runner.md#runner-composition-coverage).

## Output directory preparation

Read the [current contract](finalization.md#finalization-applicability).
