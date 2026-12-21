# Workspace Inspection

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

## Capability Boundary

The filesystem-only workspace capability lives under `src/workspace/` behind
`createWorkspaceService` and `WorkspaceSafetyError` in its public `index.js`.
Private `paths.js`, `scope.js`, `controls.js` and `snapshot.js` own confinement,
inspection selection, filesystem control discovery and guarded capture;
`traversal.js` owns cancellation/progress checkpoints and `service.js` composes
inspection and mutation guards.
Workspace uses the [Platform index](runtime-ownership.md#native-platform) for
Linux descriptor opens, anchor resolution, descriptor-relative child access,
raw directory and link reads, and synchronous pinned reads. Workspace owns
policy, evidence comparisons and publication. Windows uses a Platform-owned
NTFS anchor session for read-only observation. Pure snapshot projections,
proof comparisons and error classifications remain available.

Path compaction preserves literal, sorted ancestor coverage over resolved
absolute paths in near-linear time, while `outputBaseline` retains its lexical
compaction-and-equality guard for caller-supplied output roots.

## Windows Held-Handle Observation

On Windows, `inspect`, `inspectPath`, `inspectControls`, `exclusionPath`,
`hasFileIsolationDrift`, bounded `readFile`, `snapshot` and `snapshotInputs` use the
[Windows filesystem anchors](windows-platform.md#windows-filesystem-anchors).
The adapter validates raw components before normalization. Selections and
exclusions refuse raw dot-dot with either separator. Exclusions must be
workspace-relative. Confinement and compaction compare the normalized drive
and exact component spellings. Workspace pins the root before reading any
confined suffix and binds explicitly authorized external paths separately.
Child opens relative to held parents must match their selecting kind, volume
and FileId. File-only selections cannot authorize directory descent.
File-isolation diagnosis uses a name query and metadata-only leaf probes.

Control queries keep the canonical control kind and the native long spelling.
Exclusions use long-name and FileId evidence before any leaf open. Fresh
held-parent queries must agree with saved exclusion matches and the listing
that authorizes descent. This catches a case or DOS alias that appears after
an earlier no-match. Listed children reuse that evidence while the held parent
still matches the listing observation. Unlisted declarations retain literal
name checks. Absent fixed controls use the adapter's ASCII ordinal
comparison to prove disjointness. Bare markers can establish a boundary with an opaque excluded
marker when the other markers match. Git directory and common-directory
pointers are single-link reads bounded to 8 KiB. Absolute pointers start at
their explicit drive root. Relative pointers start at the held base.
Every hop is checked before a subsequent dot segment is applied. The
filesystem-only exclusion key follows the nearest enclosing worktree marker.
State and output protection apply to the observed control paths and metadata
dependencies.

Inspection rechecks held bindings, pointer bytes and established absences.
Traversed directories are relisted for subdirectories and routing entries.
Unlisted routing probes compare relevant names, kinds, identities and absences
without enumerating the parent. Projected control probes use the strict query
and corroborate it against the traversal inventory from a separate observation
window. Before handling a control, the exact long and DOS names, kind and
full FileId must agree with the inventory. For a miss, the inventory must
rule out both long and DOS spellings under ASCII case-insensitive comparison.
A different length or a case-insensitive mismatch at an ASCII position rules
out a spelling. A non-ASCII position alone leaves the match ambiguous. All
evidence rules for the same held parent and literal name must agree before
use, including DOS spelling and absence. Closing replays
each probe's rule against its original result and checks projected probes
against the fresh inventory and the unchanged filtered projection. Changed evidence fails with
`ERR_WORKSPACE_SNAPSHOT_RACE` and retains the redacted Workspace guard when
known. During async replay, admission compares the observed kind and
identity of recorded declarations and their ancestors with saved bindings.
Held-parent name evidence can establish a change before an alias or
protected-control overlap refusal without opening either leaf. A proven change is `binding_changed`. Windows
supplies no `listing_race` retry proof. Every owned session retires before
the operation settles.

Windows snapshots rebind the saved pinned ancestors and previously present
leaves before capture. A mismatch fails with `ERR_WORKSPACE_DRIFT`. Exact
authorized output leaves and the state-root leaf can bind to their current
objects or absences. Their saved ancestors remain pinned. Capture walks the
selected and protected trees and authorized outputs through held handles.
It prunes exclusions before probing or descending into a child and checks the
listed kind and FileId against the child's volume and identity. Captured
directories retain full metadata, including timestamps, and are relisted and
checked alongside control routes and absences after the native file rereads. Snapshot records use the native
attributes for mode projection, decimal volume and FileId for identity, and
Unix-epoch nanoseconds for file timestamps.

The digest read uses the checked selecting size and any caller limit. The
native guard must match the full selecting observation before the first byte
read, and the terminal metadata must still match it. Verification
rereads the recorded bytes and checks EOF and metadata before the host retires.
A file-specific verification refusal identifies the bound file's `capture-file`
guard. Initial and final session sweep failures return an unattributed
`ERR_WORKSPACE_SNAPSHOT_RACE`.

On Windows, `snapshotInputs` proves that each declared root and state storage
are disjoint in both directions before any content read. Held-parent literal
queries resolve case and DOS aliases, and the proof compares volumes and
FileIds along both ancestor chains. A missing state suffix binds its first
missing component and verifies that absence. Overlap or inconclusive evidence
fails closed. Only required binding paths and declared input trees participate,
with no workspace-wide control discovery.

On Windows, `verifyControlRoutesSync`,
`inspectInfrastructure`, `inspectInfrastructureDirectory`,
`publishInfrastructureDirectory`, `publishInfrastructureFile`,
`reportArtifact`, `inspectOutputDirectory` and `prepareOutputDirectory` refuse
with `ERR_WORKSPACE_UNSUPPORTED_PLATFORM` before filesystem access.
Product, provider and detached admission remain closed.

## Snapshot Proofs and Baselines

Private `proof.js` projects complete whole-directory snapshots into bounded
exact-path evidence plus hashes of the complete immutable remainder and link
resolutions. `snapshotProof` derives missing leaves only from complete captured
coverage and retains file/link ancestors as blockers. It refuses selected or
excluded snapshots as absence evidence. `assertSnapshotProof` permits only its
caller's exact journaled effect paths to differ, while preserving the remainder,
scope and link proof. Deferred new temporaries can be removed from the current
remainder only if the original hash proves their absence. These methods grant
no traversal, write or publication authority and leave capture unchanged.
`snapshotBaseline` projects a complete snapshot into a bounded durable baseline:
its scope (`workspacePath`, `outputPaths` and any `inspectionPaths`,
`inspectionFilesOnly` and `excludePaths`), both fingerprints, `entryCount` and
`entriesHash`, the ordered-entry digest shared with proofs through private
`digest.js`. It omits `entries` and `linkResolutions`, so protected control
trees cannot grow persisted state beyond its limits.
`outputBaseline` adds output partitions for writable consumers, accepting only
complete whole-directory snapshots like `snapshotProof`. `remainderCount` and
`remainderHash` digest every captured entry outside all `outputPaths` roots;
`outputs` holds one `{path, entry, descendantCount, descendantsHash}` record per
compacted, sorted output root over its captured strict descendants. Compacted
capture records no absent output beneath the workspace, so the projection
derives a missing `entry` only when the nearest captured ancestor inside the
workspace is a directory. File or link ancestors and uncaptured coverage are
blockers that fail closed. Derived records exist only in the projection; capture,
entries, `entryCount`, `entriesHash` and both fingerprints stay as captured.
Records are bounded by frozen output declarations rather than tree size.

## Lifecycle Selection

The runner's private `workspace.js` selects descriptor-owned workspace/lease
requirements before Git inspection and binds directory policies through this
capability. Authoring explicitly selects Git for commit plans or the directory
lifecycle for custom plans. Execution selects the same lifecycle explicitly.
Preliminary boundary discovery selects only the workspace policy; execution
parses declarations through a confined task-input capability after project
configuration and run overrides resolve, before Git inspection.
It is the directory inspection foundation for custom planning/execution, audit
and init. Custom authoring, execution and audit consume it; init publishes reviewed setup. Git snapshots remain Git-owned.
`inspect` accepts an existing `workspacePath`, external `stateRoot`, optional
`taskPath`, and arrays of `inputPaths`, `sourcePaths`, `outputPaths`,
`configurationPaths`, `artifactPaths` and `infrastructurePaths`. Relative paths
resolve from the workspace. Reads require existing paths; outputs, artifacts,
infrastructure and state may name missing destinations. Duplicate/descendant
read declarations collapse to their declared parent without granting writes.
Outputs must be proper workspace descendants disjoint from all protected
declarations and control trees. State is disjoint from workspace, task,
infrastructure, declared read trees and discovered controls. Inspection grants
no provider access, retrieval, publication, Git effect or write authority.

## Declarations and Selection

Optional `inspectionPaths` selects literal workspace-confined file or directory
roots, including missing paths; `[]` selects no ordinary source content. Omission
selects the whole workspace. Optional `excludePaths` prunes literal
workspace-relative subtrees; duplicate/descendant declarations collapse, dot-dot
components and absolute exclusions fail, and no glob expansion occurs. Both
declarations are normalized before recursive discovery and frozen with the
inspection. Selected roots become absolute; exclusions remain workspace-relative
for reconstruction. Real routing ancestors remain pinned. Selected leaf links
are captured only when their resolution stays in selected or protected trees.
Optional boolean `inspectionFilesOnly` requires explicit `inspectionPaths` and,
when true, restricts every selected root to a regular file, leaf link or missing
path. Directory replacements fail before descendant reads at admission, control
discovery, link resolution and capture, including after reconstruction. The
constraint remains frozen with the declarations and binds snapshot fingerprints
and unchanged checks; omission retains the existing directory-root behavior.

Excluded leaves and descendants receive no metadata/content reads or traversal.
Their routing ancestors must be real directories or missing, and exclusions
cannot hide exact selected roots, required input/source/configuration/task/
artifact/infrastructure declarations, authorized outputs, reserved control
components, discovered control boundaries or required link dependencies.
Controls in selected trees, their routing ancestors, explicit protected trees
and output roots retain discovery and protection. Excluded trees are opaque;
undiscovered controls inside them grant no authority. No selection grants reads,
outputs or state storage there, and state remains disjoint from the entire
workspace. Omitted declarations retain the previous whole-directory behavior.

## Controls and Link Confinement

Filesystem discovery protects `.git`, `.codex`, `.claude`, `.agents` and
`.claude.json`, including nested controls and enclosing repository controls for
the workspace and declared external paths. Discovery also inspects protected
control directories for nested Git pointers and their external metadata,
including dependencies reached through other metadata directories.
Bare Git layouts are recognized by `HEAD`, `objects` and `refs`; their entire
metadata directory is protected and cannot contain the workspace.
Bounded regular-file reads resolve Git `gitdir:` and `commondir` pointers to
their real metadata directories without executing Git, rejecting aliases before
normalizing pointer dot segments. Arbitrary ancestor home
directories grant no provider-storage reads; their existing provider controls
still exclude overlapping state storage, including resolved alias targets.
Canonical provider-control targets overlapping the workspace are protected
against output authority; unrelated external provider storage is not captured.
Ancestor provider aliases resolve component by component and reject writable
output or state dependencies, including hops erased by later dot segments.
At the workspace root, its descendants and enclosing-repository ancestors, a
symlinked `.codex`, `.claude`, `.agents` or `.claude.json` is an internal
provider-control alias resolved by the same component-wise resolver. Its
canonical target must be a real directory with real ancestors strictly inside
the link's parent, outside Git metadata, not containing the workspace and
disjoint from state storage. Discovery then protects both the link and that
target and traverses the target for nested controls; the alias grants no reads,
outputs or mutable roots. Escaping, parent-equal, dangling, cyclic, file,
special-file and Git-metadata targets fail with control-specific diagnostics,
and a symlinked `.git` remains rejected as a non-ordinary Git control. Full
`inspect` still rejects any alias among its control bindings, because those
bindings feed directory workflows and provider projections; only the
controls-only `inspectControls` query accepts them.
That query reserves every control-name component in exact infrastructure
destinations, including nested components whose parents do not yet exist.
Routing directories remain pinned by identity and mode, while links and files
retain full metadata checks. Unrelated sibling creation outside inspected trees
does not invalidate alias resolution; inspected trees retain their complete
listing and metadata race checks.
An optional `reacquisition` makes that query record route evidence (`null`) or
bind a fresh attempt to earlier evidence, returning `{controlPaths, evidence}`
for the same normalized declarations; omission keeps the plain sorted result
and the short-circuit listing guard. Every routing probe (bare markers, the
enclosing `.git`, each control name and `commondir`) is normalized by basename
and stat alone: missing, full metadata for links and pointer files, otherwise
kind and identity, so directory timestamps never enter evidence. A confined
pointer read must observe its selecting probe. Discovery verifies the regular
file through a metadata-only descriptor before opening that pinned inode for
reading. Each inspected or queued directory carries the binding verified by
its selecting step: the probe
identity, the last resolved pointer component, a bare parent captured with its
markers, or an alias's final resolved hop, whose first hop must match the
selecting link probe. Later inspection and opening must match it, as must an
earlier visit of that directory reached first through a listing or route. Scope,
pointer, metadata, alias and listing entries are keyed by kind and path; a
listing binds its opened identity, realpath, subdirectory names and routing
entries, and must agree with that attempt's probes, while ordinary files such
as lock files are not evidence. Only a controls-only listing guard failure whose
captured realpath, identity, size and link count are unchanged, with passing
ancestor bindings, is retry-eligible; it carries the declarations, raced
listing, entries so far and accumulated protected paths. A bound attempt must
reproduce every earlier entry. Any other change fails closed, and
`classifyControlFailure` distinguishes `listing_race` and `binding_changed` by
class only.

Full `inspect` accepts its own optional `reacquisition`. Set it to `null`
to record `controlEvidence`, or supply prior evidence to bind a replay. The
evidence binds the complete normalized declarations, including workspace and
state paths, inputs, sources, configuration, artifacts, infrastructure,
outputs, task path, inspection paths, file-only selection and exclusions.
Replay requires equal declarations and the same control route entries.
Omitting the option returns the ordinary inspection without route evidence.

`verifyControlRoutesSync({ evidence })` rechecks evidence captured by either
query. Each recorded listing binds subdirectory names and routing entries, so
a new directory can invalidate the proof without traversal. The recheck reads
probe and scope bindings, pointer text and resolved targets, and each bounded
alias walk with its hop identities and ordered link observations. It pins and
verifies each pointer as the recorded regular file before opening the pinned
descriptor path for reading. The recheck uses synchronous reads of the
recorded routes and can recheck the same evidence repeatedly without consuming
it.

The state location's existing ancestors are also inspected for control overlap.
Git and shared metadata targets inside the workspace remain protected; unrelated
external state-ancestor metadata is traversed for nested Git pointers without
adding read or snapshot scope. This traversal preserves state-only scope through
pointer dependencies and terminates cycles.
Reserved output components stay
forbidden even before their control paths exist. Workspace roots cannot be
inside reserved control components, including outside Git repositories. All
declared ancestors must be real directories; aliases in declarations/ancestors,
multiply linked regular files, undecodable names and special files fail closed.
Snapshots hash link text without reading linked file bytes and confine
resolution to the declared tree or explicitly bound protected trees. Real
ancestors may connect those trees without granting reads of their other
children, supporting `.claude/skills` links to protected `.agents/skills`.
Unbound intermediate hops, escaping, dangling and cyclic links fail.
Absolute targets re-enter their selected root through the same component checks
before processing any suffix, preserving file-only constraints and root dependency evidence.
Resolution dependencies participate in snapshot
race checks; snapshots return sorted `linkResolutions` alongside entries so
output consumers can bind readable dependencies outside a selected subtree.
Omitted-scope entry and input fingerprints remain unchanged.
Links cannot cross writable boundaries in either direction, including
through intermediate resolution hops.

`snapshot({inspection, signal, onProgress})` rechecks pinned ancestors and control
bindings and captures the selected workspace roots plus protected declarations
and authorized outputs, pruning exclusions before descent or hashing. On the
current Linux runtime, pinned directory descriptors through `/proc/self/fd`
anchor enumeration and regular-file reads; unavailable descriptor access fails
closed. Handle/path metadata and directory listings are checked around reads
and again before completing capture, including missing-path ancestor bindings.
Workspace and protected-path identities remain pinned throughout capture.
Results contain sorted metadata and hashes, never file bytes. Content
fingerprints bind paths, kinds, modes, sizes and content; separate identity
fingerprints also bind inodes and file timestamps. Explicit scope declarations
participate in both fingerprints and the unchanged guard, even for an empty
selection; legacy omitted-scope fingerprint construction stays unchanged.
`inspect(declarations, {signal, onProgress})` and snapshot accept an optional
AbortSignal and awaited progress hook. Control descent, per-entry capture,
regular-file read chunks and final verification check cancellation, closing owned
handles on interruption without writing source content. Progress contains only
`phase` (`controls`, `capture` or `verify`) and an increasing `completed` operation
counter, emitted at phase changes and every 128 checkpoints. Hooks grant no
filesystem authority; cancellation preserves the signal's reason. These options
remain transient and never enter frozen declarations.
`snapshotInputs({paths, stateRoot})` captures only explicitly declared read trees
with the same confined, race-checked reads and ancestor bindings. It rejects
state overlap and grants no reads of unrelated workspace content. Supplemental
commit-authoring criteria and sources use this narrower capture while Git owns
the repository snapshot and mutation guards.
`assertUnchanged({before, after})` rejects content or identity drift; explicit
`allowOutputs: true` permits only declared outputs and newly required parent
directories, preserving unrelated files and all protected inputs. A compact
`before` baseline is compared against a complete `after` snapshot by
recomputing the same digest over its entries, the complete equality applied to
legacy full baselines. Compact baselines reject `allowOutputs` and malformed
counts, digests, fingerprints or retained link evidence. Output partitions, when
present, require well-formed counts and digests and records whose paths equal
`outputPaths`; they never grant output changes, which stay with complete
transient snapshots and the bound protected fingerprint. Filesystem
injection supports deterministic race tests without Git or providers.

## Capture and Mutation Guards

Directory lifecycle protected fingerprints exempt only declared outputs and
artifacts. A task root coinciding with or containing the workspace never exempts
other project content; runner-owned task artifacts must be declared explicitly.
Live capture verifies directory timestamps as well as shape, identity and link
bindings. Compact baselines digest the persisted entries, which omit directory
timestamps. A transient create-and-remove can therefore invalidate a live capture
even when a later compact recapture is equal. The original
`ERR_WORKSPACE_SNAPSHOT_RACE` establishes a failed capture without attributing
its cause or establishing lasting drift.

## Snapshot race evidence

Failing checks retain the first workspace guard and its checked paths privately
on the error. Inspection and snapshot capture discard the paths after deriving
all containing declaration scopes. The resulting scopes are sorted and unique.
`external` applies only when a known checked path has no containing declaration.
An unmarked race has no workspace evidence.

The workspace guards are `control-directory`, `control-alias`, `control-file`,
`control-file-parent`, `control-set`, `capture-file`, `capture-directory`,
`capture-link`, `capture-root-parent`, `capture-binding`, `capture-dependency`
and `directory-open`. Control-set evidence uses the symmetric difference; a
parent check uses the parent path. The scope vocabulary is `workspace`,
`inspection`, `input`, `source`, `configuration`, `artifact`,
`infrastructure`, `output`, `task`, `state` and `external`.

`describeSnapshotRaceDetail` exposes the validated lifecycle labels or null,
plus available guard, scopes and read-only adapter turn result. Workspace
evidence remains available without lifecycle labels. No path, name or raw
cause crosses this boundary. The original guards and the shared two-key
snapshot-race contract retain their behavior.

The Linux one-pass control scan also keeps the first control-directory
comparison that fails. It compares metadata first and resolves the held
directory path only when the metadata matches. Controls-only inspection
converts checked paths to declaration scopes before returning the original
refusal to Runner.

## Confined Text Reads

`readFile({path, projectPath, optional, maxBytes})` confines text input reads to a real
regular file beneath the supplied root, reusing descriptor-anchored snapshot
reads with no-follow, nonblocking opens and read-race checks. Only an absent
optional file returns null; aliases and special files fail before content reads.
Optional `maxBytes` bounds the descriptor-anchored read, including growth races;
omission retains the existing safe-integer maximum.
