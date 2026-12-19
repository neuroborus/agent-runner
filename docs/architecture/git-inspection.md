# Git Inspection and Measurement

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

## Capability Boundary

The Git capability lives under `src/git/` behind its public `index.js`. The
small index exposes only the service factory, the read-only snapshot-change
normalizer, the shared safety error, and the Git-owned `isolateGitEnvironment`
rule; its private service composes command execution, content and snapshot
inspection, change measurement, complete source selection, exact source
materialization, commit verification, and polishing handoff modules without
exposing their implementation contracts to root consumers. The isolation rule
removes `EMAIL` and every case-insensitive `GIT_*` name and disables terminal
prompts. Snapshot identity queries and both provider local-commit executors
share it, so identity availability, fingerprints, commit authorization and
verification follow the configured identity that the executor actually uses.
Other Git queries keep stripping only repository redirection, and check-in
hashing keeps its existing dedicated isolation unchanged. Legacy evidence
captured under ambient identity or configuration-source overrides fails closed
through the existing identity guards.

Git observation uses the platform facade for native path resolution, metadata,
canonical-name checks, no-follow regular-file reads, raw link-byte reads and
descriptor-relative directory probes and listings. Git owns the probe order,
path acceptance, error mapping and durable fingerprints. Git also owns which
paths and absences a proof retains, byte limits and when to reread. The Linux
adapter identifies the native null device. Git decides where that device is
admissible in a proof. Unsupported platform observations report
`ERR_GIT_UNAVAILABLE`.

### Windows repository routing

The Windows service admits `resolveProject`, `worktreeFingerprint`,
`inspectHead`, and the pure `readOnlyChanges` diagnostic. It refuses the
other operations before starting an observation, allocating scratch, or
requesting authorization. CLI, Runner, and MCP product admission remain
closed.

Git walks the requested directory's held ancestors through the Platform
inspection session. It binds the exact `.git` marker, any Git directory
pointer relative to its marker's parent, and any `commondir` and linked
`gitdir` backlink relative to the per-worktree directory. A backlink must
identify the same held marker. Alias spellings, DOS aliases, reparse hops and
bare layouts fail closed. Pointer components are verified before applying
later dot segments. The effective worktree must be the held marker parent.
Its routing fingerprint contains directory and marker identities and the
pointer byte digests. Mutable HEAD, refs and index bytes do not enter that
fingerprint.

Child-free config reads bind system, global and common config in precedence
order, expanding bounded unconditional includes at their point of use.
System config must be explicitly disabled or explicitly located. Global
config uses an explicit file or the Git home and XDG sources. Both explicit
environment overrides require literal drive-rooted paths.
Direct local and expanded settings must both establish a non-bare SHA-1
files layout with the default or format version 0. Git resolves
`core.worktree` literally, using the Git directory for a relative value.
Unproved redirects, conditional includes, extensions, per-worktree config
and config injections fail closed. HEAD inspection also requires disabled
system attributes and binds the effective global attributes and excludes,
worktree root attributes, and common info attributes and excludes. An
alternate object route fails closed.

HEAD observation reads the held HEAD, relevant loose ref and packed refs.
A packed-ref file marked `sorted` must list ref names in strict byte order.
A symbolic HEAD is unborn only when both stores prove the branch absent.
For a resolved ID the service first probes the corresponding loose object.
Bounded inflation, the object header, declared size, and SHA-1 must verify
before Git extracts the UTF-8 subject. For a pack-only commit, Git checks the
held literal index for standalone storage, verifies the pack directory
listing, and selects a SHA-1 pack index containing the ID. The held pack
and its index must agree with their contents and names. The directory
membership, selected files, loose-object absence, and original routing and
configuration stay bound through verification after child closure.

Git asks the adapter to seal the selected pair and a minimal detached layout
derived from the held object ID. For packed HEAD inspection from plan
execution, it passes the held task directory as an additional exclusion.
The object-only query needs no worktree files,
literal index projection, or live config and ref files. It supplies explicit
projected Git, worktree, and object paths with isolated home and config,
disables prompts, optional locks, replacement objects, lazy fetch, and all
protocols, and admits no helper process. Environment names are folded before
Git applies config-source precedence or suppression. Case-insensitive
duplicates and config injections fail before launch. On Windows the adapter
checks the final projected home and explicit Git controls and verifies that
the LPAC token cannot open the caller's live Git configuration. The child corroborates
the held ID by returning one bounded commit record of the declared size.
Git hashes the canonical commit header and decoded payload and compares
the SHA-1 with the selected ID before extracting a subject. Malformed HEAD,
ambiguous refs, split or sparse index storage for a query, unproved object
routes, and unsupported or oversized packs fail closed.

The exact index bytes or their proved absence remain evidence independent of
routing identity. Semantic index evidence awaits the scoped source-selection
milestone. The [Windows sealed queries contract](windows-sealed-queries.md)
owns native path operations and sealed query custody.

Git repeats every required name query and exact miss, including the branch
ref probe, before the Platform session verifies held names and rereads
retained bytes. This order catches metadata writes during name replay. Every
held routing directory keeps its opening volume, full FileId, and creation
time through verification. Incidental last-write and change timestamps can
drift on traversal-only ancestors. A parent whose exact miss matters must
keep its full observation stable across closing replay and byte verification.
Deliberate control listings and retained files still require strict
stability. Material drift rejects the result and the session retires before
settlement. A held-input session close failure rejects an otherwise
successful query. If the sealed query already failed, Git preserves its
`ERR_GIT_UNAVAILABLE` wrapper and cause and adds a fixed close diagnostic.
See the [Windows Git native receipt](../testing/windows-git-acceptance.md)
for the exact milestone cases.

Git-content observation never invokes Git inside a content-selected nested
directory. The command boundary disables submodule recursion, and observational
status/diff commands ignore submodule worktrees. Independently, literal HEAD
and index metadata reject gitlinks, including unchanged, deleted, ignored,
index-hidden and allowed paths; an explicit measurement/source baseline is
checked as well. Suppressing submodule inspection cannot establish cleanliness.
Metadata-only checks reject `.git` markers and bare `HEAD`/`objects`/`refs`
layouts in selected source ancestors and directory candidates. Ignored untracked
trees remain pruned by Git. Descriptor-anchored directory probes never interpret
nested configuration or follow Git pointers; handle/path identity and metadata
are rechecked after content reads. A missing marker grants no later execution
authority. Substitution races fail with `ERR_GIT_SNAPSHOT_RACE`.

Gitlinks and embedded repositories fail closed with bounded
`ERR_UNSUPPORTED_GIT_PATH` diagnostics in snapshots, content/path fingerprints,
measurement and source projection/selection. Their rejection also blocks
post-turn acceptance, preservation, commit verification and polishing handoff;
it grants no cleanup, recovery or Git authority. Ordinary file/directory
replacements, unfollowed leaf links, immutable object reads and staging-independent
content hashes retain their supported behavior. Supported snapshot, selection
and measurement shapes and fingerprint construction remain unchanged, so no
durable migration is needed. Historical gitlink measurements, completed
provenance and consumed effects remain historical evidence; they cannot approve
a currently unsupported workspace or authorize replay.

Plan progress publication uses `git.inspectPathMetadata({projectPath, path})`
for repository-local destinations and temporary files. It reports tracking in
the index or HEAD and applies ignore rules to the literal filename. Scoped
filesystem probes cover the target and its ancestors. Exact ancestor entries
in both the index and the replacement-disabled HEAD tree are checked for
gitlinks. The index lookup keeps sparse directories collapsed and uses literal
tree queries when an ancestor's sparse entry contains the target. Older Git
versions without sparse listing support use the same path scopes on ordinary
indexes. The fallback selects the real index and runs its listing without
object access or transport, using an object-denial location supplied by the
platform adapter. Git cannot read unrelated trees for a sparse expansion. It
accepts only a clean Git result, including empty stderr, because Git can report
a missing tree even when the listing exits successfully.
Callers that need change classification continue to use `git.inspectPath`.

## Complete Source Selection

`git.selectSources({projectPath, expectedSelectionFingerprint?, signal?})` resolves an
existing worktree and enumerates complete current sources independently of the
changed-path snapshot. `trackedPaths` is the sorted union of the literal HEAD
tree and index entries, retaining staged-deletion names and ignored tracked
files. `untrackedPaths` adds only non-ignored untracked files. Git's
`ls-files --others --exclude-standard` prunes ignored untracked trees; Node does
not recursively enumerate source directories. HEAD tree enumeration disables
replacement objects. Strict UTF-8 decoding preserves literal names, including
leading U+FEFF. Unchanged, assume-unchanged and skip-worktree files are selected
and read from the working tree by subsequent workspace capture, never from
staged blobs.

The immutable result includes canonical `projectPath`, `head`, the existing Git
`indexFingerprint`, relative tracked/untracked/deleted path lists and an
`inspection` declaration containing absolute `inspectionPaths` together with
`inspectionFilesOnly: true`. Consumers pass this complete declaration to
workspace inspection; file paths alone lose the leaf constraint. Missing tracked
files and missing tracked ancestors remain explicit missing inspection roots. The
`selectionFingerprint` binds these declarations and provenance, not file bytes
or content approval. Selection checks membership/provenance and file kinds
twice; callers reselect with the saved fingerprint around confined capture and
on reconstruction to reject membership, deletion or index/HEAD drift with
`ERR_GIT_SOURCE_SELECTION_CHANGED`. Workspace capture separately owns content,
identity, routing/control bindings and link resolution; a frozen file list alone
cannot detect newly appearing untracked sources.

Leaf symlinks remain links and grant no target reads at selection. Routing
aliases, special files, file/directory replacements, unresolved index entries,
gitlinks and embedded repositories fail closed rather than becoming recursive
inspection roots. Git snapshots and measurement also reject gitlinks and
embedded repository candidates. Selection neither
initializes Git nor writes source, index, refs, remotes or identity, and grants
no provider, staging or commit authority. Ordinary-directory consumers remain
Git-independent. Cancellation interrupts path classification and Git commands;
selection waits for child closure, including all concurrent index reads.
Audit activates this selector through its descriptor-owned source settings.

## Change Measurement

`measureChanges({projectPath, baseHead, expectedContentFingerprint})` measures
the final worktree against the caller-verified immutable step-start commit
(or null for an unborn baseline). Existing staging-independent source inspection
discovers changed paths and verifies the candidate fingerprint before and after
measurement. Only discovered change candidates and index-hidden paths are read;
the latter retain the existing content checks. Each changed path is counted
once, including new non-ignored files, regardless of partial staging or
index-only bytes. Replacement refs cannot reinterpret the baseline. Guarded
reads supply raw baseline and worktree bytes to deterministic shortest-edit
line counting using Myers' algorithm, without temporary files, external diff
helpers or text conversion.
LF terminates a line; raw bytes, CR and missing final newlines remain significant.
Text additions and deletions sum to `changedLines`; a NUL in either side's first
8,000 bytes marks a binary path, reported separately in `binaryPaths` without
invented line counts. Symlinks contribute their target text without following
it. Gitlinks and embedded repositories reject measurement with
`ERR_UNSUPPORTED_GIT_PATH`; `gitlinkPaths` remains in the result shape as an empty
array for supported new measurements. Saved nonempty historical measurements
retain their meaning. The sorted `changedPaths` bind assessed scope
without reading unrelated files. Content drift rejects the measurement. This
capability does not stage, invoke agents or validation, assess thresholds, or
change workflow eligibility.

## HEAD Observation

`inspectHead` reads the current commit object ID and that immutable object's
subject, including unborn HEAD as `{head: null, subject: null}`. Plan execution
uses this observation before writable entry and ahead of generic resume or
interruption drift handling. An exact leading-plan subject already at HEAD, or
external HEAD movement from the saved baseline, requires plan revision without
adopting the commit. Consumed runner-authorized commits settle verification-only
first; only that verified settlement changes plan progress.

## Read-only Change Diagnostics

The Git capability alone defines the read-only snapshot change domains, in
comparison order: `head`, `branch`, `refs`, `tracked-content`,
`untracked-content`, `index`, `remote-configuration`, and `identity`. Its pure
normalizer accepts only one to eight unique known labels and returns them in
canonical order, otherwise `null`; the service's `readOnlyChanges(cause)`
applies it only to `ERR_READ_ONLY_REPOSITORY_CHANGED` and runs no Git command.
Polishing and plan execution persist the result as the optional
`pause.snapshotChanges` of `read_only_agent_mutated_repository` only when their
safety facade offers that accessor. Root pause validation, including pauses
retained by operator stops, rejects any value the normalizer would change, and
pipeline validation accepts it only on that reason and code. Absent labels mean
the diagnosis is unavailable, so state versions are unchanged.

The Git capability also fingerprints the canonical worktree, its `.git`
marker, and the resolved Git and common directories for certified plan-execution
recovery. It checks routing and filesystem identity across the observation
without binding mutable worktree content, refs, or index bytes. Plan execution
binds this proof at the terminal Reviewer turn start and verifies it under the
worktree lease before certification or settlement.

## Polishing Completion Proof

The Git capability brackets the existing terminal read-only snapshot with
confined literal observations. It retains and checks the snapshot’s exact
selection without an added worktree diff. It
binds effective Git paths, object and index storage, refs, configuration,
attributes, ignore sources, and the filesystem inputs of final membership.
Local-only reads disable replacement objects, lazy fetch, transports and
optional locks. Added fingerprints use listings and confined reads. Literal
and staged comparisons use Git's owner-execute mode. The persisted fingerprint
retains its existing mode representation. Polishing records a separate
Git-mode fingerprint at finalization and verifies it during confirmation and
handoff. Owner-execute differences on hidden paths enter only that mode proof
when they leave the historical content unchanged. Plan-execution staging
verification retains the mode comparison of its authorized content fingerprint.
When a symlink replaces a directory, the proof binds the symlink as a leaf and
records its former descendants as absent without looking through the link.
A proof-scoped metadata reader supplies tracking and ignore status to the
existing confined configuration and guidance consumers. The retained guard
reads only previously bound paths immediately before journal publication or
native staging. See the [polishing handoff](../../pipelines/polishing/docs/handoff.md).
