# Claude Native Initialization and Storage

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

## Native Initialization

Native turns start in a mode-0700 `native` directory within their journaled
adapter allocation, rather than in the task workspace. The public CLI's atomic
staging initialization can create `.claude/.cc-writes` there before any sandboxed
tool starts; a command-only projection cannot contain that earlier effect.
Claude omits `--add-dir <workspace>` for explicitly declared ordinary-directory
read-only turns. Git and declared-output turns still register the workspace.
Fixed system instructions require absolute workspace paths for file tools and
reading applicable workspace instructions. Before each sandboxed command Claude
prepares staging under its session cwd. With workspace registration and without
cwd retention, it adopts a command's projected workspace cwd inside the declared
root, so a later command creates an empty mode-0700
`.claude/.cc-writes` in the workspace. Launches force
`CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR=1` in both the isolated process
environment and inline settings, overriding inherited values, with the intent
of keeping subsequent staging in the private native directory. On 2026-12-12,
in selected source-only Claude Code 2.1.345 observations, both retained-CWD
variants completed `pwd`, an absolute `Read`, and `pwd` without native refusal.
The adapter then rejected source snapshot and control drift after
`.claude/.cc-writes` appeared in the first tool interval. The writer and
effective storage selector remain unresolved. The
[retained-CWD acceptance procedure](../../testing/native-acceptance.md#retained-cwd-source-regressions)
requires both selectors to pass on the same clean exact commit for linked and
sparse containment. Historical cause claims require a separate writer and
path-resolution witness. Live and release acceptance remain separate.
Launches also force `CLAUDE_CODE_DISABLE_BACKGROUND_TASKS=1` in both the
isolated process environment and inline settings so tool work completes in
the foreground before the result. Conflicting inherited values are discarded;
inline settings override ordinary user/project settings without editing them.
Native managed-policy precedence remains intact, and strict stream rejection
remains the backstop for post-result traffic or duplicate results. Long commands
may stop at the native Bash timeout instead of becoming background tasks.
Unfinished or timed-out required checks cannot pass finalization; a result alone
does not establish completion. Runner-trusted execution retains its separate
authority. The operator-owned native differential in `docs/TESTING.md` compares
the same policy with background execution enabled, releasing an owned FIFO only
after the first result and requiring actual late effects and rejected traffic.
Repaired turns require successful effects before the sole result; unsupported
background and started-but-timed-out requests cannot create late effects. This
proof supplements the source-shaped cwd differential and does not identify the
cause of historical protocol failures.
Native profiles, authentication and session storage stay in their
existing locations; continuation and forks still select the exact native session
ID. Native startup and workspace roots both receive read-only command-preparation
reservations. Projections discard self-mounts of owned startup content and
incidental provider write mounts, including the selected configuration directory's
`.cc-writes`. Commands retain the real workspace cwd and the original exact
workspace, output, input and control mounts. No source placeholder, control
filter, additional writable mount or source cleanup is introduced. Both isolation
probes exercise separate native/workspace cwd projection.

## Private Command Storage

Commands receive an empty, read-only HOME/config projection with private
namespace-local temporary, cache, and runtime directories. The real provider
HOME, authentication environment, selected config directory, and session store
remain separate and unchanged. Provider temporary scaffolding and the fallback
filter's temporary files belong to the same allocation. New allocations live
beneath the fixed platform temporary location without consulting ambient
temporary variables, as Codex workspace storage does. This keeps the provider
`TMPDIR` short enough for the Unix sockets Claude binds there: Linux socket
paths hold at most 108 bytes including the terminator, and a nested ambient
temporary root left no room for a bridge socket name. Recorded allocation
roots, including earlier ambient ones, still recover and clean up unchanged.
Probes exercise the projection launcher too; the contract revisions are
`claude-isolation-v6` and `claude-command-boundary-v15`. These identities bind
the complete policy including cwd retention and foreground lifecycle enforcement;
old receipts cannot authorize it. Existing runs retain immutable receipts and
budgets; adopting the new policy requires a fresh run rather than rebinding evidence.

## Journaled Allocation

Before publishing `allocating`, the adapter resolves protected-path exclusions
and opens the canonical target of `/tmp` without following a final symlink. It
creates the mode-0700 per-user root relative to that descriptor and matches the
opened root to its canonical entry, including when a concurrent allocator
created it. The adapter syncs the temporary parent and rechecks that its
canonical path and both names for the root still match the pinned directories.
A sync failure or identity mismatch before intent returns the preparation
error, leaves the journal untouched, and preserves the shared root.

For read-only requests, the adapter may claim allocation-time provenance.
The pinned root's descriptor must match a same-device tmpfs mount row that
contains the root, with no mount at or below it and two matching table reads.
A readable boot ID completes the claim. Runner stamps the intent only for
authorized read-only access and the current turn's own active observation
attempt. The allocated record must repeat the stamped intent's boot and
filesystem claim. Missing proof leaves the allocation on its ordinary path.

After publishing `allocating`, the adapter creates the private child relative
to the pinned root, syncs the root, and publishes `allocated` with the child's
device and inode. The optional `onResource` request callback publishes both
records. The stop monitor serializes that callback with process and stop-activity
writes. Cancellation does not cancel cleanup persistence.
`storageForbiddenPaths` supplies the task/state exclusions in
addition to cwd. The existing execution-resource slot holds the frozen adapter
preparation identity in `commandIdentity`; this identity never selects or
attests a trusted validation command. A provider descriptor may register one
unique resource identity and recovery hook. The runner dispatches retirement
cleanup through this hook without provider branches or changes to Codex.
Live directory cleanup and recovery add current filesystem-discovered controls
to the cleanup exclusions using the same inspection selection and subtree
exclusions, even when frozen input files are missing. Cleanup never falls back
to an unrestricted workspace traversal. An allocation newly referenced by a
control pointer remains retained until that overlap is resolved.

## Cleanup and Recovery

Cleanup verifies the host, canonical private root, owner, permissions, and child
identity, pins the root descriptor, removes only the recorded child, syncs the
parent, and journals removal. Missing children permit interrupted-removal
recovery; replaced or unverifiable storage remains blocking.

### Verified volatile absence

Ordinary action-free resume can clear a retired read-only allocation whose
per-user root disappeared across a boot change. The
[journal certificate](../recovery/journal.md#volatile-absence-certificate)
binds the allocation to its own
quiescent attempt and the exact durable process retirement. Claude checks for
the root through a pinned temporary-parent descriptor before discovering
controls. A present root takes the existing identity-verified recovery path.
An absent root requires a verified tmpfs parent and available, disjoint
filesystem views for the missing root and every exclusion, including resolved
Git metadata and provider controls.

The pre-append confirmation replays control discovery once against the sampled
routes. It then synchronously reads the mount table twice, rechecks the
recorded routes, and revalidates the exclusion bindings and pinned parent. A
closing mount read covers that work. The provider checks the recorded routes
and canonical parent again after the closing mount read, then requires
anchored `ENOENT`. A refusal retains custody and the proof is tried only once.
The clear writes only the journaled storage settlement. A pending stop takes
precedence and its existing reconciliation owns cleanup.

### Identity-verified cleanup

Before removing an existing child, cleanup checks mount evidence bound to the
pinned root. On every pass the root descriptor must name the recorded path and
identity with the user's ownership and mode 0700, and the child, opened
relative to it without following links, must keep its recorded identity, owner
and mode 0700. Some checks never need the mount table
and always run: spelling and canonical overlap between the allocation and every
exclusion, parent and child identity, and equal parent and child descriptor
mount IDs whenever both are readable. Each binding is classified on its own:
the parent's descriptor mount ID, the allocation, and each exclusion. A read
error or a missing `mnt_id` field leaves a descriptor ID unavailable. A
repeated or malformed field is a contradiction. A location is unavailable when
its ID is unavailable, has no row, or names a row with a path root on another
device. An unreadable table skips only the checks that consume its rows.

With a usable table, a mount at or inside the allocation refuses, as does a
mount point on a missing tail. Every row whose mount point equals an exclusion
path is first checked for an opaque root, which refuses on any device. Each
remaining row is a known backing view and is compared with storage. It proves
the exclusion only when the exclusion's descriptor ID names that effective row
with the same device; a disjoint row alone, or a descriptor naming an ancestor
row, leaves the exclusion unavailable. That ancestor row's same-device view is
still compared with storage.
Nested views beneath any binding are compared too, and nested opaque roots
refuse. So do table parse failures, an opaque descriptor root, a path outside
its mount point, and any known view overlap. The result is `proved` only when
the table is usable, the parent and child IDs are readable and equal, and the
child and every exclusion name their own effective rows with disjoint views.
Any other non-contradictory result is `unavailable`. A second pass must
reproduce the same table text, entry identities, classes and values; lost,
gained or changed evidence refuses. A refusal removes no byte and keeps the
record, so retained-lease and cleanup-pending handling apply, and a retry
repeats every check. Both classes then use the unchanged identity-checked
recursive removal, which the check does not confine. Allocation and the
private mount-aware remover are unchanged. Cleanup occurs
only after process and descendant retirement, before a response, fingerprint,
trusted validation, or commit executor can be accepted. Owner-loss resume and
operator stops use the same adapter cleanup under exclusive leases. A still-live
runner retains its private run/worktree lease handles after resource cleanup
failure; a sequential retry revalidates the run token through the state mutation
boundary before reuse, retaining the handle if inspection itself fails.
Concurrent resumes and other owners remain excluded, and stale revisions remain
errors. Restart uses normal identity-based owner reclamation.
`ERR_EXECUTION_RESOURCE_UNVERIFIABLE` preserves the active checkpoint for
repository/effect reconciliation on resume. A fully cleaned pre-launch failure
uses `ERR_AGENT_ENVIRONMENT_PREPARATION` and the existing safe provider pause,
including proven not-started source-fork recovery. Errors retain only finite
`environment_preparation` or `environment_cleanup` class/checkpoint evidence.
A journaled `environment/cleanup-pending` activity distinguishes unfinished
adapter cleanup from a repository check without retaining raw diagnostics.
CLI status and `run_status`/`run_wait` project it while the journaled
allocation is unchanged ([user recovery](../../user/provider-recovery.md#claude-environment-cleanup)).
A stronger provider or containment failure is preserved; the root marks retained
resource ownership so pipelines cannot accept content or finish the turn over
it. Terminal provider failures are persisted as failed checkpoints while their
cleanup reservations remain owned; subsequent cleanup cannot replay the turn.
Process-proof uncertainty stays resumable. Consumed commit effects remain
verification-only.
