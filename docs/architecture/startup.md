# Immutable application startup

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

`src/runtime/index.js` is the public startup and immutable-payload boundary.
The thin bin entry imports only this standard-library capability. Private
`contract.js` owns bounded manifest and location contracts and takes the
Windows default location from the standard-library
`src/platform/runtime-location/index.js` facade, `files.js` owns
descriptor-bound reads and ancestor bindings, `payload.js` owns descriptor-bound tree
inspection and atomic preparation, and `bootstrap.js` selects the root before
dynamically importing its public `src/index.js`.
The standard-library-only `src/state/location/index.js` shares the existing
default state-root location and base with bootstrap. An explicit state root
uses its immediate parent as the base. `runtime/selection.js` reads
the bounded, private state-owned selection without creating storage. It lazily
loads `observeRuntimeProjection` from the standard-library
`src/platform/runtime-package/index.js` facade. The facade gets the held state
observer from the Windows runtime-package index and selects it through
`src/platform/host.js`. It returns `null` on other hosts, where selection uses
the existing descriptor-bound reader. The standard-library-only
`src/state/runtime-selection/index.js` shares projection validation and owner
classification between state admission and bootstrap. It also exposes the
reservation name and byte bound from the same contract used by the publication
writer. The `src/platform/process-facts/index.js` facade selects the
standard-library Linux or Windows process facts under `src/platform/linux/` or
`src/platform/windows/` through the `src/platform/host.js` selector to supply
identity, namespace and liveness probes. The Windows facts and their shared
`process-facts/powershell.js` binding stay standard-library-only and
side-effect-free at import and ship no asset; they start a bounded inbox
PowerShell reader only when an identity is requested. Normal startup verifies
the installed payload before observing state. It then verifies any selected
payload and Node identity before imports. It compares the selected application
name using metadata from the verified capture and retains the original
installation path for configuration fallback. Detached launches bypass this
selection and verify their exact frozen context. Unknown selection versions fail
clearly before any command; admission rechecks the selection under its mutation
boundary before effects, so a stale startup observation grants no admission.

An installed package requires the assembler's manifest, native-ESM metadata,
Node.js `>=24 <25`, the executable entry, runtime bootstrap, complete operator
guide and complete declared production dependency graph. The `src/runtime/`
index, bootstrap, admission, contract, files and payload modules are mandatory
manifest entries. The location, state selection, publication contract, process
facts and runtime-package facade with its transitive sources belong to the
bootstrap graph that uses them. Compatible older payloads continue to verify
against their own manifests. Every declared file's bytes and size must match,
along with executable status where the host represents it. Unlisted files and
directories, links, hard links, missing dependencies and changing inputs fail
closed. The manifest
is limited to 2 MiB, 10,000 files and 64 MiB of payload bytes. Its SHA-256 is the
payload identity. The optional outer `.agent-runner.json` is excluded from
capture and remains a configuration-owned mutable legacy fallback.

The public read-only `inspectInstalledRuntimePackage` entry in
`runtime/package.js` shares the manifest, content, metadata and
dependency-closure helpers in `contract.js` with `inspectPayload`.
Off Windows it returns the existing candidate projection. On Windows
`runtime/capture.js` validates the capture returned by the facade. The entry
verifies the on-disk tree through held NTFS anchors as described in
[Windows Runtime Package Inspection](windows-runtime-package.md). It creates,
publishes or selects nothing, and grants no startup, admission, activation,
update or detached-dispatch authority.

Linux runtime storage uses XDG data/home fallback. Creation pins every
real ancestor through directory descriptors, verifies private user ownership,
and uses only a fresh preparation beside the destination.
The storage root and immediate payload container must retain private user-owned
`0700` permissions whenever a stored payload is inspected or launched.
File and directory data are synchronized before publication. Completed files become `0400` or
`0500`, directories become `0500`, and the complete tree is reverified before
publication. Each fresh tree retains its unique
`payloads/.payload-<manifest-hash>-<UUID>` location. Publication atomically creates
an exclusive relative symbolic reference at `payloads/<manifest-hash>`; it cannot
replace an arriving entry, including an empty directory. Bootstrap reads that
reference without traversing it, accepts only a matching sibling name, and
verifies its unchanged identity and the complete unaliased tree. Pinned roots
and executables use the physical tree path, never the reference. Existing
payloads are fully verified and never rewritten. Concurrent complete
preparations converge on the same published tree. Interrupted or redundant
preparation directories remain separate; bootstrap neither adopts nor deletes
them, even when they contain a complete sealed tree. There is no cleanup daemon.
Preparation retains its directory binding and verifies each created entry before
sealing through its matching descriptor; substituted paths cannot redirect
permission changes.

On Windows, bootstrap uses the same held installed capture and validation as
package inspection. Stored reads bind the sealed tree to its exact publication
reference through `inspectStoredPayload`. When startup needs to materialize the
installed bytes, `publishRuntimePayload` settles that exact capture under the
adapter's held ancestry and returns the verified physical path after host
retirement. The default root uses `LOCALAPPDATA`, validated by the Windows
adapter, as its existing base. Explicit roots use their immediate parent as the
existing base. Bootstrap rejects application and control path overlaps before
publication. Windows path binding, ACLs and durability are owned by the
[Windows runtime adapter](windows-runtime-startup.md).

Only a checkout with workspace metadata and a real Git control entry is
development-managed. A present release manifest always selects installed
verification, even beside checkout metadata. Linked checkouts resolve to that source root. A missing
installed manifest cannot silently become development mode. The bootstrap freezes
one non-writable process context before application imports; duplicate module
graphs share that context through a process-local symbol. It carries the pinned
root/executable, original installation root, payload ID and Node identity, never
settings or run state. Configuration uses the original installation root only for
its existing absent-user-file legacy fallback. Direct source API imports do not
establish a bootstrapped process.

Every later application import and resource URL is rooted in the selected tree.
The MCP launcher rechecks its complete payload plus Node path, version and file
identity before spawning the pinned executable. Linux also compares the selected
Node file to the running `/proc/self/exe` identity. A bounded one-use internal
environment binding carries this tuple to the child, which verifies it before
application imports and removes it before provider/validation children can
inherit it. The existing runtime-compatibility token, leased revision admission,
durable ownership and same-key recovery remain separate mandatory gates.
Preparation grants no registry, update activation, migration or resume authority.

### Serialized runtime admission

`runtime/admission.js` stays standard-library-only and receives the state
capability from root composition. Installed CLI/MCP process lifetimes and Runner
create/run/resume calls verify their pinned payload and Node identity, then
register before effects and await retirement afterward. Development-managed
source calls bypass global admission. State effects use the immutable verified
descriptor rather than retaining caller-owned identity fields. Application,
project and task boundaries are checked before state creation, including
missing but confined paths.
The STDIO server handle exposes a settled-on-close lifetime promise; CLI keeps
its admission until transport closure, including startup failure or early EOF.
The MCP boundary closes the SDK transport when STDIO input ends or closes and
removes its input listeners when the lifetime settles.

The public CLI entry projects a runtime-prefixed admission or lifetime failure
as one stderr line through a private closed code-to-fixed-text map. A
recognized code is echoed exactly with bounded conditional guidance.
`ERR_RUNTIME_ADMISSION` also wraps non-runtime causes and keeps unknown
attribution; unrecognized, over-long or control-character codes render only a
fixed unrecognized line. No line attributes a stage or claims that earlier
request effects were absent, and error messages, causes and other properties
are never projected. Non-runtime errors, including non-string codes, are
rethrown unchanged. Exit status 1, stdout silence and original-failure
precedence are unchanged.

`state/runtime-admission.js` owns a bounded private `runtime-admission/runtime.json`
projection under the existing state root. It records the active and pending
payload identities plus explicitly registered users, their host, PID namespace
(`null` for a Windows owner), boot/start identity and operation UUID. Existing
action intents and leases bind each operation; the existing mutation boundary
serializes admission, retirement and activation. Runtime mutation claims record
the same owner form and classify each peer with the owner rules below before
any peer PID probe: a foreign claim refuses at once, only a dead or replaced
claim is removed, and live or unverifiable claims keep their bakery order, so
they block only while choosing or holding a lower ticket. A claim with
`namespace: null` is published only on managed private storage. Ordinary run
mutation claims retain their existing contract.
A write-ahead action records its expected projection revision and
outcome before atomic publication. Recovery completes a proved consumed write
without repeating it; intervening operations with uncertain consumption block.
Completed admission receipts cannot recreate retired users.
Activation and retirement receipts can be reconciled by a new owner only after
the original owner is proved dead or replaced. Admission never transfers an old
process association to that new owner.

Projection version 2 binds active and pending identities to their originating
activation operations. A consumed activation remains reconcilable after later
admissions or retirements while that exact selection and operation binding remain;
a superseding selection never authorizes replay. Version-1 records remain
readable but their pending identities acquire
no automatic selection authority. The first admission initializes selection.
Later admissions must match the active payload while users remain. Explicit
activation records a deferred selection while another positively associated
runtime remains live. After the last user retires, admission selects only that
proved pending payload, reconciling its original deferred action receipt first;
an obsolete racing start is deferred. A later successful explicit activation
supersedes any older pending request. Unknown ownership remains blocking.

Startup applies the same rule before imports. Version 1 and an unbound version 2
select active. For a bound pending operation, bootstrap first validates distinct
active and pending operation IDs, an active payload distinct from pending, and
the complete bounded user list: unique valid IDs, kinds and owner identities,
and runtimes exactly equal to active. Only then does it classify recorded
owners. A read retries a bounded number of times only after a proved
replacement. The descriptor-bound reader proves that a concurrent admission
atomically replaced the projection when the retired inode is unlinked with
unchanged identity, size and mtime, still holds exactly the captured bytes,
and the path names another file. A file changed in place fails closed, even
after a replacement or when a later rename follows an observed change. Only
initial absence means no selection. A projection, directory or ancestor that
disappears after the projection was observed fails verification. Windows uses the
[held observer](windows-runtime-startup.md#held-runtime-projection) and carries
the original directory chain, admission-directory identity and prior-capture
status into every replacement retry. Pending publication refuses with
`ERR_RUNTIME_RECONCILIATION_REQUIRED` before choosing a payload or importing
application code. Only serialized admission reconciles that publication.
Verified bytes from either reader follow the same parser and owner rules.
Startup keeps active while a verified user remains and
selects pending only after every association has retired or is proved dead or
replaced. Malformed, foreign, unsupported or unverifiable evidence fails before
any application import. The selection is an observation only; admission still
rechecks it, resolves races and records promotion under its mutation boundary.
This changes only the selector and admission record. It does not rewrite or
remove trees, restart a process, reload frozen configuration, migrate or resume
a run. Older software that cannot read the new projection must fail closed;
retaining old payload bytes is not persistence rollback authority.

Only recorded users are inspected, with the host's boot-evidence comparator.
Rules apply in order. A Linux owner, which records its `pid:[…]` namespace, and
a Windows owner, which records `namespace: null` with format-1 boot evidence,
never classify each other: a form mismatch is foreign before any boot evidence.
A same-host owner from a proved previous boot is dead. A Linux owner in another
namespace is then foreign on any host. Another host, or boot evidence the
comparator cannot prove, is unverifiable. Only then is the PID probed: proved
exit retires the owner, and a fresh identity equal to the recorded boot ID and
start ticks keeps it live, while a different one proves PID replacement. A
Windows fresh identity counts only with the owner wire shape and the observer's
boot. Any other observation is unavailable, so that owner stays unverifiable
while its PID is alive and retires only on an exit proved by the recheck, never
as replaced. Foreign and unverifiable owners remain blocking; no PID-only
guess, host census or signal is permitted. Per-run leases, private PID
containment, compatibility, stop gates and consumed-effect recovery retain
their authority.
Runtime admission grants no execution authority to legacy or intermediate runs.
Schema version 2 is unchanged and Linux projections keep their bytes and
meaning. A reader that predates the Windows owner form refuses a projection
with Windows users as an unverifiable owner, so older-reader compatibility is
claimed only for user-free projections, whose owner-free fields both readers
read alike.

#### Managed runtime projection

On a private-storage host the projection and its actions use
[managed runtime actions](state/storage.md#managed-runtime-actions) and
reserved publication on the scope's single driver. An owner-free, state-private
protocol owns every projection effect. Production keeps its owner-bound
transaction: the transaction validates the owner at its boundary and supplies
the actor rules as hooks. Windows admission, activation and release are open
only on managed private storage; the POSIX fallback refuses a `namespace: null`
owner at owner resolution before any storage effect, and a POSIX mutation
boundary refuses it before publishing a claim. Linux keeps the POSIX
projection, its revision-and-operation fallback, schema version 2 and the
action context fields `owner`, `fromRevision` and `result`.

Receipt checks are namespace-free and shared with the native fixtures: the
exact context, revision range, operation-specific result shape and id, the
intent-only rule and a completed result equal to its plan. A managed completed
receipt also carries `projection: { binding, size, digest }`, the proof of the
projection it published. A shared projection-established check requires the
planned result to agree with every field that projection establishes: the
active runtime, the active or pending operation of an activation, an admitted
user's runtime and owner, and the absence of a released user.

Each apply opens the projection before any action. Reconciliation of
`runtime.json` accepts only a reservation whose binding
`{ keyHash, tool, argumentsHash, id, fromRevision, intentDigest }` names the
canonical action key of its operation; `intentDigest` is the SHA-256 of the
canonical planned context. The successor must carry the next revision and its
`lastOperation`, the predecessor the planned revision. A published successor is
recovered from its origin before any supersession: the reserved action's exact
receipt must pass the receipt and projection-established checks, match the
reserved key, revision, id and intent digest, and satisfy the recorded owner
rules. An admission origin requires its original actor. Activation and release
origins require the original actor or positive proof of that actor's death or
replacement. Recovery completes a planned intent with the successor's proof and
revalidates the completed receipt before pinning it for retirement. An already
completed receipt is settled from its exact bound proof without rewriting it.
An unpublished rollback, authorized by the verified predecessor or
the expected absence, needs no receipt and leaves the intent planned.

Every retirement of a published projection successor, fresh or recovered,
runs while its exact completed receipt is reopened, synced and pinned against
writes and deletion, through the removal and its `runtime-admission` flush.
The removal's only native witness is the same-directory successor. The
protocol classifies a failure once, from the retirement phase and the original
failure that cleanup carries unchanged: while `pending` the reservation and
`runtime.json` are kept and the apply requires reconciliation; once `entered`
the failure is unconfirmed and a retry reconciles from what it observes; after
`retired` a cleanup failure stands as itself. A reservation publication failure
is settled by the helper under the mutation boundary, before any completion,
and leaves the intent planned.

Whatever the reconciliation outcome, a captured projection is usable only when
the completed receipt of its `lastOperation` proves it: full receipt
validation, `fromRevision` one below the revision, the capture's exact
identity, size and digest, and the projection-established check. Otherwise
every apply requires reconciliation before entering its own action, including
after a missing reservation, a substituted projection, or an edited, malformed
or foreign receipt; storage, lease and cleanup failures keep their own refusal.
The surviving evidence identifies the projection, not the receipt, so two
coherent receipt edits remain undetectable after retirement: another
`context.owner` except an admitted user's, and switching an admission between
admitted and deferred while that user already held the active runtime. These
rely on the private root's access protection.

A pending reservation of the current request's action is settled under its
lease before the prior check. Fresh publication updates the intent while the
verified capture is held, then serializes the successor and checks its byte
and user bounds, its parse and the projection-established check before
anything is reserved. Its dependent runs the boundary hook, completes the
receipt with the successor proof, binds that receipt to the captured successor
through the origin recovery checks and retires under that receipt. A managed
planned intent has no revision fallback: one still at its planned revision
publishes afresh, and any other requires reconciliation. A pending activation
is promoted only from a completed, reconciled receipt; a managed pending intent
requires reconciliation before its planned result is inspected. Planning, the intent
hold and the next predecessor proof reuse the verified capture, and `read`
observes without effects, refusing a pending reservation.

Windows transactions use the same owner classification for the prior actor,
pending-activation promotion, live users and release. The managed protocol
still reconciles first: origin recovery can complete the exact receipt of an
already published projection and retire its reservation under that receipt,
even when that receipt has the refused request's operation ID. An origin,
prior-actor or live-user refusal then comes before the action is entered, so it
publishes no revision and creates no action, and an unconsumed planned intent,
whose projection was never published, stays planned for a retry with the same
key. Releasing another live owner's admission keeps its refusal inside the
decision, after its intent exists, with no projection change. A refused claim
scan leaves the blocking peer claim, `runtime.json`, the reservation and every
action record unchanged; claims removed earlier in that scan stay removed, and
cleanup removes the contender's own claim and any ticket it published.

Supported Linux records keep their formats. A Windows claim and its ticket carry
`namespace: null`, which an older claim parser refuses as invalid; an older
build on Windows refuses first at its own owner resolution. Receipt validation
leaves owner identity to the caller, and an older checkpoint validation refuses
a Windows `context.owner` as unverifiable. The projection-established check
still binds an admitted user's owner exactly to `context.owner`, so a Windows
admission receipt stays tied to its Windows owner. Older-reader compatibility
is claimed only for user-free projections.

Installed Windows CLI and asynchronous STDIO MCP use this pinned context and
the managed admission and release journal. New provider runs and detached
workflow dispatch retain their existing platform refusals. The supervising
operator qualifies installed startup on the exact reviewed offline artifact
through its generated command shim, including MCP exchange and retirement.
[Package inspection acceptance](../testing/windows-runtime-package-acceptance.md)
covers a separate read-only probe.
