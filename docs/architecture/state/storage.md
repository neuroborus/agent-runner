# External State Storage

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

## Capability Boundary

The state capability lives under `src/state/` behind its public `index.js`.
The index exposes only the run-store and runtime contracts used outside the
capability; its private service composes confined file operations, the
write-ahead journal, durable actions, execution leases, and state validation.

## Preservation References

Common envelope version 23 adds `preservationRecords`: at most 1,024 compact
references to immutable external capture/restoration records. Each reference
binds an operation UUID to an exact record UUID, SHA-256 and file identity.
Only state-owned preservation transitions may append or replace one reference;
they preserve pipeline state and all other authority. Records, manifests and
payload bytes stay outside bounded state JSON. Legacy absence normalizes to an
empty list, and the ordinary leased runtime migration persists that absence
without inventing preservation authority or rewriting historical events.
Version-22 preparation recovery settles and clears custody under its issued
envelope before the ordinary migration; its certificate and custody history
remain unchanged.
Execution's version-29 eligibility remains disabled.

## Locations and Actions

The root runtime persists runs under `$XDG_STATE_HOME/agent-runner/`, falling
back to `~/.local/state/agent-runner/`. A run is addressed by an opaque ID and
stored beneath `runs/<run-id>/`. Preflight requires the canonical state tree
to be disjoint from both the project and task trees: neither may contain the
other.

Action intents and receipts live in the external state root. Linux uses the
shared `actions/<hashed-key>/` layout. Private hosts route ordinary actions,
including MCP run, issue and guidance actions and operator stops, through
`ordinary-actions/<hashed-key>/`. Their runtime actions use
`runtime-admission/actions/<hashed-key>/`. On private hosts the shared action
store refuses every action tool before directory or lease effects. The separate
issue lease keeps its existing scope. The opaque key itself is not persisted.
Action records are atomically replaced and protected by a same-host process
lease. Read-only `readAction` accepts exact arguments or a synchronous resolver
over frozen saved context. Both forms require the same tool and canonical
argument hash before returning the record.

Pipeline descriptors can certify initial state before the first live append
and on first-event replay. A rejected initial state prevents creation or
causes replay to fail with `ERR_INVALID_EVENT_LOG`.

## Private Windows run state

On the supported Windows NTFS host, RunStore passes the root and an existing
base to the adapter. The default base is the resolved absolute
`XDG_STATE_HOME`, or else the resolved home directory. An explicit root is
validated in its raw form beneath its immediate parent. The base must exist
and may be a volume root. Ancestors above the base are held and verified but
never created or flushed. Missing directories below the base, including the
root, are created exclusively with the protected account-only DACL. Each
creating open flushes its held parent. The parents of existing directories
below the base are flushed before anything is created beneath them. An
`exists` race adopts only a winner whose held chain,
identity and private policy verify, and flushes its parent before use. An
existing root must pass the same identity, access and confinement checks.

One per-store gate covers the first binding, effectful preparation and setup
confirmation. Each open rereads the retained binding inside that gate. A
read-only open never creates or flushes, and a missing root keeps its initial
`ENOENT`. After binding, every open compares each slot of the held chain's
identities with the retained chain before any effect. A lost or replaced root
or ancestor refuses with `ERR_UNSAFE_STATE_ROOT`, even when the original root
returns to its path. Until a store confirms parent setup, its first write or
durability operation revalidates the held chain and flushes the base and each
parent below it through the root's parent. A missing run stays an effect-free
`ERR_RUN_NOT_FOUND`. `storage.binding()` and `identityKey()` keep their
decimal device, inode and birth-time nanosecond values, so existing lease and
record reservations reconcile. The store holds verified directories through
each operation. Managed directory creation flushes the held parent before the
child is used. Retrying nested artifact publication also flushes the parents
of existing artifact directories, which may have survived an unconfirmed
flush. Before lease acquisition or replay, the store checks the external root
itself against both saved trees in both containment directions. A task may
reside inside its workspace. Read-only inspection does not create missing
storage.

The [Windows adapter](../windows-platform.md#private-ntfs-state-storage)
owns native access, naming, and publication mechanics. RunStore owns lease
admission and journal authority. This boundary supports ordinary buffered
registration and does not open Windows workflow or detached admission.

On private storage the first failure survives cleanup, because a lost host
also rejects every later close or removal. Scope closers, including iterator
return and driver close, mutation claim and ticket removal, the Windows
driver's file and published-file anchor closes, the closes of preparation
handles, held-record verification and self-opened stable reads, and the
temporary discard after a failed file or lease publication all keep the
operation's error and cause when their cleanup also rejects. Cleanup still
always runs, and its own failure propagates when the operation succeeded. A
failed claim removal still skips ticket removal. Linux keeps its existing
precedence. `readStableFile` takes an explicit `storage` driver for its opens
and binds the name through that driver's handle stats, including
`birthtimeNs`; `openHeldRecord` passes its driver to the held read. File
preparation writes and discards through its supplied driver, discards only a
temporary whose identity it established, and leaves an unidentified temporary
as an inert name.

## Managed runtime actions

On a private-storage host, runtime admission, activation and release actions
(`runtime_admit`, `runtime_activate`, `runtime_release`) live in a managed
store under `runtime-admission/actions/<keyHash>/action.json`, outside the
shared action tree. The managed store requires a private scope covering its
root, resolves that scope's driver once per operation, and creates and inspects
its directories through that driver. Windows admission, activation and release
run only through this managed store and the managed projection. The owner
refusal scope, per-record compatibility and bootstrap gate are described in
[managed runtime projection](../startup.md#managed-runtime-projection). The
POSIX fallback refuses a Windows owner before any storage effect.

Each record is published through an exact `.record-publication` reservation
beside it. The reservation records schema version 1, the directory binding,
the target name, a caller binding, the confined successor temporary, the
successor's identity, size and digest, and the predecessor's, or `null` for
observed absence. The caller-binding schema is closed: an action binding
`{ keyHash, tool, argumentsHash }`, or that binding extended by `id`,
`fromRevision` and `intentDigest`, whose values must be SHA-256 hex hashes,
safe non-negative integers, UUIDs and the exact tool enum. Both shapes
default to runtime tools. The ordinary store opts into registered ordinary
tools for the three-field action binding exclusively. The six-field
projection binding always requires a runtime tool. The helper validates
the binding before preparation and again while parsing a reservation,
before the caller's binding check. Runtime action reconciliation refuses
an ordinary binding with `ERR_UNSAFE_STATE_FILE` at that boundary, outside
the action-record refusal mapping used by projection receipts. A record above
its bound is refused with `ERR_STATE_FILE_TOO_LARGE` before any preparation,
and a reservation above
8,192 bytes discards its prepared successor and is refused the same way,
keeping digest-only guarded removal valid.

Every stable read, metadata stat, name binding, preparation, pin, discard and
name change uses the single driver the caller supplies. `readStableFile`
carries it through its explicit `storage` option, including reads reached from
`openHeldRecord`; nothing resolves a second driver. A record that a later
effect depends on is reopened writable, and that held pin is synced and its
parent flushed before the effect. A sync made before the reopen is never
relied on. Every pin the helper opens closes with the first failure kept.

`publishReserved` runs under the caller's held lock and returns the published
successor's `{ text, metadata, proof }`, where `metadata` is its identity and
`proof` its `{ size, digest }`. Its target must be a plain name inside the
record directory. The reservation is published as an
initial write, pinned, synced and flushed; the successor is then published
witnessed by that pin, replacing a predecessor only through its prior identity
and size-and-digest proof. With both pins held and the successor durable, the
dependent receives `{ metadata, proof, retire }`, with the identity-bound
`{ binding, size, digest }` successor proof, and may hold its own records
until it calls `retire()`. Retirement closes the reservation pin and removes
the exact reservation with the same-directory successor as its only witness.

`reconcileReserved` requires two pre-effect checks. After pinning the
reservation and validating it, it calls `expectBinding(binding)`; only then
does it read the target, and only a target matching the exact successor or
predecessor proof reaches `expectRecord(text, role)`. A refusal from either,
or a target matching neither, closes the reservation pin and leaves the
reservation, the target and the recorded temporary intact. It returns `none`
with the target capture when no reservation exists, `published` with the
capture and successor proof after recovering a visible successor through the
same durability and retirement path, or `unpublished` after rollback.

When both the target and the recorded predecessor are absent, the default is
to roll back and remove the reservation. With `retainUnpublished: true`, the
helper closes the reservation pin, leaves the reservation intact and returns
`{ status: "pending", capture: null }`. A missing target with a recorded
predecessor is refused in either mode.

Rollback uses one reservation pin: a present predecessor is reopened writable,
synced and parent-flushed, then witnesses the exact reservation's removal
after that pin closes; an expected absence removes it without a witness. The
dependent never runs for rollback, and the recorded successor temporary is
never deleted or adopted.

Entry into `storage.changeName` is the effect boundary. A resolved call is an
acknowledged effect, reported through `onRenamed` before published-file
verification; a refusal or lost reply stays uncertain until it is checked
under the held lock. A reservation publication failure before entry proves no
effect, so each established preparation is discarded independently without
masking the failure. After entry, a visible exact reservation is rolled back
on its single pin and the original error is rethrown. An unexpected target
refuses instead, a rollback failure before its removal keeps the reservation
and the original error, and once its removal was entered the rollback's own
unconfirmed or cleanup failure stands. Absence plus the
reservation temporary at its prepared identity proves no effect only for a
rename that was never acknowledged. Otherwise both preparations are kept, the
failure is `ERR_STATE_SYNC_UNCONFIRMED`, and the next reconciliation settles
the exact reservation and its recorded successor. A failure after the
reservation is durable but before the dependent, including the guarded
successor publication or its pin reopen, sync or flush, discards, rolls back
and removes nothing; the reservation is retained for reconciliation.

`retire()` is single use: a later call issues no request and returns the first
outcome, and the helper calls it only when the dependent never did.
`retire.phase` classifies its failure. A `pending` failure, such as a rejected
reservation pin close, keeps the reservation and the original error. Every
failure from `entered` through the parent flush, including any refusal reply,
is `ERR_STATE_SYNC_UNCONFIRMED` with its cause and is reconciled from
observation without recreating the reservation. After `retired`, later
cleanup failures propagate as themselves. Rollback follows the same phases.

Managed writes, including the initial intent, `updateContext` and
`complete(result, { context })`, run only under `leases.runExclusive` with the
current capture as predecessor. Reconciliation runs there too. Its binding
check refuses a reservation for another key with `ERR_UNSAFE_STATE_FILE` and
one for another tool or arguments hash with `ERR_MCP_IDEMPOTENCY_CONFLICT`,
including against an expected absence, so a mismatched caller never retires
another caller's reservation. Its record check applies the same key, tool and
exact-hash identity to the matched record; a binding and record that disagree
therefore refuse every caller without effect. Every settled or observed record
must carry the requested tool and exact hash, never a legacy hash. Any refusal
of a stored record, including another tool's own record checks, is
`ERR_INVALID_MCP_ACTION` with its cause. An unsafe-file refusal of a reserved
record, or of a reservation for another key, carries that record refusal as
its cause. `invalidActionRecord` recognizes only the refusals these record and
reservation checks raise, never by code alone, so storage, lease, clock and
cleanup failures keep their own refusal.
`withExistingAction` never creates a record, and with `argumentsHash: null`
adopts the reserved or recorded hash. Handles refuse after their callback
returns, even when lease release failed, and the operation's failure wins over
that release. `holdReceipt` reopens the exact completed record writable, syncs
it, flushes its directory and keeps it pinned through its operation without
renaming or removing anything. `read` stays effect-free: it observes the
reservation, target and reservation again within a bound and reports
`{ pending: true }` while any reservation is seen.

## Managed ordinary actions

RunStore routes ordinary action methods and the stop service to the managed
ordinary store on private hosts. Its action scopes rebind independently within
an operator stop's outer scope, so a failed receipt write preserves the accepted
stop journal revision and surfaces the first failure. Same-key retry returns
the original receipt without a second acceptance.

All registered tools outside the runtime tool family share one key-hash
conflict domain. The tree holds a bounded schema-version-3 record at
`ordinary-actions/<keyHash>/action.json`, with the exact tool and canonical
arguments hash. Reads observe names, metadata and bytes. Custody changes
publish or remove leases, mutation claims or tickets. Record changes replace
or remove `action.json` or its reservation.

`begin` first uses a fresh non-creating scope to inspect the legacy
`actions/<keyHash>` path. An absent root or an `ENOENT` for that path
proves absence. All other outcomes for the path cause
`ERR_INVALID_MCP_ACTION` before root setup, creating opens, custody or
record changes. Any legacy entry stays in place. In a separate scope,
`begin` prepares the root, including before any run exists, creates and
inspects the managed directory chain and acquires the key lease. Settlement
and initial intent publication run with a verified lease pin and the
directory mutation lock. Settlement checks the caller binding and matched
record before changing either record name.

Each update or completion rebinds the private scope, verifies the lease
under the directory mutation lock, reinspects the action directory and uses
the handle's last capture as its guarded predecessor. Each scope keeps its
own driver and anchors, including when nested under a matching outer
scope. It closes them with first-failure precedence. On POSIX, rebinding
returns the operation unchanged.

A validation refusal before publication leaves the handle usable. A
publication failure makes the handle unsettled and leaves any remaining
reservation for exact reconciliation. Unconfirmed retirement returns
`ERR_STATE_SYNC_UNCONFIRMED`. A post-publication scope-close failure also
invalidates the handle and surfaces the close error. The settled record can
then be replayed without recreating the retired reservation. Release
closes the handle before cleanup, which runs in a fresh scope and can be
retried. If lease removal was acknowledged and the following directory flush
failed, retry verifies the original directory binding and flushes it without
accessing the lease name. Closed or unsettled handles refuse writes and intent
holds before storage access. Once lease publication is verified and its
reservation durably retired, `begin` keeps the exact lease for fresh-scope
release if acquisition cleanup, settlement or scope close fails. The original
failure wins over release errors.

On host loss, the interrupted claim and ticket remain owned by the live
process. The ordinary store's mutation boundary records a claim only when its
acquisition entered the protected operation under both held records and the
claim removal then failed. It keeps the claim's and ticket's published bytes
and identities and drops the record once the claim name is no longer listed.
Fresh-scope release of the ordinary lease returns `ERR_RUN_MUTATION_BUSY` on
its first wait scan only when such a valid recorded claim blocks it and both
names still match the recorded bytes and identities. It leaves that claim and
ticket in place and removes only its own new pair. Malformed or inconsistent
claims keep their invalid-claim refusal. Every other valid blocker keeps the
bakery wait, as do `begin`, pending settlement and other acquisitions. That
wait allows up to 500 attempts. Each attempt is a full claim scan with
filesystem and ownership checks, followed by a 10 ms delay while blocked, and
the wait ends with `ERR_RUN_MUTATION_BUSY`. After the owner exits, acquisition
removes dead custody and reclaims the lease under the existing dead-or-replaced
rules. The next caller still needs the exact binding to reconcile the record.

`holdIntent` requires a usable handle from that store and the exact key
hash, tool and arguments hash. A fresh scope holds the current lease and
reopens the captured intent writable. The store syncs the pin and flushes
the directory before passing the record and the acquisition-time
`{ reopened, context }` to the callback. It holds the pin through the
callback and closes it with first-failure precedence.

Ordinary `read` uses a fresh non-creating scope, checks the legacy path and
returns `null` when the root, key directory or settled record is absent. It checks
the exact key, tool and canonical arguments hash. A synchronous resolver may
derive the arguments from a frozen copy of the saved context. Ordinary
observation opts into parsing the captured reservation, verifies its
directory binding and returns its binding without acquiring custody. Runtime
action and projection observers retain their bare pending result. An ordinary
read refuses mismatched bindings with `ERR_MCP_IDEMPOTENCY_CONFLICT` and
matching or uncaptured pending bindings with `ERR_MCP_ACTION_IN_PROGRESS`.

`read(identity, { settlePending: true })` keeps settled reads effect-free.
Only a captured matching reservation permits acquisition in a fresh scope
without root preparation or directory creation. With the verified lease pin
and mutation lock, settlement validates the exact action binding and the
matched record, including the resolver's result when supplied. If another
caller already retired the reservation, the remaining record still has to
match the exact identity. Settlement syncs the matching successor or
predecessor and retires the reservation. It publishes no action record.

An absent target with a recorded predecessor is unsafe. When both are
absent, settlement returns `null` and retains the unpublished first-intent
reservation. Explicit `retireUnpublished: true` together with
`settlePending: true` requires concrete arguments. After proving predecessor
absence under the same lease and lock, settlement retires the exact
reservation and leaves its successor temporary inert. A subsequent exact
`begin` can publish a fresh intent. Dependent effects require a durable
intent. Shared reads ignore both options.

Settlement releases its lease in a fresh scope. A settlement failure wins
over a release failure, and release failure after success is surfaced.
`releaseAction(action, failure)` gives caller cleanup the same precedence
for store-owned managed handles, recognized by `keepsFirstFailure`. Shared
handles continue to surface release failures even after an operation failed.

## Configuration Refusal Evidence

The write-ahead journal reserves the Runner activity
`configuration/refused-during-custody` with the fixed message "Project
configuration changed while execution custody was unresolved." Only
`recordConfigurationRefusal(lease, { activeTurn, startRevision })` journals it,
without advancing the workflow: it requires the current active turn and its
certified start at `startRevision`, and appends a state identical to its
predecessor apart from `revision` and `updatedAt`. Retained execution
resources, processes and pending stops do not block it, and repeated
observations may append more markers. Every caller-supplied activity carrying
the reserved phase and kind is rejected. Replay rejects the marker on the first
event and requires the exact canonical activity, a current certified turn start
and a state-preserving event. Detached dispatch treats only the exact certified
marker as recovery preparation, so a
child that journals it and exits before readiness leaves the dispatch
retryable under the same idempotency key. `inspectActiveTurnStart(runId)` is a
lock-free read of the current turn's certified start revision, or `null`.

Before inspection, the Runner opens a state-owned guard record bound to the
current run, turn and certified start revision. The guard that opened it can
clear it after a clean observation. An observed refusal replaces the record
with a publication intent, which a replacement Runner can recover under its
execution lease even if configuration has been restored. A lost outcome keeps
turn retirement blocked until refusal evidence is confirmed or a certified
safety stop or quiescent cancellation settles the turn. Either retains the
guard record with its unknown outcome. Retrying an unacknowledged append
may add another equivalent marker.

Completed-report retirement is state-owned evidence. Its event preserves
the current completed structured-response observation and changes only the
active turn and event metadata. The observation must belong to the certified
start and the turn must have no remaining execution custody. The retirement
event may carry the owning pipeline's fingerprint of a validated report.
Generic caller activity cannot supply this marker or its fingerprint.
