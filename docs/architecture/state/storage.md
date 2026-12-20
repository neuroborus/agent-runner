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

MCP action intents and receipts live under `actions/<hashed-key>/` in the same
external root. The opaque key itself is not persisted. Action records are
atomically replaced and protected by a same-host process lease; they never live
inside the target or task directory. Read-only `readAction` accepts exact
arguments or a synchronous resolver over frozen saved context; both forms
require the same tool and canonical argument hash before returning the record.

Pipeline descriptors can certify initial state before the first live append
and on first-event replay. A rejected initial state prevents creation or
causes replay to fail with `ERR_INVALID_EVENT_LOG`.

## Private Windows run state

On the supported Windows NTFS host, RunStore holds the root's parent before
creating a private root relative to it. An existing root must pass the same
identity, access and confinement checks. The store holds verified directories
through each operation and refuses a different root identity on subsequent
operations. Managed directory creation flushes the held parent before the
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
