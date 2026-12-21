# Windows Runtime Startup

Read the affected sections before changing this contract. Use the [topic
map](README.md) for related owners and required reading routes.

Installed Windows startup stays closed at the payload descriptor binding, as
[immutable application startup](startup.md) describes. This document owns the
Windows adapter capabilities prepared for that startup. They stay private to
the [private NTFS state storage](windows-platform.md#private-ntfs-state-storage)
session of the Windows adapter. The Linux and Windows storage surfaces, the
existing state operations and the persisted bindings are unchanged.

## Held read-only state observation

A private-state session's directory anchor offers `observeState(name)` beneath a
private directory held through `state-root` and `state-open`. The host operation
`state-observe` takes `{ parent, name }`. A parent chain that does not contain
the held state root is a protocol failure. A held parent chain that fails
private state policy refuses as `changed`. The host opens the leaf
handle-relative and without following a reparse point, read-only with read,
write and delete sharing, so the observation never blocks a state writer or a
replacement of the name. It binds the file through the existing private state
file policy: identity, final path, name binding, the protected account-only DACL
with effective access, a single link and only the default stream. The retained
opening observation must itself report that single link, so it bounds every
later receipt; the client also refuses any other opening link count as a
protocol failure. Open refusals are `missing`, `kind`, `denied`, `sharing`,
`retiring` and `changed`. The reply carries the dedicated anchor and its opening
observation.

The dedicated anchor keeps the raw opening observation. Every follow-up
observation operation requires it. Release and session close use the existing
anchor release and host cleanup. The host rejects the anchor from the generic
read, the state file read, write, truncate and flush operations and as a
publication witness, each as a protocol failure. The client handle exposes only
`stats`, the opening observation, and the `read`, `observeRetired`,
`readRetired` and `close` methods.

`state-observe-read` takes `{ anchor, offset, count }`. Before and after each
chunk, the host checks that the name still binds to the held file, that a fresh
observation equals the opening one in every encoded field, and that the held
chain, including the file, passes private state policy. The name binding is
checked first, so a rebound name refuses as `changed` before the path or policy
of a retired file is queried.

`state-observe-retired` takes `{ anchor }` and `state-observe-retired-read`
takes `{ anchor, offset, count }`. They use only the held predecessor and its
held directory chain, never the name. The directory chain must pass private
state policy. By handle, the predecessor's volume, file ID, creation time, size,
last-write time, attributes and kind must equal the opening observation. An
increased link count or a failed security or default-stream check refuses as
`changed`, including a failed stream query. The `state-retired` receipt carries
the complete fresh observation, including the link count and change time, and a
separate `deletePending` Boolean. Retired reads apply the same check around each
chunk.

The client decodes every reply strictly. Observations use the closed
observation decoder. A receipt must have the exact envelope and a Boolean flag.
Its identity, size, creation time, last-write time, attributes and kind must
equal the opening observation, and its link count must not increase. Its
change time may differ from the opening observation. A chunk is canonical base64
of at most the requested count. Any malformed reply ends the session as a
protocol failure.

`read({ maxBytes })` and `readRetired({ maxBytes })` validate `maxBytes` and
refuse an opening size above it as `limit` before allocating a content buffer or
sending a request. Each request is capped at `READ_CHUNK` and advances by the
bytes actually returned. A read must reach the exact verified size and then find
EOF with a one-byte probe. An empty reply before that size, or data at the
probe, refuses as `changed`. `readRetired` takes a receipt before and after the
reread and refuses as `changed` when the two differ in any observation field,
including the link count and change time, or in the flag. It returns the bytes
only after the whole read and both receipts verify.

The [native selector](../testing/state.md#windows-private-state-preflight-fixture-and-receipt)
qualifies a held predecessor across a transacted replacement of its name.

## Held runtime projection

The Windows projection observer opens the configured base, prepared parents and
private state root without creating or flushing them. It keeps the original
volume-to-root identity slices and the held private `runtime-admission`
directory through bounded retries of leaf sharing or retiring refusals.

The state publication contract supplies the exact reservation name and its
8 KiB bound. The observer probes that name on the held admission directory
before opening `runtime.json` and again after capturing it. Each present
reservation must pass a stable private-file read. A confirmed first
reservation prevents any projection open. A confirmed reservation or
exhausted leaf contention yields publication pending. Reservation decoding
and reconciliation belong to serialized runtime admission.

Projection reads retain the 256 KiB cap. Before returning bytes, the observer
requires the terminal name rebind to match every field of the held file
observation. A same-file mismatch refuses, including when a busy probe
separates the observations. For a different successor, it
keeps both files pinned, verifies the successor read, and requires the held
predecessor's retired reread to reproduce the captured bytes and the exact
earlier retired receipt. Both receipts must show delete pending or zero
links. The terminal rebind must then match the complete verified successor
observation. A verified replacement returns the original chain and
admission-directory identities and prior-capture status for the next startup
attempt. Missing names after capture, changed bindings, and unsafe or
oversized records refuse.

Every successful outcome, including pending and verified replacement,
requires verified host exit. A cleanup failure preserves the first operation
failure. The [startup projection witness](../testing/state.md#windows-private-state-preflight-fixture-and-receipt)
exercises the real writer and verifies the reader's effect-free behavior.
