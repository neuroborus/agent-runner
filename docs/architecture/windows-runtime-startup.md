# Windows Runtime Startup

Read the affected sections before changing this contract. Use the [topic
map](README.md) for related owners and required reading routes.

[Immutable application startup](startup.md) uses the runtime-package facade
for held installed capture, stored inspection and durable publication on
Windows. The Windows adapter owns these operations through its held anchor
sessions, including [private NTFS state storage](windows-platform.md#private-ntfs-state-storage).
Held startup observation preserves the existing state operations and persisted
bindings.

The Windows runtime-package adapter prepares private sealed payload trees,
publishes them under a private reference, and binds stored payloads to their
references. Preparation by itself leaves its tree unpublished.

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

## Held entry policies

Above the state root, the private-state host keeps its existing ancestor
policy. The runtime root and its `payloads` directory use the private policy,
including the directory access probe. The probe opens and closes a handle
within one request to confirm effective directory access and does not mutate
content.

Every tree member is opened relative to its held parent with sealed access.
The target must already exist and the parent must be at or below the state
root. A sealed parent cannot be used for a private state open. The host opens
sealed files for data and attribute reads and directories for listing,
traversal and attribute reads. Both also have `READ_CONTROL` and share read
only, excluding writers for the lifetime of those handles.

A sealed entry belongs to the current account and has a protected DACL with
one explicit access-allowed ACE for that account. The file mask is
`FILE_GENERIC_READ | FILE_GENERIC_EXECUTE`. On directories these bits grant
list, traverse and read access. The owner's implicit `WRITE_DAC` is allowed.
The host records a SHA-256 digest of the DACL bytes at open. It rechecks the
name, path, creation time, seal and digest with no write-capable probe.
Directories must have no named streams. Files must have one link and only the
default stream. `state-check` also compares a sealed member's full held
observation, including its NTFS change time, with the one from open.

The private-state host resolves its ACE policy constants once. It creates one
SHA-256 instance at the first sealed digest it computes, reuses it for later
digests and disposes it at host teardown. Every computation reinitializes the
instance. The typed seal uses those resolved constants for ancestor, private
and sealed checks and shares that instance for its sealed DACL digests.
Each policy performs its live checks in the same order. The checks include
the ancestor policy above the state root, `AccessCheck` with a fresh
token duplicate for private entries plus the directory access probe for
private directories, and a recomputed DACL digest with the stream and link
checks for sealed entries.

An anchor is opened component by component from a parsed drive-rooted path or
relative to a held parent. The host refuses an alias if the final path does
not match the joined Windows path. The client exposes the path it recorded
for an anchor through the session's `anchorPath(anchor)`.

## Private payload preparation

`prepareWindowsRuntimePayload(session, payloadsAnchor, { id, manifestBytes, files, beforeSeal })`
uses the existing held private `payloads` directory. The supplied `files` map
contains bytes keyed by declared path and excludes the manifest. Before creation,
the adapter requires a manifest of at most 2 MiB whose SHA-256 equals `id`.
It builds the expected inventory with the same reserved names and NTFS path
rules as capture. The manifest appears once at the root.

The adapter exclusively creates a fresh `.payload-<id>-<uuid>` directory and
holds the directories for listing, traversal and attribute reads. An empty
file or a file larger than one 64 KiB read chunk keeps the individual request
sequence. The adapter writes the file in chunks on its exclusive creation
writer and flushes it. While that writer is held with read sharing, the
adapter opens a read continuity anchor with read and write sharing and checks
its identity and size against the written file. It then closes the writer.
After creating a directory's entries, it flushes that directory through
`state-flush`. The transient writable reopen retires within the request.

A file of 1 to 65,536 bytes takes one `state-create-file` request under a
held private directory that is not sealed. Its base64 body has the same
bound and validation as `state-write`. The host keeps the individual effect
order:

1. exclusive no-follow create with the private DACL;
2. write of the exact bytes at offset 0;
3. flush of the same writer;
4. writer observation;
5. continuity open of the same name through the same parent;
6. continuity observation;
7. writer close.

A live chain check precedes each effect. The checks cover the parent before
the create, then the parent chain with the writer before and after the write
and after the flush. The last of these also authorizes the writer observation
and the continuity open. Both new handles carry the private policy and pass
the entry check. The continuity open must match the writer's identity and
creation time. It takes the continuity flag that `state-seal` requires.

The host retires the writer with a checked close. After that it checks the
continuity chain and only then registers the continuity anchor. Each of the
five chain checkpoints independently queries live bindings, paths, security,
access and streams as required by the entry policy. On the first
`state-create-file` or `state-seal` request that reaches typed execution, one
lazy initializer compiles both PowerShell classes in memory. The host reuses
their separate instances for the session. The creation class performs the
complete native operation using the existing native stubs and serial scratch
buffers. Each check consumes fresh query results. The host formats the
original two observations and registers continuity through the shared anchor
table.

Checked cleanup covers the transient name and access probes, the duplicated
access token, and any unregistered writer or continuity handle. The host sends
one reply, a refusal or `state-file` with the anchor and both observations, only
after that cleanup. An unproved close takes the fatal host path. The
adapter applies the same identity and size checks to the returned
observations. A lost or failed request and a refused flush cannot prove
completion. They become the unconfirmed sync refusal with no path. Create,
write and continuity refusals keep the member path. A refused file stays
inert, as on the individual path.

After the optional `beforeSeal(name)` callback, the adapter relists every
held directory for exact membership by name, kind and file ID before issuing
any seal request. It seals the manifest first, then the remaining files depth
first in inventory order through their continuity anchors. Directories seal
deepest first.

`state-seal` accepts a live, unsealed, read-only creation or continuity
anchor in the chain of the live preparation root. That root must have been
created in the session directly under the state root's held private `payloads`
entry and have the canonical payload name. The typed seal class reopens the
target no-follow by name through its held parent with read access,
`READ_CONTROL`, `WRITE_DAC` and write access for flushing. Read-only sharing
excludes any other writer.
Before changing the DACL, the class revalidates the parent chain under the
state-root policy, final path, kind, live name binding and private DACL. It
then checks for one link on a file, checks streams, and verifies the held
volume, file ID and creation time. A file must also match its expected size
and digest on a fresh read.

The class sets and reads back the sealed DACL, flushes the entry and records
the post-seal observation and DACL digest. After checked seal-handle
retirement, it checks the parent chain again and reopens through the same
held parent for sealed custody. Fresh checks require the same identity,
full observation including NTFS change time, DACL digest and an independent
reread of file bytes. Drift in that interval refuses without a custody record.
A directory's shared host entry switches to the sealed policy and custody
handle, so existing descendant anchors still validate through that parent.
File continuity anchors release only after custody succeeds.

The host sends open refusals without attempting a close. It sends later seal
refusals before checked seal-handle retirement, and custody refusals before
closing any custody handle. A refused DACL write replies before the temporary
DACL is freed. Transient probe and token close failures are non-fatal.
Invalid read byte counts take the fatal host path.

The adapter relists the custody directories for exact membership again and
flushes `payloads`. Success returns `{ name, tree, records }` with the held
custody tree bound to `payloads` and `name`, and the seal-time observations
and DACL digests as the settlement baseline. The caller owns session
retirement. Preparation writes no reference. A refused tree stays inert
and is never deleted or reused by preparation, including after a partial seal.

## Scoped sealed rereads

The ordinary chunked single-link read records each file's byte count, digest
and raw observation. In a private-state session, `recheckReads` snapshots
one to 128 distinct sealed file anchors with completed reads. The host validates
the whole request and keeps a separate cursor in request order. Each continuation
reads at most one chunk of the current file under the normal request timeout.
The last chunk includes the post-EOF probe, digest comparison and terminal
observation check. The cursor resets its hash and counters before advancing.

One final continuation rechecks the raw observation of each requested anchor
in order. Releasing a requested anchor during the drain refuses `changed` at
that anchor. Other held anchors are neither reread nor swept. The cursor
disposes its hash and retires on success, first refusal or session close.
Session-wide verification and the plain-session observation recheck retain
their existing behavior.

## Durable publication

The standard-library platform facade exposes
`publishRuntimePayload({ base, path }, { id, manifestBytes, files }, { signal })`
on Windows and `null` on other hosts. The caller supplies its validated
manifest and declared file bytes. The adapter takes its own copies and
verifies the manifest digest before opening a private-state host.
[Installed startup](startup.md#immutable-application-startup) invokes this
capability when it needs to materialize the captured installed bytes. Native
installed CLI and STDIO MCP qualification is pending.

One owned session opens or prepares the confined runtime root under `base`
using the private-state parent policy, then holds its private `payloads`
directory through settlement. An existing reference is tried first. Only a
definitive missing result on the first read open permits a fresh preparation.
Initial read opens and settlement writer opens each retry sharing at most
20 times including the first attempt, with a 50 ms delay between attempts.
Absence after sharing or exhaustion refuses. The held parent never changes,
and any bound reference and tree stay held during settlement.

After sealing a fresh tree, the adapter exclusively creates a sibling
`.reference-<id>-<uuid>` file, writes the exact sealed sibling name and flushes
the temporary. The `state-publish-payload` native request verifies the held
parent, the temporary's exact file identity and bytes, and the prepared
sibling against the destination digest. It compares all live seal-time
member observations and DACL digests and relists the sealed directories for
exact names, kinds and IDs. It renames the temporary without replacement and
checks the destination binding and the same sealed baseline before releasing
the rename handle. The client binds the resulting reference to the temporary's
exact identity and compares the new binding to the original seal-time
members. Restored metadata, seal or membership drift refuses.

A collision removes only the verified temporary, through its held mutation
handle, and verifies its name is absent before binding the winner. Sharing
reported by the rename counts as collision only with positive destination
name evidence. The losing prepared tree stays inert. The winner must match
the supplied manifest and every declared file byte before settlement.

Fresh and reused publication both verify the binding, sync the held ancestry
at and below the configured base, and flush the held runtime root for its
`payloads` entry, even when those directories already exist. The adapter
flushes the verified reference, then `payloads`, and rechecks every binding.
It returns the physical tree path only after host retirement is verified.
Unconfirmed durability returns `ERR_STATE_SYNC_UNCONFIRMED` without a payload
location. A retry verifies and settles any reference that survived, without
rewriting or deleting it. Reference or tree drift and unsafe roots refuse.

## Binding and settlement

The binding holds `payloads\<id>` as a private read anchor with read and write
sharing. It records that reference's identity, full observation and up to
256 bytes from its single link. Those bytes must exactly name a sibling with
the form `.payload-<id>-<uuid>`, where `id` is a lowercase 64-hex manifest
digest and the UUID is canonical lowercase version 4. A supplied expected
name must match as well. The physical tree path is the Windows join of the
held `payloads` anchor path and that sibling name.

The adapter opens and reads the sealed manifest first, limits it to 2 MiB and
requires its digest to equal `id`. It builds the expected inventory from the
caller's declaration. Undeclared and missing members are refused, including
an undeclared root `.agent-runner.json`. Every member is held with its original
observation and DACL digest. The private capture, callback buffers and result
buffers each have dedicated backing storage. `declare` receives its own
manifest buffer. Each `expect` receives exactly
`payloadId`, a copied `manifestBytes` buffer and a new `files` map with
copied buffers for the declared files.

The adapter's `recheck()` first reopens the reference read-only relative to
the held `payloads` and compares its identity, observation and exact bytes.
It closes that reopen, then rechecks the held reference observation. Next it
runs `state-check` on every member, relists the held directories for exact
membership and rereads the held files, including the manifest, in batches of 128. It checks the reference again after the tree reread.

`settlePublication` runs `expect` before the adapter flushes anything. The
adapter reopens the reference writable with read-only sharing, checks its
identity, observation and bytes, flushes it, closes the writer and flushes the
held `payloads` directory. Settlement rechecks the binding and returns its
physical tree path. An optional in-memory baseline must match the complete
member set, observations and DACL digests. A baseline mismatch refuses that
settlement alone.

## Stored payload inspection

The platform facade exposes `inspectStoredPayload` on Windows and `null` on
other hosts. The adapter parses the location with Windows path semantics on
every host. In one owned private-state session it opens the runtime root's
parent, binds the existing runtime root and `payloads`, and binds the exact
sibling named by the location and reference. It runs any supplied `expect` and
then `recheck()`,
then closes and awaits verified retirement. It issues no creating or writable
anchor request and no write, truncate, rename, remove or flush. The private
directory access probes described above are its only write-capable handles.

Success returns a fresh `{ payloadId, manifestBytes, files, retirementVerified: true }`
copy of the verified capture. The first failure takes precedence over cleanup
failures. An abort reason is recognized by identity before classification,
and a rejection from `expect` passes through unchanged.

### Refusals

A sealed refusal has a fixed message and only `code`
(`ERR_WINDOWS_RUNTIME_PACKAGE` or the publication sync code above),
`reason`, `path` and `retirementVerified`.
Native causes are removed. A path is manifest-relative POSIX, `""` for the
tree root, or `null` for a reference, private ancestor or session failure.
A malformed declared path is attributed to `release-manifest.json`.

| Reason                                                                                             | When                                                                                                       |
| -------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `path`                                                                                             | The location lacks the canonical Windows payload path structure                                            |
| `identity`                                                                                         | The reference does not name the exact sibling, or the manifest exceeds its limit or has a different digest |
| `missing`, `kind`, `reparse-point`, `alias`, `volume`, `file-system`, `denied`, `links`, `streams` | Selecting, opening or reading an entry is refused                                                          |
| `manifest`, `content`, `unsupported`                                                               | Declaration fails, a read exceeds its bound or the inventory cannot be represented                         |
| `undeclared`                                                                                       | An entry lies outside the declared inventory                                                               |
| `changed`                                                                                          | Binding, baseline, membership, observation or byte drift, or the host is retiring                          |
| `sharing`                                                                                          | A conflicting handle prevents the requested open                                                           |
| `flush`                                                                                            | Preparation or settlement durability is unconfirmed                                                        |
| `exists`                                                                                           | An exclusive preparation open collides with an existing entry                                              |
| `unavailable`, `host`, `protocol`, `timeout`, `retirement`                                         | Startup, session or close failure                                                                          |

See [operator-owned native acceptance](../testing/windows-sealed-payload-acceptance.md)
for the native receipt.
