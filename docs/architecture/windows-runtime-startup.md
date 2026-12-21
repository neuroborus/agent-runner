# Windows Runtime Startup

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

The Windows runtime-package adapter binds a stored sealed payload to its private
reference. This contract ends at the adapter and does not open the Windows
[startup gate](startup.md#immutable-application-startup).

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

An anchor is opened component by component from a parsed drive-rooted path or
relative to a held parent. The host refuses an alias if the final path does
not match the joined Windows path. The client exposes the path it recorded
for an anchor through the session's `anchorPath(anchor)`.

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
sibling named by the location and reference. It runs `expect` and `recheck()`,
then closes and awaits verified retirement. It issues no creating or writable
anchor request and no write, truncate, rename, remove or flush. The private
directory access probes described above are its only write-capable handles.

Success returns a fresh `{ payloadId, manifestBytes, files, retirementVerified: true }`
copy of the verified capture. The first failure takes precedence over cleanup
failures. An abort reason is recognized by identity before classification,
and a rejection from `expect` passes through unchanged.

### Refusals

A sealed refusal has a fixed message and only `code`
(`ERR_WINDOWS_RUNTIME_PACKAGE`), `reason`, `path` and `retirementVerified`.
Native causes are removed. A path is manifest-relative POSIX, `""` for the
tree root, or `null` for a reference, private ancestor or session failure.
A malformed declared path is attributed to `release-manifest.json`.

| Reason                                                                                             | When                                                                               |
| -------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| `path`                                                                                             | The location lacks the canonical Windows payload path structure                    |
| `identity`                                                                                         | The reference does not name the exact sibling, or the manifest digest differs      |
| `missing`, `kind`, `reparse-point`, `alias`, `volume`, `file-system`, `denied`, `links`, `streams` | Selecting, opening or reading an entry is refused                                  |
| `manifest`, `content`, `unsupported`                                                               | Declaration fails, a read exceeds its bound or the inventory cannot be represented |
| `undeclared`                                                                                       | An entry lies outside the declared inventory                                       |
| `changed`                                                                                          | Binding, baseline, membership, observation or byte drift, or the host is retiring  |
| `sharing`                                                                                          | A conflicting handle prevents the requested open                                   |
| `flush`                                                                                            | Settlement durability is unconfirmed                                               |
| `exists`                                                                                           | An exclusive preparation open collides with an existing entry                      |
| `unavailable`, `host`, `protocol`, `timeout`, `retirement`                                         | Startup, session or close failure                                                  |

See [operator-owned native acceptance](../testing/windows-sealed-payload-acceptance.md)
for the native receipt.
