# Windows Provider Launch

Read the shared [Native Platform](runtime-ownership.md#native-platform)
contract and the [Windows filesystem anchors](windows-platform.md#windows-filesystem-anchors)
first. This document owns Windows provider executable custody and launch contracts.
Use the [topic map](README.md) for related owners and
required reading routes. The operator-owned native receipt follows
[Windows Codex acceptance](../testing/windows-codex-acceptance.md).

## Provider image binding

`openWindowsFilesystem({ providerImage: true, … })` starts a read-only anchor
session whose host adds one operation, `provider-image-bind`. `providerImage`
must be a boolean. Query and private-state sessions reject it with `TypeError`
before any spawn, and the host spawner refuses more than one of the query,
private-state and provider-image modes. The session offers no create
operation. Its directory anchors keep their plain surface, and only query
sessions offer `proveProtectedImageSource`. A regular file opened in the
session offers exactly `stat()`, `bindProviderImage(phase)` and `close()`.
Plain file anchors offer `stat()`, `read({ maxBytes, links })`, `readDigest()`
and `close()`.

`bindProviderImage(phase)` checks the anchor's closure and the session's
acceptance, then sends `provider-image-bind` for the file anchor, bounded by the
optional `phase()` timeout. The host reopens the held image by its recorded
name relative to its held parent with
`FILE_READ_DATA | FILE_EXECUTE | FILE_READ_ATTRIBUTES | SYNCHRONIZE` and
`FILE_SHARE_READ` alone, without following a reparse point.

- A sharing violation refuses `busy`: a writer or a delete opener holds the
  image. Any other open failure, a different volume or file ID, a reparse
  point or a different final path refuses `changed`.
- An image that does not report exactly one link refuses `aliased`.
- Every entry of the held chain, from the drive root to the image, must pass
  the sealed-query image security rules with the provider owner set. That set
  is the sealed-query owner set (SYSTEM, Administrators and TrustedInstaller)
  plus the account SID that the host reads once from its own process token.
  The owner must belong to the set, and no effective allow ACE outside the set
  may grant a mutating right. A failure refuses `untrusted`.

A refusal closes the reopened handle with a checked result and leaves the
anchor releasable and bindable again. A timeout callback or argument failure
before submission also leaves the anchor releasable. A failed checked close is
fatal to the session. Success marks the image and every ancestor entry
`providerImageSource`, separately from the sealed-query `protectedImageSource`
marking, and resolves with a frozen `{ volume, fileId, size, lastWrite }`
identity of the image. The values are BigInts. `lastWrite` is in nanoseconds
since the Unix epoch, as the anchor `stat()` view's `mtimeNs`.

The deny-write handle proves that no data writer was open and blocks later
data-write or delete opens, so the image bytes cannot change while it is held. It
requests no write access, so the loader's execute and read open stays
compatible. The ordinary held handles keep `FILE_SHARE_READ | FILE_SHARE_WRITE`
in every session. A bound image binds once: another `bindProviderImage()` or
the anchor's `close()` rejects locally with `TypeError` without a frame, and a
host release request for it is fatal.

Every session `verify()` repeats provider trust. The held-object step rechecks
each `providerImageSource` entry with the provider owner set and requires a
marked file to keep exactly one link; any failure refuses `changed`. The
sealed-query rechecks and their owner set are unchanged. The deny-write handle
stays held until session retirement. A provider image session's `close()` is
checked: the host closes each deny-write handle with `CloseHandle`, and the
session accepts only an acknowledged `closed` followed by exit status 0. A
failed native close exits without `closed`, so `close()` rejects with `host`,
and process exit still releases every handle. After an earlier host failure,
`close()` rejects with `retirement`. The separate `retired` promise reports
whether process exit was verified.

## Native Codex resolution and issued bindings

The Platform index exposes `providerExecutableResolver(provider)`. Linux
returns `null` without lookup. Windows returns a frozen resolver for
`codex` and refuses other IDs before I/O. Resolution has no effect on workflow
admission and starts no provider process.

The resolver reads the supplied environment's single case-insensitive
`PATH` key. It skips malformed path entries and cleanly absent routes.
From a held drive root it queries each component on the held parent. The
provider-image host enumerates the directory without a name filter and
compares its long and DOS names with case-insensitive `CompareStringOrdinal`.
A clean end of enumeration and stable parent observations establish an absence
or a unique match. A second matching record, a failed comparison or an
incomplete enumeration refuses the query. A unique match supplies the
canonical long spelling and FileId. The opened object must match the queried
FileId.
A reparse point or an unresolved unique match stops the search. The first
directory with a candidate decides. Two candidates, `codex.exe` and
`codex.cmd`, refuse as ambiguous.

An executable alone selects that image. A regular `codex.cmd` alone selects
the Codex 0.179.0 npm x64 layout beside it:

```text
node_modules\@openai\codex\node_modules\@openai\codex-win32-x64\vendor\x86_64-pc-windows-msvc\bin\codex.exe
```

Only the exact held layout is supported. The resolver neither reads nor
executes the shim. The selected file must pass provider image binding.
Each forbidden path is resolved from its held root by the same name rules.
Missing forbidden paths are skipped. Unresolved forbidden paths refuse
admission. Volume and FileId comparisons exclude both a forbidden identity
in the image chain and a forbidden path descended from the image directory.
The image binding's single-link rule excludes hard-link aliases. An optional
working directory must match its inspected directory identity.

An issued handle holds the image and resolved routes until checked retirement.
It exposes the canonical image and directory paths, image identity, platform
and read-only state. The private launch lookup permits ordinary operations
only at the exact image path and image directory. A bound working directory
also permits the two Codex workspace operations at that exact directory.
Launch consumers must use the binding in its `active` state and honor the
process-wide fence. Issuing a binding does not itself admit a launch mode.

After every other admission check passes, issuance resolves the Windows
directory from the kernel `\SystemRoot` link, ignoring every environment
value. The handle exposes it as a frozen `systemEnvironment` that holds only
`SYSTEMROOT`. A resolution failure refuses `unsupported` after checked session
retirement. Only a bound `native-sandbox-provider` launch carries the value
into the Job request preflight. After the caller environment passes its
existing validation, the value must be a valid environment string and
replaces every case variant of `SYSTEMROOT`. A failure there proves non-start.
Ordinary and discovery launches keep the caller environment unchanged.

`verify()` rechecks the held session. It refuses `changed` after drift and
marks the binding `lost` after request timeout or host loss. Caller
cancellation bounds resolution and detaches at issuance. Failure before
issuance joins checked session retirement. `retire()` disables launch
eligibility immediately, then awaits checked closure and the host retirement
result even after loss. Its terminal state is `retired` on success or
`retirement-unproved` on failure. Retained custody keeps the binding
`custody-retained`, raises the launch fence and refuses explicit retirement.
Resolver refusals use `ERR_PROVIDER_EXECUTABLE_UNAVAILABLE` with a closed
reason. Exact cancellation reasons and anchor retirement failures retain
their original forms.

## Owned spawn child contract

`spawnOwnedProcess` returns an EventEmitter with the existing stream, PID and
supervision properties. A verified Job retirement receipt supplies the
`exit(code, null)` and `close(code, null)` events in that order. The code
comes from the primary if it exited before the stop. Otherwise the code is
null. `close` waits until both output streams have been delivered or abandoned.
Both events still occur if completion rejects, for example after a registration
rejection, failed clear or stream failure. Listener exceptions cannot change
`ownedCompletion` or suppress the later lifecycle event. Unproven retirement
emits neither event. A launch failure before custody emits `error` only if
an error listener is present.

With no signal argument, `SIGTERM` or `SIGKILL`, `kill()` requests Job stop
and returns true when the stop is requested. The adapter records whether it saw
the primary's exit before a caller's kill, cancellation or exact-owner
`terminateOwnedProcess` stop and before its own cleanup stop. When the
receipt confirms that ordering, `ownedOutcomeBeforeTermination` exposes the
close outcome. Otherwise it is undefined.

Spawn and buffered admissions both expose the read-only `retirement` getter.
It is null until verified retirement and holds the receipt before the
registration clear. The
[Windows owned-spawn witness](../testing/windows-codex-acceptance.md#native-owned-spawn-allowlist)
exercises this lifecycle with the Codex App Server client and an absolute Node
executable.

## Bound provider launch modes and dispositions

Windows admits a Codex binding for buffered ordinary probes and
`codex-mcp-discovery`, and for piped `native-sandbox-provider` spawns.
The ordinary probe uses the exact image directory as cwd. Discovery and App
Server launches use the exact bound workspace directory. Each requires the
issued active handle and exact image path. An invalid scope, missing binding
for a provider mode or active fence refuses at `launcher-setup` before host
spawn. Every synchronous spawn refusal occurs before the launcher is called.
Discovery retains its absolute monotonic deadline. The `standalone-*`,
`codex-storage-retirement` and `claude-git-metadata` modes remain unavailable.
The binding grants no Windows workflow, writable role, commit, Claude,
trusted-validation, activation or detached dispatch authority.

The Job host receives the expected volume serials and file IDs for the image
and cwd. Immediately before creation it opens both paths with
`FILE_READ_ATTRIBUTES` and full sharing and compares the identities. A mismatch
refuses at `create` without a target. After suspended creation it checks the
image reported by `QueryFullProcessImageNameW` against the requested path and
rechecks that file's identity. Failure retires the suspended target before any
release. The anchor session keeps the deny-write image and no-delete-share
routes held across these checks.

After registration acknowledges, the adapter verifies the binding. The last
synchronous release check also requires an active binding and an open fence.
A failed check stops the suspended Job. A verified retirement receipt permits
one clear before the refusal surfaces. Binding failures use
`ERR_PROVIDER_EXECUTABLE_UNAVAILABLE` and a fence refusal uses
`ERR_EXECUTION_PROCESS_UNVERIFIABLE`. An unverified settlement preserves the
custody failure. A failed clear preserves its error and the verified receipt.
After normal retirement and clear the adapter verifies again. A refusal here
still leaves receipt-derived exit and close evidence.

A bound launch has one frozen disposition. Buffered execution reports it
through `onDisposition` before settling. A spawn exposes it on
`ownedDisposition` when `ownedCompletion` settles. Reporting preserves the
original result or rejection, including primitive or frozen abort reasons.

- `not-started` proves refusal before launcher invocation or the launcher's
  proof of noncreation. The binding is eligible for retirement.
- `retired` includes the verified `receipt` and `cleared`, which is true only
  after acknowledged registration and successful clear.
- `retained` means neither proof exists. Before dropping the active entry,
  the adapter retains the binding under the exact process generation when
  known, or under a distinct local launch token before custody.

Callers retire the binding after all dispositions allow it. A retirement
request during an admitted launch immediately closes admission and defers
anchor closure until that launch settles. Retained custody keeps the binding
and raises the fence for the Runner process lifetime. The lifecycle has no
later proof attributable to the unproven generation. Owner absence, owner
clear and kill-on-close supply no such proof. Durable owners retain the
existing cold recovery rules.
