# Windows Runtime Package Inspection

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

`inspectInstalledRuntimePackage(rootPath, { signal, capturePackage })` in
`src/runtime/package.js` verifies an installed runtime package on disk
read-only. The public `src/runtime/index.js` re-exports it. It lazily imports
the standard-library `src/platform/runtime-package/index.js` facade through a
literal dynamic specifier and uses its `captureRuntimePackage` export. The
facade uses `src/platform/host.js` to select the indexed
`src/platform/windows/runtime-package/index.js` capture on Windows and `null`
on other hosts. A `null` capture returns the existing
`inspectRuntimeCandidate` projection with its host-native path validation and
errors unchanged. `capturePackage` replaces the facade's capture for injected
sessions and observed spawns.

The same facade supplies `observeRuntimeProjection` to the
[pre-import startup](startup.md) graph. Package inspection has its own
read-only capture contract. The startup observer reads private selection
state after payload verification. Older payloads continue to verify against
their own manifests.

Installed capture inspects an outer installation with plain held anchors and
retains native causes for classification. [Sealed stored payload binding](windows-runtime-startup.md)
pins a private reference and its sibling tree, checks each member's seal and
rereads captured bytes within that binding. It sanitizes refusals and leaves
runtime startup and selection to their existing owners.

## Capture

The capture uses the private [anchor client](windows-platform.md#windows-filesystem-anchors)
with `batchVerification`.
Before any session opens, `parseAnchorPath` must accept the root with Windows
semantics on every host: a drive-rooted `X:\…` path with `\` separators and no
empty, `.`, `..` or invalid component. `\\?\`, UNC and POSIX roots refuse
`path` and spawn nothing.

The walk opens the root through held anchors and lists it. It selects the
listed `release-manifest.json` before opening it: absent refuses `missing`,
`reparse` refuses `reparse-point` and any other non-file kind refuses `kind`.
It then binds the opened manifest's file ID to the listed one and reads it once
with `links: "single"` and a 2 MiB limit. A file binds through the session's
`openedStats` observation of the held handle, in one synchronous block that
first checks the signal, so an abort observed there is rethrown unchanged. The
read guard rechecks that identity before any byte or other refusal. Directories
keep their `stat()` bind. The runtime entry's `declare`
callback parses those bytes with the shared `parseManifest` and returns its
declared files; any error refuses `manifest`.

The expected inventory holds every declared file, `release-manifest.json` once
at the root, and every proper prefix as a directory. The reserved root names
are `release-manifest.json` and the legacy outer `.agent-runner.json`. An
invalid component, a case-folded collision, a reserved-name collision or a path
that is both a file and a directory prefix refuses `unsupported` at the
offending declared path before any declared child opens.

Each listed entry takes the first matching rule:

1. At the root, the exact name `.agent-runner.json` is skipped unopened.
2. At the root, `release-manifest.json` must be the selected entry with the
   same kind and file ID, or it refuses `changed`. It is not read again.
3. A declared name listed as `reparse` refuses `reparse-point`.
4. A declared file must list as `file`, or it refuses `kind`. It is opened,
   bound by file ID and read with `links: "single"` and its declared size as
   `maxBytes`.
5. A declared directory must list as `directory`, or it refuses `kind`. It is
   opened, bound by file ID and descended.
6. Anything else refuses `undeclared` at the containing directory. Untrusted
   disk names are never projected.

After a listing's entries are classified, an expected child that was not listed
refuses `missing`.

With every anchor still held, session `verify()` runs to completion in budgeted
continuations. A `changed` refusal is attributed through
`verificationFile(cause)`; an unattributed sweep has a `null` path. The
terminal check then relists each held directory, whose entries (name, kind,
file ID) and observation must match the capture. It then passes the held files,
including the manifest, in held order and slices of 128 to `recheckReads`. Each
held observation must equal its read's terminal observation, and the first
mismatch refuses `changed` at that file. Like `verify()`, this is per-object
evidence at the moment of the recheck. On NTFS the file mode is
declared only in the manifest; the capture checks no executable bit.

## Retirement and outcomes

An aborted `signal.reason` is recognized by identity before any refusal
mapping, so even a code-bearing reason is never classified or mutated. An
`openSession` rejection rethrows it unchanged. An
anchor `retirement` rejection refuses `retirement` with `retirementVerified:
false`; any other keeps its session reason with `null`. A handed-over session
is always closed and its `retired` promise awaited; a close rejection is
recorded, never thrown directly. An earlier walk refusal stays primary with the
observed `retirementVerified`. A complete walk with a rejecting close never
succeeds: an abort reason is rethrown, otherwise the close's reason is refused
with the observed value. A complete walk and close with unverified retirement
refuses `retirement`. Cancellation after handoff closes, awaits `retired` and
then rethrows `signal.reason` unwrapped. The walk checks the signal before each
anchor request and the capture checks it again before reporting success, since
an ended host refuses new requests as `closed` and may close cleanly.

The runtime entry then requires the manifest digest to equal the parsed
identity, checks every declared file with the shared size and SHA-256 helper,
parses each `package.json` under a guard that keeps no parser cause, which
could quote untrusted bytes, and applies the shared metadata and
dependency-closure helpers. Success returns `{ payloadId, manifest, metadata,
retirementVerified: true }` from the one parsed declaration. It grants no
live-process image, namespace, runtime-selection, admission or activation
claim. Nothing is created, written, published or selected.

## Refusals

Every Windows refusal is a `RuntimePayloadError` with `ERR_RUNTIME_PAYLOAD`,
one fixed message and `reason`, `path` and `retirementVerified`. `path` is
manifest-relative POSIX, `""` for the root, or `null`. Refusals after a
complete capture carry `retirementVerified: true`; an aborted `signal.reason`
is rethrown outside this contract.

| Reason                                                                                             | Path                                | When                                                                                               |
| -------------------------------------------------------------------------------------------------- | ----------------------------------- | -------------------------------------------------------------------------------------------------- |
| `path`                                                                                             | `null`                              | The root is not a canonical drive-rooted Windows path                                              |
| `missing`, `kind`, `reparse-point`, `alias`, `volume`, `file-system`, `denied`                     | `""`                                | Opening the root or an ancestor is refused                                                         |
| `missing`, `kind`, `reparse-point`, `alias`, `volume`, `file-system`, `denied`, `links`, `streams` | Manifest or declared entry          | Selecting, opening or reading it is refused                                                        |
| `manifest`                                                                                         | `release-manifest.json`             | Over 2 MiB, or invalid                                                                             |
| `unsupported`                                                                                      | Declared path or directory          | Not representable on NTFS, or a listing exceeded its bound                                         |
| `undeclared`                                                                                       | Containing directory                | Entry outside the inventory                                                                        |
| `content`                                                                                          | Declared file                       | Size or digest mismatch, or an oversized read                                                      |
| `changed`                                                                                          | File, directory, manifest or `null` | Binding, verification or terminal drift, or manifest bytes that differ from the parsed declaration |
| `metadata`                                                                                         | `<slot>/package.json`               | Malformed JSON, identity, entry points or closure                                                  |
| `unavailable`, `host`, `protocol`, `timeout`, `retirement`                                         | `null`                              | Startup, session-level or close failure                                                            |

Any other anchor reason maps to `protocol`. An unreferenced dependency is
attributed to its own `package.json`; other closure failures name the visited
package. [Fast coverage](../testing/runtime.md#installed-runtime-package-inspection)
uses an injected in-memory session and earns no native credit.
