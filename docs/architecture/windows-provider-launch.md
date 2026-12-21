# Windows Provider Launch

Read the shared [Native Platform](runtime-ownership.md#native-platform)
contract and the [Windows filesystem anchors](windows-platform.md#windows-filesystem-anchors)
first. This document owns the private Windows anchor operation for holding a
provider executable. Use the [topic map](README.md) for related owners and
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
