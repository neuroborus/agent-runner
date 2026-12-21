# Windows Codex Acceptance

The supervising operator owns the native receipt for the
[Windows provider launch](../architecture/windows-provider-launch.md)
mechanics at each named exact SHA. Run in the ordinary limited Winlogon
session on the existing Windows x64 NTFS build 26300 host, with the pinned
Node 24 executable and NTFS lab custody. Use the
[Windows filesystem preflight](native-acceptance.md#windows-filesystem-anchor-acceptance)
for host proof. Every native case skips on other hosts, and a skip, an earlier
receipt, an earlier vendor run or an ordinary Linux check earns no native
credit. These cases are not part of the pull-request CI gate selection. They
are model-free and use no provider account.

## Native allowlist

Set `TEMP` and `TMP` to the same owned NTFS lab directory and run from the
verified checkout root in PowerShell:

```powershell
node --test --test-reporter=spec --test-name-pattern='^(a bound Windows provider image denies writers, launches and retires checked|Windows provider image binding refuses writers, aliases and untrusted writers)$' test/platform/windows-provider-executable.test.js
```

The cases copy the inbox `hostname.exe` into a fresh lab directory under
`TEMP` and prove:

- binding reports the held image's volume, file ID, size and last-write time;
  a write or delete open is then refused while reads still succeed;
- `verify()` passes while the image and its ancestry stay trusted;
- an owned buffered Job launches the held image, exits successfully and
  returns a retirement receipt with zero active processes;
- checked session retirement releases the deny-write handle, after which the
  image can be opened for write and deleted;
- `busy` while a writer is held, `aliased` for a second hard link and
  `untrusted` for a write ACE granted to the Users group;
- `verify()` refuses `changed` after that ACE is granted to a held ancestor.

## Native resolver allowlist

At the resolver step's exact SHA, use the same host and lab requirements.
Use a lab that generates 8.3 names for new entries. Record the qualified
Codex 0.179.0 npm installation's Windows x64 vendor path and compare it with
the [pinned resolver layout](../architecture/windows-provider-launch.md#native-codex-resolution-and-issued-bindings).
The following cases use a synthetic install with an inbox image and do not
launch the provider.

```powershell
node --test --test-reporter=spec --test-name-pattern='^Windows Codex resolver native: (skips a candidate-free PATH directory|opens a case-variant PATH entry by long name|binds the shim\x27s pinned vendor image|refuses a PATH junction without falling through|refuses a forbidden DOS short name|refuses an unresolved forbidden junction|refuses a replaced working-directory route)$' test/platform/windows-provider-executable.test.js
```

## Native owned-spawn allowlist

At the owned-spawn step's exact SHA, use the same host and lab requirements.

```powershell
node --test --test-reporter=spec --test-name-pattern='^Windows owned spawn native: exchanges App Server JSON lines and closes on EOF$' test/platform/windows-adapter.test.js
```

The production App Server client exchanges an initialize request with the
absolute Node executable and closes stdin. The witness requires exit 0 before
close, empty stderr and a verified Job retirement receipt present at the clear.

Windows x64 injected-host development cases cover the failure and ordering paths:

- `Windows App Server EOF emits exit before drained close`
- `Windows App Server unexpected close rejects pending requests even when clear fails`
- `Windows lifecycle listener exceptions preserve the clear failure`
- `Windows App Server kill signals request Job stop`
- `Windows exact-owner stop precedes a later primary exit report`
- `Windows App Server observes a launch error before custody`
- `Windows host close after release retains containment and leaves the owner`
- `Windows launch rejection before custody records only the launcher evidence`
- `Windows registration rejection immediately retires and preserves the original error`
- `Windows output failure during the clear rejects completion after recovery evidence`

## Outcome

At the named SHA, ACCEPT requires exit 0 and zero skips, with 2 passes for
the provider image witness, 7 passes for the resolver witness or 1 pass for
the owned-spawn witness. Each requires verified retirement and lab removal.
Remove the owned outer lab after the fixtures retire and verify its absence.
Retain the lab if retirement is unproved. Anything else is REJECT, and an
unrun invocation is NOT_RUN. Record the full SHA, Node version, OS build,
account and session evidence, the invocation's exit status, retirement, lab
removal and each case result.
