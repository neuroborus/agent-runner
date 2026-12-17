# Windows Git Acceptance

The supervising operator owns the native receipt for each reviewed Windows
Git milestone. Use Runner's `after-current-commit` pause while executing the
plan while the repair step is selected. Verify that the stop settled durably
at the full reviewed commit SHA, then verify a clean checkout of that SHA
on the existing Windows x64 NTFS build 26300 host.
Use the [Windows filesystem preflight](native-acceptance.md#windows-filesystem-anchor-acceptance)
for host proof and the native DOS-name and reparse fixtures. Record Node
`v24.13.0`, Git for Windows `2.56.1.windows.2`, the verified Git executable,
and the effective settings. The fixture defaults to `Git\cmd\git.exe` under
`ProgramFiles`. Set `AGENT_RUNNER_TEST_GIT_FOR_WINDOWS` to the verified
absolute executable path if the lab installation differs. For the confined
query batch, verify that the 64-bit local-machine Git for Windows
registration selects that installation.

Use a bound empty fixture-local global config and disable system config and
system attributes for fixture Git. Record the fixture settings
`core.autocrlf=true`, `core.filemode=false`, `core.ignorecase=true`,
`core.symlinks=false`, and unset `core.longpaths`. Keep host settings intact.
Each test uses the real local temporary directory, verifies host retirement,
and removes its fixture after handles and processes close.

## Held routing and loose HEAD

Run these exact cases directly from the verified checkout in PowerShell.

```powershell
node --test --test-reporter=spec --test-name-pattern='^(Windows Git binds linked worktree routing before discovery|inspects immutable HEAD subjects without changing repository state)$' test/git/repository-safety.test.js
node --test --test-reporter=spec --test-name-pattern='^Windows Git rejects retained index and ref byte drift$' test/git/polishing-proof-bindings.test.js
node --test --test-reporter=spec --test-name-pattern='^(Windows anchors refuse aliases|Windows anchors refuse reparse points without following them|Windows anchors detect a rebound name|Windows anchor verification rereads recorded content)$' test/platform/windows-filesystem.test.js
```

Record each of the seven case results, the exit status of each invocation,
verified retirement and fixture cleanup, and the full SHA in the receipt.
Every named case must pass. Skips, earlier receipts, and ordinary Linux checks
earn no native credit. Require an ACCEPT receipt for that SHA before
resuming or advancing.

## Confined HEAD queries

For the profileless candidate, finish independent polishing first. The runner
executes the trusted `npm run check` and `git diff --check HEAD` in
`FINALIZE` and performs staged hygiene in `HANDOFF` after terminal review.
Use the exact reviewed local revision for the operator-owned native procedure
below. Keep the original run at its settled pause and continue using the
current installed runtime.

Use the same host, pinned executables and fixture settings for the next
SHA-bound receipt. Set `AGENT_RUNNER_TEST_GIT_FOR_WINDOWS` to the verified
machine executable explicitly. Verify that the 64-bit machine registration
selects the protected x64 Git for Windows `2.56.1.windows.2` installation
and that its redirector resolves to the native `ucrt64/bin/git.exe` and
required sibling DLLs. First run the restricted Node preflight on the exact
qualification SHA with the test-only LPAC preload. Ordinary invocations use
the strict diagnostic token. The preload selects the same candidate at the
private Job launch boundary for the Node probe and the packed-HEAD queries.
It supplies no production setting or workflow admission.

Before running either command, set `AGENT_RUNNER_TEST_WINDOWS_LPAC_ROOT` to
the authorized, canonical lab work directory on NTFS. Set `TEMP` and `TMP`
to the same existing canonical directory inside it. The qualification
binds the lab and temporary directories on NTFS before fixture setup and
keeps fixture and projection writes there.

```powershell
node --import ./test/support/windows/lpac-preload.js --test --test-reporter=spec --test-name-pattern='^a restricted Windows Git query reads sealed inputs and denies outside access$' test/platform/windows-job.test.js
```

The previous profile-backed candidate stopped before creating fixtures or
starting a native payload. Its `unconfined-profile-state` refusal carried
no native status or custody. [`CreateAppContainerProfile`][appcontainer-profile]
provisions per-user application data and registry state outside lab custody.

The current candidate derives a fresh package SID with
`DeriveAppContainerSidFromAppContainerName` and attempts suspended
`CreateProcessW` with explicit security capabilities and LPAC opt-out.
It makes no profile lifecycle calls. Require absence of the unique package's
per-user SID mapping and both name- and SID-keyed storage. Observe profile
absence before launch and after exact retirement or proven noncreation of
every Job using the SID. Host registry and system ACLs stay read-only. Missing selection, unsafe temp placement, or
unproven profile absence fails qualification. Record a native refusal with
its exact status and phase. A `profileless-create` status is from
`CreateProcessW`. A `profileless-attributes` refusal precedes creation.
Keep the twelve-case batch pending after a failed preflight.

[appcontainer-profile]: https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-createappcontainerprofile

For a payload pipe failure, use the bounded adapter record printed by the
Node probe or the wrapped `ERR_GIT_UNAVAILABLE` cause in the stock Git case.
A validated pre-stop nonzero status of the released primary takes precedence
over the pipe failure. The Node probe also prints exit and custody evidence
for a nonzero exit after completed transport. Record verified Job retirement
along with any verification, cleanup, or held-input session close diagnostics.

Diagnose a failure before another native attempt. For a startup denial,
capture from before launch with time and size caps. Bind the trace to the
custody PID and creation FILETIME verified while the member is suspended.
Use the denied operation, access mask, loader stack or return path, and the
pre-stop exit to separate the fatal denial from incidental ones. Keep raw
captures in private operator storage and retain a sanitized SHA-bound receipt.
On source base `b391b1175ab833bb037c513959196ea0edb56b54`, the strict Node
preflight released one Job payload, observed `0xC0000022` before stop,
retired with zero active processes, and recorded no successful selected
case. The causal trace identifies the final Image File Execution Options
registry open during loader heap initialization.
The earlier NLS CodePage and Session Manager opens were denied before that
exit. The stock 64-bit DACLs on all three keys grant registry read to All
Application Packages. These observations constrain the loader hypothesis.
They supply no positive LPAC startup or file-confinement evidence.

Acceptance requires proof on the retained primary token before each release.
Record the LPAC opt-out, expected package identity and exact capability set
of one enabled `registryRead` in bounded evidence tied to the launch custody.
If the LPAC token information class is unsupported, require a synthetic access
check that grants the package SID and rejects the otherwise matching All
Application Packages grant. Refuse missing evidence or policy mismatch.
Keep the LPAC primary suspended while the ordinary AppContainer control
proves access to the owned live decoy with its held token and the All
Application Packages grant. Verify retirement of the control Job without
resuming it, then check profile absence again while the LPAC primary remains
suspended. Verify the decoy binding and query deadline before release. The
released LPAC Node payload must receive an OS denial on that same file.
Account for effective shared-file and writable grants, including package
storage. Use read-only access checks against host resources and test
mutations only on owned data. An unaccounted-for grant or
access outside the sealed-query boundary refuses qualification.

Require one passing preflight case with zero skips, exact projected bytes,
both expected OS denials, and a clean exit with verified retirement and
cleanup. After that positive receipt, run the twelve exact cases in one
parallel Node invocation from the same clean checkout. Use the same preload
and lab settings.

```powershell
$cases = @(
  'a Windows Job Object withholds, releases and retires its payload'
  'a restricted Windows Git query reads sealed inputs and denies outside access'
  'Windows Git reads a packed HEAD from sealed inputs'
  'Windows Git refuses unconfined pathname reopens'
  'ignores ambient repository redirection'
  'Windows Git binds linked worktree routing before discovery'
  'inspects immutable HEAD subjects without changing repository state'
  'Windows Git rejects retained index and ref byte drift'
  'Windows anchors refuse aliases'
  'Windows anchors refuse reparse points without following them'
  'Windows anchors detect a rebound name'
  'Windows anchor verification rereads recorded content'
)
$pattern = '^(' + ($cases -join '|') + ')$'
node --import ./test/support/windows/lpac-preload.js --test --test-concurrency=4 --test-reporter=spec --test-name-pattern=$pattern test/platform/windows-job.test.js test/git/repository-safety.test.js test/git/polishing-proof-bindings.test.js test/platform/windows-filesystem.test.js
```

Record the full SHA, clean state, executable, host and fixture proof, checkout
settings, exact counts and per-case results, invocation exit statuses, bounded
policy and native status, custody and cleanup evidence. A pre-setup refusal
records no payload or fixture creation. Require ownership and process and
handle retirement proof before removing any fixtures or projection. Qualified
fixture cleanup requires retirement of the filesystem session and rebinds
the original NTFS root and each descendant before deletion. Retain affected
resources and evidence when those proofs are missing. Keep full
diagnostics private. A passing probe uses the sealed-query ACL and Job path
with the selected token to read exact projected bytes and demonstrate OS
denial of a projected-file write and a live-decoy reopen.
It also verifies no-payload proof on a closed preconfirmation handshake,
cleanup after a proven prelaunch failure, exclusive creation and continuous
directory custody, and preservation of a foreign replacement at cleanup.
The Git cases cover the restricted stock Git child, a pack-only commit, a
distinct decoy, prelaunch duplicate-key refusal, and refusal of unregistered
or live-tree images, unsafe object routes, and split storage. All twelve must pass with
zero skips. Associate the same ACCEPT receipt with local issues `f47686b0`,
`31b34013` and `7872f380`. Use a successful qualification to inform the next
production decision on this build. Keep delivery local.
Subsequent Git observation work requires an ACCEPT receipt for the exact repair
SHA and a new run with a separate reviewed plan based on that SHA.
