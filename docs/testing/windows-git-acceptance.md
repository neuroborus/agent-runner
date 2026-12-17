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

Use the same host, pinned executables and fixture settings for the next
SHA-bound receipt. Set `AGENT_RUNNER_TEST_GIT_FOR_WINDOWS` to the verified
machine executable explicitly. Verify that the 64-bit machine registration
selects the protected x64 Git for Windows `2.56.1.windows.2` installation
and that its redirector resolves to the native `ucrt64/bin/git.exe` and
required sibling DLLs. First run the restricted production probe on the exact
repair SHA.

```powershell
node --test --test-reporter=spec --test-name-pattern='^a restricted Windows Git query reads sealed inputs and denies outside access$' test/platform/windows-job.test.js
```

If setup fails, use the bounded `create` status. For a payload pipe failure,
use the bounded adapter record printed by the Node probe or the wrapped
`ERR_GIT_UNAVAILABLE` cause in the stock Git case. A validated pre-stop
nonzero status of the released primary takes precedence over the pipe
failure. The Node probe also prints exit and custody evidence for a nonzero
exit after completed transport. Record verified Job retirement along with any
verification, cleanup, or held-input session close diagnostics.

Diagnose a failure before another native attempt. For a startup denial,
capture from before launch with time and size caps. Bind the trace to the
custody PID and creation FILETIME verified while the member is suspended.
Use the denied operation, access mask, loader stack or return path, and the
pre-stop exit to separate the fatal denial from incidental ones. Keep raw
captures in private operator storage and retain a sanitized SHA-bound receipt.
The baseline Node receipt identifies the Image File Execution Options
registry open during heap initialization immediately before `0xC0000022`.
The startup denial still requires loader access under confinement. A separate
design could decode packed objects from held bytes in the parent,
or isolate the stock child in a private OS namespace with its own registry and
filesystem boundaries. Either requires separate review and native proof.

Once the probe passes with both expected denials, verified retirement and
cleanup, run the twelve exact cases in one parallel Node invocation from the
same clean checkout.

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
node --test --test-concurrency=4 --test-reporter=spec --test-name-pattern=$pattern test/platform/windows-job.test.js test/git/repository-safety.test.js test/git/polishing-proof-bindings.test.js test/platform/windows-filesystem.test.js
```

Record the full SHA, clean state, executable, host and fixture proof, checkout
settings, each case's result, both invocation exit statuses, verified
retirement and fixture cleanup. The probe uses the production token, ACL
and Job path to read exact projected bytes and demonstrate OS denial of a
projected-file write and a live-decoy reopen.
It also verifies no-payload proof on a closed preconfirmation handshake,
cleanup after a proven prelaunch failure, exclusive creation and continuous
directory custody, and preservation of a foreign replacement at cleanup.
The Git cases cover the real restricted stock Git child, a pack-only commit, a distinct decoy,
prelaunch duplicate-key refusal, and refusal of unregistered or live-tree
images, unsafe object routes, and split storage. All twelve must pass with
zero skips. Associate the same ACCEPT receipt with local issues `f47686b0`,
`31b34013` and `7872f380`. Keep the original run at its settled pause.
Subsequent Git observation work requires an ACCEPT receipt for the exact repair
SHA and a new run with a separate reviewed plan based on that SHA.
