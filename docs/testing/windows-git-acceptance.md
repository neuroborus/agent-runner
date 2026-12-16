# Windows Git Acceptance

The supervising operator owns the native receipt for each reviewed Windows
Git milestone. Use Runner's `after-current-commit` pause while executing the
plan. After the authorized local commit, verify the full reviewed commit SHA
and a clean checkout on the existing Windows x64 NTFS build 26300 host.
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
SHA-bound receipt. Run all twelve exact cases in PowerShell, including the
seven held-routing regressions.

```powershell
node --test --test-reporter=spec --test-name-pattern='^(a Windows Job Object withholds, releases and retires its payload|a restricted Windows Git query reads sealed inputs and denies outside access)$' test/platform/windows-job.test.js
node --test --test-reporter=spec --test-name-pattern='^(Windows Git reads a packed HEAD from sealed inputs|Windows Git refuses unconfined pathname reopens|ignores ambient repository redirection|Windows Git binds linked worktree routing before discovery|inspects immutable HEAD subjects without changing repository state)$' test/git/repository-safety.test.js
node --test --test-reporter=spec --test-name-pattern='^Windows Git rejects retained index and ref byte drift$' test/git/polishing-proof-bindings.test.js
node --test --test-reporter=spec --test-name-pattern='^(Windows anchors refuse aliases|Windows anchors refuse reparse points without following them|Windows anchors detect a rebound name|Windows anchor verification rereads recorded content)$' test/platform/windows-filesystem.test.js
```

Record the full SHA, executable, checkout settings, each case's result, each
invocation's exit status, verified retirement and fixture cleanup. The probe
uses the production token, ACL and Job path to read exact projected bytes
and demonstrate OS denial of a projected-file write and a live-decoy reopen.
It also verifies no-payload proof on a closed preconfirmation handshake,
cleanup after a proven prelaunch failure, exclusive creation and continuous
directory custody, and preservation of a foreign replacement at cleanup. The Git cases cover
the real restricted stock Git child, a pack-only commit, a distinct decoy,
prelaunch duplicate-key refusal, and refusal of unregistered or live-tree
images, unsafe object routes, and split storage. All twelve must pass with zero skips.
Require a separate ACCEPT receipt for that SHA before resuming.
