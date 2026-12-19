# Windows Git Acceptance

The supervising operator owns the native receipt for each reviewed Windows
Git milestone. For a milestone delivered through plan execution, select
Runner's `after-current-commit` pause for the repair step and verify that the
stop settled durably at the full reviewed commit SHA. Verify a clean checkout
of the reviewed SHA on the existing Windows x64 NTFS build 26300 host.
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
node --test --test-reporter=spec --test-name-pattern='^(Windows anchors refuse aliases|Windows anchors refuse reparse points without following them|Windows anchors detect a rebound name|Windows package guards detect a restored name|Windows anchor verification rereads recorded content)$' test/platform/windows-filesystem.test.js
```

Record each of the eight case results, the exit status of each invocation,
verified retirement and fixture cleanup, and the full SHA in the receipt.
Every named case must pass. Skips, earlier receipts, and ordinary Linux checks
earn no native credit. Require an ACCEPT receipt for that SHA before
resuming or advancing.

## Focused Session 0 Job qualification

After the exact-right repair's deferred pause settles, verify its full
reviewed SHA and clean Windows checkout. Use the existing Session 0 fixture
under the authorized disposable standard account. Bind each invocation to
that SHA and to the actual standard-account logon and Session 0 using host
logon evidence and the Node process identity and session. Set
`AGENT_RUNNER_TEST_WINDOWS_LPAC_ROOT` to the canonical NTFS lab work directory
and set `TEMP` and `TMP` to the same existing canonical directory inside it.
Run the cases in the order shown, directly with Node and with the account's
existing privileges. The ordinary Job smoke includes its built-in `before-create`
refusal and `after-create` retirement controls before the successful launch.
Use no model calls or operator-added fault injection.

```powershell
node --test --test-reporter=spec --test-name-pattern='^a restricted Windows Git query reads sealed inputs and denies outside access$' test/platform/windows-job.test.js
node --test --test-reporter=spec --test-name-pattern='^a Windows Job Object withholds, releases and retires its payload$' test/platform/windows-job.test.js
node --test --test-reporter=spec --test-name-pattern='^a restricted Windows Git query preserves prelaunch and filesystem controls$' test/platform/windows-job.test.js
```

Record each invocation's exit status and require the named case to pass with
zero skips. For the restricted probe, verify exact projected bytes, OS denials on
the projected-file write and live-decoy reopen, primary exit code zero before
stop, and control retirement without resume. Require one retained member, one
total process, and zero active processes in each restricted Job, plus verified
profile and fixture cleanup. For the ordinary Job smoke, verify retirement of
the primary and its intentional ping child, zero active processes, and fixture
cleanup.

For the controls, require exact literal NT name marshalling at the open
boundary, including the longest accepted Package path and an unpaired UTF-16
surrogate. Require raw readback of the fixture child's `FILE_READ_DATA`-only
ACE for the actual package SID and the exact `query-shared-child` mismatch.
The mismatch proves effective access under the suspended LPAC token and must
carry a checked Job receipt with one retained member, one total process,
zero active processes, and resume `not-attempted`. Verify profile and
identity-checked fixture retirement, and retain resources if custody is
unproved. Record the Package inventory measurements with the focused receipt.

Keep the run paused after recording the focused receipt. Interactive
qualification remains pending while the separate `CreateProcessW` error 5
issue `9dc684d4` persists.

## Stock projection continuity

Run the focused seal case from the clean reviewed SHA after the selected
commit's deferred pause settles. Use the same disposable standard-account
Windows x64 NTFS Session 0 fixture and stock Git version as above.

```powershell
node --test --test-reporter=spec --test-name-pattern='^Windows Git verifies continuity of the projected stock DLL$' test/git/repository-safety.test.js
```

For the first commit in the two-step projection change, require the focused
case and `a restricted Windows Git query preserves prelaunch and filesystem controls`
to pass before resuming. The first commit's focused trial must show the
strict refusal on the original libiconv reader after the paired advance,
with independent same-handle length, EOF and digest readback.

For the timestamp acceptance commit, the focused case must return the
packed HEAD and exact subject from live Git output after sole-member Job
retirement. Record each of the four sealed images' identity, creation and
custody evidence and its pre-release, prehash, post-EOF and final samples.
Require a strict advance in both timestamps from pre-release to prehash on
the original libiconv reader and independent same-handle length, EOF and
digest readback. For each image, require non-decreasing LastAccessTime and
unchanged ChangeTime from prehash to post-EOF, then exact final equality
to the accepted post-EOF pair.
Require the restored reparse control to fail on the bound attribute event.
Require the disposable projected content and security controls to refuse
drift. The stock source control binds a byte-identical disposable copy in the
query session, changes its bytes after verified Job retirement, and requires
the terminal verifier to refuse that exact source record.

Run the four original acceptance cases separately from the focused case on
the same final SHA.

```powershell
$cases = @(
  'a restricted Windows Git query preserves prelaunch and filesystem controls'
  'Windows Git reads a packed HEAD from sealed inputs'
  'Windows Git refuses unconfined pathname reopens'
  'ignores ambient repository redirection'
)
$pattern = '^(' + ($cases -join '|') + ')$'
node --test --test-reporter=spec --test-name-pattern=$pattern test/platform/windows-job.test.js test/git/repository-safety.test.js
```

Record the base and tested SHA, exact names and outcomes, verified Git version,
standard-account and LPAC token and Session 0 evidence, the byte-identical
original custody journal comparison, and checked Job, handle, profile,
fixture, temporary-account and private-station retirement. Require all five
cases to pass with no skips or operator-added instrumentation. Retain
resources when retirement is unproved.
Keep delivery pending until the supervising operator records the exact-SHA
native receipt.

## Confined HEAD queries

For a polishing delivery, complete independent candidate review and terminal
confirmation. Runner executes the selected fast and HEAD-relative checks in
`FINALIZE` and performs staged hygiene in `HANDOFF`. The operator verifies
the unchanged staged handoff and creates the local commit. For a plan-execution
delivery, use the verified commit at the settled pause described above.
Transfer the verified bundle to the existing native lab checkout and bind the
native receipt to that exact reviewed SHA.

For the retained released diagnostic, qualify the SHA that includes the
package throughput and guard correction and the custody recovery. Complete
the [private recovery checkpoint](#retained-released-profile) before the
preflight or any new registration.

Start qualification in a disposable standard account's ordinary interactive
logon. Start Node through the account's normal session and effective
permissions. The disposable account stands in for the user's own account.
Set
`AGENT_RUNNER_TEST_GIT_FOR_WINDOWS` to the verified executable. Verify the
64-bit machine registration and the stock `ucrt64/bin/git.exe` and its
required sibling DLLs. The registered executable can have multiple NTFS
links. The adapter verifies its held identity, link count and bytes, and
copies it into the sealed projection. Run the restricted Node preflight
directly on the reviewed SHA before running the native batch.

Before running either command, set `AGENT_RUNNER_TEST_WINDOWS_LPAC_ROOT` to
the authorized, canonical lab work directory on NTFS. Set `TEMP` and `TMP`
to the same existing canonical directory inside it. The qualification
binds the lab and temporary directories on NTFS before fixture setup and
keeps fixture and projection writes there.

```powershell
node --test --test-reporter=spec --test-name-pattern='^a restricted Windows Git query reads sealed inputs and denies outside access$' test/platform/windows-job.test.js
```

The sealed-query adapter uses the documented profile API and a private Low
station and desktop. It journals the unique per-user profile under verified
LocalAppData, outside the lab fixture and projection. Run the positive probe
with the stock implementation and no fault injection. Record the interactive
logon type and session, exact result and checked phase. `query-station-create`
reports refusal to create the exclusive logon-derived station, including the
native collision status. `query-create` is the `CreateProcessW` stage.
`query-attributes` precedes creation. Keep the fourteen-case batch pending
after a failed preflight and preserve the existing station and desktops.
Keep the preflight's phase measurements even on refusal. Compare completed
listing work, transferred bytes, native digest rereads and elapsed times
as described in the [sealed-query contract](../architecture/windows-sealed-queries.md).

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
preflight released one Job payload, observed `0xC0000022` before stop and
retired with zero active processes. The fatal loader call was
`NtOpenDirectoryObject` on `\KnownDlls` with mask `0x3`. IFEO registry
denials were recoverable. The subsequent profileless experiment at
`3e857922` stopped at `CreateProcessW` with Win32 2 and no payload custody.
The registered profile and private desktop diagnostics reached stock Node
and stock Git. Diagnostic outcomes carry no Runner acceptance credit.

Acceptance requires proof on the retained primary token before each release.
Record the LPAC opt-out, expected package identity and exact capability set
of one enabled `registryRead` in the bounded Node and stock Git receipts.
Record the primary PID, boot identity and creation time, the reported
`optOutProof` method, and verified retirement. A stock Git exit after
completed transport reports its unsigned status at `git-exit`.
If the LPAC token information class is unsupported, require a synthetic access
check that grants the package SID and rejects the otherwise matching All
Application Packages grant. Refuse missing evidence or policy mismatch.
Keep the LPAC primary suspended while the ordinary AppContainer control
proves access to the owned live decoy with its held token and the All
Application Packages grant. Require native acceptance of the exact duplicate
on the same station and verified creation of a distinct desktop. Require
`duplicate-closed` for the never-resumed control and `recipient-exited` from
the primary host. The launcher verifies both before allowing primary release.
Verify the decoy binding and query deadline before release. The
released LPAC Node payload must receive an OS denial on that same file.
Account for effective shared-file and writable grants, including package
storage. Use read-only access checks against host resources and test
mutations only on owned data. An unaccounted-for grant or
access outside the sealed-query boundary refuses qualification.

Require one passing preflight case with zero skips, exact projected bytes,
both expected OS denials, and a clean exit with verified retirement and
cleanup. After that positive receipt, run the fourteen exact cases in one
parallel Node invocation from the same clean checkout. Use the same lab settings.

```powershell
$cases = @(
  'a Windows Job Object withholds, releases and retires its payload'
  'a restricted Windows Git query reads sealed inputs and denies outside access'
  'a restricted Windows Git query preserves prelaunch and filesystem controls'
  'Windows Git reads a packed HEAD from sealed inputs'
  'Windows Git refuses unconfined pathname reopens'
  'ignores ambient repository redirection'
  'Windows Git binds linked worktree routing before discovery'
  'inspects immutable HEAD subjects without changing repository state'
  'Windows Git rejects retained index and ref byte drift'
  'Windows anchors refuse aliases'
  'Windows anchors refuse reparse points without following them'
  'Windows anchors detect a rebound name'
  'Windows package guards detect a restored name'
  'Windows anchor verification rereads recorded content'
)
$pattern = '^(' + ($cases -join '|') + ')$'
node --test --test-concurrency=4 --test-reporter=spec --test-name-pattern=$pattern test/platform/windows-job.test.js test/git/repository-safety.test.js test/git/polishing-proof-bindings.test.js test/platform/windows-filesystem.test.js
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
The separate controls case verifies literal package names, launch-handshake
refusals and their noncreation evidence, the shared-child ACL refusal,
cleanup after a proven prelaunch failure, exclusive creation and continuous
directory custody, and preservation of a foreign replacement at cleanup.
The Git cases cover the restricted stock Git child, a pack-only commit, a
distinct decoy, prelaunch duplicate-key refusal, and refusal of unregistered
or live-tree images, unsafe object routes, and split storage. All fourteen
must pass with zero skips. Associate the same ACCEPT receipt with local issues
`f47686b0`, `31b34013` and `7872f380`. Use a successful qualification to inform the next
production decision on this build. Keep delivery local.
Subsequent Git observation work requires an ACCEPT receipt for the exact repair
SHA and a new run with a separate reviewed plan based on that SHA.

For the owned package directory repair, run the custody control separately
after the preflight passes. Use the same clean SHA and lab settings. Record
the case result, exit status, verified retirement and cleanup in the same
receipt. Require a pass with zero skips.

```powershell
node --test --test-reporter=spec --test-name-pattern='^Windows custody duplicate blocks deletion after original handle closes$' test/platform/windows-filesystem.test.js
```

Run the two focused station controls after the duplicate-handle control.
Require a pass with zero skips for each case.

```powershell
node --test --test-reporter=spec --test-name-pattern='^a sealed Windows query (refuses a fixture-owned derived station|settles station handoff loss and denies control release)$' test/platform/windows-job.test.js
```

Record the create-only refusal before payload creation and checked preservation
and closure of both fixture objects. Record successful duplication followed
by loss of the sender reply, control noncreation, exact recipient exit, LPAC
retirement without resume, and profile cleanup. For cancellation before the
sender opens the recipient, require a `query-station-duplicate` refusal with
control noncreation, primary Job retirement without resume, nontransfer,
and profile cleanup. Record both the launcher guard and the native control
release refusal at `query-control-release`. Require checked control Job,
desktop and duplicate retirement and LPAC retirement without resume.
Keep station names and native handle values private.

Qualify pinned noninteractive OpenSSH on the documented stock host separately.
Run its own uninstrumented Node preflight in the actual host logon. Bind the
observed logon type and Windows session to that invocation using the host's
existing logon and process evidence. Record whether the logon already owned
the derived station, the observed create-only result and native status, and
any query, retirement and cleanup results for that host. An isolated station
creation diagnostic earns no query acceptance. Require the applicable
stock-Git batch cases on the same reviewed SHA in that host before qualifying
its restricted queries. Scope each SHA-bound receipt to the tested restricted
query entry points and host logon. Keep the separate Windows workflow
admission gate closed. Reconsider deployment only if native evidence rules
out the user's ordinary in-session path.

## Sealed-query filesystem controls

These cases belong to the full [Windows filesystem anchor acceptance](native-acceptance.md#windows-filesystem-anchor-acceptance)
invocation. Require a pass for each case and record its result in that receipt.

- `Windows package guards detect a restored name`.
- `Windows package slices stop before another open and retire refused listing groups`
  and `Windows package enumeration retains a pending buffer after a wait fault`.
- `Windows profile custody requires absence of the reserved terminal witness`,
  `Windows package retirement rejects contradictory witness records in one batch`,
  `Windows package retirement observes and removes terminal witnesses` and
  `Windows package retirement requires a terminal record even when cancellation settles a rearm`.
- `Windows package binding refuses files linked outside the watched tree`,
  `Windows package binding refuses a transient hard link drained after listing`,
  `Windows package retirement refuses a transient hard link outside both watched paths`,
  `Windows package retirement refuses reparse metadata set and restored on the held Packages root`
  and `Windows package retirement refuses overflow buffered after a clean drain`.
  Require checked host retirement after each refusal.

## Retained released profile

The ordinary Linux suite exercises the private recovery decisions and replay
against injected native observations. The retained profile supplies the
separate Windows proof of process facts, native object ownership and deletion.

Under the original Windows account, capture the complete protected journal
read-only and keep the original in native custody. Confirm the capture against
the diagnostic observations, including the complete five-row launch order,
account and derived profile SID, all three process generations on the native
boot, release policy and original registry and NTFS evidence. Compute SHA-256
over the original bytes from the header through the fifth row's LF. Preserve
that binding on reconnect, including when recovery records follow the prefix.
Keep the capture and exact identifiers in operator-owned storage.

Confirm the [registry continuity assumptions](../architecture/windows-sealed-queries.md#released-profile-recovery)
from the release-time recheck through the held-handle recovery recheck.
The controlled payload must have left the four keys and timestamps intact.
Any unproved continuity, hive restore, key replacement or timestamp replay
leaves the retained profile and journal in custody.

From the exact reviewed checkout, the operator uses the private
`recoverReleasedQueryCustody(request, acknowledge)` exchange in
`src/platform/windows/query-custody.js`. Pass the bound `account`, `name`,
`sid`, lower-case `prefixSha256`, and `registryContinuityVerified: true`
only after confirming the corresponding observations. The acknowledgement
callback receives the flushed `recovery-complete` checkpoint. Match its
account, profile and prefix digest against the capture. Verify
`intentSha256` against the exact UTF-8 `intentRow` supplied with the
checkpoint, including its LF, and match the intent's prefix digest and
process outcomes to the bound release. The host holds the journal
exclusively during the callback.
The prefix digest binds all original resource identities. Capture the
checkpoint and verify absence of the exact mapping, name-keyed storage, their
`Children` keys and the package tree before recording the SHA-bound receipt.
Return `{ type: "acknowledge-recovery", prefixSha256, intentSha256 }` only
after that record is durable, using the exact checkpoint digests. Withhold
acknowledgement if any proof is missing. Reconnect with the original request
after a lost completion reply and verify the same checkpoint.

Wait for acknowledgement and clean exchange closure before any new registration.
Keep any historical projection subject to its own cleanup proof. Run the
documented preflight and all fourteen confined HEAD cases at the same SHA with
zero skips. Use this retained profile as the native recovery proof and record
the recovery receipt alongside the native qualification receipt.
