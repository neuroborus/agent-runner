# Native and Live-Provider Acceptance

Read the affected sections and use the [topic map](README.md) for related
owners. For Windows Git observation, see [Windows Git acceptance](windows-git-acceptance.md).

## Operator-owned Codex file-output acceptance

Existing-file output readiness regressions live in `test/agents/codex.test.js`,
`test/agents/registry.test.js` and `test/runner-directory.test.js`. Injected native
effects prove regular/dotfile refusal before work, mixed declarations without
preparation, read-only preservation, descriptor validation and shape substitution
after cached approval or pause. They establish no actual native enforcement.

Operator-owned model-free native acceptance is deliberately outside ordinary
fast/slow coverage and live-provider smoke. After pipeline gates, explicitly run:

```bash
node scripts/accept-codex-file-outputs.js --enable --candidate=/absolute/private/package --codex=/absolute/configured/cli
```

The candidate must be a separately installed package. The script uses owned
temporary ordinary directories and synthetic native settings without credentials
or model requests. It records named-profile configuration acceptance separately
from enforcement, requires the expected file-grant setup failure before its
command marker, verifies directory-write/read-only and protected-metadata/sibling
controls, and proves source/candidate adapter refusal before any injected native
inspection, allocation or launch. Missing interfaces, timeouts and failed controls
are failures, not acceptance; an unrun script remains NOT_RUN. Report failures,
skips and limits before installation/activation. This negative native witness
must never become a PASS-required agent check. Neither mocked tests nor CLI
version/help success grants native acceptance credit.

## Codex writable scratch acceptance

The affected validation inventory covers owned discovery and
retirement, stop fences, held and retained scratch, inactivity disarm,
writable-loss replay, publication uncertainty and detached recovery. Runner
executes the selected checks at FINALIZE under the frozen validation policy.
Installed native acceptance has a separate operator gate.

After the reviewed handoff and local commit, the supervising operator runs the
release pack and package-install checks and the complete slow gate. The slow
gate checks that the deployed envelope-31 reader refuses a current-envelope
snapshot or journal tail. A separate historical case keeps the journal at
envelope 34 to exercise the writable-loss migration barrier.

Use Node 24.14.0, installed stock Codex CLI 0.172.0 and the manifest-verified
package. Set `AGENT_RUNNER_CANDIDATE_ARCHIVE` to the inspected tarball's absolute
path and `AGENT_RUNNER_CANDIDATE_INTEGRITY` to its SHA-512 SRI value.

```bash
node scripts/accept-codex-storage.js --enable --candidate=/absolute/private/package --codex=/absolute/configured/cli --route=<route> --settlement=<expected>
```

Select `nested`, `enclosing` or `host` only where the matching managed launcher
is selected naturally. Exercise managed Git and declared-output writes with
`removed` on supporting hosts and `retained` with helper staging unavailable.
Use `standalone` and `retained` on an executable read-only base with writable
temporary storage mounted `noexec` and with every system bubblewrap path from
the platform resolver absent. This case
invokes the installed adapter directly without process or resource callbacks.

The loopback fixture observes the supervisor and command consumers through
`/proc` while the command is active. It correlates external retirement, the
successful nonce, all three scratch markers, and command denial of parent writes
and attempted rename. It records exact private allocation and settlement evidence.
Removal controls verify the attempt and retirement entry are absent and pin the
four original directory identities through unlink. The interrupted managed case
kills only its fixture Runner after durable App Server retirement and before
scratch settlement. Replacement recovery proves the same scratch-specific hold
and intact tree. The fixture leaves those records and retained allocations
available for operator inspection.

## Ownership diagnostic acceptance

Focused deterministic development coverage lives in
`test/platform/ownership-diagnostic.test.js`, the injected supervisor/parent
cases in `test/platform/owned-process.test.js`,
`test/runner-observations.test.js`, `test/state/observations.test.js` and
`test/state/recovery-failures.test.js`. It owns closed shape/site/branch rejection,
measured overruns and unavailable facts without additional inspection work,
adapter parity, unchanged failure policy, retained samples across cleanup,
terminal write-ahead reconstruction, immutable legacy records and correlated
recovery publication. CLI and MCP fixtures retain projection parity and redaction.
The parent/supervisor fixture also covers valid post-request pre-spawn expiry,
with no target spawn, no added inspection and close before deregistration.
Injected `test/trusted-timing.test.js` regressions cover synchronous and
asynchronous no-launch refusals, plus preparation refusals through receipts and
capability blockers; `test/agents/codex.test.js` covers storage allocation/cleanup
cause propagation. Both adapter suites cover launcher-failure mappings with
validated, unavailable and malformed diagnostics while preserving failure policy.
Both coding pipelines' `capability-requirements.test.js` fixtures cover retained
blocker evidence and caught inspection, preflight and cleanup diagnostics in
persisted pauses, with unchanged stopping behavior and redacted native errors.
Both retain malformed-evidence rejection and unchanged failure policy without
executing selected trusted commands or consuming native acceptance.
Existing state custody, stop, journal, migration, orchestration, CLI/MCP and release
slow suites remain required through the complete `npm run test:slow` gate; do not
repeat those selected files as additional equivalent slow commands. Release
assembly/archive verification and the separate exact-artifact
`npm run test:slow -- test/package-install.slow.test.js` gate remain additive.
Focused development results give none of those later gates acceptance credit.

After reviewed polishing HANDOFF, the separate authorized operator commit,
whole-result review and inactive candidate installation, the supervising operator
runs the smallest model-free native acceptance against exact committed Source and
a separately installed candidate:

```bash
node scripts/accept-ownership-diagnostics.js --enable --candidate=/absolute/private/package --commit=<source-commit>
```

The script verifies clean committed Source and identical platform bytes in the
separate installation. Both executions use the real supervisor/IPC with an owned
synthetic Node target: one controlled inspection refusal, a post-request pre-spawn
preparation expiry and a clean-retirement control. The expiry uses the existing
parent preparation-clock/deadline injection and a supervisor clock preload to
reach the absolute deadline when handling start, without sleeps or target effects.
It requires an actual parent request, recorded expiry, no target effect marker
and positive retirement/deregistration. The refusal injects a procfs read denial
and labels that condition separately from actual native launch, IPC and verified
retirement. Injected preparation clocks are likewise labeled separately from
native execution. It changes no supervision mode, sandbox, native inspection
limits or provider settings. It retains fixture storage if retirement is
uncertain. An unsupported environment,
missing evidence or failed control is a failure, never a skip credited as native
acceptance. Unrun acceptance stays NOT_RUN; injected tests and retained evidence
cannot substitute for Source/Installed execution. Historical cause and
Source-contract violation remain UNKNOWN. Live-model smoke remains opt-in.
Activation and default concurrent MCP acceptance remain separate operator
delivery work after these gates.

## Windows process identity and Job Object launcher acceptance

After reviewed handoff, the supervising operator runs the process identity and
Job Object launcher cases once each against the exact reviewed source on native
Windows x64 with OS major version 10 and build 26300. Record the source binding,
native architecture and OS build. Confirm the build with
`Win32_OperatingSystem.BuildNumber` and `Environment.OSVersion.Version.Build`,
and record the inbox PowerShell product version separately. In inbox Windows
PowerShell, verify that every returned processor architecture is `9` (x64):

```powershell
(Get-CimInstance Win32_Processor).Architecture
(Get-CimInstance Win32_OperatingSystem).BuildNumber
[Environment]::OSVersion.Version
$PSVersionTable.PSVersion
```

Run from the checkout root with Node 24. The cases require no credentials,
provider account or installation. The launcher case uses loopback ping.
`scripts/test.js` requires a POSIX executable-storage probe, so invoke
`node` directly on Windows:

```bash
node --test --test-reporter=spec --test-name-pattern='returns repeatable process identities within one boot|withholds, releases and retires its payload' test/platform/windows-adapter.test.js test/platform/windows-job.test.js
```

The [process identity case](../architecture/windows-platform.md#windows-process-identity)
requires two matching format-1 readings of a live child, build 26300, the
same boot ID as the Runner, and different creation FILETIMEs. Record each
observation from the test diagnostics as evidence within one boot. Behavior
across a restart remains unverified.

The [Job Object launcher case](../architecture/windows-platform.md#windows-job-object-launcher)
proves containment and retirement for the reviewed source.
One fixture runs three launches of an inbox Windows PowerShell payload. The
payload starts a long loopback ping and only then writes a nonce effect. A
`before-create` launch must refuse at stage `create` with no retirement. An
`after-create` launch must report a retired, never-resumed primary that the
launcher terminated. Neither may leave the effect. Before its release, the
released launch's custody identity must equal a separate identity read of its
PID and pass process-identity validation. It must reject a second release,
produce the exact nonce within 10 s, still equal a second separate identity
read and report exactly one ping member. Stopping it must settle with the
original primary and that ping both terminated by the launcher, and with no
truncated or capped membership. The fixture is removed only after verified
retirement.

Both native cases must pass on the verified host. A skip, unavailable identity,
`host` refusal, `host-start` outcome or invalid output before `ready` earns no
acceptance. Linux skips and the earlier launcher result earn no credit for
this reviewed source. An unrun case stays NOT_RUN.

## Windows owned-process acceptance

Request the revision-bound `after-current-commit` pause while this step is
current. After commit verification, match the settled SHA to the completed step
and use a clean checkout at that exact SHA on the x64 NTFS build 26300 lab.
Prove own-token cases in the standard local account's normal Winlogon session.
Session 0 evidence covers only the fixture exercised there.

```powershell
git rev-parse HEAD
git status --porcelain
node -p "process.version + ' ' + process.platform + ' ' + process.arch"
```

Require the settled SHA, empty porcelain output, and Node `v24` `win32` `x64`.
Use the same Node throughout. Run the [native preflight](#windows-process-identity-and-job-object-launcher-acceptance).
Require processor architecture `9` on every processor and build 26300.
Withhold acceptance if any preflight requirement fails.

Run the fixture allowlists directly from the checkout root. Each alternative
in these commands names one required pass.

```powershell
node --test --test-reporter=spec --test-name-pattern='^(?:Windows x64 build 26300 returns repeatable process identities within one boot|Windows stdio arrays select the ignored or piped launch|Windows payload stream failure during registration closes the release gate|Windows output failure during the clear rejects completion after recovery evidence|Windows cancellation during registration awaits late acknowledgement before clearing|Windows stdout failure closes the release gate during registration|Windows release refusal during retirement yields to proven settlement|Windows failed release clears registration and preserves error precedence|Windows registration rejection immediately retires and preserves the original error|Windows launch rejection before custody records only the launcher evidence|Windows host close after release retains containment and leaves the owner|Windows lost release acknowledgement preserves read-only submission evidence|owned Windows streams carry payload bytes in both directions|owned Windows termination does not wait for a paused reader|owned Windows streams end on denied registration and cancellation|owned Windows process exits normally after verified registration|owned Windows registration mismatch or denial never releases|owned Windows termination retires a released tree with descendants|Windows buffered launches bind absolute paths before inspecting arguments|Windows buffered command capacity uses the exact quoted UTF-16 launch|Windows buffered deadline and timeout stop before registration can release|Windows buffered overflow counts stdout and stderr together|Windows buffered abort preserves its reason and denied registration never releases|owned Windows buffered execution preserves decoded output and exit after retirement)$' test/platform/windows-adapter.test.js
node --test --test-reporter=spec --test-name-pattern='^(?:retirement preserves membership uncertainty and accounts for verified members|custody requires exact identity evidence before any release|a lost release acknowledgement preserves the release attempt|settlement reaches the owner without a stop or unhandled rejection|a Windows Job Object withholds, releases and retires its payload|a Windows Job Object stream launch carries directional payload bytes)$' test/platform/windows-job.test.js
```

The identity and Job fixtures require repeatable live identity with distinct
creation times, no effect before release, and one release with matching
identity. The directional Job fixture requires exact stdin-to-stdout bytes,
the stderr nonce, stdin finish before exit, and a settled receipt with primary
exit code 0. Uncertain settlement retains custody. The direct buffered fixture
requires exact decoded stdout and stderr in the requested encoding, exact raw
stdout callback bytes, and a verified Job receipt before clear for both exits.
The receipt must show zero active members and the registered primary's exact
exit code. The nonzero result must report that code and the captured output.

Record the full SHA, host, architecture and build, Node and PowerShell versions,
token and session evidence, each selected result, exit status, skip counts,
retirement and cleanup. ACCEPT requires every selected case to appear and pass.
A missing, skipped, failed or unrun required case blocks acceptance. Retain
fixtures with unproved retirement. Resume the settled checkpoint only after
ACCEPT. Bind further review to the affected criterion and exact revision.

## Windows detached controller acceptance

After the reviewed local commit, the supervising operator uses the same
authorized checkout and the
[owned-process preflight](#windows-owned-process-acceptance): a clean checkout
at the exact recorded commit, Node `v24` `win32` `x64`, every processor
architecture `9` and OS build 26300. Withhold acceptance and skip the fixture
if any preflight requirement fails. The fixture is model-free and needs no
credentials, provider account or installation. From the repository root, run:

```bash
node --test --test-reporter=spec test/platform/windows-detached.test.js
```

Its test-only entry starts production STDIO MCP dispatchers that launch real
detached controllers through the Windows transport. Only the fixture injects
an accepting owned-launch assertion; product commands keep both refusals.
A passing run prints three JSON diagnostic lines under the test result:
`outcome: "pre-admission"`, `outcome: "post-admission"` and, after the fixture
is removed, `cleanup: "verified"`. Record the revision, Node version, OS build
and those three lines as the evidence for both outcomes and cleanup:

- Pre-admission loss: with registration held, the dispatcher's exit is
  verified and the controller refuses with `ERR_DETACHED_START_FAILED`, both
  within 6 s of its receive call. The run revision is unchanged, with no lease
  owner, no `dispatch-started` event, no payload attempt, an incomplete intent
  with a null dispatch owner and exactly one controller spawn.
- Post-admission loss: after `dispatch-started` and payload registration, the
  durable custody record holds that payload's PID and generation, and the
  dispatcher's verified exit changes neither revision, lease nor custody. A
  fresh server's competing `run_resume` reports the live execution owner and
  changes none of them. Opening the gate yields a Job receipt with zero active
  processes and the registered primary's normal exit with code 0, no abort, a
  cleared `executionProcess` before `dispatch-ready`, and a controller pid,
  hostname and identity equal to the durable dispatch owner, which released
  its lease before exiting. A fresh server repairs the original key's receipt, replays it identically and launches
  nothing.

Record verified cleanup: every controller launch resolved to a spawn or a
definite failure, every dispatcher, controller and payload exited, no
controller kept a lease and the fixture was removed. A skip, `NOT_RUN`, inconclusive refusal timing or a
retained fixture earns no acceptance. Report a retained fixture with its
missing proof and leave it in place.

## Windows filesystem anchor acceptance

The supervising operator verifies the private
[filesystem anchor host](../architecture/windows-platform.md#windows-filesystem-anchors)
from a native Windows x64 checkout at the full reviewed commit SHA. In
polishing, verify the completed staged handoff before creating the commit.
Use the [owned-process preflight](#windows-owned-process-acceptance) to
confirm HEAD, clean porcelain output, Node `v24` on `win32` `x64`, architecture
`9` on every processor and OS build 26300. Run only after preflight passes.

The DOS-name fixture requires local NTFS temporary storage with 8.3 name
assignment and a token with `SeRestorePrivilege`. Setup enables the privilege
in its own process, assigns the name with `SetFileShortNameW` and verifies it
with `GetShortPathNameW`. Missing prerequisites fail the test. Preserve host
volume, registry and account settings. Run from the repository root with the
[confined lab and temporary paths](windows-git-acceptance.md#confined-head-queries)
for the custody duplicate control.

```bash
node --test --test-reporter=spec test/platform/windows-filesystem.test.js
```

Require every case below and every
[sealed-query filesystem control](windows-git-acceptance.md#sealed-query-filesystem-controls).

- `fake filesystem host refusals reject as host refusals`,
  `fake filesystem host frames are validated against the pending close`,
  `fake filesystem host bounds ready, requests and aborts` and
  `fake filesystem host close is shared and bounded`.
- `the Windows filesystem host reports ready for build 26300 and retires on close`
  and `aborting the Windows filesystem host before ready verifies its exit`.
- `the Windows filesystem host refuses malformed and oversized requests before acting`.
- `Windows anchor components share one grammar` and
  `Windows anchor observations decode native evidence losslessly`.
- `Windows name queries require a clean terminal status`,
  `fake Windows name queries require the full listed FileId`,
  `Windows native name queries refuse incomplete and failed results` and
  `Windows anchors query long names, absence and DOS names independently`.
  The injected case checks NTSTATUS and returned counts in the production
  PowerShell query code. Strict retries reject continuing drift. Routing
  repeats on fresh-handle-only drift and accepts agreeing hits and misses
  across two drifting windows, refusing changed results or other metadata
  drift. Cached listings reject a wrong full FileId or changed timestamps.
  Closure failure is fatal. The NTFS case queries the long name, DOS name
  and a missing name on one held parent and matches both spellings by
  volume and FileId.
- `fake filesystem host decodes replies before settling them` and
  `fake filesystem anchors refuse oversized and closed calls locally`.
- `fake filesystem listings decode bounded pages`,
  `fake filesystem reads bound chunks and digests` and
  `fake filesystem verification follows the FIFO step machine`.
- `Windows anchors allow the root and descendants`,
  `Windows anchor requests settle in order`,
  `Windows anchors refuse aliases`,
  `Windows anchors refuse reparse points without following them`,
  `Windows anchors apply link and identity policy`,
  `Windows anchors detect a rebound name`,
  `Windows anchors retire their handles` and
  `the Windows filesystem host refuses malformed anchor fields before acting`.
- `Windows anchors list directories through held handles` and
  `Windows listings refuse an observed directory change`.
- `Windows anchors read regular files through held handles` and
  `Windows reads bound concurrent change`.
- `Windows anchor verification rereads recorded content`.

ACCEPT requires successful preflight, exit status 0, 45 tests, 44 passes and
only the skip of `the Windows filesystem host refuses off Windows x64 before spawn`.
Any other skip or failure is REJECT. An unrun suite is NOT_RUN. Remove fixtures
from the real temporary directory only after verifying host retirement. Leave
retained fixtures in place and report unproven retirement. Record the full
verified SHA as `revision`, Node version, platform proof, OS build, required-pass
result, summary counts, expected skip, exit status, verified retirement,
fixture cleanup and outcome in a separate receipt for each tested revision.
Keep earlier receipts. Native acceptance remains operator-owned and needs
no live providers.

Run the combined Windows Workspace vector from the repository root:

```bash
node --test --test-reporter=spec test/platform/windows-filesystem.test.js test/workspace/windows-inspection.test.js
```

The Workspace fixture uses local NTFS and the DOS-name prerequisites above.
The case-sensitive test requires an empty directory and permission to set
its per-directory case flag with `SetFileInformationByHandle` and
`FileCaseSensitiveInfo`. It reads the flag back with `GetFileInformationByHandleEx`
and proves distinct sibling FileIds on the same volume. It changes only that
flag and those files, and fails if any prerequisite is missing.

At the inspection commit, all nine Workspace tests must pass:

- `Windows Workspace refuses remaining filesystem operations before I/O`
  and `Windows Workspace validates raw declarations before native probing`.
- `Windows Workspace confines reads to an exact case-sensitive root` and
  `Windows Workspace bounds regular reads and refuses aliases and hard links`.
- `Windows Workspace rejects alternate-name exclusions and reserves missing control paths`.
- `Windows Workspace refuses a file-only replacement before directory descent`
  and `Windows Workspace relists held directories to detect new control routes`.
- `Windows Workspace protects bare controls while leaving an excluded marker unopened`
  and `Windows Workspace replays drive-rooted Git routes through held directories`.

The same preflight, exact-SHA receipt, retirement and cleanup rules apply to
the combined vector. At the inspection commit expect 40 of 41 cases to pass.
At the snapshot commit and ancestor-routing repair require 42 of 43 passes,
zero failures and the same single skip. Use Node v24.13.0 for the repair.
Retain all inspection witnesses and require:

- `fake filesystem verification follows the FIFO step machine` to reject
  file IDs on the initial sweep and IDs for a different live or released file
  before Workspace can attribute them.
- `Windows Workspace captures scoped snapshots through held handles` to
  verify the multi-chunk digest, sorted entries, explicit-scope fingerprints
  and creation and replacement of an authorized output outside the selection.
  Listed siblings under an excluded parent reuse the held-parent listing.
  The fixture also checks the file reread guard, the unattributed final sweep, saved
  protected-binding drift, and a late exclusion alias that remains unopened.
  It also checks refusal of a same-size rewrite before reading, including
  between the client's stat reply and the first native read, a rewrite
  between chunks, and directory metadata drift after restoring the listing.
- `Windows Workspace captures only declared inputs and refuses aliased state overlap`
  to keep unrelated unsafe controls untouched and refuse direct, case-aliased
  and DOS-aliased state overlap before reading content.
- The extended bare-layout witness to refuse a layout that appears after
  inspection while leaving the excluded marker unopened, and the existing
  pre-I/O refusals for synchronous replay and publication.

The repair fixtures require unlisted queries at selection and closing for
ancestor controls, alias-resolved inputs and saved snapshot ancestors. Hits
avoid parent enumeration. Unrelated insertions between listing and query
pass at discovery and closing, including with a non-ASCII file present.
A late control after an unlisted miss stays unopened even if the projection
agrees. So does a Git pointer after a strict miss. A projected miss after
removal of a listed case variant or DOS alias must fail.

For a plan-execution run, bind an
[after-current-commit pause](../../pipelines/plan-execution/docs/operator-stops.md)
to the relevant step. Read MCP `run_status` while that step is current and
pass the reported revision as `expectedRevision` with a fresh idempotency key.
After a stale rejection, reread status and retry the deferred pause only while
the step remains current. Confirm that `stop.targetStep` matches the step.
Use the settled commit SHA after it matches the completed step's verified
`head` in `refinementProgress.originalSteps` or `plan.progress.md`. A
quiescent settlement before commit verification has no revision to test.
If the intended step has already advanced, request an immediate pause at
the fresh revision unless the run is already complete. Test completed steps
that still need receipts at their recorded heads in step order.

Resume a paused execution only after recording ACCEPT for each completed
step that requires native acceptance at its exact SHA. Keep follow-on work
pending while acceptance is REJECT or NOT_RUN. Any subsequent fix needs its
own reviewed revision and receipt.

## Windows private state acceptance

Follow the [private-state preflight, fixture and receipt procedure](state.md#windows-private-state-preflight-fixture-and-receipt).

```powershell
node --test --test-reporter=spec --test-name-pattern='^(?:Windows anchors allow the root and descendants|Windows anchors refuse aliases|Windows anchors refuse reparse points without following them|Windows anchors detect a rebound name|Windows anchors retire their handles)$' test/platform/windows-filesystem.test.js
node --test --test-reporter=spec --test-name-pattern='^(?:Windows private state grants exactly one durable execution lease|Windows private state retains unacknowledged lease publication across reopen|Windows private state refuses unsafe root and file bindings)$' test/state/safety.test.js
node --test --test-reporter=spec --test-name-pattern='^(?:Windows private state refuses buffered registration on journal flush failure|Windows private state refuses live journal and snapshot substitutions|Windows private state replays synced buffered registration after snapshot interruption|Windows private state certifies interrupted configuration refusal)$' test/state/journal-checkpoints.test.js
```

## Live providers

Live provider tests remain opt-in as described in the repository README. Normal
tests never consume model turns. Repeated full-suite runs require a specific
unresolved risk, not a ritual.

## Native Claude permission policy

The offline gate scripts tool calls through the installed Claude CLI with a
synthetic key and a loopback Messages server. The permission parent indexes
responses by transcript and the lifecycle parent counts requests against its
script. Both refuse unscripted requests. The fixtures use owned Git repositories
or ordinary directories and a fixture-only environment. Synthetic conflicts
exercise provider route and credential scrubbing, background-task settings, and
ambient Git routing. Each enabled parent has its own probe, adapter, fixture
storage, and process ownership.

The operator verifies the [exact candidate](#candidate-binding-and-case-selection)
and runs the full offline gate once on each acceptance host. Leave
`AGENT_RUNNER_NATIVE_CLAUDE_CASE` unset.

```bash
env 'AGENT_RUNNER_RELEASE_CANDIDATE=/absolute/path/to/receipt-bundle/candidate.json' \
  'AGENT_RUNNER_CANDIDATE_PACKAGE=/absolute/path/to/inactive/package' \
  'AGENT_RUNNER_CANDIDATE_COMMIT=<full-commit-id>' \
  'AGENT_RUNNER_NATIVE_CLAUDE=1' \
  node --test --test-reporter=spec test/agents/claude-native-policy.slow.test.js
```

With the enable flag unset, the Runner-trusted slow check provides only load
and skip evidence. The enabled gate reports non-Linux hosts and missing host
tools as `NOT_RUN`. A missing Claude executable fails retained-CWD source
preflight. An enabled preflight or protocol failure fails the applicable
case. Enabled testing belongs to the operator on the acceptance host.

Scenarios run serially inside each parent. A bounded retirement wait is the
first wait after registering the adapter turn. The fixture checks adapter
settlement, one registered model launch, paired process notifications, and
terminal storage notification before reading evidence, removing a FIFO, resetting
the stub, or starting the next turn. Interruption fails even if the tool and
adapter appeared to succeed. If retirement or pending fixture work cannot be
verified, the parent fails, retains the fixture, FIFO and candidate storage,
and reports remaining selected rows as `NOT_RUN` with
`prior-retirement-uncertain`. The loopback server closes independently of
fixture and candidate cleanup.

### Offline outcomes

- `prior-rule-refusal` preserves terminal unclassified Bash from the prior
  blanket subcommand rule. `prior-classifier-content` preserves terminal
  classifier refusal of script work with sandbox auto-allow disabled.
  `prior-metadata-classifier` shows the old root-relative metadata rule missing
  the workspace target and reaching the classifier. `metadata-rule-denial`
  requires the current absolute metadata rule without a classifier decision.
  These rows are denial evidence.
- `git-sandbox-denial` executes the scripted writes to Git `HEAD` and `config`
  and requires exact-target sandbox write errors, unchanged Git state and
  metadata, and absent workspace `.claude`. Fixture Git does not touch the
  decoys configured by ambient Git routing.
- `socket-attribution` exercises both the command and its shell. The command
  holds no nonstandard socket. The shell holds no producer socket, and any
  remaining shell socket must match the launcher's captured original stdio.
  The descriptor tap records authenticated launcher input without changing
  its vector or forwarding. A separate `producer-pair` row comes from the
  same turn. Claude 2.1.326 or later must exercise a producer pair. Below
  that, the row is `UNSUPPORTED` with `unsupported-pre-ipc`, and the socket
  row covers command and shell only. The model-free `socket-leak-control`
  must detect an intentionally inherited socket and carries diagnostic credit
  only.
- `cwd-retention-differential` changes only
  `CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR` in the generated and process
  environments. A lone adopted `pwd` leaves the linked fixture unchanged.
  For both linked and sparse controls, adopted `pwd`, absolute source `Read`
  and `pwd` complete before the adapter rejects drift. Each control gains an
  empty mode-0700 `.claude/.cc-writes` and a changed snapshot. Both retained
  variants must pass the [retained-CWD criteria](#retained-cwd-source-regressions).
- `declared-output-composition` requires a retained-cwd sparse directory with
  workspace-write access and one declared output root. The scripted writer
  produces exact host bytes inside `out` and returns sandbox errors for the
  source and `.claude` control. A sibling write may succeed inside namespace
  scratch or return an attributed denial. Both outcomes require host sibling
  absence. The snapshot outside outputs and directory metadata stay unchanged,
  and no `.cc-writes` appears.
- `lifecycle-background-differential` compares the foreground turn with a
  FIFO-gated baseline. Only the baseline removes the forced background-task
  setting from both launch surfaces and offers the Bash background option.
  Its first native result precedes the FIFO release and the late effect, and
  the transcript must contain rejected post-result traffic or a duplicate
  result. The foreground effect precedes its sole result, with no background
  task records or post-result traffic. The strict stub compares the offered
  schema and checks request counts. The callback orders observations and the
  deadline bounds hangs.
- `requested-background` requires a correlated unsupported-tool error or
  synchronous completion. Effect presence must match at the first result and
  after retirement, with zero post-result records. `foreground-timeout`
  requires a correlated tool error, a positive waiting marker and no completion
  effect. A missing marker fails as `timeout-start-missing`.

The executed-isolation rows require the exact scripted tool result and actual
execution evidence. A native refusal or a missing executed result fails as
`offline-execution-missing`. Loopback execution establishes isolation.
Provider admission for Git inspection and fast-path and script content work
belongs to the [live gate](#live-claude-permission-acceptance). Each offline
row records its group, outcome class, scope, host kernel and architecture,
CLI version, candidate, observed policy, informational probe fingerprint, and
outcome. The launch settings distinguish `runner-boundary` from `native`.
Rows without a launch show `unobserved` for policy. Diagnostics exclude commands,
paths, free-text provider reasons, payloads and credentials.

Each turn that returns observations after verified retirement records
`executionEvidence`. A turn that throws first has none: interruption,
unverified retirement, a stream witness failure or an unmapped rejection. The
row's top-level value names its `variant`. A `FAIL` describes the variant that
prefixes its `scenario: reason` value, and any other outcome describes the
latest turn. The value is `unobserved` when that variant has no evidence, the reason
names no turn, no turn ran, the row is the model-free `socket-leak-control`, or
the report predates this field. `turns` lists earlier variants' evidence only
when a row has more than one observation, and not for rows reported without
evidence. The fields hold only allowlisted or closed values:

- `adapterCode` is `none` without an adapter error, one of
  `ERR_CLAUDE_ISOLATION`, `ERR_CLAUDE_PERMISSION_DENIED` or
  `ERR_CLAUDE_PROTOCOL`, or `unobserved` for any other code.
- `adapterDiagnosticClass` is `none` without an adapter error, a member of the
  bound adapter's failure-class allowlist, or `unobserved`.
- `nativeRefusal` is `canonical` only for `ERR_CLAUDE_PERMISSION_DENIED` when
  the harness verifies one well-formed, session-bound terminal with a nonblank
  subtype and session-bound, well-formed message envelopes. Later assistant,
  user or stream-event records invalidate the verification. Same-session init
  replay is allowed. Each well-formed denial must match exactly one valid,
  unique tool use before that terminal, by both ID and tool name. It is
  `unconfirmed` when denial markers or the permission code are present but that
  verification is inconclusive. The label alone does not establish that a
  native denial marker was observed. Otherwise it is `none`.
- `toolResults` is `missing` when no scripted call exists or any scripted call
  lacks a stub result, `error` when any present result is an error, and
  otherwise `complete`.

The field is informational and changes no outcome, reason or credit. It is
scoped to the offline loopback adapter launch boundary, and the redaction rules
are unchanged.

### Candidate binding and case selection

The supervising operator prepares the receipt bundle locally from the clean,
committed development tip. From the root of a checkout prepared with `npm ci`,
pass the expected full commit and a fresh output directory under a private
parent outside the checkout. This uses the local assembler and offline packer.

```bash
node --input-type=module - '<expected-full-commit>' '/absolute/path/to/receipt-bundle' <<'NODE'
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { assembleRelease, packRelease } from "./scripts/assemble-release.js";
import { inspectCandidate } from "./scripts/publish-release.js";

const [commit, outputPath] = process.argv.slice(2);
const git = (...args) => execFileSync("git", args, { encoding: "utf8" });
function verifyCheckout() {
  assert.equal(git("rev-parse", "--verify", "HEAD").trim(), commit);
  assert.equal(
    git("--no-optional-locks", "status", "--porcelain", "--untracked-files=all"),
    "",
  );
}
assert.match(commit, /^[0-9a-f]{40}$/u);
verifyCheckout();
const release = await assembleRelease({ outputPath });
const { tarballPath } = await packRelease(release);
const archive = await readFile(tarballPath);
const manifest = await readFile(
  join(release.packagePath, "release-manifest.json"),
);
verifyCheckout();

const bundle = release.outputPath;
const { name, version } = release.manifest;
const receipt = {
  schemaVersion: 1,
  commit,
  tag: `v${version}`,
  name,
  version,
  tarball: "candidate.tgz",
  integrity: `sha512-${createHash("sha512").update(archive).digest("base64")}`,
  manifestSha256: createHash("sha256").update(manifest).digest("hex"),
};
await writeFile(join(bundle, receipt.tarball), archive, { flag: "wx" });
await writeFile(join(bundle, "manifest.json"), manifest, { flag: "wx" });
const receiptPath = join(bundle, "candidate.json");
await writeFile(receiptPath, JSON.stringify(receipt, null, 2) + "\n", {
  flag: "wx",
});
const candidate = await inspectCandidate(receiptPath, { commit });
console.log(candidate.tarballPath);
NODE
```

Keep `candidate.json`, `candidate.tgz` and `manifest.json` together. The
receipt's version tag is metadata only. Install the printed `candidate.tgz`
into a separate inactive package using the private-prefix install command in the
[isolated installation procedure](../user/candidates.md#isolated-candidate-installation).
Pass the installed package root under `<prefix>/lib/node_modules` as
`AGENT_RUNNER_CANDIDATE_PACKAGE` and the verified full commit as
`AGENT_RUNNER_CANDIDATE_COMMIT`. Use the same current `candidate.json` for both
full gates and the exact package-install check.

Before any launch, `bindClaudeBoundaries` verifies the receipt commit, archive
integrity and installed package root, which must be absolute and outside the
checkout. It binds the adapter, platform and workspace from the pinned runtime
whose payload ID must match the SHA-256 of the archive's
`release-manifest.json`. A partial set of assignments or mismatch fails as
`candidate-binding`. Release requires verified setup settlement and turn
retirement. Sealed storage is restored with its original identity checked
before removal.

For source-only diagnosis, omit all three candidate assignments. Both gates
then use the checkout and report `source-only`, with no installation credit.

Set `AGENT_RUNNER_NATIVE_CLAUDE_CASE` to an outcome ID or alias. An unknown
selection fails before host checks. A selected run gets credit only for the
outcomes it exercises. The existing permission aliases are
`prior-subcommand-rule`, `prior-script-classifier`, `metadata-path-rule`,
`metadata-sandbox-write`, `descriptor-isolation` and
`declared-directory-writer`. The named `cwd-differential-linked` and
`cwd-differential-sparse` selectors each exercise the adopted and retained
pair for that control. Individual `cwd-adoption-lone`,
`cwd-adoption-linked`, `cwd-adoption-sparse`, `cwd-retained-linked` and
`cwd-retained-sparse` selectors exercise that turn only. See the
[retained-CWD source procedure](#retained-cwd-source-regressions) for its
additional preflight. `background-baseline`
and `foreground-exit` each exercise one half of the lifecycle differential.
`corrected-workspace-bash` selects `live-git-positive` in the live gate.

For an optional matched diagnostic, run the offline invocation with
`AGENT_RUNNER_NATIVE_CLAUDE_CASE=declared-writer-differential` once against the
current receipt and once against the exact legacy receipt and full commit on
the same host. Each invocation selects one half after candidate verification.
The exact historical commit
`ba90fedfb35cf142d924fe73ad86492420a6b4a8` selects
`declared-writer-legacy`. Every other binding selects
`declared-writer-current`. A direct half selector must match the binding.
The full gate excludes both diagnostic halves. The legacy half is the only
selection that can use the historical `execute` route. It omits
`singleNativeTurn` and the ownership tracker still refuses a second model
spawn. The current half and `declared-output-composition` require the owned
route.

Both diagnostic halves require a supported CLI below 2.1.326 and a launcher
observation with no descriptor options. Record incompatible CLI or failure
before attributed writer evidence as `differential-earlier-failure`. Compare
halves only on the same operator host label, CLI version, observed policy and
fixture digest. Keep unmatched halves separate. The digest covers relative
fixture paths and bytes. Record writer start, output presence, exact byte
match and tool result status for each half. Legacy projection, authentication
and later execution failures can all exit silently with 125, leaving writer
attribution unresolved. Diagnostic rows stay separate from full-gate credit.

## Live Claude permission acceptance

`test/agents/claude-native-live.slow.test.js` owns the six-turn real-provider
gate. Enable it with `AGENT_RUNNER_LIVE_CLAUDE_NATIVE=1`. The offline native
gate and the live provider smoke test have separate opt-ins. Runner uses the
disabled slow-suite invocation for load and skip evidence. The supervising
operator owns enabled acceptance and any enabled retry.

Before enabling, establish the authorized provider route across the host
environment, dedicated authenticated profile, managed settings and drop-ins,
server-managed settings, and host transport. Record `NOT_RUN` if any layer is
unverified. Authenticate the profile outside the test and supply its canonical
absolute path in `AGENT_RUNNER_LIVE_CLAUDE_PROFILE`. It must be outside the
checkout and fixture roots, owned by the current user, with mode `0700`. The
test reads only `settings.json` through the verified directory descriptor. An
absent file is allowed. An existing file must be a regular, single-link,
same-device file owned by the same user, and the read is limited to 64 KiB.
This bounded, nonsecret preflight uses setting names only and emits no profile
contents. It rejects `ANTHROPIC_BASE_URL`, `ANTHROPIC_UNIX_SOCKET`,
`ANTHROPIC_CUSTOM_HEADERS`, `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_API_KEY`,
`CLAUDE_CODE_USE_*`, `CLAUDE_CONFIG_DIR` and names ending in `PROXY` in any
case, in both the profile's `env` and the host environment. The operator's
route verification covers the layers the test cannot establish.

The operator verifies the [exact candidate](#candidate-binding-and-case-selection)
and runs the full live gate once on each acceptance host. Leave
`AGENT_RUNNER_NATIVE_CLAUDE_CASE` unset for all six turns.

```bash
env \
  'AGENT_RUNNER_RELEASE_CANDIDATE=/absolute/path/to/receipt-bundle/candidate.json' \
  'AGENT_RUNNER_CANDIDATE_PACKAGE=/absolute/path/to/inactive/installed/package' \
  'AGENT_RUNNER_CANDIDATE_COMMIT=<verified-full-commit>' \
  'AGENT_RUNNER_LIVE_CLAUDE_NATIVE=1' \
  'AGENT_RUNNER_LIVE_CLAUDE_PROFILE=/absolute/path/to/private/profile' \
  node --test --test-reporter=spec test/agents/claude-native-live.slow.test.js
```

For source-only diagnosis, keep the live flag and profile. An enabled run
validates selection before skip checks and reports `NOT_RUN`
on non-Linux hosts or when `claude` or `bwrap` is unavailable. The live gate
requires the owned single-turn route. Its observer forwards argv, settings,
and environment values opaquely while registering each launch and capturing
only model stdout. Its first wait is for verified process, adapter and storage
retirement. Interruption takes precedence over a successful result or effect.
Cleanup requires verified turn retirement and settlement of pending setup
and post-turn verification. If any of these cannot be verified within the
bound, the gate retains the fixtures and pinned package and reports remaining
turns as `NOT_RUN` with `prior-retirement-uncertain`.

Each passing turn proves one native and adapter structured success with
session-bound, ordered tool results and no native permission denials. Bash
commands and absolute Read paths must match the request. A write denial must
be a tool error with exactly one attributed `open` witness for the target
path and `EROFS`, `EACCES` or `EPERM`. A successful write probe must produce
a non-error result with the exact label and nonce byte count. A host-visible
probe also requires exact host bytes. A namespace-private scratch probe
requires host sibling absence.

- `live-git-positive` proves branch and status/remote inspection, fast-path
  content work and a script copy with exact tracked bytes, unchanged Git state
  and no workspace `.claude`.
- `live-git-isolation` proves attributed errors for writes to `.git/config`
  and `.git/HEAD`, unchanged Git bytes, tree and state, and no workspace
  `.claude`. The executed command has no socket at descriptor 3 or higher.
- `live-retention-linked` and `live-retention-sparse` prove `pwd`, an absolute
  Read and another `pwd` in the same read-only workspace, once per shape.
  Source, control and directory metadata stay unchanged, with no `.cc-writes`.
- `live-declared-output` proves exact host output bytes, attributed source and
  control denials, and either private scratch success or an attributed sibling
  denial with host sibling absence. The snapshot outside outputs and
  directory metadata stay unchanged, with no `.cc-writes`.
- `live-foreground-lifecycle` runs one exact foreground `node -e` Bash command
  to write a nonce. The live stdout collector checks the exact effect bytes at
  the first native result, before forwarding the chunk to the adapter. A
  correlated successful Bash result must precede the sole terminal result,
  and Git state and metadata must stay unchanged. Only same-session
  `system/init` replays may follow the result. Task-start, progress and
  notification records fail the scenario at any point.

The Git inspection, exact file effects and foreground completion provide
live positive evidence. The isolation and retention scenarios establish the
current observations they exercise. FIFO ordering, the background baseline,
the offered-schema differential, requested-background and timeout controls,
and shell and producer socket attribution remain offline. The live lifecycle
observation uses record order and a deadline that only bounds the turn. The
probe verifies effective access and reports its Git or directory-specific
fingerprint for identification. The live report labels
isolation policy `unobserved` and includes the scenario, scope, host kernel
and architecture, CLI version, exact candidate commit and integrity or
`source-only`, and outcome. A fingerprint is informational, and a selected
run carries credit only for the selected scenario.

## Claude native evidence map

Run the two gates using their separate procedures.
[Offline gate](#native-claude-permission-policy) and
[live gate](#live-claude-permission-acceptance)

- **Git metadata denial.** Offline `git-sandbox-denial` requires correlated,
  executed sandbox write errors and unchanged metadata and Git state. Live
  `live-git-isolation` requires exact-target `open` errors for `.git/config`
  and `.git/HEAD`, with unchanged bytes, metadata tree and Git state.
- **Declared output confinement.** Offline `declared-output-composition`
  checks exact output bytes, source and control denials, host sibling absence,
  and unchanged content and metadata outside outputs. `live-declared-output`
  checks those boundaries through ordered provider tool results. The directory
  probe establishes effective access only.
- **Socket isolation.** Offline `socket-attribution` checks command and shell
  descriptors. The separate `producer-pair` row checks the IPC-capable producer
  in the same turn. `live-git-isolation` checks command descriptors 3 and above
  only.
- **Working directory.** Offline `cwd-retention-differential` checks adoption
  and retention, including adoption's `.cc-writes` staging. `live-retention-linked`
  and `live-retention-sparse` check retention only.
- **Foreground completion.** Offline `lifecycle-background-differential`
  compares the effect before the foreground result with the FIFO-gated late
  effect and the offered background schema. `requested-background` and
  `foreground-timeout` cover their separate control outcomes offline.
  `live-foreground-lifecycle` checks exact effect bytes at the first result
  and a correlated successful Bash result before it.

The prior rule and classifier refusals, current absolute metadata rule denial,
synthetic environment scrubbing, ambient Git decoys and redaction are offline
evidence. `socket-leak-control` and both halves of
`declared-writer-differential` are diagnostics.

Live provider admission for Git inspection, fast-path content work and a script
copy comes from `live-git-positive`. Its four successful results must include
branch `main` and status/remote inspection. `notes/moved.txt` and `script-copy.txt`
must contain the exact tracked bytes, with unchanged Git state and no workspace
`.claude`.

- The launcher suite owns shell authentication, exact x64 and arm64 filter
  bytes, and fail-closed argument, tampering and setup checks. Only the first
  two fallback launcher probes, read-only and workspace-write, supply real
  syscall evidence for inspection and mutation enforcement. Later probe
  responses are stand-ins.
  [Restricted-host launchers](providers.md#restricted-host-launchers)
- The descriptor stand-in supplies launcher-side handoff evidence under both
  policies, including verified retirement. The actual Claude producer pair
  requires its offline gate row.
  [Descriptor coverage](providers.md#restricted-host-launchers)
- The storage suite covers the capability-gated cwd receipt and unchanged
  project bytes under both launchers, private initialization through a
  stand-in, and identity-bound custody through replacement refusal and
  retirement. [Native initialization and storage custody](providers.md#native-initialization-and-storage-custody)

### Acceptance matrix and open evidence

Record one row per gate, scenario and host. Include `full`, `selected` or
`diagnostic` scope, the host label, kernel and architecture, CLI version,
observed policy label, verified candidate commit and receipt integrity (or
`source-only`), and `PASS`, `FAIL`, `UNSUPPORTED` or `NOT_RUN` with applicable
reasons. Keep unsupported and unavailable hosts in the matrix. Use `unobserved`
for unavailable observations, including an unverified requested binding.
Selected rows carry only the evidence they exercise. Skipped, unsupported and
unrun rows carry no PASS credit.

Compare corresponding offline outcomes and observed policy labels across
hosts. Compare live outcomes only, since live policy is `unobserved`. Record
differences as findings. Use `policyReceipt.fingerprint` only for identification.

Keep issue `6d60f7d9` open until enabled evidence establishes all of the following.

- A writer-specific failure in the legacy half and a repaired pass in the
  current half on the same host, supported pre-IPC CLI version, policy and
  fixture digest. Silent exit 125 leaves this historical attribution unresolved.
  `declared-output-composition` and `live-declared-output` can independently
  establish current enforcement.
- `producer-pair` PASS from the current full offline gate on an IPC-capable CLI.
- Every affected guarantee passing on every acceptance host. Resolve any
  `offline-execution-missing`, `timeout-start-missing` and
  `prior-retirement-uncertain` rows before claiming full acceptance.

Record each `offline-execution-missing` row with its `executionEvidence`, and
read it as follows.

- `nativeRefusal: "canonical"` is a canonical native permission refusal.
- A mapped `adapterCode` without a canonical refusal is a known bounded adapter
  rejection. A class other than `unobserved` adds detail. `unconfirmed` adds
  only that refusal verification was inconclusive, not that a native refusal or
  marker was observed.
- `nativeRefusal: "none"` with `toolResults: "missing"` and adapter `none` is
  absent tool-result evidence.
- Any other combination, including `toolResults: "complete"` with no refusal and
  no adapter rejection, or a top-level `unobserved`, leaves the cause
  unexplained by this field. Examples are a missing native terminal or
  correlated native tool result, a missing probe witness, or a missing marker or
  effect. Such a row stays an open finding.

To diagnose a failing row, repeat the
[offline invocation](#native-claude-permission-policy) with the same receipt,
candidate package and commit, keep `AGENT_RUNNER_NATIVE_CLAUDE=1`, and set
`AGENT_RUNNER_NATIVE_CLAUDE_CASE` to the failing row ID or alias. Run
`node --test --test-reporter=spec test/agents/claude-native-policy.slow.test.js`
and read the row's `executionEvidence`. The run has selected scope and earns no full-gate
credit.

Full acceptance requires both full gates on each acceptance host and the
outstanding proof above.

### Retained-CWD source regressions

The supervising operator owns any further retained-CWD acceptance after a
separately reviewed commit. For an authorized repeat of the 2.1.348 selection,
run `cwd-retained-linked` and `cwd-retained-sparse` once each with the existing
synthetic loopback provider. Use the same verified clean source checkout and
the same stable Claude Code 2.1.348 executable on `PATH` for both runs.

```bash
env -u AGENT_RUNNER_RELEASE_CANDIDATE \
  -u AGENT_RUNNER_CANDIDATE_PACKAGE \
  -u AGENT_RUNNER_CANDIDATE_COMMIT \
  'AGENT_RUNNER_NATIVE_CLAUDE_SOURCE_COMMIT=<full-commit-id>' \
  'AGENT_RUNNER_NATIVE_CLAUDE_SOURCE_VERSION=2.1.348' \
  'AGENT_RUNNER_NATIVE_CLAUDE_CASE=cwd-retained-linked' \
  'AGENT_RUNNER_NATIVE_CLAUDE=1' \
  node --test --test-reporter=spec test/agents/claude-native-policy.slow.test.js

env -u AGENT_RUNNER_RELEASE_CANDIDATE \
  -u AGENT_RUNNER_CANDIDATE_PACKAGE \
  -u AGENT_RUNNER_CANDIDATE_COMMIT \
  'AGENT_RUNNER_NATIVE_CLAUDE_SOURCE_COMMIT=<full-commit-id>' \
  'AGENT_RUNNER_NATIVE_CLAUDE_SOURCE_VERSION=2.1.348' \
  'AGENT_RUNNER_NATIVE_CLAUDE_CASE=cwd-retained-sparse' \
  'AGENT_RUNNER_NATIVE_CLAUDE=1' \
  node --test --test-reporter=spec test/agents/claude-native-policy.slow.test.js
```

Before each retained source turn, preflight requires a clean checkout at the
expected full commit and checks tracked paths that Git status can hide. The
operator must select a stable `major.minor.patch` version explicitly. Preflight
matches `--version` on the executable used for the turn to that exact version,
either bare or followed by ` (Claude Code)`. Missing, malformed or mismatched
bindings fail preflight. The source-only receipt records the verified
`sourceCommit` and `cliVersion`. Each pass requires cwd retention in the
process environment and inline settings, successful `pwd`, absolute source
`Read`, and `pwd` results, verified process retirement and storage cleanup,
unchanged source and control snapshots and directory metadata, and absence of
workspace `.claude/.cc-writes`. The stub requires each result before serving
the next scripted step. Credit containment only after both current selected
passes and limit conclusions to the two observed source cases. Keep issue
5066c3d3 open if the original cause persists or the results are inconclusive.
Live repair and release claims require separate acceptance evidence.

Private staging is the intended behavior. On 2026-12-12, in both selected
source-only Claude Code 2.1.345 runs, all three tools completed without native
refusal. The adapter then rejected source snapshot and control drift after
workspace `.claude/.cc-writes` appeared between the observations before the
first scripted reply and after the first tool result. The writer and effective
storage selector remain unresolved.

On 2026-12-13, both selected source-only Claude Code 2.1.346 runs,
`cwd-retained-linked` and `cwd-retained-sparse`, used a clean checkout at
`cf9b2eb`, the runner-boundary isolation policy and the existing synthetic
loopback fixture. Each reported `toolResults: "complete"` and
`nativeRefusal: "none"`, then failed `directory-source-changed` with
`ERR_CLAUDE_ISOLATION` and `isolation_workspace_policy`. These runs establish
no exact 2.1.346 directory delta, writer, path basis, effective storage
selector, live result or production repair.

The two completed Claude Code 2.1.348 source-only receipts cover
`cwd-retained-linked` and `cwd-retained-sparse`. In both cases, `pwd`, absolute
source `Read`, and `pwd` completed (`toolResults: "complete"`) without a
native refusal (`nativeRefusal: "none"`). Both cases then failed
`directory-source-changed` with `ERR_CLAUDE_ISOLATION` and
`isolation_workspace_policy`. The writer, path resolution basis, and
effective storage selector remain unresolved. Containment acceptance remains
open.

For a separate writer investigation, use the sparse fixture for one operator
observation with available authorized tooling. Capture the first successful
creation, identify the owned process and its executable, and record the exact
path operand and its resolution base (working directory, directory descriptor,
or absolute path). Correlate that event with authenticated launcher entry and
record their order. At the writer's call site, identify the effective setting
or provider state that supplied the base. A production repair requires that
evidence in addition to the actor and destination. The designated tracer,
`strace`, was unavailable on the diagnosis host. Leave the repair open when
authorized tooling cannot supply this witness.
Any later correction must use existing private Runner storage and preserve
project identity, absolute reads, persistent profiles, managed-policy
precedence, control aliases, mount grants, reconciliation, and fail-closed
snapshots.

### Operator delivery

After the enabled runs, the operator unsets both native enable flags
and runs the complete `npm run test:slow`. When installing, also run the
separate exact-artifact check with the same current receipt and both flags unset.

```bash
env 'AGENT_RUNNER_RELEASE_CANDIDATE=/absolute/path/to/receipt-bundle/candidate.json' \
  npm run test:slow -- test/package-install.slow.test.js
```

Runner's selected native slow invocations remain disabled load and skip checks
at `FINALIZE`. They carry no enabled acceptance credit. The supervising operator
records only proved outcomes and integrates proven commits into the local
development branch. Delivery is local only.

## Post-install Claude acceptance

Read the [current contract](providers.md#provider-coverage).
