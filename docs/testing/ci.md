# Pull-request CI

Read this topic before changing a pull-request workflow or a named-witness gate.
Use the [topic map](README.md) for related owners and required reading routes.

## Linux adapter workflow

`.github/workflows/linux-adapter.yml`, named `Linux adapter`, runs on
`pull_request` events whose base branch is `dev` or `main`, and on manual
`workflow_dispatch`. It holds only `contents: read`. A newer run for the same
pull request or ref cancels the older one. Each job checks out with the
[release workflow's](../RELEASING.md) pinned `actions/checkout` SHA, full
history and no persisted credentials, sets up Node 24 with the same pinned
`actions/setup-node` SHA, and installs dependencies with
`npm ci --ignore-scripts`. No step calls Codex or Claude or reads provider
credentials.

- `check` (`ubuntu-24.04`, 20 minutes) runs the ordinary `npm run check`
  unchanged. On `pull_request` it also runs `git diff --check "$BASE" HEAD`,
  where `BASE` is the pull request's base SHA passed through the step
  environment.
- `platform` (`ubuntu-24.04`, 30 minutes) installs only the documented
  `bubblewrap` package. A namespace preflight then calls the existing
  `directSeccompBubblewrap()` fixture and fails early with a `NOT_RUN` error
  when it returns `undefined`. Executable presence alone proves nothing. The job
  exports `TMPDIR`, `TMP` and `TEMP` as a fresh `mktemp -d` directory under
  `RUNNER_TEMP` and runs `node scripts/test-gate.js linux-platform` once. That
  single run is the slow run; its witnesses must pass in the test workers
  themselves.

The job changes no sysctl, AppArmor or other privileged host setting. A
namespace denial on the hosted image is a reported failure, never a reason to
relax host policy.

## Named-witness gate

`node scripts/test-gate.js <gate>` runs one gate definition from
`scripts/test-gate.js` over existing test files. A definition declares its
`platform` and `arch`, its `files`, `concurrency`, `requiredWitnesses` and
`allowedSkips`. Witnesses and allowed skips are a file plus an exact case name.

The script refuses to run on another platform or architecture, when a declared
file is missing, or when `NODE_TEST_CONTEXT` is set, because a nested run would
report zero tests. It also refuses a nonempty `NODE_OPTIONS`, test selection
flags, and Node configuration or environment-file flags. Workers can inherit
filters through these options and omit cases without reporting a skip.
The gate runs the files through `node:test` `run()` with process isolation and
prints the `spec` reporter to stderr. Importing the script has no side effects.
The entry point uses `collectGateEvents()` and the pure `assessGateEvents()`.
The gate never deletes fixture storage. Fixtures keep their own
verified-retirement cleanup.

Collection passes absolute files to `run()` when its working directory differs
from the process's, because Node resolves relative files against the process.
Assessment resolves selected files, event files and witness and skip files
against the working directory before comparing them. Node reports a file-level
result whose name is the file's path, even for a file that ran no cases. Such a
synthetic result is reported separately and never counts as a pass; a synthetic
failure or skip still fails the gate. A passing `describe` suite wrapper runs no
case of its own, so it never counts as a witness or a file's passing case. The
gate fails on:

- any failure, including cancellation, and any `todo` result
- any skip outside `allowedSkips`, including any synthetic or suite-wrapper
  skip, or an allowed skip that does not appear exactly once as a skipped test
  case
- any required witness that does not pass exactly once as a non-skipped case
- any selected file without at least one real passing case

`test/test-gate.test.js` collects real events from synthetic fixture files in a
fresh subprocess through the same isolated runner path. It checks refusal of
filters that would hide a failure while keeping a witness visible, and checks
that every declared gate names existing files and literal case names.

## Linux platform selection

The `linux-platform` gate runs on `linux`/`x64` with concurrency 4, the slow
tier's bound, and allows no skips. Its files are the model-free slow suites
that depend on the Linux host:

- `test/agents/claude-launcher.slow.test.js` and
  `test/agents/claude-storage.slow.test.js`: real bubblewrap, seccomp and
  mount-namespace behavior
- `test/agents/claude-descriptors.slow.test.js`: descriptor passing and
  retirement
- `test/runtime-pinning.slow.test.js`: pinned and detached Linux launches

Its required witnesses are the four real-namespace cases that skip when
`directSeccompBubblewrap()` returns `undefined`, plus one existing case from
each of the descriptor and runtime-pinning suites. Other workflow, migration,
packaging and Runner-operation slow suites are not selected; the
[complete slow tier](slow-gates.md#affected-runs-and-release-gate) still owns
them.

## Windows adapter workflow

`.github/workflows/windows-adapter.yml`, named `Windows adapter`, runs directly
on GitHub-hosted `windows-2025` for PRs targeting `dev` or `main` and for
`workflow_dispatch`. It grants `contents: read`, cancels older runs for the
same PR or ref, and limits the job to 10 minutes. It uses the same pinned
checkout and Node setup actions as Linux, disables persisted credentials, and
selects Node 24 x64. The model-free gate runs directly with Node and requires
no dependency install.

The job verifies checkout HEAD against `GITHUB_SHA` and requires native
Windows x64, OS major 10, build 26100 and inbox x64 Windows PowerShell.
It creates a fresh directory strictly below the hosted account's canonical
`LocalApplicationData`. The job verifies the actual directory is outside
the checkout and on fixed local NTFS before setting `TEMP` and `TMP`.
The allocation is independent of `RUNNER_TEMP`, which may be on ReFS.
The published [Windows Server 2025 inventory](https://github.com/actions/runner-images/blob/main/images/windows/Windows2025-Readme.md)
identifies the image family. Each receipt uses the image version, OS build
and servicing revision, architecture, tool versions and fixture filesystem
observed by the job.

The receipt is the preflight JSON, gate output and exit-code JSON from the
same run and attempt. It binds the workflow ref and SHA and the tested SHA.
For a PR it records the base branch and SHA, head SHA and tested merge SHA,
and verifies the two merge parents against the event. For a dispatch it
records the selected ref and SHA. The gate output records the observed pass
count for each exact file-and-case witness and the observed skip count for
each expected skip. Success requires exit code zero and all gate rules.

### Hosted Windows witness selection

Run `node scripts/test-gate.js windows-hosted` on native Windows x64 with local
NTFS temporary storage. The gate runs all of
`test/platform/windows-hosted.test.js` and allows zero skips. Each of these
cases must pass exactly once in that file.

- `aborting the Windows filesystem host before ready verifies its exit` holds
  the inbox PowerShell child at its bootstrap input and proves cancellation
  preserves the abort reason and verifies child exit before rejecting startup.
- `Windows profile custody requires absence of the reserved terminal witness`
  uses real `CreateFileW` and `NtOpenFile` calls to reject an existing marker
  and accept its absence, with checked handle retirement and fixture cleanup.
- `the Windows private-state initializer compiles both typed operations` parses
  the generated private-state host script, compiles its exact initializer
  source, and verifies construction of `StateFileCreation` and `StateEntrySeal`
  and retirement of the inbox PowerShell child.

The abort case withholds the host script before the build check. The custody
case runs the production marker check in the native fixture. The initializer
case runs in memory without invoking production process-identity admission.
A successful hosted Server 2025 build 26100 receipt covers the selected syntax
and process witnesses. Full adapter acceptance on ordinary interactive build
26300 requires the separate `windows-adapter` gate. The hosted selection also
refuses other platforms and architectures before test collection.

Before adding a build to the production adapter's allowlist, require native
evidence on that exact build for the shared-data layout, boot sequence
within a boot and across a controlled restart, process identity and each
affected consumer. See [Windows process identity](../architecture/windows-platform.md#windows-process-identity).

### Hosted trigger qualification

A PR uses its merge ref once a PR targeting an eligible base contains the
workflow. Manual dispatch becomes available after the workflow reaches the
default branch. Qualification requires a successful hosted receipt for each
trigger in a later authorized GitHub run.

| Trigger                       | Qualification |
| ----------------------------- | ------------- |
| Pull request targeting `dev`  | `NOT_RUN`     |
| Pull request targeting `main` | `NOT_RUN`     |
| Manual dispatch               | `NOT_RUN`     |

## Operator-owned Windows build 26300 acceptance

Use an authorized disposable host outside GitHub Actions. Provision native
Windows x64 build 26300, inbox Windows PowerShell, Node 24 x64, loopback ping,
and a fixed local NTFS volume with 8.3 assignment enabled. Use a disposable
local account with its profile loaded in Session 0, an existing
`SeRestorePrivilege`, and an existing `Packages` directory under the
account's `LocalApplicationData`. Supply the local account name in
`AGENT_RUNNER_WINDOWS_LAB_ACCOUNT` and the existing canonical lab parent
in `AGENT_RUNNER_WINDOWS_LAB_PARENT`. Keep the lab parent outside the
checkout and the original temporary directory.

From the repository root at the reviewed SHA, require a successful
`npm ci --ignore-scripts` before invoking the gate. Replace `<reviewed-sha>`
with the full reviewed commit SHA.

```text
powershell.exe -NoProfile -File scripts/test-windows-adapter.ps1 -ExpectedSha <reviewed-sha>
```

The script verifies the full SHA and rejects skip-worktree and
assume-unchanged entries before checking checkout cleanliness. It verifies
the host, token, loaded profile, and fresh confined lab and temporary paths
on the same local NTFS volume. It verifies 8.3 assignment on the fresh temp
directory, sets `AGENT_RUNNER_TEST_WINDOWS_LPAC_ROOT` to the canonical lab
root, and sets `TEMP` and `TMP` to the canonical temp path. It runs
`node scripts/test-gate.js windows-adapter` and exits with the captured gate
exit code. Keep the invocation log as the operator receipt. It includes
the reviewed SHA, verified host and storage evidence, exact witness and
expected skip counts, and the gate exit code. Fixtures own their verified
retirement and cleanup. Dispose of the host after recording any retained
fixture and the missing retirement proof.

Full build 26300 acceptance is `NOT_RUN` pending its own successful receipt.

### Windows coverage

The `windows-adapter` gate runs the full adapter, Job, filesystem, hosted
witness, detached, and query-custody-recovery files under `test/platform/`
with concurrency 1.
The Job and process fixtures inspect the whole system. The Linux fast tier
retains the portable runtime-package, payload-streams, query-packages, and
stock-timestamps suites.

The declared witnesses cover live process identities, owned processes and Job
Objects, restricted and sealed queries, filesystem host exchanges and held
anchors, detached ownership, and custody retirement. The ready-and-retire
filesystem case proves native x64, OS major 10, build 26300, and retirement.
The long-name, absence, and DOS-name case proves 8.3 assignment using the
account's existing `SeRestorePrivilege`. The restricted query cases prove
confinement to the lab root and matching canonical `TEMP` and `TMP`.
The filesystem witness set includes the linked sealed-query controls and
custody duplicate. Several controls execute in real inbox PowerShell with
injected native results and prove the scripted behavior they exercise.
[Native and live-provider acceptance](native-acceptance.md#windows-filesystem-anchor-acceptance)
and [Windows Git acceptance](windows-git-acceptance.md#sealed-query-filesystem-controls)
describe the underlying cases.

The portable `fake filesystem verification follows the FIFO step machine`
case uses a fake host. The `Windows stdio arrays select the ignored or piped launch`
case also uses a fake host and its declaration gates it on Windows x64. Both
remain ordinary test cases. Native witness credit requires a case that starts
or binds a real Windows host. Each selected file needs a real passing case.
The gate requires exactly the five file-bound off-Windows skips, each once.

For the local Linux host-refusal check, invoke
`node scripts/test-gate.js windows-adapter` on Linux. Expect exit status 1 and
the `Gate windows-adapter requires win32/x64; this host is linux/` diagnostic
with the actual host architecture, before test collection or native launch.

## Credit

CI results grant no release-gate, complete-slow-tier or
[native-acceptance](native-acceptance.md) credit. Those remain separate
operator-owned evidence.
