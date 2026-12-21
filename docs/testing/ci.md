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

`.github/workflows/windows-adapter.yml`, named `Windows adapter`, exposes
separate `pull_request` (bases `dev` and `main`) and `workflow_dispatch` triggers.
It uses read-only contents access and cancels older runs for the same PR or ref.
Its only job calls the reusable workflow at the fully qualified default-branch
ref `refs/heads/main`, confirmed by the operator on 2026-12-20 UTC. The
reusable job checks out the caller's `github.sha` with the Linux
workflow's pinned checkout and Node setup actions, uses Node 24, and installs
with `npm ci --ignore-scripts` after native host verification. A PR tests its
merge SHA. A dispatch tests the SHA of the selected ref. Changes to the
reusable workflow become eligible for hosted verification by dispatch once
they reach the default branch.

The reusable job has a 45-minute timeout. Windows assignment requires the
`neuroborus/agent-task-runner` caller repository and a `github.workflow_ref`
beginning with `neuroborus/agent-task-runner/.github/workflows/windows-adapter.yml@`.
With those bindings, the repository variable `AGENT_RUNNER_WINDOWS_ROUTE`
admits these events:

- `dispatch` admits manual dispatch on the default branch.
- `qualified` admits manual dispatch on an operator-selected ref and pull
  requests targeting `dev` or `main`.

Every other combination selects `ubuntu-24.04` and fails with `NOT_RUN` in
the first step, before checkout.

On Windows, the evidence step verifies and logs the tested SHA, local account
and SID, Session 0, token groups and privileges, loaded profile, processor
architectures, Windows version and CIM build, filesystem evidence, and Node
version. It verifies the inbox Windows PowerShell executable path and logs
that path and its version. The step creates a fresh
`C:\AgentRunnerLab\job-<run-id>-<run-attempt>` with a `temp` directory. Both
canonical paths must be on the provisioned NTFS volume. The lab root must be
outside the canonical checkout and `RUNNER_TEMP`. The temp directory must be
strictly inside the lab root. The step exports the exact drive-rooted Node
realpath values as `AGENT_RUNNER_TEST_WINDOWS_LPAC_ROOT` and matching `TEMP`
and `TMP` values before running the gate directly with Node.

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

The abort case withholds the host script before the build check. The custody
case runs the production marker check in the native fixture. Full adapter
acceptance on build 26300 requires the separate `windows-adapter` gate.
The hosted selection also refuses other platforms and architectures before
test collection.

### GitHub-hosted Windows images

On 2026-12-20 UTC, the operator verified the published labels and architectures
against the [runner image index](https://github.com/actions/runner-images/blob/main/README.md)
and [GitHub-hosted runner documentation](https://docs.github.com/en/actions/reference/runners/github-hosted-runners).
The published inventories showed these gaps against the native x64 build 26300
requirement.

- `windows-2025` is Windows Server 2025 x64. Image `20261213.363.1` reports
  OS `10.0.26100`, servicing build `34034`. Its inventory announces the D:
  ReFS rollout from 2026-11-30. [Windows Server 2025 inventory](https://github.com/actions/runner-images/blob/main/images/windows/Windows2025-Readme.md)
- `windows-2022` is Windows Server 2022 x64. Image `20261213.394.1` reports
  OS `10.0.20348`, servicing build `6019`. [Windows Server 2022 inventory](https://github.com/actions/runner-images/blob/main/images/windows/Windows2022-Readme.md)
- `windows-11-arm` is Windows 11 Arm64 with Visual Studio 2026. Image
  `20261213.244.1` reports OS `10.0.26200`, servicing build `10251`. It also
  lacks native x64. [Windows 11 Arm64 inventory](https://github.com/actions/runner-images/blob/main/images/windows/Windows11-VS2026-Arm64-Readme.md)

All three images fall short of base build 26300. The inventories and ReFS
announcement leave the actual job filesystem, dedicated local account, loaded
Session 0 profile, existing `SeRestorePrivilege`, and NTFS lab configuration
unverified. The full gate requires a provisioned pool and actual qualification
receipts.

### Windows pool provisioning

The operator provisions native Windows x64 build 26300, a local NTFS lab
volume with 8.3 assignment enabled, the disposable local `agent-runner-ci`
account with a loaded profile in Session 0 and existing `SeRestorePrivilege`,
inbox Windows PowerShell, Node 24 x64, and loopback ping. The image provides
`C:\AgentRunnerLab` and an existing `Packages` directory under the account's
LocalApplicationData. Host settings belong to the image recipe.

Use one fresh VM and one uniquely named just-in-time runner per job. Allow
GitHub and npm egress only. Exclude personal or persistent hosts, personal
credentials and persistent storage. Fixtures retain responsibility for
verified retirement and cleanup. Destroy the VM after the job to dispose of
any retained storage.

Restrict `agent-runner-windows-ephemeral` to this repository and use the labels
`self-hosted`, `Windows`, `X64`, and `agent-runner-win26300-ntfs`. The group
has one selected-workflow entry, identical to the caller's `uses` value:

```text
neuroborus/agent-task-runner/.github/workflows/windows-adapter-native.yml@refs/heads/main
```

Require maintainer approval for every fork PR. Interactive own-token,
Workspace, Git, and private-state acceptance remain operator-owned.

### Windows pool qualification

1. After both workflows reach the default branch, set
   `AGENT_RUNNER_WINDOWS_ROUTE=dispatch` and run a trusted default-branch
   dispatch. Advance only after its pool-run receipt passes.
2. Set `AGENT_RUNNER_WINDOWS_ROUTE=qualified` and run a maintainer-authored,
   same-repository PR targeting `dev`. Retain `qualified` only after a separate
   passing receipt proves admission from the PR merge ref.

Each receipt records the run ID, tested SHA, resolved reusable workflow ref
and SHA from hosted metadata, image identity, runner name and group, and all
passing host-evidence fields. It requires each witness to pass exactly once,
exactly the five expected skips, and zero failures, cancellations or todos.
Track `pull_request`, `workflow_dispatch`, the evidence step, and the Windows
gate separately as `NOT_RUN` until each has actual hosted evidence.

Clear the route and record the finding on failed, cancelled, refused or
incomplete qualification. Keep the image unqualified for a conflicting
account, session or privilege, or a prerequisite that requires a privileged
host change. During a lasting pool outage, clear the route and cancel affected
runs still queued for Windows, recording each run ID and cancellation.
An uncancelled job keeps its original assignment and waits until GitHub
assigns a runner or the 24-hour runner wait expires. Newly queued runs read
the cleared route and fail immediately on Ubuntu with `NOT_RUN`.
[GitHub configuration variable precedence](https://docs.github.com/en/actions/reference/workflows-and-actions/variables#configuration-variable-precedence)

## Trigger availability

- `pull_request` runs from the pull request's merge ref once a pull request
  targeting `dev` or `main` contains the workflow.
- `workflow_dispatch` is available only after the workflow reaches the default
  branch.

Each trigger stays `NOT_RUN` until it has its own actual run evidence.

## Credit

CI results grant no release-gate, complete-slow-tier or
[native-acceptance](native-acceptance.md) credit. Those remain separate
operator-owned evidence.
