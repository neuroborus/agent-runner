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
