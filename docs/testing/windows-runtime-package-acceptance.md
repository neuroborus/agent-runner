# Windows Runtime Package Acceptance

The supervising operator owns the native receipt for
[installed runtime package inspection](../architecture/windows-runtime-package.md)
at the reviewed SHA. `test/windows-package-install.slow.test.js` installs the
exact published-style candidate offline under an ordinary Windows x64 NTFS
account and verifies it through held anchors. It skips on every other host,
and a skip, an earlier receipt or an ordinary Linux check earns no native
credit. This receipt covers offline installation and on-disk inspection.
Follow-on Windows runtime work requires the ACCEPT receipt at the reviewed
inspection SHA.

[Installed Windows startup](../user/requirements.md#installed-windows-startup)
requires its own operator qualification at the reviewed startup SHA and exact
offline tarball. That qualification launches `agent-run.cmd` for an ordinary
CLI command and an asynchronous STDIO MCP exchange. Its evidence includes
live Node identity, the corresponding admission and release, and clean
transport EOF and retirement. The direct-import probes below provide
package diagnostics.

## Candidate preparation

On Linux, prepare the bundle at the reviewed full SHA with the existing
[candidate binding recipe](native-acceptance.md#candidate-binding-and-case-selection).
Copy `candidate.json`, `candidate.tgz` and `manifest.json` unchanged into an
owned Windows lab directory. Record the SHA-256 of each file on both hosts and
require them to match.

## Preflight

- A clean Windows checkout at the same full SHA, with empty
  `git status --porcelain --untracked-files=all` output.
- Node v24 on `win32` `x64`, OS build 26300, with its bundled npm CLI under
  the Node directory.
- An ordinary unelevated account.
- `TEMP` and `TMP` on an owned NTFS lab directory. Run the suite directly with
  Node, never through `npm run test:slow`, whose launcher replaces and removes
  its own temporary directory.
- Git for Windows on the operator's `PATH`. The suite uses it only for the
  `HEAD` and blob reads in the checkout.

## Command

From the checkout root in PowerShell:

```powershell
$env:AGENT_RUNNER_RELEASE_CANDIDATE = 'C:\absolute\lab\bundle\candidate.json'
node --test --test-reporter=spec test/windows-package-install.slow.test.js
node --test --test-reporter=spec --test-name-pattern='^Windows batched anchor verification rereads and attributes recorded content$' test/platform/windows-filesystem.test.js
```

On Windows the suite fails when the variable is unset. Run the targeted
filesystem case from the same checkout, as the same user and with the same
NTFS `TEMP`.

## What the suite proves

- `inspectCandidate` binds the receipt to `HEAD`, the archive integrity and
  the manifest hash. The `HEAD` blobs of `package-lock.json` and
  `docs/user/candidates.md` bind the lock digest and the documented install
  vector, so checkout line-ending conversion cannot affect them.
- The verified tarball bytes are written to a new fixture-local
  `candidate.tgz`. Its integrity must equal the receipt before and after npm.
- npm runs from the Node directory's `npm-cli.js` with the parsed
  `--offline --ignore-scripts --no-audit --no-fund` vector. The isolated
  environment carries only fixture-local `USERPROFILE`, `APPDATA`,
  `LOCALAPPDATA`, `TEMP` and `TMP`, empty fixture-local npm configuration and
  cache, `PATH` with the Node directory and `System32`, and `SystemRoot`. Git
  never runs in that environment.
- The installed root `<prefix>\node_modules\<name>` equals its native realpath.
  A probe process imports the checkout's runtime entry, package facade and
  Windows test support by absolute URL and reports one JSON record. The probe
  launches no installed process, and no `agent-runner` entry appears in the
  fixture profile.
- Each probe writes its raw stdout and stderr as a diagnostic before any
  parse or assertion, and writes its record even before rethrowing an
  unexpected error. `elapsedMs` runs from creating the unchanged 90 s signal
  until the host retirement waits settle, and must be at most 90,000 for every
  probe. A positive probe also reports `verifyMs`, from the `verify` request
  to the next request of another type, and the count of `verify-next`
  `continuations`. Both must be positive, and `verifyMs` below `elapsedMs`.
- Mutations of a declared file and its directory are refused with exact
  attribution: a same-size byte flip (`content`), an extra file (`undeclared`
  at its directory), an alternate data stream (`streams`), a hard link
  (`links`), a junction replacing the directory (`reparse-point`) and a moved
  file (`missing`). A `\\?\` root is refused as `path` without spawning a
  host. A final probe re-verifies the same payload ID.

Every command is bounded: the shared 120 s timer starts termination and the
suite waits 15 s more for closure. A command that times out, exceeds its output
bound or exits unsuccessfully fails even if it later exits 0. A session-backed
probe counts as self-retired only with exactly one spawned PowerShell host that
exited with code 0 and no signal within 10 s, with zero termination attempts by
the verifier or the probe, zero interventions and `retirementVerified: true`.
Self-retirement applies only to session-backed probes: the `path` case requires
zero hosts and `retirementVerified: null`. Any failure retains the fixture
without rollback. Each mutation is rolled back only after its probe proved
self-retirement. Removal first re-checks the fixture root's identity; any setup
or removal failure is reported as `retained` with its reason.

## Outcome

ACCEPT requires all of:

- the package suite: 2 tests, 2 passes, 0 skips and exit 0;
- every probe's expected outcome with `elapsedMs` at most 90,000, and valid
  `verifyMs` and `continuations` for each positive probe;
- every session-backed probe diagnostic showing self-retirement, zero
  terminations and zero interventions;
- a `cleanup: removed` diagnostic for each test;
- separately, 1 test, 1 pass and exit 0 for the targeted filesystem case, with
  verified retirement.

Anything else is REJECT. An unrun suite is NOT_RUN. A retained fixture stays
in place for diagnosis; its diagnostic names the path and the reason.

## Receipt

Record:

- the full SHA;
- the receipt commit, integrity and manifest hash;
- the lock digest;
- the transfer hashes from both hosts;
- the Node and npm versions and the OS build;
- account and NTFS evidence;
- elapsed time;
- every probe diagnostic, including payload ID, name, version, runtime root
  and host counts;
- the positive probe's `elapsedMs`, `verifyMs` and `continuations`, compared
  in the same probe order on the full package with both the baseline before
  batching (108.620 s retirement, 45.10 s verification, about 2,580
  continuations) and the diagnostic after it (108.218 s retirement, 41.555 s
  verification, 57 continuations);
- the targeted filesystem case's result;
- each cleanup disposition;
- for the first failure, the complete raw logs, including that probe's raw
  diagnostic.
