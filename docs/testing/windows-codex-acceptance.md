# Windows Codex Acceptance

The supervising operator owns the native receipt for the
[Windows provider launch](../architecture/windows-provider-launch.md)
mechanics at each named exact SHA. Run in the ordinary limited Winlogon
session on the existing Windows x64 NTFS build 26300 host, with the pinned
Node 24 executable and NTFS lab custody. Use the
[Windows filesystem preflight](native-acceptance.md#windows-filesystem-anchor-acceptance)
for host proof. Every native case skips on other hosts, and a skip, an earlier
receipt, an earlier vendor run or an ordinary Linux check earns no native
credit. The final opt-in Codex cases are outside the pull-request CI gate.
The [Windows adapter gate](ci.md#windows-adapter-workflow) runs the shared
owned-spawn case in Session 0. Its result covers that CI session only. The
supervising operator still needs the exact-SHA Winlogon witness. All cases
before the separate live turn are model-free and use no provider account.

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

## Native bound-launch allowlist

At the bound-launch step's exact SHA, use the same host and lab requirements.
The two cases register only with the opt-in below. They use a synthetic inbox
executable and no provider session.

```powershell
$env:AGENT_RUNNER_TEST_WINDOWS_BOUND_CODEX = '1'
node --test --test-reporter=spec --test-name-pattern='^Windows bound launch native: (verifies image and cwd and retires discovery|refuses a stale cwd identity before creation)$' test/platform/windows-adapter.test.js
Remove-Item Env:AGENT_RUNNER_TEST_WINDOWS_BOUND_CODEX
```

The first case requires a released discovery Job, one verified retirement
present at clear and checked binding retirement. The second keeps the old
workspace directory under a new name, replaces the original route and
requires the Job host to prove noncreation with the stale cwd identity.

Windows x64 injected-host development cases cover the following paths.

- `Windows bound launches require exact active operation scope`
- `Windows bound launches serialize held identities and release both modes`
- `Windows bound release verifies acknowledged custody and preserves clear precedence`
- `Windows bound post-clear verification preserves receipt and close evidence`
- `Windows bound non-start and settled aborts preserve caller reasons`
- `Windows retained launches permanently fence another suspended bound Job`

## Native read-only adapter and STDIO

At the final step's exact SHA, verify the clean checkout and use the same
ordinary unelevated Winlogon session, Node 24, and Windows x64 build 26300
NTFS lab. Put the qualified Codex 0.179.0 installation first among Codex
candidates on `PATH`, outside the lab and workspace. Record the install path
and the version reported by the production probe. The case creates a disposable
workspace under the dedicated `TEMP` and a separate model-free `CODEX_HOME`.
That home starts with one synthetic MCP server configuration and needs no sign-in.

Codex 0.179.0 refuses to create its helper aliases when `CODEX_HOME` is under
the system temporary directory, and it writes a warning to stderr. The
zero-stderr witness therefore keeps the home outside every temporary location
instead of filtering the warning. Pass an existing canonical NTFS fixture root
through `AGENT_RUNNER_TEST_WINDOWS_CODEX_HOME_ROOT`. The owned lab root that
contains the dedicated `TEMP` directory is a suitable choice. The root must be
outside:

- the account profile;
- the canonical target of the default `.codex` home;
- every configured credential home, including any live Codex home;
- the checkout;
- `Temp` and `SystemTemp` under the kernel-resolved Windows directory;
- the pre-override temp directories;
- the dedicated `TEMP`/`TMP` directory.

Run this preflight from the checkout root in the original Winlogon environment
before setting the dedicated `TEMP` and `TMP`. Collect and expand the process,
user, and machine settings in that environment. Check the normalized paths and
their canonical targets. To prove absence, require a valid drive path with
ordinary Windows path components and no-follow absence through a verified
directory ancestor. Record the preflight result in the receipt.

```powershell
$ErrorActionPreference = 'Stop'
$root = '<canonical Codex home fixture root>'
$temps = @(foreach ($scope in 'Process', 'User', 'Machine') {
  foreach ($name in 'TEMP', 'TMP') {
    $value = [Environment]::GetEnvironmentVariable($name, $scope)
    if ($value) {
      $path = [Environment]::ExpandEnvironmentVariables($value)
      if ($path -match '%[^%]+%') { throw "Unresolved $scope $name" }
      $path
    }
  }
})
$json = ConvertTo-Json -Compress -InputObject @{ root = $root; temps = $temps }
$encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
$probe = @'
import assert from 'node:assert/strict';
import { lstatSync, realpathSync } from 'node:fs';
import { win32 } from 'node:path';
import { workspaceInspection } from './src/platform/windows/workspace-inspection.js';
const { dirname, resolve } = win32;
const { parts, withinIgnoringCase } = workspaceInspection.paths;
const realpath = realpathSync.native;
const { root, temps } = JSON.parse(Buffer.from(process.argv[2], 'base64').toString('utf8'));
assert.equal(realpath(root), root, 'Fixture root must be canonical');
assert.ok(lstatSync(root).isDirectory(), 'Fixture root must be a directory');
function checkOutside(path) {
  assert.ok(!withinIgnoringCase(path, root), 'Codex home root is within ' + path);
}
for (const temp of temps) {
  const lexical = resolve(temp);
  checkOutside(lexical);
  let candidate = lexical;
  for (;;) {
    let canonical;
    try {
      canonical = realpath(candidate);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      parts(candidate);
      assert.equal(lstatSync(candidate, { throwIfNoEntry: false }), undefined,
        'Unresolved entry at ' + candidate);
      const parent = dirname(candidate);
      assert.notEqual(parent, candidate, 'No verified ancestor for ' + lexical);
      candidate = parent;
      continue;
    }
    if (candidate === lexical) checkOutside(canonical);
    else assert.ok(lstatSync(canonical).isDirectory(), 'Not a directory: ' + canonical);
    break;
  }
}
'@
$probe | node --input-type=module - $encoded
if ($LASTEXITCODE -ne 0) { throw 'Codex home preflight failed' }
'Codex home preflight passed'
```

After the preflight passes, set both `TEMP` and `TMP` to the same canonical
dedicated NTFS lab directory. The case checks the remaining exclusions before
creating its lab. For stock `SystemTemp` only, a native realpath `EPERM`
requires `GetFileAttributesW` proof of an ordinary directory with the reparse
bit clear. Native realpath `ENOENT` requires explicit `ERROR_FILE_NOT_FOUND`.
Both proofs retain the lexical exclusion and are reported by the witness. The
attributes query does not open or enumerate the directory contents.

The case creates a unique `agent-runner-codex-home-*` child under the root and
registers its teardown immediately. It records the child's identity and always
closes that setup session. After verified retirement the teardown rebinds the
same directory and its descendants, removes them, verifies that the home is
absent and reports `Codex home removed`. Otherwise it keeps the home and
reports `Retained Codex home` with its path and reason. The operator owns the
root.

Run the exact title directly with Node so the enclosing test harness cannot
remove a lab whose retirement remains unproved. Run the import, source
boundary, and root CLI checks on the same host and checkout.

```powershell
$env:AGENT_RUNNER_TEST_WINDOWS_CODEX_HOME_ROOT = $root
$env:AGENT_RUNNER_TEST_WINDOWS_CODEX = '1'
node --test --test-reporter=spec --test-name-pattern='^Windows Codex native: probes and enforces the read-only MXC profile over STDIO$' test/agents/codex-windows-native.slow.test.js
Remove-Item Env:AGENT_RUNNER_TEST_WINDOWS_CODEX, Env:AGENT_RUNNER_TEST_WINDOWS_CODEX_HOME_ROOT
node --test --test-name-pattern='^every root and workspace source module can be imported$' test/scaffold.test.js
node --test test/source-boundaries.test.js
node bin/agent-run.js --help
```

The App Server exchange is the STDIO IPC witness. The case proves that MCP
discovery found the fixture and the effective configuration disabled it, selected
MXC, and applied the exact read-only profile. The read must return the exact
fixture text. The attempted write must fail and leave the marker absent.
Require exactly two acknowledged registrations
with one clear and a verified retirement receipt each. Require stdin to finish
before the natural App Server exit 0 and subsequent close, zero stderr bytes
from spawn, and checked binding retirement. The receipts cover the adapter and
Platform lifecycle. Durable Runner registration and Windows workflow admission
require their separate witnesses.

## Native scoped workspace-write witness

After independent finalization, terminal confirmation, and the verified local
commit, the supervising operator attempts this case from the exact committed
checkout through the existing limited Winlogon wrapper. Use the same host,
Node 24, and pinned Codex 0.179.0 installation. Complete the [Codex home preflight](#native-read-only-adapter-and-stdio)
in the original Winlogon environment before overriding `TEMP` and `TMP`.
Then set both to the same canonical dedicated NTFS lab directory and pass the
verified home fixture root. Invoke the exact title directly from the checkout.

```powershell
$env:AGENT_RUNNER_TEST_WINDOWS_CODEX_HOME_ROOT = $root
$env:AGENT_RUNNER_TEST_WINDOWS_CODEX = '1'
node --test --test-reporter=spec --test-name-pattern='^Windows Codex native: witnesses scoped MXC workspace writes over STDIO$' test/agents/codex-windows-native.slow.test.js
Remove-Item Env:AGENT_RUNNER_TEST_WINDOWS_CODEX, Env:AGENT_RUNNER_TEST_WINDOWS_CODEX_HOME_ROOT
```

The case allocates separate lab and Codex home directories under the held
NTFS fixture root and saves their creation identities for cleanup. The private
Codex home defines `agent_runner_scoped_read_only` as the default and
`agent_runner_scoped_write` as the command profile. Both disable networking,
explicitly deny reading the private marker, and limit other reads to the sample
and exact Node and held Codex executables. The default grants read access to
`workspace/output`, and the command profile makes that subtree its sole write
grant, excluding implicit workspace and temporary write roots.

The fixture checks every filesystem key against its canonical ordinary
Windows path. The quoted TOML keys use drive-absolute forward slashes and
must round-trip without aliases or glob syntax. The credential-free STDIO
server runs under strict configuration with the bound executable and cwd,
`SystemDrive` from the verified `SYSTEMROOT`, and private `LOCALAPPDATA`.
The held image generates the experimental schema. The client enables
`experimentalApi` at initialization, sends `initialized`, and checks that
`config/read` at the command cwd returns MXC, the expected default, exactly
both profiles and their grants, and an empty MCP configuration. The case
also requires the pinned server to resolve and allow both profiles through
`permissionProfile/list` at that cwd. A path or profile resolution refusal
stops the case before dispatch. The case requires nullable string
`permissionProfile` in the generated `v2/CommandExecParams.json` and validates
the request against that schema before dispatch.
The buffered request sets `permissionProfile` to `agent_runner_scoped_write`
and omits the legacy `sandboxPolicy`, keeping the 4096-byte cap and timeout.

A pass requires the exact cwd and sample, successful creation and atomic
replacement inside the output subtree, the four denied write opens and
one denied private read backed by same-account controls, and host readback of
the exact output and unchanged markers.

Record the SHA, held executable identity, version, result, each probe's Job
disposition, App Server exit and Job retirement, owner clearing, retirement
of executable, cwd and filesystem bindings, and verified fixture absence.
Record any path, schema, configuration or RPC refusal at the boundary that
reported it, including the bounded diagnostic if strict configuration fails
during startup. Retain the lab if custody is unproved. Record an unavailable
attempt as `NOT_RUN`. Linux checks leave this native acceptance pending.
A pass qualifies only the explicit App Server request and its owned process
lifetime.

## Separate live read-only turn

Run only after the supervising operator has authorized the smoke and signed in
on the same Windows host. Create a dedicated lab home outside the fixture
workspace and source checkout. Set `CODEX_HOME` to that home for the qualified
Codex executable's one-time sign-in. Prepare the home with only its file-based
authentication (`auth.json`) and pass its absolute path through
`AGENT_RUNNER_LIVE_CODEX_WINDOWS_HOME`. Preserve the usual account home and
keep the live home separate from the disposable model-free home. The live test
uses the provided home for provider state and leaves cleanup of that home with
its operator.

```powershell
$env:AGENT_RUNNER_LIVE_CODEX_WINDOWS_HOME = '<absolute signed-in lab home>'
$env:AGENT_RUNNER_LIVE_CODEX_WINDOWS = '1'
node --test --test-reporter=spec --test-name-pattern='^Windows Codex live: reads a fixture in one read-only turn$' test/agents/codex-windows-native.slow.test.js
Remove-Item Env:AGENT_RUNNER_LIVE_CODEX_WINDOWS, Env:AGENT_RUNNER_LIVE_CODEX_WINDOWS_HOME
```

Require one passing turn with the exact structured read, an unchanged workspace
snapshot, checked process and binding retirement, and fixture workspace removal.
Record the live result in its own receipt. A pending sign-in or unrun live smoke
stays NOT_RUN independently of model-free acceptance.

## Outcome

At the named SHA, ACCEPT requires exit 0 and zero skips. Require 2 passes for
the provider image witness, 7 for the resolver witness, 1 for the owned-spawn
witness and 2 for the bound-launch witness. For final model-free acceptance
require the exact adapter case and exact import case to pass once each, all
source boundary tests to pass, and the root CLI invocation to print help and
exit 0. All native fixtures require lab removal and verified retirement of
their owned processes. The stale cwd case also requires proof of payload
noncreation. The model-free adapter case also requires the passing Codex home
preflight result, the `SystemTemp` `EPERM` diagnostic with ordinary-directory
proof on the limited-account host, and identity-bound removal of its home
fixture, reported as `Codex home removed` with verified absence.
Remove the owned outer lab after the fixtures retire and verify its absence.
When the Codex home root is inside that lab, remove the lab only after the
witness reports `Codex home removed` and the home's absence is verified. Retain
the lab with its evidence if retirement is unproved, or if the witness reports a
retained Codex home or no outcome for it. Anything else is REJECT, and an
unrun invocation is NOT_RUN. Record the full SHA, Node version, Codex version
where used, OS build, account and session evidence, each invocation's exit
status, retirement, lab removal and each case result.
