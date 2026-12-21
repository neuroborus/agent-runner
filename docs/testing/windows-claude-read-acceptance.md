# Windows Claude restricted read acceptance

The supervising operator runs this model-free witness once after the reviewed
witness commit settles. Use an ordinary interactive Windows x64 build 26300
host with local NTFS and Node 24. Run from the exact clean checkout at the
settled SHA using an absolute Git for Windows image and the official x64
Claude Code 2.1.353 image. The test pins the SHA-256 from the official release
receipt:

```text
133e0a0bcd1da2ce0184474e050d8976e76b8697e499b46b537adb4af905c9db
```

Set these variables for the direct invocation:

- `AGENT_RUNNER_NATIVE_CLAUDE_WINDOWS=1` enables the witness.
- `AGENT_RUNNER_NATIVE_CLAUDE_SOURCE_COMMIT` is the full reviewed commit SHA.
- `AGENT_RUNNER_NATIVE_CLAUDE_WINDOWS_EXECUTABLE` is the canonical absolute path
  to the pinned `claude.exe`.
- `AGENT_RUNNER_NATIVE_CLAUDE_WINDOWS_GIT` is the canonical absolute path to
  `git.exe`.
- `AGENT_RUNNER_NATIVE_CLAUDE_WINDOWS_SCRATCH` is an existing private local NTFS
  directory outside the checkout. Its protected DACL must grant only the
  invoking account Full Control with object and container inheritance. The
  account must own the directory.

```powershell
node --test --test-reporter=spec test/agents/claude-windows-read.slow.test.js
```

The test creates a fresh owner-only child and holds its verified directory
bindings through both launches, settlement, and diagnostic publication. The
read host checks the original source identity within Workspace's held read
session. Both diagnostic writers create files relative to the verified
diagnostic directory handle.
Tracked files must retain their committed bytes, including original line
endings. The preflight compares Git metadata and raw bytes without invoking
checkout-configured content filters. It repeats checkout verification before
the restricted turn and after settlement. The stdio host and relay verify
their repository module bytes against that commit before evaluating them.
It checks startup ancestors for project settings and MCP configuration and
refuses local managed settings and policy it cannot rule out. These checks run
before both the version probe and the restricted turn. Claude receives
synthetic authentication and an exact loopback Messages route. A separate
refusing loopback listener tracks proxy attempts. The test scripts an allowed
marker read, a protected read, and structured success, then verifies the
ordered tool results, exact tool and server lists, session, and unchanged
synthetic source. It checks the Claude digest again after settlement.

A pass records the exact source SHA, Claude version and digest, Windows build
and filesystem. A skip stays `NOT_RUN` and earns no native credit. The Linux
slow tier exercises file loading and opt-in behavior with both native opt-ins
unset. The model-free route admission table runs in the fast tier.

On failure the fixture retains private bounded version and turn output for
stages reached, truncation flags, typed reasons, and gateway counters. The test
reports the primary reason and retained path. Inspect the files locally.
If cleanup has started closing the scratch binding or the original diagnostic
writer fails, the fixture writes a complete copy from memory to a fresh
owner-only directory under the same verified parent. If secure publication
fails, the test reports that diagnostics are unavailable.
Remove retained scratch only after verifying the original directory binding
and retirement of the owning processes. Successful cleanup requires verified
Job retirement, acknowledged custody clear, and native deletion on handles
bound to the allocated scratch directory and its verified children.

The witness establishes scoped tool and loopback compatibility. Production
OS isolation, egress enforcement outside proxy-honoring clients, effective
policy including server-managed settings, image and cwd binding, durable
custody, and Windows Claude and workflow admission require separate evidence.
See the [production hookup prerequisites](../architecture/providers/claude-read-tool.md#production-hookup-prerequisites).

## Native PSEC qualification gate

The external opt-in native Claude child fixture under MXC ProcessContainer
isolation stays deferred and `NOT_RUN`. It earns no native credit. It waits
until the contract, custody, settlement and privacy prerequisites below have
affirmative proof. This gate lists the guarantees that a supported contract
must provide before that fixture may launch. It changes no witness, provider
protocol, privacy or rights guarantee, or admission. Production Claude
admission stays closed. The paused LPAC candidate and the provider-free Windows
routes stay unchanged and proceed independently.

### Release evidence

Evidence is pinned to MXC SDK `v1.3.0` from the official `microsoft/mxc`
repository at that tag:

| Source at `v1.3.0`                                                                                                                          | Recorded evidence                                                                                                                                                                                                                                   |
| ------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [OS-version support](https://github.com/microsoft/mxc/blob/v1.3.0/docs/backends/process-container/os-version-support.md)                    | The 26H2 Process Isolation minimum is Windows 26300.9550. Session Isolation lists the same floor with separate readiness caveats. The table assigns no blanket PSEC contract version to a build.                                                    |
| [Stable request schema `1.0.0`](https://github.com/microsoft/mxc/blob/v1.3.0/schemas/stable/mxc-config.schema.1.0.0.json)                   | Node V1 requests use this exact stable schema. It declares read-only, read-write and denied paths.                                                                                                                                                  |
| [Schema explanation](https://github.com/microsoft/mxc/blob/v1.3.0/docs/schema.md)                                                           | `enumeratePaths` requires PSEC 1.1 `fs_enumerate`. `deniedPaths` requires the `PSE_SUPPORT_FS_DENY` capability; that passage assigns no numeric minimum. PSEC 1.3 applies only to development-only service enumeration, outside the stable request. |
| [Node V1 discovery and validation](https://github.com/microsoft/mxc/blob/v1.3.0/docs/api-reference/node/v1/api.md#discovery-and-validation) | Discovery and request validation report compatibility. This gate accepts neither as proof of enforcement.                                                                                                                                           |
| [Process termination](https://github.com/microsoft/mxc/blob/v1.3.0/docs/backends/process-container/process-termination.md)                  | Job accounting is internal. Termination warnings leave the root outcome unchanged. The documentation exposes no public separate custodian or API that bounds settlement or counts descendants.                                                      |

The observed host is an ordinary-user Windows x64 NTFS build 26300.10251. It
meets the numeric 26H2 floor. Do not infer its exact PSEC version or any
per-feature version from the build; both stay unproved. Undocumented support
also stays unproved.

The witnessed SDK `1.3.0` discovery ran in a limited normal desktop session.
It recorded only the presence of base-container, native denied-path and
loopback capabilities. It launched no child and authorized no policy.
Identityless loopback discovery proves neither an exact authenticated outbound
proxy nor inbound denial.

### Guarantees before fixture launch

| Guarantee                           | Stable evidence and launch disposition                                                                                                                                                                                                                                                                                                                                 |
| ----------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Policy before the first instruction | Discovery and request validation report compatibility. Block fixture launch until the stable contract guarantees enforcement at creation. Then require a safe first-instruction witness for qualification.                                                                                                                                                             |
| Held image and cwd                  | V1 accepts command and cwd strings. Block until supported creation binds both held NTFS identities. Then witness acceptance of those exact objects and refusal on mismatch before execution.                                                                                                                                                                           |
| Child restriction                   | Block until a supported contract prohibits child creation or guarantees the same policy and custody from creation for every descendant. Then witness the selected behavior.                                                                                                                                                                                            |
| Continuous filesystem rights        | The stable schema declares read-only, read-write and denied paths. Require supported enforcement across the attempt and a safe witness for allowed reads, source write denial, protected path denial through aliases, and rights confined to private allocations even for later-created files. Block fixture launch on any unsupported right or mutable DACL fallback. |
| Exact outbound loopback endpoint    | Discovery reports identityless proxy support. Enforcement is unproved at `v1.3.0`. Require stable enforcement for the chosen outbound IP address and TCP port.                                                                                                                                                                                                         |
| Other outbound TCP                  | No stable evidence. Denial is unproved at `v1.3.0`. Require enforced denial of other addresses and ports, including other loopback endpoints and the unselected IP family.                                                                                                                                                                                             |
| Inbound TCP                         | `ingress.hostLoopback` is bidirectional. Denial is unproved at `v1.3.0`. Require denial of inbound TCP, including host-to-container loopback.                                                                                                                                                                                                                          |

Record the three TCP results separately; all three stay unproved at `v1.3.0`.
Block fixture launch unless the stable native contract guarantees enforcement
of the full combination. Only then specify a direct-socket witness with
permitted and denied controls.

### Custody, settlement and privacy

- **Outer Job custody.** Before any launch-capable SDK invocation, require a
  durable attempt record that binds the exact SDK host generation to a
  Runner-owned non-breakaway Job and supported nested membership from
  creation. Prove retirement with zero active members and checked waits on
  retained process handles. Same-boot Runner replacement stays blocked because
  the current Job registry and receipts are process-local. A supported
  recovery path must preserve the exact custody binding or a verified terminal
  receipt across interruption. This includes failure or a lost acknowledgement
  before the SDK returns a process object.
- **Vendor settlement.** Block independently when per-attempt retirement proof
  is missing for any vendor helper, container state or policy outside the Job.
  Require recoverable attribution from before SDK effects through verified
  noncreation or settlement, including after a lost response. V1 wait reports
  a process outcome, dispose returns void, and the typed persistent lifecycle
  excludes ProcessContainer. Root exit, kill-on-close, diagnostic events and
  PID absence cannot clear either boundary. On uncertainty, retain the
  affected allocation and block replay.
- **Native scope and privacy.** Current evidence is limited to discovery, safe
  refusals and existing provider-free custody checks. Before any SDK
  invocation, require explicit fixture-only inputs and environment for both
  the SDK host and the workload, disjoint synthetic roots, and explicit
  private bounded streams and handle allowlists. Exclude credentials and model
  calls. Account for required vendor telemetry data and destinations
  separately from workload TCP policy and telemetry opt-out. Withhold
  invocation while telemetry privacy is unproved. Publish only bounded,
  redacted evidence without raw SDK errors or policy paths.

Meeting this gate requires a vendor release, isolation change or supported
service that provides each blocked guarantee. Do not work around it with
undocumented APIs, new Runner services or a production SDK dependency.

### Open upstream question

Upstream [`microsoft/mxc` issue #1985](https://github.com/microsoft/mxc/issues/1985)
asks how a caller can verify that the security environment and any broker
resources for one ProcessContainer execution have settled, including after an
external Windows Job has drained. No resolution was present when it was inspected.
It is separate from the tagged SDK contract and changes no part of this gate.
