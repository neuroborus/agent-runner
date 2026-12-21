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
