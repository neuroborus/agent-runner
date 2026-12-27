# Development guide

## Provider Boundary

One provider descriptor binds a backend ID to its adapter factory,
execution-option validation, trusted-profile mapping, source-session support,
and normalized native-failure hooks. Root configuration, orchestration, and MCP
code consume the registry through the public agent boundary; pipelines remain
provider-neutral. Production registration is static and frozen.

## Repository Layout

```text
.
├── bin/
│   └── agent-run.js
├── src/
│   ├── agents/
│   │   ├── adapter-contract.js
│   │   ├── registry.js
│   │   ├── claude/
│   │   │   ├── adapter.js
│   │   │   ├── command-launcher.js
│   │   │   ├── index.js
│   │   │   ├── local-commit.js
│   │   │   └── native-sandbox.js
│   │   ├── codex/
│   │   │   ├── adapter.js
│   │   │   ├── app-server.js
│   │   │   ├── index.js
│   │   │   ├── local-commit.js
│   │   │   └── workspace-storage.js
│   │   └── index.js
│   ├── clarifications/
│   │   ├── files.js
│   │   ├── index.js
│   │   └── service.js
│   ├── cli.js
│   ├── runtime/
│   │   ├── index.js
│   │   ├── bootstrap.js
│   │   ├── admission.js
│   │   ├── archive.js
│   │   ├── candidate.js
│   │   ├── contract.js
│   │   ├── files.js
│   │   ├── payload.js
│   │   └── selection.js
│   ├── config/
│   │   ├── release/
│   │   │   └── index.js
│   │   ├── files.js
│   │   ├── index.js
│   │   ├── parsing.js
│   │   ├── profiles.js
│   │   └── resolution.js
│   ├── editor.js
│   ├── git/
│   │   ├── command.js
│   │   ├── commit.js
│   │   ├── content.js
│   │   ├── handoff.js
│   │   ├── index.js
│   │   ├── preservation.js
│   │   └── service.js
│   ├── guidance/
│   │   ├── content.js
│   │   ├── contract.js
│   │   ├── files.js
│   │   ├── index.js
│   │   └── service.js
│   ├── index.js
│   ├── issues/
│   │   ├── contract.js
│   │   ├── index.js
│   │   ├── location.js
│   │   ├── service.js
│   │   └── store.js
│   ├── mcp/
│   │   ├── index.js
│   │   └── service.js
│   ├── pipeline-registry.js
│   ├── platform/
│   │   ├── linux/
│   │   │   ├── process-facts/
│   │   │   │   └── index.js
│   │   │   ├── index.js
│   │   │   └── owned-process.js
│   │   ├── process-facts/
│   │   │   └── index.js
│   │   ├── windows/
│   │   │   ├── process-facts/
│   │   │   │   └── index.js
│   │   │   ├── index.js
│   │   │   ├── job-host.js
│   │   │   ├── job-launch.js
│   │   │   ├── owned-process.js
│   │   │   └── unsupported.js
│   │   ├── host.js
│   │   └── index.js
│   ├── runner/
│   │   ├── index.js
│   │   ├── input.js
│   │   ├── migration.js
│   │   ├── roles.js
│   │   ├── session-naming.js
│   │   └── service.js
│   ├── state/
│   │   ├── location/
│   │   │   └── index.js
│   │   ├── runtime-selection/
│   │   │   └── index.js
│   │   ├── actions.js
│   │   ├── files.js
│   │   ├── index.js
│   │   ├── journal.js
│   │   ├── lease.js
│   │   ├── preservation-contract.js
│   │   ├── preservation.js
│   │   ├── runtime-admission.js
│   │   ├── service.js
│   │   └── validation.js
│   ├── trusted-validation/
│   │   ├── execution.js
│   │   ├── index.js
│   │   └── service.js
│   ├── update/
│   │   ├── apply.js
│   │   ├── index.js
│   │   ├── service.js
│   │   ├── activation.js
│   │   ├── candidate.js
│   │   ├── compatibility.js
│   │   ├── registry.js
│   │   ├── preparation.js
│   │   ├── candidate-contract.js
│   │   ├── process.js
│   │   └── storage.js
│   └── workspace/
│       ├── controls.js
│       ├── index.js
│       ├── paths.js
│       ├── service.js
│       └── snapshot.js
├── packages/
│   ├── commit-plan/
│   └── custom-plan/
├── pipelines/
│   ├── audit/                 # read-only audit and reviewed report publication
│   ├── init/                  # reviewed recoverable infrastructure setup
│   ├── plan-authoring/
│   ├── plan-execution/
│   └── polishing/
├── test/
│   ├── agents/
│   │   ├── claude.test.js
│   │   ├── codex.test.js
│   │   └── registry.test.js
│   ├── clarifications/
│   │   └── lifecycle.test.js
│   ├── config/
│   │   ├── documentation.test.js
│   │   ├── loading.test.js
│   │   ├── parsing.test.js
│   │   └── resolution.test.js
│   ├── git/
│   │   ├── local-commit.test.js
│   │   ├── polishing-handoff.test.js
│   │   └── repository-safety.test.js
│   ├── guidance/
│   │   ├── cli.test.js
│   │   ├── content-and-safety.test.js
│   │   ├── documentation.test.js
│   │   ├── editing.test.js
│   │   ├── publication.test.js
│   │   └── support/
│   ├── integration/
│   │   ├── cli-workflows.slow.test.js
│   │   └── mcp-workflows.slow.test.js
│   ├── mcp/
│   │   ├── control-plane.slow.test.js
│   │   ├── control-plane.test.js
│   │   ├── guidance.test.js
│   │   └── issue-reporting.test.js
│   ├── state/
│   │   ├── operator-stops.slow.test.js
│   │   ├── persistence.test.js
│   │   └── safety.test.js
│   ├── workspace/
│   │   └── inspection.test.js
│   └── source-boundaries.test.js
├── docs/
│   ├── architecture/
│   ├── testing/
│   ├── user/
│   ├── product/
│   ├── ARCHITECTURE.md
│   ├── CONVENTIONS.md
│   ├── OPERATOR_GUIDE.md
│   ├── TESTING.md
│   └── README.md
├── .agents/skills/
├── AGENTS.md
├── CLAUDE.md
└── RHYTHM.md
```

`.agents/skills/` is the canonical shared skill directory.
`.claude/skills` points to it so Codex and Claude use the same project
instructions. In the source checkout, use
`.agents/skills/documentation-structure/SKILL.md` for maintained Markdown and
the engineering map at `docs/README.md` for its owners.

## Development

Create the local workspace links from the committed lockfile:

```bash
npm ci
```

Run the fast tests:

```bash
npm test
```

Format every supported HEAD-tracked or non-ignored worktree file:

```bash
npm run format
```

Verify formatting without changing files:

```bash
npm run format:check
```

Run the ordinary repository gate (approximately 90 seconds):

```bash
npm run check
git diff --check HEAD
git diff --cached --check
```

Run the durable cross-service regression tier when its contracts change, and
before release:

```bash
npm run test:slow
```

See Testing (`docs/TESTING.md`) for coverage ownership, temporary storage, and
the distinction between the ordinary and slow gates.

Run the opt-in real-backend smoke turns explicitly:

```bash
AGENT_RUNNER_LIVE_CODEX=1 npm test -- test/agents/codex.test.js
AGENT_RUNNER_LIVE_CLAUDE=1 npm test -- test/agents/claude.test.js
```

On the qualified Windows host, run the opt-in model-free Codex witness directly
with Node. See `docs/testing/windows-codex-acceptance.md` in the matching source
checkout for the exact SHA, lab prerequisites, and companion checks. Its Codex
home preflight qualifies the fixture root, and its outcome rules say when the
outer lab may be removed.

```powershell
$env:AGENT_RUNNER_TEST_WINDOWS_CODEX_HOME_ROOT = '<canonical Codex home fixture root>'
$env:AGENT_RUNNER_TEST_WINDOWS_CODEX = '1'
node --test --test-reporter=spec --test-name-pattern='^Windows Codex native: probes and enforces the read-only MXC profile over STDIO$' test/agents/codex-windows-native.slow.test.js
Remove-Item Env:AGENT_RUNNER_TEST_WINDOWS_CODEX, Env:AGENT_RUNNER_TEST_WINDOWS_CODEX_HOME_ROOT
```

After the separate authorization and dedicated lab sign-in, use the same
procedure for the live Windows turn.

```powershell
$env:AGENT_RUNNER_LIVE_CODEX_WINDOWS_HOME = '<absolute signed-in lab home>'
$env:AGENT_RUNNER_LIVE_CODEX_WINDOWS = '1'
node --test --test-reporter=spec --test-name-pattern='^Windows Codex live: reads a fixture in one read-only turn$' test/agents/codex-windows-native.slow.test.js
Remove-Item Env:AGENT_RUNNER_LIVE_CODEX_WINDOWS, Env:AGENT_RUNNER_LIVE_CODEX_WINDOWS_HOME
```

Claude keeps tool HOME/config projections and temporary sandbox scaffolding
outside the project and task. Provider authentication and sessions remain
separate. Adapter-owned cleanup must finish before content fingerprints or
trusted checks are accepted; a cleanup reservation is recovered by resuming the
same run, never by asking the agent to remove placeholders or changing ignores.

Claude launcher changes follow the deterministic commit gate and post-install
real acceptance procedure owned by Testing (`docs/TESTING.md`).

Inspect the CLI:

```bash
node bin/agent-run.js --help
```

Use the repository's `finalization` skill before handing off a completed
change. It validates the current change; when explicitly asked to finalize, it
also stages the relevant files and drafts a Conventional Commit message.
Inside the polishing pipeline, that skill remains staging-independent and the
runner stages and inspects the complete finalized and reviewed change set
instead. Its producing roles use `HEAD`-relative or explicit-tree content checks
and never persist a staged/index-relative required check.
Finalization stops at the staged handoff boundary. Commit creation requires a
separate explicit request, and remote state remains read-only in V1.

## Qualify installed Windows startup

The supervising operator runs this model-free gate from a clean checkout at the
reviewed final SHA. Use Windows x64 build 26300, Node 24 with its bundled npm,
Git for Windows on PATH, and an ordinary unelevated interactive account.
Quiesce the original Runner runtime and state roots for the before and after
comparison. Use an owned NTFS lab outside those roots and the checkout.

Prepare the offline candidate receipt bundle at the same SHA using the recipe
in the source checkout's `docs/testing/native-acceptance.md` under “Candidate
binding and case selection”. Transfer `candidate.json`, `candidate.tgz` and
`manifest.json` unchanged and compare the SHA-256 of all three files across
hosts. The suite binds the receipt to HEAD, installs a verified copy offline
with bundled dependencies and scripts disabled, and uses an isolated profile.

From the reviewed checkout in PowerShell, with a pre-existing lab directory:

```powershell
$env:AGENT_RUNNER_RELEASE_CANDIDATE = 'C:\absolute\lab\bundle\candidate.json'
$env:AGENT_RUNNER_WINDOWS_STARTUP_LAB = 'C:\absolute\lab\scratch'
$env:TEMP = $env:AGENT_RUNNER_WINDOWS_STARTUP_LAB
$env:TMP = $env:AGENT_RUNNER_WINDOWS_STARTUP_LAB
node --test --test-reporter=spec test/windows-installed-startup.slow.test.js
```

Invoke Node directly so the slow-tier launcher cannot remove a fixture still
under investigation. Require exit zero, one pass, zero skips or cancellations,
the admission and retirement records for both launches, equal original-root
snapshots, and `cleanup: removed`.

The suite launches npm's generated `agent-run.cmd` through inbox `cmd.exe`.
It verifies the ordinary `pipelines` command, then initializes the installed
STDIO MCP server, lists tools and invokes read-only discovery. A creation
notification from an outstanding `run_wait` triggers `run_status` on a verified
idle run. Match the response IDs to show that status completed first, the wait
timed out, the fixture state and lease stayed unchanged, and EOF retired MCP.
The external Job owner samples the short CLI and live MCP Node members and
binds their exact identities to managed admission, release and exit zero. It
samples the same MCP member again after both responses and requires stdin to
finish closing before observing retirement. Cleanup requires settled custody
and revalidates the full fixture inventory. The ACL helper holds its own
verified parent handles through restoration and checks each target's path and
identity on the same handle used to restore it. Removal waits for the helper's
verified retirement and binds each recorded member to its verified identity.
Retain the fixture on uncertain custody or inventory drift.

Keep the receipt and test output outside the checkout. Record the full SHA,
artifact hashes and paths, Node version, account and NTFS evidence, test
duration, byte and path provenance, live process generations, the matching
admit and release receipts, the request order and cleanup. An unrun gate stays
`NOT_RUN`. Keep this receipt separate from implementation review, the native
publication receipt at its reviewed SHA, and read-only package inspection.
Live provider, writable workspace, ordinary detached invocation, hosted CI
readiness and release effects have their own acceptance boundaries.
