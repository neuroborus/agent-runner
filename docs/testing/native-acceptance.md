# Native and Live-Provider Acceptance

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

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
gate includes the genuine deployed reader test for an envelope-34 snapshot and
for a new journal tail over an envelope-31 snapshot.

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

From the clean verified checkout, the operator runs the full offline gate
against the separately installed inactive candidate:

```bash
env 'AGENT_RUNNER_RELEASE_CANDIDATE=/absolute/path/to/receipt.json' \
  'AGENT_RUNNER_CANDIDATE_PACKAGE=/absolute/path/to/inactive/package' \
  'AGENT_RUNNER_CANDIDATE_COMMIT=<full-commit-id>' \
  'AGENT_RUNNER_NATIVE_CLAUDE=1' \
  node --test --test-reporter=spec test/agents/claude-native-policy.slow.test.js
```

With the enable flag unset, the Runner-trusted slow check provides only load
and skip evidence. The enabled gate reports non-Linux hosts and missing
`claude` or `bwrap` as `NOT_RUN`. An enabled preflight or protocol failure
fails the applicable case. Enabled testing belongs to the operator on the
acceptance host.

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
  controls complete the same calls without snapshot or directory metadata
  changes.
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

### Candidate binding and case selection

The offline parents and the live gate bind their adapter, platform and
workspace boundaries before any launch. Without the three candidate assignments
they use the checkout and report `source-only`. With assignments, the gate
verifies the exact commit in the release receipt and the archive integrity.
The installed package root must be absolute and outside the checkout. The
pinned runtime payload must match the SHA-256 of the archive's
`release-manifest.json`. A partial set or mismatch fails as `candidate-binding`.
Sealed storage is restored with its original identity checked and removed only
after setup and turn retirement are verified.

Set `AGENT_RUNNER_NATIVE_CLAUDE_CASE` to an outcome ID or alias. An unknown
selection fails before host checks. A selected run gets credit only for the
outcomes it exercises. The existing permission aliases are
`prior-subcommand-rule`, `prior-script-classifier`, `metadata-path-rule`,
`metadata-sandbox-write`, `descriptor-isolation` and
`declared-directory-writer`. The named `cwd-differential-linked` and
`cwd-differential-sparse` selectors each exercise the adopted and retained
pair for that control. Individual `cwd-adoption-lone`,
`cwd-adoption-linked`, `cwd-adoption-sparse`, `cwd-retained-linked` and
`cwd-retained-sparse` selectors exercise that turn only. `background-baseline`
and `foreground-exit` each exercise one half of the lifecycle differential.
`corrected-workspace-bash` selects `live-git-positive` in the live gate.

The optional `declared-writer-differential` selects one diagnostic half after
candidate verification. The exact historical commit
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
fixture digest. The digest covers relative fixture paths and bytes. Record
writer start, output presence, exact byte match and tool result status for
each half. Legacy projection, authentication and later execution failures can
all exit silently with 125. A silent exit does not attribute the failure to
the writer. The diagnostic pair grants no acceptance credit.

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

From a clean checkout at the verified committed tip, match the receipt and
archive to that commit, and prepare a separate inactive installation from the
exact archive. Run the full gate once on the acceptance host. Leave
`AGENT_RUNNER_NATIVE_CLAUDE_CASE` unset for all six turns. See
[isolated candidate installation](../user/candidates.md#isolated-candidate-installation).

```bash
env \
  'AGENT_RUNNER_RELEASE_CANDIDATE=/absolute/path/to/receipt.json' \
  'AGENT_RUNNER_CANDIDATE_PACKAGE=/absolute/path/to/inactive/installed/package' \
  'AGENT_RUNNER_CANDIDATE_COMMIT=<verified-full-commit>' \
  'AGENT_RUNNER_LIVE_CLAUDE_NATIVE=1' \
  'AGENT_RUNNER_LIVE_CLAUDE_PROFILE=/absolute/path/to/private/profile' \
  node --test --test-reporter=spec test/agents/claude-native-live.slow.test.js
```

For source-only diagnosis, omit all three candidate assignments and keep the
live flag and profile. Source-only runs carry no installed-package credit.
An enabled run validates selection before skip checks and reports `NOT_RUN`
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

## Post-install Claude acceptance

Read the [current contract](providers.md#provider-coverage).
