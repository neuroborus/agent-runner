# Provider Model

Agent Runner supports Codex CLI and Claude Code as independent role backends.
The pipelines consume one small normalized turn contract; provider-native
processes, flags, profiles, protocols, sandbox behavior, sessions, and parsing
remain adapter concerns.

## Selection and capabilities

Each active role resolves a backend plus optional trusted profile, native model,
and context-size selection. `current` means the provider's effective native
selection rather than a model ID chosen by Agent Runner. A trusted profile is
defined only in runner-local configuration and pins one backend. Project
configuration may select its alias but cannot define credentials, binaries, or
arbitrary environment values.

Configured inactive roles are validated, but lazy mode neither resolves nor
probes them and does not persist or publicly expose their provider-private
values. Combined pipelines resolve their primary role, Reviewer, and on-demand
Arbiter like independent mode. Its added primary turns do not share the
Reviewer session; the Arbiter always starts fresh.

Before work, an adapter proves the capabilities required by the role: structured
output, read-only inspection, safe workspace writes when applicable, remote
write blocking, native session behavior, and constrained local commit when the
pipeline needs it. A selected named Codex profile is also validated model-free
on the actual App Server startup path before work; a profile that does not
apply there fails preflight with a bounded diagnostic and is never ignored or
replaced. A capability probe does not prove authentication or provider
availability; the first real turn under the selected profile establishes that.

The adapter boundary supports explicitly declared ordinary-directory access in
Codex 0.164.0 or newer and Claude Code 2.1.233 or newer on Linux with proved
command isolation. Read-only analysis and confined output access have
separate capability receipts and require no Git repository or local-commit
readiness. Inputs, references, configuration, artifacts, infrastructure and
discovered controls stay read-only; only declared outputs may change. Native
permission paths containing glob metacharacters are rejected to preserve literal
declarations. Claude directory writes use sandboxed Bash, with native Edit/Write
omitted. Its output roots must already exist as files or directories for exact
bind mounts; preparation never creates them or grants their parents write access.
New content can be created inside a declared output directory. Its native and
restricted-host probes use ordinary directories without Git or commit preparation.

On Windows, the direct Codex adapter supports read-only directory turns with
owned-process registration, Codex 0.179.0 or newer, and verified MXC isolation.
It binds one native image for probing, discovery and App Server. Windows Runner
admission remains closed.
[Windows Read-Only MXC](../architecture/providers/codex-isolation.md#windows-read-only-mxc)

Codex's named-profile route rejects existing regular-file output roots, including
dotfiles, with `capability_existing_file_output`. The reported native 0.167.2
file-grant setup failure establishes this route limitation, not a blanket
unsupported version range. Configuration acceptance alone proves no enforced
access. Directory outputs and read-only file declarations remain supported;
file declarations are not rejected by custom-plan syntax or unrelated backends.
The backend descriptor supplies an optional, function-validated
`assertWorkspaceReady` capability. Runner applies it to active roles with
eventual workspace-write access before admission probes and new output
preparation, including custom execution's initially read-only Worker. It checks
again before turns and explicit writable probes, outside cached capability
approval. Codex also checks direct probes/requests before native work, storage
allocation and thread/turn selection. Current shapes are always reexamined.
Use supported directory outputs or an authorized fresh run with a supported
backend; no parent grants, profile replacement or selection changes on resume
are authorized. Read-only authoring/Reviewer roles and lazy inactive roles retain
their access semantics. Recovery still retires owned processes and reconciles
pending effects before admitting new writes. Readiness adds no durable shape,
receipt, accepted-result, source/control or budget migration.

Custom execution preserves trailing `/` from canonical declarations to identify
preparable directories under existing parents. Missing slashless outputs require
proved exact-file creation, unsupported by Codex's named-profile route and
Claude's exact mounts. Every output is checked before new preparation; actual
shapes and exact writable capabilities are checked again before provider work.
Pending effects reconcile first. Prose supplies no output kind, and refusal
grants no parent writes. The [custom-plan contract](../../packages/custom-plan/README.md)
owns declaration syntax and fresh-run correction.

The policy survives continuation and reconstruction with existing
command/tool, network, observation and retirement safeguards. Unsupported adapters reject the
declaration before provider work. Custom authoring uses read-only directory
turns. Explicit custom execution uses the same confined output policy, proving exact writable access after any journaled directory preparation. The startup read-only receipt remains frozen; no commit access is requested. The [architecture contract](../architecture/providers/directory-policy.md#codex-capability-receipt)
owns its exact fields and native mapping.

Codex verifies the selected directory profile before choosing a thread. Its
effective configuration may omit supported unset defaults or return them as
`null`; only the explicit [architecture allowlist](../architecture/providers/codex-isolation.md#directory-permission-profiles)
receives that equivalence. Unknown settings, non-null overrides and inheritance
reject. Exact filesystem grants, protected reads, scope and denied network remain
required. Model-free compatibility fixtures do not establish a successful live
audit or the cause of an earlier refusal.

Directory policies may carry frozen filesystem inspection roots, literal subtree
exclusions and a file-only root constraint that rejects directory replacements
before traversal. Capability receipts bind that selection, and preparation,
retired-attempt verification, reconstruction and owned-storage cleanup retain
it without inspecting excluded descendants. Required inputs and controls remain
protected; exclusions grant no additional native access, outputs or storage
placement. Omission preserves existing whole-directory behavior and receipts.
Providers consume these filesystem declarations without selecting Git sources.
Inspection roots support the persisted 10,000-path capacity; ordinary read/output
arrays and literal exclusions retain their 256-path bounds. Runner storage
protection contains canonical absolute roots; relative exclusions remain covered
by the workspace root rather than entering provider storage options.
Audit's frozen directory exclusions or Git-selected file-only roots reach both
adapters through this same policy. Membership/provenance checks remain Runner-
and Git-owned; preparation and receipts retain the filesystem scope without
visiting opaque descendants or gaining Git effects.

Execution and polishing may supply `readPaths` containing one exact selected
finalization Markdown file. Adapters reject directories and malformed declarations
before launch. Codex retains its root read policy and protects the exact file in
declared directory permissions; Claude carries it into existing read-only
command mounts and write exclusions. Neither grants the parent or host temporary
storage. The selected file is excluded from provider storage allocation, and
pipeline identity/content checks surround guidance-consuming work.

The runner probes every declared directory access separately. Custom execution
pins the writable receipt after output preparation, independently of its startup
read-only receipt; other directory roles pin their combined startup receipt.
It reproduces the applicable receipts before use on resume,
retains native continuation support, and supplies only the saved path policy to
turns. Neither directory analysis nor output work requests a commit capability.
Init is a narrow setup exception: authorized clarification may add exact inspected
read trees before selection freezes. Root reproves active roles and journals the
binding under the execution/workspace leases, preserving all output and retrieval
permissions. After verifying Runner-owned publication, resume may refresh its
read-only policy receipts for the created identities. The provider version,
capability flags and access requirements retain their original frozen fingerprint. It reconciles pending effects
before another agent turn; other pipelines retain their frozen receipt contracts.

Adapter execution options and turn requests also accept the portable effort
values `current`, `low`, `medium`, `high`, `xhigh`, and `max`. Effort is separate from
the model identifier; identifiers containing whitespace, including combined
model-and-effort strings, are invalid. Missing effort and `current` omit the
native override and preserve the provider's effective default.

Codex maps explicit effort to its reasoning-effort configuration and turn
control. Claude uses `--effort`, passing explicit `max` unchanged and mapping
legacy `xhigh` to native `max` only when the installed CLI advertises that tier.
Explicit selections require native support;
`current` adds no capability requirement. Codex checks discoverable model
reasoning tiers before starting a turn, including the effective model of a
continued or forked session. Model-specific support that cannot be discovered
locally remains subject to provider rejection. Effort survives continuation,
forking, compaction, fresh reconstruction, and local-commit readiness.

Unsupported explicit selections and provider-reported effort/model
incompatibilities produce terminal `ERR_UNSUPPORTED_EFFORT` with the bounded
`effort_unsupported` diagnostic. They never silently downgrade, enter
availability retry, or expose native error text. Rejected commit readiness
records `commitExecutor: "not_started"`; the boundary derives
`effectStarted: false`, and the commit executor does not run.

## Registration

Providers are registered through one frozen, source-controlled descriptor list.
Each descriptor binds a backend ID to its adapter factory, execution-option
validation, trusted-profile rules, source-session capability, and native
failure hook, plus an optional adapter-owned resource recovery hook. The failure
hook supplies a finite class set and converts native evidence to the shared
failure record. Configuration, runner construction and source
checks, failure normalization, and MCP backend discovery all consume that list.
Adding a backend requires only a descriptor and its adapter implementation,
rather than a plugin installation or provider branches in pipeline, runner,
CLI, or MCP policy.

Tests may inject a complete fake descriptor to prove the seam. Production
registration is fixed at process startup and does not load descriptors from
configuration, target repositories, provider storage, or the network.

## Client attribution

The public agent contract defines one exact frozen `{ name, title }` identity.
`name` is the stable machine-readable origin and `title` is its human-readable
label. Both are non-empty, trimmed, limited to 256 characters, and exclude
unsafe control, line-separator, and bidirectional formatting characters. The
generic default is `{ "name": "agent_runner", "title": "Agent Runner" }`.
Provider descriptors declare whether they support a custom value, and registry
construction supplies the same normalized immutable value to each adapter
without provider branches in callers.

Codex transmits default and custom values through the documented App Server
`clientInfo` handshake while retaining the Agent Runner package version. The
documented Claude CLI has no client-identity transport, so its generic default
requires no native setting and remains available. A custom value is reported as
unsupported before Claude provider inspection or turn activity. It is never
repurposed as a session name, commit attribution, or undocumented environment
variable, and normalized failures disclose none of its values.

This identity tells a provider which client originated a request. It does not
guarantee that a provider dashboard will create or rename an accounting or
usage bucket for that identity.

Runner-root configuration is its sole operator input. Resolution checks a
custom identity against every active role descriptor before provider work,
then freezes the normalized value and fingerprint in the common run envelope.
Resume and reconstruction create adapters from that snapshot without reloading
current configuration. Project configuration, CLI, MCP, pipeline settings,
prompts, and repository content cannot override it. Legacy runs receive the
generic default, and public projections, activity, prompts, and diagnostics do
not expose either string.

Claude owns its tool HOME/config projections, launcher, and temporary
scaffolding outside project/task trees. Native startup also uses the owned
allocation to keep atomic `.claude/.cc-writes` initialization outside audited
source. Read-only ordinary-directory turns omit workspace registration. Other
turns register the workspace. File tools use absolute workspace paths and
sandboxed Bash starts there. Launches set cwd retention in the process
environment and inline CLI settings to keep per-command staging private. On
2026-12-12, in both selected source-only Claude Code 2.1.345 retained-CWD turns,
`pwd`, absolute `Read`, and `pwd` completed without native refusal. The adapter
rejected source snapshot and control drift after workspace
`.claude/.cc-writes` appeared in the first tool interval. The writer and
effective storage selector remain unresolved. Containment requires current
passes for both [operator-owned regressions](../testing/native-acceptance.md#retained-cwd-source-regressions).
Launches also disable background tasks in both the process environment and
inline CLI settings, overriding conflicting caller and ordinary user/project
settings without editing them. Native managed policy retains precedence; strict post-result
protocol rejection remains the backstop. A long command may stop at the native
Bash timeout instead of moving to the background. Required checks must finish
successfully to qualify finalization; unfinished or timed-out work cannot pass.
Runner-trusted checks retain their separate execution authority. The
operator-owned native differential described in [testing](../TESTING.md)
requires causal late effects and traffic with background execution enabled and
completed foreground effects before the sole result with the repaired policy.
It supplements the cwd differential's evidence about launch behavior.
Missing optional paths never authorize cwd-relative placeholders. Existing project restrictions remain effective;
provider authentication, profiles, and native sessions retain their own access.
The restricted-host launcher accepts the Claude Code 2.1.348 read-only remount
suffix for already proved anonymous tmpfs mounts. The same-profile authenticated
literal `true` acceptance remains operator-owned.
Both native and fallback policy receipts bind this complete lifecycle under
`claude-isolation-v6` and `claude-command-boundary-v15`. Existing runs retain
their immutable evidence and budgets. A receipt from an older policy is
incompatible; adopting this policy requires a fresh run.

Allocation is journaled before a turn launches. Teardown and owner-loss
recovery require verified process retirement and identity-checked cleanup.
An ordinary action-free resume can settle Claude storage through
[verified volatile absence](../architecture/providers/claude-storage.md#verified-volatile-absence).
Cleanup uncertainty retains ownership and prevents content acceptance. Safe
preparation/cleanup failures preserve the exact suspended checkpoint; stronger
containment or ambiguous-effect failures retain their original classification.
Agents never perform adapter cleanup, and Codex's lifecycle is unchanged.

## Sessions and context

Runner supplies a strict frozen `sessionNaming` context on each invoked role:
`{ runId, project, pipeline, role }`. `runId` is the full existing Runner UUID;
the three descriptions are single-line, sanitized and limited to 128 Unicode
code points each. Project description uses only the workspace basename. Native
IDs stay opaque and private, and client attribution remains a separate identity.
Inactive roles receive no request or naming context.

The awaited `onSessionCreated(sessionId)` acknowledgement preserves each verified
new child under the execution lease and its pipeline-owned context key. It must
finish before a naming diagnosis or metadata failure is returned. Ordinary
continuation has no creation acknowledgement and cannot retroactively name an
existing session. Fresh native
reconstruction retains the same Runner context and acknowledges its new child.
Codex acknowledges after verified thread selection, before model work; Claude
acknowledges validated child results, including recoverable error results, before
compaction, failure propagation or returning success.
A recorded child takes precedence over uncertainty about source-fork effects.
A proof that no model turn ran cannot renew a fork already acknowledged as created.
After authentication, output exhaustion or a backend pause, the first continued request includes
the full recovery context: creation alone does not prove prompt delivery.

An adapter may then await `onSessionNaming({ status })`, where status is exactly
`named`, `rejected`, `unsupported` or `unavailable`. Runner journals at most one
bounded activity record for each acknowledged child. It includes only the
status and role. The diagnosis cannot change lineage, workflow state, observations,
correction counters, availability or inactivity allowances. A metadata diagnosis
alone authorizes no model-turn replay, another source fork, fresh replacement or
commit/handoff effect. Adapters retain native naming RPC/flag ownership; this
shared context alone changes no provider title or historical session.

Codex uses the documented [App Server](https://developers.openai.com/codex/app-server/)
`thread/name/set` request with exactly `{ threadId, name }` and validates its
object response. After validated `thread/start` or direct-child `thread/fork`
selection, it awaits durable creation acknowledgement before naming and model
work. Naming context requires that acknowledgement callback. The name is
`[<full Runner runId>] <project> / <pipeline> / <role>`, with the combined
description limited to 128 Unicode code points; the UUID is never truncated.
It constructs this name from Runner context rather than prefixing an inherited
native title. `thread/resume` performs no naming, preserving user edits, while
fresh reconstruction names only the verified new replacement child.

A usable RPC rejection reports `rejected` or, for method-not-found, `unsupported`
and proceeds with the one original turn. Native errors and title text are never
included in the diagnosis. Transport loss or a malformed naming response reports
`unavailable` and pauses the original request with its saved child; it cannot
trigger adapter reconstruction, another source fork or a constrained Git effect.
There is no naming retry or retrospective rename. Capability/version bounds and
client attribution remain unchanged; older unsupported RPCs are optional metadata
failures rather than authority to replace a session. Live naming smoke remains opt-in.

Claude uses the documented [CLI `--name` flag](https://code.claude.com/docs/en/cli-reference)
with the same full UUID prefix and bounded description as Codex. Fresh launches,
`--resume <source> --fork-session` children and fresh reconstruction include the
flag; ordinary `--resume <child>` continuation and in-session compaction omit it.
The adapter never derives a name from an existing title or edits session storage.
It checks the installed help's exact flag before a new-child launch. Unsupported
naming pauses before launch; proof that its first launch did not start preserves
any unused source fork, and no fresh-reconstruction allowance is consumed for naming.
If an earlier continuation already ran, its effect uncertainty is preserved.

Claude applies the name within its original CLI process, so creation cannot be
acknowledged before that process starts. Validated results acknowledge the child
before the naming receipt. A recognized native naming rejection also retains a
verified initialization identity when no result arrives, then returns only a
bounded diagnosis and recoverable pause. It never retries without the flag,
forks again or replays a turn or constrained effect to repair a title. Permission
and interruption failures keep their stronger safety semantics. Ordinary context
recovery remains separate and never renames its continued session. Existing
histories receive no migration or retrospective naming. Installed help inspection
and model-free fixtures establish local compatibility, not opt-in live-provider
or additional-platform acceptance.

Native sessions are disposable execution context, never durable workflow
state. Every turn has a complete recovery prompt reconstructed from persisted
inputs, summaries, decisions, fingerprints, and repository evidence. A
compatible session may be continued as an optimization, but interruption and
context exhaustion can recover in a fresh session without changing correctness.

An operator may deliberately provide a source session. Independent mode and
combined mode fork it separately into primary and review checkpoints so the Reviewer does not
inherit the primary agent's reasoning. Lazy mode forks it exactly once into the
logical primary role for the entire run. The source ID remains opaque, profile
compatibility is checked before work, and a failed fork never silently becomes
an unrelated fresh context.

## Isolation and effects

Read-only turns cannot change repository content or Git control state.
Workspace-write turns may change safe content but cannot write Git metadata.
Codex uses a runner-owned private temporary root for writable attempts; Claude
advertises each access mode only after its effective isolation policy is proven.
Remote writes remain blocked in every access mode. The Codex adapter rejects
the turn when the command display reported by the App Server matches its
remote-write restriction, keeping the
`ERR_CODEX_REMOTE_WRITE_ATTEMPT`/`operation_remote_write` diagnostic with a
fixed message saying the reported command matched the restriction; the match
alone does not establish that a remote write was attempted.
The adapter skips that lexical match for non-local-commit turns only when the
client uses default attribution and the running App Server reports exactly
Codex 0.180.0 on Linux. The item must come from a verified `thread/turns/list`
full view and match a unique, unambiguous live `item/completed` with PTY
provenance from the current `turn/start`, sealed at turn completion. The entire
display must match the exact `/bin/bash -lc` wrapper for fixed-string `rg` or
`grep` with `-F --`, one quoted literal and one safe relative file. All other
displays, including local-commit turns, use the lexical rule. The exception
applies to display text only. Establishing a runtime effect requires separate
evidence.

Claude prefers its full native sandbox. If and only if the exact effective
probe recognizes nested-user-namespace denial, it may use Claude's weaker
parent invocation through a Runner-owned launcher that validates and, where
needed, strengthens it. The launcher applies an architecture-checked
Runner-owned seccomp filter through the pinned real bubblewrap binary, which it
executes once with the single validated user namespace. The Claude CLI stays
outside that command boundary so its authentication environment and provider
transport remain usable. Both policies reach their launcher whether Claude
selects bubblewrap from the spawning-parent policy or from `PATH`, and both
proofs require that selection. A readable administrator managed setting that
could select another bubblewrap leaves every access mode unavailable, and a
Runner command shell refuses any command that reaches it through a bubblewrap
other than the authenticated launcher, including one chosen by server-managed
policy. The direct model-free
fallback probe invokes the same launcher grammar and access-specific topology
with Claude's producer-ordered arguments for the effective settings.
Workspace-write proofs create a source directory and create, rename, and
unlink a file there; read-only proofs require those changes to fail.
It proves the single-boundary user, PID, mount, and network isolation contract,
including private `/proc`, `/tmp`, and `/run`, a read-only host root, exact
workspace authority, read-only Git metadata, IP plus abstract and pathname
Unix-socket denial, credential and launcher-control removal, provider-proc
secrecy, and outside-write denial. Under both policies Claude's shell keeps its
TMPDIR, cwd receipt, and scratch writes in the turn's private temporary
directory, while host `/tmp`, `/run`, and the launcher controls stay hidden. Exact
launcher mechanics belong to the [architecture contract](../ARCHITECTURE.md).
Native policy remains stricter. The fallback does not require host
`CAP_SYS_ADMIN`, change host policy, or expose host procfs. A generic sandbox
failure, unsupported architecture, invalid invocation or filter, incomplete
proof, launcher failure, or cleanup failure leaves the affected access mode
unavailable. The immutable receipt binds the effective architecture-specific
filter. There is no configuration switch that forces or weakens this selection.

The runner holds one provider-neutral receipt slot per resolved role and
persists only a fingerprint and supported-access list when that role is first
required. Receipts are first established from native readiness observed in the
current Runner operation: at creation for immediately bound workspaces and at
the first binding for deferred Audit preparation. A long-lived MCP server
therefore never freezes a fresh run from an earlier operation's probe.
Resume and reconstruction must reproduce the receipt before later
provider work, so a host or CLI policy change cannot silently widen authority.
A native provider mismatch, including a binary change between creation and a
detached launch, rejects before provider work and never refreshes or replaces
the frozen receipt.
Pipeline descriptors declare their role access needs; unsupported access uses
the same early bounded diagnosis through CLI and MCP for every provider.

Claude read-only and local-commit readiness turns use autonomous inspection
inside their proved read-only sandbox while exposing only Bash and file-search
tools. Provider command-denial patterns that reject safe compound inspection
are omitted from that access policy; collaboration, editing, and web tools stay
restricted, and the sandbox remains the authority for filesystem and Git
mutation, process escape, socket access, credential exposure, and remote-write
denial. Git workspace-write turns share this envelope and differ only by the
Edit and Write tools and the launcher-granted workspace write, so ordinary Git
inspection and content commands are admitted and the sandbox, not a
Git-subcommand rule, refuses Git, outside-write, network and socket effects.
Claude may still separately require native approval for sensitive Git
commands. File-tool Git-metadata denials name
each resolved absolute protected directory; a path that would broaden that
rule fails before launch. Declared-directory turns keep their Git-subcommand
denials. The private receipt fingerprint binds these effective access-specific
settings and the installed CLI version without expanding the provider-neutral
receipt.

Codex model-issued commands derive from the provider process environment only
through a strict shell policy. Automatic secret-name exclusions run before
explicit workspace values, and an exact allowlist retains Codex's standard core
names, the dynamic `AGENT_RUNNER_OWNED_PROCESS` proof, and the supplied workspace
environment names. Unrelated parent variables remain unavailable, while the
provider process keeps its existing environment for authentication and provider
connectivity.

Plan execution's local commit is a separate constrained adapter capability. It
is available only for the Worker's one-shot authorized `COMMIT` turn and does
not widen ordinary workspace-write access. The Codex readiness prompt
discloses the adapter-owned read-only Git inspection subcommand set, derived
from the same allowlist the adapter enforces, and names `git var
GIT_AUTHOR_IDENT` and `git var GIT_COMMITTER_IDENT` for the existing author and
committer identities. Any other Git subcommand, even a read-only `config` or
`branch` form, is refused before effect with
`operation_local_commit_git_operation`; staging, commit, configuration,
history, ref, and remote mutations remain outside that turn. Polishing never
requests local commit.

Claude's readiness schema requires exactly one boolean `ready` field. Only
`{ "ready": true }` admits the constrained executor. Successful native output
is checked for its complete shape before interpreting the value; refusals use
fixed `ERR_CLAUDE_LOCAL_COMMIT_POLICY` diagnostics:

| Diagnostic class                | Established constraint                     |
| ------------------------------- | ------------------------------------------ |
| `commit_readiness_declined`     | Exact `{ "ready": false }`; reason unknown |
| `commit_readiness_not_object`   | Confirmation must be an object             |
| `commit_readiness_not_boolean`  | An own boolean `ready` field is required   |
| `commit_readiness_extra_fields` | Only the `ready` field is permitted        |

Non-object and unsupported-field checks precede the boolean/value checks.
Missing confirmation is not a deliberate decline. These terminal classes are
registered by the adapter; native rejected fields, values and causes never
cross the boundary. A coincident abort during result processing or cleanup
preserves an already validated class without making the rejection recoverable.
Every refusal retains validated
`commitExecutor: "not_started"` proof and starts no commit executor. Execution's
[commit recovery contract](../../pipelines/plan-execution/docs/SPEC.md#137-commit)
preserves the reviewed candidate for separately authorized follow-up: COMMIT
has no durable readiness-output correction checkpoint, so these classes grant
no identical same-run retry. Legacy classless and other supported rejections
retain their existing recovery rules.

Model-free capability subprocesses for CLI, sandbox, commit-executor, and
process-containment proofs each have a fixed 10-second deadline. Within that
bound, a local-commit probe has a one-second network-denial observation
deadline and fails closed when a silent socket cannot prove isolation. Codex's
pre-effect local-commit Git metadata lookup uses a 60-second bound; Claude's
pre-effect local-commit Git metadata lookup retains the 10-second bound.
These preparation deadlines do not cap the authorized commit effect
after it begins. Codex MCP configuration discovery for isolation is scratch-free
and allows at most two attempts with a 30-second subprocess deadline each. This
monotonic deadline covers launcher selection through the fixed query. Verified
retirement precedes retry or App Server launch. Exhaustion reports recoverable
provider unavailability before a model turn.
[Codex scratch custody](../architecture/providers/codex-isolation.md#workspace-writes-and-private-storage)
governs writable attempts on all supported Linux routes. Codex model-catalog
discovery makes at most 32 page requests, each asking for 100 entries, so a
malformed or cyclic provider response cannot make discovery unbounded. These
protocol and safety bounds are fixed independently of user-work budgets.

Structured role results have 2 MiB of serialized UTF-8 JSON headroom in every
pipeline. This byte ceiling does not describe native output tokens, change
model generation settings, or prove complete provider accounting. Adapter
prompt/reconstruction and protocol envelopes accommodate accepted results and
JSON escaping; the exact enclosing limits belong to
[`ARCHITECTURE.md`](../ARCHITECTURE.md#structured-result-headroom). Semantic
field limits and native failure classification remain independent.

Codex reads only the complete current turn when hydrating a summarized
completion and omits history from continuation and fork responses. Repeated
accepted large results therefore do not accumulate into one protocol response;
current-turn auditing and source-fork isolation remain mandatory.

## Normalized failures and recovery

A complete, well-formed Codex catalog lookup with drained output and a
successful provider exit can return the redacted `model_unavailable` diagnostic
for a missing explicit model. An initial pre-thread miss can pause for explicit
checkpoint retry after the selected role has completed a turn using that frozen
selection. Publication also requires the retiring invocation's own recorded
no-effect rejection at its pipeline's mapped checkpoint.
First use, a source fork, a malformed lookup, and a miss on native recovery do
not authorize that retry.
Resume uses the same model, profile and effort after repository and input checks.
The catalog pause creates no automatic retry or fallback. A malformed response
or incomplete catalog reports `model_catalog_invalid`; unsupported effort keeps
its `effort_unsupported` diagnostic. Neither outcome authorizes a fresh
COMMIT attempt after verification of the consumed authorization.
See the [catalog recovery contract](../ARCHITECTURE.md#explicit-model-catalog-recovery).

Both adapters and the shared failure boundary carry platform-validated nullable
`ownershipDiagnostic` evidence without changing failure/effect/retry policy.
No backend or pipeline derives a raising site from generic codes, native text
or sessions. Malformed supplemental evidence stays unavailable; the original
ownership refusal and retirement requirements remain authoritative. The
[platform contract](../ARCHITECTURE.md#bounded-ownership-failure-diagnostics)
owns its fields, versions and durable/public projections.

Init persists an otherwise unhandled normalized terminal adapter failure before
execution ownership releases, using only a bounded code and optional registered
class. Registry interpretation stays at the agent boundary. Read-only Runner callback
errors retain their original identity through native wrapping or swallowing;
they provide no terminal provider evidence. Distinct dispositions and safety
failures keep precedence. The [init contract](../../pipelines/init/docs/SPEC.md#terminal-provider-failures)
owns settlement, preserved evidence and nonresumable guidance; missing historical
classification is never reconstructed from native text or ownerless state.

A terminal Claude protocol failure carries a registered `protocol_*` class only
when its guard proved the violated predicate; unattributed origins stay
unclassified. The class adds no retry, effect evidence, recovery or acceptance,
and direct CLI failures print only the bounded code and class.
Post-result assistant, user, and stream-event records are distinguished by
`protocol_assistant_after_result`, `protocol_user_after_result`, and
`protocol_stream_event_after_result`, without inspecting their payloads. Existing
session guards and the first violated predicate determine rejection. The legacy
`protocol_record_after_result` class remains valid for historical persistence
and recovery but is no longer emitted. No raw native records or transcripts
cross the public or durable boundary.

The provider-neutral `operation_settings_capacity` class reports that Claude's
inline settings proved too large to launch; its
[directory-policy contract](../architecture/providers/directory-policy.md#claude-inline-settings-capacity)
owns attribution. It is terminal and adds no retry, recovery or new effect proof.
Ordinary turns keep their existing possible-effect record. A local-commit
readiness rejection keeps the existing proof that the executor never started, so
a consumed COMMIT authorization is verified and paused without a fresh attempt.

A Claude `ERR_CLAUDE_PERMISSION_DENIED` failure names only the fact its guard
established from structured native `permission_denials`:

| Class                            | Established fact                                                                                                 |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `permission_tool_unexposed`      | A denied tool is not exposed by the Runner for the requested access.                                             |
| `permission_bash_unclassified`   | An exposed Bash command is neither a recognized safe inspection nor an inventory command; its reason is unknown. |
| `permission_unclassified`        | An entry is malformed, lacks a tool name, or is Bash without a command.                                          |
| `permission_reason_<code>`       | Every non-safe Bash denial has the same uniquely matched closed native refusal reason `<code>`.                  |
| `permission_bash_required_check` | An exposed Bash command is exactly equal to a command of the turn's Runner-persisted required-check inventory.   |
| `permission_capability`          | Every entry is an exposed non-Bash tool or a positively recognized safe Bash inspection.                         |
| `permission_forbidden_operation` | Legacy record only; no longer produced, still loads, stays terminal and is never reinterpreted.                  |

A safe Bash inspection is a whole command exactly equal to one fixed read-only
Git form: bounded `git status` options, `git rev-parse` repository queries,
`git remote` with optional `-v`, `git diff --check`, `git diff --check HEAD`,
`git diff --cached --check`, or `git diff --staged --check`. Tokens are
separated by exactly one space, so tabs, newlines, repeated or trailing
whitespace, quoting, other revisions, paths, output options, and compound
commands remain unclassified Bash.

The adapter examines every entry and reports the first present fact in the
table order, independent of entry order, so no recoverable entry hides another.
Only `permission_capability` is recoverable. No class claims a task-authority
violation, a harmless command, or an integration defect, and a label grants no
retry, approval, resume or acceptance. Only a typed Claude adapter error carries
a permission class; untyped causes and prebuilt records presenting one take the
terminal unclassified fallback.

Polishing and plan-execution role requests carry their established persisted
required-check commands for this diagnosis only. A denied Bash command outside
the safe-inspection forms is labeled `permission_bash_required_check` only on
whole-string equality with one of them, without trimming, parsing, prefix or
substring matching; quoting, whitespace, wrapper and compound variants stay
unclassified Bash. The class identifies only that inventory match: it claims no
harmlessness, authorization, policy fault, executed effect or historical
command, stays terminal, and is hidden by any unexposed, unclassified Bash, or
malformed entry in the same batch. An older `permission_bash_unclassified`
record keeps its terminal meaning and is not read as a denial of a command
outside the inventory.

Claude may also emit a best-effort `system/permission_denied` event with a
closed `decision_reason_code`: `classifier_transcript_too_long`,
`outside_reads_blocked`, `memory_paused`, `auto_mode_no_check_in_session`,
`auto_mode_stop_no_check_in_session`, `auto_mode_stop_no_result_for_calls`, or
`auto_mode_stop_no_verdict`. The authoritative `permission_denials` batch can
take a reason only when every entry has a valid `tool_use_id` that no other
entry repeats. Each non-safe Bash denial then needs exactly one pre-result
event in the same session with its id, its tool name, no subagent id, and a
recognized code; the match is re-checked after the stream ends, so a later
protocol violation, identity uncertainty, result-session mismatch, or
continuation or fork-lineage mismatch discards it. When every such denial has
the same code, the batch is `permission_reason_<code>`; any missing, unknown,
duplicate, conflicting, mixed, or unbound evidence keeps the operation class.
In table order the reason class replaces unclassified Bash and ranks above the
required-check label, but never hides an unexposed or malformed entry. It names
only the native reason: it identifies no operation and claims no legitimacy,
policy fault, executed effect, or historical command, stays terminal, and grants
no retry, approval, or backend change. Native free-text reasons are never read
or retained. Records that predate reason classes are not read as having no
reason.

The corrected workspace policy keeps this classification order. A non-safe
Bash denial whose command exactly equals a persisted required-check inventory
command stays `permission_bash_required_check` when no recognized native reason
is bound. A non-safe Bash denial outside that inventory and without a uniquely
bound recognized native reason stays `permission_bash_unclassified`; a
permission-rule decision that Claude reports without a closed code is one
example. When every non-safe Bash denial in a batch has the same uniquely bound
recognized code, the batch takes `permission_reason_<code>`, and the table
precedence still decides mixed batches. Older records keep their meaning, and
no historical refusal is attributed to the superseded workspace policy.

Provider requests may carry runner-owned abort and process-registration
callbacks. The adapter keeps these out of prompts and provider configuration.
They may also carry an internal synchronous progress observer receiving only a
closed event kind and active-command count. Validated protocol progress and
correlated local-tool starts/completions are distinct from keepalives, token
accounting, and raw command output. Overlapping commands retain independent
lifetimes; activity is cleared only after matching completion or proven process
retirement. Codex uses scoped App Server notifications; Claude uses bounded
validated stream JSON and preserves its terminal structured-result and failure
contracts, accepting a trailing initialization record only for the session its
result completed. This internal signal adds no public activity, deadline, or
retry.
Owned supervisors wait for durable registration of their boot/start identity and
PID namespace before launching work. Live supervision and owner-loss recovery
share positive association through the owned session, matching launch token or
observed owned ancestry. Available ancestry continues through inaccessible
environments; observed association survives subsequent evidence loss.
Unassociated processes neither block progress nor receive signals because their
metadata is unreadable, their session is newer or their cgroup is shared.
Historical ancestry/control-group fields remain strictly validated but optional;
new launches store null values. Shared-host discovery cannot prove absence
against arbitrary same-user processes hiding all ancestry and token evidence.
The [safety contract](SAFETY_MODEL.md#inputs-artifacts-and-state) owns bounded
inspection and retirement. A provider
adapter declares `native-sandbox-provider` only for an
execution that requires a native sandbox. That mode uses a private PID
namespace only after the complete nested namespace shape is proven; when
nesting is unavailable on the initial host namespace, it may instead use the
narrow session/token ownership mode while its mandatory provider sandbox still
enforces command isolation. Ordinary owned processes cannot use
that host fallback. A runner exercised inside the already-private
trusted-validation namespace retains the distinct owned-session path when
that sandbox denies nested namespace creation; the enclosing namespace still
contains otherwise detached descendants. Cancellation or runner loss
retires the owned containment before reconciliation can release ownership.
Completion retries incomplete descendant evidence only within one fixed
one-second descendant-grace deadline. Persistent uncertainty retains
the original ownership failure. Before returning it, the current owner uses the
private child handle and control channel for one bounded teardown and clears
the durable registration only after proving the owned session empty. Otherwise
registration remains for later replacement-lease recovery; no adapter signals
a host PID from persisted identity.
Codex races App Server work against owned-completion rejection so an ownership
failure cannot remain hidden behind an open protocol request. It preserves the
original ownership failure through bounded cleanup; successful ownership
completion still requires the protocol operation to produce its result. App
Server shutdown allows up to one second each for natural close, TERM, and KILL.
Those post-turn phases and the descendant grace are fixed containment
invariants rather than configurable provider-work timeouts.
Unavailable containment fails before provider execution. Every fresh
or recovery attempt checks the abort signal. A constrained commit that may already have begun stays
on the verification-only path; a proven pre-effect interruption retains that
bounded proof for safe recovery.

Adapters classify native failures into one finite provider-neutral control
surface. Each record contains exactly a failure class, checkpoint, outcome,
effect evidence, and retry eligibility, plus optional commit-executor proof,
finite provider-neutral `availabilityReason`, and an optional process outcome
with only an exit code or signal. The optional finite `disposition` admits
`authentication_required` and `output_exhausted`. Each marks a terminal rejected
response without started-effect evidence and cannot coexist with availability
or process-outcome evidence. Authentication remains separate from authorization,
permission, usage-limit, malformed-request, and ambiguous-effect classifications.
`commitExecutor: "not_started"` is valid only at the `commit` checkpoint with
`none` or `possible` effect evidence; it is invalid with `started` evidence or
at any other checkpoint. The shared checkpoints are `probe`, `spawn`,
`initialize`, `session`, `turn_start`, `turn`, and `commit`; shared launch
classes cover process exit and unsupported version or arguments, protocol
incompatibility, and rejected configuration. Deterministic incompatibilities
are terminal; process-exit eligibility is carried explicitly. Unknown fields,
oversized values, and contradictory records are rejected at the adapter
contract and registry boundaries. An unclassified cause becomes a rejected,
possible-effect, terminal failure.

Explicit offline, DNS, connection, timeout, overload, model-busy, and transient
server failures carry shared availability evidence in both providers.
Authentication, authorization, usage limits, request/protocol and permission
failures retain precedence. Unknown or contradictory diagnostics cannot establish
availability. Its finite reason cannot accompany terminal retry eligibility,
ambiguous outcomes, started effects, or commit work without validated
pre-executor proof. Safe partial workspace changes still require reconciliation.
After Git reconciliation this evidence activates the shared runner-owned durable
backoff. Adapters do not add an immediate availability retry. Other context/session
recovery retains its existing bounds.

After the adapter's single applicable reconstruction is exhausted, the shared
boundary may derive one resumable launch-recovery projection only from a
validated transient record with `effect: "none"`, outcome `not_started` or
`exited`, checkpoint `spawn`, `initialize`, `session`, or `turn_start`, and no
commit-executor evidence. The projection contains exactly `failureClass` and
`checkpoint`; it never contains native messages, standard error, process
causes, or provider-specific fields. Deterministic launch incompatibilities,
ambiguous effects, turn failures, and commit evidence cannot qualify.

For failures without availability evidence in a source-fork request, the runner
retains that projection only at `spawn`
or `initialize`. A later checkpoint could have created a native child before
durable lineage was recorded, so retrying it could fork the source twice. In
lazy mode an eligible early failure with no child atomically restores the
one-time fork marker when the pipeline pauses. Resume then performs exactly one
successful fork for the same logical role. A late fork failure keeps its
normalized provider record but is non-resumable for that request; a recorded
child is never reforked.

Capability probes reproduce the `adapter-capabilities-v1` policy receipt and
prove the version and the capabilities required for the logical role. The
runner consumes only that proof and the normalized failure record. It derives
the established pipeline control properties, including `effectStarted`, solely
from the record. An ambiguous provider turn retains possible effect evidence
when `commitExecutor: "not_started"` separately proves that a following
local-commit executor never started. Raw cause fields cannot override the
validated record. Provider flags, transports, sandbox composition, protocol
parsing, and native error recognition remain inside the provider directory.

Before replacement separation, provider-owned exact-file read admission checks
the verified external source paths against host readability and the selected
command policy. It starts no model turn and grants no new filesystem access.
Unavailable admission retains the candidate under the execution-owned
environment pause; native text reads do not prove binary reconstruction access.

Normalized `authentication_required` failures enter the shared durable
reauthentication pause only after the runner proves the repository is safe.
The pause retires any superseded availability episode. A coding-pipeline result
restatement preserves its consumed read-only attempt and spent inactivity
allowances through authentication. Output exhaustion also retains the
availability episode.
Authentication evidence without that disposition, unsafe permissions,
forbidden collaboration, isolation failure, invalid contracts, and ambiguous
writable outcomes fail closed. Allowlisted
backend, capability, configuration, usage, provider, and source-session
availability failures may enter a durable pause only after the same repository
guard.

An ordinary non-commit turn with native context exhaustion may receive at most
one in-session compaction retry of the complete request when it has a usable
native session. Persistent pressure outside a source fork can then enter the
single fresh reconstruction path; neither recovery mechanism loops or falls
back to a different provider.

Codex validates response-schema compatibility locally before provider activity,
including its own local-commit readiness schema. Unsupported declarations such
as `uniqueItems` fail with terminal `ERR_INVALID_CODEX_SCHEMA`, without a
provider turn, retry, or output-correction attempt. Provider-compatible schema
declarations do not replace deterministic pipeline validation: both
plan-execution terminal roles still reject duplicate finalization finding IDs,
out-of-bounds or non-member IDs, and IDs outside rejected terminal results.

Codex recognizes the exact native response-incomplete diagnostic for
`max_output_tokens` in failed `other` completions and supported `turn/start`
server-error responses. It emits terminal `ERR_CODEX_OUTPUT_EXHAUSTED` /
`turn_output_exhausted` with provider-neutral `disposition: "output_exhausted"`
and a fixed safe message. Reported-item auditing retains precedence. This failure
starts no automatic fresh replay, context compaction, availability or quota
recovery, or structured-output correction. Local-commit readiness still proves
that the executor never started. The incomplete reason alone proves neither a
numeric output ceiling nor context utilization; missing and incomplete usage
remain explicit. Native text, tool output, and additional details are not retained.

Pipelines own the durable `output_exhausted` pause after reconciliation. It
retains accepted progress and bounded role/checkpoint evidence, never partial
provider output. Explicit operator retry preserves source-fork isolation and
correction accounting. A consumed commit remains verification-only unless
validated not-started proof and Git verification retire its unused authorization.
Audit owns a stricter resumed-turn policy: explicit resume retires exhausted
children and reconstructs the same logical checkpoint in fresh native context,
without another source fork. It can continue an acknowledged replacement after
response loss. Durable histories retain ownership and clean-first provenance;
replacement grants no finding acceptance or renewed allowance. This audit policy
does not change adapter normalization, automatic-replay policy or provider limits.

Codex also refines native `other` failures when bounded, validated HTTP status
and structured error-envelope evidence identify a non-transient client error.
For example, HTTP 400 `invalid_request_error` / `invalid_json_schema` becomes
terminal `ERR_CODEX_TURN_FAILED` with `turn_bad_request`, a fixed message, and
no provider retry, availability pause, or output correction. Raw error text,
payloads, and additional details are discarded after classification. Malformed,
oversized, ambiguous, or transient-status evidence does not become a bad request.

A bounded, duplicate-free HTTP 401 envelope whose type is
`authentication_error`, whose `param` is absent or null, and whose optional
code is absent, null, or `invalid_api_key` adds only
`disposition: "authentication_required"` to the fixed rejected failure. Codex
applies the same rule to failed completion notifications and App Server request
errors with an exact standard error shape and a server-error RPC code. A
conflicting native HTTP status, HTTP 403, permission or authorization evidence,
another client-error code, a non-null parameter, malformed wrapper, or
protocol/request RPC code does not establish this disposition. Native messages,
URLs, request identifiers, payloads, and credential material remain private and
are discarded. Other providers do not emit the disposition without their own
descriptor-owned bounded evidence contract.

The runner consumes that disposition through one shared policy. Every pipeline
persists the same fixed redacted `authentication_required` pause at the failed
logical checkpoint after read-only or writable reconciliation. It performs no
automatic retry or availability delay. The operator restores authentication and
resumes with the null action. Public CLI/MCP state exposes no native
message, URL, request identifier, payload, credential material, or
provider-specific diagnostic. Source-fork requests retry the source only with
normalized no-effect proof; possible-effect evidence persists the logical
role/context recovery marker and reconstructs a fresh role session instead of
risking a second native child. A local-commit request additionally requires
`commitExecutor: "not_started"` and unchanged Git verification before its
one-shot authorization can be retired and the `COMMIT` checkpoint resumed.

The remaining Codex `turn_other` and the explicit native `serverOverloaded`
variant, normalized as `turn_server_overloaded`, are recoverable provider
failures unless output exhaustion is recognized or a validated client envelope
rejects the request. Native transport/server failures with explicit availability
evidence are also recoverable. The adapter audits reported turn items first so
policy, protocol, and isolation violations retain precedence. An ordinary
non-commit request without availability evidence uses the existing single fresh
reconstruction from its complete persisted recovery
context and the observed workspace. A second failure returns to the pipeline
without another adapter retry and pauses as `backend_unavailable` at the safe
checkpoint when it remains recoverable. Writable workflows first reconcile safe
workspace changes and invalidate stale fingerprint-bound evidence. A source
fork is never replayed; availability recovery reconstructs the same logical role
from durable context without another source fork. Local-commit turns bypass
adapter retry:
a rejected readiness turn, including overload, reports that the executor never
started, and any uncertain commit effect remains subject to verification
without replay. Native error details are discarded.

Explicit rate, quota, credit, or spend-limit failures are not hidden behind
context compaction or provider fallback. A resumable failure records only its
bounded normalized class and checkpoint. Eligible launch failure records use
the same two-field durable projection after bounded adapter recovery is
exhausted. Resume reconstructs the same logical request after the operator
restores availability; it does not depend on raw native output or a surviving
provider session.

Provider messages, responses, prompts, denied tool input, standard error,
credentials, and process causes do not enter public activity or durable state.
Audit retains only the already normalized optional `diagnosticClass` on terminal
failure, validated by the common registry-backed pause contract. A finite class
is bounded evidence, not proof of an underlying environment cause; a generic
error code or missing legacy class supplies no diagnosis. The
[audit specification](../../pipelines/audit/docs/SPEC.md#read-only-discovery-lifecycle)
owns its fixed operator guidance and nonresumable terminal disposition.
Adding another backend is a source-controlled runtime decision, not dynamic
plugin loading, and must preserve these shared semantics without adding
provider branches to pipeline policy.

## Provider inactivity

Adapters optionally report bounded numeric usage and payload-free command and
compaction facts through the public agent boundary. Native correlation stays
private; missing values and incomplete terminal accounting remain explicit.
The runner connects them to durable attempt evidence on success, failure,
cancellation, compaction, and fresh reconstruction. CLI and MCP expose bounded,
allowlisted numeric diagnostics, keeping runner-supplied UTF-8 payload sizes
separate from native token counters. Referenced files are not assumed read;
unknown and incomplete accounting stays explicit, including failed usage and
results. No prompt, reasoning text, transcript, tool output, credential, native
identifier, or arbitrary provider message enters these diagnostics.
They change no workflow, progress, retry, or configuration. Observation
settlement cannot replace an established ownership, isolation, or effect failure
or extend a running inactivity deadline.
The [runtime contract](../architecture/providers/observations.md#observation-contract-and-native-mapping)
owns snapshot scopes, inclusion rules, bounds, and provider mappings. The
inspected Codex public protocol exposes no numeric generation-budget control;
model output ceilings do not establish the effective Codex service limit.

Adapters await the runner's `onFreshSession` reservation before native fresh
fallback; a false result preserves the original failure. After validated
local-commit readiness they await `onCommitExecution` before any constrained
effect. These internal callbacks carry no provider payload or additional authority.

All registered pipelines apply the same frozen `providerInactivityTimeoutMs` policy
to Codex and Claude turns. Its default is 30 minutes; root and project settings
accept strict positive integers up to 2147483647 milliseconds, with project
precedence and no transport override. Resume keeps the saved setting, and
legacy runs receive the default without reading configuration again.

Only validated semantic progress resets the deadline. Owned local commands,
including overlapping or nested commands, suspend it until all complete.
Heartbeat traffic, process liveness, unrelated bytes, and command output cannot
keep a stalled provider alive. Local tool start/completion counts as progress
without suspending the deadline.

Expiry journals the role, logical checkpoint, attempt, configuration binding,
and observed content fingerprint before terminating owned execution. The
pipeline then reconciles read-only safety or safe partial writes and corrections.
One fresh reconstruction is shared with existing native fresh fallback, reserved
durably before launch, and never replenished by restart. It uses the same logical
role and complete durable request without reforking the supplied source.
Common-envelope version 20 records a distinct nullable expiry revision. Generic
fresh fallback and legacy reconstruction markers consume the shared allowance
without proving inactivity; `expiryProven` makes this distinction public. They
cannot grant timeout-specific recovery or relax correction budgets.
Repeated inactivity enters resumable `backend_unavailable` with the fixed
`ERR_PROVIDER_INACTIVE` code. An explicit offered resume makes one attempt;
it does not grant another automatic retry. Only a returned response and matching
repository reconciliation retire the recovery evidence. A partial correction is
charged once across the whole recovery episode.

Availability backoff, usage limits, authentication, and operator stops retain
separate precedence and accounting. Trusted commands use their own deadlines.
Validated commit readiness ends the watchdog before constrained execution;
readiness recovery still requires the existing pre-effect proof and Git
verification. Potential commit or handoff effects always follow their existing
ambiguity/reconciliation paths. Public CLI/MCP activity remains bounded and
contains no commands, output, native errors, or heartbeat traffic. Disconnects
and canceled waits affect observation only.
