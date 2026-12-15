# Runtime Ownership

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

## Dependency Direction

```text
root CLI/runtime ──static registry──▶ pipeline workspaces
                                           ┊
                                           └┄ when consumed ┄▶ shared plan contracts
```

The root runner imports registered pipelines. Pipelines do not import the root
application; the runner supplies state, event, agent, and Git services through a
runtime context. The registry stores each descriptor as one frozen composed copy
whose pause projection receives frozen root capabilities for Git snapshot
changes and trusted-validation blockers. The registry applies the workspace
capability's snapshot-race projection to custom directory pauses. A direct
uncomposed projection has no root capabilities and fails closed. Plan
authoring and execution consume
`@agent-runner/commit-plan`; polishing has no shared-package dependency, and
pipelines never depend on each other. Do not declare an internal runtime
dependency before an actual import needs it.

Inside the root, `src/platform/` is the lowest capability: it imports only
Node built-ins and its own modules, and every other root capability may consume
its index.

## Root Runner Ownership

- CLI parsing, pipeline selection, and concise terminal output.
- Local STDIO MCP tool schemas, projections, and detached-run dispatch.
- Versioned runner configuration loading, validation, and role resolution.
- Run IDs, atomic state, append-only events, resume, and status.
- Clarification files, editor invocation, transcript updates, and input hashes.
- Common operator guidance, complete local additions, and safe durable replacement.
- Frozen provider registration plus adapter execution and access-mode
  enforcement.
- Git snapshots, content fingerprints, read-only guards, remote/identity guards,
  constrained local-commit verification, and verified polishing staging
  handoffs.
- Runner-trusted exact-vector validation outside agent turns, with bounded
  results and repository mutation guards.
- Static pipeline registration.

The root is one application, so these modules are not separate workspace
packages. Extract one only after it gains an independent consumer, release
lifecycle, or dependency boundary.

Each JavaScript source directory exposes outward-facing dependencies through
its `index.js`. Imports between modules in the same directory remain direct to
keep ownership visible and avoid barrel cycles. The source-boundary regression
checks those imports and the root-to-pipeline-to-shared-package dependency
direction from source and workspace manifests.

## Runner Orchestration

The runner capability lives under `src/runner/` behind its public `index.js`.
Private modules keep input normalization, role adapters and source-session
setup, pipeline migration, and run and resume orchestration distinct and
acyclic. Root consumers use the index; orchestration composes the other root
capabilities without exposing their private modules or moving workflow policy
out of pipeline descriptors.

## Native Platform

The root `src/platform/index.js` is the one native-platform boundary. The
standard-library-only `src/platform/host.js` selector is the only place that
chooses an adapter: `win32` selects the private `src/platform/windows/index.js`
and every other host selects the private `src/platform/linux/index.js`. Both
adapters expose the same names, and the index statically imports both and
re-exports the selected one. It exposes three groups:
process facts, owned processes and trusted-command isolation. Each adapter owns
its process-groups flag, which is false on Windows and true on every other host.
The Linux adapter's start assertion is a no-op. Its existing per-launch guards
still apply, and its identity, namespace and child readers return `null` off
Linux.

The Windows adapter owns every unsupported Windows outcome and never imports
Linux modules. Its `assertOwnedLaunchAvailable` throws the distinct
`ERR_OWNED_LAUNCH_UNAVAILABLE` code with a `launcher-setup` diagnostic, so
projections can recognize a start refusal without reading its message.
Runner `create`, Runner `run`, and MCP `run_start` use the selected assertion
in their start gates. Each gate calls the native assertion first and awaits its
optional `launchCapabilityCheck` afterward. The hook can only add a refusal.
See the [Runner lifecycle](run-lifecycle.md#run-lifecycle) and
[MCP dispatch ordering](mcp/dispatch.md#durable-actions-and-start-recovery).

Windows owned launch, execution, launcher checks and scratch retirement refuse
with `ERR_EXECUTION_PROCESS_UNVERIFIABLE` and `launcher-setup` without touching any
caller-supplied launcher, spawner, process callback, probe or operation.
Capacity and session inspection are unavailable (`null`), scratch binding
resolves `null` before preparation, isolation launcher checks fail with the
closed `unavailable` reason, and process groups are unavailable. Windows never
registers or signals an owned process: termination reconciles only an absent or
previous-boot owner, and refuses a dead owner at `recovery-inspection` and any
other owner at `recovery-identity`.

Windows liveness validates the positive signed 32-bit PID before calling
`process.kill(pid, 0)`. `true` means only that the observation did not
establish absence. Success observed an active process, and `EACCES` or `EPERM`
means the PID refused access. Neither proves identity. Only `ESRCH` establishes
absence, including on a later recheck. Windows identity, namespace and children
are unverifiable (`null`). The state owner check classifies a non-absent process
as `unverifiable`. If the record has a prior identity, the check probes again
after the unavailable identity read and classifies the owner as `dead` if that
probe observes `ESRCH`.

Importing the index has no side effects, and every consumer shares its single
active-process registry. `runtime/bootstrap.js` and `runtime/admission.js`
stay standard-library-only and keep their own checks outside it. Outside
`src/runtime/`, startup selection imports only the standard-library-only
`platform/process-facts/index.js` facade (which selects the Linux or Windows
process facts through `platform/host.js`) and
`state/runtime-selection/index.js`; the latter owns runtime projection
validation and namespaced owner classification for both state admission and
bootstrap, with caller-supplied observations and error vocabulary.
