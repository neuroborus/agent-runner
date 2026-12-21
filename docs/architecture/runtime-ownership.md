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
re-exports the selected one. It exposes process facts, owned processes,
trusted-command isolation, [detached controllers](#detached-controller-transport),
Git observation probes, and filesystem mechanics for
[Workspace inspection](workspace-inspection.md).
Provider executable resolution uses the same facade. See
[Native Codex resolution and issued bindings](windows-provider-launch.md#native-codex-resolution-and-issued-bindings).
Each adapter owns its process-groups flag, which is false on Windows and true
on every other host.
The Linux adapter's start assertion is a no-op. Its existing per-launch guards
still apply, and its identity, namespace and child readers return `null` off
Linux.

The Linux Git probes supply native path resolution and metadata, canonical-name
checks, no-follow regular-file and directory handles, buffered reads and
streaming digests, raw link bytes, and descriptor-relative probe paths and
listings. They also identify the native null device and supply the object-denial
location for legacy sparse-index queries. The [Git capability](git-inspection.md)
owns the queries, proof limits, retained observations, rechecks and fingerprint
serialization. Windows refuses the Linux-style probe surface.
[Windows Git observation](git-inspection.md#windows-repository-routing) uses
the held `workspaceInspection` session and the adapter's
[sealed query capability](windows-sealed-queries.md) for
pack-only HEAD.

The Windows adapter owns every unsupported Windows outcome and never imports
Linux modules. Its `assertOwnedLaunchAvailable` throws the distinct
`ERR_OWNED_LAUNCH_UNAVAILABLE` code with a `launcher-setup` diagnostic, so
projections can recognize a start refusal without reading its message.
Runner `create`, Runner `run`, and MCP `run_start` use the selected assertion
in their start gates. Each gate calls the native assertion first and awaits its
optional `launchCapabilityCheck` afterward. The hook can only add a refusal.
See the [Runner lifecycle](run-lifecycle.md#run-lifecycle) and
[MCP dispatch ordering](mcp/dispatch.md#durable-actions-and-start-recovery).

Windows `executeOwnedProcess` supports ordinary buffered execution through the
suspended Job and directional payload pipes, with absolute executable and working
directory paths. Release requires acknowledged registration, and clearing custody
requires verified retirement. The private adapter supports
[bound Codex launches](windows-provider-launch.md#bound-provider-launch-modes-and-dispositions).
Native provider sandbox configuration and enforcement belong to the provider.
Launcher checks and scratch retirement refuse with
`ERR_EXECUTION_PROCESS_UNVERIFIABLE` at `launcher-setup`. The Linux-style capacity and
session inspection return `null`, scratch binding resolves `null` before
preparation, and isolation launcher checks fail with the closed `unavailable`
reason. The product admission gate and detached dispatch refusal stay in place
pending workspace and Git confinement, trusted validation and provider
isolation. The private [filesystem anchor host](windows-platform.md#windows-filesystem-anchors)
supports Workspace observation. Windows workflow admission, activation, detached
dispatch, writable roles, commit, trusted validation and Claude stay closed. The
[Windows Platform Adapter](windows-platform.md) owns the Windows adapter's
process identity, Job Object launcher, owned-process lifecycle, detached
transport mechanics and filesystem anchors.

Workspace imports the selected inspection operations through the Platform
index. The Linux adapter owns descriptor paths, flags, raw names and pinned
reads used by inspection, capture and synchronous route replay. Workspace owns
confinement, control policy, snapshot evidence and publication. The Windows
adapter exposes drive-rooted path validation and an owned NTFS anchor session
through the same Platform index. Workspace uses the session for asynchronous
inspection, control replay, exclusion keys, file-isolation metadata and
bounded text reads, scope-bound snapshots and declared-input captures.
Platform owns digest streaming, file reread attribution and verified
retirement. Synchronous route replay and publication remain unavailable on
Windows before I/O. Product and detached admission stay closed
pending separate Git, durable state, runtime, trusted-operation, live Codex
and Claude, and CI acceptance.

Windows liveness validates the positive signed 32-bit PID before calling
`process.kill(pid, 0)`. `true` means only that the observation did not
establish absence. Success observed an active process, and `EACCES` or `EPERM`
means the PID refused access. Neither proves identity. Only `ESRCH` establishes
absence, including on a later recheck. Windows namespace and children are
unverifiable (`null`); Windows has no supported PID-namespace evidence, so no
`pid:[…]` value is invented. The runtime selection contract accepts the
Windows owner form (`namespace: null` with format-1 boot evidence). Runtime
store transactions accept it only on managed private storage; the POSIX
fallback refuses it at owner resolution.

Importing the index has no side effects, and every consumer shares its single
active-process registry. `runtime/bootstrap.js` and `runtime/admission.js`
stay standard-library-only and keep their own checks outside it. Startup
selection uses `state/location/index.js` and `state/runtime-selection/index.js`
for the state-owned location, reservation and selection contracts, along with
the standard-library `platform/process-facts/index.js` facade.
The facade selects the Linux or Windows process facts through
`platform/host.js` and also exports the host's pure
`compareBootEvidence` (`same`, `previous` or `unknown`) and, on every host, the
pure Windows owner wire predicate `isWindowsProcessIdentity`. The wire shape
has no build allowlist, while Windows comparison returns `unknown` outside the
observation allowlist; Linux comparison never proves a format-1 ID. The
selection module owns runtime projection validation and owner
classification for both state admission and bootstrap, with caller-supplied
observations and error vocabulary.

The standard-library-only `platform/runtime-package/index.js` facade is
side-effect-free like the process-facts facade. Through `platform/host.js` it
selects four Windows operations through `windows/runtime-package/index.js`,
each `null` elsewhere. `runtime/package.js` lazily loads
`captureRuntimePackage` for [installed package inspection](windows-runtime-package.md)
and owns its public refusal mapping. `runtime/selection.js` lazily loads
`observeRuntimeProjection` for
[read-only startup state observation](windows-runtime-startup.md#held-runtime-projection).
`inspectStoredPayload` exposes
[read-only sealed payload inspection](windows-runtime-startup.md#stored-payload-inspection).
`publishRuntimePayload` exposes
[durable sealed payload publication](windows-runtime-startup.md#durable-publication).
The installed bootstrap loads the runtime-package facade and uses its available
operations. The facade uses `platform/host.js` to decide whether to load the
Windows package graph. Bootstrap validates captured bytes through the shared
runtime contract, and the facade keeps held native sessions private to the
Windows adapter.

The standard-library-only `platform/runtime-location/index.js` facade is also
side-effect-free and shared with bootstrap. Each synchronous call selects the
host through `platform/host.js` and accepts injected Node platform and
environment values. The native conventions live in
`windows/runtime-location/index.js` and refuse control and line-separator
characters in the input roots.

- Runtime startup validates `LOCALAPPDATA` as a canonical drive-rooted base
  and returns `native` with `{ path, base }` in `location`. On other platforms,
  `portable` leaves the location mapping to `runtime/contract.js`.
- User settings resolve roaming `APPDATA` after rejecting nonabsolute paths
  and one-character input roots. The adapter joins the configuration suffix
  without a path length cap.
- Issue storage resolves local `LOCALAPPDATA` with the issue capability's
  length bound. The adapter checks type, length, characters and absoluteness
  before resolution and requires at least three characters in the resolved
  root. It runs the same checks again on the joined issue path.

For user settings and issue storage, `native` carries `path`, and `portable`
carries the original Node platform value for the caller's portable mapping.
All three calls return `unavailable` for a refused native location. Each
caller owns its refusal vocabulary. Configuration and issues own their
suffixes and persistence rules. The two location modules keep the same
bootstrap dependency closure.

### Detached controller transport

Each adapter owns the process transport of a
[detached continuation](mcp/dispatch.md#ownership-and-stop-reconciliation):
the spawn, the private IPC framing and process-handle cleanup.
`launchDetachedProcess(command, args, options)` starts a detached Node child
with ignored standard streams. It drops the caller's `removed` names from the
inherited environment before applying the caller's `bindings`. A successful
launch returns `pid`, `deliver(dispatch, callback)` and `release(terminate)`.
`ipc` adds the private admission channel, a `dispatch-listening` message
reaches `onListening`, and `deliver` sends the one dispatch. `release` removes
any IPC message listener, kills the child only when asked and unreferences it.
In the child, `receiveDetachedDispatch(timeoutMs)` returns `null` without a
connected channel. Otherwise it announces listening, resolves with the first
dispatch message and rejects on disconnect, an unexpected message, a failed
send or timeout. It closes the channel before settling.

MCP orchestration keeps runtime pinning, the compatibility, stop-checkpoint and
dispatch-marker bindings, dispatch validation, the owned-launch refusal, the
ten-second bound, admission ordering and durable owner registration. Both
adapters carry the Node IPC transport without importing each other. The
Windows adapter's transport mechanics are in
[Windows detached controller transport](windows-platform.md#windows-detached-controller-transport).

### Windows process identity

Read [Windows process identity](windows-platform.md#windows-process-identity).

### Windows Job Object launcher

Read [Windows Job Object launcher](windows-platform.md#windows-job-object-launcher).

### Windows owned-process lifecycle

Read [Windows owned-process lifecycle](windows-platform.md#windows-owned-process-lifecycle).

### Windows filesystem anchors

Read [Windows filesystem anchors](windows-platform.md#windows-filesystem-anchors).

### Windows runtime startup

Read [Windows runtime startup](windows-runtime-startup.md) for the held
read-only private state observation prepared for Windows startup.
