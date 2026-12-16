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
re-exports the selected one. It exposes four groups: process facts, owned
processes, trusted-command isolation and
[detached controllers](#detached-controller-transport). Each adapter owns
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

Windows `executeOwnedProcess`, launcher checks and scratch retirement refuse
with `ERR_EXECUTION_PROCESS_UNVERIFIABLE` at `launcher-setup`. Capacity and
session inspection return `null`, scratch binding resolves `null` before
preparation, and isolation launcher checks fail with the closed `unavailable`
reason. The product admission gate and detached dispatch refusal stay in place
pending workspace and Git confinement, trusted validation and provider
isolation. The private [filesystem anchor host](#windows-filesystem-anchors)
has no product consumer and opens neither gate.

Windows liveness validates the positive signed 32-bit PID before calling
`process.kill(pid, 0)`. `true` means only that the observation did not
establish absence. Success observed an active process, and `EACCES` or `EPERM`
means the PID refused access. Neither proves identity. Only `ESRCH` establishes
absence, including on a later recheck. Windows namespace and children are
unverifiable (`null`); Windows has no supported PID-namespace evidence, so no
`pid:[…]` value is invented and namespaced admission stays fail-closed.

Importing the index has no side effects, and every consumer shares its single
active-process registry. `runtime/bootstrap.js` and `runtime/admission.js`
stay standard-library-only and keep their own checks outside it. Outside
`src/runtime/`, startup selection imports only the standard-library-only
`platform/process-facts/index.js` facade (which selects the Linux or Windows
process facts through `platform/host.js`) and
`state/runtime-selection/index.js`; the latter owns runtime projection
validation and namespaced owner classification for both state admission and
bootstrap, with caller-supplied observations and error vocabulary.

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
adapters carry the Node IPC transport without importing each other. The Windows
controller is a plain detached spawn that never passes through the
[Job Object launcher](#windows-job-object-launcher), so it stays outside every
kill-on-close payload Job. Because a Windows child reads its environment
case-insensitively, the Windows adapter drops every inherited name that matches
a `removed` name in any letter case, for launches with and without `ipc`. It
carries `ipc` only on Windows x64 and refuses it elsewhere with
`ERR_OWNED_LAUNCH_UNAVAILABLE` at `launcher-setup` before spawning. Production
Windows dispatch still refuses at both ends, as described in
[MCP dispatch](mcp/dispatch.md#ownership-and-stop-reconciliation). The
operator proves the Windows transport through
[Windows detached controller acceptance](../testing/native-acceptance.md#windows-detached-controller-acceptance).

### Windows process identity

`readProcessIdentity(pid)` returns `null` without spawning unless Node reports
Windows and an x64 executable and liveness accepts the PID. It starts the inbox
PowerShell host, bound as described for the [Job Object launcher](#windows-job-object-launcher),
with a fixed script through `-EncodedCommand`, ignores stderr and sends the PID
as one stdin line. The script refuses any language mode other than
`FullLanguage`, opens the PID with `PROCESS_QUERY_LIMITED_INFORMATION`, reads
`GetProcessTimes` on that same handle, closes it, reads the boot evidence and
writes exactly one frame: `identity` with `build`, `bootSequence` and a decimal
`creationTime`, or `unavailable` with stage `host`, `open`, `times` or `boot`
and the Win32 error. `unavailable` returns `null`, so neither an access denial
nor a missing PID proves identity.

Boot evidence has format 1. The shared `Get-BootSequence` fragment reads
`KUSER_SHARED_DATA` at the fixed user-mode address `0x7FFE0000`. It reads the
low 16 bits of `NtBuildNumber` at `0x260` and `NtMajorVersion` at `0x26C`
before reading `BootId` at `0x2C4`. Before accessing the shared page, the
64-bit PowerShell host requires a successful `IsWow64Process2` call on itself
with native machine AMD64 and process machine UNKNOWN, the API's
non-emulated result. A failed query or another machine pair makes boot
evidence unavailable. The reader also requires OS major version 10, an
allowlisted OS build and a nonzero `BootId`. The allowlist contains only build
26300 and expands only with new native evidence. The field mapping follows the
[WDK `KUSER_SHARED_DATA` layout](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-kuser_shared_data).

On the operator's Windows x64 host, `Win32_OperatingSystem.BuildNumber` and
`Environment.OSVersion.Version.Build` both reported 26300. Inbox PowerShell
reported product version 5.1.26100.10248. The shared page exposed build 26300,
major version 10 and a nonzero word at the WDK `BootId` offset. The registry
BootId differed and supplies no corroboration. Native acceptance of the
reviewed reader is operator-owned and pending. A passing native identity case
establishes repeatable readings for a live child and distinct creation values
for two processes within one boot. Host behavior across a restart remains
unverified.

The WDK defines `BootId` as a sequence incremented on boot. Within the
supported scope, different builds or sequences in two accepted same-host
observations establish different kernel lifetimes. Equal boot evidence still
requires matching creation time to identify the process generation. The reader
uses only the shared data fields and the process creation FILETIME for identity.

`windowsProcessIdentity` maps the evidence to the shared shape. `bootId` is
`00000001-`, the build as 4 lowercase hex digits, `-0000-0000-` and the
sequence as 12 lowercase hex digits. It satisfies the state and Claude storage
UUID checks, its first group marks format 1, and its zero version nibble never
matches a random v4 Linux `boot_id`. `startTicks` is the nonzero unsigned
64-bit creation FILETIME as a decimal string. `parseWindowsBootId` accepts only
format-1 values whose build is allowlisted.

The reader captures at most 1 KiB of stdout, checked on raw bytes before any
decoding. Overflow, a spawn failure, a missing or extra frame, a BOM, duplicate
or unknown keys, a nonzero exit or the 4 s bound kill the reader host when it is
still running and throw `ERR_WINDOWS_PROCESS_FACTS` with a fixed message and a
closed `reason` (`spawn`, `overflow`, `timeout`, `exit` or `frame`), never host
output. One monotonic deadline covers host binding, startup, and frame
collection. Synchronous binding or spawn may delay returning a timeout, but
late observations are rejected and a started reader is sent a kill before the
timeout is returned. The 4 s budget leaves time for two identity reads in the
10 s MCP handshake. Only a successful read of `process.pid` is memoized, as a
promise, for the life of the process: a process never spans kernel lifetimes, so it is
the current boot evidence wherever the Runner's own identity is needed.

With exact identity, state registration rereads and `inspectProcessOwner` work
on Windows: a non-absent owner with a matching generation is `live`, a
different one `replaced`, and an unavailable read is `unverifiable` unless the
liveness recheck observes `ESRCH`.

### Windows Job Object launcher

`src/platform/windows/job-launch.js` supplies suspended custody and verified
Job Object retirement to the Windows adapter's owned-process entry points.
The release payload ships it, `job-host.js` and `owned-process.js` through the
existing `src/**/*.js` allowlist. The primitive refuses off Windows x64 with
`ERR_EXECUTION_PROCESS_UNVERIFIABLE` at `launcher-setup` before filesystem
access or spawn. The adapter owns registration and recovery.

Node can create a process only from a pathname, so Windows cannot bind a staged
checked-in executable the way Linux executes verified bytes. Nothing is staged.
The launcher resolves the Windows directory through the kernel
`\\?\GLOBALROOT\SystemRoot` link and ignores the environment. It requires the
inbox `System32\WindowsPowerShell\v1.0\powershell.exe` to be a regular file
whose real path is unchanged, then starts it without a shell and with only
`SystemRoot` set. The fixed bootstrap arrives through `-EncodedCommand`. The
host script arrives over stdin and never touches disk. Its kernel32 stubs are
`PinvokeImpl` methods of a run-only dynamic assembly with `DllImport`
attributes (`SetLastError`, Unicode, exact spelling, preserved signatures). One
wrapper reads the last Win32 error right after each call, and the script asserts
the documented x64 structure sizes. The host binding, the strict duplicate-key
frame parser, the generic stdin-script bootstrap and the per-library stub
prelude live in the standard-library `process-facts/powershell.js`, shared
with the identity reader. The prelude emits one stub type per allowlisted
library (`kernel32`, `ntdll`) in one dynamic module, binds each to its own DLL
and refuses a name repeated in any letter case.

The bootstrap's first statement refuses any language mode other than
`FullLanguage` with a sole `refused` frame at stage `host` with reason
`language-mode`. Every later error
exits with status 2. The host writes and flushes `ready`, but the .NET
Framework console stream can hide broken-pipe errors, so a returned write is
not proof of delivery. The host creates no job or process until the parent
confirms a received `ready` frame with a `ready` line on stdin. A `stop` or EOF
instead refuses before job creation. The host then creates an anonymous,
non-inheritable job with a private completion port, and sets and reads back exactly kill-on-close and
die-on-unhandled-exception without breakaway. An ignored launch creates the
target suspended through a one-entry `PROC_THREAD_ATTRIBUTE_JOB_LIST`, with no
inherited or standard handles. Custody requires job membership, an ID list of
exactly the primary PID, one total and one active process, and a
non-inheritable job handle. A failure before any process exists is a
`refused` frame at `job`, `limits` or `create`, or at `streams` for a stream
launch. Setup keeps one stdin read outstanding. A `stop` or EOF seen before
job or target creation refuses with reason `stop`, which the parent accepts
only after sending `stop`. One seen after creation retires the
target as a `failed` custody frame. Only the host holds the job handle, so its
death terminates every member, but that path earns no cleanup credit.

A stream launch (`streams: true`) carries payload bytes over three named
pipes that are separate from the host's stdio. The host is still spawned with
`["pipe", "pipe", "ignore"]`, so its stdin and stdout remain the control
channel only. Payload pipes never count toward host `close` and never enter
retirement classification, which still needs host close, complete control
stdout and a valid receipt. The request adds `{ stdin, stdout, stderr,
clientPid }`, with names `\\.\pipe\agent-runner-<nonce>-<role>` that share one
128-bit nonce. Before `ready`, the host creates one first instance per name
with a fixed direction: stdin's server end only reads, and the stdout and
stderr server ends only write. Each is byte-type, waiting, rejects remote
clients and requests advisory 64 KiB buffers. The host does not compare the
actual buffer sizes. Before writing any frame, the host uses `GetNamedPipeInfo`
only on the inbound stdin server end, which has `GENERIC_READ`. It must report
the server-end bit set, the message-type bit clear and one maximum instance;
other flag bits are ignored. The outbound ends have only
`GENERIC_WRITE`, which lacks the `FILE_READ_ATTRIBUTES` access that
`GetNamedPipeInfo` needs on write-only handles. Successful creation with the
fixed byte-type and `PIPE_ACCESS_OUTBOUND` arguments establishes their type and
direction, and `GetFileType` must report each as a pipe. No handle gains access,
and no instance is duplex. A failure exits without output, which the parent
reports as `host-start`. The parent connects a write-only stdin client and
read-only output clients, and writes its confirmation only when retirement
has not started and all three sockets are live. Until then it accepts only the
`stop` refusal at stage `job`; any other frame, including `custody`, rejects at
`parent-invalid-frame`. After the confirmation, and before any job exists, the
host requires `GetNamedPipeClientProcessId` of each single-instance pipe to
equal `clientPid`. A failure or mismatch refuses at stage `streams` with no
target. Creation adds a `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` with exactly the
three server ends, sets them as standard handles and inherits only them, so
the job handle and control pipes are never inherited. The host closes its
copies as soon as `CreateProcessW` returns, so payload EOF depends only on job
members. Custody hands the three sockets to the caller as the handle's frozen
`streams`, which is `null` for an ignored launch. It requires all three to be
live. The launcher never reads or writes them. Before that handoff, a
connection failure, an error, a close or a socket that is not live at custody
rejects the launch through one path. It destroys every socket and starts
retirement. A fulfilled drain then rejects with `ERR_WINDOWS_JOB_SETUP` at
stage `streams` and carries the receipt as `retirement`. A rejected drain
keeps its classified outcome with the host's stage, error and any receipt. That
includes a setup refusal at `job`, `limits`, `create` or `streams`, a
stage-`custody` failure with its verified receipt, and unproven retirement. A
custody frame that arrives after the loss only validates that receipt. Every
other rejection before the handoff also destroys the sockets first.

Custody also proves the target's identity while it is still suspended. The
host composes the shared boot-evidence fragment and reads the primary's
creation time once, through the primary handle it retains. The `custody` frame
adds that value as an unsigned 64-bit decimal `creationTime`, plus `build` and
`bootSequence`. The launcher requires all three and builds the custody
`identity` with `windowsProcessIdentity`, so it has the same `{ bootId,
startTicks }` shape as a separate [identity read](#windows-process-identity).
A missing, zero, non-decimal, overflowing or non-allowlisted value rejects at
`parent-invalid-frame` before any release. When the host cannot read the
creation time or the boot evidence, it never releases the target and retires
it through the custody path. The outcome is a `failed` custody frame with the
verified receipt, or `unsettled` at stage `custody` with `resume:
"not-attempted"`.

Retained process handles are the only membership evidence. The table holds at
most 64 members per launch, deduplicated by creation time within the launch.
It retains a listed PID only when `IsProcessInJob` confirms its opened handle,
and counts a failed open or check, or a handle outside the job, as unverified.
Sticky `truncated` and `capped` flags and a saturating `unverified` count report
incomplete evidence, which never blocks job termination. Unreadable images and
images over 2,048 encoded bytes are omitted, which keeps a full frame under
160 KiB of the 256 KiB line limit. Settlement marks members that exited before
any termination request and aborts a never-resumed primary through its original
handle. It asks the job to terminate at most once, then polls accounting and
every retained handle until a 5 s deadline, using the completion port only to
wake early. That deadline is checked before each termination request and before
any retirement evidence is accepted. Retirement is proven only when no process
is active and every retained handle, including the primary, is signaled.
`resume` reports
`not-attempted`, `resumed` (a previous suspend count of 1) or `uncertain`.

The terminal frames are `refused`, `failed` with a proven retirement, `settled`
and `unsettled` (exit status 1). The launcher allows one pending `release` or
`inspect` and at most one `release`. It bounds launch at 15 s and each command
at 10 s. `stop()` and `close()` share one memoized retirement. It sends `stop`
unless a terminal frame arrived, starts at once on a stdout error or on a
stdout end without a terminal frame, keeps draining after a failed write, and
kills the host only when 10 s pass without `close`. Classification happens only
on `close`, after complete stdout. Two refusal sequences are valid: the sole
bootstrap frame, or `ready` followed by a setup refusal before `custody`. Each
rejects with `ERR_WINDOWS_JOB_SETUP`. An empty, error-free drain is
`host-start` with an unattributed cause; it proves that no target was created.
Invalid output before `ready` rejects at `parent-invalid-frame` without that
claim. Every frame rejects a UTF-8 BOM and duplicate object keys before the
parent acts on it. Receipts need unique IDs, member 0 at the custody PID,
stable earlier IDs, no active process and uint32 exit codes. Membership
reports and receipts preserve sticky uncertainty flags and a nondecreasing
unverified count. A capped frame must include all 64 retained members.
Retirement accounting covers all proven members, with
member 0 exempt before custody because it may have been outside the job.
`resume` must match the command history. A mismatch rejects at
`parent-invalid-frame`, and a membership or accounting violation rejects
at `parent-missing-descendant-proof`. PID absence, snapshots and unsuccessful
probes never establish cleanup.

After `released`, the host keeps one stdin read outstanding and, between
checks of it, waits up to 100 ms on the retained primary handle. A command may
therefore already be in flight when the host acts on the wait result. A
signaled primary yields one non-terminal `{"type":"exited"}` frame, after which
the host blocks on commands and answers any in-flight command as usual. A
failed wait retires the job at stage `wait` and never answers an in-flight
command: the outcome is `failed` at stage `wait` with the receipt, or
`unsettled` at stage `wait`. The launcher accepts `exited` only as the exact
single-key frame, after `released`, at most once and before any terminal
frame, including after `stop` was sent. It resolves the handle's `exited`
promise and leaves a pending inspection waiting for its `members` reply. A
later retirement receipt must mark the primary as already exited. The launcher
accepts a stage-`wait` frame only after `released` and before `exited`, with no
command pending or with `inspect` pending, expects `resume: "resumed"` and
classifies it like any other `failed` or `unsettled` frame:
`ERR_WINDOWS_JOB_SETUP` with the receipt,
or `ERR_EXECUTION_PROCESS_UNVERIFIABLE`. A pending inspection rejects with
that same error. Any other `exited` or stage-`wait` frame, including one while
`release` is pending, rejects at `parent-invalid-frame`.

The custody handle also exposes `settled`, which follows the memoized
retirement without ever starting it. It resolves with the receipt or rejects
with the classified error, whatever started retirement: `stop()`, a terminal
frame, host close, a stdout error or end, or an invalid frame. A host that
dies after release therefore always settles its owner. Like the retirement,
`settled` carries an internal rejection observer, so callers that only use
`stop()` or `close()` see no unhandled rejection. Two read-only getters expose
the release gate synchronously. `retiring` is true from the moment retirement
starts, before the host closes. `releaseSent` becomes true just before the
first release write attempt and is never cleared. A refusal before that
attempt leaves it false, while a later refusal, including `already-released`,
or a lost acknowledgement leaves it true, so a host that may have received the
command is never reported as a non-start. Operator acceptance is the
[Windows process identity and Job Object launcher acceptance](../testing/native-acceptance.md#windows-process-identity-and-job-object-launcher-acceptance).

### Windows owned-process lifecycle

`spawnOwnedProcess` requires a callable `onProcess` and ordinary ownership if
a mode is supplied. Standard streams accept `"ignore"`, `"pipe"` or an array
of exactly three identical entries of either value. Only those options, `cwd`,
`env` and `signal` are accepted. Invalid options and hosts outside Windows x64
refuse synchronously with `ERR_EXECUTION_PROCESS_UNVERIFIABLE` at
`launcher-setup`. After option validation and before the host check, a
pre-aborted signal throws its original reason.
The launcher receives `cwd` and `env`, defaulting to the current process values.
Piped launches add `streams: true`. Ignored launches omit the field and expose
null `stdin`, `stdout` and `stderr` entries.

Piped launches expose a writable `stdin` and readable `stdout` and `stderr`
immediately, also available in `stdio`. The child exposes `kill()`, the
`ownedCompletion` promise and read-only evidence getters. At custody the
wrappers attach to the confirmed payload sockets before registration. Stdin
buffers writes and retains a pending `end()` until attach. Destruction before
attach gives the payload EOF when custody arrives. Stdin breaks on a write or
finish callback failure, a transport error or premature close, or a socket
already failed at attach. That path settles any held callbacks once and
destroys the wrapper without emitting a transport error on it. Stdin is
intentionally closed after a successful
socket finish or caller destruction. A pending `end()` still admits failure.
The adapter also breaks stdin on the primary's reported exit and on launcher
settlement.

Each output pauses its socket when the wrapper applies backpressure and
resumes it when the caller reads. Transport EOF and delivery are separate.
Socket EOF takes precedence over a later error or close, including at attach.
Delivery finishes at the wrapper's `end` or when the caller destroys it,
including destruction after EOF with unread bytes. A socket error or close
before EOF and before relinquishment makes delivery incomplete. The wrapper
closes without `end` and records the cause immediately. Adapter abandonment
destroys the remaining wrappers and sockets without counting as relinquishment.

Before custody, launch rejection preserves the original error and creates no
registration. A validated failed-setup receipt sets `ownedRetirement`. A request
type error or a launcher-setup refusal without a receipt proves that no target
was created. Other launch failures set `ownedContainmentRetained` because
retirement is unproven. Cancellation before custody closes the release gate
immediately. If custody arrives, the adapter stops the job without registering it.

The adapter registers the suspended PID with its frozen identity as both
process identity and launch cutoff. Namespace, ancestry and control-group
evidence are null. State rereads the identity before publishing the owner.
The callback's synchronous `canRelease()` checks cancellation, the
launcher's retiring state, and the payload sockets' current state. The adapter
repeats this check immediately before writing release, so a failed socket closes
the gate even if its event has yet to fire. An unexpected transport failure
while release remains eligible records its cause and starts retirement.
A callback that resolves has acknowledged registration, including a result of
`false`. A refused or rejected registration, an abort, a kill request or a
reported natural exit initiates job retirement. Cancellation during registration
stops the job immediately and still awaits the callback. Stdin failures after
retirement starts or release is sent stay local to the wrapper. An incomplete
output can still fail delivery.

Release requires acknowledgement, a result other than `false`, and an open
release gate. `ownedPayloadRequested` records the launcher's sticky submission
evidence, including a write whose acknowledgement is lost. A release command
failure can coexist with a retirement receipt. The passive `settled` promise
determines the launcher outcome and proves retirement without a PID probe.
A proven receipt is recorded before clearing an acknowledged registration
exactly once. Unproven retirement keeps containment evidence and the durable
owner. The child's evidence properties are read-only.

Completion first preserves a registration error, then a durable-clear error.
For pre-custody cancellation with proven retirement it next rejects with the
original abort reason, or with `ERR_EXECUTION_PROCESS_UNVERIFIABLE` at
`parent-missing-supervision` for `kill()`. Any remaining launcher settlement
error is preserved, including a failed wait with a receipt and exit code 0.
Those failures abandon the wrappers. A transport failure that closed the
release gate or an incomplete output rejects `ownedCompletion` with
`ERR_WINDOWS_PAYLOAD_STREAM` and the underlying cause after the durable clear.
Otherwise completion waits for both output deliveries before returning the
receipt and a close outcome. The exit code comes from the primary only if it
exited before the stop. Other closes have an unattributed outcome with null
exit code and signal. `descendantsStopped` is
false only with complete membership, equal total and listed member counts,
and evidence that every non-primary member exited before the stop. Complete
membership requires no truncation, cap or unverified members. The total is
lifetime Job accounting, which also counts failed association attempts, so a
total above the listed members is incomplete membership evidence, not an
identified surviving child.

Termination first inspects the durable owner. Absence reconciles and a
different PID refuses at `recovery-identity`. The process-local registry binds
active entries to host, PID, boot ID and creation time. An exact match retires
the handle and awaits the retirement and durable-clear boundary. The handle's
private receipt or classified settlement error decides recovery. The registry
entry and abort listener leave at that boundary, so output delivery can stay
pending without delaying retirement, the clear or recovery. Proven receipts
survive an unconfirmed clear, including registration rejection that might have
published the owner. The adapter keeps the newest 64 such receipts for
repeatable reconciliation during the Runner's lifetime. Successful clears and
unproven retirements add no retained receipts.

A registry miss causes exactly one reread. Absence can reconcile a concurrent
clear. A different PID refuses at `recovery-identity`. A previous-boot claim
reconciles only on the same host when both the recorded boot ID and the
memoized current identity of the Runner satisfy `parseWindowsBootId` and differ
in build or boot sequence. Any other previous-boot claim refuses at
`recovery-identity`, even for a dead PID. A remaining dead owner refuses at
`recovery-inspection`, and all other owners refuse at `recovery-identity`.
A restart loses the registry, so an uncleared same-boot owner follows those cold
rules. The adapter never signals a Windows PID directly.

The operator verifies this lifecycle after the reviewed commit using the
[Windows owned-process acceptance](../testing/native-acceptance.md#windows-owned-process-acceptance).

### Windows filesystem anchors

`src/platform/windows/filesystem-host.js` is a private host for Windows
filesystem anchors. The adapter index does not export it, and it has no product
consumer. Off Windows x64 it refuses with `ERR_WINDOWS_FILESYSTEM_ANCHOR` and
reason `unavailable` before binding or spawn. Otherwise it binds inbox Windows
PowerShell like the [Job Object launcher](#windows-job-object-launcher), passes
the shared bootstrap through `-EncodedCommand` and sends the host script over
stdin. The script's prelude holds only the `IsWow64Process2` and `CloseHandle`
stubs.

The host's first frame is `{"type":"ready","build":…}` or a refusal in the
bootstrap's exact four-field shape
`{"type":"refused","stage":"host","error":0,"reason":…}`. The reason is
`language-mode` from the bootstrap, `architecture` when the process is not
native x64, or `build` when the shared boot evidence is unavailable or
unsupported. The boot evidence requires OS major version 10 and a build in
`SUPPORTED_BOOT_BUILDS`. The session accepts `ready` only with a supported
build. That exact refusal, or a `ready` with an unsupported integer build,
rejects with reason `host`. Any other first frame is `protocol`, and no request
is written before a validated `ready`. If the bootstrap write fails, the first
frame can still classify the exchange within the ready bound. A failed
bootstrap write without a classifiable frame rejects with `host`.

The host reads each request one character at a time from the bootstrap's
strict UTF-8 reader and counts its UTF-8 bytes. It stops at the first LF, or as
soon as the line would exceed 262,144 bytes. A single-pass recursive-descent
parser, not `ConvertFrom-Json`, accepts exactly one flat object: optional
spaces or tabs around tokens, comma-separated `"key":value` members without a
trailing comma, and nothing after the closing brace. Values are strings with
JSON escapes and no raw U+0000–U+001F, arrays of strings, nonnegative integers
without a leading zero, fraction or exponent, and `null`. Keys repeated under
ordinal-ignore-case comparison are refused while parsing. The key set must
equal the operation's exact ordinal set with typed values, and `id` must be
the next integer, starting at 1. Oversize, invalid UTF-8, a CR, EOF inside a
line, any grammar, key, type or sequence violation, or an unknown `type`
makes the host release every handle, write exactly
`{"type":"failed","reason":"protocol"}` and exit with status 2 before any
native dispatch. EOF at a line boundary closes silently. `{id,type:"close"}`
is the only operation so far. It releases every held handle, writes
`{id,type:"closed"}` and exits with status 0. Replies carry closed reasons only.

The session bounds each stdout line at 256 KiB on raw bytes before decoding,
removes one trailing CR and parses it with the strict duplicate-key frame
parser. A BOM, a duplicate or unknown key, or an oversize line is `protocol`.
Requests receive increasing ids and are written at once. Replies settle them in
FIFO order. Each pending request carries its expected reply type, exact reply
keys and allowed refusal reasons. A reply must carry the head's id and either
its expected type or `refused` with one of its reasons. Anything else,
including a `failed` frame, is `protocol`. An allowed refusal rejects only that
request with the refusal as its reason. Ready and each request are bounded,
by default at 10 s; a request's bound starts when it reaches the head of the
queue. `timeouts` can only shorten bounds, for tests. An abort, a timeout, a
protocol violation, a transport error or an unexpected exit initiates host
retirement before rejecting the failing call and every pending call. An abort
rejects with the signal's reason, and the others reject with
`ERR_WINDOWS_FILESYSTEM_ANCHOR` and reason `host`, `protocol` or `timeout`.
The session is then unusable, and later calls reject locally with `closed`
without writing a frame.

`close()` is memoized, so concurrent calls share one promise. Its first call
stops new requests, which reject locally with `closed`. Requests already
queued keep their order and bounds, and `close` is queued after them. Once
`close` reaches the head, the session allows up to 2 s for `closed`, process
exit and stdout drain. At the deadline it terminates any still running host
and allows up to 5 s more for exit and drain. Verified exit without `closed`
can satisfy a close already at the head after stdout drains. If earlier
requests remain pending at exit, they and the queued close reject with
`host`. After `closed`, a protocol or transport failure or abort can still
reject the pending close. Process exit releases every native handle, even
from a blocked host. If the exit stays unverified, `close()` rejects with
`retirement`. If exit is verified but the stream does not close within the
bound, it rejects with `host`. A `close()` after a failure follows that
failure's retirement.
`retired` is one memoized promise that always resolves. It returns
`{ verified: true }` once the host has exited, or `{ verified: false }` once
the retirement deadline elapses. Callers keep an earlier failure, including
an abort reason, as their primary result. Fixture cleanup and later consumers
read `retired` to tell verified retirement from a possibly live host.

Anchor operations, enumeration, content reads, ADS coverage and workspace or
Git wiring are not part of this host yet. Operator acceptance is the
[Windows filesystem anchor acceptance](../testing/native-acceptance.md#windows-filesystem-anchor-acceptance).
