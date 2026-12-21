# Windows Platform Adapter

Read the shared [Native Platform](runtime-ownership.md#native-platform)
contract first. It owns host selection, the public facade,
the common owned-launch gate, the
[detached controller transport](runtime-ownership.md#detached-controller-transport)
contract, Linux behavior and the closed Windows product admission. This
document owns the private Windows adapter's implementation. Use the
[topic map](README.md) for related owners and required reading routes.

## Windows process identity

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

## Windows Job Object launcher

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

A sealed decoy control has an additional precreation gate. After its stream
connections bind to the launcher and the custody journal acknowledges its
generation, the launcher requests one station duplicate from the suspended
LPAC host. The private envelope binds the profile SID and both host
generations. The native hosts check PID, creation FILETIME, boot and build,
account SID, authentication LUID and session on live process handles.
The sender gives the recipient only a non-inheritable handle with
`READ_CONTROL`, `WINSTA_READATTRIBUTES` and `WINSTA_CREATEDESKTOP`.
The control checks handle flags and access, validates the live station,
creates and verifies its separate desktop, then acknowledges the exact
envelope. Only that acknowledgement permits `ready` to confirm payload
creation. Native object names and handle values stay on the private
exchange. The launcher and native host both forbid control release.

Stop, EOF, deadline and acknowledgement loss withhold release. The sender
records successful duplication before sending a reply and retains the
recipient process handle. On a missing reply, the launcher stops the
recipient before joining sender retirement. Settlement requires a signaled
wait on the exact recipient handle even when the control created no payload.
That wait and checked desktop and station closure must fit the five-second
Job settlement budget. A station transfer refusal reports
`query-station-duplicate` and retires the suspended primary with nontransfer
evidence. The status is zero for a recipient verification refusal before
duplication, including when a cancelled recipient has already exited.
A refusal from `DuplicateHandle` carries its Win32 status. The native host
refuses a control release request at `query-control-release` and retires the
never-resumed Job with checked desktop and duplicate closure. Successful decoy control completion also
requires those closure checks and a validated never-resumed,
zero-active-member Job receipt. Missing settlement evidence retains query
custody.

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

## Windows owned-process lifecycle

`executeOwnedProcess` binds the executable and working directory to absolute
drive or supported UNC paths before rendering the command line. It captures the
current directory once when omitted. Bare executables, relative paths and
malformed drive or UNC paths refuse before quoting. The Job request enforces
32,766 UTF-16 code units excluding the terminator against the exact
Windows-quoted command line it submits.

The buffered call uses the ordinary piped lifecycle below. It writes the input
and closes stdin, passes raw stdout chunks to the callback, and counts stdout
and stderr bytes together before decoding either stream. A nonzero close
reports the exact exit code and captured output. Overflow, timeout in
milliseconds, absolute monotonic deadline in nanoseconds, and abort stop the
owned Job. The earlier deadline governs when both are supplied, and abort
preserves the request signal's reason after safe settlement. Registration
acknowledgement gates release. Buffered registration exposes a read-only
`retirement` getter on its admission handle. It is null until verified Job
retirement, then exposes the receipt before the existing `onProcess(null)`
clear, independently of output draining. An uncertain settlement retains custody.

Codex and Claude commit prequeries still request ordinary ownership with their
request signals and 60 and 10 second timeouts respectively. Windows refuses
managed Claude Git metadata's `claude-git-metadata` mode at launcher setup. Bare
`git` with `-C` refuses until provider-specific path binding is available.
Effectful commits and the managed Claude stdin and streamed stdout turn request
`native-sandbox-provider`. Codex `mcp list --json` retains `codex-mcp-discovery`
and `standalone-codex-mcp-discovery`, its 30-second absolute deadline and its
timeout signal combined with any request signal. These isolated modes, workflow
admission, activation and detached dispatch stay closed on Windows.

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

## Windows detached controller transport

The Windows adapter carries the shared
[detached controller transport](runtime-ownership.md#detached-controller-transport)
contract. The Windows controller is a plain detached spawn that never passes
through the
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

## Windows sealed queries

Read the [Windows sealed queries contract](windows-sealed-queries.md).

## Windows filesystem anchors

Git and Workspace open the same held session through the Platform facade.
Git owns the repository routing, configuration, and HEAD interpretation.
Platform owns literal name observations, bounded reads, byte rereads, and
verified retirement. See [Windows repository routing](git-inspection.md#windows-repository-routing)
and the [native Git receipt](../testing/windows-git-acceptance.md).

`src/platform/windows/filesystem-host.js` is a private host for Windows
filesystem anchors. The adapter index does not export it, and its only consumer
is the private anchor client described below. Off Windows x64 it refuses with
`ERR_WINDOWS_FILESYSTEM_ANCHOR` and reason `unavailable` before binding or
spawn. Otherwise it binds inbox Windows PowerShell like the
[Job Object launcher](#windows-job-object-launcher), passes the shared
bootstrap through `-EncodedCommand` and sends the host script over stdin. The
script's prelude holds the kernel32 `IsWow64Process2`, `CloseHandle`,
`GetFileInformationByHandleEx`, `GetFinalPathNameByHandleW`,
`GetVolumeInformationByHandleW`, `ReadFile` and `CompareStringOrdinal` stubs and
the ntdll `NtCreateFile` and `NtQueryDirectoryFile` stubs. Reads, stream
queries, final-path checks and non-stock probe closes call these stubs directly;
only reads and stream queries read the last error. Reads, stream queries and
first final-path attempts reuse buffers allocated after admission. After the
architecture check, the host asserts the documented x64 sizes of
`OBJECT_ATTRIBUTES`, `UNICODE_STRING`, `IO_STATUS_BLOCK`, `FILE_BASIC_INFO`,
`FILE_STANDARD_INFO`, `FILE_ID_INFO` and the 32-byte `OVERLAPPED`. It also
asserts the 88-byte `FileName` offset of `FILE_ID_EXTD_DIR_INFO`, the short name
fields and 114-byte `FileName` offset of `FILE_ID_EXTD_BOTH_DIR_INFORMATION`,
and the 24-byte `StreamName` offset of `FILE_STREAM_INFO`.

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
soon as the bytes before the LF would exceed `REQUEST_LIMIT`, 262,144 bytes.
The script interpolates that one constant from the session module, so the two
limits cannot drift. A single-pass recursive-descent
parser, not `ConvertFrom-Json`, accepts exactly one flat object: optional
spaces or tabs around tokens, comma-separated `"key":value` members without a
trailing comma, and nothing after the closing brace. Values are strings with
JSON escapes and no raw U+0000–U+001F, arrays of strings, nonnegative integers
without a leading zero, fraction or exponent, and `null`. Keys repeated under
ordinal-ignore-case comparison are refused while parsing. The key set must
equal one of the operation's exact ordinal sets, `id` must be the next
integer, starting at 1, and every value must pass the typed value rules of the
anchor operations below. Oversize, invalid UTF-8, a CR, EOF inside a line, any
grammar, key, type, value or sequence violation, or an unknown `type` makes
the host release every handle, write exactly
`{"type":"failed","reason":"protocol"}` and exit with status 2 before any
native dispatch. EOF at a line boundary closes silently. `{id,type:"close"}`
releases every held handle, writes `{id,type:"closed"}` and exits with status
0; it is terminal. Replies carry closed reasons only.

The session bounds each stdout line at 256 KiB on raw bytes before decoding,
removes one trailing CR and parses it with the strict duplicate-key frame
parser. A BOM, a duplicate or unknown key, or an oversize line is `protocol`.
The session is `{ build, accepting, request, requestBound, close, retired }`,
where `requestBound` is the validated request bound. `accepting()` reports
synchronously whether it accepts requests: it is false before ready, after a
failure or abort and from the first `close()` call onward. `request`
serializes each payload once with the next id. If the payload's UTF-8 bytes,
counted before the LF like the host counts them, exceed `REQUEST_LIMIT`, it
rejects locally with `path`. It then consumes no id, writes no frame and
leaves the session usable; only path components and names vary in length.
Otherwise requests receive increasing ids and are written at once. Replies
settle them in FIFO order. Each pending request carries its expected reply
type, exact reply keys, allowed refusal reasons and optional synchronous
decoders for replies and file-specific refusals. A reply must carry the head's id and either its expected
type or `refused` with one of its reasons. Anything else, including a `failed`
frame, is `protocol`. An allowed refusal rejects only that request with the
refusal as its reason. A matching reply resolves with `decode(frame)`, or with
the raw frame without a decoder. A throw from `decode` is the fatal `protocol`
failure: it rejects that request and every queued one and retires the host
before another line is read. The module exports `anchorError`, so the client's
local rejections carry the same code. Ready and each request are bounded,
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

`src/platform/windows/filesystem.js` is the private anchor client. The adapter
index does not export it; its consumers are named below.
`openWindowsFilesystem({ signal, spawn, timeouts, batchVerification })` starts a
host session and returns `openDirectory(path)`, `openFile(path, options)`,
`verify()`, `openedStats(anchor)`, `recheckReads(files)`, `close()` and
`retired`; `close()` and `retired` are the session's own. `openedStats` returns
an anchor's `open` reply observation or throws `TypeError`. `recheckReads`
validates 1–128 distinct read file anchors before any frame (`TypeError`, or
`closed` for a closing anchor or session). Query and state sessions reject it
and `batchVerification: true`, which batches continuations, with `TypeError`. A
directory anchor offers `stat()`, `list()`, `openDirectory(name)`,
`openFile(name, options)`, `metadata(name)` and `close()`. See [file anchor
methods](windows-provider-launch.md#provider-image-binding). File-open options accept
the test-only `testFault` values `share-delete`, `rebound-name`, `verify-bytes`
and `verify-growth`. Only `share-delete` adds `FILE_SHARE_DELETE` to the file
anchor. `rebound-name` redirects only the terminal read name probe to
`<name>.rebound`, with the held path, handle and observation unchanged.

A path is a drive-rooted `X:\…` path with `\` separators, and its drive letter
is sent uppercase. A relative `name` is exactly one component. Every component
passes one grammar, shared by the client's exported pure `assertComponent` and
the host's `Assert-Component` and checked before any request or native call:

- 1–255 UTF-16 units, and not exactly `.` or `..`; interior periods are allowed.
- No `\ / : * ? " < >` or `|`, and no U+0000–U+001F.
- No trailing dot or space.
- The part before the first dot, without trailing spaces, is not a reserved DOS
  device name, compared case-insensitively: `CON`, `PRN`, `AUX`, `NUL`,
  `COM1`–`COM9`, `LPT1`–`LPT9` or a superscript-digit `COM` or `LPT` form.

`\\?\`, `\\.\`, UNC, drive-relative `C:x` and ADS forms are therefore refused
with `path` before any request, as is a path whose request payload would
exceed `REQUEST_LIMIT`.

Every operation except the two `close()` methods first checks its anchor's own
closed or closing state, then `accepting()`, then its arguments, and only then
calls `request`. A call on a closed or closing anchor, or any such call while
the session is closing or closed, therefore rejects with `closed` without
writing a frame, even when its arguments are malformed. The `close()` methods
are memoized. Session `close()` returns the session's shared promise on every
call, including during retirement and after a failure, where it follows that
failure's retirement. `anchor.close()` creates its promise once: it marks the
anchor closed and requests `release`, which rejects locally with `closed` while
the session is not accepting. Requests already queued for an anchor settle
before its release. Local rejections use `ERR_WINDOWS_FILESYSTEM_ANCHOR` with
reason `path` or `closed`, and a reply that fails decoding is `protocol`.

Requests serialize their fields in the order shown. Each request passes its
reply expectation to the session:

- `{id,type:"open",kind,drive,components}` and
  `{id,type:"open",kind,parent,name}`, each with an optional trailing
  `testFault`, reply `{id,type:"anchor",anchor,observation}`. The anchor id
  decodes as a nonnegative safe integer, and the observation must have the
  requested kind. Refusals are `missing`, `kind`, `reparse-point`, `alias`,
  `volume`, `file-system` and `denied`.
- `{id,type:"metadata",parent,name}` replies
  `{id,type:"metadata",observation}`, with a `null` observation for a missing
  name, or refuses with `denied`.
- `{id,type:"query-name",parent,name}` replies
  `{id,type:"name-query",status,match,observation}` or refuses with `query`
  or `changed`. A terminal `no-such-file` pairs with a null match.
  `no-more-files` pairs with one `{name,shortName,kind,fileId}` record.
- `{id,type:"query-routing-name",parent,name}` uses the same reply and
  refusal forms for the private unlisted routing rule.
- `{id,type:"compare-control-name",name,control}` replies
  `{id,type:"control-comparison",equal}` with a boolean, or refuses with
  `comparison`.
- `{id,type:"stat",anchor}` replies `{id,type:"stat",observation}` or refuses
  with `changed`.
- `{id,type:"list",anchor}` starts a listing on a live directory anchor.
  `{id,type:"list-next",cursor}` continues a live listing. Both reply
  `{id,type:"page",cursor,entries,observation}` or refuse with `changed` or
  `limit`. Nonterminal pages contain entries and a null observation. The
  terminal page carries a directory observation and can be empty.
- `{id,type:"read",anchor,maxBytes,links}` starts a read on a live file anchor.
  `{id,type:"read-next",cursor}` continues a live read. Both reply
  `{id,type:"chunk",cursor,data,observation,digest}` or refuse with `changed`,
  `limit`, `streams` or `links`. A digest read adds `expected`, the lowercase
  SHA-256 of the canonical selecting observation JSON. Data uses base64. Nonterminal chunks carry
  exactly 65,536 decoded bytes with null observation and digest fields.
  Terminal chunks carry 0–65,536 decoded bytes, a file observation and a
  lowercase hex SHA-256 digest.
- `{id,type:"release",anchor}` replies only `{id,type:"released"}`.
- `{id,type:"verify"}` starts verification and
  `{id,type:"verify-next",cursor}` advances it. Both reply
  `{id,type:"verified",cursor}` or refuse with `changed`. A null cursor
  completes verification. A continuation's file reread or recheck refusal adds
  that file's private `anchor` ID; sweep refusals have none. The plain host's
  `budget` form (1–500 ms) adds `steps` to the reply and to exactly
  `{id,type,reason,anchor,steps}`, with a positive integer anchor, or
  `{id,type,reason,steps}`.
- The plain host's `{id,type:"recheck-reads",anchors}` takes 1–128 unique
  decimal IDs of live read file anchors. In order, it compares each held
  observation with its read's terminal observation, refuses the first mismatch
  with `changed` and its `anchor`, and otherwise replies `reads-rechecked`.

The host checks every value before any native call and compares strings
ordinally, so ignorable code units such as U+0000 never match: `kind` is the
string `directory` or `file`; `drive` is one letter `A`–`Z`; `components` is an
actual array of strings, never a scalar, each passing the grammar; `name` and
`control` pass the component grammar; `parent` names a live directory anchor;
`anchor` names a live anchor of the required kind; `cursor` names a live
operation of the requested type. Those three values are integers. `maxBytes` is
an integer from 0 to 9,007,199,254,740,991, and `links` is exactly `single` or
`any`. `testFault` must be a supported fault and requires `kind` `file`. A
violation is the fatal `protocol` failure above. A refusal leaves the host
running and its exit code unchanged. The ordinary shape is
`{id,type:"refused",reason}`, extended only as described above. Dispatch runs in
its own `try`, and each operation releases its temporary handles in a `finally`.
Any exception during dispatch, including invalid native observation data or an
unexpected native failure, releases every held handle, writes
`{"type":"failed","reason":"protocol"}` and exits with status 2, so the session
reports `protocol` rather than `host`. No NTSTATUS, path or native text leaves
the host.

An open walks from the drive root, opened once through `\??\X:\`, or from a
held directory anchor. The drive root's file system must be `NTFS`
(`file-system`), and its final path must be `X:\`. Each later component opens
by one relative name through `NtCreateFile`, with `RootDirectory` set to the
held parent and with `OBJ_CASE_INSENSITIVE`, `FILE_OPEN`,
`FILE_OPEN_REPARSE_POINT` and `FILE_SYNCHRONOUS_IO_NONALERT`. Ancestors and
directory anchors add `FILE_DIRECTORY_FILE`; file anchors add
`FILE_NON_DIRECTORY_FILE`. Held handles include data access, because Windows
skips share checks for attribute-only handles: directories use
`FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE`, and
files use `FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE`. The share mode
is `FILE_SHARE_READ | FILE_SHARE_WRITE`, with delete sharing only under the
`share-delete` fault. Each traversed component and the anchor must have no reparse
attribute (`reparse-point`), must have its parent's
`FileIdInfo.VolumeSerialNumber` (`volume`), and must have a normalized DOS
final path exactly equal to the requested path, comparing only the drive
letter case-insensitively (`alias`). Not-found statuses become `missing`,
directory/file mismatches become `kind`, and every other status becomes
`denied`. A refused walk closes every handle it acquired before replying.
Letter-case aliases fail the final-path check, and the grammar refuses
trailing-dot, device and ADS forms.

The host keeps an anchor table. Each anchor id maps to its kind and its chain
of reference-counted handle entries, each with its recorded identity and name.
An anchor keeps every handle in its chain until it closes, and a child anchor
keeps its parent's chain held. `release` closes only the entries that no other
anchor references; `close`, EOF and any failure close them all. Without delete
sharing, no `DELETE` open succeeds on a held object. A held component
therefore cannot be deleted or renamed as the source, and an ordinary
non-POSIX rename cannot replace its name. Writes, new hard links and
POSIX-semantics rename replacement of a held file's name are not excluded.

An observation is a flat object. `kind` is `directory`, `file` or `reparse`.
`volume` is 16 lowercase hex digits of the unsigned 64-bit
`VolumeSerialNumber`. `fileId` is 32 lowercase hex digits of the 128-bit
`FILE_ID_128`, read as a little-endian integer and written most significant
digit first. `links` is a decimal string of the `NumberOfLinks` DWORD, at most
2^32−1. `size` (`EndOfFile`), `creationTime`, `lastWriteTime` and `changeTime`
are signed `LARGE_INTEGER` fields that the host formats with invariant-culture
`Int64` formatting. A negative value throws, which is the fatal dispatch
failure, so each travels as a decimal string matching `^(0|[1-9][0-9]{0,18})$`
with a value of at most 2^63−1. `attributes` is a JSON integer in the uint32
range. The client's exported pure `decodeObservation` checks every key,
pattern and range before any `BigInt` conversion and throws `protocol`, which
inside a reply decoder is the session's fatal `protocol` failure. It returns a
frozen BigIntStats-shaped object: `dev` is `BigInt("0x" + volume)`, `ino` is
`BigInt("0x" + fileId)`, `mode` is the BigInt of the native attributes,
`nlink` and `size` are BigInts, `birthtimeNs`,
`mtimeNs` and `ctimeNs` are Unix nanoseconds
`(BigInt(filetime) - 116444736000000000n) * 100n`, and `isDirectory()`,
`isFile()` and `isReparsePoint()` report the kind.

`stat()` re-queries the held handle and refuses with `changed` when its FileId,
volume, reparse state or final path differs from the recorded values.
`metadata(name)` opens the leaf with `FILE_READ_ATTRIBUTES` access alone, full
sharing and `FILE_OPEN_REPARSE_POINT` alone, then closes it at once. It returns `null` for a
missing name. A reparse leaf reports `isReparsePoint()` true and every other
predicate false, without the reparse point being followed. Hard links are
reported, not refused.

`list()` applies the same checks as `stat()` and records the initial
observation. It uses `NtCreateFile` with the held directory as `RootDirectory`,
an empty relative name and the held directory's access, sharing and options
to obtain a separate enumeration handle. The new handle must match the held
directory's volume and FileId. Each cursor owns its enumeration position and
handle, so overlapping listings can advance independently.

The host calls `NtQueryDirectoryFile` with no literal filter and requests
`FileIdExtdBothDirectoryInformation` (63) in a 32 KiB buffer. Each 114-byte
record header and its even, 2–510-byte UTF-16 long name must fit inside the
returned byte count. The header includes an even, 0–24-byte DOS short name.
A nonzero next offset must be 8-byte aligned, span the header and long name,
and leave the next header inside the returned byte count. Zero-byte
`STATUS_NO_MORE_FILES` or a first-call zero-byte `STATUS_NO_SUCH_FILE` ends
the listing. Malformed records and other incomplete results are fatal
`protocol`. The host skips exactly `.` and `..` by ordinal comparison and
advances through batches that contain no usable entries. It emits each long
name, nullable DOS short name, attribute-derived `kind` and full 32-digit
lowercase `fileId` without opening children. Reparse attributes take
precedence over directory attributes. JSON
escapes preserve quotes, backslashes, controls and each surrogate code unit
within the 256 KiB frame limit. The host refuses `limit` beyond 100,000 entries.

At EOF the host repeats the held identity and final-path checks and requires the
exact initial observation JSON, or refuses `changed`. This comparison provides
evidence at the two observation instants. Callers that need a stable inventory
must relist and compare in their owning capability. The host retires the cursor
and handle on completion, refusal, anchor release, host close, EOF or failure.
Before each request the client checks anchor closure and session acceptance, so
a close between pages stops continuation locally with `closed`.

The client requires exact page and entry fields, one stable nonnegative
safe-integer cursor, names of 1–255 UTF-16 units excluding `.` and `..`, the
three observation kinds, valid FileIds, the running entry limit and a
terminal directory observation. Invalid frames are fatal `protocol`. After
the terminal page, an ordinal duplicate name refuses `changed`. Case-distinct
names and hard links are retained. The result is a frozen `{ stats, entries }`
with frozen `{ name, shortName, admissible, kind, ino }` entries. `ino` uses
the listed FileId and `admissible` reports only the shared component grammar. Callers
use `openDirectory()` or `openFile()` for native admission, including reparse,
volume and final-path checks, and compare the opened anchor's `stat().ino`
with the listed `ino` to bind the entry. A file may compare
`openedStats(anchor).ino` instead: the open reply observes the same held
handle, and the read guard rechecks its identity before any bytes. `metadata(name)` remains the
no-follow observation of a single admissible name.

`queryName(name)` and `queryRoutingName(name)` ask NTFS for a literal component
without opening the leaf. [Provider-image sessions](windows-provider-launch.md#native-codex-resolution-and-issued-bindings) use unfiltered ordinal queries.
The host reopens the held directory with a fresh query position and checks
its volume and FileId. It calls `NtQueryDirectoryFile` with
`FileIdExtdBothDirectoryInformation` (63) and a 32 KiB buffer. On success,
the full long name and any DOS short name
must fit in the returned byte count. Both lengths are even, the long name
is 2–510 bytes, the short name is at most 24 bytes, and the final record may
include alignment padding. Either spelling must compare equal to the
expression under case-insensitive Windows ordinal comparison. Another record
or a successful continuation cannot establish a unique match. See the
[`NtQueryDirectoryFile` contract](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntquerydirectoryfile).

An initial `STATUS_NO_SUCH_FILE` with zero returned bytes establishes a clean
absence. A unique successful record needs a continuation that returns
`STATUS_NO_MORE_FILES` with zero bytes. Overflow, invalid lengths, an
incomplete batch, ambiguity and other statuses yield no valid literal result.
The host verifies that each query handle closes before continuing. A failed
close is fatal and retires the host. Each held-parent observation checks
identity and final path.

A failed initial open or an invalid first result under a stable observation
refuses with `query`. The host repeats the literal query once on a fresh
handle for `queryName` only when the first result is valid and the parent
observations differ only in last-write or change time. Both results must agree,
including the terminal status and any long name, DOS name, kind and FileId.
Further parent drift, a failed reopen, or an invalid or different repeat
result refuses with `changed`. A non-timestamp parent change or drift with an invalid first
result also refuses with `changed`.

The client also corroborates a match against a complete held-directory listing
with the same final parent observation, exact long spelling, kind and full
128-bit FileId. A caller can supply a prior listing from the same directory
anchor. The client checks its parent observation for matches and absences
and looks up matches by long name without enumerating again.
Uncorroborated results refuse with `changed`. The frozen result is
`{ stats, entry }`, with directory stats and either a null entry or the
matched entry with its nullable `shortName`.

The private `queryRoutingName` rule uses a second fresh handle for every hit
and for misses with timestamp drift in any observation. A single miss requires
full equality across its opening held, fresh and closing held observations.
The fresh handles and held observations
must agree on parent kind, volume, full FileId, link count, size, creation time
and attributes. The held observations still check the final path. Once both
literal results agree, last-write and change time may differ across either
window. The client decodes the same supported statuses and exact name evidence
without listing the parent. Workspace replays this rule at closing.

For absence-based protection, `compareControlName(name, control)` takes an
ordinary name and a caller-supplied fixed control name. It uses
`CompareStringOrdinal` with ignore-case. Both components must be in the
ASCII comparison domain. Unsupported names or an unsuccessful native
comparison refuse with `comparison`, so callers cannot infer disjointness
from an unestablished comparison.

`read()` checks the name binding with a no-follow, attribute-only probe relative
to the held parent. The probe must find the same non-reparse volume and FileId.
The guard then checks the held identity and final path as in `stat()`. Either
failure refuses `changed`. Next it checks the stream set and link policy, in
that order. `single` requires exactly one link and refuses `links` otherwise.
`any` allows hard links and reports the count in `stats.nlink`. The read guard,
read records, verification and read recheck compare the native fields the wire
observation encodes; negative counts fail. Beyond replies, they format JSON only
to hash a digest read's initial observation for `expected` before any cursor or
read; a mismatch refuses `changed`. Buffered text reads keep their guard. The
initial `EndOfFile` must fit in `maxBytes` before the host consumes data.

The stream probe queries `FileStreamInfo` (7) in a zeroed 4 KiB buffer. Each
24-byte record header and its nonempty, even-length UTF-16 name must fit in the
buffer. A nonzero next offset must be 8-byte aligned, span the header and name,
and leave room for the next header. Malformed records and unexpected native
failures are fatal `protocol`. Only one stream named exactly `::$DATA` is
accepted. Other sets and `ERROR_MORE_DATA` refuse `streams`.

Each read cursor keeps its byte offset and incremental
`SHA256CryptoServiceProvider` hash. `ReadFile` uses that offset in an explicit
`OVERLAPPED` on the original held handle. Short successful reads continue until
the chunk fills or EOF is observed through zero-byte success or
`ERROR_HANDLE_EOF` (38). Each call requests at most the space left in the
65,536-byte chunk and the remaining allowance through `maxBytes + 1`. The first
excess byte refuses `limit`, which also bounds consumption if the file grows. An
exact chunk multiple ends with an empty terminal chunk after the EOF probe.

At EOF the host repeats the guard with the same link policy and requires the
consumed byte count and terminal observation to match the initial size and
observation. A terminal guard failure or a mismatch refuses `changed`. On
success, the terminal frame carries the matched observation and digest of the
bytes read. The host disposes of the hash and drops the cursor on completion,
refusal, anchor release, host close, EOF or failure. The first successful read
records its byte count, SHA-256, terminal observation JSON and link policy on
the leaf. Later reads run under their requested policy and must reproduce the
count, digest and observation or refuse `changed`. A successful `single` read
tightens an earlier `any` record. The strictest successful policy applies to
verification. Releasing the anchor or closing the host drops its record.

The client checks closure and session acceptance before every request. It
validates the exact options once before the first frame and throws `TypeError`
on invalid options. It verifies the exact reply keys, a stable nonnegative
safe-integer cursor, canonical base64, chunk lengths, the running byte limit and
paired terminal evidence. The terminal observation must describe a file of the
returned size and satisfy the requested link policy. The digest must equal the
client's SHA-256 over the returned bytes. An invalid frame is fatal `protocol`.
A successful read returns frozen `{ bytes, stats }`, with `bytes` as a Buffer
and `stats` from the matched observation. Digest-only reads use the same chunk
decoder and native read record, discard each chunk after hashing, and return
frozen `{ digest, stats }`. Digest reads and verification await cancellation and
progress checkpoints between bounded requests.

`verify()` first runs two sweeps over every held component. The held-object
sweep re-queries each handle and checks FileId, volume, non-reparse state and
link count. The name sweep reopens each recorded name relative to its held
parent, the drive root through `\??\X:\`, with the same probe as
`metadata(name)`, and closes it. The open must find a non-reparse entry with
the same volume and FileId.

After both sweeps pass, the host snapshots live read records in ascending
anchor-id order. An empty snapshot completes in the initial reply. Otherwise a
default continuation handles one live unit, all content steps preceding
metadata rechecks. A budgeted continuation starts another unit only while one
remains and less than `budget` milliseconds have elapsed; it never interrupts
a unit, and `steps` counts the units it completed. Both phases skip released
anchors, including a partly checked record. Reads first completed after the
snapshot belong to a future verification.

Each content check first runs the read guard under the recorded link policy and
requires the recorded observation before consuming bytes. It rereads at explicit
offsets on the held handle, looping through short reads and requesting at most
the lesser of the remaining chunk space and recorded bytes. Early EOF refuses
`changed`. The step that reaches the recorded count makes exactly one 1-byte EOF
probe, and any byte refuses `changed`. The host then compares SHA-256 and
repeats the guard and observation comparison. A record takes
`max(1, ceil(count / 65536))` content steps of at most 65,537 bytes each, and at
most its count plus one in total.

Each still-live record then gets one metadata-only recheck with the same guard
and observation comparison: per-object evidence at its recheck instant. A later
change may escape detection, including an append after recheck that leaves
identity, links and name binding intact. As soon as no live unit remains, even
after every remaining anchor was released, the host reruns both full sweeps and
replies with a null cursor in that request. Both sweep sets scale with the held
entries; a budgeted frame's request timer covers all its units and the sweep.

The client mirrors the first successful terminal read's byte count and removes
it on the decoded `released` acknowledgement. The initial verification reply's
decoder snapshots those counts in anchor-id order, including terminal read
replies queued before it. Each decoder applies the same phase and release
accounting and requires a stable nonnegative safe-integer cursor, present
exactly while units remain. A batched decoder first advances `steps` live units;
`steps` is 0 only when none was live at the frame's start. An attributed refusal
must name the current live file record at FIFO decode time; an unattributed
batched refusal must leave none. Anything else, including an ID on the initial
sweep or for a different or released file, is fatal `protocol` before another
continuation. The mirror cannot detect a miscount that reaches the same anchor
ID, another step of one record or its recheck, so attribution is unchanged. The
client sends `budget = min(500, requestBound, phase timeout)` and passes the
phase timeout unchanged. It exposes the matched file anchor internally for
attribution and keeps the ID private. The final sweep stays unattributed even in
the last file's metadata recheck continuation.

A failed guard, observation, EOF, count, digest or sweep check refuses
`changed`, drops the verification cursor and leaves the session usable.
Unexpected native failures, malformed records and failed test-fault assertions
take the fatal `protocol` path with exit 2. Host cleanup drops all verification
cursors and disposes their hashes. The file-only `verify-bytes` fault flips the
first reread byte before hashing and preserves metadata. `verify-growth`
simulates a source that keeps supplying bytes after its first native read: it
checks each request against the remaining recorded count, then permits exactly
one 1-byte probe, which consumes the extra byte and refuses `changed`.

Workspace is the first consumer of the anchor client through the
[Platform index](runtime-ownership.md#native-platform). The read-only
[runtime package capture](windows-runtime-package.md) is another.
The adapter validates raw relative and drive-rooted paths with either separator.
Each ordinary component passes the native grammar before normalization. Drive-relative,
root-relative, UNC, device and alternate-stream paths fail closed.
Workspace owns declaration confinement and control names, keeps discovery
handles live through closing verification and awaits session retirement.
Startup failure also waits for retirement proof. The
[Workspace inspection contract](workspace-inspection.md) lists the available
operations, including held-handle snapshots and declared-input captures.
Runtime admission storage is prepared. Product, provider and detached admission stay closed.
Trusted-operation acceptance, live provider acceptance, and
[native CI](../testing/ci.md#windows-adapter-workflow) remain separate.
For operator acceptance, see [Windows filesystem anchor acceptance](../testing/native-acceptance.md#windows-filesystem-anchor-acceptance).

## Private NTFS state storage

Handle-relative, no-follow opens bind the parent chain before root creation and retain
NTFS volume, file ID and creation evidence. The effective account must own the private
entry with a protected account-only DACL. The adapter checks discretionary access and
opens the bound directory with the access storage requires, including actual token and
integrity restrictions. Ancestor checks refuse modification or replacement grants,
including `DELETE_CHILD`. The existing unelevated token requires no privileged volume
handle. [Storage](state/storage.md#private-windows-run-state) owns parent preparation.

Opens reject reparse points, aliases, file hard links and extra streams.
New directories stay anchored through parent flush and access. Enumeration
uses the verified directory identity and tolerates namespace timestamp churn.
File I/O uses checked handles. State writers exclude concurrent writes and
deletion. Guarded retirement verifies the authorizing bytes and identity on
the disposition handle.

Same-directory renames are no-replace. Publication verifies source identity
and bytes before rename, restores the prepared creation time if NTFS name
tunneling changes it, and pins the verified successor through both flushes.
Local NTFS transactions atomically commit the verified destination disposition
and no-replace rename, or the lease rename and creation-time preservation.
Missing transaction support or unconfirmed settlement refuses publication.
See the [lease reservation](state/leases.md#pending-windows-lease-publication)
and [journal durability](recovery/journal.md#windows-write-ahead-durability)
contracts for effect authorization and acknowledgement.
