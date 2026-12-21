# Claude bounded read service

The private Claude component in [read-tool.js](../../../src/agents/claude/read-tool.js)
serves one stdio MCP tool, `read`, from the `agent-runner` server. Claude
identifies it as `mcp__agent-runner__read`. The service owns protocol handling,
request admission, and redaction. Its caller supplies the canonical, already
resolved workspace root, protected relative prefixes, and a positive byte
limit of at most 256 KiB. Grant creation validates the values and freezes a
defensive copy.

The tool accepts only `{ path }` with a 1–1,024 character string. Paths use
nonempty slash-separated relative segments. The service refuses traversal,
absolute and drive paths, malformed Unicode, controls, backslashes, Windows
device names, stream and short-alias syntax, and segments ending in dots or
spaces. Protected-prefix deduplication and matching use the same Unicode
lower-then-upper fold. Prefixes match only on segment boundaries.
Unknown tool names receive a fixed invalid-params error. Invalid arguments,
denied paths, and capability rejection receive the tool error `Read refused.`
without path or error details.

An admitted path is joined beneath the grant root and passed to the caller's
already-authorized `readFile({ path, projectPath, maxBytes })` capability.
Workspace remains responsible for confinement, held reads, link and alias
refusal, and drift checks. The component opens no files, reads no settings,
and owns no process or storage. Existing provider routes and turn accounting
remain independent of the service.

## Stdio limits and closure

Each newline-delimited frame is limited to 64 KiB before the newline and
validated with fatal UTF-8 decoding, JSON parsing, and the SDK envelope
parser. Invalid frames, partial EOF, duplicate outstanding IDs, request or
response overflow, and stalled writes close the service at the first
failure. The `closed` promise rejects with `ERR_CLAUDE_READ_TOOL_PROTOCOL`
and a fixed failure class. Later frames in the same chunk are discarded.

Four slots cover requests through capability settlement and queued or
in-flight writes. Client cancellation suppresses a reply that has yet to
start writing. A pending read retains its slot until settlement. Writes are
serialized, each encoded response is limited to 2 MiB, and a write has five
seconds to complete. Clean EOF and service abort resolve `closed` with
`ended` and `cancelled` respectively, stopping new reads and replies.

The host transfers exclusive ownership of an asynchronous output stream
whose destruction cancels unpublished output and emits `close`. The service
destroys that stream on closure and handles stream errors through teardown.
The Windows witness host must supply an interruptible binding to its reply
pipe. Node makes Windows pipe writes synchronous for `process.stdout` and
for a `net.Socket` constructed directly over fd 1. The service refuses
inherited `process.stdout` at construction. The host needs a binding whose
teardown interrupts the underlying write.

The [Windows acceptance fixture](../../testing/windows-claude-read-acceptance.md)
is the service's sole consumer. Its stdio host forwards each response through
an output relay in the same Job. The relay acknowledges completed pipe writes.
The host can terminate the relay if a write stalls, with the typed failure
retained in private fixture diagnostics.

## Production hookup prerequisites

Windows Claude and workflow admission remain closed. Production hookup
requires each of the following before admission.

- Establish effective policy, including server-managed settings, before any
  capability probe or provider turn.
- Use the native Codex launch plan's shared executable binding and owned-process
  capabilities. Exclude workspace, task, state, and infrastructure roots from
  image lookup and startup cwd, and reapply those exclusions on rebind.
- Remove turn storage only after verified retirement and affirmative proof
  of no registration or both acknowledged registration and acknowledged
  clear. Retain probe bindings when retirement is unverified.
- Admit the effective fresh request and its explicit options before consuming
  reconstruction consent.
- Use typed attestation failures as abort reasons and propagate them after
  verified settlement ahead of generic killed-process errors.
