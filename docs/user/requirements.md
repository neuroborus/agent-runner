# Requirements

- Node.js 24 LTS: `>=24 <25`
- Git
- Codex CLI 0.147.0 or newer stable and/or Claude Code 2.1.233 or newer stable,
  depending on the selected role backends
- Linux with usable user and PID namespaces and system-installed `bubblewrap`
  for owned execution and trusted validation, plus `socat` for the Claude backend
  and iproute2 `ss` for Claude versions that pass sandbox descriptors

Claude does not require host `CAP_SYS_ADMIN`. It prefers its full native
sandbox and may automatically use a restricted-host composition only when an
exact probe proves that nested user namespaces are denied and that a private
Runner command launcher validates and strengthens Claude's effective
bubblewrap invocation. The Claude CLI and its provider transport remain on the
host, while each model-issued command crosses one bubblewrap boundary with
private user, PID, mount, network, `/proc`, `/tmp`, and `/run` views. There is
no configuration override. If either composition cannot prove a requested
read-only, workspace-write, or local-commit mode, the run fails early with a
bounded unsupported-backend diagnosis through both CLI and MCP.

The project uses native ES modules. External runtime dependencies comprise the
official Node MCP server SDK and its schema library.

## Windows development checkout

A development-managed checkout on Windows x64 with Node 24 supports help,
version, `pipelines`, STDIO MCP discovery and read-only `status`. New CLI and
MCP runs fail closed with `ERR_OWNED_LAUNCH_UNAVAILABLE`. This scope covers
development checkouts only. Installed and pinned runtimes retain their Unix
ownership requirements.

Resume, stop and other recovery paths retain their existing proof requirements.
On native Windows x64 with OS major version 10 and build 26300, process identity
reads the creation time of a live process and requires nonzero boot evidence.
Namespace evidence remains unavailable.

- State leases, mutation claims and owner inspection gain exact identity.
- Runtime admission, namespaced claims and preparation custody stay fail-closed
  on the missing namespace.
- Linux-only storage paths keep their platform gates.
- MCP detached dispatch keeps `ERR_DETACHED_OWNERSHIP_PENDING`, refused before
  any child starts.
- Previous-boot reconciliation requires same-host, format-1, allowlisted boot
  evidence on both sides that differs between the recorded and current boot.

The Windows adapter can launch and retire owned processes with ignored or
piped standard streams. Product starts, detached MCP workflow dispatch and
trusted validation remain refused on Windows pending detached IPC, workspace
and Git confinement, trusted validation and provider isolation. MCP launches
without a dispatch, receipt replay and repair, and action-free recovery retain
their documented behavior.
