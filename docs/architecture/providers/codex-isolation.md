# Codex Isolation

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

## Directory Permission Profiles

Each directory attempt installs an adapter-owned named permission profile at
App Server launch. Directory initialization negotiates `experimentalApi`, and
thread start/fork/resume and every turn explicitly select that profile through
the public `permissions` field. Selection must return its exact active profile,
without inheritance, and the requested working directory before a turn starts.
The profile retains Codex's host read baseline, reserves workspace roots
read-only, grants writes only to
declared outputs and the existing owner-only private command storage, and pins
inputs, sources, configuration, task, artifacts, infrastructure and discovered
controls read-only. Network remains denied. Effective configuration must match
before thread selection. The declared-profile comparison treats omission and
`null` as equivalent only for profile `description`, `extends`,
`workspace_roots` and `credentials`, filesystem `glob_scan_max_depth`, and
network `proxy_url`, `enable_socks5`, `socks_url`, `enable_socks5_udp`,
`allow_upstream_proxy`, `dangerously_allow_non_loopback_proxy`,
`dangerously_allow_all_unix_sockets`, `mode`, `domains`, `unix_sockets`,
`allow_local_binding`, `mitm` and `transparent_tcp`. Codex's public
configuration, including 0.167.0 `config/read`, can represent unset optional
settings as `null`. Codex 0.171.0 `config/read` returns `transparent_tcp: null`
when unset. Codex documents transparent TCP as an explicit optional setting
that defaults to off. Profile `credentials: null` is accepted as unset for
compatibility with Codex 0.179.0 Windows `config/read` readback; that response
shape is covered only by model-free fixtures, and native acceptance remains
separate. Inheritance and workspace-root overrides remain disallowed. Unknown
fields and non-null overrides, including `transparent_tcp: false` and any
non-null `credentials`, cause rejection. Filesystem access rules and
`network.enabled: false` must match exactly. Legacy omitted-default profiles
remain supported. The requested profile and Git-backed permissions remain as
declared. Model-free fixtures establish representation compatibility.
Historical failure attribution and successful live audit acceptance require
separate evidence.
Linux native permission paths containing glob metacharacters
(`*`, `?`, `[`, `]`, `{`, `}` or `\`) are rejected before capability approval or
launch, preserving literal declarations instead of granting pattern-based access.
Directory requests omit legacy thread/turn sandbox
overrides so those cannot widen the profile; reconstruction rebinds it to the
new private allocation. The same output-only snapshot guard runs before each
attempt and after process retirement and storage cleanup, including failures,
before retry or acceptance. Uncertain process retirement retains the original
failure and blocks reconstruction; successful post-retirement verification is
required before requesting a fresh session. Reported file edits
and move destinations must also lie inside declared outputs. These adapter permissions expose no directory
workflow, publication or Git effect; pipeline lifecycle integration is separate.

## Windows Bound Capability Probes

Windows accepts model-free Codex probes for read-only directory policies.
Probe admission checks readiness and inspects the workspace before binding an
image through the [Platform resolver](../windows-provider-launch.md#native-codex-resolution-and-issued-bindings).
The workspace, state root, task and protected paths form the forbidden roots.
The image-only binding fixes the native probe directory to the image directory.

The adapter captures a directory snapshot before probing and checks it before
returning a receipt. The Windows profile grants `:root` read access and
`:workspace_roots` read access at `"."`, with network access disabled.
The root read grant covers the declared paths, so the profile emits no literal
drive-path keys that could be interpreted as escaped patterns.

Ordinary buffered Jobs run `--version` first and require stable Codex 0.179.0 or
newer before checking `app-server --help`. A selected profile also requires
the model-free `--print-startup-config` proof. Each launch has a ten-second
timeout, a 1 MiB output bound and a process-local registration acknowledgement.
Capability evidence is cached per volume, file ID, size and last-write time.
Startup profile proof also binds the profile name. Every probe inspects the
workspace and binds and retires its own image, including on cache hits.

The adapter requires checked binding retirement after proved non-start or
verified Job retirement. Retained custody or unproved binding retirement fails
with the `adapter-resource-custody` ownership diagnostic. Windows probes
advertise no write or commit capability.

## Windows Read-Only MXC

The direct Codex adapter requires a declared read-only directory and owned
process registration. It inspects the workspace, holds its directory identity
with the executable image, and adds request-supplied storage exclusions to the
probe exclusions. Capability and selected-profile proofs use that same image.
The adapter verifies the binding before each attempt, including reconstruction.
MCP discovery and App Server both use the bound workspace as cwd, with
separate owned Jobs registered through the supplied process callback.

Discovery retries a transient failure only after proved non-start or verified
retirement with an acknowledged clear. A pending clear, a lost or changed
binding, or retained custody bars retry. The adapter retires the binding after
all launches prove non-start or retirement. Unproved Job retirement leaves
the binding with the Platform's retained owner. Failure to retire the binding
blocks acceptance with the `adapter-resource-custody` diagnostic.

App Server starts with `windows.sandbox="mxc"`. MXC refuses commands
without `SYSTEMROOT`, so the closed shell policy adds only the binding's
kernel-resolved `SYSTEMROOT` to `set` and, after the ownership marker, to
`include_only`. It never inherits the caller's value. Before selecting a
thread, `config/read` must report that exact shell policy, MXC, the exact
Windows read-only profile and isolated tools, including each discovered MCP
server disabled. A readiness response
supplies no sandbox proof. Thread start, fork and resume verify the exact
active profile, no inheritance and the requested cwd. Turns use `permissions`
with approval set to `never`. The workspace snapshot is checked after process
retirement before accepting a result or reconstructing a session. Windows
Runner admission remains closed.

## Workspace Writes and Private Storage

Codex repository workspace-write isolation exposes safe content writes
without Git-metadata writes. Codex protects project-root `.agents` as
provider metadata by default, so a workspace-write turn adds it as an explicit
writable root only when it exists as a real directory. A missing or symlinked
`.agents` stays protected, as do `.git` and `.codex`. For each managed
writable Codex App Server attempt, the adapter creates a private subtree beneath
the Runner UID's canonical mode-0700 parent at the fixed platform scratch
location. Before provisioning that parent the adapter checks for overlap with
protected paths, including external Git controls. Ambient temporary variables
do not select it. Runner holds both leases and journals the unique entry and
pinned parent identity before the
adapter issues its one-use `mkdir` under the stop mutation gate. Runner
acknowledges the synced root and three child identities before launch. The
adapter checks the exact allocation again before releasing the inert
supervisor. Standalone turns allocate beneath the fixed platform scratch
location and use supervised retirement without a Runner journal. The standalone
session route works without system bubblewrap.

The writable set includes the repository content, an eligible `.agents`, and
the private scratch root. For directory requests, the workspace grant is
limited to declared outputs. `TMPDIR`, `XDG_CACHE_HOME`, and
`XDG_RUNTIME_DIR` project the validated children through the effective shell
policy. That policy retains the provider environment and automatic secret-name
exclusions and preserves the process association token. Ambient `TMPDIR`, the
scratch parent and host `/tmp` remain outside the command's writable grants.
The grants prevent renaming the attempt entry. Shell profiles and command
network access remain disabled. In-session compaction retains the attempt's
root. The boundary assumes the existing trusted local account.

## Scratch Settlement

The adapter proves App Server non-start or verified retirement before settling
scratch. The same attempt callback runs on allocation failure, before any helper
work. Optional helper preparation happens at settlement. The adapter verifies
the packaged Linux x64 or arm64 helper and probes an unlinked, read-only copy on
an available executable temporary mount outside current Git controls and other
protected paths. The bounded probe receives no scratch descriptors. Named
staging requires a parent that protects its entries and verified rollback under
the original pinned parent. Helper preparation and teardown have independent
deadlines. After expiry the adapter fences further staging and keeps custody
held if outstanding effects or handles are unconfirmed.

Both execution leases remain held during preparation. The stop mutation lock
stays available during preparation and disposal of a helper refused by a stop.
Before removal or retention, Runner reacquires the mutation lock and checks the
certified prefix and current stop.

Once preparation settles, the adapter checks current protected-path overlap
and revalidates the parent, root and each recorded child. A clean helper
refusal, or an observed stop that skips cleanup, can certify retention of the
intact allocation. Launch requires no temporary executable mount, system
`mv` or added executable service. Uncertain preparation or removal keeps
custody held. A standalone custody failure is terminal. Confirmed standalone
retention emits one fixed diagnostic.

Live removal marks cleanup as potentially issued before touching contents
through pinned handles. It rejects mount crossings and substitutions. The
supervised helper uses Linux `renameat2(RENAME_NOREPLACE)` to move entries
into the pinned retirement directory. Cleanup checks each moved identity,
uses nonrecursive removal and proves unlinking. It certifies removal after
syncing the affected directories. The reusable parent is preserved.

Runner requires a confirmed journal clear before accepting success or requesting
a fresh session. After retention a fresh writable retry requires proof
that the preceding attempt could not write. A retained failure after possible
writes preserves the bounded provider classification and bars retry after
owner loss. The original owner can retry publication of a settled outcome under
the same leases. A replacement owner
cannot derive deletion authority from a matching pathname or process
retirement. See [scratch journal recovery](../recovery/journal.md#codex-writable-scratch).

## App Server Retirement

Codex observes owned-process completion as soon as the App Server starts and
races only its rejection against the complete protocol operation. An ownership
failure therefore starts bounded client shutdown promptly and retains precedence
over client-cleanup failures, even when containment deliberately keeps protocol
pipes open. Scratch removal still requires verified retirement. The adapter
requires the complete App Server result alongside owned-process completion.
App Server shutdown has three fixed one-second observation windows for natural
protocol close, TERM and KILL. These cleanup bounds are independent of provider
work deadlines. On a lost process-clear acknowledgement, Runner verifies the
exact registered child's clear against the certified journal under both
original leases. Confirmed retirement preserves the protocol result or its
original failure. Scratch settlement still requires the certified clear.

## Named Profile Validation

Read the [current contract](sessions.md#disposable-sessions-and-source-lineage).
