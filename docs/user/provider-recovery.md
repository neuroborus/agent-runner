# Provider recovery

Read this topic when configuring provider inactivity or availability limits,
or recovering authentication and disposable sessions. [Configuration](configuration.md)
owns role preferences; [trusted validation](trusted-validation.md) owns command
deadlines and isolation. Use the [user documentation map](README.md) for other topics.

## Inactivity

`providerInactivityTimeoutMs` limits provider inactivity, with a conservative
`1800000` (30-minute) default. Root and project configuration accept integers
from `1` through `2147483647`; project configuration takes precedence. There is
no CLI or MCP override. Each run freezes and fingerprints the setting; resume
and legacy migration never reload it. Only validated semantic progress resets
the deadline. Owned local commands suspend it until every overlapping command
completes; keepalives, process liveness, and command output do not reset it.

Expiry records bounded recovery evidence before stopping the invocation. After
safe repository reconciliation, the same role can use its single fresh-session
reconstruction allowance without reforking the source. Native fresh fallback
uses that same durable allowance. A repeated expiry pauses as
`backend_unavailable` with `ERR_PROVIDER_INACTIVE`; an offered explicit resume
tries once without replenishing automatic recovery. Safe partial work and
correction accounting survive. CLI and MCP expose only the role, checkpoint,
attempt, and recovery status. Trusted commands, constrained commit execution,
runner-owned handoff, usage limits, operator stops, and availability backoff
retain their separate policies. See the provider contract (`docs/product/PROVIDER_MODEL.md#provider-inactivity`).

## Codex App Server loss

CLI status and MCP expose a bounded diagnosis for an unexpected App Server
close, stream fault, incomplete drain, close timeout, or unsuccessful
explicit-model settlement.

Independent plan authoring can offer a `review_transport_lost` pause at
`REVIEW` for `ERR_CODEX_PROCESS_EXITED` with
`app_server_stdout_undrained_before_termination`. Runner must verify that the
same read-only Reviewer attempt registered and retired its App Server, that no
review result was accepted, and that the unapproved draft and frozen inputs
still match. For one action-free retry, use `agent-run resume --run <run-id>`
or MCP `run_resume` with `action: null`, the current revision, and an
idempotency key. Runner rechecks the frozen bindings, including the inputs and
workspace, then starts a fresh Reviewer on the saved draft. Earlier `FAILED`
runs remain terminal. Their saved drafts can serve as input for a new authoring
run.

Independent Polishing can offer the same pause for ordinary candidate review
after settled custody on an unchanged candidate. Resume with the same CLI or
MCP action. The fresh Reviewer uses one native turn on the saved candidate
without reforking. Runner checks repository controls, Git modes, validation
infrastructure and the frozen inputs and configuration before accepting a
reply. If it loses transport again, only a new verified retirement can offer
another explicit resume. Finalization, terminal confirmation and runner-owned
staging still follow candidate approval.

Other App Server losses after a native turn may have started remain terminal
and offer no provider retry. In plan execution, durable
evidence for the exact writable attempt lets Runner retain safe edits and
settle `FAILED` without invoking the lost turn or requesting restatement.
An operator pause that wraps that failure returns to `FAILED` when resumed.
An interruption without durable loss evidence follows ordinary recovery.

## Codex writable scratch custody

A scratch retention activity confirms the original tree was kept after a clean
helper refusal or a stop before removal. The run preserves the original result
or classified failure.
Its private witness contains the exact allocation. A storage hold instead
signals unresolved custody.

If the retained attempt failed after it could have written, Runner keeps its
bounded provider diagnosis and prevents writable replay. Plan execution can
still use its existing read-only result restatement for malformed output.
Cancel an open checkpoint only when CLI `status` or MCP `run_status` or
`run_wait` offers cancellation. Use the inspected revision and a fresh key.
For a settled cancellation-only pause, those views and foreground CLI `run`
and `resume` summaries preserve the pause and diagnosis and withdraw the
resume offer. Terminal runs retain the diagnosis in the journal and reject
new stop requests. An applicable stop still permits action-free reconciliation
under its existing ownership rules. Exact stop retries replay the original
receipt. Replaying a detached resume key cannot retry the retained work.

CLI status and MCP `run_status` report active scratch allocation and
settlement under a verified live execution owner, even between subprocesses.
If cleanup is journaled as pending for that reservation, separate observers
can see the hold while the owner is still live. A held reservation carries
`ERR_EXECUTION_RESOURCE_UNVERIFIABLE` and retains workspace exclusion.
An action-free resume can reconcile custody when the run lease has no owner,
the previous owner is proved gone, or the same Runner retains the lease for
recovery. The live owner can confirm an exact clear that it still holds. A
replacement owner keeps ambiguous scratch even after the process has retired
and the path or inode agrees.

When a cold resume reaches scratch recovery and live custody is unavailable,
CLI resume and correlated MCP detached failures explain that the writable
attempt's scratch remains held. The allocation and open checkpoint are
preserved, and any held infrastructure and workspace leases continue to exclude
foreign runs. The diagnostic grants no cleanup or replay authority.

Use the run ID and the private state directory shown by CLI status or
`run_status` to locate the run's `state.json` and `events*.jsonl`. Inspect the
`executionResource` entry in the latest authoritative event. For certified
retention, use the `resourceWitness` on the scratch clear. The snapshot can lag
the journal. Keep private paths and identities out of public status and
issue reports. An interrupted or refused removal can also retain an entry in
the sibling retirement directory, named with a leading dot and a
`.retiring` suffix on the recorded attempt basename. Manual inspection and cleanup
require separate operator authority and independently established ownership. A manual deletion alone leaves the
journal hold and workspace exclusion in force. Preserve private state and
lease records.

## Claude environment cleanup

CLI status prints `Agent environment cleanup is pending for the current
execution resource.` and MCP `run_status` and `run_wait` report
`environmentCleanup: { "status": "pending" }` while Runner's journaled cleanup
marker still refers to the unchanged current Claude allocation. A held
allocation without that marker, such as one awaiting process retirement or
stop reconciliation, shows neither. The status is observational: it carries no
path, identity, code, or action.

An action-free resume can retry identity-verified cleanup when no live owner
holds the run lease, the previous owner is proved gone, or the same Runner
retains the lease. A competing resume under a live lease is rejected. Cleanup
at a terminal checkpoint preserves the terminal outcome.

After a reboot, an ordinary action-free resume can also clear a missing Claude
root when the journal proves that the retired read-only turn allocated it on
tmpfs and its checkpoint is quiescent. Runner also requires stable mount and
control evidence. Manual deletion alone leaves the hold in place, and an
operator stop takes precedence over this proof.
In the matching source checkout, open
`docs/architecture/providers/claude-storage.md` under **Cleanup and Recovery**
for the storage proof contract.

## Model catalog misses

A complete Codex catalog miss can pause an exercised explicit model for resume at
the same checkpoint. The Runner requires prior completion on the frozen role
and no effect from the failing invocation. The pause carries
`ERR_MODEL_CATALOG_RETRY` with reason `backend_unavailable`, or
`provider_interrupted` for init. The Runner keeps the exact role and checkpoint
internally; status shows the saved resume state and any offered action. Once
the model is available to the selected provider again, resume the same run
only when status offers the null action; it uses the same model, profile and
effort after
repository and input checks. Catalog recovery adds no automatic retry,
backoff, fallback model or source refork, and keeps reservations, counters,
and spent provider allowances. A first use, a source fork, a miss during
native recovery, an invalid or incomplete catalog (`model_catalog_invalid`)
and unsupported effort (`effort_unsupported`) authorize no retry.
A consumed commit authorization requires separate durable proof and Git
verification before it can be renewed. Invalid or incomplete catalogs and
unsupported effort grant no COMMIT retry. See the provider model
(`docs/product/PROVIDER_MODEL.md#normalized-failures-and-recovery`).

## Availability and authentication

`availabilityRetryMaxDelayMs` sets the frozen common availability-policy ceiling
for new runs. It accepts integers from `5000` through `2147483647` milliseconds,
defaults to `1800000` (30 minutes), and resolves project over runner configuration.
The initial delay is fixed at five seconds. Resume preserves the saved policy;
legacy runs use the default. Explicit transient availability failures in all registered
pipelines retry automatically after Git reconciliation. Delays double from five
seconds to the saved ceiling, then repeat there without a retry quota. A successful
provider response resets the episode; a normalized authentication-required response
retires it before entering the separate operator pause. Restart and partial work do
not reset it.
CLI activity and MCP status expose the role, checkpoint, reason, attempt, delay,
and deadline. A foreground CLI must be resumed after owner loss; detached MCP
work continues independently of client wait cancellation or disconnect.

Provider authentication is a distinct operator recovery. A normalized
authentication failure pauses any pipeline immediately after safe repository
reconciliation as `authentication_required`, with no availability retry or
backoff; any superseded availability episode is retired first. CLI and MCP show
the fixed `ERR_AUTHENTICATION_REQUIRED` code, the saved checkpoint, and one null
resume action without native provider details.
Reauthenticate the selected provider, then resume the same run; its roles,
session lineage, content fingerprints, and correction accounting remain
frozen. A failed source-session fork is retried only with no-effect proof;
possible-effect evidence resumes the same logical role fresh without reforking
the source. Commit readiness still verifies the existing pre-effect proof and
Git state before replacing a one-shot authorization.

## Session naming and reconstruction

Runner supplies active adapters with the full run UUID and bounded project,
pipeline and role descriptions, separately from client attribution. A verified
new child is durably acknowledged before its naming diagnosis is returned;
bounded naming diagnoses never authorize another turn or source fork. Both
providers use `[<full run UUID>] <description>` for new children, including
reconstruction. Codex names after acknowledgement and before its first model
turn. Claude passes the documented `--name` at fresh or forked launch, checks
installed flag support first, and retains a verified child before reporting a
metadata failure. Ordinary continuation preserves user-edited names. A rejected
Codex metadata RPC can continue the original turn; a rejected Claude launch or
unusable Codex naming transport pauses without replay or fallback launch.
See the session contract (`docs/product/PROVIDER_MODEL.md#sessions-and-context`).

Backend sessions are disposable. When a native context is full, the adapter
compacts it and retries once; persistent pressure moves ordinary turns to a
fresh session reconstructed from durable run state, artifacts, and the current
workspace. Explicit source sessions retain strict identity and lineage.
Interrupted ordinary turns revalidate canonical paths, durable task inputs, and
Git controls before restarting from the complete request in a fresh native
session. Read-only turns still require an unchanged repository. Polishing
Worker turns may preserve partial content, but index drift is rejected; the
runner owns the later staging handoff. Plan-execution recovery retains its
pipeline-specific one-shot commit reconciliation.
Interrupted local-commit turns are reconciled from Git state and never replayed.
For a Codex App Server `usageLimitExceeded` rejection or an explicit Claude
rate, quota, credit, or spend-limit rejection, the rejected native turn is
invoked once and the pipeline pauses as `backend_unavailable`. Durable workflow
state and safe workspace changes are preserved, and resume reconstructs the
pending request from runner state.

## Failure classification

Codex rejects incompatible response schemas locally with
`ERR_INVALID_CODEX_SCHEMA` before provider activity. This terminal input error
does not trigger provider retries or output correction. Pipeline validation
still enforces constraints such as unique finalization finding IDs when the
provider-compatible schema cannot express them.

Codex recognizes bounded structured non-transient HTTP client errors even when
the native failure is marked `other`. HTTP 400 `invalid_request_error` /
`invalid_json_schema` is terminal `ERR_CODEX_TURN_FAILED` with
`turn_bad_request`; it does not trigger provider retries, output correction,
or `backend_unavailable`. Native error details are discarded.

A structurally valid Codex HTTP 401 authentication envelope becomes the shared
`authentication_required` disposition. HTTP 403, authorization or permission
failures, conflicting or malformed payloads, and other providers without an
equivalent descriptor contract remain outside it. The runner persists only the
fixed redacted pause and resumes the same logical checkpoint after the operator
reauthenticates; it never exposes the native message, URL, request identifier,
payload, or credential material.

Explicit Codex overload and both providers' normalized availability failures use
the shared durable backoff without immediate adapter retries. Opaque Codex
`turn_other` retains its bounded fresh reconstruction and pause path. After
scratch retention, a fresh writable attempt requires proof that the preceding
attempt could not write. Policy,
protocol, isolation, usage-limit, and ambiguous-effect outcomes retain precedence.
A failed source fork is reconstructed as the same logical role without forking
the source again. Commit-readiness availability rejection requires persisted
proof that the executor never started and unchanged Git verification before
retiring the consumed authorization and scheduling a fresh one. Potentially
executed effects remain verification-only; native error details are discarded.

For failures without explicit availability evidence, when bounded adapter
recovery ends in an eligible transient pre-effect launch
failure, the availability pause retains only `failureClass` and the `spawn`,
`initialize`, `session`, or `turn_start` checkpoint. CLI status renders
`Launch recovery: <checkpoint> (<failureClass>)`; MCP status returns the same
two-field `launchRecovery` value. Source-fork requests retain it only before
native forking can begin (`spawn` or `initialize`). In lazy mode that early
failure restores the unconsumed one-time fork marker when no child exists, so
resume performs the source fork once. A failure at `session` or `turn_start`
fails the run instead of offering a resume that could create a second child.
Resume clears the projection; an operator pause preserves it, and cancellation
clears it.

## Claude settings capacity

Claude carries its protections in one inline settings argument. The turn stops
with `ERR_CLAUDE_SETTINGS_CAPACITY` when the settings exceed the adapter's
argument limit or cause an owned launch vector to exceed the host's per-string
limit. Status shows `Adapter diagnostic: operation_settings_capacity.` The
adapter message reports byte counts only. The rejection is terminal. At COMMIT,
the reviewed candidate is preserved for separately authorized follow-up.

The runner never reduces protections to fit: Git metadata, discovered controls,
credential denials and every declared protection stay. For Git and directory
turns, where the authorized scope allows, an operator can declare fewer or shorter
read-only roots, use a shorter workspace layout, or unset credential-shaped
environment variables the task does not need. Reducing declarations may not
apply when the scope requires them. Recovery is an authorized fresh run, never a
retry of this run.
