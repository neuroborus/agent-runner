# MCP Actions and Detached Dispatch

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

## Durable actions and start recovery

Mutating MCP calls require an opaque idempotency key. The state layer hashes the
key, binds it to the tool and canonical arguments, and durably records an action
intent before mutation and a receipt before returning. An exact retry returns
the receipt; reuse with different arguments fails. An incomplete run intent is
reconciled against the reserved run ID, current revision, submitted transcript
hash, and execution lease before work is launched again.

`run_start`, `run_respond`, and `run_resume` request exact action settlement
before inspecting the run, checking launch capability, or validating the
workspace boundary. A completed receipt recovered there replays immediately.
For a settled intent, inspection uses the saved dispatch context for correlated
proof and diagnostics. The [ordinary action store](../state/storage.md#managed-ordinary-actions)
owns reservation settlement.

`run_start` persists the run before spawning `agent-run resume` as a detached
child with no inherited standard streams. A fresh request awaits the
[native owned-launch gate](../runtime-ownership.md#native-platform) before
boundary preflight or action intent creation. Completed receipts replay whether
found during the initial read or after acquiring the action. An incomplete
intent with durable dispatch readiness completes the receipt without launching
again. Any other request that has yet to pass the gate awaits it before
inspecting the reserved run or creating or dispatching a run. Errors from the
action read, action acquisition or readiness inspection keep their existing
codes when raised before the gate. If the gate refuses a retry, the action is
released without completing the receipt or changing its dispatch context.

After the gate, an incomplete start loads its reserved run and validates the
request paths against that run's frozen workspace selection. A reserved run
keeps its workspace and plan kind despite changes to defaults. Current
configuration is resolved only when creating a new run.
`run_respond` atomically writes the
identified answers, records their transcript hash in run state, then launches
the same detached continuation. `run_resume` normally accepts only an action
applicable to the persisted pause. Two exact-revision, action-free recovery
paths are additional: a nonterminal checkpoint with no pause or live owner, and
an ownerless applicable stop. Stop recovery persists its own idempotency intent
and private stop-checkpoint revision, so it uses a new key and does not require
the original stop key. A non-null action, stale revision, live owner, or
duplicate ownership race is rejected without weakening ordinary pause-action
validation.

A certified Codex scratch-retention clear counts as pre-continuation recovery
only when it changes custody alone. If the dispatch owner dies before
`dispatch-ready`, the same idempotency key may select a fresh dispatch ID at
the certified revision. The replacement confirms any pending writable loss
before continuation. [Scratch replay](../recovery/journal.md#codex-writable-scratch)
owns witness validation.

If the journal already rules out continuation of an open retained Codex
attempt, `run_status` and `run_wait` expose the bounded provider diagnosis and
direct cancellation at the inspected revision. For a settled operator pause,
they preserve the pause and settlement and withdraw the descriptor's resume
offer. An exact-key replay preserves any acknowledged receipt. An incomplete
dispatch reports `ERR_RETAINED_SCRATCH_RETRY_BLOCKED` without launching a
replacement for the failed work. An applicable stop can still use its
separately bound reconciliation path.

## Ownership and stop reconciliation

An ordinary continuation child owns the existing per-run execution lease and,
for plan execution or polishing, the canonical-worktree lease. Before ordinary
detached dispatch, MCP rejects an already-owned worktree without completing the
idempotency intent, leaving the reserved durable run available for an exact
retry. After spawning an ordinary mutating continuation, MCP withholds the
receipt until journaled readiness correlates that dispatch with process retirement
and checkpoint continuation under the required leases. A child that loses a
concurrent ownership race leaves the intent incomplete and exactly retryable.
Child-exit and ownership notifications wake bounded inspection; unrelated
revision changes and transient lease ownership cannot acknowledge a launch.

A dispatched continuation would execute the workflow, so before spawning any
child with a dispatch the launcher calls the selected
[`assertOwnedLaunchAvailable`](../runtime-ownership.md#native-platform) and
maps a refusal to `ERR_DETACHED_OWNERSHIP_PENDING`. Windows therefore refuses
detached workflow continuation without starting an inert child; launches
without a dispatch are unchanged. After spawning, the child's identity is
registered only when `inspectDispatchOwner` classifies it as `live`. A dead,
replaced or unverifiable dispatcher fails registration with
`ERR_DETACHED_OWNERSHIP_PENDING`, cannot advance admission and is killed before
receiving its dispatch.

The receiving end is gated the same way. When the private dispatch marker is
present, `awaitDetachedDispatch` calls the same owned-launch assertion before
the platform receiver. A refusal consumes the marker and raises
`ERR_DETACHED_OWNERSHIP_PENDING` before any listening signal, run lease,
`dispatch-started` record or recovery-failure record. Without the marker it
makes no assertion call, so ordinary and action-free recovery are unchanged.
Production Windows dispatch therefore still refuses at both ends: no product
command, flag, configuration or environment variable reaches either seam. Only
the test-only native fixture injects an accepting assertion to prove the
Windows transport.

The launcher keeps these bindings, the owned-launch refusal, dispatch
validation, registration and the one-shot ten-second handoff in shared
orchestration. The selected adapter's
[detached controller transport](../runtime-ownership.md#detached-controller-transport)
performs the spawn, IPC framing and handle cleanup. The dispatch is sent only
after the child is listening and its live PID, hostname, boot and start
identity are durable. The child consumes its private marker before waiting,
refuses execution after channel loss before admission and closes IPC once it
accepts. Only an unsent child is killed, so uncertain delivery keeps ownership
exclusion.

If publication of the dispatch context was interrupted before any child was
admitted, settlement can recover the intent with its saved dispatch ID and
null owner. With the saved revision still current and no delivered child,
the exact retry can launch once under a fresh dispatch ID. After admission,
if receipt publication rolls back to the intent, matching durable readiness
can complete the receipt for the original dispatch without another launch.
A live child without readiness still excludes redispatch and yields
`ERR_DETACHED_OWNERSHIP_PENDING` when bounded inspection ends. For an exact
retry of a managed resume with a saved child identity, this inspection covers
the interval after the child takes the run lease and before it journals
admission.

Detached stop reconciliation has the stronger completion condition. MCP binds
the launched child to the exact stop checkpoint and follows it until that stop
is durably settled or that child exits; transient acquisition of the run lease
is not progress. Exit before settlement leaves the recovery intent retryable
and reports detached-start failure or the distinct runtime-version-skew error.
A delayed child carries the checkpoint revision and becomes a no-op after that
stop settles, so it cannot resume a reconciled pause or revive cancellation.
An MCP disconnect, tool timeout, worktree conflict, or duplicate recovery
launch cannot create a second workflow owner.

`run_pause` and `run_cancel` delegate directly to the state-owned stop action,
so the acceptance event and receipt are durable before either tool returns.
Both require the caller's exact inspected revision and idempotency key. An
exact retry replays the receipt; a stale or conflicting request never refreshes
itself. A live execution owner observes the durable request through the runner
monitor. If ownership was already lost, MCP launches a detached action-free
resume to perform the same-run reconciliation. The follow-up settles its
exact recovery action using the saved stop checkpoint before inspecting the
run. Inspection uses the settled dispatch context and still checks the run and
stop request before returning for a completed recovery action. Missing or
unreadable run state still fails. If the child exits first, the
diagnostic identifies a conflicting canonical lease by its recorded owner run
ID, distinct from the ownerless run whose stop remains applicable. Execution
and worktree leases still exclude a second owner. Client cancellation stops
only the tool's wait and does not retract the request or terminate the detached
child.

Run dispatch and stop actions release their handles after success or failure.
Managed action cleanup preserves an earlier operation failure. Shared actions
retain their existing release-error precedence.

At MCP startup, the root freezes one bounded detached-compatibility token
derived canonically from the detached protocol version, root run-envelope
compatibility tuple, and the sorted ID/state-version pairs of every loaded pipeline descriptor. Detached
launch passes that token in an internal environment field. After loading its
own registry, the child independently recomputes and compares the token before
acquiring a run lease, recovering state, or evaluating a migration. A mismatch
uses a distinct exit status that the parent converts to an actionable
version-skew error; `state.json`, the journal, leases, the durable run, and the
incomplete idempotency intent remain exactly at their pre-dispatch state for an
exact-key retry after the MCP process is restarted. Client disconnect and wait
cancellation still affect only the client-side operation.

For a bootstrapped installation this protocol runs inside the already pinned
payload. Payload and Node-identity admission happen before child application
imports; compatibility and dispatch admission still happen before run effects.
Replacing the outer npm path cannot redirect either the current server or its
detached continuation to another application tree.
