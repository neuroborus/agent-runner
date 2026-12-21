# Bounded Action-Free Continuation

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

## Admission and readiness

CLI resume accepts an optional `--expected-revision`; MCP resume always binds
its inspected revision. Both enter the same runner resume path. Admission
checks the revision under the execution lease before recovery. An ownerless
nonterminal checkpoint with no pause also accepts action-free continuation,
including a crash between admission and the first provider turn. Retained
process/resource reservations are exclusion evidence, not proof of a live
runner: only same-host owner inspection decides whether to dispatch a replacement.
Same-run worktree reclamation retains exact process identity, mutation, and
reclaim-marker checks, and recovery reuses an already-held worktree handle.

MCP action-lease contention returns `ERR_MCP_ACTION_IN_PROGRESS` immediately.
Detached dispatch uses revision/lease notifications and the correlated child's
exit, with at most 64 inspections within 30 seconds. Exhaustion returns
`ERR_DETACHED_OWNERSHIP_PENDING`; it does not clear ownership or cancel the child.
The client can retry the identical key. Client cancellation and disconnect affect
only observation; reconciliation and receipt publication keep their action lease.

Before IPC admission, the action intent saves a dispatch UUID, exact revision,
and the child's hostname/boot/PID/start identity. The inert child waits up to ten
seconds for admission and cannot execute after a pre-admission disconnect.
Under the execution lease it journals a correlated `dispatch-started` event
before potentially long recovery. After process/resource retirement and acquiring
the required worktree lease, `dispatch-ready` marks checkpoint continuation;
short input/configuration paths can acknowledge their durable return; stop
recovery uses its existing checkpoint-bound settlement without appending another
acknowledgement revision.
These events do not approve content or attest workflow completion. Public activity
and progress output omit the private correlation UUID. Legacy confirmation
proof accepts these events only when the complete state is unchanged apart
from revision and timestamp; it is rebuilt for the acknowledged snapshot. The detached compatibility token versions
this admission protocol independently of the run envelope.

CLI resume consumes the detached compatibility and stop-checkpoint bindings
once, before it constructs the runner and therefore before dispatch admission,
recovery, and any Git, provider, or validation child. Their captured values,
not the inherited environment, drive the runtime-compatibility gate, stop
settlement, and recovery diagnostics. The launcher contract is unchanged: with
or without IPC it sets its own compatibility token, forwards a stop checkpoint
only for stop continuation, and drops any ambient one.

A restarted control plane adopts only matching journal evidence, never arbitrary
revision movement or transient lease ownership. A live or unverifiable recorded
child prevents redispatch. A dead/replaced child without a ready event permits
same-key recovery only at its unchanged revision or while its admission is
followed exclusively by root reconciliation. Another admission or workflow turn
makes that request stale. Before replacing a recorded dispatch whose child is
gone, MCP refreshes the checkpoint and checks the original dispatch again.
Matching durable readiness completes the original receipt, including after
later pauses or input changes. Stop receipts additionally require settlement of
the specific saved stop checkpoint. An action-free resume with no live owner
binds to that checkpoint even when the pending stop has deferred timing.
An ordinary stop recovery can retry after publishing a state-only reconciliation
marker if the admitted stop request remains unchanged. The marker gives no
settlement credit. The retry still requires the previous owner to be gone
and reacquires the required leases.
A different worktree owner remains identified in the retryable diagnostic.

A descriptor-certified checkpoint, such as an execution
[frozen-check change request](../../../pipelines/plan-execution/docs/recovery.md#certified-inventory-change-requests),
extends this rule. The exact leased State 52 to 53 migration can prepare
the same admitted checkpoint, as can response-only resets of that certificate's
bound provider episodes. These transitions preserve retryability.
After verifying the persisted boundary, leases and quiescent custody, the Runner
publishes the blocker and its dispatch ID and admitted revision in one journal
event. A null resume that restores a wrapped blocker also records its readiness
with the restored checkpoint. A prefix containing only the upgrade or bound
resets can be continued after the prior owner is proved gone. Stop recovery uses
its own checkpoint-bound settlement receipt.
The publication permits receipt repair without another child. Settlement by a
different owner or another intervening transition cannot acknowledge that dispatch.
Admission and readiness proofs replay the byte-certified journal prefix. For
ordinary continuation the start must match the dispatch at the admitted revision
plus one, followed by its matching ordinary readiness event. If publication
races the proof, State permits the bounded journal observation continuations
only after proving a valid extension of the original prefix. Both the first
receipt and an incomplete exact-key retry use this proof.

A readable line may still be awaiting the writer's sync. Before returning
readiness, State flushes the certified segment prefix through safely opened
existing files with write access for Windows flushing. It rechecks the
certified bytes, file identities and journal namespace. Ordinary readiness
follows the same directory-sync policy as its publication. Certified publication
still requires directory sync. A checkpoint-bound stop receipt looks up its
settlement in that same verified history. When the stop wraps a certified
blocker, it requires the same strict synchronization proof. A failed
durability proof leaves the intent incomplete without authorizing another
dispatch.

## Correlated recovery diagnostics

The state capability exposes `recordRecoveryFailure(runId, dispatch, { stage,
error })` and `readRecoveryFailure(runId, { id, expectedRevision, owner })` for
detached recovery diagnostics. Each dispatch has an immutable, exclusively and
atomically published `.recovery-failure-<uuid>.json` beside the run state, bounded
to 4 KiB on publication and reads, and reserved from ordinary run-artifact writes.
Publication derives hostname/PID/boot/start identity from the publishing child.
Reading requires the exact run UUID, dispatch UUID, expected revision and child
identity already recorded in the action intent; mismatches and missing historical
records return no cause. A late child cannot replace a later dispatch's record.
Identical writes are idempotent; conflicting records are rejected.

These sidecars use the existing durable exclusive-file publication protocol,
without acquiring the execution or action lease or reading the workflow journal.
They can therefore retain failures before execution-lease acquisition or durable
readiness. The closed record stores a finite recovery stage, recognized Runner
error code and fixed allowlisted explanation; unrecognized errors retain a null
code and an unavailable explanation. Error messages, causes, stacks, provider
output and transcripts are discarded. Exit codes and signals are separate
observations and are never inferred from a diagnostic. A diagnostic cannot
acknowledge dispatch, complete an action receipt, change acceptance or workflow
state, or release uncertain ownership.

The CLI resume boundary publishes this diagnostic after a failed admitted
dispatch, using the actual recovery stage reported by the runner. Runtime
compatibility and execution-lease failures can therefore be retained before
admission is journaled. Diagnostic publication failure preserves the original
failure and its exit status. CLI recovery explanations use the same allowlist;
native messages, causes and stacks never supply detached diagnostics.

The launcher forwards both child exit arguments. MCP dispatch errors expose
`dispatchFailure: { exitCode, signal }` separately from the nullable
`recoveryCause: { stage, code, explanation, ownershipDiagnostic }`. Tool errors return `isError: true`
with these fields, the dispatch error `code` and safe `message` in both text JSON
and `structuredContent`. Only exact state-owned correlation admits a cause;
missing, invalid or mismatched diagnostics explicitly leave it unavailable.
Failed journal, status or ownership inspection for a recorded dispatch uses
the same safe projection, including identical-key retries after restart.
Stop recovery loads its saved action context before status or lease inspection,
including the original checkpoint retained by a superseding cancellation.
Inspection failure grants neither receipt completion nor replacement authority.
An unobserved exit has null facts, including after control-plane replacement;
neither a signal nor an exit code establishes a recovery cause. Version-skew
exit handling retains its distinct restart instruction. An ordinary
continuation exit before acknowledgement, without version skew and with a
correlated `ERR_PROVIDER_POLICY_CHANGED` cause, replaces only its plain
same-key retry clause: the frozen provider policy cannot be refreshed, so retry
the same key only after the provider and workspace readiness it recorded is
restored; otherwise inspect the run with `run_status`, cancel it with
`run_cancel` at the inspected revision and, after cancellation settles, start a
replacement run with a new idempotency key. The conflicting worktree-owner
clause, error code, dispatch facts, cause and incomplete intent are unchanged;
stop-reconciliation, skew and other-cause exits keep their wording. Admission errors also
discard arbitrary native error text. Bounded event-driven inspection, runtime
compatibility, readiness, stop settlement and exact-key retry rules are unchanged.
Failed dispatches retain incomplete intents and ownership exclusion. Retrying
does not repair the reported blocker or acknowledge workflow success.

## Interrupted provider ownership

Action-free provider process-proof failures leave the active turn and exact
pipeline checkpoint durable, including a finalization failure after command
execution. They do not become terminal `internal_failure` or accept output,
fingerprints, or checks while ownership is uncertain. Resume retires retained
processes first, then performs the pipeline's ordinary interrupted-turn Git/input
reconciliation. Consumed effects retain verification-only recovery.
