# Polishing Operator Stops

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

## Operator Pause And Cancellation

The runner's durable stop protocol applies to every role, checkpoint, and mode.
An accepted request aborts only registered execution. The runner contains
owned processes in private PID namespaces. A runner nested inside the
runner-trusted validation namespace uses an owned session when that sandbox
denies another PID namespace, without widening the enclosing sandbox. It waits
for owned containment teardown, including detached descendants, before repository
reconciliation. The runner keeps its
execution lease and any held worktree lease until the pipeline's read-only
reconciliation path has accounted for the interrupted turn. That path cannot
invoke providers, trusted checks, or artifact writes. It revalidates frozen
inputs and the original access contract, preserves existing artifacts and safe
partial content, and retains unsafe input or repository changes as blockers.
It never rolls back content or changes Git controls.

Shared-host supervision and owner-loss recovery associate processes through
owned-session membership, a matching launch token or observed owned ancestry.
Available parent links continue through inaccessible environments, and observed
association survives later evidence loss. Unassociated processes neither block
progress nor receive signals because metadata is unreadable, their session is
newer or their cgroup is shared. Historical ancestry and control-group fields
remain strictly validated but optional; new launches store null values. Required
supervisor identity and namespace, live-owner exclusion, bounded inspection and
journaled retirement remain mandatory. Recovery never signals persisted host
PIDs. Shared-host discovery cannot prove absence against arbitrary same-user
processes hiding all ancestry and token evidence; see the
[safety contract](../../../docs/product/SAFETY_MODEL.md#inputs-artifacts-and-state).

A completed operator pause uses `WAITING_FOR_USER` and `operator_paused`.
It ordinarily offers a null resume action. The
[run lifecycle](../../../docs/architecture/run-lifecycle.md#run-lifecycle)
defines the cancel-only retained-attempt exception. The private checkpoint
preserves the reconciled workflow position, logical turn, and preceding pause.
When offered, resume restores the paused checkpoint's blockers and pending
editor authorization without consuming them. Session reconstruction uses
frozen roles, mode, settings, and source lineage. An interrupted role does not
refork its source. `CANCELED` is terminal and inspectable, and every resume path
rejects it. A settled pause accepts only a fresh cancellation at its current
revision. Until reconciliation,
validation accepts that pending cancellation over the preserved pause checkpoint,
which reconciliation wraps once as `operator_canceled` without provider work.

Writable partial changes advance the baseline only after the unchanged-index
and Git-control checks pass. They invalidate candidate, finalization, and
confirmation evidence, clear a spent or pending finalization correction bound
to the earlier content, and charge actual correction work once. A stop racing `HANDOFF` inspects saved effects only.
It settles verified staged completion or a verified staged whitespace
rejection, retains untouched work pending, and preserves uncertainty or
contamination as safety blockers. A stop that wins before the serialized
no-change append retains `CONFIRM`. An appended completion remains durable.
See [the handoff contract](handoff.md) for proof and recovery rules.

A stop over a restatement offer retains it unconsumed; over a consumed
[restatement](workflow.md#completion-report-restatement) it keeps existing
contamination, reconciles and retires an active turn read-only, checks inputs
and publishes recorded configuration refusal evidence, without dispatching.
Settlement keeps a safety stop published there, such as changed inputs, ahead
of a configuration failure observed by the same stop. A cleanup failure keeps
custody and the pending stop recoverable under the retained lease.

## Clarification Freeze Checks

A failed READY freeze or refreeze precheck is a `FAILED` `internal_failure`
that may persist one Runner-owned `clarificationCheck` label:
`control_listing_race_repeated`, `control_binding_changed`,
`protected_overlap`, `transcript_not_ignored` or `control_inspection`. The
field is exclusive with output `diagnostic` and adapter `diagnosticClass`;
legacy and plain failures omit it. Its projection appends
`Clarification check: <label>.`, states that the failed freeze attempt changed
no transcript, index or Git state while earlier authorized transcript edits are
retained, and gives static guidance ending with "then start a new polishing
run": stop concurrent Git, IDE or provider-control writers; verify that Git
metadata, pointers, artifact parents and provider controls are intact; remove
the conflicting control or alias or choose another artifact root; restore an
ignore rule covering the artifact root and untrack the transcript, because Agent
Runner never edits ignore rules; or restore the protected controls.
