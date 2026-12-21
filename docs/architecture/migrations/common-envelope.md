# Common Run-Envelope Migrations

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

## Envelope shape and migration publication

`state.json` contains the common versioned envelope: monotonic revision,
pipeline ID and state version, an explicit runtime-compatibility tuple,
canonical paths, resolved roles, counters, hashes, pause state, session
lineage, nullable bounded active provider role/phase, timestamps, and opaque
pipeline-owned state, including its resolved settings from the initial
revision. The compatibility generation is maintained independently from the
package version, which is not a persistence contract.
The root validates JSON shape, size, and the common terminal/stop lifecycle;
pipeline-specific roles and outcomes remain opaque to the state capability.
Session lineage records an optional source-session reference, its resolved
trusted profile when known, and every direct child role/session ID with its
accepted-input and pipeline-checkpoint context key. Legacy role records missing
`profile` or `contextSize`, and missing or nullable `model`, normalize to
`current` in memory without rewriting state or event history. Envelope versions
1–7 also normalize absent active-role `effort` to `current`; version 8 requires
a portable effort value on every saved role. The leased runtime migration
persists those defaults without provider activity or configuration reload,
preserving prior journal records, progress, leases, and session evidence.
Changing runner configuration never re-resolves saved effort; changing protected
project configuration retains the safety pause without changing saved roles.
Native session resume remains an optimization rather than a correctness dependency.

Lock-free readers reject unsupported envelope, runtime, or pipeline versions
with an actionable version-skew error and never rewrite durable state. A
supported legacy envelope may be projected through the pipeline's explicit,
ordered migrations for status. Before workflow execution, the runner evaluates
the complete migration chain, validates the current pipeline shape, and appends
one complete migration event while holding the per-run execution lease. The
event upgrades the envelope and pipeline state atomically without rewriting
earlier history. Missing, failing, or forward-version migrations fail closed.

## Active-turn compatibility

Common run-envelope version 3 adds `activeTurn`, either `null` or the current
bounded `{ role, phase }`. Version-1 and version-2 runs project it as `null`
without rewriting state or history; the next mutating continuation persists the
explicit ordered runtime migration under the execution lease.

## Process ownership versions

Common envelope version 5 adds nullable `executionProcess` ownership. Version
11 adds the supervisor's bounded boot/start launch cutoff and changes the
runtime compatibility token. Version 12 adds a nullable, ordered launch-time
ancestry baseline bounded to 4,096 entries, each containing the boot ID, PID,
and start tick observed immediately before supervisor launch. Version 14 adds
the nullable SHA-256 identity of the supervisor's exact Linux control-group
membership. Versions 5 through 10 derive the cutoff from a valid recorded
supervisor identity during normalization. Versions 5 through 11 normalize the
baseline to null; versions 5 through 13 normalize the control-group identity to
null. Neither migration rescans the host or synthesizes recovery authority.
Historical ancestry and control-group fields remain strictly validated, including
ordering, size, boot identity and digest shape, but neither supplies recovery
authority. New launches retain the same persisted shape with null ancestry and
control-group fields; no global pre-launch process census is required. Valid old
records with or without those optional proofs use the same ownership policy.

## Audit snapshot-race barrier

Common envelope version 29 protects the audit-owned
[`auditSnapshotRace` pause](../../../pipelines/audit/docs/SPEC.md#workspace-snapshot-races)
from older readers that could otherwise overwrite or unwrap it. Version 28
has identity envelope normalization and upgrades through the leased runtime
migration. Audit state version 10 also migrates by identity to 11.
The release recorded envelope 29 and audit 11, with common runtime token
`1:29`. An older reader fails with
`ERR_RUNTIME_VERSION_SKEW` on load, before status, an operator stop,
detached stop reconciliation or a cold-resume configuration pause can
interpret or write the checkpoint. The barrier remains in
[envelope 30](#writable-native-loss-barrier).

## Writable native loss barrier

Common envelope version 30 admits attempt-bound
[writable native loss proof](../state/observations.md#writable-native-loss-proof).
Envelope 29 remains a supported predecessor and upgrades by identity in
the leased runtime migration, retaining saved audit snapshot-race pauses.
Historical attempts gain no proof. Pipeline versions stay unchanged.
The release recorded envelope 30 and common token
`1:30`. A version-29 reader fails with `ERR_RUNTIME_VERSION_SKEW`
before status, stop or resume can interpret or write the checkpoint.

## Audit report identity barrier

Envelope 31 and audit state 12 admit the direct and operator-retained
[`audit_report_identity_conflict` pause](../../../pipelines/audit/docs/SPEC.md#legacy-report-identity-overlap).
Both minimum versions are checked before append and during snapshot load and
journal replay, before stop admission can write. The leased identity upgrades
from envelope 30 and audit state 11 retain existing evidence and journal bytes.
Envelopes 29 and 30 remain readable with their snapshot-race and writable loss
evidence. The writable loss proof still requires envelope 30 and its owning
descriptor's exact turn and attempt bindings.

The release recorded envelope 31, audit state 12 and token
`1:31`. An envelope-30 reader refuses a version-31 snapshot or journal event
with `ERR_RUNTIME_VERSION_SKEW`, including when the snapshot still records
version 30 and the journal has already advanced.

## Replacement proposal repair barrier

Envelope 33 and execution state 49 are the minimum versions for a replacement
repair pause carrying a proposal fingerprint, including a pause retained by an
operator stop. The common store enforces both minimums on snapshot load and
journal replay and before append. A reader capped at envelope 31 fails with
`ERR_RUNTIME_VERSION_SKEW` before it can record a stop intent or resume, even
when its readable snapshot lags an envelope-33 journal event.
An operator wrapper may only retain the fingerprint inside its underlying
repair pause. Stop admission preserves the saved compatibility pair for
execution predecessors from envelope 23 onward awaiting the leased upgrade.

Envelope 31 remains readable in both snapshots and journal events. Envelope 32
is reserved for the withdrawn `363e991` package and is unsupported. Its
recorded delivery run remained at 31/47 at revision 819. The cumulative
replacement-repair change recorded envelope 33 and token `1:33`. See the
[execution migration](plan-execution.md#replacement-proposal-repair-pauses)
for the paired upgrade under the execution lease.

## Codex writable scratch barrier

Envelope 34 adds the Codex writable-attempt reservation and proof-bound
journal clears. The release recorded envelope 34 and common
runtime token `1:34`. It accepted supported predecessors, including deployed
31/47, 33/49 and 34/49 execution checkpoints. Stop admission preserves those
saved execution pairs while the leased migration is pending. The
migration appends the supported target envelope and any applicable pipeline upgrade
while preserving the checkpoint and original journal prefix. The deployed
envelope-31 reader rejects a version-34 snapshot or a version-34 journal tail
over a version-31 snapshot before stop admission or resume can write.
[Scratch recovery](../recovery/journal.md#codex-writable-scratch) owns the
replay and clear requirements.

## Replacement finding evidence barrier

Envelope 34 also fences [execution state 50](plan-execution.md#scoped-finding-evidence).
This guard requires the persisted runtime tuple `2:34` for Execution 50.
The common store rejects a mismatched tuple or envelope. A generation-1 reader,
including the cumulative 34/49 reader, returns `ERR_RUNTIME_VERSION_SKEW`
before stop intent or journal writes when either the snapshot or its journal
tail records the new tuple. The Codex scratch guard continues to use the common
envelope version independently.

Stop admission preserves 33/49 and 34/49 checkpoints under generation 1 until
the execution lease appends their migration. A published 34/49-to-34/50 upgrade
changes the pipeline version and runtime tuple within envelope 34. Polishing 28
used `1:34` in that envelope.

## Terminal precommit ownership barrier

Envelope 34 requires `3:34` for Execution 51 and retains `2:34` for Execution 50.
A version-50 reader rejects the new tuple with `ERR_RUNTIME_VERSION_SKEW`
before descriptor replay, including when a direct 49-to-51 migration is
published and the snapshot still points to version 49. The release retained
the common `1:34` tuple and recorded Execution 51 separately.

## Claude allocation provenance

Envelope 35 adds optional Claude execution-resource provenance with the
allocation boot ID, the filesystem type `tmpfs`, and the bound observation
attempt and turn-start revisions. Runner binds it to the producing read-only
request and its own active attempt. The two allocation records carry the same
claim. Historical resources gain no provenance.

Compatibility metadata records envelope 35 and common token `1:35`. Snapshot
and journal readers use the same supported envelope set, which explicitly
includes 34. The leased runtime migration upgrades 34 by identity, retaining
the pipeline state when its version is unchanged and preserving the journal
prefix. Stop admission keeps the saved envelope when the active turn has
pending retained writable loss or an attempt with recorded writable loss.
The execution lease owns the exact migration of that checkpoint.

## Inventory change barrier

Envelope 35 requires `4:35` for
[Execution 52](plan-execution.md#inventory-change-certificates) and retains
`3:35` for Execution 51. A state-51 reader rejects the new tuple with
`ERR_RUNTIME_VERSION_SKEW` before descriptor replay, stop admission or resume
writes, including when a published migration's snapshot still points to an
earlier version. The common token stays `1:35`.

## Review transport barrier

Plan-authoring state 13 and Polishing state 29 use runner compatibility `5:35`
within envelope 35.
Initial publication or a complete leased migration records the tuple using
existing journal fields before any scoped App Server metadata can appear. A
version-12 authoring or version-28 Polishing reader refuses a current snapshot
or encounters the fenced event before private metadata when replaying a
lagging snapshot. Both
paths report `ERR_RUNTIME_VERSION_SKEW` before any stop or resume writes.
The other pipeline and protocol versions keep their own compatibility rules.

## Reviewer control refusal barrier

[Execution state 53](plan-execution.md#reviewer-control-refusal) uses `6:35`.
A state-52 reader rejects it before any recovery or stop writes, including
when it encounters the fenced event while replaying a lagging snapshot.
Package metadata records state 53 for plan execution.

## Catalog recovery evidence

Common envelope version 28 adds the private per-role completion receipts of
[explicit-model catalog recovery](../recovery/journal.md#explicit-model-catalog-recovery).
Migration starts with empty receipts and retains terminal workflow states.
Version 28 remains a supported predecessor.

Common run-envelope version 28 with version-2 observations adds optional
rejection evidence on failed attempts. At terminal settlement, Runner derives
it from that invocation's normalized adapter failure. `writableRejection`
requires a `workspace-write` checkpoint and the exact `model_unavailable`/
`turn`/`rejected`/`none`/`terminal` record. Runner adds `writableRetryEligible`
only for a non-fork request. Reconciliation may use the no-effect record on
its own, but writable retry and catalog-triggered restatement require the
eligibility marker. `commitRejection` requires a
`commit:<step>` checkpoint and the exact `model_unavailable`/`commit`/
`rejected`/`none`/`terminal`/`not_started` record. Validation rejects any other
value, status or checkpoint. The evidence stays private and older envelopes
omit it.
