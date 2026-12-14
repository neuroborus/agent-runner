# Preserved Replacement Execution

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

### Durable preservation foundation

The public state/Git capabilities preserve unfinished commit work. The
primitives alone cannot change eligibility, invoke an assessment, accept a
revision or authorize a commit. Eligible execution coordinates their use only
after reviewed acceptance and complete replacement validation.

Capture requires both run and worktree leases at a reconciled checkpoint. A
write-ahead intent binds the exact run, revision and inspected snapshot before
storage allocation. Verified manifests retain changed paths against the
immutable baseline, including binary bytes, deletions, executable modes and
link targets represented as ordinary blobs. Large content remains outside
bounded state JSON and is never treated as transient validation storage.

Restoration requires a journaled operation and verified saved ownership before
removal. Only explicitly authorized paths may change, and their current HEAD
baseline must still match the saved baseline. Child commits outside those paths
remain intact. Recovery accepts only original or intended content, verifies
unrelated paths and unchanged index/Git controls, and reconciles prepared atomic
replacements by identity. Unsafe aliases, substituted ancestors/storage,
unproved temporaries and external drift cannot authorize overwrites. Interrupted
capture/restoration, cancellation and disconnect retain saved work; no automatic
disposal, staging, stash, reset or second clone is involved. Common envelope
version 23 journals compact immutable-record references with an explicit empty
legacy migration; the pipeline state version and workflow remain unchanged.

### Preserved replacement execution

Pipeline state version 32 activates assessment/revision execution only for newly
created commit-plan runs. The version-31 migration adds an empty
`replacementExecution` ledger and preserves disabled eligibility without
creating approval, validation, saved bytes or effect authority. All older
migrations still traverse that disabled boundary. Resolved settings remain
frozen. Independent remains the default/recommended mode; lazy is explicit.

At a reconciled content checkpoint, `replacement-execution.js` measures against
the immutable step-start HEAD. It binds the exact effective step, sorted changed
paths, frozen inputs, validation infrastructure and inspected content. Repeated
unchanged checkpoints in the same invocation need no repeat measurement. The
strict threshold and three-assessment original lineage ledger still apply.
Atomic decisions continue through ordinary gates. Measured size alone never
pauses work.
A fitting split with proposal allowance may produce a proposal. Distinct
read-only mode-specific plan gates precede acceptance. Rejected plans return
to bounded read-only Worker draft correction without arbitration or writable
authority. Neither reconstruction nor a corrected draft renews consumed
proposal allowances.
Each repair prompt requires 2–16 commits with exact Conventional Commit
subjects and nonblank bodies, with separate 100,000 UTF-16 code-unit caps for
the draft and the full spliced plan. An unchanged repair or a changed draft
that fails these structural or size constraints pauses at
`effective_plan_output_invalid`. Runner retains the previous rejected proposal,
findings, assessment reservation, spent allowances, and suspended checkpoint.
For changed-draft rejection, Runner reports fixed field and constraint evidence
and keeps rejected text and parser details out of status and logs. An explicit
`null` resume retries the same read-only repair. Rejection publishes no new
proposal or approval and performs no Git or preservation effects.
The same pause covers an invalid read-only size-assessment result: no decision
is recorded, and an explicit resume retries the exact pending reservation.
Proposal allowance takes precedence over fit. With allowance available, a
pending split that would grow the spliced effective plan beyond 100,000
characters pauses for retry at its exact reservation before decision publication.
A matching saved oversized split keeps its receipt and candidate, continues
unsplit through the ordinary gates, and has its reason withheld in progress.

When distinct rejected proposals exhaust the original step's allowance, the
`fix_limit_reached` pause binds the latest rejected proposal fingerprint and
the actual suspended checkpoint (`IMPLEMENT`, `CHECK_AND_FIX`, `CLEAN_CONFIRM`,
`REVIEW`, or `CONFIRM` under the existing mode rules). A positive additional-round
grant is the sole continuation. The grant extends the existing lineage allowance
and resumes the same read-only repair with its assessment binding, findings,
pending correction and spent allowances intact.

Output exhaustion retains the exact read-only assessment, plan-review/repair or
revision-discovery checkpoint, independently of the suspended content phase.
Resume reconstructs that checkpoint without reserving another assessment or
granting a fresh correction allowance.
Repository mutation during any read-only refinement turn persists the ordinary
`read_only_agent_mutated_repository` stop before preservation or commit; failed
publication recovery cannot suppress that contamination diagnosis.

Accepted authority is published before selection changes. Each mode-required
role then completes additive revision discovery; every complete capability
report must be satisfied before separation. Frozen role inventories remain
historical, while the selected schedule and capability inspection consume the
accepted revision's complete receipts. Unchanged later subjects/bodies and all
future checks retain validated correspondence. Completed bootstrap work units
are retired when their complete revision schedule is selected; their receipts,
correction consumption and subdivision totals survive.
Discovery capacity exhaustion retains its field/limit diagnostics under the
ordinary capacity pause. Replacement discovery reuses the role's `bootstrap`
correction allowance. When that allowance is already spent and the local
discovery normalizer rejects the same attempt's returned catalog for
`discovery`/`preserve-prior-revision-requirements`, Runner pauses at
`effective_plan_output_invalid` with that fixed field/constraint evidence and no
payload text. The accepted revision, candidate, receipts, ledgers and any
pending correction are retained. An explicit `null` resume retries the same
read-only discovery without new allowance, approval or effect; every other
replacement-discovery failure keeps its existing route. A material product decision uses the clarification
service's `IMPLEMENT` compatibility route, preserving the suspended content
checkpoint separately from accepted revision authority and lineage accounting.
Recording a product question journals its prior input binding and checkpoint
through `replacement-inputs.js`. Authorized answer consumption records the new
binding and archives any completed revision receipts without rewriting them.
Phase-local pending correction markers retire before implementation resumes;
consumed counters, correction history and versioned finding obligations remain.
Answer consumption retires active reconsideration even on an assessed lineage
with zero accepted revisions. Read-only compatibility and transcript freezing
precede fresh plan approval, rediscovery or ordinary step work.
The unchanged accepted plan requires fresh mode-specific read-only plan approval
against the answer, followed by complete role rediscovery; earlier role additions
remain mandatory. Pending work units retire while correction and subdivision
consumption survives. Subsequent size assessments may use the authorized new
binding, retaining earlier attempts and the same three-attempt lineage limit.
A clarification that invalidates accepted boundaries requires a revised plan and
new run. A saved negative plan review remains blocking after interruption;
recovery publishes the same plan-revision stop before discovery or workspace
effects, including when the original pause publication was interrupted.
A plan-revision outcome retains its reason and evidence;
none of these outcomes can authorize separation.
Frozen-input drift and read-only contamination retire active selection,
implementation and gate evidence while retaining historical inventories needed
to validate durable revision receipts. Pending separation records remain
recoverable under the blocking outcome without restoring execution authority.

A separation record binds the revision, unique preservation/restore operation
IDs, inspected snapshot and capture/restore/ready phase. Root runtime supplies
both held leases to state-owned preservation, using the latest serialized
capture revision even when capability preparation has published events. The
entire unfinished candidate is captured and every byte read back before any
removal. One journaled restoration restores all captured paths to their saved
accepted baseline without touching the index. Its verified clean snapshot is
published before ordinary Worker implementation. After verifying the restoration
receipt and clean expected HEAD, Runner fingerprints the established validation
infrastructure and rechecks the observed snapshot with the read-only guard.
The first durable `ready` transition records the digest with the clean repository
baseline and retains the reviewed inventory, schedule and historical receipts.
When settling after input invalidation, the inventory and digest stay null.
Finalization compares the candidate against this binding, and terminal confirmation
evaluates any validation change made during reconstruction or later candidate work.

Interrupted restoration settles through the same operation before generic
repository-drift checks; substituted storage, controls or unrelated content cause
a safety pause. A pending `restore` can establish the binding after verification.
Existing `ready` records and their accepted evidence are retained because current
workspace bytes cannot prove what was measured at their publication.
Ready publication retires the former candidate's pending correction marker
before entering `IMPLEMENT`, retaining consumed lineage budgets and owned findings.
Immediate pause/cancellation recovery settles an already journaled restoration
before inspecting generic drift. Recovery cannot start capture or a new
restoration; unstarted operations remain suspended until an authorized resume.
If fingerprinting fails during a stop, Runner rechecks the verified restored
snapshot and can settle the stop at `restore`, retaining the prior binding and
saved bytes. An authorized resume must verify the receipt again and establish
the new binding before publishing `ready`. If resume confirms the frozen
finalization file is missing or unsafe, Runner records the fresh-run pause at
`restore`, retaining the receipt, prior binding and saved bytes.

Worker reconstructs only the selected replacement from verified external
manifest and content-addressed blob references. The state service verifies all
saved bytes before returning references; prompts contain no complete file bytes.
Read only the listed manifests and needed blobs, checking manifest/file hashes,
sizes and saved before/after descriptors. References grant no preservation writes
or access to unrelated state. Their cumulative context is bounded to 65,536
UTF-8 bytes. Before restoration, the complete first reconstruction prompt must
also fit the existing 32 MiB adapter contract; capacity failure preserves the
saved candidate without starting a new restoration. The Worker adapter must also
confirm command-level read access to every exact referenced manifest and
non-deleted before/after blob. Admission
uses the selected provider's proved policy and host file readability, without a
model turn or new mount grants. Claude runner-boundary command masks hide host
`/tmp` and `/run`; native Read cannot substitute for byte-exact binary recovery.
Inaccessible sources or missing adapter admission support pause as
`environment_blocked` with the candidate and captured bytes intact, and resume
rechecks access before restoration. This is ordinary initial implementation with
durable step-start evidence, including reconstruction after
native-session loss. No complete large diff is retained in the inspected
workspace while arbitrary subsets commit. Future work stays in external
preservation storage; later replacements start from the preceding verified
child's baseline, never restore over an earlier child, and can reread saved
work. Cancellation and cleanup cannot dispose of that work.

Every replacement passes its complete mode-specific candidate convergence,
finalization, distinct terminal confirmation and exact one-shot commit gate. Persisted implementation
or gate evidence under an accepted revision requires its ready separation and
selected complete revision schedule; unprepared authority cannot carry approval.
Versioned findings remain owned by their mapped replacements and are included
in their context. Finding-specific dispute decisions, pending disputes and
Reviewer reconsideration requests, stable-finding consumption and exact overrides
are stored against the reviewed payload fingerprint and
ownership. Sibling working IDs start empty; only the same owned version can
inherit those records. Reusing an ID for another finding grants no prior decision
or consumption. Reconstruction and authorized answer consumption suspend owned
pending disputes, their counts and Reviewer reconsideration requests in the
versioned ledger throughout `IMPLEMENT` and any compatibility pause. Exact
request ownership requires the accepted revision's finding ID, payload
fingerprint and mapping to the selected step. A sibling-local dispute and its
count survive resumed implementation and retain their Reviewer payload when an
owned primary finding shares the ID. A conflicting candidate report leaves the
earlier dispute active for independent disposition before review reconverges.
When a candidate report and deferred disputes exceed the finding limit together,
Runner settles the existing disputes and then obtains a fresh candidate review.
One pending correction accounts for the complete batch of unresolved findings,
including any deferred dispute omitted from the report. The resulting counts
remain available during dispute settlement and fresh review.
Primary repairs keep the exact local payload behind its stable-finding count
even when a replacement-owned finding shares the ID. An authorized product
answer keeps that payload and count through compatibility and implementation
without preserving primary approval. Repairs continue counting the same payload
after an answer on an assessed lineage with no accepted revision. An override
applies only to the exact reviewed payload and content fingerprint, including
after an answer on an assessed lineage with no accepted revision. An unchanged
repair retains the payload behind each still-applicable candidate override
when resolution replaces the working findings.
The saved previous-finding batch gives priority to the 32 findings from
review or resolution. A separate allowance of up to 32 supplemental payloads
is limited to retained candidate overrides, keeping deferred disputes available
for independent reconsideration when the batch is full.
Restoring an owned grant keeps the working override list bounded. New grants and
grants needed by the saved candidate review take priority. The ledger keeps
up to 32 grants per exact finding, giving priority to applicable fingerprints
and then to recent grants. Retired grants remain in the journal and do not
retire consumed dispute counts for that owned version.
Candidate review and terminal confirmation keep independently applicable
grants, including for different payloads that share an ID. Displaced grants for
the inspected content remain in bounded step-scoped history while the gates
reconverge. That history also keeps exact decisions for findings local to the
selected step and revision.
After final commit verification, the completed step's provenance supplies
ownership for any ledger-backed grants in the retained gates.
Evidence findings stay in terminal feedback and work reports, including when
the IDs match. Explicit terminal evidence overrides add the exact terminal
finding fingerprint and apply only to terminal evidence. Fresh terminal
confirmation retains its findings separately from the candidate payloads. The
[leased migration](../../../docs/architecture/migrations/plan-execution.md#scoped-finding-evidence)
binds predecessor terminal overrides when the journal identifies their scope.
Reconsideration survives primary repairs
until the independent Reviewer processes it or an authorized disposition closes
the exact finding. A disposition that removes the last active payload retains
its final history entry against that version. Review and clean-confirmation
normalization checks stable IDs against applicable owned payloads and the
sibling's current findings. Renaming an unchanged owned finding is invalid
output. Switching the active payload also
retires its old ID-only working records before binding the new version. Any
correction newly charged by that transition belongs to the new version. Earlier
version consumption and lineage totals remain preserved. Siblings retain lineage
fix/stagnation budgets,
lineage output-correction consumption and semantic-finalization retry allowances;
these inherited correction records apply only to their refined original step.
Later unsplit steps retain their ordinary scoped correction rules. Content
approvals are invalidated rather than renumbered. Only verified
settlement appends a child SHA and selects the next effective step. Pending or
ambiguous consumed effects settle verification-only before any refinement.

Deferred stops retain the original logical step's start checkpoint across flat
splits and child commits. Verified intermediate-child settlement preserves the
pending stop, while the last child atomically completes it. The original step
is complete only when all mapped replacements have verified commits. An unborn
original baseline remains `null` throughout its replacement sequence; the first
child commit cannot substitute its own HEAD into the stop target. No new CLI
command, Markdown authority, staging exception or commit authority is introduced
by replacement preparation.
Legacy stop admission and journal replay use the frozen plan's original
boundaries when no effective-revision ledger exists, before pipeline migration.
