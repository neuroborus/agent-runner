# Validation And Review

Validation and semantic review are separate sources of evidence. Deterministic
checks prove executable repository properties; agents assess correctness,
scope, architecture, and edge cases. Neither substitutes for the other.

Commit-plan execution requires an observed content change for initial implementation
of each step. Worker completion claims do not suffice. The runner preserves the
original step-start evidence across partial work and resume; an unchanged step
requires plan revision before convergence or finalization. Unchanged corrections
and confirmations remain valid. Legacy runs without reconstructable original
evidence pause before further writable work; already-consumed commits still
settle through verification. The custom step policy permits analysis
without a file diff. Its accepted-result checkpoint requires the same
mode-specific candidate, finalization and terminal-confirmation gates over
analysis/evidence and inspected output fingerprints. Provider completion cannot
settle it; pending publication must reconcile before acceptance. Frozen criteria
and inputs, earlier accepted outputs and exact permissions remain binding;
invalidated earlier results require a revised plan and a new run. This checkpoint
grants no Git effects. Explicit custom execution retains these gates while allowing criterion-dependent empty command inventories and optional selected guidance. Semantic review is still required, and selected trusted commands retain exact provenance.
Unmet custom criteria remain blocking finalization failures even without a
failed executable check. They require repair and fresh candidate convergence
before finalization and terminal confirmation can accept the result.

An authorized compatible product-decision answer changes the active clarification
version only after read-only plan compatibility. New result fingerprints and
receipts bind that version; every dependent approval must be earned again.
Earlier receipts and frozen permissions remain unchanged, and unauthorized
clarification edits cannot continue the run.

## Authoring review

Explicit custom authoring reviews agreed user criteria, completeness and feasible
ordering through the same mode gates. Custom coding requirements apply only when
selected. Deterministic validation enforces the custom step/reference format and
exact frozen criterion/source/output declarations; only Runner writes the final
plan. Commit planning keeps fixed coding and Git guarantees, with any supplied
criteria as supplements. Reviewed custom plans can be executed sequentially with explicit custom selection.

Independent authoring can retry a settled read-only Reviewer transport loss
through one explicit resume of the unapproved draft. The retry remains bound to
that review across interruption. A fresh Reviewer must approve the saved bytes
before Runner validates and publishes them. The
[authoring specification](../../pipelines/plan-authoring/docs/SPEC.md)
defines the exact eligible diagnosis and custody proof.

Combined authoring requires two distinct approvals over the same durable draft:
a mutation-free Planner clean confirmation after check/fix, then independent
Reviewer approval. Deterministic plan validation and runner-owned artifact
writing follow both gates. Revisions clear dependent approvals and restart
primary convergence. Self findings return directly to fixing; only independent
finding resolution can use arbitration. Invalid output and interrupted recovery
do not duplicate accepted correction work or reset bounded budgets. These turns
remain repository-read-only.
In every authoring mode, exhaustion on deterministic structural failures pauses
without arbitration; an Arbiter cannot resolve those failures.

Implementation and finding-resolution output mistakes preserve the inspected
candidate and earlier accepted work. Execution grants one bounded read-only
result restatement against the original turn facts and blockers. Invalid or lost
replacement output requires explicit resume for one further read-only retry;
interruption never renews the automatic allowance or charges the same repair
twice. Validated exceptional outcomes still block. Corrected status and custom
criterion evidence grant no approval: every original candidate, finalization,
terminal-confirmation and effect gate still applies. See
[writable result recovery](../../pipelines/plan-execution/docs/SPEC.md#writable-result-recovery).
Execution and independent/combined polishing recovery-only UNFINISHED establish
current repair need without a disposition.
Explicit continuation preserves consumed accounting and every original gate;
only an eligible explicit fix-budget grant can authorize an uncharged exhausted round.

## Execution and polishing review

Independent Polishing can retry a settled read-only Reviewer transport loss
on the same candidate through explicit action-free resume. Handoff still
requires candidate approval, passing finalization evidence, and distinct
terminal confirmation. The [Polishing recovery contract](../../pipelines/polishing/docs/recovery.md#settled-reviewer-transport-loss)
defines eligible custody, candidate bindings and interruption handling.

Polishing reserves a read-only stagnation arbitration before calling the
Arbiter. An invalid result permits one automatic correction. A repeated
rejection or lost invocation pauses with the latest bounded diagnostic and a
null resume action for one fresh correction. Findings, the candidate, and spent
allowances remain bound to the checkpoint. A valid result can direct more work
or record a blocking product decision. Candidate and terminal review remain
independent prerequisites for handoff.

Execution pauses instead of failing only when both the initial stagnation result
and its one automatic correction are exact-shape Arbiter output that receives
the semantic rejection marker. Explicit field diagnostics, malformed envelopes,
provider failures and other errors keep their existing dispositions. The null
resume retries the same read-only correction with the candidate, findings and
budgets preserved.

Combined execution runs Worker check/fix and a separate read-only clean
confirmation before the complete independent candidate Reviewer gate. Both
candidate approvals bind the same content fingerprint. Finalization may format
that content; a distinct Reviewer terminal confirmation approves its resulting
fingerprint and validation evidence before the selected commit or accepted-result checkpoint.
Content repairs restart primary convergence. Self-findings go directly to fixing;
independent findings retain disputes, withdrawals, exact recorded overrides, and
fresh on-demand arbitration. Unresolved bootstrap disagreements and primary
exhaustion pause without arbitration. Corrections remain bounded and interrupted
work is charged once; resume preserves the saved mode and consumed commits remain
verification-only.

Combined polishing uses independent bootstrap, Worker check/fix and read-only
clean confirmation, independent candidate review, finalization, and a distinct
Reviewer terminal confirmation. Content repairs restart primary convergence;
unchanged resolutions reuse only fingerprint-current finalization. Self-findings
return directly to fixing; only independent finding resolution may invoke Arbiter.
Unresolved bootstrap and exhausted primary budgets pause. Handoff remains
runner-owned staging without a commit, and resume preserves accepted evidence
and correction accounting.

## Audit finding verification

Audit's batch gate is separate from coding-pipeline candidate review.
Every new or materially revised batch requires a distinct read-only recheck of
relevance, evidence, examples, impact, classification, overlap and optional
recommendations. A usable discovery batch need not exhaust the agreed scope,
but verification must decide every exact entry before more discovery. Concise
evidence cannot omit a decision, and incomplete work adds no accepted evidence.
Lazy retains the discovering Auditor; independent requires a
fresh finding Reviewer after each substantive correction. Combined first
converges with the discovering Auditor, then requires a fresh Reviewer's clean
first pass. A correcting Reviewer stays through its own series until clean,
then a replacement must accept on its first pass. Intermediate cleanliness
does not release pending verification; discovery resumes the same Auditor only
after batch acceptance. Versioned
snapshot/report-bound receipts accept only an unchanged exact batch and its
dispositions. Rejected decisions remain reviewable; additions and revisions
require verification themselves. This gate has its own finite run-wide 20-pass
budget and never changes discovery cleanliness or establishes audit completion.
The [audit specification](../../pipelines/audit/docs/SPEC.md#finding-batch-verification)
owns these contracts. Runner publication confirms only exact rechecked ledger
versions. Completion additionally requires the selected clean-discovery gate,
no pending batch, unchanged bindings and verified complete report publication.
Critical findings do not fail the audit or create automatic issues. Unavailable
authorized checks remain explicit limitations; report corrections never grant
source writes.
Role schemas and instructions describe the same strict semantic constraints.
Recognized validation errors identify one bounded schema field and finite
constraint code without retaining rejected keys, values or native diagnostics;
these details supply no approval or renewed attempt allowance.

## Bootstrap inventory

New commit-plan runs with `automaticCommitSplitting` enabled, the default, use the
[commit-size assessment contract](../../pipelines/plan-execution/docs/SPEC.md#commit-size-assessment-foundation).
At reconciled boundaries its policy distinguishes an oversized atomic exception
from a proposed cohesive split, bound to frozen scope, dependencies, inspected
content and measurement. A proposal is neither a reviewed effective revision nor
candidate approval. Assessment is read-only, mode-specific and bounded across
the original-step lineage, with no budget renewal on reconstruction. Size alone never fails work or requires an override. Legacy and intermediate
runs remain disabled on resume; new eligible runs assess before further
convergence or review. Disabled runs skip measurement and assessment entirely and
validate the predefined plan through the ordinary gates.

The [effective revision contract](../../pipelines/plan-execution/docs/SPEC.md#reviewed-effective-revision-foundation)
separates a size proposal from reviewed plan authority. Acceptance preserves
original requirements, dependencies, later steps, exact checks, unresolved
finding ownership and completed history. Lazy requires a distinct read-only
Worker confirmation; independent requires Reviewer approval; combined requires
primary convergence before that approval. Drift or a corrected plan invalidates
dependent evidence without renewing consumed allowances. Accepted authority is
durable before boundaries can change; pending commit effects must reconcile
first. Frozen plan artifacts remain unchanged.

Revision validation separately binds complete
inventories to accepted effective revisions and exact replacement work.
Every mode-required role rediscovers applicability read-only; unchanged
assignments carry forward only through validated correspondence. Commands,
reports, later coverage and Reviewer-only requirements remain additive, including
requirements introduced during earlier revision discovery. A complete
Worker-first schedule requires every active role and does not substitute for
capability preparation or check execution. Stale schedules and implementation
evidence cannot gain authority through renumbering. Migration creates no legacy
revision proof and preserves consumed effects and allowances.
Confirmed current-step amendments retain their commands, mapped applicability
and infrastructure across revision acceptance and reload.

After mode-specific plan acceptance and complete capability preparation, the
runner verifies an external capture of every unfinished change before separation.
Only the active replacement is reconstructed over its accepted baseline; each
replacement independently passes candidate convergence, finalization, separate
terminal confirmation and an exact authorized commit. Accepted siblings stay
intact and future saved work survives interruption or cancellation. Refinement
retains consumed corrections and lineage allowances. Finding-specific decisions
apply only to the same reviewed
payload version and replacement ownership; sibling-local ID reuse cannot transfer
arbitration or dispute consumption. Verification-only commit
settlement precedes new work, and the original step and its deferred stop finish
only after every replacement verifies.
Unchanged owned findings retain their IDs across replacements. An authorized
clarification answer requires fresh plan approval and additive revision discovery;
historical receipts and consumed assessment/correction allowances remain intact.

Before writable work, plan execution and polishing establish the complete
staging-independent validation inventory and the repository files that control
it. Independent and combined modes combine separately accepted Worker and Reviewer
inventories. Lazy mode accepts one complete Worker inventory under the same
deterministic rules. Reconciliation may resolve summaries, but cannot add, select, or remove
checks. Only independent mode permits bootstrap arbitration; unresolved combined
bootstrap disagreements remain blocking.

Coding-pipeline roles determine each obligation's owner and checkpoint before
cataloguing checks. A pipeline inventory contains only checks owned by that
pipeline's finalization: ordinary Worker `FINALIZE` checks and selected
Runner-trusted commands, which keep their frozen identities and capabilities
although Runner executes them on the host. Acceptance that the task or
clarifications explicitly assign to the supervising operator or another owner
after the run completes remains mandatory external work: summaries keep it
pending with its owner and timing, the pipeline never runs or attests it, and
`DONE` never claims it succeeded. An operator-owned witness expected to fail
never becomes a PASS-required command, while negative assertions inside
in-scope tests stay required. A task's command list does not drop other
genuine requirements from conventions or applicable skills; neither a label
nor the executing host decides ownership. Bootstrap, correction, validation
migration, catalog correction, reconciliation, arbitration, finalization and
terminal confirmation carry the same rule.

Explicit owner and timing assignments bind the validation work itself, not
only inventories. Roles classify work by its actual purpose, scope and evidence
against explicit task authority, never by its label. Executing a check reserved
for another owner or a later checkpoint, its full equivalent, or a subset that
the task or clarifications explicitly reserve is reserved work under any name or
entrypoint. Source reading or inspection and focused development tests that the
task and phase permit stay development work even when they overlap a reserved
check; overlap is neither a violation nor completion, the reserved check still
runs in full under its owner, and explicit task restrictions on development
work still apply. Implementation or polishing, check-and-fix and finding
resolution neither run nor claim reserved work, report development work only as
development evidence and keep reserved checks pending with their owner and
timing. Candidate, self and terminal review report a finding when evidence
shows that reserved work actually ran early or under another owner, or that
development evidence is claimed as reserved coverage, even when final
acceptance is also left pending. Source observation or overlap alone is not a
violation; evidence that cannot establish what ran yields neither invented
command facts nor a confirmed violation, and provides no reserved coverage.
Reviews preserve honestly reported facts, useful content and pending coverage.
They distinguish the truth of a historical allegation from a consequence still
actionable under current authority. Authorized containment retains disclosure,
corrects present misrepresentation or unsafe consequences, gives no early credit
and preserves every pending check's executor/checkpoint. A timing prohibition
alone is not irrecoverability. A contained fact is not repeatedly reported as an
unresolved blocker, and candidate acceptance never requires later-only checks
first. Existing FIX/summary paths can explain containment without cosmetic edits
or a false CHANGED report. Reconsideration and arbitration may close an ongoing
blocker without denying proven historical truth; they never waive explicit task
policy. The owned rule is delivered again on reconstruction independently of
native sessions. Existing bounded previous finding
reports survive candidate convergence and remain available to reconstructed
requests. Accepted Worker work summaries and accepted finding reports also
survive in bounded durable context, so containment and later clean confirmations
cannot erase a disclosure that existed only in a summary or self-finding.
Accepted FIX and DISPUTE decisions retain normalized reasons and evidence in
that context, including unchanged containment and reconciled or restated repairs;
resolved findings stay inactive.
Accepted Reviewer reconsideration reasons/evidence and finding, stagnation,
bootstrap or validation-migration Arbiter rationales also survive in that common
context, including withdrawal, upheld concerns, product-decision outcomes and
subsequent repairs. A separate
Arbiter rationale is retained atomically with the authorized pause and survives
the answer and bootstrap or compatibility re-entry, independently of the question
and blocking evidence. It does not recreate active ambiguity or a dispute.
Resolved bootstrap and validation-migration outcomes retain separate rationales
with acceptance too; they cannot replace the independently established inventory.
Execution also retains the separate rationale of terminal plan-revision
arbitration outcomes; their requirement for a revised plan and new run is unchanged.
Clearing active dispute ledgers or
advancing a plan step cannot erase a disclosure made only during adjudication;
these records grant no validation credit, approval or renewed allowance.
Normalized terminal validation evidence remains historical context even when
it is the sole disclosure, including after evidence rejection or content repair.
It survives continued and reconstructed requests without preserving the former
validation decision or approval; every invalidated gate still requires fresh
validation and confirmation.
Lost publication acknowledgements cannot replace accepted history with stale
failure state; recovery preserves the journaled checkpoint and consumed
allowances without replaying accepted work.
Finalization summaries and reported issue/check facts are retained before
Runner-trusted execution replaces placeholders or blocks. Blocked finalization
reports also retain their reason, evidence and check facts before retry. Blocked
implementation/polishing, check/fix and resolution reports retain reasons and
evidence, including read-only restatement; clearing the pause on retry cannot
erase a disclosure that appeared solely in the blocked response. This history
preserves disclosures independently of check credit that a later repair must
invalidate; it grants no executor authority or coverage from reported statuses.
Continued requests receive this context too; it grants no check credit, approval
or renewed allowance. Separate current-findings fields continue to own blockers.

When proven execution leaves a cited task requirement unsatisfiable under frozen
authority and no corrective disposition is permitted, Worker reports
`VALIDATION_POLICY_BLOCKED` with execution, requirement and disposition evidence.
It is not an environment blocker or a generic product question. Both coding
pipelines reconcile existing effects, then journal a dedicated policy pause
before accepting gate evidence or launching further trusted checks. Safe work,
truth, inventories, bindings and consumed allowances survive. Operator assessment
of a separately authorized task-compatible disposition or cancellation is
supported; retry, override or a fresh run cannot waive explicit irrecoverability.
See the owning coding specifications for strict status fields and recovery.

A plan-execution terminal Reviewer that finds a specific frozen check must be
removed or replaced, and that existing amendment rules cannot authorize, returns
one typed request naming the linked content finding, exact check ID and
command, and disposition. The Runner changes nothing: it stops before overrides,
repair, evidence retry or commit, preserves the inventory, evidence, work and
consumed allowances, and offers no retry or override. Operators cancel,
reconcile safe work and start fresh discovery from a clean base. See the
[execution contract](../../pipelines/plan-execution/docs/finalization.md#frozen-check-change-requests).

This is semantic instruction, not deterministic parsing of task prose.
Accepted inventories stay additive, so reconciliation and arbitration never
remove a misclassified command. Deterministic validators check command
structure, capability reports and matching evidence, not ownership: a valid
operator-owned command that the roles misclassify can be accepted, executed and
pass. Prompts likewise do not enforce arbitrary command effects or owner
prose. Only an ownership violation that a role actually reports, such as a
candidate-review or terminal-confirmation finding, blocks through the existing
gates.

Execution inventories are scoped to canonical plan steps. Every active role
discovers a complete procedure for every step. Commit steps require the ordinary
fast gate and only slow checks whose documented guarantees that step affects;
custom steps require only criterion-dependent checks and explicitly selected
coding requirements. The runner preserves
the accepted role assignments, merges commands in Worker-first order, and unions
their applicability. A Reviewer-only requirement survives reconciliation.
Later requirements retain their accepted schedule; a justified current-step
amendment can additionally require one of those checks for the current change.
Polishing continues to use one workspace inventory.

Execution establishes each role's catalog through broad read-only discovery,
then accepts bounded applicability batches. For a validated original one-step
commit plan, each role instead affirms in its own focused review that its bound
catalog is the complete, applicable, pipeline-owned procedure for step 1, and
the runner applies every accepted entry to that step. Out-of-scope reports gain
no coverage and never remove an accepted entry; unfinished work saved before
this [singleton contract](../../pipelines/plan-execution/docs/bootstrap.md#singleton-applicability)
keeps its original assignments contract and consumed allowance. Accepted units
survive interruption when their frozen input, role, repository, infrastructure, and catalog bindings
remain valid. Complete future-step coverage and capability preparation precede
writable work. Output exhaustion subdivides only unfinished applicability work
within a finite persisted allowance; discovery and indivisible exhaustion
pause. Catalog correction and unexpected drift invalidate dependent evidence
without renewing output or semantic correction allowances. Catalog correction
inserts fresh checks in procedure order and preserves both the relative order
of accepted checks and the applicability from accepted batches. Partial
coverage never becomes an inventory. Compatible complete legacy inventories
survive migration without fabricated batch proof, and consumed commits settle
first.

Execution finalization and terminal confirmation bind the active step and its
exact ordered evidence. A confirmed inventory amendment affects only that
step; advancing clears its amendment and gate evidence and selects the next
persisted inventory. Shared infrastructure remains fingerprinted for the run,
and confirmation must explicitly assess authorized changes against future
requirements. Trusted capability preparation retains the complete catalog and
both roles' reports. Agent turns reserve every selected trusted command,
including future requirements. A justified execution amendment may add an exact
already selected check originally assigned elsewhere, without requiring all
selected checks. The Worker reports selected candidate entries as `NOT_RUN`;
only Runner executes the selected commands explicitly included in that resulting
inventory. Selected agent attestations and unselected `NOT_RUN` entries are
rejected. Persisted selected-check evidence must carry Runner provenance and
the exact selected identity. Command vectors, capabilities and identities stay
frozen; execution binds fresh evidence to the current content, infrastructure and
trusted-command/configuration fingerprints. The amendment becomes active only
after distinct fingerprint-bound terminal confirmation.

Legacy execution inventories have no reliable applicability. Version-22 state
migrates explicitly to version 23 with provisional historical evidence; fresh
read-only discovery by every mode-required role precedes unfinished work.
Migration does not infer assignments from the old union, reset correction
accounting, adopt mutable configuration, or replay consumed commits. Terminal
history remains readable and consumed effects settle by verification first.

Commands, paths, capacity limits, and selected runner-trusted commands are
validated before acceptance. Validation-infrastructure paths must identify
canonical regular files. The runner fingerprints those files instead of
trusting an agent-provided digest. Resume uses the persisted inventory and
trusted-command snapshot rather than reloading mutable configuration.

## Finalization and semantic review

Plan execution and polishing first converge a stable semantic candidate, then
run their dedicated full finalization turn, and finally apply a distinct
read-only confirmation immediately before `COMMIT` or `HANDOFF`. Finalization
follows applicable repository guidance, runs required writable formatting
before generation and every established non-mutating check, and accepts no
omission or substitution. A project-required content change is fingerprinted
after it finishes.

Bootstrap discovers all known applicable checks, including available supplemental
validators. Workers preserve project-defined first, final and relative-order
constraints in the declared inventory and ordered evidence: additions are
not automatically appended. Established identities and exact commands remain
required. Reordering the current inventory preserves original discovery and
future assignments. Inventory and agent-reported evidence order are not a
global physical timeline: Worker runs its agent-owned checks and returns
reserved `NOT_RUN` entries; Runner later executes frozen vectors and replaces
entries in inventory positions under existing unchanged-content and
infrastructure guards. No later Worker phase is required; `COMMIT`/`HANDOFF`
keeps separate staged hygiene.

Runner's own serial executor is the only exception to that rule. After Worker
returns, Runner executes one finalization's selected entries one at a time in
inventory order; each admitted attempt completes and retires before the next starts under
the same bound content, infrastructure, command and configuration fingerprints,
and a pause, block, guard failure or interruption persists no partial
finalization evidence. Within one persisted finalization record, entries whose
Runner-owned `executor` is `runner` therefore establish their relative physical
order, after that `FINALIZE` turn's agent-owned work. The guarantee covers only
Runner-attributed entries and does not change how agent-owned checks are
assessed; legacy agent-attributed entries establish no Runner order, and unknown
order stays unknown. Terminal roles never make an evidence-only rejection for
order that this guarantee already establishes.

Separately explicit physical sequencing requirements still bind. When
incompatible with ownership/checkpoints, such as an agent-owned check required
after a Runner-trusted one, they use existing blocking outcomes without new
permissions, a waived check or an invented product decision. When persisted
evidence is insufficient to show a mandatory sequence was met but does not
prove it violated, terminal roles reject the evidence; its existing bounded
recovery ends in the `finalization_evidence_rejected` pause. Proven execution
that violated it with no permitted corrective disposition keeps the
`VALIDATION_POLICY_BLOCKED` route above. None of these routes is approval.

Independent terminal review and lazy terminal clean confirmation read the
actual selected guidance and mandatory references and assess the complete
resulting procedure, including added checks and their positions. Passing every
check does not alone establish procedural compliance. This is a semantic
obligation delivered in role instructions, not deterministic parsing of project
prose or a guarantee of model compliance. Existing evidence-only recovery can
correct ordering without content edits; historical runs are not automatically
repaired.

Both workflows freeze their effective finalization-guidance path or fallback
decision before bootstrap. Explicit Markdown procedures resolve from the bound
infrastructure root; automatic skills remain repository-local. New selections pin
bytes, file identity and real ancestry and grant only the exact file read. A
selected procedure remains mandatory fingerprinted validation infrastructure for
the run. External guidance has a distinct inventory identity so it cannot shadow
repository validation files. Automatic discovery does not switch or
fall back later. Missing, invalid, or changed frozen guidance requires a new
run rather than consuming correction or review budgets.

Roles must read that exact entry and its mandatory repository references within
existing read authority. References controlling validation commands or gate
behavior participate in ordinary infrastructure drift protection. Selection
does not grant sibling or parent-directory access or recursive retrieval.

In independent mode, the Reviewer first checks the complete candidate without
attesting finalization. All findings remain blocking until fixed, withdrawn,
arbitrated, or explicitly overridden for the exact candidate fingerprint.
After finalization passes, a separate Reviewer confirmation checks the finalized
content and exact validation evidence. Content confirmation findings return through
candidate convergence. If the successful finalization record still matches the
recomputed content and validation-infrastructure fingerprints, the workflow
retries confirmation directly; otherwise it reruns finalization first.

In lazy mode, writable check-and-fix and read-only candidate clean-confirmation
turns converge before finalization. A passing finalization enters a distinct
read-only terminal clean confirmation over the exact validation evidence. Only
a clean result over unchanged fingerprints advances; ordinary findings return directly
to the next check-and-fix pass and the same fingerprint-bound reuse decision.
In lazy and combined polishing, each accepted check-and-fix report becomes the
Worker summary that later turns receive. It is context only: confirmation and
review still decide whether the report and content are acceptable.

## Evidence and fingerprints

Recovery of a legacy failed terminal confirmation requires durable provenance
for actual mode-specific candidate acceptance and passing finalization.
Migration may preserve that provenance but cannot create acceptance from a
terminal snapshot. The runner validates intervening transitions and fingerprint
lineage, including finalization formatting and legitimate unchanged evidence
reuse. Recovery resumes only confirmation after revalidating the retained
gate; it neither replays finalization nor treats its result as candidate
approval. A fresh successful read-only confirmation remains mandatory.

Accepted finalization records one ordered result for every required check and
binds it to the staging-independent content, validation-infrastructure,
ordered-command, and trusted-configuration fingerprints. Skipped, weakened,
replaced, unmatched, or stale evidence fails closed. Host attestations and user
claims do not satisfy the gate.

Runner adds persisted fingerprints, validation-change state and check-executor
provenance after role output validation; roles return only their closed schemas.
Finalization and terminal requests carry the frozen guidance decision and explain
its fingerprint domain, including reconstruction and correction. Selected `file`
guidance composes the ordinary infrastructure digest, excluding that selected
label, with its identity-bound file fingerprint; a raw all-path digest differs
without implying drift. Legacy and fallback algorithms remain unchanged. This
explanation preserves independent semantic review of complete checks, authorized
inventory changes and exact evidence bindings. It neither approves evidence
automatically nor permits reserved-check execution or Runner management.

Ordinary terminal findings invalidate candidate and confirmation attestations,
not an otherwise current successful finalization record. A declared fix does not prove
that content changed. After candidate convergence, exact content and validation-
infrastructure fingerprint matches permit a direct confirmation retry. Actual
content or infrastructure changes, provider correction-scope drift, content-
changing interruption recovery, and a new plan-execution commit step invalidate
the record and require the complete finalization gate again. Every path still
requires one fresh successful terminal confirmation immediately before commit
or handoff.

Plan execution and polishing treat terminal rejection of validation evidence
separately.
Unless every reported finding already has an applicable exact-terminal-fingerprint
user override, rejection immediately invalidates finalization and confirmation.
A bounded structured finding-ID subset identifies evidence-only concerns; prose
does not decide routing. Pure evidence rejection preserves candidate acceptance
and reruns complete finalization without code-fix or no-progress accounting.
Unchanged validation inventories do not prevent evidence rejection; insufficient
check evidence still requires replacement finalization under the same retry budget.
Mixed rejection resolves content through normal convergence before replacement
finalization. Recovery cannot omit, substitute, remove, or weaken established
checks or infrastructure entries, and always requires fresh terminal confirmation.
Ordinary non-rejection evidence reuse remains as specified above.

Malformed structured output has separate fixed protocol bounds. Plan authoring
allows one automatic correction at each draft-bound lazy or combined primary
`CHECK_AND_FIX` and `CLEAN_CONFIRM` checkpoint. A semantically rejected Planner
`REVISE` response, like an invalid independent Reviewer or Arbiter result, gets
none: it pauses at once with finite field-and-constraint evidence, its draft,
findings, budgets and Arbiter allowance intact, until an explicit null resume
retries that read-only role. Plan
execution and polishing allow one at each bootstrap, validation-migration,
candidate-review, terminal-confirmation, or lazy checkpoint scope; polishing
also allows one for malformed Worker finalization output. Plan execution alone
allows up to two Worker finalization corrections, and the second is available
only for a wholly new bounded diagnostic batch. Repetition or further invalid
output pauses for explicit recovery. These limits prevent rejected provider
output from becoming an unbounded hidden retry loop and do not consume the
separate code-fix or semantic-evidence budgets.
When the Runner proves the initial plan-execution bootstrap discovery,
catalog-correction or applicability boundary of a terminal invalid-output
failure, status names that boundary and the violated field and constraint,
without granting a retry; failures without such proof keep their existing
evidence.

When either coding pipeline resumes candidate review or candidate clean
confirmation after a model catalog miss, the retry stays bound to the validation
infrastructure inspected before the miss. This applies to initial turns and
corrections. Drift before dispatch or during the turn pauses the run and
preserves any pending correction.
If terminal confirmation resumes after a catalog miss, scope drift detected
before dispatch invalidates finalization evidence and pauses the run.

Finalization diagnostics identify the violated schema field and fixed constraint,
using trusted list positions rather than rejected values or proposed identities.
Plan execution groups independent violations into one bounded batch; invalid
inventories do not create speculative downstream identity findings. Terminal CLI/MCP failure evidence
retains the validated first diagnostic without granting retry authority. Missing
provider field information and historical failures remain unknown. Candidate
review and candidate clean confirmation in both coding pipelines identify their
first rejected field and constraint the same way. See the
[execution contract](../../pipelines/plan-execution/docs/SPEC.md#132-candidate-convergence-and-finalization)
for exact validation and correction rules.

Polishing retains its first violated field through its single read-only
correction and exposes the latest rejected replacement's recognized diagnostic
on terminal failure. Unknown diagnostic-like values reduce to a generic
semantic-contract diagnostic; this neither renews correction allowance nor
changes acceptance. The [polishing contract](../../pipelines/polishing/docs/SPEC.md#finalize)
owns these rules.
When deterministic validation rejects a returned initial `POLISH` structured
report, the run fails with one recognized field and constraint as evidence,
keeps safe Worker content and the index, and gains no retry or resume action
unless it is an eligible first `COMPLETED` rejection, which offers one explicit
read-only restatement that can only supply valid completion evidence for the
already verified candidate; provider structured-output failures keep their
existing recovery routes. The
[Polish contract](../../pipelines/polishing/docs/workflow.md#polish) owns
these field and restatement rules.

Two automatic semantic retries per execution step or polishing run are durable
and separate from malformed-output and code-fix budgets. Pending retries survive
interruption or provider unavailability without recounting. Scope drift clears feedback without
restoring allowance. Exhaustion pauses specifically for rejected finalization
evidence; an explicit retry authorizes one additional attempt. Independent
recovery overrides bind the saved terminal fingerprint, including formatter
changes, and cannot revive invalidated evidence. Only validated bounded findings
and control metadata are retained.

Plan execution constructs both passing and failing persisted evidence through
one deterministic pipeline contract. The contract normalizes the Worker and
runner-trusted portions together, derives the aggregate status, and validates
the complete fingerprint-bound record before either finalization transition is
attempted.

If a planned change legitimately alters scripts, test discovery, validation
configuration, or the inventory, terminal confirmation must explicitly accept
that complete change. An evasive or unauthorized change is a finding.

Runner-trusted checks are a narrow exception for commands that an agent sandbox
cannot safely execute. Root and safe project catalogs use the same exact-vector
validation, merge root then project, deduplicate identical same-name definitions,
and reject conflicts. The merged catalog is bounded to 256 definitions and each
selection to 32 aliases. Project selections may use project-only aliases.
Vectors, identities, and fingerprints are frozen before agent work and reused
unchanged on resume; later project configuration edits retain the protected-input
guard. Profile implementations and sandbox policy remain runner-owned.
Declarations may request the closed scratch/cache, writable source-projection,
and pinned-HTTPS-artifact capability vocabulary owned by the trusted-validation
architecture. Parameters are frozen into command identities and snapshot
fingerprints. Version-4 snapshots carry the resolved per-command `timeoutMs` in
the trusted-configuration fingerprint and may grant `sourceProjection: true`.
Version 3 retains its frozen deadline but cannot acquire that new authority;
version 1 and version 2 preserve their original policy and evidence bindings
and use the deterministic 60-minute fallback. Resume never grants newly
configured capabilities or adopts a new deadline.

The public root/project setting is `trustedCommandTimeoutMs`, in milliseconds.
It accepts strict integers from `1` through `2147483647`, defaults to `3600000`
(60 minutes), and resolves project over root without CLI or MCP overrides. A
new run persists the resolved value once, so resumes and concurrent runs use
their own unchanged snapshots. For example, `"trustedCommandTimeoutMs":
7200000` selects two hours. Capability preparation remains limited to the
smaller of the resolved value and 10 seconds.
That single launch-to-close bound includes durable process registration and is
never renewed by delayed registration or start IPC. Expired or cancelled
preparation cannot release a payload later; reconciliation drains registration
and verifies retirement without converting expiry into availability. A bounded
registration-timeout diagnosis does not assert an isolation incompatibility or
invent an observed payload exit or signal.

Preparation publishes its canonical reservation before launch, then attaches the
complete process proof through bounded state-owned custody operations independent
of journal size. Stop revocation and admission share a gate. After retirement,
complete canonical settlement precedes cleanup or another probe. This grants no
required-check evidence and changes no frozen vector, capability or outcome; see
[preparation custody](../ARCHITECTURE.md#preparation-custody).

A valid but unavailable frozen request pauses durably as `environment_blocked`
before provider work, including at creation before any preflight evidence exists.
Resume retries the saved request after environment repair. Changing declarations
requires a new run; repository changes must not bypass or weaken required checks.
Scratch and cache capabilities provide per-execution transient storage; pinned
artifacts are acquired by the runner into durably owned private storage before
finalization command execution. Only complete SHA-256-verified files appear in
the fixed read-only dependency mount. Checks remain network-isolated. Acquisition
failures are resumable environment blockers, never check passes or permission to
change the declaration; retries acquire fresh files after cleanup. Preflight
checks storage and isolation without downloading. Capability inspection is not
check execution or validation evidence. Verification-only recovery of a consumed
commit, custom result at acceptance, or completed handoff remains available
during a trusted-capability outage. Settlement verifies the saved evidence,
and later validation-dependent work still requires the frozen capabilities.

Source projection is configuration-frozen boolean authority, never an agent-
chosen path. After journaling the private allocation, the Git boundary
materializes the frozen HEAD plus the exact tracked and non-ignored untracked
content represented by the accepted staging-independent fingerprint. It ignores
staged blob content, ignored untracked files, and Git metadata. The isolated
executor mounts only that owned copy writable at the canonical project path;
original repository, index, state, task paths, credentials, and undeclared host
storage stay absent.
Projected build effects are disposable. Allocation identity and the original
repository snapshot are rechecked before launch and after process retirement;
stale source, substituted storage, external repository drift, or incomplete
cleanup cannot produce accepted evidence. The bounded result remains tied to
the source content fingerprint and accepted HEAD, exact command identity,
resolved authority, ordered-command and trusted-configuration fingerprints,
and validation-infrastructure binding.

Plan execution and polishing also discover exact-command capability needs and
environment blockers read-only during bootstrap or legacy validation migration.
Accepted active-role reports are preserved together; reconciliation cannot
discard a role's needs. Plan execution and polishing independently require a
boolean `sourceProjection` need in every report alongside scratch, cache,
artifacts, and unsupported needs. They can identify only the frozen exact
command: no report can choose a projection path or broader authority. Reports
describe the assigned executor and checkpoint, not the read-only discovery,
migration, or Reviewer turn: ordinary safe output under the Worker's existing
`FINALIZE` workspace-write access needs no report, while `sourceProjection` is
separate frozen authority requested only when evidence shows the actual
executor must write beside the staging-independent source. Their
ordered migrations default historical reports to no projection without
reloading configuration or changing workflow, evidence, correction, or effect
state. Every capability report must identify an actual
scratch, cache, source-projection, artifact, or unsupported need. A reported
non-null command identity must match the frozen selected-command identity
exactly. Zero-need reports, substituted identities, and other invalid reports
receive bounded contract correction; a corrected empty report array leaves the
ordinary check agent-runnable rather than turning it into an unselected trusted
requirement. Reports of both pipelines also carry a closed `basis`: only
`assigned-executor` reports and legacy saved reports without `basis` become
additive requirements. A restriction seen only through a read-only turn's access
is saved as `read-only-turn`, stays unproved, and is never admitted, so its
ordinary check stays with Worker `FINALIZE`.
Valid needs without trusted selection, sufficient frozen authority, runner
support, or actual availability pause before any writable checkpoint, with no
content or index mutation. Every writable entry and resume rechecks the saved
request. A sandbox limitation on an exactly delegated command is satisfied only
by successful runner inspection; another command's limitation remains a blocker.
Inspection never executes or attests the required check, changes authority, or
reloads configuration.

When the comparison finds blockers, the resulting `environment_blocked` pause
saves its optional bounded diagnostic. For each pause, CLI status and MCP
status, wait and activity publish at most 16 comparison blockers in inventory
order. Each shows its inventory index, its required-check ID in the active
inventory or `unknown`, and its closed reason: `not-selected`, `unsupported` or
`insufficient-authority`. Only `insufficient-authority` blockers carry mismatch
evidence: missing scratch, cache or source-projection authority, up to 32
unmatched artifact digests with an omitted-digest count, and whether a reported
command identity differs from the selected one. The empty fields of other
reasons establish nothing about those needs. Further blockers are only counted.
A check ID is published only when it binds exactly one blocker index in the
active inventory; unsafe, ambiguous or unbound associations are `unknown`.
Legacy pauses, returned preparation blockers and caught availability failures
have no diagnostic, so their mismatch details are unknown. Any saved ownership
facts that pass platform revalidation are separate pause-level evidence, still
published when mismatch details are unknown; a pause may have none. MCP activity
projects both from each event's own pause.
The diagnostic describes a normalized comparison of the admitted reports with
the frozen selection and declarations. It gives operators evidence to assess a
reported need, without requiring them to accept that need or to infer why it was
reported. It grants no authority and no check evidence, and unknown details
never clear the blocker. Commands, URLs, arguments and saved free text are not
published. Supported recovery is described in the
[operator model](OPERATOR_MODEL.md#configuration).

Before finalization, writable roles receive the exact
selected command text from the persisted run, including on continuation,
reconstruction, and correction. They defer established required-check execution
and attestation to `FINALIZE`, continue applicable content repairs and semantic
review, and never execute selected commands inside agent turns. Selected-command
sandbox limitations alone cannot block that work. The context is bounded and
does not repeat the complete inventory or expose unrelated configuration.

During `FINALIZE`, the runner executes only the exact persisted executable
and argument vector in its isolated service, retains bounded status rather than
native output, and rejects repository or control-state mutation. This mechanism
does not broaden an agent turn's permissions. Increasing the deadline cannot
fix sandbox incompatibility or restore discarded stdout/stderr. A check may
pass on the host yet fail closed in isolation with only a generic exit code;
the timeout must not be presented as a diagnostics remedy.

Trusted receipts include Runner-measured attempt elapsed time in milliseconds
alongside the outcome. The [execution interval](../ARCHITECTURE.md) includes
preparation, retirement, cleanup and safety checks, rather than child runtime
alone. An invoked executor can still fail before payload admission; a timed
blocked attempt never attests a passed check. Capability inspection provides no
check measurement. Cancellation or uncertain cleanup produces no completed
receipt. The existing evidence lists carry timing unchanged through persistence
and terminal confirmation in execution and polishing. Legacy or older-controller
receipts without timing remain timing-unknown; never ask an agent to measure a
Runner-owned command, fabricate a duration, or rerun or reject evidence only
for absent telemetry.
Report actual outcomes and available measurements against the advisory
90-second ordinary-gate target; exceeding that target alone is not check failure.

A producer-only test-location protocol is available to the repository harness
through existing scratch requests; runtime allocation and consumption remain
inactive. Its entire report is bounded to 4,096 UTF-8 bytes and four locations
across the original command's batches. Locations contain only canonical
repository-relative test-source paths of at most 256 UTF-8 bytes, nullable
integer coordinates from 1 through 1,000,000, and the metadata-derived classes
`test-failure`, `subtests`, `timeout`, `cancelled`, or `uncaught`. No native output,
titles, messages, assertion values, stacks, external paths or provider data are
retained. An exclusive claim prevents nested harness overwrites. Reporting never
replaces the original outcome with a diagnostic rerun, and unavailable metadata
cannot change acceptance, grant a retry or explain a historical opaque failure.

Execution and polishing validation infrastructure consists of files that own
commands, discovery, runners, configuration, or mandatory finalization guidance. Ordinary
source, individual tests, fixtures, and generated output merely consumed by
checks are excluded; ownership is semantic rather than inferred from filenames.
The test launcher (`scripts/test.js`), fast primary batch entry point
(`scripts/test-batch.js`), structured reporter
(`scripts/test-reporter.js`) and producer/codec
(`src/trusted-validation/test-attribution.js`, through its public index) own
validation execution and reporting and therefore belong to infrastructure.
Both pipelines permit 256 entries per role field and 512 per merged, persisted,
or finalization field. Inventories are complete and never truncated; `requiredChecks` overflow has priority over infrastructure overflow.
Existing byte limits still apply. Legacy evidence in both pipelines migrates
under the lease without losing completed effects or resetting budgets.

## Failure and blocking behavior

A legitimate nonzero check result is a finalization failure and returns to
Worker correction. In plan execution, an explicit resume of an unchanged
environment-blocked resolution may repeat complete finalization when every
blocker is solely a runner-trusted failure with intentionally unavailable native
output. Mixed or attributable failures remain on the ordinary resolution path.
This does not accept host evidence or enable automatic retries: another failure
returns to resolution and requires another explicit resume if blocked again.
Mode-specific terminal confirmation and correction accounting remain intact.
An external sandbox, process, service, IPC, loopback, or
permission limitation affecting nondelegated work is an environment blocker,
even when another command is selected for trusted execution. The trusted
executor's own environment constraints can still block `FINALIZE`. The workflow
preserves safe content and pauses at the precise resumable checkpoint; it does not weaken a
check or grant broader access to manufacture a pass.

Candidate-review and terminal-confirmation corrections are distinct, bounded,
and resumable without retaining rejected provider output. Correction and
dispute budgets are bounded. Exhaustion, repeated invalid
structured output, unsafe reconciliation, or a non-converging loop pauses
rather than accepting incomplete evidence.
An unexpected runner-owned finalization-state invariant retains the last valid
`FINALIZE` checkpoint with a bounded explicit retry instead of turning the run
into an opaque terminal failure.

Provider environment preparation is distinct from a repository-check failure.
Claude projections and scaffolding stay outside the validation tree while an
agent runs and are retired before the runner accepts its fingerprints or
executes trusted commands. Setup/cleanup uncertainty retains the precise
checkpoint and ownership record for safe reconciliation; it does not become a
finding asking the agent to delete protected files. Ignore rules and fingerprint
exclusions cannot hide pollution.

Preparation/cleanup failures expose a finite class and checkpoint. Trusted
validation continues to retain the exact command identity and bounded outcome,
including exit status, signal, and timeout, without storing raw diagnostics.
A successful environment preparation does not attest a check, and a check's
nonzero exit is still a finalization failure requiring correction.

## Commit and handoff gates

Finalization is staging-independent. Agent turns do not stage, inspect the
index as evidence, use an alternate index, or perform generic commit
preparation. Plan execution's constrained `COMMIT` effect alone stages the
accepted content, performs fixed staged hygiene, and creates the exact planned
commit. Polishing's runner-owned `HANDOFF` effect alone stages and verifies the
complete accepted change set without committing.

Polishing finalization also proves staging-independent whitespace hygiene for
tracked changes and new files. A failure returns to ordinary Worker repair and
renewed review before any index effect. A staged-hygiene rejection at `HANDOFF`
is terminal: it preserves any index effect, resets or restages nothing, and the
operator repairs the whitespace in a new polishing run.

The content and validation fingerprints must remain unchanged from the
accepted gate through the effect. Recovery verifies a pending or possibly
completed effect before deciding what remains; it never reruns an ambiguous
commit or duplicates a completed handoff.

Provider availability waits preserve the exact validation/review checkpoint and
pending correction diagnostics. Safe partial content is reconciled and stale
approvals invalidated before scheduling; the same correction is not charged
again after retry or restart. A successful provider response resets availability
backoff before deterministic output validation. A normalized authentication-
required response instead retires the superseded episode before its distinct
operator pause. Neither path relaxes deterministic output validation or its
separate bounded correction budget.
