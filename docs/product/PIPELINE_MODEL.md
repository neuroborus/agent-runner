# Pipeline Model

Agent Runner hosts five explicit local workflows. They share runtime safety and
durability services, but each pipeline owns its roles, prompts, settings, state,
and completion rules. The product is not a general workflow framework, and one
pipeline never calls another.

## Plan authoring

Plan authoring turns a task into a reviewed `plan.md`. Omitted `planKind` stays
`commit`, with exact Conventional Commit subjects. Explicit `custom` selects
criterion-driven planning in a Git-independent directory workspace. Material
missing criteria are resolved during bounded clarification; criteria may be
ordinary Markdown. The reviewed custom plan carries agreed stable criterion
references, observable results and input/output declarations. Sources remain
read-only, URLs grant no retrieval, and declared outputs grant no authoring
writes. Custom prompts inherit coding requirements only when selected by the
user. Plan authoring may
clarify material requirements first, but it keeps the target project read-only
apart from the resolved clarification and plan artifact paths. Commit-plan
headings contain the exact subject-only Conventional Commit messages that plan
execution will later consume unchanged.

The authoring setting `preferredCommitLineLimit` defaults to 900 anticipated
changed lines per commit, counting additions plus deletions including tests and
documentation. Planner and Plan Reviewer prefer smaller cohesive boundaries;
larger indivisible changes remain valid with a concise explanation in the plan.
The target is a planning heuristic and does not impose a new plan-format rule
or execution limit.

Plan authoring proposes work; it does not implement the task, create a commit,
or guarantee that a later worktree will remain compatible with the plan.

## Plan execution

Plan execution accepts an explicitly selected, deterministically validated commit or custom plan and implements one step at a time. Omitted kind stays commit. Custom execution uses agreed criteria in an ordinary directory, including analysis-only steps, and accepts durable result receipts after all mode-required candidate, finalization and terminal-confirmation gates. Analysis/evidence and inspected outputs bind those gates. It never stages or commits, even inside a repository; coding checks apply only when selected requirements make them relevant.

For commit plans, each accepted step becomes exactly one verified local commit
with the subject from its plan heading. Findings are resolved within that step,
not by adding separate review-fix commits. A completed earlier commit is durable
history and is never rewritten automatically when later work encounters a
problem.

Custom output admission preserves canonical directory intent and checks backend
feasibility before new preparation or writable work. Missing slashless outputs
never imply directories. Frozen declarations/backend selection can be corrected
only in an authorized fresh run; the [custom-plan contract](../../packages/custom-plan/README.md)
owns syntax and limits. Authoring reports infeasibility without changing frozen
selectors; prose grants no output kind or parent writes.

Each step converges semantically before its terminal gate: independent mode
uses candidate Reviewer passes, while lazy mode alternates Worker check/fix and
read-only candidate confirmation. Combined mode requires primary convergence
followed by the complete independent candidate review. The stable candidate
then passes full finalization and one distinct read-only terminal confirmation
before its selected commit or accepted-result checkpoint.

The plan defines the authorized commit boundaries. New eligible commit-plan
runs may replace an oversized unfinished step with a reviewed flat sequence,
without changing the frozen input. Mode-specific plan approval, complete
replacement validation and verified external preservation precede separation.
Every replacement passes all ordinary gates independently; the original step
and its deferred stop complete only after every replacement commits. Legacy
and intermediate runs never acquire this eligibility by resuming. Clarification may explain a
requirement, but it cannot silently expand, reorder, or reinterpret those
boundaries. A conflicting clarification or product decision requires a revised
plan and a new execution run.

## Polishing

Polishing starts from an existing non-empty local change set rather than a
plan. It makes that whole change set correct, idiomatic, minimal, finalized, and
reviewed. Independent Reviewer convergence, lazy Worker convergence, or both
in combined mode occurs before finalization; a distinct read-only terminal confirmation then accepts
the finalized content and validation evidence. Runner stages a proved
stageable result and leaves it uncommitted. A proved empty result completes as `no_change` with its original
index preserved and any pre-existing cached differences outside acceptance.
See the [polishing handoff contract](../../pipelines/polishing/docs/handoff.md).
Polishing never requests local-commit access and never changes `HEAD`.

Ignored files are outside the polishing change set. Task inputs inside the
repository must not overlap writable changes.

## Audit

Audit inspects the agreed Git or ordinary workspace read-only and produces
`audit.md`. Source selection defaults to the whole directory, including ignored
content, with optional literal confined exclusions pruned before traversal.
Explicit Git scope selects complete tracked and non-ignored untracked sources
without gaining Git effects. Configuration freezes before preparation; Git
membership freezes before capture and is rechecked on reconstruction. Changed
selection requires a new run; clarification cannot expand it. Legacy whole-directory
bindings and consumed budgets remain unchanged. It starts with bounded clarification of scope, references, exclusions
and criteria. References grant no retrieval or write authority. Every new or
materially revised finding batch requires distinct verification in every mode;
accepting findings never cleans discovery. Discovery and recheck budgets are
separate finite run-wide totals, each capped at 20, preserved across resume.

A finding-producing pass can complete one coherent, usable batch before the
whole scope is inspected. Its required verification blocks further discovery;
later passes continue inspection. Concise evidence and targeted reads avoid
repeating the accumulated report without imposing a finding quota or additional
batch cap; existing result and collection limits apply.
A no-finding clean result still requires complete agreed-scope inspection.
Unusable incomplete work supplies no adopted findings or report changes.

Lazy continues one logical Auditor. Independent starts a fresh Auditor per
discovery pass and fresh finding Reviewers after corrections. Combined keeps
each Auditor through its series until clean, then requires a later fresh
Auditor's clean first discovery pass. Each batch converges with its discovering
Auditor before fresh clean-first finding review; correcting Reviewers finish
their own series before replacement. Reconstruction creates no fresh opportunity.

Runner publishes an in-progress report after accepted updates. A legacy
hypothesis and finding ID overlap blocks new publication and completion until
discovery corrects it, even after pending finding verification accepts a batch.
See [legacy report identity recovery](../../pipelines/audit/docs/SPEC.md#legacy-report-identity-overlap)
for publication custody, correction and the closed combined discovery gate.
Only exact rechecked versions appear confirmed. Pending candidates and
hypotheses remain explicitly unverified. Complete publication requires the
selected clean gate, no pending verification and unchanged bindings. Zero or
Critical findings can both accompany success. Findings create no automatic
issues or repair authority. Fixes require a separately authorized workflow. The
[audit specification](../../pipelines/audit/docs/SPEC.md) owns report shape,
classification, cycle/session rules and recoverable publication.

## Review modes

Init reviews and prepares infrastructure for either
integrated or external placement, independently of these review modes. It reuses
an unambiguous target-bound setup, defaults new setup to integrated, and resolves
competing placements before freezing clarification. All proposal turns are
read-only. Lazy requires primary convergence and a distinct clean confirmation;
independent requires separate review; combined requires both. Accepted proposals
are internal evidence and do not claim published or usable infrastructure. See
the [init specification](../../pipelines/init/docs/SPEC.md).
Runner publishes prerequisites with identity-bound receipts, verifies their
availability, then publishes merged local guidance last. A distinct read-only
terminal confirmation accepts the complete prepared snapshot before completion:
primary in lazy, Reviewer in independent/combined. Findings renew the proposal
gates and publication verification without resetting bounded accounting. Setup grants no staging, commit or
pipeline-start authority.

`independent` is the default and recommended mode. A primary role produces the
work and a separately configured Reviewer supplies genuine semantic review;
in coding pipelines an Arbiter is available only for the pipeline's bounded disagreements. This
costs more provider context and tokens because the review context is genuinely
separate.

`lazy` is an explicit lower-consumption choice. It resolves and invokes only
the primary role and provides no independent review. Audit uses the read-only
Auditor and its own discovery/recheck gates described above. In coding pipelines, the primary role
alternates between a check-and-fix pass and a distinct read-only clean
confirmation. Authoring returns draft changes as structured output; execution
and polishing may change safe workspace content during check/fix. Findings go
directly back to fixing; lazy mode never invokes a Reviewer or Arbiter. The runner never selects lazy mode automatically.

`combined` is available in every pipeline. In authoring it converges the
durable draft with Planner check/fix and a separate clean confirmation, then
requires the full independent Reviewer gate. Reviewer revisions restart primary
convergence; self findings return to fixing. Self-review and structural
exhaustion pause without arbitration. Only independent finding resolution may
invoke the fresh Arbiter. Every authoring agent turn remains repository-read-only;
the runner writes the deterministically validated artifact. Pipeline descriptors
own mode availability.

Combined execution runs Worker check/fix and a separate read-only clean
confirmation before the complete independent candidate Reviewer gate. Both
candidate approvals bind the same content fingerprint. Finalization may format
that content; a distinct Reviewer terminal confirmation approves its resulting
fingerprint and validation evidence before its selected commit or accepted-result checkpoint.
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

All supported modes retain the same clarification, persistence, Git, redaction, and
effect-safety guarantees.

## Clarification and product decisions

Every pipeline begins with a read-only clarification phase whose fixed protocol
limit is three agent question rounds. Empty artifacts and authorized editor
closes without changes consume no round. Exhaustion pauses instead of extending
the dialogue indefinitely; this ambiguity bound is not a configurable workflow
budget. Agents ask
only questions whose answers can materially change behavior, scope, or the
planned implementation, and they must use repository evidence for questions it
can answer. An empty clarification file and an authorized editor close without
changes are valid inputs.

Execution and polishing freeze the selected infrastructure owner for all
clarification operations; legacy runs retain their exact repository-owned paths.
Authoring, audit and init retain task-owned artifacts. The
[clarification lifecycle](../ARCHITECTURE.md#clarification-lifecycle) owns path,
confinement and migration details.

Audit question rounds and supported question/product-decision appends in
plan authoring, execution and polishing are journaled before transcript
replacement. After interruption, recovery accepts only the prior bytes or exact
journaled result under unchanged protected inputs and workspace controls. It
publishes the verified hash, once-only accounting and editor request together,
without repeating the producing role. Stop reconciliation verifies proof without
appending or granting an editor window; unexpected edits remain blocking.
In audit, plan authoring and execution, a service readback that disagrees with
the journaled result durably blocks publication and editor authority. Recovery
and verification-only stops retain the rejection, intent and unchanged
accounting even if the transcript later returns to prior or expected bytes.
Execution and polishing also bind append recovery to all infrastructure in
retained finalization evidence, including ignored files, before replay and editor
authority. Missing or changed files retain the original intent and block recovery.
Existing init and coding settlement owners remain separate.

The runner freezes the clarification artifact before work begins. Ordinary
questions are prohibited after that point. `PRODUCT_DECISION_REQUIRED` is the
only later question path and is reserved for progress that is impossible
without a genuinely unresolved choice between materially different product
requirements. Technical preferences, naming, implementation difficulty, and
ordinary findings do not qualify.

For execution, Runner consumes a changed authorized answer in one transition
that publishes the answer hash and closes the edit. An initial clarification
decision returns to `CLARIFY`, where Runner freezes the transcript when the
normal Worker clarification turn returns `READY`. Answers that resume
`BOOTSTRAP` or `IMPLEMENT` require a dedicated read-only Worker compatibility
turn and a transcript freeze before work resumes. Entering compatibility for an
active step retires unowned Reviewer reconsideration requests. Exact
replacement-owned requests stay in the ledger through interruption and return
at the applicable candidate checkpoint.

When a decision would invalidate a validated plan or completed commit, the
current execution run stops. The operator carries the recorded decision into a
revised plan and a new run instead of letting the runner invent requirements or
rewrite history.

All pipelines use the same injected runner availability policy after their own
repository reconciliation. Explicit transient failures resume the exact logical
role and checkpoint with durable capped exponential delays; no pipeline parses
provider-native errors. Correction budgets remain distinct from availability
attempts, and commit/handoff effects retain their verification-only safety gates.
