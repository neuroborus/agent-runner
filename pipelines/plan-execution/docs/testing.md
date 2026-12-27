# Plan Execution Testing

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

## 18. Testing

Use built-in `node:test`.

Do not add Jest/Vitest solely for this project.

Workflow policy tests use injected in-memory run-state, clarification, and
repository effects. Their repository double models fingerprints and Git-control
state deterministically while keeping task inputs and validation-path fixtures
confined to isolated temporary directories. Shared builders are exposed only
through `test/support/index.js`, and the workflow suite is split by contracts
and migrations, clarification and bootstrap, convergence and finalization,
recovery, and commit safety.

Real Git remains mandatory where Git behavior is the subject. The
[commit-effects coverage](#commit-safety-and-native-effects) identifies the
fast and slow owners. Root state, Git, and cross-capability integration suites
continue to own proof of atomic files, journals, leases, recovery, filesystem
durability, snapshot semantics, commit verification, and handoff behavior.
Normal tests must not consume model usage.

At minimum cover:

1. deterministic plan parsing and exact commit-subject extraction;
2. invalid/non-sequential plan numbering and invalid commit-subject rejection;
3. clean-repository preflight;
4. task directory located inside the repository without state pollution;
5. independent read-only bootstrap;
6. bootstrap mutation detection;
7. successful implementation -> candidate review -> finalization -> terminal
   confirmation -> commit;
8. finalization failure -> fix -> retry;
9. candidate or terminal finding -> fix -> candidate reconvergence -> matching
   finalization reuse or changed-fingerprint re-finalization -> terminal
   confirmation;
10. dispute -> Reviewer withdraw;
11. dispute -> Reviewer uphold -> Arbiter;
12. fix/dispute/no-progress limits -> `WAITING_FOR_USER`;
13. additional fix budget after resume;
14. content fingerprint is independent of staging state;
15. content changes invalidate previous finalization/review;
16. read-only clarification, plan-compatibility, Reviewer, and Arbiter mutation detection;
17. unexpected Worker Git history/ref change outside the authorized `COMMIT` turn;
18. commit gate rejects unresolved findings;
19. commit staging does not invalidate the reviewed fingerprint;
20. authorized Worker turn creates exactly one direct, non-merge local commit;
21. commit messages containing `Co-authored-by` are rejected;
22. remote configuration changes by any agent are detected;
23. successful one-commit-per-plan-step progression;
24. interrupted run resumes from persisted state;
25. changed task/plan inputs are detected;
26. external repository changes while paused are detected;
27. Codex adapter command/result normalization;
28. Claude adapter command/result normalization;
29. `--clarify` opens the editor before the first Worker clarification turn;
30. `READY` closes clarification without opening the editor when `--clarify` is absent;
31. structured questions append to the transcript and remain read-only to the agent;
32. clarification round exhaustion and missing answers pause before bootstrap;
33. the frozen clarification hash is verified on agent turns and resume;
34. clarification input that conflicts with the validated plan pauses before bootstrap;
35. ordinary questions after `CLARIFY` are rejected;
36. a valid `PRODUCT_DECISION_REQUIRED` pause records the answer and invalidates dependent results;
37. a product answer that changes plan scope pauses with `plan_revision_required`;
38. the configured ignored artifact root remains outside the commit-content fingerprint;
39. preflight rejects a clarification path that the target repository does not ignore.
40. MCP input uses the same one-shot authorization and preserves exact answers;
41. MCP continuation cannot bypass the per-run lease or any local-commit gate.
42. frozen automatic, explicit, and skill-less finalization decisions preserve
    the dedicated gate and matching finalization/review fingerprints; selected
    guidance drift requires a fresh run.
43. MCP offers fresh start and compatible current-session fork choices while
    leaving the source unset unless the user deliberately selects the fork.
44. independently identified plan-execution or polishing runs cannot own the
    same canonical Git worktree concurrently, including through detached MCP
    dispatch, and a demonstrably stale same-host owner is recoverable.
45. compatible legacy state migrates under the execution lease; the real
    canonical root-and-sorted-pipeline compatibility calculation rejects an
    old-parent/new-child descriptor skew before lease acquisition or migration;
    and a fresh MCP process can retry the unchanged durable run and incomplete
    intent with the exact idempotency key.
46. sandbox, IPC, loopback, process-isolation, missing-service, and permission
    blockers affecting nondelegated work pause as `environment_blocked`, preserve
    safe content, and resume from the correct fingerprint-aware checkpoint.
    Selected-command limitations do not block repairs or candidate convergence
    in either mode. Every affected writable checkpoint, continued/reconstructed
    request, and lazy correction carries only persisted exact command text,
    including empty selections, while trusted execution remains in `FINALIZE`.
47. pre-effect local-commit policy and provider rejections renew only after the
    adapter proof and no-commit Git verification, while executor ambiguity and
    interrupted verification never replay the consumed authorization.
48. a pre-effect rejection followed by interrupted Git verification persists
    its bounded proof, resumes verification without replay, and renews only
    after the resumed verification confirms no commit.
49. blocked provider turns publish bounded role/phase before invocation;
    owner loss, timed-out MCP wait, ordinary resume, and interrupted one-shot
    verification preserve the lease-aware activity contract.
50. invalid Worker, Reviewer, reconciliation, arbitration, and validation-
    migration bootstrap results receive one durable read-only diagnostic-batch
    correction and repeated or still-invalid output fails closed without
    persisted rejected values.
51. all inspectable missing, directory, symlink, and symlink-traversing
    validation-infrastructure paths are batched before inventory acceptance
    with every producing field identified, while canonical existing files are
    accepted.
52. Codex `usageLimitExceeded`, `serverOverloaded`, and Claude structured status
    and permission classification are finite and redacted; explicit usage
    exhaustion and allowlisted Claude read-only failures reconstruct from
    durable state, eligible Codex overload receives the shared durable availability
    backoff without an immediate adapter retry, classified writable usage/provider failures preserve
    reconciled changes, and forbidden, authentication, ambiguous writable, and
    one-shot outcomes remain fail closed.
53. merged root/project trusted catalogs, deduplication, conflicts, 256-definition
    and 32-selection bounds, project-only alias selection, durable
    snapshot resume, exact-vector execution, bounded redaction, fingerprint
    drift, exact lexical round trips, and non-allowlisted substitutions fail
    closed.
54. service-backed runner checks combine with agent checks only for one exact
    fingerprint tuple, while blocked checks pause and workspace, Git, ref,
    remote, identity, ignored validation-infrastructure, leaked process-tree,
    remote-write, or ambient-credential effects are rejected.
55. conflicting role IDs, cross-role repeated commands and paths, role-only
    entries, runner-trusted commands, and attempted reconciliation inventory
    invention produce one stable complete runner-derived inventory.
56. every role prompt prohibits delegation, and a backend-reported delegated
    turn remains terminal while its finite class is redacted, durable, and
    projected consistently through CLI and MCP status.
57. 256/257-item role boundaries, disjoint 512-item derived inventories and
    513-item rejection, semantic infrastructure classification, unchanged byte bounds,
    persistence, finalization round trips, infrastructure fingerprinting, and
    strict capacity exhaustion remain bounded and consistent.
58. ownerless interrupted read-only and writable turns revalidate all durable
    inputs and Git controls, preserve only authorized partial content and index
    changes, invalidate dependent evidence, replace and clear activity in
    order, and never replay a consumed commit authorization.
59. skill-guided implementation, finding-resolution, finalization, and commit
    prompts preserve phase ownership: all substantive finalization work runs,
    commit preparation is deferred without blocking validation, and only the
    constrained commit executor stages the finalized and reviewed content.
60. staging-dependent bootstrap and validation-migration inventories batch
    every independently detectable unsafe command and inspectable invalid path
    into their one field-specific correction and then fail closed;
    finalization candidate inventories obey the same deterministic policy, and
    a paused version-5 implementation run re-establishes phase-safe context
    before finalization, review, and one authorized commit.
61. finalization validation batches every independently detectable staging-
    dependent command; permits only one wholly new second diagnostic batch;
    fails closed on repetition, mixed novelty, or exhausted allowance; and
    keeps corrected BLOCKED, PASS, and FAIL outcomes on their existing routes.
62. pending first and second finalization corrections survive interruption
    without replay or recounting, prompts and public activity retain no rejected
    content, and version-7 consumed and pending state migrates losslessly to the
    version-8 ledger.
63. exact finding overrides remain unique and fingerprint-bound, suppress only
    the named same-content finding, resolve a solely represented validation
    rejection without claiming Reviewer acceptance, and become inapplicable
    after content drift.
64. finalization candidates accept only existing canonical repository-relative
    regular validation files or the exact selected finalization-file label
    before fingerprinting or review, and version-8
    active runs migrate through fresh independent discovery without losing
    completed commits or safe current-step content.
65. version-9 consumed and pending bootstrap diagnostics migrate losslessly to
    one-entry batches, adjacent staging-dependent commands share one correction,
    and a pending multi-diagnostic batch resumes without replay or rejected
    content retention.
66. final Reviewer provider, normalization, and validation-change consistency
    failures receive one durable fresh-session read-only correction; valid
    approval, findings, validation-change, and product-decision replacements
    rejoin their existing routes; and repeated invalid output pauses for an
    explicit retry with no rejected-content retention.
67. pending final Reviewer correction survives interruption and backend
    unavailability without recounting, rejects read-only mutation and content
    or validation-infrastructure fingerprint drift, and version-10 active and
    terminal runs migrate without reconstructing unavailable output.
68. omitted mode preserves independent role probes, source forks, bootstrap,
    review, disputes, arbitration, and completion gates.
69. lazy mode probes, resolves, forks, and invokes only Worker, including one
    source fork across multiple commits and resume, and never invokes Reviewer
    or Arbiter.
70. a content-changing check/fix pass requires candidate convergence before
    full finalization, an unchanged pass requires a genuinely empty read-only
    candidate clean confirmation, and terminal-confirmation findings return to
    fixing.
71. claimed-clean mutation, actual read-only mutation, content drift, and
    validation-infrastructure drift cannot advance.
72. interruption at check/fix and clean-confirm checkpoints neither replays
    workspace effects nor double-counts rounds, while provider reconstruction
    never reforks the source.
73. lazy no-progress, stable-finding, fix, and additional-round behavior remains
    bounded without weakening exact commits, trusted checks, fingerprints, Git
    controls, product decisions, or no-coauthor/no-push rules.
74. every supported legacy version migrates through state version 35, preserving
    its saved mode and defaulting missing modes to `independent`, without
    fabricating effective-revision approval, reviving terminal runs or replaying
    completed or pending commit effects; unfinished work freezes guidance and repeats
    read-only validation discovery when prior evidence is provisional.
75. lazy provider and deterministic contract failures receive one scoped
    fresh-session correction; writable mutation re-finalizes and is counted
    once, clean correction remains read-only and fingerprint-bound, pending
    work survives interruption, and repeated invalid output resumes only by an
    explicit null retry with redacted diagnostics.

76. pure and mixed validation-evidence rejection in both modes invalidates stale
    finalization, preserves exact inventory checks and effect gating, and uses
    bounded durable semantic retries without code-fix accounting for pure recovery.
77. terminal-fingerprint overrides, including formatter drift and partial
    overrides, never restore invalidated evidence; interruption and unavailable
    providers preserve pending attempts, while explicit retries grant only one.
78. initial pre-work pause/cancellation settles under the run lease without an
    unrelated worktree lease, while every non-quiescent checkpoint retains
    worktree exclusion; detached stop supervision waits for settlement or the
    correlated child exit, and exact-revision action-free recovery with a new
    key preserves receipt replay, version skew, and single-owner safety.
79. [explicit-model catalog recovery](recovery.md#explicit-model-catalog-recovery)
    preserves the initial `IMPLEMENT` reservation, read-only restatement
    attempts, gate retries, validation-migration arbitration and COMMIT proof
    with their frozen inputs, scopes and counters; a generic, completed,
    stale or mismatched attempt, possible effects, a legacy `commit_failed`
    catalog pause and workspace drift grant no retry. Root suite ownership is
    in the [runner testing map](../../../docs/testing/runner.md#explicit-model-catalog-recovery).
80. the [frozen-bootstrap control check](bootstrap.md#frozen-bootstrap-control-check)
    routes only frozen `BOOTSTRAP` pre-turn reads, never the unfrozen
    compatibility read before a refreeze; labeled errno and overlap precheck
    failures end `FAILED` with their label while unlabeled ones keep
    `clarifications_changed`; and contract tests validate and project every
    label exactly, keep legacy and adapter-diagnostic failures unchanged and
    reject unknown labels and diagnostic combinations. Root suite ownership is
    in the [configuration testing guide](../../../docs/testing/configuration-guidance.md).
81. a stagnation-Arbiter result whose exact-shape output the normalizer rejects
    on both the automatic call and its correction pauses
    `arbitration_output_invalid` without commit effects; the null resume
    retries the same correction until a valid direction clears it; malformed
    envelopes, explicit diagnostics, non-output errors and provider failures
    keep their failure; saved-pause validation and resume admission share
    one predicate that rejects every single-field disqualifier; each pause and
    repause activity names its latest labeled rejection rather than the first
    ledger marker, through the real store and MCP `run_activity`; active
    and retained operator-pause status carry the static guidance, with retry
    wording only on the active pause; multiline and control-character
    rationales get redacted, labeled guidance, and the pause publishes the
    automatic attempt's latest label; the bounded automatic correction accepts
    a valid single-line rationale with one spent correction; and the cold null
    retry accepts one without restarting the run, preserves the candidate,
    index, refs and remotes and grants no new Arbiter authority.

Real Codex/Claude smoke tests should be opt-in integration tests. The owned
Codex smoke registers its supervised process and must read and validate the
repository `package.json` through a model-issued read-only command.
Provider smoke tests are not required finalization checks or runner-trusted
validation commands because both agent and trusted-validation sandboxes deny
provider network access. After the finalized commit is installed, the operator
runs the applicable opt-in smoke once on the host as separate integration
verification.

---

## Commit safety and native effects

The fast `commit-safety.test.js` suite uses in-memory repository effects for
the one-step gate, exact authorization, drift precedence, pre-effect refusal,
and consumed-effect recovery. Its forbidden-trailer case keeps the
authorization consumed, records zero completions, and prevents executor
replay on resume.

The slow `commit-effects.slow.test.js` suite uses real Git for per-step commits,
verification after an interrupted adapter result, configuration drift after a
verified commit, and staged executor failure across resume. It also covers
unauthorized history and remote changes, including remote drift that takes
precedence over a provider availability error. The forbidden-trailer commit
remains at HEAD across pause and resume with consumed authorization and zero
completions. It also reconstructs an interrupted writable turn with real staged
partial content through `DONE`; the fast `recovery.test.js` suite keeps the
injected drift and correction recovery. The cases run serially within the file.
Run `npm run test:slow -- pipelines/plan-execution/test/commit-effects.slow.test.js`
when changing these effects or interrupted writable-turn reconstruction with
staged partial content. The complete slow release gate also discovers it.
The [Git service suite](../../../test/git/local-commit.test.js) owns direct
verification of trailers, parents, the index, and Git controls.

## Persisted migration history

The slow `legacy-migrations.slow.test.js` suite owns the real-Git independent
consumed-legacy-commit transition, which settles the first commit before step-2
implementation evidence. It also owns the cold 31/47 and pending-clarification
terminal-override migrations through a real run store and journal. The fast
`implementation-evidence.test.js` suite keeps the lazy counterpart, and
the slow `finalization-recovery.slow.test.js` suite owns the injected terminal-override migration policy.
Run `npm run test:slow -- pipelines/plan-execution/test/legacy-migrations.slow.test.js`
when changing persisted plan-execution migration, implementation-evidence
settlement of consumed legacy commits, or terminal finding-override migration
and its journaled dispositions. The complete slow release gate also discovers it.

## Writable-result recovery

Read the [current contract](#plan-execution-testing).

The slow `writable-result-recovery.slow.test.js` suite owns publication
interruption across the writable-result family with the existing injected
fixture. A product decision survives faults at the IMPLEMENT intent,
append-reserved and appended boundaries and the RESOLVE_FINDINGS
before-suspension and suspended boundaries with refused forged intents, an exact
receipt and transcript and no writable replay. Restatement output exhaustion in
both phases preserves its consumed read-only checkpoint. Interruption at the
invoking, ready, correcting and accepted boundaries neither replays a writable
turn nor renews correction accounting, and lost session publication preserves
the retired writable checkpoint for restatement. The fast
`writable-result.test.js` suite keeps the policy: unstarted reservation
registration and legacy continuation, repeated operator-stop reconciliation,
read-only correction before the original independent and lazy gates, availability
recovery within restatement, the explicit read-only retry charge, candidate
drift and mutation refusal, independent finding blockers and accounting, exact
custom authority and receipts, validation-scope, frozen-input and native-policy
rechecks, and recovery diagnostics and migration. The real disk and Git proofs stay in the slow
`test/runner-effects.slow.test.js` and `test/runner-operator-stops.slow.test.js`
suites.
Run `npm run test:slow -- pipelines/plan-execution/test/writable-result-recovery.slow.test.js`
when changing writable-result publication, interruption recovery,
product-decision settlement or restatement output exhaustion. The complete slow
release gate also discovers it.

## Trusted timing

Read the [current contract](#plan-execution-testing).

## Custom clarification compatibility

Read the [current contract](#plan-execution-testing).

## Effective revisions and progress

Read the [current contract](#plan-execution-testing).

## Revision validation

Read the [current contract](#plan-execution-testing).

## Replacement execution

The fast `replacement-execution.test.js` suite uses injected coordinator effects
for the independent preserved-replacement gates, the exact assessment threshold
and read-only contamination during assessment, plan review and revision
validation. The slow `replacement-assessment.slow.test.js` suite reloads a
pending reservation through the strict RunStore and verifies that the same
checkpoint, attempt and binding settle once with a durable matching decision and
no preservation or commit effects. An invalid assessment result instead
publishes a validated retryable pause with the reservation byte-equal and no
rejected payload; the explicit resume then settles once. A cold reload of a
saved split that exceeds the spliced plan limit validates and continues unsplit
with the receipt unchanged and zero role invocations or publications. Its
progress projection withholds the reason and lists no proposed replacements.
Injected cases retry a split that does not fit at its exact pending reservation,
pause semantically invalid lazy and independent results and classified provider
failures with redacted status, and settle a spent proposal allowance unsplit.
Output exhaustion at assessment, plan review and revision validation
reconstructs each refinement checkpoint.
Run `npm run test:slow -- pipelines/plan-execution/test/replacement-assessment.slow.test.js`
when changing size-assessment admission, fit refusal or reservation retry,
invalid or classified assessment pauses, refinement output-exhaustion
reconstruction, or pending reservation continuation or settlement.

The fast replacement suite also covers sibling finding ownership, version
changes, bounded projections for repeated grants, step-local shared-ID
decisions and same-ID precedence with injected effects. Its independent
preserved-replacement case retains injected confirmation, completed-step mapping
and verification-only routing for consumed commits. The suite retains default
eligibility on new commit-plan runs, disabled legacy eligibility, bounded
references for large cumulative captures, and an explicit opt-out after runtime
settings change. The fast `effective-plan.test.js`, `revision-validation.test.js`
and `commit-size-assessment.test.js` suites keep plan approval, inventory and
reservation contracts.

The slow `replacement-findings.slow.test.js` suite verifies historical finding
dispositions through strict append and cold replay, including decisions restored
when a finding returns at capacity, forged histories, and a separate terminal
grant after a full candidate override batch. It also reloads the distinct
same-ID candidate and terminal grants to verify the final commit using the
consumed authorization without replay or renewal. The same history preserves
genuine legacy receipts through migration and rejects forged receipt downgrades
at append and cold replay. Legacy migration cases bind a journaled content
grant to its original payload, require the recorded disposition for an evicted
evidence grant, and retain the saved terminal review of a consumed commit.
The same case owns the exhausted terminal evidence override: its evidence
rejection, legacy override migration and resume projection, and refusals of a
consumed terminal result that lacks its override or finding evidence.
Both tiers share the injected replacement workflow and override-batch setup;
the evidence-rejection and consumed-commit checkpoint builders are slow-only.
Run `npm run test:slow -- pipelines/plan-execution/test/replacement-findings.slow.test.js`
when changing historical finding dispositions, retained override replay,
legacy finding migration, terminal evidence overrides or consumed-commit
recovery that depends on retained finding receipts.

The slow `replacement-finding-flows.slow.test.js` suite owns the coordinator
finding lifecycles on the injected replacement workflow. Versioned finding
decisions survive replacement execution, an interrupted compatibility check and
strict reload without activating in a sibling. A full batch preserves spent
rounds when a deferred dispute returns `UPHOLD` or `WITHDRAW`. After a
compatible answer, a same-ID finding needs its own override at `REVIEW` and
`CONFIRM`, including on an atomic lineage; evidence-only and mixed evidence
rejections and an unchanged repair retain the exact candidate override, and a
mixed fix and dispute keeps its deferred payload with 32 candidate overrides.
Independent and combined runs retain a mixed fix/dispute through interrupted
replacement reconstruction until reconsideration records the withdrawal.
Two explicit operator grants on distinct candidate and terminal payloads that
share an ID survive reconvergence, and a sibling cannot rename an unchanged
owned finding to bypass its decisions.
Run `npm run test:slow -- pipelines/plan-execution/test/replacement-finding-flows.slow.test.js`
when changing replacement finding decision carry-over, deferred dispute
settlement, same-ID grants or reconvergence, evidence overrides, owned-finding
rename refusal, or mixed fix/dispute reconstruction.

The slow `replacement-answers.slow.test.js` suite owns the replacement-answer
lifecycles. Compatible revision-discovery answers in lazy, independent and both
combined decision roles keep the exact read-only turn order, rebind
compatibility and validation to the answer under frozen inputs, and capture one
preservation without commit effects. Interrupted discovery and review decision
appends recover once from the exact hashes without a turn, and the review answer
completes through a rebound commit gate. Frozen-input and read-only drift after
receipt archival keeps the safety pause and historical inventories, and
independent and combined correction-grown splits keep spent corrections. The
suite verifies exact cancellation settlement and cold replay before and after
the compatibility receipt, at blocked `IMPLEMENT`, and at resumed
`CHECK_AND_FIX`. It retains the applicable predecessor envelopes and rejects
forged versions of the direct and operator-retained implementation pauses. The
same checkpoints resume a sibling-local dispute through combined primary
convergence and keep the stable repair count with its predecessor migration on
split and atomic lineages. The suite also refreshes selected revision evidence
after a compatible answer on an amended sibling without restoring committed
work. Revision discovery keeps its typed capacity and product-decision outcomes
with the suspended authority, and an interrupted clarification-bound plan
rejection resumes without discovery or workspace effects. An independent case
spends the Reviewer bootstrap correction, rejects its replacement catalog for a
dropped inherited check and verifies the retryable pause, unchanged receipts and
effects, and one `null` resume at the same discovery checkpoint.
Run `npm run test:slow -- pipelines/plan-execution/test/replacement-answers.slow.test.js`
when changing compatible-answer rebinding, decision-append recovery, archival
drift, correction-grown answers, replacement answer settlement, retained
implementation pauses, sibling-dispute or repair-count recovery after an answer,
revision-discovery capacity or product decisions, rejection after a spent
correction, clarification-bound plan rejection, or migration and replay of these
cancellation histories.

The slow `replacement-repair.slow.test.js` suite migrates the released
fingerprint-free `IMPLEMENT` repair pause from envelopes 30 and 31 through a
recorded operator stop and cold replay. The same fixture verifies that current
phase binding rejects forged pauses at append and reload. An explicit grant
retries only the read-only proposal with spent allowances intact and no commit
effects. Unchanged and malformed repair drafts keep the rejected proposal until a
valid retry.

The same slow suite covers the separate exhausted `REVIEW` repair checkpoint.
It preserves the proposals, operator stop and migration history through cold
replay of envelopes 33 and 34 with Execution 49. It refuses forged pause
bindings and the version pairs 31/49 and 33/47 for direct and operator-retained
pauses at append and cold stop admission, with state, journal and action files
unchanged. An explicit grant retries the saved read-only proposal without
renewing spent rounds or restoring or committing content. The projection offers
only that grant: `null`, override and out-of-range grants fail without a turn,
while an ordinary fix-limit pause still permits an override.
Run `npm run test:slow -- pipelines/plan-execution/test/replacement-repair.slow.test.js`
when changing replacement repair drafts or retry, `REVIEW` grant eligibility or
projection, repair pause binding, version floors, legacy migration or recovery.

The slow `bootstrap-capacity.slow.test.js` suite owns two maximum-inventory
scenarios. The maximum-overlap bootstrap submits the same 256 commands and
paths from both roles with the maximum Unicode Worker summary, and reaches
implementation after deduplication and the frozen guidance fit check. The
disjoint 512-item inventory adds the frozen guidance through one Reviewer
correction, rejects a finalization amendment at 513 catalog commands, and
reaches `DONE` with verified finalization bound to the guidance fingerprint.
The fast suites keep the direct role, catalog and byte bounds, capacity pauses
and the small deduplication derivation.
Run `npm run test:slow -- pipelines/plan-execution/test/bootstrap-capacity.slow.test.js`
when changing bootstrap or catalog capacity, the summary bound, inventory
deduplication, frozen guidance derivation or finalization amendment limits.

The slow `replacement-restoration.slow.test.js` suite owns the ordered
workspace restoration and interruption lifecycles on the injected replacement
workflow. Its preservation coordinator, commit effects, repository and run
state are injected; real storage and Git preservation remain with the state
`preservation*.slow.test.js` suites and `commit-effects.slow.test.js`. Restore
admission keeps one restore intent and the candidate bytes across capacity and
unavailable-source stops. Ordered assessment, acceptance, restoration and
commit interruptions replay no effects, and a combined correction-grown split
reconstructs after interrupted restoration without renewing correction
accounting. Ready binds the restored baseline and validation before
reconstruction, and confirmation detects later edits. A failed receipt,
fingerprint read or snapshot recheck leaves the prior binding at restore.
Operator-stop reconciliation and `finalization_skill_*` pauses for missing or
invalid external guidance keep the verified restoration receipt. Lazy and
combined runs execute preserved replacements through separate complete gates. The
combined case retires both roles' validation work units, retains the exact
amendment fingerprint, and verifies that no inventory-change certificate is
created or published. Frozen-input, clarification and read-only drift at
prepared or pending restoration blocks with historical inventories. The fast
suite keeps the default independent gates; `replacement-answers.slow.test.js`
owns the paired discovery and review interruption and receipt-archival drift.
Run `npm run test:slow -- pipelines/plan-execution/test/replacement-restoration.slow.test.js`
when changing replacement restore admission, restoration or commit interruption
recovery, validation rebinding at ready, finalization guidance checks after
restoration, lazy or combined replacement gates, amendment acceptance, or drift
at replacement checkpoints.

## Recovery replays

The slow `finalization-recovery.slow.test.js` suite owns the injected terminal
evidence-rejection workflows. Evidence-only findings return to `FINALIZE`
without candidate or code-fix cycles, mixed findings route only content to
repair, and unchanged inventories keep the same retry bound. Typed trusted
receipts bind the exact command identity. Unknown required ordering is never
approved, and a proven irrecoverable violation keeps its policy stop. A pending
attempt survives interruption and infrastructure drift, while an operator stop
or product decision retires it without renewing the allowance. Malformed
replacements use their separate correction. The suite also owns
terminal-override migration, terminal provider failure, read-only replacement
confirmation, and inventory-change naming, retention, certification, precedence,
journal rejection and publication loss.

The fast `finalization-recovery.test.js` suite keeps the independent exhausted
semantic allowance with exactly one replacement after a `null` resume, its
survival across provider loss, and no renewal after mixed content changes. It
also keeps whole, partial, formatter-bound and mixed-pause overrides, the
version-14 migrations, the lazy inventory-order row, the independent
inventory-change stop, and the unverifiable-process failure that owns the shared
ownership-failure route: it keeps the active `FINALIZE` turn and checkpoint for
an action-free resume.
Run `npm run test:slow -- pipelines/plan-execution/test/finalization-recovery.slow.test.js`
when changing terminal evidence rejection or retry accounting, typed trusted
receipts, sequence evidence, terminal overrides or their migration, finalization
interruption or operator stops, or inventory-change certification or settlement.
The complete slow release gate also discovers it.

The slow `recovery.slow.test.js` suite owns the injected provider-loss,
interruption and append-recovery replays. A late source-fork launch failure stays terminal, and a later fresh
launch failure never restores the consumed fork. Usage exhaustion during lazy
`CLEAN_CONFIRM` keeps completed commits and correction counts. Partial edits
during finding resolution retire stale finalization. Narrative review keeps its
bounded recovery allowance across inactivity and output exhaustion. Output
exhaustion preserves progress at `IMPLEMENT`, `FINALIZE` and `CONFIRM`, and
charges each check/fix or finding correction once across pauses, process loss,
operator stops and validation migration. Exhausted or interrupted lazy
corrections and a repeated finalization interrupted before its evidence
transition resume without recounting, and a checkpointed unchanged lazy check
resumes without replay. A finalization environment blocker retries under the
frozen guidance. Three clarification append rows recover an interrupted
question, product-decision or arbitration append once without role replay, while
pending-append and post-start decision drift blocks before replay.

The fast `recovery.test.js` suite keeps terminal and opaque Codex failures and
their safety precedence, input, control and boundary drift, correction counting
and marker clearing, the bootstrap Arbiter retry, reconciled lazy check/fix and
ownerless candidate confirmation, eligible source-fork restoration, Claude usage
and ambiguous failures, environment and loopback retries, and partial fixes
before blocked validation. The fast `clarification-and-bootstrap.test.js` suite
keeps the independent questions append row, the version-43/45 append migrations,
terminal guards, append failures, service-readback rejection and initial intent
publication.
Run `npm run test:slow -- pipelines/plan-execution/test/recovery.slow.test.js`
when changing provider, inactivity or output-exhaustion pauses, correction or
finalization interruption, finalization after partial corrections, source-fork
launch failures, the finalization environment retry, or clarification append
interruption recovery. The complete slow release gate also discovers it.

## Capability requirements

The fast `capability-requirements.test.js` suite keeps the report, basis and
canonicalization contracts, ownership diagnostics, and independent and lazy
persistence before writing, delegated-sandbox retry and read-only legacy
discovery. An independent row covers the consumed-commit bypass, and a lazy row
covers the single charge for an interrupted correction. Independent `FINALIZE`
and `COMMIT` rows witness availability loss at the shared writable-turn guard
and the separate commit guard. Version-39 admission of saved reports, exact
inherited-row canonicalization and the discard of provisional bootstrap
disagreement also stay fast.

The slow `capability-requirements.slow.test.js` suite owns the version-39
catalog and pending-correction rows. Migration leaves interrupted bootstrap
state byte-identical, and the resumed canonical catalog replacement reaches
`DONE` with the expected requirement rows, a changed catalog fingerprint and
unit identity, and only the legacy need admitted.
Run `npm run test:slow -- pipelines/plan-execution/test/capability-requirements.slow.test.js`
when changing bootstrap catalog correction or version-39 capability migration.
The complete slow release gate also discovers it.

## Validation scheduling and diagnostics

The fast `convergence-and-finalization.test.js` suite owns workflow routing,
fingerprint invalidation, finding overrides, and exhausted budgets across the
execution modes. Policy cases start at validated scoped checkpoints and reuse
fixed repository content evidence only when the bytes stay fixed. A seeded
finding history crosses the 32-entry retention boundary through real correction
transitions. Guidance discovery and drift, formatting, and mutation cases use
file-backed fixtures.

The slow `stagnation-recovery.slow.test.js` suite owns composed stagnation
recovery and diagnostics: a mixed dispute through stagnation rework, terminal
reconsideration inside confirmation, rework preserved through a fix-budget wait
and its extra-round resume, a recurring stagnation pause after the one
arbitration with its correction prompt and diagnostics, a rejected explicit
retry that pauses again with its latest rejection, the missing-rationale and
extra-field malformed envelopes, the non-output exception, explicit field
diagnostic and first-call provider failure, and a classified provider failure on
the correction after a semantic rejection, which ends `FAILED` without a
retryable pause. The fast suite keeps direct route selection, seeded finding
churn, complete rework through Worker, finalization and review, the complete
proven semantic retry with unchanged candidate, findings, counters and
diagnostic and no premature commit, the lazy finalization-correction blockers,
and the same correction-time refusal for a malformed envelope. The fast
`contracts-and-migrations.test.js` suite keeps the exact persisted pause
compatibility and rationale labels, and the slow
`test/runner-stagnation-effects.slow.test.js` suite keeps the real-store retry.
Run `npm run test:slow -- pipelines/plan-execution/test/stagnation-recovery.slow.test.js`
when changing stagnation arbitration routing, rework, budget waits, recurrence,
retry rejection or stagnation output-failure handling. The complete slow release
gate also discovers it.

The slow `correction-recovery.slow.test.js` suite owns interrupted correction
recovery. A finalization correction is reconstructed read-only after process
loss before the first correction and during the second. A corrected terminal
confirmation persists its product decision together with the settled correction,
and a withdrawn rejected validation finding restarts candidate review and
finalization. An independent run recovers inventory order while Runner executes
the reserved check after each Worker return. Repeated terminal
finalization after changed content persists its Runner-trusted `PASS` and `FAIL`
evidence. The fast suites keep correction scoping by content and commit step,
corrected terminal findings and validation changes, value-free confirmation
correction, dispute withdrawal, and the lazy inventory-order row with its
stale-evidence rejections.
Run `npm run test:slow -- pipelines/plan-execution/test/correction-recovery.slow.test.js`
when changing finalization or terminal-confirmation correction persistence,
interruption reconstruction, product-decision routing, withdrawn validation
findings, repeated finalization with Runner-trusted evidence, or independent
inventory-order recovery with Runner execution after Worker return. The complete
slow release gate also discovers it.

The fast `finalization-diagnostics.test.js` suite owns bounded diagnostic
batches, persisted correction attempts, and redaction. The fast
`validation-schedule.test.js` suite owns exact step inventories and ordered,
typed check evidence. The fast `gate-evidence.test.js` suite owns formatter-bound
candidate and terminal evidence, rejection of mismatched persisted evidence,
and verification of a consumed commit without replay.

## Historical validation

The slow `historical-validation.slow.test.js` suite owns the arbitration disclosure
matrix, and product-decision and adjudication representatives that cover each
kind and direction once. Independent rows own the finding and bootstrap decisions
and the WITHDRAW and REVIEWER_CORRECT directions; combined rows own stagnation
and the WORKER_CORRECT acknowledgement loss. The suite also keeps stagnation
history, blocked-only retries for independent IMPLEMENT and combined
RESOLVE_FINDINGS, policy-stop precedence for those and independent FINALIZE, one
contained repair without check credit, read-only restatement origin, the lazy
repair checkpoint, IMPLEMENT and FINALIZE pause-publication loss, and a
default-mode blocked FINALIZE check retry without check credit.
Run `npm run test:slow -- pipelines/plan-execution/test/historical-validation.slow.test.js`
when changing these disclosure, policy-stop or publication-loss workflows.

The fast `contracts-and-migrations.test.js` suite owns the direct policy-stop
normalizer and the six work-report normalizers: step binding, bounds, and no
check credit or executor or gate authority. The fast `finalization-recovery`,
`combined-review`, `clarification-and-bootstrap` and `writable-result` suites
keep work-report retention within their own workflows. The slow
`finalization-recovery.slow.test.js` suite owns trusted-reservation reports and
the inventory-change report limits.

The slow `historical-recovery.slow.test.js` suite owns the late disclosure
workflows. Combined primary history survives unchanged containment and
independent reconstruction. Summary-only disclosures reach the lazy FINALIZE
request and the combined candidate review, including their reconstructions.
Combined FINALIZE-only and accepted FIX disclosures reach later and
reconstructed check/fix and review requests, and content repair retains no check
credit. Separately, migration 40 initializes missing legacy `workReports` as an
empty array. Terminal validation evidence from the lazy Worker and combined
Reviewer routes survives rejection, repair and later steps through exactly two
staged acknowledgement losses, four FINALIZE runs and two commits. Validation
migration receives retained terminal history, and trusted placeholder
disclosures survive a blocked receipt, retry and Runner receipt replacement.
The suite also owns the remaining phase representatives: policy-stop precedence
and its fix-round charge for combined CHECK_AND_FIX, and blocked-only retries
for combined CHECK_AND_FIX and independent RESOLVE_FINDINGS.
Run `npm run test:slow -- pipelines/plan-execution/test/historical-recovery.slow.test.js`
when changing historical work-report retention, disclosure carry-over through
repair or reconstruction, terminal validation evidence, trusted placeholder
replacement, policy-stop precedence, or blocked-only retry disclosures.

## Plan-kind policy

Read the [current contract](#plan-execution-testing).

## Custom accepted results

Read the [current contract](#plan-execution-testing).

## Bounded bootstrap

Read the [current contract](#plan-execution-testing).

## Legacy recovery

Read the [current contract](#plan-execution-testing).
