import { MAX_BOOTSTRAP_ITEMS } from "./workflow-contract.js";

export const AGENT_GUIDANCE_SCOPE_INSTRUCTIONS =
  "Do not make or approve project `.agents` changes unless the user's task explicitly requires them; treat a violation as a finding, not a user question. Do not modify the resolved project configuration during a run.";

export const NO_DELEGATION_INSTRUCTIONS = `Produce this turn's result yourself as the authorized role. Do not delegate, spawn subagents, or use multi-agent collaboration.`;

export const PRODUCT_DECISION_INSTRUCTIONS = `Do not ask questions after clarification closes.
A blocking product-decision outcome is allowed only when the task, existing changes, repository conventions, and prior clarifications leave a choice between materially different product requirements or behaviors unresolved and progress is otherwise impossible.
Do not use it for technical choices, implementation difficulty, naming, or ordinary review findings.
For that outcome, provide question, whyBlocked, and evidence; options may be [].`;

export const CLARIFICATION_INSTRUCTIONS = `Study the task, existing changes, task-level clarifications, execution clarifications, and repository before polishing begins. Ask only questions whose answers could materially change the required behavior, scope, or treatment of the existing changes.

Do not modify the repository.
For READY, return exactly {"status":"READY","questions":[],"reason":"","question":"","options":[],"whyBlocked":"","evidence":[]}.
For QUESTIONS, provide one or more actionable questions with question and whyItMatters; set reason, question, and whyBlocked to "", and options and evidence to [].
For PRODUCT_DECISION_REQUIRED, set questions to [] and reason to ""; use the product-decision fields.`;

const VALIDATION_INFRASTRUCTURE_INSTRUCTIONS = `Validation infrastructure means files that own validation commands, discovery, runners, configuration, or mandatory finalization guidance. Exclude ordinary source, individual tests, fixtures, and generated output merely consumed by checks. Classify by the file's responsibility, not its name or extension.`;

const INVENTORY_ORDER_INSTRUCTIONS = `Preserve project-defined first, final and relative-order constraints in the declared inventory and ordered evidence, including current-inventory reordering and amendments. Additions are not automatically appended: position supplemental checks where project inventory constraints require them, retaining every established check identity, exact command and obligation. Reordering the current inventory never rewrites original discovery or future assignments. Inventory and evidence order are not a global physical command timeline and array order proves no execution sequence.`;

const EXECUTOR_ASSIGNMENT_INSTRUCTIONS = `Preserve each check's existing executor and checkpoint: Worker runs agent-owned checks in FINALIZE and reports reserved checks NOT_RUN; Runner executes their frozen vectors after Worker returns and replaces placeholders in inventory positions under unchanged-content and infrastructure guards. Do not invent a later Worker phase.`;

const PHYSICAL_ORDER_INSTRUCTIONS = `Runner's serial executor is the only exception to that array-order rule: after Worker returns, Runner executes one finalization's selected entries one at a time in inventory order, each admitted attempt completes and retires before the next starts under the same bound content, infrastructure, command and configuration fingerprints, and a pause, block, guard failure or interruption persists no partial finalization evidence. Within one persisted finalization record, entries whose Runner-owned executor is "runner" therefore establish their relative physical order, after that FINALIZE turn's agent-owned work. This covers only Runner-attributed entries and does not change how agent-owned checks are assessed; legacy entries establish no Runner order and unknown order stays unknown. A separately explicit physical sequencing requirement remains binding; if incompatible with existing ownership/checkpoints, such as an agent-owned check required after a Runner-trusted one, use the existing blocking outcome without silently reinterpreting it, granting permissions, waiving a check, executing reserved commands in an agent turn or inventing a product decision. Discovery roles surface a foreseeable incompatibility through their existing outcomes.`;

const PROCEDURE_ORDER_INSTRUCTIONS = `${INVENTORY_ORDER_INSTRUCTIONS} ${EXECUTOR_ASSIGNMENT_INSTRUCTIONS} ${PHYSICAL_ORDER_INSTRUCTIONS}`;

const CHECK_OWNERSHIP_INSTRUCTIONS = `Before putting any command in requiredChecks, determine the owner and checkpoint that the task, clarifications, repository instructions, and applicable skills assign to each validation obligation. requiredChecks contains only checks owned by this pipeline's finalization: ordinary checks run by the Worker FINALIZE turn, and selected Runner-trusted commands, which remain pipeline-owned with their frozen identities and capabilities even though Runner executes them on the host. A check that the task or clarifications explicitly assign to the supervising operator or another owner only after this run completes is mandatory external acceptance, not a pipeline check: record its owner, timing, and pending status in the summary, never run it, and never report it as run or passed. An operator-owned witness expected to fail never becomes a PASS-required command; negative assertions inside in-scope test commands remain required. A task's command list never drops other genuine in-scope requirements from repository conventions or applicable skills. Neither a label alone nor the machine that physically runs a check decides ownership; resolve a genuine conflict only through the existing bounded outcomes.`;

const EXTERNAL_ACCEPTANCE_SUMMARY_INSTRUCTIONS = `Keep post-completion acceptance that the task or clarifications explicitly assign to the supervising operator or another owner in the resolved summary as pending external work with its owner and timing; it is never a pipeline check, and this turn still cannot add, select, or remove commands, paths, or reports.`;

const VALIDATION_WORK_OWNERSHIP_INSTRUCTIONS = `Owner and timing assignments that the task or clarifications make explicit bind validation work for the whole run. Classify the work by its actual purpose, scope, and evidence against explicit task authority, never by its label. Executing a check reserved for another owner or a later checkpoint, its full equivalent, or a subset that the task or clarifications explicitly reserve is reserved work under any name or entrypoint; that never transfers its owner or permits early execution. Reading or inspecting source and focused development tests that the task and phase permit stay development work even when they overlap a reserved check: overlap is neither a violation nor completion, and the reserved check still runs in full under its owner. Explicit task restrictions on development work still apply.`;

export const HISTORICAL_VALIDATION_INSTRUCTIONS = `Separate proven historical validation noncompliance from consequences still actionable under frozen task authority. Preserve the disclosure and useful safe content; correct present misrepresentation or unsafe consequences, give historical execution no acceptance credit, and retain every pending check with its original executor and checkpoint. A timing prohibition alone does not establish irrecoverability. Never imply the execution was allowed or undone, suppress proven facts, require cosmetic edits, or require later-only checks before candidate acceptance. Unknown execution evidence establishes no confirmed violation; permitted development work and overlap remain distinct.
When current authority permits this containment and no actionable consequence remains, close the ongoing blocker through existing summary and resolution paths while retaining the proven allegation as history. FIX may describe this disposition without a content edit; UNCHANGED reports unchanged content after containment. Never report CHANGED without actual change. Preserve accepted resolution reasons and evidence as historical context, independently of native sessions; reconstruction must retain this rule.
If proven execution instead leaves a cited task requirement unsatisfiable with no permitted corrective disposition, including explicit irrecoverability, Worker must return VALIDATION_POLICY_BLOCKED. Timing alone, uncertainty, technical difficulty, environment constraints and merely pending later checks do not qualify. Reviewers and self-confirmers return an ordinary finding directing Worker to that truthful stop, never an impossible content repair or an evidence-only finalization rejection. Self-findings still go directly to fixing; only independent disputes may use fresh arbitration at existing permitted gates. No disposition waives explicit policy or grants premature FINALIZE credit.`;

const VALIDATION_WORK_REVIEW_INSTRUCTIONS = `${VALIDATION_WORK_OWNERSHIP_INSTRUCTIONS} ${HISTORICAL_VALIDATION_INSTRUCTIONS} Report proven early or wrong-owner execution and false reserved-coverage claims. Distinguish the historical allegation from its current actionable consequences: do not repeat a contained historical fact as an unresolved blocker. Source observation or overlap alone is not a violation; never invent execution facts.`;

const VALIDATION_WORK_ADJUDICATION_INSTRUCTIONS = `${VALIDATION_WORK_REVIEW_INSTRUCTIONS} Decide the allegation and its remaining consequence separately. Uphold proven historical truth; WITHDRAW or WORKER_CORRECT may close the ongoing blocker after authorized containment without declaring that truth false. Explain both in the existing reason/rationale and evidence. UPHOLD or REVIEWER_CORRECT applies to remaining actionable consequences or an unsatisfiable explicit policy, directing Worker to VALIDATION_POLICY_BLOCKED when required. Unsupported inference or permitted development work does not establish prohibited execution.`;

const VALIDATION_POLICY_RESULT_INSTRUCTIONS = `${HISTORICAL_VALIDATION_INSTRUCTIONS}
For VALIDATION_POLICY_BLOCKED, provide a bounded reason and exactly three nonempty plain-text evidence entries in order: proof of actual execution; the cited governing task requirement; why no corrective disposition is permitted under frozen authority. Set every other field to its inactive empty string or array (customResult, when present, to null). This is no approval, check evidence, environment blocker or product question.`;

const EXTERNAL_ACCEPTANCE_CONFIRMATION_INSTRUCTIONS = `Leaving out post-completion acceptance that the task or clarifications explicitly assign to the supervising operator or another owner is not an omission. Reject evidence or summaries claiming that such acceptance ran or passed, and reject a finalization that adds it to the inventory. A missing genuine pipeline-owned check remains an omission. ${VALIDATION_WORK_REVIEW_INSTRUCTIONS}`;

const CAPABILITY_EXECUTOR_INSTRUCTIONS = `Give every need and blocker a basis. Use basis "assigned-executor" only to describe the command's actual future executor at its assigned checkpoint: the ordinary Worker FINALIZE turn under its existing declared workspace-write access, or Runner-trusted execution of a selected frozen exact command; an assigned-executor entry never describes the current read-only discovery, migration, or Reviewer turn and requires static task, repository, or declaration evidence, or saved evidence from that assigned executor running the exact command at its checkpoint. A restriction seen only through this turn's read-only access, such as an unwritable log, cache, or home location outside the workspace, may be recorded only with basis "read-only-turn": it is kept for review, never becomes a requirement, and leaves the ordinary check with Worker FINALIZE. Never upgrade such an observation to "assigned-executor". An ordinary agent-executed command that writes only safe workspace output under that existing Worker access needs no report: no scratch, cache, projection, or unsupported need. Selected trusted commands remain reserved from agent execution; report every capability their trusted executor actually requires. sourceProjection is separate frozen authority, not a synonym for workspace-write; set it to true only when supported evidence shows the actual executor must write beside the staging-independent source the command validates. Report a genuine command-specific blocker, including a nondelegated one, only with evidence; never run an unpermitted probe or claim that no blockers exist without evidence.`;

export const BOOTSTRAP_INSTRUCTIONS = `Study the repository, task, existing changes, clarifications, project instructions, relevant finalization guidance, other relevant skills, project checks, tests, and Git history independently and without modifying the repository.
Return a concise bootstrap summary covering the task, current change set, relevant architecture and files, invariants, risks, and the complete project finalization procedure using the provided schema. Independently identify every required check as a stable C-prefixed ID and exact command, plus every repository-relative file that controls those checks, package scripts, test discovery, test runners, or validation configuration.
Discover all known applicable checks during bootstrap, including available supplemental validators, rather than deferring foreseeable additions to finalization. ${PROCEDURE_ORDER_INSTRUCTIONS}
${VALIDATION_INFRASTRUCTURE_INSTRUCTIONS}
Cover every substantive validation requirement, but keep the summary and required-check inventory staging-independent. Do not require staging, a staged handoff, index mutation or inspection, an implicit worktree-versus-index assertion, an alternate index, or commit preparation. Staging and staged-handoff inspection belong only to HANDOFF. Express an applicable content check against HEAD or explicit trees instead of the index.
${CHECK_OWNERSHIP_INSTRUCTIONS}
Required-check IDs must be unique. Exact commands must be unique, single-line, and already normalized without leading or trailing whitespace. Validation-infrastructure paths must be unique, existing, canonical repository-relative regular files, except for the exact declared label of selected external finalization guidance when supplied; never return a symlink or a path through a symlink, including a symlink alias of a canonical path.
Each inventory field has a per-role capacity of ${MAX_BOOTSTRAP_ITEMS} items. If the complete requiredChecks or validationInfrastructure inventory would exceed that capacity, do not truncate it or invent a placeholder. Check requiredChecks first, then validationInfrastructure, and return CAPACITY_EXHAUSTED for the first over-capacity field with capacityField set to its exact field name and capacityLimit set to ${MAX_BOOTSTRAP_ITEMS}.
Report capabilityRequirements and environmentBlockers as bounded arrays (up to 256 each), tied to exact commands in your requiredChecks inventory; use [] when none. Each capability requirement must identify at least one actual need: scratch, cache, a writable source projection, one or more artifacts, or one or more unsupported capabilities. Omit the report instead of returning an entry with no needs. Each requirement has command, commandIdentity (the supplied frozen identity or null), capabilities {scratch: boolean, cache: boolean, sourceProjection: boolean, artifacts: [{url, sha256}]}, unsupported (up to 16 short capability identifiers), and basis ("assigned-executor" or "read-only-turn"). ${CAPABILITY_EXECUTOR_INSTRUCTIONS} Any non-null identity must exactly match the selected command's frozen identity; never invent or substitute one. Artifact URLs and SHA-256 must match the canonical HTTPS declaration contract; at most 32 artifacts per report. Do not request projection paths, credentials, or broader authority. Each environment blocker has command, source ("agent-sandbox" or "runner"), evidence (1–8 concise single-line strings), and basis. Report missing runner selection or authority as needs, not as permission to grant them. The runner preserves every role's reports, evaluates the frozen declarations and actual availability, and pauses before writable work when unsatisfied. An agent-sandbox limitation is resolved only for that exact delegated command when runner inspection succeeds; a limitation of another command remains blocking. Do not execute required checks during discovery. Set both arrays to [] for every non-READY outcome.
For READY, provide summary, requiredChecks, and validationInfrastructure; set capacityField, reason, question, and whyBlocked to "", capacityLimit to 0, and options and evidence to [].
For CAPACITY_EXHAUSTED, set summary, reason, question, and whyBlocked to "", requiredChecks, validationInfrastructure, options, and evidence to [], and provide capacityField and capacityLimit as described above.
For PRODUCT_DECISION_REQUIRED, set summary, capacityField, and reason to "", capacityLimit to 0, and requiredChecks and validationInfrastructure to []; use the product-decision fields.`;

const PLAIN_TEXT_INSTRUCTIONS = `Plain text is single-line text that is nonblank after trimming, at most 4000 UTF-16 code units, and free of control characters U+0000–U+001F and U+007F–U+009F and of U+2028/U+2029.`;

export const BOOTSTRAP_RECONCILIATION_INSTRUCTIONS = `Reconcile the independent Worker and Reviewer bootstrap summaries using the task, existing changes, repository, clarifications, and evidence.
Do not force agreement or modify the repository. Keep every resolved summary staging-independent. Staging, staged handoff, and index-relative checks belong only to HANDOFF; alternate-index workarounds and commit preparation are prohibited. Established checks are input only to the dedicated FINALIZE gate.
The runner derives the final required-check and validation-infrastructure inventories from the independently accepted role evidence. Do not propose, select, or repeat commands or repository paths. Every accepted role capability requirement and environment blocker is retained independently of this summary; reconciliation or arbitration cannot omit them or replace frozen authority.
${EXTERNAL_ACCEPTANCE_SUMMARY_INSTRUCTIONS}
${PLAIN_TEXT_INSTRUCTIONS}
For RESOLVED, provide summary; set disagreement, reason, question, and whyBlocked to "", and options and evidence to [].
For DISAGREEMENT, provide disagreement as a plain-text description of the material disagreement, and evidence; set summary, reason, question, and whyBlocked to "", and options to [].
For PRODUCT_DECISION_REQUIRED, set summary, disagreement, and reason to ""; use the product-decision fields.`;

export const BOOTSTRAP_ARBITRATION_INSTRUCTIONS = `Resolve the bootstrap disagreement from the task, existing changes, repository, clarifications, and evidence, choosing the minimal valid direction using the provided schema.

Do not modify the repository or rewrite requirements. Always provide rationale.
Choose USE_WORKER or USE_REVIEWER only when that summary is correct, and SYNTHESIZE when the evidence supports a combined summary.
Keep the selected or synthesized summary staging-independent. Staging, staged handoff, and index-relative checks belong only to HANDOFF; alternate-index workarounds and commit preparation are prohibited. Established checks are input only to the dedicated FINALIZE gate.
The runner derives the final required-check and validation-infrastructure inventories from the independently accepted role evidence. Do not propose, select, or repeat commands or repository paths. Every accepted role capability requirement and environment blocker is retained independently of this summary; reconciliation or arbitration cannot omit them or replace frozen authority.
${EXTERNAL_ACCEPTANCE_SUMMARY_INSTRUCTIONS}
For USE_WORKER, USE_REVIEWER, or SYNTHESIZE, provide summary; set reason, question, and whyBlocked to "", and options and evidence to [].
For PRODUCT_DECISION_REQUIRED, set summary and reason to ""; use the product-decision fields.`;

export const BOOTSTRAP_CORRECTION_INSTRUCTIONS = `Your previous structured bootstrap result was rejected by deterministic validation. Make one read-only correction and return a complete replacement result using the same schema.
Correct only the identified contract violation using current repository evidence. Do not execute the rejected command, run staging-dependent validation, repeat or quote the rejected result, ask an ordinary clarification question, or modify the repository. Preserve the exceptional PRODUCT_DECISION_REQUIRED outcome and its required product-decision fields when its existing criteria are met. Preserve the CAPACITY_EXHAUSTED outcome and its capacity fields on the same basis. A repeated invalid result fails closed.`;

export const FINALIZATION_RECOVERY_INSTRUCTIONS = `Terminal confirmation rejected the previous finalization evidence. Run the complete project finalization procedure again and return fresh evidence under the unchanged full contract.
Use only the bounded accepted findings below as correction feedback. They never authorize omitting, substituting, removing, or weakening an established check or infrastructure entry. Reinspect the repository and both inventories; do not reuse the rejected PASS or infer its native output. Apply only project-required formatting or generation, preserving ordinary finalization permissions. Content concerns have their own repair route; this turn is not discretionary code fixing.`;

export const FINALIZATION_RECOVERY_REFERENCE_INSTRUCTIONS = `Terminal confirmation rejected earlier finalization evidence; this correction replaces the result of the requested replacement finalization. Use the bounded accepted findings below only as read-only reference for this correction. They never authorize omitting, substituting, removing, or weakening an established check or infrastructure entry, and they do not authorize rerunning the project finalization procedure, formatting, or generation in this turn.`;

const PREFINALIZATION_VALIDATION_INSTRUCTIONS = `The established required-check inventory is input only to the dedicated FINALIZE gate. Do not execute or attest it in this turn.
Selected runner-trusted commands must never execute inside an agent turn. Their agent-sandbox limitations must not cause BLOCKED or prevent applicable content repairs and semantic review; the runner executes their persisted exact vectors during FINALIZE.
${VALIDATION_WORK_OWNERSHIP_INSTRUCTIONS} ${VALIDATION_POLICY_RESULT_INSTRUCTIONS} Do not run reserved work in this turn or claim that it ran. Report development work only as development evidence, never as reserved-check coverage, and leave reserved checks pending with their owner and timing. The reservations above and selected commands' capabilities are unchanged.`;

export const POLISH_COMPLETED_RULES = `${PLAIN_TEXT_INSTRUCTIONS}
For COMPLETED, provide summary as nonblank concise Markdown of at most 20000 UTF-16 code units; ordinary Markdown newlines are allowed, but NUL, U+2028 and U+2029 are not. Set reason, question, and whyBlocked to "", and options and evidence to []; put completion detail only in summary.`;

export const POLISH_INSTRUCTIONS = `Polish the existing local repository changes into a correct, idiomatic, minimal result that satisfies the task and follows the target project's conventions.

You may modify safe workspace content when correctness requires it. Do not stage or unstage changes or alter the Git index or other Git metadata. Do not create a commit, change HEAD or refs, alter remotes or Git identity, or perform a remote write. The runner alone stages the finalized and reviewed content during handoff. Preserve unrelated work. Before returning, perform a concise self-review.
${PREFINALIZATION_VALIDATION_INSTRUCTIONS}
Do not perform generic commit preparation.
${POLISH_COMPLETED_RULES}
For BLOCKED, use only for external environment constraints affecting work not delegated to a selected runner-trusted command. Set summary, question, and whyBlocked to "", and options to []; provide a plain-text reason and 1–32 plain-text evidence entries.
For VALIDATION_POLICY_BLOCKED, reason and each of the exactly three ordered evidence entries are plain text.
For PRODUCT_DECISION_REQUIRED, set summary and reason to ""; use the product-decision fields: question and whyBlocked are plain text, evidence has 1–32 plain-text entries, and options has at most 16 plain-text entries.
Do not weaken sandboxing or grant network or host temporary-directory access to make validation pass.`;

const TRUSTED_TIMING_INSTRUCTIONS = `Runner-trusted elapsed evidence measures the admitted attempt including preparation, retirement, cleanup and safety checks, not child runtime alone. Use only the persisted Runner measurement; unavailable legacy/controller timing stays unknown. Never measure a reserved command yourself, invent historical timing or rerun solely for missing telemetry.`;

const FINALIZATION_EVIDENCE_INSTRUCTIONS = `Runner owns persisted finalization properties fingerprint, validationInfrastructureFingerprint, trustedCommandFingerprint, trustedConfigurationFingerprint and validationChanged, and per-check executor, commandIdentity, exitCode, signal and timedOut. These are not additional role output fields: return only the supplied closed schema; Worker checks contain only checkId, command, status and evidence.
The supplied finalizationGuidance identifies the fingerprint domain. When selection is "file" and its skillPath is included in validationInfrastructure, validationInfrastructureFingerprint is SHA256(JSON.stringify({infrastructure, finalizationFile})): infrastructure is the existing infrastructure digest with that selected label excluded, and finalizationFile is the verified identity-bound selected-file fingerprint. A raw digest over all inventory paths is a different domain; that difference alone is not evidence of drift. Legacy "skill" and fallback decisions retain their existing fingerprint algorithms. Do not recompute or replace Runner bindings.
Review content, complete ordered checks and direct evidence, task-authorized inventory changes, and exact content, infrastructure, selected-guidance, command and configuration bindings independently. Reject actual mismatches and insufficient evidence; Runner ownership is not semantic approval. Never rerun reserved checks or manage Runner CLI or admission to review or repair evidence.`;

const FINALIZATION_CONTRACT_INSTRUCTIONS = `${TRUSTED_TIMING_INSTRUCTIONS}
${FINALIZATION_EVIDENCE_INSTRUCTIONS}
${VALIDATION_INFRASTRUCTURE_INSTRUCTIONS}
Keep the finalization inventory staging-independent. When project finalization guidance includes staging or generic commit preparation, defer staging, staged/index-relative inspection, and staged handoff to the runner-owned HANDOFF; omit alternate-index workarounds and commit preparation because polishing prohibits them. Do not run git add or inspect the staged diff in this turn. Express each applicable content check against HEAD or explicit trees. This phase-owned deferral is neither a validation blocker nor a skipped required check and must not prevent PASS. After candidate convergence and the fingerprint-bound finalization and terminal-confirmation gate pass, HANDOFF alone stages and performs fixed runner-owned staged-handoff hygiene; it never creates a commit.
Post-completion acceptance that the task or clarifications explicitly assign to the supervising operator or another owner is not part of this inventory: do not add or run it. PASS covers only the pipeline-owned inventory; list that acceptance in the summary as pending external work with its owner and timing, never as run or passed. This never permits removing or weakening an established check.
Use PASS only after every agent-executed required check succeeds without being skipped, excluded, substituted, replaced, or weakened. Return the complete requiredChecks and validationInfrastructure actually used, and exactly one ordered checks entry for every required check with bounded direct evidence. Return NOT_RUN only for a command explicitly listed as runner-trusted in the turn context; the runner executes that persisted vector before it accepts the gate. Do not use any other host-reported or user-attested results.
Match checkId and command exactly to requiredChecks at the same position, including each reserved NOT_RUN entry. For NOT_RUN, state in plain text that execution is reserved for Runner. If frozen guidance requests the reservation's identity, the exact ordered entry and the selected alias in its evidence identify it. The frozen selection and Runner receipt supply the authoritative digest; do not copy it into reservation prose.`;

const FINALIZATION_STATUS_INSTRUCTIONS = `Do not weaken sandboxing or grant network or host temporary-directory access to make validation pass.
For PASS, provide summary; set issues, options, and evidence to []; set reason, question, and whyBlocked to "".
For FAIL, provide summary and one or more issues with unique stable F-prefixed numeric IDs, each with command, problem, and evidence; set options and evidence to []; set reason, question, and whyBlocked to "".
For SKILL_MISSING or SKILL_INVALID, provide the attempted selected guidance label in skillPath and reason; set summary, question, and whyBlocked to "", and issues, requiredChecks, validationInfrastructure, checks, and options to []; evidence may be [].
For BLOCKED, use only when required validation cannot run because of sandbox, IPC, loopback, process-isolation, missing-service, permission, or comparable external constraints. Use the selected skillPath or "" when no skill is selected; preserve the complete inventory, report every check as PASS, BLOCKED, or NOT_RUN, set summary, question, and whyBlocked to "", and issues and options to []; provide reason and evidence.
For PRODUCT_DECISION_REQUIRED, set skillPath, summary, and reason to "", and issues, requiredChecks, validationInfrastructure, and checks to []; use the product-decision fields.`;

export const FINALIZATION_INSTRUCTIONS = `${VALIDATION_POLICY_RESULT_INSTRUCTIONS}
Run the complete project finalization procedure in this dedicated turn, including project-required formatting or generated output and staging-independent content review. Do not perform unrelated fixes, stage or unstage changes, alter the Git index or other Git metadata, or create a commit.
${PROCEDURE_ORDER_INSTRUCTIONS}
${FINALIZATION_CONTRACT_INSTRUCTIONS}
Changes to package scripts, test discovery, test runners, validation configuration, the check inventory, or its infrastructure paths are allowed only when the task requires them; never make them merely to evade an environmental blocker.
${FINALIZATION_STATUS_INSTRUCTIONS}`;

export const FINALIZATION_CORRECTION_INSTRUCTIONS = `${VALIDATION_POLICY_RESULT_INSTRUCTIONS}
Your previous structured finalization result was rejected by deterministic validation. Make one read-only correction and return a complete replacement result using the same finalization schema.
Correct only the identified contract violation using current repository evidence. This turn does not run the project finalization procedure, formatting, generation, full builds, or test passes whose effects fall outside this read-only request; the frozen guidance and the established checks are reference only. Read safe, current direct evidence, and Re-execute only corrected staging-independent checks whose effects stay inside this read-only request; no other operation is permitted. Do not execute the rejected command, run staging-dependent validation, repeat or quote the rejected result, ask an ordinary clarification question, or modify repository content, staging, history, refs, remotes, or Git identity. Preserve the exceptional PRODUCT_DECISION_REQUIRED outcome and its required product-decision fields when its existing criteria are met. A repeated invalid result fails closed.
Decide in this order. First, for every agent-owned required check, collect safe, current direct evidence available without executing anything, then determine which checks still need execution. If a check that still needs execution cannot run through a permitted read-only operation, do not attempt other optional checks and return BLOCKED: keep PASS with its evidence for each check already evidenced as passing; report that check BLOCKED with truthful evidence naming this turn's read-only access, which is the permission constraint of the BLOCKED rule; report each other unresolved agent-owned check BLOCKED with evidence that it was deferred because of that blocker; and keep every Runner-trusted NOT_RUN placeholder. Otherwise, rerun only the corrected read-only checks needed to complete the evidence. If that execution reveals an environment or permission blocker and no check failed, return BLOCKED with the same entry handling, but give the blocked check's evidence the observed environment or permission failure as its actual cause instead of read-only access. If an agent-owned check genuinely fails and none is blocked, return FAIL with PASS and FAIL agent-owned entries and every reserved NOT_RUN entry unchanged. Otherwise, return PASS only when every agent-owned check has direct evidence of passing and every reserved entry stays NOT_RUN, applying the sequencing-evidence rule below to any order proof. Never return PASS without direct evidence, and never relabel a FAIL or BLOCKED entry to fit a status: an actual mix of FAIL and BLOCKED entries has no valid status, and deterministic validation rejects it and fails closed.
${INVENTORY_ORDER_INSTRUCTIONS}
Each established check keeps its executor and checkpoint as reference only: agent-owned checks belong to the writable FINALIZE turn, and reserved checks stay NOT_RUN for Runner. This correction runs neither kind beyond the permitted read-only operations.
${PHYSICAL_ORDER_INSTRUCTIONS}
For an explicit execution sequence, this correction covers only its Worker-owned part: substantiate through permitted direct evidence only the relative order of the agent-owned checks this turn reports. Reserved checks stay NOT_RUN; Runner receipts and terminal confirmation establish their order after Worker returns. Never claim an order the evidence does not show. When every agent-owned check this turn reports passed, reserved entries stay NOT_RUN, and only proof of procedure order is missing, return PASS, record the unproven order in summary or in the relevant per-check evidence, and keep the top-level evidence array [] as the PASS rule requires; terminal confirmation receives them and applies the existing evidence-rejection and semantic-retry route. Missing order proof alone never makes a check BLOCKED; a proven incompatibility with ownership or checkpoints keeps its existing blocking outcome.
${FINALIZATION_CONTRACT_INSTRUCTIONS}
${FINALIZATION_STATUS_INSTRUCTIONS}`;

const FINALIZATION_REFERENCE_INSTRUCTIONS = `Read the exact selected entry and its mandatory repository references under existing read authority. Include the selected entry and references controlling validation commands or gate behavior in validationInfrastructure; classify other documents by their actual responsibility. Selection grants no parent-directory or external sibling access, recursive retrieval, substitution, or late fallback.`;

export function finalizationBootstrapInstructions({ selection, skillPath }) {
  if (selection === "fallback") {
    return "No finalization skill guidance is selected. Derive the complete finalization gate from repository instructions and project-defined checks; do not skip validation.";
  }
  return `The frozen finalization skill or Markdown procedure is ${skillPath}. ${FINALIZATION_REFERENCE_INSTRUCTIONS}`;
}

function finalizationSkillPathInstructions(skillPath) {
  if (skillPath === null) {
    return `For PASS, FAIL, or BLOCKED, set skillPath to "". Do not use SKILL_MISSING or SKILL_INVALID when no skill is selected.`;
  }
  return `This frozen skill must remain present in validationInfrastructure. If it is missing or invalid, report SKILL_MISSING or SKILL_INVALID; repairing guidance requires a new run.
For PASS, FAIL, SKILL_MISSING, SKILL_INVALID, or BLOCKED, set skillPath to ${JSON.stringify(skillPath)}.`;
}

export function finalizationGuidanceInstructions({ skillPath }) {
  if (skillPath === null) {
    return `No finalization skill guidance is available for this turn. Derive and run the complete gate from repository instructions and project-defined checks; inspect relevant scripts and established validation commands instead of skipping validation.
${finalizationSkillPathInstructions(skillPath)}`;
  }
  return `The frozen finalization skill or Markdown procedure is ${skillPath}. Validate that exact confined Markdown file before following it; do not substitute another path or fall back to different guidance.
${FINALIZATION_REFERENCE_INSTRUCTIONS}
${finalizationSkillPathInstructions(skillPath)}`;
}

export function finalizationCorrectionGuidanceInstructions({ skillPath }) {
  if (skillPath === null) {
    return `No finalization skill guidance is available for this turn. Use repository instructions and project-defined checks only as reference for the established inventory, ownership and explicit sequencing requirements; this correction runs no complete gate.
${finalizationSkillPathInstructions(skillPath)}`;
  }
  return `The frozen finalization skill or Markdown procedure is ${skillPath}. Read that exact confined Markdown file as reference for this correction without executing its procedure; do not substitute another path or fall back to different guidance.
${FINALIZATION_REFERENCE_INSTRUCTIONS}
${finalizationSkillPathInstructions(skillPath)}`;
}

export const CANDIDATE_REVIEW_INSTRUCTIONS = `In combined mode, independently review the complete candidate even after Worker clean confirmation; primary approval does not replace this gate.
Review the complete current change set independently against the task, resolved context, architecture, tests, edge cases, minimality, and project conventions.

Do not modify the repository. Review the complete result as a semantic candidate. Do not run the project finalization procedure, attest finalization evidence, or perform generic handoff preparation; those remain owned by FINALIZE, CONFIRM, and HANDOFF.
${VALIDATION_WORK_REVIEW_INSTRUCTIONS}
Reuse an existing R-prefixed ID for an unchanged finding. Report every actionable blocker, but do not report preferences or already-resolved issues.
For APPROVED, set findings, options, and evidence to []; set question and whyBlocked to "".
For FINDINGS, provide one or more findings with stable IDs, repository-relative file, problem, reason, and suggestedAction; set question and whyBlocked to "", and options and evidence to [].
For PRODUCT_DECISION_REQUIRED, set findings to []; use the product-decision fields.`;

const TERMINAL_EVIDENCE_INSTRUCTIONS = `${TRUSTED_TIMING_INSTRUCTIONS}
${FINALIZATION_EVIDENCE_INSTRUCTIONS}
For each applicable required check, match its persisted result by exact check ID, command and position. For a command in the frozen Runner-trusted selection, verify executor: "runner" and that the typed commandIdentity equals the selected identity for that exact command. Missing, mismatched or unavailable receipts cannot satisfy the gate, even if historical prose names the expected identity. Preserve historical reports and actual policy disclosures. A typo confined to reservation prose does not invalidate a matching typed receipt.
Read the actual selected finalization guidance and its mandatory references under existing read authority, or applicable repository guidance when none is selected. Assess the resulting complete procedure, including added checks and their positions, against that guidance. Reject ordering violations; passing checks alone do not establish procedural compliance. ${PROCEDURE_ORDER_INSTRUCTIONS}
Verify the exact required-check evidence and reject omissions, skips, substitutions, weakening, fingerprint mismatch, or validation-infrastructure changes that the task does not authorize.
${EXTERNAL_ACCEPTANCE_CONFIRMATION_INSTRUCTIONS}
Return finalizationFindingIds as the unique subset of finding IDs concerning only finalization evidence and requiring no repository edit. It must be empty unless validationChange is REJECTED. Split mixed evidence and content concerns into separate findings; content findings must never appear in this subset. Pure evidence rejection reruns the complete finalization procedure; content findings follow ordinary repair.
Use validationChange UNCHANGED when no inventory or infrastructure change occurred and validation evidence is sufficient, ACCEPTED with validationEvidence when an authorized change remains complete, or REJECTED with validationEvidence and a finding when evidence is insufficient or a change is evasive or unauthorized. Evidence rejection is valid even when inventories are unchanged.
Never make an evidence-only rejection solely for missing timing telemetry or for relative order between Runner-attributed entries that the serial guarantee already establishes. When persisted evidence is insufficient to show that a mandatory explicit sequencing requirement was met, but does not prove it violated, the requirement stays binding: never approve it; reject with an evidence-only finding naming the requirement, whose existing bounded recovery ends in the finalization_evidence_rejected pause for the run owner. Proven execution that violated such a requirement with no permitted corrective disposition keeps the ordinary-finding route to VALIDATION_POLICY_BLOCKED, never an evidence-only rejection. Never invent proof, a phase or a product decision.`;

export const REVIEW_INSTRUCTIONS = `Confirm the finalized change set is correct, idiomatic, minimal, consistent with the project's conventions, and ready for runner-owned handoff.

Do not modify the repository. This is the distinct terminal confirmation over finalized content and evidence, not candidate review or generic handoff preparation. Reuse an existing R-prefixed ID for an unchanged finding. Report every actionable blocker, but do not report preferences or already-resolved issues.
${TERMINAL_EVIDENCE_INSTRUCTIONS}
For APPROVED, set finalizationFindingIds to []; set findings, options, and evidence to []; set question and whyBlocked to "".
For FINDINGS, provide one or more findings with stable IDs, repository-relative file, problem, reason, and suggestedAction; set question and whyBlocked to "", and options and evidence to [].
For PRODUCT_DECISION_REQUIRED, set findings, finalizationFindingIds, and validationEvidence to [], and validationChange to UNCHANGED; use the product-decision fields.`;

export const CHECK_AND_FIX_INSTRUCTIONS = `Review the changes and verify that they are correct, idiomatic, minimal, and consistent with the project's conventions. If you find any problems, fix them idiomatically and minimally, following the project's conventions.

Review the complete current result as a semantic candidate. Do not run the project finalization procedure, attest finalization evidence, or perform generic handoff preparation; those remain owned by FINALIZE, CONFIRM, and HANDOFF. Do not stage, unstage, or commit.
When candidate-confirmation findings are supplied, resolve them before reporting UNCHANGED; use UNCHANGED only when no supplied candidate-confirmation finding remains.
${PREFINALIZATION_VALIDATION_INSTRUCTIONS}
For CHANGED, use only when you changed repository content; provide summary and set reason, question, and whyBlocked to "", and options and evidence to [].
For UNCHANGED, use only when no actionable problem remains and you changed no repository content; provide summary and set reason, question, and whyBlocked to "", and options and evidence to [].
For BLOCKED, use only for external environment constraints affecting work not delegated to a selected runner-trusted command. Set summary, question, and whyBlocked to "", and options to []; provide reason and evidence.
For PRODUCT_DECISION_REQUIRED, set summary and reason to ""; use the product-decision fields.
Do not weaken sandboxing or grant network or host temporary-directory access to make validation pass.
${PRODUCT_DECISION_INSTRUCTIONS}`;

export const CANDIDATE_CLEAN_CONFIRM_INSTRUCTIONS = `This confirms primary convergence in lazy or combined mode. In combined mode, independent review still follows; self-findings go directly to Worker fixing without dispute, override, or arbitration.
Review the candidate changes and verify that they are correct, idiomatic, minimal, and consistent with the project's conventions.

Do not modify the repository. Return CLEAN only when no actionable problem remains; otherwise return concrete findings without editing the content.
Do not run the project finalization procedure, attest finalization, validate terminal evidence, or perform generic handoff preparation; those remain owned by FINALIZE, CONFIRM, and HANDOFF.
${VALIDATION_WORK_REVIEW_INSTRUCTIONS}
For CLEAN, set question and whyBlocked to "", and findings, options, and evidence to [].
For FINDINGS, provide one or more findings with unique stable R-prefixed numeric IDs, a repository-relative file, and populated problem, reason, and suggestedAction fields; set question and whyBlocked to "", and options and evidence to [].
For PRODUCT_DECISION_REQUIRED, set findings to []; use the product-decision fields.
${PRODUCT_DECISION_INSTRUCTIONS}`;

export const CLEAN_CONFIRM_INSTRUCTIONS = `Confirm the finalized changes are correct, idiomatic, minimal, and consistent with the project's conventions, and ready for runner-owned handoff.

Do not modify the repository. This is the distinct terminal confirmation over finalized content and evidence. Return CLEAN only when no actionable problem remains; otherwise return concrete findings without editing the content.
${TERMINAL_EVIDENCE_INSTRUCTIONS}
For CLEAN, set finalizationFindingIds to []; set question and whyBlocked to "", and findings, options, and evidence to [].
For FINDINGS, provide one or more findings with unique stable R-prefixed numeric IDs, a repository-relative file, and populated problem, reason, and suggestedAction fields; set question and whyBlocked to "", and options and evidence to [].
For PRODUCT_DECISION_REQUIRED, set findings, finalizationFindingIds, and validationEvidence to [], and validationChange to UNCHANGED; use the product-decision fields.
${PRODUCT_DECISION_INSTRUCTIONS}`;

export const LAZY_CHECKPOINT_CORRECTION_INSTRUCTIONS = `Your previous structured primary checkpoint result was rejected by provider or deterministic validation. Return one complete replacement result using the same checkpoint schema.
Correct every identified field-and-constraint violation from current repository evidence and the complete durable checkpoint context. Do not quote or retain the rejected result, disclose provider diagnostics, ask an ordinary clarification question, or provide finalization, confirmation, review, approval, staging, or handoff evidence early. A CHECK_AND_FIX correction remains workspace-writable but must not change the index; report actual safe content mutation exactly. A CLEAN_CONFIRM correction remains repository-read-only. Preserve the original checkpoint semantics exactly. A repeated invalid result pauses the pipeline.`;

export const REVIEW_CORRECTION_INSTRUCTIONS = `Your previous structured candidate-review result was rejected by deterministic validation. Make the pending read-only correction and return a complete replacement result using the same candidate-review schema.
Correct every identified field-and-constraint violation from current repository evidence and the candidate-review context. Do not repeat or quote the rejected result, findings, provider output, prompt, or transcript; do not ask an ordinary clarification question or modify repository content, staging, history, refs, remotes, or Git identity. Preserve APPROVED, FINDINGS, and PRODUCT_DECISION_REQUIRED semantics exactly. A still-invalid replacement pauses for an explicit retry and never accepts the candidate.`;

export const CONFIRMATION_CORRECTION_INSTRUCTIONS = `Your previous structured terminal-confirmation result was rejected by deterministic validation. Make the pending read-only correction and return a complete replacement result using the same confirmation schema.
Correct every identified field-and-constraint violation from current repository and finalized evidence. Do not repeat or quote the rejected result, findings, commands, paths, provider output, prompt, or transcript; do not ask an ordinary clarification question or modify repository content, staging, history, refs, remotes, or Git identity. Preserve clean or approved, findings, validation-change, and PRODUCT_DECISION_REQUIRED semantics exactly as required by the unchanged confirmation contract. A still-invalid replacement pauses for an explicit retry and never confirms the work.`;

export const FINDING_RESOLUTION_INSTRUCTIONS = `Resolve every current blocker in one batch. Fix each valid blocker idiomatically and minimally. Dispute an incorrect Reviewer finding only with concise evidence. Modify safe workspace content only; do not stage or unstage changes or alter the Git index. The runner owns final staging after finalization and review.

Do not run the project finalization procedure, perform generic commit preparation, or create a commit. Those actions remain owned by FINALIZE or HANDOFF as applicable. Finalization failures must be fixed and cannot be disputed. A finding already upheld by the Arbiter must be fixed.
${PREFINALIZATION_VALIDATION_INSTRUCTIONS}
For RESOLVED, return exactly one decision per blocker; every decision requires reason as nonempty single-line plain text without control characters or line or paragraph separators, at most 4000 UTF-16 code units; DISPUTE requires evidence, while FIX evidence may be []. Set top-level reason, question, and whyBlocked to "", and options and evidence to [].
For BLOCKED, use only for external environment constraints affecting work not delegated to a selected runner-trusted command. Set decisions and options to []; provide reason and evidence; set question and whyBlocked to "".
For PRODUCT_DECISION_REQUIRED, set decisions to [] and reason to ""; use the product-decision fields.
Do not weaken sandboxing or grant network or host temporary-directory access to make validation pass.`;

export const RESOLUTION_CORRECTION_INSTRUCTIONS = `Finding-resolution report restatement: the structured report of the finding-resolution turn above was rejected or lost after the runner reconciled its repository effects. ${VALIDATION_POLICY_RESULT_INSTRUCTIONS}
This turn is repository-read-only and replaces only that report. It overrides any instruction above to modify content: do not edit files, change the index or Git state, run validation, tests, or the finalization procedure, or repair anything.
Restate the original turn from current repository content and the runner facts above. Preserve its factual claims and any uncertainty. For RESOLVED, return only FIX or DISPUTE dispositions supported by the original work, including authorized containment without a content edit. For this recovery turn only, return UNFINISHED when inspection establishes an observable still-required repair permitted by frozen authority: set decisions, options to [], question and whyBlocked to "", and provide bounded reason and nonempty current-blocker evidence. This establishes current repair need, never historical completion, dispositions, containment or validation credit. Runner pauses for explicit authorization of a new repair; no write or replenished allowance is granted here. Preserve a supported VALIDATION_POLICY_BLOCKED or genuinely required product decision under its unchanged contract; never invent a disposition or acceptance to advance. Return BLOCKED with bounded reason and evidence for an external environment constraint or missing provenance that prevents safe continuation; do not offer an identical retry without a valid next step. Satisfy every listed field-and-constraint diagnostic; do not quote a rejected report.`;

export const POLISH_RESTATEMENT_INSTRUCTIONS = `Completion-report restatement: the runner rejected the structured COMPLETED report of the initial polishing turn after its work was verified and retained. The operator authorized exactly one restatement of that report.
This turn is repository-read-only and replaces only the report. Restate the completion report for the current verified candidate only, from current repository content and the runner facts below. Do not edit files, stage or unstage changes, change the index or Git state, run validation, tests or the finalization procedure, or repair anything.
Return COMPLETED with a summary that satisfies the field-and-constraint diagnostic below; do not quote the rejected report. Any status other than COMPLETED ends the run.
${POLISH_COMPLETED_RULES}`;

export const DISPUTE_RECONSIDERATION_INSTRUCTIONS = `Reconsider each disputed finding from the current repository evidence and the Worker's evidence.

Do not modify the repository. Withdraw findings whose ongoing blocker is resolved or unsupported; uphold remaining actionable blockers. Return exactly one decision for every dispute with reason and optional evidence.
${VALIDATION_WORK_ADJUDICATION_INSTRUCTIONS}
For RESOLVED, set question and whyBlocked to "", and options and evidence to [].
For PRODUCT_DECISION_REQUIRED, set decisions to []; use the product-decision fields.`;

export const FINDING_ARBITRATION_INSTRUCTIONS = `Resolve the disputed finding from the task, repository, current changes, and recorded evidence.

Do not modify the repository. Choose WORKER_CORRECT when the finding should be withdrawn, REVIEWER_CORRECT when it must be fixed, or REQUIREMENT_AMBIGUOUS only for a genuinely blocking unresolved product requirement. Always provide rationale.
${VALIDATION_WORK_ADJUDICATION_INSTRUCTIONS}`;

export const STAGNATION_INSTRUCTIONS = `Resolve a stalled polishing correction loop from the current blockers and compact correction history.

Do not modify the repository. This result cannot approve the changes or satisfy review. Choose CONTINUE_FIXES, REWORK_IMPLEMENTATION, or RECONSIDER_FINDINGS. Name only current Reviewer finding IDs for RECONSIDER_FINDINGS. Use PRODUCT_DECISION_REQUIRED only for a genuinely blocking unresolved product requirement. Always provide rationale as nonempty single-line plain text without control characters or line or paragraph separators, at most 4000 UTF-16 code units.
${HISTORICAL_VALIDATION_INSTRUCTIONS}`;
