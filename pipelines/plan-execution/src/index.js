import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";

import {
  completedStepCount,
  planKindPolicy,
  PLAN_KIND_SETTING,
  resolveExecutionWorkspace,
} from "./step-policy.js";
import {
  assertCatalogImplementationTransition,
  assertRestatementCatalogPause,
  assertRestatementScopeContinuity,
  matchesWritableAvailabilityRetirement,
  matchesWritableCatalogReservation,
  prepareWritableResultRecovery,
  retainedScratchRestatement,
  upgradeLegacyWritableResult,
  writableLossCheckpoint,
  writableResultDiagnostic,
} from "./writable-result.js";
import { assertCustomOutputPreparation } from "./custom-results.js";
import {
  COMMIT_SIZE_DEFAULTS,
  commitSizeThreshold,
  createCommitSizeAssessment,
} from "./commit-size-assessment.js";
import { assertExecutionRun as validateRun } from "./bootstrap-progress.js";
import {
  CAPABILITY_PAUSE_EXPLANATION,
  isCapabilityPause,
} from "./capability-requirements.js";
import {
  deriveValidationSchedule,
  scheduledChecks,
} from "./validation-schedule.js";

import { prepareImplementationRecovery } from "./implementation-evidence.js";
import {
  createEffectivePlanRevisions,
  EFFECTIVE_PLAN_REPAIR_EXHAUSTED,
  effectivePlanRepairGrant,
  effectivePlanRepairPauseValid,
  isEffectivePlanRepairPause,
} from "./effective-plan.js";
import { projectPlanProgress, renderPlanProgress } from "./plan-progress.js";
import {
  bindLegacyFindingOverrides,
  certifyLegacyFindingOverrides,
  migrateLegacyFindingReviews,
} from "./legacy-finding-overrides.js";
import {
  findingHistoryScope,
  findingOverrideApplies,
  historicalFindingDecisionsMatch,
  isScopedFindingOverride,
} from "./replacement-findings.js";
import { preservesProductDecisionLineage } from "./replacement-inputs.js";
import {
  clearedCandidateAndTerminalGate,
  finalizationGatePassed,
} from "./gate-evidence.js";
import {
  assertReadOnlyGateCatalogPause,
  assertValidationMigrationCatalogPause,
  assertWritableGateCatalogPause,
  candidateCheckpoint,
  candidateReviewCheckpoint,
  executionPolicy,
  combinedReview,
  isValidationMigrationArbiterCheckpoint,
  matchesGateCatalogReservation,
  matchesNarrativeCatalogAttempt,
  matchesValidationMigrationCatalogReservation,
  roleProducingPhase,
} from "./mode-policy.js";
import {
  assertCatalogCommitTransition,
  classifyStopCheckpoint,
  isCatalogCommitRejection,
  isNonRetryableCommitRejection,
  matchesCommitCatalogReservation,
  resolveStopBoundary,
} from "./commit-checkpoint.js";
import {
  canRecoverLegacyConfirmation,
  prepareLegacyConfirmationRecovery,
} from "./legacy-confirmation-recovery.js";
import {
  createPlanExecutionState,
  MAX_CLARIFICATION_ROUNDS,
  PlanExecutionWorkflowError,
  runPlanExecution,
  WORKFLOW_STATES,
} from "./workflow.js";
import {
  BOOTSTRAP_FAILURE_CONTRACTS,
  CLARIFICATION_CHECKS,
  DEFAULT_FINALIZATION_POLICY,
  EMPTY_TRUSTED_VALIDATION,
  MAX_ITEMS,
  MAX_SEMANTIC_FINALIZATION_RETRIES,
  INVENTORY_CHANGE_REQUESTED,
  PAUSE_RESUME_STATES,
  PLAN_EXECUTION_STATE_VERSION,
  appendCheckpointFingerprint,
  assertFindingHistory,
  createFinalizationRecovery,
  commitLaunchConstraint,
  commitModelSelectionConstraint,
  commitReadinessConstraint,
  finalizationFeedbackFindings,
  findingOverrideTarget,
  isFinalizationPolicy,
  assertInventoryChangeCheckpoint,
  assertReviewControlRefusal,
  isInventoryChangeBlocker,
  isOutputDiagnostic,
  matchesRefinementOutputCheckpoint,
  needsCapabilityRediscovery,
  normalizePersistedCandidateReview,
  normalizePersistedReview,
  resolveActiveRoles,
  sha256,
  snapshotChangeEvidence,
  stagnationOutputPauseValid,
  workflowError,
} from "./workflow-contract.js";
import { STAGNATION_TEXT_CONTRACT } from "./prompts.js";
import {
  assertInitialInventoryChange,
  assertInventoryChangeTransition,
  certifiedProviderEpisodes,
  certifiedSettlement,
  inventoryChangeResponseBinding,
} from "./inventory-change.js";

export {
  BOOTSTRAP_ARBITRATION_INSTRUCTIONS,
  BOOTSTRAP_CORRECTION_INSTRUCTIONS,
  BOOTSTRAP_RECONCILIATION_INSTRUCTIONS,
  CHECK_AND_FIX_INSTRUCTIONS,
  CANDIDATE_CLEAN_CONFIRM_INSTRUCTIONS,
  CANDIDATE_REVIEW_INSTRUCTIONS,
  CLARIFICATION_INSTRUCTIONS,
  CLEAN_CONFIRM_INSTRUCTIONS,
  COMMIT_INSTRUCTIONS,
  CONFIRMATION_CORRECTION_INSTRUCTIONS,
  DISPUTE_RECONSIDERATION_INSTRUCTIONS,
  FINALIZATION_CORRECTION_INSTRUCTIONS,
  FINALIZATION_INSTRUCTIONS,
  finalizationBootstrapInstructions,
  finalizationGuidanceInstructions,
  FINDING_ARBITRATION_INSTRUCTIONS,
  FINDING_RESOLUTION_INSTRUCTIONS,
  IMPLEMENTATION_INSTRUCTIONS,
  LAZY_CHECKPOINT_CORRECTION_INSTRUCTIONS,
  NO_DELEGATION_INSTRUCTIONS,
  PLAN_COMPATIBILITY_INSTRUCTIONS,
  PRODUCT_DECISION_INSTRUCTIONS,
  REVIEW_CORRECTION_INSTRUCTIONS,
  REVIEW_INSTRUCTIONS,
  STAGNATION_INSTRUCTIONS,
} from "./prompts.js";
export {
  createPlanExecutionState,
  MAX_CLARIFICATION_ROUNDS,
  PlanExecutionWorkflowError,
  runPlanExecution,
  WORKFLOW_STATES,
};

export const PLAN_EXECUTION_PIPELINE_ID = "plan-execution";

function positiveIntegerSetting(defaultValue) {
  return Object.freeze({
    defaultValue,
    errorMessage: "must be a positive integer",
    validate: (value) => Number.isSafeInteger(value) && value > 0,
  });
}

const PIPELINE_MODES = Object.freeze(["independent", "lazy", "combined"]);

function pipelineMode(value) {
  return PIPELINE_MODES.includes(value);
}

function trustedCheckSelection(value) {
  return (
    Array.isArray(value) &&
    value.length <= 32 &&
    new Set(value).size === value.length &&
    value.every(
      (alias) =>
        typeof alias === "string" && /^[a-z][a-z0-9-]{0,63}$/u.test(alias),
    )
  );
}

const ROLES = resolveActiveRoles();
const SETTINGS = Object.freeze({
  planKind: PLAN_KIND_SETTING,
  automaticCommitSplitting: Object.freeze({
    defaultValue: true,
    errorMessage: "must be a boolean",
    validate: (value) => typeof value === "boolean",
  }),
  preferredCommitLineLimit: positiveIntegerSetting(
    COMMIT_SIZE_DEFAULTS.preferredCommitLineLimit,
  ),
  commitSizeAssessmentMultiplier: positiveIntegerSetting(
    COMMIT_SIZE_DEFAULTS.commitSizeAssessmentMultiplier,
  ),
  finalization: Object.freeze({
    defaultValue: DEFAULT_FINALIZATION_POLICY,
    errorMessage:
      "must be auto, none, or a normalized infrastructure-relative Markdown path",
    validate: isFinalizationPolicy,
  }),
  maxFixRoundsPerStep: positiveIntegerSetting(20),
  maxDisputesPerFinding: positiveIntegerSetting(5),
  maxSameFindingRounds: positiveIntegerSetting(5),
  mode: Object.freeze({
    defaultValue: "independent",
    errorMessage: "must be independent, lazy, or combined",
    recommendedValue: "independent",
    validate: pipelineMode,
    values: PIPELINE_MODES,
  }),
  stagnationWindowRounds: positiveIntegerSetting(3),
  trustedChecks: Object.freeze({
    defaultValue: Object.freeze([]),
    errorMessage: "must be an array of unique trusted command aliases",
    validate: trustedCheckSelection,
  }),
});
const TASK_INPUTS = Object.freeze({
  task: Object.freeze({ filename: "task.md", optional: false }),
  plan: Object.freeze({ filename: "plan.md", optional: false }),
  taskClarifications: Object.freeze({
    filename: "clarifications.md",
    optional: true,
  }),
  context: Object.freeze({ filename: "context.md", optional: true }),
});
const RETRYABLE_PAUSE_REASONS = new Set([
  "authentication_required",
  "output_exhausted",
  "backend_unavailable",
  "bootstrap_disagreement",
  "confirmation_output_invalid",
  "environment_blocked",
  "finalization_cannot_pass",
  "finalization_transition_invalid",
  "finalization_evidence_rejected",
  "local_artifacts_not_ignored",
  "lazy_output_invalid",
  "review_output_invalid",
  "effective_plan_output_invalid",
  "unsafe_git_state",
]);
const RESUMABLE_WORKFLOW_STATES = new Set([
  "CLARIFY",
  "BOOTSTRAP",
  "IMPLEMENT",
  "FINALIZE",
  "CHECK_AND_FIX",
  "CLEAN_CONFIRM",
  "CONFIRM",
  "REVIEW",
  "RESOLVE_FINDINGS",
  "COMMIT",
  "ACCEPT",
]);
const PUBLIC_PAUSE_EXPLANATIONS = Object.freeze({
  operator_paused:
    "The operator paused this run; resume restores its checkpoint and any existing blockers.",
  operator_canceled: "The operator canceled this run; it cannot resume.",
  arbiter_cannot_resolve:
    "The Arbiter could not resolve the current blocking dispute.",
  arbitration_output_invalid:
    "The bounded automatic stagnation-Arbiter correction remains invalid. Resume retries the same read-only correction; the candidate, findings and budgets are preserved.",
  writable_output_invalid:
    "The writable result remains invalid. Resume this same checkpoint to authorize one additional read-only result restatement; candidate work and existing blockers are preserved.",
  finding_repair_required:
    "Read-only recovery found unfinished finding repairs. Resume authorizes one new repair invocation against the preserved candidate; blockers, uncertainty, consumed attempts and budgets remain in force.",
  output_exhausted:
    "The provider exhausted its response output. Progress was preserved; explicitly resume the suspended checkpoint, or start a new run with smaller work units if exhaustion repeats.",
  authentication_required:
    "Provider authentication is required; reauthenticate, then resume the same checkpoint.",
  backend_unavailable: "The selected backend is temporarily unavailable.",
  bootstrap_disagreement:
    "Independent bootstrap summaries remain unresolved. Retry reconciliation after clarifying the repository evidence; combined mode cannot arbitrate bootstrap.",
  bootstrap_inventory_capacity_exhausted:
    "A complete bootstrap validation inventory exceeds the supported bounded capacity.",
  clarification_append_interrupted:
    "Clarification append publication was interrupted. Resume verifies the saved intent before continuing without another role turn.",
  clarification_answers_required:
    "Material clarification answers are required before execution can continue.",
  clarification_limit_reached:
    "Clarification reached its configured question-round limit.",
  clarifications_changed:
    "The execution clarification artifact changed outside an authorized editor window.",
  commit_contract_violated:
    "The attempted commit did not satisfy its one-shot authorization contract.",
  commit_failed: "The authorized commit could not be verified as complete.",
  confirmation_output_invalid:
    "The terminal confirmation result remains invalid and requires an explicit read-only retry.",
  dispute_limit_reached: "A finding reached its configured dispute limit.",
  environment_blocked:
    "Required validation is blocked by the execution environment.",
  finalization_cannot_pass:
    "The current finalization procedure cannot establish a passing gate.",
  finalization_skill_invalid:
    "The frozen finalization guidance is invalid or changed; repair it and start a new run.",
  finalization_skill_missing:
    "The frozen finalization guidance is missing; restore it and start a new run.",
  finalization_evidence_rejected:
    "Terminal confirmation exhausted semantic finalization retries; correct evidence and explicitly retry complete finalization.",
  finalization_transition_invalid:
    "The runner could not persist validated finalization evidence.",
  fix_limit_reached: "The current step reached its configured fix limit.",
  internal_failure: "Plan execution failed.",
  inventory_change_requested:
    "Terminal review requested a specific change to the frozen validation inventory that existing amendment rules cannot authorize. The inventory and all evidence are unchanged; continue only through a fresh run.",
  local_artifacts_not_ignored:
    "The configured repository-local artifact path is not ignored.",
  lazy_output_invalid:
    "The lazy checkpoint result remains invalid and requires an explicit retry.",
  no_progress: "The correction loop reached a bounded no-progress condition.",
  plan_revision_required:
    "The validated plan must be revised and execution must restart in a fresh run.",
  proactive_clarification:
    "Optional proactive execution clarification input is pending.",
  validation_policy_blocked:
    "Proven historical validation noncompliance leaves a task requirement unsatisfiable under frozen authority.",
  product_decision_required:
    "A material product decision is required before execution can continue.",
  project_configuration_changed:
    "The resolved project configuration changed; this run cannot continue.",
  read_only_agent_mutated_repository:
    "A read-only check detected repository changes since the saved snapshot. A fresh run from an uncontaminated worktree is required.",
  review_output_invalid:
    "The candidate Reviewer result remains invalid and requires an explicit read-only retry.",
  effective_plan_output_invalid:
    "A read-only replacement-plan, size-assessment or replacement-discovery result is invalid and requires an explicit read-only retry.",
  task_input_changed: "A task or plan input changed after the run began.",
  unexpected_git_identity_change:
    "The effective Git identity changed during execution.",
  unexpected_git_ref_change:
    "Git history or refs changed outside the authorized commit turn.",
  unexpected_remote_configuration_change:
    "Git remote configuration changed during execution.",
  unsafe_git_state:
    "The repository is not at a state that can be reconciled safely.",
});
const CLARIFICATION_CHECK_EFFECT =
  "This failed bootstrap check read no transcript and changed no transcript, index, HEAD or refs.";
const CLARIFICATION_CHECK_GUIDANCE = Object.freeze({
  control_listing_race_repeated:
    "Protected control directory listings changed during both bounded checks; the controls were not shown to be invalid. Stop concurrent Git, IDE or provider-control writers, then start a new run.",
  control_binding_changed:
    "Verify that the Git metadata, pointers, artifact parents and provider controls are intact, then start a new run.",
  protected_overlap:
    "Remove the conflicting control or alias, or choose another artifact root, then start a new run.",
  transcript_not_ignored:
    "Agent Runner never edits ignore rules: restore an ignore rule covering the artifact root and untrack the transcript, then start a new run.",
  control_inspection: "Restore the protected controls, then start a new run.",
});
const PUBLIC_DETAIL_REASONS = new Set([
  "validation_policy_blocked",
  "inventory_change_requested",
  "environment_blocked",
  "confirmation_output_invalid",
  "bootstrap_inventory_capacity_exhausted",
  "finalization_cannot_pass",
  "finalization_skill_invalid",
  "finalization_skill_missing",
  "finalization_transition_invalid",
  "finalization_evidence_rejected",
  "plan_revision_required",
  "lazy_output_invalid",
  "review_output_invalid",
  "effective_plan_output_invalid",
]);
const PUBLIC_FINALIZATION_ISSUE_ID_PATTERN = /^F[1-9][0-9]{0,8}$/u;
const MAX_PUBLIC_EVIDENCE_ITEMS = 32;
// Static stagnation-output guidance: the saved pause keeps only the generic
// ledger marker, so status points to the Runner pause activity instead.
const STAGNATION_OUTPUT_GUIDANCE = Object.freeze([
  'The latest rejected Arbiter field and constraint are in the latest Runner resolution paused activity beginning "Plan execution paused: arbitration_output_invalid"; read it in progress.md in the state directory printed by CLI status, or through MCP run_activity from a cursor before that pause.',
  "An operator stop or a later retry adds newer activities; match that Runner pause rather than the newest entry. Pauses recorded before this detail existed may not include the precise historical reason.",
  `Every stagnation direction requires a rationale. ${STAGNATION_TEXT_CONTRACT}`,
  'CONTINUE_FIXES or REWORK_IMPLEMENTATION: findingIds, options and evidence are []; reason, question and whyBlocked are "".',
  'RECONSIDER_FINDINGS: one or more unique current Reviewer findingIds; reason, question and whyBlocked are ""; options and evidence are [].',
  'PLAN_REVISION_REQUIRED: reason and evidence are required; findingIds and options are []; question and whyBlocked are "".',
  'PRODUCT_DECISION_REQUIRED: only for an unresolved choice between materially different product requirements or behaviors that makes progress impossible; provide question, whyBlocked and evidence; options may be []; findingIds is [] and reason is "".',
]);
const ACTIVE_STAGNATION_OUTPUT_GUIDANCE = Object.freeze([
  "When status offers a null resume for this pause, it retries only the same read-only correction.",
]);
const RETAINED_STAGNATION_OUTPUT_BLOCKER =
  "The bounded automatic stagnation-Arbiter correction remains invalid; the candidate, findings and budgets are preserved.";

// Public guidance names only the validated step, check ID and disposition;
// the frozen command and finding prose stay private.
// Cancellation settles the first operator obligation, so canceled guidance
// starts from verifying retired ownership.
function inventoryChangeEvidence(pause, canceled = false) {
  return [
    `Step ${pause.step} CONFIRM requested ${pause.disposition} for frozen check ${pause.checkId}; Runner applied no change.`,
    "The established inventory, frozen inputs, current candidate, recorded evidence, completed commits and consumed allowances are preserved; no retry, finding override or commit authority is available.",
    canceled
      ? "Next: this run is canceled; verify that its execution ownership retired, and reconcile the safe work, using polishing where applicable."
      : "Next: cancel this run, verify that its execution ownership retired, and reconcile the safe work, using polishing where applicable.",
    "Then start fresh discovery from a clean Git base with a reviewed remaining plan; directory execution uses its existing declared input and output admission.",
  ];
}

function publicCode(value) {
  return typeof value === "string" && /^[A-Z0-9_]{1,64}$/u.test(value)
    ? value
    : null;
}

function publicResumeState(run) {
  if (
    isEffectivePlanRepairPause(run.pause) &&
    !effectivePlanRepairPauseValid(run)
  )
    return null;
  if (run.pause?.reason === "clarification_append_interrupted")
    return (
      run.pipelineState.pendingClarificationAppend?.checkpoint.workflowState ??
      null
    );
  if (
    run.pause?.reason === "commit_failed" &&
    run.pipelineState.pendingCommit === null &&
    isNonRetryableCommitRejection(run.pause)
  )
    return null;
  return run.pipelineState.workflowState === "WAITING_FOR_USER" &&
    WORKFLOW_STATES.includes(run.pause.resumeState)
    ? run.pause.resumeState
    : null;
}

function publicExplanation(pause, fallback) {
  if (isCapabilityPause(pause)) return CAPABILITY_PAUSE_EXPLANATION;
  if (isEffectivePlanRepairPause(pause)) return EFFECTIVE_PLAN_REPAIR_EXHAUSTED;
  if (pause.reason === "validation_policy_blocked")
    return `${pause.checkpoint}: ${pause.explanation} Preserve the disclosure and safe work. The operator must assess a separately authorized task-compatible disposition or cancel; retry, finding override and a new run cannot waive the cited policy.`;
  const readinessConstraint = commitReadinessConstraint(pause.diagnosticClass);
  // Model selection and launch constraints preserve the candidate alike.
  const preservedCandidateConstraint =
    commitModelSelectionConstraint(pause.diagnosticClass) ??
    commitLaunchConstraint(pause.diagnosticClass);
  if (pause.reason === "commit_failed" && isCatalogCommitRejection(pause))
    return "A model catalog miss was recorded during COMMIT. Any retained authorization is verification-only unless a pre-executor proof was journaled.";
  if (pause.reason === "commit_failed" && preservedCandidateConstraint !== null)
    return `${preservedCandidateConstraint} The reviewed candidate is preserved for separately authorized follow-up.`;
  if (pause.reason === "commit_failed" && readinessConstraint !== null) {
    return `${readinessConstraint} The reviewed candidate is preserved. COMMIT has no readiness-output correction; separately authorized follow-up is required.`;
  }
  if (
    ["internal_failure", "commit_failed"].includes(pause.reason) &&
    typeof pause.diagnosticClass === "string" &&
    /^[a-z][a-z0-9_]{0,63}$/u.test(pause.diagnosticClass)
  ) {
    return `${fallback} Adapter diagnostic: ${pause.diagnosticClass}.`;
  }
  if (
    pause.reason === "internal_failure" &&
    CLARIFICATION_CHECKS.includes(pause.clarificationCheck)
  )
    return `${fallback} Clarification check: ${pause.clarificationCheck}. ${CLARIFICATION_CHECK_EFFECT} ${CLARIFICATION_CHECK_GUIDANCE[pause.clarificationCheck]}`;
  return PUBLIC_DETAIL_REASONS.has(pause.reason) &&
    typeof pause.explanation === "string" &&
    pause.explanation.length > 0 &&
    [...pause.explanation].length <= 4_000
    ? pause.explanation
    : fallback;
}

function publicFinalizationIssueIds(run) {
  if (
    run.pause.reason !== "no_progress" ||
    run.pipelineState.finalizationResult?.status !== "FAIL" ||
    !Array.isArray(run.pipelineState.finalizationResult.issues)
  ) {
    return Object.freeze([]);
  }
  const ids = [];
  const seen = new Set();
  for (const issue of run.pipelineState.finalizationResult.issues) {
    const id = issue?.id;
    if (
      typeof id === "string" &&
      PUBLIC_FINALIZATION_ISSUE_ID_PATTERN.test(id) &&
      !seen.has(id)
    ) {
      ids.push(id);
      seen.add(id);
      if (ids.length === MAX_PUBLIC_EVIDENCE_ITEMS) {
        break;
      }
    }
  }
  return Object.freeze(ids);
}

function reviewControlRefusalEvidence({
  checkpoint,
  guard,
  comparison,
  scopes,
}) {
  const cause =
    comparison === "metadata_mismatch"
      ? "Control-directory metadata did not match."
      : "The resolved control-directory path did not match.";
  return `Checkpoint ${checkpoint}. Guard ${guard}. ${cause} Declaration scopes: ${scopes.join(", ")}.`;
}

function publicEvidence(
  pause,
  finalizationIssueIds,
  {
    readOnlySnapshotChanges,
    capabilityBlockerEvidence,
    trustedValidationFailureEvidence,
  },
  state,
) {
  if (
    pause.reason === "internal_failure" &&
    Object.hasOwn(pause, "ownershipDiagnostic")
  )
    return Object.freeze(trustedValidationFailureEvidence?.(pause) ?? []);
  if (pause.reviewControlRefusal !== undefined)
    return Object.freeze([
      reviewControlRefusalEvidence(pause.reviewControlRefusal),
    ]);
  if (isInventoryChangeBlocker(pause))
    return Object.freeze(inventoryChangeEvidence(pause));
  if (isCapabilityPause(pause))
    return typeof capabilityBlockerEvidence === "function"
      ? capabilityBlockerEvidence(pause)
      : Object.freeze(["Capability mismatch details: unavailable."]);
  if (pause.reason === "read_only_agent_mutated_repository") {
    return Object.freeze([
      snapshotChangeEvidence(
        typeof readOnlySnapshotChanges === "function"
          ? readOnlySnapshotChanges(pause.snapshotChanges)
          : null,
      ),
    ]);
  }
  if (
    pause.reason === "commit_failed" &&
    (commitReadinessConstraint(pause.diagnosticClass) !== null ||
      commitModelSelectionConstraint(pause.diagnosticClass) !== null ||
      commitLaunchConstraint(pause.diagnosticClass) !== null)
  ) {
    return Object.freeze([`Adapter diagnostic: ${pause.diagnosticClass}.`]);
  }
  if (
    pause.reason === "internal_failure" &&
    pause.code === "ERR_INVALID_PLAN_EXECUTION_OUTPUT" &&
    isOutputDiagnostic(pause.diagnostic) &&
    pause.diagnostic.role === "worker" &&
    pause.diagnostic.phase === "finalization" &&
    pause.diagnostic.contract === "finalization"
  ) {
    const { field, constraint } = pause.diagnostic;
    return Object.freeze([`finalization: ${field} (${constraint}).`]);
  }
  const bootstrapBoundary =
    pause.reason === "internal_failure" &&
    pause.code === "ERR_INVALID_PLAN_EXECUTION_OUTPUT" &&
    isOutputDiagnostic(pause.diagnostic) &&
    ["worker", "reviewer"].includes(pause.diagnostic.role) &&
    pause.diagnostic.phase === "bootstrap"
      ? Object.keys(BOOTSTRAP_FAILURE_CONTRACTS).find(
          (boundary) =>
            BOOTSTRAP_FAILURE_CONTRACTS[boundary] === pause.diagnostic.contract,
        )
      : undefined;
  if (bootstrapBoundary !== undefined) {
    const { role, field, constraint } = pause.diagnostic;
    return Object.freeze([
      `bootstrap ${bootstrapBoundary}: ${role} ${field} (${constraint}).`,
    ]);
  }
  if (pause.reason === "writable_output_invalid") {
    const phase = pause.resumeState;
    const diagnostic = writableResultDiagnostic(
      { diagnostic: pause.diagnostic },
      phase,
    );
    return Object.freeze([
      `${diagnostic.phase}: ${diagnostic.field} (${diagnostic.constraint}).`,
    ]);
  }
  if (pause.reason === "output_exhausted") {
    return Object.freeze([
      `Suspended role: ${pause.role}.`,
      `Suspended checkpoint: ${pause.checkpoint}.`,
    ]);
  }
  if (pause.reason === "arbitration_output_invalid") {
    return Object.freeze(
      [
        ...(state.pendingBootstrapCorrection?.diagnostics ?? [])
          .filter(isOutputDiagnostic)
          .map(
            ({ field, constraint }) =>
              `Arbiter field ${field} violated ${constraint}.`,
          ),
        ...STAGNATION_OUTPUT_GUIDANCE,
        ...ACTIVE_STAGNATION_OUTPUT_GUIDANCE,
      ].slice(0, MAX_PUBLIC_EVIDENCE_ITEMS),
    );
  }
  if (finalizationIssueIds.length > 0) {
    return Object.freeze(
      finalizationIssueIds.map(
        (id) => `Finalization blocker ${id} remains unresolved.`,
      ),
    );
  }
  return Object.freeze(
    PUBLIC_DETAIL_REASONS.has(pause.reason) && Array.isArray(pause.evidence)
      ? pause.evidence
          .filter(
            (entry) =>
              typeof entry === "string" &&
              entry.length > 0 &&
              [...entry].length <= 4_000,
          )
          .slice(0, MAX_PUBLIC_EVIDENCE_ITEMS)
      : [],
  );
}

function resumeActionApplies(run, action) {
  try {
    validateResumeAction(run, action);
    return true;
  } catch {
    return false;
  }
}

function publicFindings(state) {
  const findings = Array.isArray(state.findings) ? state.findings : [];
  const projected = new Map(
    [
      ...findings,
      ...(Array.isArray(state.primaryFindings) ? state.primaryFindings : []),
      ...finalizationFeedbackFindings(state),
    ].map((finding) => [finding.id, finding]),
  );
  for (const finding of findings) projected.set(finding.id, finding);
  return [...projected.values()];
}

function hasUnboundMigrationArbiterRetry(run) {
  const pause = run.pause?.operatorResume?.pause ?? run.pause;
  const binding =
    run.modelCatalogResume ??
    (pause?.code === "ERR_MODEL_CATALOG_RETRY" ? pause : null);
  return (
    isValidationMigrationArbiterCheckpoint(binding) &&
    run.pipelineState.validationMigrationDisagreement == null
  );
}

// The root registry injects the Git-owned label normalizer and the trusted
// capability blocker projector; a direct uncomposed call has neither and
// reports those diagnoses as unavailable.
function projectPause(run, capabilities = {}) {
  if (["operator_paused", "operator_canceled"].includes(run.pause?.reason)) {
    const retained = run.pause.operatorResume?.pause;
    const explanation = PUBLIC_PAUSE_EXPLANATIONS[run.pause.reason];
    return Object.freeze({
      reason: run.pause.reason,
      code: publicCode(retained?.code),
      explanation,
      evidence: Object.freeze([
        ...(retained?.reason === "arbitration_output_invalid"
          ? [
              `Retained blocker: ${RETAINED_STAGNATION_OUTPUT_BLOCKER}`,
              ...STAGNATION_OUTPUT_GUIDANCE,
            ]
          : Object.hasOwn(PUBLIC_PAUSE_EXPLANATIONS, retained?.reason ?? "")
            ? [
                `Retained blocker: ${PUBLIC_PAUSE_EXPLANATIONS[retained.reason]}`,
              ]
            : []),
        ...(retained?.ownershipDiagnostic === undefined
          ? []
          : (capabilities.trustedValidationFailureEvidence?.(retained) ?? [])),
        ...(retained?.reviewControlRefusal === undefined
          ? []
          : [reviewControlRefusalEvidence(retained.reviewControlRefusal)]),
        ...(isInventoryChangeBlocker(retained)
          ? [
              ...inventoryChangeEvidence(
                retained,
                run.pause.reason === "operator_canceled",
              ),
              ...(run.pause.reason === "operator_paused"
                ? [
                    "A null resume only restores this inventory change request; it cannot continue execution.",
                  ]
                : []),
            ]
          : []),
      ]),
      resumeState: null,
      nextActions: Object.freeze(
        run.pause.reason === "operator_paused"
          ? [Object.freeze({ type: "resume", action: null })]
          : [],
      ),
    });
  }
  if (run.pause === null) {
    return null;
  }
  const unboundMigrationArbiterRetry = hasUnboundMigrationArbiterRetry(run);
  const finalizationIssueIds = publicFinalizationIssueIds(run);
  const knownReason = Object.hasOwn(
    PUBLIC_PAUSE_EXPLANATIONS,
    run.pause.reason,
  );
  const reason = knownReason ? run.pause.reason : "unknown_pause";
  const explanation = unboundMigrationArbiterRetry
    ? "The saved Arbiter retry has no validation migration disagreement. Start a new run."
    : run.pipelineState.writableResult?.stage === "repair-required" &&
        reason === "fix_limit_reached"
      ? "Unfinished finding repair requires an explicit extra-fix-rounds grant before a new writable invocation. The preserved candidate, original blockers and consumed accounting remain bound."
      : run.pipelineState.writableResult?.stage === "blocked" &&
          reason === "environment_blocked"
        ? "Resolve the result-recovery prerequisite before resuming. Resume inspects the preserved result read-only; it does not authorize a new repair."
        : knownReason
          ? PUBLIC_PAUSE_EXPLANATIONS[reason]
          : "No public diagnostic is available for this pause.";
  const nextActions = [];
  if (canRecoverLegacyConfirmation(run)) {
    return Object.freeze({
      reason: "internal_failure",
      code: "ERR_CODEX_TURN_FAILED",
      explanation:
        "Journal-proven legacy terminal confirmation can be retried after safety revalidation.",
      evidence: Object.freeze([]),
      resumeState: "CONFIRM",
      nextActions: Object.freeze([
        Object.freeze({ type: "resume", action: null }),
      ]),
    });
  }
  if (
    run.pipelineState.workflowState === "WAITING_FOR_USER" &&
    run.pause.inputRequest !== undefined &&
    run.pause.inputResponse === undefined
  ) {
    nextActions.push(
      Object.freeze({
        type: "respond",
        requestId: run.pause.inputRequest.id,
      }),
    );
  } else if (
    run.pipelineState.workflowState === "WAITING_FOR_USER" &&
    run.pause.inputResponse === undefined
  ) {
    if (run.pause.reason === "plan_revision_required") {
      nextActions.push(
        Object.freeze({ type: "start-new-run", requirement: "revised-plan" }),
      );
    } else if (run.pause.reason === "read_only_agent_mutated_repository") {
      nextActions.push(
        Object.freeze({
          type: "start-new-run",
          requirement: "uncontaminated-worktree",
        }),
      );
    } else if (
      run.pause.reason === "commit_failed" &&
      run.pipelineState.pendingCommit === null &&
      commitReadinessConstraint(run.pause.diagnosticClass) !== null
    ) {
      nextActions.push(
        Object.freeze({
          type: "start-new-run",
          requirement: "resolved-commit-readiness",
        }),
      );
    } else if (
      ["finalization_skill_invalid", "finalization_skill_missing"].includes(
        run.pause.reason,
      )
    ) {
      nextActions.push(
        Object.freeze({
          type: "start-new-run",
          requirement: "resolved-finalization-guidance",
        }),
      );
    } else {
      if (resumeActionApplies(run, null)) {
        nextActions.push(Object.freeze({ type: "resume", action: null }));
      }
      const extraFixRounds = Object.freeze({
        type: "extra-fix-rounds",
        amount: 1,
      });
      if (resumeActionApplies(run, extraFixRounds)) {
        nextActions.push(
          Object.freeze({ type: "resume", action: extraFixRounds }),
        );
      }
      for (const finding of publicFindings(run.pipelineState)) {
        const override = Object.freeze({
          type: "override-finding",
          findingId: finding.id,
        });
        if (resumeActionApplies(run, override)) {
          nextActions.push(Object.freeze({ type: "resume", action: override }));
        }
      }
      if (finalizationIssueIds.length > 0 && nextActions.length === 0) {
        nextActions.push(
          Object.freeze({
            type: "start-new-run",
            requirement: "resolved-finalization-blockers",
          }),
        );
      }
    }
  }
  return Object.freeze({
    reason,
    code: knownReason ? publicCode(run.pause.code) : null,
    explanation: publicExplanation(run.pause, explanation),
    evidence: publicEvidence(
      run.pause,
      finalizationIssueIds,
      capabilities,
      run.pipelineState,
    ),
    resumeState: unboundMigrationArbiterRetry ? null : publicResumeState(run),
    nextActions: Object.freeze(nextActions),
  });
}

function projectClarification(run) {
  return Object.freeze({
    path: run.pipelineState.clarificationPath ?? null,
    hash: run.hashes?.executionClarifications ?? null,
  });
}

function projectStatus(run) {
  const state = run.pipelineState;
  return Object.freeze({
    currentStep: state.currentStep,
    planKind: state.planKind,
    acceptedSteps: Object.freeze(
      state.customResults?.accepted.map(({ step, receipt, result }) =>
        Object.freeze({ step, receipt, result }),
      ) ?? [],
    ),
    planPath: state.planPath ?? join(run.taskPath, "plan.md"),
    refinementProgress: projectPlanProgress(run),
    findings: Object.freeze(
      publicFindings(state).map(({ id, problem }) =>
        Object.freeze({ id, summary: problem }),
      ),
    ),
    completedCommits: Object.freeze(
      Array.isArray(state.completedCommits) ? [...state.completedCommits] : [],
    ),
    stagnationDirection: state.stagnationDirection?.direction ?? null,
    finalizedFingerprint: state.finalizedFingerprint,
    reviewedFingerprint: state.reviewedFingerprint,
  });
}

function validateResumeAction(run, action) {
  if (isEffectivePlanRepairPause(run.pause)) {
    if (effectivePlanRepairGrant(run, action) !== null) return;
    throw new Error(
      "Replacement proposal repair requires an applicable positive extra-fix-rounds grant.",
    );
  }
  if (run.pause?.reason === "validation_policy_blocked")
    throw new Error(
      "A validation-policy stop has no retry or override under frozen authority.",
    );
  if (run.pause?.reason === INVENTORY_CHANGE_REQUESTED)
    throw new Error(
      "An inventory change request cannot resume; start fresh discovery in a new run.",
    );
  if (run.pipelineState.inventoryChangeCertificate != null) {
    if (action === null) return;
    throw new Error(
      "A certified inventory change request settles only with a null resume.",
    );
  }
  if (run.pause?.reason === "project_configuration_changed") {
    throw new Error("A run with changed project configuration cannot resume.");
  }
  if (run.pause?.reason === "workspace_changed") {
    throw new Error("A run blocked by workspace verification cannot resume.");
  }
  if (
    run.pause?.reason === "operator_paused" &&
    run.pipelineState.workflowState === "WAITING_FOR_USER" &&
    action === null
  )
    return;
  if (hasUnboundMigrationArbiterRetry(run))
    throw new Error(
      "The validation migration Arbiter checkpoint is unavailable.",
    );
  if (run.pause?.reason === "arbitration_output_invalid") {
    if (action === null && stagnationOutputPauseValid(run)) return;
    throw new Error("Stagnation arbitration retry is not applicable.");
  }
  if (action === null && canRecoverLegacyConfirmation(run)) return;
  if (
    action === null &&
    run.pause?.reason === "clarification_append_interrupted" &&
    run.pipelineState.pendingClarificationAppend !== null
  )
    return;
  if (
    action === null &&
    run.pause?.reason === "writable_output_invalid" &&
    run.pipelineState.workflowState === "WAITING_FOR_USER" &&
    run.pipelineState.writableResult?.stage === "exhausted" &&
    Number.isSafeInteger(
      run.pipelineState.writableResult.additionalAttempts + 2,
    )
  )
    return;
  const state = run.pipelineState;
  if (
    run.pause?.reason === "commit_failed" &&
    state.pendingCommit === null &&
    isNonRetryableCommitRejection(run.pause)
  ) {
    throw new Error(
      "Commit rejection requires separately authorized follow-up.",
    );
  }
  if (state.workflowState !== "WAITING_FOR_USER") {
    throw new Error("Only a persisted paused run can be resumed.");
  }
  if (state.writableResult?.stage === "repair-required") {
    if (action === null && run.pause?.reason === "finding_repair_required")
      return;
    if (
      action?.type !== "extra-fix-rounds" ||
      run.pause?.reason !== "fix_limit_reached"
    )
      throw new Error(
        "Unfinished repair requires its explicit continuation or fix-budget grant.",
      );
  }
  if (
    state.writableResult?.stage === "blocked" &&
    run.pause?.reason === "environment_blocked" &&
    !Number.isSafeInteger(state.writableResult.additionalAttempts + 2)
  )
    throw new Error("Writable result retry allowance is too large.");
  if (state.pendingEdit !== null) {
    if (action !== null) {
      throw new Error("A pending input edit does not accept a resume action.");
    }
    return;
  }
  if (
    action === null &&
    run.pause?.reason === "finalization_evidence_rejected"
  ) {
    const recovery = state.finalizationRecovery;
    if (
      run.pause.resumeState === "FINALIZE" &&
      recovery.required &&
      !recovery.pending &&
      recovery.attempts ===
        MAX_SEMANTIC_FINALIZATION_RETRIES + recovery.additionalAttempts &&
      Number.isSafeInteger(
        recovery.additionalAttempts + MAX_SEMANTIC_FINALIZATION_RETRIES + 1,
      )
    )
      return;
    throw new Error("Semantic finalization retry is not applicable.");
  }
  if (
    action === null &&
    state.validationMigrationPending &&
    state.preflightComplete &&
    ["fix_limit_reached", "no_progress", "dispute_limit_reached"].includes(
      run.pause?.reason,
    )
  ) {
    return;
  }
  if (action?.type === "extra-fix-rounds") {
    const additionalFixRounds = state.additionalFixRounds + action.amount;
    if (
      run.pause?.reason !== "fix_limit_reached" ||
      !["IMPLEMENT", "CHECK_AND_FIX", "RESOLVE_FINDINGS"].includes(
        run.pause.resumeState,
      ) ||
      !Number.isSafeInteger(additionalFixRounds) ||
      !Number.isSafeInteger(
        state.settings.maxFixRoundsPerStep + additionalFixRounds,
      )
    ) {
      throw new Error("Additional fix rounds are not applicable.");
    }
    return;
  }
  if (action?.type === "override-finding") {
    const target = findingOverrideTarget(state, run.pause, action.findingId);
    if (
      !executionPolicy(state.settings).independentReview ||
      state.validationMigrationPending ||
      (combinedReview(state.settings) &&
        run.pause?.resumeState === "CHECK_AND_FIX") ||
      ![
        "fix_limit_reached",
        "no_progress",
        "dispute_limit_reached",
        "finalization_evidence_rejected",
      ].includes(run.pause?.reason) ||
      target === null ||
      findingOverrideApplies(
        state,
        target.finding,
        target.fingerprint,
        target.finalizationEvidence,
      )
    ) {
      throw new Error("Finding override is not applicable.");
    }
    return;
  }
  if (
    action === null &&
    ((run.pause?.reason === "commit_failed" &&
      (state.pendingCommit?.status === "consumed" ||
        (state.pendingCommit === null &&
          run.pause.resumeState === "COMMIT"))) ||
      (RETRYABLE_PAUSE_REASONS.has(run.pause?.reason) &&
        (!state.preflightComplete ||
          ([
            "authentication_required",
            "output_exhausted",
            "backend_unavailable",
            "bootstrap_disagreement",
            "confirmation_output_invalid",
            "environment_blocked",
            "finalization_cannot_pass",
            "finalization_transition_invalid",
            "finalization_evidence_rejected",
            "lazy_output_invalid",
            "review_output_invalid",
            "effective_plan_output_invalid",
          ].includes(run.pause?.reason) &&
            RESUMABLE_WORKFLOW_STATES.has(run.pause?.resumeState)))))
  ) {
    return;
  }
  throw new Error("Resume action is not valid for this paused run.");
}

const LEGACY_REQUIRED_CHECKS = Object.freeze([
  Object.freeze({
    id: "C1",
    command: "Rediscover and run the complete project validation procedure",
  }),
]);
const EMPTY_INFRASTRUCTURE_FINGERPRINT = sha256("");

function validationEvidence() {
  return Object.freeze({
    requiredChecks: LEGACY_REQUIRED_CHECKS,
    validationInfrastructure: Object.freeze([]),
  });
}

function upgradedLegacyFinalization(result) {
  if (result === null) {
    return null;
  }
  return Object.freeze({
    ...result,
    requiredChecks: LEGACY_REQUIRED_CHECKS,
    validationInfrastructure: Object.freeze([]),
    validationInfrastructureFingerprint: EMPTY_INFRASTRUCTURE_FINGERPRINT,
    checks: Object.freeze([
      Object.freeze({
        checkId: "C1",
        command: LEGACY_REQUIRED_CHECKS[0].command,
        status: result.status === "PASS" ? "PASS" : "FAIL",
        evidence: Object.freeze([
          "Migrated legacy aggregate evidence; active runs must re-finalize.",
        ]),
      }),
    ]),
    validationChanged: false,
  });
}

export function migratePlanExecutionStateV1(run) {
  const current = run.pipelineState;
  const prepared = current.resolvedSummary !== null;
  const immutableTerminal = ["DONE", "FAILED"].includes(current.workflowState);
  const validationMigrationPending = prepared && !immutableTerminal;
  const paused = current.workflowState === "WAITING_FOR_USER";
  const commitVerificationPending =
    validationMigrationPending &&
    current.workflowState === "COMMIT" &&
    current.pendingCommit?.status === "consumed";
  const rerunFinalization =
    validationMigrationPending &&
    !paused &&
    !commitVerificationPending &&
    ["FINALIZE", "REVIEW", "RESOLVE_FINDINGS", "COMMIT"].includes(
      current.workflowState,
    );
  const keepLegacyGate =
    immutableTerminal || paused || commitVerificationPending;
  const finalizationResult = keepLegacyGate
    ? upgradedLegacyFinalization(current.finalizationResult)
    : null;
  const reviewedFingerprint = keepLegacyGate
    ? current.reviewedFingerprint
    : null;
  return Object.freeze({
    ...current,
    workflowState: rerunFinalization ? "FINALIZE" : current.workflowState,
    workerValidation: validationMigrationPending
      ? null
      : current.workerSummary === null
        ? null
        : validationEvidence(),
    reviewerValidation: validationMigrationPending
      ? null
      : current.reviewerSummary === null
        ? null
        : validationEvidence(),
    requiredChecks: prepared ? LEGACY_REQUIRED_CHECKS : null,
    validationInfrastructure: prepared ? Object.freeze([]) : null,
    validationInfrastructureFingerprint: prepared
      ? EMPTY_INFRASTRUCTURE_FINGERPRINT
      : null,
    validationMigrationPending,
    finalizationResult,
    finalizedFingerprint: keepLegacyGate ? current.finalizedFingerprint : null,
    reviewResult:
      reviewedFingerprint === null
        ? null
        : Object.freeze({
            status: current.findings.length === 0 ? "APPROVED" : "FINDINGS",
            validationChange: "UNCHANGED",
            validationEvidence: Object.freeze([]),
            fingerprint: reviewedFingerprint,
          }),
    reviewedFingerprint,
    findings: keepLegacyGate ? current.findings : Object.freeze([]),
    pendingDisputes: keepLegacyGate
      ? current.pendingDisputes
      : Object.freeze([]),
    reviewReconsideration: keepLegacyGate
      ? current.reviewReconsideration
      : Object.freeze([]),
    pendingCommit:
      immutableTerminal || paused || commitVerificationPending
        ? current.pendingCommit
        : null,
  });
}

export function migratePlanExecutionStateV2(run) {
  const current = run.pipelineState;
  return Object.freeze({
    ...current,
    pendingCommit:
      current.pendingCommit === null
        ? null
        : Object.freeze({
            ...current.pendingCommit,
            preEffectRejection: null,
          }),
  });
}

export function migratePlanExecutionStateV3(run) {
  return Object.freeze({
    ...run.pipelineState,
    bootstrapCorrections: Object.freeze([]),
    pendingBootstrapCorrection: null,
  });
}

function upgradedTrustedFinalization(result) {
  if (result === null) {
    return null;
  }
  return Object.freeze({
    ...result,
    checks: Object.freeze(
      result.checks.map((check) =>
        Object.freeze({
          ...check,
          executor: "agent",
          commandIdentity: null,
          exitCode: null,
          signal: null,
          timedOut: false,
        }),
      ),
    ),
    trustedCommandFingerprint: EMPTY_TRUSTED_VALIDATION.commandFingerprint,
    trustedConfigurationFingerprint:
      EMPTY_TRUSTED_VALIDATION.configurationFingerprint,
  });
}

export function migratePlanExecutionStateV4(run) {
  const current = run.pipelineState;
  const prepared = current.resolvedSummary !== null;
  const immutableTerminal = ["DONE", "FAILED"].includes(current.workflowState);
  const validationMigrationPending = prepared && !immutableTerminal;
  const paused = current.workflowState === "WAITING_FOR_USER";
  const commitVerificationPending =
    validationMigrationPending &&
    current.workflowState === "COMMIT" &&
    current.pendingCommit?.status === "consumed";
  const rerunFinalization =
    validationMigrationPending &&
    !paused &&
    !commitVerificationPending &&
    ["FINALIZE", "REVIEW", "RESOLVE_FINDINGS", "COMMIT"].includes(
      current.workflowState,
    );
  const keepLegacyGate =
    immutableTerminal || paused || commitVerificationPending;
  const reviewedFingerprint = keepLegacyGate
    ? current.reviewedFingerprint
    : null;
  return Object.freeze({
    ...current,
    settings:
      current.settings === null
        ? null
        : Object.freeze({
            ...current.settings,
            trustedChecks: Object.freeze([]),
          }),
    trustedValidation: EMPTY_TRUSTED_VALIDATION,
    workflowState: rerunFinalization ? "FINALIZE" : current.workflowState,
    workerValidation: validationMigrationPending
      ? null
      : current.workerValidation,
    reviewerValidation: validationMigrationPending
      ? null
      : current.reviewerValidation,
    validationMigrationPending,
    finalizationResult: keepLegacyGate
      ? upgradedTrustedFinalization(current.finalizationResult)
      : null,
    finalizedFingerprint: keepLegacyGate ? current.finalizedFingerprint : null,
    reviewResult: keepLegacyGate ? current.reviewResult : null,
    reviewedFingerprint,
    findings: keepLegacyGate ? current.findings : Object.freeze([]),
    pendingDisputes: keepLegacyGate
      ? current.pendingDisputes
      : Object.freeze([]),
    reviewReconsideration: keepLegacyGate
      ? current.reviewReconsideration
      : Object.freeze([]),
    pendingCommit:
      immutableTerminal || paused || commitVerificationPending
        ? current.pendingCommit
        : null,
  });
}

export function migratePlanExecutionStateV5(run) {
  const current = run.pipelineState;
  const immutableTerminal = ["DONE", "FAILED"].includes(current.workflowState);
  const resumeState = run.pause?.resumeState;
  const checkpoint =
    current.workflowState === "WAITING_FOR_USER" &&
    WORKFLOW_STATES.includes(resumeState)
      ? resumeState
      : current.workflowState;
  if (immutableTerminal || !current.preflightComplete) {
    return Object.freeze({ ...current });
  }
  const unfinishedBootstrap =
    checkpoint === "BOOTSTRAP" ||
    (current.workflowState === "WAITING_FOR_USER" &&
      current.currentStep === null &&
      (current.workerSummary !== null ||
        current.reviewerSummary !== null ||
        current.pendingEdit?.suspendedState === "BOOTSTRAP" ||
        run.pause?.reason === "bootstrap_inventory_capacity_exhausted"));
  if (unfinishedBootstrap) {
    return Object.freeze({
      ...current,
      workerSummary: null,
      reviewerSummary: null,
      workerValidation: null,
      reviewerValidation: null,
      resolvedSummary: null,
      bootstrapDisagreement: null,
      bootstrapArbitrationUsed: false,
      requiredChecks: null,
      validationInfrastructure: null,
      validationInfrastructureFingerprint: null,
      validationMigrationPending: false,
      finalizationResult: null,
      finalizedFingerprint: null,
      reviewResult: null,
      reviewedFingerprint: null,
      findings: Object.freeze([]),
      previousFindings: Object.freeze([]),
      pendingDisputes: Object.freeze([]),
      reviewReconsideration: Object.freeze([]),
      pendingCommit: null,
    });
  }
  const prepared = current.resolvedSummary !== null;
  if (!prepared || checkpoint === "CLARIFY") {
    return Object.freeze({ ...current });
  }
  const commitVerificationPending =
    current.pendingCommit?.status === "consumed";
  if (commitVerificationPending) {
    return Object.freeze({
      ...current,
      validationMigrationPending: true,
    });
  }
  const paused = current.workflowState === "WAITING_FOR_USER";
  const rerunFinalization =
    !paused &&
    ["FINALIZE", "REVIEW", "RESOLVE_FINDINGS", "COMMIT"].includes(
      current.workflowState,
    );
  const keepProvisionalGate = paused;
  return Object.freeze({
    ...current,
    workflowState: rerunFinalization ? "FINALIZE" : current.workflowState,
    workerValidation: null,
    reviewerValidation: null,
    validationMigrationPending: true,
    finalizationResult: keepProvisionalGate ? current.finalizationResult : null,
    finalizedFingerprint: keepProvisionalGate
      ? current.finalizedFingerprint
      : null,
    reviewResult: keepProvisionalGate ? current.reviewResult : null,
    reviewedFingerprint: keepProvisionalGate
      ? current.reviewedFingerprint
      : null,
    previousFindings: keepProvisionalGate
      ? current.previousFindings
      : current.findings.length === 0
        ? current.previousFindings
        : current.findings,
    findings: keepProvisionalGate ? current.findings : Object.freeze([]),
    pendingDisputes: keepProvisionalGate
      ? current.pendingDisputes
      : Object.freeze([]),
    reviewReconsideration: keepProvisionalGate
      ? current.reviewReconsideration
      : Object.freeze([]),
    pendingCommit: null,
  });
}

export function migratePlanExecutionStateV6(run) {
  return Object.freeze({
    ...run.pipelineState,
    finalizationCorrection: null,
    pendingFinalizationCorrection: null,
  });
}

function upgradeFinalizationCorrection(correction) {
  if (correction === null) {
    return null;
  }
  const { role, phase, contract, field, constraint, ...scope } = correction;
  return Object.freeze({
    ...scope,
    diagnostics: Object.freeze([
      Object.freeze({ role, phase, contract, field, constraint }),
    ]),
  });
}

export function migratePlanExecutionStateV7(run) {
  const { finalizationCorrection, pendingFinalizationCorrection, ...current } =
    run.pipelineState;
  const correction = upgradeFinalizationCorrection(finalizationCorrection);
  return Object.freeze({
    ...current,
    finalizationCorrections: Object.freeze(
      correction === null ? [] : [correction],
    ),
    pendingFinalizationCorrection: upgradeFinalizationCorrection(
      pendingFinalizationCorrection,
    ),
  });
}

function uniqueFindingOverrides(overrides) {
  const identities = new Set();
  return Object.freeze(
    overrides.filter(({ findingId, fingerprint }) => {
      const identity = `${findingId}\0${fingerprint}`;
      if (identities.has(identity)) {
        return false;
      }
      identities.add(identity);
      return true;
    }),
  );
}

export function migratePlanExecutionStateV8(run) {
  const current = run.pipelineState;
  const findingOverrides = uniqueFindingOverrides(current.findingOverrides);
  const immutableTerminal = ["DONE", "FAILED"].includes(current.workflowState);
  if (
    immutableTerminal ||
    !current.preflightComplete ||
    current.resolvedSummary === null
  ) {
    return Object.freeze({ ...current, findingOverrides });
  }
  const commitVerificationPending =
    current.pendingCommit?.status === "consumed";
  if (commitVerificationPending) {
    return Object.freeze({
      ...current,
      findingOverrides,
      validationMigrationPending: true,
    });
  }
  const paused = current.workflowState === "WAITING_FOR_USER";
  const rerunFinalization =
    !paused &&
    ["FINALIZE", "REVIEW", "RESOLVE_FINDINGS", "COMMIT"].includes(
      current.workflowState,
    );
  return Object.freeze({
    ...current,
    workflowState: rerunFinalization ? "FINALIZE" : current.workflowState,
    workerValidation: null,
    reviewerValidation: null,
    validationMigrationPending: true,
    finalizationResult: paused ? current.finalizationResult : null,
    finalizedFingerprint: paused ? current.finalizedFingerprint : null,
    reviewResult: paused ? current.reviewResult : null,
    reviewedFingerprint: paused ? current.reviewedFingerprint : null,
    previousFindings: paused
      ? current.previousFindings
      : current.findings.length === 0
        ? current.previousFindings
        : current.findings,
    findings: paused ? current.findings : Object.freeze([]),
    pendingDisputes: paused ? current.pendingDisputes : Object.freeze([]),
    reviewReconsideration: paused
      ? current.reviewReconsideration
      : Object.freeze([]),
    findingOverrides,
    pendingCommit: null,
  });
}

function upgradeBootstrapCorrection(correction) {
  if (correction === null) {
    return null;
  }
  const { attempt, ...diagnostic } = correction;
  return Object.freeze({
    attempt,
    diagnostics: Object.freeze([Object.freeze(diagnostic)]),
  });
}

export function migratePlanExecutionStateV9(run) {
  const current = run.pipelineState;
  return Object.freeze({
    ...current,
    bootstrapCorrections: Object.freeze(
      current.bootstrapCorrections.map(upgradeBootstrapCorrection),
    ),
    pendingBootstrapCorrection: upgradeBootstrapCorrection(
      current.pendingBootstrapCorrection,
    ),
  });
}

export function migratePlanExecutionStateV10(run) {
  return Object.freeze({
    ...run.pipelineState,
    reviewCorrection: null,
    pendingReviewCorrection: null,
  });
}

export function migratePlanExecutionStateV11(run) {
  const current = run.pipelineState;
  return Object.freeze({
    ...current,
    settings:
      current.settings === null
        ? null
        : Object.freeze({ ...current.settings, mode: "independent" }),
    cleanConfirmationFingerprint: null,
    lazySourceForkConsumed: false,
  });
}

export function migratePlanExecutionStateV12(run) {
  return Object.freeze({
    ...run.pipelineState,
    lazyCorrections: Object.freeze([]),
    pendingLazyCorrection: null,
  });
}

function migrateLegacyConfirmationCorrection(correction) {
  if (correction === null) {
    return null;
  }
  return Object.freeze({
    ...correction,
    diagnostics: Object.freeze(
      correction.diagnostics.map((diagnostic) =>
        Object.freeze({
          ...diagnostic,
          phase: "confirmation",
          contract: "confirmation",
        }),
      ),
    ),
  });
}

export function migratePlanExecutionStateV13(run) {
  const current = run.pipelineState;
  const immutableTerminal = ["DONE", "FAILED"].includes(current.workflowState);
  const verificationOnly = current.pendingCommit?.status === "consumed";
  const paused = current.workflowState === "WAITING_FOR_USER";
  const effectiveCheckpoint = paused
    ? (run.pause?.resumeState ?? current.pendingEdit?.suspendedState)
    : current.workflowState;
  const prepared =
    current.preflightComplete &&
    current.resolvedSummary !== null &&
    current.currentStep !== null;
  const needsCandidateMigration =
    prepared &&
    !immutableTerminal &&
    !verificationOnly &&
    effectiveCheckpoint !== "IMPLEMENT";
  const preservedFingerprint =
    current.reviewedFingerprint ?? current.finalizedFingerprint;
  const preserveAcceptedGate =
    (immutableTerminal || verificationOnly) && preservedFingerprint !== null;
  const preserveLegacyConfirmation =
    (immutableTerminal || verificationOnly) && finalizationGatePassed(current);
  return Object.freeze({
    ...current,
    workflowState:
      needsCandidateMigration && !paused
        ? candidateCheckpoint(current.settings)
        : current.workflowState,
    reviewCorrection: null,
    pendingReviewCorrection: null,
    confirmationCorrection: preserveLegacyConfirmation
      ? migrateLegacyConfirmationCorrection(current.reviewCorrection)
      : null,
    pendingConfirmationCorrection: preserveLegacyConfirmation
      ? migrateLegacyConfirmationCorrection(current.pendingReviewCorrection)
      : null,
    candidateReviewResult: preserveAcceptedGate
      ? Object.freeze({
          status: "APPROVED",
          findingIds: Object.freeze([]),
          fingerprint: preservedFingerprint,
        })
      : null,
    candidateReviewedFingerprint: preserveAcceptedGate
      ? preservedFingerprint
      : null,
    candidateConfirmationFingerprint:
      preserveAcceptedGate &&
      executionPolicy(current.settings).primaryConvergence
        ? preservedFingerprint
        : null,
    candidateMigrationPending: needsCandidateMigration && paused,
    ...(needsCandidateMigration
      ? {
          ...clearedCandidateAndTerminalGate(),
          candidateMigrationPending: paused,
          finalizationCorrections: Object.freeze([]),
          pendingFinalizationCorrection: null,
          lazyCorrections: Object.freeze([]),
          previousFindings:
            current.findings.length === 0
              ? current.previousFindings
              : current.findings,
          findings: Object.freeze([]),
          pendingDisputes: Object.freeze([]),
          reviewReconsideration: Object.freeze([]),
          pendingCommit: null,
        }
      : {}),
  });
}

export function migratePlanExecutionStateV14(run) {
  return Object.freeze({
    ...run.pipelineState,
    finalizationRecovery: createFinalizationRecovery(),
  });
}

export function migratePlanExecutionStateV15(run) {
  // Capacity expansion preserves all accepted evidence and consumed effects.
  return Object.freeze({ ...run.pipelineState });
}

export function migratePlanExecutionStateV16(run) {
  // The leased runner migration preserves saved modes, budgets, and effects.
  return Object.freeze({
    ...run.pipelineState,
    primaryFindings: Object.freeze([]),
  });
}

export function migratePlanExecutionStateV17(run) {
  // Preserve historical gate/journal proof, especially consumed effects.
  // Live entry detects null reports and starts read-only rediscovery before work.
  const provisional = (value) =>
    value === null
      ? null
      : Object.freeze({
          ...value,
          capabilityRequirements: value.capabilityRequirements ?? null,
          environmentBlockers: value.environmentBlockers ?? null,
        });
  return Object.freeze({
    ...run.pipelineState,
    workerValidation: provisional(run.pipelineState.workerValidation),
    reviewerValidation: provisional(run.pipelineState.reviewerValidation),
  });
}

export function migratePlanExecutionStateV18(run) {
  return Object.freeze({ ...run.pipelineState, planContextVersion: 0 });
}

export function migratePlanExecutionStateV19(run) {
  return Object.freeze({
    ...run.pipelineState,
    stepImplementation: null,
    implementationEvidenceLegacy: run.pipelineState.preflightComplete,
  });
}

export function migratePlanExecutionStateV20(run) {
  // The identity migration changes detached-runtime compatibility for the
  // settlement-aware stop-reconciliation contract.
  return Object.freeze({ ...run.pipelineState });
}

export function migratePlanExecutionStateV21(run) {
  const current = run.pipelineState;
  const terminal = ["DONE", "FAILED", "CANCELED"].includes(
    current.workflowState,
  );
  const consumedCommit = current.pendingCommit?.status === "consumed";
  if (terminal || consumedCommit || !current.preflightComplete) {
    return Object.freeze({
      ...current,
      finalizationGuidance: null,
      planContextVersion: 0,
    });
  }
  const resumeState = run.pause?.resumeState;
  const checkpoint =
    current.workflowState === "WAITING_FOR_USER" &&
    WORKFLOW_STATES.includes(resumeState)
      ? resumeState
      : current.workflowState;
  const unfinishedBootstrap =
    current.resolvedSummary === null &&
    (checkpoint === "BOOTSTRAP" ||
      current.workerSummary !== null ||
      current.reviewerSummary !== null);
  if (unfinishedBootstrap) {
    return Object.freeze({
      ...current,
      finalizationGuidance: null,
      planContextVersion: 0,
      workerSummary: null,
      reviewerSummary: null,
      workerValidation: null,
      reviewerValidation: null,
      bootstrapDisagreement: null,
      bootstrapArbitrationUsed: false,
    });
  }
  if (current.resolvedSummary === null) {
    return Object.freeze({
      ...current,
      finalizationGuidance: null,
      planContextVersion: 0,
    });
  }
  return Object.freeze({
    ...current,
    finalizationGuidance: null,
    planContextVersion: 0,
  });
}

export function migratePlanExecutionStateV22(run) {
  const current = run.pipelineState;
  // Preserve the historical tuple for journal readers and consumed effects.
  // The legacy marker makes it provisional: the workflow rediscovery barrier
  // retires it before any unfinished, unconsumed work can advance.
  return Object.freeze({
    ...current,
    validationSchedule: null,
    validationAmendment: null,
    validationScopeLegacy:
      current.resolvedSummary !== null ||
      current.workerValidation !== null ||
      current.reviewerValidation !== null,
    finalizationResult:
      current.finalizationResult === null
        ? null
        : {
            ...current.finalizationResult,
            step: null,
          },
    reviewResult:
      current.reviewResult === null
        ? null
        : {
            ...current.reviewResult,
            validationTupleFingerprint: null,
          },
  });
}

export function migratePlanExecutionStateV24(run) {
  // Historical reports cannot acquire a projection need from current
  // configuration; frozen authority and every other checkpoint stay intact.
  const upgradeValidation = (validation) => {
    if (validation?.capabilityRequirements == null) return validation;
    return Object.freeze({
      ...validation,
      capabilityRequirements: Object.freeze(
        validation.capabilityRequirements.map((report) =>
          Object.freeze({
            ...report,
            capabilities: Object.freeze({
              ...report.capabilities,
              sourceProjection: false,
            }),
          }),
        ),
      ),
    });
  };
  return Object.freeze({
    ...run.pipelineState,
    workerValidation: upgradeValidation(run.pipelineState.workerValidation),
    reviewerValidation: upgradeValidation(run.pipelineState.reviewerValidation),
  });
}

export function migratePlanExecutionStateV25(run) {
  return Object.freeze({
    ...run.pipelineState,
    authenticationSourceForkRecovery: null,
  });
}

export function migratePlanExecutionStateV26(run) {
  const current = run.pipelineState;
  if (current.validationSchedule === null) return Object.freeze({ ...current });
  const validationSchedule = deriveValidationSchedule(
    [current.workerValidation, current.reviewerValidation],
    current.validationSchedule.length,
  );
  const expanded = validationSchedule.steps.map(({ step }) => ({
    step,
    requiredChecks: scheduledChecks({ validationSchedule }, step),
  }));
  if (!isDeepStrictEqual(current.validationSchedule, expanded)) {
    throw new PlanExecutionWorkflowError(
      "Legacy validation schedule does not preserve the accepted role assignments.",
      { code: "ERR_INVALID_PLAN_EXECUTION_STATE" },
    );
  }
  return Object.freeze({ ...current, validationSchedule });
}

export function migratePlanExecutionStateV27(run) {
  // Compatible complete inventories are already independently accepted. Never
  // manufacture discovery or batch proof for unfinished legacy roles.
  return Object.freeze({
    ...run.pipelineState,
    bootstrapProgress: Object.freeze({
      worker: Object.freeze({ work: null, subdivisions: 0 }),
      reviewer: Object.freeze({ work: null, subdivisions: 0 }),
    }),
  });
}

export function migratePlanExecutionStateV28(run) {
  const current = run.pipelineState;
  return Object.freeze({
    ...current,
    settings:
      current.settings === null
        ? null
        : Object.freeze({
            ...COMMIT_SIZE_DEFAULTS,
            ...current.settings,
          }),
    commitSizeAssessment: createCommitSizeAssessment(),
  });
}

export function migratePlanExecutionStateV29(run) {
  // No historical revision or review proof can be inferred from an assessment.
  return Object.freeze({
    ...run.pipelineState,
    effectivePlanRevisions: createEffectivePlanRevisions(),
  });
}

export function migratePlanExecutionStateV30(run) {
  const current = run.pipelineState;
  const revised = current.effectivePlanRevisions.revisions.some(
    (entry) => entry.accepted,
  );
  return Object.freeze({
    ...current,
    // Historical inventories and consumed effects remain readable; they cannot
    // acquire effective-revision applicability or implementation proof.
    effectiveValidation: [],
    ...(revised
      ? {
          stepImplementation: null,
          bootstrapProgress: Object.fromEntries(
            Object.entries(current.bootstrapProgress).map(
              ([role, progress]) => [role, { ...progress, work: null }],
            ),
          ),
        }
      : {}),
  });
}

export function migratePlanExecutionStateV31(run) {
  // Previously persisted runs never gain production refinement on resume.
  return Object.freeze({
    ...run.pipelineState,
    commitSizeAssessment: {
      ...run.pipelineState.commitSizeAssessment,
      eligible: false,
    },
    replacementExecution: {
      separations: [],
      corrections: [],
      findingAccounting: [],
      inputChanges: [],
    },
  });
}

export function migratePlanExecutionStateV32(run) {
  // Version 32 only executed commit plans. Migration confers no custom access
  // and preserves every approval, completed commit and consumed authorization.
  return Object.freeze({ ...run.pipelineState, planKind: "commit" });
}

export function migratePlanExecutionStateV33(run) {
  // Existing runs have no accepted custom results or output preparation intent.
  return Object.freeze({ ...run.pipelineState, customResults: null });
}

export function migratePlanExecutionStateV38(run) {
  // Freeze the switch from saved eligibility, never from current configuration
  // or the new default, so historically ineligible runs stay ineligible.
  const current = run.pipelineState;
  return Object.freeze({
    ...current,
    settings:
      current.settings === null
        ? null
        : Object.freeze({
            ...current.settings,
            automaticCommitSplitting: current.commitSizeAssessment.eligible,
          }),
  });
}

function rebindClarificationAppend(run, migrated) {
  const append = run.pipelineState.pendingClarificationAppend;
  if (append != null) {
    const { checkpoint } = append;
    if (
      checkpoint == null ||
      checkpoint.fingerprint !==
        appendCheckpointFingerprint(run, checkpoint.workflowState)
    )
      throw new PlanExecutionWorkflowError(
        "Legacy clarification append checkpoint changed.",
      );
    migrated.pendingClarificationAppend = {
      ...append,
      checkpoint: {
        ...checkpoint,
        fingerprint: appendCheckpointFingerprint(
          { ...run, pipelineState: migrated },
          checkpoint.workflowState,
        ),
      },
    };
  }
  return Object.freeze(migrated);
}

function bindFindingEvidenceMigration(previous, migrated, version, proof) {
  const bound = bindLegacyFindingOverrides(previous, migrated, version, proof);
  return bound === migrated
    ? migrated
    : rebindClarificationAppend(
        { ...previous, pipelineState: migrated },
        bound,
      );
}

function migratePlanExecutionStateV45(run) {
  const current = run.pipelineState;
  if (Object.hasOwn(current, "validationMigrationDisagreement"))
    throw new PlanExecutionWorkflowError(
      "Legacy state cannot own a validation migration disagreement.",
    );
  return rebindClarificationAppend(run, {
    ...current,
    validationMigrationDisagreement: null,
  });
}

function migrateRecoveryCheckpoint(
  run,
  { version = planExecutionPipeline.stateVersion, proof } = {},
) {
  let current = run;
  while (current.pipelineStateVersion < version) {
    const from = current.pipelineStateVersion;
    current = {
      ...current,
      pipelineState: planExecutionPipeline.migrations[from](current),
      pipelineStateVersion: from + 1,
    };
  }
  if (current !== run && proof != null)
    current = {
      ...current,
      pipelineState: bindFindingEvidenceMigration(
        run,
        current.pipelineState,
        current.pipelineStateVersion,
        proof,
      ),
    };
  if (version === planExecutionPipeline.stateVersion) validateRun(current);
  return current;
}

function assertFindingEvidenceVersion(run) {
  const state = run.pipelineState;
  if (run.pipelineStateVersion >= 50) {
    assertFindingHistory(state);
    const candidate = state.candidateReviewResult;
    if (
      candidate?.status === "FINDINGS" ||
      Object.hasOwn(candidate ?? {}, "findingFingerprints") ||
      Object.hasOwn(candidate ?? {}, "legacyOverrideFindingIds")
    )
      normalizePersistedCandidateReview(candidate);
    if (
      state.reviewResult?.status === "FINDINGS" ||
      state.reviewResult?.validationChange === "REJECTED" ||
      Object.hasOwn(state.reviewResult ?? {}, "findingReview")
    )
      normalizePersistedReview(state.reviewResult);
    return;
  }
  // Operator stops keep the original workflow phase inside their wrapper.
  const pause = run.pause?.operatorResume?.pause ?? run.pause;
  const workflowState =
    run.pause?.operatorResume?.workflowState ?? state.workflowState;
  if (
    Object.hasOwn(state, "findingHistory") ||
    Object.hasOwn(
      state.candidateReviewResult ?? {},
      "legacyOverrideFindingIds",
    ) ||
    Object.hasOwn(state.candidateReviewResult ?? {}, "findingFingerprints") ||
    Object.hasOwn(state.reviewResult ?? {}, "findingReview") ||
    state.previousFindings?.length > MAX_ITEMS ||
    Object.keys(state.sameFindingRounds ?? {}).length > MAX_ITEMS ||
    (Array.isArray(state.correctionHistory) &&
      state.correctionHistory.some(
        (entry) => entry?.findingIds?.length > MAX_ITEMS,
      )) ||
    (Array.isArray(state.findingOverrides) &&
      state.findingOverrides.some(
        (entry) => entry != null && isScopedFindingOverride(entry),
      )) ||
    state.replacementExecution?.findingAccounting?.some((entry) =>
      entry.findingOverrides?.some(
        (override) => override != null && isScopedFindingOverride(override),
      ),
    ) ||
    ((workflowState === "IMPLEMENT" ||
      (workflowState === "WAITING_FOR_USER" &&
        (pause?.resumeState === "IMPLEMENT" ||
          pause?.checkpoint === "IMPLEMENT")) ||
      state.compatibilityCheckRequired) &&
      state.primaryFindings?.length > 0)
  )
    throw workflowError("Scoped finding evidence requires execution state 50.");
}

function authorizesFindingDecisionReset(previous, next) {
  const prior = previous.pipelineState;
  const state = next.pipelineState;
  const append = prior.pendingClarificationAppend;
  const intent =
    append?.kind === "product-decision"
      ? append
      : prior.writableResult?.productDecision;
  const authorization = state.pendingEdit;
  const pause = next.pause?.operatorResume?.pause ?? next.pause;
  return (
    typeof intent?.resultHash === "string" &&
    intent.expectedHash === previous.hashes.executionClarifications &&
    intent.resultHash !== intent.expectedHash &&
    intent.resultHash === next.hashes.executionClarifications &&
    intent.number === (previous.counters.productDecisions ?? 0) + 1 &&
    intent.number === next.counters.productDecisions &&
    (append == null ||
      (!append.checkpoint.preserveLineage &&
        append.checkpoint.fingerprint ===
          appendCheckpointFingerprint(
            previous,
            append.checkpoint.workflowState,
          ))) &&
    !preservesProductDecisionLineage(prior) &&
    state.pendingClarificationAppend === null &&
    state.writableResult === null &&
    authorization?.action === "product-decision" &&
    authorization.preEditorHash === intent.resultHash &&
    authorization.suspendedState ===
      (append?.checkpoint.suspendedState ?? "IMPLEMENT") &&
    pause?.reason === "product_decision_required" &&
    pause.authorizationId === authorization.id
  );
}

function assertFindingEvidenceTransition(
  previous,
  next,
  activity,
  proof,
  matchesRunMigration,
) {
  if (next.pipelineStateVersion < 50) return;
  const state = next.pipelineState;
  const source = previous?.pipelineState;
  if (state.findingHistory || source?.findingHistory) {
    const sameFindingScope =
      previous?.pipelineStateVersion >= 50 &&
      isDeepStrictEqual(
        findingHistoryScope(state),
        findingHistoryScope(source),
      );
    const grants = sameFindingScope
      ? [
          ...source.findingOverrides,
          ...(source.findingHistory?.overrides ?? []),
        ]
      : [];
    if (
      state.findingHistory?.overrides.some(
        (grant) => !grants.some((entry) => isDeepStrictEqual(grant, entry)),
      )
    )
      throw workflowError(
        "Retained finding grants require saved dispositions.",
      );
    if (
      !historicalFindingDecisionsMatch(
        sameFindingScope ? previous : null,
        next,
        sameFindingScope &&
          source.findingHistory?.decisions.length > 0 &&
          authorizesFindingDecisionReset(previous, next),
      )
    )
      throw workflowError(
        "Historical finding decisions require matching recorded dispositions.",
      );
  }
  const candidate = state.candidateReviewResult;
  const findingReview = state.reviewResult?.findingReview;
  // Only a certified predecessor can carry an unscoped receipt forward.
  const legacyCandidate =
    candidate?.status === "FINDINGS" &&
    candidate.findingFingerprints === undefined;
  const legacyTerminal =
    state.reviewResult?.status === "FINDINGS" &&
    (findingReview === undefined || findingReview.legacy === true);
  const upgrading = previous?.pipelineStateVersion < next.pipelineStateVersion;
  const migrating =
    upgrading &&
    activity?.actor === "runner" &&
    activity.phase === "runtime" &&
    activity.kind === "migrated";
  const preserveTerminal =
    legacyTerminal ||
    (migrating &&
      (findingReview !== undefined ||
        previous.pipelineState.reviewResult?.status === "FINDINGS"));
  if (!legacyCandidate && !preserveTerminal && !upgrading) return;
  const migrated = upgrading
    ? migrateRecoveryCheckpoint(previous, {
        version: next.pipelineStateVersion,
        proof,
      })
    : null;
  if (
    migrated !== null &&
    migrated.pipelineStateVersion < planExecutionPipeline.stateVersion
  )
    migrateRecoveryCheckpoint(migrated);
  const prior = (migrated ?? previous)?.pipelineState;
  const sameStep =
    prior !== undefined &&
    (state.currentStep === prior.currentStep ||
      (state.currentStep === null &&
        completedStepCount(state) === prior.currentStep));
  if (
    legacyCandidate &&
    (!sameStep ||
      (upgrading && !migrating) ||
      !isDeepStrictEqual(candidate, prior.candidateReviewResult))
  )
    throw workflowError(
      "Legacy candidate approval requires its saved predecessor.",
    );
  if (
    preserveTerminal &&
    (!sameStep ||
      (upgrading && !migrating) ||
      ![
        "reviewResult",
        "finalizationResult",
        "previousFindings",
        "findingOverrides",
      ].every((field) => isDeepStrictEqual(state[field], prior[field])))
  )
    throw workflowError(
      "Legacy terminal finding evidence requires its saved predecessor.",
    );
  if (!upgrading) return;
  if (
    ![
      "candidateReviewResult",
      "findingOverrides",
      "findings",
      "previousFindings",
    ].every((field) => isDeepStrictEqual(state[field], prior[field])) ||
    !isDeepStrictEqual(
      state.replacementExecution.findingAccounting,
      prior.replacementExecution.findingAccounting,
    )
  )
    throw workflowError(
      "Migrated finding authority must match the predecessor and its journaled dispositions.",
    );
  if (
    !isDeepStrictEqual(
      state.customResults?.pending,
      prior.customResults?.pending,
    )
  )
    throw workflowError(
      "Migration changed the pending custom acceptance receipt.",
    );
  const matches =
    matchesRunMigration?.(previous, migrated, next, activity) ??
    isDeepStrictEqual(next, migrated);
  if (!migrating || !matches)
    throw workflowError(
      "Execution migration must preserve its predecessor checkpoint.",
    );
}

const REPAIR_STOP_SAFETY_CODES = new Map([
  ["project_configuration_changed", "ERR_PROJECT_CONFIGURATION_CHANGED"],
  ["workspace_changed", "ERR_WORKSPACE_DRIFT"],
  ["read_only_agent_mutated_repository", "ERR_READ_ONLY_REPOSITORY_CHANGED"],
  ["unexpected_git_ref_change", "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED"],
  [
    "unexpected_remote_configuration_change",
    "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED",
  ],
  [
    "unexpected_git_identity_change",
    "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED",
  ],
  ["task_input_changed", undefined],
  ["clarifications_changed", undefined],
]);

function repairStopSafetySupersedes(next, activity) {
  const checkpoint = next.pause?.operatorResume;
  const pause = checkpoint?.pause ?? next.pause;
  if (
    !REPAIR_STOP_SAFETY_CODES.has(pause?.reason) ||
    REPAIR_STOP_SAFETY_CODES.get(pause.reason) !== pause.code ||
    pause.resumeState !== undefined ||
    pause.inputRequest !== undefined ||
    (checkpoint?.workflowState ?? next.pipelineState.workflowState) !==
      "WAITING_FOR_USER" ||
    (checkpoint == null ? next.activeTurn : checkpoint.activeTurn) !== null ||
    !next.pipelineState.preflightComplete
  )
    return false;
  if (activity?.actor !== "runner") return false;
  if (checkpoint != null)
    return (
      activity.phase === "stop" &&
      activity.kind === "reconciled" &&
      next.stopRequest?.reconciledRevision === next.revision
    );
  // Configuration and workspace guards can supersede an operator pause
  // before the runner attempts to restore its underlying checkpoint.
  return (
    activity.kind === "changed" &&
    ((pause.reason === "project_configuration_changed" &&
      activity.phase === "configuration") ||
      (pause.reason === "workspace_changed" && activity.phase === "workspace"))
  );
}

function assertRepairPauseTransition(previous, next, activity) {
  // Only saved predecessor history can introduce a fingerprint-free pause.
  if (next.pipelineStateVersion < 49) return;
  const beforeStop = previous?.pause?.operatorResume;
  const afterStop = next.pause?.operatorResume;
  const before = beforeStop?.pause ?? previous?.pause;
  const after = afterStop?.pause ?? next.pause;
  const afterIsRepair = isEffectivePlanRepairPause(after);
  if (isEffectivePlanRepairPause(before)) {
    if (isDeepStrictEqual(before, after)) return;
    if (
      !afterIsRepair &&
      ((beforeStop == null && afterStop == null) ||
        repairStopSafetySupersedes(next, activity))
    )
      return;
  } else if (
    !afterIsRepair ||
    (after.proposalFingerprint !== undefined &&
      afterStop == null &&
      after.resumeState === previous?.pipelineState.workflowState)
  )
    return;
  throw workflowError(
    "Replacement proposal repair pause changed its suspended checkpoint.",
  );
}

// The proof can cross deferred stop admission at the same checkpoint.
// A later failure cannot reuse it after the candidate checkpoint advances.
function retiredCandidateReviewer(previous, next, activity, activeTurnStart) {
  if (
    next.pipelineStateVersion < 53 ||
    (previous.workspace?.kind ?? "git") !== "git" ||
    previous.pipelineState.planKind !== "commit" ||
    previous.pipelineState.workflowState !== "REVIEW" ||
    previous.pause !== null ||
    previous.activeTurn?.role !== "reviewer" ||
    previous.activeTurn.phase !== "review" ||
    previous.preparation !== null ||
    previous.executionProcess !== null ||
    previous.executionResource !== null ||
    activity !== null ||
    activeTurnStart == null
  )
    return null;
  const attempts = previous.observations?.attempts;
  const attempt = attempts?.at(-1);
  const startedAt = activeTurnStart.previousRevision + 1;
  if (
    attempt?.status !== "completed" ||
    attempt.role !== "reviewer" ||
    attempt.checkpoint !==
      `review:read-only:${candidateReviewCheckpoint(previous.pipelineState)}` ||
    attempt.id <= startedAt ||
    (attempts.at(-2)?.id ?? 0) > startedAt ||
    !isDeepStrictEqual(next, {
      ...previous,
      activeTurn: null,
      revision: next.revision,
      updatedAt: next.updatedAt,
    })
  )
    return null;
  return { retiredCandidateReviewerRevision: next.revision };
}

function preservesReviewerRetirement(previous, next, activity, proof) {
  const stop = next.stopRequest;
  return (
    proof?.retiredCandidateReviewerRevision === previous.revision &&
    stop?.effectiveTiming === "after-current-commit" &&
    stop.reconciledRevision === null &&
    stop.acceptedRevision === next.revision &&
    stop.requestId !== previous.stopRequest?.requestId &&
    activity?.actor === "runner" &&
    activity.phase === "stop" &&
    activity.kind ===
      (stop.kind === "pause_requested"
        ? "pause-requested"
        : "cancel-requested") &&
    isDeepStrictEqual(next, {
      ...previous,
      stopRequest: stop,
      revision: next.revision,
      updatedAt: next.updatedAt,
    })
  );
}

function matchesReviewerRefusalStop(previous, next, activity, refusal) {
  const samePause = isDeepStrictEqual(previous.pause, next.pause);
  const request = previous.stopRequest;
  if (samePause && isDeepStrictEqual(next.stopRequest, request)) return true;
  if (activity?.actor !== "runner" || activity.phase !== "stop") return false;

  // Only a settled operator pause can admit a new stop after the refusal.
  if (samePause)
    return (
      previous.pause.reason === "operator_paused" &&
      request?.reconciledRevision != null &&
      activity.kind === "cancel-requested" &&
      next.stopRequest?.kind === "cancel_requested" &&
      next.stopRequest.acceptedRevision === next.revision &&
      next.stopRequest.reconciledRevision === null
    );
  if (next.pause.operatorResume === undefined)
    return (
      activity.kind === "resumed" &&
      previous.pause.reason === "operator_paused" &&
      request?.kind === "pause_requested" &&
      request.reconciledRevision !== null &&
      isDeepStrictEqual(next.stopRequest, request)
    );

  return (
    activity.kind === "reconciled" &&
    request?.reconciledRevision === null &&
    isDeepStrictEqual(next.stopRequest, {
      ...request,
      reconciledRevision: next.revision,
      settlement:
        request.identityVersion === 2
          ? { kind: "quiescent", commit: null }
          : null,
    }) &&
    isDeepStrictEqual(next.pause, {
      reason:
        request.kind === "cancel_requested"
          ? "operator_canceled"
          : "operator_paused",
      resumeAction: null,
      operatorResume: {
        workflowState: "FAILED",
        activeTurn: null,
        pause: refusal,
      },
    })
  );
}

function assertReviewControlRefusalTransition(previous, next, activity, proof) {
  const before = previous?.pause?.operatorResume?.pause ?? previous?.pause;
  const after = next.pause?.operatorResume?.pause ?? next.pause;
  if (before?.reviewControlRefusal !== undefined) {
    const workflowState =
      next.pause?.reason === "operator_paused"
        ? "WAITING_FOR_USER"
        : next.pause?.reason === "operator_canceled"
          ? "CANCELED"
          : "FAILED";
    if (
      !isDeepStrictEqual(before, after) ||
      !isDeepStrictEqual(next.pipelineState, {
        ...previous.pipelineState,
        workflowState,
      })
    )
      throw workflowError("Retained Reviewer control refusal changed.");
    if (!matchesReviewerRefusalStop(previous, next, activity, after))
      throw workflowError(
        "Reviewer control refusal requires an operator stop settlement or resume.",
      );
    return;
  }
  if (after?.reviewControlRefusal === undefined) return;
  if (
    previous == null ||
    proof?.retiredCandidateReviewerRevision !== previous.revision ||
    after !== next.pause ||
    activity?.actor !== "runner" ||
    activity.phase !== "plan-execution" ||
    activity.kind !== "failed"
  )
    throw workflowError(
      "Reviewer control refusal lacks its retired candidate turn.",
    );
  // The retired turn cannot contribute any review or acceptance evidence.
  const { catalogReviewInfrastructureFingerprint: _, ...checkpoint } =
    previous.pipelineState;
  if (
    !isDeepStrictEqual(next.pipelineState, {
      ...checkpoint,
      workflowState: "FAILED",
    })
  )
    throw workflowError("Reviewer control refusal changed its checkpoint.");
}

// Compare catalog reservations in the same representation during migration.
function catalogTransitionPredecessor(previous, next, proof) {
  if (
    previous.pipelineStateVersion < 43 ||
    next.pipelineStateVersion > planExecutionPipeline.stateVersion ||
    (next.pipelineStateVersion < 46 &&
      previous.pipelineState.pendingClarificationAppend == null)
  )
    return previous;
  let current = previous;
  while (current.pipelineStateVersion < next.pipelineStateVersion) {
    const version = current.pipelineStateVersion;
    current = {
      ...current,
      pipelineState: planExecutionPipeline.migrations[version](current),
      pipelineStateVersion: version + 1,
    };
  }
  return current === previous
    ? previous
    : {
        ...current,
        pipelineState: bindFindingEvidenceMigration(
          previous,
          current.pipelineState,
          current.pipelineStateVersion,
          proof,
        ),
      };
}

function assertReadOnlyCatalogPause(
  previous,
  next,
  retryCode,
  turnStart,
  attempt,
) {
  const pause = next.pause?.operatorResume?.pause ?? next.pause;
  const prior = previous.pause?.operatorResume?.pause ?? previous.pause;
  if (
    pause?.code !== retryCode ||
    previous.modelCatalogResume != null ||
    prior?.code === retryCode
  )
    return;

  const match = /^([a-z-]+):read-only:(?:(plan-context):)?(.+)$/u.exec(
    pause.checkpoint,
  );
  if (match === null) return;
  const [, phase, narrative, purpose] = match;
  const before = previous.pipelineState;
  const refinement = [
    "commit-size",
    "effective-plan",
    "revision-validation",
  ].includes(phase);
  const policy = executionPolicy(before.settings);
  const allowed = refinement
    ? matchesRefinementOutputCheckpoint(before, {
        ...pause,
        checkpoint: `${phase}:read-only:${purpose}`,
      })
    : (purpose === "bootstrap" &&
        before.workflowState === "BOOTSTRAP" &&
        (pause.role === "worker" ||
          (pause.role === "reviewer" && policy.independentBootstrap))) ||
      (purpose === "arbitration" &&
        pause.role === "arbiter" &&
        (before.workflowState === "BOOTSTRAP"
          ? policy.bootstrapArbitration && before.bootstrapDisagreement != null
          : before.workflowState === "RESOLVE_FINDINGS" &&
            policy.arbitration)) ||
      (!narrative &&
        before.workflowState === "RESOLVE_FINDINGS" &&
        pause.role === "reviewer" &&
        policy.independentReview &&
        before.pendingDisputes?.length > 0 &&
        purpose === `commit:${before.currentStep}`) ||
      (!narrative &&
        before.workflowState === "FINALIZE" &&
        pause.role === "worker" &&
        before.pendingFinalizationCorrection != null &&
        purpose === `finalization-correction:${before.currentStep}`) ||
      (pause.role === "worker" &&
        ((purpose === "compatibility" && before.compatibilityCheckRequired) ||
          (purpose === "clarification" && before.workflowState === "CLARIFY")));
  const matchesAttempt = narrative
    ? matchesNarrativeCatalogAttempt(
        previous,
        pause,
        turnStart,
        attempt,
        phase,
        `plan-context:read-only:${purpose}`,
      )
    : previous.activeTurn?.phase === phase &&
      attempt?.role === pause.role &&
      attempt.checkpoint === pause.checkpoint &&
      (turnStart?.catalogCheckpoint === undefined ||
        turnStart.catalogCheckpoint === pause.checkpoint);
  if (
    !allowed ||
    phase !== roleProducingPhase(before, purpose) ||
    !matchesAttempt ||
    !isDeepStrictEqual(next.pipelineState, {
      ...before,
      workflowState: next.pipelineState.workflowState,
    }) ||
    !isDeepStrictEqual(previous.counters, next.counters)
  )
    throw new Error(
      "Catalog pause has no matching read-only plan-execution invocation.",
    );
  return true;
}

const PROGRESS_PUBLICATION_PAUSE = Object.freeze({
  reason: "environment_blocked",
  code: "ERR_PLAN_PROGRESS_PUBLICATION",
  explanation:
    "Runner could not publish this run's derived plan.progress.md. The saved checkpoint, frozen plan and completed work are preserved. Resolve the publication blocker before resuming: the progress path must be absent or a regular file carrying this run's ownership marker. When the task directory is inside the project repository, that destination and its publication temporaries must also be ignored and untracked. If an untracked artifact of another run or tool occupies the path, preserve that file outside the task directory. Never move or edit tracked content to clear the path.",
  evidence: Object.freeze([
    "Derived progress publication failed after the saved checkpoint was published.",
    "Runner never replaces a progress file that lacks this run's ownership marker.",
    "A null resume retries publication and fails again while the blocker remains.",
  ]),
});

// A refused derived publication pauses only checkpoints whose null resume
// reaches the generic saved-state restore. Pending effects, migration or
// rediscovery and trusted-failure retries keep their existing recovery.
function progressPublicationPause(run) {
  const state = run.pipelineState;
  if (
    !state.preflightComplete ||
    !PAUSE_RESUME_STATES.environment_blocked.includes(state.workflowState) ||
    state.pendingCommit !== null ||
    state.pendingEdit !== null ||
    state.pendingClarificationAppend !== null ||
    state.writableResult !== null ||
    state.validationScopeLegacy ||
    state.validationMigrationPending ||
    state.candidateMigrationPending ||
    needsCapabilityRediscovery(state) ||
    (state.workflowState === "RESOLVE_FINDINGS" &&
      state.finalizationResult?.status === "FAIL")
  )
    return null;
  return Object.freeze({
    pipelineState: { ...state, workflowState: "WAITING_FOR_USER" },
    pause: { ...PROGRESS_PUBLICATION_PAUSE, resumeState: state.workflowState },
  });
}

export const planExecutionPipeline = Object.freeze({
  id: PLAN_EXECUTION_PIPELINE_ID,
  assertOutputPreparation: assertCustomOutputPreparation,
  classifyStopCheckpoint,
  assertCatalogTransition(
    previous,
    next,
    activity,
    retryCode,
    turnStart,
    commitRejection,
    readOnlyAttempt,
    writableAttempt,
    _normalizeRunMigration,
    proof,
  ) {
    const before = catalogTransitionPredecessor(previous, next, proof);
    assertRestatementScopeContinuity(before, next);
    if (
      before !== previous &&
      !isDeepStrictEqual(
        next.pipelineState.validationMigrationDisagreement,
        before.pipelineState.validationMigrationDisagreement,
      )
    )
      throw new Error(
        "State migration cannot change a validation migration disagreement.",
      );
    if (before !== previous) {
      const append = before.pipelineState.pendingClarificationAppend;
      if (
        !isDeepStrictEqual(
          append,
          next.pipelineState.pendingClarificationAppend,
        )
      )
        throw new Error(
          "State migration changed the clarification append intent.",
        );
      if (
        append != null &&
        append.checkpoint.fingerprint !==
          appendCheckpointFingerprint(next, append.checkpoint.workflowState)
      )
        throw new Error(
          "State migration changed the clarification append checkpoint.",
        );
    }
    const commit = assertCatalogCommitTransition(
      before,
      next,
      activity,
      retryCode,
      turnStart,
      commitRejection,
    );
    const implementation = assertCatalogImplementationTransition(
      before,
      next,
      activity,
      retryCode,
    );
    const restatement = assertRestatementCatalogPause(
      before,
      next,
      retryCode,
      turnStart,
      readOnlyAttempt,
      writableAttempt,
    );
    const writableGate = assertWritableGateCatalogPause(
      before,
      next,
      retryCode,
    );
    const readOnlyGate = assertReadOnlyGateCatalogPause(
      before,
      next,
      retryCode,
      turnStart,
      readOnlyAttempt,
    );
    const migration = assertValidationMigrationCatalogPause(
      before,
      next,
      retryCode,
      turnStart,
      readOnlyAttempt,
    );
    return (
      commit ||
      implementation ||
      restatement ||
      writableGate ||
      readOnlyGate ||
      migration ||
      assertReadOnlyCatalogPause(
        before,
        next,
        retryCode,
        turnStart,
        readOnlyAttempt,
      )
    );
  },
  matchesAvailabilityRetirement: matchesWritableAvailabilityRetirement,
  readRestatementStart: (state) =>
    state.writableResult?.restatementStartedAfter,
  retainedScratchRestatement,
  matchesCatalogReservation(previous, next, binding) {
    const before = catalogTransitionPredecessor(previous, next);
    return (
      matchesCommitCatalogReservation(before, next, binding) ??
      matchesWritableCatalogReservation(before, next, binding) ??
      matchesGateCatalogReservation(before, next, binding) ??
      matchesValidationMigrationCatalogReservation(previous, next, binding)
    );
  },
  resolveStopBoundary,
  stateVersion: PLAN_EXECUTION_STATE_VERSION,
  migrations: Object.freeze({
    1: migratePlanExecutionStateV1,
    2: migratePlanExecutionStateV2,
    3: migratePlanExecutionStateV3,
    4: migratePlanExecutionStateV4,
    5: migratePlanExecutionStateV5,
    6: migratePlanExecutionStateV6,
    7: migratePlanExecutionStateV7,
    8: migratePlanExecutionStateV8,
    9: migratePlanExecutionStateV9,
    10: migratePlanExecutionStateV10,
    11: migratePlanExecutionStateV11,
    12: migratePlanExecutionStateV12,
    13: migratePlanExecutionStateV13,
    14: migratePlanExecutionStateV14,
    15: migratePlanExecutionStateV15,
    16: migratePlanExecutionStateV16,
    17: migratePlanExecutionStateV17,
    18: migratePlanExecutionStateV18,
    19: migratePlanExecutionStateV19,
    20: migratePlanExecutionStateV20,
    21: migratePlanExecutionStateV21,
    22: migratePlanExecutionStateV22,
    // Older rejections contain no availability proof. Never infer one.
    23: (run) =>
      Object.freeze({
        ...run.pipelineState,
        availabilityCorrectionCharged: false,
      }),
    24: migratePlanExecutionStateV24,
    25: migratePlanExecutionStateV25,
    26: migratePlanExecutionStateV26,
    27: migratePlanExecutionStateV27,
    28: migratePlanExecutionStateV28,
    29: migratePlanExecutionStateV29,
    30: migratePlanExecutionStateV30,
    31: migratePlanExecutionStateV31,
    32: migratePlanExecutionStateV32,
    33: migratePlanExecutionStateV33,
    34: (run) => {
      if (
        run.pipelineState.planKind !== "commit" ||
        run.pipelineState.customResults !== null
      )
        throw new PlanExecutionWorkflowError(
          "Legacy execution has no custom result authority.",
        );
      return Object.freeze({
        ...run.pipelineState,
        customCandidate: null,
        customWritePolicy: null,
        settings:
          run.pipelineState.settings === null
            ? null
            : { planKind: "commit", ...run.pipelineState.settings },
      });
    },
    // Preserve existing path/fallback decisions and consumed-effect evidence.
    35: (run) => Object.freeze({ ...run.pipelineState }),
    // Older rejections and pauses carry no adapter class. Never infer one.
    36: (run) => Object.freeze({ ...run.pipelineState }),
    // Do not infer a lost result or manufacture replay authority for old runs.
    37: (run) => Object.freeze({ ...run.pipelineState, writableResult: null }),
    38: migratePlanExecutionStateV38,
    // Basis-less saved reports, catalogs and pending corrections keep the
    // admission and bindings they were accepted under.
    39: (run) => Object.freeze({ ...run.pipelineState }),
    // Legacy records retain their facts and allowances; infer no policy-stop evidence.
    40: (run) =>
      Object.freeze({
        ...run.pipelineState,
        workReports: run.pipelineState.workReports ?? Object.freeze([]),
      }),
    // Legacy full baselines keep their exact comparison; new custom runs
    // persist a compact baseline that a version-41 runtime must refuse as skew.
    41: (run) => Object.freeze({ ...run.pipelineState }),
    42: (run) => {
      if (Object.hasOwn(run.pipelineState, "pendingClarificationAppend"))
        throw new PlanExecutionWorkflowError(
          "Legacy state cannot own a clarification append.",
        );
      return Object.freeze({
        ...run.pipelineState,
        pendingClarificationAppend: null,
      });
    },
    43: (run) => {
      if (Object.hasOwn(run.pipelineState, "clarificationRoot"))
        throw new PlanExecutionWorkflowError(
          "Legacy state cannot select clarification resources.",
        );
      // Preserve exact legacy repository ownership, including preflight-paused runs.
      return rebindClarificationAppend(run, {
        ...run.pipelineState,
        clarificationRoot:
          run.pipelineState.repositoryBaseline?.projectPath ?? null,
      });
    },
    // Retain historical checkpoints and allowances; migration grants no repair.
    44: (run) => {
      return rebindClarificationAppend(run, {
        ...run.pipelineState,
        writableResult: upgradeLegacyWritableResult(
          run.pipelineState.writableResult,
        ),
      });
    },
    45: migratePlanExecutionStateV45,
    46: ({ pipelineState }) => pipelineState,
    // Cross the withdrawn version only in memory.
    47: ({ pipelineState }) => pipelineState,
    48: ({ pipelineState }) => pipelineState,
    49: (run) => {
      assertFindingEvidenceVersion(run);
      const state = migrateLegacyFindingReviews(run.pipelineState);
      return state === run.pipelineState
        ? state
        : rebindClarificationAppend(run, state);
    },
    50: ({ pipelineState }) => pipelineState,
    // Shape only: no older checkpoint can hold a certified request.
    51: ({ pipelineState }) => {
      if (pipelineState.inventoryChangeCertificate != null)
        throw new PlanExecutionWorkflowError(
          "Legacy state cannot hold an inventory change certificate.",
        );
      return Object.freeze({
        ...pipelineState,
        inventoryChangeCertificate: null,
      });
    },
    52: ({ pipelineState }) => pipelineState,
  }),
  roles: ROLES,
  roleAccess: planKindPolicy("commit").roleAccess,
  workspace: planKindPolicy("commit").workspace,
  // Only the Git BOOTSTRAP pre-turn read of the frozen transcript may
  // reacquire controls once after a timestamp-only listing race.
  clarificationBootstrapReacquisition: true,
  writableTurnLoss: true,
  writableLossCheckpoint,
  resolveWorkspace: resolveExecutionWorkspace,
  initialRoleAccess: ({ workspacePolicy }) =>
    workspacePolicy ? ["read-only"] : undefined,
  resolveRoleAccess: ({ role, workspacePolicy }) =>
    planKindPolicy(workspacePolicy ? "custom" : "commit").roleAccess[role],
  resolveActiveRoles,
  settings: SETTINGS,
  validateSettings: commitSizeThreshold,
  taskInputs: TASK_INPUTS,
  runOptions: Object.freeze(["project", "task", "mode", "plan-kind", ...ROLES]),
  requiredRunOptions: Object.freeze(["project", "task"]),
  description:
    "Execute reviewed commit plans or criterion-driven custom steps.",
  projections: Object.freeze({
    clarification: projectClarification,
    pause: projectPause,
    planProgress: renderPlanProgress,
    status: projectStatus,
  }),
  validateResumeAction,
  assertInitialRun(run) {
    assertReviewControlRefusalTransition(null, run);
    assertRepairPauseTransition(null, run);
    assertFindingEvidenceTransition(null, run);
    assertInitialInventoryChange(run);
  },
  bindMigrationState: bindFindingEvidenceMigration,
  assertProposedTransition(
    previous,
    next,
    activity,
    proof,
    _completedReportRetired,
    matchesRunMigration,
    activeTurnStart,
  ) {
    assertReviewControlRefusalTransition(previous, next, activity, proof);
    assertRepairPauseTransition(previous, next, activity);
    assertInventoryChangeTransition(previous, next, activeTurnStart, activity);
    assertFindingEvidenceTransition(
      previous,
      next,
      activity,
      proof,
      matchesRunMigration,
    );
    if (preservesReviewerRetirement(previous, next, activity, proof))
      return { retiredCandidateReviewerRevision: next.revision };
    return (
      retiredCandidateReviewer(previous, next, activity, activeTurnStart) ??
      certifyLegacyFindingOverrides(previous, next, activity, proof)
    );
  },
  validateCheckpoint(run) {
    assertFindingEvidenceVersion(run);
    assertInventoryChangeCheckpoint(run);
    assertReviewControlRefusal(run);
    if (
      isEffectivePlanRepairPause(run.pause?.operatorResume?.pause ?? run.pause)
    )
      migrateRecoveryCheckpoint(run);
  },
  // A durable certificate or published request settles state-only and keeps
  // precedence over generic configuration and workspace recovery.
  responseBinding: inventoryChangeResponseBinding,
  certifiedProviderEpisodes,
  certifiedSettlement,
  hasPendingCertificate: (run) =>
    run.pipelineState?.inventoryChangeCertificate != null,
  retainsWorkspaceBlocker: isInventoryChangeBlocker,
  progressPublicationPause,
  quiescentCheckpoint: ({ pipelineState: state }) =>
    state.pendingEdit === null &&
    state.pendingClarificationAppend === null &&
    state.pendingCommit === null &&
    !["correcting", "consumed"].includes(state.writableResult?.stage),
  async prepareRecovery(run, history) {
    await prepareLegacyConfirmationRecovery(
      run,
      history,
      migrateRecoveryCheckpoint,
    );
    await prepareImplementationRecovery(
      run,
      history,
      migrateRecoveryCheckpoint,
    );
    await prepareWritableResultRecovery(run, history);
  },
  workflow: Object.freeze({
    createState: createPlanExecutionState,
    run: runPlanExecution,
    validateRun,
  }),
});
