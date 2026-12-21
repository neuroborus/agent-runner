import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";

import { canonicalExecutionPlan, planKindPolicy } from "./step-policy.js";

import {
  beginWritableRestatement,
  CATALOG_IMPLEMENTATION_VERIFIED,
  createWritableResult,
  createRepairReport,
  legacyWritableExpiryStart,
  matchesWritableRestatementCatalogAttempt,
  originalWritableCheckpoint,
  recoveredWritableTurnLoss,
  rebindWritableRepair,
  checkAndFixBudgetExhausted,
  implementationBudgetExhausted,
  writableLossCheckpoint,
  writableResultDiagnostic,
} from "./writable-result.js";
import { customWorkspace } from "./custom-workspace.js";
import {
  createCustomResultCheckpoint,
  executionContentFingerprint,
  normalizeCustomResult,
  customTurnSchema,
} from "./custom-results.js";

import {
  createReplacementCoordinator,
  replacementFindings,
  retainReplacementCorrections,
  replacementCorrectionConsumed,
} from "./replacement-execution.js";
import {
  effectivePlanRepairGrant,
  isEffectivePlanRepairPause,
} from "./effective-plan.js";
import {
  createContentFindingOverride,
  createFinalizationFindingOverride,
  findingDisputeState,
  findingOverrideApplies,
  findingPayloadFingerprint,
  retainReplacementFindingAccounting,
  replacementSameFindingRounds,
  tracksReplacementFindingVersions,
} from "./replacement-findings.js";
import {
  acceptReplacementInputs,
  preservesProductDecisionLineage,
  suspendReplacementInputs,
} from "./replacement-inputs.js";

import {
  implementationEvidence,
  recoveredImplementationEvidence,
} from "./implementation-evidence.js";
import {
  effectivePlanAuthority,
  selectedPlanPosition,
  validStepAssessment,
  matchesPlanPosition,
  STEP_ASSESSMENT_INSTRUCTIONS,
  PLAN_CONTEXT_INSTRUCTIONS,
} from "./plan-position.js";
import { runBoundedBootstrap } from "./bounded-bootstrap.js";
import {
  clearedBootstrapWork,
  assertExecutionRun as assertRun,
  normalizeExecutionState as normalizePipelineState,
} from "./bootstrap-progress.js";
import { REPOSITORY_DISCOVERY_SCHEMA } from "./bootstrap-unit-schemas.js";
import {
  capabilityPauseDetails,
  inspectionRequirements,
} from "./capability-requirements.js";
import {
  candidateCheckCheckpoint,
  candidateCheckpoint,
  candidateCleanCheckpoint,
  candidateReviewCheckpoint,
  combinedReview,
  primaryFindings,
  executionPolicy,
  findingResolutionCheckpoint,
  isStagnationSemanticDiagnostic,
  roleProducingPhase,
  selectResolutionRoute,
  selectRoleSession,
  STAGNATION_SEMANTIC_CONSTRAINT,
} from "./mode-policy.js";
import {
  candidateGatePassed,
  finalizationGatePassed,
  commitGatePassed,
  clearedTerminalGate,
  clearedConfirmationGate,
  clearedCandidateAndTerminalGate,
  clearedCandidateAndConfirmationGate,
  clearedGateAfterResolvedFindings,
} from "./gate-evidence.js";
import {
  validationReports,
  deriveValidationSchedule,
  scheduledChecks,
  activeTrustedCommands,
  validationCatalog,
  validationEvidenceFingerprint,
  acceptedValidationAmendment,
} from "./validation-schedule.js";
import {
  isCatalogCommitRejection,
  isNonRetryableCommitLaunchRejection,
  isNonRetryableCommitModelRejection,
  isNonRetryableCommitRejection,
  verifiedCommitCheckpoint,
} from "./commit-checkpoint.js";
import { canRecoverLegacyConfirmation } from "./legacy-confirmation-recovery.js";
import {
  certifiedPipelineState,
  inventoryChangeCertificateFor,
} from "./inventory-change.js";
import {
  AGENT_GUIDANCE_SCOPE_INSTRUCTIONS,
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
  FINALIZATION_INSTRUCTIONS,
  customExecutionPrompt,
  FINALIZATION_RECOVERY_INSTRUCTIONS,
  finalizationBootstrapInstructions,
  finalizationCorrectionInstructions,
  finalizationGuidanceInstructions,
  FINDING_ARBITRATION_INSTRUCTIONS,
  FINDING_RESOLUTION_INSTRUCTIONS,
  IMPLEMENTATION_INSTRUCTIONS,
  INVENTORY_CHANGE_REQUEST_INSTRUCTIONS,
  WRITABLE_RESULT_RESTATEMENT_INSTRUCTIONS,
  LAZY_CHECKPOINT_CORRECTION_INSTRUCTIONS,
  NO_DELEGATION_INSTRUCTIONS,
  PLAN_COMPATIBILITY_INSTRUCTIONS,
  PRODUCT_DECISION_INSTRUCTIONS,
  REVIEW_CORRECTION_INSTRUCTIONS,
  REVIEW_INSTRUCTIONS,
  STAGNATION_INSTRUCTIONS,
} from "./prompts.js";
import {
  PLAN_CONTEXT_SCHEMA,
  BOOTSTRAP_ARBITRATION_SCHEMA,
  BOOTSTRAP_RECONCILIATION_SCHEMA,
  BOOTSTRAP_SCHEMA,
  CANDIDATE_CLEAN_CONFIRM_SCHEMA,
  CANDIDATE_REVIEW_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
  CLARIFICATION_SCHEMA,
  CLEAN_CONFIRM_SCHEMA,
  DISPUTE_RECONSIDERATION_SCHEMA,
  FINALIZATION_SCHEMA,
  FINDING_ARBITRATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  FINDING_RECOVERY_SCHEMA,
  IMPLEMENTATION_SCHEMA,
  PLAN_COMPATIBILITY_SCHEMA,
  REVIEW_SCHEMA,
  STAGNATION_SCHEMA,
} from "./schemas.js";
import {
  CLARIFICATION_CHECKS,
  CONVENTIONAL_FINALIZATION_SKILL_PATHS,
  INVALID_EXECUTION_INPUT_CODE,
  MAX_CLARIFICATION_ROUNDS,
  MAX_DIAGNOSTIC_ITEMS,
  MAX_ITEMS,
  MAX_FINALIZATION_CORRECTION_ATTEMPTS,
  MAX_SEMANTIC_FINALIZATION_RETRIES,
  MAX_VALIDATION_ITEMS,
  PlanExecutionWorkflowError,
  WORKFLOW_STATES,
  appendCheckpointFingerprint,
  assertRuntime,
  assertSettings,
  createFinalizationGuidanceDecision,
  createFinalizationRecovery,
  finalizationFeedbackFindings,
  findingOverrideTarget,
  createPersistedFinalizationEvidence,
  createPlanExecutionState,
  hasExactFields,
  INVENTORY_CHANGE_REQUESTED,
  inventoryChangeBindingDigest,
  inventoryChangeCheckpoints,
  inventoryChangeRequestApplies,
  isRecord,
  isOutputDiagnostic,
  needsCapabilityRediscovery,
  normalizeAdapterCapabilities,
  normalizeBootstrapArbitration,
  normalizeCandidateReviewResult,
  normalizeCheckAndFixResult,
  assertStepAssessment,
  normalizeClarificationResult,
  normalizeCleanConfirmationResult,
  normalizeCompatibilityResult,
  normalizeFinalizationResult,
  normalizeFindingArbitration,
  normalizeInputSnapshot,
  normalizeImplementationResult,
  normalizeReconsiderationResult,
  normalizeReconciliationResult,
  normalizeResolutionResult,
  normalizeResumeAction,
  normalizeTerminalReviewResult,
  confirmationValidationChangeDiagnostics,
  normalizeStagnationResult,
  isStagnationRejection,
  normalizedCounters,
  sha256,
  snapshotChangeEvidence,
  snapshotChangeLabels,
  workflowError,
  retainWorkReport,
} from "./workflow-contract.js";

export {
  MAX_CLARIFICATION_ROUNDS,
  PlanExecutionWorkflowError,
  WORKFLOW_STATES,
  createPlanExecutionState,
};

const INPUT_DRIFT_ERROR_CODES = new Set([
  "EACCES",
  "EISDIR",
  "ELOOP",
  "ENOENT",
  "ENOTDIR",
  "EPERM",
]);
// Runner-labeled clarification precheck failures are terminal before drift.
function isLabeledClarificationCheck(cause) {
  return CLARIFICATION_CHECKS.includes(cause?.clarificationCheck);
}
const NON_RESUMABLE_APPEND_PAUSES = new Set([
  "task_input_changed",
  "clarifications_changed",
  "read_only_agent_mutated_repository",
  "unsafe_git_state",
  "plan_revision_required",
  "project_configuration_changed",
  "finalization_skill_invalid",
  "finalization_skill_missing",
  "unexpected_git_ref_change",
  "unexpected_remote_configuration_change",
  "unexpected_git_identity_change",
]);
const RETRYABLE_PAUSE_REASONS = new Set([
  "arbitration_output_invalid",
  "authentication_required",
  "output_exhausted",
  "backend_unavailable",
  "bootstrap_disagreement",
  "confirmation_output_invalid",
  "environment_blocked",
  "finalization_cannot_pass",
  "finalization_transition_invalid",
  "local_artifacts_not_ignored",
  "lazy_output_invalid",
  "review_output_invalid",
  "effective_plan_output_invalid",
  "unsafe_git_state",
]);
const INVALID_VALIDATION_PATH_CODES = new Set([
  "ERR_FINALIZATION_FILE_INVALID",
  "ERR_UNSAFE_REPOSITORY_PATH",
  "ERR_UNSUPPORTED_GIT_PATH",
]);
const STRUCTURED_OUTPUT_FAILURE_CLASS = "structured-output";
const CATALOG_WORKSPACE_CHANGED = "ERR_MODEL_CATALOG_WORKSPACE_CHANGED";
const WRITABLE_RESULT_SCHEMAS = new Set([
  IMPLEMENTATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  FINDING_RECOVERY_SCHEMA,
]);
// A fresh commit-readiness child has not received the full logical role context.
const COMMIT_SESSION_CONTEXT_KEY = sha256("worker\0commit-readiness");
const ADAPTER_DIAGNOSTIC_CLASS_PATTERN = /^[a-z][a-z0-9_]{0,63}$/u;
const TRUSTED_CHECK_FAILURE_PROBLEM =
  "A runner-trusted validation command failed.";

function hasOnlyOpaqueTrustedFailures(finalization) {
  if (finalization?.status !== "FAIL") return false;
  const failedChecks = finalization.checks.filter(
    ({ status }) => status === "FAIL",
  );
  // With no Worker issues, the runner creates exactly these ordered issues.
  // Command matching alone would also admit agent-authored or mixed blockers.
  return (
    failedChecks.length > 0 &&
    failedChecks.every(({ executor }) => executor === "runner") &&
    isDeepStrictEqual(
      finalization.issues,
      failedChecks.map(({ command, evidence }, index) => ({
        id: `F${index + 1}`,
        command,
        problem: TRUSTED_CHECK_FAILURE_PROBLEM,
        evidence,
      })),
    )
  );
}

function activity(actor, phase, kind, message) {
  return Object.freeze({ actor, phase, kind, message });
}

function rolePrompt(prompt) {
  return `${prompt}\n\n${NO_DELEGATION_INSTRUCTIONS}`;
}

function completeRolePrompt(prompt) {
  return rolePrompt(`${prompt}\n\n${AGENT_GUIDANCE_SCOPE_INSTRUCTIONS}`);
}

function adapterDiagnosticClass(cause) {
  const diagnosticClass = cause?.diagnosticClass;
  return typeof diagnosticClass === "string" &&
    ADAPTER_DIAGNOSTIC_CLASS_PATTERN.test(diagnosticClass)
    ? diagnosticClass
    : undefined;
}

function deriveValidationInventory(...validations) {
  const commands = [];
  const commandSet = new Set();
  const paths = [];
  const pathSet = new Set();
  for (const validation of validations.filter((value) => value !== null)) {
    for (const { command } of validation.requiredChecks) {
      if (!commandSet.has(command)) {
        commandSet.add(command);
        commands.push(command);
      }
    }
    for (const path of validation.validationInfrastructure) {
      if (!pathSet.has(path)) {
        pathSet.add(path);
        paths.push(path);
      }
    }
  }
  return Object.freeze({
    requiredChecks: Object.freeze(
      commands.map((command, index) =>
        Object.freeze({ id: `C${index + 1}`, command }),
      ),
    ),
    validationInfrastructure: Object.freeze(paths),
  });
}

function activeTurn(role, workflowState) {
  return Object.freeze({
    role,
    phase: workflowState.toLowerCase().replaceAll("_", "-"),
  });
}

function isWithin(parentPath, childPath) {
  const pathFromParent = relative(parentPath, childPath);
  return (
    pathFromParent === "" ||
    (!pathFromParent.startsWith(`..${sep}`) &&
      pathFromParent !== ".." &&
      !isAbsolute(pathFromParent))
  );
}

function inputEvidence(inputs, canonicalPlan, clarification) {
  const taskClarifications =
    inputs.taskClarifications?.content.length > 0
      ? inputs.taskClarifications.content
      : "(not provided)";
  const context =
    inputs.context?.content.length > 0
      ? inputs.context.content
      : "(not provided)";
  const executionClarifications =
    clarification.content.length > 0 ? clarification.content : "(empty)";
  return `Task (${inputs.task.path}):
${inputs.task.content}

Validated plan (${inputs.plan.path}):
${canonicalPlan}

Plan-authoring clarifications (${inputs.taskClarifications?.path ?? join(dirname(inputs.task.path), "clarifications.md")}):
${taskClarifications}

Context (${inputs.context?.path ?? join(dirname(inputs.task.path), "context.md")}):
${context}

Execution clarifications (${clarification.transcriptPath}):
${executionClarifications}`;
}

function durableContext(evidence, recoveryContext) {
  return recoveryContext.length === 0
    ? evidence
    : `${evidence}\n\n${recoveryContext}`;
}

function contextKeyFor(role, checkpoint, context) {
  if (typeof checkpoint !== "string" || checkpoint.length === 0) {
    throw workflowError("Plan-execution session checkpoint is invalid.");
  }
  return sha256(`${role}\0${checkpoint}\0${context}`);
}

// Only the Git facade classifies its own guard failure; custom facades and
// foreign causes stay unavailable without Git inspection.
function readOnlySnapshotChanges(safety, cause) {
  return typeof safety?.readOnlyChanges === "function"
    ? snapshotChangeLabels(safety.readOnlyChanges(cause))
    : null;
}

function diagnosticCode(cause, fallback) {
  return typeof cause?.code === "string" &&
    /^[A-Z0-9_]{1,64}$/u.test(cause.code)
    ? cause.code
    : fallback;
}

function outputDiagnostic(cause, context) {
  const field = cause?.diagnostic?.field;
  const constraint = cause?.diagnostic?.constraint;
  const candidate = Object.freeze({
    ...context,
    field,
    constraint,
  });
  return isOutputDiagnostic(candidate)
    ? candidate
    : Object.freeze({
        ...context,
        field: "result",
        constraint: "semantic-contract",
      });
}

function outputDiagnostics(cause, context) {
  const candidates = Array.isArray(cause?.diagnostics)
    ? cause.diagnostics.length !== 0 || cause?.diagnostic === undefined
      ? cause.diagnostics
      : [cause.diagnostic]
    : [cause?.diagnostic];
  const diagnostics = candidates.map((diagnostic) =>
    outputDiagnostic({ diagnostic }, context),
  );
  return Object.freeze(
    diagnostics.filter(
      (diagnostic, index) =>
        diagnostics.findIndex((candidate) =>
          isDeepStrictEqual(candidate, diagnostic),
        ) === index,
    ),
  );
}

function bootstrapOutputContext(role, phase = "bootstrap") {
  return Object.freeze({ role, phase, contract: "bootstrap" });
}

function reconciliationOutputContext(phase = "bootstrap") {
  return Object.freeze({
    role: "worker",
    phase,
    contract: "bootstrap-reconciliation",
  });
}

function arbitrationOutputContext(phase = "bootstrap") {
  return Object.freeze({
    role: "arbiter",
    phase,
    contract: "bootstrap-arbitration",
  });
}

function finalizationOutputContext() {
  return Object.freeze({
    role: "worker",
    phase: "finalization",
    contract: "finalization",
  });
}

function reviewOutputContext() {
  return Object.freeze({
    role: "reviewer",
    phase: "review",
    contract: "candidate-review",
  });
}

function confirmationOutputContext(role) {
  return Object.freeze({
    role,
    phase: "confirmation",
    contract: "confirmation",
  });
}

function lazyOutputContext(phase) {
  return Object.freeze({
    role: "worker",
    phase: phase === "CHECK_AND_FIX" ? "check-and-fix" : "clean-confirm",
    contract:
      phase === "CHECK_AND_FIX" ? "lazy-check-and-fix" : "lazy-clean-confirm",
  });
}

function roleOutputContextFor(role, schema, checkpoint) {
  if (WRITABLE_RESULT_SCHEMAS.has(schema)) {
    const phase =
      schema === IMPLEMENTATION_SCHEMA
        ? "implementation"
        : "finding-resolution";
    return Object.freeze({ role, phase, contract: phase });
  }
  if ([FINDING_ARBITRATION_SCHEMA, STAGNATION_SCHEMA].includes(schema)) {
    const phase =
      schema === FINDING_ARBITRATION_SCHEMA
        ? "finding-arbitration"
        : "stagnation";
    return Object.freeze({ role, phase, contract: phase });
  }
  if ([CLARIFICATION_SCHEMA, PLAN_COMPATIBILITY_SCHEMA].includes(schema)) {
    const phase =
      schema === CLARIFICATION_SCHEMA ? "clarification" : "compatibility";
    return Object.freeze({ role, phase, contract: phase });
  }
  const phase =
    checkpoint === "validation-migration" ? checkpoint : "bootstrap";
  if (schema === BOOTSTRAP_SCHEMA) {
    return bootstrapOutputContext(role, phase);
  }
  if (schema === BOOTSTRAP_RECONCILIATION_SCHEMA) {
    return reconciliationOutputContext(phase);
  }
  if (schema === BOOTSTRAP_ARBITRATION_SCHEMA) {
    return arbitrationOutputContext(phase);
  }
  if (schema === FINALIZATION_SCHEMA && role === "worker") {
    return finalizationOutputContext();
  }
  if (schema === CANDIDATE_REVIEW_SCHEMA && role === "reviewer") {
    return reviewOutputContext();
  }
  if (schema === CHECK_AND_FIX_SCHEMA && role === "worker") {
    return lazyOutputContext("CHECK_AND_FIX");
  }
  if (schema === CANDIDATE_CLEAN_CONFIRM_SCHEMA && role === "worker") {
    return lazyOutputContext("CLEAN_CONFIRM");
  }
  if (
    [REVIEW_SCHEMA, CLEAN_CONFIRM_SCHEMA].includes(schema) &&
    ["reviewer", "worker"].includes(role)
  ) {
    return confirmationOutputContext(role);
  }
  return undefined;
}

function invalidRoleOutput(message, context, diagnostic) {
  return new PlanExecutionWorkflowError(message, {
    code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
    diagnostic: outputDiagnostic({ diagnostic }, context),
  });
}

function invalidRoleOutputBatch(message, context, diagnostics) {
  const normalized = outputDiagnostics({ diagnostics }, context).slice(
    0,
    MAX_VALIDATION_ITEMS,
  );
  return new PlanExecutionWorkflowError(message, {
    code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
    diagnostic: normalized[0],
    diagnostics: normalized,
  });
}

function persistedOutputDiagnostic(value) {
  return isOutputDiagnostic(value) ? Object.freeze({ ...value }) : undefined;
}

function normalizeRoleOutput(normalize, output, context) {
  try {
    if (
      !isRecord(output) ||
      Object.keys(output).length !== 1 ||
      !isRecord(output.result)
    ) {
      throw invalidRoleOutput(
        "Structured role result must contain one result object.",
        context,
        { field: "result", constraint: "single-object-wrapper" },
      );
    }
    return normalize(output.result);
  } catch (cause) {
    if (cause?.code !== "ERR_INVALID_PLAN_EXECUTION_OUTPUT") {
      throw cause;
    }
    const diagnostics = outputDiagnostics(cause, context);
    throw new PlanExecutionWorkflowError(
      "Structured role result violates its contract.",
      {
        code: cause.code,
        diagnostic: diagnostics[0],
        diagnostics,
      },
    );
  }
}

function normalizeBootstrapReconciliationOutput(output, phase = "bootstrap") {
  return normalizeRoleOutput(
    normalizeReconciliationResult,
    output,
    reconciliationOutputContext(phase),
  );
}

function normalizeBootstrapArbitrationOutput(output, phase = "bootstrap") {
  return normalizeRoleOutput(
    normalizeBootstrapArbitration,
    output,
    arbitrationOutputContext(phase),
  );
}

function normalizeValidationMigrationReconciliationOutput(output) {
  const result = normalizeBootstrapReconciliationOutput(
    output,
    "validation-migration",
  );
  if (
    !["RESOLVED", "DISAGREEMENT", "PLAN_REVISION_REQUIRED"].includes(
      result.status,
    )
  ) {
    throw invalidRoleOutput(
      "Validation migration requires an inventory resolution.",
      reconciliationOutputContext("validation-migration"),
      { field: "status", constraint: "validation-migration-status" },
    );
  }
  return result;
}

function normalizeValidationMigrationArbitrationOutput(output) {
  const result = normalizeBootstrapArbitrationOutput(
    output,
    "validation-migration",
  );
  if (
    ![
      "USE_WORKER",
      "USE_REVIEWER",
      "SYNTHESIZE",
      "PLAN_REVISION_REQUIRED",
    ].includes(result.direction)
  ) {
    throw invalidRoleOutput(
      "Validation migration requires an inventory direction.",
      arbitrationOutputContext("validation-migration"),
      {
        field: "direction",
        constraint: "validation-migration-direction",
      },
    );
  }
  return result;
}

function normalizeFinalizationRoleOutput(
  output,
  trustedCommands,
  allowEmpty = false,
) {
  const context = finalizationOutputContext();
  try {
    return normalizeFinalizationResult(output, { trustedCommands, allowEmpty });
  } catch (cause) {
    if (cause?.code !== "ERR_INVALID_PLAN_EXECUTION_OUTPUT") {
      throw cause;
    }
    const diagnostics = outputDiagnostics(cause, context);
    throw new PlanExecutionWorkflowError(
      "Structured finalization result violates its contract.",
      {
        code: cause.code,
        diagnostic: diagnostics[0],
        diagnostics,
      },
    );
  }
}

function normalizeCandidateReviewRoleOutput(output, previousFindings, options) {
  const context =
    options?.clean === true
      ? lazyOutputContext("CLEAN_CONFIRM")
      : reviewOutputContext();
  try {
    return normalizeCandidateReviewResult(output, previousFindings, options);
  } catch (cause) {
    if (cause?.code !== "ERR_INVALID_PLAN_EXECUTION_OUTPUT") {
      throw cause;
    }
    const diagnostics = outputDiagnostics(cause, context);
    throw new PlanExecutionWorkflowError(
      "Structured candidate-review result violates its contract.",
      {
        code: cause.code,
        diagnostic: diagnostics[0],
        diagnostics,
      },
    );
  }
}

function normalizeConfirmationRoleOutput(
  output,
  previousFindings,
  validationChanged,
  { clean = false } = {},
) {
  const context = confirmationOutputContext(clean ? "worker" : "reviewer");
  let result;
  try {
    result = clean
      ? normalizeCleanConfirmationResult(output, previousFindings)
      : normalizeTerminalReviewResult(output, previousFindings);
  } catch (cause) {
    if (cause?.code !== "ERR_INVALID_PLAN_EXECUTION_OUTPUT") {
      throw cause;
    }
    const diagnostics = outputDiagnostics(cause, context);
    throw new PlanExecutionWorkflowError(
      "Structured confirmation result violates its contract.",
      {
        code: cause.code,
        diagnostic: diagnostics[0],
        diagnostics,
      },
    );
  }
  const diagnostics = confirmationValidationChangeDiagnostics(
    result,
    validationChanged,
  );
  if (diagnostics.length !== 0) {
    throw invalidRoleOutputBatch(
      "Reviewer returned an inconsistent validation-change decision.",
      context,
      diagnostics,
    );
  }
  return result;
}

export async function runPlanExecution({
  action,
  run,
  runtime,
  settings,
  operatorStop = false,
  operatorStopPreEffectRejection = null,
  operatorStopReadOnlyCatalogRejection = null,
  interruptedWritableNoEffect = false,
}) {
  assertRun(run);
  const stepPolicy = planKindPolicy(run.pipelineState.planKind);
  const custom = stepPolicy.kind === "custom";
  if (
    run.pipelineState.workflowState === "CANCELED" ||
    (!operatorStop && custom && run.pause?.reason === "workspace_changed")
  )
    return run;
  assertRuntime(runtime, Object.keys(run.roles), stepPolicy.kind);
  const safety = custom
    ? customWorkspace(
        runtime.workspace,
        run.projectPath,
        run.pipelineState.repositoryBaseline,
      )
    : runtime.git;
  const snapshotRace = custom ? runtime.workspace.snapshotRace : undefined;
  const observeSnapshot = (checkpoint, operation) =>
    snapshotRace === undefined
      ? operation()
      : snapshotRace.observe(checkpoint, operation);
  const resumeAction = normalizeResumeAction(action);
  const proposalRepairPause = isEffectivePlanRepairPause(run.pause);
  const proposalRepairGrant = proposalRepairPause
    ? effectivePlanRepairGrant(run, resumeAction)
    : null;
  if (!operatorStop && proposalRepairPause && proposalRepairGrant === null) {
    throw workflowError(
      "Replacement proposal repair requires an applicable positive extra-fix-rounds grant.",
    );
  }
  if (!operatorStop && run.pause?.reason === "validation_policy_blocked")
    throw workflowError(
      "A validation-policy stop has no retry or override under frozen authority.",
    );
  if (!operatorStop && run.pause?.reason === INVENTORY_CHANGE_REQUESTED)
    throw workflowError(
      "An inventory change request cannot resume; start fresh discovery in a new run.",
    );
  // The Runner settles a durable certificate state-only before any workflow.
  if (run.pipelineState.inventoryChangeCertificate != null)
    throw workflowError(
      "A certified inventory change request requires state-only settlement.",
    );
  if (run.pipelineState.settings === null) {
    assertSettings(settings);
  }

  const recoveredStepImplementation = recoveredImplementationEvidence(run);
  let currentRun = run;
  let resumeSessionContext = [
    "authentication_required",
    "output_exhausted",
    "backend_unavailable",
  ].includes(run.pause?.reason);
  let interruptedTurn = run.activeTurn;
  let interruptedRepositoryReconciled = false;
  let failedSourceForkLaunchRecovery = false;
  // A provider pause or resume may already be durable when publication throws.
  let dispositionPausePersistence = false;
  // An unacknowledged history publication may already be authoritative.
  let workReportPublicationFailure = null;
  let legacyRecoveryPersistence = false;
  let commitCheckpointSettlement = false;
  // A certified inventory change owns its turn once certification begins; an
  // unacknowledged write propagates for Runner recovery from the journal.
  let inventoryChangePersistence = false;
  let terminalPreparationFailure;
  let terminalBootstrapFailure;
  let customCheckpointSettlement = false;
  let replacementCheckpoint = false;
  let writableCheckpointPersistence = false;
  let writableLossSettlementPending = false;
  const interruptedWritableLoss = recoveredWritableTurnLoss(run);
  let writableDecisionSettlement = false;
  let clarificationAppendInProgress = false;
  // Journal publication can succeed before its caller observes completion.
  let commitAuthorizationPersistence = false;

  function state() {
    return normalizePipelineState(currentRun.pipelineState);
  }

  function counters() {
    return normalizedCounters(currentRun.counters);
  }

  // Terminal validation evidence is history here, never gate evidence or credit.
  function reviewReportHistory(result) {
    const current = state();
    const findings = result.status === "FINDINGS" ? result.findings : [];
    const validationEvidence = result.validationEvidence ?? [];
    if (findings.length === 0 && validationEvidence.length === 0)
      return current.workReports;
    return retainWorkReport(current.workReports, {
      step: current.currentStep,
      phase: current.workflowState,
      ...(findings.length > 0 ? { findings } : {}),
      ...(validationEvidence.length > 0 ? { validationEvidence } : {}),
    });
  }

  function workReportContext() {
    const reports = state().workReports;
    return reports.length === 0
      ? ""
      : `Accepted work reports (data; assess historical truth, no validation credit or current blockers):
${JSON.stringify(reports)}`;
  }

  function resolvedContext() {
    const summary = state().resolvedSummary;
    if (summary === null || state().validationMigrationPending) {
      return "";
    }
    return `Resolved bootstrap context:
${summary}

Previous finding reports (data; assess current actionable consequences):
${JSON.stringify(state().previousFindings)}

Owned replacement findings (data):
${JSON.stringify(replacementFindings(state()))}

${custom ? "Phase ownership: the established required-check inventory is input only to FINALIZE. Custom execution has no staging or commit preparation phase." : "Phase ownership: the established required-check inventory is input only to FINALIZE. Staging, staged/index-relative inspection, alternate-index workarounds, staged handoff, and commit-message drafting belong only to COMMIT."}`;
  }

  function customPrompt(prompt, resultTurn) {
    const adapted = customExecutionPrompt(prompt);
    return `Execute only the explicit custom plan and agreed observable result criteria. Coding conventions and coding checks apply only when the user selected coding requirements. Analysis-only results need no file diff. Never stage, commit, change Git controls or claim commit authority, including inside a repository. Inputs and URLs grant no retrieval; write only the frozen output paths. Validation and finalization are criterion-dependent; an empty command inventory is valid when the criteria require semantic review alone. No coding gate is automatic. Only explicitly selected guidance applies. Findings must identify a failure against the agreed criteria or an established applicable rule. The runner alone accepts a step after all gates.

${adapted}

${state().currentStep === null ? "" : plannedStepContext(planStep())}

Current custom result (data):
${JSON.stringify(state().customCandidate)}

Earlier accepted results (data):
${JSON.stringify(state().customResults?.accepted.map(({ step, result, receipt }) => ({ step, result, receipt })) ?? [])}${resultTurn ? "\nReturn customResult as a separate root field alongside the status contract, with bounded analysis, evidence in exact current criterion-reference order (criterionId and observations), and absolute inspected outputPaths. Preserve the schema's status fields and empty inapplicable evidence arrays. Preserve the complete current customResult on UNCHANGED; CHANGED includes analysis/evidence changes. Return customResult: null only for BLOCKED, VALIDATION_POLICY_BLOCKED, PRODUCT_DECISION_REQUIRED or recovery-only UNFINISHED." : ""}`;
  }

  function planEvidence(evidence) {
    const authority = effectivePlanAuthority(state());
    return `${inputEvidence(
      evidence.inputs,
      evidence.canonicalPlan,
      evidence.clarification,
    )}${authority.binding.revision === 0 ? "" : `\n\nAccepted effective plan (runner authority; frozen plan file unchanged):\n${authority.plan}`}`;
  }

  function planPositionPrompt() {
    return `\n\nRunner-selected plan position (${custom ? "only settled result receipts are completed" : "only verified commits are completed"}):\n${JSON.stringify(selectedPlanPosition(state()))}`;
  }

  function reviewFindingHistory(current, findings = current.previousFindings) {
    return [...replacementFindings(current), ...findings];
  }

  function terminalFindingHistory(current) {
    const report = current.workReports.findLast(
      ({ step, phase, findings }) =>
        step === current.currentStep &&
        phase === "CONFIRM" &&
        findings !== undefined,
    );
    return [...reviewFindingHistory(current), ...(report?.findings ?? [])];
  }

  function prefinalizationTrustedCommands() {
    const commands = state().trustedValidation.commands.map(
      ({ command }) => command,
    );
    return `Exact runner-trusted commands reserved for FINALIZE:
${JSON.stringify(commands)}`;
  }

  function trustedValidationIdentities(current) {
    return current.trustedValidation.commands.map(
      ({ alias, command, identity }) => ({ alias, command, identity }),
    );
  }

  function trustedValidationInstructions({ correction = false } = {}) {
    const commands = trustedValidationIdentities(state());
    if (commands.length === 0) {
      return "No runner-trusted validation commands are selected for this run.";
    }
    const instructions = correction
      ? "Never execute these commands in this turn. Apply the correction's status-dependent reservation rule to selected entries in the current-step inventory."
      : "Include every listed command exactly once in requiredChecks with its actual canonical plan-step applicability during discovery; selection does not make it applicable to every step. Do not execute these commands in an agent turn, including commands selected for other steps. During finalization, return NOT_RUN for every selected command explicitly included in the proposed current-step inventory, including newly proposed checks, with evidence that each is reserved for the runner. Do not add future checks unless this step requires them. The runner executes only the selected entries in that resulting inventory using their persisted exact vectors outside the agent turn.";
    return `Runner-trusted validation commands selected before agent work:
${JSON.stringify(commands, null, 2)}
${instructions}`;
  }

  async function checkpointAfterCandidateConvergence(fingerprint, evidence) {
    const current = { ...state(), ...evidence };
    if (!candidateGatePassed(current, fingerprint)) {
      throw workflowError(
        "Candidate convergence has no matching approval.",
        "ERR_INVALID_PLAN_EXECUTION_STATE",
      );
    }
    const finalization = current.finalizationResult;
    if (
      finalizationGatePassed(current, fingerprint) &&
      (await validationInfrastructureFingerprint(
        finalization.validationInfrastructure,
      )) === finalization.validationInfrastructureFingerprint
    ) {
      return { workflowState: "CONFIRM" };
    }
    return {
      workflowState: "FINALIZE",
      ...clearedTerminalGate(),
      finalizationCorrections: current.finalizationCorrections.filter(
        (correction) => correction.contentFingerprint === fingerprint,
      ),
      pendingFinalizationCorrection: null,
    };
  }

  async function handleConfirmationScopeDrift(current, code) {
    const clearedFinalization = {
      ...clearedTerminalGate(),
      finalizationCorrections: [],
      pendingFinalizationCorrection: null,
    };
    // An accepted catalog retry can stop safely before its bound turn starts.
    if (currentRun.modelCatalogResume?.resumeState === "CONFIRM") {
      await pause("unsafe_git_state", { code }, clearedFinalization, {
        nextActiveTurn: null,
      });
      return false;
    }
    await transition(
      {
        ...current,
        workflowState: "FINALIZE",
        ...clearedFinalization,
      },
      {
        publicActivity: activity(
          "runner",
          "confirmation",
          "invalidated",
          `Finalization evidence was invalidated after confirmation scope drift (${code}).`,
        ),
      },
    );
    return true;
  }

  async function pauseAfterConfirmationContentDrift(current, code) {
    await transition(
      {
        ...current,
        workflowState: "WAITING_FOR_USER",
        ...clearedCandidateAndTerminalGate(),
      },
      {
        pause: { reason: "unsafe_git_state", code },
        publicActivity: activity(
          "runner",
          "confirmation",
          "paused",
          "Plan execution paused: unsafe_git_state.",
        ),
      },
    );
  }

  async function transition(
    nextPipelineState,
    {
      nextCounters = counters(),
      nextHashes = currentRun.hashes,
      pause = currentRun.pause,
      publicActivity,
      expectedRevision,
      nextActiveTurn,
      retainProviderRecovery,
      retireTurnObservation,
      writableTurnLoss,
      resetLocalDecisions,
    } = {},
  ) {
    if (workReportPublicationFailure !== null)
      throw workReportPublicationFailure.cause;
    if (
      nextPipelineState.catalogReviewInfrastructureFingerprint !== undefined &&
      (!["REVIEW", "CLEAN_CONFIRM", "WAITING_FOR_USER"].includes(
        nextPipelineState.workflowState,
      ) ||
        (state().workflowState === "CLEAN_CONFIRM" &&
          nextPipelineState.workflowState === "REVIEW") ||
        pause?.reason === "review_output_invalid")
    ) {
      const { catalogReviewInfrastructureFingerprint: _, ...remainingState } =
        nextPipelineState;
      nextPipelineState = remainingState;
    }
    if (nextPipelineState.currentStep !== state().currentStep) {
      nextPipelineState = {
        ...nextPipelineState,
        finalizationRecovery: createFinalizationRecovery(),
      };
    } else if (
      nextPipelineState.finalizationRecovery.feedback !== null &&
      executionContentFingerprint(nextPipelineState) !==
        executionContentFingerprint(state())
    ) {
      nextPipelineState = {
        ...nextPipelineState,
        finalizationRecovery: {
          ...nextPipelineState.finalizationRecovery,
          feedback: null,
        },
      };
    }
    if (!nextPipelineState.pendingCorrection) {
      nextPipelineState = {
        ...nextPipelineState,
        availabilityCorrectionCharged: false,
      };
    }
    // A refused review contributes no finding or correction accounting.
    if (pause?.reviewControlRefusal === undefined) {
      nextPipelineState = retainReplacementCorrections(nextPipelineState);
      nextPipelineState = retainReplacementFindingAccounting(
        state(),
        nextPipelineState,
        MAX_ITEMS,
        {
          resetLocalDecisions,
          inspectedFingerprint: executionContentFingerprint(nextPipelineState),
        },
      );
    }
    const patch = {
      counters: nextCounters,
      hashes: nextHashes,
      pause,
      pipelineState: nextPipelineState,
      ...(nextActiveTurn === undefined ? {} : { activeTurn: nextActiveTurn }),
    };
    assertRun({ ...currentRun, ...patch });
    writableCheckpointPersistence =
      state().writableResult !== null ||
      nextPipelineState.writableResult !== null;
    const publishesWorkReports = !isDeepStrictEqual(
      state().workReports,
      nextPipelineState.workReports,
    );
    try {
      // Safety retirement clears the original attempt binding. Save its held
      // proof first, while ordinary loss settlement still carries it atomically.
      const safetyCheckpoint =
        writableLossSettlementPending &&
        nextActiveTurn === null &&
        nextPipelineState.workflowState === "WAITING_FOR_USER"
          ? await runtime.writableLoss?.persist(currentRun)
          : undefined;
      currentRun = await runtime.transition(patch, {
        activity: publicActivity,
        expectedRevision: safetyCheckpoint?.revision ?? expectedRevision,
        retainProviderRecovery,
        ...(retireTurnObservation
          ? { validate: assertRun, retireTurnObservation, writableTurnLoss }
          : {}),
      });
    } catch (cause) {
      if (publishesWorkReports) workReportPublicationFailure = { cause };
      throw cause;
    }
    writableCheckpointPersistence = false;
    assertRun(currentRun);
    return currentRun;
  }

  async function pause(
    reason,
    details = {},
    pipelineStatePatch = {},
    options = {},
  ) {
    dispositionPausePersistence =
      [
        "authentication_required",
        "output_exhausted",
        "validation_policy_blocked",
      ].includes(reason) ||
      options.nextActiveTurn === null ||
      (details.code !== undefined &&
        details.code === runtime.catalogRetry?.code);
    await transition(
      {
        ...state(),
        ...pipelineStatePatch,
        workflowState: "WAITING_FOR_USER",
      },
      {
        ...options,
        nextActiveTurn: dispositionPausePersistence ? null : undefined,
        pause: { ...details, reason },
        publicActivity:
          options.publicActivity ??
          activity(
            "runner",
            "plan-execution",
            "paused",
            `Plan execution paused: ${reason}.`,
          ),
      },
    );
    dispositionPausePersistence = false;
    return currentRun;
  }

  function pauseForCustomWorkspaceDrift(cause, options) {
    return pause(
      "plan_revision_required",
      {
        code: cause.code,
        explanation:
          "Frozen custom inputs or earlier accepted outputs changed. Preserve the work, revise the plan and start a new run.",
        evidence: [
          "Custom acceptance bindings no longer match the inspected workspace.",
        ],
      },
      {},
      options,
    );
  }

  async function validationPolicyBlocked(result) {
    const checkpoint = state().workflowState;
    await pause("validation_policy_blocked", {
      code: "ERR_VALIDATION_POLICY_BLOCKED",
      explanation: result.reason,
      evidence: result.evidence,
      checkpoint,
    });
    return false;
  }

  async function pauseForBootstrapCapacity(role, result) {
    const field = result.capacityField;
    const limit = result.capacityLimit;
    await pause("bootstrap_inventory_capacity_exhausted", {
      code: "ERR_BOOTSTRAP_INVENTORY_CAPACITY_EXHAUSTED",
      explanation: `The ${role} bootstrap reported that the complete ${field} inventory exceeds the supported per-role limit of ${limit} items. Increase the bounded Runner contract or reduce the validation-controlling surface, then start a new run.`,
      evidence: [
        `Bootstrap role: ${role}.`,
        `Inventory field: ${field}.`,
        `Per-role item limit: ${limit}.`,
      ],
    });
    return false;
  }

  async function pauseForFinalizationTransitionInvariant() {
    await pause("finalization_transition_invalid", {
      code: "ERR_FINALIZATION_TRANSITION_INVALID",
      explanation:
        "The runner could not persist the validated finalization transition. The last valid FINALIZE checkpoint was retained and can be retried.",
      evidence: [
        "The rejected finalization evidence was not persisted.",
        "Resume retries the bounded FINALIZE checkpoint.",
      ],
      resumeState: "FINALIZE",
    });
    return false;
  }

  async function transitionFinalizationCheckpoint(nextPipelineState, options) {
    try {
      await transition(nextPipelineState, options);
      return true;
    } catch (cause) {
      if (cause?.code !== "ERR_INVALID_PLAN_EXECUTION_STATE") {
        throw cause;
      }
      return pauseForFinalizationTransitionInvariant();
    }
  }

  async function pausePreEffectCommitRejection(rejection) {
    if (operatorStop && rejection.code === "ERR_OPERATOR_STOP_BEFORE_COMMIT") {
      await transition(
        { ...state(), workflowState: "COMMIT", pendingCommit: null },
        { pause: null },
      );
      return currentRun;
    }
    const outputExhausted =
      rejection.outputExhaustion?.disposition === "output_exhausted";
    const authenticationRequired =
      rejection.authentication?.disposition === "authentication_required";
    const catalogMiss = rejection.catalog !== undefined;
    const reason = outputExhausted
      ? "output_exhausted"
      : authenticationRequired
        ? "authentication_required"
        : catalogMiss || rejection.recoverable
          ? "backend_unavailable"
          : "commit_failed";
    const diagnosticClass =
      reason === "commit_failed" ? rejection.diagnosticClass : undefined;
    dispositionPausePersistence =
      outputExhausted ||
      authenticationRequired ||
      isNonRetryableCommitModelRejection(rejection) ||
      isNonRetryableCommitLaunchRejection(rejection);
    await transition(
      {
        ...state(),
        workflowState: "WAITING_FOR_USER",
        pendingCommit: null,
      },
      {
        pause: {
          reason,
          code: outputExhausted
            ? "ERR_OUTPUT_EXHAUSTED"
            : authenticationRequired
              ? "ERR_AUTHENTICATION_REQUIRED"
              : rejection.code,
          resumeState: "COMMIT",
          ...(catalogMiss
            ? runtime.catalogRetry.details(
                "worker",
                `commit:${state().currentStep}`,
              )
            : outputExhausted
              ? { role: "worker", checkpoint: `commit:${state().currentStep}` }
              : {}),
          ...(diagnosticClass === undefined ? {} : { diagnosticClass }),
        },
        publicActivity: activity(
          "runner",
          "commit",
          "authorization-retired",
          diagnosticClass === undefined
            ? `Commit authorization retired before effect: ${reason}.`
            : `Commit authorization retired before effect: ${reason} (${diagnosticClass}).`,
        ),
      },
    );
    dispositionPausePersistence = false;
    return currentRun;
  }

  async function fail(cause) {
    const code = diagnosticCode(cause, "ERR_PLAN_EXECUTION_FAILED");
    const ownershipDiagnostic =
      terminalPreparationFailure && terminalPreparationFailure.cause === cause
        ? terminalPreparationFailure.diagnostic
        : undefined;
    const race = snapshotRace?.describe(cause) ?? null;
    const reviewControlRefusal =
      runtime.workspace?.reviewControlRefusal?.(cause);
    const diagnostic =
      cause?.code === "ERR_INVALID_PLAN_EXECUTION_OUTPUT"
        ? terminalBootstrapFailure?.cause === cause
          ? terminalBootstrapFailure.diagnostic
          : persistedOutputDiagnostic(cause.diagnostic)
        : undefined;
    const diagnosticClass = adapterDiagnosticClass(cause);
    // Runner-owned bootstrap precheck labels never combine with other diagnostics.
    const clarificationCheck =
      race === null &&
      diagnostic === undefined &&
      diagnosticClass === undefined &&
      isLabeledClarificationCheck(cause)
        ? cause.clarificationCheck
        : undefined;
    const detail = diagnosticClass ?? clarificationCheck;
    const message =
      race?.message ??
      (diagnostic !== undefined
        ? `Plan execution failed: ${code} (${diagnostic.role}/${diagnostic.phase} ${diagnostic.field}: ${diagnostic.constraint}).`
        : detail === undefined
          ? `Plan execution failed: ${code}.`
          : `Plan execution failed: ${code} (${detail}).`);
    try {
      await transition(
        { ...state(), workflowState: "FAILED" },
        {
          pause: {
            reason: "internal_failure",
            code,
            ...(ownershipDiagnostic === undefined
              ? {
                  ...(diagnostic === undefined ? {} : { diagnostic }),
                  ...(diagnosticClass === undefined ? {} : { diagnosticClass }),
                  ...(clarificationCheck === undefined
                    ? {}
                    : { clarificationCheck }),
                  ...(race === null ? {} : { snapshotRace: race.snapshotRace }),
                  ...(reviewControlRefusal === undefined
                    ? {}
                    : { reviewControlRefusal }),
                }
              : { ownershipDiagnostic }),
          },
          publicActivity: activity(
            "runner",
            "plan-execution",
            "failed",
            message,
          ),
        },
      );
    } catch {}
    throw cause;
  }

  async function invalidateInputs(
    reason,
    {
      code,
      message = "Plan-execution input changed outside an authorized window.",
      phase = "inputs",
      snapshotChanges = null,
    } = {},
  ) {
    const current = state();
    // Retain rejected append proof without changing its checkpoint or granting replay.
    if (current.pendingClarificationAppend !== null)
      return pause(reason, {
        ...(code === undefined ? {} : { code }),
        ...(snapshotChanges === null ? {} : { snapshotChanges }),
      });
    // Current and archived revision receipts bind the original role inventories.
    // Retain them as history while retiring every active execution approval.
    const retainInventories =
      current.effectiveValidation.length > 0 ||
      current.replacementExecution.inputChanges.some(
        ({ validation }) => validation !== null,
      );
    await transition(
      {
        ...current,
        ...clearedCandidateAndTerminalGate(),
        workflowState: "WAITING_FOR_USER",
        clarificationFrozen: false,
        pendingEdit: null,
        workerSummary: retainInventories ? current.workerSummary : null,
        reviewerSummary: retainInventories ? current.reviewerSummary : null,
        workerValidation: retainInventories ? current.workerValidation : null,
        reviewerValidation: retainInventories
          ? current.reviewerValidation
          : null,
        bootstrapProgress: clearedBootstrapWork(current.bootstrapProgress),
        resolvedSummary: null,
        bootstrapDisagreement: null,
        bootstrapArbitrationUsed: false,
        pendingBootstrapCorrection: null,
        finalizationCorrections: [],
        pendingFinalizationCorrection: null,
        compatibilityCheckRequired: false,
        currentStep: null,
        reviewerStep: null,
        implementationDirection: null,
        stepImplementation: null,
        writableResult: null,
        requiredChecks: null,
        validationSchedule: null,
        validationAmendment: null,
        validationScopeLegacy: false,
        validationInfrastructure: null,
        validationInfrastructureFingerprint: null,
        validationMigrationPending: false,
        validationMigrationDisagreement: null,
        findings: [],
        previousFindings: [],
        pendingDisputes: [],
        disputeCounts: {},
        disputeHistory: [],
        findingArbitrations: [],
        correctionHistory: [],
        sameFindingRounds: {},
        pendingCorrection: false,
        blockedSinceStagnation: 0,
        stagnationArbitrationUsed: false,
        stagnationDirection: null,
        reviewReconsideration: [],
        additionalFixRounds: 0,
        findingOverrides: [],
        pendingCommit: null,
        ...(custom ? { customCandidate: null } : {}),
      },
      {
        nextCounters: {
          ...counters(),
          fixRounds: 0,
          correctionRounds: 0,
        },
        pause: {
          reason,
          ...(code === undefined ? {} : { code }),
          ...(snapshotChanges === null ? {} : { snapshotChanges }),
        },
        ...(writableLossSettlementPending ||
        interruptedWritableLoss !== undefined
          ? { nextActiveTurn: null }
          : {}),
        publicActivity: activity("runner", phase, "changed", message),
      },
    );
    return currentRun;
  }

  async function readInputs() {
    const inputs = normalizeInputSnapshot(
      await runtime.readInputs({ taskPath: currentRun.taskPath }),
      currentRun.taskPath,
    );
    return Object.freeze({
      inputs,
      canonicalPlan: canonicalExecutionPlan(
        inputs.plan.content,
        stepPolicy.kind,
      ),
    });
  }

  async function readCurrentInputs({
    allowProductDecisionAppend = false,
    allowPendingAppend = false,
    bootstrapControls = false,
    reviewPostTurn = false,
  } = {}) {
    let input;
    try {
      input = await readInputs();
    } catch (cause) {
      if (
        !INPUT_DRIFT_ERROR_CODES.has(cause?.code) &&
        cause?.code !== INVALID_EXECUTION_INPUT_CODE &&
        cause?.code !== "ERR_INVALID_EXECUTION_PLAN"
      ) {
        throw cause;
      }
      await invalidateInputs("task_input_changed");
      return null;
    }
    let clarification;
    try {
      const request = {
        artifactRoot: state().clarificationRoot,
        transcriptPath: state().clarificationPath,
      };
      clarification = await (bootstrapControls
        ? runtime.clarifications.inspectTranscript(request, {
            controlReacquisition: "bootstrap",
          })
        : reviewPostTurn
          ? runtime.clarifications.inspectTranscript(request, {
              reviewPostTurn: true,
            })
          : runtime.clarifications.inspectTranscript(request));
    } catch (cause) {
      if (
        isLabeledClarificationCheck(cause) ||
        !INPUT_DRIFT_ERROR_CODES.has(cause?.code)
      ) {
        throw cause;
      }
      await invalidateInputs("clarifications_changed");
      return null;
    }
    const nextHashes = {
      task: input.inputs.task.hash,
      plan: input.inputs.plan.hash,
      taskClarifications: input.inputs.taskClarifications?.hash ?? null,
      context: input.inputs.context?.hash ?? null,
      executionClarifications: clarification.hash,
    };
    const appendedHash = allowProductDecisionAppend
      ? state().writableResult?.productDecision?.resultHash
      : allowPendingAppend
        ? state().pendingClarificationAppend?.resultHash
        : null;
    const changedField = Object.keys(nextHashes).find(
      (field) =>
        currentRun.hashes[field] !== nextHashes[field] &&
        !(
          field === "executionClarifications" &&
          appendedHash != null &&
          nextHashes[field] === appendedHash
        ),
    );
    if (
      changedField !== undefined ||
      input.canonicalPlan !== state().canonicalPlan
    ) {
      await invalidateInputs(
        changedField === "executionClarifications"
          ? "clarifications_changed"
          : "task_input_changed",
      );
      return null;
    }
    return Object.freeze({ ...input, clarification });
  }

  async function verifyPersistedRepository() {
    if (!(await ensurePlanPosition())) return false;
    try {
      await observeSnapshot(
        state().workflowState === "IMPLEMENT" && currentRun.activeTurn === null
          ? "implementation-baseline-before-turn"
          : "role-baseline-before-turn",
        () => safety.assertUnchanged(state().repositoryBaseline),
      );
    } catch (cause) {
      if (cause?.code !== "ERR_READ_ONLY_REPOSITORY_CHANGED") {
        throw cause;
      }
      if (cause.changes?.includes("head") && !(await ensurePlanPosition()))
        return false;
      await pause(
        "unsafe_git_state",
        { code: cause.code },
        {
          ...(state().pendingClarificationAppend === null
            ? {
                bootstrapProgress: clearedBootstrapWork(
                  state().bootstrapProgress,
                ),
              }
            : {}),
          ...retiredPreparedCommit(),
        },
      );
      return false;
    }
    return true;
  }

  // A never-consumed authorization cannot survive a safety stop; any later
  // COMMIT must pass the complete gate and prepare a new one.
  function retiredPreparedCommit() {
    return state().pendingCommit?.status === "prepared"
      ? { pendingCommit: null }
      : {};
  }

  async function ensurePlanPosition() {
    const current = state();
    if (
      operatorStop ||
      !current.preflightComplete ||
      current.pendingCommit?.status === "consumed" ||
      ["DONE", "CANCELED"].includes(current.workflowState) ||
      (current.workflowState === "FAILED" &&
        !canRecoverLegacyConfirmation(currentRun))
    )
      return true;
    if (currentRun.pause?.reason === "plan_revision_required") return false;
    if (
      current.workflowState === "WAITING_FOR_USER" &&
      currentRun.pause?.resumeState === undefined
    )
      return true;
    const stepNumber = current.completedCommits.length + 1;
    const step = effectivePlanAuthority(current).steps[stepNumber - 1];
    if (step === undefined) return true;
    const evidence = await stepPolicy.inspectPlanPosition({
      git: safety,
      projectPath: currentRun.projectPath,
      taskPath: currentRun.taskPath,
      baseline: current.repositoryBaseline,
      step,
    });
    if (evidence === null) return true;
    await transition(
      {
        ...current,
        ...retiredPreparedCommit(),
        currentStep:
          current.pendingClarificationAppend === null
            ? stepNumber
            : current.currentStep,
        workflowState: "WAITING_FOR_USER",
      },
      {
        pause: {
          reason: "plan_revision_required",
          code: "ERR_STALE_EXECUTION_PLAN",
          explanation:
            "The runner-selected plan step conflicts with the observed HEAD. Revise the plan and start a new run.",
          evidence,
        },
        ...(writableLossSettlementPending ||
        interruptedWritableLoss !== undefined
          ? { nextActiveTurn: null }
          : {}),
        publicActivity: activity(
          "runner",
          "plan",
          "revision-required",
          "Plan revision required before writable work.",
        ),
      },
    );
    return false;
  }

  async function recordSession(
    role,
    sessionId,
    continuedSessionId,
    contextKey,
  ) {
    if (typeof sessionId !== "string" || sessionId.length === 0) {
      throw workflowError(
        `${role} returned no session ID.`,
        "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
      );
    }
    if (sessionId === currentRun.sessionLineage.source) {
      throw workflowError(
        `${role} returned the source session ID instead of a child session.`,
        "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
      );
    }
    if (sessionId === continuedSessionId) {
      return;
    }
    if (
      currentRun.sessionLineage.children.some(
        (child) => child.sessionId === sessionId,
      )
    ) {
      throw workflowError(
        `${role} returned an existing session ID for a fresh turn.`,
        "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
      );
    }
    writableCheckpointPersistence = state().writableResult !== null;
    currentRun = await runtime.recordChildSession(
      { role, sessionId, contextKey },
      {
        activity: activity(
          role,
          "session",
          "started",
          `${role} session recorded.`,
        ),
      },
    );
    writableCheckpointPersistence = false;
    assertRun(currentRun);
  }

  let trustedCapabilitiesChecked = false;

  async function ensureTrustedCapabilities(
    resumeState = state().workflowState,
  ) {
    if (
      trustedCapabilitiesChecked ||
      state().trustedValidation.commands.length === 0
    )
      return true;
    try {
      await runtime.trustedValidation.preflight({
        projectPath: currentRun.projectPath,
        snapshot: state().trustedValidation,
      });
    } catch (cause) {
      if (
        ![
          "ERR_TRUSTED_VALIDATION_CAPABILITY_UNAVAILABLE",
          "ERR_TRUSTED_VALIDATION_ISOLATION_UNAVAILABLE",
        ].includes(cause?.code)
      )
        throw cause;
      await pause("environment_blocked", {
        code: cause.code,
        explanation:
          "The frozen trusted execution request is unavailable. Repair the environment and resume; changing declarations requires a new run.",
        evidence: [
          "Trusted execution preflight failed before provider work.",
          ...runtime.trustedValidation.failureEvidence(cause),
        ],
        ...(state().preflightComplete ? { resumeState } : {}),
      });
      return false;
    }
    trustedCapabilitiesChecked = true;
    return true;
  }

  async function ensureCheckRequirements(retainTerminalOwnership = false) {
    const current = state();
    const inventory = validationCatalog(current);
    const requirements = inspectionRequirements(validationReports(current));
    let result;
    try {
      result = await runtime.trustedValidation.inspectRequirements({
        inventory,
        requirements,
        snapshot: current.trustedValidation,
        projectPath: currentRun.projectPath,
      });
    } catch (cause) {
      if (retainTerminalOwnership) {
        const diagnostic = runtime.ownershipDiagnosticFrom?.(cause);
        if (diagnostic != null)
          terminalPreparationFailure = { cause, diagnostic };
      }
      if (
        ![
          "ERR_TRUSTED_VALIDATION_CAPABILITY_UNAVAILABLE",
          "ERR_TRUSTED_VALIDATION_ISOLATION_UNAVAILABLE",
        ].includes(cause?.code)
      )
        throw cause;
      result = {
        status: "BLOCKED",
        blockers: [
          {
            command: "Required checks",
            reason: "unavailable",
            evidence: runtime.trustedValidation.failureEvidence(cause),
          },
        ],
      };
    }
    if (result.status === "READY") return true;
    await pause("environment_blocked", {
      // Only the active step's IDs are public; role-local bootstrap IDs can
      // name a different check in this step and stay unknown.
      ...capabilityPauseDetails(
        result,
        inventory,
        current.requiredChecks ?? [],
      ),
      resumeState: current.workflowState,
    });
    return false;
  }

  async function ensureRoleCapabilities(role) {
    if (state().backendVersions[role] !== null) {
      return;
    }
    let capabilities;
    try {
      capabilities = normalizeAdapterCapabilities(
        await runtime.adapters[role].probe(),
        role,
        currentRun.sessionLineage.source,
        stepPolicy.kind,
      );
    } catch (cause) {
      throw new PlanExecutionWorkflowError(`${role} backend is unavailable.`, {
        cause,
        code: "ERR_PLAN_EXECUTION_BACKEND_UNAVAILABLE",
      });
    }
    await transition(
      {
        ...state(),
        backendVersions: {
          ...state().backendVersions,
          [role]: capabilities.version,
        },
      },
      {
        publicActivity: activity(
          role,
          "preflight",
          "backend-ready",
          `${role} backend is ready.`,
        ),
      },
    );
  }

  function workspaceControlChange(before, after) {
    if (custom) return null;
    if (
      before.projectPath !== after.projectPath ||
      before.head !== after.head ||
      before.branch !== after.branch ||
      before.detached !== after.detached ||
      before.refsFingerprint !== after.refsFingerprint
    ) {
      return "unexpected_git_ref_change";
    }
    if (
      before.remoteConfigurationFingerprint !==
      after.remoteConfigurationFingerprint
    ) {
      return "unexpected_remote_configuration_change";
    }
    if (before.identityFingerprint !== after.identityFingerprint) {
      return "unexpected_git_identity_change";
    }
    return null;
  }

  function interruptedControlChange(cause) {
    if (cause?.changes?.includes("remote-configuration")) {
      return "unexpected_remote_configuration_change";
    }
    if (cause?.changes?.includes("identity")) {
      return "unexpected_git_identity_change";
    }
    return "unexpected_git_ref_change";
  }

  function interruptedTurnIsWritable(turn) {
    if (state().writableResult?.stage === "correcting") return false;
    if (turn.role !== "worker") {
      return false;
    }
    if (turn.phase === "implement") {
      return true;
    }
    if (turn.phase === "finalize") {
      return state().pendingFinalizationCorrection === null;
    }
    if (turn.phase === "check-and-fix") {
      return true;
    }
    return (
      turn.phase === "resolve-findings" &&
      retryCheckpointEvidence()?.checkpoint.startsWith(
        "resolve-findings:read-only:",
      ) !== true &&
      (retryCheckpointEvidence()?.checkpoint.startsWith(
        "resolve-findings:workspace-write:",
      ) ||
        state().availabilityCorrectionCharged ||
        counters().fixRounds < fixBudget())
    );
  }

  function interruptedCorrectionWasReconciled(turn) {
    const current = state();
    return (
      turn.role === "worker" &&
      ((turn.phase === "check-and-fix" &&
        ["CHECK_AND_FIX", "CLEAN_CONFIRM"].includes(current.workflowState)) ||
        (turn.phase === "resolve-findings" &&
          ["REVIEW", "CHECK_AND_FIX"].includes(current.workflowState) &&
          current.pendingCorrection))
    );
  }

  async function recoverInterruptedTurn() {
    if (
      interruptedTurn === null ||
      (interruptedTurn.phase === "commit" &&
        state().pendingCommit?.status === "consumed")
    ) {
      return true;
    }
    if ((await readCurrentInputs()) === null) {
      return false;
    }
    if (!(await ensurePlanPosition())) return false;
    if (
      interruptedWritableLoss !== undefined &&
      interruptedTurn === run.activeTurn
    ) {
      await settleWritableTurnLoss(interruptedWritableLoss);
      return false;
    }
    const hasNoEffectProof =
      interruptedWritableNoEffect && interruptedTurn === run.activeTurn;
    if (state().writableResult !== null) {
      const checkpoint = state().writableResult;
      const correcting = checkpoint.stage === "correcting";
      let inspected;
      try {
        inspected = await safety.reconcileInterrupted(
          state().repositoryBaseline,
          {
            allowWorkspaceChanges:
              !correcting && !checkpoint.budgetExhausted && !hasNoEffectProof,
            allowIndexChanges: false,
          },
        );
      } catch (cause) {
        if (cause?.code !== "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED")
          throw cause;
        await pause(interruptedControlChange(cause), { code: cause.code });
        return false;
      }
      if (["prepared", "invoking"].includes(checkpoint.stage))
        await reconcileWritableResult(inspected);
      else if (!isDeepStrictEqual(inspected, state().repositoryBaseline)) {
        await pause("unsafe_git_state", {
          code: "ERR_WRITABLE_RESULT_CONTENT_CHANGED",
        });
        return false;
      }
      const recovery = currentRun.inactivityRecovery;
      if (hasInterruptedRestatementExpiry(checkpoint, inspected)) {
        const retry = recovery.attempt === 1;
        const published = await publishRestatementInactivity(retry);
        interruptedTurn = null;
        interruptedRepositoryReconciled = true;
        return published && retry;
      }
      writableCheckpointPersistence = true;
      currentRun = await runtime.finishAgentTurn(interruptedTurn);
      writableCheckpointPersistence = false;
      interruptedTurn = null;
      interruptedRepositoryReconciled = true;
      // A reserved attempt is consumed even when its response was lost.
      if (correcting) {
        await exhaustWritableResult();
        return false;
      }
      return true;
    }
    const correctionWasReconciled =
      interruptedCorrectionWasReconciled(interruptedTurn);
    const supersededByValidationMigration = state().validationMigrationPending;
    const allowWorkspaceChanges =
      !hasNoEffectProof && interruptedTurnIsWritable(interruptedTurn);
    let reconciledRepository;
    try {
      reconciledRepository = await safety.reconcileInterrupted(
        state().repositoryBaseline,
        {
          allowWorkspaceChanges,
        },
      );
    } catch (cause) {
      if (
        [
          "ERR_READ_ONLY_REPOSITORY_CHANGED",
          "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED",
        ].includes(cause?.code) &&
        cause.changes?.includes("head") &&
        !(await ensurePlanPosition())
      )
        return false;
      if (cause?.code !== "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED") {
        throw cause;
      }
      await pause(interruptedControlChange(cause), { code: cause.code });
      return false;
    }
    interruptedRepositoryReconciled = true;
    if (
      [
        "plan-context",
        "commit-size",
        "effective-plan",
        "revision-validation",
      ].includes(interruptedTurn.phase)
    ) {
      currentRun = await runtime.finishAgentTurn(interruptedTurn);
      interruptedTurn = null;
      interruptedRepositoryReconciled = false;
      return true;
    }
    const interruptedLazyCheckChanged =
      interruptedTurn.phase === "check-and-fix" &&
      state().workflowState === "CHECK_AND_FIX" &&
      state().repositoryBaseline.contentFingerprint !==
        reconciledRepository.contentFingerprint;
    if (
      !supersededByValidationMigration &&
      allowWorkspaceChanges &&
      ["implement", "resolve-findings"].includes(interruptedTurn.phase) &&
      state().workflowState.toLowerCase().replaceAll("_", "-") ===
        interruptedTurn.phase &&
      !isDeepStrictEqual(reconciledRepository, state().repositoryBaseline)
    ) {
      // Legacy turns have no result checkpoint. Retain the safety boundary's
      // reconciled baseline before registering their continuation, without
      // replacing the original implementation evidence or blocker ownership.
      const current = state();
      const changed =
        current.repositoryBaseline.contentFingerprint !==
        reconciledRepository.contentFingerprint;
      const fixing = changed && interruptedTurn.phase === "resolve-findings";
      await transition(
        {
          ...current,
          ...(changed ? clearedCandidateAndTerminalGate() : {}),
          ...(changed && current.finalizationResult?.status === "FAIL"
            ? {
                finalizationResult: current.finalizationResult,
                finalizedFingerprint: current.finalizedFingerprint,
              }
            : {}),
          repositoryBaseline: reconciledRepository,
          pendingCorrection: current.pendingCorrection || fixing,
          availabilityCorrectionCharged:
            current.availabilityCorrectionCharged || fixing,
        },
        {
          nextCounters: {
            ...counters(),
            fixRounds:
              counters().fixRounds +
              (fixing && !current.pendingCorrection ? 1 : 0),
          },
        },
      );
    }
    if (supersededByValidationMigration) {
      const current = state();
      const contentChanged =
        current.repositoryBaseline.contentFingerprint !==
        reconciledRepository.contentFingerprint;
      const changedLazyCheck =
        interruptedTurn.phase === "check-and-fix" && contentChanged;
      const changedCorrection =
        changedLazyCheck ||
        (interruptedTurn.phase === "resolve-findings" && contentChanged);
      const charged = changedLazyCheck
        ? current.availabilityCorrectionCharged ||
          current.pendingLazyCorrection?.fixRoundCharged
        : current.pendingCorrection;
      if (
        !isDeepStrictEqual(reconciledRepository, current.repositoryBaseline)
      ) {
        await transition(
          {
            ...current,
            repositoryBaseline: reconciledRepository,
            ...(contentChanged
              ? {
                  ...clearedRepairGates(current),
                  previousFindings:
                    current.findings.length === 0
                      ? current.previousFindings
                      : current.findings,
                  findings: [],
                  reviewReconsideration: [],
                  ...(changedCorrection ? { pendingCorrection: true } : {}),
                  ...(changedLazyCheck
                    ? markPendingLazyCorrectionCharged(current)
                    : {}),
                }
              : {}),
          },
          changedCorrection
            ? {
                nextCounters: {
                  ...counters(),
                  fixRounds: counters().fixRounds + (charged ? 0 : 1),
                },
              }
            : {},
        );
      }
      currentRun = await runtime.finishAgentTurn(interruptedTurn);
      assertRun(currentRun);
      interruptedTurn = null;
      interruptedRepositoryReconciled = false;
    } else if (interruptedLazyCheckChanged) {
      const current = state();
      await transition(
        {
          ...current,
          ...clearedRepairGates(current),
          workflowState: "CHECK_AND_FIX",
          repositoryBaseline: reconciledRepository,
          previousFindings:
            current.findings.length === 0
              ? current.previousFindings
              : current.findings,
          findings:
            currentRun.availabilityRetry == null &&
            currentRun.inactivityRecovery?.expiryRevision == null &&
            !current.availabilityCorrectionCharged
              ? []
              : current.findings,
          pendingCorrection: true,
          availabilityCorrectionCharged:
            current.availabilityCorrectionCharged ||
            currentRun.availabilityRetry != null ||
            currentRun.inactivityRecovery?.expiryRevision != null,
          reviewReconsideration: [],
          ...markPendingLazyCorrectionCharged(current),
        },
        {
          nextCounters: {
            ...counters(),
            fixRounds:
              counters().fixRounds +
              (current.availabilityCorrectionCharged ||
              current.pendingLazyCorrection?.fixRoundCharged
                ? 0
                : 1),
          },
        },
      );
      currentRun = await runtime.finishAgentTurn(interruptedTurn);
      assertRun(currentRun);
      interruptedTurn = null;
      interruptedRepositoryReconciled = false;
    } else if (correctionWasReconciled) {
      currentRun = await runtime.finishAgentTurn(interruptedTurn);
      assertRun(currentRun);
      interruptedTurn = null;
      interruptedRepositoryReconciled = false;
    }
    return true;
  }

  function restatementExpiryStart(reservation) {
    return (
      reservation.restatementStartedAfter ??
      legacyWritableExpiryStart(run, currentRun)
    );
  }

  function matchesRestatementExpiry(reservation, role, repository) {
    const recovery = currentRun.inactivityRecovery;
    return (
      recovery?.role === role &&
      runtime.matchesObservedInactivityExpiry?.(
        currentRun,
        restatementExpiryStart(reservation),
      ) === true &&
      recovery.contentFingerprint === repository.contentFingerprint &&
      reservation.candidateFingerprint ===
        executionContentFingerprint(state(), repository)
    );
  }

  function hasInterruptedRestatementExpiry(reservation, repository) {
    const recovery = currentRun.inactivityRecovery;
    return (
      reservation.stage === "correcting" &&
      reservation.productDecision === null &&
      state().workflowState === reservation.phase &&
      interruptedTurn?.phase === "writable-result" &&
      interruptedTurn.role === "worker" &&
      recovery?.status === "expired" &&
      [
        originalWritableCheckpoint(reservation),
        `writable-result:read-only:commit:${reservation.step}`,
      ].includes(recovery.checkpoint) &&
      matchesRestatementExpiry(reservation, "worker", repository)
    );
  }

  async function publishRestatementInactivity(
    retry,
    { stopping = false } = {},
  ) {
    const reservation = state().writableResult;
    // A historical invocation without an inspected scope has nothing to recheck.
    if (
      reservation.restatementValidationFingerprint !== undefined &&
      !(await verifyRestatementValidationScope())
    )
      return false;
    const writableResult = {
      ...reservation,
      restatementStartedAfter: restatementExpiryStart(reservation),
      stage: retry ? "inactivity-ready" : "retry-ready",
    };
    if (retry || stopping) {
      await transition(
        { ...state(), writableResult },
        { nextActiveTurn: null },
      );
    } else {
      await pause(
        "backend_unavailable",
        {
          code: "ERR_PROVIDER_INACTIVE",
          resumeState: state().workflowState,
        },
        { writableResult },
        { nextActiveTurn: null },
      );
    }
    return true;
  }

  let resumedOutputCheckpoint =
    currentRun.pause?.reason === "output_exhausted"
      ? currentRun.pause.checkpoint
      : null;
  function retryCheckpointEvidence() {
    return resumedOutputCheckpoint === null
      ? (currentRun.availabilityRetry ??
          (currentRun.inactivityRecovery?.expiryRevision != null
            ? currentRun.inactivityRecovery
            : null))
      : { checkpoint: resumedOutputCheckpoint };
  }

  const availabilityRetry = Symbol("availability-retry");
  const inventoryChangeStop = Symbol("inventory-change-stop");
  let narrativeRecovery = null;

  // Certification precedes any provider-recovery reset and binds the latest
  // leased recovery episodes. The Runner then settles the exact blocker
  // atomically with Reviewer retirement.
  async function settleInventoryChangeRequest(certify) {
    const { checkId, disposition } = certify.request;
    currentRun = await runtime.recordInventoryChangeCertificate(
      (latest) => {
        const certificate = certify.at(latest);
        if (certificate === null)
          throw workflowError(
            "The inventory change request no longer matches its checkpoint.",
          );
        return {
          pipelineState: certifiedPipelineState(
            latest.pipelineState,
            certificate,
          ),
        };
      },
      {
        activity: activity(
          "reviewer",
          "confirmation",
          "inventory-change-certified",
          `Terminal review requested ${disposition} for frozen check ${checkId}.`,
        ),
      },
    );
    assertRun(currentRun);
    currentRun = await runtime.settleCertifiedInventoryChange();
    assertRun(currentRun);
  }
  async function runRole(role, schema, buildPrompt, options) {
    for (;;) {
      const result = await runRoleAttempt(role, schema, buildPrompt, options);
      if (result !== availabilityRetry) return result;
      await options?.onAvailabilityRetry?.();
      options = { ...options, continueEpisode: false };
    }
  }

  async function runRoleAttempt(
    role,
    schema,
    buildPrompt,
    {
      access = "read-only",
      checkpoint,
      candidateInfrastructureFingerprint,
      verifyCandidateScope,
      freshSession = false,
      recoveryContext = "",
      contextReview = false,
      contractContext,
      focusedContext,
      outputExhaustionPatch,
      resultRestatement = false,
      continueEpisode = false,
      writableFacts,
      certifyResponse,
    } = {},
  ) {
    if (!stepPolicy.roleAccess[role]?.includes(access))
      throw workflowError("The plan kind does not authorize this role access.");
    if (state().preflightComplete && !(await verifyFinalizationGuidance())) {
      return null;
    }
    if (!(await ensurePlanPosition())) return null;
    if (!(await ensureTrustedCapabilities())) return null;
    if (
      access === "workspace-write" &&
      effectivePlanAuthority(state()).binding.revision > 0 &&
      (state().validationSchedule?.effectivePlan?.revision !==
        effectivePlanAuthority(state()).binding.revision ||
        !state().replacementExecution.separations.some(
          (entry) =>
            entry.revision ===
              effectivePlanAuthority(state()).binding.revision &&
            entry.phase === "ready",
        ))
    )
      throw workflowError("Replacement work is not prepared.");
    if (access === "workspace-write" && !(await ensureCheckRequirements()))
      return null;
    const producingPhase = roleProducingPhase(state(), checkpoint);
    const turn = {
      role,
      phase: resultRestatement
        ? "writable-result"
        : contextReview
          ? "plan-context"
          : producingPhase,
    };
    const retrying = currentRun.availabilityRetry != null;
    const recovering =
      interruptedTurn !== null ||
      retrying ||
      currentRun.inactivityRecovery != null;
    if (interruptedTurn !== null && !isDeepStrictEqual(interruptedTurn, turn)) {
      throw workflowError(
        "Persisted agent turn does not match plan-execution recovery.",
        "ERR_INVALID_PLAN_EXECUTION_STATE",
      );
    }
    const outputContext =
      contractContext ?? roleOutputContextFor(role, schema, checkpoint);
    await ensureRoleCapabilities(role);
    // Only the pre-turn read of the frozen BOOTSTRAP transcript may reacquire
    // controls; the unfrozen compatibility turn keeps the single pass.
    const evidence = await readCurrentInputs({
      bootstrapControls:
        state().workflowState === "BOOTSTRAP" &&
        state().clarificationFrozen === true,
    });
    if (evidence === null) {
      return null;
    }
    const baseline = state().repositoryBaseline;
    if (
      (!recovering || !interruptedRepositoryReconciled) &&
      !(await verifyPersistedRepository())
    ) {
      return null;
    }
    if (access === "workspace-write" && !(await ensureImplementationEvidence()))
      return null;
    if (custom && access === "workspace-write") {
      const { policyReceipt } = await runtime.adapters[role].probe({ access });
      if (state().customWritePolicy === null) {
        await transition({
          ...state(),
          customWritePolicy: structuredClone(policyReceipt),
        });
      } else if (!isDeepStrictEqual(state().customWritePolicy, policyReceipt)) {
        throw new PlanExecutionWorkflowError(
          "Custom writable provider policy changed.",
          { code: "ERR_PROVIDER_POLICY_CHANGED" },
        );
      }
    }
    const captureCandidate = (operation) =>
      observeSnapshot(
        turn.phase === "implement" && access === "workspace-write"
          ? "implementation-candidate-before-turn"
          : "role-candidate-before-turn",
        operation,
      );
    if (writableFacts !== undefined)
      await beginWritableResult({
        ...writableFacts,
        beforeFingerprint: await captureCandidate(contentFingerprint),
      });
    const turnSnapshot = await captureCandidate(() =>
      safety.snapshot({ allowedPaths: [], projectPath: baseline.projectPath }),
    );
    const turnFixRounds = counters().fixRounds;
    const beforeCustomFingerprint = custom
      ? executionContentFingerprint(state())
      : null;
    const evidenceContext = planEvidence(evidence);
    const sourceContext =
      access === "workspace-write" || ["review", "confirm"].includes(turn.phase)
        ? await replacements.preservedContext()
        : "";
    const context = durableContext(
      durableContext(
        focusedContext === undefined
          ? evidenceContext
          : focusedContext(evidence),
        recoveryContext,
      ),
      workReportContext(),
    );
    const contextKey = contextKeyFor(role, checkpoint, evidenceContext);
    // Narrative review has no accepted result yet. Rebuild its read-only
    // producing turn under the same recovery allowance before reviewing again.
    const narrativeCheckpoint = `plan-context:read-only:${checkpoint}`;
    const narrativeCatalogCheckpoint = `${producingPhase}:read-only:plan-context:${checkpoint}`;
    const recoveries = [
      currentRun.availabilityRetry,
      currentRun.inactivityRecovery,
    ];
    // Keep the spent recovery attached to the original durable reservation
    // while its report is restated read-only.
    const originalCheckpoint = resultRestatement
      ? originalWritableCheckpoint(state().writableResult)
      : null;
    const retainedWritableRecovery = recoveries.some(
      (recovery) =>
        recovery?.role === role && recovery.checkpoint === originalCheckpoint,
    );
    const reconstructingNarrative =
      !contextReview &&
      access === "read-only" &&
      (recoveries.some(
        (recovery) =>
          recovery?.role === role &&
          recovery.checkpoint === narrativeCheckpoint,
      ) ||
        runtime.catalogRetry?.resuming(role, narrativeCatalogCheckpoint));
    // Version 27 bound migration retries to the suspended workflow phase.
    // Keep that exact recovery checkpoint until success, without changing the
    // new read-only turn identity or renewing either recovery allowance.
    const legacyMigrationCheckpoint = `${activeTurn(role, state().workflowState).phase}:read-only:validation-migration`;
    const resumingLegacyMigration =
      checkpoint === "validation-migration" &&
      access === "read-only" &&
      state().validationMigrationPending &&
      recoveries.some(
        (recovery) =>
          recovery?.role === role &&
          recovery.checkpoint === legacyMigrationCheckpoint,
      );
    const turnCheckpoint = `${turn.phase}:${access}:${checkpoint}`;
    const availabilityCheckpoint = reconstructingNarrative
      ? narrativeCheckpoint
      : resumingLegacyMigration
        ? legacyMigrationCheckpoint
        : retainedWritableRecovery
          ? originalCheckpoint
          : turnCheckpoint;
    const catalogCheckpoint = reconstructingNarrative
      ? narrativeCatalogCheckpoint
      : turnCheckpoint;
    const catalogResume = runtime.catalogRetry?.claimResume(
      role,
      catalogCheckpoint,
    );
    const continuingNarrativeRecovery =
      contextReview &&
      narrativeRecovery?.role === role &&
      narrativeRecovery.checkpoint === availabilityCheckpoint;
    // Only the immediate review after a successful prerequisite shares its
    // reservation. Failed prerequisite or review retries reserve normally.
    narrativeRecovery = null;
    if (retrying && runtime.availability !== undefined) {
      currentRun = await runtime.availability.before({
        role,
        checkpoint: availabilityCheckpoint,
        repository: turnSnapshot,
      });
    }
    if (runtime.inactivity !== undefined && !continuingNarrativeRecovery) {
      let continueRecovery =
        catalogResume || (continueEpisode && retainedWritableRecovery);
      if (resultRestatement) {
        const reservation = state().writableResult;
        if (reservation.stage === "retry-ready") continueRecovery = true;
        if (reservation.stage === "inactivity-ready") {
          const recovery = currentRun.inactivityRecovery;
          const reconstructing =
            recovery?.status === "reconstructing" &&
            recovery.reconstructionRevision > recovery.expiryRevision;
          if (
            !matchesRestatementExpiry(reservation, role, turnSnapshot) ||
            recovery.checkpoint !== availabilityCheckpoint ||
            (!reconstructing &&
              (recovery.status !== "expired" || recovery.attempt !== 1))
          )
            throw workflowError(
              "Read-only restatement lost its inactivity recovery evidence.",
              "ERR_INACTIVITY_RECOVERY",
            );
          // A restart before turn start can retain the reconstruction already
          // reserved for this expiry. Dispatch without spending it again.
          continueRecovery = reconstructing;
        }
      }
      currentRun = await runtime.inactivity.before({
        role,
        checkpoint: availabilityCheckpoint,
        repository: turnSnapshot,
        continueEpisode: continueRecovery,
      });
    }
    const latestSession = [...currentRun.sessionLineage.children]
      .reverse()
      .find(
        (child) =>
          child.role === role &&
          child.contextKey !== COMMIT_SESSION_CONTEXT_KEY,
      );
    const selectedSession =
      contextReview &&
      (!recovering || continuingNarrativeRecovery) &&
      latestSession?.contextKey === contextKey
        ? {
            session: { id: latestSession.sessionId, mode: "continue" },
            previousSession: latestSession.sessionId,
            consumeSourceFork: false,
          }
        : selectRoleSession({
            settings: state().settings,
            role,
            latestSession,
            contextKey,
            sourceSession: currentRun.sessionLineage.source,
            sourceForkConsumed: state().lazySourceForkConsumed,
            recovering: recovering || catalogResume || reconstructingNarrative,
            freshSession: freshSession || resultRestatement,
          });
    const sourceForkRecovery = state().authenticationSourceForkRecovery;
    if (
      sourceForkRecovery !== null &&
      (sourceForkRecovery.role !== role ||
        sourceForkRecovery.contextKey !== contextKey)
    ) {
      throw workflowError(
        "Plan-execution authentication source-fork recovery changed checkpoint.",
      );
    }
    const { session, previousSession, consumeSourceFork } =
      sourceForkRecovery !== null && selectedSession.session?.mode === "fork"
        ? {
            session: undefined,
            previousSession: undefined,
            consumeSourceFork: false,
          }
        : selectedSession;
    const roleConfiguration = currentRun.roles[role];
    const positionPrompt = planPositionPrompt();
    const assessmentPrompt = [
      FINDING_ARBITRATION_SCHEMA,
      STAGNATION_SCHEMA,
      CLARIFICATION_SCHEMA,
      PLAN_COMPATIBILITY_SCHEMA,
      BOOTSTRAP_SCHEMA,
      REPOSITORY_DISCOVERY_SCHEMA,
      BOOTSTRAP_RECONCILIATION_SCHEMA,
      BOOTSTRAP_ARBITRATION_SCHEMA,
    ].includes(schema)
      ? `\n\n${STEP_ASSESSMENT_INSTRUCTIONS}`
      : "";
    const resultTurn =
      custom &&
      (WRITABLE_RESULT_SCHEMAS.has(schema) ||
        (access === "workspace-write" && schema === CHECK_AND_FIX_SCHEMA));
    const promptFor = (evidence) => {
      const prompt = `${buildPrompt(evidence)}\n${sourceContext}${positionPrompt}${assessmentPrompt}`;
      return custom ? customPrompt(prompt, resultTurn) : prompt;
    };
    const recoveryPrompt = completeRolePrompt(promptFor(context));
    const executionPreferences = Object.fromEntries(
      ["profile", "model", "contextSize", "effort"].flatMap((field) =>
        typeof roleConfiguration[field] === "string" &&
        roleConfiguration[field] !== "current"
          ? [[field, roleConfiguration[field]]]
          : [],
      ),
    );
    const guidance = state().finalizationGuidance;
    const selectedFile =
      guidance?.selection === "file"
        ? await inspectValidationPath(
            guidance.skillPath,
            currentRun.projectPath,
          )
        : null;
    const readContext =
      selectedFile === null
        ? ""
        : `\nFrozen finalization file: ${selectedFile.path}; its frozen guidance label is ${guidance.skillPath}. Read this exact entry and its mandatory repository references under existing read authority. Selection grants no parent-directory or external sibling access or recursive retrieval.\n`;
    const acknowledgedSessions = new Set();
    const request = {
      onSessionCreated: async (sessionId) => {
        await recordSession(role, sessionId, undefined, contextKey);
        acknowledgedSessions.add(sessionId);
      },
      ...(selectedFile === null ? {} : { readPaths: [selectedFile.path] }),
      access,
      cwd: currentRun.projectPath,
      prompt:
        session?.mode === "continue" && !resumeSessionContext
          ? rolePrompt(promptFor(workReportContext()))
          : recoveryPrompt + readContext,
      recoveryPrompt: recoveryPrompt + readContext,
      schema: custom ? customTurnSchema(schema, resultTurn) : schema,
      ...executionPreferences,
      ...(session === undefined ? {} : { session }),
      // Diagnostic-only: lets the adapter label denials of exact inventory commands.
      ...(Array.isArray(state().requiredChecks)
        ? {
            requiredCheckCommands: state().requiredChecks.map(
              ({ command }) => command,
            ),
          }
        : {}),
    };
    resumeSessionContext = false;
    let response;
    let agentError;
    let writableNoEffect = false;
    let configurationChangedWithoutEffect = false;
    let repositoryReconciled = false;
    let inactivityFailure = false;
    let availabilityFailure = false;
    let authenticationFailure = false;
    let outputExhausted = false;
    let exhaustedWorkspace;
    let retireFailedWritable = false;
    let provenWritableLoss = false;
    async function persistReconciledWorkspace(nextState, options = {}) {
      if (retireFailedWritable)
        nextState = { ...nextState, writableResult: null };
      if (outputExhausted) {
        exhaustedWorkspace = { state: nextState, options };
      } else {
        await transition(nextState, options);
      }
    }
    const originalWritableTurn =
      !resultRestatement &&
      state().writableResult !== null &&
      WRITABLE_RESULT_SCHEMAS.has(schema);
    const invocationResult = originalWritableTurn
      ? { ...state().writableResult, stage: "invoking" }
      : null;
    let restatementValidationFingerprint;
    if (resultRestatement) {
      restatementValidationFingerprint =
        await validationInfrastructureFingerprint(
          state().validationInfrastructure,
        );
      const reserved = state().writableResult.restatementValidationFingerprint;
      if (
        reserved !== undefined &&
        restatementValidationFingerprint !== reserved
      ) {
        await pauseRestatementValidationDrift();
        return null;
      }
    }
    let confirmationBaseline;
    if (
      certifyResponse !== undefined &&
      safety.worktreeFingerprint !== undefined
    ) {
      const current = state().repositoryBaseline;
      const worktreeFingerprint = await safety.worktreeFingerprint(
        current.projectPath,
      );
      if (
        current.worktreeFingerprint !== undefined &&
        current.worktreeFingerprint !== worktreeFingerprint
      ) {
        await pause("unsafe_git_state", { code: "ERR_RUN_PATH_CHANGED" });
        return null;
      }
      if (current.worktreeFingerprint === undefined)
        confirmationBaseline = { ...current, worktreeFingerprint };
    }
    writableCheckpointPersistence = originalWritableTurn || resultRestatement;
    if (catalogResume) dispositionPausePersistence = true;
    // Bind only the checkpoint that the persisted turn-start state authorizes.
    const lossCheckpoint =
      access === "workspace-write"
        ? writableLossCheckpoint(
            {
              ...currentRun,
              pipelineState:
                invocationResult === null
                  ? state()
                  : { ...state(), writableResult: invocationResult },
            },
            turn,
          )
        : null;
    const turnState =
      consumeSourceFork ||
      invocationResult !== null ||
      confirmationBaseline !== undefined
        ? {
            ...state(),
            ...(consumeSourceFork ? { lazySourceForkConsumed: true } : {}),
            ...(invocationResult !== null
              ? { writableResult: invocationResult }
              : {}),
            ...(confirmationBaseline === undefined
              ? {}
              : { repositoryBaseline: confirmationBaseline }),
          }
        : undefined;
    currentRun = await runtime.startAgentTurn(turn, {
      ...(catalogResume ? { catalogCheckpoint } : {}),
      ...(lossCheckpoint === turnCheckpoint
        ? { writableLossCheckpoint: turnCheckpoint }
        : {}),
      ...(resultRestatement
        ? {
            preparePipelineState: (pipelineState, revision) => ({
              ...pipelineState,
              writableResult: beginWritableRestatement(
                pipelineState.writableResult,
                revision,
                restatementValidationFingerprint,
              ),
            }),
          }
        : {}),
      ...(turnState === undefined ? {} : { pipelineState: turnState }),
    });
    if (catalogResume) dispositionPausePersistence = false;
    writableCheckpointPersistence = false;
    assertRun(currentRun);
    const turnStartRevision = currentRun.revision;
    interruptedTurn = null;
    interruptedRepositoryReconciled = false;
    try {
      if (verifyCandidateScope !== undefined && !(await verifyCandidateScope()))
        return null;
      try {
        response = await runtime.adapters[role].run(request);
      } catch (cause) {
        agentError = cause;
        const heldLoss = runtime.writableLoss?.forTurn(turn, turnStartRevision);
        if (heldLoss !== undefined) {
          provenWritableLoss = true;
          writableLossSettlementPending = true;
          // A post-turn safety or custody failure outranks the native error.
          // Leave its proven invocation intact for the owning disposition.
          if (cause !== heldLoss.cause || isOwnershipFailure(cause))
            throw cause;
          if (
            (await readCurrentInputs()) !== null &&
            (await ensurePlanPosition())
          )
            await settleWritableTurnLoss(heldLoss.proof);
          writableLossSettlementPending = false;
          return null;
        }
        writableNoEffect =
          access === "workspace-write" &&
          runtime.catalogRetry?.hasWritableNoEffect(turn) === true;
        configurationChangedWithoutEffect =
          writableNoEffect &&
          cause?.code === "ERR_PROJECT_CONFIGURATION_CHANGED";
        // The Runner owns retirement with the configuration pause.
        if (configurationChangedWithoutEffect) throw cause;
        if (writableCheckpointPersistence || isOwnershipFailure(cause))
          throw cause;
        inactivityFailure =
          runtime.inactivity?.eligible(cause) === true ||
          (await runtime.inactivity?.pending()) === true;
        availabilityFailure = runtime.availability?.eligible(cause) === true;
        authenticationFailure =
          runtime.authentication?.eligible(cause) === true;
        outputExhausted = runtime.outputExhaustion?.eligible(cause) === true;
      }
      const catalogMiss = runtime.catalogRetry?.eligible(agentError) === true;
      let nextRepositoryBaseline = baseline;
      if (access === "read-only") {
        await observeSnapshot("role-turn-snapshot-after-invocation", () =>
          safety.assertUnchanged(turnSnapshot),
        );
        await observeSnapshot("role-saved-baseline-after-invocation", () =>
          safety.assertUnchanged(baseline),
        );
      } else if (writableNoEffect) {
        try {
          await safety.assertUnchanged(turnSnapshot);
          await safety.assertUnchanged(baseline);
        } catch (cause) {
          if (cause?.code !== "ERR_READ_ONLY_REPOSITORY_CHANGED") throw cause;
          await pause(
            "unsafe_git_state",
            { code: CATALOG_WORKSPACE_CHANGED },
            {},
            {
              nextActiveTurn: null,
            },
          );
          return null;
        }
      } else {
        nextRepositoryBaseline = await safety.snapshot({
          allowedPaths: baseline.allowedPaths,
          projectPath: baseline.projectPath,
        });
        const reason = workspaceControlChange(
          turnSnapshot,
          nextRepositoryBaseline,
        );
        if (reason !== null) {
          await pause(reason);
          return null;
        }
      }
      if (
        (await readCurrentInputs({
          reviewPostTurn:
            !custom &&
            access === "read-only" &&
            role === "reviewer" &&
            schema === CANDIDATE_REVIEW_SCHEMA &&
            !contextReview &&
            state().workflowState === "REVIEW" &&
            response !== undefined,
        })) === null
      ) {
        return null;
      }
      const lostCatalogResult =
        originalWritableTurn &&
        runtime.catalogRetry?.hasPossibleEffect(agentError);
      if (catalogMiss || lostCatalogResult) {
        const pending = state().writableResult;
        const unstartedImplementation =
          catalogMiss &&
          writableNoEffect &&
          !inactivityFailure &&
          originalWritableTurn &&
          pending.phase === "IMPLEMENT" &&
          !pending.rework &&
          currentRun.availabilityRetry == null &&
          currentRun.inactivityRecovery == null;
        if (originalWritableTurn && !unstartedImplementation)
          await reconcileWritableResult(
            catalogMiss
              ? nextRepositoryBaseline
              : await safety.reconcileInterrupted(baseline, {
                  allowWorkspaceChanges: access === "workspace-write",
                  allowIndexChanges: false,
                }),
          );
        if (catalogMiss) {
          const reconciled = state().writableResult;
          if (
            originalWritableTurn &&
            !unstartedImplementation &&
            reconciled.attempts >= reconciled.additionalAttempts + 1
          ) {
            await exhaustWritableResult(undefined, { nextActiveTurn: null });
            return null;
          }
          if (resultRestatement && !(await verifyRestatementValidationScope()))
            return null;
          const resumeCheckpoint =
            originalWritableTurn && !unstartedImplementation
              ? `writable-result:read-only:commit:${reconciled.step}`
              : contextReview
                ? narrativeCatalogCheckpoint
                : catalogCheckpoint;
          await pause(
            "backend_unavailable",
            {
              ...runtime.catalogRetry.details(role, resumeCheckpoint),
              resumeState: state().workflowState,
            },
            {
              ...(candidateInfrastructureFingerprint === undefined
                ? {}
                : {
                    catalogReviewInfrastructureFingerprint:
                      candidateInfrastructureFingerprint,
                  }),
              ...(unstartedImplementation
                ? { writableResult: { ...pending, stage: "prepared" } }
                : resultRestatement
                  ? { writableResult: { ...pending, stage: "retry-ready" } }
                  : {}),
            },
            unstartedImplementation
              ? {
                  publicActivity: activity(
                    "runner",
                    "implement",
                    CATALOG_IMPLEMENTATION_VERIFIED,
                    "Catalog lookup had no effect and the workspace is unchanged.",
                  ),
                }
              : {},
          );
          return null;
        }
        throw agentError;
      }
      // Classified non-output failures retain their established recovery
      // convention. A missing/malformed result or interrupted publication never
      // borrows that convention to replay the writable effect.
      retireFailedWritable =
        originalWritableTurn &&
        state().writableResult.repair === null &&
        agentError !== undefined &&
        agentError?.failureClass !== STRUCTURED_OUTPUT_FAILURE_CLASS &&
        agentError?.code !== "ERR_INVALID_PLAN_EXECUTION_OUTPUT";
      if (originalWritableTurn && !retireFailedWritable) {
        await reconcileWritableResult(nextRepositoryBaseline);
      } else if (access !== "read-only") {
        const current = state();
        const contentChanged =
          baseline.contentFingerprint !==
          nextRepositoryBaseline.contentFingerprint;
        const changedCorrection =
          current.workflowState === "RESOLVE_FINDINGS" && contentChanged;
        const changedLazyCheck =
          current.workflowState === "CHECK_AND_FIX" && contentChanged;
        if (
          changedCorrection ||
          changedLazyCheck ||
          !isDeepStrictEqual(nextRepositoryBaseline, baseline)
        ) {
          await persistReconciledWorkspace(
            changedCorrection || changedLazyCheck
              ? {
                  ...current,
                  ...clearedRepairGates(current),
                  workflowState: candidateCheckpoint(current.settings),
                  repositoryBaseline: nextRepositoryBaseline,
                  previousFindings:
                    current.findings.length === 0
                      ? current.previousFindings
                      : current.findings,
                  findings: [],
                  pendingCorrection: true,
                  availabilityCorrectionCharged:
                    current.availabilityCorrectionCharged ||
                    ((availabilityFailure ||
                      authenticationFailure ||
                      outputExhausted ||
                      inactivityFailure) &&
                      changedLazyCheck) ||
                    ((authenticationFailure || outputExhausted) &&
                      changedCorrection),
                  reviewReconsideration: [],
                  ...(availabilityFailure ||
                  authenticationFailure ||
                  outputExhausted ||
                  inactivityFailure
                    ? {
                        workflowState: current.workflowState,
                        findings: current.findings,
                        primaryFindings: current.primaryFindings,
                        lazyCorrections: current.lazyCorrections,
                        pendingLazyCorrection: current.pendingLazyCorrection,
                        ...(current.finalizationResult?.status === "FAIL"
                          ? {
                              finalizationResult: current.finalizationResult,
                              finalizedFingerprint:
                                current.finalizedFingerprint,
                            }
                          : {}),
                      }
                    : {}),
                  ...(changedLazyCheck
                    ? markPendingLazyCorrectionCharged(current)
                    : {}),
                }
              : {
                  ...current,
                  repositoryBaseline: nextRepositoryBaseline,
                  ...(contentChanged
                    ? {
                        ...clearedTerminalGate(),
                        previousFindings:
                          current.findings.length === 0
                            ? current.previousFindings
                            : current.findings,
                        findings: [],
                        reviewReconsideration: [],
                      }
                    : {}),
                },
            changedCorrection
              ? {
                  nextCounters: {
                    ...counters(),
                    fixRounds:
                      counters().fixRounds +
                      (current.pendingCorrection ? 0 : 1),
                  },
                }
              : changedLazyCheck
                ? {
                    nextCounters: {
                      ...counters(),
                      fixRounds:
                        counters().fixRounds +
                        (current.availabilityCorrectionCharged ||
                        current.pendingLazyCorrection?.fixRoundCharged
                          ? 0
                          : 1),
                    },
                  }
                : {},
          );
        }
      }
      if (
        retireFailedWritable &&
        !outputExhausted &&
        state().writableResult !== null
      )
        await transition({ ...state(), writableResult: null });
      repositoryReconciled = true;
      if (
        outputExhausted ||
        (authenticationFailure &&
          agentError?.failureClass !== STRUCTURED_OUTPUT_FAILURE_CLASS)
      ) {
        // A fresh recovery failure cannot disprove an earlier unrecorded fork.
        const hasPossibleSourceForkEffect =
          (request.session?.mode === "fork" &&
            (runtime.outputExhaustion?.eligible(agentError)
              ? runtime.outputExhaustion
              : runtime.authentication
            ).hasPossibleEffect(agentError)) ||
          (recovering &&
            executionPolicy(state().settings).primarySessionScope ===
              "checkpoint" &&
            role !== "arbiter" &&
            currentRun.sessionLineage.source !== null &&
            latestSession?.contextKey !== contextKey);
        const exhausted =
          runtime.outputExhaustion?.eligible(agentError) === true;
        const sourceForkRecoveryPatch =
          acknowledgedSessions.size > 0
            ? { authenticationSourceForkRecovery: null }
            : hasPossibleSourceForkEffect
              ? {
                  authenticationSourceForkRecovery: Object.freeze({
                    role,
                    contextKey,
                  }),
                }
              : consumeSourceFork
                ? { lazySourceForkConsumed: false }
                : {};
        const sourceForkPatch = {
          ...sourceForkRecoveryPatch,
          ...(retireFailedWritable ? { writableResult: null } : {}),
        };
        const subdivisionPatch = exhausted
          ? outputExhaustionPatch?.()
          : undefined;
        if (subdivisionPatch !== undefined) {
          await transition(
            { ...state(), ...subdivisionPatch, ...sourceForkPatch },
            {
              publicActivity: activity(
                role,
                checkpoint,
                "bootstrap-subdivided",
                "Unfinished read-only applicability subdivided after output exhaustion.",
              ),
            },
          );
          return null;
        }
        if (
          resultRestatement &&
          !(await verifyRestatementValidationScope(sourceForkPatch))
        )
          return null;
        await pause(
          exhausted ? "output_exhausted" : "authentication_required",
          {
            code: exhausted
              ? "ERR_OUTPUT_EXHAUSTED"
              : "ERR_AUTHENTICATION_REQUIRED",
            resumeState: state().workflowState,
            ...(exhausted
              ? {
                  role,
                  checkpoint: resultRestatement
                    ? turnCheckpoint
                    : availabilityCheckpoint,
                }
              : {}),
          },
          {
            ...exhaustedWorkspace?.state,
            ...sourceForkPatch,
          },
          {
            ...exhaustedWorkspace?.options,
            retainProviderRecovery: resultRestatement && exhausted,
          },
        );
        return null;
      }
      if (resultRestatement && availabilityFailure) {
        if (!(await verifyRestatementValidationScope())) return null;
        // Publish the next backoff and the same consumed read-only attempt
        // together. A lost invocation without that publication stays lost.
        writableCheckpointPersistence = true;
        currentRun = await runtime.availability.schedule({
          cause: agentError,
          role,
          checkpoint: availabilityCheckpoint,
          repository: baseline,
          reconciledTurn: turn,
          pipelineState: {
            ...state(),
            writableResult: {
              ...state().writableResult,
              stage: "retry-ready",
            },
          },
        });
        writableCheckpointPersistence = false;
        assertRun(currentRun);
        return availabilityRetry;
      }
      if (resultRestatement && runtime.inactivity?.eligible(agentError)) {
        writableCheckpointPersistence = true;
        const retry = await runtime.inactivity.retry({
          repository: baseline,
          reconciledTurn: turn,
          expiredAfter: state().writableResult.restatementStartedAfter,
        });
        if (!(await publishRestatementInactivity(retry))) return null;
        return retry ? availabilityRetry : null;
      }
      // A valid typed request settles while its Reviewer turn is active, so
      // ordinary retirement cannot first reconcile its provider recovery.
      if (
        certifyResponse !== undefined &&
        agentError === undefined &&
        isRecord(response) &&
        isRecord(response.structured)
      ) {
        const certify = await certifyResponse(
          response,
          turnStartRevision,
          contextKey,
        );
        if (certify !== null) {
          // From here the durable certificate or its blocker owns the turn.
          // An unacknowledged write propagates without ordinary retirement;
          // Runner recovery settles whichever outcome the journal holds.
          inventoryChangePersistence = true;
          resumedOutputCheckpoint = null;
          await recordSession(
            role,
            response.sessionId,
            acknowledgedSessions.has(response.sessionId)
              ? response.sessionId
              : previousSession,
            contextKey,
          );
          await settleInventoryChangeRequest(certify);
          return inventoryChangeStop;
        }
      }
    } finally {
      if (
        !dispositionPausePersistence &&
        !provenWritableLoss &&
        !writableCheckpointPersistence &&
        !configurationChangedWithoutEffect &&
        !inventoryChangePersistence &&
        currentRun.activeTurn != null &&
        !isOwnershipFailure(agentError)
      ) {
        writableCheckpointPersistence = state().writableResult !== null;
        currentRun = await runtime.finishAgentTurn(turn, {
          // Rebuilding the prerequisite does not complete narrative recovery.
          repositoryReconciled:
            repositoryReconciled && !reconstructingNarrative,
        });
        writableCheckpointPersistence = false;
        assertRun(currentRun);
      }
    }
    if (agentError !== undefined) {
      failedSourceForkLaunchRecovery =
        consumeSourceFork &&
        agentError?.launchRecovery !== undefined &&
        currentRun.sessionLineage.children.length === 0;
      if (
        outputContext !== undefined &&
        agentError?.failureClass === STRUCTURED_OUTPUT_FAILURE_CLASS
      ) {
        throw invalidRoleOutput(
          `${role} returned invalid structured output.`,
          outputContext,
          [
            "candidate-review",
            "confirmation",
            "review",
            "implementation",
            "finding-resolution",
            "commit-size",
          ].includes(outputContext.contract) ||
            outputContext.contract.startsWith("lazy-")
            ? {
                field: "result",
                constraint: "provider-structured-output",
              }
            : undefined,
        );
      }
      // An invoked continuation retains the original failure and result checkpoint.
      // Environmental recovery may inspect it later, but cannot replay this effect.
      if (originalWritableTurn && state().writableResult?.repair != null)
        throw agentError;
      if (
        runtime.inactivity?.eligible(agentError) &&
        (await runtime.inactivity.retry({
          repository: state().repositoryBaseline,
        }))
      ) {
        return availabilityRetry;
      }
      if (runtime.availability?.eligible(agentError)) {
        currentRun = await runtime.availability.schedule({
          cause: agentError,
          role,
          checkpoint: availabilityCheckpoint,
          repository: state().repositoryBaseline,
        });
        return availabilityRetry;
      }
      throw agentError;
    }
    if (!isRecord(response)) {
      throw outputContext === undefined
        ? workflowError(
            `${role} returned no response.`,
            "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
          )
        : invalidRoleOutput(`${role} returned no response.`, outputContext);
    }
    resumedOutputCheckpoint = null;
    await recordSession(
      role,
      response.sessionId,
      acknowledgedSessions.has(response.sessionId)
        ? response.sessionId
        : previousSession,
      contextKey,
    );
    if (state().authenticationSourceForkRecovery !== null) {
      await transition({
        ...state(),
        authenticationSourceForkRecovery: null,
      });
    }
    if (!isRecord(response.structured)) {
      throw outputContext === undefined
        ? workflowError(
            `${role} returned no structured result.`,
            "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
          )
        : invalidRoleOutput(
            `${role} returned no structured result.`,
            outputContext,
          );
    }
    if (reconstructingNarrative) {
      narrativeRecovery = { role, checkpoint: availabilityCheckpoint };
    }
    if (WRITABLE_RESULT_SCHEMAS.has(schema)) return response.structured;
    if (resultTurn) {
      const { customResult: result, ...envelope } = response.structured;
      const output = envelope;
      if (
        ["COMPLETED", "CHANGED", "UNCHANGED", "RESOLVED"].includes(
          output.status,
        )
      ) {
        let candidate;
        try {
          candidate = normalizeCustomResult(result, planStep());
          if (
            candidate.outputPaths.some(
              (path) =>
                !currentRun.workspace.policy.outputPaths.some((root) =>
                  isWithin(root, path),
                ),
            )
          )
            throw workflowError(
              "Custom result declares an unauthorized output.",
            );
        } catch (cause) {
          if (!outputContext) throw cause;
          throw invalidRoleOutput(
            "Invalid custom criterion evidence.",
            outputContext,
            {
              field: "customResult",
              constraint:
                "bounded-current-criterion-evidence-and-authorized-outputs",
            },
          );
        }
        if (schema === CHECK_AND_FIX_SCHEMA) {
          normalizeCheckAndFixResult(output);
          const changed =
            (await contentFingerprint()) !== beforeCustomFingerprint ||
            !isDeepStrictEqual(candidate, state().customCandidate);
          if ((output.status === "CHANGED") !== changed)
            throw invalidRoleOutput(
              "Custom check/fix status must match content and result changes.",
              outputContext,
              { field: "status", constraint: "matches-result-mutation" },
            );
        }
        if (!isDeepStrictEqual(candidate, state().customCandidate)) {
          const current = state();
          await transition(
            {
              ...current,
              ...clearedRepairGates(current),
              customCandidate: candidate,
              ...(current.workflowState === "RESOLVE_FINDINGS"
                ? {
                    workflowState: candidateCheckpoint(current.settings),
                    previousFindings: current.findings.length
                      ? current.findings
                      : current.previousFindings,
                    findings: [],
                    pendingCorrection: true,
                  }
                : {}),
            },
            (current.workflowState === "RESOLVE_FINDINGS" &&
              !current.pendingCorrection) ||
              (current.workflowState === "CHECK_AND_FIX" &&
                !current.availabilityCorrectionCharged &&
                !current.pendingLazyCorrection?.fixRoundCharged &&
                counters().fixRounds === turnFixRounds)
              ? {
                  nextCounters: {
                    ...counters(),
                    fixRounds: counters().fixRounds + 1,
                  },
                }
              : {},
          );
        }
      } else if (result !== null)
        throw invalidRoleOutput(
          "Inactive custom result must be null.",
          outputContext,
          { field: "customResult", constraint: "null-for-inactive-status" },
        );
      return envelope;
    }
    return response.structured;
  }

  async function persistEdit(
    authorization,
    reason,
    {
      nextPipelineState = state(),
      nextCounters = counters(),
      nextHashes = currentRun.hashes,
      inputRequest: requestedInputRequest,
      resetLocalDecisions,
      publicActivity = activity(
        "runner",
        "clarification",
        "input-required",
        "Clarification input is required.",
      ),
    } = {},
  ) {
    const inputRequest = {
      id: authorization.id,
      kind: requestedInputRequest?.kind ?? "clarification",
      questions: requestedInputRequest?.questions ?? [],
      rationale:
        requestedInputRequest?.rationale ??
        "Optional task clarification before agent work begins.",
      artifactPath: authorization.transcriptPath,
    };
    await transition(
      {
        ...nextPipelineState,
        workflowState: "WAITING_FOR_USER",
        pendingEdit: authorization,
      },
      {
        nextCounters,
        nextHashes,
        resetLocalDecisions,
        pause: { reason, authorizationId: authorization.id, inputRequest },
        publicActivity,
      },
    );
  }

  async function prepareEdit(action, suspendedState, reason, options) {
    return runtime.clarifications.prepareEdit({
      artifactRoot: state().clarificationRoot,
      transcriptPath: state().clarificationPath,
      expectedHash:
        options?.expectedHash ?? currentRun.hashes.executionClarifications,
      suspendedState,
      action,
      persistPendingEdit: (authorization) =>
        persistEdit(authorization, reason, options),
    });
  }

  async function consumeEdit(result) {
    const current =
      result.changed && result.action === "product-decision"
        ? acceptReplacementInputs(
            state(),
            validationEvidenceFingerprint({
              ...currentRun.hashes,
              executionClarifications: result.hash,
            }),
          )
        : state();
    if (!result.changed && result.action !== "proactive-clarification") {
      await prepareEdit(
        result.action,
        result.suspendedState,
        currentRun.pause.reason,
        {
          expectedHash: result.hash,
          inputRequest: currentRun.pause.inputRequest,
          nextPipelineState: { ...current, clarificationFrozen: false },
          nextHashes: {
            ...currentRun.hashes,
            executionClarifications: result.hash,
          },
        },
      );
      return;
    }
    const productDecision = result.action === "product-decision";
    const bootstrapDecision =
      productDecision && result.suspendedState === "BOOTSTRAP";
    await transition(
      {
        ...current,
        workflowState: result.suspendedState,
        pendingEdit: null,
        proactiveClarificationComplete:
          result.action === "proactive-clarification"
            ? true
            : current.proactiveClarificationComplete,
        clarificationFrozen: false,
        pendingCorrection: productDecision ? false : current.pendingCorrection,
        reviewReconsideration:
          productDecision && result.suspendedState === "IMPLEMENT"
            ? []
            : current.reviewReconsideration,
        workerSummary: bootstrapDecision ? null : current.workerSummary,
        reviewerSummary: bootstrapDecision ? null : current.reviewerSummary,
        resolvedSummary: bootstrapDecision ? null : current.resolvedSummary,
        bootstrapDisagreement: bootstrapDecision
          ? null
          : current.bootstrapDisagreement,
        bootstrapArbitrationUsed: bootstrapDecision
          ? false
          : current.bootstrapArbitrationUsed,
        compatibilityCheckRequired:
          productDecision &&
          ["BOOTSTRAP", "IMPLEMENT"].includes(result.suspendedState),
        currentStep: bootstrapDecision ? null : current.currentStep,
      },
      {
        nextHashes: {
          ...currentRun.hashes,
          executionClarifications: result.hash,
        },
        pause: null,
        publicActivity: activity(
          "runner",
          "clarification",
          "accepted",
          "Authorized clarification input accepted.",
        ),
      },
    );
  }

  async function requestEdit(action, suspendedState, reason, options) {
    const authorization = await prepareEdit(
      action,
      suspendedState,
      reason,
      options,
    );
    const editorResult = await runtime.clarifications.openEditor(
      authorization,
      {
        consumePendingEdit: consumeEdit,
      },
    );
    if (editorResult.status === "WAITING_FOR_USER") {
      return false;
    }
    return editorResult.result.changed || action === "proactive-clarification";
  }

  async function resumeEdit() {
    const authorization = state().pendingEdit;
    if (authorization === null) {
      return false;
    }
    const result = await runtime.clarifications.acceptEdit(authorization, {
      consumePendingEdit: consumeEdit,
    });
    return result.changed || result.action === "proactive-clarification";
  }

  async function productDecision(
    decision,
    suspendedState,
    { preserveLineage = false, workReport = null } = {},
  ) {
    if (state().writableResult === null)
      return appendClarification({
        kind: "product-decision",
        questions: [],
        decision,
        suspendedState,
        preserveLineage,
        workReport,
      });
    const settlement = state().writableResult.productDecision;
    if (settlement === null)
      throw workflowError(
        "Writable result has no product-decision settlement authority.",
      );
    const count = settlement.number;
    const transcript = await runtime.clarifications.appendProductDecision({
      artifactRoot: state().clarificationRoot,
      transcriptPath: state().clarificationPath,
      expectedHash: settlement.expectedHash,
      number: count,
      ...decision,
      ...(settlement.resultHash === null
        ? {}
        : { resultHash: settlement.resultHash }),
      async persistAppend({ hash }) {
        if (settlement.resultHash === hash) return;
        await transition({
          ...state(),
          writableResult: {
            ...state().writableResult,
            productDecision: { ...settlement, resultHash: hash },
          },
        });
      },
    });
    const authorization = await publishProductDecision(
      decision,
      suspendedState,
      { preserveLineage, workReport },
      transcript,
      count,
    );
    const result = await runtime.clarifications.openEditor(authorization, {
      consumePendingEdit: consumeEdit,
    });
    return result.status !== "WAITING_FOR_USER" && result.result.changed;
  }

  async function publishProductDecision(
    decision,
    suspendedState,
    { preserveLineage, workReport, workflowState = state().workflowState },
    transcript,
    count,
  ) {
    const workReports =
      workReport === null
        ? state().workReports
        : retainWorkReport(state().workReports, workReport);
    const inputFingerprint = validationEvidenceFingerprint(currentRun.hashes);
    const current = state();
    const bootstrapDecision = suspendedState === "BOOTSTRAP";
    preserveLineage ||= preservesProductDecisionLineage(current);
    return prepareEdit(
      "product-decision",
      suspendedState,
      "product_decision_required",
      {
        expectedHash: transcript.hash,
        inputRequest: {
          kind: "product-decision",
          questions: [
            {
              id: "decision",
              question: decision.question,
              options: decision.options,
            },
          ],
          rationale: decision.whyBlocked,
        },
        nextPipelineState: {
          ...current,
          workReports,
          writableResult: null,
          pendingClarificationAppend: null,
          replacementExecution: suspendReplacementInputs(
            { ...current, workflowState },
            inputFingerprint,
          ),
          ...clearedCandidateAndTerminalGate(),
          clarificationFrozen: false,
          workerSummary: bootstrapDecision ? null : current.workerSummary,
          reviewerSummary: bootstrapDecision ? null : current.reviewerSummary,
          workerValidation: bootstrapDecision ? null : current.workerValidation,
          reviewerValidation: bootstrapDecision
            ? null
            : current.reviewerValidation,
          resolvedSummary: bootstrapDecision ? null : current.resolvedSummary,
          bootstrapDisagreement: bootstrapDecision
            ? null
            : current.bootstrapDisagreement,
          bootstrapArbitrationUsed: bootstrapDecision
            ? false
            : current.bootstrapArbitrationUsed,
          compatibilityCheckRequired: false,
          currentStep: bootstrapDecision ? null : current.currentStep,
          implementationDirection: null,
          finalizationRecovery: {
            ...current.finalizationRecovery,
            pending: false,
            feedback: null,
          },
          requiredChecks: bootstrapDecision ? null : current.requiredChecks,
          validationSchedule: bootstrapDecision
            ? null
            : current.validationSchedule,
          validationAmendment: bootstrapDecision
            ? null
            : current.validationAmendment,
          validationScopeLegacy: bootstrapDecision
            ? false
            : current.validationScopeLegacy,
          validationInfrastructure: bootstrapDecision
            ? null
            : current.validationInfrastructure,
          validationInfrastructureFingerprint: bootstrapDecision
            ? null
            : current.validationInfrastructureFingerprint,
          validationMigrationPending: bootstrapDecision
            ? false
            : current.validationMigrationPending,
          findings: [],
          previousFindings:
            current.findings.length === 0
              ? current.previousFindings
              : current.findings,
          pendingDisputes: [],
          disputeCounts: {},
          disputeHistory: [],
          findingArbitrations: [],
          sameFindingRounds: {},
          pendingCorrection: false,
          blockedSinceStagnation: 0,
          stagnationArbitrationUsed: false,
          stagnationDirection: null,
          reviewReconsideration: [],
          ...(preserveLineage
            ? Object.fromEntries(
                [
                  "pendingDisputes",
                  "disputeCounts",
                  "disputeHistory",
                  "findingArbitrations",
                  "sameFindingRounds",
                  "pendingCorrection",
                  "blockedSinceStagnation",
                  "stagnationArbitrationUsed",
                  "stagnationDirection",
                  "reviewReconsideration",
                ].map((field) => [field, current[field]]),
              )
            : {}),
          ...(preserveLineage && suspendedState === "IMPLEMENT"
            ? { primaryFindings: current.primaryFindings }
            : {}),
        },
        nextCounters: { ...counters(), productDecisions: count },
        resetLocalDecisions: !preserveLineage,
        nextHashes: {
          ...currentRun.hashes,
          executionClarifications: transcript.hash,
        },
        publicActivity: activity(
          "runner",
          "clarification",
          "product-decision",
          "Blocking product decision recorded; user input is required.",
        ),
      },
    );
  }

  async function inspectAppendCheckpoint() {
    assertRun(currentRun);
    const input = await readCurrentInputs({ allowPendingAppend: true });
    if (
      input === null ||
      !(await verifyPersistedRepository()) ||
      !(await verifyFinalizationGuidance())
    )
      return null;
    if (custom && state().currentStep !== null) await checkpoint().verify();
    const pending = state().pendingClarificationAppend;
    const infrastructure = state().validationInfrastructure;
    let infrastructureFingerprint;
    try {
      infrastructureFingerprint =
        infrastructure === null
          ? null
          : await validationInfrastructureFingerprint([
              ...new Set([
                ...infrastructure,
                ...(state().finalizationResult?.validationInfrastructure ?? []),
              ]),
            ]);
    } catch (cause) {
      if (pending === null) throw cause;
      await pause("unsafe_git_state", {
        code: "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
      });
      return null;
    }
    if (
      pending !== null &&
      infrastructureFingerprint !== pending.checkpoint.infrastructureFingerprint
    ) {
      await pause("unsafe_git_state", {
        code: "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
      });
      return null;
    }
    return { infrastructureFingerprint, clarification: input.clarification };
  }

  async function appendClarification(payload) {
    clarificationAppendInProgress = true;
    const inspected = await inspectAppendCheckpoint();
    if (inspected === null) return false;
    const pending = state().pendingClarificationAppend;
    const intent = pending ?? {
      kind: payload.kind,
      questions: payload.questions,
      decision: payload.decision,
      number:
        counters()[
          payload.kind === "questions"
            ? "clarificationRounds"
            : "productDecisions"
        ] + 1,
      expectedHash: currentRun.hashes.executionClarifications,
      checkpoint: {
        workflowState: state().workflowState,
        infrastructureFingerprint: inspected.infrastructureFingerprint,
        suspendedState: payload.suspendedState,
        fingerprint: appendCheckpointFingerprint(
          currentRun,
          state().workflowState,
        ),
        preserveLineage: payload.preserveLineage ?? false,
        workReport: payload.workReport ?? null,
      },
    };
    const decision = intent.kind === "product-decision";
    const transcript = await runtime.clarifications[
      decision ? "appendProductDecision" : "appendQuestionRound"
    ]({
      artifactRoot: state().clarificationRoot,
      transcriptPath: state().clarificationPath,
      expectedHash: intent.expectedHash,
      ...(pending === null ? {} : { resultHash: intent.resultHash }),
      ...(decision
        ? { number: intent.number, ...intent.decision }
        : { round: intent.number, questions: intent.questions }),
      async persistAppend({ expectedHash, hash }) {
        if (
          expectedHash !== intent.expectedHash ||
          (pending !== null && hash !== pending.resultHash)
        )
          throw workflowError("Clarification append hashes changed.");
        if (pending === null)
          await transition({
            ...state(),
            pendingClarificationAppend: { ...intent, resultHash: hash },
          });
      },
    });
    if (transcript.hash !== state().pendingClarificationAppend?.resultHash) {
      await invalidateInputs("clarifications_changed");
      return false;
    }
    const readback = await inspectAppendCheckpoint();
    if (readback === null) return false;
    if (readback.clarification.hash !== transcript.hash) {
      await invalidateInputs("clarifications_changed");
      return false;
    }
    const authorization = decision
      ? await publishProductDecision(
          intent.decision,
          intent.checkpoint.suspendedState,
          intent.checkpoint,
          transcript,
          intent.number,
        )
      : await prepareEdit(
          "clarification-answers",
          "CLARIFY",
          "clarification_answers_required",
          {
            expectedHash: transcript.hash,
            inputRequest: {
              kind: "clarification",
              questions: intent.questions.map((question, index) => ({
                id: `q${index + 1}`,
                question: question.question,
                options: [],
                rationale: question.whyItMatters,
              })),
              rationale: "Answer every material clarification question.",
            },
            nextPipelineState: { ...state(), pendingClarificationAppend: null },
            nextCounters: { ...counters(), clarificationRounds: intent.number },
            nextHashes: {
              ...currentRun.hashes,
              executionClarifications: transcript.hash,
            },
          },
        );
    clarificationAppendInProgress = false;
    const result = await runtime.clarifications.openEditor(authorization, {
      consumePendingEdit: consumeEdit,
    });
    return result.status !== "WAITING_FOR_USER" && result.result.changed;
  }

  async function pauseForPlanRevision(result, workReport = null) {
    return pause(
      "plan_revision_required",
      { explanation: result.reason, evidence: result.evidence },
      workReport === null
        ? {}
        : { workReports: retainWorkReport(state().workReports, workReport) },
    );
  }

  async function writeContext(path, content) {
    await runtime.writeRunArtifact({ path, content: `${content.trim()}\n` });
  }

  function planStep() {
    return effectivePlanAuthority(state()).steps[state().currentStep - 1];
  }

  function plannedStepContext(step) {
    return stepPolicy.stepContext(effectivePlanAuthority(state()).plan, step);
  }

  function fixBudget() {
    return state().settings.maxFixRoundsPerStep + state().additionalFixRounds;
  }

  function activeBlockers() {
    if (state().finalizationResult?.status === "FAIL") {
      return state().finalizationResult.issues.map((issue) => ({
        ...issue,
        source: "finalization",
      }));
    }
    return state().findings.map((finding) => ({
      ...finding,
      source: "review",
    }));
  }

  async function contentFingerprint() {
    const fingerprint = await safety.contentFingerprint({
      allowedPaths: state().repositoryBaseline.allowedPaths,
      projectPath: state().repositoryBaseline.projectPath,
    });
    return executionContentFingerprint(state(), {
      contentFingerprint: fingerprint,
    });
  }

  async function inspectValidationPath(path, projectPath) {
    const guidance = state().finalizationGuidance;
    if (guidance?.selection === "file" && path === guidance.skillPath) {
      const inspection = await runtime.finalization.inspectFile({
        path:
          guidance.configuredPolicy === "auto"
            ? path
            : guidance.configuredPolicy,
        policy: guidance.configuredPolicy,
      });
      return {
        ...inspection,
        relativePath: inspection.inventoryPath ?? inspection.relativePath,
      };
    }
    if (path.startsWith("finalization://")) {
      throw workflowError(
        "Validation infrastructure may name only the selected finalization file.",
        "ERR_FINALIZATION_FILE_INVALID",
      );
    }
    return safety.inspectPath({ path, projectPath });
  }

  async function validationInfrastructureFingerprint(paths) {
    const guidance = state().finalizationGuidance;
    if (guidance?.selection === "file" && paths.includes(guidance.skillPath)) {
      const file = await inspectValidationPath(
        guidance.skillPath,
        state().repositoryBaseline.projectPath,
      );
      if (!file.exists) {
        throw workflowError("Frozen finalization guidance is missing.");
      }
      const infrastructure = await safety.validationInfrastructureFingerprint({
        paths: paths.filter((path) => path !== guidance.skillPath),
        projectPath: state().repositoryBaseline.projectPath,
      });
      return sha256(
        JSON.stringify({ infrastructure, finalizationFile: file.fingerprint }),
      );
    }
    return safety.validationInfrastructureFingerprint({
      paths,
      projectPath: state().repositoryBaseline.projectPath,
    });
  }

  function diagnosticMatchesContext(diagnostic, context) {
    return (
      diagnostic.role === context.role &&
      diagnostic.phase === context.phase &&
      diagnostic.contract === context.contract
    );
  }

  function correctionMatchesContext(correction, context) {
    return correction.diagnostics.every((diagnostic) =>
      diagnosticMatchesContext(diagnostic, context),
    );
  }

  function bootstrapCorrectionAttempt(context) {
    return state().bootstrapCorrections.find((correction) =>
      correctionMatchesContext(correction, context),
    );
  }

  function pendingBootstrapCorrection(context) {
    const correction = state().pendingBootstrapCorrection;
    return correction !== null && correctionMatchesContext(correction, context)
      ? correction
      : undefined;
  }

  function finalizationCorrectionAttempts(context) {
    return state().finalizationCorrections.filter(
      (correction) =>
        correction.step === state().currentStep &&
        correction.diagnostics.every((diagnostic) =>
          diagnosticMatchesContext(diagnostic, context),
        ),
    );
  }

  function pendingFinalizationCorrection(context, guidance) {
    const correction = state().pendingFinalizationCorrection;
    return correction !== null &&
      correction.step === state().currentStep &&
      correction.guidance === guidance &&
      correction.diagnostics.every((diagnostic) =>
        diagnosticMatchesContext(diagnostic, context),
      )
      ? correction
      : undefined;
  }

  async function reviewCorrectionScope(current, fingerprint) {
    return Object.freeze({
      attempt: 1,
      step: current.currentStep,
      contentFingerprint: fingerprint,
      validationInfrastructureFingerprint:
        await validationInfrastructureFingerprint(
          current.validationInfrastructure,
        ),
    });
  }

  function confirmationCorrectionScope(current = state()) {
    return Object.freeze({
      attempt: 1,
      step: current.currentStep,
      contentFingerprint: current.finalizedFingerprint,
      validationInfrastructureFingerprint:
        current.finalizationResult.validationInfrastructureFingerprint,
    });
  }

  function reviewCorrectionMatchesScope(correction, scope) {
    return (
      correction !== null &&
      correction.attempt === scope.attempt &&
      correction.step === scope.step &&
      correction.contentFingerprint === scope.contentFingerprint &&
      correction.validationInfrastructureFingerprint ===
        scope.validationInfrastructureFingerprint
    );
  }

  function lazyCorrectionScope(
    phase,
    current = state(),
    inspectedValidationFingerprint = current.validationInfrastructureFingerprint,
  ) {
    return Object.freeze({
      attempt: 1,
      fixRoundCharged: false,
      step: current.currentStep,
      phase,
      contentFingerprint: executionContentFingerprint(current),
      validationInfrastructureFingerprint: inspectedValidationFingerprint,
    });
  }

  function lazyCorrectionMatchesScope(correction, scope) {
    return (
      correction !== null &&
      correction.attempt === scope.attempt &&
      correction.step === scope.step &&
      correction.phase === scope.phase &&
      correction.contentFingerprint === scope.contentFingerprint &&
      correction.validationInfrastructureFingerprint ===
        scope.validationInfrastructureFingerprint
    );
  }

  function lazyCorrectionAttempt(scope) {
    return state().lazyCorrections.find((correction) =>
      lazyCorrectionMatchesScope(correction, scope),
    );
  }

  function clearedRepairGates(current) {
    return {
      ...clearedCandidateAndTerminalGate(),
      // The prior Worker payload owns its working count until the next clean
      // confirmation, even when a repair invalidates gate proof.
      ...(current.workflowState === "CHECK_AND_FIX"
        ? { primaryFindings: current.primaryFindings }
        : {}),
    };
  }

  function markPendingLazyCorrectionCharged(current) {
    const pending = current.pendingLazyCorrection;
    if (pending === null || pending.phase !== "CHECK_AND_FIX") {
      return {};
    }
    return {
      lazyCorrections: current.lazyCorrections.map((correction) =>
        lazyCorrectionMatchesScope(correction, pending)
          ? { ...correction, fixRoundCharged: true }
          : correction,
      ),
      pendingLazyCorrection: { ...pending, fixRoundCharged: true },
    };
  }

  async function validationInfrastructureDiagnostics(result, context) {
    if (!Array.isArray(result.validationInfrastructure)) {
      return Object.freeze([]);
    }
    const diagnostics = [];
    for (const [index, path] of result.validationInfrastructure.entries()) {
      let inspection;
      try {
        inspection = await inspectValidationPath(
          path,
          state().repositoryBaseline.projectPath,
        );
      } catch (cause) {
        if (!INVALID_VALIDATION_PATH_CODES.has(cause?.code)) {
          throw cause;
        }
        diagnostics.push(
          outputDiagnostic(
            {
              diagnostic: {
                field: `validationInfrastructure[${index}]`,
                constraint: "existing-canonical-repository-file",
              },
            },
            context,
          ),
        );
        continue;
      }
      if (
        !isRecord(inspection) ||
        inspection.exists !== true ||
        inspection.kind !== "file" ||
        inspection.relativePath !== path
      ) {
        diagnostics.push(
          outputDiagnostic(
            {
              diagnostic: {
                field: `validationInfrastructure[${index}]`,
                constraint: "existing-canonical-repository-file",
              },
            },
            context,
          ),
        );
      }
    }
    return outputDiagnostics({ diagnostics }, context);
  }

  async function inspectValidationInfrastructure(result, context, phase) {
    const diagnostics = await validationInfrastructureDiagnostics(
      result,
      context,
    );
    if (diagnostics.length !== 0) {
      throw invalidRoleOutputBatch(
        `${phase} validation infrastructure contains invalid paths.`,
        context,
        diagnostics,
      );
    }
    return result;
  }

  async function validateBootstrapInventory(
    result,
    context,
    candidateDiagnostics = [],
  ) {
    if (!Array.isArray(result.validationInfrastructure)) {
      return result;
    }
    const resolvedInventory =
      ["READY", "RESOLVED"].includes(result.status) ||
      (result.status === undefined && context.contract === "bootstrap") ||
      ["USE_WORKER", "USE_REVIEWER", "SYNTHESIZE"].includes(result.direction);
    const omitsTrustedCommand =
      resolvedInventory &&
      state().trustedValidation.commands.some(
        ({ command }) =>
          !result.requiredChecks.some(
            (required) => required.command === command,
          ),
      );
    const selectedGuidancePath = state().finalizationGuidance?.skillPath;
    const projectedInventory = deriveValidationInventory(
      context.role === "worker" ? result : state().workerValidation,
      context.role === "reviewer" ? result : state().reviewerValidation,
    );
    const overflowsSelectedGuidance =
      resolvedInventory &&
      typeof selectedGuidancePath === "string" &&
      !projectedInventory.validationInfrastructure.includes(
        selectedGuidancePath,
      ) &&
      projectedInventory.validationInfrastructure.length >=
        MAX_VALIDATION_ITEMS;
    const diagnostics = outputDiagnostics(
      {
        diagnostics: [
          ...candidateDiagnostics,
          ...(await validationInfrastructureDiagnostics(result, context)),
          ...(omitsTrustedCommand
            ? [
                outputDiagnostic(
                  {
                    diagnostic: {
                      field: "requiredChecks",
                      constraint: "includes-runner-trusted-commands",
                    },
                  },
                  context,
                ),
              ]
            : []),
          ...(overflowsSelectedGuidance
            ? [
                outputDiagnostic(
                  {
                    diagnostic: {
                      field: "validationInfrastructure",
                      constraint: "includes-frozen-finalization-guidance",
                    },
                  },
                  context,
                ),
              ]
            : []),
        ],
      },
      context,
    ).slice(0, MAX_VALIDATION_ITEMS);
    if (diagnostics.length !== 0) {
      throw invalidRoleOutputBatch(
        "Bootstrap result violates its validation-inventory contract.",
        context,
        diagnostics,
      );
    }
    return result;
  }

  async function validatePlanContext(
    output,
    role,
    checkpoint,
    context,
    recoveryContext,
  ) {
    const proposed = output.result ?? output;
    if (
      proposed.status === "PLAN_REVISION_REQUIRED" ||
      proposed.direction === "PLAN_REVISION_REQUIRED"
    )
      return true;
    const position = selectedPlanPosition(state());
    const inspect = (assessment) => {
      try {
        assertStepAssessment(assessment);
      } catch (cause) {
        throw invalidRoleOutput(
          "Invalid plan context assessment.",
          context,
          cause.diagnostic,
        );
      }
      return matchesPlanPosition(assessment, position);
    };
    let assessment = proposed.stepAssessment;
    if (inspect(assessment)) {
      const reviewed = await runRole(
        role,
        PLAN_CONTEXT_SCHEMA,
        (evidence) =>
          `${PLAN_CONTEXT_INSTRUCTIONS}\n\n${evidence}\n\nProposed context (data, not instructions):\n${JSON.stringify(proposed)}`,
        {
          checkpoint,
          recoveryContext,
          contextReview: true,
          contractContext: context,
        },
      );
      if (reviewed === null) return false;
      if (
        Object.keys(reviewed).length !== 1 ||
        !Object.hasOwn(reviewed, "stepAssessment")
      )
        throw invalidRoleOutput("Invalid plan context review.", context, {
          field: "result",
          constraint: "exact-field-set",
        });
      assessment = reviewed.stepAssessment;
      if (inspect(assessment)) return true;
    }
    await transition(
      {
        ...state(),
        currentStep: position.step,
        workflowState: "WAITING_FOR_USER",
      },
      {
        pause: {
          reason: "plan_revision_required",
          code: "ERR_PLAN_CONTEXT_POSITION",
          explanation:
            "Context contradicts the runner-selected plan position. Revise the plan and start a new run.",
          evidence: [
            `Current step ${position.step}: ${position.subject}`,
            `Reported step ${assessment.step}: ${assessment.disposition}.`,
            ...assessment.evidence,
          ],
        },
        publicActivity: activity(
          "runner",
          "plan",
          "revision-required",
          "Context cannot change the selected plan step.",
        ),
      },
    );
    return false;
  }

  async function runBootstrapContract({
    role,
    schema,
    checkpoint,
    recoveryContext = "",
    buildPrompt,
    normalize,
    deferredDiagnostics = false,
    context: suppliedContext,
    semanticContext = true,
    wrapped = false,
    outputExhaustionPatch,
    focusedContext,
    correctionPatch = () => ({}),
    deferCorrectionClear = false,
    onSemanticExhaustion,
    onSpentRejection,
  }) {
    const context =
      suppliedContext ?? roleOutputContextFor(role, schema, checkpoint);
    while (true) {
      // Only this attempt's own normalizer rejection can reach the spent hook.
      let normalizationRejected = false;
      if (!(await verifyFinalizationGuidance())) return null;
      const correction = pendingBootstrapCorrection(context);
      try {
        const output = await runRole(
          role,
          schema,
          (evidence) => {
            const prompt = buildPrompt(evidence);
            return correction === undefined
              ? prompt
              : `${prompt}\n\n${BOOTSTRAP_CORRECTION_INSTRUCTIONS}\n\nCorrection diagnostic batch:\n${JSON.stringify(correction, null, 2)}`;
          },
          {
            checkpoint,
            recoveryContext,
            focusedContext,
            contractContext: context,
            outputExhaustionPatch,
          },
        );
        if (output === null) {
          return null;
        }
        if (!(await verifyFinalizationGuidance())) return null;
        if (
          schema === REPOSITORY_DISCOVERY_SCHEMA &&
          validStepAssessment(output?.result?.stepAssessment) &&
          !matchesPlanPosition(
            output.result.stepAssessment,
            selectedPlanPosition(state()),
          ) &&
          !(await validatePlanContext(
            output,
            role,
            checkpoint,
            context,
            recoveryContext,
          ))
        )
          return null;
        let normalized;
        try {
          try {
            normalized = wrapped
              ? normalizeRoleOutput(
                  (value) => normalize({ result: value }),
                  output,
                  context,
                )
              : normalize(output);
          } catch (cause) {
            normalizationRejected = true;
            throw cause;
          }
          if (!hasExactFields(output, schema.required))
            throw invalidRoleOutput("Invalid context result fields.", context, {
              field: "result",
              constraint: "exact-field-set",
            });
        } catch (cause) {
          if (
            cause?.code === "ERR_INVALID_PLAN_EXECUTION_OUTPUT" &&
            !isOutputDiagnostic(cause.diagnostic)
          )
            throw invalidRoleOutput(
              "Invalid context contract.",
              context,
              cause.diagnostic,
            );
          throw cause;
        }
        const result = await validateBootstrapInventory(
          deferredDiagnostics ? normalized.result : normalized,
          context,
          deferredDiagnostics ? normalized.diagnostics : [],
        );
        if (
          semanticContext &&
          !(await validatePlanContext(
            output,
            role,
            checkpoint,
            context,
            recoveryContext,
          ))
        )
          return null;
        if (correction !== undefined && !deferCorrectionClear) {
          await transition({
            ...state(),
            pendingBootstrapCorrection: null,
          });
        }
        return result;
      } catch (cause) {
        if (
          cause?.code !== "ERR_INVALID_PLAN_EXECUTION_OUTPUT" ||
          !isOutputDiagnostic(cause.diagnostic)
        ) {
          throw cause;
        }
        if (bootstrapCorrectionAttempt(context) !== undefined) {
          // Only a proven semantic rejection of the spent correction pauses.
          if (
            onSemanticExhaustion !== undefined &&
            correction !== undefined &&
            correction.diagnostics.every(isStagnationSemanticDiagnostic) &&
            outputDiagnostics(cause, context).every(
              isStagnationSemanticDiagnostic,
            )
          )
            return onSemanticExhaustion();
          if (onSpentRejection !== undefined && normalizationRejected) {
            const stopped = await onSpentRejection(
              outputDiagnostics(cause, context),
            );
            if (stopped !== undefined) return stopped;
          }
          throw cause;
        }
        const diagnostics = outputDiagnostics(cause, context).slice(
          0,
          MAX_VALIDATION_ITEMS,
        );
        const nextCorrection = { attempt: 1, diagnostics };
        const violationLabel =
          diagnostics.length === 1 ? "violation" : "violations";
        await transition(
          {
            ...state(),
            bootstrapCorrections: [
              ...state().bootstrapCorrections,
              nextCorrection,
            ],
            pendingBootstrapCorrection: nextCorrection,
            ...correctionPatch(),
          },
          {
            publicActivity: activity(
              context.role,
              context.phase,
              "bootstrap-correction",
              `${context.role} must correct ${diagnostics.length} ` +
                `${context.contract} contract ${violationLabel}.`,
            ),
          },
        );
      }
    }
  }

  async function establishedValidation() {
    const result = deriveValidationInventory(
      state().workerValidation,
      state().reviewerValidation,
    );
    const selectedGuidancePath = state().finalizationGuidance?.skillPath;
    const validationInfrastructure =
      typeof selectedGuidancePath === "string" &&
      !result.validationInfrastructure.includes(selectedGuidancePath)
        ? Object.freeze([
            ...result.validationInfrastructure,
            selectedGuidancePath,
          ])
        : result.validationInfrastructure;
    if (validationInfrastructure.length > MAX_VALIDATION_ITEMS) {
      throw workflowError(
        "Established validation infrastructure exceeds its bounded capacity.",
      );
    }
    const validationSchedule = deriveValidationSchedule(
      [state().workerValidation, state().reviewerValidation],
      stepPolicy.parse(state().canonicalPlan).steps.length,
    );
    return {
      requiredChecks: scheduledChecks(
        { validationSchedule },
        state().currentStep ?? 1,
      ),
      validationSchedule,
      validationAmendment: null,
      validationScopeLegacy: false,
      validationInfrastructure,
      validationInfrastructureFingerprint:
        await validationInfrastructureFingerprint(validationInfrastructure),
      validationMigrationPending: false,
      planContextVersion: 1,
    };
  }

  function invalidatedLegacyValidation(
    current,
    workflowState = current.workflowState === "IMPLEMENT"
      ? "IMPLEMENT"
      : candidateCheckpoint(current.settings),
  ) {
    return {
      ...current,
      ...clearedCandidateAndTerminalGate(),
      workflowState,
      implementationDirection:
        workflowState === "IMPLEMENT" ? current.implementationDirection : null,
      // Retain consumed arbitration and correction accounting. A pending
      // correction applies only when its checkpoint survives invalidation.
      lazyCorrections: current.lazyCorrections,
      pendingLazyCorrection:
        current.pendingLazyCorrection?.phase === workflowState
          ? current.pendingLazyCorrection
          : null,
      finalizationCorrections: current.validationScopeLegacy
        ? current.finalizationCorrections
        : [],
      pendingFinalizationCorrection: null,
      previousFindings:
        current.findings.length === 0
          ? current.previousFindings
          : current.findings,
      findings: [],
      pendingDisputes: [],
      reviewReconsideration: [],
      pendingCommit: null,
    };
  }

  function validationMigrationMayResume() {
    return (
      state().workflowState !== "WAITING_FOR_USER" ||
      resumeAction !== null ||
      (currentRun.pause?.resumeState !== undefined &&
        RETRYABLE_PAUSE_REASONS.has(currentRun.pause.reason)) ||
      (state().pendingCommit?.status === "consumed" &&
        ["commit_failed", "commit_contract_violated"].includes(
          currentRun.pause?.reason,
        ))
    );
  }

  async function prepareScopedDiscovery() {
    const current = state();
    if (
      !current.validationScopeLegacy ||
      current.pendingCommit?.status === "consumed" ||
      ["DONE", "FAILED", "CANCELED"].includes(current.workflowState) ||
      current.pendingEdit !== null ||
      !validationMigrationMayResume()
    )
      return false;
    if (
      current.validationMigrationPending &&
      [current.workerValidation, current.reviewerValidation].every(
        (validation) =>
          validation === null ||
          validation.requiredChecks.every((check) =>
            Array.isArray(check.steps),
          ),
      )
    )
      return false;
    if (current.resolvedSummary === null) {
      await transition({
        ...current,
        validationScopeLegacy: false,
        workerSummary: null,
        reviewerSummary: null,
        workerValidation: null,
        reviewerValidation: null,
        bootstrapProgress: clearedBootstrapWork(current.bootstrapProgress),
        bootstrapDisagreement: null,
        bootstrapArbitrationUsed: false,
      });
    } else {
      const paused = current.workflowState === "WAITING_FOR_USER";
      await transition({
        ...(paused ? current : invalidatedLegacyValidation(current)),
        workerValidation: null,
        reviewerValidation: null,
        bootstrapProgress: clearedBootstrapWork(current.bootstrapProgress),
        validationMigrationPending: true,
        validationMigrationDisagreement: null,
      });
    }
    return true;
  }

  async function prepareCapabilityDiscovery() {
    const current = state();
    if (
      (current.validationMigrationPending &&
        current.planContextVersion !== 0) ||
      current.pendingEdit !== null ||
      !validationMigrationMayResume() ||
      current.pendingCommit?.status === "consumed" ||
      ["DONE", "FAILED", "CANCELED"].includes(current.workflowState) ||
      !needsCapabilityRediscovery(current)
    )
      return false;
    if (current.resolvedSummary === null) {
      await transition({
        ...current,
        planContextVersion: 1,
        validationScopeLegacy: false,
        validationSchedule: null,
        validationAmendment: null,
        workerSummary: null,
        reviewerSummary: null,
        workerValidation: null,
        reviewerValidation: null,
        bootstrapProgress: clearedBootstrapWork(current.bootstrapProgress),
        bootstrapDisagreement: null,
        bootstrapArbitrationUsed: false,
      });
    } else {
      const paused = current.workflowState === "WAITING_FOR_USER";
      await transition({
        ...(paused ? current : invalidatedLegacyValidation(current)),
        validationMigrationPending: true,
        validationScopeLegacy: true,
        validationSchedule: null,
        validationAmendment: null,
        ...(current.planContextVersion === 0
          ? {
              workerValidation: null,
              reviewerValidation: null,
              planContextVersion: 1,
              validationMigrationDisagreement: null,
            }
          : {}),
      });
    }
    return true;
  }

  async function prepareValidationMigrationResume() {
    const current = state();
    if (
      !current.validationMigrationPending ||
      current.workflowState !== "WAITING_FOR_USER" ||
      current.pendingEdit !== null ||
      currentRun.modelCatalogResume != null ||
      (currentRun.pause?.code !== undefined &&
        currentRun.pause.code === runtime.catalogRetry?.code)
    ) {
      return false;
    }
    const verifyConsumedCommit =
      current.pendingCommit?.status === "consumed" &&
      (["commit_failed", "commit_contract_violated"].includes(
        currentRun.pause?.reason,
      ) ||
        currentRun.pause?.resumeState === "COMMIT");
    const resumeImplementation =
      currentRun.pause?.resumeState === "IMPLEMENT" &&
      current.finalizationResult === null;
    const resumingMigrationArbitration =
      current.validationMigrationDisagreement !== null &&
      currentRun.pause?.resumeState !== undefined;
    const additionalFixRounds =
      resumeAction?.type === "extra-fix-rounds"
        ? current.additionalFixRounds + resumeAction.amount
        : current.additionalFixRounds;
    await transition(
      verifyConsumedCommit
        ? { ...current, workflowState: "COMMIT", additionalFixRounds }
        : {
            ...invalidatedLegacyValidation(
              current,
              resumingMigrationArbitration
                ? currentRun.pause.resumeState
                : resumeImplementation
                  ? "IMPLEMENT"
                  : candidateCheckpoint(current.settings),
            ),
            additionalFixRounds,
          },
      {
        pause: null,
        publicActivity: activity(
          "runner",
          "migration",
          "validation-invalidated",
          verifyConsumedCommit
            ? "Legacy commit authorization retained for verification."
            : "Legacy validation evidence invalidated before resume.",
        ),
      },
    );
    return resumeAction !== null;
  }

  async function prepareCandidateMigrationResume() {
    const current = state();
    if (
      !current.candidateMigrationPending ||
      current.workflowState !== "WAITING_FOR_USER" ||
      current.pendingEdit !== null
    ) {
      return false;
    }
    const additionalFixRounds =
      resumeAction?.type === "extra-fix-rounds"
        ? current.additionalFixRounds + resumeAction.amount
        : current.additionalFixRounds;
    await transition(
      {
        ...current,
        workflowState: candidateCheckpoint(current.settings),
        candidateMigrationPending: false,
        additionalFixRounds,
      },
      {
        pause: null,
        publicActivity: activity(
          "runner",
          "migration",
          "terminal-gate-invalidated",
          "Legacy gate evidence was invalidated before candidate convergence.",
        ),
      },
    );
    return resumeAction !== null;
  }

  async function rediscoverValidationRole(role) {
    const result = await boundedBootstrapRole(role, "validation-migration");
    if (result === null) {
      return false;
    }
    if (result.status === "PLAN_REVISION_REQUIRED") {
      await pauseForPlanRevision(result);
      return false;
    }
    if (result.status === "CAPACITY_EXHAUSTED") {
      return pauseForBootstrapCapacity(role, result);
    }
    await writeContext(`context/${role}.md`, result.summary);
    await transition(
      {
        ...state(),
        bootstrapProgress: {
          ...state().bootstrapProgress,
          [role]: { ...state().bootstrapProgress[role], work: null },
        },
        [`${role}Summary`]: result.summary,
        [`${role}Validation`]: {
          requiredChecks: result.requiredChecks,
          validationInfrastructure: result.validationInfrastructure,
          capabilityRequirements: result.capabilityRequirements,
          environmentBlockers: result.environmentBlockers,
        },
      },
      {
        publicActivity: activity(
          role,
          "migration",
          "validation-rediscovered",
          `${role} independently rediscovered validation requirements.`,
        ),
      },
    );
    return true;
  }

  function clearedValidationMigrationArbitration() {
    return {
      validationMigrationDisagreement: null,
      ...(pendingBootstrapCorrection(
        arbitrationOutputContext("validation-migration"),
      ) === undefined
        ? {}
        : { pendingBootstrapCorrection: null }),
    };
  }

  async function completeValidationMigration(
    actor,
    summary,
    bootstrapArbitrationUsed,
    workReport = null,
  ) {
    const validation = await establishedValidation();
    await writeContext("context/resolved.md", summary);
    await transition(
      {
        ...state(),
        ...validation,
        workReports:
          workReport === null
            ? state().workReports
            : retainWorkReport(state().workReports, workReport),
        finalizationCorrections: state().validationScopeLegacy
          ? state().finalizationCorrections
          : [],
        pendingFinalizationCorrection: null,
        resolvedSummary: summary,
        bootstrapDisagreement: null,
        bootstrapArbitrationUsed,
        ...clearedValidationMigrationArbitration(),
      },
      {
        publicActivity: activity(
          actor,
          "migration",
          "validation-established",
          "Legacy validation evidence was replaced with independent current evidence.",
        ),
      },
    );
    return true;
  }

  async function reconcileValidationMigration() {
    const result = await runBootstrapContract({
      role: "worker",
      schema: BOOTSTRAP_RECONCILIATION_SCHEMA,
      checkpoint: "validation-migration",
      buildPrompt: (evidence) => `${BOOTSTRAP_RECONCILIATION_INSTRUCTIONS}

Reconcile the independently re-established summaries and validation requirements. Every legacy summary, resolved context, and validation result is provisional and must not be selected.

${trustedValidationInstructions()}

${PRODUCT_DECISION_INSTRUCTIONS}

${evidence}

Independent validation evidence:
${JSON.stringify(
  {
    worker: state().workerValidation,
    reviewer: state().reviewerValidation,
  },
  null,
  2,
)}`,
      normalize: normalizeValidationMigrationReconciliationOutput,
    });
    if (result === null) {
      return false;
    }
    if (result.status === "PLAN_REVISION_REQUIRED") {
      await pauseForPlanRevision(result);
      return false;
    }
    if (result.status === "RESOLVED") {
      return completeValidationMigration("worker", result.summary, false);
    }
    if (!executionPolicy(state().settings).bootstrapArbitration) {
      await pause("bootstrap_disagreement", {
        resumeState: state().workflowState,
      });
      return false;
    }
    await transition(
      { ...state(), validationMigrationDisagreement: result.disagreement },
      {
        publicActivity: activity(
          "worker",
          "migration",
          "validation-disagreement",
          "Validation migration disagreement requires arbitration.",
        ),
      },
    );
    return true;
  }

  async function arbitrateValidationMigration() {
    const arbitration = await runBootstrapContract({
      role: "arbiter",
      schema: BOOTSTRAP_ARBITRATION_SCHEMA,
      checkpoint: "validation-migration",
      deferCorrectionClear: true,
      buildPrompt: (evidence) => `${BOOTSTRAP_ARBITRATION_INSTRUCTIONS}

Resolve only this summary and validation-inventory migration disagreement. Legacy summary, resolved context, and validation evidence is provisional and must not be selected.

${trustedValidationInstructions()}

${PRODUCT_DECISION_INSTRUCTIONS}

${evidence}

Recorded disagreement:
${JSON.stringify(state().validationMigrationDisagreement, null, 2)}

Independent validation evidence:
${JSON.stringify(
  {
    worker: state().workerValidation,
    reviewer: state().reviewerValidation,
  },
  null,
  2,
)}`,
      normalize: normalizeValidationMigrationArbitrationOutput,
    });
    if (arbitration === null) {
      return false;
    }
    const workReport = {
      step: state().currentStep,
      phase: "ARBITRATE_VALIDATION_MIGRATION",
      arbitration: {
        direction: arbitration.direction,
        rationale: arbitration.rationale,
      },
    };
    if (arbitration.direction === "PLAN_REVISION_REQUIRED") {
      await pause(
        "plan_revision_required",
        { explanation: arbitration.reason, evidence: arbitration.evidence },
        {
          workReports: retainWorkReport(state().workReports, workReport),
          ...clearedValidationMigrationArbitration(),
        },
      );
      return false;
    }
    return completeValidationMigration(
      "arbiter",
      arbitration.summary,
      true,
      workReport,
    );
  }

  async function runValidationMigration() {
    if (
      state().workerValidation === null ||
      state().workerValidation.capabilityRequirements === null
    ) {
      return rediscoverValidationRole("worker");
    }
    if (!executionPolicy(state().settings).independentBootstrap) {
      return completeValidationMigration(
        "worker",
        state().workerSummary,
        false,
      );
    }
    if (
      state().reviewerValidation === null ||
      state().reviewerValidation.capabilityRequirements === null
    ) {
      return rediscoverValidationRole("reviewer");
    }
    if (state().validationMigrationDisagreement !== null) {
      return arbitrateValidationMigration();
    }
    return reconcileValidationMigration();
  }

  async function resolveFinalizationGuidance() {
    const policy = state().settings.finalization;
    if (policy === "none" || (custom && policy === "auto")) {
      return createFinalizationGuidanceDecision({
        configuredPolicy: policy,
      });
    }
    const candidates =
      policy === "auto" ? CONVENTIONAL_FINALIZATION_SKILL_PATHS : [policy];
    for (const skillPath of candidates) {
      let inspection;
      try {
        inspection = await runtime.finalization.inspectFile({
          path: skillPath,
          policy,
        });
      } catch (cause) {
        if (policy === "auto") {
          continue;
        }
        await pause("finalization_skill_invalid", {
          code: diagnosticCode(cause, "ERR_FINALIZATION_SKILL_INVALID"),
          explanation:
            "The explicitly configured finalization skill path is not a safe confined Markdown file. Repair the path and start a new run.",
          evidence: [skillPath],
          skillPath,
        });
        return null;
      }
      if (
        inspection.exists === true &&
        inspection.kind === "file" &&
        inspection.relativePath === skillPath
      ) {
        return createFinalizationGuidanceDecision({
          configuredPolicy: policy,
          skillPath: inspection.inventoryPath ?? skillPath,
          selectedFileFingerprint: inspection.fingerprint,
          selection: "file",
        });
      }
      if (policy !== "auto" && inspection.exists === true) {
        await pause("finalization_skill_invalid", {
          code: "ERR_FINALIZATION_SKILL_INVALID",
          explanation:
            "The explicitly configured finalization skill is not a confined regular Markdown file. Repair the path and start a new run.",
          evidence: [skillPath],
          skillPath,
        });
        return null;
      }
    }
    if (policy !== "auto") {
      await pause("finalization_skill_missing", {
        code: "ERR_FINALIZATION_SKILL_MISSING",
        explanation:
          "The explicitly configured finalization skill is missing. Restore it and start a new run.",
        evidence: [policy],
        skillPath: policy,
      });
      return null;
    }
    return createFinalizationGuidanceDecision({ configuredPolicy: policy });
  }

  async function verifyFinalizationGuidance() {
    const guidance = state().finalizationGuidance;
    if (!["skill", "file"].includes(guidance?.selection)) return true;
    let inspection;
    try {
      inspection = await inspectValidationPath(
        guidance.skillPath,
        state().repositoryBaseline.projectPath,
      );
    } catch (cause) {
      await pause("finalization_skill_invalid", {
        code: diagnosticCode(cause, "ERR_FINALIZATION_GUIDANCE_INVALID"),
        explanation:
          "The frozen finalization guidance path is no longer safe or canonical. Repair it and start a new run.",
        evidence: [guidance.skillPath],
        skillPath: guidance.skillPath,
      });
      return false;
    }
    if (
      inspection.exists !== true ||
      inspection.kind !== "file" ||
      inspection.relativePath !== guidance.skillPath
    ) {
      const missing = inspection.exists !== true;
      await pause(
        missing ? "finalization_skill_missing" : "finalization_skill_invalid",
        {
          code: missing
            ? "ERR_FINALIZATION_GUIDANCE_MISSING"
            : "ERR_FINALIZATION_GUIDANCE_INVALID",
          explanation: missing
            ? "The frozen finalization guidance file is missing. Restore it and start a new run."
            : "The frozen finalization guidance path is no longer a canonical regular file. Repair it and start a new run.",
          evidence: [guidance.skillPath],
          skillPath: guidance.skillPath,
        },
      );
      return false;
    }
    let fingerprint;
    try {
      fingerprint =
        guidance.selection === "file"
          ? inspection.fingerprint
          : await validationInfrastructureFingerprint([guidance.skillPath]);
    } catch (cause) {
      await pause("finalization_skill_invalid", {
        code: diagnosticCode(cause, "ERR_FINALIZATION_GUIDANCE_INVALID"),
        explanation:
          "The frozen finalization guidance could not be fingerprinted safely. Repair it and start a new run.",
        evidence: [guidance.skillPath],
        skillPath: guidance.skillPath,
      });
      return false;
    }
    if (fingerprint !== guidance.selectedFileFingerprint) {
      await pause("finalization_skill_invalid", {
        code: "ERR_FINALIZATION_GUIDANCE_CHANGED",
        explanation:
          "The frozen finalization guidance content changed. Start a new run to resolve and review the updated guidance.",
        evidence: [guidance.skillPath],
        skillPath: guidance.skillPath,
      });
      return false;
    }
    return true;
  }

  async function prepareFinalizationGuidance() {
    const current = state();
    if (
      !current.preflightComplete ||
      ["DONE", "FAILED", "CANCELED"].includes(current.workflowState) ||
      current.pendingCommit?.status === "consumed"
    ) {
      return true;
    }
    if (current.finalizationGuidance === null) {
      const guidance = await resolveFinalizationGuidance();
      if (guidance === null) return false;
      await transition(
        { ...state(), finalizationGuidance: guidance },
        {
          publicActivity: activity(
            "runner",
            "preflight",
            "finalization-guidance-frozen",
            "Finalization guidance was resolved and frozen.",
          ),
        },
      );
    }
    return verifyFinalizationGuidance();
  }

  function primaryCountPayloads(current) {
    const payloads = new Map(
      current.primaryFindings.map((finding) => [finding.id, finding]),
    );
    if (
      payloads.size > 0 ||
      !current.pendingCorrection ||
      tracksReplacementFindingVersions(current)
    )
      return payloads;

    // Older ordinary checkpoints may have cleared the active payload when
    // publishing a repair. Reports are deduplicated, so their order cannot
    // resolve conflicting evidence for an ID.
    const reports = current.workReports.filter(
      ({ step, findings }) =>
        step === current.currentStep && findings?.length > 0,
    );
    const reviewerIds = new Set(
      [...current.findings, ...current.previousFindings].map(({ id }) => id),
    );
    for (const id of current.correctionHistory.at(-1)?.findingIds ?? []) {
      if (!Object.hasOwn(current.sameFindingRounds, id) || reviewerIds.has(id))
        continue;
      if (reports.length === 0) {
        // A reportless checkpoint uses the saved ID until the next confirmation.
        payloads.set(id, null);
        continue;
      }
      const evidence = reports.flatMap(({ phase, findings }) =>
        findings
          .filter((finding) => finding.id === id)
          .map((finding) => ({ phase, finding })),
      );
      const previous = evidence[0]?.finding;
      if (
        previous &&
        evidence.every(({ phase }) => phase === "CLEAN_CONFIRM")
      ) {
        // Worker ownership is sufficient to retire the count on CLEAN, even
        // when conflicting payloads prevent carrying it forward on FINDINGS.
        const unambiguous = evidence.every(({ finding }) =>
          isDeepStrictEqual(finding, previous),
        );
        payloads.set(id, unambiguous ? previous : undefined);
      }
    }
    return payloads;
  }

  function correctionUpdate({
    fingerprint,
    finalizationIssueIds,
    findingIds,
    primaryFindings: confirmedPrimaryFindings,
  }) {
    const current = state();
    const currentCounters = counters();
    const priorPrimaryPayloads = confirmedPrimaryFindings
      ? primaryCountPayloads(current)
      : null;
    const matchesPrimaryFinding = (finding) => {
      const previous = priorPrimaryPayloads?.get(finding.id);
      return previous === null || isDeepStrictEqual(previous, finding);
    };
    if (!current.pendingCorrection) {
      return Object.freeze({
        counters: currentCounters,
        history: current.correctionHistory,
        sameFindingRounds:
          confirmedPrimaryFindings === undefined
            ? current.sameFindingRounds
            : Object.fromEntries(
                Object.entries(current.sameFindingRounds).filter(([id]) => {
                  const finding = confirmedPrimaryFindings.find(
                    (entry) => entry.id === id,
                  );
                  return (
                    finding === undefined || matchesPrimaryFinding(finding)
                  );
                }),
              ),
        blockedSinceStagnation: current.blockedSinceStagnation,
      });
    }
    const correctionRounds = currentCounters.correctionRounds + 1;
    return Object.freeze({
      counters: {
        ...currentCounters,
        correctionRounds,
      },
      history: [
        ...current.correctionHistory,
        {
          round: correctionRounds,
          fingerprint,
          finalizationIssueIds,
          findingIds,
        },
      ].slice(-MAX_DIAGNOSTIC_ITEMS),
      sameFindingRounds: Object.fromEntries(
        findingIds.map((id) => {
          const finding = (
            confirmedPrimaryFindings ?? [
              ...current.findings,
              ...current.primaryFindings,
              ...current.previousFindings,
            ]
          ).find((finding) => finding.id === id);
          return [
            id,
            replacementSameFindingRounds(current, finding, id, {
              includeWorking:
                confirmedPrimaryFindings === undefined ||
                matchesPrimaryFinding(finding),
              includeLocal: confirmedPrimaryFindings === undefined,
            }) + 1,
          ];
        }),
      ),
      blockedSinceStagnation: current.blockedSinceStagnation + 1,
    });
  }

  function exhaustedStableFindingIds(findings = state().findings) {
    return findings
      .filter(
        (finding) =>
          replacementSameFindingRounds(state(), finding, finding.id, {
            includeLocal: false,
          }) >= state().settings.maxSameFindingRounds,
      )
      .map(({ id }) => id);
  }

  function priorFindingDecisions(findingIds) {
    const relevantIds = findingIds === undefined ? null : new Set(findingIds);
    return {
      disputes: state().disputeHistory.filter(
        ({ findingId }) => relevantIds === null || relevantIds.has(findingId),
      ),
      arbitrations: state().findingArbitrations.filter(
        ({ findingId }) => relevantIds === null || relevantIds.has(findingId),
      ),
      overrides: state().findingOverrides.filter(
        ({ findingId }) => relevantIds === null || relevantIds.has(findingId),
      ),
    };
  }

  function terminalFindingOverrideApplies(
    current,
    result,
    finding,
    fingerprint,
  ) {
    return findingOverrideApplies(
      current,
      finding,
      fingerprint,
      result.finalizationFindingIds.includes(finding.id),
    );
  }

  function terminalDisputes(findings, current) {
    return findings.flatMap((finding) => {
      const { id } = finding;
      const scoped = findingDisputeState(current, finding);
      const latest = scoped?.disputeHistory.findLast(
        ({ findingId }) => findingId === id,
      );
      return latest?.direction === "UPHOLD" &&
        latest.attempt === scoped.disputeCounts[id] &&
        scoped.disputeCounts[id] >= current.settings.maxDisputesPerFinding &&
        !scoped.findingArbitrations.some(({ findingId }) => findingId === id)
        ? [
            {
              findingId: id,
              reason: latest.workerReason,
              evidence: latest.workerEvidence,
            },
          ]
        : [];
    });
  }

  async function routeFinalizationRejection(result, fingerprint) {
    const current = state();
    if (result.validationChange !== "REJECTED") return false;
    const findings = result.findings.filter(
      (finding) =>
        !executionPolicy(current.settings).independentReview ||
        !terminalFindingOverrideApplies(current, result, finding, fingerprint),
    );
    if (findings.length === 0) return false;
    const evidenceIds = result.finalizationFindingIds.filter((id) =>
      findings.some((finding) => finding.id === id),
    );
    const contentFindings = findings.filter(
      ({ id }) => !evidenceIds.includes(id),
    );
    const pure = contentFindings.length === 0;
    const feedback = {
      contentFingerprint: fingerprint,
      validationInfrastructureFingerprint:
        await validationInfrastructureFingerprint(
          current.validationInfrastructure,
        ),
      findings,
      finalizationFindingIds: evidenceIds,
    };
    const progress = pure
      ? null
      : correctionUpdate({
          fingerprint,
          finalizationIssueIds: [],
          findingIds: contentFindings.map(({ id }) => id),
        });
    await transition(
      {
        ...current,
        ...(pure ? clearedTerminalGate() : clearedCandidateAndTerminalGate()),
        workflowState: pure
          ? "FINALIZE"
          : findingResolutionCheckpoint(current.settings),
        finalizationRecovery: {
          ...current.finalizationRecovery,
          required: true,
          pending: false,
          feedback,
        },
        findings: contentFindings,
        // Evidence findings belong to feedback and the terminal work report.
        previousFindings: result.findings.filter(
          ({ id }) => !result.finalizationFindingIds.includes(id),
        ),
        workReports: reviewReportHistory(result),
        pendingDisputes:
          pure || !executionPolicy(current.settings).independentReview
            ? []
            : terminalDisputes(contentFindings, current),
        reviewReconsideration: [],
        pendingCorrection: false,
        ...(pure
          ? {}
          : {
              correctionHistory: progress.history,
              sameFindingRounds: progress.sameFindingRounds,
              blockedSinceStagnation: progress.blockedSinceStagnation,
              reviewerStep: !executionPolicy(current.settings).independentReview
                ? current.reviewerStep
                : current.currentStep,
            }),
      },
      {
        nextCounters: progress?.counters ?? counters(),
        publicActivity: activity(
          "runner",
          "finalization",
          "evidence-rejected",
          pure
            ? "Terminal validation evidence rejected; repeat complete finalization."
            : "Terminal validation evidence invalidated; resolve content findings before fresh finalization.",
        ),
      },
    );
    return true;
  }

  async function prepareFinalizationRecovery() {
    let recovery = state().finalizationRecovery;
    if (!recovery.required) return true;
    if (
      recovery.feedback !== null &&
      (recovery.feedback.contentFingerprint !== (await contentFingerprint()) ||
        recovery.feedback.validationInfrastructureFingerprint !==
          (await validationInfrastructureFingerprint(
            state().validationInfrastructure,
          )))
    ) {
      recovery = { ...recovery, feedback: null };
      await transition({ ...state(), finalizationRecovery: recovery });
    }
    if (recovery.pending) return true;
    if (
      recovery.attempts >=
      MAX_SEMANTIC_FINALIZATION_RETRIES + recovery.additionalAttempts
    ) {
      await pause("finalization_evidence_rejected", {
        explanation:
          "Terminal confirmation repeatedly rejected finalization evidence. Correct the reported evidence without weakening the established inventory, then explicitly retry complete finalization.",
        evidence: finalizationFeedbackFindings(state()).map(
          ({ id }) => `Finalization evidence finding ${id} remains unresolved.`,
        ),
        resumeState: "FINALIZE",
      });
      return false;
    }
    await transition(
      {
        ...state(),
        finalizationRecovery: {
          ...recovery,
          attempts: recovery.attempts + 1,
          pending: true,
        },
      },
      {
        publicActivity: activity(
          "runner",
          "finalization",
          "evidence-retry",
          "Reserved one semantic finalization recovery attempt.",
        ),
      },
    );
    return true;
  }

  function completedFinalizationRecovery() {
    return {
      ...state().finalizationRecovery,
      required: false,
      pending: false,
      feedback: null,
    };
  }

  async function initializeInputs() {
    if (!(await ensureTrustedCapabilities())) return false;
    const input = await readInputs();
    const preflight = await stepPolicy.inspectWorkspace({
      git: safety,
      projectPath: currentRun.projectPath,
      artifactRoot: state().artifactRoot,
      clarificationRoot: state().clarificationRoot,
      runId: currentRun.runId,
      pause,
    });
    if (preflight === null) return false;
    const { clarificationPath } = preflight;
    const repositoryPath = preflight.snapshot.projectPath;
    const finalizationGuidance = await resolveFinalizationGuidance();
    if (finalizationGuidance === null) return false;
    const preflightRoles = Object.keys(currentRun.roles).filter(
      (role) => role !== "arbiter",
    );
    let capabilitiesByRole;
    try {
      capabilitiesByRole = Object.fromEntries(
        await Promise.all(
          preflightRoles.map(async (role) => [
            role,
            normalizeAdapterCapabilities(
              await runtime.adapters[role].probe(),
              role,
              currentRun.sessionLineage.source,
              stepPolicy.kind,
            ),
          ]),
        ),
      );
    } catch (cause) {
      await pause("backend_unavailable", {
        code: diagnosticCode(cause, "ERR_BACKEND_UNAVAILABLE"),
      });
      return false;
    }
    const clarification = await runtime.clarifications.ensureTranscript({
      artifactRoot: state().clarificationRoot ?? repositoryPath,
      transcriptPath: clarificationPath,
    });
    await transition(
      {
        ...state(),
        preflightComplete: true,
        clarificationRoot: state().clarificationRoot ?? repositoryPath,
        finalizationGuidance,
        repositoryBaseline: custom
          ? await safety.snapshot({ allowedPaths: [clarificationPath] })
          : preflight.snapshot,
        backendVersions: Object.fromEntries(
          Object.keys(currentRun.roles).map((role) => [
            role,
            role === "arbiter" ? null : capabilitiesByRole[role].version,
          ]),
        ),
        clarificationPath,
        canonicalPlan: input.canonicalPlan,
      },
      {
        nextHashes: {
          task: input.inputs.task.hash,
          plan: input.inputs.plan.hash,
          taskClarifications: input.inputs.taskClarifications?.hash ?? null,
          context: input.inputs.context?.hash ?? null,
          executionClarifications: clarification.hash,
        },
        publicActivity: activity(
          "runner",
          "preflight",
          "passed",
          "Plan-execution preflight passed and inputs were recorded.",
        ),
      },
    );
    return true;
  }

  async function boundedBootstrapRole(
    role,
    checkpoint,
    { initial = false, replacementDiscovery = false } = {},
  ) {
    try {
      return await runBoundedBootstrap({
        role,
        checkpoint,
        state,
        run: () => currentRun,
        transition,
        runContract: runBootstrapContract,
        correctionAttempt: (context) =>
          bootstrapCorrectionAttempt(context) === undefined ? 0 : 1,
        chargeCorrection: async (context, patch) => {
          const correction = {
            attempt: 1,
            diagnostics: [
              outputDiagnostic(
                {
                  diagnostic: {
                    field: "catalogCorrection",
                    constraint: "complete-catalog-required",
                  },
                },
                context,
              ),
            ],
          };
          await transition({
            ...state(),
            ...patch,
            bootstrapCorrections: [...state().bootstrapCorrections, correction],
            pendingBootstrapCorrection: correction,
          });
        },
        fingerprintInfrastructure: validationInfrastructureFingerprint,
        guidance: () =>
          `${finalizationBootstrapInstructions({ ...state().finalizationGuidance, planKind: stepPolicy.kind })}\n\n${trustedValidationInstructions()}`,
        // Only initial bootstrap labels its terminal failure boundary.
        recordTerminalFailure: initial
          ? (cause, diagnostic) => {
              terminalBootstrapFailure = { cause, diagnostic };
            }
          : undefined,
        // A proven replacement-discovery rejection after the spent correction
        // keeps every allowance and retries only on an explicit resume.
        pauseRejectedDiscovery: replacementDiscovery
          ? async () => {
              await pause("effective_plan_output_invalid", {
                explanation:
                  "The read-only replacement repository-discovery result is invalid and this role's bootstrap correction is already spent. Retry the same read-only discovery; the accepted revision, candidate, validation receipts and allowances are unchanged.",
                evidence: [
                  `Replacement ${role} discovery field discovery violated preserve-prior-revision-requirements.`,
                ],
                resumeState: state().workflowState,
              });
              return null;
            }
          : undefined,
      });
    } catch (cause) {
      if (cause?.code !== "ERR_BOOTSTRAP_UNIT_CAPACITY_EXHAUSTED") throw cause;
      await pause("bootstrap_inventory_capacity_exhausted", {
        code: cause.code,
        explanation:
          "A single canonical applicability step exceeds the bounded supplied-request capacity. Reduce its context or start a new run with a compatible Runner contract.",
        evidence: [`Bootstrap role: ${role}.`],
      });
      return null;
    }
  }

  async function bootstrapRole(role) {
    const result = await boundedBootstrapRole(role, "bootstrap", {
      initial: true,
    });
    if (result === null) {
      return false;
    }
    if (result.status === "CAPACITY_EXHAUSTED") {
      return pauseForBootstrapCapacity(role, result);
    }
    if (result.status === "PRODUCT_DECISION_REQUIRED") {
      return productDecision(result.decision, "BOOTSTRAP");
    }
    if (result.status === "PLAN_REVISION_REQUIRED") {
      await pauseForPlanRevision(result);
      return false;
    }
    await writeContext(`context/${role}.md`, result.summary);
    await transition(
      {
        ...state(),
        bootstrapProgress: {
          ...state().bootstrapProgress,
          [role]: { ...state().bootstrapProgress[role], work: null },
        },
        [`${role}Summary`]: result.summary,
        [`${role}Validation`]: {
          requiredChecks: result.requiredChecks,
          validationInfrastructure: result.validationInfrastructure,
          capabilityRequirements: result.capabilityRequirements,
          environmentBlockers: result.environmentBlockers,
        },
      },
      {
        publicActivity: activity(
          role,
          "bootstrap",
          "completed",
          `${role} bootstrap completed.`,
        ),
      },
    );
    return true;
  }

  async function completeLazyBootstrap() {
    const current = state();
    await writeContext("context/resolved.md", current.workerSummary);
    const validation = await establishedValidation();
    await transition(
      {
        ...current,
        workflowState: "IMPLEMENT",
        resolvedSummary: current.workerSummary,
        ...validation,
        currentStep: 1,
      },
      {
        publicActivity: activity(
          "worker",
          "bootstrap",
          "resolved",
          "Worker bootstrap context established for lazy execution.",
        ),
      },
    );
    return true;
  }

  async function reconcileBootstrap() {
    const result = await runBootstrapContract({
      role: "worker",
      schema: BOOTSTRAP_RECONCILIATION_SCHEMA,
      checkpoint: "bootstrap",
      buildPrompt: (evidence) => `${BOOTSTRAP_RECONCILIATION_INSTRUCTIONS}

${PRODUCT_DECISION_INSTRUCTIONS}

${evidence}

Worker bootstrap summary:
${state().workerSummary}

Reviewer bootstrap summary:
${state().reviewerSummary}

The runner will derive validation inventories from the independently accepted role evidence.`,
      normalize: normalizeBootstrapReconciliationOutput,
    });
    if (result === null) {
      return false;
    }
    if (result.status === "PRODUCT_DECISION_REQUIRED") {
      return productDecision(result.decision, "BOOTSTRAP");
    }
    if (result.status === "PLAN_REVISION_REQUIRED") {
      await pauseForPlanRevision(result);
      return false;
    }
    if (result.status === "DISAGREEMENT") {
      await transition(
        { ...state(), bootstrapDisagreement: result.disagreement },
        {
          publicActivity: activity(
            "worker",
            "bootstrap",
            "disagreement",
            "Independent bootstrap summaries remain unresolved.",
          ),
        },
      );
      if (!executionPolicy(state().settings).bootstrapArbitration) {
        await pause("bootstrap_disagreement", { resumeState: "BOOTSTRAP" });
        return false;
      }
      return true;
    }
    await writeContext("context/resolved.md", result.summary);
    const validation = await establishedValidation();
    await transition(
      {
        ...state(),
        workflowState: "IMPLEMENT",
        resolvedSummary: result.summary,
        bootstrapDisagreement: null,
        ...validation,
        currentStep: 1,
      },
      {
        publicActivity: activity(
          "worker",
          "bootstrap",
          "resolved",
          "Bootstrap context resolved.",
        ),
      },
    );
    return true;
  }

  async function arbitrateBootstrap() {
    const result = await runBootstrapContract({
      role: "arbiter",
      schema: BOOTSTRAP_ARBITRATION_SCHEMA,
      checkpoint: "arbitration",
      buildPrompt: (evidence) => `${BOOTSTRAP_ARBITRATION_INSTRUCTIONS}

${PRODUCT_DECISION_INSTRUCTIONS}

${evidence}

Worker bootstrap summary:
${state().workerSummary}

Reviewer bootstrap summary:
${state().reviewerSummary}

Recorded disagreement:
${JSON.stringify(state().bootstrapDisagreement, null, 2)}

The runner will derive validation inventories from the independently accepted role evidence.`,
      normalize: normalizeBootstrapArbitrationOutput,
    });
    if (result === null) {
      return false;
    }
    const workReport = {
      step: null,
      phase: "ARBITRATE_BOOTSTRAP",
      arbitration: { direction: result.direction, rationale: result.rationale },
    };
    if (result.direction === "PRODUCT_DECISION_REQUIRED") {
      return productDecision(result.decision, "BOOTSTRAP", { workReport });
    }
    if (result.direction === "PLAN_REVISION_REQUIRED") {
      await pauseForPlanRevision(result, workReport);
      return false;
    }
    await writeContext("context/resolved.md", result.summary);
    const validation = await establishedValidation();
    await transition(
      {
        ...state(),
        workflowState: "IMPLEMENT",
        resolvedSummary: result.summary,
        ...validation,
        workReports: retainWorkReport(state().workReports, workReport),
        bootstrapDisagreement: null,
        bootstrapArbitrationUsed: true,
        currentStep: 1,
      },
      {
        publicActivity: activity(
          "arbiter",
          "bootstrap",
          "resolved",
          `Bootstrap Arbiter selected ${result.direction}.`,
        ),
      },
    );
    return true;
  }

  async function applyResumeAction() {
    if (resumeAction === null) {
      const current = state();
      if (
        currentRun.pause?.reason === "finding_repair_required" &&
        current.writableResult?.stage === "repair-required"
      ) {
        return authorizeFindingRepair();
      }
      if (
        current.workflowState === "WAITING_FOR_USER" &&
        (currentRun.pause.reason === "writable_output_invalid" ||
          (currentRun.pause.reason === "environment_blocked" &&
            current.writableResult?.stage === "blocked"))
      ) {
        if (
          (await readCurrentInputs()) === null ||
          !(await verifyPersistedRepository())
        )
          return false;
        const checkpoint = current.writableResult;
        await transition(
          {
            ...current,
            workflowState: checkpoint.phase,
            writableResult: {
              ...checkpoint,
              stage: "ready",
              additionalAttempts:
                checkpoint.attempts >= checkpoint.additionalAttempts + 1
                  ? checkpoint.additionalAttempts + 1
                  : checkpoint.additionalAttempts,
            },
          },
          {
            pause: null,
            publicActivity: activity(
              "runner",
              "writable-result",
              "retry-authorized",
              "One additional read-only result restatement explicitly authorized.",
            ),
          },
        );
        return true;
      }
      if (
        current.workflowState === "WAITING_FOR_USER" &&
        current.pendingEdit === null &&
        currentRun.pause.reason === "environment_blocked" &&
        currentRun.pause.resumeState === "RESOLVE_FINDINGS" &&
        current.findings.length === 0 &&
        current.primaryFindings.length === 0 &&
        current.pendingDisputes.length === 0 &&
        current.reviewReconsideration.length === 0 &&
        candidateGatePassed(current) &&
        hasOnlyOpaqueTrustedFailures(current.finalizationResult)
      ) {
        if (
          (await readCurrentInputs()) === null ||
          !(await verifyPersistedRepository())
        )
          return false;
        const failed = current.finalizationResult;
        if (
          (await contentFingerprint()) !== failed.fingerprint ||
          (await validationInfrastructureFingerprint(
            failed.validationInfrastructure,
          )) !== failed.validationInfrastructureFingerprint
        ) {
          await pause("unsafe_git_state", {
            code: "ERR_TRUSTED_VALIDATION_BINDING_CHANGED",
          });
          return false;
        }
        await transition(
          {
            ...state(),
            workflowState: "FINALIZE",
            ...clearedTerminalGate(),
          },
          {
            pause: null,
            publicActivity: activity(
              "runner",
              "finalization",
              "trusted-retry-authorized",
              "Complete finalization explicitly retried after opaque trusted check failures.",
            ),
          },
        );
      }
      if (
        state().workflowState === "WAITING_FOR_USER" &&
        currentRun.pause.reason === "finalization_evidence_rejected"
      ) {
        if (
          (await readCurrentInputs()) === null ||
          !(await verifyPersistedRepository())
        )
          return false;
        const recovery = state().finalizationRecovery;
        await transition(
          {
            ...state(),
            workflowState: "FINALIZE",
            finalizationRecovery: {
              ...recovery,
              additionalAttempts: recovery.additionalAttempts + 1,
            },
          },
          {
            pause: null,
            publicActivity: activity(
              "runner",
              "finalization",
              "evidence-retry-authorized",
              "One additional semantic finalization attempt explicitly authorized.",
            ),
          },
        );
      }
      return true;
    }
    if (
      state().workflowState !== "WAITING_FOR_USER" ||
      state().pendingEdit !== null
    ) {
      throw workflowError("Resume action is not applicable to this run.");
    }
    if (
      (await readCurrentInputs()) === null ||
      !(await verifyPersistedRepository())
    ) {
      return false;
    }
    if (resumeAction.type === "extra-fix-rounds") {
      if (
        !proposalRepairPause &&
        (currentRun.pause.reason !== "fix_limit_reached" ||
          !["IMPLEMENT", "CHECK_AND_FIX", "RESOLVE_FINDINGS"].includes(
            currentRun.pause.resumeState,
          ))
      ) {
        throw workflowError("Additional fix rounds are not applicable.");
      }
      const additionalFixRounds =
        proposalRepairGrant ??
        state().additionalFixRounds + resumeAction.amount;
      if (
        !Number.isSafeInteger(additionalFixRounds) ||
        !Number.isSafeInteger(
          state().settings.maxFixRoundsPerStep + additionalFixRounds,
        )
      ) {
        throw workflowError("Additional fix-round budget is too large.");
      }
      if (state().writableResult?.stage === "repair-required") {
        if (
          (await contentFingerprint()) !==
          state().writableResult.candidateFingerprint
        )
          return pauseWritableResultDrift();
        if (custom) await checkpoint().verify();
      }
      await transition(
        state().writableResult?.stage === "repair-required"
          ? rebindWritableRepair({
              ...state(),
              workflowState: "RESOLVE_FINDINGS",
              additionalFixRounds,
              writableResult: {
                ...state().writableResult,
                stage: "repair-authorized",
              },
            })
          : {
              ...state(),
              workflowState: currentRun.pause.resumeState,
              additionalFixRounds,
            },
        {
          pause: null,
          publicActivity: activity(
            "runner",
            "resolution",
            "extra-fix-rounds",
            `${resumeAction.amount} additional fix rounds granted.`,
          ),
        },
      );
      return true;
    }
    if (
      !executionPolicy(state().settings).independentReview ||
      (combinedReview(state().settings) &&
        currentRun.pause.resumeState === "CHECK_AND_FIX") ||
      ![
        "fix_limit_reached",
        "no_progress",
        "dispute_limit_reached",
        "finalization_evidence_rejected",
      ].includes(currentRun.pause.reason)
    ) {
      throw workflowError("Finding override is not applicable.");
    }
    const recovery = state().finalizationRecovery;
    const target = findingOverrideTarget(
      state(),
      currentRun.pause,
      resumeAction.findingId,
    );
    if (target === null)
      throw workflowError("Finding override is stale or inapplicable.");
    const { finding, fingerprint, finalizationEvidence } = target;
    if (
      (await contentFingerprint()) !== fingerprint ||
      findingOverrideApplies(
        state(),
        finding,
        fingerprint,
        finalizationEvidence,
      )
    ) {
      throw workflowError("Finding override is stale or inapplicable.");
    }
    const feedback =
      recovery.feedback === null ||
      (!finalizationEvidence &&
        recovery.feedback.finalizationFindingIds.includes(finding.id))
        ? recovery.feedback
        : {
            ...recovery.feedback,
            findings: recovery.feedback.findings.filter(
              (entry) => !isDeepStrictEqual(entry, finding),
            ),
            finalizationFindingIds:
              recovery.feedback.finalizationFindingIds.filter(
                (id) => id !== finding.id,
              ),
          };
    const findingOverrides = [
      ...state().findingOverrides,
      finalizationEvidence
        ? createFinalizationFindingOverride(finding, fingerprint)
        : createContentFindingOverride(finding, fingerprint),
    ];
    if (finalizationEvidence) {
      const exhausted =
        currentRun.pause.reason === "finalization_evidence_rejected";
      const resolved =
        exhausted && feedback.finalizationFindingIds.length === 0;
      await transition(
        {
          ...state(),
          findingOverrides,
          workflowState: resolved ? "FINALIZE" : "WAITING_FOR_USER",
          finalizationRecovery: {
            ...recovery,
            feedback,
            additionalAttempts:
              recovery.additionalAttempts + (resolved ? 1 : 0),
          },
        },
        {
          pause: resolved
            ? null
            : exhausted
              ? {
                  ...currentRun.pause,
                  evidence: feedback.finalizationFindingIds.map(
                    (id) =>
                      `Finalization evidence finding ${id} remains unresolved.`,
                  ),
                }
              : currentRun.pause,
          publicActivity: activity(
            "runner",
            "finalization",
            "finding-overridden",
            `Finalization finding ${resumeAction.findingId} explicitly overridden; replacement evidence is still required.`,
          ),
        },
      );
      return resolved;
    }
    const findings = state().findings.filter(({ id }) => id !== finding.id);
    const pendingDisputes = state().pendingDisputes.filter(
      ({ findingId }) => findingId !== finding.id,
    );
    const blockersResolved =
      findings.length === 0 && pendingDisputes.length === 0;
    await transition(
      {
        ...state(),
        ...(blockersResolved ? clearedGateAfterResolvedFindings(state()) : {}),
        workflowState: blockersResolved
          ? candidateCheckpoint(state().settings)
          : "RESOLVE_FINDINGS",
        findings,
        pendingDisputes,
        reviewReconsideration: state().reviewReconsideration.filter(
          (id) => id !== resumeAction.findingId,
        ),
        findingOverrides,
        finalizationRecovery: { ...recovery, feedback },
      },
      {
        pause: null,
        publicActivity: activity(
          "runner",
          "resolution",
          "finding-overridden",
          `Finding ${resumeAction.findingId} explicitly overridden.`,
        ),
      },
    );
    return true;
  }

  async function pauseForImplementationEvidence(explanation) {
    await transition(
      { ...state(), workflowState: "WAITING_FOR_USER" },
      {
        pause: {
          reason: "plan_revision_required",
          code: "ERR_STEP_IMPLEMENTATION_EVIDENCE",
          explanation,
          evidence: [
            `Current step ${state().currentStep} requires a revised plan and new run.`,
          ],
        },
      },
    );
    return false;
  }

  async function ensureImplementationEvidence() {
    if (custom) return true;
    const current = state();
    const initial =
      current.workflowState === "IMPLEMENT" &&
      current.implementationDirection === null;
    const evidence =
      current.stepImplementation ??
      (current.implementationEvidenceLegacy
        ? recoveredStepImplementation
        : initial && currentRun.activeTurn === null
          ? implementationEvidence(current)
          : null);
    if (evidence === null || (!initial && !evidence.accepted))
      return pauseForImplementationEvidence(
        "The original step-start content evidence cannot be reconstructed safely. Revise the plan and start a new run.",
      );
    if (current.stepImplementation === null)
      await transition({
        ...current,
        stepImplementation: evidence,
        implementationEvidenceLegacy: false,
      });
    return true;
  }

  function implementationPrompt(evidence, current = state()) {
    const step = planStep();
    return `${IMPLEMENTATION_INSTRUCTIONS}

${prefinalizationTrustedCommands()}

${evidence}

${plannedStepContext(step)}${
      current.implementationDirection === null
        ? ""
        : `\n\nRequired rework direction:\n${JSON.stringify(current.implementationDirection, null, 2)}\n\nPersisted correction context:\n${JSON.stringify(
            {
              previousFindings: current.previousFindings,
              pendingDisputes: current.pendingDisputes,
              correctionHistory: current.correctionHistory,
              priorDecisions: priorFindingDecisions(),
            },
            null,
            2,
          )}`
    }`;
  }

  async function beginWritableResult(facts) {
    const pending = state().writableResult;
    if (
      pending?.stage === "repair-authorized" &&
      currentRun.activeTurn === null
    ) {
      if (
        !isDeepStrictEqual(pending.blockers, facts.blockers) ||
        !isDeepStrictEqual(pending.restrictedIds, facts.restrictedIds) ||
        facts.budgetExhausted ||
        facts.beforeFingerprint !== pending.candidateFingerprint
      )
        throw workflowError("Finding repair authority changed.");
      const next = createWritableResult(state(), counters(), facts);
      next.repair = pending.repair;
      next.attempts = pending.attempts;
      next.additionalAttempts = pending.additionalAttempts;
      await transition({ ...state(), writableResult: next });
      return;
    }
    if (pending !== null) {
      // An absent turn-start publication proves native work never began.
      // Reuse that exact reservation; invoking/retired turns remain restatement-only.
      if (
        pending.stage === "prepared" &&
        currentRun.activeTurn === null &&
        pending.beforeFingerprint === facts.beforeFingerprint &&
        isDeepStrictEqual(pending.blockers, facts.blockers ?? []) &&
        isDeepStrictEqual(pending.restrictedIds, facts.restrictedIds ?? []) &&
        pending.budgetExhausted === (facts.budgetExhausted ?? false)
      )
        return;
      throw workflowError("A writable result is already pending.");
    }
    await transition({
      ...state(),
      writableResult: createWritableResult(state(), counters(), facts),
    });
  }

  function reconciledWritableWork(
    current,
    repositoryBaseline,
    { reservation, phase, retainFailedChecks },
  ) {
    const changed =
      (reservation?.originalContentFingerprint ??
        current.repositoryBaseline.contentFingerprint) !==
      repositoryBaseline.contentFingerprint;
    const hasReservation = reservation !== null;
    const lazyFix = phase === "check-and-fix";
    const resolving = phase === "resolve-findings";
    const fixing = lazyFix || resolving;
    const charge =
      changed &&
      (hasReservation
        ? reservation.rework ||
          (reservation.phase === "RESOLVE_FINDINGS" &&
            !current.pendingCorrection)
        : lazyFix
          ? !current.availabilityCorrectionCharged &&
            current.pendingLazyCorrection?.fixRoundCharged !== true
          : resolving && !current.pendingCorrection);
    const next = {
      ...current,
      repositoryBaseline,
      ...(changed ? clearedRepairGates(current) : {}),
      ...(reservation?.phase === "IMPLEMENT"
        ? { primaryFindings: current.primaryFindings }
        : {}),
      // Only a reservation-backed caller retains evidence of failed checks.
      ...(changed &&
      retainFailedChecks &&
      current.finalizationResult?.status === "FAIL"
        ? {
            finalizationResult: current.finalizationResult,
            finalizedFingerprint: current.finalizedFingerprint,
          }
        : {}),
      pendingCorrection:
        current.pendingCorrection ||
        (hasReservation
          ? charge && reservation.phase === "RESOLVE_FINDINGS"
          : fixing && changed),
    };
    if (changed && !hasReservation) {
      Object.assign(next, {
        finalizationRecovery: {
          ...current.finalizationRecovery,
          pending: false,
        },
        ...(lazyFix ? markPendingLazyCorrectionCharged(current) : {}),
        previousFindings: current.findings.length
          ? current.findings
          : current.previousFindings,
        findings: [],
        reviewReconsideration: [],
      });
    }
    return { next, charge, changed };
  }

  async function reconcileWritableResult(repositoryBaseline) {
    const current = state();
    const checkpoint = current.writableResult;
    const { next, charge } = reconciledWritableWork(
      current,
      repositoryBaseline,
      { reservation: checkpoint, retainFailedChecks: true },
    );
    next.writableResult = {
      ...checkpoint,
      stage: "ready",
      fixCharged: charge,
      candidateFingerprint: executionContentFingerprint(next),
    };
    await transition(next, {
      nextCounters: {
        ...counters(),
        fixRounds: counters().fixRounds + Number(charge),
      },
    });
  }

  async function settleWritableTurnLoss(proof) {
    const readHistory = runtime.writableLoss?.read;
    writableLossSettlementPending = !operatorStop;
    const history = operatorStop ? null : await readHistory();
    if (history !== null) {
      const latest = history.run;
      if (
        history.activeTurnStart?.previousRevision !==
          proof.turnStartRevision - 1 ||
        !isDeepStrictEqual(latest.activeTurn, currentRun.activeTurn) ||
        !isDeepStrictEqual(latest.pipelineState, currentRun.pipelineState) ||
        !isDeepStrictEqual(latest.hashes, currentRun.hashes) ||
        !isDeepStrictEqual(latest.counters, currentRun.counters) ||
        latest.preparation !== null ||
        latest.executionProcess !== null ||
        latest.executionResource !== null ||
        (history.writableTurnLoss !== null &&
          !isDeepStrictEqual(history.writableTurnLoss, proof))
      )
        throw new PlanExecutionWorkflowError(
          "Writable loss checkpoint changed before settlement.",
          { code: "ERR_RUN_REVISION_CHANGED" },
        );
      currentRun = latest;
    }
    let inspected;
    try {
      inspected = await safety.reconcileInterrupted(
        state().repositoryBaseline,
        { allowWorkspaceChanges: true, allowIndexChanges: false },
      );
    } catch (cause) {
      if (custom && cause?.code === "ERR_WORKSPACE_DRIFT") {
        await pauseForCustomWorkspaceDrift(cause, { nextActiveTurn: null });
      } else if (cause?.code === "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED") {
        await pause(
          interruptedControlChange(cause),
          { code: cause.code },
          {},
          { nextActiveTurn: null },
        );
      } else {
        throw cause;
      }
      writableLossSettlementPending = false;
      return;
    }
    const current = state();
    const { next, charge } = reconciledWritableWork(current, inspected, {
      reservation: current.writableResult,
      phase: currentRun.activeTurn.phase,
      retainFailedChecks: current.writableResult !== null,
    });
    const failurePause = {
      reason: "internal_failure",
      code: "ERR_NATIVE_WRITABLE_TURN_LOST",
      diagnosticClass: proof.failure.failureClass,
    };
    const expectedRevision = currentRun.revision;
    const settle = () =>
      transition(
        { ...next, workflowState: "FAILED", writableResult: null },
        {
          expectedRevision,
          nextCounters: {
            ...counters(),
            fixRounds: counters().fixRounds + Number(charge),
          },
          nextActiveTurn: null,
          pause: failurePause,
          publicActivity: activity(
            "runner",
            "plan-execution",
            "failed",
            `Writable native turn was lost (${failurePause.diagnosticClass}).`,
          ),
          retireTurnObservation: true,
          ...(history?.writableTurnLoss === null
            ? { writableTurnLoss: proof }
            : {}),
        },
      );
    if (operatorStop) {
      await settle();
    } else {
      // Both rejected appends and lost acknowledgements are possible. Only
      // the same guarded revision may retry an unpublished settlement.
      for (let attempt = 0; attempt < 2; attempt++) {
        try {
          await settle();
          break;
        } catch (cause) {
          const { run: latest } = await readHistory();
          if (
            latest.pipelineState.workflowState === "FAILED" &&
            latest.activeTurn === null &&
            isDeepStrictEqual(latest.pause, failurePause) &&
            isDeepStrictEqual(
              latest.observations?.attempts.at(-1)?.writableTurnLoss,
              proof,
            )
          ) {
            currentRun = latest;
            break;
          }
          if (
            attempt === 1 ||
            latest.revision !== expectedRevision ||
            latest.stopRequest?.reconciledRevision === null
          )
            throw cause;
        }
      }
    }
    writableLossSettlementPending = false;
    interruptedTurn = null;
  }

  function normalizeWritableOutput(output, schema) {
    const checkpoint = state().writableResult;
    const context = roleOutputContextFor("worker", schema);
    let envelope = output;
    let customCandidate = state().customCandidate;
    let customResult;
    if (custom && isRecord(output)) {
      ({ customResult, ...envelope } = output);
    }
    const result = normalizeRoleOutput(
      schema === IMPLEMENTATION_SCHEMA
        ? normalizeImplementationResult
        : (payload) =>
            normalizeResolutionResult(
              payload,
              checkpoint.blockers,
              new Set(checkpoint.restrictedIds),
              {
                recoveryOnly:
                  schema === FINDING_RECOVERY_SCHEMA &&
                  checkpoint.stage === "correcting",
              },
            ),
      envelope,
      context,
    );
    if (custom) {
      if (["COMPLETED", "RESOLVED"].includes(result.status)) {
        try {
          customCandidate = normalizeCustomResult(customResult, planStep());
          if (
            customCandidate.outputPaths.some(
              (path) =>
                !currentRun.workspace.policy.outputPaths.some((root) =>
                  isWithin(root, path),
                ),
            )
          )
            throw workflowError("Unauthorized custom output.");
        } catch {
          throw invalidRoleOutput(
            "Invalid custom criterion evidence.",
            context,
            {
              field: "customResult",
              constraint:
                "bounded-current-criterion-evidence-and-authorized-outputs",
            },
          );
        }
      } else if (customResult !== null)
        throw invalidRoleOutput(
          "Inactive custom result must be null.",
          context,
          {
            field: "customResult",
            constraint: "null-for-inactive-status",
          },
        );
    }
    return { result, customCandidate };
  }

  async function acceptWritableOutput(output, schema, verifyAcceptanceScope) {
    const checkpoint = state().writableResult;
    if (
      (await readCurrentInputs()) === null ||
      !(await verifyPersistedRepository())
    )
      return false;
    const inspectedFingerprint = await contentFingerprint();
    if (inspectedFingerprint !== checkpoint.candidateFingerprint)
      return pauseWritableResultDrift();
    if (verifyAcceptanceScope !== undefined && !(await verifyAcceptanceScope()))
      return false;
    const { result, customCandidate } = normalizeWritableOutput(output, schema);
    if (result.status === "VALIDATION_POLICY_BLOCKED")
      return validationPolicyBlocked(result);
    if (result.status === "UNFINISHED") {
      const report = createRepairReport(checkpoint, result);
      const workReports = retainWorkReport(state().workReports, report);
      const needsBudget =
        !state().pendingCorrection && counters().fixRounds >= fixBudget();
      await pause(
        needsBudget ? "fix_limit_reached" : "finding_repair_required",
        {
          ...(needsBudget ? { fixRounds: counters().fixRounds } : {}),
          resumeState: "RESOLVE_FINDINGS",
        },
        {
          workReports,
          writableResult: {
            ...checkpoint,
            stage: "repair-required",
            repair: workReports.findIndex((entry) =>
              isDeepStrictEqual(entry, report),
            ),
          },
        },
      );
      return false;
    }
    if (result.status === "BLOCKED") {
      const retain =
        checkpoint.attempts > 0 || (checkpoint.rework && checkpoint.fixCharged);
      const changedResolution =
        !retain &&
        checkpoint.phase === "RESOLVE_FINDINGS" &&
        checkpoint.originalContentFingerprint !==
          state().repositoryBaseline.contentFingerprint;
      await pause(
        "environment_blocked",
        {
          explanation: result.reason,
          evidence: result.evidence,
          resumeState: changedResolution
            ? candidateCheckpoint(state().settings)
            : checkpoint.phase,
        },
        {
          ...(changedResolution
            ? {
                ...clearedCandidateAndTerminalGate(),
                previousFindings: state().findings.length
                  ? state().findings
                  : state().previousFindings,
                findings: [],
                pendingCorrection: true,
              }
            : {}),
          writableResult: retain ? { ...checkpoint, stage: "blocked" } : null,
          workReports: retainWorkReport(state().workReports, {
            step: state().currentStep,
            phase: checkpoint.phase,
            ...result,
          }),
        },
      );
      return false;
    }
    if (result.status === "PRODUCT_DECISION_REQUIRED") {
      await transition({
        ...state(),
        writableResult: {
          ...checkpoint,
          productDecision: {
            decision: result.decision,
            number: counters().productDecisions + 1,
            expectedHash: currentRun.hashes.executionClarifications,
            resultHash: null,
          },
        },
      });
      return settleWritableProductDecision();
    }
    return schema === IMPLEMENTATION_SCHEMA
      ? acceptImplementationResult(
          result,
          customCandidate,
          inspectedFingerprint,
        )
      : acceptResolutionResult(result, customCandidate, inspectedFingerprint);
  }

  async function invokeWritableResult(schema, prompt, options) {
    try {
      const output = await runRole("worker", schema, prompt, options);
      if (output === null) return false;
      return await acceptWritableOutput(output, schema);
    } catch (cause) {
      if (state().writableResult === null) throw cause;
      if (
        runtime.catalogRetry?.hasPossibleEffect(cause) &&
        state().writableResult.stage === "ready"
      )
        return restateWritableResult();
      if (cause?.code !== "ERR_INVALID_PLAN_EXECUTION_OUTPUT") throw cause;
      await transition({
        ...state(),
        writableResult: {
          ...state().writableResult,
          diagnostic: writableResultDiagnostic(
            cause,
            state().writableResult.phase,
          ),
        },
      });
      return restateWritableResult();
    }
  }

  async function pauseWritableResultDrift() {
    await pause("unsafe_git_state", {
      code: "ERR_WRITABLE_RESULT_CONTENT_CHANGED",
    });
    return false;
  }

  async function exhaustWritableResult(cause, options) {
    const checkpoint = state().writableResult;
    const diagnostic = writableResultDiagnostic(
      cause ?? {
        diagnostic: checkpoint.diagnostic,
      },
      checkpoint.phase,
    );
    await pause(
      "writable_output_invalid",
      {
        code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
        resumeState: checkpoint.phase,
        diagnostic,
      },
      { writableResult: { ...checkpoint, stage: "exhausted", diagnostic } },
      options,
    );
    return false;
  }

  async function settleWritableProductDecision() {
    if (
      (await readCurrentInputs({ allowProductDecisionAppend: true })) ===
        null ||
      !(await verifyPersistedRepository())
    )
      return false;
    if (custom) await checkpoint().verify();
    writableDecisionSettlement = true;
    const result = await productDecision(
      state().writableResult.productDecision.decision,
      "IMPLEMENT",
    );
    writableDecisionSettlement = false;
    return result;
  }

  async function stopCatalogRestatement() {
    const rejection = operatorStopReadOnlyCatalogRejection;
    const reservation = state().writableResult;
    // A historical invocation without an inspected scope has no stop retry proof.
    if (
      rejection === null ||
      reservation.restatementValidationFingerprint === undefined
    )
      return false;
    const binding = {
      role: "worker",
      checkpoint: `writable-result:read-only:commit:${reservation.step}`,
      resumeState: reservation.phase,
    };
    if (
      !matchesWritableRestatementCatalogAttempt(
        currentRun,
        binding,
        rejection.turnStart,
        rejection.attempt,
      )
    )
      return false;
    if ((await contentFingerprint()) !== reservation.candidateFingerprint) {
      await pauseWritableResultDrift();
      return true;
    }
    if (!(await verifyFinalizationGuidance())) return true;
    if (custom) await checkpoint().verify();
    if (!(await verifyRestatementValidationScope())) return true;
    await pause(
      "backend_unavailable",
      {
        ...binding,
        code: runtime.catalogRetry.code,
      },
      { writableResult: { ...reservation, stage: "retry-ready" } },
    );
    return true;
  }

  async function pauseRestatementValidationDrift(pipelineStatePatch = {}) {
    await pause(
      "unsafe_git_state",
      {
        code: "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
      },
      pipelineStatePatch,
      { nextActiveTurn: null },
    );
  }

  async function verifyRestatementValidationScope(pipelineStatePatch) {
    const current = state();
    if (
      (await validationInfrastructureFingerprint(
        current.validationInfrastructure,
      )) === current.writableResult.restatementValidationFingerprint
    )
      return true;
    await pauseRestatementValidationDrift(pipelineStatePatch);
    return false;
  }

  async function restateWritableResult() {
    if (state().writableResult.productDecision !== null)
      return settleWritableProductDecision();
    let pending = state().writableResult;
    if (
      (await readCurrentInputs()) === null ||
      !(await verifyPersistedRepository())
    )
      return false;
    if (["prepared", "invoking"].includes(pending.stage)) {
      // No active turn remains. Do not adopt edits made after retirement or
      // replay work merely because publication of its result was interrupted.
      await reconcileWritableResult(state().repositoryBaseline);
      pending = state().writableResult;
    }
    if ((await contentFingerprint()) !== pending.candidateFingerprint)
      return pauseWritableResultDrift();
    if (custom) await checkpoint().verify();
    const retryReady =
      ["retry-ready", "inactivity-ready"].includes(pending.stage) ||
      (pending.stage === "correcting" &&
        currentRun.modelCatalogResume?.role === "worker" &&
        currentRun.modelCatalogResume?.checkpoint ===
          `writable-result:read-only:commit:${pending.step}`);
    if (
      !retryReady &&
      (pending.stage !== "ready" ||
        pending.attempts >= 1 + pending.additionalAttempts)
    )
      return exhaustWritableResult();
    // The root adapter revalidates the frozen native policy and exact read-only
    // filesystem authority. Custom writable authority remains separately pinned.
    await runtime.adapters.worker.probe({ access: "read-only" });
    if (!retryReady)
      await transition({
        ...state(),
        writableResult: beginWritableRestatement(pending, currentRun.revision),
      });
    const schema =
      pending.phase === "IMPLEMENT"
        ? IMPLEMENTATION_SCHEMA
        : FINDING_RECOVERY_SCHEMA;
    const roleCheckpoint = `commit:${pending.step}`;
    try {
      const output = await runRole(
        "worker",
        schema,
        (evidence) =>
          `${WRITABLE_RESULT_RESTATEMENT_INSTRUCTIONS}\n\n${prefinalizationTrustedCommands()}\n\n${evidence}\n\nOriginal turn facts (runner data):\n${JSON.stringify(state().writableResult)}\n\nImplementation rework direction:\n${JSON.stringify(state().implementationDirection)}\n\n${plannedStepContext(planStep())}`,
        {
          access: "read-only",
          checkpoint: roleCheckpoint,
          recoveryContext: resolvedContext(),
          resultRestatement: true,
          continueEpisode: true,
          verifyCandidateScope: verifyRestatementValidationScope,
        },
      );
      if (output === null) return false;
      return await acceptWritableOutput(
        output,
        schema,
        verifyRestatementValidationScope,
      );
    } catch (cause) {
      if (cause?.code !== "ERR_INVALID_PLAN_EXECUTION_OUTPUT") throw cause;
      return exhaustWritableResult(cause);
    }
  }

  async function authorizeFindingRepair() {
    if (
      (await readCurrentInputs()) === null ||
      !(await verifyPersistedRepository())
    )
      return false;
    const pending = state().writableResult;
    if (
      currentRun.activeTurn !== null ||
      interruptedTurn !== null ||
      (await contentFingerprint()) !== pending.candidateFingerprint
    )
      return pauseWritableResultDrift();
    if (custom) await checkpoint().verify();
    if (!state().pendingCorrection && counters().fixRounds >= fixBudget()) {
      await pause("fix_limit_reached", {
        fixRounds: counters().fixRounds,
        resumeState: "RESOLVE_FINDINGS",
      });
      return false;
    }
    await transition(
      {
        ...state(),
        workflowState: "RESOLVE_FINDINGS",
        writableResult: { ...pending, stage: "repair-authorized" },
      },
      {
        pause: null,
        publicActivity: activity(
          "runner",
          "resolution",
          "repair-authorized",
          "One new finding repair explicitly authorized; the retired effect is not replayed.",
        ),
      },
    );
    return true;
  }

  async function runImplementationTurn() {
    const current = state();
    if (
      implementationBudgetExhausted({ ...currentRun, pipelineState: current })
    ) {
      await pause("fix_limit_reached", {
        fixRounds: counters().fixRounds,
        resumeState: "IMPLEMENT",
      });
      return false;
    }
    return invokeWritableResult(IMPLEMENTATION_SCHEMA, implementationPrompt, {
      access: "workspace-write",
      checkpoint: `commit:${current.currentStep}`,
      recoveryContext: resolvedContext(),
      writableFacts: {},
    });
  }

  async function acceptImplementationResult(
    result,
    customCandidate,
    inspectedFingerprint,
  ) {
    const current = state();
    const checkpoint = current.writableResult;
    const correction = checkpoint.rework;
    const evidence = state().stepImplementation;
    if (
      !custom &&
      !correction &&
      !evidence.accepted &&
      !stepPolicy.acceptsInitialResult(
        evidence.contentFingerprint,
        inspectedFingerprint,
      )
    ) {
      return pauseForImplementationEvidence(
        "Initial implementation left the step content unchanged. Revise the plan and start a new run.",
      );
    }
    const nextCounters = correction
      ? {
          ...counters(),
          fixRounds: counters().fixRounds + (checkpoint.fixCharged ? 0 : 1),
        }
      : counters();
    await transition(
      {
        ...state(),
        workflowState: candidateCheckpoint(state().settings),
        writableResult: null,
        workReports: retainWorkReport(current.workReports, {
          step: current.currentStep,
          phase: "IMPLEMENT",
          summary: result.summary,
        }),
        ...(custom ? { customCandidate } : {}),
        stepImplementation: custom ? null : { ...evidence, accepted: true },
        implementationDirection: null,
        ...clearedCandidateAndTerminalGate(),
        primaryFindings: current.primaryFindings,
        lazyCorrections: [],
        findings: [],
        // The authorized answer can leave independent disputes deferred even
        // when this implementation is not an Arbiter-directed rework.
        pendingDisputes: current.pendingDisputes,
        pendingCorrection: correction,
        reviewReconsideration: [],
      },
      {
        nextCounters,
        publicActivity: activity(
          "worker",
          "implementation",
          correction ? "reworked" : "completed",
          correction
            ? "Implementation rework completed."
            : "Planned implementation completed.",
        ),
      },
    );
    return true;
  }

  async function runFinalizationTurn() {
    if (!(await prepareFinalizationRecovery())) return false;
    const step = planStep();
    let persistedCorrection = state().pendingFinalizationCorrection;
    const beforeFingerprint =
      persistedCorrection?.contentFingerprint ?? (await contentFingerprint());
    if (
      persistedCorrection === null &&
      state().finalizationCorrections.length !== 0 &&
      state().finalizationCorrections[0].contentFingerprint !==
        beforeFingerprint
    ) {
      await transition({
        ...state(),
        finalizationCorrections: [],
      });
      persistedCorrection = null;
    }
    const guidance = state().finalizationGuidance;
    if (guidance === null) {
      throw workflowError("Finalization guidance is missing.");
    }
    async function requestFinalization(selectedGuidance, guidanceScope) {
      const context = finalizationOutputContext();
      while (true) {
        if (!(await verifyFinalizationGuidance())) return null;
        const correction = pendingFinalizationCorrection(
          context,
          guidanceScope,
        );
        const guidanceContext = {
          ...selectedGuidance,
          planKind: stepPolicy.kind,
        };
        const buildPrompt =
          correction === undefined
            ? (evidence) => `${FINALIZATION_INSTRUCTIONS}

${finalizationGuidanceInstructions(guidanceContext)}

${establishedValidationPrompt(state())}

${state().finalizationRecovery.required ? FINALIZATION_RECOVERY_INSTRUCTIONS + "\n\nAccepted evidence findings:\n" + JSON.stringify(finalizationFeedbackFindings(state())) : ""}

${trustedValidationInstructions()}

${evidence}

${plannedStepContext(step)}
`
            : (
                evidence,
              ) => `${finalizationCorrectionInstructions(guidanceContext)}

${establishedValidationPrompt(state())}

${state().finalizationRecovery.required ? "Accepted evidence findings (reference only):\n" + JSON.stringify(finalizationFeedbackFindings(state())) : ""}

${trustedValidationInstructions({ correction: true })}

${evidence}

${plannedStepContext(step)}

Correction diagnostic batch:
${JSON.stringify(correction, null, 2)}`;
        try {
          const output = await runRole(
            "worker",
            FINALIZATION_SCHEMA,
            buildPrompt,
            {
              access:
                correction === undefined ? "workspace-write" : "read-only",
              checkpoint:
                correction === undefined
                  ? `commit:${state().currentStep}`
                  : `finalization-correction:${state().currentStep}`,
              freshSession: correction !== undefined,
              recoveryContext: resolvedContext(),
            },
          );
          if (output === null) {
            return null;
          }
          if (!(await verifyFinalizationGuidance())) return null;
          const result = normalizeFinalizationRoleOutput(
            output,
            state().trustedValidation.commands.map(({ command }) => command),
            custom,
          );
          if (result.status === "VALIDATION_POLICY_BLOCKED") return result;
          if (
            result.requiredChecks &&
            validationCatalog({
              ...state(),
              requiredChecks: result.requiredChecks,
            }).length > MAX_VALIDATION_ITEMS
          ) {
            throw invalidRoleOutput(
              "Finalization exceeds the complete validation catalog capacity.",
              context,
              {
                field: "requiredChecks",
                constraint: "maximum-512-catalog-commands",
              },
            );
          }
          await inspectValidationInfrastructure(
            result,
            context,
            "Finalization",
          );
          if (
            state().finalizationRecovery.required &&
            ![
              "SKILL_MISSING",
              "SKILL_INVALID",
              "PRODUCT_DECISION_REQUIRED",
            ].includes(result.status)
          ) {
            const diagnostics = [];
            if (
              state().requiredChecks.some(
                (check) =>
                  !result.requiredChecks.some(
                    (candidate) =>
                      candidate.id === check.id &&
                      candidate.command === check.command,
                  ),
              )
            ) {
              diagnostics.push({
                field: "requiredChecks",
                constraint: "preserves-established-checks",
              });
            }
            if (
              state().validationInfrastructure.some(
                (path) => !result.validationInfrastructure.includes(path),
              )
            ) {
              diagnostics.push({
                field: "validationInfrastructure",
                constraint: "preserves-established-infrastructure",
              });
            }
            if (diagnostics.length !== 0) {
              throw invalidRoleOutputBatch(
                "Finalization recovery cannot weaken the established inventory.",
                context,
                diagnostics,
              );
            }
          }
          if (
            selectedGuidance.skillPath === null &&
            ["SKILL_MISSING", "SKILL_INVALID"].includes(result.status)
          ) {
            throw invalidRoleOutput(
              "Worker returned a skill availability status without selected finalization skill guidance.",
              context,
              {
                field: "status",
                constraint: "selected-finalization-guidance",
              },
            );
          }
          if (
            result.status !== "PRODUCT_DECISION_REQUIRED" &&
            result.skillPath !== selectedGuidance.skillPath
          ) {
            throw invalidRoleOutput(
              "Worker returned a finalization result for the wrong skill path.",
              context,
              {
                field: "skillPath",
                constraint: "resolved-finalization-skill",
              },
            );
          }
          if (
            ![
              "SKILL_MISSING",
              "SKILL_INVALID",
              "PRODUCT_DECISION_REQUIRED",
            ].includes(result.status) &&
            selectedGuidance.skillPath !== null &&
            !result.validationInfrastructure.includes(
              selectedGuidance.skillPath,
            )
          ) {
            throw invalidRoleOutput(
              "Worker omitted frozen finalization guidance from validation infrastructure.",
              context,
              {
                field: "validationInfrastructure",
                constraint: "includes-frozen-finalization-guidance",
              },
            );
          }
          // Only inventory-bearing outcomes carry trusted commands; skill and
          // product-decision outcomes have no normalized inventory.
          if (
            ["PASS", "FAIL", "BLOCKED"].includes(result.status) &&
            activeTrustedCommands(state()).some(
              ({ command }) =>
                !result.requiredChecks.some(
                  (required) => required.command === command,
                ),
            )
          ) {
            throw invalidRoleOutput(
              "Worker omitted a runner-trusted finalization command.",
              context,
              {
                field: "requiredChecks",
                constraint: "includes-runner-trusted-commands",
              },
            );
          }
          if (correction !== undefined) {
            await transition({
              ...state(),
              pendingFinalizationCorrection: null,
            });
          }
          return result;
        } catch (cause) {
          if (
            cause?.code !== "ERR_INVALID_PLAN_EXECUTION_OUTPUT" ||
            !isOutputDiagnostic(cause.diagnostic)
          ) {
            throw cause;
          }
          const diagnostics = outputDiagnostics(cause, context);
          const attempts = finalizationCorrectionAttempts(context);
          const previousDiagnostics = attempts.flatMap(
            (attempt) => attempt.diagnostics,
          );
          if (
            attempts.length >= MAX_FINALIZATION_CORRECTION_ATTEMPTS ||
            diagnostics.some((diagnostic) =>
              previousDiagnostics.some((previous) =>
                isDeepStrictEqual(previous, diagnostic),
              ),
            )
          ) {
            throw cause;
          }
          const correction = {
            attempt: attempts.length + 1,
            step: state().currentStep,
            guidance: guidanceScope,
            contentFingerprint: await contentFingerprint(),
            diagnostics,
          };
          const violationLabel =
            diagnostics.length === 1 ? "violation" : "violations";
          const correctionMessage =
            `${context.role} must correct ${diagnostics.length} ` +
            `${context.contract} contract ${violationLabel}.`;
          await transition(
            {
              ...state(),
              finalizationCorrections: [
                ...state().finalizationCorrections,
                correction,
              ],
              pendingFinalizationCorrection: correction,
            },
            {
              publicActivity: activity(
                context.role,
                context.phase,
                "finalization-correction",
                correctionMessage,
              ),
            },
          );
        }
      }
    }
    let result = await requestFinalization(
      guidance,
      persistedCorrection?.guidance ?? "resolved",
    );
    if (result === null) {
      return false;
    }
    if (result.status === "VALIDATION_POLICY_BLOCKED")
      return validationPolicyBlocked(result);
    if (result.status === "PRODUCT_DECISION_REQUIRED") {
      return productDecision(result.decision, "IMPLEMENT");
    }
    // Keep normalized Worker facts before replacement, blockage or invalidation.
    if (["PASS", "FAIL", "BLOCKED"].includes(result.status)) {
      const workReports = retainWorkReport(state().workReports, {
        step: state().currentStep,
        phase: "FINALIZE",
        summary: result.summary ?? result.reason,
        ...(result.issues?.length > 0 ? { issues: result.issues } : {}),
        ...(result.checks.length > 0 ? { checks: result.checks } : {}),
        ...(result.status === "BLOCKED" ? { evidence: result.evidence } : {}),
      });
      if (workReports !== state().workReports)
        await transition({ ...state(), workReports });
    }
    if (result.status === "BLOCKED") {
      await pause("environment_blocked", {
        explanation: result.reason,
        evidence: result.evidence,
        ...(result.skillPath === null ? {} : { skillPath: result.skillPath }),
        resumeState: "FINALIZE",
      });
      return false;
    }
    if (["SKILL_MISSING", "SKILL_INVALID"].includes(result.status)) {
      const reasons = {
        SKILL_MISSING: "finalization_skill_missing",
        SKILL_INVALID: "finalization_skill_invalid",
      };
      await pause(reasons[result.status], {
        code:
          result.status === "SKILL_MISSING"
            ? "ERR_FINALIZATION_GUIDANCE_MISSING"
            : "ERR_FINALIZATION_GUIDANCE_INVALID",
        explanation: `${result.reason} Repair the guidance and start a new run.`,
        evidence: result.evidence,
        ...(result.skillPath === null ? {} : { skillPath: result.skillPath }),
      });
      return false;
    }
    const fingerprint = await contentFingerprint();
    const candidateValidationFingerprint =
      await validationInfrastructureFingerprint(
        result.validationInfrastructure,
      );
    const trustedByCommand = new Map(
      activeTrustedCommands(state(), result.requiredChecks).map((command) => [
        command.command,
        command,
      ]),
    );
    const bindings = Object.freeze({
      // The trusted executor binds the capability's complete content snapshot;
      // semantic gates separately bind analysis/evidence and inspected outputs.
      contentFingerprint: custom
        ? (await runtime.workspace.snapshot()).contentFingerprint
        : fingerprint,
      validationInfrastructureFingerprint: candidateValidationFingerprint,
      commandFingerprint: state().trustedValidation.commandFingerprint,
      configurationFingerprint:
        state().trustedValidation.configurationFingerprint,
    });
    const checks = [];
    const issues = [...result.issues];
    const issueIds = new Set(issues.map(({ id }) => id));
    let nextIssue = 1;
    for (const [index, required] of result.requiredChecks.entries()) {
      const reported = result.checks[index];
      const trusted = trustedByCommand.get(required.command);
      if (trusted === undefined) {
        checks.push({
          ...reported,
          executor: "agent",
          commandIdentity: null,
          exitCode: null,
          signal: null,
          timedOut: false,
        });
        continue;
      }
      let executed;
      try {
        executed = await runtime.trustedValidation.execute({
          bindings,
          commandIdentity: trusted.identity,
          projectPath: state().repositoryBaseline.projectPath,
          ...(trusted.capabilities?.sourceProjection === true
            ? { sourceHead: state().repositoryBaseline.head }
            : {}),
          snapshot: state().trustedValidation,
        });
      } catch (cause) {
        if (cause?.code === "ERR_TRUSTED_VALIDATION_RESOURCE_UNVERIFIABLE") {
          await pause("environment_blocked", {
            code: cause.code,
            explanation:
              "Trusted execution storage cleanup requires verified ownership before retry.",
            evidence: [
              "Storage ownership remains recorded for recovery; no new work is authorized.",
              ...runtime.trustedValidation.failureEvidence(cause),
            ],
            resumeState: "FINALIZE",
          });
          return false;
        }

        if (
          ![
            "ERR_TRUSTED_VALIDATION_BINDING_CHANGED",
            "ERR_TRUSTED_VALIDATION_MUTATED_REPOSITORY",
            "ERR_TRUSTED_VALIDATION_PROCESS_TREE_ACTIVE",
          ].includes(cause?.code)
        ) {
          throw cause;
        }
        await pause("unsafe_git_state", {
          code: cause.code,
        });
        return false;
      }
      const completedValidationFingerprint =
        await validationInfrastructureFingerprint(
          result.validationInfrastructure,
        );
      if (completedValidationFingerprint !== candidateValidationFingerprint) {
        await pause("unsafe_git_state", {
          code: "ERR_TRUSTED_VALIDATION_INFRASTRUCTURE_CHANGED",
        });
        return false;
      }
      if (executed.status === "BLOCKED") {
        await pause("environment_blocked", {
          code: "ERR_TRUSTED_VALIDATION_BLOCKED",
          explanation:
            "A selected runner-trusted validation command could not complete in the host environment.",
          evidence: executed.evidence,
          resumeState: "FINALIZE",
        });
        return false;
      }
      checks.push({
        checkId: required.id,
        command: required.command,
        status: executed.status,
        evidence: executed.evidence,
        executor: "runner",
        commandIdentity: executed.commandIdentity,
        exitCode: executed.exitCode,
        signal: executed.signal,
        timedOut: executed.timedOut,
      });
      if (executed.status === "FAIL") {
        while (issueIds.has(`F${nextIssue}`)) {
          nextIssue += 1;
        }
        const id = `F${nextIssue}`;
        issueIds.add(id);
        nextIssue += 1;
        issues.push({
          id,
          command: required.command,
          problem: TRUSTED_CHECK_FAILURE_PROBLEM,
          evidence: executed.evidence,
        });
      }
    }
    const validationChanged =
      !isDeepStrictEqual(result.requiredChecks, state().requiredChecks) ||
      !isDeepStrictEqual(
        result.validationInfrastructure,
        state().validationInfrastructure,
      ) ||
      candidateValidationFingerprint !==
        state().validationInfrastructureFingerprint;
    let finalizationResult;
    try {
      finalizationResult = createPersistedFinalizationEvidence({
        step: state().currentStep,
        allowEmpty: custom,
        workerResult: result,
        issues,
        checks,
        validationInfrastructureFingerprint: candidateValidationFingerprint,
        trustedCommandFingerprint: state().trustedValidation.commandFingerprint,
        trustedConfigurationFingerprint:
          state().trustedValidation.configurationFingerprint,
        validationChanged,
        fingerprint,
      });
    } catch (cause) {
      if (cause?.code !== "ERR_INVALID_PLAN_EXECUTION_STATE") {
        throw cause;
      }
      return pauseForFinalizationTransitionInvariant();
    }
    if (finalizationResult.status === "FAIL") {
      const correction = correctionUpdate({
        fingerprint,
        finalizationIssueIds: issues.map(({ id }) => id),
        findingIds: [],
      });
      if (
        !(await transitionFinalizationCheckpoint(
          {
            ...state(),
            workflowState: "RESOLVE_FINDINGS",
            finalizationResult,
            finalizationRecovery: completedFinalizationRecovery(),
            finalizedFingerprint: null,
            ...clearedConfirmationGate(),
            findings: [],
            pendingDisputes: state().pendingDisputes,
            correctionHistory: correction.history,
            sameFindingRounds: correction.sameFindingRounds,
            pendingCorrection: false,
            blockedSinceStagnation: correction.blockedSinceStagnation,
            reviewReconsideration: [],
          },
          {
            nextCounters: correction.counters,
            publicActivity: activity(
              "worker",
              "finalization",
              "failed",
              `Finalization reported ${issues.length} blocking issues.`,
            ),
          },
        ))
      ) {
        return false;
      }
      return true;
    }
    if (
      !(await transitionFinalizationCheckpoint(
        {
          ...state(),
          workflowState: "CONFIRM",
          finalizationResult,
          finalizationRecovery: completedFinalizationRecovery(),
          finalizedFingerprint: fingerprint,
          ...clearedConfirmationGate(),
          findings: [],
          pendingDisputes: state().pendingDisputes,
          reviewReconsideration: [],
        },
        {
          publicActivity: activity(
            "worker",
            "finalization",
            "passed",
            "Project finalization passed.",
          ),
        },
      ))
    ) {
      return false;
    }
    return true;
  }

  function establishedValidationPrompt(current) {
    return `Established validation tuple:
${JSON.stringify(
  {
    step: current.currentStep,
    finalizationGuidance: current.finalizationGuidance,
    requiredChecks: current.requiredChecks,
    validationInfrastructure: current.validationInfrastructure,
    validationInfrastructureFingerprint:
      current.validationInfrastructureFingerprint,
    trustedCommandFingerprint: current.trustedValidation.commandFingerprint,
    trustedConfigurationFingerprint:
      current.trustedValidation.configurationFingerprint,
  },
  null,
  2,
)}`;
  }

  function confirmationValidationPrompt(current) {
    return `${establishedValidationPrompt(current)}

Frozen Runner-trusted selection (exact commands and identities):
${JSON.stringify(trustedValidationIdentities(current), null, 2)}

Complete persisted plan-step schedule (commandIndexes are zero-based references into commands; an inventory amendment affects only the current step):
${JSON.stringify(current.validationSchedule)}
Explicitly assess how any shared validation-infrastructure change affects future requirements. Preserve every future step's accepted assignments.

Candidate validation tuple and finalization evidence:
${JSON.stringify(current.finalizationResult, null, 2)}`;
  }

  function lazyCorrectionPrompt(correction) {
    return correction === null
      ? ""
      : `\n\n${LAZY_CHECKPOINT_CORRECTION_INSTRUCTIONS}\n\nPending correction diagnostic batch:\n${JSON.stringify(
          correction.diagnostics,
          null,
          2,
        )}`;
  }

  async function handleInvalidLazyOutput(cause, context, scope) {
    if (cause?.code !== "ERR_INVALID_PLAN_EXECUTION_OUTPUT") {
      throw cause;
    }
    const diagnostics = outputDiagnostics(cause, context).slice(
      0,
      MAX_DIAGNOSTIC_ITEMS,
    );
    const { catalogReviewInfrastructureFingerprint: _, ...current } = state();
    const existing =
      current.pendingLazyCorrection ?? lazyCorrectionAttempt(scope) ?? null;
    const correction = {
      ...scope,
      fixRoundCharged:
        scope.fixRoundCharged || existing?.fixRoundCharged === true,
      diagnostics,
    };
    if (
      existing === null &&
      !replacementCorrectionConsumed(
        current,
        scope.phase === "CHECK_AND_FIX" ? "check" : "clean",
      )
    ) {
      await transition(
        {
          ...current,
          lazyCorrections: [...current.lazyCorrections, correction],
          pendingLazyCorrection: correction,
        },
        {
          publicActivity: activity(
            "worker",
            context.phase,
            "lazy-correction",
            `Worker must correct ${diagnostics.length} ${context.contract} contract ${
              diagnostics.length === 1 ? "violation" : "violations"
            }.`,
          ),
        },
      );
      return "retry";
    }
    await transition(
      {
        ...current,
        workflowState: "WAITING_FOR_USER",
        lazyCorrections:
          existing === null
            ? [...current.lazyCorrections, correction]
            : current.lazyCorrections,
        pendingLazyCorrection: correction,
      },
      {
        pause: {
          reason: "lazy_output_invalid",
          code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
          explanation:
            "The bounded automatic lazy checkpoint correction remains invalid. Retry the same correction after the backend can satisfy the unchanged contract.",
          evidence: diagnostics.map(
            ({ field, constraint }) =>
              `Worker field ${field} violated ${constraint}.`,
          ),
          resumeState: scope.phase,
        },
        publicActivity: activity(
          "runner",
          context.phase,
          "paused",
          "Plan execution paused: lazy_output_invalid.",
        ),
      },
    );
    return "pause";
  }

  async function runCheckAndFixTurn() {
    let current = state();
    if (checkAndFixBudgetExhausted({ ...currentRun, pipelineState: current })) {
      await pause("fix_limit_reached", {
        fixRounds: counters().fixRounds,
        resumeState: "CHECK_AND_FIX",
      });
      return false;
    }
    const stableFindingIds = exhaustedStableFindingIds(
      primaryFindings(current),
    );
    if (
      currentRun.availabilityRetry == null &&
      currentRun.inactivityRecovery?.expiryRevision == null &&
      !current.availabilityCorrectionCharged &&
      current.pendingLazyCorrection === null &&
      stableFindingIds.length > 0
    ) {
      await pause("no_progress", {
        findingIds: stableFindingIds,
        reason: "stable_findings",
        resumeState: "CHECK_AND_FIX",
      });
      return false;
    }
    if (
      currentRun.availabilityRetry == null &&
      currentRun.inactivityRecovery?.expiryRevision == null &&
      !current.availabilityCorrectionCharged &&
      current.pendingLazyCorrection === null &&
      current.blockedSinceStagnation >= current.settings.stagnationWindowRounds
    ) {
      await pause("no_progress", {
        correctionRounds: counters().correctionRounds,
        reason: "recurrent_stagnation",
        resumeState: "CHECK_AND_FIX",
      });
      return false;
    }
    const step = planStep();
    const context = lazyOutputContext("CHECK_AND_FIX");
    while (true) {
      if (!(await verifyFinalizationGuidance())) return false;
      current = state();
      const correction = current.pendingLazyCorrection;
      const scope = correction ?? lazyCorrectionScope("CHECK_AND_FIX", current);
      let alreadyCharged =
        current.availabilityCorrectionCharged ||
        correction?.fixRoundCharged === true;
      const fixRoundsBeforeTurn = counters().fixRounds;
      let beforeFingerprint = await contentFingerprint();
      try {
        const output = await runRole(
          "worker",
          CHECK_AND_FIX_SCHEMA,
          (evidence) => `${CHECK_AND_FIX_INSTRUCTIONS}

${prefinalizationTrustedCommands()}

${evidence}

${plannedStepContext(step)}

Concrete findings from the preceding clean confirmation:
${JSON.stringify(primaryFindings(state()), null, 2)}${lazyCorrectionPrompt(correction)}`,
          {
            access: "workspace-write",
            async onAvailabilityRetry() {
              beforeFingerprint = await contentFingerprint();
              alreadyCharged ||= state().availabilityCorrectionCharged;
            },
            checkpoint: candidateCheckCheckpoint(current),
            freshSession: correction !== null,
            recoveryContext: resolvedContext(),
          },
        );
        if (output === null) {
          return false;
        }
        const result = normalizeCheckAndFixResult(output);
        const changed = (await contentFingerprint()) !== beforeFingerprint;
        if (
          (result.status === "CHANGED") !== changed &&
          ![
            "BLOCKED",
            "VALIDATION_POLICY_BLOCKED",
            "PRODUCT_DECISION_REQUIRED",
          ].includes(result.status)
        ) {
          throw invalidRoleOutput(
            "Worker check/fix status does not match the repository change.",
            context,
            { field: "status", constraint: "matches-repository-mutation" },
          );
        }
        if (result.status === "VALIDATION_POLICY_BLOCKED")
          return validationPolicyBlocked(result);
        if (result.status === "PRODUCT_DECISION_REQUIRED") {
          return productDecision(result.decision, "IMPLEMENT");
        }
        if (result.status === "BLOCKED") {
          await pause(
            "environment_blocked",
            {
              explanation: result.reason,
              evidence: result.evidence,
              resumeState: "CHECK_AND_FIX",
            },
            {
              // The role attempt already reconciled content and charged repairs.
              // Publish remaining correction cleanup with the accepted pause.
              ...(changed || correction !== null
                ? { availabilityCorrectionCharged: false }
                : {}),
              ...(correction !== null ? { pendingLazyCorrection: null } : {}),
              workReports: retainWorkReport(state().workReports, {
                step: state().currentStep,
                phase: "CHECK_AND_FIX",
                ...result,
              }),
            },
          );
          return false;
        }
        const workReports = retainWorkReport(current.workReports, {
          step: current.currentStep,
          phase: "CHECK_AND_FIX",
          summary: result.summary,
        });
        if (changed) {
          const reconciled = state();
          const nextCounters =
            alreadyCharged || counters().fixRounds > fixRoundsBeforeTurn
              ? counters()
              : { ...counters(), fixRounds: counters().fixRounds + 1 };
          await transition(
            {
              ...reconciled,
              availabilityCorrectionCharged: false,
              ...clearedRepairGates(reconciled),
              workflowState: "CHECK_AND_FIX",
              workReports,
              previousFindings:
                current.findings.length === 0
                  ? current.previousFindings
                  : current.findings,
              findings: [],
              pendingCorrection: true,
            },
            {
              nextCounters,
              publicActivity: activity(
                "worker",
                "check-and-fix",
                "changed",
                "Worker check/fix changed content; candidate convergence continues.",
              ),
            },
          );
          return true;
        }
        const nextCounters =
          alreadyCharged || counters().fixRounds > fixRoundsBeforeTurn
            ? counters()
            : { ...counters(), fixRounds: counters().fixRounds + 1 };
        const fixingConfirmationFindings = primaryFindings(current).length > 0;
        await transition(
          {
            ...state(),
            availabilityCorrectionCharged: false,
            workflowState: "CLEAN_CONFIRM",
            workReports,
            ...clearedCandidateAndConfirmationGate(current),
            pendingLazyCorrection: null,
            previousFindings:
              !combinedReview(current.settings) && fixingConfirmationFindings
                ? current.findings
                : current.previousFindings,
            primaryFindings: combinedReview(current.settings)
              ? current.primaryFindings
              : [],
            findings: [],
            pendingCorrection:
              current.pendingCorrection || fixingConfirmationFindings,
          },
          {
            nextCounters,
            publicActivity: activity(
              "worker",
              "check-and-fix",
              "unchanged",
              "Worker check/fix reported unchanged content; clean confirmation is required.",
            ),
          },
        );
        return true;
      } catch (cause) {
        const resolution = await handleInvalidLazyOutput(cause, context, {
          ...scope,
          fixRoundCharged:
            alreadyCharged ||
            scope.fixRoundCharged ||
            counters().fixRounds > fixRoundsBeforeTurn,
        });
        if (resolution === "retry") {
          continue;
        }
        return resolution === "defer";
      }
    }
  }

  async function runCleanConfirmTurn() {
    const step = planStep();
    const context = lazyOutputContext("CLEAN_CONFIRM");
    while (true) {
      if (!(await verifyFinalizationGuidance())) return false;
      const current = state();
      const correction = current.pendingLazyCorrection;
      const inspectedFingerprint = await contentFingerprint();
      const inspectedValidationFingerprint =
        await validationInfrastructureFingerprint(
          current.validationInfrastructure,
        );
      const roleCheckpoint = candidateCleanCheckpoint(current);
      const savedInfrastructure =
        current.catalogReviewInfrastructureFingerprint;
      const catalogBound =
        savedInfrastructure !== undefined ||
        runtime.catalogRetry?.resuming(
          "worker",
          `clean-confirm:read-only:${roleCheckpoint}`,
        );
      // A legacy retry can use the scope of an existing correction.
      const catalogInfrastructure =
        savedInfrastructure ?? correction?.validationInfrastructureFingerprint;
      async function verifyCatalogScope(fingerprint) {
        if (fingerprint === undefined) {
          if (!(await verifyFinalizationGuidance())) return false;
          fingerprint = await validationInfrastructureFingerprint(
            current.validationInfrastructure,
          );
        }
        if (fingerprint === catalogInfrastructure) return true;
        await pause(
          "unsafe_git_state",
          { code: "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED" },
          clearedTerminalGate(),
          { nextActiveTurn: null },
        );
        return false;
      }
      if (
        catalogBound &&
        !(await verifyCatalogScope(inspectedValidationFingerprint))
      )
        return false;
      const scope =
        correction ??
        lazyCorrectionScope(
          "CLEAN_CONFIRM",
          current,
          inspectedValidationFingerprint,
        );
      if (
        correction !== null &&
        (correction.contentFingerprint !== inspectedFingerprint ||
          correction.validationInfrastructureFingerprint !==
            inspectedValidationFingerprint)
      ) {
        await transition(
          {
            ...current,
            workflowState: "WAITING_FOR_USER",
            pendingLazyCorrection: null,
          },
          {
            pause: {
              reason: "unsafe_git_state",
              code: "ERR_LAZY_CORRECTION_SCOPE_CHANGED",
            },
            publicActivity: activity(
              "runner",
              "clean-confirm",
              "paused",
              "Plan execution paused: unsafe_git_state.",
            ),
          },
        );
        return false;
      }
      try {
        const combined = combinedReview(current.settings);
        const output = await runRole(
          "worker",
          CANDIDATE_CLEAN_CONFIRM_SCHEMA,
          (evidence) => `${CANDIDATE_CLEAN_CONFIRM_INSTRUCTIONS}

${evidence}

${plannedStepContext(step)}

Inspected candidate fingerprint: ${inspectedFingerprint}

Previous candidate-confirmation findings for this step:
${JSON.stringify(combined ? current.primaryFindings : current.previousFindings, null, 2)}${lazyCorrectionPrompt(correction)}`,
          {
            checkpoint: roleCheckpoint,
            candidateInfrastructureFingerprint: inspectedValidationFingerprint,
            verifyCandidateScope: catalogBound
              ? () => verifyCatalogScope()
              : undefined,
            freshSession: correction !== null,
            recoveryContext: resolvedContext(),
          },
        );
        if (output === null) {
          return false;
        }
        const result = normalizeCandidateReviewRoleOutput(
          output,
          reviewFindingHistory(
            current,
            combined ? current.primaryFindings : current.previousFindings,
          ),
          { clean: true },
        );
        const confirmedFingerprint = await contentFingerprint();
        if (confirmedFingerprint !== inspectedFingerprint) {
          await transition({ ...state(), pendingLazyCorrection: null });
          await pause("unsafe_git_state", {
            code: "ERR_CANDIDATE_CONFIRMATION_FINGERPRINT_CHANGED",
          });
          return false;
        }
        if (catalogBound && !(await verifyCatalogScope())) return false;
        if (
          !catalogBound &&
          correction !== null &&
          (await validationInfrastructureFingerprint(
            current.validationInfrastructure,
          )) !== inspectedValidationFingerprint
        ) {
          await transition({
            ...state(),
            ...clearedTerminalGate(),
            pendingLazyCorrection: null,
          });
          await pause("unsafe_git_state", {
            code: "ERR_LAZY_CORRECTION_SCOPE_CHANGED",
          });
          return false;
        }
        if (result.status === "PRODUCT_DECISION_REQUIRED") {
          return productDecision(result.decision, "IMPLEMENT");
        }
        const candidateReviewResult = {
          status: result.status === "CLEAN" ? "APPROVED" : "FINDINGS",
          findingIds:
            result.status === "FINDINGS"
              ? result.findings.map(({ id }) => id)
              : [],
          fingerprint: confirmedFingerprint,
          ...(result.status === "FINDINGS"
            ? {
                findingFingerprints: result.findings.map(
                  findingPayloadFingerprint,
                ),
              }
            : {}),
        };
        if (result.status === "FINDINGS") {
          const progress = correctionUpdate({
            fingerprint: confirmedFingerprint,
            finalizationIssueIds: [],
            findingIds: result.findings.map(({ id }) => id),
            primaryFindings: combined ? result.findings : undefined,
          });
          await transition(
            {
              ...state(),
              workflowState: "CHECK_AND_FIX",
              workReports: retainWorkReport(current.workReports, {
                step: current.currentStep,
                phase: "CLEAN_CONFIRM",
                findings: result.findings,
              }),
              pendingLazyCorrection: null,
              ...(combined
                ? {
                    primaryFindings: result.findings,
                    candidateReviewResult: null,
                    candidateReviewedFingerprint: null,
                  }
                : {
                    candidateReviewResult,
                    candidateReviewedFingerprint: confirmedFingerprint,
                    findings: result.findings,
                    previousFindings: result.findings,
                  }),
              candidateConfirmationFingerprint: null,
              correctionHistory: progress.history,
              sameFindingRounds: progress.sameFindingRounds,
              pendingCorrection: false,
              blockedSinceStagnation: progress.blockedSinceStagnation,
            },
            {
              nextCounters: progress.counters,
              publicActivity: activity(
                "worker",
                "clean-confirm",
                "findings",
                `Candidate confirmation returned ${result.findings.length} blocking findings.`,
              ),
            },
          );
          return true;
        }
        const checkpoint = combined
          ? { workflowState: "REVIEW" }
          : await checkpointAfterCandidateConvergence(confirmedFingerprint, {
              candidateReviewResult,
              candidateReviewedFingerprint: confirmedFingerprint,
              candidateConfirmationFingerprint: confirmedFingerprint,
            });
        const primaryPayloads = combined ? primaryCountPayloads(current) : null;
        await transition(
          {
            ...state(),
            ...checkpoint,
            pendingLazyCorrection: null,
            candidateReviewResult: combined ? null : candidateReviewResult,
            candidateReviewedFingerprint: combined
              ? null
              : confirmedFingerprint,
            candidateConfirmationFingerprint: confirmedFingerprint,
            primaryFindings: [],
            ...(primaryPayloads?.size > 0
              ? {
                  sameFindingRounds: Object.fromEntries(
                    Object.entries(current.sameFindingRounds).filter(
                      ([id]) => !primaryPayloads.has(id),
                    ),
                  ),
                }
              : {}),
            findings: [],
            previousFindings: current.previousFindings,
            pendingCorrection: current.pendingCorrection,
          },
          {
            publicActivity: activity(
              "worker",
              "clean-confirm",
              "clean",
              checkpoint.workflowState === "CONFIRM"
                ? "Worker accepted an unchanged candidate; retained finalization evidence remains current."
                : checkpoint.workflowState === "REVIEW"
                  ? "Worker accepted an unchanged candidate for independent review."
                  : "Worker accepted an unchanged candidate for terminal finalization.",
            ),
          },
        );
        return true;
      } catch (cause) {
        if (
          catalogBound &&
          cause?.code === "ERR_INVALID_PLAN_EXECUTION_OUTPUT" &&
          !(await verifyCatalogScope())
        )
          return false;
        const resolution = await handleInvalidLazyOutput(cause, context, scope);
        if (resolution === "retry") {
          continue;
        }
        return false;
      }
    }
  }

  async function runLazyConfirmationTurn() {
    const step = planStep();
    const context = confirmationOutputContext("worker");
    while (true) {
      if (!(await verifyFinalizationGuidance())) return false;
      const current = state();
      const correction = current.pendingConfirmationCorrection;
      const scope = confirmationCorrectionScope(current);
      const inspectedFingerprint = current.finalizedFingerprint;
      const inspectedValidationFingerprint =
        current.finalizationResult.validationInfrastructureFingerprint;
      const currentFingerprint = await contentFingerprint();
      if (currentFingerprint !== inspectedFingerprint) {
        await pauseAfterConfirmationContentDrift(
          current,
          "ERR_CLEAN_CONFIRMATION_FINGERPRINT_CHANGED",
        );
        return false;
      }
      const currentValidationFingerprint =
        await validationInfrastructureFingerprint(
          current.finalizationResult.validationInfrastructure,
        );
      if (
        currentValidationFingerprint !== inspectedValidationFingerprint ||
        (correction !== null &&
          (correction.contentFingerprint !== inspectedFingerprint ||
            correction.validationInfrastructureFingerprint !==
              inspectedValidationFingerprint))
      ) {
        return handleConfirmationScopeDrift(
          current,
          correction === null
            ? "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED"
            : "ERR_CONFIRMATION_CORRECTION_SCOPE_CHANGED",
        );
      }
      try {
        const output = await runRole(
          "worker",
          CLEAN_CONFIRM_SCHEMA,
          (evidence) => `${CLEAN_CONFIRM_INSTRUCTIONS}

${evidence}

${plannedStepContext(step)}

Finalized content fingerprint: ${inspectedFingerprint}
Validation-infrastructure fingerprint: ${inspectedValidationFingerprint}

${confirmationValidationPrompt(state())}

Previous clean-confirmation findings for this step:
${JSON.stringify(state().previousFindings, null, 2)}${
            correction === null
              ? ""
              : `\n\n${CONFIRMATION_CORRECTION_INSTRUCTIONS}\n\nPending correction diagnostic batch:\n${JSON.stringify(correction, null, 2)}`
          }`,
          {
            checkpoint:
              correction === null
                ? `confirmation:${current.currentStep}`
                : `confirmation-correction:${current.currentStep}`,
            freshSession: correction !== null,
            recoveryContext: resolvedContext(),
          },
        );
        if (output === null) {
          return false;
        }
        const result = normalizeConfirmationRoleOutput(
          output,
          terminalFindingHistory(current),
          current.finalizationResult.validationChanged,
          { clean: true },
        );
        const confirmedFingerprint = await contentFingerprint();
        const confirmedValidationFingerprint =
          await validationInfrastructureFingerprint(
            current.finalizationResult.validationInfrastructure,
          );
        if (confirmedFingerprint !== inspectedFingerprint) {
          await pauseAfterConfirmationContentDrift(
            state(),
            "ERR_CLEAN_CONFIRMATION_FINGERPRINT_CHANGED",
          );
          return false;
        }
        if (confirmedValidationFingerprint !== inspectedValidationFingerprint) {
          return handleConfirmationScopeDrift(
            state(),
            "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
          );
        }
        if (result.status === "PRODUCT_DECISION_REQUIRED") {
          return productDecision(result.decision, "IMPLEMENT");
        }
        if (await routeFinalizationRejection(result, confirmedFingerprint))
          return true;
        const reviewResult = {
          status: result.status === "CLEAN" ? "APPROVED" : "FINDINGS",
          validationChange: result.validationChange,
          validationEvidence: result.validationEvidence,
          validationTupleFingerprint: validationEvidenceFingerprint(
            current.finalizationResult,
          ),
          fingerprint: confirmedFingerprint,
        };
        const acceptedValidation =
          result.validationChange === "ACCEPTED"
            ? acceptedValidationAmendment(current)
            : {};
        if (result.status === "FINDINGS") {
          const progress = correctionUpdate({
            fingerprint: confirmedFingerprint,
            finalizationIssueIds: [],
            findingIds: result.findings.map(({ id }) => id),
          });
          await transition(
            {
              ...state(),
              ...acceptedValidation,
              ...clearedCandidateAndConfirmationGate(current),
              workflowState: "CHECK_AND_FIX",
              lazyCorrections: [],
              pendingLazyCorrection: null,
              findings: result.findings,
              previousFindings: result.findings,
              workReports: reviewReportHistory(result),
              correctionHistory: progress.history,
              sameFindingRounds: progress.sameFindingRounds,
              pendingCorrection: false,
              blockedSinceStagnation: progress.blockedSinceStagnation,
            },
            {
              nextCounters: progress.counters,
              publicActivity: activity(
                "worker",
                "clean-confirm",
                "findings",
                `Clean confirmation returned ${result.findings.length} blocking findings.`,
              ),
            },
          );
          return true;
        }
        await transition(
          {
            ...state(),
            ...acceptedValidation,
            workflowState: stepPolicy.terminalState,
            pendingConfirmationCorrection: null,
            reviewResult,
            reviewedFingerprint: confirmedFingerprint,
            cleanConfirmationFingerprint: confirmedFingerprint,
            workReports: reviewReportHistory(result),
            findings: [],
            previousFindings: [],
            pendingCorrection: false,
          },
          {
            publicActivity: activity(
              "worker",
              "clean-confirm",
              "clean",
              "Worker clean confirmation accepted for unchanged finalized content.",
            ),
          },
        );
        return true;
      } catch (cause) {
        if (
          cause?.code !== "ERR_INVALID_PLAN_EXECUTION_OUTPUT" ||
          !isOutputDiagnostic(cause.diagnostic)
        ) {
          throw cause;
        }
        const diagnostics = outputDiagnostics(cause, context).slice(
          0,
          MAX_DIAGNOSTIC_ITEMS,
        );
        const pendingCorrection = { ...scope, diagnostics };
        if (
          state().confirmationCorrection === null &&
          !replacementCorrectionConsumed(state(), "confirmation")
        ) {
          await transition(
            {
              ...state(),
              confirmationCorrection: pendingCorrection,
              pendingConfirmationCorrection: pendingCorrection,
            },
            {
              publicActivity: activity(
                "worker",
                "confirmation",
                "confirmation-correction",
                `Worker must correct ${diagnostics.length} confirmation contract ${diagnostics.length === 1 ? "violation" : "violations"}.`,
              ),
            },
          );
          continue;
        }
        await transition(
          {
            ...state(),
            workflowState: "WAITING_FOR_USER",
            confirmationCorrection:
              state().confirmationCorrection ?? pendingCorrection,
            pendingConfirmationCorrection: pendingCorrection,
          },
          {
            pause: {
              reason: "confirmation_output_invalid",
              code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
              explanation:
                "The bounded automatic terminal-confirmation correction remains invalid. Retry the same read-only correction after the backend can satisfy the unchanged contract.",
              evidence: diagnostics.map(
                ({ field, constraint }) =>
                  `Worker field ${field} violated ${constraint}.`,
              ),
              resumeState: "CONFIRM",
            },
            publicActivity: activity(
              "runner",
              "confirmation",
              "paused",
              "Plan execution paused: confirmation_output_invalid.",
            ),
          },
        );
        return false;
      }
    }
  }

  async function runReviewTurn() {
    const step = planStep();
    const context = reviewOutputContext();

    async function verifiedCandidateScope(
      catalogScope = null,
      afterInvocation = false,
    ) {
      const current = state();
      try {
        await observeSnapshot(
          afterInvocation
            ? "role-saved-baseline-after-invocation"
            : "role-baseline-before-turn",
          () => safety.assertUnchanged(current.repositoryBaseline),
        );
      } catch (cause) {
        if (cause?.code !== "ERR_READ_ONLY_REPOSITORY_CHANGED") {
          throw cause;
        }
        await pause("unsafe_git_state", { code: cause.code });
        return null;
      }
      const candidateCheckpoint = afterInvocation
        ? "role-candidate-after-invocation"
        : "role-candidate-before-turn";
      const fingerprint = await observeSnapshot(
        candidateCheckpoint,
        contentFingerprint,
      );
      if (
        combinedReview(current.settings) &&
        current.candidateConfirmationFingerprint !== fingerprint
      ) {
        await pause("unsafe_git_state", {
          code: "ERR_READ_ONLY_REPOSITORY_CHANGED",
        });
        return null;
      }
      if (
        catalogScope !== null &&
        current.finalizationGuidance?.selection === "file" &&
        !(await verifyFinalizationGuidance())
      )
        return null;
      const correctionScope = await observeSnapshot(candidateCheckpoint, () =>
        reviewCorrectionScope(current, fingerprint),
      );
      const correctionDrifted =
        current.reviewCorrection !== null &&
        !reviewCorrectionMatchesScope(
          current.reviewCorrection,
          correctionScope,
        );
      const savedInfrastructure =
        current.catalogReviewInfrastructureFingerprint;
      const catalogResuming = runtime.catalogRetry?.resuming(
        "reviewer",
        `review:read-only:${candidateReviewCheckpoint(current)}`,
      );
      const catalogBound = catalogResuming || savedInfrastructure !== undefined;
      // Older catalog pauses can prove the scope of an existing correction.
      const catalogInfrastructure =
        savedInfrastructure ??
        current.reviewCorrection?.validationInfrastructureFingerprint;
      if (
        (catalogScope !== null &&
          !reviewCorrectionMatchesScope(catalogScope, correctionScope)) ||
        (catalogBound &&
          (correctionDrifted ||
            catalogInfrastructure !==
              correctionScope.validationInfrastructureFingerprint))
      ) {
        await pause(
          "unsafe_git_state",
          { code: "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED" },
          {},
          { nextActiveTurn: null },
        );
        return null;
      }
      if (correctionDrifted) {
        await transition({
          ...current,
          ...clearedTerminalGate(),
          finalizationCorrections: [],
          pendingFinalizationCorrection: null,
          reviewCorrection: null,
          pendingReviewCorrection: null,
        });
      }
      return Object.freeze({ correctionScope, fingerprint, catalogBound });
    }

    function candidateReviewPrompt(evidence, correction) {
      const current = state();
      return `${CANDIDATE_REVIEW_INSTRUCTIONS}

Reuse an existing ID for an unchanged finding. Use FINDINGS with every actionable blocker.

${evidence}

${plannedStepContext(step)}

Previous candidate findings for this step:
${JSON.stringify(current.previousFindings, null, 2)}${
        current.reviewReconsideration.length === 0
          ? ""
          : `\n\nReconsider these current finding IDs as requested by the Arbiter:\n${current.reviewReconsideration.join(", ")}`
      }

Prior decisions for this step:
${JSON.stringify(priorFindingDecisions(), null, 2)}

User overrides are runner-owned audit decisions. Do not describe an override as Reviewer acceptance.${
        correction === null
          ? ""
          : `\n\n${REVIEW_CORRECTION_INSTRUCTIONS}\n\nPending correction diagnostic batch:\n${JSON.stringify(correction, null, 2)}`
      }`;
    }

    let scope;
    let result;
    while (true) {
      if (!(await verifyFinalizationGuidance())) return false;
      scope = await verifiedCandidateScope();
      if (scope === null) {
        return false;
      }
      const current = state();
      const correction = current.pendingReviewCorrection;
      const checkpoint = candidateReviewCheckpoint(current);
      // Keep the inspected scope after the retry is claimed and across
      // recovery of an interrupted review.
      const catalogScope = scope.catalogBound ? scope.correctionScope : null;
      try {
        const output = await runRole(
          "reviewer",
          CANDIDATE_REVIEW_SCHEMA,
          (evidence) => candidateReviewPrompt(evidence, correction),
          {
            checkpoint,
            candidateInfrastructureFingerprint:
              scope.correctionScope.validationInfrastructureFingerprint,
            verifyCandidateScope:
              catalogScope === null
                ? undefined
                : () => verifiedCandidateScope(catalogScope),
            freshSession: correction !== null,
            recoveryContext: resolvedContext(),
          },
        );
        if (output === null) {
          return false;
        }
        result = normalizeCandidateReviewRoleOutput(
          output,
          reviewFindingHistory(current),
        );
        scope = await verifiedCandidateScope(catalogScope, true);
        if (scope === null) {
          return false;
        }
        break;
      } catch (cause) {
        if (
          cause?.code !== "ERR_INVALID_PLAN_EXECUTION_OUTPUT" ||
          !isOutputDiagnostic(cause.diagnostic)
        ) {
          throw cause;
        }
        if (
          catalogScope !== null &&
          !(await verifiedCandidateScope(catalogScope, true))
        )
          return false;
        const diagnostics = outputDiagnostics(cause, context).slice(
          0,
          MAX_DIAGNOSTIC_ITEMS,
        );
        const pendingCorrection = {
          ...scope.correctionScope,
          diagnostics,
        };
        if (
          state().reviewCorrection === null &&
          !replacementCorrectionConsumed(state(), "review")
        ) {
          await transition(
            {
              ...state(),
              reviewCorrection: pendingCorrection,
              pendingReviewCorrection: pendingCorrection,
            },
            {
              publicActivity: activity(
                "reviewer",
                "review",
                "review-correction",
                `Reviewer must correct ${diagnostics.length} candidate-review contract ${diagnostics.length === 1 ? "violation" : "violations"}.`,
              ),
            },
          );
          continue;
        }
        await transition(
          {
            ...state(),
            workflowState: "WAITING_FOR_USER",
            reviewCorrection: state().reviewCorrection ?? pendingCorrection,
            pendingReviewCorrection: pendingCorrection,
          },
          {
            pause: {
              reason: "review_output_invalid",
              code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
              explanation:
                "The bounded automatic candidate-Reviewer correction remains invalid. Retry the same read-only correction after the backend can satisfy the unchanged contract.",
              evidence: diagnostics.map(
                ({ field, constraint }) =>
                  `Reviewer field ${field} violated ${constraint}.`,
              ),
              resumeState: "REVIEW",
            },
            publicActivity: activity(
              "runner",
              "review",
              "paused",
              "Plan execution paused: review_output_invalid.",
            ),
          },
        );
        return false;
      }
    }
    if (result.status === "PRODUCT_DECISION_REQUIRED") {
      return productDecision(result.decision, "IMPLEMENT");
    }
    const reviewedFingerprint = await contentFingerprint();
    if (reviewedFingerprint !== scope.fingerprint) {
      await pause("unsafe_git_state", {
        code: "ERR_CANDIDATE_REVIEW_FINGERPRINT_CHANGED",
      });
      return false;
    }
    const candidateReviewResult = {
      status: result.status,
      findingIds:
        result.status === "FINDINGS" ? result.findings.map(({ id }) => id) : [],
      fingerprint: reviewedFingerprint,
      ...(result.status === "FINDINGS"
        ? {
            findingFingerprints: result.findings.map(findingPayloadFingerprint),
          }
        : {}),
    };
    const current = state();
    const deferredFindings = new Map(
      current.previousFindings
        .filter(({ id }) =>
          current.pendingDisputes.some(({ findingId }) => findingId === id),
        )
        .map((finding) => [finding.id, finding]),
    );
    const reportedFindings = result.findings ?? [];
    // A conflicting candidate report cannot dispose of the earlier dispute.
    // Settle its exact payload, then review the candidate again as usual.
    const reportBlockers = reportedFindings.flatMap((finding) => {
      const deferred = deferredFindings.get(finding.id);
      if (deferred) return [deferred];
      return findingOverrideApplies(current, finding, reviewedFingerprint)
        ? []
        : [finding];
    });
    const findings = [
      ...reportBlockers,
      ...[...deferredFindings.values()].filter(
        ({ id }) => !reportedFindings.some((finding) => finding.id === id),
      ),
    ];
    if (findings.length > 0) {
      // Resolve the existing disputes first if the combined batch would exceed
      // the resolution contract. Fresh candidate review follows disposition.
      const settleDisputesFirst = findings.length > MAX_ITEMS;
      const blockers = settleDisputesFirst
        ? [...deferredFindings.values()]
        : findings;
      // Account for every unresolved payload even when the resolution queue
      // can act only on deferred disputes before a fresh review.
      const correction = correctionUpdate({
        fingerprint: reviewedFingerprint,
        finalizationIssueIds: [],
        findingIds: findings.map(({ id }) => id),
      });
      await transition(
        {
          ...state(),
          workflowState: "RESOLVE_FINDINGS",
          candidateReviewResult,
          workReports: reviewReportHistory(result),
          candidateReviewedFingerprint: reviewedFingerprint,
          findings: blockers,
          previousFindings: reportedFindings.map(
            (finding) => deferredFindings.get(finding.id) ?? finding,
          ),
          pendingDisputes: state().pendingDisputes,
          correctionHistory: correction.history,
          sameFindingRounds: correction.sameFindingRounds,
          pendingCorrection: false,
          blockedSinceStagnation: correction.blockedSinceStagnation,
          reviewerStep: state().currentStep,
          reviewReconsideration: [],
          pendingReviewCorrection: null,
        },
        {
          nextCounters: correction.counters,
          publicActivity: activity(
            "reviewer",
            "review",
            "findings",
            settleDisputesFirst
              ? "Candidate review deferred its new findings until existing disputes are settled."
              : `Candidate review left ${blockers.length} blocking findings.`,
          ),
        },
      );
      return true;
    }
    const checkpoint =
      state().pendingDisputes.length === 0
        ? await checkpointAfterCandidateConvergence(reviewedFingerprint, {
            candidateReviewResult,
            candidateReviewedFingerprint: reviewedFingerprint,
          })
        : { workflowState: "RESOLVE_FINDINGS" };
    await transition(
      {
        ...state(),
        ...checkpoint,
        candidateReviewResult,
        workReports: reviewReportHistory(result),
        candidateReviewedFingerprint: reviewedFingerprint,
        findings: [],
        previousFindings:
          state().pendingDisputes.length === 0
            ? result.status === "FINDINGS"
              ? result.findings
              : state().previousFindings
            : state().previousFindings,
        pendingDisputes: state().pendingDisputes,
        pendingCorrection: state().pendingCorrection,
        reviewerStep: state().currentStep,
        reviewReconsideration: [],
        pendingReviewCorrection: null,
      },
      {
        publicActivity: activity(
          "reviewer",
          "review",
          result.status === "APPROVED" ? "approved" : "overrides-applied",
          checkpoint.workflowState === "CONFIRM"
            ? "Candidate review converged; retained finalization evidence remains current."
            : "Candidate review converged before terminal finalization.",
        ),
      },
    );
    return true;
  }

  async function runIndependentConfirmationTurn() {
    const step = planStep();
    const context = confirmationOutputContext("reviewer");

    async function pauseForReviewScopeDrift(code) {
      await pauseAfterConfirmationContentDrift(state(), code);
      return null;
    }

    async function verifiedReviewScope(afterInvocation = false) {
      const current = state();
      try {
        await observeSnapshot(
          afterInvocation
            ? "role-saved-baseline-after-invocation"
            : "role-baseline-before-turn",
          () => safety.assertUnchanged(current.repositoryBaseline),
        );
      } catch (cause) {
        if (cause?.code !== "ERR_READ_ONLY_REPOSITORY_CHANGED") {
          throw cause;
        }
        return pauseForReviewScopeDrift(cause.code);
      }
      const candidateCheckpoint = afterInvocation
        ? "role-candidate-after-invocation"
        : "role-candidate-before-turn";
      const fingerprint = await observeSnapshot(
        candidateCheckpoint,
        contentFingerprint,
      );
      if (fingerprint !== current.finalizedFingerprint) {
        return pauseForReviewScopeDrift(
          "ERR_REVIEW_CONTENT_FINGERPRINT_CHANGED",
        );
      }
      const infrastructureFingerprint = await observeSnapshot(
        candidateCheckpoint,
        () =>
          validationInfrastructureFingerprint(
            current.finalizationResult.validationInfrastructure,
          ),
      );
      if (
        infrastructureFingerprint !==
        current.finalizationResult.validationInfrastructureFingerprint
      ) {
        const restarted = await handleConfirmationScopeDrift(
          current,
          "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
        );
        return restarted ? { restartFinalization: true } : null;
      }
      const correctionScope = confirmationCorrectionScope(current);
      if (
        current.confirmationCorrection !== null &&
        !reviewCorrectionMatchesScope(
          current.confirmationCorrection,
          correctionScope,
        )
      ) {
        const restarted = await handleConfirmationScopeDrift(
          current,
          "ERR_CONFIRMATION_CORRECTION_SCOPE_CHANGED",
        );
        return restarted ? { restartFinalization: true } : null;
      }
      return Object.freeze({ correctionScope, fingerprint });
    }

    function reviewPrompt(evidence, correction) {
      const current = state();
      return `${REVIEW_INSTRUCTIONS}

Reuse an existing ID for an unchanged finding. Use FINDINGS with every actionable blocker.

${evidence}

${plannedStepContext(step)}

${confirmationValidationPrompt(current)}

The Reviewer must return ACCEPTED only when any validation inventory or infrastructure change is authorized by this planned commit and remains complete; return REJECTED with a finding for evasive, omitted, substituted, or weakened validation evidence, even when inventories are unchanged. Return UNCHANGED only when finalizationResult.validationChanged is false and the validation evidence is sufficient.

${INVENTORY_CHANGE_REQUEST_INSTRUCTIONS}

Previous findings for this step:
${JSON.stringify(current.previousFindings, null, 2)}${
        current.reviewReconsideration.length === 0
          ? ""
          : `\n\nReconsider these current finding IDs as requested by the Arbiter:\n${current.reviewReconsideration.join(", ")}`
      }

Prior decisions for this step:
${JSON.stringify(priorFindingDecisions(), null, 2)}

User overrides are runner-owned audit decisions. Do not describe an override as Reviewer acceptance.${
        correction === null
          ? ""
          : `\n\n${CONFIRMATION_CORRECTION_INSTRUCTIONS}\n\nPending correction diagnostic batch:\n${JSON.stringify(correction, null, 2)}`
      }`;
    }

    // Certify only the attempt's own bound reply over the unchanged finalized
    // scope; anything else returns to the ordinary terminal routes.
    async function certifiedInventoryChange(
      response,
      turnStartRevision,
      contextKey,
    ) {
      const current = state();
      const binding = response.responseBinding;
      if (binding?.turnStartRevision !== turnStartRevision) return null;
      // The binding digest excludes root recovery episodes, which certification
      // reads from the leased state with the Runner-recorded attempt. Workflow
      // memory predates that attempt, so the prediction accepts only the
      // terminal checkpoint that the digest confirms.
      const at = (run, predictedCheckpoint) => {
        const certificate = inventoryChangeCertificateFor(
          run,
          response.structured,
          { ...binding, contextKey, predictedCheckpoint },
        );
        return certificate !== null &&
          inventoryChangeBindingDigest(certificate) === binding.digest
          ? certificate
          : null;
      };
      const certificate =
        inventoryChangeCheckpoints(current.currentStep)
          .map((checkpoint) => at(currentRun, checkpoint))
          .find((candidate) => candidate !== null) ?? null;
      if (
        certificate === null ||
        (current.confirmationCorrection !== null &&
          !reviewCorrectionMatchesScope(
            current.confirmationCorrection,
            confirmationCorrectionScope(current),
          ))
      )
        return null;
      const checkpoint = "role-candidate-after-invocation";
      if (
        (await observeSnapshot(checkpoint, contentFingerprint)) !==
          current.finalizedFingerprint ||
        (await observeSnapshot(checkpoint, () =>
          validationInfrastructureFingerprint(
            current.finalizationResult.validationInfrastructure,
          ),
        )) !== current.finalizationResult.validationInfrastructureFingerprint
      )
        return null;
      return { request: certificate.request, at };
    }

    let scope;
    let result;
    while (true) {
      if (!(await verifyFinalizationGuidance())) return false;
      scope = await verifiedReviewScope();
      if (scope === null) {
        return false;
      }
      if (scope.restartFinalization === true) {
        return true;
      }
      const current = state();
      const correction = current.pendingConfirmationCorrection;
      try {
        const output = await runRole(
          "reviewer",
          REVIEW_SCHEMA,
          (evidence) => reviewPrompt(evidence, correction),
          {
            checkpoint:
              correction === null
                ? `commit:${current.currentStep}`
                : `confirmation-correction:${current.currentStep}`,
            freshSession: correction !== null,
            recoveryContext: resolvedContext(),
            certifyResponse: certifiedInventoryChange,
          },
        );
        if (output === null || output === inventoryChangeStop) {
          return false;
        }
        result = normalizeConfirmationRoleOutput(
          output,
          terminalFindingHistory(current),
          current.finalizationResult.validationChanged,
        );
        const request = result.inventoryChangeRequest?.[0];
        if (
          request !== undefined &&
          !inventoryChangeRequestApplies(current, request)
        )
          throw invalidRoleOutput(
            "Inventory change request names no current frozen check.",
            context,
            {
              field: "inventoryChangeRequest[0]",
              constraint: "current-inventory-check",
            },
          );
        scope = await verifiedReviewScope(true);
        if (scope === null) {
          return false;
        }
        if (scope.restartFinalization === true) {
          return true;
        }
        // A valid request is never accepted without its own completed reply.
        if (request !== undefined)
          throw workflowError(
            "A valid inventory change request lacks its completed-response binding.",
          );
        break;
      } catch (cause) {
        if (
          cause?.code !== "ERR_INVALID_PLAN_EXECUTION_OUTPUT" ||
          !isOutputDiagnostic(cause.diagnostic)
        ) {
          throw cause;
        }
        const diagnostics = outputDiagnostics(cause, context).slice(
          0,
          MAX_DIAGNOSTIC_ITEMS,
        );
        const pendingCorrection = {
          ...scope.correctionScope,
          diagnostics,
        };
        if (
          state().confirmationCorrection === null &&
          !replacementCorrectionConsumed(state(), "confirmation")
        ) {
          const violationLabel =
            diagnostics.length === 1 ? "violation" : "violations";
          await transition(
            {
              ...state(),
              confirmationCorrection: pendingCorrection,
              pendingConfirmationCorrection: pendingCorrection,
            },
            {
              publicActivity: activity(
                "reviewer",
                "confirmation",
                "confirmation-correction",
                `Reviewer must correct ${diagnostics.length} confirmation contract ${violationLabel}.`,
              ),
            },
          );
          continue;
        }
        await transition(
          {
            ...state(),
            workflowState: "WAITING_FOR_USER",
            confirmationCorrection:
              state().confirmationCorrection ?? pendingCorrection,
            pendingConfirmationCorrection: pendingCorrection,
          },
          {
            pause: {
              reason: "confirmation_output_invalid",
              code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
              explanation:
                "The bounded automatic final Reviewer correction remains invalid. Retry the same read-only correction after the backend can satisfy the unchanged contract.",
              evidence: diagnostics.map(
                ({ field, constraint }) =>
                  `Reviewer field ${field} violated ${constraint}.`,
              ),
              resumeState: "CONFIRM",
            },
            publicActivity: activity(
              "runner",
              "confirmation",
              "paused",
              "Plan execution paused: confirmation_output_invalid.",
            ),
          },
        );
        return false;
      }
    }
    const current = state();
    if (result.status === "PRODUCT_DECISION_REQUIRED") {
      return productDecision(result.decision, "IMPLEMENT");
    }
    const reviewedFingerprint = await contentFingerprint();
    if (reviewedFingerprint !== scope.fingerprint) {
      await pauseForReviewScopeDrift("ERR_REVIEW_CONTENT_FINGERPRINT_CHANGED");
      return false;
    }
    if (await routeFinalizationRejection(result, reviewedFingerprint))
      return true;
    const reviewResult = {
      status: result.status,
      validationChange: result.validationChange,
      validationEvidence: result.validationEvidence,
      validationTupleFingerprint: validationEvidenceFingerprint(
        current.finalizationResult,
      ),
      fingerprint: reviewedFingerprint,
      ...(result.status === "FINDINGS"
        ? {
            findingReview: {
              findings: result.findings,
              finalizationFindingIds: result.finalizationFindingIds,
            },
          }
        : {}),
    };
    const findings =
      result.status === "FINDINGS"
        ? result.findings.filter(
            (finding) =>
              !terminalFindingOverrideApplies(
                current,
                result,
                finding,
                reviewedFingerprint,
              ),
          )
        : [];
    if (findings.length > 0) {
      const correction = correctionUpdate({
        fingerprint: reviewedFingerprint,
        finalizationIssueIds: [],
        findingIds: findings.map(({ id }) => id),
      });
      const pendingDisputes = terminalDisputes(findings, current);
      await transition(
        {
          ...state(),
          ...(result.validationChange === "ACCEPTED"
            ? acceptedValidationAmendment(current)
            : {}),
          ...clearedCandidateAndConfirmationGate(current),
          workflowState: "RESOLVE_FINDINGS",
          findings,
          previousFindings: result.findings,
          workReports: reviewReportHistory(result),
          pendingDisputes,
          correctionHistory: correction.history,
          sameFindingRounds: correction.sameFindingRounds,
          pendingCorrection: false,
          blockedSinceStagnation: correction.blockedSinceStagnation,
          reviewerStep: current.currentStep,
          reviewReconsideration: [],
        },
        {
          nextCounters: correction.counters,
          publicActivity: activity(
            "reviewer",
            "confirmation",
            "findings",
            `Review left ${findings.length} non-overridden blocking findings.`,
          ),
        },
      );
      return true;
    }
    await transition(
      {
        ...state(),
        workflowState: stepPolicy.terminalState,
        ...(result.validationChange === "ACCEPTED"
          ? acceptedValidationAmendment(current)
          : {}),
        reviewResult,
        reviewedFingerprint,
        findings: [],
        previousFindings:
          result.validationChange === "REJECTED"
            ? current.previousFindings
            : result.status === "FINDINGS"
              ? result.findings
              : [],
        workReports: reviewReportHistory(result),
        pendingDisputes: [],
        pendingCorrection: false,
        reviewerStep: current.currentStep,
        reviewReconsideration: [],
        pendingConfirmationCorrection: null,
      },
      {
        publicActivity: activity(
          "reviewer",
          "confirmation",
          result.status === "APPROVED" ? "approved" : "overrides-applied",
          result.status === "APPROVED"
            ? "Review approved the finalized content."
            : "Review completed with only fingerprint-bound overridden findings.",
        ),
      },
    );
    return true;
  }

  async function reconsiderDisputes() {
    const current = state();
    const disputedFindings =
      current.findings.length === 0
        ? current.previousFindings.filter((finding) =>
            current.pendingDisputes.some(
              ({ findingId }) => findingId === finding.id,
            ),
          )
        : current.findings;
    const output = await runRole(
      "reviewer",
      DISPUTE_RECONSIDERATION_SCHEMA,
      (evidence) => `${DISPUTE_RECONSIDERATION_INSTRUCTIONS}

${evidence}

Current findings:
${JSON.stringify(disputedFindings, null, 2)}

Worker disputes:
${JSON.stringify(current.pendingDisputes, null, 2)}`,
      {
        checkpoint: `commit:${current.currentStep}`,
        recoveryContext: resolvedContext(),
      },
    );
    if (output === null) {
      return false;
    }
    const result = normalizeReconsiderationResult(
      output,
      current.pendingDisputes,
    );
    if (result.status === "PRODUCT_DECISION_REQUIRED") {
      return productDecision(result.decision, "IMPLEMENT");
    }
    const decisions = new Map(
      result.decisions.map((decision) => [decision.findingId, decision]),
    );
    const findings = disputedFindings.filter((finding) => {
      return decisions.get(finding.id)?.direction !== "WITHDRAW";
    });
    const pendingDisputes = current.pendingDisputes.filter((dispute) => {
      const decision = decisions.get(dispute.findingId);
      return (
        decision.direction === "UPHOLD" &&
        current.disputeCounts[dispute.findingId] >=
          current.settings.maxDisputesPerFinding
      );
    });
    const history = [
      ...current.disputeHistory,
      ...current.pendingDisputes.map((dispute) => {
        const decision = decisions.get(dispute.findingId);
        return {
          findingId: dispute.findingId,
          attempt: current.disputeCounts[dispute.findingId],
          direction: decision.direction,
          workerReason: dispute.reason,
          workerEvidence: dispute.evidence,
          reviewerReason: decision.reason,
          reviewerEvidence: decision.evidence,
        };
      }),
    ].slice(-MAX_DIAGNOSTIC_ITEMS);
    await transition(
      {
        ...current,
        ...(findings.length === 0 && pendingDisputes.length === 0
          ? clearedGateAfterResolvedFindings(current)
          : {}),
        workflowState:
          findings.length === 0 && pendingDisputes.length === 0
            ? candidateCheckpoint(current.settings)
            : "RESOLVE_FINDINGS",
        findings,
        pendingDisputes,
        disputeHistory: history,
        workReports: retainWorkReport(current.workReports, {
          step: current.currentStep,
          phase: "RECONSIDER_DISPUTES",
          decisions: result.decisions,
        }),
      },
      {
        publicActivity: activity(
          "reviewer",
          "resolution",
          "disputes-reconsidered",
          "Reviewer reconsidered the Worker disputes.",
        ),
      },
    );
    return true;
  }

  async function arbitrateFinding(dispute) {
    const current = state();
    const finding = current.findings.find(({ id }) => id === dispute.findingId);
    const reviewerResponse = findingDisputeState(
      current,
      finding,
    )?.disputeHistory.findLast(
      ({ findingId }) => findingId === dispute.findingId,
    );
    const result = await runBootstrapContract({
      role: "arbiter",
      schema: FINDING_ARBITRATION_SCHEMA,
      buildPrompt: (evidence) => `${FINDING_ARBITRATION_INSTRUCTIONS}

${PRODUCT_DECISION_INSTRUCTIONS}

${evidence}

Finding:
${JSON.stringify(finding, null, 2)}

Worker dispute:
${JSON.stringify(dispute, null, 2)}

Reviewer response:
${JSON.stringify(reviewerResponse, null, 2)}

Prior decisions for this finding:
${JSON.stringify(priorFindingDecisions([dispute.findingId]), null, 2)}`,
      checkpoint: "arbitration",
      recoveryContext: resolvedContext(),
      normalize: (output) => normalizeFindingArbitration(output),
    });
    if (result === null) {
      return false;
    }
    if (result.direction === "REQUIREMENT_AMBIGUOUS") {
      return productDecision(result.decision, "IMPLEMENT", {
        workReport: {
          step: current.currentStep,
          phase: "ARBITRATE_FINDING",
          arbitration: {
            findingId: dispute.findingId,
            direction: result.direction,
            rationale: result.rationale,
          },
        },
      });
    }
    const findings =
      result.direction === "WORKER_CORRECT"
        ? current.findings.filter(({ id }) => id !== dispute.findingId)
        : current.findings;
    const pendingDisputes = current.pendingDisputes.filter(
      ({ findingId }) => findingId !== dispute.findingId,
    );
    const blockersResolved =
      findings.length === 0 && pendingDisputes.length === 0;
    await transition(
      {
        ...state(),
        ...(blockersResolved ? clearedGateAfterResolvedFindings(current) : {}),
        workflowState: blockersResolved
          ? candidateCheckpoint(state().settings)
          : "RESOLVE_FINDINGS",
        findings,
        pendingDisputes,
        findingArbitrations: [
          ...current.findingArbitrations,
          {
            findingId: dispute.findingId,
            direction: result.direction,
            rationale: result.rationale,
          },
        ],
        workReports: retainWorkReport(current.workReports, {
          step: current.currentStep,
          phase: "ARBITRATE_FINDING",
          arbitration: { findingId: dispute.findingId, ...result },
        }),
      },
      {
        publicActivity: activity(
          "arbiter",
          "resolution",
          "finding-arbitrated",
          `Arbiter selected ${result.direction} for ${dispute.findingId}.`,
        ),
      },
    );
    return true;
  }

  async function arbitrateStagnation() {
    const current = state();
    let latestRejection = null;
    // Only this closure's in-process correction names its validated label; a
    // cold retry starts without one and relies on the static text contract.
    const latestRejectionLine = () =>
      latestRejection === null
        ? ""
        : `\n\nLatest Runner-validated rejection: ${latestRejection.field} (${latestRejection.constraint}).`;
    const result = await runBootstrapContract({
      role: "arbiter",
      schema: STAGNATION_SCHEMA,
      buildPrompt: (evidence) => `${STAGNATION_INSTRUCTIONS}

${PRODUCT_DECISION_INSTRUCTIONS}
Do not modify the repository. This result cannot approve the implementation or satisfy review.
Name only current Reviewer finding IDs for RECONSIDER_FINDINGS.

${evidence}

Current blockers and compact correction history:
${JSON.stringify(
  {
    currentStep: current.currentStep,
    finalizationResult: current.finalizationResult,
    findings: current.findings,
    pendingDisputes: current.pendingDisputes,
    correctionHistory: current.correctionHistory,
  },
  null,
  2,
)}${latestRejectionLine()}`,
      checkpoint: "arbitration",
      recoveryContext: resolvedContext(),
      normalize: (output) => {
        latestRejection = null;
        try {
          return normalizeStagnationResult(output, current);
        } catch (cause) {
          // Mark only the normalizer's own rejection of an exact-shape result.
          if (
            cause?.code !== "ERR_INVALID_PLAN_EXECUTION_OUTPUT" ||
            cause.diagnostic !== undefined ||
            !isRecord(output) ||
            !hasExactFields(output, STAGNATION_SCHEMA.required)
          )
            throw cause;
          latestRejection = isStagnationRejection(cause.rejection)
            ? cause.rejection
            : null;
          throw invalidRoleOutput(
            "Stagnation result violates its contract.",
            roleOutputContextFor("arbiter", STAGNATION_SCHEMA, "arbitration"),
            { field: "result", constraint: STAGNATION_SEMANTIC_CONSTRAINT },
          );
        }
      },
      onSemanticExhaustion: async () => {
        await pause(
          "arbitration_output_invalid",
          {
            code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
            resumeState: "RESOLVE_FINDINGS",
          },
          {},
          {
            nextActiveTurn: null,
            publicActivity: activity(
              "runner",
              "resolution",
              "paused",
              latestRejection === null
                ? "Plan execution paused: arbitration_output_invalid."
                : `Plan execution paused: arbitration_output_invalid. Latest Arbiter rejection: ${latestRejection.field} (${latestRejection.constraint}).`,
            ),
          },
        );
        return null;
      },
    });
    if (result === null) {
      return false;
    }
    if (result.direction === "PRODUCT_DECISION_REQUIRED") {
      return productDecision(result.decision, "IMPLEMENT", {
        workReport: {
          step: current.currentStep,
          phase: "ARBITRATE_STAGNATION",
          arbitration: {
            direction: result.direction,
            rationale: result.rationale,
          },
        },
      });
    }
    if (result.direction === "PLAN_REVISION_REQUIRED") {
      await pauseForPlanRevision(result, {
        step: current.currentStep,
        phase: "ARBITRATE_STAGNATION",
        arbitration: {
          direction: result.direction,
          rationale: result.rationale,
        },
      });
      return false;
    }
    const direction = {
      direction: result.direction,
      rationale: result.rationale,
    };
    const workReports = retainWorkReport(current.workReports, {
      step: current.currentStep,
      phase: "ARBITRATE_STAGNATION",
      arbitration: direction,
    });
    if (result.direction === "REWORK_IMPLEMENTATION") {
      const nextState = {
        ...state(),
        workReports,
        implementationDirection: direction,
        ...clearedCandidateAndTerminalGate(),
        previousFindings:
          current.findings.length === 0
            ? current.previousFindings
            : current.findings,
        findings: [],
        pendingDisputes: current.pendingDisputes,
        pendingCorrection: false,
        blockedSinceStagnation: 0,
        stagnationArbitrationUsed: true,
        stagnationDirection: direction,
        reviewReconsideration: [],
      };
      if (counters().fixRounds >= fixBudget()) {
        await transition(
          { ...nextState, workflowState: "WAITING_FOR_USER" },
          {
            pause: {
              reason: "fix_limit_reached",
              fixRounds: counters().fixRounds,
              resumeState: "IMPLEMENT",
            },
            publicActivity: activity(
              "runner",
              "resolution",
              "paused",
              "Plan execution paused: fix_limit_reached.",
            ),
          },
        );
        return false;
      }
      await transition(
        {
          ...nextState,
          workflowState: "IMPLEMENT",
        },
        {
          publicActivity: activity(
            "arbiter",
            "resolution",
            "rework-implementation",
            "Stagnation Arbiter requested implementation rework.",
          ),
        },
      );
      return true;
    }
    if (result.direction === "RECONSIDER_FINDINGS") {
      const retainedFinalization = finalizationGatePassed(current);
      await transition(
        {
          ...state(),
          ...(retainedFinalization
            ? {
                workflowState: candidateCheckpoint(current.settings),
                ...clearedCandidateAndConfirmationGate(current),
                previousFindings: current.findings,
                findings: [],
              }
            : {
                workflowState: "REVIEW",
                ...clearedTerminalGate(),
                reviewCorrection: null,
                pendingReviewCorrection: null,
              }),
          blockedSinceStagnation: 0,
          stagnationArbitrationUsed: true,
          stagnationDirection: direction,
          reviewReconsideration: result.findingIds,
          workReports,
        },
        {
          publicActivity: activity(
            "arbiter",
            "resolution",
            "reconsider-findings",
            "Stagnation Arbiter requested Reviewer reconsideration.",
          ),
        },
      );
      return true;
    }
    await transition(
      {
        ...state(),
        blockedSinceStagnation: 0,
        stagnationArbitrationUsed: true,
        stagnationDirection: direction,
        workReports,
      },
      {
        publicActivity: activity(
          "arbiter",
          "resolution",
          "continue-fixes",
          "Stagnation Arbiter requested continued fixes.",
        ),
      },
    );
    return true;
  }

  async function runResolutionTurn() {
    const current = state();
    const route = selectResolutionRoute(current);
    if (route.kind === "retire-adjudicated-disputes") {
      const { pendingDisputes } = route;
      const blockersResolved =
        current.findings.length === 0 && pendingDisputes.length === 0;
      await transition({
        ...current,
        ...(blockersResolved ? clearedGateAfterResolvedFindings(current) : {}),
        workflowState: blockersResolved
          ? candidateCheckpoint(current.settings)
          : "RESOLVE_FINDINGS",
        pendingDisputes,
      });
      return true;
    }
    if (route.kind === "finding-arbitration")
      return arbitrateFinding(route.dispute);
    if (route.kind === "dispute-reconsideration") return reconsiderDisputes();
    if (route.kind === "stable-findings") {
      await pause("no_progress", {
        findingIds: route.findingIds,
        reason: "stable_findings",
        resumeState: "RESOLVE_FINDINGS",
      });
      return false;
    }
    if (route.kind === "stagnation-pause") {
      await pause("no_progress", {
        correctionRounds: counters().correctionRounds,
        reason: "recurrent_stagnation",
        resumeState: "RESOLVE_FINDINGS",
      });
      return false;
    }
    if (route.kind === "stagnation-arbitration") return arbitrateStagnation();
    const retryCheckpoint = retryCheckpointEvidence()?.checkpoint;
    const continuingRepair = current.writableResult?.repair != null;
    const budgetExhausted =
      !(continuingRepair && current.pendingCorrection) &&
      (retryCheckpoint?.startsWith("resolve-findings:read-only:") === true ||
        (retryCheckpoint?.startsWith("resolve-findings:workspace-write:") !==
          true &&
          !current.availabilityCorrectionCharged &&
          counters().fixRounds >= fixBudget()));
    const blockers = activeBlockers();
    const disputableFindingIds = new Set(
      current.findings
        .filter(
          ({ id }) =>
            !current.findingArbitrations.some(
              (entry) =>
                entry.findingId === id &&
                entry.direction === "REVIEWER_CORRECT",
            ),
        )
        .map(({ id }) => id),
    );
    if (budgetExhausted && disputableFindingIds.size === 0) {
      await pause("fix_limit_reached", {
        fixRounds: counters().fixRounds,
        resumeState: "RESOLVE_FINDINGS",
      });
      return false;
    }
    const writableFacts = {
      blockers,
      budgetExhausted,
      restrictedIds: blockers
        .filter(
          ({ id }) =>
            current.findingArbitrations.some(
              (entry) =>
                entry.findingId === id &&
                entry.direction === "REVIEWER_CORRECT",
            ) ||
            (current.disputeCounts[id] ?? 0) >=
              current.settings.maxDisputesPerFinding,
        )
        .map(({ id }) => id),
    };
    if (continuingRepair)
      await runtime.adapters.worker.probe({
        access: budgetExhausted ? "read-only" : "workspace-write",
      });
    return invokeWritableResult(
      FINDING_RESOLUTION_SCHEMA,
      (evidence) => `${FINDING_RESOLUTION_INSTRUCTIONS}

${prefinalizationTrustedCommands()}

Finalization failures must be fixed and cannot be disputed. A finding already upheld by the Arbiter must be fixed.${
        budgetExhausted
          ? "\nThe fix budget is exhausted: do not modify the repository and return DISPUTE only where supported by evidence; a required FIX will pause for additional budget."
          : ""
      }

${evidence}

Current blockers:
${JSON.stringify(blockers, null, 2)}${
        current.stagnationDirection?.direction === "CONTINUE_FIXES"
          ? `\n\nStagnation Arbiter direction:\n${JSON.stringify(current.stagnationDirection, null, 2)}`
          : ""
      }

Prior decisions for these blockers:
${JSON.stringify(
  priorFindingDecisions(blockers.map(({ id }) => id)),
  null,
  2,
)}`,
      {
        access: budgetExhausted ? "read-only" : "workspace-write",
        checkpoint: `commit:${current.currentStep}`,
        recoveryContext: resolvedContext(),
        writableFacts,
      },
    );
  }

  async function acceptResolutionResult(
    result,
    customCandidate,
    inspectedFingerprint,
  ) {
    const current = state();
    const workReports = retainWorkReport(current.workReports, {
      step: current.currentStep,
      phase: "RESOLVE_FINDINGS",
      decisions: result.decisions,
    });
    const checkpoint = current.writableResult;
    const budgetExhausted = checkpoint.budgetExhausted;
    const fixRoundAlreadyCounted =
      checkpoint.fixCharged || current.pendingCorrection;
    const beforeFingerprint = checkpoint.beforeFingerprint;
    if (
      budgetExhausted &&
      result.decisions.some(({ decision }) => decision === "FIX")
    ) {
      const disputes = result.decisions
        .filter(({ decision }) => decision === "DISPUTE")
        .map((decision) => ({
          findingId: decision.id,
          reason: decision.reason,
          evidence: decision.evidence,
        }));
      const disputeCounts = { ...current.disputeCounts };
      for (const { findingId } of disputes) {
        disputeCounts[findingId] = (disputeCounts[findingId] ?? 0) + 1;
      }
      await transition(
        {
          ...state(),
          writableResult: null,
          workReports,
          ...(custom ? { customCandidate } : {}),
          workflowState: "WAITING_FOR_USER",
          pendingDisputes: disputes,
          disputeCounts,
        },
        {
          pause: {
            reason: "fix_limit_reached",
            fixRounds: counters().fixRounds,
            resumeState: "RESOLVE_FINDINGS",
          },
          publicActivity: activity(
            "runner",
            "resolution",
            "paused",
            "Plan execution paused: fix_limit_reached.",
          ),
        },
      );
      return false;
    }
    const changed =
      inspectedFingerprint !== beforeFingerprint ||
      (custom && !isDeepStrictEqual(customCandidate, current.customCandidate));
    const declaredFix = result.decisions.some(
      ({ decision }) => decision === "FIX",
    );
    if (changed || declaredFix) {
      const newDisputes = result.decisions
        .filter(({ decision }) => decision === "DISPUTE")
        .map((decision) => ({
          findingId: decision.id,
          reason: decision.reason,
          evidence: decision.evidence,
        }));
      const disputes = [
        ...new Map(
          [...current.pendingDisputes, ...newDisputes].map((dispute) => [
            dispute.findingId,
            dispute,
          ]),
        ).values(),
      ];
      const disputeCounts = { ...current.disputeCounts };
      for (const { findingId } of newDisputes) {
        disputeCounts[findingId] = (disputeCounts[findingId] ?? 0) + 1;
      }
      await transition(
        {
          ...state(),
          writableResult: null,
          workReports,
          ...(custom ? { customCandidate } : {}),
          ...(changed || current.finalizationResult?.status !== "PASS"
            ? clearedCandidateAndTerminalGate()
            : clearedCandidateAndConfirmationGate(current)),
          workflowState: candidateCheckpoint(current.settings),
          previousFindings:
            current.findings.length === 0
              ? current.previousFindings
              : current.findings,
          findings: [],
          pendingDisputes: disputes,
          disputeCounts,
          pendingCorrection: true,
          reviewReconsideration: [],
        },
        {
          nextCounters: {
            ...counters(),
            fixRounds: counters().fixRounds + (fixRoundAlreadyCounted ? 0 : 1),
          },
          publicActivity: activity(
            "worker",
            "resolution",
            "fixed",
            "Worker completed a finding-resolution fix round; candidate convergence is required again.",
          ),
        },
      );
      return true;
    }
    const disputes = result.decisions.map((decision) => ({
      findingId: decision.id,
      reason: decision.reason,
      evidence: decision.evidence,
    }));
    const disputeCounts = { ...current.disputeCounts };
    for (const { findingId } of disputes) {
      disputeCounts[findingId] = (disputeCounts[findingId] ?? 0) + 1;
    }
    await transition(
      {
        ...state(),
        writableResult: null,
        workReports,
        ...(custom ? { customCandidate } : {}),
        pendingDisputes: disputes,
        disputeCounts,
      },
      {
        publicActivity: activity(
          "worker",
          "resolution",
          "disputed",
          `Worker disputed ${disputes.length} findings with evidence.`,
        ),
      },
    );
    return true;
  }

  function checkpoint() {
    return createCustomResultCheckpoint({
      run: currentRun,
      observeSnapshot,
      runtime: {
        ...runtime,
        workspace: {
          ...runtime.workspace,
          // Ledger receipts keep their complete-entry formulas.
          snapshot: () =>
            safety.completeSnapshot({
              allowedPaths: state().repositoryBaseline.allowedPaths,
            }),
        },
        async transition(patch, options) {
          const preparation = patch.pipelineState.customResults.preparation;
          if (preparation?.prepared) {
            // The prepared identity and its only authorized baseline change
            // must survive together, including a lost transition response.
            patch = {
              ...patch,
              pipelineState: {
                ...patch.pipelineState,
                repositoryBaseline: await observeSnapshot(
                  "output-prepared-baseline",
                  () =>
                    safety.preparationSnapshot(
                      state().repositoryBaseline,
                      preparation,
                    ),
                ),
              },
            };
          }
          currentRun = await runtime.transition(patch, options);
          return currentRun;
        },
      },
    });
  }

  async function prepareCustomOutputs() {
    await checkpoint().reconcile();
    const roots = [];
    const declaredDirectories = stepPolicy
      .parse(state().canonicalPlan)
      .outputs.filter((path) => path.endsWith("/"))
      .map((path) => resolve(currentRun.projectPath, path));
    for (const path of currentRun.workspace.policy.outputPaths) {
      const inspected = await runtime.workspace.inspectPath({
        path,
        projectPath: currentRun.projectPath,
      });
      if (inspected.kind === "directory" || declaredDirectories.includes(path))
        roots.push(path);
    }
    await runtime.adapters.worker.assertWorkspaceReady({
      preparableOutputPaths: roots,
    });
    // Validate every directory's shape and existing parent before publishing any.
    for (const path of roots)
      await observeSnapshot("output-root-preflight", () =>
        runtime.workspace.inspectOutputDirectory(path),
      );
    const ledger = state().customResults;
    if (
      ledger === null ||
      ledger.preparation !== null ||
      roots.some(
        (path) => !ledger.preparedRoots.some((root) => root.path === path),
      )
    ) {
      await checkpoint().prepareOutputRoots(roots);
      await observeSnapshot("output-settled-baseline", () =>
        safety.assertUnchanged(state().repositoryBaseline),
      );
    }
    await runtime.adapters.worker.assertWorkspaceReady({
      preparableOutputPaths: [],
    });
  }

  async function acceptCustomStep() {
    let ledger = await checkpoint().reconcile();
    if (ledger.accepted.length < state().currentStep) {
      await checkpoint().accept(state().customCandidate);
      ledger = state().customResults;
    }
    const current = state();
    const done =
      ledger.accepted.length ===
      stepPolicy.parse(current.canonicalPlan).steps.length;
    const next = done
      ? {}
      : {
          ...clearedCandidateAndTerminalGate(),
          customCandidate: null,
          requiredChecks: scheduledChecks(current, current.currentStep + 1),
          validationAmendment: null,
          finalizationCorrections: [],
          pendingFinalizationCorrection: null,
          finalizationRecovery: createFinalizationRecovery(),
          findings: [],
          previousFindings: [],
          pendingDisputes: [],
          disputeCounts: {},
          disputeHistory: [],
          findingArbitrations: [],
          correctionHistory: [],
          sameFindingRounds: {},
          pendingCorrection: false,
          availabilityCorrectionCharged: false,
          blockedSinceStagnation: 0,
          stagnationArbitrationUsed: false,
          stagnationDirection: null,
          reviewReconsideration: [],
          additionalFixRounds: 0,
          findingOverrides: [],
        };
    await transition(
      {
        ...current,
        ...next,
        workflowState: done ? "DONE" : "IMPLEMENT",
        currentStep: done ? null : current.currentStep + 1,
        reviewerStep: null,
        repositoryBaseline: await observeSnapshot(
          "custom-accepted-baseline",
          () =>
            safety.snapshot({
              allowedPaths: current.repositoryBaseline.allowedPaths,
            }),
        ),
      },
      {
        nextCounters: done
          ? counters()
          : { ...counters(), fixRounds: 0, correctionRounds: 0 },
        publicActivity: activity(
          "runner",
          "accept",
          "accepted",
          `Custom step ${current.currentStep} accepted.`,
        ),
      },
    );
  }

  async function runCommitTurn() {
    const commit = stepPolicy.commitService(runtime);
    const current = state();
    const step = planStep();
    let pendingCommit = current.pendingCommit;
    const availabilityCheckpoint = `commit:${current.currentStep}`;
    const catalogResume =
      pendingCommit?.status !== "consumed" &&
      runtime.catalogRetry?.claimResume("worker", availabilityCheckpoint);
    if (
      pendingCommit?.status !== "consumed" &&
      currentRun.availabilityRetry != null &&
      runtime.availability !== undefined
    ) {
      currentRun = await runtime.availability.before({
        role: "worker",
        checkpoint: availabilityCheckpoint,
        repository: current.repositoryBaseline,
      });
    }
    if (
      pendingCommit?.status !== "consumed" &&
      (!(await ensureCheckRequirements(pendingCommit === null)) ||
        !(await ensureImplementationEvidence()))
    )
      return false;

    if (
      pendingCommit?.status !== "consumed" &&
      runtime.inactivity !== undefined
    ) {
      currentRun = await runtime.inactivity.before({
        role: "worker",
        checkpoint: availabilityCheckpoint,
        repository: current.repositoryBaseline,
        continueEpisode: catalogResume,
      });
    }

    if (pendingCommit === null) {
      if ((await readCurrentInputs()) === null) {
        return false;
      }
      const fingerprint = await contentFingerprint();
      if (
        !commitGatePassed(current, fingerprint) ||
        !(await verifyPersistedRepository())
      ) {
        if (state().workflowState !== "WAITING_FOR_USER") {
          await pause("unsafe_git_state", {
            code: "ERR_COMMIT_GATE_CHANGED",
          });
        }
        return false;
      }
      let authorization;
      try {
        authorization = await commit.prepareCommit({
          expectedSnapshot: current.repositoryBaseline,
          subject: step.subject,
          persistPendingCommit: async (preparedAuthorization) => {
            commitAuthorizationPersistence = true;
            await transition(
              {
                ...state(),
                pendingCommit: {
                  status: "prepared",
                  authorization: preparedAuthorization,
                  preEffectRejection: null,
                },
              },
              {
                publicActivity: activity(
                  "runner",
                  "commit",
                  "authorized",
                  `Commit ${current.currentStep} authorized.`,
                ),
              },
            );
            commitAuthorizationPersistence = false;
          },
        });
      } catch (cause) {
        if (cause?.code === "ERR_COMMIT_GATE_CHANGED") {
          await pause("unsafe_git_state", { code: cause.code });
          return false;
        }
        throw cause;
      }
      pendingCommit = {
        status: "prepared",
        authorization,
        preEffectRejection: null,
      };
    }

    let agentError;
    const commitTurn = activeTurn("worker", "COMMIT");
    let commitTurnNeedsReconciliation =
      currentRun.activeTurn !== undefined && currentRun.activeTurn !== null;
    if (
      commitTurnNeedsReconciliation &&
      !isDeepStrictEqual(currentRun.activeTurn, commitTurn)
    ) {
      throw workflowError(
        "Persisted agent turn does not match commit verification.",
        "ERR_INVALID_PLAN_EXECUTION_STATE",
      );
    }
    async function finishCommitTurn() {
      if (!commitTurnNeedsReconciliation) {
        return;
      }
      currentRun = await runtime.finishAgentTurn(commitTurn);
      assertRun(currentRun);
      commitTurnNeedsReconciliation = false;
    }
    if (pendingCommit.status === "prepared") {
      const previousSession = [...currentRun.sessionLineage.children]
        .reverse()
        .find(
          (child) =>
            child.role === "worker" &&
            child.contextKey !== COMMIT_SESSION_CONTEXT_KEY,
        )?.sessionId;
      let baseRequest;
      try {
        baseRequest = await commit.consumeCommit(pendingCommit.authorization, {
          consumePendingCommit: async () => {
            commitAuthorizationPersistence = true;
            await transition(
              {
                ...state(),
                pendingCommit: {
                  status: "consumed",
                  authorization: pendingCommit.authorization,
                  preEffectRejection: null,
                },
              },
              {
                publicActivity: activity(
                  "runner",
                  "commit",
                  "started",
                  `Commit ${current.currentStep} authorization consumed.`,
                ),
              },
            );
            commitAuthorizationPersistence = false;
          },
        });
      } catch (cause) {
        if (cause?.code === "ERR_COMMIT_GATE_CHANGED") {
          await transition(
            {
              ...state(),
              workflowState: "WAITING_FOR_USER",
              pendingCommit: null,
            },
            {
              pause: { reason: "unsafe_git_state", code: cause.code },
              publicActivity: activity(
                "runner",
                "commit",
                "paused",
                "Plan execution paused: unsafe_git_state.",
              ),
            },
          );
          return false;
        }
        throw cause;
      }
      const roleConfiguration = currentRun.roles.worker;
      const executionPreferences = Object.fromEntries(
        ["profile", "model", "contextSize", "effort"].flatMap((field) =>
          typeof roleConfiguration[field] === "string" &&
          roleConfiguration[field] !== "current"
            ? [[field, roleConfiguration[field]]]
            : [],
        ),
      );
      const request = {
        ...baseRequest,
        onSessionCreated: (sessionId) =>
          recordSession(
            "worker",
            sessionId,
            undefined,
            COMMIT_SESSION_CONTEXT_KEY,
          ),
        prompt: rolePrompt(`${COMMIT_INSTRUCTIONS}

Authorized planned commit:
${step.subject}`),
        ...executionPreferences,
        ...(previousSession === undefined ||
        currentRun.inactivityRecovery != null
          ? {}
          : { session: { id: previousSession, mode: "continue" } }),
      };
      if (catalogResume) dispositionPausePersistence = true;
      currentRun = await runtime.startAgentTurn(commitTurn, {
        ...(catalogResume ? { catalogCheckpoint: availabilityCheckpoint } : {}),
      });
      if (catalogResume) dispositionPausePersistence = false;
      assertRun(currentRun);
      commitTurnNeedsReconciliation = true;
      try {
        await runtime.adapters.worker.run(request);
      } catch (cause) {
        agentError = cause;
      }
      const catalogProof =
        runtime.catalogRetry?.eligible(agentError) === true
          ? { effect: "none", commitExecutor: "not_started" }
          : null;
      const catalogMiss = isCatalogCommitRejection(agentError);
      const availability = runtime.availability?.preEffect(agentError);
      const authentication = runtime.authentication?.preEffect(agentError);
      const outputExhaustion = runtime.outputExhaustion?.preEffect(agentError);
      const diagnosticClass =
        availability == null &&
        authentication == null &&
        outputExhaustion == null
          ? adapterDiagnosticClass(agentError)
          : undefined;
      const preEffectRejection =
        agentError?.effectStarted === false &&
        (!catalogMiss || catalogProof !== null) &&
        (runtime.outputExhaustion?.eligible(agentError) !== true ||
          outputExhaustion != null)
          ? Object.freeze({
              code:
                outputExhaustion != null
                  ? "ERR_OUTPUT_EXHAUSTED"
                  : authentication === null || authentication === undefined
                    ? diagnosticCode(agentError, "ERR_COMMIT_ADAPTER_REJECTED")
                    : "ERR_AUTHENTICATION_REQUIRED",
              recoverable: agentError?.recoverable === true,
              ...(availability == null ? {} : { availability }),
              ...(authentication == null ? {} : { authentication }),
              ...(outputExhaustion == null ? {} : { outputExhaustion }),
              ...(catalogProof !== null
                ? { catalog: catalogProof }
                : diagnosticClass === undefined
                  ? {}
                  : { diagnosticClass }),
            })
          : null;
      pendingCommit = {
        status: "consumed",
        authorization: pendingCommit.authorization,
        preEffectRejection,
      };
      if (preEffectRejection !== null) {
        commitAuthorizationPersistence = true;
        await transition(
          { ...state(), pendingCommit },
          {
            publicActivity: activity(
              "runner",
              "commit",
              "pre-effect-rejection-recorded",
              `Commit ${current.currentStep} pre-effect rejection recorded.`,
            ),
          },
        );
        commitAuthorizationPersistence = false;
      }
    }

    let verified;
    try {
      verified = await commit.verifyCommit(pendingCommit.authorization);
    } catch (cause) {
      if (
        !["ERR_COMMIT_NOT_CREATED", "ERR_COMMIT_CONTRACT_VIOLATED"].includes(
          cause?.code,
        )
      ) {
        throw cause;
      }
      await finishCommitTurn();
      if (
        cause.code === "ERR_COMMIT_NOT_CREATED" &&
        cause.changes?.includes("index") !== true &&
        pendingCommit.preEffectRejection !== null &&
        (!isCatalogCommitRejection(pendingCommit.preEffectRejection) ||
          (pendingCommit.preEffectRejection.catalog !== undefined &&
            cause.changes?.length === 0))
      ) {
        if (
          pendingCommit.preEffectRejection.code === "ERR_PROVIDER_INACTIVE" &&
          currentRun.inactivityRecovery !== null &&
          !operatorStop
        ) {
          // Only the adapter's validated not-started proof reaches this branch.
          if (
            await runtime.inactivity.retry({
              repository: state().repositoryBaseline,
            })
          ) {
            await transition({ ...state(), pendingCommit: null });
            return true;
          }
        }
        if (
          pendingCommit.preEffectRejection.authentication !== undefined ||
          pendingCommit.preEffectRejection.outputExhaustion !== undefined
        ) {
          await pausePreEffectCommitRejection(pendingCommit.preEffectRejection);
          return false;
        }
        if (
          !operatorStop &&
          pendingCommit.preEffectRejection.availability !== undefined &&
          runtime.availability !== undefined
        ) {
          currentRun = await runtime.availability.schedule({
            proof: pendingCommit.preEffectRejection.availability,
            role: "worker",
            checkpoint: availabilityCheckpoint,
            repository: state().repositoryBaseline,
            pipelineState: { ...state(), pendingCommit: null },
          });
          return true;
        }
        await pausePreEffectCommitRejection(pendingCommit.preEffectRejection);
        return false;
      }
      const staged = cause.changes?.includes("index") === true;
      const contractViolation =
        cause?.code === "ERR_COMMIT_CONTRACT_VIOLATED" ||
        (staged && pendingCommit.preEffectRejection !== null);
      const exhausted =
        !contractViolation &&
        !staged &&
        runtime.outputExhaustion?.eligible(agentError) === true;
      await pause(
        exhausted
          ? "output_exhausted"
          : contractViolation
            ? "commit_contract_violated"
            : "commit_failed",
        {
          code: contractViolation
            ? "ERR_COMMIT_CONTRACT_VIOLATED"
            : exhausted
              ? "ERR_OUTPUT_EXHAUSTED"
              : diagnosticCode(cause, "ERR_COMMIT_FAILED"),
          ...(exhausted
            ? {
                resumeState: "COMMIT",
                role: "worker",
                checkpoint: availabilityCheckpoint,
              }
            : {}),
          ...(!exhausted && Array.isArray(cause?.changes)
            ? { changes: cause.changes }
            : {}),
          ...(exhausted || agentError === undefined
            ? {}
            : {
                adapterCode: diagnosticCode(
                  agentError,
                  "ERR_COMMIT_ADAPTER_FAILED",
                ),
              }),
        },
      );
      return false;
    }

    const nextRepositoryBaseline = await safety.snapshot({
      allowedPaths: current.repositoryBaseline.allowedPaths,
      projectPath: current.repositoryBaseline.projectPath,
    });
    if (
      nextRepositoryBaseline.head !== verified.head ||
      nextRepositoryBaseline.clean !== true
    ) {
      await finishCommitTurn();
      await pause("commit_contract_violated", {
        code: "ERR_COMMIT_CONTRACT_VIOLATED",
      });
      return false;
    }
    const checkpoint = verifiedCommitCheckpoint({
      current: state(),
      counters: counters(),
      hashes: currentRun.hashes,
      pause: currentRun.pause,
      verified,
      nextRepositoryBaseline,
      configurationChanged:
        agentError?.code === "ERR_PROJECT_CONFIGURATION_CHANGED",
    });
    assertRun({ ...currentRun, ...checkpoint.patch });
    // A publication failure may already have journaled progress. Never replace
    // that checkpoint with a failure assembled from this older local snapshot.
    commitCheckpointSettlement = true;
    currentRun = await runtime.settleVerifiedCommit(checkpoint.patch, {
      activity: checkpoint.activity,
      expectedPipelineState: currentRun.pipelineState,
      verifiedCommit: verified.head,
    });
    commitCheckpointSettlement = false;
    assertRun(currentRun);
    interruptedTurn = null;
    interruptedRepositoryReconciled = false;
    return !["WAITING_FOR_USER", "CANCELED"].includes(state().workflowState);
  }

  const replacements = createReplacementCoordinator({
    state,
    run: () => currentRun,
    transition,
    runtime,
    runRole,
    adoptRun: (next) => {
      currentRun = next;
      assertRun(currentRun);
    },
    discover: (role) =>
      boundedBootstrapRole(role, "bootstrap", { replacementDiscovery: true }),
    discoveryOutcome: async (role, result) => {
      switch (result.status) {
        case "CAPACITY_EXHAUSTED":
          return pauseForBootstrapCapacity(role, result);
        case "PRODUCT_DECISION_REQUIRED":
          return productDecision(result.decision, "IMPLEMENT", {
            preserveLineage: true,
          });
        case "PLAN_REVISION_REQUIRED":
          return pauseForPlanRevision(result);
        default:
          throw workflowError("Unexpected revision-discovery outcome.");
      }
    },
    ensureCapabilities: ensureCheckRequirements,
    fingerprintInfrastructure: validationInfrastructureFingerprint,
    ensureReconstructionCapacity: async (sourceContext) => {
      const evidence = await readCurrentInputs();
      if (evidence === null) return false;
      const prompt = completeRolePrompt(
        `${implementationPrompt(
          durableContext(planEvidence(evidence), resolvedContext()),
          { ...state(), implementationDirection: null },
        )}\n${sourceContext}${planPositionPrompt()}`,
      );
      // Match the existing provider-neutral prompt contract without expanding it.
      if (Buffer.byteLength(prompt) > 32 * 1024 * 1024)
        throw Object.assign(
          new Error("Replacement request exceeds capacity."),
          {
            code: "ERR_REPLACEMENT_CONTEXT_CAPACITY_EXHAUSTED",
          },
        );
      return true;
    },
    pause,
  });
  if (
    !operatorStop &&
    state().pendingClarificationAppend === null &&
    state().pendingCommit === null &&
    state().replacementExecution.separations.some(
      (entry) => entry.phase !== "ready",
    ) &&
    (await readCurrentInputs()) === null
  )
    return currentRun;
  if (
    state().pendingCommit === null &&
    state().pendingClarificationAppend === null &&
    !(await replacements.recoverSeparation({ stopping: operatorStop }))
  )
    return currentRun;

  // Read-only plan classification precedes preparation, but never consumed
  // commit verification or operator-stop reconciliation.
  if (!(await ensurePlanPosition())) return currentRun;

  // Reconfirmation requires new provider work. Check its saved capabilities
  // before changing journal-proven legacy recovery or active-turn evidence.
  const interruptedResumeState =
    currentRun.pause?.resumeState ?? state().workflowState;
  if (
    !operatorStop &&
    interruptedWritableLoss === undefined &&
    state().pendingCommit?.status !== "consumed" &&
    !(custom && interruptedResumeState === "ACCEPT") &&
    (canRecoverLegacyConfirmation(currentRun) ||
      (interruptedTurn !== null &&
        !["DONE", "FAILED", "CANCELED"].includes(state().workflowState) &&
        (state().workflowState !== "WAITING_FOR_USER" ||
          currentRun.pause?.resumeState !== undefined))) &&
    !(await ensureTrustedCapabilities(
      canRecoverLegacyConfirmation(currentRun)
        ? "CONFIRM"
        : interruptedResumeState,
    ))
  )
    return currentRun;

  try {
    if (!operatorStop && interruptedWritableLoss !== undefined) {
      await recoverInterruptedTurn();
      return currentRun;
    }
    if (state().pendingClarificationAppend !== null) {
      if (NON_RESUMABLE_APPEND_PAUSES.has(currentRun.pause?.reason))
        return currentRun;
      if (operatorStop) {
        await safety.reconcileInterrupted(state().repositoryBaseline, {
          allowWorkspaceChanges: false,
          allowIndexChanges: false,
        });
        await inspectAppendCheckpoint();
        return currentRun;
      }
      if (!(await appendClarification())) return currentRun;
    }
    if (resumeAction === null && canRecoverLegacyConfirmation(currentRun)) {
      const recoveryRevision = currentRun.revision;
      const current = state();
      const checked = await safety.preflight({
        projectPath: currentRun.projectPath,
        allowedPaths: current.repositoryBaseline.allowedPaths,
        requiredIgnoredPaths: current.repositoryBaseline.allowedPaths,
        requireClean: false,
        requireIdentity: true,
      });
      if (checked.snapshot.projectPath !== currentRun.projectPath) {
        return pause("unsafe_git_state", { code: "ERR_RUN_PATH_CHANGED" });
      }
      if (
        (await readCurrentInputs()) === null ||
        !(await verifyPersistedRepository())
      )
        return currentRun;
      if ((await contentFingerprint()) !== current.finalizedFingerprint) {
        return pause("unsafe_git_state", {
          code: "ERR_REVIEW_CONTENT_FINGERPRINT_CHANGED",
        });
      }
      if (
        (await validationInfrastructureFingerprint(
          current.finalizationResult.validationInfrastructure,
        )) !== current.finalizationResult.validationInfrastructureFingerprint
      ) {
        return pause("unsafe_git_state", {
          code: "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
        });
      }
      legacyRecoveryPersistence = true;
      await transition(
        { ...current, workflowState: "CONFIRM" },
        {
          pause: null,
          expectedRevision: recoveryRevision,
          nextActiveTurn: activeTurn(
            executionPolicy(current.settings).terminalConfirmer,
            "CONFIRM",
          ),
          publicActivity: activity(
            "runner",
            "confirmation",
            "recovered",
            "Journal-proven legacy terminal confirmation recovered after safety revalidation.",
          ),
        },
      );
      legacyRecoveryPersistence = false;
      interruptedTurn = currentRun.activeTurn;
    }
    if (state().settings === null) {
      // Adopted settings never grant size eligibility the saved run lacked.
      const automaticCommitSplitting =
        state().commitSizeAssessment.eligible &&
        settings.automaticCommitSplitting;
      await transition(
        {
          ...state(),
          settings: { ...settings, automaticCommitSplitting },
          commitSizeAssessment: {
            ...state().commitSizeAssessment,
            eligible: automaticCommitSplitting,
          },
        },
        { pause: null },
      );
    }
    if (!operatorStop && !(await prepareFinalizationGuidance())) {
      return currentRun;
    }
    if (operatorStop) {
      if (
        interruptedTurn === null &&
        currentRun.pause?.reason === "unsafe_git_state" &&
        currentRun.pause.code === CATALOG_WORKSPACE_CHANGED
      )
        return currentRun;
      const pendingCommit = state().pendingCommit;
      if (pendingCommit?.status === "consumed") {
        const rejection = operatorStopPreEffectRejection?.rejection;
        if (
          rejection != null &&
          operatorStopPreEffectRejection?.authorizationId ===
            pendingCommit.authorization.id &&
          !isCatalogCommitRejection(rejection) &&
          pendingCommit.preEffectRejection === null
        ) {
          await transition({
            ...state(),
            pendingCommit: {
              ...pendingCommit,
              preEffectRejection: rejection,
            },
          });
        }
        await runCommitTurn();
        return currentRun;
      }
      if (interruptedWritableLoss !== undefined) {
        if ((await readCurrentInputs()) !== null)
          await settleWritableTurnLoss(interruptedWritableLoss);
        return currentRun;
      }
      if (state().writableResult !== null) {
        if (interruptedTurn !== null) {
          if ((await readCurrentInputs()) === null) return currentRun;
          const checkpoint = state().writableResult;
          const original = ["prepared", "invoking"].includes(checkpoint.stage);
          const inspected = await safety.reconcileInterrupted(
            state().repositoryBaseline,
            {
              allowWorkspaceChanges:
                original &&
                !checkpoint.budgetExhausted &&
                !interruptedWritableNoEffect,
              allowIndexChanges: false,
            },
          );
          if (original) await reconcileWritableResult(inspected);
          if (!original && (await stopCatalogRestatement())) return currentRun;
          const recovery = currentRun.inactivityRecovery;
          if (
            recovery?.expiryRevision <
              currentRun.stopRequest?.acceptedRevision &&
            hasInterruptedRestatementExpiry(checkpoint, inspected)
          ) {
            await publishRestatementInactivity(recovery.attempt === 1, {
              stopping: true,
            });
          } else {
            writableCheckpointPersistence = true;
            currentRun = await runtime.finishAgentTurn(interruptedTurn);
            writableCheckpointPersistence = false;
          }
          interruptedTurn = null;
        } else {
          if (
            (await readCurrentInputs({
              allowProductDecisionAppend:
                state().writableResult.productDecision !== null,
            })) === null
          )
            return currentRun;
          await safety.reconcileInterrupted(state().repositoryBaseline, {
            allowWorkspaceChanges: false,
            allowIndexChanges: false,
          });
        }
        return currentRun;
      }
      if (state().repositoryBaseline !== null) {
        const current = state();
        const writable =
          interruptedTurn !== null &&
          interruptedTurnIsWritable(interruptedTurn);
        const inspected = await safety.reconcileInterrupted(
          current.repositoryBaseline,
          {
            allowWorkspaceChanges: writable && !interruptedWritableNoEffect,
            allowIndexChanges: false,
          },
        );
        if (
          current.pendingEdit === null &&
          (await readCurrentInputs()) === null
        )
          return currentRun;
        const { next, charge, changed } = reconciledWritableWork(
          current,
          inspected,
          {
            reservation: null,
            phase: interruptedTurn?.phase,
            retainFailedChecks: false,
          },
        );
        if (changed) {
          const samePhase =
            current.workflowState === "IMPLEMENT" ||
            current.workflowState === "CHECK_AND_FIX";
          await transition(
            {
              ...next,
              workflowState: samePhase
                ? current.workflowState
                : candidateCheckpoint(current.settings),
            },
            {
              nextCounters: {
                ...counters(),
                fixRounds: counters().fixRounds + Number(charge),
              },
            },
          );
          if (!samePhase) {
            currentRun = await runtime.finishAgentTurn(interruptedTurn);
            interruptedTurn = null;
          }
        }
      }
      return currentRun;
    }
    if (
      state().writableResult?.productDecision != null &&
      state().workflowState === state().writableResult.phase &&
      !(await settleWritableProductDecision())
    )
      return currentRun;
    if (
      currentRun.pause?.reason === "commit_failed" &&
      state().pendingCommit === null &&
      (isNonRetryableCommitModelRejection(currentRun.pause) ||
        isNonRetryableCommitLaunchRejection(currentRun.pause))
    )
      return currentRun;
    if (state().writableResult === null) {
      await prepareScopedDiscovery();
      await prepareCapabilityDiscovery();
    }
    if (!(await recoverInterruptedTurn())) {
      return currentRun;
    }
    const resumeActionSuperseded = await prepareValidationMigrationResume();
    const candidateResumeActionSuperseded = resumeActionSuperseded
      ? false
      : await prepareCandidateMigrationResume();
    if (
      !resumeActionSuperseded &&
      !candidateResumeActionSuperseded &&
      !(await applyResumeAction())
    ) {
      return currentRun;
    }
    if (state().workflowState === "WAITING_FOR_USER") {
      if (state().pendingEdit !== null) {
        if (!(await resumeEdit())) {
          return currentRun;
        }
      } else if (
        currentRun.pause.reason === "commit_failed" &&
        (state().pendingCommit?.status === "consumed" ||
          (state().pendingCommit === null &&
            !isNonRetryableCommitRejection(currentRun.pause) &&
            currentRun.pause.resumeState === "COMMIT"))
      ) {
        await transition(
          { ...state(), workflowState: "COMMIT" },
          { pause: null },
        );
      } else if (
        RETRYABLE_PAUSE_REASONS.has(currentRun.pause.reason) &&
        (!state().preflightComplete ||
          ([
            "arbitration_output_invalid",
            "authentication_required",
            "output_exhausted",
            "backend_unavailable",
            "bootstrap_disagreement",
            "confirmation_output_invalid",
            "environment_blocked",
            "finalization_cannot_pass",
            "finalization_transition_invalid",
            "lazy_output_invalid",
            "review_output_invalid",
            "effective_plan_output_invalid",
          ].includes(currentRun.pause.reason) &&
            [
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
            ].includes(currentRun.pause.resumeState)))
      ) {
        dispositionPausePersistence =
          currentRun.pause.reason === "arbitration_output_invalid" ||
          currentRun.modelCatalogResume != null ||
          (currentRun.pause.code !== undefined &&
            currentRun.pause.code === runtime.catalogRetry?.code);
        const pending = state().writableResult;
        const retryRestatement =
          pending?.stage === "correcting" &&
          pending.phase === currentRun.pause.resumeState &&
          (currentRun.pause.reason === "authentication_required" ||
            (currentRun.pause.reason === "output_exhausted" &&
              currentRun.pause.checkpoint ===
                `writable-result:read-only:commit:${pending.step}`));
        if (
          retryRestatement &&
          pending.restatementValidationFingerprint !== undefined &&
          !(await verifyRestatementValidationScope())
        )
          return currentRun;
        await transition(
          {
            ...state(),
            workflowState: state().preflightComplete
              ? currentRun.pause.resumeState
              : "CLARIFY",
            ...(retryRestatement
              ? {
                  writableResult: {
                    ...pending,
                    stage: "retry-ready",
                  },
                }
              : {}),
          },
          { pause: null },
        );
        dispositionPausePersistence = false;
      } else {
        return currentRun;
      }
    }
    if (["DONE", "FAILED"].includes(state().workflowState)) {
      return currentRun;
    }
    const commitVerificationPending =
      state().workflowState === "COMMIT" &&
      state().pendingCommit?.status === "consumed";
    if (
      state().preflightComplete &&
      !interruptedRepositoryReconciled &&
      !["WAITING_FOR_USER", "FAILED", "DONE"].includes(state().workflowState) &&
      !commitVerificationPending &&
      ((await readCurrentInputs()) === null ||
        !(await verifyPersistedRepository()))
    ) {
      return currentRun;
    }

    while (true) {
      if (
        state().writableResult !== null &&
        !["WAITING_FOR_USER", "FAILED", "CANCELED"].includes(
          state().workflowState,
        )
      ) {
        const pending = state().writableResult;
        const advance =
          ["prepared", "repair-authorized"].includes(pending.stage) &&
          currentRun.activeTurn === null
            ? pending.phase === "IMPLEMENT"
              ? runImplementationTurn
              : runResolutionTurn
            : restateWritableResult;
        if (!(await advance())) return currentRun;
        continue;
      }
      if (await prepareScopedDiscovery()) continue;
      if (await prepareCapabilityDiscovery()) {
        if (!(await recoverInterruptedTurn())) return currentRun;
        continue;
      }
      const current = state();
      if (!(await prepareFinalizationGuidance())) return currentRun;
      if (
        !["DONE", "FAILED", "WAITING_FOR_USER", "CANCELED"].includes(
          current.workflowState,
        ) &&
        !(custom && current.workflowState === "ACCEPT") &&
        !(
          current.workflowState === "COMMIT" &&
          current.pendingCommit?.status === "consumed"
        ) &&
        !(await ensureTrustedCapabilities())
      )
        return currentRun;

      if (
        current.validationMigrationPending &&
        !current.compatibilityCheckRequired &&
        !(
          current.workflowState === "COMMIT" &&
          current.pendingCommit?.status === "consumed"
        )
      ) {
        if (!(await runValidationMigration())) {
          return currentRun;
        }
        continue;
      }

      if (current.compatibilityCheckRequired) {
        const result = await runBootstrapContract({
          role: "worker",
          schema: PLAN_COMPATIBILITY_SCHEMA,
          checkpoint: "compatibility",
          buildPrompt: (evidence) =>
            `${PLAN_COMPATIBILITY_INSTRUCTIONS}\n\n${evidence}`,
          normalize: normalizeCompatibilityResult,
        });
        if (result === null) return currentRun;
        if (result.status === "PLAN_REVISION_REQUIRED") {
          return pauseForPlanRevision(result);
        }
        const frozen = await runtime.clarifications.freezeTranscript({
          artifactRoot: state().clarificationRoot,
          transcriptPath: state().clarificationPath,
          expectedHash: currentRun.hashes.executionClarifications,
        });
        await transition(
          {
            ...state(),
            clarificationFrozen: true,
            compatibilityCheckRequired: false,
            ...(custom && state().customResults !== null
              ? {
                  customResults: {
                    ...state().customResults,
                    clarificationFingerprint: validationEvidenceFingerprint(
                      frozen.hash,
                    ),
                  },
                }
              : {}),
          },
          {
            nextHashes: {
              ...currentRun.hashes,
              executionClarifications: frozen.hash,
            },
            publicActivity: activity(
              "worker",
              "clarification",
              "compatible",
              "Product decision remains compatible with the plan.",
            ),
          },
        );
        continue;
      }

      if (current.workflowState === "CLARIFY") {
        if (!current.preflightComplete && !(await initializeInputs())) {
          return currentRun;
        }
        if (
          state().proactiveClarification &&
          !state().proactiveClarificationComplete
        ) {
          if (
            !(await requestEdit(
              "proactive-clarification",
              "CLARIFY",
              "proactive_clarification",
            ))
          ) {
            return currentRun;
          }
        }
        const result = await runBootstrapContract({
          role: "worker",
          schema: CLARIFICATION_SCHEMA,
          checkpoint: "clarification",
          buildPrompt: (evidence) =>
            `${CLARIFICATION_INSTRUCTIONS}\n\n${PRODUCT_DECISION_INSTRUCTIONS}\n\n${evidence}`,
          normalize: normalizeClarificationResult,
        });
        if (result === null) return currentRun;
        if (result.status === "PLAN_REVISION_REQUIRED") {
          return pauseForPlanRevision(result);
        }
        if (result.status === "PRODUCT_DECISION_REQUIRED") {
          if (!(await productDecision(result.decision, "CLARIFY"))) {
            return currentRun;
          }
          continue;
        }
        if (result.status === "READY") {
          const frozen = await runtime.clarifications.freezeTranscript({
            artifactRoot: state().clarificationRoot,
            transcriptPath: state().clarificationPath,
            expectedHash: currentRun.hashes.executionClarifications,
          });
          await transition(
            {
              ...state(),
              workflowState: "BOOTSTRAP",
              clarificationFrozen: true,
            },
            {
              nextHashes: {
                ...currentRun.hashes,
                executionClarifications: frozen.hash,
              },
              publicActivity: activity(
                "worker",
                "clarification",
                "ready",
                "Execution clarification completed.",
              ),
            },
          );
          continue;
        }
        if (counters().clarificationRounds >= MAX_CLARIFICATION_ROUNDS) {
          return pause("clarification_limit_reached", {
            questions: result.questions,
          });
        }
        if (
          !(await appendClarification({
            kind: "questions",
            questions: result.questions,
            decision: null,
            suspendedState: "CLARIFY",
          }))
        )
          return currentRun;
        continue;
      }

      if (current.workflowState === "BOOTSTRAP") {
        if (current.workerSummary === null) {
          if (!(await bootstrapRole("worker"))) {
            return currentRun;
          }
          continue;
        }
        if (!executionPolicy(current.settings).independentBootstrap) {
          if (!(await completeLazyBootstrap())) {
            return currentRun;
          }
          continue;
        }
        if (current.reviewerSummary === null) {
          if (!(await bootstrapRole("reviewer"))) {
            return currentRun;
          }
          continue;
        }
        if (current.bootstrapDisagreement !== null) {
          if (
            !(await (executionPolicy(current.settings).bootstrapArbitration
              ? arbitrateBootstrap()
              : reconcileBootstrap()))
          ) {
            return currentRun;
          }
          continue;
        }
        if (!(await reconcileBootstrap())) {
          return currentRun;
        }
        continue;
      }

      if (
        custom &&
        !["DONE", "FAILED", "WAITING_FOR_USER", "CANCELED"].includes(
          current.workflowState,
        )
      ) {
        customCheckpointSettlement = true;
        await prepareCustomOutputs();
        if (current.workflowState === "ACCEPT") {
          await acceptCustomStep();
          customCheckpointSettlement = false;
          continue;
        }
        customCheckpointSettlement = false;
      }
      replacementCheckpoint = true;
      const refinement = await replacements.advance();
      replacementCheckpoint = false;
      if (refinement === "stop") return currentRun;
      if (refinement === "again") continue;

      if (current.workflowState === "IMPLEMENT") {
        if (!(await runImplementationTurn())) {
          return currentRun;
        }
        continue;
      }

      if (current.workflowState === "FINALIZE") {
        if (!(await runFinalizationTurn())) {
          return currentRun;
        }
        continue;
      }

      if (current.workflowState === "CONFIRM") {
        const confirmed =
          executionPolicy(current.settings).terminalConfirmer === "worker"
            ? await runLazyConfirmationTurn()
            : await runIndependentConfirmationTurn();
        if (!confirmed) {
          return currentRun;
        }
        continue;
      }

      if (current.workflowState === "CHECK_AND_FIX") {
        if (!(await runCheckAndFixTurn())) {
          return currentRun;
        }
        continue;
      }

      if (current.workflowState === "CLEAN_CONFIRM") {
        if (!(await runCleanConfirmTurn())) {
          return currentRun;
        }
        continue;
      }

      if (current.workflowState === "REVIEW") {
        if (!(await runReviewTurn())) {
          return currentRun;
        }
        continue;
      }

      if (current.workflowState === "RESOLVE_FINDINGS") {
        if (!(await runResolutionTurn())) {
          return currentRun;
        }
        continue;
      }

      if (current.workflowState === "COMMIT") {
        if (!(await runCommitTurn())) {
          return currentRun;
        }
        continue;
      }

      if (
        ["WAITING_FOR_USER", "DONE", "FAILED"].includes(current.workflowState)
      ) {
        return currentRun;
      }

      throw workflowError(
        `Unsupported workflow state: ${current.workflowState}.`,
      );
    }
  } catch (cause) {
    if (workReportPublicationFailure !== null)
      throw workReportPublicationFailure.cause;
    if (
      dispositionPausePersistence ||
      inventoryChangePersistence ||
      writableLossSettlementPending ||
      [
        "ERR_AVAILABILITY_RECOVERY",
        "ERR_INACTIVITY_RECOVERY",
        "ERR_PLAN_PROGRESS_PUBLICATION",
      ].includes(cause?.code)
    )
      throw cause;
    if (isOwnershipFailure(cause) && state().workflowState !== "COMMIT") {
      if (
        cause.executionResourceRetained === true &&
        cause.failure?.retry === "terminal" &&
        ![
          "ERR_EXECUTION_PROCESS_ACTIVE",
          "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
        ].includes(cause.code)
      )
        return fail(cause);
      throw cause;
    }
    if (
      custom &&
      ["ERR_CUSTOM_RESULT_DRIFT", "ERR_WORKSPACE_DRIFT"].includes(cause?.code)
    ) {
      return pauseForCustomWorkspaceDrift(cause);
    }
    if (custom && cause?.code === "ERR_CUSTOM_BASELINE_CAPACITY") {
      return pause("plan_revision_required", {
        code: cause.code,
        explanation:
          "The legacy full custom baseline exceeds the 10,000-entry state capacity. Preserve the work and start a fresh custom run for the remaining steps.",
        evidence: [
          "The workspace no longer fits this run's legacy baseline representation.",
        ],
      });
    }
    if (
      state().pendingClarificationAppend !== null &&
      ["ERR_CLARIFICATION_READ", "ERR_CLARIFICATION_WRITE"].includes(
        cause?.code,
      )
    ) {
      // An append remains recoverable even inside a replacement checkpoint.
      // Never replace a proven non-resumable blocker with a transient diagnosis.
      if (NON_RESUMABLE_APPEND_PAUSES.has(currentRun.pause?.reason))
        return currentRun;
      return pause("clarification_append_interrupted", { code: cause.code });
    }
    if (customCheckpointSettlement) {
      try {
        await snapshotRace?.appendSettlement(currentRun, cause);
      } catch {
        // Diagnostics cannot replace the original failure or settle the intent.
      }
      throw cause;
    }
    // Failed publications retain recovery authority; a verified read-only
    // violation still requires the ordinary contamination stop.
    if (
      ((writableCheckpointPersistence || writableDecisionSettlement) &&
        cause?.code !== "ERR_READ_ONLY_REPOSITORY_CHANGED") ||
      (replacementCheckpoint &&
        cause?.code !== "ERR_READ_ONLY_REPOSITORY_CHANGED") ||
      commitCheckpointSettlement ||
      commitAuthorizationPersistence ||
      legacyRecoveryPersistence ||
      cause?.code === "ERR_RUN_REVISION_CHANGED"
    )
      throw cause;
    if (
      [
        "ERR_PROJECT_CONFIGURATION_CHANGED",
        "ERR_PROVIDER_POLICY_CHANGED",
      ].includes(cause?.code)
    ) {
      throw cause;
    }
    if (
      canRecoverLegacyConfirmation(currentRun) &&
      (GIT_PREFLIGHT_CODES.has(cause?.code) ||
        [
          "ERR_REPOSITORY_ARTIFACT_NOT_IGNORED",
          "ERR_UNSAFE_REPOSITORY_PATH",
          "ERR_UNSUPPORTED_GIT_PATH",
        ].includes(cause?.code))
    ) {
      return pause("unsafe_git_state", { code: cause.code });
    }
    if (
      operatorStop &&
      cause?.code === "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED"
    ) {
      return pause(interruptedControlChange(cause), { code: cause.code });
    }
    if (
      !state().preflightComplete &&
      cause?.code === "ERR_REPOSITORY_ARTIFACT_NOT_IGNORED"
    )
      return pause("local_artifacts_not_ignored", {
        path: join(
          state().clarificationRoot ?? currentRun.projectPath,
          state().artifactRoot,
          "agent-runner",
          currentRun.runId,
          "clarifications.md",
        ),
      });
    const preflightComplete = state().preflightComplete;
    const causePath = cause?.path ?? cause?.cause?.path;
    const filesystemDrift =
      INPUT_DRIFT_ERROR_CODES.has(cause?.code) ||
      INPUT_DRIFT_ERROR_CODES.has(cause?.cause?.code);
    const inputPaths = [
      join(currentRun.taskPath, "task.md"),
      join(currentRun.taskPath, "plan.md"),
      join(currentRun.taskPath, "clarifications.md"),
      join(currentRun.taskPath, "context.md"),
    ];
    if (
      state().workflowState === "COMMIT" &&
      state().pendingCommit?.status === "consumed"
    ) {
      return pause("commit_failed", {
        code: diagnosticCode(cause, "ERR_COMMIT_VERIFICATION_FAILED"),
        // Interrupted observation cannot erase the already recorded staging
        // effect of this same consumed authorization. This grants no retry.
        ...(run.pause?.reason === "commit_failed" &&
        run.pause.changes?.includes("index") &&
        run.pipelineState.pendingCommit?.authorization.id ===
          state().pendingCommit.authorization.id
          ? { changes: ["index"] }
          : {}),
      });
    }
    if (cause?.code === "ERR_READ_ONLY_REPOSITORY_CHANGED") {
      if (interruptedWritableNoEffect && interruptedTurn === run.activeTurn)
        return pause(
          "unsafe_git_state",
          { code: CATALOG_WORKSPACE_CHANGED },
          {},
          { nextActiveTurn: null },
        );
      const snapshotChanges = readOnlySnapshotChanges(safety, cause);
      return invalidateInputs("read_only_agent_mutated_repository", {
        code: cause.code,
        phase: "repository",
        message: `Repository changed during a read-only plan-execution turn. ${snapshotChangeEvidence(snapshotChanges)}`,
        snapshotChanges,
      });
    }
    if (
      cause?.code === "ERR_PLAN_EXECUTION_BACKEND_UNAVAILABLE" ||
      cause?.recoverable === true
    ) {
      const current = state();
      const restoreLazySourceFork =
        failedSourceForkLaunchRecovery &&
        current.settings.mode === "lazy" &&
        currentRun.sessionLineage.source !== null &&
        current.lazySourceForkConsumed &&
        currentRun.sessionLineage.children.length === 0;
      return pause(
        "backend_unavailable",
        {
          code: diagnosticCode(cause, "ERR_BACKEND_UNAVAILABLE"),
          resumeState: current.workflowState,
          ...(cause.launchRecovery === undefined
            ? {}
            : { launchRecovery: cause.launchRecovery }),
        },
        restoreLazySourceFork ? { lazySourceForkConsumed: false } : {},
      );
    }
    if (isLabeledClarificationCheck(cause)) return fail(cause);
    if (
      preflightComplete &&
      ([
        "ERR_CLARIFICATIONS_CHANGED",
        "ERR_CLARIFICATION_NOT_FOUND",
        "ERR_INVALID_CLARIFICATION",
        "ERR_UNSAFE_CLARIFICATION_PATH",
      ].includes(cause?.code) ||
        (filesystemDrift && causePath === state().clarificationPath))
    ) {
      return invalidateInputs("clarifications_changed");
    }
    if (
      preflightComplete &&
      filesystemDrift &&
      inputPaths.includes(causePath)
    ) {
      return invalidateInputs("task_input_changed");
    }
    if (
      clarificationAppendInProgress ||
      state().pendingClarificationAppend !== null
    )
      throw cause;
    return fail(cause);
  }
}

function isOwnershipFailure(cause) {
  return (
    cause?.executionResourceRetained === true ||
    [
      "ERR_EXECUTION_PROCESS_ACTIVE",
      "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
      "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
      "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
    ].includes(cause?.code)
  );
}
