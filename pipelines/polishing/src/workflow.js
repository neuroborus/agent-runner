import { realpath } from "node:fs/promises";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";

import {
  capabilityPauseDetails,
  inspectionRequirements,
} from "./capability-requirements.js";
import {
  clearedCandidateAndConfirmationGate,
  clearedCandidateAndTerminalGate,
  clearedGateAfterResolvedFindings,
  clearedTerminalGate,
  finalizationGatePassed,
  handoffGatePassed,
} from "./gate-evidence.js";
import {
  candidateCheckpoint,
  combinedReview,
  primaryFindings,
  findingResolutionCheckpoint,
  polishingPolicy,
  selectRoleSession,
} from "./mode-policy.js";
import {
  hasLegacyResolutionBackoff,
  hasRecordedConfigurationRefusal,
  legacyResolutionExpiryStart,
  legacyStagnationStart,
} from "./resolution-recovery.js";
import {
  eligibleReviewTransport,
  invalidatedReviewTransport,
  isReviewTransportPause,
  isTrustedPreflightRefusal,
  REVIEW_TRANSPORT_CHECKPOINT,
  REVIEW_TRANSPORT_PAUSE,
  validReviewTransportScope,
} from "./review-transport.js";

import {
  AGENT_GUIDANCE_SCOPE_INSTRUCTIONS,
  BOOTSTRAP_ARBITRATION_INSTRUCTIONS,
  BOOTSTRAP_CORRECTION_INSTRUCTIONS,
  BOOTSTRAP_INSTRUCTIONS,
  BOOTSTRAP_RECONCILIATION_INSTRUCTIONS,
  CANDIDATE_CLEAN_CONFIRM_INSTRUCTIONS,
  CANDIDATE_REVIEW_INSTRUCTIONS,
  CHECK_AND_FIX_INSTRUCTIONS,
  CLARIFICATION_INSTRUCTIONS,
  CLEAN_CONFIRM_INSTRUCTIONS,
  CONFIRMATION_CORRECTION_INSTRUCTIONS,
  DISPUTE_RECONSIDERATION_INSTRUCTIONS,
  FINALIZATION_CORRECTION_INSTRUCTIONS,
  FINALIZATION_INSTRUCTIONS,
  FINALIZATION_RECOVERY_INSTRUCTIONS,
  FINALIZATION_RECOVERY_REFERENCE_INSTRUCTIONS,
  finalizationBootstrapInstructions,
  finalizationCorrectionGuidanceInstructions,
  finalizationGuidanceInstructions,
  FINDING_ARBITRATION_INSTRUCTIONS,
  FINDING_RESOLUTION_INSTRUCTIONS,
  LAZY_CHECKPOINT_CORRECTION_INSTRUCTIONS,
  NO_DELEGATION_INSTRUCTIONS,
  POLISH_INSTRUCTIONS,
  POLISH_RESTATEMENT_INSTRUCTIONS,
  PRODUCT_DECISION_INSTRUCTIONS,
  RESOLUTION_CORRECTION_INSTRUCTIONS,
  REVIEW_INSTRUCTIONS,
  REVIEW_CORRECTION_INSTRUCTIONS,
  STAGNATION_INSTRUCTIONS,
} from "./prompts.js";
import {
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
  POLISH_SCHEMA,
  REVIEW_SCHEMA,
  STAGNATION_SCHEMA,
} from "./schemas.js";
import {
  activeTurn,
  appendCheckpointFingerprint,
  applyStagnationDirection,
  activity,
  assertPolishRestatementTransition,
  assertRun,
  assertRuntime,
  assertSettings,
  beginResolutionRestatement,
  candidateCheckCheckpoint,
  candidateCleanCheckpoint,
  candidateReviewCheckpoint,
  CATALOG_RESOLUTION_DIAGNOSTIC,
  CLARIFICATION_CHECKS,
  classifyResolutionResult,
  completedPolishState,
  createFinalizationGuidanceDecision,
  createPolishingState,
  finalizationFeedbackFindings,
  finalizationDiagnostic,
  COMPLETION_PROOF_UNAVAILABLE,
  HANDOFF_EFFECT_UNCERTAIN,
  HANDOFF_WHITESPACE_CODES,
  effectivePolishingCheckpoint,
  findingFingerprint,
  MAX_SEMANTIC_FINALIZATION_RETRIES,
  CONVENTIONAL_FINALIZATION_SKILL_PATHS,
  diagnosticCode,
  disputeHistoryCapacity,
  disputeHistoryFits,
  INTERRUPTED_RESOLUTION_DIAGNOSTIC,
  INTERRUPTED_STAGNATION_DIAGNOSTIC,
  INVALID_POLISHING_INPUT_CODE,
  isOutputDiagnostic,
  isPolishRestatementOffer,
  isRecord,
  LAZY_OUTPUT_RETRY_EXPLANATION,
  LEGACY_ARBITRATION_CHECKPOINT,
  legacyStagnationRecoveryBoundary,
  matchesResolutionRestatementCatalogAttempt,
  matchesStagnationBackoff,
  matchesStagnationCatalogAttempt,
  lostStagnationAttempt,
  MAX_DIAGNOSTIC_ITEMS,
  MAX_CLARIFICATION_ROUNDS,
  MAX_VALIDATION_ITEMS,
  normalizeAdapterCapabilities,
  normalizeBootstrapArbitration,
  normalizeBootstrapResult,
  normalizeCandidateReviewResult,
  normalizeCheckAndFixResult,
  normalizeClarificationResult,
  normalizeCleanConfirmationResult,
  normalizeFinalizationResult,
  normalizeFindingArbitration,
  normalizeInputSnapshot,
  POLISHING_TASK_INPUTS,
  normalizePipelineState,
  normalizePolishResult,
  normalizeReconciliationResult,
  normalizeReconsiderationResult,
  normalizeResolutionResult,
  normalizeResumeAction,
  normalizeReviewResult,
  normalizeStagnationResult,
  normalizedCounters,
  originalResolutionCheckpoint,
  PolishingWorkflowError,
  POLISH_OUTPUT_CONTEXT,
  POLISH_RESTATEMENT_CHECKPOINT,
  polishDiagnostic,
  polishRestatementBindingFingerprint,
  polishRestatementEligible,
  polishRestatementFailure,
  polishRestatementScopeEligible,
  productDecisionInputRequest,
  RESOLUTION_CANDIDATE_REPOSITORY_FIELDS,
  RESOLUTION_CORRECTION_CHECKPOINT,
  RESOLUTION_OUTPUT_RETRY_EXPLANATION,
  resolutionBlockers,
  runnerHygieneIssue,
  resolutionCorrectionDiagnostic,
  resolutionNonDisputableIds,
  resolutionFactsFingerprint,
  resolutionFixBudgetExhausted,
  retainsRestatementStop,
  selectResolutionRoute,
  STAGNATION_CHECKPOINT,
  STAGNATION_OUTPUT_CONTEXT,
  STAGNATION_PAUSE_DETAILS,
  stagnationAppendPayload,
  stagnationDiagnostic,
  stagnationInactivityRetry,
  startStagnationAttempt,
  unfinishedResolutionReport,
  sha256,
  snapshotChangeEvidence,
  snapshotChangeLabels,
  workflowError,
  WORKFLOW_STATES,
  retainWorkReport,
} from "./workflow-contract.js";

export {
  createPolishingState,
  MAX_CLARIFICATION_ROUNDS,
  PolishingWorkflowError,
  WORKFLOW_STATES,
};

const NON_RESUMABLE_APPEND_PAUSES = new Set([
  "task_input_changed",
  "clarifications_changed",
  "read_only_agent_mutated_repository",
  "unsafe_git_state",
  "project_configuration_changed",
  "finalization_skill_invalid",
  "finalization_skill_missing",
  "unexpected_git_ref_change",
  "unexpected_git_index_change",
  "unexpected_remote_configuration_change",
  "unexpected_git_identity_change",
]);

const INPUT_DRIFT_CODES = new Set([
  "ENOENT",
  "EISDIR",
  "ENOTDIR",
  "ERR_INVALID_POLISHING_INPUT",
]);
const SAFE_PREFLIGHT_PAUSE_CODES = new Set([
  "ERR_GIT_UNAVAILABLE",
  "ERR_NOT_GIT_REPOSITORY",
  "ERR_UNSAFE_GIT_STATE",
  "ERR_UNSAFE_REPOSITORY_PATH",
  "ERR_UNSUPPORTED_GIT_CONFIGURATION",
  "ERR_UNSUPPORTED_GIT_PATH",
  "ERR_GIT_SNAPSHOT_RACE",
]);
const INVALID_BOOTSTRAP_PATH_CODES = new Set([
  "ERR_FINALIZATION_FILE_INVALID",
  "ERR_UNSAFE_REPOSITORY_PATH",
  "ERR_UNSUPPORTED_GIT_PATH",
]);
const RETRYABLE_CHECKPOINT_PAUSES = new Set([
  "authentication_required",
  "output_exhausted",
  "backend_unavailable",
  "bootstrap_disagreement",
  "environment_blocked",
  "finalization_cannot_pass",
  "confirmation_output_invalid",
  "lazy_output_invalid",
  "review_output_invalid",
]);
const STRUCTURED_OUTPUT_FAILURE_CLASS = "structured-output";
const CATALOG_WORKSPACE_CHANGED = "ERR_MODEL_CATALOG_WORKSPACE_CHANGED";
const ADAPTER_DIAGNOSTIC_CLASS_PATTERN = /^[a-z][a-z0-9_]{0,63}$/u;

function unsettledRestatement(pipelineState) {
  return ["offered", "consumed"].includes(
    pipelineState.polishReportRestatement?.stage,
  );
}

function rolePrompt(prompt) {
  return `${prompt}\n\n${NO_DELEGATION_INSTRUCTIONS}`;
}

function completeRolePrompt(prompt) {
  return rolePrompt(`${prompt}\n\n${AGENT_GUIDANCE_SCOPE_INSTRUCTIONS}`);
}

function adapterDiagnosticClass(cause) {
  return ADAPTER_DIAGNOSTIC_CLASS_PATTERN.test(cause?.diagnosticClass)
    ? cause.diagnosticClass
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

function isWithin(parentPath, childPath) {
  const pathFromParent = relative(parentPath, childPath);
  return (
    pathFromParent === "" ||
    (!pathFromParent.startsWith(`..${sep}`) &&
      pathFromParent !== ".." &&
      !isAbsolute(pathFromParent))
  );
}

function inputEvidence(inputs, clarification) {
  const taskClarifications =
    inputs.taskClarifications === null
      ? "(not provided)"
      : inputs.taskClarifications.content;
  const context =
    inputs.context === null ? "(not provided)" : inputs.context.content;
  const executionClarifications =
    clarification.content.length === 0 ? "(empty)" : clarification.content;
  return `Task (${inputs.task.path}):
${inputs.task.content}

Task-level clarifications:
${taskClarifications}

Context:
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
    throw workflowError("Polishing session checkpoint is invalid.");
  }
  return sha256(`${role}\0${checkpoint}\0${context}`);
}

// The restatement child never becomes the Worker's continued session.
const POLISH_RESTATEMENT_CONTEXT_KEY = contextKeyFor(
  "worker",
  POLISH_RESTATEMENT_CHECKPOINT,
  "",
);

function outputDiagnostic(cause, context) {
  if (context.contract === "finalization")
    return Object.freeze({
      ...context,
      ...finalizationDiagnostic(cause?.diagnostic),
    });
  if (context.contract === "polishing")
    return Object.freeze({
      ...context,
      ...polishDiagnostic(cause?.diagnostic),
    });
  const field = cause?.diagnostic?.field;
  const constraint = cause?.diagnostic?.constraint;
  const candidate = Object.freeze({ ...context, field, constraint });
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
    ? cause.diagnostics
    : [cause?.diagnostic];
  const diagnostics = [];
  for (const diagnostic of candidates) {
    const normalized = outputDiagnostic({ diagnostic }, context);
    if (!diagnostics.some((entry) => isDeepStrictEqual(entry, normalized))) {
      diagnostics.push(normalized);
    }
  }
  return Object.freeze(diagnostics);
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
  if (schema === STAGNATION_SCHEMA && role === "arbiter")
    return STAGNATION_OUTPUT_CONTEXT;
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
  if (
    [FINDING_RESOLUTION_SCHEMA, FINDING_RECOVERY_SCHEMA].includes(schema) &&
    role === "worker"
  ) {
    return Object.freeze({
      role: "worker",
      phase: "finding-resolution",
      contract: "finding-resolution",
    });
  }
  return undefined;
}

function invalidRoleOutput(message, context, diagnostic) {
  return new PolishingWorkflowError(message, {
    code: "ERR_INVALID_POLISHING_OUTPUT",
    diagnostic: outputDiagnostic({ diagnostic }, context),
  });
}

function persistedOutputDiagnostic(value) {
  if (!isOutputDiagnostic(value)) return undefined;
  if (
    value.role === "worker" &&
    value.phase === "finalization" &&
    value.contract === "finalization"
  )
    return Object.freeze({
      ...finalizationOutputContext(),
      ...finalizationDiagnostic(value),
    });
  if (
    value.role === POLISH_OUTPUT_CONTEXT.role &&
    value.phase === POLISH_OUTPUT_CONTEXT.phase &&
    value.contract === POLISH_OUTPUT_CONTEXT.contract
  )
    return Object.freeze({
      ...POLISH_OUTPUT_CONTEXT,
      ...polishDiagnostic(value),
    });
  return Object.freeze({ ...value });
}

function normalizeRoleOutput(normalize, output, context) {
  try {
    if (!isRecord(output)) {
      throw invalidRoleOutput(
        "Structured bootstrap role result must be an object.",
        context,
        { field: "result", constraint: "single-object" },
      );
    }
    return normalize(output);
  } catch (cause) {
    if (cause?.code !== "ERR_INVALID_POLISHING_OUTPUT") {
      throw cause;
    }
    throw new PolishingWorkflowError(
      "Structured bootstrap role result violates its contract.",
      {
        code: cause.code,
        diagnostic: outputDiagnostic(cause, context),
      },
    );
  }
}

function normalizeLazyOutput(normalize, output, context) {
  try {
    return normalizeRoleOutput(normalize, output, context);
  } catch (cause) {
    if (cause?.code !== "ERR_INVALID_POLISHING_OUTPUT") {
      throw cause;
    }
    const diagnostics = outputDiagnostics(cause, context);
    throw new PolishingWorkflowError(
      "Structured lazy checkpoint result violates its contract.",
      {
        code: cause.code,
        diagnostic: diagnostics[0],
        diagnostics,
      },
    );
  }
}

function normalizeBootstrapRoleOutput(
  output,
  role,
  phase = "bootstrap",
  trustedCommands,
) {
  return normalizeRoleOutput(
    (value) => normalizeBootstrapResult(value, role, { trustedCommands }),
    output,
    bootstrapOutputContext(role, phase),
  );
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

function normalizeValidationMigrationRoleOutput(output, role, trustedCommands) {
  const result = normalizeBootstrapRoleOutput(
    output,
    role,
    "validation-migration",
    trustedCommands,
  );
  if (!["READY", "CAPACITY_EXHAUSTED"].includes(result.status)) {
    throw invalidRoleOutput(
      "Validation migration requires a ready inventory.",
      bootstrapOutputContext(role, "validation-migration"),
      { field: "status", constraint: "validation-migration-status" },
    );
  }
  return result;
}

function normalizeValidationMigrationReconciliationOutput(output) {
  const result = normalizeBootstrapReconciliationOutput(
    output,
    "validation-migration",
  );
  if (!["RESOLVED", "DISAGREEMENT"].includes(result.status)) {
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
    !["USE_WORKER", "USE_REVIEWER", "SYNTHESIZE"].includes(result.direction)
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

function normalizeFinalizationRoleOutput(output, trustedCommands) {
  const context = finalizationOutputContext();
  try {
    return normalizeFinalizationResult(output, { trustedCommands });
  } catch (cause) {
    if (cause?.code !== "ERR_INVALID_POLISHING_OUTPUT") {
      throw cause;
    }
    throw new PolishingWorkflowError(
      "Structured finalization result violates its contract.",
      {
        code: cause.code,
        diagnostic: outputDiagnostic(cause, context),
      },
    );
  }
}

function normalizePolishRoleOutput(output) {
  try {
    return normalizePolishResult(output);
  } catch (cause) {
    if (cause?.code !== "ERR_INVALID_POLISHING_OUTPUT") {
      throw cause;
    }
    throw new PolishingWorkflowError(
      "Structured polishing result violates its contract.",
      {
        code: cause.code,
        diagnostic: outputDiagnostic(cause, POLISH_OUTPUT_CONTEXT),
      },
    );
  }
}

function normalizeCandidateReviewRoleOutput(output, previousFindings, options) {
  const context =
    options?.clean === true
      ? lazyOutputContext("CLEAN_CONFIRM")
      : reviewOutputContext();
  return normalizeLazyOutput(
    (value) => normalizeCandidateReviewResult(value, previousFindings, options),
    output,
    context,
  );
}

function normalizeConfirmationRoleOutput(
  output,
  previousFindings,
  validationChanged,
  { clean = false } = {},
) {
  const context = confirmationOutputContext(clean ? "worker" : "reviewer");
  const normalize = clean
    ? (value) => normalizeCleanConfirmationResult(value, previousFindings)
    : (value) => normalizeReviewResult(value, previousFindings);
  const result = normalizeLazyOutput(normalize, output, context);
  if (
    result.status !== "PRODUCT_DECISION_REQUIRED" &&
    ((validationChanged && result.validationChange === "UNCHANGED") ||
      (!validationChanged && result.validationChange === "ACCEPTED"))
  ) {
    throw invalidRoleOutput(
      "Confirmation validation-change decision does not match finalization evidence.",
      context,
      {
        field: "validationChange",
        constraint: validationChanged
          ? "accepted-or-rejected-for-changed-validation"
          : "unchanged-or-rejected-for-unchanged-validation",
      },
    );
  }
  return result;
}

export async function runPolishing({
  action,
  run,
  runtime,
  settings,
  operatorStop = false,
  operatorStopReadOnlyCatalogRejection = null,
  interruptedWritableNoEffect = false,
}) {
  assertRun(run);
  if (run.pipelineState.workflowState === "CANCELED") return run;
  assertRuntime(runtime, Object.keys(run.roles));
  const resumeAction = normalizeResumeAction(action);
  if (!operatorStop && run.pause?.reason === "validation_policy_blocked")
    throw workflowError(
      "A validation-policy stop has no retry or override under frozen authority.",
    );
  if (run.pipelineState.settings === null) {
    assertSettings(settings);
  }

  let currentRun = run;
  let resumeSessionContext = [
    "authentication_required",
    "output_exhausted",
    "backend_unavailable",
  ].includes(run.pause?.reason);
  let interruptedTurn = run.activeTurn;
  let interruptedRepositoryReconciled = false;
  // The catalog binding survives resume until this same restatement starts.
  let restatementAuthorized =
    runtime.catalogRetry?.resuming(
      "worker",
      RESOLUTION_CORRECTION_CHECKPOINT,
    ) && run.pipelineState.resolutionCorrection?.stage === "correcting";
  // The last provider failure that no disposition classified, raised only
  // after its turn retired and the repository was reconciled.
  let unclassifiedRoleFailure = null;
  let failedReviewRetry = null;
  let failedSourceForkLaunchRecovery = false;
  // A published pause must survive an interrupted persistence response.
  let dispositionPausePersistence = false;
  // An unacknowledged checkpoint write may already be durable.
  let protectedPublicationFailure = null;
  let acceptedHandoffWitness = null;
  let clarificationAppendInProgress = false;
  // Set only after this process durably consumed the restatement offer.
  let restatementConsumedHere = false;

  function state() {
    return normalizePipelineState(
      currentRun.pipelineState,
      currentRun.pipelineStateVersion,
    );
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

  function workContext({ includePolishSummary = false } = {}) {
    const current = state();
    return [
      current.resolvedSummary === null
        ? ""
        : `Resolved bootstrap context:\n${current.resolvedSummary}`,
      includePolishSummary && current.polishSummary !== null
        ? `Worker polishing summary:\n${current.polishSummary}`
        : "",
      current.previousFindings.length === 0
        ? ""
        : `Previous finding reports (data; assess current actionable consequences):\n${JSON.stringify(current.previousFindings)}`,
    ]
      .filter((part) => part.length > 0)
      .join("\n\n");
  }

  async function checkpointAfterCandidateConvergence(fingerprint) {
    const current = state();
    const finalization = current.finalizationResult;
    if (
      finalizationGatePassed(current, fingerprint) &&
      finalization.gitModeFingerprint !== undefined &&
      (await validationInfrastructureFingerprint(
        finalization.validationInfrastructure,
      )) === finalization.validationInfrastructureFingerprint
    ) {
      return { workflowState: "CONFIRM" };
    }
    return {
      workflowState: "FINALIZE",
      ...clearedTerminalGate(),
      finalizationCorrection: null,
      pendingFinalizationCorrection: null,
    };
  }

  async function handleConfirmationScopeDrift(current, code) {
    const clearedFinalization = {
      ...clearedTerminalGate(),
      finalizationCorrection: null,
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
          "Polishing paused: unsafe_git_state.",
        ),
      },
    );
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

  function trustedValidationInstructions() {
    const commands = trustedValidationIdentities(state());
    if (commands.length === 0) {
      return "No runner-trusted validation commands are selected for this run.";
    }
    return `Runner-trusted validation commands selected before agent work:
${JSON.stringify(commands, null, 2)}
Include every listed command exactly once in requiredChecks. Do not execute these commands in an agent turn. During finalization, return NOT_RUN for only these checks with evidence that each is reserved for the runner; the runner will execute their persisted exact vectors outside the agent turn.`;
  }

  function assertTrustedValidationInventory(result) {
    if (
      state().trustedValidation.commands.some(
        ({ command }) =>
          !result.requiredChecks.some(
            (required) => required.command === command,
          ),
      )
    ) {
      throw workflowError(
        "Bootstrap validation inventory omits a runner-trusted command.",
        "ERR_INVALID_POLISHING_OUTPUT",
      );
    }
    return result;
  }

  function clearedWorkState(current, { clearBootstrap = false } = {}) {
    return {
      ...current,
      ...(clearBootstrap
        ? {
            workerSummary: null,
            reviewerSummary: null,
            workerValidation: null,
            reviewerValidation: null,
            resolvedSummary: null,
            bootstrapDisagreement: null,
            bootstrapArbitrationUsed: false,
            pendingBootstrapCorrection: null,
            requiredChecks: null,
            validationInfrastructure: null,
            validationInfrastructureFingerprint: null,
            validationMigrationPending: false,
            validationMigrationDisagreement: null,
          }
        : {}),
      polishSummary: null,
      finalizationRecovery: {
        ...current.finalizationRecovery,
        pending: false,
        feedback: null,
      },
      finalizationCorrection: null,
      pendingFinalizationCorrection: null,
      ...clearedCandidateAndTerminalGate(),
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
      additionalFixRounds: clearBootstrap ? 0 : current.additionalFixRounds,
      findingOverrides: [],
      resolutionCorrection: null,
      stagnationCorrection: null,
    };
  }

  async function transition(
    nextPipelineState,
    {
      nextCounters = counters(),
      nextHashes = currentRun.hashes,
      pause = currentRun.pause,
      publicActivity,
      nextActiveTurn,
      retainProviderRecovery,
      beforeAppend,
      expectedRevision,
      retireTurnObservation,
    } = {},
  ) {
    if (protectedPublicationFailure !== null)
      throw protectedPublicationFailure.cause;
    if (
      nextPipelineState.reviewTransportScope !== undefined &&
      (invalidatedReviewTransport(pause) ||
        !["REVIEW", "WAITING_FOR_USER"].includes(
          nextPipelineState.workflowState,
        ) ||
        nextPipelineState.pendingReviewCorrection !== null ||
        nextPipelineState.pendingClarificationAppend !== null ||
        (nextPipelineState.workflowState === "WAITING_FOR_USER" &&
          pause?.resumeState !== "REVIEW"))
    ) {
      const { reviewTransportScope: _, ...remainingState } = nextPipelineState;
      nextPipelineState = remainingState;
    }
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
    if (
      nextPipelineState.repositoryBaseline?.contentFingerprint !==
      state().repositoryBaseline?.contentFingerprint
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
    const patch = {
      counters: nextCounters,
      hashes: nextHashes,
      pause,
      pipelineState: nextPipelineState,
      ...(nextActiveTurn === undefined ? {} : { activeTurn: nextActiveTurn }),
    };
    const candidate = {
      ...currentRun,
      ...patch,
      revision: currentRun.revision + 1,
    };
    // State validates the actual observation disposition in the same append.
    if (!retireTurnObservation) assertRun(candidate);
    assertPolishRestatementTransition(
      currentRun,
      candidate,
      publicActivity ?? null,
    );
    const publishesProtectedState =
      state().reviewTransportScope !== undefined ||
      unsettledRestatement(state()) ||
      unsettledRestatement(nextPipelineState) ||
      state().stagnationCorrection !== null ||
      nextPipelineState.stagnationCorrection !== null ||
      !isDeepStrictEqual(state().workReports, nextPipelineState.workReports) ||
      state().resolutionCorrection?.repair != null ||
      (state().resolutionCorrection?.stage === "invoking" &&
        nextPipelineState.resolutionCorrection?.stage === "ready") ||
      nextPipelineState.resolutionCorrection?.stage === "repair-authorized" ||
      (pause === null &&
        (nextPipelineState.resolutionCorrection?.stage === "retry-ready" ||
          currentRun.modelCatalogResume != null ||
          (runtime.catalogRetry?.code !== undefined &&
            currentRun.pause?.code === runtime.catalogRetry.code)));
    try {
      currentRun = await runtime.transition(patch, {
        activity: publicActivity,
        retainProviderRecovery,
        expectedRevision,
        ...(retireTurnObservation
          ? { retireTurnObservation, validate: assertRun }
          : {}),
        ...(beforeAppend === undefined
          ? {}
          : { beforeAppend, expectedRevision: currentRun.revision }),
      });
    } catch (cause) {
      if (
        cause?.proofDrift === undefined &&
        (publishesProtectedState || beforeAppend !== undefined)
      )
        protectedPublicationFailure = { cause };
      throw cause;
    }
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
        publicActivity: activity(
          "runner",
          "polishing",
          "paused",
          reason === "read_only_agent_mutated_repository"
            ? `Polishing paused: ${reason}. ${snapshotChangeEvidence(details.snapshotChanges)}`
            : `Polishing paused: ${reason}.`,
        ),
      },
    );
    dispositionPausePersistence = false;
    return currentRun;
  }

  async function validationPolicyBlocked(
    result,
    checkpoint = state().workflowState,
  ) {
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

  async function fail(cause) {
    const code = diagnosticCode(cause, "ERR_POLISHING_FAILED");
    const diagnostic =
      cause?.code === "ERR_INVALID_POLISHING_OUTPUT"
        ? persistedOutputDiagnostic(cause.diagnostic)
        : undefined;
    const diagnosticClass = adapterDiagnosticClass(cause);
    // Runner-owned freeze precheck labels never combine with other diagnostics.
    const clarificationCheck =
      diagnostic === undefined &&
      diagnosticClass === undefined &&
      CLARIFICATION_CHECKS.includes(cause?.clarificationCheck)
        ? cause.clarificationCheck
        : undefined;
    const detail = diagnosticClass ?? clarificationCheck;
    const message =
      diagnostic !== undefined
        ? `Polishing failed: ${code} (${diagnostic.role}/${diagnostic.phase} ${diagnostic.field}: ${diagnostic.constraint}).`
        : detail === undefined
          ? `Polishing failed: ${code}.`
          : `Polishing failed: ${code} (${detail}).`;
    try {
      await transition(
        { ...state(), workflowState: "FAILED" },
        {
          pause: {
            reason: "internal_failure",
            code,
            ...(diagnostic === undefined ? {} : { diagnostic }),
            ...(diagnosticClass === undefined ? {} : { diagnosticClass }),
            ...(clarificationCheck === undefined ? {} : { clarificationCheck }),
          },
          publicActivity: activity("runner", "polishing", "failed", message),
        },
      );
    } catch {}
    throw cause;
  }

  async function invalidateInputs(
    reason,
    message,
    { retireTurn = false } = {},
  ) {
    // Unsettled checkpoints retain their bindings and accounting;
    // the input stop still requires a new run.
    const retained =
      state().reviewTransportScope !== undefined ||
      unsettledRestatement(state()) ||
      state().resolutionCorrection !== null ||
      state().stagnationCorrection !== null ||
      state().pendingClarificationAppend !== null;
    await transition(
      retained
        ? { ...state(), workflowState: "WAITING_FOR_USER" }
        : {
            ...clearedWorkState(state(), { clearBootstrap: true }),
            workflowState: "WAITING_FOR_USER",
            clarificationFrozen: false,
            pendingEdit: null,
            refreezeRequired: false,
          },
      {
        nextCounters: retained
          ? counters()
          : {
              ...counters(),
              fixRounds: 0,
              correctionRounds: 0,
            },
        pause: { reason },
        nextActiveTurn: retireTurn ? null : undefined,
        publicActivity: activity("runner", "inputs", "changed", message),
      },
    );
    return currentRun;
  }

  async function readInputs() {
    return normalizeInputSnapshot(
      await runtime.readInputs({ taskPath: currentRun.taskPath }),
      currentRun.taskPath,
    );
  }

  // Non-publishing input inspection; drift is returned, never published.
  async function inspectCurrentInputs({
    allowProductDecisionAppend = false,
    allowPendingAppend = false,
  } = {}) {
    let inputs;
    try {
      inputs = await readInputs();
    } catch (cause) {
      if (
        !INPUT_DRIFT_CODES.has(cause?.code) &&
        cause?.code !== INVALID_POLISHING_INPUT_CODE
      ) {
        throw cause;
      }
      return Object.freeze({ drift: "task_input_changed" });
    }
    let clarification;
    try {
      clarification = await runtime.clarifications.inspectTranscript({
        artifactRoot: state().clarificationRoot,
        transcriptPath: state().clarificationPath,
      });
    } catch (cause) {
      if (allowPendingAppend && cause?.code === "ERR_CLARIFICATION_READ")
        throw cause;
      if (
        !INPUT_DRIFT_CODES.has(cause?.code) &&
        !cause?.code?.startsWith("ERR_CLARIFICATION")
      ) {
        throw cause;
      }
      return Object.freeze({ drift: "clarifications_changed" });
    }
    const nextHashes = {
      task: inputs.task.hash,
      taskClarifications: inputs.taskClarifications?.hash ?? null,
      context: inputs.context?.hash ?? null,
      executionClarifications: clarification.hash,
    };
    // Only the selected owner's exact journaled append is an authorized change.
    const appendedHash = allowProductDecisionAppend
      ? state().resolutionCorrection?.productDecision?.resultHash
      : allowPendingAppend
        ? state().pendingClarificationAppend?.resultHash
        : null;
    const changed = Object.keys(nextHashes).find(
      (field) =>
        nextHashes[field] !== currentRun.hashes[field] &&
        !(
          field === "executionClarifications" &&
          appendedHash != null &&
          nextHashes[field] === appendedHash
        ),
    );
    if (changed !== undefined)
      return Object.freeze({
        drift:
          changed === "executionClarifications"
            ? "clarifications_changed"
            : "task_input_changed",
      });
    return Object.freeze({ inputs, clarification });
  }

  async function readCurrentInputs({ retireTurn = false, ...options } = {}) {
    const inspected = await inspectCurrentInputs(options);
    if (inspected.drift === undefined) return inspected;
    await invalidateInputs(
      inspected.drift,
      inspected.drift === "clarifications_changed"
        ? "Polishing clarification changed outside an authorized window."
        : "Polishing task input changed outside an authorized window.",
      { retireTurn },
    );
    return null;
  }

  async function verifyPersistedRepository() {
    try {
      await runtime.git.assertUnchanged(state().repositoryBaseline);
    } catch (cause) {
      if (cause?.code !== "ERR_READ_ONLY_REPOSITORY_CHANGED") {
        throw cause;
      }
      await pause("unsafe_git_state", { code: cause.code });
      return false;
    }
    return true;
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
        "ERR_INVALID_POLISHING_OUTPUT",
      );
    }
    if (sessionId === currentRun.sessionLineage.source) {
      throw workflowError(
        `${role} returned the source session ID instead of a child session.`,
        "ERR_INVALID_POLISHING_OUTPUT",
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
        "ERR_INVALID_POLISHING_OUTPUT",
      );
    }
    assertRun({
      ...currentRun,
      revision: currentRun.revision + 1,
      sessionLineage: {
        ...currentRun.sessionLineage,
        children: [
          ...currentRun.sessionLineage.children,
          { role, sessionId, contextKey },
        ],
      },
    });
    try {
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
    } catch (cause) {
      if (
        state().reviewTransportScope !== undefined ||
        state().resolutionCorrection?.repair != null ||
        state().stagnationCorrection !== null ||
        state().polishReportRestatement?.stage === "consumed"
      )
        protectedPublicationFailure = { cause };
      throw cause;
    }
    assertRun(currentRun);
  }

  // `expiredRestatement` asserts a proven durable first expiry of the exact
  // consumed restatement; its journaled retirement still authorizes recovery.
  async function finishAgentTurn(
    turn,
    { expiredRestatement = false, ...options } = {},
  ) {
    try {
      return await runtime.finishAgentTurn(turn, options);
    } catch (cause) {
      const correction = state().resolutionCorrection;
      if (
        state().reviewTransportScope !== undefined ||
        state().stagnationCorrection !== null ||
        state().polishReportRestatement?.stage === "consumed" ||
        correction?.repair != null ||
        correction?.stage === "ready" ||
        (expiredRestatement && correction?.stage === "correcting")
      )
        protectedPublicationFailure ??= { cause };
      throw cause;
    }
  }

  let trustedCapabilitiesChecked = false;

  async function ensureTrustedCapabilities({
    retryReviewTransport = false,
  } = {}) {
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
      if (!isTrustedPreflightRefusal(cause?.code)) throw cause;
      if (retryReviewTransport && currentRun.activeTurn !== null) {
        currentRun = await finishAgentTurn(currentRun.activeTurn);
        interruptedTurn = null;
      }
      await pause("environment_blocked", {
        code: cause.code,
        explanation:
          "The frozen trusted execution request is unavailable. Repair the environment and resume; changing declarations requires a new run.",
        evidence: [
          "Trusted execution preflight failed before provider work.",
          ...runtime.trustedValidation.failureEvidence(cause),
        ],
        ...(retryReviewTransport
          ? { resumeState: "REVIEW", checkpoint: REVIEW_TRANSPORT_CHECKPOINT }
          : state().preflightComplete
            ? { resumeState: state().workflowState }
            : {}),
      });
      return false;
    }
    trustedCapabilitiesChecked = true;
    return true;
  }

  async function ensureCheckRequirements() {
    const current = state();
    const inventory = current.requiredChecks.map(({ command }) => command);
    let result;
    try {
      result = await runtime.trustedValidation.inspectRequirements({
        inventory,
        requirements: inspectionRequirements([
          current.workerValidation,
          current.reviewerValidation,
        ]),
        snapshot: current.trustedValidation,
        projectPath: currentRun.projectPath,
      });
    } catch (cause) {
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
      ...capabilityPauseDetails(result, inventory, current.requiredChecks),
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
      );
    } catch (cause) {
      throw new PolishingWorkflowError(`${role} backend is unavailable.`, {
        cause,
        code: "ERR_POLISHING_BACKEND_UNAVAILABLE",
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
    if (before.indexFingerprint !== after.indexFingerprint) {
      return "unexpected_git_index_change";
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
    if (cause?.changes?.includes("index")) {
      return "unexpected_git_index_change";
    }
    return "unexpected_git_ref_change";
  }

  function interruptedTurnIsWritable(turn) {
    if (turn.role !== "worker") {
      return false;
    }
    if (turn.phase === "polish") {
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
    if (interruptedTurn === null) {
      return true;
    }
    if (
      state().stagnationCorrection !== null ||
      legacyStagnationStart(run) !== undefined
    )
      return recoverStagnationTurn();
    if ((await readCurrentInputs()) === null) {
      return false;
    }
    if (state().resolutionCorrection !== null) {
      // Only an expiry proven during the reserved original keeps the existing
      // reconstruction contract; its unpublished retirement completes here. A
      // consumed reconstruction marker is a lost report, restated read-only.
      if (
        state().resolutionCorrection.stage !== "invoking" ||
        currentRun.inactivityRecovery?.status !== "expired" ||
        state().resolutionCorrection.repair !== null
      )
        return recoverResolutionCorrectionTurn();
    }
    const correctionWasReconciled =
      interruptedCorrectionWasReconciled(interruptedTurn);
    const hasNoEffectProof =
      interruptedWritableNoEffect && interruptedTurn === run.activeTurn;
    const writable = interruptedTurnIsWritable(interruptedTurn);
    let reconciledRepository;
    try {
      reconciledRepository = await runtime.git.reconcileInterrupted(
        state().repositoryBaseline,
        {
          allowIndexChanges: false,
          allowWorkspaceChanges: writable && !hasNoEffectProof,
        },
      );
    } catch (cause) {
      if (cause?.code !== "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED") {
        throw cause;
      }
      await pause(interruptedControlChange(cause), { code: cause.code });
      return false;
    }
    // The retained expiry can continue only after repository reconciliation.
    if (state().resolutionCorrection !== null)
      await transition({ ...state(), resolutionCorrection: null });
    interruptedRepositoryReconciled = true;
    if (
      writable &&
      !(await verifyFinalizationGuidance({
        projectPath: reconciledRepository.projectPath,
        repositoryBaseline: reconciledRepository,
      }))
    ) {
      currentRun = await runtime.finishAgentTurn(interruptedTurn);
      assertRun(currentRun);
      interruptedTurn = null;
      interruptedRepositoryReconciled = false;
      return false;
    }
    const interruptedLazyCheckChanged =
      interruptedTurn.phase === "check-and-fix" &&
      state().workflowState === "CHECK_AND_FIX" &&
      state().repositoryBaseline.contentFingerprint !==
        reconciledRepository.contentFingerprint;
    if (state().validationMigrationPending) {
      const current = state();
      const changed =
        current.repositoryBaseline.contentFingerprint !==
        reconciledRepository.contentFingerprint;
      const fixing =
        changed &&
        ["check-and-fix", "resolve-findings"].includes(interruptedTurn.phase);
      const charged =
        interruptedTurn.phase === "check-and-fix"
          ? current.availabilityCorrectionCharged ||
            current.pendingLazyCorrection?.fixRoundCharged
          : current.pendingCorrection;
      await transition(
        {
          ...(current.pendingFinalizationCorrection === null
            ? invalidatedLegacyValidation(current)
            : current),
          workflowState:
            current.pendingFinalizationCorrection !== null ||
            ["POLISH", "WAITING_FOR_USER"].includes(current.workflowState)
              ? current.workflowState
              : candidateCheckpoint(current.settings),
          repositoryBaseline: reconciledRepository,
          ...(changed
            ? {
                pendingCorrection: fixing || current.pendingCorrection,
                ...(interruptedTurn.phase === "check-and-fix"
                  ? markPendingLazyCorrectionCharged(current)
                  : {}),
              }
            : {}),
        },
        fixing && !charged
          ? {
              nextCounters: {
                ...counters(),
                fixRounds: counters().fixRounds + 1,
              },
            }
          : {},
      );
      currentRun = await runtime.finishAgentTurn(interruptedTurn);
      assertRun(currentRun);
      interruptedTurn = null;
      interruptedRepositoryReconciled = false;
    } else if (interruptedLazyCheckChanged) {
      const current = state();
      await transition(
        {
          ...current,
          workflowState: "CHECK_AND_FIX",
          repositoryBaseline: reconciledRepository,
          finalizationCorrection: null,
          pendingFinalizationCorrection: null,
          ...clearedCandidateAndTerminalGate(),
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

  // The checkpoint takes precedence over legacy interrupted-turn recovery. An
  // ownerless original is reconciled and charged once, never replayed.
  async function recoverResolutionCorrectionTurn() {
    const checkpoint = state().resolutionCorrection;
    let inspected;
    if (checkpoint.stage === "invoking") {
      inspected = await reconcileOriginalResolution();
      if (inspected === null) return false;
      await publishResolutionReady(inspected, [
        INTERRUPTED_RESOLUTION_DIAGNOSTIC,
      ]);
    } else {
      try {
        await runtime.git.reconcileInterrupted(state().repositoryBaseline, {
          allowIndexChanges: false,
          allowWorkspaceChanges: false,
        });
      } catch (cause) {
        // Changes during a read-only restatement remain contamination.
        if (
          checkpoint.stage === "correcting" ||
          cause?.code !== "ERR_READ_ONLY_REPOSITORY_CHANGED"
        )
          throw cause;
        await pause("unsafe_git_state", { code: cause.code });
        return false;
      }
      if (checkpoint.stage === "ready" && (await resolutionScopeChanged()))
        return false;
    }
    const expired = hasInterruptedRestatementExpiry(checkpoint);
    if (expired && currentRun.inactivityRecovery.attempt === 2) {
      await pauseRestatementInactivity();
      interruptedTurn = null;
      return false;
    }
    const lost =
      checkpoint.stage === "correcting" &&
      checkpoint.productDecision === null &&
      !expired;
    if (lost)
      await exhaustResolutionCorrection([INTERRUPTED_RESOLUTION_DIAGNOSTIC]);
    currentRun = await finishAgentTurn(interruptedTurn, {
      expiredRestatement: expired,
    });
    assertRun(currentRun);
    interruptedTurn = null;
    interruptedRepositoryReconciled = false;
    return !lost;
  }

  async function pauseRestatementInactivity() {
    await pause(
      "backend_unavailable",
      { code: "ERR_PROVIDER_INACTIVE", resumeState: "RESOLVE_FINDINGS" },
      {},
      { nextActiveTurn: null },
    );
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
  function matchesRestatementRecovery(recovery) {
    return (
      recovery?.role === "worker" &&
      recovery.contentFingerprint ===
        state().repositoryBaseline.contentFingerprint &&
      [
        RESOLUTION_CORRECTION_CHECKPOINT,
        originalResolutionCheckpoint(state().resolutionCorrection),
      ].includes(recovery.checkpoint)
    );
  }

  function matchesRestatementExpiry() {
    const recovery = currentRun.inactivityRecovery;
    return (
      runtime.matchesObservedInactivityExpiry?.(
        currentRun,
        state().resolutionCorrection.restatementStartedAfter ??
          legacyResolutionExpiryStart(run, currentRun),
      ) === true && matchesRestatementRecovery(recovery)
    );
  }

  function hasInterruptedRestatementExpiry(correction) {
    const recovery = currentRun.inactivityRecovery;
    return (
      correction.stage === "correcting" &&
      correction.productDecision === null &&
      isDeepStrictEqual(
        interruptedTurn,
        activeTurn("worker", "RESOLVE_FINDINGS"),
      ) &&
      recovery?.status === "expired" &&
      matchesRestatementExpiry()
    );
  }

  function hasPendingRestatementReconstruction() {
    const recovery = currentRun.inactivityRecovery;
    // Starting the next turn advances restatementStartedAfter past this expiry.
    return (
      currentRun.activeTurn === null &&
      recovery?.status === "reconstructing" &&
      recovery.reconstructionRevision > recovery.expiryRevision &&
      matchesRestatementExpiry()
    );
  }

  function matchesRestatementBackoff() {
    const episode = currentRun.availabilityRetry;
    const correction = state().resolutionCorrection;
    // The episode can survive several invocations of this same checkpoint.
    return (
      matchesRestatementRecovery(episode) &&
      (episode.reconciledRevision > correction.restatementStartedAfter ||
        (correction.restatementStartedAfter === undefined &&
          hasLegacyResolutionBackoff(run) &&
          isDeepStrictEqual(episode, run.availabilityRetry) &&
          isDeepStrictEqual(
            correction,
            run.pipelineState.resolutionCorrection,
          )))
    );
  }

  function restatementRetryPending() {
    const recovery = currentRun.inactivityRecovery;
    return (
      matchesRestatementBackoff() ||
      (recovery?.status === "expired" &&
        recovery.attempt === 1 &&
        matchesRestatementExpiry()) ||
      hasPendingRestatementReconstruction()
    );
  }

  const availabilityRetry = Symbol("availability-retry");
  async function runRole(role, schema, buildPrompt, options) {
    for (;;) {
      const result = await runRoleAttempt(role, schema, buildPrompt, options);
      if (result !== availabilityRetry) return result;
      if (
        options?.reserveResolution?.repair !== undefined ||
        options?.reserveStagnation !== undefined
      )
        return result;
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
      reviewTransportScope,
      retryReviewTransport = false,
      verifyCandidateScope,
      observeReadOnlyAcceptance,
      observeRepositoryEntries,
      expectedGitModeFingerprint,
      freshSession = false,
      recoveryContext = "",
      reportWorkspaceChange = false,
      continueEpisode = false,
      reserveResolution,
      reserveStagnation,
      classifyResult,
      markPolishStart = false,
      singleAttempt = false,
    } = {},
  ) {
    if (state().preflightComplete && !(await verifyFinalizationGuidance())) {
      return null;
    }
    if (!(await ensureTrustedCapabilities({ retryReviewTransport })))
      return null;
    if (access === "workspace-write" && !(await ensureCheckRequirements()))
      return null;
    const consumesReviewPause =
      retryReviewTransport && isReviewTransportPause(currentRun);
    const turn = activeTurn(
      role,
      consumesReviewPause ? "REVIEW" : state().workflowState,
    );
    const singleNativeTurn = singleAttempt || retryReviewTransport;
    const firstEligiblePolish =
      markPolishStart &&
      state().polishStarted === false &&
      polishRestatementScopeEligible(
        state(),
        counters(),
        currentRun.sessionLineage.source,
      );
    const retrying = currentRun.availabilityRetry != null;
    const recovering =
      interruptedTurn !== null ||
      retrying ||
      currentRun.inactivityRecovery != null;
    if (interruptedTurn !== null && !isDeepStrictEqual(interruptedTurn, turn)) {
      throw workflowError(
        "Persisted agent turn does not match polishing recovery.",
        "ERR_INVALID_POLISHING_STATE",
      );
    }
    const outputContext = roleOutputContextFor(role, schema, checkpoint);
    await ensureRoleCapabilities(role);
    const evidence = await readCurrentInputs();
    if (
      evidence === null ||
      ((!recovering || !interruptedRepositoryReconciled) &&
        !(await verifyPersistedRepository()))
    ) {
      return null;
    }
    const baseline = state().repositoryBaseline;
    let turnGitModeFingerprint;
    const observeTurnMode =
      expectedGitModeFingerprint !== undefined ||
      (access === "read-only" && observeRepositoryEntries !== undefined);
    const turnSnapshot = await runtime.git.snapshot(
      {
        allowedPaths: baseline.allowedPaths,
        projectPath: baseline.projectPath,
      },
      observeTurnMode
        ? (selection) => {
            turnGitModeFingerprint = selection.gitModeFingerprint;
          }
        : undefined,
    );
    if (
      expectedGitModeFingerprint !== undefined &&
      expectedGitModeFingerprint !== turnGitModeFingerprint
    ) {
      if (checkpoint === "finalization-correction")
        throw workflowError(
          "Repository Git modes changed before finalization correction.",
          "ERR_POLISHING_COMPLETION_DRIFT",
        );
      await pauseAfterConfirmationContentDrift(
        state(),
        "ERR_POLISHING_COMPLETION_DRIFT",
      );
      return null;
    }
    const evidenceContext = inputEvidence(
      evidence.inputs,
      evidence.clarification,
    );
    const checkpointContext =
      checkpoint === "clarification"
        ? recoveryContext
        : durableContext(
            `Change-set fingerprint before this turn:\n${turnSnapshot.contentFingerprint}`,
            recoveryContext,
          );
    const context = durableContext(
      durableContext(evidenceContext, checkpointContext),
      workReportContext(),
    );
    const contextKey =
      checkpoint === POLISH_RESTATEMENT_CHECKPOINT
        ? POLISH_RESTATEMENT_CONTEXT_KEY
        : contextKeyFor(role, checkpoint, evidenceContext);
    const availabilityCheckpoint = `${turn.phase}:${access}:${checkpoint}`;
    const isResolutionRestatement =
      checkpoint === "finding-resolution-correction";
    // Owner loss never renews either allowance of the lost original.
    const originalCheckpoint = isResolutionRestatement
      ? originalResolutionCheckpoint(state().resolutionCorrection)
      : null;
    const recoveryCheckpoint = [
      currentRun.availabilityRetry,
      currentRun.inactivityRecovery,
    ].some(
      (recovery) =>
        recovery?.role === role && recovery.checkpoint === originalCheckpoint,
    )
      ? originalCheckpoint
      : availabilityCheckpoint;
    // A single-native turn cannot claim catalog continuation.
    const catalogResume =
      !singleNativeTurn &&
      runtime.catalogRetry?.claimResume(role, availabilityCheckpoint);
    if (retrying && runtime.availability !== undefined) {
      currentRun = await runtime.availability.before({
        role,
        checkpoint: recoveryCheckpoint,
        repository: turnSnapshot,
      });
    }
    if (runtime.inactivity !== undefined) {
      const stagnationRetry =
        reserveStagnation === undefined
          ? null
          : stagnationInactivityRetry(currentRun, recoveryCheckpoint);
      currentRun = await runtime.inactivity.before({
        role,
        checkpoint: recoveryCheckpoint,
        repository: turnSnapshot,
        authorizedRetry: stagnationRetry === "authorize",
        continueEpisode:
          (!singleAttempt && catalogResume) ||
          stagnationRetry === "continue" ||
          (reserveStagnation !== undefined &&
            (matchesStagnationBackoff(currentRun) ||
              state().stagnationCorrection?.retryAuthorized === true)) ||
          (isResolutionRestatement &&
            (state().resolutionCorrection.stage === "retry-ready" ||
              matchesRestatementBackoff() ||
              hasPendingRestatementReconstruction())) ||
          (continueEpisode && recoveryCheckpoint === originalCheckpoint),
      });
    }
    const latestSession = [...currentRun.sessionLineage.children]
      .reverse()
      .find(
        (child) =>
          child.role === role &&
          child.contextKey !== POLISH_RESTATEMENT_CONTEXT_KEY,
      );
    const selectedSession = selectRoleSession({
      settings: state().settings,
      role,
      latestSession,
      contextKey,
      sourceSession: currentRun.sessionLineage.source,
      sourceForkConsumed: state().lazySourceForkConsumed,
      recovering: recovering || catalogResume,
      freshSession: freshSession || retryReviewTransport,
    });
    const sourceForkRecovery = state().authenticationSourceForkRecovery;
    if (
      sourceForkRecovery !== null &&
      (sourceForkRecovery.role !== role ||
        sourceForkRecovery.contextKey !== contextKey)
    ) {
      throw workflowError(
        "Polishing authentication source-fork recovery changed checkpoint.",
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
    const configuration = currentRun.roles[role];
    const recoveryPrompt = completeRolePrompt(buildPrompt(context));
    const executionPreferences = Object.fromEntries(
      ["profile", "model", "contextSize", "effort"].flatMap((field) =>
        typeof configuration[field] === "string" &&
        configuration[field] !== "current"
          ? [[field, configuration[field]]]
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
          ? rolePrompt(buildPrompt(workReportContext()))
          : recoveryPrompt + readContext,
      recoveryPrompt: recoveryPrompt + readContext,
      schema,
      ...executionPreferences,
      ...(session === undefined ? {} : { session }),
      ...(singleNativeTurn ? { singleNativeTurn } : {}),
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
    let restatementNeedsRepositoryProof = false;
    let inactivityFailure = false;
    let expiredRestatement = false;
    let availabilityFailure = false;
    let authenticationFailure = false;
    let outputExhausted = false;
    let exhaustedWorkspace;
    // An original finding-resolution turn returns its report only through a
    // durable checkpoint; classified failures retire it with their first effect.
    let retireReservation = false;
    async function persistReconciledWorkspace(nextState, options = {}) {
      if (retireReservation)
        nextState = { ...nextState, resolutionCorrection: null };
      if (outputExhausted) {
        exhaustedWorkspace = { state: nextState, options };
      } else {
        await transition(nextState, options);
      }
    }
    const reservation =
      reserveResolution === undefined
        ? null
        : {
            schemaVersion: 2,
            stage: "invoking",
            access,
            blockers: reserveResolution.blockers,
            nonDisputableIds: reserveResolution.nonDisputableIds,
            budgetExhausted: reserveResolution.budgetExhausted,
            beforeFingerprint: reserveResolution.beforeFingerprint,
            contentChanged: null,
            candidate: null,
            fixRoundsBefore: counters().fixRounds,
            fixCharged: false,
            attempts:
              reserveResolution.repair === undefined
                ? 0
                : state().resolutionCorrection.attempts,
            additionalAttempts:
              reserveResolution.repair === undefined
                ? 0
                : state().resolutionCorrection.additionalAttempts,
            diagnostics: [],
            productDecision: null,
            repair: reserveResolution.repair ?? null,
            factsFingerprint: resolutionFactsFingerprint(state()),
          };
    if (
      reserveResolution?.repair !== undefined &&
      (state().resolutionCorrection?.stage !== "repair-authorized" ||
        currentRun.activeTurn !== null)
    )
      throw workflowError("Finding repair invocation authority was consumed.");
    const prepareCheckpointState =
      reserveStagnation !== undefined
        ? (pipelineState, revision) => ({
            ...pipelineState,
            stagnationCorrection: startStagnationAttempt(
              { ...currentRun, pipelineState },
              availabilityCheckpoint,
              reserveStagnation,
              revision,
            ),
          })
        : isResolutionRestatement
          ? (pipelineState, revision) => ({
              ...pipelineState,
              resolutionCorrection: {
                ...pipelineState.resolutionCorrection,
                stage: "correcting",
                restatementStartedAfter: revision,
              },
            })
          : undefined;
    const turnStarted = activity(
      role,
      turn.phase,
      "turn-started",
      `${role} ${turn.phase} turn started.`,
    );
    // The first ordinary POLISH start and the single restatement start are
    // published atomically with the turn they record.
    const preparePipelineState =
      markPolishStart || singleAttempt
        ? (pipelineState, revision) => {
            let next =
              prepareCheckpointState?.(pipelineState, revision) ??
              pipelineState;
            if (markPolishStart) next = { ...next, polishStarted: true };
            if (singleAttempt)
              next = {
                ...next,
                polishReportRestatement: {
                  ...next.polishReportRestatement,
                  startedAfter: revision,
                },
              };
            assertPolishRestatementTransition(
              { ...currentRun, pipelineState, revision },
              {
                ...currentRun,
                pipelineState: next,
                activeTurn: turn,
                revision: revision + 1,
              },
              turnStarted,
            );
            return next;
          }
        : prepareCheckpointState;
    if (preparePipelineState === undefined && unsettledRestatement(state()))
      throw workflowError(
        "An unsettled report restatement permits no other agent turn.",
        "ERR_INVALID_POLISHING_STATE",
      );
    if (
      reserveStagnation !== undefined &&
      !(await verifyStagnationInfrastructure(reserveStagnation))
    )
      return null;
    let dispatchDrift;
    try {
      currentRun = await runtime.startAgentTurn(turn, {
        ...(retryReviewTransport
          ? {
              async reviewRetry() {
                const inspected =
                  await inspectReviewTransportScope(reviewTransportScope);
                if (inspected.scope === undefined) {
                  dispatchDrift = inspected;
                  throw workflowError(
                    "Polishing Reviewer retry scope changed before dispatch.",
                    "ERR_REVIEW_TRANSPORT_SCOPE_CHANGED",
                  );
                }
              },
            }
          : {}),
        ...(reviewTransportScope === undefined
          ? {}
          : {
              pipelineState: {
                ...state(),
                workflowState: "REVIEW",
                reviewTransportScope,
              },
            }),
        ...(consumesReviewPause
          ? { reviewPauseRevision: currentRun.revision }
          : {}),
        ...(catalogResume ? { catalogCheckpoint: availabilityCheckpoint } : {}),
        ...(preparePipelineState === undefined ? {} : { preparePipelineState }),
        ...(consumeSourceFork || reservation !== null
          ? {
              pipelineState: {
                ...state(),
                ...(consumeSourceFork ? { lazySourceForkConsumed: true } : {}),
                ...(reservation === null
                  ? {}
                  : { resolutionCorrection: reservation }),
              },
            }
          : {}),
      });
    } catch (cause) {
      // Invocation may already be durable; never restore unstarted authority.
      if (
        singleAttempt ||
        reviewTransportScope !== undefined ||
        catalogResume ||
        reserveStagnation !== undefined ||
        isResolutionRestatement ||
        reservation?.repair != null ||
        state().resolutionCorrection?.repair != null
      )
        protectedPublicationFailure = { cause };
      throw cause;
    }
    assertRun(currentRun);
    interruptedTurn = null;
    interruptedRepositoryReconciled = false;
    // Retained evidence of an earlier timeout cannot classify a later failure.
    const earlierInactivityExpiry =
      currentRun.inactivityRecovery?.expiryRevision != null;
    let currentInactivityFailure = false;
    let nextRepositoryBaseline;
    try {
      if (verifyCandidateScope !== undefined) {
        let inScope;
        try {
          inScope = await verifyCandidateScope();
        } catch (cause) {
          // Ownership remains with the started turn for recovery.
          if (isOwnershipFailure(cause)) agentError = cause;
          throw cause;
        }
        if (!inScope) return null;
      }
      if (
        reserveStagnation !== undefined &&
        !(await verifyStagnationScope(reserveStagnation))
      )
        return null;
      if (
        reviewTransportScope !== undefined &&
        !(await verifyReviewTransportScope(reviewTransportScope))
      )
        return null;
      restatementNeedsRepositoryProof = singleAttempt;
      try {
        response = await runtime.adapters[role].run(request);
      } catch (cause) {
        agentError = cause;
        writableNoEffect =
          access === "workspace-write" &&
          runtime.catalogRetry?.hasWritableNoEffect(turn) === true;
        configurationChangedWithoutEffect =
          writableNoEffect &&
          cause?.code === "ERR_PROJECT_CONFIGURATION_CHANGED";
        // The Runner owns retirement with the configuration pause.
        if (configurationChangedWithoutEffect) throw cause;
        if (isOwnershipFailure(cause)) throw cause;
      }
      if (dispatchDrift !== undefined) {
        await settleReviewTransportDrift(dispatchDrift);
        return null;
      }
      if (reviewTransportScope !== undefined) {
        const settled =
          agentError === undefined
            ? null
            : await runtime.reviewTransport.settled(agentError);
        if (settled !== null) currentRun = settled.run;
        if (!(await verifyReviewTransportScope(reviewTransportScope)))
          return null;
        if (settled !== null) {
          await pause(
            REVIEW_TRANSPORT_PAUSE,
            { ...settled.diagnostic, resumeState: "REVIEW", role },
            {},
            {
              expectedRevision: settled.revision,
              nextActiveTurn: null,
              retireTurnObservation: true,
            },
          );
          return null;
        }
        if (
          retryReviewTransport &&
          agentError === undefined &&
          isRecord(response)
        ) {
          const sessionId = response.sessionId;
          if (acknowledgedSessions.size === 0) {
            await recordSession(role, sessionId, undefined, contextKey);
            acknowledgedSessions.add(sessionId);
          } else if (
            acknowledgedSessions.size !== 1 ||
            !acknowledgedSessions.has(sessionId)
          ) {
            throw workflowError(
              "The Reviewer reply lacks its fresh child session.",
              "ERR_REVIEW_TRANSPORT_BINDING",
            );
          }
        }
      }
      if (agentError !== undefined && !singleNativeTurn) {
        const cause = agentError;
        const inactivityExpired = runtime.inactivity?.eligible(cause) === true;
        const inactivityPending =
          (await runtime.inactivity?.pending()) === true;
        inactivityFailure = inactivityExpired || inactivityPending;
        currentInactivityFailure =
          inactivityExpired || (inactivityPending && !earlierInactivityExpiry);
        availabilityFailure = runtime.availability?.eligible(cause) === true;
        authenticationFailure =
          runtime.authentication?.eligible(cause) === true;
        outputExhausted = runtime.outputExhaustion?.eligible(cause) === true;
      }
      const catalogMiss =
        !singleNativeTurn &&
        runtime.catalogRetry?.eligible(agentError) === true;
      const lostCatalogResult =
        !singleNativeTurn &&
        runtime.catalogRetry?.hasPossibleEffect(agentError);
      const reportReturned =
        reservation !== null &&
        (agentError === undefined ||
          (agentError.failureClass === STRUCTURED_OUTPUT_FAILURE_CLASS &&
            !outputExhausted));
      const pausingDisposition =
        outputExhausted ||
        (authenticationFailure &&
          agentError?.failureClass !== STRUCTURED_OUTPUT_FAILURE_CLASS);
      // A continued repair never replays an invoked effect, including after
      // authentication/output pauses. Other terminal failures still fail.
      const reportLost =
        reservation !== null &&
        !reportReturned &&
        (catalogMiss ||
          lostCatalogResult ||
          (reservation.repair !== null &&
            (agentError?.recoverable === true || pausingDisposition)) ||
          (!currentInactivityFailure &&
            !availabilityFailure &&
            !authenticationFailure &&
            !outputExhausted &&
            agentError?.recoverable === true));
      retireReservation =
        reservation !== null && !reportReturned && !reportLost;
      nextRepositoryBaseline = baseline;
      if (access === "read-only" && singleAttempt) {
        // Contamination is published with retirement in one transition.
        try {
          await runtime.git.assertUnchanged(turnSnapshot);
          await runtime.git.assertUnchanged(baseline);
        } catch (cause) {
          if (cause?.code !== "ERR_READ_ONLY_REPOSITORY_CHANGED") throw cause;
          const snapshotChanges = readOnlySnapshotChanges(runtime.git, cause);
          await pause(
            "read_only_agent_mutated_repository",
            {
              code: cause.code,
              ...(snapshotChanges === null ? {} : { snapshotChanges }),
            },
            {},
            { nextActiveTurn: null },
          );
          return null;
        }
        restatementNeedsRepositoryProof = false;
      } else if (access === "read-only") {
        if (observeReadOnlyAcceptance) {
          await observeReadOnlyAcceptance(turnSnapshot, baseline);
        } else {
          await runtime.git.assertUnchanged(turnSnapshot);
          await runtime.git.assertUnchanged(
            baseline,
            observeRepositoryEntries &&
              ((selection) => {
                assertUnchangedGitMode(selection, turnGitModeFingerprint);
                observeRepositoryEntries(selection);
              }),
          );
        }
      } else {
        if (writableNoEffect) {
          try {
            await runtime.git.assertUnchanged(turnSnapshot);
            await runtime.git.assertUnchanged(baseline);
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
          nextRepositoryBaseline = await runtime.git.snapshot(
            {
              allowedPaths: baseline.allowedPaths,
              projectPath: baseline.projectPath,
            },
            observeRepositoryEntries,
          );
        }
        const reason = workspaceControlChange(
          turnSnapshot,
          nextRepositoryBaseline,
        );
        if (reason !== null) {
          await pause(reason);
          return null;
        }
        if (
          !(await verifyFinalizationGuidance({
            projectPath: nextRepositoryBaseline.projectPath,
            repositoryBaseline: nextRepositoryBaseline,
          }))
        ) {
          return null;
        }
        const contentChanged =
          baseline.contentFingerprint !==
          nextRepositoryBaseline.contentFingerprint;
        const workspaceChanged = [
          "clean",
          "trackedContentFingerprint",
          "untrackedContentFingerprint",
          "contentFingerprint",
          "indexFingerprint",
        ].some((field) => baseline[field] !== nextRepositoryBaseline[field]);
        if (reportLost && lostCatalogResult) {
          nextRepositoryBaseline = await runtime.git.reconcileInterrupted(
            turnSnapshot,
            {
              allowWorkspaceChanges: !reservation.budgetExhausted,
              allowIndexChanges: false,
            },
          );
        }
        if (workspaceChanged && !reportReturned && !reportLost) {
          const current = state();
          const contentChangingCorrection =
            contentChanged && current.workflowState === "RESOLVE_FINDINGS";
          const contentChangingLazyCheck =
            contentChanged && current.workflowState === "CHECK_AND_FIX";
          await persistReconciledWorkspace(
            contentChangingCorrection || contentChangingLazyCheck
              ? {
                  ...current,
                  workflowState: candidateCheckpoint(current.settings),
                  repositoryBaseline: nextRepositoryBaseline,
                  ...clearedCandidateAndTerminalGate(),
                  previousFindings:
                    current.findings.length === 0
                      ? current.previousFindings
                      : current.findings,
                  findings: [],
                  finalizationCorrection: null,
                  pendingFinalizationCorrection: null,
                  pendingCorrection: true,
                  availabilityCorrectionCharged:
                    current.availabilityCorrectionCharged ||
                    ((availabilityFailure ||
                      authenticationFailure ||
                      outputExhausted ||
                      inactivityFailure) &&
                      contentChangingLazyCheck) ||
                    ((authenticationFailure || outputExhausted) &&
                      contentChangingCorrection),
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
                  ...(contentChangingLazyCheck
                    ? markPendingLazyCorrectionCharged(current)
                    : {}),
                }
              : {
                  ...current,
                  repositoryBaseline: nextRepositoryBaseline,
                  ...(contentChanged
                    ? current.workflowState === "FINALIZE"
                      ? {
                          ...clearedTerminalGate(),
                          findings: [],
                          finalizationCorrection: null,
                          pendingFinalizationCorrection: null,
                          reviewReconsideration: [],
                        }
                      : {
                          ...clearedCandidateAndTerminalGate(),
                          findings: [],
                          finalizationCorrection: null,
                          pendingFinalizationCorrection: null,
                          reviewReconsideration: [],
                        }
                    : {}),
                },
            contentChangingCorrection || contentChangingLazyCheck
              ? {
                  nextCounters: {
                    ...counters(),
                    fixRounds:
                      counters().fixRounds +
                      ((contentChangingCorrection &&
                        current.pendingCorrection) ||
                      (contentChangingLazyCheck &&
                        current.availabilityCorrectionCharged)
                        ? 0
                        : contentChangingLazyCheck &&
                            current.pendingLazyCorrection?.fixRoundCharged
                          ? 0
                          : 1),
                  },
                }
              : undefined,
          );
        }
      }
      if (reportReturned || reportLost) {
        // A first expiry journaled during this invocation is durable even
        // though currentRun still reflects the turn start.
        const retainsCatalogRecovery =
          lostCatalogResult ||
          (catalogMiss &&
            (inactivityFailure ||
              (currentRun.inactivityRecovery?.role === role &&
                currentRun.inactivityRecovery.checkpoint ===
                  recoveryCheckpoint)));
        await publishResolutionReady(
          nextRepositoryBaseline,
          reportLost
            ? [
                retainsCatalogRecovery
                  ? CATALOG_RESOLUTION_DIAGNOSTIC
                  : INTERRUPTED_RESOLUTION_DIAGNOSTIC,
              ]
            : agentError === undefined
              ? classifyResult(isRecord(response) ? response.structured : null)
              : [resolutionCorrectionDiagnostic(null)],
        );
      } else if (
        retireReservation &&
        !pausingDisposition &&
        state().resolutionCorrection !== null
      ) {
        await transition({ ...state(), resolutionCorrection: null });
      }
      if ((await readCurrentInputs()) === null) {
        return null;
      }
      repositoryReconciled = true;
      if (
        reserveStagnation !== undefined &&
        (!(await verifyFinalizationGuidance()) ||
          !(await verifyStagnationInfrastructure(reserveStagnation)))
      )
        return null;
      if (catalogMiss) {
        const checkpoint = state().resolutionCorrection;
        if (
          reservation !== null &&
          checkpoint.attempts >= checkpoint.additionalAttempts + 1
        ) {
          await exhaustResolutionCorrection(checkpoint.diagnostics, {
            nextActiveTurn: null,
          });
          return null;
        }
        await pause(
          "backend_unavailable",
          {
            ...runtime.catalogRetry.details(
              role,
              reservation === null
                ? availabilityCheckpoint
                : RESOLUTION_CORRECTION_CHECKPOINT,
            ),
            resumeState: state().workflowState,
          },
          candidateInfrastructureFingerprint === undefined
            ? {}
            : {
                catalogReviewInfrastructureFingerprint:
                  candidateInfrastructureFingerprint,
              },
        );
        return null;
      }
      if (pausingDisposition) {
        // A fresh recovery failure cannot disprove an earlier unrecorded fork.
        const hasPossibleSourceForkEffect =
          (request.session?.mode === "fork" &&
            (runtime.outputExhaustion?.eligible(agentError)
              ? runtime.outputExhaustion
              : runtime.authentication
            ).hasPossibleEffect(agentError)) ||
          (recovering &&
            polishingPolicy(state().settings).primarySessionScope ===
              "checkpoint" &&
            role !== "arbiter" &&
            currentRun.sessionLineage.source !== null &&
            latestSession?.contextKey !== contextKey);
        const exhausted =
          runtime.outputExhaustion?.eligible(agentError) === true;
        await pause(
          exhausted ? "output_exhausted" : "authentication_required",
          {
            code: exhausted
              ? "ERR_OUTPUT_EXHAUSTED"
              : "ERR_AUTHENTICATION_REQUIRED",
            resumeState: state().workflowState,
            ...(exhausted ? { role, checkpoint: availabilityCheckpoint } : {}),
          },
          {
            ...exhaustedWorkspace?.state,
            ...(retireReservation ? { resolutionCorrection: null } : {}),
            ...(acknowledgedSessions.size > 0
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
                  : {}),
          },
          {
            ...exhaustedWorkspace?.options,
            retainProviderRecovery: isResolutionRestatement && exhausted,
          },
        );
        return null;
      }
      if (
        (isResolutionRestatement || reserveStagnation !== undefined) &&
        availabilityFailure
      ) {
        // Retire this turn only with its next backoff. If publication is
        // uncertain, recovery must use the journal to distinguish the attempts.
        try {
          currentRun = await runtime.availability.schedule({
            cause: agentError,
            role,
            checkpoint: recoveryCheckpoint,
            repository: baseline,
            reconciledTurn: turn,
          });
        } catch (cause) {
          protectedPublicationFailure = { cause };
          throw cause;
        }
        assertRun(currentRun);
        return availabilityRetry;
      }
      if (reserveStagnation !== undefined) {
        if (
          agentError === undefined ||
          agentError?.failureClass === STRUCTURED_OUTPUT_FAILURE_CLASS
        ) {
          await publishStagnationResult(response, agentError, outputContext, {
            acknowledgedSessions,
            contextKey,
          });
          resumedOutputCheckpoint = null;
          return true;
        }
        if (
          agentError.recoverable === true ||
          agentError.ambiguous === true ||
          inactivityFailure ||
          lostCatalogResult
        ) {
          await exhaustStagnation([INTERRUPTED_STAGNATION_DIAGNOSTIC]);
          return null;
        }
      }
      if (isResolutionRestatement && runtime.inactivity?.eligible(agentError)) {
        // Only this attempt's journaled watchdog raises this failure; retry
        // binds it durably to this exact turn, checkpoint, invocation marker
        // and content at attempt 1, failing closed on any mismatch.
        expiredRestatement = await runtime.inactivity.retry({
          repository: baseline,
          reconciledTurn: turn,
          expiredAfter: state().resolutionCorrection.restatementStartedAfter,
        });
        if (expiredRestatement) return availabilityRetry;
        await pauseRestatementInactivity();
        return null;
      }
    } finally {
      if (
        protectedPublicationFailure === null &&
        !dispositionPausePersistence &&
        !configurationChangedWithoutEffect &&
        !restatementNeedsRepositoryProof &&
        currentRun.activeTurn != null &&
        !isOwnershipFailure(agentError)
      ) {
        const completedFirstPolish =
          firstEligiblePolish &&
          repositoryReconciled &&
          agentError === undefined &&
          response?.structured?.status === "COMPLETED";
        currentRun = await finishAgentTurn(turn, {
          repositoryReconciled,
          expiredRestatement,
          completedReport: completedFirstPolish,
        });
        assertRun(currentRun);
      }
    }
    if (retryReviewTransport) {
      if (agentError !== undefined) {
        if (agentError.code === "ERR_PROJECT_CONFIGURATION_CHANGED")
          throw agentError;
        failedReviewRetry = agentError;
        throw agentError;
      }
      if (!(await runtime.reviewTransport.completedRetry()))
        throw workflowError(
          "The Reviewer reply lacks a completed retry observation and fresh child.",
          "ERR_REVIEW_TRANSPORT_BINDING",
        );
    }
    if (singleAttempt) {
      if (agentError?.code === "ERR_PROJECT_CONFIGURATION_CHANGED")
        throw agentError;
      if (
        agentError !== undefined ||
        !isRecord(response) ||
        !isRecord(response.structured)
      )
        return Object.freeze({ output: null });
      const sessionId = response.sessionId;
      if (!acknowledgedSessions.has(sessionId)) {
        if (
          typeof sessionId !== "string" ||
          sessionId.length === 0 ||
          sessionId === currentRun.sessionLineage.source ||
          currentRun.sessionLineage.children.some(
            (child) => child.sessionId === sessionId,
          )
        )
          return Object.freeze({ output: null });
        await recordSession(role, sessionId, undefined, contextKey);
      }
      return Object.freeze({ output: response.structured });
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
          outputContext.contract.startsWith("lazy-")
            ? { field: "result", constraint: "provider-structured-output" }
            : undefined,
        );
      }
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
          checkpoint: recoveryCheckpoint,
          repository: state().repositoryBaseline,
        });
        return availabilityRetry;
      }
      unclassifiedRoleFailure = agentError;
      throw agentError;
    }
    if (!isRecord(response) || !isRecord(response.structured)) {
      throw outputContext === undefined
        ? workflowError(
            `${role} returned no structured result.`,
            "ERR_INVALID_POLISHING_OUTPUT",
          )
        : invalidRoleOutput(
            `${role} returned no structured result.`,
            outputContext,
          );
    }
    resumedOutputCheckpoint = null;
    await recordSession(
      role,
      response.sessionId,
      acknowledgedSessions.has(response.sessionId)
        ? response.sessionId
        : freshSession
          ? undefined
          : previousSession,
      contextKey,
    );
    if (state().authenticationSourceForkRecovery !== null) {
      await transition({
        ...state(),
        authenticationSourceForkRecovery: null,
      });
    }
    return reportWorkspaceChange
      ? Object.freeze({
          output: response.structured,
          workspaceChanged:
            baseline.contentFingerprint !==
            nextRepositoryBaseline.contentFingerprint,
        })
      : response.structured;
  }

  async function persistEdit(
    authorization,
    reason,
    {
      nextPipelineState = state(),
      nextCounters = counters(),
      nextHashes = currentRun.hashes,
      inputRequest: requestedInputRequest,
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
        pause: { reason, authorizationId: authorization.id, inputRequest },
        publicActivity,
      },
    );
  }

  async function prepareEdit(actionName, suspendedState, reason, options) {
    return runtime.clarifications.prepareEdit({
      artifactRoot: state().clarificationRoot,
      transcriptPath: state().clarificationPath,
      expectedHash:
        options?.expectedHash ?? currentRun.hashes.executionClarifications,
      suspendedState,
      action: actionName,
      persistPendingEdit: (authorization) =>
        persistEdit(authorization, reason, options),
    });
  }

  async function consumeEdit(result) {
    const current = state();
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
    const resumedState = bootstrapDecision
      ? clearedWorkState(current, { clearBootstrap: true })
      : current;
    await transition(
      {
        ...resumedState,
        workflowState: result.suspendedState,
        pendingEdit: null,
        proactiveClarificationComplete:
          result.action === "proactive-clarification"
            ? true
            : current.proactiveClarificationComplete,
        clarificationFrozen: false,
        refreezeRequired: bootstrapDecision,
        workerSummary: bootstrapDecision ? null : resumedState.workerSummary,
        reviewerSummary: bootstrapDecision
          ? null
          : resumedState.reviewerSummary,
        resolvedSummary: bootstrapDecision
          ? null
          : resumedState.resolvedSummary,
        bootstrapDisagreement: bootstrapDecision
          ? null
          : resumedState.bootstrapDisagreement,
        bootstrapArbitrationUsed: bootstrapDecision
          ? false
          : resumedState.bootstrapArbitrationUsed,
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

  async function requestEdit(actionName, suspendedState, reason, options) {
    const authorization = await prepareEdit(
      actionName,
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
    return (
      editorResult.result.changed || actionName === "proactive-clarification"
    );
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
    { settlement, workReport = null } = {},
  ) {
    if (settlement === undefined)
      return appendClarification({
        kind: "product-decision",
        questions: [],
        decision,
        suspendedState,
        workReport,
      });
    const number = settlement.number;
    const transcript = await runtime.clarifications.appendProductDecision({
      artifactRoot: state().clarificationRoot,
      transcriptPath: state().clarificationPath,
      expectedHash: settlement.expectedHash,
      number,
      ...decision,
      ...(settlement.resultHash === null
        ? {}
        : { resultHash: settlement.resultHash }),
      async persistAppend({ hash }) {
        if (settlement.resultHash === hash) return;
        await transition({
          ...state(),
          resolutionCorrection: {
            ...state().resolutionCorrection,
            productDecision: { ...settlement, resultHash: hash },
          },
        });
      },
    });
    const authorization = await publishProductDecision(
      decision,
      suspendedState,
      workReport,
      transcript,
      number,
    );
    const result = await runtime.clarifications.openEditor(authorization, {
      consumePendingEdit: consumeEdit,
    });
    return result.status !== "WAITING_FOR_USER" && result.result.changed;
  }

  async function publishProductDecision(
    decision,
    suspendedState,
    workReport,
    transcript,
    number,
  ) {
    const workReports =
      workReport === null
        ? state().workReports
        : retainWorkReport(state().workReports, workReport);
    const bootstrapDecision = suspendedState === "BOOTSTRAP";
    return prepareEdit(
      "product-decision",
      suspendedState,
      "product_decision_required",
      {
        expectedHash: transcript.hash,
        inputRequest: productDecisionInputRequest(decision),
        nextPipelineState: {
          ...clearedWorkState(state(), { clearBootstrap: bootstrapDecision }),
          workReports,
          pendingClarificationAppend: null,
          clarificationFrozen: false,
          refreezeRequired: false,
          resolvedSummary: null,
          bootstrapDisagreement: null,
          bootstrapArbitrationUsed: false,
        },
        nextCounters: {
          ...counters(),
          productDecisions: number,
          ...(bootstrapDecision ? { fixRounds: 0, correctionRounds: 0 } : {}),
        },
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

  async function inspectEffectiveInfrastructure({
    preserveCheckpoint = true,
    nextActiveTurn,
  } = {}) {
    const current = state();
    if (current.validationInfrastructure === null) return null;
    try {
      return await validationInfrastructureFingerprint([
        ...new Set([
          ...current.validationInfrastructure,
          ...(current.finalizationResult?.validationInfrastructure ?? []),
        ]),
      ]);
    } catch (cause) {
      if (!preserveCheckpoint) throw cause;
      await pause(
        "unsafe_git_state",
        { code: "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED" },
        {},
        { nextActiveTurn },
      );
      return undefined;
    }
  }

  async function inspectAppendCheckpoint() {
    assertRun(currentRun);
    const { pendingClarificationAppend: pending, stagnationCorrection } =
      state();
    const infrastructureFingerprint = await inspectEffectiveInfrastructure({
      preserveCheckpoint: pending !== null || stagnationCorrection !== null,
    });
    if (infrastructureFingerprint === undefined) return null;
    if (
      (pending !== null &&
        infrastructureFingerprint !==
          pending.checkpoint.infrastructureFingerprint) ||
      (stagnationCorrection !== null &&
        infrastructureFingerprint !==
          stagnationCorrection.infrastructureFingerprint)
    ) {
      await pause("unsafe_git_state", {
        code: "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
      });
      return null;
    }
    const input = await readCurrentInputs({ allowPendingAppend: true });
    if (
      input === null ||
      !(await verifyPersistedRepository()) ||
      !(await verifyFinalizationGuidance())
    )
      return null;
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
        payload.number ??
        counters()[
          payload.kind === "questions"
            ? "clarificationRounds"
            : "productDecisions"
        ] + 1,
      expectedHash:
        payload.expectedHash ?? currentRun.hashes.executionClarifications,
      checkpoint: {
        workflowState: state().workflowState,
        infrastructureFingerprint: inspected.infrastructureFingerprint,
        suspendedState: payload.suspendedState,
        fingerprint: appendCheckpointFingerprint(
          currentRun,
          state().workflowState,
        ),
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
      await invalidateInputs(
        "clarifications_changed",
        "Polishing clarification changed outside an authorized window.",
      );
      return false;
    }
    const readback = await inspectAppendCheckpoint();
    if (readback === null) return false;
    if (readback.clarification.hash !== transcript.hash) {
      await invalidateInputs(
        "clarifications_changed",
        "Polishing clarification changed outside an authorized window.",
      );
      return false;
    }
    const authorization = decision
      ? await publishProductDecision(
          intent.decision,
          intent.checkpoint.suspendedState,
          intent.checkpoint.workReport,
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

  async function writeContext(path, content) {
    await runtime.writeRunArtifact({ path, content: `${content.trim()}\n` });
  }

  async function contentFingerprint() {
    return runtime.git.contentFingerprint({
      allowedPaths: state().repositoryBaseline.allowedPaths,
      projectPath: state().repositoryBaseline.projectPath,
    });
  }

  async function inspectValidationPath(path, projectPath, git = runtime.git) {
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
    return git.inspectPath({ path, projectPath });
  }

  async function validationInfrastructureFingerprint(
    paths,
    projectPath = state().repositoryBaseline.projectPath,
    git = runtime.git,
  ) {
    const guidance = state().finalizationGuidance;
    if (guidance?.selection === "file" && paths.includes(guidance.skillPath)) {
      const file = await inspectValidationPath(
        guidance.skillPath,
        projectPath,
        git,
      );
      if (!file.exists) {
        throw workflowError("Frozen finalization guidance is missing.");
      }
      const infrastructure = await git.validationInfrastructureFingerprint({
        paths: paths.filter((path) => path !== guidance.skillPath),
        projectPath,
      });
      return sha256(
        JSON.stringify({ infrastructure, finalizationFile: file.fingerprint }),
      );
    }
    return git.validationInfrastructureFingerprint({
      paths,
      projectPath,
    });
  }

  function correctionMatchesContext(correction, context) {
    return (
      correction.role === context.role &&
      correction.phase === context.phase &&
      correction.contract === context.contract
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

  function finalizationCorrectionAttempt(
    context,
    fingerprint,
    gitModeFingerprint,
  ) {
    const correction = state().finalizationCorrection;
    return correction !== null &&
      correction.contentFingerprint === fingerprint &&
      (correction.gitModeFingerprint === undefined ||
        gitModeFingerprint === undefined ||
        correction.gitModeFingerprint === gitModeFingerprint) &&
      correctionMatchesContext(correction, context)
      ? correction
      : undefined;
  }

  function pendingFinalizationCorrection(context, guidance, fingerprint) {
    const correction = state().pendingFinalizationCorrection;
    return correction !== null &&
      correction.contentFingerprint === fingerprint &&
      correction.guidance === guidance &&
      correctionMatchesContext(correction, context)
      ? { ...correction, ...finalizationDiagnostic(correction) }
      : undefined;
  }

  async function inspectReviewTransportScope(expected) {
    const { drift } = await inspectCurrentInputs();
    if (drift !== undefined) return { drift };
    const guidance = await inspectFrozenGuidance();
    if (guidance !== null) return guidance;
    const baseline = state().repositoryBaseline;
    let gitModeFingerprint;
    try {
      await runtime.git.assertUnchanged(baseline, (selection) => {
        gitModeFingerprint = selection.gitModeFingerprint;
      });
    } catch (cause) {
      if (cause?.code !== "ERR_READ_ONLY_REPOSITORY_CHANGED") throw cause;
      const snapshotChanges = readOnlySnapshotChanges(runtime.git, cause);
      return {
        reason: "read_only_agent_mutated_repository",
        details: {
          code: cause.code,
          ...(snapshotChanges === null ? {} : { snapshotChanges }),
        },
      };
    }
    const scope = {
      gitModeFingerprint,
      validationInfrastructureFingerprint:
        await validationInfrastructureFingerprint(
          state().validationInfrastructure,
        ),
    };
    if (expected === undefined && !validReviewTransportScope(scope))
      return { unavailable: true };
    if (
      !validReviewTransportScope(scope) ||
      (expected !== undefined && !isDeepStrictEqual(expected, scope))
    )
      return {
        reason: "unsafe_git_state",
        details: { code: "ERR_REVIEW_TRANSPORT_SCOPE_CHANGED" },
      };
    return { scope };
  }

  async function settleReviewTransportDrift(inspected) {
    const active = currentRun.activeTurn !== null;
    if (inspected.drift !== undefined) {
      await invalidateInputs(
        inspected.drift,
        "Frozen Polishing inputs changed at the Reviewer checkpoint.",
        { retireTurn: active },
      );
    } else {
      await pause(
        inspected.reason,
        inspected.details,
        {},
        { nextActiveTurn: null },
      );
    }
  }

  async function verifyReviewTransportScope(scope) {
    const inspected = await inspectReviewTransportScope(scope);
    if (inspected.scope !== undefined) return true;
    await settleReviewTransportDrift(inspected);
    return false;
  }

  async function reviewCorrectionScope(current, fingerprint) {
    return Object.freeze({
      attempt: 1,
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
      contentFingerprint: current.finalizedFingerprint,
      validationInfrastructureFingerprint:
        current.finalizationResult.validationInfrastructureFingerprint,
    });
  }

  function reviewCorrectionMatchesScope(correction, scope) {
    return (
      correction !== null &&
      correction.attempt === scope.attempt &&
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
    return {
      attempt: 1,
      fixRoundCharged: false,
      phase,
      contentFingerprint: current.repositoryBaseline.contentFingerprint,
      validationInfrastructureFingerprint: inspectedValidationFingerprint,
    };
  }

  function lazyCorrectionMatchesScope(correction, scope) {
    return (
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

  async function validateValidationInventory(result, context) {
    if (!Array.isArray(result.validationInfrastructure)) {
      return result;
    }
    for (const [index, path] of result.validationInfrastructure.entries()) {
      let inspection;
      try {
        inspection = await inspectValidationPath(
          path,
          state().repositoryBaseline.projectPath,
        );
      } catch (cause) {
        if (!INVALID_BOOTSTRAP_PATH_CODES.has(cause?.code)) {
          throw cause;
        }
        throw invalidRoleOutput(
          "Validation infrastructure path is unsafe.",
          context,
          {
            field: `validationInfrastructure[${index}]`,
            constraint: "existing-canonical-repository-file",
          },
        );
      }
      if (
        !isRecord(inspection) ||
        inspection.exists !== true ||
        inspection.kind !== "file" ||
        inspection.relativePath !== path
      ) {
        throw invalidRoleOutput(
          "Validation infrastructure path is not a canonical repository file.",
          context,
          {
            field: `validationInfrastructure[${index}]`,
            constraint: "existing-canonical-repository-file",
          },
        );
      }
    }
    const resolvedInventory = result.status === "READY";
    if (
      resolvedInventory &&
      state().trustedValidation.commands.some(
        ({ command }) =>
          !result.requiredChecks.some(
            (required) => required.command === command,
          ),
      )
    ) {
      throw invalidRoleOutput(
        "Bootstrap validation inventory omits a runner-trusted command.",
        context,
        {
          field: "requiredChecks",
          constraint: "includes-runner-trusted-commands",
        },
      );
    }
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
    if (overflowsSelectedGuidance) {
      throw invalidRoleOutput(
        "Bootstrap validation inventory has no capacity for frozen finalization guidance.",
        context,
        {
          field: "validationInfrastructure",
          constraint: "includes-frozen-finalization-guidance",
        },
      );
    }
    return result;
  }

  async function runBootstrapContract({
    role,
    schema,
    checkpoint,
    recoveryContext = "",
    buildPrompt,
    normalize,
    deferCorrectionClear = false,
  }) {
    const context = roleOutputContextFor(role, schema, checkpoint);
    while (true) {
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
              : `${prompt}\n\n${BOOTSTRAP_CORRECTION_INSTRUCTIONS}\n\nCorrection diagnostic:\n${JSON.stringify(correction, null, 2)}`;
          },
          { checkpoint, recoveryContext },
        );
        if (output === null) {
          return null;
        }
        if (!(await verifyFinalizationGuidance())) return null;
        const result = await validateValidationInventory(
          normalize(output),
          context,
        );
        if (correction !== undefined && !deferCorrectionClear) {
          await transition({
            ...state(),
            pendingBootstrapCorrection: null,
          });
        }
        return result;
      } catch (cause) {
        if (
          cause?.code !== "ERR_INVALID_POLISHING_OUTPUT" ||
          !isOutputDiagnostic(cause.diagnostic)
        ) {
          throw cause;
        }
        if (bootstrapCorrectionAttempt(context) !== undefined) {
          throw cause;
        }
        const diagnostic = outputDiagnostic(cause, context);
        const correction = { attempt: 1, ...diagnostic };
        await transition(
          {
            ...state(),
            bootstrapCorrections: [...state().bootstrapCorrections, correction],
            pendingBootstrapCorrection: correction,
          },
          {
            publicActivity: activity(
              context.role,
              context.phase,
              "bootstrap-correction",
              `${context.role} must correct ${context.contract} field ${diagnostic.field}.`,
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
    assertTrustedValidationInventory(result);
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
    return {
      requiredChecks: result.requiredChecks,
      validationInfrastructure,
      validationInfrastructureFingerprint:
        await validationInfrastructureFingerprint(validationInfrastructure),
      validationMigrationPending: false,
    };
  }

  function invalidatedLegacyValidation(current) {
    return {
      ...current,
      ...clearedCandidateAndConfirmationGate(current),
      ...clearedTerminalGate(),
      finalizationCorrection: null,
      pendingFinalizationCorrection: null,
      previousFindings:
        current.findings.length === 0
          ? current.previousFindings
          : current.findings,
      findings: [],
      pendingDisputes: [],
      reviewReconsideration: [],
    };
  }

  async function prepareCapabilityDiscovery() {
    const current = state();
    if (
      current.validationMigrationPending ||
      current.pendingEdit !== null ||
      ["WAITING_FOR_USER", "DONE", "FAILED", "CANCELED"].includes(
        current.workflowState,
      ) ||
      ![current.workerValidation, current.reviewerValidation].some(
        (value) => value !== null && value.capabilityRequirements === null,
      )
    )
      return false;
    if (current.resolvedSummary === null) {
      if (interruptedTurn !== null) {
        if (!interruptedRepositoryReconciled) return false;
        // Settle the old read-only role before restarting independent discovery.
        currentRun = await runtime.finishAgentTurn(interruptedTurn);
        assertRun(currentRun);
        interruptedTurn = null;
        interruptedRepositoryReconciled = false;
      }
      await transition({
        ...current,
        workerSummary: null,
        reviewerSummary: null,
        workerValidation: null,
        reviewerValidation: null,
        bootstrapDisagreement: null,
        bootstrapArbitrationUsed: false,
      });
    } else if (
      effectivePolishingCheckpoint(currentRun) === "HANDOFF" ||
      interruptedTurn !== null
    ) {
      // Inspect consumed staging and reconcile interrupted permissions before
      // invalidating their evidence or correction markers.
      await transition({ ...current, validationMigrationPending: true });
    } else {
      await transition({
        ...invalidatedLegacyValidation(current),
        validationMigrationPending: true,
        validationMigrationDisagreement: null,
        workflowState:
          current.workflowState === "POLISH"
            ? "POLISH"
            : candidateCheckpoint(current.settings),
      });
    }
    return true;
  }

  async function prepareValidationMigrationResume() {
    const current = state();
    if (
      !current.validationMigrationPending ||
      current.workflowState !== "WAITING_FOR_USER" ||
      effectivePolishingCheckpoint(currentRun) === "HANDOFF" ||
      current.pendingEdit !== null ||
      currentRun.modelCatalogResume != null ||
      (currentRun.pause?.code !== undefined &&
        currentRun.pause.code === runtime.catalogRetry?.code) ||
      (!RETRYABLE_CHECKPOINT_PAUSES.has(currentRun.pause?.reason) &&
        currentRun.pause?.reason !== "finalization_evidence_rejected" &&
        !(
          resumeAction !== null &&
          ["fix_limit_reached", "no_progress"].includes(
            currentRun.pause?.reason,
          )
        ))
    ) {
      return false;
    }
    const resumePolishing =
      currentRun.pause?.resumeState === "POLISH" &&
      current.finalizationResult === null;
    const additionalFixRounds =
      resumeAction?.type === "extra-fix-rounds"
        ? current.additionalFixRounds + resumeAction.amount
        : current.additionalFixRounds;
    await transition(
      {
        ...invalidatedLegacyValidation(current),
        workflowState: resumePolishing
          ? "POLISH"
          : candidateCheckpoint(current.settings),
        additionalFixRounds,
      },
      {
        pause: null,
        publicActivity: activity(
          "runner",
          "migration",
          "validation-invalidated",
          "Legacy validation evidence invalidated before resume.",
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
      effectivePolishingCheckpoint(currentRun) === "HANDOFF" ||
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
    const result = await runBootstrapContract({
      role,
      schema: BOOTSTRAP_SCHEMA,
      checkpoint: "validation-migration",
      recoveryContext: workContext({ includePolishSummary: true }),
      buildPrompt: (evidence) => `${BOOTSTRAP_INSTRUCTIONS}

This is a versioned-state migration checkpoint. Treat every persisted legacy check, path, fingerprint, and aggregate validation result as provisional. Independently rediscover the complete current validation inventory from repository evidence before work can advance.

${finalizationBootstrapInstructions(state().finalizationGuidance)}

${trustedValidationInstructions()}

${PRODUCT_DECISION_INSTRUCTIONS}

${evidence}`,
      normalize: (output) =>
        normalizeValidationMigrationRoleOutput(
          output,
          role,
          state().trustedValidation.commands,
        ),
    });
    if (result === null) {
      return false;
    }
    if (result.status === "CAPACITY_EXHAUSTED") {
      return pauseForBootstrapCapacity(role, result);
    }
    await transition(
      {
        ...state(),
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

  async function completeValidationMigration(actor, workReport = null) {
    const validation = await establishedValidation();
    await transition(
      {
        ...state(),
        ...validation,
        workReports:
          workReport === null
            ? state().workReports
            : retainWorkReport(state().workReports, workReport),
        pendingBootstrapCorrection: null,
        validationMigrationDisagreement: null,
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
      recoveryContext: workContext({ includePolishSummary: true }),
      buildPrompt: (evidence) => `${BOOTSTRAP_RECONCILIATION_INSTRUCTIONS}

Reconcile only the independently rediscovered validation requirements. Legacy validation evidence is provisional and must not be selected.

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
    if (result.status === "RESOLVED") {
      return completeValidationMigration("worker");
    }
    if (!polishingPolicy(state().settings).bootstrapArbitration) {
      await pause("bootstrap_disagreement", {
        resumeState: state().workflowState,
      });
      return false;
    }
    await transition(
      {
        ...state(),
        validationMigrationDisagreement: result.disagreement,
      },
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
    if (!polishingPolicy(state().settings).bootstrapArbitration)
      return reconcileValidationMigration();
    const arbitration = await runBootstrapContract({
      role: "arbiter",
      schema: BOOTSTRAP_ARBITRATION_SCHEMA,
      checkpoint: "validation-migration",
      recoveryContext: workContext({ includePolishSummary: true }),
      deferCorrectionClear: true,
      buildPrompt: (evidence) => `${BOOTSTRAP_ARBITRATION_INSTRUCTIONS}

Resolve only this validation-inventory migration disagreement. Legacy validation evidence is provisional and must not be selected.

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
    return completeValidationMigration("arbiter", {
      phase: "ARBITRATE_VALIDATION_MIGRATION",
      arbitration: {
        direction: arbitration.direction,
        rationale: arbitration.rationale,
      },
    });
  }

  async function runValidationMigration() {
    if (state().pendingFinalizationCorrection !== null) {
      // The interrupted read-only turn is retired before its permission marker.
      await transition({
        ...invalidatedLegacyValidation(state()),
        workflowState: candidateCheckpoint(state().settings),
      });
    }
    if (
      state().workerValidation === null ||
      state().workerValidation.capabilityRequirements === null
    ) {
      return rediscoverValidationRole("worker");
    }
    if (!polishingPolicy(state().settings).independentBootstrap)
      return completeValidationMigration("worker");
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

  async function resolveFinalizationGuidance(policy) {
    if (policy === "none") {
      return createFinalizationGuidanceDecision({ configuredPolicy: policy });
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

  // Non-publishing frozen-guidance inspection; returns the drift stop or null.
  async function inspectFrozenGuidance(
    projectPath = state().repositoryBaseline?.projectPath,
    git = runtime.git,
  ) {
    const guidance = state().finalizationGuidance;
    if (!["skill", "file"].includes(guidance?.selection)) return null;
    const guidanceDrift = (reason, details) =>
      Object.freeze({ reason, details });
    let inspection;
    try {
      inspection = await inspectValidationPath(
        guidance.skillPath,
        projectPath,
        git,
      );
    } catch (cause) {
      return guidanceDrift("finalization_skill_invalid", {
        code: diagnosticCode(cause, "ERR_FINALIZATION_GUIDANCE_INVALID"),
        explanation:
          "The frozen finalization guidance path is no longer safe or canonical. Repair it and start a new run.",
        evidence: [guidance.skillPath],
        skillPath: guidance.skillPath,
      });
    }
    if (
      inspection.exists !== true ||
      inspection.kind !== "file" ||
      inspection.relativePath !== guidance.skillPath
    ) {
      const missing = inspection.exists !== true;
      return guidanceDrift(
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
    }
    let fingerprint;
    try {
      fingerprint =
        guidance.selection === "file"
          ? inspection.fingerprint
          : await validationInfrastructureFingerprint(
              [guidance.skillPath],
              projectPath,
              git,
            );
    } catch (cause) {
      return guidanceDrift("finalization_skill_invalid", {
        code: diagnosticCode(cause, "ERR_FINALIZATION_GUIDANCE_INVALID"),
        explanation:
          "The frozen finalization guidance could not be fingerprinted safely. Repair it and start a new run.",
        evidence: [guidance.skillPath],
        skillPath: guidance.skillPath,
      });
    }
    if (fingerprint !== guidance.selectedFileFingerprint) {
      return guidanceDrift("finalization_skill_invalid", {
        code: "ERR_FINALIZATION_GUIDANCE_CHANGED",
        explanation:
          "The frozen finalization guidance content changed. Start a new run to resolve and review the updated guidance.",
        evidence: [guidance.skillPath],
        skillPath: guidance.skillPath,
      });
    }
    return null;
  }

  async function verifyFinalizationGuidance({
    projectPath = state().repositoryBaseline?.projectPath,
    repositoryBaseline,
    nextActiveTurn,
  } = {}) {
    const drift = await inspectFrozenGuidance(projectPath);
    if (drift === null) return true;
    const pauseForGuidance = async (reason, details) => {
      const current = state();
      // An unsettled finding-resolution checkpoint keeps its original baseline,
      // blockers, and accounting; its unreconciled turn is never charged.
      const adoptBaseline =
        repositoryBaseline !== undefined &&
        current.resolutionCorrection === null;
      const contentChanged =
        adoptBaseline &&
        current.repositoryBaseline !== null &&
        current.repositoryBaseline.contentFingerprint !==
          repositoryBaseline.contentFingerprint;
      await transition(
        {
          ...current,
          ...(contentChanged
            ? {
                ...clearedCandidateAndTerminalGate(),
                previousFindings:
                  current.findings.length === 0
                    ? current.previousFindings
                    : current.findings,
                findings: [],
                finalizationCorrection: null,
                pendingFinalizationCorrection: null,
                reviewReconsideration: [],
              }
            : {}),
          ...(adoptBaseline ? { repositoryBaseline } : {}),
          workflowState: "WAITING_FOR_USER",
        },
        {
          pause: { ...details, reason },
          nextActiveTurn,
          publicActivity: activity(
            "runner",
            "polishing",
            "paused",
            `Polishing paused: ${reason}.`,
          ),
        },
      );
      return false;
    };
    return pauseForGuidance(drift.reason, drift.details);
  }

  async function prepareFinalizationGuidance() {
    const current = state();
    if (
      !current.preflightComplete ||
      ["DONE", "FAILED", "CANCELED", "HANDOFF"].includes(
        effectivePolishingCheckpoint(currentRun),
      )
    ) {
      return true;
    }
    const deferInterruptedVerification =
      current.finalizationGuidance !== null &&
      interruptedTurn !== null &&
      interruptedTurnIsWritable(interruptedTurn);
    if (current.finalizationGuidance === null) {
      const guidance = await resolveFinalizationGuidance(
        current.settings.finalization,
      );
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
    if (deferInterruptedVerification) return true;
    return verifyFinalizationGuidance();
  }

  function fixBudget() {
    return state().settings.maxFixRounds + state().additionalFixRounds;
  }

  function activeBlockers() {
    return resolutionBlockers(state());
  }

  function priorFindingDecisions(ids) {
    const wanted = ids === undefined ? null : new Set(ids);
    const includes = ({ findingId }) =>
      wanted === null || wanted.has(findingId);
    return {
      disputes: state().disputeHistory.filter(includes),
      arbitrations: state().findingArbitrations.filter(includes),
      overrides: state().findingOverrides.filter(includes),
    };
  }

  function findingOverrideApplies(
    findingId,
    fingerprint,
    overrides = state().findingOverrides,
  ) {
    return overrides.some(
      (entry) =>
        entry.findingId === findingId && entry.fingerprint === fingerprint,
    );
  }

  function validationRejectionIsOverridden(
    findings,
    fingerprint,
    overrides = state().findingOverrides,
  ) {
    return (
      findings.length > 0 &&
      findings.every(({ id }) =>
        findingOverrideApplies(id, fingerprint, overrides),
      )
    );
  }

  async function routeFinalizationRejection(result, fingerprint) {
    const current = state();
    if (
      result.validationChange !== "REJECTED" ||
      (polishingPolicy(current.settings).independentReview &&
        validationRejectionIsOverridden(result.findings, fingerprint))
    ) {
      return false;
    }
    const findings = result.findings.filter(
      ({ id }) =>
        !polishingPolicy(current.settings).independentReview ||
        !findingOverrideApplies(id, fingerprint),
    );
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
        previousFindings: result.findings,
        workReports: reviewReportHistory(result),
        pendingDisputes: [],
        reviewReconsideration: [],
        pendingCorrection: false,
        ...(pure
          ? {}
          : {
              correctionHistory: progress.history,
              sameFindingRounds: progress.sameFindingRounds,
              blockedSinceStagnation: progress.blockedSinceStagnation,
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

  function latestFindingEntries(entries) {
    const byFinding = new Map();
    for (const entry of entries) {
      byFinding.delete(entry.findingId);
      byFinding.set(entry.findingId, entry);
    }
    return [...byFinding.values()];
  }

  function compactFindingDecisions(
    current,
    updates = {},
    { additionalDisputeHistory = [], overflowCode } = {},
  ) {
    const next = { ...current, ...updates };
    const disputeCounts = { ...next.disputeCounts };
    let disputeHistory = [...next.disputeHistory];
    let findingArbitrations = latestFindingEntries(next.findingArbitrations);
    let findingOverrides = latestFindingEntries(next.findingOverrides);
    const protectedIds = new Set([
      ...next.findings.map(({ id }) => id),
      ...next.previousFindings.map(({ id }) => id),
      ...next.pendingDisputes.map(({ findingId }) => findingId),
      ...next.reviewReconsideration,
    ]);
    const recordedIds = new Set([
      ...protectedIds,
      ...disputeHistory.map(({ findingId }) => findingId),
      ...findingArbitrations.map(({ findingId }) => findingId),
      ...findingOverrides.map(({ findingId }) => findingId),
    ]);
    for (const findingId of Object.keys(disputeCounts)) {
      if (!recordedIds.has(findingId)) {
        delete disputeCounts[findingId];
      }
    }
    const orderedIds = [
      ...new Set([
        ...Object.keys(disputeCounts),
        ...disputeHistory.map(({ findingId }) => findingId),
        ...findingArbitrations.map(({ findingId }) => findingId),
        ...findingOverrides.map(({ findingId }) => findingId),
      ]),
    ];
    const historyCapacity = disputeHistoryCapacity(next.settings);
    const capacityExceeded = () =>
      orderedIds.length > MAX_DIAGNOSTIC_ITEMS ||
      Object.keys(disputeCounts).length > MAX_DIAGNOSTIC_ITEMS ||
      disputeHistory.length + additionalDisputeHistory.length >
        historyCapacity ||
      !disputeHistoryFits([...disputeHistory, ...additionalDisputeHistory]) ||
      findingArbitrations.length > MAX_DIAGNOSTIC_ITEMS ||
      findingOverrides.length > MAX_DIAGNOSTIC_ITEMS;
    while (capacityExceeded()) {
      const removableIndex = orderedIds.findIndex(
        (findingId) => !protectedIds.has(findingId),
      );
      if (removableIndex === -1) {
        throw workflowError(
          overflowCode === "ERR_INVALID_POLISHING_OUTPUT"
            ? "Polishing dispute evidence exceeds its durable history limit."
            : "Polishing finding-decision capacity is exhausted.",
          overflowCode,
        );
      }
      const [findingId] = orderedIds.splice(removableIndex, 1);
      delete disputeCounts[findingId];
      disputeHistory = disputeHistory.filter(
        (entry) => entry.findingId !== findingId,
      );
      findingArbitrations = findingArbitrations.filter(
        (entry) => entry.findingId !== findingId,
      );
      findingOverrides = findingOverrides.filter(
        (entry) => entry.findingId !== findingId,
      );
    }
    return {
      disputeCounts,
      disputeHistory,
      findingArbitrations,
      findingOverrides,
    };
  }

  function correctionUpdate({ fingerprint, finalizationIssueIds, findingIds }) {
    const current = state();
    if (!current.pendingCorrection) {
      return Object.freeze({
        counters: counters(),
        history: current.correctionHistory,
        sameFindingRounds: current.sameFindingRounds,
        blockedSinceStagnation: current.blockedSinceStagnation,
      });
    }
    const correctionRounds = counters().correctionRounds + 1;
    const findingSet = new Set(findingIds);
    const sameFindingRounds = Object.fromEntries(
      findingIds.map((id) => [id, (current.sameFindingRounds[id] ?? 0) + 1]),
    );
    for (const id of Object.keys(current.sameFindingRounds)) {
      if (!findingSet.has(id)) {
        delete sameFindingRounds[id];
      }
    }
    return Object.freeze({
      counters: { ...counters(), correctionRounds },
      history: [
        ...current.correctionHistory,
        {
          round: correctionRounds,
          fingerprint,
          finalizationIssueIds,
          findingIds,
        },
      ].slice(-MAX_DIAGNOSTIC_ITEMS),
      sameFindingRounds,
      blockedSinceStagnation: current.blockedSinceStagnation + 1,
    });
  }

  function exhaustedStableFindingIds(findings = state().findings) {
    return findings
      .map(({ id }) => id)
      .filter(
        (id) =>
          (state().sameFindingRounds[id] ?? 0) >=
          state().settings.maxSameFindingRounds,
      );
  }

  function terminalProofPaths(current) {
    const root = current.repositoryBaseline.projectPath;
    const guidance = current.finalizationGuidance;
    const selectedFile = guidance?.selection === "file";
    const policy = selectedFile ? guidance.configuredPolicy : "auto";
    const protectedPaths = runtime.protectedInputPaths({
      guidancePath: selectedFile
        ? policy === "auto"
          ? guidance.skillPath
          : policy
        : null,
      policy,
    });
    return {
      task_input_changed: Object.values(POLISHING_TASK_INPUTS).map(
        ({ filename }) => join(currentRun.taskPath, filename),
      ),
      clarifications_changed: [current.clarificationPath],
      guidance:
        guidance?.selection === "skill"
          ? [resolve(root, guidance.skillPath)]
          : protectedPaths.guidance,
      project_configuration_changed: protectedPaths.configuration,
      validation: current.finalizationResult.validationInfrastructure
        .filter((path) => !path.startsWith("finalization://"))
        .map((path) => resolve(root, path)),
    };
  }

  function assertUnchangedGitMode(selection, expectedFingerprint) {
    if (selection?.gitModeFingerprint !== expectedFingerprint)
      throw workflowError(
        "Repository Git modes changed during a read-only turn.",
        "ERR_READ_ONLY_REPOSITORY_CHANGED",
      );
  }

  async function captureTerminalAcceptance(current, turnSnapshot, baseline) {
    const { discover, scopePaths } = completionScope(current);
    const observation = await runtime.git.beginPolishingAcceptance({
      expected: baseline,
      scopePaths,
    });
    let selection;
    await runtime.git.assertUnchanged(turnSnapshot);
    await runtime.git.assertUnchanged(baseline, (entries) => {
      selection = entries;
    });
    assertUnchangedGitMode(
      selection,
      current.finalizationResult.gitModeFingerprint,
    );
    return { observation, discover, selection };
  }

  function completionScope(current) {
    const root = current.repositoryBaseline.projectPath;
    const checks = current.finalizationResult;
    const paths = terminalProofPaths(current);
    return {
      scopePaths: Object.values(paths)
        .flat()
        .filter((path) => path !== root && isWithin(root, path))
        .map((path) => relative(root, path)),
      async discover(git, createBindings) {
        const scope = {};
        const guidanceDrift = () => ({
          reason: "guidance",
          details: {
            reason: "finalization_skill_invalid",
            details: {
              code: "ERR_FINALIZATION_GUIDANCE_CHANGED",
              explanation:
                "The frozen finalization guidance changed. Start a new run to review the updated guidance.",
              evidence: [current.finalizationGuidance.skillPath],
              skillPath: current.finalizationGuidance.skillPath,
            },
          },
        });
        async function bind(reason) {
          const binding = createBindings("ERR_POLISHING_COMPLETION_DRIFT");
          for (const path of paths[reason])
            await binding.bind(path, { bytes: true });
          scope[reason] = binding;
        }
        try {
          await bind("task_input_changed");
          await bind("clarifications_changed");
        } catch {
          const input = await inspectCurrentInputs();
          return { drift: { reason: input.drift ?? "task_input_changed" } };
        }
        const inputs = await inspectCurrentInputs();
        if (inputs.drift) return { drift: { reason: inputs.drift } };
        try {
          await bind("guidance");
        } catch {
          return { drift: guidanceDrift() };
        }
        const guidance = await inspectFrozenGuidance(root, git);
        if (guidance !== null)
          return { drift: { reason: "guidance", details: guidance } };
        try {
          await bind("project_configuration_changed");
          await runtime.checkConfiguration({
            report: false,
            proofInspection: git.inspectPath,
          });
        } catch (cause) {
          if (
            cause?.code !== "ERR_PROJECT_CONFIGURATION_CHANGED" &&
            scope.project_configuration_changed !== undefined
          )
            throw cause;
          return { drift: { reason: "project_configuration_changed" } };
        }
        try {
          await bind("validation");
          for (const path of paths.validation)
            await git.inspectPath({ path, projectPath: root });
          const fingerprint = await validationInfrastructureFingerprint(
            checks.validationInfrastructure,
            root,
            git,
          );
          if (fingerprint !== checks.validationInfrastructureFingerprint)
            return { drift: { reason: "validation" } };
        } catch (cause) {
          const validation = scope.validation;
          if (
            cause?.code === "ERR_POLISHING_COMPLETION_DRIFT" ||
            (validation && !(await validation.verify()))
          )
            return { drift: { reason: "validation" } };
          return { unavailable: true };
        }
        return {
          async verify() {
            for (const [reason, binding] of Object.entries(scope)) {
              if (!(await binding.verify()))
                return reason === "guidance" ? guidanceDrift() : { reason };
            }
            return null;
          },
        };
      },
    };
  }

  async function observeTerminalAcceptance(
    current,
    { observation, discover, selection },
  ) {
    return runtime.git.observePolishingAcceptance({
      expected: current.repositoryBaseline,
      indexBaseline: current.indexByteBaseline,
      observation,
      selection,
      discover,
    });
  }

  async function handleTerminalProofDrift(drift) {
    switch (drift.reason) {
      case "task_input_changed":
      case "clarifications_changed":
        await invalidateInputs(
          drift.reason,
          "Frozen polishing inputs changed during completion.",
        );
        return false;
      case "guidance":
        await pause(drift.details.reason, drift.details.details);
        return false;
      case "project_configuration_changed":
        await pause(drift.reason, {
          code: "ERR_PROJECT_CONFIGURATION_CHANGED",
        });
        return false;
      case "validation":
        return handleConfirmationScopeDrift(
          state(),
          "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
        );
      default:
        await pauseAfterConfirmationContentDrift(
          state(),
          "ERR_POLISHING_COMPLETION_DRIFT",
        );
        return false;
    }
  }

  async function completeAcceptedPolishing(
    accepted,
    proof,
    confirmationActivity,
  ) {
    if (!handoffGatePassed(accepted))
      throw workflowError(
        "Polishing completion requires accepted gate evidence.",
      );
    if (proof.status === "positive") {
      acceptedHandoffWitness = proof.witness;
      await transition(
        { ...accepted, workflowState: "HANDOFF", priorStaging: "possible" },
        {
          publicActivity: confirmationActivity,
        },
      );
      return true;
    }
    if (proof.status === "empty" && accepted.priorStaging === null) {
      const {
        indexByteBaseline,
        repositoryBaseline,
        finalizedFingerprint,
        reviewedFingerprint,
      } = accepted;
      try {
        await transition(
          {
            ...accepted,
            workflowState: "DONE",
            noChangeCompletion: {
              indexByteBaseline,
              indexFingerprint: repositoryBaseline.indexFingerprint,
              head: repositoryBaseline.head,
              finalizedFingerprint,
              reviewedFingerprint,
              hasPreexistingStagedEntries: proof.hasPreexistingStagedEntries,
            },
            finalizationCorrection: null,
            pendingFinalizationCorrection: null,
            reviewCorrection: null,
            pendingReviewCorrection: null,
            confirmationCorrection: null,
            pendingConfirmationCorrection: null,
            pendingLazyCorrection: null,
          },
          {
            async beforeAppend() {
              const drift = await proof.verify();
              if (drift) {
                const cause = workflowError(
                  "Polishing completion bindings changed.",
                );
                cause.proofDrift = drift;
                throw cause;
              }
            },
            publicActivity: activity(
              "runner",
              "handoff",
              "no-change",
              proof.hasPreexistingStagedEntries
                ? "Polishing completed with no accepted changes. Pre-existing cached differences remain outside this run’s acceptance."
                : "Polishing completed with no accepted changes and no staging.",
            ),
          },
        );
      } catch (cause) {
        if (cause?.proofDrift === undefined) throw cause;
        return handleTerminalProofDrift(cause.proofDrift);
      }
      return true;
    }
    return rejectHandoff(
      accepted.priorStaging === "possible"
        ? { code: HANDOFF_EFFECT_UNCERTAIN }
        : { code: COMPLETION_PROOF_UNAVAILABLE },
      accepted,
    );
  }

  async function runHandoff(verificationOnly = false) {
    const current = state();
    if (!handoffGatePassed(current)) {
      throw workflowError("Polishing handoff requires accepted gate evidence.");
    }
    const handoffOptions = polishingHandoffOptions(current);
    let inspected;
    try {
      inspected = await runtime.git.inspectPolishingHandoff(handoffOptions, {
        requireWitness: !verificationOnly,
      });
    } catch (cause) {
      return rejectHandoff(cause);
    }
    if (inspected.status === "untouched" && verificationOnly) return false;
    if (
      inspected.status === "untouched" &&
      ((await readCurrentInputs()) === null ||
        !(await ensureTrustedCapabilities()) ||
        !(await ensureCheckRequirements()))
    )
      return false;
    let repositoryBaseline = inspected.snapshot;
    if (inspected.status !== "complete") {
      try {
        repositoryBaseline = await runtime.git.stagePolishingHandoff(
          handoffOptions,
          acceptedHandoffWitness ?? inspected.witness,
          completionScope(current),
        );
      } catch (cause) {
        if (cause?.proofDrift !== undefined)
          return handleTerminalProofDrift(cause.proofDrift);
        return rejectHandoff(cause);
      }
    }
    await transition(
      {
        ...current,
        workflowState: "DONE",
        repositoryBaseline,
        validationMigrationPending: false,
        finalizationCorrection: null,
        pendingFinalizationCorrection: null,
        reviewCorrection: null,
        pendingReviewCorrection: null,
        confirmationCorrection: null,
        pendingConfirmationCorrection: null,
        pendingLazyCorrection: null,
      },
      {
        pause: null,
        publicActivity: activity(
          "runner",
          "handoff",
          "completed",
          "Polishing completed with finalized, reviewed, staged, uncommitted changes.",
        ),
      },
    );
    return true;
  }

  function polishingHandoffOptions(current) {
    return {
      expectedSnapshot: current.repositoryBaseline,
      finalizedFingerprint: current.finalizedFingerprint,
      reviewedFingerprint: current.reviewedFingerprint,
      ...(current.finalizationResult?.gitModeFingerprint === undefined
        ? {}
        : {
            gitModeFingerprint: current.finalizationResult.gitModeFingerprint,
          }),
    };
  }

  async function rejectHandoff(cause, current = state()) {
    const whitespace = HANDOFF_WHITESPACE_CODES.includes(cause?.code);
    const reason = whitespace
      ? "handoff_whitespace_rejected"
      : cause?.code === HANDOFF_EFFECT_UNCERTAIN
        ? "handoff_effect_uncertain"
        : cause?.code === COMPLETION_PROOF_UNAVAILABLE
          ? "completion_proof_unavailable"
          : null;
    if (reason === null) throw cause;
    await transition(
      {
        ...current,
        workflowState: "FAILED",
        ...(cause.inspection
          ? { repositoryBaseline: cause.inspection.snapshot }
          : {}),
      },
      {
        pause: {
          reason,
          code: cause.code,
          ...(cause.inspection
            ? { indexChanged: cause.inspection.indexChanged }
            : {}),
        },
        publicActivity: activity(
          "runner",
          "handoff",
          reason.replaceAll("_", "-"),
          `Polishing stopped: ${cause.code}.`,
        ),
      },
    );
    return false;
  }

  async function reconcileLegacyHandoff() {
    const current = state();
    let inspected;
    try {
      inspected = await runtime.git.inspectPolishingHandoff(
        polishingHandoffOptions(current),
        { requireWitness: true },
      );
    } catch (cause) {
      return rejectHandoff(cause);
    }
    if (inspected.status === "complete") {
      await transition(
        {
          ...current,
          workflowState: "DONE",
          repositoryBaseline: inspected.snapshot,
          validationMigrationPending: false,
          finalizationCorrection: null,
          pendingFinalizationCorrection: null,
          reviewCorrection: null,
          pendingReviewCorrection: null,
          confirmationCorrection: null,
          pendingConfirmationCorrection: null,
          pendingLazyCorrection: null,
        },
        {
          publicActivity: activity(
            "runner",
            "migration",
            "handoff-reconciled",
            "A complete legacy polishing handoff was verified and preserved.",
          ),
        },
      );
      return true;
    }
    if ((await readCurrentInputs()) === null) return false;
    await transition(
      {
        ...invalidatedLegacyValidation(current),
        workflowState: candidateCheckpoint(current.settings),
        workerValidation: null,
        reviewerValidation: null,
        validationMigrationDisagreement: null,
      },
      {
        publicActivity: activity(
          "runner",
          "migration",
          "handoff-reconciled",
          "An untouched legacy handoff was routed through independent validation.",
        ),
      },
    );
    return true;
  }

  async function applyResumeAction() {
    if (resumeAction === null) {
      const stagnation = state().stagnationCorrection;
      if (currentRun.pause?.reason === "arbitration_output_invalid") {
        if (
          !(await verifyStagnationScope(stagnation.infrastructureFingerprint))
        )
          return false;
        if (!Number.isSafeInteger(stagnation.additionalAttempts + 3))
          throw workflowError("Stagnation correction allowance is exhausted.");
        await transition(
          {
            ...state(),
            workflowState: "RESOLVE_FINDINGS",
            stagnationCorrection: {
              ...stagnation,
              stage: "ready",
              additionalAttempts: stagnation.additionalAttempts + 1,
              retryReadyAt: currentRun.revision + 1,
            },
          },
          { pause: null },
        );
        return;
      }
      const correction = state().resolutionCorrection;
      if (
        currentRun.pause?.reason === "finding_repair_required" &&
        correction?.stage === "repair-required"
      )
        return authorizeFindingRepair();
      if (
        state().workflowState === "WAITING_FOR_USER" &&
        (currentRun.pause.reason === "resolution_output_invalid" ||
          (currentRun.pause.reason === "environment_blocked" &&
            correction?.stage === "blocked"))
      ) {
        if (
          (await readCurrentInputs()) === null ||
          !(await verifyPersistedRepository())
        )
          return false;
        await transition(
          {
            ...state(),
            workflowState: "RESOLVE_FINDINGS",
            resolutionCorrection: {
              ...correction,
              stage: "correcting",
              attempts: correction.attempts + 1,
              additionalAttempts: correction.additionalAttempts + 1,
            },
          },
          {
            pause: null,
            publicActivity: activity(
              "runner",
              "resolution",
              "restatement-authorized",
              "One additional read-only finding-resolution restatement explicitly authorized.",
            ),
          },
        );
        restatementAuthorized = true;
        return;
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
      return;
    }
    const current = state();
    if (
      current.workflowState !== "WAITING_FOR_USER" ||
      current.pendingEdit !== null
    ) {
      throw workflowError("Polishing resume action is not applicable.");
    }
    if (resumeAction.type === "extra-fix-rounds") {
      const additionalFixRounds =
        current.additionalFixRounds + resumeAction.amount;
      const totalFixRounds =
        current.settings.maxFixRounds + additionalFixRounds;
      if (
        currentRun.pause.reason !== "fix_limit_reached" ||
        !["POLISH", "CHECK_AND_FIX", "RESOLVE_FINDINGS"].includes(
          currentRun.pause.resumeState,
        )
      ) {
        throw workflowError("Additional fix rounds are not applicable.");
      }
      if (
        !Number.isSafeInteger(additionalFixRounds) ||
        !Number.isSafeInteger(totalFixRounds)
      ) {
        throw workflowError("Additional fix-round budget is too large.");
      }
      if (current.resolutionCorrection?.stage === "repair-required") {
        return authorizeFindingRepair(additionalFixRounds);
      }
      await transition(
        {
          ...current,
          workflowState: currentRun.pause.resumeState,
          additionalFixRounds,
        },
        {
          pause: null,
          publicActivity: activity(
            "runner",
            "resolution",
            "budget-extended",
            `Added ${resumeAction.amount} polishing fix rounds.`,
          ),
        },
      );
      return;
    }
    const recovery = current.finalizationRecovery;
    const fingerprint = findingFingerprint(current);
    const finding = [
      ...current.findings,
      ...finalizationFeedbackFindings(current),
    ].find(({ id }) => id === resumeAction.findingId);
    if (
      !polishingPolicy(current.settings).independentReview ||
      (combinedReview(current.settings) &&
        currentRun.pause.resumeState === "CHECK_AND_FIX") ||
      finding === undefined ||
      fingerprint === null ||
      findingOverrideApplies(resumeAction.findingId, fingerprint) ||
      ![
        "fix_limit_reached",
        "no_progress",
        "finalization_evidence_rejected",
      ].includes(currentRun.pause.reason)
    ) {
      throw workflowError("Finding override is not applicable.");
    }
    if (!(await verifyPersistedRepository())) {
      return;
    }
    if ((await contentFingerprint()) !== fingerprint) {
      await pause("unsafe_git_state", {
        code: "ERR_OVERRIDE_FINGERPRINT_CHANGED",
      });
      return;
    }
    const findings = current.findings.filter(({ id }) => id !== finding.id);
    const feedback =
      recovery.feedback === null
        ? null
        : {
            ...recovery.feedback,
            findings: recovery.feedback.findings.filter(
              ({ id }) => id !== resumeAction.findingId,
            ),
            finalizationFindingIds:
              recovery.feedback.finalizationFindingIds.filter(
                (id) => id !== resumeAction.findingId,
              ),
          };
    const pendingDisputes = current.pendingDisputes.filter(
      ({ findingId }) => findingId !== finding.id,
    );
    const findingDecisions = compactFindingDecisions(current, {
      findings,
      pendingDisputes,
      findingOverrides: [
        ...current.findingOverrides.filter(
          ({ findingId }) => findingId !== finding.id,
        ),
        { findingId: finding.id, fingerprint },
      ],
    });
    const blockersResolved =
      findings.length === 0 && pendingDisputes.length === 0;
    if (currentRun.pause.reason === "finalization_evidence_rejected") {
      const resolved = feedback.finalizationFindingIds.length === 0;
      await transition(
        {
          ...state(),
          ...findingDecisions,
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
            : {
                ...currentRun.pause,
                evidence: feedback.finalizationFindingIds.map(
                  (id) =>
                    `Finalization evidence finding ${id} remains unresolved.`,
                ),
              },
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
    await transition(
      {
        ...current,
        finalizationRecovery: { ...recovery, feedback },
        ...(blockersResolved ? clearedGateAfterResolvedFindings(current) : {}),
        workflowState: blockersResolved
          ? candidateCheckpoint(current.settings)
          : "RESOLVE_FINDINGS",
        findings,
        pendingDisputes,
        ...findingDecisions,
      },
      {
        pause: null,
        publicActivity: activity(
          "runner",
          "resolution",
          "finding-overridden",
          `Finding ${finding.id} explicitly overridden.`,
        ),
      },
    );
  }

  function assertResumeActionApplicable() {
    if (resumeAction?.type !== "extra-fix-rounds") {
      return;
    }
    const current = state();
    const additionalFixRounds =
      current.additionalFixRounds + resumeAction.amount;
    const totalFixRounds =
      (current.settings?.maxFixRounds ?? 0) + additionalFixRounds;
    if (
      current.workflowState !== "WAITING_FOR_USER" ||
      current.pendingEdit !== null ||
      currentRun.pause?.reason !== "fix_limit_reached" ||
      !["POLISH", "CHECK_AND_FIX", "RESOLVE_FINDINGS"].includes(
        currentRun.pause?.resumeState,
      )
    ) {
      throw workflowError("Additional fix rounds are not applicable.");
    }
    if (
      !Number.isSafeInteger(additionalFixRounds) ||
      !Number.isSafeInteger(totalFixRounds)
    ) {
      throw workflowError("Additional fix-round budget is too large.");
    }
  }

  async function initializeInputs() {
    if (!(await ensureTrustedCapabilities())) return false;
    const inputs = await readInputs();
    let discovery;
    try {
      discovery = await runtime.git.preflight({
        allowedPaths: [],
        projectPath: currentRun.projectPath,
        requireClean: false,
        requireIdentity: false,
        requiredIgnoredPaths: [],
        captureIndexBytes: true,
      });
    } catch (cause) {
      if (SAFE_PREFLIGHT_PAUSE_CODES.has(cause?.code)) {
        await pause("unsafe_git_state", { code: cause.code });
        return false;
      }
      throw cause;
    }
    const repositoryPath = discovery?.snapshot?.projectPath;
    if (
      !isRecord(discovery?.snapshot) ||
      typeof repositoryPath !== "string" ||
      !isAbsolute(repositoryPath) ||
      resolve(repositoryPath) !== repositoryPath ||
      !isWithin(repositoryPath, currentRun.projectPath)
    ) {
      throw workflowError("Git preflight returned an invalid repository root.");
    }
    for (const input of [
      inputs.task,
      inputs.taskClarifications,
      inputs.context,
    ]) {
      const resolvedInputPath =
        input === null ? null : await realpath(input.path);
      if (
        resolvedInputPath !== null &&
        isWithin(repositoryPath, resolvedInputPath)
      ) {
        const inspection = await runtime.git.inspectPath({
          path: resolvedInputPath,
          projectPath: repositoryPath,
        });
        if (inspection.changed) {
          await pause("task_input_overlaps_changes", { path: input.path });
          return false;
        }
      }
    }
    const clarificationRoot = state().clarificationRoot ?? repositoryPath;
    const clarificationPath = join(
      clarificationRoot,
      state().artifactRoot,
      "agent-runner",
      currentRun.runId,
      "clarifications.md",
    );
    const allowedPaths = isWithin(repositoryPath, clarificationPath)
      ? [clarificationPath]
      : [];
    let preflight;
    try {
      preflight = await runtime.git.preflight({
        allowedPaths,
        projectPath: repositoryPath,
        requireClean: false,
        requireIdentity: false,
        requiredIgnoredPaths: allowedPaths,
        captureIndexBytes: true,
      });
    } catch (cause) {
      if (cause?.code === "ERR_REPOSITORY_ARTIFACT_NOT_IGNORED") {
        await pause("local_artifacts_not_ignored", { path: clarificationPath });
        return false;
      }
      if (SAFE_PREFLIGHT_PAUSE_CODES.has(cause?.code)) {
        await pause("unsafe_git_state", { code: cause.code });
        return false;
      }
      throw cause;
    }
    if (preflight?.snapshot?.projectPath !== repositoryPath) {
      throw workflowError(
        "Git preflight returned an unstable repository root.",
      );
    }
    if (preflight.snapshot.clean) {
      await pause("no_changes");
      return false;
    }
    const effectiveSettings =
      state().settings === null
        ? Object.freeze({ ...settings })
        : state().settings;
    let finalizationGuidance = state().finalizationGuidance;
    if (finalizationGuidance === null) {
      finalizationGuidance = await resolveFinalizationGuidance(
        effectiveSettings.finalization,
      );
      if (finalizationGuidance === null) return false;
      await transition(
        {
          ...state(),
          settings: effectiveSettings,
          finalizationGuidance,
        },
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
    if (!(await verifyFinalizationGuidance({ projectPath: repositoryPath }))) {
      return false;
    }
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
      artifactRoot: clarificationRoot,
      transcriptPath: clarificationPath,
    });
    await transition(
      {
        ...state(),
        preflightComplete: true,
        clarificationRoot,
        settings: effectiveSettings,
        finalizationGuidance,
        repositoryBaseline: preflight.snapshot,
        indexByteBaseline: isDeepStrictEqual(
          discovery.indexByteBaseline,
          preflight.indexByteBaseline,
        )
          ? (preflight.indexByteBaseline ?? null)
          : null,
        backendVersions: Object.fromEntries(
          Object.keys(currentRun.roles).map((role) => [
            role,
            role === "arbiter" ? null : capabilitiesByRole[role].version,
          ]),
        ),
        clarificationPath,
      },
      {
        nextHashes: {
          task: inputs.task.hash,
          taskClarifications: inputs.taskClarifications?.hash ?? null,
          context: inputs.context?.hash ?? null,
          executionClarifications: clarification.hash,
        },
        publicActivity: activity(
          "runner",
          "preflight",
          "passed",
          "Polishing preflight passed and dirty inputs were recorded.",
        ),
      },
    );
    return true;
  }

  async function bootstrapRole(role) {
    const result = await runBootstrapContract({
      role,
      schema: BOOTSTRAP_SCHEMA,
      checkpoint: "bootstrap",
      recoveryContext: workContext(),
      buildPrompt: (evidence) => `${BOOTSTRAP_INSTRUCTIONS}${
        role === "reviewer"
          ? "\nAs Reviewer, also state what you intend to verify."
          : ""
      }

${finalizationBootstrapInstructions(state().finalizationGuidance)}

${trustedValidationInstructions()}

${PRODUCT_DECISION_INSTRUCTIONS}

${evidence}`,
      normalize: (output) =>
        normalizeBootstrapRoleOutput(
          output,
          role,
          "bootstrap",
          state().trustedValidation.commands,
        ),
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
    await writeContext(`context/${role}.md`, result.summary);
    await transition(
      {
        ...state(),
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
        workflowState: "POLISH",
        resolvedSummary: current.workerSummary,
        ...validation,
      },
      {
        publicActivity: activity(
          "worker",
          "bootstrap",
          "resolved",
          "Worker bootstrap context established for lazy polishing.",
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
      recoveryContext: workContext(),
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
    if (result.status === "DISAGREEMENT") {
      if (!polishingPolicy(state().settings).bootstrapArbitration) {
        await pause("bootstrap_disagreement", { resumeState: "BOOTSTRAP" });
        return false;
      }
      await transition(
        { ...state(), bootstrapDisagreement: result.disagreement },
        {
          publicActivity: activity(
            "worker",
            "bootstrap",
            "disagreement",
            "Material bootstrap disagreement requires arbitration.",
          ),
        },
      );
      return true;
    }
    await writeContext("context/resolved.md", result.summary);
    const validation = await establishedValidation();
    await transition(
      {
        ...state(),
        workflowState: "POLISH",
        resolvedSummary: result.summary,
        ...validation,
      },
      {
        publicActivity: activity(
          "worker",
          "bootstrap",
          "resolved",
          "Bootstrap context resolved; workspace is prepared for polishing.",
        ),
      },
    );
    return true;
  }

  async function arbitrateBootstrap() {
    if (!polishingPolicy(state().settings).bootstrapArbitration)
      return reconcileBootstrap();
    const result = await runBootstrapContract({
      role: "arbiter",
      schema: BOOTSTRAP_ARBITRATION_SCHEMA,
      checkpoint: "arbitration",
      recoveryContext: workContext(),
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
      phase: "ARBITRATE_BOOTSTRAP",
      arbitration: { direction: result.direction, rationale: result.rationale },
    };
    if (result.direction === "PRODUCT_DECISION_REQUIRED") {
      return productDecision(result.decision, "BOOTSTRAP", { workReport });
    }
    await writeContext("context/resolved.md", result.summary);
    const validation = await establishedValidation();
    await transition(
      {
        ...state(),
        workflowState: "POLISH",
        resolvedSummary: result.summary,
        ...validation,
        workReports: retainWorkReport(state().workReports, workReport),
        bootstrapDisagreement: null,
        bootstrapArbitrationUsed: true,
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

  async function runPolishTurn() {
    const current = state();
    const restatement = current.polishReportRestatement;
    if (restatement?.stage === "consumed") {
      if (
        !restatementConsumedHere ||
        restatement.startedAfter !== null ||
        currentRun.pause !== null ||
        currentRun.activeTurn !== null
      )
        throw workflowError(
          "The consumed report restatement cannot be dispatched again.",
          "ERR_INVALID_POLISHING_STATE",
        );
      return runPolishRestatement();
    }
    if (current.pendingCorrection && counters().fixRounds >= fixBudget()) {
      await pause("fix_limit_reached", {
        fixRounds: counters().fixRounds,
        resumeState: "POLISH",
      });
      return false;
    }
    // Only the first ordinary invocation, settled normally, may be restated.
    let firstStart = current.polishStarted === false;
    const indexBefore = current.repositoryBaseline.indexFingerprint;
    const output = await runRole(
      "worker",
      POLISH_SCHEMA,
      (evidence) => `${POLISH_INSTRUCTIONS}

${prefinalizationTrustedCommands()}

${PRODUCT_DECISION_INSTRUCTIONS}

${evidence}${
        current.stagnationDirection?.direction === "REWORK_IMPLEMENTATION"
          ? `\n\nStagnation Arbiter direction:\n${JSON.stringify(current.stagnationDirection, null, 2)}`
          : ""
      }`,
      {
        access: "workspace-write",
        checkpoint: "work",
        recoveryContext: workContext(),
        markPolishStart: true,
        onAvailabilityRetry: () => {
          firstStart = false;
        },
      },
    );
    if (output === null) {
      return false;
    }
    let result;
    try {
      result = normalizePolishRoleOutput(output);
    } catch (cause) {
      const pair = polishRestatementEligible({
        firstStart,
        output,
        cause,
        state: state(),
        counters: counters(),
        source: currentRun.sessionLineage.source,
      });
      if (pair === null) throw cause;
      return offerPolishRestatement(cause, pair, indexBefore);
    }
    if (result.status === "VALIDATION_POLICY_BLOCKED")
      return validationPolicyBlocked(result);
    if (result.status === "PRODUCT_DECISION_REQUIRED") {
      return productDecision(result.decision, "BOOTSTRAP");
    }
    if (result.status === "BLOCKED") {
      await pause(
        "environment_blocked",
        {
          explanation: result.reason,
          evidence: result.evidence,
          resumeState: "POLISH",
        },
        {
          workReports: retainWorkReport(state().workReports, {
            phase: "POLISH",
            ...result,
          }),
        },
      );
      return false;
    }
    return completePolish(result);
  }

  async function completePolish(result, restatement) {
    const current = state();
    await transition(
      completedPolishState(current, result.summary, restatement),
      {
        nextCounters: current.pendingCorrection
          ? { ...counters(), fixRounds: counters().fixRounds + 1 }
          : counters(),
        publicActivity: activity(
          "worker",
          "polishing",
          "completed",
          "Worker polishing and self-review completed.",
        ),
      },
    );
    return true;
  }

  // Re-proves the frozen context without publishing before the one offer.
  // Any failed proof keeps the original terminal rejection.
  async function offerPolishRestatement(cause, pair, indexBefore) {
    let infrastructureFingerprint;
    try {
      await runtime.checkConfiguration({ report: false });
      if ((await inspectCurrentInputs()).drift !== undefined) throw cause;
      if (state().repositoryBaseline.indexFingerprint !== indexBefore)
        throw cause;
      await runtime.git.assertUnchanged(state().repositoryBaseline);
      if ((await inspectFrozenGuidance()) !== null) throw cause;
      infrastructureFingerprint = await inspectEffectiveInfrastructure({
        preserveCheckpoint: false,
      });
    } catch {
      throw cause;
    }
    if (typeof infrastructureFingerprint !== "string") throw cause;
    await pause(
      "polish_report_rejected",
      {
        code: "ERR_INVALID_POLISHING_OUTPUT",
        diagnostic: { ...POLISH_OUTPUT_CONTEXT, ...pair },
        resumeState: "POLISH",
      },
      {
        polishReportRestatement: {
          stage: "offered",
          diagnostic: { ...pair },
          infrastructureFingerprint,
          bindingFingerprint: polishRestatementBindingFingerprint(currentRun),
          startedAfter: null,
        },
      },
    );
    return false;
  }

  async function verifyPolishRestatementInfrastructure(options) {
    return (
      (await verifyFinalizationGuidance(options)) &&
      verifyStagnationInfrastructure(
        state().polishReportRestatement.infrastructureFingerprint,
        options,
      )
    );
  }

  // Exactly three outcomes: true when every check passed, false after a
  // durably published safety stop, or a thrown existing or terminal error.
  async function verifyPolishRestatementScope() {
    await runtime.checkConfiguration({
      recordRefusal: state().polishReportRestatement.stage === "consumed",
    });
    if ((await readCurrentInputs()) === null) return false;
    if (!(await verifyPersistedRepository())) return false;
    if (!(await verifyPolishRestatementInfrastructure())) return false;
    const record = state().polishReportRestatement;
    if (
      polishRestatementBindingFingerprint(currentRun) !==
      record.bindingFingerprint
    )
      throw polishRestatementFailure(state().polishReportRestatement);
    return true;
  }

  async function consumePolishRestatement() {
    if (currentRun.activeTurn !== null)
      throw workflowError(
        "A restatement offer cannot have an active turn.",
        "ERR_INVALID_POLISHING_STATE",
      );
    if (!(await verifyPolishRestatementScope())) return false;
    await transition(
      {
        ...state(),
        workflowState: "POLISH",
        polishReportRestatement: {
          ...state().polishReportRestatement,
          stage: "consumed",
          startedAfter: null,
        },
      },
      {
        pause: null,
        publicActivity: activity(
          "runner",
          "polishing",
          "restatement",
          "Operator authorized one read-only completion-report restatement.",
        ),
      },
    );
    restatementConsumedHere = true;
    // Dispatch probes run only after consumption is durable.
    for (const role of Object.keys(currentRun.roles)) {
      if (role === "arbiter") continue;
      try {
        await runtime.adapters[role].probe();
      } catch (cause) {
        if (
          isOwnershipFailure(cause) ||
          cause?.code === "ERR_PROJECT_CONFIGURATION_CHANGED"
        )
          throw cause;
        if (runtime.authentication?.eligible(cause)) {
          await pause("authentication_required", {
            code: "ERR_AUTHENTICATION_REQUIRED",
            resumeState: "POLISH",
          });
          return false;
        }
        if (runtime.outputExhaustion?.eligible(cause)) {
          await pause("output_exhausted", {
            code: "ERR_OUTPUT_EXHAUSTED",
            resumeState: "POLISH",
            role,
            checkpoint: `polish:read-only:${POLISH_RESTATEMENT_CHECKPOINT}`,
          });
          return false;
        }
        if (cause?.recoverable === true) throw cause;
        if (!(await verifyPolishRestatementScope())) return false;
        throw polishRestatementFailure(state().polishReportRestatement);
      }
    }
    return true;
  }

  async function runPolishRestatement() {
    const record = state().polishReportRestatement;
    const result = await runRole(
      "worker",
      POLISH_SCHEMA,
      (evidence) => `${POLISH_RESTATEMENT_INSTRUCTIONS}

Rejected report diagnostic:
${JSON.stringify(record.diagnostic, null, 2)}

${evidence}`,
      {
        access: "read-only",
        checkpoint: POLISH_RESTATEMENT_CHECKPOINT,
        freshSession: true,
        singleAttempt: true,
        recoveryContext: workContext(),
        verifyCandidateScope: () => verifyPolishRestatementScope(),
      },
    );
    if (result === null) return false;
    // Classify against the current persisted record, never the dispatch copy.
    const current = state().polishReportRestatement;
    if (current?.stage !== "consumed" || current.startedAfter === null)
      throw workflowError(
        "The report restatement has no recorded start.",
        "ERR_INVALID_POLISHING_STATE",
      );
    if (!(await verifyPolishRestatementScope())) return false;
    let normalized = null;
    if (result.output !== null) {
      try {
        normalized = normalizePolishResult(result.output);
      } catch {}
    }
    if (normalized?.status !== "COMPLETED") {
      if (currentRun.activeTurn !== null)
        throw workflowError(
          "The report restatement turn was not retired.",
          "ERR_INVALID_POLISHING_STATE",
        );
      throw polishRestatementFailure(current);
    }
    return completePolish(normalized, {
      ...current,
      stage: "settled",
    });
  }

  // Read-only reconciliation and retirement of the consumed attempt's turn.
  async function retireConsumedRestatementTurn() {
    const turn = currentRun.activeTurn;
    try {
      await runtime.git.reconcileInterrupted(state().repositoryBaseline, {
        allowWorkspaceChanges: false,
        allowIndexChanges: false,
      });
    } catch (cause) {
      if (cause?.code !== "ERR_READ_ONLY_REPOSITORY_CHANGED") throw cause;
      if (!retainsRestatementStop(currentRun)) {
        const snapshotChanges = readOnlySnapshotChanges(runtime.git, cause);
        await pause(
          "read_only_agent_mutated_repository",
          {
            code: cause.code,
            ...(snapshotChanges === null ? {} : { snapshotChanges }),
          },
          {},
          { nextActiveTurn: null },
        );
        return false;
      }
    }
    // Frozen binding drift can settle a turn whose guard outcome is unknown.
    // Publish the safety stop with retirement before trying to retire alone.
    if (
      !retainsRestatementStop(currentRun) &&
      ((await readCurrentInputs({ retireTurn: true })) === null ||
        !(await verifyPolishRestatementInfrastructure({
          nextActiveTurn: null,
        })))
    )
      return false;
    currentRun = await finishAgentTurn(turn);
    assertRun(currentRun);
    interruptedTurn = null;
    return true;
  }

  function assertConsumedCustodyRetired() {
    if (
      currentRun.executionResource != null ||
      currentRun.executionProcess != null
    )
      throw workflowError(
        "Restatement execution custody is still recorded.",
        "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
      );
  }

  // Settles an already consumed attempt without another turn.
  async function settleConsumedPolishRestatement() {
    assertConsumedCustodyRetired();
    if (
      currentRun.activeTurn !== null &&
      !(await retireConsumedRestatementTurn())
    )
      return false;
    if (retainsRestatementStop(currentRun)) return false;
    if (hasRecordedConfigurationRefusal(run)) {
      await pause(
        "project_configuration_changed",
        { code: "ERR_PROJECT_CONFIGURATION_CHANGED" },
        {},
        { nextActiveTurn: null },
      );
      return false;
    }
    if (!(await verifyPolishRestatementScope())) return false;
    throw polishRestatementFailure(state().polishReportRestatement);
  }

  async function stopConsumedPolishRestatement() {
    assertConsumedCustodyRetired();
    const hadActiveTurn = currentRun.activeTurn !== null;
    if (hadActiveTurn && !(await retireConsumedRestatementTurn())) return;
    if (retainsRestatementStop(currentRun)) return;
    if (!hadActiveTurn && (await readCurrentInputs()) === null) return;
    if (hasRecordedConfigurationRefusal(run))
      await pause(
        "project_configuration_changed",
        { code: "ERR_PROJECT_CONFIGURATION_CHANGED" },
        {},
        { nextActiveTurn: null },
      );
  }

  async function runFinalizationTurn() {
    if (!(await prepareFinalizationRecovery())) return false;
    const persistedCorrection = state().pendingFinalizationCorrection;
    const guidance = state().finalizationGuidance;
    if (guidance === null) {
      throw workflowError("Finalization guidance is missing.");
    }
    let gitModeFingerprint;
    const invalidated = Symbol("invalidated-finalization-correction");
    async function invalidateCorrection(code) {
      const current = state();
      const cleared = {
        ...clearedTerminalGate(),
        pendingFinalizationCorrection: null,
        finalizationRecovery: {
          ...current.finalizationRecovery,
          required: true,
          pending: false,
          feedback: null,
        },
      };
      // An admitted read-only retry cannot be reused for a writable turn.
      if (currentRun.modelCatalogResume != null || retryCheckpointEvidence()) {
        await pause("unsafe_git_state", { code }, cleared, {
          nextActiveTurn: null,
        });
        return null;
      }
      if (interruptedTurn !== null) {
        currentRun = await finishAgentTurn(interruptedTurn);
        assertRun(currentRun);
        interruptedTurn = null;
        interruptedRepositoryReconciled = false;
      }
      await transition(
        { ...state(), ...cleared },
        {
          publicActivity: activity(
            "runner",
            "finalization",
            "invalidated",
            `Finalization correction lost its Git mode binding (${code}). Repeat complete finalization.`,
          ),
        },
      );
      return invalidated;
    }
    // Writable finalization and semantic replacement keep the full procedure;
    // a structured-output correction receives the frozen contract as reference.
    function finalizationRequestPrompt(evidence, selectedGuidance, correction) {
      const findings = state().finalizationRecovery.required
        ? `\n\nAccepted evidence findings:\n${JSON.stringify(finalizationFeedbackFindings(state()))}`
        : null;
      if (correction === undefined) {
        return `${FINALIZATION_INSTRUCTIONS}

${PRODUCT_DECISION_INSTRUCTIONS}
${finalizationGuidanceInstructions(selectedGuidance)}

${findings === null ? "" : FINALIZATION_RECOVERY_INSTRUCTIONS + findings}

${trustedValidationInstructions()}

${evidence}

${establishedValidationPrompt(state())}`;
      }
      return `${FINALIZATION_CORRECTION_INSTRUCTIONS}

${PRODUCT_DECISION_INSTRUCTIONS}
${finalizationCorrectionGuidanceInstructions(selectedGuidance)}

${findings === null ? "" : FINALIZATION_RECOVERY_REFERENCE_INSTRUCTIONS + findings}

${trustedValidationInstructions()}

${evidence}

${establishedValidationPrompt(state())}

Correction diagnostic:
${JSON.stringify(correction, null, 2)}`;
    }
    async function requestFinalization(selectedGuidance, guidanceScope) {
      const context = finalizationOutputContext();
      let fingerprint = await contentFingerprint();
      while (true) {
        if (!(await verifyFinalizationGuidance())) return null;
        const correction = pendingFinalizationCorrection(
          context,
          guidanceScope,
          fingerprint,
        );
        if (
          state().pendingFinalizationCorrection !== null &&
          correction?.gitModeFingerprint === undefined
        )
          return invalidateCorrection(COMPLETION_PROOF_UNAVAILABLE);
        try {
          const output = await runRole(
            "worker",
            FINALIZATION_SCHEMA,
            (evidence) =>
              finalizationRequestPrompt(evidence, selectedGuidance, correction),
            {
              access:
                correction === undefined ? "workspace-write" : "read-only",
              checkpoint:
                correction === undefined ? "work" : "finalization-correction",
              expectedGitModeFingerprint: correction?.gitModeFingerprint,
              freshSession: correction !== undefined,
              recoveryContext: workContext({ includePolishSummary: true }),
              observeRepositoryEntries(selection) {
                gitModeFingerprint =
                  correction === undefined
                    ? selection.gitModeFingerprint
                    : correction.gitModeFingerprint;
              },
            },
          );
          if (output === null) {
            return null;
          }
          if (!(await verifyFinalizationGuidance())) return null;
          const result = normalizeFinalizationRoleOutput(
            output,
            state().trustedValidation.commands.map(({ command }) => command),
          );
          if (result.status === "VALIDATION_POLICY_BLOCKED") return result;
          await validateValidationInventory(result, context);
          if (
            state().finalizationRecovery.required &&
            ![
              "SKILL_MISSING",
              "SKILL_INVALID",
              "PRODUCT_DECISION_REQUIRED",
            ].includes(result.status)
          ) {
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
              throw invalidRoleOutput(
                "Finalization recovery cannot weaken the established checks.",
                context,
                {
                  field: "requiredChecks",
                  constraint: "preserves-established-checks",
                },
              );
            }
            if (
              state().validationInfrastructure.some(
                (path) => !result.validationInfrastructure.includes(path),
              )
            ) {
              throw invalidRoleOutput(
                "Finalization recovery cannot remove established infrastructure.",
                context,
                {
                  field: "validationInfrastructure",
                  constraint: "preserves-established-infrastructure",
                },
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
          if (
            ![
              "SKILL_MISSING",
              "SKILL_INVALID",
              "PRODUCT_DECISION_REQUIRED",
            ].includes(result.status) &&
            state().trustedValidation.commands.some(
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
            correction !== undefined &&
            cause?.code === "ERR_POLISHING_COMPLETION_DRIFT"
          )
            return invalidateCorrection(cause.code);
          if (cause?.code !== "ERR_INVALID_POLISHING_OUTPUT") throw cause;
          const failure = invalidRoleOutput(
            "Structured finalization result violates its contract.",
            context,
            cause.diagnostic,
          );
          if (!isOutputDiagnostic(cause.diagnostic)) throw failure;
          fingerprint = await contentFingerprint();
          if (
            finalizationCorrectionAttempt(
              context,
              fingerprint,
              gitModeFingerprint,
            ) !== undefined
          ) {
            throw failure;
          }
          if (gitModeFingerprint === undefined)
            return invalidateCorrection(COMPLETION_PROOF_UNAVAILABLE);
          const diagnostic = failure.diagnostic;
          const nextCorrection = {
            attempt: 1,
            guidance: guidanceScope,
            contentFingerprint: fingerprint,
            gitModeFingerprint,
            ...diagnostic,
          };
          await transition(
            {
              ...state(),
              finalizationCorrection: nextCorrection,
              pendingFinalizationCorrection: nextCorrection,
            },
            {
              publicActivity: activity(
                context.role,
                context.phase,
                "finalization-correction",
                `${context.role} must correct ${context.contract} field ${diagnostic.field} (${diagnostic.constraint}).`,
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
    if (result === invalidated) return true;
    if (result === null) {
      return false;
    }
    if (result.status === "VALIDATION_POLICY_BLOCKED")
      return validationPolicyBlocked(result);
    if (result.status === "PRODUCT_DECISION_REQUIRED") {
      return productDecision(result.decision, "BOOTSTRAP");
    }
    // Keep normalized Worker facts before replacement, blockage or invalidation.
    if (["PASS", "FAIL", "BLOCKED"].includes(result.status)) {
      const workReports = retainWorkReport(state().workReports, {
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
      state().trustedValidation.commands.map((command) => [
        command.command,
        command,
      ]),
    );
    const bindings = Object.freeze({
      contentFingerprint: fingerprint,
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
        await pause("unsafe_git_state", { code: cause.code });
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
          problem: "A runner-trusted validation command failed.",
          evidence: executed.evidence,
        });
      }
    }
    if (issues.length === 0) {
      if (gitModeFingerprint === undefined)
        throw workflowError("Finalization Git mode evidence is unavailable.");
      let hygiene;
      try {
        hygiene = await runtime.git.inspectContentHygiene({
          expectedSnapshot: state().repositoryBaseline,
          contentFingerprint: fingerprint,
          gitModeFingerprint,
        });
      } catch (cause) {
        if (cause?.code !== "ERR_POLISHING_HANDOFF_CONTAMINATED") throw cause;
        await pause("unsafe_git_state", { code: cause.code });
        return false;
      }
      if (hygiene.status === "whitespace") {
        while (issueIds.has(`F${nextIssue}`)) {
          nextIssue += 1;
        }
        issues.push(runnerHygieneIssue(`F${nextIssue}`, hygiene));
      }
    }
    const finalStatus = issues.length === 0 ? "PASS" : "FAIL";
    const validationChanged =
      !isDeepStrictEqual(result.requiredChecks, state().requiredChecks) ||
      !isDeepStrictEqual(
        result.validationInfrastructure,
        state().validationInfrastructure,
      ) ||
      candidateValidationFingerprint !==
        state().validationInfrastructureFingerprint;
    const finalizationResult = {
      ...result,
      status: finalStatus,
      summary:
        finalStatus === result.status
          ? result.summary
          : "The project finalization procedure found blocking failures.",
      issues,
      checks,
      validationInfrastructureFingerprint: candidateValidationFingerprint,
      trustedCommandFingerprint: state().trustedValidation.commandFingerprint,
      trustedConfigurationFingerprint:
        state().trustedValidation.configurationFingerprint,
      validationChanged,
      fingerprint,
      ...(finalStatus === "PASS" ? { gitModeFingerprint } : {}),
    };
    if (finalStatus === "FAIL") {
      const correction = correctionUpdate({
        fingerprint,
        finalizationIssueIds: issues.map(({ id }) => id),
        findingIds: [],
      });
      await transition(
        {
          ...state(),
          workflowState: "RESOLVE_FINDINGS",
          finalizationResult,
          finalizationRecovery: completedFinalizationRecovery(),
          finalizedFingerprint: null,
          confirmationCorrection: null,
          pendingConfirmationCorrection: null,
          cleanConfirmationFingerprint: null,
          reviewResult: null,
          reviewedFingerprint: null,
          findings: [],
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
      );
      return true;
    }
    await transition(
      {
        ...state(),
        workflowState: "CONFIRM",
        finalizationResult,
        finalizationRecovery: completedFinalizationRecovery(),
        finalizedFingerprint: fingerprint,
        confirmationCorrection: null,
        pendingConfirmationCorrection: null,
        cleanConfirmationFingerprint: null,
        reviewResult: null,
        reviewedFingerprint: null,
        findings: [],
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
    );
    return true;
  }

  function establishedValidationPrompt(current) {
    return `Established validation tuple:
${JSON.stringify(
  {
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
    if (cause?.code !== "ERR_INVALID_POLISHING_OUTPUT") {
      throw cause;
    }
    const diagnostics = outputDiagnostics(cause, context).slice(
      0,
      MAX_DIAGNOSTIC_ITEMS,
    );
    const { catalogReviewInfrastructureFingerprint: _, ...current } = state();
    const effectiveScope =
      scope.phase === "CHECK_AND_FIX" &&
      current.repositoryBaseline.contentFingerprint !== scope.contentFingerprint
        ? {
            ...scope,
            fixRoundCharged: true,
            contentFingerprint: current.repositoryBaseline.contentFingerprint,
            validationInfrastructureFingerprint:
              current.validationInfrastructureFingerprint,
          }
        : scope;
    const existing =
      current.pendingLazyCorrection ??
      lazyCorrectionAttempt(effectiveScope) ??
      null;
    const correction = {
      ...effectiveScope,
      fixRoundCharged:
        effectiveScope.fixRoundCharged || existing?.fixRoundCharged === true,
      diagnostics,
    };
    if (existing === null) {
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
        pendingLazyCorrection: correction,
      },
      {
        pause: {
          reason: "lazy_output_invalid",
          code: "ERR_INVALID_POLISHING_OUTPUT",
          explanation: LAZY_OUTPUT_RETRY_EXPLANATION,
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
          "Polishing paused: lazy_output_invalid.",
        ),
      },
    );
    return "pause";
  }

  async function runCheckAndFixTurn() {
    let current = state();
    if (
      currentRun.availabilityRetry == null &&
      currentRun.inactivityRecovery?.expiryRevision == null &&
      !current.availabilityCorrectionCharged &&
      current.pendingLazyCorrection === null &&
      counters().fixRounds >= fixBudget()
    ) {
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
    const context = lazyOutputContext("CHECK_AND_FIX");
    while (true) {
      if (!(await verifyFinalizationGuidance())) return false;
      current = state();
      const correction = current.pendingLazyCorrection;
      const scope = correction ?? lazyCorrectionScope("CHECK_AND_FIX", current);
      let alreadyCharged =
        current.availabilityCorrectionCharged ||
        correction?.fixRoundCharged === true;
      let beforeFingerprint = await contentFingerprint();
      try {
        const output = await runRole(
          "worker",
          CHECK_AND_FIX_SCHEMA,
          (evidence) => `${CHECK_AND_FIX_INSTRUCTIONS}

${prefinalizationTrustedCommands()}

${evidence}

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
            recoveryContext: workContext({ includePolishSummary: true }),
          },
        );
        if (output === null) {
          return false;
        }
        const result = normalizeLazyOutput(
          normalizeCheckAndFixResult,
          output,
          context,
        );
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
          return productDecision(result.decision, "BOOTSTRAP");
        }
        if (result.status === "BLOCKED") {
          if (correction !== null) {
            await transition({
              ...state(),
              availabilityCorrectionCharged: false,
              pendingLazyCorrection: null,
            });
          }
          await pause(
            "environment_blocked",
            {
              explanation: result.reason,
              evidence: result.evidence,
              resumeState: "CHECK_AND_FIX",
            },
            {
              workReports: retainWorkReport(state().workReports, {
                phase: "CHECK_AND_FIX",
                ...result,
              }),
            },
          );
          return false;
        }
        if (changed) {
          await transition(
            {
              ...state(),
              availabilityCorrectionCharged: false,
              pendingLazyCorrection: null,
              polishSummary: result.summary,
              workReports: retainWorkReport(state().workReports, {
                phase: "CHECK_AND_FIX",
                summary: result.summary,
              }),
            },
            {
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
        const nextCounters = alreadyCharged
          ? counters()
          : { ...counters(), fixRounds: counters().fixRounds + 1 };
        const fixingConfirmationFindings = primaryFindings(current).length > 0;
        await transition(
          {
            ...state(),
            availabilityCorrectionCharged: false,
            workflowState: "CLEAN_CONFIRM",
            ...clearedCandidateAndConfirmationGate(current),
            pendingLazyCorrection: null,
            polishSummary: result.summary,
            workReports: retainWorkReport(state().workReports, {
              phase: "CHECK_AND_FIX",
              summary: result.summary,
            }),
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
        const resolution = await handleInvalidLazyOutput(cause, context, scope);
        if (resolution === "retry") {
          continue;
        }
        return false;
      }
    }
  }

  async function runCleanConfirmTurn() {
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
              "Polishing paused: unsafe_git_state.",
            ),
          },
        );
        return false;
      }
      try {
        const output = await runRole(
          "worker",
          CANDIDATE_CLEAN_CONFIRM_SCHEMA,
          (evidence) => `${CANDIDATE_CLEAN_CONFIRM_INSTRUCTIONS}

${evidence}

Inspected candidate fingerprint: ${inspectedFingerprint}

Previous candidate-confirmation findings:
${JSON.stringify(combinedReview(current.settings) ? current.primaryFindings : current.previousFindings, null, 2)}${lazyCorrectionPrompt(correction)}`,
          {
            checkpoint: roleCheckpoint,
            candidateInfrastructureFingerprint: inspectedValidationFingerprint,
            verifyCandidateScope: catalogBound
              ? () => verifyCatalogScope()
              : undefined,
            freshSession: correction !== null,
            recoveryContext: workContext({ includePolishSummary: true }),
          },
        );
        if (output === null) {
          return false;
        }
        const result = normalizeCandidateReviewRoleOutput(
          output,
          combinedReview(current.settings)
            ? current.primaryFindings
            : current.previousFindings,
          { clean: true },
        );
        const confirmedFingerprint = await contentFingerprint();
        if (confirmedFingerprint !== inspectedFingerprint) {
          await transition({ ...state(), pendingLazyCorrection: null });
          await pause("unsafe_git_state", {
            code: "ERR_CLEAN_CONFIRMATION_FINGERPRINT_CHANGED",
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
          return productDecision(result.decision, "BOOTSTRAP");
        }
        const candidateReviewResult = {
          status: result.status === "CLEAN" ? "APPROVED" : "FINDINGS",
          findingIds:
            result.status === "FINDINGS"
              ? result.findings.map(({ id }) => id)
              : [],
          fingerprint: confirmedFingerprint,
        };
        if (result.status === "FINDINGS") {
          const progress = correctionUpdate({
            fingerprint: confirmedFingerprint,
            finalizationIssueIds: [],
            findingIds: result.findings.map(({ id }) => id),
          });
          await transition(
            {
              ...state(),
              workflowState: "CHECK_AND_FIX",
              workReports: retainWorkReport(current.workReports, {
                phase: "CLEAN_CONFIRM",
                findings: result.findings,
              }),
              pendingLazyCorrection: null,
              ...(combinedReview(current.settings)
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
        const checkpoint = combinedReview(current.settings)
          ? { workflowState: "REVIEW" }
          : await checkpointAfterCandidateConvergence(confirmedFingerprint);
        await transition(
          {
            ...state(),
            ...checkpoint,
            pendingLazyCorrection: null,
            candidateReviewResult: combinedReview(current.settings)
              ? null
              : candidateReviewResult,
            candidateReviewedFingerprint: combinedReview(current.settings)
              ? null
              : confirmedFingerprint,
            candidateConfirmationFingerprint: confirmedFingerprint,
            primaryFindings: [],
            findings: [],
            previousFindings: current.previousFindings,
            pendingCorrection: combinedReview(current.settings)
              ? current.pendingCorrection
              : false,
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
          cause?.code === "ERR_INVALID_POLISHING_OUTPUT" &&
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

  async function hasReservedReviewRetry() {
    return (
      isReviewTransportPause(currentRun) ||
      (state().reviewTransportScope !== undefined &&
        (await runtime.reviewTransport?.hasRetry()) === true)
    );
  }

  async function runReviewTurn() {
    const context = reviewOutputContext();

    async function verifiedCandidateScope(catalogScope = null) {
      const current = state();
      try {
        await runtime.git.assertUnchanged(current.repositoryBaseline);
      } catch (cause) {
        if (cause?.code !== "ERR_READ_ONLY_REPOSITORY_CHANGED") {
          throw cause;
        }
        await pause("unsafe_git_state", { code: cause.code });
        return null;
      }
      const fingerprint = await contentFingerprint();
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
      const correctionScope = await reviewCorrectionScope(current, fingerprint);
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
          finalizationCorrection: null,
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

${PRODUCT_DECISION_INSTRUCTIONS}

${evidence}

Previous candidate findings:
${JSON.stringify(current.previousFindings, null, 2)}${
        current.reviewReconsideration.length === 0
          ? ""
          : `\n\nReconsider these current finding IDs as requested by the Arbiter:\n${current.reviewReconsideration.join(", ")}`
      }

Prior decisions:
${JSON.stringify(priorFindingDecisions(), null, 2)}${
        correction === null
          ? ""
          : `\n\n${REVIEW_CORRECTION_INSTRUCTIONS}\n\nPending correction diagnostic batch:\n${JSON.stringify(correction, null, 2)}`
      }`;
    }

    let scope;
    let settlementScope;
    let result;
    while (true) {
      if (!(await verifyFinalizationGuidance())) return false;
      const reviewTransport = runtime.reviewTransport;
      const savedTransportScope = state().reviewTransportScope;
      const retryTransport = await hasReservedReviewRetry();
      if (retryTransport) {
        if (!(await verifyReviewTransportScope(savedTransportScope)))
          return false;
        const expired = currentRun.inactivityRecovery?.expiryRevision != null;
        const disposition = await reviewTransport.retryDisposition();
        if (expired || disposition !== null) {
          if (currentRun.activeTurn !== null) {
            currentRun = await finishAgentTurn(currentRun.activeTurn);
            interruptedTurn = null;
          }
          failedReviewRetry = workflowError(
            "The reserved Reviewer attempt ended without a durable disposition.",
            expired
              ? "ERR_PROVIDER_INACTIVE"
              : disposition === "failed"
                ? "ERR_REVIEW_TRANSPORT_RETRY_FAILED"
                : "ERR_REVIEW_TRANSPORT_DISPOSITION_LOST",
          );
          throw failedReviewRetry;
        }
      }
      const pendingCorrection = state().pendingReviewCorrection;
      const correctionBinding =
        pendingCorrection?.gitModeFingerprint === undefined
          ? undefined
          : {
              gitModeFingerprint: pendingCorrection.gitModeFingerprint,
              validationInfrastructureFingerprint:
                pendingCorrection.validationInfrastructureFingerprint,
            };
      if (
        correctionBinding !== undefined &&
        !(await verifyReviewTransportScope(correctionBinding))
      )
        return false;
      scope = await verifiedCandidateScope();
      if (scope === null) return false;
      const current = state();
      const correction = current.pendingReviewCorrection;
      const checkpoint = candidateReviewCheckpoint(current);
      let transportScope;
      if (
        reviewTransport !== undefined &&
        checkpoint === "review" &&
        !scope.catalogBound &&
        eligibleReviewTransport(currentRun)
      ) {
        if (retryTransport) {
          transportScope = savedTransportScope;
        } else {
          const inspected =
            await inspectReviewTransportScope(savedTransportScope);
          if (inspected.scope === undefined && !inspected.unavailable) {
            await settleReviewTransportDrift(inspected);
            return false;
          }
          transportScope = inspected.scope;
        }
      }
      if (retryTransport && transportScope === undefined)
        throw workflowError(
          "Polishing Reviewer retry lost its checkpoint binding.",
          "ERR_REVIEW_TRANSPORT_BINDING",
        );
      settlementScope = transportScope ?? correctionBinding;
      // Keep the inspected scope after the retry is claimed and across
      // recovery of an interrupted review.
      const catalogScope = scope.catalogBound ? scope.correctionScope : null;
      const verifyDispatchScope = async () =>
        (correctionBinding === undefined ||
          (await verifyReviewTransportScope(correctionBinding))) &&
        (catalogScope === null || (await verifiedCandidateScope(catalogScope)));
      try {
        const output = await runRole(
          "reviewer",
          CANDIDATE_REVIEW_SCHEMA,
          (evidence) => candidateReviewPrompt(evidence, correction),
          {
            checkpoint,
            reviewTransportScope: transportScope,
            retryReviewTransport: retryTransport,
            candidateInfrastructureFingerprint:
              scope.correctionScope.validationInfrastructureFingerprint,
            verifyCandidateScope:
              catalogScope === null && correctionBinding === undefined
                ? undefined
                : verifyDispatchScope,
            freshSession: correction !== null,
            recoveryContext: workContext({ includePolishSummary: true }),
          },
        );
        if (output === null) {
          return false;
        }
        if (
          correctionBinding !== undefined &&
          !(await verifyReviewTransportScope(correctionBinding))
        )
          return false;
        result = normalizeCandidateReviewRoleOutput(
          output,
          current.previousFindings,
        );
        scope = await verifiedCandidateScope(catalogScope);
        if (scope === null) {
          return false;
        }
        break;
      } catch (cause) {
        if (
          cause?.code !== "ERR_INVALID_POLISHING_OUTPUT" ||
          !isOutputDiagnostic(cause.diagnostic)
        ) {
          throw cause;
        }
        if (
          catalogScope !== null &&
          !(await verifiedCandidateScope(catalogScope))
        )
          return false;
        if (
          settlementScope !== undefined &&
          !(await verifyReviewTransportScope(settlementScope))
        )
          return false;
        const diagnostics = outputDiagnostics(cause, context).slice(
          0,
          MAX_DIAGNOSTIC_ITEMS,
        );
        const pendingCorrection = {
          ...scope.correctionScope,
          ...settlementScope,
          diagnostics,
        };
        if (state().reviewCorrection === null) {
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
            ...(settlementScope === undefined
              ? {}
              : {
                  reviewCorrection: {
                    ...state().reviewCorrection,
                    gitModeFingerprint: settlementScope.gitModeFingerprint,
                  },
                }),
            pendingReviewCorrection: pendingCorrection,
          },
          {
            pause: {
              reason: "review_output_invalid",
              code: "ERR_INVALID_POLISHING_OUTPUT",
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
              "Polishing paused: review_output_invalid.",
            ),
          },
        );
        return false;
      }
    }
    if (
      settlementScope !== undefined &&
      !(await verifyReviewTransportScope(settlementScope))
    )
      return false;
    if (result.status === "PRODUCT_DECISION_REQUIRED") {
      return productDecision(result.decision, "BOOTSTRAP");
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
    };
    const reportedFindings =
      result.status === "FINDINGS"
        ? result.findings.filter(
            ({ id }) => !findingOverrideApplies(id, reviewedFingerprint),
          )
        : [];
    const deferredFindings = state().previousFindings.filter(
      ({ id }) =>
        state().pendingDisputes.some(({ findingId }) => findingId === id) &&
        !reportedFindings.some((finding) => finding.id === id),
    );
    const findings = [...reportedFindings, ...deferredFindings];
    if (findings.length > 0) {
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
          findings,
          previousFindings: result.findings,
          correctionHistory: correction.history,
          sameFindingRounds: correction.sameFindingRounds,
          pendingCorrection: false,
          blockedSinceStagnation: correction.blockedSinceStagnation,
          reviewReconsideration: [],
          pendingReviewCorrection: null,
        },
        {
          nextCounters: correction.counters,
          publicActivity: activity(
            "reviewer",
            "review",
            "findings",
            `Candidate review left ${findings.length} blocking findings.`,
          ),
        },
      );
      return true;
    }
    const checkpoint =
      state().pendingDisputes.length === 0
        ? await checkpointAfterCandidateConvergence(reviewedFingerprint)
        : { workflowState: "RESOLVE_FINDINGS" };
    if (
      settlementScope !== undefined &&
      !(await verifyReviewTransportScope(settlementScope))
    )
      return false;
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
        pendingCorrection: state().pendingCorrection,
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

  async function runLazyConfirmationTurn() {
    const context = confirmationOutputContext("worker");
    while (true) {
      if (!(await verifyFinalizationGuidance())) return false;
      const current = state();
      if (current.finalizationResult.gitModeFingerprint === undefined)
        return handleConfirmationScopeDrift(
          current,
          COMPLETION_PROOF_UNAVAILABLE,
        );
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
          !reviewCorrectionMatchesScope(correction, scope))
      ) {
        return handleConfirmationScopeDrift(
          current,
          correction === null
            ? "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED"
            : "ERR_CONFIRMATION_CORRECTION_SCOPE_CHANGED",
        );
      }
      try {
        let acceptance;
        const output = await runRole(
          "worker",
          CLEAN_CONFIRM_SCHEMA,
          (evidence) => `${CLEAN_CONFIRM_INSTRUCTIONS}

${evidence}

Finalized content fingerprint: ${inspectedFingerprint}
Validation-infrastructure fingerprint: ${inspectedValidationFingerprint}

${confirmationValidationPrompt(current)}

Previous terminal-confirmation findings:
${JSON.stringify(current.previousFindings, null, 2)}${
            correction === null
              ? ""
              : `\n\n${CONFIRMATION_CORRECTION_INSTRUCTIONS}\n\nPending correction diagnostic batch:\n${JSON.stringify(correction, null, 2)}`
          }`,
          {
            checkpoint:
              correction === null ? "confirmation" : "confirmation-correction",
            expectedGitModeFingerprint:
              current.finalizationResult.gitModeFingerprint,
            async observeReadOnlyAcceptance(turnSnapshot, baseline) {
              acceptance = await captureTerminalAcceptance(
                current,
                turnSnapshot,
                baseline,
              );
            },
            freshSession: correction !== null,
            recoveryContext: workContext({ includePolishSummary: true }),
          },
        );
        if (output === null) {
          return false;
        }
        const result = normalizeConfirmationRoleOutput(
          output,
          current.previousFindings,
          current.finalizationResult.validationChanged,
          { clean: true },
        );
        const proof =
          result.status === "CLEAN" && result.validationChange !== "REJECTED"
            ? await observeTerminalAcceptance(current, acceptance)
            : null;
        if (proof?.drift) return handleTerminalProofDrift(proof.drift);
        const confirmedFingerprint =
          proof?.contentFingerprint ?? (await contentFingerprint());
        const confirmedValidationFingerprint =
          proof?.status === "empty"
            ? inspectedValidationFingerprint
            : await validationInfrastructureFingerprint(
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
          return productDecision(result.decision, "BOOTSTRAP");
        }
        if (await routeFinalizationRejection(result, confirmedFingerprint))
          return true;
        const reviewResult = {
          status: result.status === "CLEAN" ? "APPROVED" : "FINDINGS",
          validationChange: result.validationChange,
          validationEvidence: result.validationEvidence,
          fingerprint: confirmedFingerprint,
        };
        const acceptedValidation =
          result.validationChange === "ACCEPTED"
            ? {
                requiredChecks: current.finalizationResult.requiredChecks,
                validationInfrastructure:
                  current.finalizationResult.validationInfrastructure,
                validationInfrastructureFingerprint:
                  current.finalizationResult
                    .validationInfrastructureFingerprint,
              }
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
              pendingCorrection: true,
              blockedSinceStagnation: progress.blockedSinceStagnation,
            },
            {
              nextCounters: progress.counters,
              publicActivity: activity(
                "worker",
                "confirmation",
                "findings",
                `Terminal confirmation returned ${result.findings.length} blocking findings.`,
              ),
            },
          );
          return true;
        }
        return completeAcceptedPolishing(
          {
            ...state(),
            ...acceptedValidation,
            pendingConfirmationCorrection: null,
            reviewResult,
            reviewedFingerprint: confirmedFingerprint,
            cleanConfirmationFingerprint: confirmedFingerprint,
            workReports: reviewReportHistory(result),
            findings: [],
            previousFindings: [],
            pendingCorrection: false,
          },
          proof,
          activity(
            "worker",
            "confirmation",
            "clean",
            "Worker terminal confirmation accepted unchanged finalized content.",
          ),
        );
      } catch (cause) {
        if (
          cause?.code !== "ERR_INVALID_POLISHING_OUTPUT" ||
          !isOutputDiagnostic(cause.diagnostic)
        ) {
          throw cause;
        }
        const diagnostics = outputDiagnostics(cause, context).slice(
          0,
          MAX_DIAGNOSTIC_ITEMS,
        );
        const pendingCorrection = { ...scope, diagnostics };
        if (state().confirmationCorrection === null) {
          await transition({
            ...state(),
            confirmationCorrection: pendingCorrection,
            pendingConfirmationCorrection: pendingCorrection,
          });
          continue;
        }
        await transition(
          {
            ...state(),
            workflowState: "WAITING_FOR_USER",
            pendingConfirmationCorrection: pendingCorrection,
          },
          {
            pause: {
              reason: "confirmation_output_invalid",
              code: "ERR_INVALID_POLISHING_OUTPUT",
              explanation:
                "The bounded automatic terminal-confirmation correction remains invalid. Retry the same read-only correction after the backend can satisfy the unchanged contract.",
              evidence: diagnostics.map(
                ({ field, constraint }) =>
                  `Worker field ${field} violated ${constraint}.`,
              ),
              resumeState: "CONFIRM",
            },
          },
        );
        return false;
      }
    }
  }

  async function runIndependentConfirmationTurn() {
    const context = confirmationOutputContext("reviewer");
    let result;
    let fingerprint;
    let acceptance;
    while (true) {
      if (!(await verifyFinalizationGuidance())) return false;
      const current = state();
      if (current.finalizationResult.gitModeFingerprint === undefined)
        return handleConfirmationScopeDrift(
          current,
          COMPLETION_PROOF_UNAVAILABLE,
        );
      const correction = current.pendingConfirmationCorrection;
      const scope = confirmationCorrectionScope(current);
      fingerprint = await contentFingerprint();
      const validationFingerprint = await validationInfrastructureFingerprint(
        current.finalizationResult.validationInfrastructure,
      );
      if (fingerprint !== current.finalizedFingerprint) {
        await pauseAfterConfirmationContentDrift(
          current,
          "ERR_REVIEW_CONTENT_FINGERPRINT_CHANGED",
        );
        return false;
      }
      if (
        validationFingerprint !==
          current.finalizationResult.validationInfrastructureFingerprint ||
        (correction !== null &&
          !reviewCorrectionMatchesScope(correction, scope))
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
          "reviewer",
          REVIEW_SCHEMA,
          (evidence) => `${REVIEW_INSTRUCTIONS}

${PRODUCT_DECISION_INSTRUCTIONS}

${evidence}

${confirmationValidationPrompt(current)}

Previous terminal-confirmation findings:
${JSON.stringify(current.previousFindings, null, 2)}

Prior decisions:
${JSON.stringify(priorFindingDecisions(), null, 2)}${
            correction === null
              ? ""
              : `\n\n${CONFIRMATION_CORRECTION_INSTRUCTIONS}\n\nPending correction diagnostic batch:\n${JSON.stringify(correction, null, 2)}`
          }`,
          {
            checkpoint:
              correction === null ? "review" : "confirmation-correction",
            expectedGitModeFingerprint:
              current.finalizationResult.gitModeFingerprint,
            async observeReadOnlyAcceptance(turnSnapshot, baseline) {
              acceptance = await captureTerminalAcceptance(
                current,
                turnSnapshot,
                baseline,
              );
            },
            freshSession: correction !== null,
            recoveryContext: workContext({ includePolishSummary: true }),
          },
        );
        if (output === null) {
          return false;
        }
        result = normalizeConfirmationRoleOutput(
          output,
          current.previousFindings,
          current.finalizationResult.validationChanged,
        );
        break;
      } catch (cause) {
        if (
          cause?.code !== "ERR_INVALID_POLISHING_OUTPUT" ||
          !isOutputDiagnostic(cause.diagnostic)
        ) {
          throw cause;
        }
        const diagnostics = outputDiagnostics(cause, context).slice(
          0,
          MAX_DIAGNOSTIC_ITEMS,
        );
        const pendingCorrection = { ...scope, diagnostics };
        if (state().confirmationCorrection === null) {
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
                `Reviewer must correct ${diagnostics.length} terminal-confirmation contract ${diagnostics.length === 1 ? "violation" : "violations"}.`,
              ),
            },
          );
          continue;
        }
        await transition(
          {
            ...state(),
            workflowState: "WAITING_FOR_USER",
            pendingConfirmationCorrection: pendingCorrection,
          },
          {
            pause: {
              reason: "confirmation_output_invalid",
              code: "ERR_INVALID_POLISHING_OUTPUT",
              explanation:
                "The bounded automatic final Reviewer correction remains invalid. Retry the same read-only correction after the backend can satisfy the unchanged contract.",
              evidence: diagnostics.map(
                ({ field, constraint }) =>
                  `Reviewer field ${field} violated ${constraint}.`,
              ),
              resumeState: "CONFIRM",
            },
          },
        );
        return false;
      }
    }
    const current = state();
    if (result.status === "PRODUCT_DECISION_REQUIRED") {
      return productDecision(result.decision, "BOOTSTRAP");
    }
    const acceptedFindings =
      result.status === "APPROVED" ||
      result.findings.every(({ id }) =>
        findingOverrideApplies(id, fingerprint),
      );
    const acceptedValidationResult =
      result.validationChange !== "REJECTED" ||
      validationRejectionIsOverridden(result.findings, fingerprint);
    const proof =
      acceptedFindings && acceptedValidationResult
        ? await observeTerminalAcceptance(current, acceptance)
        : null;
    if (proof?.drift) return handleTerminalProofDrift(proof.drift);
    const reviewedFingerprint =
      proof?.contentFingerprint ?? (await contentFingerprint());
    if (reviewedFingerprint !== fingerprint) {
      await pauseAfterConfirmationContentDrift(
        state(),
        "ERR_REVIEW_CONTENT_FINGERPRINT_CHANGED",
      );
      return false;
    }
    const reviewedValidationFingerprint =
      proof?.status === "empty"
        ? current.finalizationResult.validationInfrastructureFingerprint
        : await validationInfrastructureFingerprint(
            current.finalizationResult.validationInfrastructure,
          );
    if (
      reviewedValidationFingerprint !==
      current.finalizationResult.validationInfrastructureFingerprint
    ) {
      return handleConfirmationScopeDrift(
        current,
        "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
      );
    }
    if (await routeFinalizationRejection(result, reviewedFingerprint))
      return true;
    const reviewResult = {
      status: result.status,
      validationChange: result.validationChange,
      validationEvidence: result.validationEvidence,
      fingerprint: reviewedFingerprint,
    };
    const findings =
      result.status === "FINDINGS"
        ? result.findings.filter(
            ({ id }) => !findingOverrideApplies(id, reviewedFingerprint),
          )
        : [];
    const acceptedValidation =
      result.validationChange === "ACCEPTED"
        ? {
            requiredChecks: current.finalizationResult.requiredChecks,
            validationInfrastructure:
              current.finalizationResult.validationInfrastructure,
            validationInfrastructureFingerprint:
              current.finalizationResult.validationInfrastructureFingerprint,
          }
        : {};
    if (findings.length > 0) {
      const progress = correctionUpdate({
        fingerprint: reviewedFingerprint,
        finalizationIssueIds: [],
        findingIds: findings.map(({ id }) => id),
      });
      await transition(
        {
          ...state(),
          ...acceptedValidation,
          ...clearedCandidateAndConfirmationGate(current),
          workflowState: "RESOLVE_FINDINGS",
          findings,
          previousFindings: result.findings,
          workReports: reviewReportHistory(result),
          pendingDisputes: [],
          correctionHistory: progress.history,
          sameFindingRounds: progress.sameFindingRounds,
          pendingCorrection: false,
          blockedSinceStagnation: progress.blockedSinceStagnation,
          reviewReconsideration: [],
        },
        {
          nextCounters: progress.counters,
          publicActivity: activity(
            "reviewer",
            "confirmation",
            "findings",
            `Terminal confirmation left ${findings.length} blocking findings.`,
          ),
        },
      );
      return true;
    }
    return completeAcceptedPolishing(
      {
        ...state(),
        ...acceptedValidation,
        reviewResult,
        reviewedFingerprint,
        findings: [],
        previousFindings: result.status === "FINDINGS" ? result.findings : [],
        workReports: reviewReportHistory(result),
        pendingDisputes: [],
        pendingCorrection: false,
        reviewReconsideration: [],
        pendingConfirmationCorrection: null,
      },
      proof,
      activity(
        "reviewer",
        "confirmation",
        result.status === "APPROVED" ? "approved" : "overrides-applied",
        "Reviewer confirmed the finalized content for runner handoff.",
      ),
    );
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

${PRODUCT_DECISION_INSTRUCTIONS}

${evidence}

Current findings:
${JSON.stringify(disputedFindings, null, 2)}

Worker disputes:
${JSON.stringify(current.pendingDisputes, null, 2)}`,
      {
        checkpoint: "review",
        recoveryContext: workContext({ includePolishSummary: true }),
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
      return productDecision(result.decision, "BOOTSTRAP");
    }
    const decisions = new Map(
      result.decisions.map((decision) => [decision.findingId, decision]),
    );
    const findings = disputedFindings.filter(
      ({ id }) => decisions.get(id)?.direction !== "WITHDRAW",
    );
    const pendingDisputes = current.pendingDisputes.filter((dispute) => {
      const decision = decisions.get(dispute.findingId);
      return (
        decision.direction === "UPHOLD" &&
        current.disputeCounts[dispute.findingId] >=
          current.settings.maxDisputesPerFinding
      );
    });
    const disputeHistory = [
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
    ];
    const findingDecisions = compactFindingDecisions(
      current,
      {
        findings,
        pendingDisputes,
        disputeHistory,
      },
      { overflowCode: "ERR_INVALID_POLISHING_OUTPUT" },
    );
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
        ...findingDecisions,
        workReports: retainWorkReport(current.workReports, {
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
    const reviewerResponse = [...current.disputeHistory]
      .reverse()
      .find(({ findingId }) => findingId === dispute.findingId);
    const output = await runRole(
      "arbiter",
      FINDING_ARBITRATION_SCHEMA,
      (evidence) => `${FINDING_ARBITRATION_INSTRUCTIONS}

${PRODUCT_DECISION_INSTRUCTIONS}

${evidence}

Finding:
${JSON.stringify(finding, null, 2)}

Worker dispute:
${JSON.stringify(dispute, null, 2)}

Reviewer response:
${JSON.stringify(reviewerResponse, null, 2)}

Prior decisions:
${JSON.stringify(priorFindingDecisions([dispute.findingId]), null, 2)}`,
      {
        checkpoint: "arbitration",
        recoveryContext: workContext({ includePolishSummary: true }),
      },
    );
    if (output === null) {
      return false;
    }
    const result = normalizeFindingArbitration(output);
    if (result.direction === "REQUIREMENT_AMBIGUOUS") {
      return productDecision(result.decision, "BOOTSTRAP", {
        workReport: {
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
    const findingDecisions = compactFindingDecisions(current, {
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
    });
    await transition(
      {
        ...state(),
        ...(findings.length === 0 && pendingDisputes.length === 0
          ? clearedGateAfterResolvedFindings(current)
          : {}),
        workflowState:
          findings.length === 0 && pendingDisputes.length === 0
            ? candidateCheckpoint(current.settings)
            : state().workflowState,
        findings,
        pendingDisputes,
        ...findingDecisions,
        workReports: retainWorkReport(current.workReports, {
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

  async function verifyStagnationInfrastructure(
    expectedInfrastructure,
    { nextActiveTurn } = {},
  ) {
    const infrastructure = await inspectEffectiveInfrastructure({
      nextActiveTurn,
    });
    if (infrastructure === expectedInfrastructure) return true;
    if (infrastructure !== undefined)
      await pause(
        "unsafe_git_state",
        { code: "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED" },
        {},
        { nextActiveTurn },
      );
    return false;
  }

  async function verifyStagnationScope(expectedInfrastructure) {
    return (
      (await readCurrentInputs()) !== null &&
      (await verifyPersistedRepository()) &&
      (await verifyFinalizationGuidance()) &&
      verifyStagnationInfrastructure(expectedInfrastructure)
    );
  }

  async function exhaustStagnation(
    diagnostics,
    correction = state().stagnationCorrection,
  ) {
    await pause(
      "arbitration_output_invalid",
      STAGNATION_PAUSE_DETAILS,
      {
        stagnationCorrection: {
          ...correction,
          stage: "exhausted",
          retryAuthorized: false,
          outputDiagnostics: diagnostics,
        },
      },
      { nextActiveTurn: null },
    );
    return false;
  }

  async function publishStagnationResult(
    response,
    error,
    context,
    { acknowledgedSessions, contextKey },
  ) {
    const current = state();
    const correction = current.stagnationCorrection;
    let result;
    let diagnostics;
    try {
      if (error !== undefined)
        throw invalidRoleOutput(
          "Arbiter returned invalid structured output.",
          context,
          { field: "result", constraint: "provider-structured-output" },
        );
      if (!isRecord(response) || !isRecord(response.structured))
        throw invalidRoleOutput(
          "Arbiter returned no structured result.",
          context,
          { field: "result", constraint: "single-object" },
        );
      result = normalizeStagnationResult(response.structured, current);
      await recordSession(
        "arbiter",
        response.sessionId,
        acknowledgedSessions.has(response.sessionId)
          ? response.sessionId
          : undefined,
        contextKey,
      );
    } catch (cause) {
      if (
        protectedPublicationFailure !== null ||
        cause?.code !== "ERR_INVALID_POLISHING_OUTPUT"
      )
        throw cause;
      diagnostics = outputDiagnostics(cause, context)
        .slice(0, MAX_DIAGNOSTIC_ITEMS)
        .map(stagnationDiagnostic)
        .filter(
          (entry, index, entries) =>
            entries.findIndex((other) => isDeepStrictEqual(entry, other)) ===
            index,
        );
    }
    if (diagnostics !== undefined) {
      if (correction.attempts > 1 || correction.additionalAttempts > 0)
        return exhaustStagnation(diagnostics);
      await transition({
        ...current,
        stagnationCorrection: {
          ...correction,
          stage: "ready",
          outputDiagnostics: diagnostics,
        },
      });
      return;
    }

    const decision = result.direction === "PRODUCT_DECISION_REQUIRED";
    await transition({
      ...state(),
      stagnationCorrection: {
        ...correction,
        outputDiagnostics: [],
        direction: decision ? null : result,
        decisionIntent: decision
          ? {
              decision: result.decision,
              rationale: result.rationale,
              number: counters().productDecisions + 1,
              expectedHash: currentRun.hashes.executionClarifications,
            }
          : null,
      },
    });
  }

  function hasStagnationContinuation(correction) {
    return (
      correction.retryAuthorized ||
      matchesStagnationBackoff(currentRun) ||
      runtime.catalogRetry?.resuming("arbiter", correction.checkpoint)
    );
  }

  async function recoverStagnationTurn() {
    const correction = state().stagnationCorrection;
    try {
      await runtime.git.reconcileInterrupted(state().repositoryBaseline, {
        allowWorkspaceChanges: false,
        allowIndexChanges: false,
      });
    } catch (cause) {
      if (cause?.code !== "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED")
        throw cause;
      await pause(
        interruptedControlChange(cause),
        { code: cause.code },
        {},
        { nextActiveTurn: null },
      );
      return false;
    }
    if (correction === null) {
      if (
        (await readCurrentInputs()) === null ||
        !(await verifyFinalizationGuidance())
      )
        return false;
      const infrastructure = await inspectEffectiveInfrastructure();
      if (typeof infrastructure !== "string") return false;
      return exhaustStagnation(
        [INTERRUPTED_STAGNATION_DIAGNOSTIC],
        lostStagnationAttempt(
          currentRun,
          infrastructure,
          legacyStagnationStart(run),
        ),
      );
    }
    if (!(await verifyStagnationScope(correction.infrastructureFingerprint))) {
      currentRun = await finishAgentTurn(interruptedTurn);
      return false;
    }
    if (
      correction.stage === "invoked" &&
      correction.direction === null &&
      correction.decisionIntent === null
    ) {
      const rejection = operatorStopReadOnlyCatalogRejection;
      const catalogBinding = {
        role: "arbiter",
        checkpoint: correction.checkpoint,
        resumeState: "RESOLVE_FINDINGS",
      };
      if (
        operatorStop &&
        rejection !== null &&
        matchesStagnationCatalogAttempt(
          currentRun,
          catalogBinding,
          rejection.turnStart,
          rejection.attempt,
        )
      ) {
        await pause("backend_unavailable", {
          ...catalogBinding,
          code: runtime.catalogRetry.code,
        });
        return false;
      }
      return exhaustStagnation([INTERRUPTED_STAGNATION_DIAGNOSTIC]);
    }
    currentRun = await finishAgentTurn(interruptedTurn);
    assertRun(currentRun);
    interruptedTurn = null;
    return true;
  }

  async function continueStagnation() {
    const correction = state().stagnationCorrection;
    if (!(await verifyStagnationScope(correction.infrastructureFingerprint)))
      return false;
    if (correction.decisionIntent !== null)
      return appendClarification(
        stagnationAppendPayload(correction.decisionIntent),
      );
    if (correction.direction !== null)
      return settleStagnationDirection(correction.direction);
    if (
      correction.stage === "invoked" &&
      !hasStagnationContinuation(correction)
    )
      return exhaustStagnation([INTERRUPTED_STAGNATION_DIAGNOSTIC]);
    return arbitrateStagnation();
  }

  async function arbitrateStagnation() {
    const current = state();
    const correction = current.stagnationCorrection;
    const infrastructure =
      correction?.infrastructureFingerprint ??
      (await inspectEffectiveInfrastructure());
    if (typeof infrastructure !== "string") return false;
    const legacyCatalog = runtime.catalogRetry?.resuming(
      "arbiter",
      LEGACY_ARBITRATION_CHECKPOINT,
    );
    const legacyRecovery = legacyStagnationRecoveryBoundary(currentRun);
    if (!legacyCatalog && legacyRecovery !== undefined) {
      if (!(await verifyStagnationScope(infrastructure))) return false;
      return exhaustStagnation(
        [INTERRUPTED_STAGNATION_DIAGNOSTIC],
        lostStagnationAttempt(currentRun, infrastructure, legacyRecovery),
      );
    }
    const retainedLegacyCheckpoint =
      legacyCatalog ||
      (correction?.checkpoint === LEGACY_ARBITRATION_CHECKPOINT &&
        (correction.stage === "invoked" ||
          [currentRun.availabilityRetry, currentRun.inactivityRecovery].some(
            (episode) => episode?.checkpoint === LEGACY_ARBITRATION_CHECKPOINT,
          )));
    const diagnostics = correction?.outputDiagnostics ?? [];
    const correctionContext =
      diagnostics.length === 0
        ? ""
        : `\n\nCorrect the Arbiter result using the same schema. Diagnostic batch:\n${JSON.stringify(diagnostics, null, 2)}`;
    const output = await runRole(
      "arbiter",
      STAGNATION_SCHEMA,
      (evidence) => `${STAGNATION_INSTRUCTIONS}

${PRODUCT_DECISION_INSTRUCTIONS}

${evidence}

Current blockers and correction history:
${JSON.stringify(
  {
    finalizationResult: current.finalizationResult,
    findings: current.findings,
    pendingDisputes: current.pendingDisputes,
    correctionHistory: current.correctionHistory,
  },
  null,
  2,
)}${correctionContext}`,
      {
        checkpoint: (retainedLegacyCheckpoint
          ? LEGACY_ARBITRATION_CHECKPOINT
          : STAGNATION_CHECKPOINT
        )
          .split(":")
          .at(-1),
        reserveStagnation: infrastructure,
        freshSession: true,
        recoveryContext: workContext({ includePolishSummary: true }),
      },
    );
    return output !== null && state().workflowState === "RESOLVE_FINDINGS";
  }

  async function settleStagnationDirection(result) {
    const [kind, message] = {
      REWORK_IMPLEMENTATION: [
        "rework-polishing",
        "Stagnation Arbiter requested full polishing rework.",
      ],
      RECONSIDER_FINDINGS: [
        "reconsider-findings",
        "Stagnation Arbiter requested Reviewer reconsideration.",
      ],
      CONTINUE_FIXES: [
        "continue-fixes",
        "Stagnation Arbiter requested continued fixes.",
      ],
    }[result.direction];
    await transition(applyStagnationDirection(state(), result), {
      publicActivity: activity("arbiter", "resolution", kind, message),
    });
    return true;
  }

  async function runResolutionTurn() {
    if (state().stagnationCorrection !== null) return continueStagnation();
    const continuingRepair =
      state().resolutionCorrection?.stage === "repair-authorized";
    if (state().resolutionCorrection !== null && !continuingRepair) {
      return continueResolutionCorrection();
    }
    if (
      continuingRepair &&
      ((await readCurrentInputs()) === null ||
        !(await verifyPersistedRepository()) ||
        !(await verifyFinalizationGuidance()) ||
        (await resolutionScopeChanged()))
    )
      return false;
    const current = state();
    const route = selectResolutionRoute(current);
    if (
      runtime.catalogRetry?.resuming(
        "arbiter",
        LEGACY_ARBITRATION_CHECKPOINT,
      ) &&
      !["finding-arbitration", "stagnation-arbitration"].includes(route.kind)
    )
      throw workflowError(
        "Model catalog retry changed its frozen checkpoint.",
        "ERR_MODEL_CATALOG_CHECKPOINT_CHANGED",
      );
    switch (route.kind) {
      case "candidate-reconvergence":
        await transition({
          ...current,
          ...clearedCandidateAndConfirmationGate(current),
          workflowState: candidateCheckpoint(current.settings),
        });
        return true;
      case "finding-arbitration":
        return arbitrateFinding(route.arbitration);
      case "reconsider-disputes":
        return reconsiderDisputes();
      case "stable-findings":
        await pause("no_progress", {
          findingIds: route.findingIds,
          reason: "stable_findings",
          resumeState: "RESOLVE_FINDINGS",
        });
        return false;
      case "recurrent-stagnation":
        await pause("no_progress", {
          correctionRounds: counters().correctionRounds,
          reason: "recurrent_stagnation",
          resumeState: "RESOLVE_FINDINGS",
        });
        return false;
      case "stagnation-arbitration":
        return arbitrateStagnation();
    }
    const budgetExhausted =
      !continuingRepair &&
      resolutionFixBudgetExhausted(
        current,
        counters().fixRounds,
        retryCheckpointEvidence()?.checkpoint,
      );
    const blockers = activeBlockers();
    const nonDisputableIds = new Set(
      resolutionNonDisputableIds(current, blockers),
    );
    if (
      budgetExhausted &&
      blockers.every(({ id }) => id.startsWith("F") || nonDisputableIds.has(id))
    ) {
      await pause("fix_limit_reached", {
        fixRounds: counters().fixRounds,
        resumeState: "RESOLVE_FINDINGS",
      });
      return false;
    }
    const facts = Object.freeze({
      blockers,
      nonDisputableIds: [...nonDisputableIds],
      budgetExhausted,
    });
    const options = {
      access: budgetExhausted ? "read-only" : "workspace-write",
      checkpoint: "work",
      recoveryContext: workContext({ includePolishSummary: true }),
    };
    if (!polishingPolicy(current.settings).independentReview) {
      // Lazy mode keeps its existing finding-resolution contract.
      const beforeFingerprint = await contentFingerprint();
      const turn = await runRole(
        "worker",
        FINDING_RESOLUTION_SCHEMA,
        (evidence) => resolutionPrompt(facts, evidence),
        { ...options, reportWorkspaceChange: true },
      );
      if (turn === null) {
        return false;
      }
      const result = normalizeResolutionResult(
        turn.output,
        blockers,
        nonDisputableIds,
      );
      return settleResolution(result, current, {
        budgetExhausted,
        contentChanged: (await contentFingerprint()) !== beforeFingerprint,
        reconciled: turn.workspaceChanged,
      });
    }
    if (continuingRepair)
      await runtime.adapters.worker.probe({ access: "workspace-write" });
    let output;
    try {
      output = await runRole(
        "worker",
        FINDING_RESOLUTION_SCHEMA,
        (evidence) => resolutionPrompt(facts, evidence),
        {
          ...options,
          // Classified in-process retries keep the round's original content
          // so a reconciled partial write still settles as changed content.
          reserveResolution: {
            ...facts,
            beforeFingerprint: current.repositoryBaseline.contentFingerprint,
            ...(continuingRepair
              ? { repair: current.resolutionCorrection.repair }
              : {}),
          },
          classifyResult: (structured) =>
            classifyResolutionResult(structured, facts),
        },
      );
    } catch (cause) {
      if (
        (cause?.code !== "ERR_INVALID_POLISHING_OUTPUT" &&
          !runtime.catalogRetry?.hasPossibleEffect(cause)) ||
        state().resolutionCorrection?.stage !== "ready"
      )
        throw cause;
      return restateResolution();
    }
    if (output === null) {
      return false;
    }
    if (output === availabilityRetry) return continueResolutionCorrection();
    return state().resolutionCorrection.diagnostics.length === 0
      ? acceptResolutionOutput(output)
      : restateResolution();
  }

  function resolutionPrompt(
    { blockers, nonDisputableIds, budgetExhausted },
    evidence,
  ) {
    const current = state();
    return `${FINDING_RESOLUTION_INSTRUCTIONS}

${prefinalizationTrustedCommands()}${
      current.resolutionCorrection?.stage === "repair-authorized"
        ? "\nThis is one explicitly authorized new repair against the preserved candidate, not replay of the retired effect. Preserve original blockers and historical uncertainty; retained UNFINISHED reports establish no past dispositions or validation credit. Consumed attempts and pending fix accounting remain binding."
        : ""
    }${
      budgetExhausted
        ? "\nThe fix budget is exhausted: do not modify the repository and return DISPUTE only where valid; a required FIX will pause for additional budget."
        : ""
    }

${PRODUCT_DECISION_INSTRUCTIONS}

${evidence}

Current blockers:
${JSON.stringify(blockers, null, 2)}${
      nonDisputableIds.length === 0
        ? ""
        : `\n\nThese finding IDs cannot be disputed and must be fixed:\n${nonDisputableIds.join(", ")}`
    }${
      current.stagnationDirection?.direction === "CONTINUE_FIXES"
        ? `\n\nStagnation Arbiter direction:\n${JSON.stringify(current.stagnationDirection, null, 2)}`
        : ""
    }

Prior decisions:
${JSON.stringify(priorFindingDecisions(blockers.map(({ id }) => id)), null, 2)}`;
  }

  // Changed resolution content enters candidate convergence exactly as the
  // writable reconciliation did before reports were settled durably.
  function changedResolutionMove(current) {
    return {
      ...clearedCandidateAndTerminalGate(),
      workflowState: candidateCheckpoint(current.settings),
      previousFindings:
        current.findings.length === 0
          ? current.previousFindings
          : current.findings,
      findings: [],
      finalizationCorrection: null,
      pendingFinalizationCorrection: null,
      pendingCorrection: true,
      reviewReconsideration: [],
    };
  }

  // Publish the reconciled original effects before its report is settled:
  // changed content is charged once and invalidates every dependent approval
  // while RESOLVE_FINDINGS and its blockers remain the active checkpoint.
  async function publishResolutionReady(repository, diagnostics) {
    const current = state();
    const checkpoint = current.resolutionCorrection;
    const changed =
      repository.contentFingerprint !== checkpoint.beforeFingerprint;
    const charge = changed && !current.pendingCorrection;
    const validationFingerprint = await validationInfrastructureFingerprint(
      current.validationInfrastructure,
      repository.projectPath,
    );
    await transition(
      {
        ...current,
        repositoryBaseline: repository,
        ...(changed
          ? {
              ...clearedCandidateAndTerminalGate(),
              ...(current.finalizationResult?.status === "FAIL"
                ? {
                    finalizationResult: current.finalizationResult,
                    finalizedFingerprint: current.finalizedFingerprint,
                  }
                : {}),
              finalizationCorrection: null,
              pendingFinalizationCorrection: null,
              pendingCorrection: true,
              reviewReconsideration: [],
            }
          : {}),
        resolutionCorrection: {
          ...checkpoint,
          stage: "ready",
          contentChanged: changed,
          candidate: {
            ...Object.fromEntries(
              RESOLUTION_CANDIDATE_REPOSITORY_FIELDS.map((field) => [
                field,
                repository[field],
              ]),
            ),
            validationInfrastructureFingerprint: validationFingerprint,
          },
          fixCharged: charge,
          diagnostics: [...diagnostics],
        },
      },
      {
        nextCounters: {
          ...counters(),
          fixRounds: counters().fixRounds + (charge ? 1 : 0),
        },
      },
    );
  }

  async function acceptResolutionOutput(output) {
    // A read-only turn verifies only the repository. Drift of external frozen
    // guidance or the bound infrastructure retains the unsettled checkpoint.
    if (
      !(await verifyFinalizationGuidance()) ||
      (await resolutionScopeChanged())
    )
      return false;
    const checkpoint = state().resolutionCorrection;
    const result = normalizeResolutionResult(
      output,
      checkpoint.blockers,
      new Set(checkpoint.nonDisputableIds),
      { recoveryOnly: checkpoint.stage === "correcting" },
    );
    if (result.status === "UNFINISHED") {
      const report = unfinishedResolutionReport(state(), result);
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
          resolutionCorrection: {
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
    return settleResolution(result, state(), {
      budgetExhausted: checkpoint.budgetExhausted,
      contentChanged: checkpoint.contentChanged,
    });
  }

  // One owner settles original and restated reports. `current` is the state
  // the decisions apply to; `reconciled` marks lazy content already moved.
  async function settleResolution(
    result,
    current,
    { budgetExhausted, contentChanged, reconciled = false },
  ) {
    const checkpoint = state().resolutionCorrection;
    const retire = checkpoint === null ? {} : { resolutionCorrection: null };
    if (result.status === "VALIDATION_POLICY_BLOCKED")
      return validationPolicyBlocked(result, "RESOLVE_FINDINGS");
    if (result.status === "PRODUCT_DECISION_REQUIRED") {
      if (checkpoint === null) {
        return productDecision(result.decision, "BOOTSTRAP");
      }
      await transition({
        ...state(),
        resolutionCorrection: {
          ...checkpoint,
          productDecision: {
            decision: result.decision,
            number: counters().productDecisions + 1,
            expectedHash: currentRun.hashes.executionClarifications,
            resultHash: null,
          },
        },
      });
      return settleResolutionProductDecision();
    }
    if (result.status === "BLOCKED") {
      const details = { explanation: result.reason, evidence: result.evidence };
      const workReports = retainWorkReport(state().workReports, {
        phase: "RESOLVE_FINDINGS",
        ...result,
      });
      if (checkpoint?.stage === "correcting") {
        // The report cannot be established: keep the consumed restatement.
        await pause(
          "environment_blocked",
          { ...details, resumeState: "RESOLVE_FINDINGS" },
          {
            workReports,
            resolutionCorrection: { ...checkpoint, stage: "blocked" },
          },
        );
        return false;
      }
      const move = checkpoint !== null && contentChanged;
      await pause(
        "environment_blocked",
        {
          ...details,
          resumeState: move
            ? candidateCheckpoint(current.settings)
            : state().workflowState,
        },
        {
          ...(move ? changedResolutionMove(state()) : {}),
          ...retire,
          workReports,
        },
      );
      return false;
    }
    const workReports = retainWorkReport(state().workReports, {
      phase: "RESOLVE_FINDINGS",
      decisions: result.decisions,
    });
    const requiresFix = result.decisions.some(
      ({ decision }) => decision === "FIX",
    );
    const newDisputes = result.decisions
      .filter(({ decision }) => decision === "DISPUTE")
      .map((decision) => ({
        findingId: decision.id,
        reason: decision.reason,
        evidence: decision.evidence,
      }));
    const pendingDisputes =
      current.finalizationResult?.status === "FAIL"
        ? current.pendingDisputes
        : newDisputes;
    const disputeCounts = { ...current.disputeCounts };
    for (const { findingId } of newDisputes) {
      disputeCounts[findingId] = (disputeCounts[findingId] ?? 0) + 1;
    }
    const reservedDisputeHistory = newDisputes.map((dispute) => ({
      findingId: dispute.findingId,
      attempt: disputeCounts[dispute.findingId],
      direction: "UPHOLD",
      workerReason: dispute.reason,
      workerEvidence: dispute.evidence,
      reviewerReason: ".",
      reviewerEvidence: [],
    }));
    const findingDecisions = compactFindingDecisions(
      current,
      {
        pendingDisputes,
        disputeCounts,
      },
      {
        additionalDisputeHistory: reservedDisputeHistory,
        overflowCode: "ERR_INVALID_POLISHING_OUTPUT",
      },
    );
    if (budgetExhausted && requiresFix) {
      await transition(
        {
          ...state(),
          workflowState: "WAITING_FOR_USER",
          pendingDisputes,
          ...findingDecisions,
          workReports,
          ...retire,
        },
        {
          pause: {
            reason: "fix_limit_reached",
            fixRounds: counters().fixRounds,
            resumeState: "RESOLVE_FINDINGS",
          },
          publicActivity: activity(
            "runner",
            "polishing",
            "paused",
            "Polishing paused: fix_limit_reached.",
          ),
        },
      );
      return false;
    }
    if (reconciled) {
      if (newDisputes.length > 0 || workReports !== state().workReports)
        await transition({
          ...state(),
          pendingDisputes,
          ...findingDecisions,
          workReports,
        });
      return true;
    }
    if (requiresFix || contentChanged) {
      await transition(
        {
          ...state(),
          ...(contentChanged || !finalizationGatePassed(current)
            ? clearedCandidateAndTerminalGate()
            : clearedCandidateAndConfirmationGate(current)),
          ...(contentChanged
            ? changedResolutionMove(state())
            : {
                workflowState: candidateCheckpoint(current.settings),
                previousFindings:
                  current.findings.length === 0
                    ? current.previousFindings
                    : current.findings,
                findings: [],
                pendingCorrection: true,
                reviewReconsideration: [],
              }),
          pendingDisputes,
          ...findingDecisions,
          workReports,
          ...retire,
        },
        {
          nextCounters: {
            ...counters(),
            fixRounds:
              counters().fixRounds + (state().pendingCorrection ? 0 : 1),
          },
          publicActivity: activity(
            "worker",
            "resolution",
            "fixed",
            "Worker completed a batched blocker fix round.",
          ),
        },
      );
      return true;
    }
    await transition(
      {
        ...state(),
        pendingDisputes,
        ...findingDecisions,
        workReports,
        ...retire,
      },
      {
        publicActivity: activity(
          "worker",
          "resolution",
          "disputed",
          `Worker disputed ${newDisputes.length} findings with evidence.`,
        ),
      },
    );
    return true;
  }

  async function settleResolutionProductDecision() {
    const settlement = state().resolutionCorrection.productDecision;
    // Drift retains the intent and checkpoint without transcript mutation.
    if (
      (await readCurrentInputs({ allowProductDecisionAppend: true })) ===
        null ||
      !(await verifyPersistedRepository()) ||
      (await resolutionScopeChanged()) ||
      !(await verifyFinalizationGuidance())
    )
      return false;
    return productDecision(settlement.decision, "BOOTSTRAP", { settlement });
  }

  async function continueResolutionCorrection() {
    const checkpoint = state().resolutionCorrection;
    if (checkpoint.stage === "invoking") {
      // The original turn retired without publishing a report. Never replay it.
      const inspected = await reconcileOriginalResolution();
      if (inspected === null) return false;
      await publishResolutionReady(inspected, [
        INTERRUPTED_RESOLUTION_DIAGNOSTIC,
      ]);
    } else if (
      !["ready", "retry-ready", "correcting"].includes(checkpoint.stage)
    ) {
      throw workflowError("Finding-resolution correction cannot continue.");
    }
    return restateResolution();
  }

  async function authorizeFindingRepair(
    additionalFixRounds = state().additionalFixRounds,
  ) {
    if (
      (await readCurrentInputs()) === null ||
      !(await verifyPersistedRepository()) ||
      !(await verifyFinalizationGuidance()) ||
      (await resolutionScopeChanged())
    )
      return false;
    if (currentRun.activeTurn !== null || interruptedTurn !== null)
      throw workflowError("Finding repair still has an execution owner.");
    const current = state();
    if (
      !current.pendingCorrection &&
      counters().fixRounds >=
        current.settings.maxFixRounds + additionalFixRounds
    ) {
      await pause("fix_limit_reached", {
        fixRounds: counters().fixRounds,
        resumeState: "RESOLVE_FINDINGS",
      });
      return false;
    }
    const next = { ...current, additionalFixRounds };
    await transition(
      {
        ...next,
        workflowState: "RESOLVE_FINDINGS",
        resolutionCorrection: {
          ...current.resolutionCorrection,
          stage: "repair-authorized",
          factsFingerprint: resolutionFactsFingerprint(next),
        },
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

  async function reconcileOriginalResolution() {
    const checkpoint = state().resolutionCorrection;
    try {
      const inspected = await runtime.git.reconcileInterrupted(
        state().repositoryBaseline,
        {
          allowIndexChanges: false,
          allowWorkspaceChanges:
            checkpoint.access === "workspace-write" &&
            !(
              interruptedWritableNoEffect && interruptedTurn === run.activeTurn
            ),
        },
      );
      if (
        checkpoint.access === "read-only" ||
        (await verifyFinalizationGuidance({
          projectPath: inspected.projectPath,
          repositoryBaseline: inspected,
        }))
      )
        return inspected;
      // The guidance stop requires a new run and retains the checkpoint;
      // retire the inspected turn.
      if (interruptedTurn !== null) {
        currentRun = await finishAgentTurn(interruptedTurn);
        assertRun(currentRun);
        interruptedTurn = null;
      }
      return null;
    } catch (cause) {
      if (cause?.code !== "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED") {
        throw cause;
      }
      await pause(interruptedControlChange(cause), { code: cause.code });
      return null;
    }
  }

  async function resolutionScopeChanged() {
    const { candidate } = state().resolutionCorrection;
    if (
      (await validationInfrastructureFingerprint(
        state().validationInfrastructure,
      )) === candidate.validationInfrastructureFingerprint
    )
      return false;
    await pause("unsafe_git_state", {
      code: "ERR_RESOLUTION_CORRECTION_SCOPE_CHANGED",
    });
    return true;
  }

  // Stop reconciliation settles the checkpoint without invoking an agent.
  async function stopResolutionCorrection() {
    const checkpoint = state().resolutionCorrection;
    // A retained `invoking` checkpoint may outlive its retired original turn.
    const original = checkpoint.stage === "invoking";
    const inspected = await runtime.git.reconcileInterrupted(
      state().repositoryBaseline,
      {
        allowWorkspaceChanges:
          original &&
          checkpoint.access === "workspace-write" &&
          !interruptedWritableNoEffect,
        allowIndexChanges: false,
      },
    );
    if (
      state().pendingEdit === null &&
      (await readCurrentInputs({
        allowProductDecisionAppend: checkpoint.productDecision !== null,
      })) === null
    )
      return;
    if (original) {
      await publishResolutionReady(inspected, [
        INTERRUPTED_RESOLUTION_DIAGNOSTIC,
      ]);
    } else if (
      checkpoint.candidate !== null &&
      (await resolutionScopeChanged())
    ) {
      return;
    }
    if (interruptedTurn !== null) {
      const binding = {
        role: "worker",
        checkpoint: RESOLUTION_CORRECTION_CHECKPOINT,
        resumeState: state().workflowState,
      };
      const rejection = operatorStopReadOnlyCatalogRejection;
      if (
        rejection !== null &&
        matchesResolutionRestatementCatalogAttempt(
          currentRun,
          binding,
          rejection.turnStart,
          rejection.attempt,
        )
      ) {
        if (!(await verifyFinalizationGuidance())) return;
        await pause("backend_unavailable", {
          ...binding,
          code: runtime.catalogRetry.code,
        });
        return;
      }
      const recovery = currentRun.inactivityRecovery;
      const expired =
        recovery?.expiryRevision < currentRun.stopRequest?.acceptedRevision &&
        hasInterruptedRestatementExpiry(checkpoint);
      if (expired && recovery.attempt === 2) {
        await transition(
          {
            ...state(),
            resolutionCorrection: { ...checkpoint, stage: "retry-ready" },
          },
          { nextActiveTurn: null },
        );
      } else {
        if (
          !expired &&
          checkpoint.stage === "correcting" &&
          checkpoint.productDecision === null
        )
          await exhaustResolutionCorrection([
            INTERRUPTED_RESOLUTION_DIAGNOSTIC,
          ]);
        currentRun = await finishAgentTurn(interruptedTurn, {
          expiredRestatement: expired,
        });
      }
      interruptedTurn = null;
    }
  }

  async function exhaustResolutionCorrection(diagnostics, options) {
    await pause(
      "resolution_output_invalid",
      {
        code: "ERR_INVALID_POLISHING_OUTPUT",
        explanation: RESOLUTION_OUTPUT_RETRY_EXPLANATION,
        evidence: diagnostics.map(
          ({ field, constraint }) =>
            `Worker field ${field} violated ${constraint}.`,
        ),
        resumeState: "RESOLVE_FINDINGS",
      },
      {
        resolutionCorrection: {
          ...state().resolutionCorrection,
          stage: "exhausted",
          diagnostics: [...diagnostics],
        },
      },
      options,
    );
    return false;
  }

  // Restate the original report in a fresh read-only session. Consumption is
  // durable before invocation; a lost or invalid restatement exhausts it.
  async function restateResolution() {
    let checkpoint = state().resolutionCorrection;
    if (checkpoint.productDecision !== null) {
      return settleResolutionProductDecision();
    }
    if (
      (await readCurrentInputs()) === null ||
      !(await verifyPersistedRepository()) ||
      (await resolutionScopeChanged())
    )
      return false;
    if (
      checkpoint.stage === "correcting" &&
      !restatementAuthorized &&
      !restatementRetryPending()
    ) {
      return exhaustResolutionCorrection([INTERRUPTED_RESOLUTION_DIAGNOSTIC]);
    }
    const continueEpisode =
      checkpoint.stage === "ready" &&
      isDeepStrictEqual(checkpoint.diagnostics, [
        CATALOG_RESOLUTION_DIAGNOSTIC,
      ]);
    if (checkpoint.stage === "ready") {
      if (checkpoint.attempts >= checkpoint.additionalAttempts + 1)
        return exhaustResolutionCorrection(
          checkpoint.diagnostics.length
            ? checkpoint.diagnostics
            : [INTERRUPTED_RESOLUTION_DIAGNOSTIC],
        );
      checkpoint = beginResolutionRestatement(checkpoint);
      await transition(
        { ...state(), resolutionCorrection: checkpoint },
        {
          publicActivity: activity(
            "worker",
            "resolution",
            "restatement",
            "Worker must restate the finding-resolution report read-only.",
          ),
        },
      );
    }
    restatementAuthorized = true;
    let output;
    try {
      output = await runRole(
        "worker",
        FINDING_RECOVERY_SCHEMA,
        (evidence) => `${resolutionPrompt(checkpoint, evidence)}

${RESOLUTION_CORRECTION_INSTRUCTIONS}

Finding-resolution report diagnostic batch:
${JSON.stringify(checkpoint.diagnostics, null, 2)}`,
        {
          access: "read-only",
          checkpoint: "finding-resolution-correction",
          continueEpisode,
          freshSession: true,
          recoveryContext: workContext({ includePolishSummary: true }),
        },
      );
    } catch (cause) {
      // An uncategorized interrupted restatement is lost, never re-invoked.
      // Terminal provider rejections keep their failure handling.
      if (
        cause !== null &&
        cause === unclassifiedRoleFailure &&
        (cause.recoverable === true || cause.ambiguous === true)
      )
        return exhaustResolutionCorrection([INTERRUPTED_RESOLUTION_DIAGNOSTIC]);
      if (cause?.code !== "ERR_INVALID_POLISHING_OUTPUT") throw cause;
      return exhaustResolutionCorrection([
        resolutionCorrectionDiagnostic(cause.diagnostic),
      ]);
    } finally {
      restatementAuthorized = false;
    }
    if (output === null) {
      return false;
    }
    const diagnostics = classifyResolutionResult(
      output,
      state().resolutionCorrection,
      { recoveryOnly: true },
    );
    return diagnostics.length === 0
      ? acceptResolutionOutput(output)
      : exhaustResolutionCorrection(diagnostics);
  }

  assertResumeActionApplicable();
  try {
    if (state().pendingClarificationAppend !== null) {
      if (NON_RESUMABLE_APPEND_PAUSES.has(currentRun.pause?.reason))
        return currentRun;
      if (operatorStop) {
        await runtime.git.reconcileInterrupted(state().repositoryBaseline, {
          allowWorkspaceChanges: false,
          allowIndexChanges: false,
        });
        await inspectAppendCheckpoint();
        return currentRun;
      }
      if (!(await appendClarification())) return currentRun;
    }
    if (operatorStop) {
      if (
        interruptedTurn === null &&
        currentRun.pause?.reason === "unsafe_git_state" &&
        currentRun.pause.code === CATALOG_WORKSPACE_CHANGED
      )
        return currentRun;
      if (effectivePolishingCheckpoint(currentRun) === "HANDOFF") {
        await runHandoff(true);
        return currentRun;
      }
      if (state().polishReportRestatement?.stage === "consumed") {
        await stopConsumedPolishRestatement();
        return currentRun;
      }
      if (
        state().stagnationCorrection !== null ||
        legacyStagnationStart(run) !== undefined
      ) {
        if (interruptedTurn !== null) await recoverStagnationTurn();
        else {
          const correction = state().stagnationCorrection;
          if (
            (await verifyStagnationScope(
              correction.infrastructureFingerprint,
            )) &&
            state().workflowState === "RESOLVE_FINDINGS" &&
            correction.stage === "invoked" &&
            correction.direction === null &&
            correction.decisionIntent === null &&
            !hasStagnationContinuation(correction)
          )
            await exhaustStagnation([INTERRUPTED_STAGNATION_DIAGNOSTIC]);
        }
        return currentRun;
      }
      if (
        state().repositoryBaseline !== null &&
        state().resolutionCorrection !== null
      ) {
        await stopResolutionCorrection();
        return currentRun;
      }
      if (
        state().reviewTransportScope !== undefined &&
        !(await verifyReviewTransportScope(state().reviewTransportScope))
      )
        return currentRun;
      if (state().repositoryBaseline !== null) {
        const current = state();
        const writable =
          interruptedTurn !== null &&
          interruptedTurnIsWritable(interruptedTurn);
        const inspected = await runtime.git.reconcileInterrupted(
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
        if (
          inspected.contentFingerprint !==
          current.repositoryBaseline.contentFingerprint
        ) {
          const fixing = ["check-and-fix", "resolve-findings"].includes(
            interruptedTurn?.phase,
          );
          const samePhase =
            current.workflowState === "POLISH" ||
            current.workflowState === "CHECK_AND_FIX";
          const workflowState = samePhase
            ? current.workflowState
            : candidateCheckpoint(current.settings);
          const alreadyCharged =
            interruptedTurn?.phase === "check-and-fix"
              ? current.availabilityCorrectionCharged ||
                current.pendingLazyCorrection?.fixRoundCharged === true
              : current.pendingCorrection;
          await transition(
            {
              ...current,
              ...clearedCandidateAndTerminalGate(),
              finalizationCorrection: null,
              pendingFinalizationCorrection: null,
              workflowState,
              repositoryBaseline: inspected,
              finalizationRecovery: {
                ...current.finalizationRecovery,
                pending: false,
              },
              ...(interruptedTurn?.phase === "check-and-fix"
                ? markPendingLazyCorrectionCharged(current)
                : {}),
              previousFindings: current.findings.length
                ? current.findings
                : current.previousFindings,
              findings: [],
              reviewReconsideration: [],
              pendingCorrection: fixing || current.pendingCorrection,
            },
            {
              nextCounters: {
                ...counters(),
                fixRounds:
                  counters().fixRounds + (fixing && !alreadyCharged ? 1 : 0),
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
    if (["DONE", "FAILED"].includes(state().workflowState)) {
      if (resumeAction !== null) {
        throw workflowError("Polishing resume action is not applicable.");
      }
      return currentRun;
    }
    const restatement = state().polishReportRestatement;
    if (
      resumeAction === null &&
      state().workflowState === "WAITING_FOR_USER" &&
      isPolishRestatementOffer(currentRun.pause, restatement)
    ) {
      if (!(await consumePolishRestatement())) return currentRun;
    } else if (
      restatement?.stage === "consumed" &&
      !restatementConsumedHere &&
      ["POLISH", "WAITING_FOR_USER"].includes(state().workflowState)
    ) {
      if (!(await settleConsumedPolishRestatement())) return currentRun;
    }
    if (
      state().resolutionCorrection?.productDecision != null &&
      state().workflowState === "RESOLVE_FINDINGS" &&
      interruptedTurn === null &&
      !(await settleResolutionProductDecision())
    ) {
      return currentRun;
    }
    if (!(await prepareFinalizationGuidance())) {
      return currentRun;
    }
    await prepareCapabilityDiscovery();
    if (!(await recoverInterruptedTurn())) {
      return currentRun;
    }
    const validationResumeSuperseded = await prepareValidationMigrationResume();
    const candidateResumeSuperseded = await prepareCandidateMigrationResume();
    const resumeActionSuperseded =
      validationResumeSuperseded || candidateResumeSuperseded;
    if (!resumeActionSuperseded) {
      if ((await applyResumeAction()) === false) return currentRun;
    }
    // A cold retry start still owns preflight and disposition handling.
    if (await hasReservedReviewRetry()) {
      if (resumeAction !== null)
        throw workflowError(
          "Reviewer transport recovery accepts only action-free resume.",
        );
      if (!(await runReviewTurn())) return currentRun;
    }
    if (state().workflowState === "WAITING_FOR_USER") {
      if (state().pendingEdit !== null) {
        if (!(await resumeEdit())) {
          return currentRun;
        }
      } else if (
        (!state().preflightComplete &&
          [
            "backend_unavailable",
            "environment_blocked",
            "local_artifacts_not_ignored",
            "unsafe_git_state",
          ].includes(currentRun.pause.reason)) ||
        (RETRYABLE_CHECKPOINT_PAUSES.has(currentRun.pause.reason) &&
          [
            "CLARIFY",
            "BOOTSTRAP",
            "POLISH",
            "FINALIZE",
            "CHECK_AND_FIX",
            "CLEAN_CONFIRM",
            "REVIEW",
            "RESOLVE_FINDINGS",
            "CONFIRM",
            "HANDOFF",
          ].includes(currentRun.pause.resumeState))
      ) {
        const correction = state().resolutionCorrection;
        const providerPause = currentRun.pause;
        const stagnation = state().stagnationCorrection;
        const retryStagnation =
          stagnation?.stage === "invoked" &&
          providerPause.resumeState === "RESOLVE_FINDINGS" &&
          (providerPause.reason === "authentication_required" ||
            (providerPause.reason === "output_exhausted" &&
              providerPause.role === "arbiter" &&
              providerPause.checkpoint === stagnation.checkpoint));
        const retryRestatement =
          correction?.stage === "correcting" &&
          correction.productDecision === null &&
          providerPause.resumeState === "RESOLVE_FINDINGS" &&
          (providerPause.reason === "authentication_required" ||
            (providerPause.reason === "output_exhausted" &&
              providerPause.role === "worker" &&
              providerPause.checkpoint === RESOLUTION_CORRECTION_CHECKPOINT) ||
            (providerPause.reason === "backend_unavailable" &&
              [
                "ERR_PROVIDER_INACTIVE",
                "ERR_PROVIDER_RECONSTRUCTION_EXHAUSTED",
              ].includes(providerPause.code)));
        await transition(
          {
            ...state(),
            workflowState: state().preflightComplete
              ? providerPause.resumeState
              : "CLARIFY",
            ...(retryStagnation
              ? {
                  stagnationCorrection: {
                    ...stagnation,
                    retryAuthorized: true,
                  },
                }
              : {}),
            ...(retryRestatement
              ? {
                  resolutionCorrection: { ...correction, stage: "retry-ready" },
                }
              : {}),
          },
          { pause: null },
        );
      } else {
        return currentRun;
      }
    }
    if (
      state().preflightComplete &&
      state().workflowState !== "HANDOFF" &&
      !interruptedRepositoryReconciled &&
      ((await readCurrentInputs()) === null ||
        !(await verifyPersistedRepository()))
    ) {
      return currentRun;
    }

    while (true) {
      if (!(await prepareFinalizationGuidance())) return currentRun;
      if (await prepareCapabilityDiscovery()) {
        if (!(await recoverInterruptedTurn())) return currentRun;
        continue;
      }
      const current = state();
      if (
        !["DONE", "FAILED", "WAITING_FOR_USER", "CANCELED"].includes(
          current.workflowState,
        ) &&
        !(current.workflowState === "HANDOFF") &&
        !(await ensureTrustedCapabilities())
      )
        return currentRun;

      if (
        current.workflowState === "HANDOFF" &&
        (current.validationMigrationPending ||
          current.finalizationResult?.gitModeFingerprint === undefined)
      ) {
        if (!(await reconcileLegacyHandoff())) {
          return currentRun;
        }
        continue;
      }
      if (current.validationMigrationPending) {
        if (!(await runValidationMigration())) {
          return currentRun;
        }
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
        const output = await runRole(
          "worker",
          CLARIFICATION_SCHEMA,
          (evidence) => `${CLARIFICATION_INSTRUCTIONS}

${PRODUCT_DECISION_INSTRUCTIONS}

${evidence}`,
          { checkpoint: "clarification" },
        );
        if (output === null) {
          return currentRun;
        }
        const result = normalizeClarificationResult(output);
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
                "Polishing clarification completed.",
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
        if (current.refreezeRequired) {
          const frozen = await runtime.clarifications.freezeTranscript({
            artifactRoot: current.clarificationRoot,
            transcriptPath: current.clarificationPath,
            expectedHash: currentRun.hashes.executionClarifications,
          });
          await transition(
            {
              ...current,
              clarificationFrozen: true,
              refreezeRequired: false,
            },
            {
              nextHashes: {
                ...currentRun.hashes,
                executionClarifications: frozen.hash,
              },
              publicActivity: activity(
                "runner",
                "clarification",
                "refrozen",
                "Product decision was accepted and clarification refrozen.",
              ),
            },
          );
          continue;
        }
        if (current.workerSummary === null) {
          if (!(await bootstrapRole("worker"))) {
            return currentRun;
          }
          continue;
        }
        if (!polishingPolicy(current.settings).independentBootstrap) {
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
          if (!(await arbitrateBootstrap())) {
            return currentRun;
          }
          continue;
        }
        if (!(await reconcileBootstrap())) {
          return currentRun;
        }
        continue;
      }

      if (current.workflowState === "POLISH") {
        if (!(await runPolishTurn())) {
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

      if (current.workflowState === "CONFIRM") {
        const confirmed =
          polishingPolicy(current.settings).terminalConfirmer === "worker"
            ? await runLazyConfirmationTurn()
            : await runIndependentConfirmationTurn();
        if (!confirmed) {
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

      if (current.workflowState === "HANDOFF") {
        if (!(await runHandoff())) {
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
        `Unsupported polishing state: ${current.workflowState}.`,
      );
    }
  } catch (cause) {
    if (protectedPublicationFailure !== null)
      throw protectedPublicationFailure.cause;
    // An active restatement must be reconciled before recording a terminal
    // workflow failure. Keep the turn recoverable if inspection fails.
    if (
      currentRun.activeTurn !== null &&
      currentRun.pipelineState.polishReportRestatement?.stage === "consumed"
    )
      throw cause;
    if (
      dispositionPausePersistence ||
      ["ERR_AVAILABILITY_RECOVERY", "ERR_INACTIVITY_RECOVERY"].includes(
        cause?.code,
      )
    )
      throw cause;
    if (isOwnershipFailure(cause)) {
      if (
        state().polishReportRestatement?.stage !== "consumed" &&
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
      state().pendingClarificationAppend !== null &&
      ["ERR_CLARIFICATION_READ", "ERR_CLARIFICATION_WRITE"].includes(
        cause?.code,
      )
    ) {
      if (NON_RESUMABLE_APPEND_PAUSES.has(currentRun.pause?.reason))
        return currentRun;
      return pause("clarification_append_interrupted", { code: cause.code });
    }
    if (
      (clarificationAppendInProgress ||
        state().pendingClarificationAppend !== null) &&
      [
        "ERR_CLARIFICATIONS_CHANGED",
        "ERR_CLARIFICATION_NOT_FOUND",
        "ERR_INVALID_CLARIFICATION",
        "ERR_UNSAFE_CLARIFICATION_PATH",
      ].includes(cause?.code)
    )
      return invalidateInputs(
        "clarifications_changed",
        "Polishing clarification changed outside an authorized window.",
      );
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
    if (cause === failedReviewRetry) return fail(cause);
    if (cause?.code === "ERR_MODEL_CATALOG_CHECKPOINT_CHANGED") throw cause;
    if (cause?.code === "ERR_PROJECT_CONFIGURATION_CHANGED") {
      throw cause;
    }
    if (
      operatorStop &&
      cause?.code === "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED"
    ) {
      return pause(interruptedControlChange(cause), { code: cause.code });
    }
    if (cause?.code === "ERR_READ_ONLY_REPOSITORY_CHANGED") {
      if (interruptedWritableNoEffect && interruptedTurn === run.activeTurn)
        return pause(
          "unsafe_git_state",
          { code: CATALOG_WORKSPACE_CHANGED },
          {},
          { nextActiveTurn: null },
        );
      const snapshotChanges = readOnlySnapshotChanges(runtime.git, cause);
      return pause("read_only_agent_mutated_repository", {
        code: cause.code,
        ...(snapshotChanges === null ? {} : { snapshotChanges }),
      });
    }
    if (
      cause?.code === "ERR_POLISHING_BACKEND_UNAVAILABLE" ||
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
          ...(current.preflightComplete
            ? { resumeState: current.workflowState }
            : {}),
          ...(cause.launchRecovery === undefined
            ? {}
            : { launchRecovery: cause.launchRecovery }),
        },
        restoreLazySourceFork ? { lazySourceForkConsumed: false } : {},
      );
    }
    if (
      clarificationAppendInProgress ||
      state().pendingClarificationAppend !== null
    )
      throw cause;
    return fail(cause);
  }
}

// Only the Git facade classifies its own guard failure; foreign causes stay
// unavailable without Git inspection.
function readOnlySnapshotChanges(safety, cause) {
  return typeof safety?.readOnlyChanges === "function"
    ? snapshotChangeLabels(safety.readOnlyChanges(cause))
    : null;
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
