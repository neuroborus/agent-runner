import { isDeepStrictEqual } from "node:util";

import {
  CAPABILITY_PAUSE_EXPLANATION,
  isCapabilityPause,
} from "./capability-requirements.js";
import {
  clearedCandidateAndTerminalGate,
  terminalConfirmationGatePassed,
} from "./gate-evidence.js";
import {
  candidateCheckpoint,
  combinedReview,
  polishingPolicy,
} from "./mode-policy.js";
import {
  assertReviewRetryOutcome,
  assertTransportCheckpoint,
  effectiveReviewCheckpoint,
  eligibleReviewTransport,
  invalidatedReviewTransport,
  isReviewTransportPause,
  isReviewTransportPreflightPause,
  REVIEW_TRANSPORT_CHECKPOINT,
  REVIEW_TRANSPORT_PAUSE,
  REVIEW_TRANSPORT_STATE_VERSION,
} from "./review-transport.js";
import { preparePolishingRecovery } from "./resolution-recovery.js";
import {
  createPolishingState,
  MAX_CLARIFICATION_ROUNDS,
  PolishingWorkflowError,
  runPolishing,
  WORKFLOW_STATES,
} from "./workflow.js";
import {
  appendCheckpointFingerprint,
  assertCompletionCheckpoint,
  assertCompletionTransition,
  COMPLETION_STATE_FIELDS,
  effectivePolishingCheckpoint,
  assertInitialPolishRestatement,
  assertPolishOfferProof,
  certifyPolishReportHistory,
  completedRestatementFingerprint,
  assertRun as validateRun,
  assertPolishRestatementTransition,
  assertStagnationTransition,
  assertRestatementCatalogPause,
  assertDirectReadOnlyCatalogPause,
  assertReadOnlyGateCatalogPause,
  assertValidationMigrationCatalogPause,
  assertWritableGateCatalogPause,
  CLARIFICATION_CHECKS,
  DEFAULT_FINALIZATION_POLICY,
  EMPTY_TRUSTED_VALIDATION,
  MAX_SEMANTIC_FINALIZATION_RETRIES,
  createFinalizationRecovery,
  finalizationFeedbackFindings,
  finalizationDiagnostic,
  findingFingerprint,
  defersProviderProbes,
  isFinalizationPolicy,
  isPolishRestatementOffer,
  POLISH_OUTPUT_CONTEXT,
  POLISHING_TASK_INPUTS,
  polishDiagnostic,
  retainsRestatementContamination,
  retainsRestatementStop,
  settlesConsumedAttempt,
  matchesResolutionAvailabilityRetirement,
  matchesStagnationAvailabilityRetirement,
  matchesStagnationCatalogReservation,
  LEGACY_ARBITRATION_CHECKPOINT,
  selectResolutionRoute,
  matchesResolutionCatalogReservation,
  matchesGateCatalogReservation,
  matchesValidationMigrationCatalogReservation,
  MAX_DISPUTES_PER_FINDING,
  resolveActiveRoles,
  sha256,
  snapshotChangeEvidence,
  upgradeLegacyResolutionCorrection,
  workflowError,
} from "./workflow-contract.js";

const CONSUMED_RESTATEMENT_EVIDENCE =
  "The completion-report restatement was already consumed. Resume settles that attempt without another turn: it ends the run with the retained diagnostic, unless a configuration, input, repository or guidance check publishes its safety stop first.";

export {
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
  POLISH_COMPLETED_RULES,
  POLISH_INSTRUCTIONS,
  POLISH_RESTATEMENT_INSTRUCTIONS,
  PRODUCT_DECISION_INSTRUCTIONS,
  RESOLUTION_CORRECTION_INSTRUCTIONS,
  REVIEW_INSTRUCTIONS,
  REVIEW_CORRECTION_INSTRUCTIONS,
  STAGNATION_INSTRUCTIONS,
} from "./prompts.js";
export {
  createPolishingState,
  MAX_CLARIFICATION_ROUNDS,
  PolishingWorkflowError,
  runPolishing,
  WORKFLOW_STATES,
};

export const POLISHING_PIPELINE_ID = "polishing";

function positiveIntegerSetting(defaultValue, maximum = null) {
  return Object.freeze({
    defaultValue,
    errorMessage:
      maximum === null
        ? "must be a positive integer"
        : `must be a positive integer no greater than ${maximum}`,
    validate: (value) =>
      Number.isSafeInteger(value) &&
      value > 0 &&
      (maximum === null || value <= maximum),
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
const ROLE_ACCESS = Object.freeze({
  worker: Object.freeze(["read-only", "workspace-write"]),
  reviewer: Object.freeze(["read-only"]),
  arbiter: Object.freeze(["read-only"]),
});
const SETTINGS = Object.freeze({
  finalization: Object.freeze({
    defaultValue: DEFAULT_FINALIZATION_POLICY,
    errorMessage:
      "must be auto, none, or a normalized infrastructure-relative Markdown path",
    validate: isFinalizationPolicy,
  }),
  maxFixRounds: positiveIntegerSetting(20),
  maxDisputesPerFinding: positiveIntegerSetting(5, MAX_DISPUTES_PER_FINDING),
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
const RETRYABLE_PAUSE_REASONS = new Set([
  "authentication_required",
  "output_exhausted",
  "bootstrap_disagreement",
  "clarification_append_interrupted",
  "backend_unavailable",
  "confirmation_output_invalid",
  "environment_blocked",
  "finalization_cannot_pass",
  "finalization_evidence_rejected",
  "lazy_output_invalid",
  "resolution_output_invalid",
  "review_output_invalid",
  REVIEW_TRANSPORT_PAUSE,
]);
const RETRYABLE_PREFLIGHT_PAUSE_REASONS = new Set([
  "local_artifacts_not_ignored",
  "unsafe_git_state",
]);
const RESUMABLE_WORKFLOW_STATES = new Set([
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
]);
const PUBLIC_PAUSE_EXPLANATIONS = Object.freeze({
  [REVIEW_TRANSPORT_PAUSE]:
    "Read-only Reviewer transport was lost after the process retired. Resume to review the saved candidate in a fresh session.",
  bootstrap_disagreement:
    "Independent bootstrap summaries remain unresolved; retry reconciliation without arbitration.",
  operator_paused:
    "The operator paused this run; resume restores its checkpoint and any existing blockers.",
  operator_canceled: "The operator canceled this run; it cannot resume.",
  output_exhausted:
    "The provider exhausted its response output. Progress was preserved; explicitly resume the suspended checkpoint, or start a new run with smaller work units if exhaustion repeats.",
  arbitration_output_invalid:
    "The Arbiter result remained invalid or its invocation was interrupted. Resume to authorize one fresh read-only correction.",
  authentication_required:
    "Provider authentication is required; reauthenticate, then resume the same checkpoint.",
  backend_unavailable: "The selected backend is temporarily unavailable.",
  bootstrap_inventory_capacity_exhausted:
    "A complete bootstrap validation inventory exceeds the supported bounded capacity.",
  clarification_append_interrupted:
    "A journaled clarification append was interrupted; resume verifies its exact bytes before publishing the input request.",
  clarification_answers_required:
    "Material clarification answers are required before polishing can continue.",
  clarification_limit_reached:
    "Clarification reached its configured question-round limit.",
  clarifications_changed:
    "The execution clarification artifact changed outside an authorized editor window.",
  environment_blocked:
    "Required validation is blocked by the execution environment.",
  finalization_evidence_rejected:
    "Terminal confirmation exhausted semantic finalization retries; correct evidence and explicitly retry complete finalization.",
  finalization_cannot_pass:
    "The current finalization procedure cannot establish a passing gate.",
  finalization_skill_invalid:
    "The frozen finalization guidance is invalid or changed; repair it and start a new run.",
  finalization_skill_missing:
    "The frozen finalization guidance is missing; restore it and start a new run.",
  confirmation_output_invalid:
    "The bounded automatic terminal-confirmation correction remains invalid.",
  lazy_output_invalid:
    "The bounded automatic lazy checkpoint correction remains invalid.",
  resolution_output_invalid:
    "The bounded read-only finding-resolution report restatement remains invalid.",
  finding_repair_required:
    "Inspection found an unfinished repair. Resume authorizes one new repair invocation against the preserved candidate; it does not replay the retired effect.",
  review_output_invalid:
    "The bounded automatic candidate-review correction remains invalid.",
  fix_limit_reached: "Polishing reached its configured fix limit.",
  handoff_effect_uncertain:
    "The saved polishing handoff cannot be verified as complete or safely staged. Inspect the retained workspace and index before starting a new run.",
  completion_proof_unavailable:
    "The accepted polishing result could not be verified as empty or stageable. Inspect the workspace before starting a new run.",
  handoff_whitespace_rejected:
    "Finalized content failed Runner handoff whitespace hygiene; this run cannot resume. Repair the whitespace and start a new polishing run.",
  internal_failure: "Polishing failed.",
  local_artifacts_not_ignored:
    "The configured repository-local artifact path is not ignored.",
  no_changes: "The repository has no changes to polish.",
  no_progress: "The correction loop reached a bounded no-progress condition.",
  proactive_clarification:
    "Optional proactive polishing clarification input is pending.",
  validation_policy_blocked:
    "Proven historical validation noncompliance leaves a task requirement unsatisfiable under frozen authority.",
  product_decision_required:
    "A material product decision is required before polishing can continue.",
  project_configuration_changed:
    "The resolved project configuration changed; this run cannot continue.",
  polish_report_rejected:
    "The initial completion report was rejected. Resume authorizes one read-only restatement for the verified candidate; it cannot accept or stage work.",
  read_only_agent_mutated_repository:
    "A read-only check detected repository changes since the saved snapshot. A fresh run from an uncontaminated worktree is required.",
  task_input_changed: "A task input changed after the run began.",
  task_input_overlaps_changes: "A task input overlaps the writable change set.",
  unexpected_git_identity_change:
    "The effective Git identity changed during polishing.",
  unexpected_git_index_change:
    "The Git index changed during a content-only polishing turn.",
  unexpected_git_ref_change: "Git history or refs changed during polishing.",
  unexpected_remote_configuration_change:
    "Git remote configuration changed during polishing.",
  unsafe_git_state:
    "The repository is not at a state that can be reconciled safely.",
});
const CLARIFICATION_FREEZE_EFFECT =
  "This failed freeze attempt changed no transcript, index or Git state; earlier authorized transcript edits are retained.";
const CLARIFICATION_CHECK_GUIDANCE = Object.freeze({
  control_listing_race_repeated:
    "Stop concurrent Git, IDE or provider-control writers, then start a new polishing run.",
  control_binding_changed:
    "Verify that the Git metadata, pointers, artifact parents and provider controls are intact, then start a new polishing run.",
  protected_overlap:
    "Remove the conflicting control or alias, or choose another artifact root, then start a new polishing run.",
  transcript_not_ignored:
    "The transcript is tracked or no longer ignored by its enclosing worktree. Agent Runner never edits ignore rules: restore an ignore rule covering the artifact root and untrack the transcript, then start a new polishing run.",
  control_inspection:
    "Restore the protected controls, then start a new polishing run.",
});
// Retained offer explanations replace the generic retained-blocker line.
const RETAINED_PAUSE_EXPLANATIONS = Object.freeze({
  operator_paused: Object.freeze({
    polish_report_rejected:
      "A rejected initial completion report has a restatement offer; resume restores the offer without authorizing it.",
  }),
  operator_canceled: Object.freeze({
    polish_report_rejected:
      "The initial completion report was rejected; the restatement offer was not used.",
  }),
});
const PUBLIC_DETAIL_REASONS = new Set([
  "validation_policy_blocked",
  "environment_blocked",
  "bootstrap_inventory_capacity_exhausted",
  "confirmation_output_invalid",
  "finalization_cannot_pass",
  "finalization_evidence_rejected",
  "finalization_skill_invalid",
  "finalization_skill_missing",
  "lazy_output_invalid",
  "resolution_output_invalid",
  "review_output_invalid",
]);

function publicCode(value) {
  return typeof value === "string" && /^[A-Z0-9_]{1,64}$/u.test(value)
    ? value
    : null;
}

function publicResumeState(run) {
  if (run.pause?.reason === "clarification_append_interrupted")
    return (
      run.pipelineState.pendingClarificationAppend?.checkpoint.workflowState ??
      null
    );
  return run.pipelineState.workflowState === "WAITING_FOR_USER" &&
    WORKFLOW_STATES.includes(run.pause.resumeState)
    ? run.pause.resumeState
    : null;
}

function publicExplanation(pause, fallback) {
  if (
    pause.reason === "internal_failure" &&
    pause.code === "ERR_REVIEW_TRANSPORT_DISPOSITION_LOST"
  )
    return "The Reviewer reservation was consumed, but its decision was not saved. Start a new run to review the candidate.";
  if (isCapabilityPause(pause)) return CAPABILITY_PAUSE_EXPLANATION;
  if (pause.reason === "validation_policy_blocked")
    return `${pause.checkpoint}: ${pause.explanation} Preserve the disclosure and safe work. The operator must assess a separately authorized task-compatible disposition or cancel; retry, finding override and a new run cannot waive the cited policy.`;
  if (
    pause.reason === "internal_failure" &&
    typeof pause.diagnosticClass === "string" &&
    /^[a-z][a-z0-9_]{0,63}$/u.test(pause.diagnosticClass)
  ) {
    return `${fallback} Adapter diagnostic: ${pause.diagnosticClass}.`;
  }
  if (
    pause.reason === "internal_failure" &&
    CLARIFICATION_CHECKS.includes(pause.clarificationCheck)
  )
    return `${fallback} Clarification check: ${pause.clarificationCheck}. ${CLARIFICATION_FREEZE_EFFECT} ${CLARIFICATION_CHECK_GUIDANCE[pause.clarificationCheck]}`;
  return PUBLIC_DETAIL_REASONS.has(pause.reason) &&
    typeof pause.explanation === "string" &&
    pause.explanation.length > 0 &&
    pause.explanation.length <= 4_000
    ? pause.explanation
    : fallback;
}

function publicEvidence(
  run,
  {
    readOnlySnapshotChanges,
    capabilityBlockerEvidence,
    matchesReviewTransportDiagnostic,
  },
) {
  const pause = run.pause;
  if (isCapabilityPause(pause))
    return typeof capabilityBlockerEvidence === "function"
      ? capabilityBlockerEvidence(pause)
      : Object.freeze(["Capability mismatch details: unavailable."]);
  if (
    pause.reason === "internal_failure" &&
    pause.code === "ERR_INVALID_POLISHING_OUTPUT" &&
    pause.diagnostic?.role === "worker" &&
    pause.diagnostic?.phase === "finalization" &&
    pause.diagnostic?.contract === "finalization"
  ) {
    const { field, constraint } = finalizationDiagnostic(pause.diagnostic);
    return Object.freeze([`finalization: ${field} (${constraint}).`]);
  }
  if (
    ["internal_failure", "polish_report_rejected"].includes(pause.reason) &&
    pause.code === "ERR_INVALID_POLISHING_OUTPUT" &&
    pause.diagnostic?.role === POLISH_OUTPUT_CONTEXT.role &&
    pause.diagnostic?.phase === POLISH_OUTPUT_CONTEXT.phase &&
    pause.diagnostic?.contract === POLISH_OUTPUT_CONTEXT.contract
  ) {
    const { field, constraint } = polishDiagnostic(pause.diagnostic);
    return Object.freeze([`polishing: ${field} (${constraint}).`]);
  }
  if (pause.reason === "handoff_whitespace_rejected") {
    return Object.freeze([
      pause.code === "ERR_POLISHING_HANDOFF_WHITESPACE"
        ? pause.indexChanged === false
          ? "Index effect: verified staged content is retained on the unchanged index."
          : pause.indexChanged === true
            ? "Index effect: verified staged content is retained on the changed index."
            : "Index effect: verified staged content is retained. The original index comparison is unavailable."
        : "Index effect: none.",
    ]);
  }
  if (pause.reason === "read_only_agent_mutated_repository") {
    return Object.freeze([
      snapshotChangeEvidence(
        typeof readOnlySnapshotChanges === "function"
          ? readOnlySnapshotChanges(pause.snapshotChanges)
          : null,
      ),
    ]);
  }
  if (pause.reason === "output_exhausted") {
    return Object.freeze([
      `Suspended role: ${pause.role}.`,
      `Suspended checkpoint: ${pause.checkpoint}.`,
    ]);
  }
  if (pause.reason === "arbitration_output_invalid")
    return Object.freeze(
      run.pipelineState.stagnationCorrection.outputDiagnostics.map(
        ({ field, constraint }) =>
          `Arbiter field ${field} violated ${constraint}.`,
      ),
    );
  if (pause.reason === REVIEW_TRANSPORT_PAUSE)
    return matchesReviewTransportDiagnostic?.(
      run.roles.reviewer?.backend,
      pause.code,
      pause.diagnosticClass,
    )
      ? Object.freeze([`Reviewer diagnostic: ${pause.diagnosticClass}.`])
      : Object.freeze([]);
  if (run.pause.reason === "lazy_output_invalid") {
    return Object.freeze(
      (run.pipelineState.pendingLazyCorrection?.diagnostics ?? [])
        .map(
          ({ field, constraint }) =>
            `Worker field ${field} violated ${constraint}.`,
        )
        .slice(0, 32),
    );
  }
  return Object.freeze(
    PUBLIC_DETAIL_REASONS.has(pause.reason) && Array.isArray(pause.evidence)
      ? pause.evidence
          .filter(
            (entry) =>
              typeof entry === "string" &&
              entry.length > 0 &&
              entry.length <= 4_000,
          )
          .slice(0, 32)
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
  return [
    ...new Map(
      [
        ...(Array.isArray(state.findings) ? state.findings : []),
        ...(Array.isArray(state.primaryFindings) ? state.primaryFindings : []),
        ...finalizationFeedbackFindings(state),
      ].map((finding) => [finding.id, finding]),
    ).values(),
  ];
}

// The root registry injects the Git-owned label normalizer and the trusted
// capability blocker projector; a direct uncomposed call has neither and
// reports those diagnoses as unavailable.
function projectPause(run, capabilities = {}) {
  if (["operator_paused", "operator_canceled"].includes(run.pause?.reason)) {
    const retained = run.pause.operatorResume?.pause;
    const explanation = PUBLIC_PAUSE_EXPLANATIONS[run.pause.reason];
    const record = run.pipelineState.polishReportRestatement;
    const retainedOffer = isPolishRestatementOffer(retained, record);
    const retainedExplanation = retainedOffer
      ? RETAINED_PAUSE_EXPLANATIONS[run.pause.reason].polish_report_rejected
      : PUBLIC_PAUSE_EXPLANATIONS[retained?.reason ?? ""];
    const evidence = [];
    if (
      Object.hasOwn(PUBLIC_PAUSE_EXPLANATIONS, retained?.reason ?? "") &&
      retainedExplanation !== undefined
    )
      evidence.push(`Retained blocker: ${retainedExplanation}`);
    if (
      retainedOffer ||
      retained?.reason === "handoff_whitespace_rejected" ||
      isReviewTransportPause({ pause: retained })
    )
      evidence.push(
        ...publicEvidence({ ...run, pause: retained }, capabilities),
      );
    // Restatement contamination keeps its bounded snapshot evidence.
    if (retainsRestatementContamination(run))
      evidence.push(
        snapshotChangeEvidence(
          typeof capabilities.readOnlySnapshotChanges === "function"
            ? capabilities.readOnlySnapshotChanges(retained.snapshotChanges)
            : null,
        ),
      );
    if (
      run.pause.reason === "operator_paused" &&
      retained == null &&
      record?.stage === "consumed"
    )
      evidence.push(CONSUMED_RESTATEMENT_EVIDENCE);
    return Object.freeze({
      reason: run.pause.reason,
      code: publicCode(retained?.code),
      explanation,
      evidence: Object.freeze(evidence),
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
  const knownReason = Object.hasOwn(
    PUBLIC_PAUSE_EXPLANATIONS,
    run.pause.reason,
  );
  const reason = knownReason ? run.pause.reason : "unknown_pause";
  const explanation = knownReason
    ? PUBLIC_PAUSE_EXPLANATIONS[reason]
    : "No public diagnostic is available for this pause.";
  const nextActions = [];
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
    if (run.pause.reason === "read_only_agent_mutated_repository") {
      nextActions.push(
        Object.freeze({
          type: "start-new-run",
          requirement: "uncontaminated-worktree",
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
    }
  }
  const evidence = publicEvidence(run, capabilities);
  return Object.freeze({
    reason,
    code: knownReason ? publicCode(run.pause.code) : null,
    explanation: publicExplanation(run.pause, explanation),
    evidence:
      run.pipelineState.workflowState === "WAITING_FOR_USER" &&
      run.pipelineState.polishReportRestatement?.stage === "consumed" &&
      resumeActionApplies(run, null)
        ? Object.freeze([...evidence, CONSUMED_RESTATEMENT_EVIDENCE])
        : evidence,
    resumeState: publicResumeState(run),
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
  const completed = effectivePolishingCheckpoint(run) === "DONE";
  return Object.freeze({
    currentStep: null,
    planPath: null,
    findings: Object.freeze(
      publicFindings(state).map(({ id, problem }) =>
        Object.freeze({ id, summary: problem }),
      ),
    ),
    completedCommits: Object.freeze([]),
    stagnationDirection: state.stagnationDirection?.direction ?? null,
    ...(completed
      ? {
          completionDisposition: state.noChangeCompletion
            ? "no_change"
            : "staged",
          hasPreexistingStagedEntries:
            state.noChangeCompletion?.hasPreexistingStagedEntries ?? false,
        }
      : {}),
    finalizedFingerprint: state.finalizedFingerprint,
    reviewedFingerprint: state.reviewedFingerprint,
  });
}

function validateResumeAction(run, action) {
  if (run.pause?.reason === "validation_policy_blocked")
    throw new Error(
      "A validation-policy stop has no retry or override under frozen authority.",
    );
  if (run.pause?.reason === "project_configuration_changed") {
    throw new Error("A run with changed project configuration cannot resume.");
  }
  if (
    run.pause?.reason === "operator_paused" &&
    run.pipelineState.workflowState === "WAITING_FOR_USER" &&
    action === null
  )
    return;
  const state = run.pipelineState;
  if (state.workflowState !== "WAITING_FOR_USER") {
    throw new Error("Only a persisted paused run can be resumed.");
  }
  const restatement = state.polishReportRestatement;
  if (restatement?.stage === "offered" || restatement?.stage === "consumed") {
    if (action !== null)
      throw new Error(
        "A completion-report restatement accepts no resume action.",
      );
    if (restatement.stage === "offered") {
      if (isPolishRestatementOffer(run.pause, restatement)) return;
      throw new Error("Only the exact restatement offer can be resumed.");
    }
  } else if (run.pause?.reason === "polish_report_rejected")
    throw new Error("The restatement offer is not applicable.");
  if (state.pendingClarificationAppend !== null) {
    if (
      action === null &&
      run.pause?.reason === "clarification_append_interrupted"
    )
      return;
    throw new Error(
      "Pending append recovery does not accept this resume action.",
    );
  }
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
  if (run.pause?.reason === "arbitration_output_invalid") {
    if (
      action === null &&
      run.pause.resumeState === "RESOLVE_FINDINGS" &&
      state.stagnationCorrection?.stage === "exhausted" &&
      Number.isSafeInteger(state.stagnationCorrection.additionalAttempts + 3)
    )
      return;
    throw new Error("Stagnation arbitration correction is not applicable.");
  }
  if (
    ((run.pause?.reason === "backend_unavailable" &&
      run.pause.checkpoint === LEGACY_ARBITRATION_CHECKPOINT) ||
      run.modelCatalogResume?.checkpoint === LEGACY_ARBITRATION_CHECKPOINT) &&
    !["finding-arbitration", "stagnation-arbitration"].includes(
      selectResolutionRoute(state).kind,
    )
  )
    throw new Error("The saved arbitration route is no longer applicable.");
  const correction = state.resolutionCorrection;
  if (correction?.stage === "repair-required") {
    const needsBudget =
      !state.pendingCorrection &&
      run.counters.fixRounds >=
        state.settings.maxFixRounds + state.additionalFixRounds;
    if (
      action === null &&
      run.pause?.reason === "finding_repair_required" &&
      !needsBudget
    )
      return;
    if (
      run.pause?.reason !== "fix_limit_reached" ||
      action?.type !== "extra-fix-rounds" ||
      !needsBudget
    )
      throw new Error(
        "Unfinished finding repair requires its explicit authorization or budget grant.",
      );
  }
  if (
    run.pause?.reason === "resolution_output_invalid" ||
    (run.pause?.reason === "environment_blocked" &&
      correction?.stage === "blocked")
  ) {
    if (
      action === null &&
      run.pause.resumeState === "RESOLVE_FINDINGS" &&
      correction?.stage ===
        (run.pause.reason === "environment_blocked"
          ? "blocked"
          : "exhausted") &&
      Number.isSafeInteger(correction.additionalAttempts + 2)
    )
      return;
    throw new Error("Finding-resolution restatement retry is not applicable.");
  }
  if (state.candidateMigrationPending && action === null) {
    return;
  }
  if (action?.type === "extra-fix-rounds") {
    const additionalFixRounds = state.additionalFixRounds + action.amount;
    if (
      run.pause?.reason !== "fix_limit_reached" ||
      !["POLISH", "CHECK_AND_FIX", "RESOLVE_FINDINGS"].includes(
        run.pause.resumeState,
      ) ||
      !Number.isSafeInteger(additionalFixRounds) ||
      !Number.isSafeInteger(state.settings.maxFixRounds + additionalFixRounds)
    ) {
      throw new Error("Additional fix rounds are not applicable.");
    }
    return;
  }
  if (action?.type === "override-finding") {
    if (
      !polishingPolicy(state.settings).independentReview ||
      (combinedReview(state.settings) &&
        run.pause?.resumeState === "CHECK_AND_FIX") ||
      ![
        "fix_limit_reached",
        "no_progress",
        "finalization_evidence_rejected",
      ].includes(run.pause?.reason) ||
      findingFingerprint(state) === null ||
      ![...state.findings, ...finalizationFeedbackFindings(state)].some(
        ({ id }) => id === action.findingId,
      ) ||
      state.findingOverrides.some(
        ({ findingId, fingerprint }) =>
          findingId === action.findingId &&
          fingerprint === findingFingerprint(state),
      )
    ) {
      throw new Error("Finding override is not applicable.");
    }
    return;
  }
  if (
    action === null &&
    ((RETRYABLE_PREFLIGHT_PAUSE_REASONS.has(run.pause?.reason) &&
      !state.preflightComplete) ||
      (RETRYABLE_PAUSE_REASONS.has(run.pause?.reason) &&
        (!state.preflightComplete ||
          RESUMABLE_WORKFLOW_STATES.has(run.pause?.resumeState))))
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

export function migratePolishingStateV1(run) {
  const current = run.pipelineState;
  const prepared = current.resolvedSummary !== null;
  const immutableTerminal = current.workflowState === "FAILED";
  const validationMigrationPending = prepared && !immutableTerminal;
  const paused = current.workflowState === "WAITING_FOR_USER";
  const rerunFinalization =
    validationMigrationPending &&
    !paused &&
    current.polishSummary !== null &&
    ["FINALIZE", "REVIEW", "RESOLVE_FINDINGS", "DONE"].includes(
      current.workflowState,
    );
  const keepLegacyGate = immutableTerminal || paused;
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
          status: ["BLOCKED", "NOT_RUN"].includes(check.status)
            ? "FAIL"
            : check.status,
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

export function migratePolishingStateV2(run) {
  const current = run.pipelineState;
  const prepared = current.resolvedSummary !== null;
  const immutableTerminal = ["DONE", "FAILED"].includes(current.workflowState);
  const validationMigrationPending = prepared && !immutableTerminal;
  const paused = current.workflowState === "WAITING_FOR_USER";
  const rerunFinalization =
    validationMigrationPending &&
    !paused &&
    ["FINALIZE", "REVIEW", "RESOLVE_FINDINGS"].includes(current.workflowState);
  const keepLegacyGate = immutableTerminal || paused;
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
  });
}

export function migratePolishingStateV3(run) {
  return Object.freeze({
    ...run.pipelineState,
    bootstrapCorrections: Object.freeze([]),
    pendingBootstrapCorrection: null,
    validationMigrationDisagreement: null,
  });
}

export function migratePolishingStateV4(run) {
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
      current.resolvedSummary === null &&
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
      bootstrapCorrections: Object.freeze([]),
      pendingBootstrapCorrection: null,
      requiredChecks: null,
      validationInfrastructure: null,
      validationInfrastructureFingerprint: null,
      validationMigrationPending: false,
      validationMigrationDisagreement: null,
      finalizationResult: null,
      finalizedFingerprint: null,
      reviewResult: null,
      reviewedFingerprint: null,
      findings: Object.freeze([]),
      previousFindings: Object.freeze([]),
      pendingDisputes: Object.freeze([]),
      reviewReconsideration: Object.freeze([]),
    });
  }
  const prepared = current.resolvedSummary !== null;
  if (!prepared || checkpoint === "CLARIFY") {
    return Object.freeze({ ...current });
  }
  const paused = current.workflowState === "WAITING_FOR_USER";
  const rerunFinalization =
    !paused &&
    ["FINALIZE", "REVIEW", "RESOLVE_FINDINGS"].includes(current.workflowState);
  const keepProvisionalGate = paused;
  return Object.freeze({
    ...current,
    workflowState: rerunFinalization ? "FINALIZE" : current.workflowState,
    workerValidation: null,
    reviewerValidation: null,
    validationMigrationPending: true,
    validationMigrationDisagreement: null,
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
  });
}

export function migratePolishingStateV5(run) {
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
      current.resolvedSummary === null &&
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
      validationMigrationDisagreement: null,
      finalizationResult: null,
      finalizedFingerprint: null,
      reviewResult: null,
      reviewedFingerprint: null,
      findings: Object.freeze([]),
      previousFindings: Object.freeze([]),
      pendingDisputes: Object.freeze([]),
      reviewReconsideration: Object.freeze([]),
    });
  }
  const prepared = current.resolvedSummary !== null;
  if (!prepared || checkpoint === "CLARIFY") {
    return Object.freeze({ ...current });
  }
  if (current.workflowState === "HANDOFF") {
    return Object.freeze({
      ...current,
      validationMigrationPending: true,
      validationMigrationDisagreement: null,
    });
  }
  const paused = current.workflowState === "WAITING_FOR_USER";
  const rerunFinalization =
    !paused &&
    ["FINALIZE", "REVIEW", "RESOLVE_FINDINGS"].includes(current.workflowState);
  const keepProvisionalGate = paused;
  return Object.freeze({
    ...current,
    workflowState: rerunFinalization ? "FINALIZE" : current.workflowState,
    workerValidation: null,
    reviewerValidation: null,
    validationMigrationPending: true,
    validationMigrationDisagreement: null,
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
  });
}

export function migratePolishingStateV6(run) {
  return Object.freeze({
    ...run.pipelineState,
    finalizationCorrection: null,
    pendingFinalizationCorrection: null,
  });
}

export function migratePolishingStateV7(run) {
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

export function migratePolishingStateV8(run) {
  return Object.freeze({
    ...run.pipelineState,
    lazyCorrections: Object.freeze([]),
    pendingLazyCorrection: null,
  });
}

export function migratePolishingStateV9(run) {
  const current = run.pipelineState;
  const immutableTerminal = ["DONE", "FAILED"].includes(current.workflowState);
  const handoff = current.workflowState === "HANDOFF";
  const paused = current.workflowState === "WAITING_FOR_USER";
  const effectiveCheckpoint = paused
    ? (run.pause?.resumeState ?? current.pendingEdit?.suspendedState)
    : current.workflowState;
  const prepared =
    current.preflightComplete && current.resolvedSummary !== null;
  const needsCandidateMigration =
    prepared &&
    !immutableTerminal &&
    !handoff &&
    effectiveCheckpoint !== "POLISH";
  const preservedFingerprint =
    current.reviewedFingerprint ?? current.finalizedFingerprint;
  const preserveAcceptedGate =
    (immutableTerminal || handoff) && terminalConfirmationGatePassed(current);
  return Object.freeze({
    ...current,
    workflowState:
      needsCandidateMigration && !paused
        ? candidateCheckpoint(current.settings)
        : current.workflowState,
    reviewCorrection: null,
    pendingReviewCorrection: null,
    confirmationCorrection: null,
    pendingConfirmationCorrection: null,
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
      polishingPolicy(current.settings).primaryConvergence
        ? preservedFingerprint
        : null,
    candidateMigrationPending: needsCandidateMigration && paused,
    ...(needsCandidateMigration
      ? {
          finalizationCorrection: null,
          pendingFinalizationCorrection: null,
          ...clearedCandidateAndTerminalGate(),
          candidateMigrationPending: paused,
          previousFindings:
            current.findings.length === 0
              ? current.previousFindings
              : current.findings,
          findings: Object.freeze([]),
          pendingDisputes: Object.freeze([]),
          reviewReconsideration: Object.freeze([]),
        }
      : {}),
  });
}

export function migratePolishingStateV10(run) {
  return Object.freeze({
    ...run.pipelineState,
    finalizationRecovery: createFinalizationRecovery(),
  });
}

export function migratePolishingStateV11(run) {
  // Capacity expansion preserves all accepted evidence and consumed effects.
  return Object.freeze({ ...run.pipelineState });
}

export function migratePolishingStateV12(run) {
  return Object.freeze({
    ...run.pipelineState,
    primaryFindings: Object.freeze([]),
  });
}

export function migratePolishingStateV13(run) {
  // Keep historical gate proof intact until live discovery or handoff recovery.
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

export function migratePolishingStateV14(run) {
  const current = run.pipelineState;
  const resumeState = run.pause?.resumeState;
  const operatorState = run.pause?.operatorResume?.workflowState;
  const checkpoint =
    current.workflowState === "WAITING_FOR_USER"
      ? ([operatorState, resumeState].find((state) =>
          WORKFLOW_STATES.includes(state),
        ) ?? current.workflowState)
      : current.workflowState;
  const terminal = ["DONE", "FAILED", "CANCELED"].includes(checkpoint);
  const handoff = checkpoint === "HANDOFF";
  if (terminal || handoff || !current.preflightComplete) {
    return Object.freeze({
      ...current,
      finalizationGuidance: null,
    });
  }
  const unfinishedBootstrap =
    current.resolvedSummary === null &&
    (checkpoint === "BOOTSTRAP" ||
      current.workerSummary !== null ||
      current.reviewerSummary !== null);
  if (unfinishedBootstrap) {
    return Object.freeze({
      ...current,
      finalizationGuidance: null,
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
    });
  }
  const provisional = (value) =>
    value === null
      ? null
      : Object.freeze({
          ...value,
          capabilityRequirements: null,
          environmentBlockers: null,
        });
  return Object.freeze({
    ...current,
    finalizationGuidance: null,
    workerValidation: provisional(current.workerValidation),
    reviewerValidation: provisional(current.reviewerValidation),
  });
}

export function migratePolishingStateV16(run) {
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

export function migratePolishingStateV17(run) {
  return Object.freeze({
    ...run.pipelineState,
    authenticationSourceForkRecovery: null,
  });
}

export function migratePolishingStateV19(run) {
  // Shape-only: historical rejections and lost reports are never inferred.
  return Object.freeze({
    ...run.pipelineState,
    resolutionCorrection: null,
  });
}

// Verifies a pending append against its original state, then binds the new shape.
function rebindClarificationAppend(
  run,
  migrated,
  version = run.pipelineStateVersion + 1,
) {
  const append = run.pipelineState.pendingClarificationAppend;
  if (append != null) {
    const { checkpoint } = append;
    if (
      checkpoint == null ||
      checkpoint.fingerprint !==
        appendCheckpointFingerprint(run, checkpoint.workflowState)
    )
      throw new PolishingWorkflowError(
        "Legacy clarification append checkpoint changed.",
      );
    migrated.pendingClarificationAppend = {
      ...append,
      checkpoint: {
        ...checkpoint,
        fingerprint: appendCheckpointFingerprint(
          { ...run, pipelineState: migrated, pipelineStateVersion: version },
          checkpoint.workflowState,
        ),
      },
    };
  }
  return Object.freeze(migrated);
}

export function migratePolishingStateV25(run) {
  if (Object.hasOwn(run.pipelineState, "stagnationCorrection"))
    throw new PolishingWorkflowError(
      "Legacy state cannot own a stagnation correction.",
    );
  return rebindClarificationAppend(run, {
    ...run.pipelineState,
    stagnationCorrection: null,
  });
}

export function migratePolishingStateV26(run) {
  if (
    Object.hasOwn(run.pipelineState, "polishStarted") ||
    Object.hasOwn(run.pipelineState, "polishReportRestatement")
  )
    throw new PolishingWorkflowError(
      "Legacy state cannot own a report restatement.",
    );
  // A legacy run has already started or may have started POLISH, so it never
  // qualifies for the first-invocation restatement offer.
  return rebindClarificationAppend(run, {
    ...run.pipelineState,
    polishStarted: true,
    polishReportRestatement: null,
  });
}

export function migratePolishingStateV27(run) {
  const current = run.pipelineState;
  if (COMPLETION_STATE_FIELDS.some((field) => Object.hasOwn(current, field)))
    throw new PolishingWorkflowError(
      "Legacy polishing state cannot own completion fields.",
    );
  const checkpoint = effectivePolishingCheckpoint(run);
  const possible =
    ["HANDOFF", "DONE"].includes(checkpoint) ||
    (current.preflightComplete && current.polishStarted !== false);
  return rebindClarificationAppend(run, {
    ...current,
    indexByteBaseline: null,
    priorStaging: possible ? "possible" : null,
    noChangeCompletion: null,
  });
}

// Replays every supported migration step a published transition skipped, up
// to that event's own pipeline state version.
function migrateTransitionPredecessor(previous, target) {
  let current = previous;
  while (current.pipelineStateVersion < target) {
    const version = current.pipelineStateVersion;
    current = {
      ...current,
      pipelineStateVersion: version + 1,
      pipelineState: polishingPipeline.migrations[version](current),
    };
  }
  return current;
}

function catalogTransitionPredecessor(previous, next) {
  const target = next.pipelineStateVersion;
  if (
    target < 26 ||
    previous.pipelineStateVersion >= target ||
    (previous.pipelineStateVersion < 25 &&
      previous.pipelineState.pendingClarificationAppend == null)
  )
    return previous;
  return migrateTransitionPredecessor(previous, target);
}

export const polishingPipeline = Object.freeze({
  id: POLISHING_PIPELINE_ID,
  assertInitialRun(run) {
    assertInitialPolishRestatement(run);
    if (
      run.pipelineState.reviewTransportScope !== undefined ||
      isReviewTransportPause(effectiveReviewCheckpoint(run))
    )
      throw workflowError(
        "An initial run cannot contain Reviewer transport recovery.",
      );
  },
  validateCheckpoint(run, matchesDiagnostic) {
    assertCompletionCheckpoint(run);
    assertTransportCheckpoint(
      run,
      matchesDiagnostic ?? (() => false),
      workflowError,
    );
  },
  selectReviewTransportProof: (proof) => proof?.reviewTransport,
  reviewTransportPolicy: Object.freeze({
    observationCheckpoint: REVIEW_TRANSPORT_CHECKPOINT,
    minimumStateVersion: REVIEW_TRANSPORT_STATE_VERSION,
    eligible: (run) =>
      run.pipelineState.reviewTransportScope !== undefined &&
      eligibleReviewTransport(run),
    effectiveCheckpoint: effectiveReviewCheckpoint,
    assertOutcome: assertReviewRetryOutcome,
    singleNativeRetry: true,
    isRetryPreflightPause: isReviewTransportPreflightPause,
    allowsPauseInvalidation: invalidatedReviewTransport,
    workflowError,
  }),
  quiescentCheckpoint(run) {
    const state = run.pipelineState;
    return (
      state.pendingEdit === null &&
      state.pendingClarificationAppend === null &&
      state.workflowState !== "HANDOFF" &&
      state.priorStaging === null &&
      settlesConsumedAttempt(run) !== true &&
      ![state.polishReportRestatement, state.resolutionCorrection].some(
        (record) => ["correcting", "consumed"].includes(record?.stage),
      )
    );
  },
  completedRestatementFingerprint,
  assertCatalogTransition(
    previous,
    next,
    activity,
    retryCode,
    turnStart,
    commitRejection,
    readOnlyAttempt,
    writableAttempt,
    normalizeRunMigration,
    proof,
  ) {
    if (commitRejection !== undefined)
      throw new Error("Polishing has no COMMIT catalog proof.");
    const before = catalogTransitionPredecessor(previous, next);
    if (
      before !== previous &&
      !isDeepStrictEqual(
        normalizeRunMigration(previous, before, next, activity),
        next,
      )
    )
      throw new Error("Polishing migration changed its saved checkpoint.");
    if (before.pipelineStateVersion >= 28)
      assertCompletionTransition(before, next, activity);
    assertStagnationTransition(before, next, activity, turnStart);
    assertPolishRestatementTransition(before, next, activity);
    assertPolishOfferProof(before, next, proof?.restatement ?? null);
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
      restatement ||
      writableGate ||
      readOnlyGate ||
      migration ||
      assertDirectReadOnlyCatalogPause(
        before,
        next,
        retryCode,
        turnStart,
        readOnlyAttempt,
      )
    );
  },
  matchesAvailabilityRetirement(previous, next, turnStart) {
    return (
      matchesStagnationAvailabilityRetirement(previous, next, turnStart) ||
      matchesResolutionAvailabilityRetirement(previous, next, turnStart)
    );
  },
  // Live writes report restatement violations as ERR_INVALID_POLISHING_STATE.
  assertProposedTransition(
    previous,
    next,
    activity,
    proof,
    completedReportRetired,
    _migration,
    _turnStart,
    processBinding,
    reviewTransport,
  ) {
    const before = catalogTransitionPredecessor(previous, next);
    if (previous.pipelineStateVersion < 28 && next.pipelineStateVersion >= 28) {
      // Older catalog transitions may retain the original predecessor. The
      // completion fields still need the descriptor's migration evidence.
      const { pipelineState } =
        before.pipelineStateVersion >= 28
          ? before
          : migrateTransitionPredecessor(previous, 28);
      if (
        pipelineState.finalizationResult?.gitModeFingerprint !==
          next.pipelineState.finalizationResult?.gitModeFingerprint ||
        pipelineState.finalizationCorrection?.gitModeFingerprint !==
          next.pipelineState.finalizationCorrection?.gitModeFingerprint ||
        COMPLETION_STATE_FIELDS.some(
          (field) =>
            !isDeepStrictEqual(pipelineState[field], next.pipelineState[field]),
        )
      )
        throw workflowError(
          "Polishing migration changed completion provenance.",
        );
    }
    assertPolishRestatementTransition(before, next, activity);
    const restatement = certifyPolishReportHistory(
      previous,
      next,
      activity,
      proof?.restatement ?? null,
      completedReportRetired,
    );
    const transport = reviewTransport.assertTransition(
      previous,
      next,
      activity,
      proof?.reviewTransport,
      processBinding,
    );
    return restatement === null && transport === null
      ? null
      : { restatement, reviewTransport: transport };
  },
  mayRetireConfigurationGuard(run) {
    return (
      retainsRestatementStop(run) &&
      (run.pause?.operatorResume?.pause ?? run.pause)?.reason !==
        "project_configuration_changed"
    );
  },
  readRestatementStart: (state) =>
    state.resolutionCorrection?.restatementStartedAfter,
  matchesCatalogReservation(previous, next, binding) {
    const before = catalogTransitionPredecessor(previous, next);
    return (
      matchesValidationMigrationCatalogReservation(before, next, binding) ??
      matchesResolutionCatalogReservation(before, next, binding) ??
      matchesGateCatalogReservation(before, next, binding) ??
      matchesStagnationCatalogReservation(before, next, binding)
    );
  },
  stateVersion: REVIEW_TRANSPORT_STATE_VERSION,
  migrations: Object.freeze({
    1: migratePolishingStateV1,
    2: migratePolishingStateV2,
    3: migratePolishingStateV3,
    4: migratePolishingStateV4,
    5: migratePolishingStateV5,
    6: migratePolishingStateV6,
    7: migratePolishingStateV7,
    8: migratePolishingStateV8,
    9: migratePolishingStateV9,
    10: migratePolishingStateV10,
    11: migratePolishingStateV11,
    12: migratePolishingStateV12,
    13: migratePolishingStateV13,
    14: migratePolishingStateV14,
    // Pending partial resolutions retain their already charged correction.
    15: (run) =>
      Object.freeze({
        ...run.pipelineState,
        availabilityCorrectionCharged: false,
      }),
    16: migratePolishingStateV16,
    17: migratePolishingStateV17,
    // Preserve existing path/fallback decisions and consumed-effect evidence.
    18: (run) => Object.freeze({ ...run.pipelineState }),
    19: migratePolishingStateV19,
    // Basis-less saved reports keep the admission they were accepted under.
    20: (run) => Object.freeze({ ...run.pipelineState }),
    // Legacy records retain their facts and allowances; infer no policy-stop evidence.
    21: (run) =>
      Object.freeze({
        ...run.pipelineState,
        workReports: run.pipelineState.workReports ?? Object.freeze([]),
      }),
    22: (run) => {
      if (Object.hasOwn(run.pipelineState, "pendingClarificationAppend"))
        throw new PolishingWorkflowError(
          "Legacy state cannot own a clarification append.",
        );
      return Object.freeze({
        ...run.pipelineState,
        pendingClarificationAppend: null,
      });
    },
    23: (run) => {
      if (Object.hasOwn(run.pipelineState, "clarificationRoot"))
        throw new PolishingWorkflowError(
          "Legacy state cannot select clarification resources.",
        );
      // Preserve exact legacy repository ownership, including preflight-paused runs.
      return rebindClarificationAppend(run, {
        ...run.pipelineState,
        clarificationRoot:
          run.pipelineState.repositoryBaseline?.projectPath ?? null,
      });
    },
    // Shape upgrade only: retained checkpoints grant no new repair authority.
    24: (run) => {
      const resolutionCorrection = upgradeLegacyResolutionCorrection(
        run.pipelineState,
      );
      if (resolutionCorrection === undefined)
        throw new PolishingWorkflowError(
          "Legacy state cannot own finding repair authority.",
        );
      return Object.freeze({
        ...run.pipelineState,
        resolutionCorrection,
      });
    },
    25: migratePolishingStateV25,
    26: migratePolishingStateV26,
    27: migratePolishingStateV27,
    28: (run) => run.pipelineState,
  }),
  roles: ROLES,
  roleAccess: ROLE_ACCESS,
  workspace: Object.freeze({ kind: "git", lease: "exclusive" }),
  // Git READY freeze and refreeze prechecks may reacquire controls once after
  // a timestamp-only listing race.
  clarificationFreezeReacquisition: true,
  resolveActiveRoles,
  settings: SETTINGS,
  taskInputs: POLISHING_TASK_INPUTS,
  runOptions: Object.freeze(["project", "task", "mode", ...ROLES]),
  requiredRunOptions: Object.freeze(["project", "task"]),
  description:
    "Polish, finalize, and confirm an existing dirty worktree, then stage or complete with no changes.",
  projections: Object.freeze({
    clarification: projectClarification,
    pause: projectPause,
    status: projectStatus,
  }),
  validateResumeAction,
  prepareRecovery: preparePolishingRecovery,
  settlesConsumedAttempt,
  defersProviderProbes,
  retainsRestatementStop,
  workflow: Object.freeze({
    createState: createPolishingState,
    run: runPolishing,
    validateRun,
    // Terminal reports are never re-entered; owned work is still retired.
    nonResumableStates: Object.freeze(["FAILED"]),
  }),
});
