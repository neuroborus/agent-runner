import { join } from "node:path";

import {
  createPlanAuthoringState,
  MAX_CLARIFICATION_ROUNDS,
  PlanAuthoringWorkflowError,
  runPlanAuthoring,
  WORKFLOW_STATES,
} from "./workflow.js";
import {
  assertCatalogTransition,
  assertRun as validateRun,
  effectiveReviewCheckpoint,
  REVIEW_TRANSPORT_CHECKPOINT,
  REVIEW_TRANSPORT_PAUSE,
  reviewTransportCheckpoint,
  reviewTransportPauseValid,
  isOutputDiagnostic,
  isPermissionDiagnosticClass,
  isReviewOutputDiagnostic,
  matchesCatalogReservation,
  PLAN_AUTHORING_STATE_VERSION,
  resolveActiveRoles,
  RETRYABLE_PAUSE_REASONS,
  reviewOutputPauseValid,
  workflowError,
} from "./workflow-contract.js";
import {
  LEGACY_PLAN_SETTINGS,
  PLAN_SETTINGS,
  resolveAuthoringTaskInputs,
  resolveAuthoringWorkspace,
} from "./plan-contract.js";

import { assertReviewRetryOutcome } from "./review-transport.js";

export {
  CHECK_AND_FIX_INSTRUCTIONS,
  CLARIFICATION_INSTRUCTIONS,
  CLEAN_CONFIRM_INSTRUCTIONS,
  DRAFT_INSTRUCTIONS,
  FINDING_RESOLUTION_INSTRUCTIONS,
  LAZY_CHECKPOINT_CORRECTION_INSTRUCTIONS,
  NO_DELEGATION_INSTRUCTIONS,
  PRODUCT_DECISION_INSTRUCTIONS,
  REVIEW_INSTRUCTIONS,
  STAGNATION_INSTRUCTIONS,
} from "./prompts.js";
export {
  createPlanAuthoringState,
  MAX_CLARIFICATION_ROUNDS,
  PlanAuthoringWorkflowError,
  runPlanAuthoring,
  WORKFLOW_STATES,
};

export const PLAN_AUTHORING_PIPELINE_ID = "plan-authoring";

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

const ROLES = resolveActiveRoles();
const ROLE_ACCESS = Object.freeze({
  planner: Object.freeze(["read-only"]),
  reviewer: Object.freeze(["read-only"]),
  arbiter: Object.freeze(["read-only"]),
});
const SETTINGS = Object.freeze({
  ...PLAN_SETTINGS,
  maxRevisionRounds: positiveIntegerSetting(20),
  mode: Object.freeze({
    defaultValue: "independent",
    errorMessage: "must be independent, lazy, or combined",
    recommendedValue: "independent",
    validate: pipelineMode,
    values: PIPELINE_MODES,
  }),
  preferredCommitLineLimit: positiveIntegerSetting(900),
  stagnationWindowRounds: positiveIntegerSetting(3),
});
const TASK_INPUTS = Object.freeze({
  task: Object.freeze({ filename: "task.md", optional: false }),
  context: Object.freeze({ filename: "context.md", optional: true }),
});
const PUBLIC_PAUSE_EXPLANATIONS = Object.freeze({
  clarification_append_interrupted:
    "Clarification append was interrupted; resume verifies the saved intent before publishing the input request.",
  operator_paused:
    "The operator paused this run; resume restores its checkpoint and any existing blockers.",
  operator_canceled: "The operator canceled this run; it cannot resume.",
  output_exhausted:
    "The provider exhausted its response output. Progress was preserved; explicitly resume the suspended checkpoint, or start a new run with smaller work units if exhaustion repeats.",
  authentication_required:
    "Provider authentication is required; reauthenticate, then resume the same checkpoint.",
  backend_unavailable: "The selected backend is temporarily unavailable.",
  clarification_answers_required:
    "Material clarification answers are required before planning can continue.",
  clarification_limit_reached:
    "Clarification reached its configured question-round limit.",
  clarifications_changed:
    "The clarification transcript changed outside an authorized window; start a new run.",
  input_changed: "Frozen task inputs changed; start a new run.",
  internal_failure: "Plan authoring failed.",
  lazy_output_invalid:
    "The primary convergence result remains invalid and requires an explicit retry.",
  plan_revision_limit_reached:
    "Plan revision reached its configured correction limit.",
  plan_revision_not_converging:
    "Plan revision did not converge within the bounded correction window.",
  proactive_clarification: "Optional proactive clarification input is pending.",
  project_configuration_changed:
    "The resolved project configuration changed; this run cannot continue.",
  workspace_changed:
    "Frozen workspace inputs or controls changed; this run cannot continue.",
  product_decision_required:
    "A material product decision is required before planning can continue.",
  read_only_mutation:
    "The repository changed during a read-only turn; inspect the workspace and start a fresh run.",
  [REVIEW_TRANSPORT_PAUSE]:
    "Runner verified App Server retirement after the read-only Reviewer lost its transport. A null resume starts a fresh review of the saved, unapproved draft.",
  review_output_invalid:
    "The Reviewer result violated its contract. The frozen draft, blockers and budgets are preserved; a null resume retries the same read-only review checkpoint.",
  arbitration_output_invalid:
    "The Arbiter result violated its contract. The frozen draft, blockers and budgets are preserved; a null resume retries the same read-only arbitration checkpoint.",
  revision_output_invalid:
    "The Planner revision result violated its contract. The draft, findings and budgets are preserved; a null resume retries the same read-only revision checkpoint.",
});
const REVIEWER_PERMISSION_FAILURE_EXPLANATION =
  "The read-only Reviewer turn ended with a terminal provider permission diagnostic. The saved draft was preserved without Reviewer approval and no plan was written; this run cannot resume, so start a new run.";
const REVIEW_OUTPUT_EVIDENCE_ROLES = Object.freeze({
  review_output_invalid: Object.freeze({ role: "reviewer", label: "Reviewer" }),
  arbitration_output_invalid: Object.freeze({
    role: "arbiter",
    label: "Arbiter",
  }),
  revision_output_invalid: Object.freeze({ role: "planner", label: "Planner" }),
});

function publicCode(value) {
  return typeof value === "string" && /^[A-Z0-9_]{1,64}$/u.test(value)
    ? value
    : null;
}

function publicExplanation(pause, fallback) {
  return pause.reason === "internal_failure" &&
    typeof pause.diagnosticClass === "string" &&
    /^[a-z][a-z0-9_]{0,63}$/u.test(pause.diagnosticClass)
    ? `${fallback} Adapter diagnostic: ${pause.diagnosticClass}.`
    : fallback;
}

const isReviewerPermissionFailure = (run) =>
  run.pipelineState.workflowState === "FAILED" &&
  run.pause.reason === "internal_failure" &&
  run.pause.role === "reviewer" &&
  isPermissionDiagnosticClass(run.pause.diagnosticClass);

function publicEvidence(run) {
  if (isReviewerPermissionFailure(run)) {
    return Object.freeze([
      "Failed role: reviewer.",
      `Adapter diagnostic: ${run.pause.diagnosticClass}.`,
      "Saved draft: preserved without Reviewer approval.",
    ]);
  }
  if (run.pause.reason === "output_exhausted") {
    return Object.freeze([
      `Suspended role: ${run.pause.role}.`,
      `Suspended checkpoint: ${run.pause.checkpoint}.`,
    ]);
  }
  if (Object.hasOwn(REVIEW_OUTPUT_EVIDENCE_ROLES, run.pause.reason)) {
    const { role, label } = REVIEW_OUTPUT_EVIDENCE_ROLES[run.pause.reason];
    return Object.freeze(
      (Array.isArray(run.pause.diagnostics) ? run.pause.diagnostics : [])
        .filter((diagnostic) => isReviewOutputDiagnostic(diagnostic, role))
        .slice(0, 32)
        .map(
          ({ field, constraint }) =>
            `${label} field ${field} violated ${constraint}.`,
        ),
    );
  }
  const diagnostics = run.pipelineState.pendingLazyCorrection?.diagnostics;
  return Object.freeze(
    run.pause.reason === "lazy_output_invalid" && Array.isArray(diagnostics)
      ? diagnostics
          .filter(
            (diagnostic) =>
              isOutputDiagnostic(diagnostic) &&
              diagnostic.role === "planner" &&
              ["check-and-fix", "clean-confirm"].includes(diagnostic.phase) &&
              ["lazy-check-and-fix", "lazy-clean-confirm"].includes(
                diagnostic.contract,
              ),
          )
          .slice(0, 32)
          .map(
            ({ field, constraint }) =>
              `Planner field ${field} violated ${constraint}.`,
          )
      : [],
  );
}

function publicResumeState(run) {
  return run.pipelineState.workflowState === "WAITING_FOR_USER" &&
    RETRYABLE_PAUSE_REASONS.includes(run.pause.reason) &&
    WORKFLOW_STATES.includes(run.pause.resumeState)
    ? run.pause.resumeState
    : null;
}

// An operator wrapper restores the transport pause; only that pause retries.
const RETAINED_TRANSPORT_EXPLANATIONS = Object.freeze({
  operator_paused:
    "Runner verified App Server retirement after the read-only Reviewer lost its transport. Resume restores that pause, which then offers its own null resume for a fresh review of the saved draft.",
  operator_canceled:
    "Runner verified App Server retirement after the read-only Reviewer lost its transport. The saved draft was not reviewed again.",
});

function projectPause(run, { matchesReviewTransportDiagnostic } = {}) {
  const checkpoint = effectiveReviewCheckpoint(run);
  const transportPause = checkpoint.pause?.reason === REVIEW_TRANSPORT_PAUSE;
  const validTransportPause =
    transportPause &&
    matchesReviewTransportDiagnostic !== undefined &&
    reviewTransportPauseValid(run, matchesReviewTransportDiagnostic);
  const transportEvidence = validTransportPause
    ? [
        "Suspended role: reviewer.",
        `Adapter diagnostic: ${checkpoint.pause.diagnosticClass}.`,
        "Saved draft: preserved without Reviewer approval.",
      ]
    : [];
  if (transportPause && !validTransportPause)
    return Object.freeze({
      reason: "unknown_pause",
      code: null,
      explanation: "No public diagnostic is available for this pause.",
      evidence: Object.freeze([]),
      resumeState: null,
      nextActions: Object.freeze([]),
    });
  if (["operator_paused", "operator_canceled"].includes(run.pause?.reason)) {
    const retained = run.pause.operatorResume?.pause;
    const explanation = PUBLIC_PAUSE_EXPLANATIONS[run.pause.reason];
    return Object.freeze({
      reason: run.pause.reason,
      code: publicCode(retained?.code),
      explanation,
      evidence: Object.freeze(
        Object.hasOwn(PUBLIC_PAUSE_EXPLANATIONS, retained?.reason ?? "")
          ? [
              `Retained blocker: ${
                validTransportPause
                  ? RETAINED_TRANSPORT_EXPLANATIONS[run.pause.reason]
                  : PUBLIC_PAUSE_EXPLANATIONS[retained.reason]
              }`,
              ...transportEvidence,
            ]
          : [],
      ),
      resumeState:
        validTransportPause && run.pause.reason === "operator_paused"
          ? "REVIEW"
          : null,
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
  const explanation = isReviewerPermissionFailure(run)
    ? REVIEWER_PERMISSION_FAILURE_EXPLANATION
    : knownReason
      ? PUBLIC_PAUSE_EXPLANATIONS[reason]
      : "No public diagnostic is available for this pause.";
  const pendingRequest =
    run.pipelineState.workflowState === "WAITING_FOR_USER" &&
    run.pause.inputRequest !== undefined &&
    run.pause.inputResponse === undefined;
  const responseSubmitted = run.pause.inputResponse !== undefined;
  const nextActions = pendingRequest
    ? [
        Object.freeze({
          type: "respond",
          requestId: run.pause.inputRequest.id,
        }),
      ]
    : [];
  if (
    !pendingRequest &&
    !responseSubmitted &&
    run.pipelineState.workflowState === "WAITING_FOR_USER"
  ) {
    try {
      validateResumeAction(run, null, matchesReviewTransportDiagnostic);
      nextActions.push(Object.freeze({ type: "resume", action: null }));
    } catch {}
  }
  return Object.freeze({
    reason,
    code: knownReason ? publicCode(run.pause.code) : null,
    explanation: publicExplanation(run.pause, explanation),
    evidence: validTransportPause
      ? Object.freeze(transportEvidence)
      : publicEvidence(run),
    resumeState: publicResumeState(run),
    nextActions: Object.freeze(nextActions),
  });
}

function projectClarification(run) {
  return Object.freeze({
    path: join(run.taskPath, "clarifications.md"),
    hash: run.hashes?.clarifications ?? null,
  });
}

function projectStatus(run) {
  const state = run.pipelineState;
  return Object.freeze({
    currentStep: null,
    planPath: state.planPath ?? join(run.taskPath, "plan.md"),
    findings: Object.freeze(
      Array.isArray(state.findings)
        ? state.findings.map(({ id, description }) =>
            Object.freeze({ id, summary: description }),
          )
        : [],
    ),
    completedCommits: Object.freeze([]),
    stagnationDirection: state.arbiterDirection?.direction ?? null,
    finalizedFingerprint: null,
    reviewedFingerprint: null,
  });
}

function validateResumeAction(run, action, matchesReviewTransportDiagnostic) {
  validateTransportCheckpoint(run, matchesReviewTransportDiagnostic);
  if (
    [
      "project_configuration_changed",
      "workspace_changed",
      "input_changed",
      "clarifications_changed",
      "read_only_mutation",
    ].includes(run.pause?.reason)
  ) {
    throw new Error("A run with changed protected inputs cannot resume.");
  }
  if (
    run.pause?.reason === "operator_paused" &&
    run.pipelineState.workflowState === "WAITING_FOR_USER" &&
    action === null
  )
    return;
  if (
    run.pipelineState.workflowState !== "WAITING_FOR_USER" ||
    action !== null ||
    (run.pipelineState.pendingEdit === null &&
      ![
        ...RETRYABLE_PAUSE_REASONS,
        "clarification_append_interrupted",
      ].includes(run.pause?.reason)) ||
    (run.pause?.reason === "lazy_output_invalid" &&
      run.pipelineState.pendingLazyCorrection === null) ||
    (Object.hasOwn(REVIEW_OUTPUT_EVIDENCE_ROLES, run.pause?.reason ?? "") &&
      !reviewOutputPauseValid(run))
  ) {
    throw new Error("Resume action is not valid for this paused run.");
  }
}

export function migratePlanAuthoringStateV1(run) {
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

export function migratePlanAuthoringStateV2(run) {
  return Object.freeze({
    ...run.pipelineState,
    lazyCorrections: Object.freeze([]),
    pendingLazyCorrection: null,
  });
}

export function migratePlanAuthoringStateV3(run) {
  const current = run.pipelineState;
  return Object.freeze({
    ...current,
    settings:
      current.settings === null
        ? null
        : Object.freeze({
            ...current.settings,
            preferredCommitLineLimit:
              SETTINGS.preferredCommitLineLimit.defaultValue,
          }),
  });
}

export function migratePlanAuthoringStateV4(run) {
  const current = run.pipelineState;
  if (
    current.settings !== null &&
    ![undefined, "independent", "lazy"].includes(current.settings.mode)
  ) {
    throw new Error("Unsupported legacy plan-authoring mode.");
  }
  return Object.freeze({
    ...current,
    settings:
      current.settings === null
        ? null
        : Object.freeze({
            ...current.settings,
            mode: current.settings.mode ?? "independent",
          }),
  });
}

export function migratePlanAuthoringStateV5(run) {
  return Object.freeze({
    ...run.pipelineState,
    authenticationSourceForkRecovery: null,
  });
}

export function migratePlanAuthoringStateV6(run) {
  return Object.freeze({
    ...run.pipelineState,
    settings:
      run.pipelineState.settings === null
        ? null
        : Object.freeze({
            ...run.pipelineState.settings,
            ...LEGACY_PLAN_SETTINGS,
          }),
    agreedCriteria: Object.freeze([]),
  });
}

function validateTransportCheckpoint(run, matchesDiagnostic) {
  if (effectiveReviewCheckpoint(run).pause?.reason !== REVIEW_TRANSPORT_PAUSE)
    return;
  if (
    matchesDiagnostic === undefined ||
    !reviewTransportPauseValid(run, matchesDiagnostic)
  )
    throw new PlanAuthoringWorkflowError(
      "Plan-authoring review transport pause is invalid.",
    );
  validateRun(run);
}

export const planAuthoringPipeline = Object.freeze({
  id: PLAN_AUTHORING_PIPELINE_ID,
  quiescentCheckpoint: ({ pipelineState: state }) =>
    state.pendingEdit === null && state.pendingClarificationAppend === null,
  assertCatalogTransition,
  assertInitialRun(run) {
    if (effectiveReviewCheckpoint(run).pause?.reason === REVIEW_TRANSPORT_PAUSE)
      throw new PlanAuthoringWorkflowError(
        "An initial run cannot contain a review transport pause.",
      );
  },
  assertProposedTransition(
    previous,
    next,
    activity,
    proof,
    _completed,
    _migration,
    _turnStart,
    processBinding,
    reviewTransport,
  ) {
    return reviewTransport.assertTransition(
      previous,
      next,
      activity,
      proof,
      processBinding,
    );
  },
  validateCheckpoint: validateTransportCheckpoint,
  reviewTransportPolicy: Object.freeze({
    observationCheckpoint: REVIEW_TRANSPORT_CHECKPOINT,
    minimumStateVersion: PLAN_AUTHORING_STATE_VERSION,
    eligible: reviewTransportCheckpoint,
    effectiveCheckpoint: effectiveReviewCheckpoint,
    assertOutcome: assertReviewRetryOutcome,
    workflowError,
  }),
  matchesCatalogReservation,
  stateVersion: PLAN_AUTHORING_STATE_VERSION,
  migrations: Object.freeze({
    1: migratePlanAuthoringStateV1,
    2: migratePlanAuthoringStateV2,
    3: migratePlanAuthoringStateV3,
    4: migratePlanAuthoringStateV4,
    5: migratePlanAuthoringStateV5,
    6: migratePlanAuthoringStateV6,
    // Legacy full baselines keep their exact comparison; new custom runs
    // persist a compact baseline that a version-7 runtime must refuse as skew.
    7: (run) => Object.freeze({ ...run.pipelineState }),
    8: (run) => {
      if (Object.hasOwn(run.pipelineState, "pendingClarificationAppend"))
        throw new Error(
          "Legacy plan-authoring already contains clarification append intent.",
        );
      return Object.freeze({
        ...run.pipelineState,
        pendingClarificationAppend: null,
      });
    },
    // Admits the closed Reviewer/Arbiter output pauses; a version-9 runtime
    // must refuse them as skew. Terminal and paused runs keep their outcome.
    9: (run) => Object.freeze({ ...run.pipelineState }),
    // Admits the attributed Reviewer permission failure; a version-10 runtime
    // must refuse it as skew. Historical runs keep their outcome.
    10: (run) => Object.freeze({ ...run.pipelineState }),
    // Admits the closed Planner revision output pause; a version-11 runtime
    // must refuse it as skew. Historical FAILED runs stay terminal.
    11: (run) => Object.freeze({ ...run.pipelineState }),
    12: (run) => Object.freeze({ ...run.pipelineState }),
  }),
  roles: ROLES,
  roleAccess: ROLE_ACCESS,
  workspace: Object.freeze({ kind: "git", lease: "none" }),
  resolveWorkspace: resolveAuthoringWorkspace,
  resolveTaskInputs: resolveAuthoringTaskInputs,
  resolveActiveRoles,
  settings: SETTINGS,
  taskInputs: TASK_INPUTS,
  runOptions: Object.freeze([
    "project",
    "task",
    "mode",
    "plan-kind",
    "criteria",
    "source",
    "output",
    ...ROLES,
  ]),
  requiredRunOptions: Object.freeze(["project", "task"]),
  description:
    "Author and review an explicit commit or criterion-driven custom plan.md.",
  projections: Object.freeze({
    clarification: projectClarification,
    pause: projectPause,
    status: projectStatus,
  }),
  validateResumeAction,
  workflow: Object.freeze({
    nonResumableStates: Object.freeze(["FAILED"]),
    createState: createPlanAuthoringState,
    run: runPlanAuthoring,
    validateRun,
  }),
});
