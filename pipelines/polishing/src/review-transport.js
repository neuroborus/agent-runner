import { isDeepStrictEqual } from "node:util";

import { clearedTerminalGate } from "./gate-evidence.js";

export const REVIEW_TRANSPORT_PAUSE = "review_transport_lost";
export const REVIEW_TRANSPORT_CHECKPOINT = "review:read-only:review";
export const REVIEW_TRANSPORT_STATE_VERSION = 29;

export function eligibleReviewTransport(run) {
  const state = run.pipelineState;
  return (
    run.pipelineStateVersion >= REVIEW_TRANSPORT_STATE_VERSION &&
    state.settings?.mode === "independent" &&
    state.preflightComplete &&
    !state.validationMigrationPending &&
    state.clarificationFrozen &&
    state.finalizationGuidance !== null &&
    state.repositoryBaseline !== null &&
    !state.candidateMigrationPending &&
    state.pendingEdit === null &&
    state.pendingClarificationAppend === null &&
    state.pendingReviewCorrection === null &&
    state.catalogReviewInfrastructureFingerprint === undefined &&
    state.authenticationSourceForkRecovery === null &&
    run.availabilityRetry === null &&
    run.inactivityRecovery === null &&
    run.modelCatalogResume === null
  );
}

export function effectiveReviewCheckpoint(run) {
  const checkpoint = run.pause?.operatorResume;
  return checkpoint === undefined
    ? run
    : {
        ...run,
        pause: checkpoint.pause,
        activeTurn: checkpoint.activeTurn,
        pipelineState: {
          ...run.pipelineState,
          workflowState: checkpoint.workflowState,
        },
      };
}

export function validReviewTransportScope(scope) {
  return (
    scope !== null &&
    typeof scope === "object" &&
    Object.keys(scope).length === 2 &&
    ["gitModeFingerprint", "validationInfrastructureFingerprint"].every(
      (key) =>
        typeof scope[key] === "string" && /^[a-f0-9]{64}$/u.test(scope[key]),
    )
  );
}

export function isTrustedPreflightRefusal(code) {
  return [
    "ERR_TRUSTED_VALIDATION_CAPABILITY_UNAVAILABLE",
    "ERR_TRUSTED_VALIDATION_ISOLATION_UNAVAILABLE",
  ].includes(code);
}

export function isReviewTransportPreflightPause(run) {
  return (
    run.pause?.reason === "environment_blocked" &&
    run.pause.checkpoint === REVIEW_TRANSPORT_CHECKPOINT
  );
}

export function isReviewTransportPause(run) {
  return (
    run.pause?.reason === REVIEW_TRANSPORT_PAUSE ||
    isReviewTransportPreflightPause(run)
  );
}

export function assertTransportCheckpoint(run, matchesDiagnostic, invalid) {
  const current = effectiveReviewCheckpoint(run);
  const { pause, pipelineState } = current;
  if (!isReviewTransportPause(current)) return;
  const preflight = isReviewTransportPreflightPause(current);
  if (
    !eligibleReviewTransport(current) ||
    !validReviewTransportScope(pipelineState.reviewTransportScope) ||
    pipelineState.workflowState !== "WAITING_FOR_USER" ||
    pause.resumeState !== "REVIEW" ||
    (preflight
      ? Object.keys(pause).length !== 6 ||
        !isTrustedPreflightRefusal(pause.code) ||
        typeof pause.explanation !== "string" ||
        pause.explanation.length === 0 ||
        pause.explanation.length > 4_000 ||
        !Array.isArray(pause.evidence) ||
        pause.evidence.length < 1 ||
        pause.evidence.length > 2 ||
        pause.evidence.some(
          (entry) =>
            typeof entry !== "string" ||
            entry.length === 0 ||
            entry.length > 4_000,
        ) ||
        !(pipelineState.trustedValidation?.commands?.length > 0)
      : Object.keys(pause).length !== 5 ||
        pause.role !== "reviewer" ||
        typeof pause.code !== "string" ||
        !/^[A-Z0-9_]{1,64}$/u.test(pause.code) ||
        typeof pause.diagnosticClass !== "string" ||
        !/^[a-z][a-z0-9_]{0,63}$/u.test(pause.diagnosticClass) ||
        (matchesDiagnostic !== undefined &&
          !matchesDiagnostic(
            current.roles.reviewer?.backend,
            pause.code,
            pause.diagnosticClass,
          ))) ||
    current.activeTurn !== null ||
    current.executionProcess !== null ||
    current.executionResource !== null ||
    current.preparation !== null ||
    current.workspacePreparation != null ||
    current.observations?.attempts.at(-1)?.status === "active"
  )
    throw invalid("Polishing Reviewer transport pause is invalid.");
}

export function invalidatedReviewTransport(pause) {
  return [
    "task_input_changed",
    "clarifications_changed",
    "read_only_agent_mutated_repository",
    "unsafe_git_state",
    "project_configuration_changed",
    "finalization_skill_missing",
    "finalization_skill_invalid",
  ].includes(pause?.reason);
}

const CANDIDATE_OUTCOME_FIELDS = Object.freeze([
  "workflowState",
  "candidateReviewResult",
  "candidateReviewedFingerprint",
  "workReports",
  "findings",
  "previousFindings",
  "correctionHistory",
  "sameFindingRounds",
  "pendingCorrection",
  "availabilityCorrectionCharged",
  "blockedSinceStagnation",
  "reviewReconsideration",
  "pendingReviewCorrection",
]);

function matchesCandidateOutcome(previous, next, saved, result) {
  const settlement = {
    ...saved,
    ...(result.workflowState === "FINALIZE"
      ? {
          ...clearedTerminalGate(),
          finalizationCorrection: null,
          pendingFinalizationCorrection: null,
        }
      : {}),
    ...Object.fromEntries(
      CANDIDATE_OUTCOME_FIELDS.map((field) => [field, result[field]]),
    ),
  };
  const charged = saved.pendingCorrection && result.findings?.length > 0;
  const counters = { ...previous.counters, ...next.counters };
  return (
    isDeepStrictEqual(settlement, result) &&
    Object.keys(counters).every(
      (key) =>
        (next.counters[key] ?? 0) ===
        (previous.counters[key] ?? 0) +
          (charged && key === "correctionRounds" ? 1 : 0),
    )
  );
}

export function assertReviewRetryOutcome(
  previous,
  next,
  { before, after, matchesBinding, completedRetry, changesOnly, invalid },
) {
  if (
    next.pipelineState.workflowState === "CANCELED" ||
    invalidatedReviewTransport(after.pause)
  )
    return true;

  const state = before.pipelineState;
  const result = after.pipelineState;
  const bindingRetained = result.reviewTransportScope !== undefined;
  if (bindingRetained) {
    if (
      !matchesBinding(after) ||
      (after.pause !== null && !isReviewTransportPause(after)) ||
      after.availabilityRetry !== null ||
      after.modelCatalogResume !== null
    )
      invalid();
    return;
  }
  if (
    previous.pause !== null ||
    state.workflowState !== "REVIEW" ||
    previous.activeTurn !== null ||
    !matchesBinding(previous)
  )
    invalid();

  const { reviewTransportScope, ...saved } = state;
  if (result.workflowState === "FAILED") {
    if (
      after.pause?.reason !== "internal_failure" ||
      !isDeepStrictEqual(result, { ...saved, workflowState: "FAILED" }) ||
      !changesOnly(previous, next, ["pipelineState", "pause"])
    )
      invalid();
    return true;
  }
  const exhausted = after.pause?.reason === "review_output_invalid";
  if (
    !completedRetry ||
    !changesOnly(previous, next, [
      "pipelineState",
      ...(exhausted ? ["pause"] : ["counters"]),
    ])
  )
    invalid();

  if (result.workflowState === "REVIEW" || exhausted) {
    const append = result.pendingClarificationAppend;
    if (append !== null) {
      if (
        append.kind !== "product-decision" ||
        append.checkpoint.workflowState !== "REVIEW" ||
        append.checkpoint.suspendedState !== "BOOTSTRAP" ||
        !isDeepStrictEqual(result, {
          ...saved,
          pendingClarificationAppend: append,
        }) ||
        !isDeepStrictEqual(previous.counters, next.counters)
      )
        invalid();
      return true;
    }
    const correction = result.pendingReviewCorrection;
    if (
      exhausted !== (state.reviewCorrection !== null) ||
      correction == null ||
      correction.contentFingerprint !==
        state.repositoryBaseline.contentFingerprint ||
      correction.gitModeFingerprint !==
        reviewTransportScope.gitModeFingerprint ||
      correction.validationInfrastructureFingerprint !==
        reviewTransportScope.validationInfrastructureFingerprint ||
      !isDeepStrictEqual(result, {
        ...saved,
        ...(exhausted
          ? {
              workflowState: "WAITING_FOR_USER",
              reviewCorrection: {
                ...saved.reviewCorrection,
                gitModeFingerprint: correction.gitModeFingerprint,
              },
            }
          : { reviewCorrection: correction }),
        pendingReviewCorrection: correction,
      }) ||
      !isDeepStrictEqual(previous.counters, next.counters)
    )
      invalid();
    return true;
  }
  if (
    !["FINALIZE", "CONFIRM", "RESOLVE_FINDINGS"].includes(
      result.workflowState,
    ) ||
    result.candidateReviewResult?.fingerprint !==
      state.repositoryBaseline.contentFingerprint ||
    result.candidateReviewedFingerprint !==
      state.repositoryBaseline.contentFingerprint ||
    !matchesCandidateOutcome(previous, next, saved, result)
  )
    invalid();
  return true;
}
