import { isDeepStrictEqual } from "node:util";

import { approvedReviewState, blockedRevision } from "./review-policy.js";
import {
  appendCheckpointFingerprint,
  effectiveReviewCheckpoint,
  MAX_DIAGNOSTIC_ITEMS,
  normalizedCounters,
  PLAN_AUTHORING_STATE_VERSION,
  REVIEW_TRANSPORT_CHECKPOINT,
  REVIEW_TRANSPORT_PAUSE,
  reviewTransportCheckpoint,
  sha256,
  workflowError,
} from "./workflow-contract.js";

export const REVIEW_RETRY_ACTIVITY = Object.freeze({
  actor: "reviewer",
  phase: "review",
  kind: "turn-started",
  message: "reviewer review retry started.",
});

const REVIEW_TURN = Object.freeze({ role: "reviewer", phase: "review" });

function invalid() {
  throw workflowError(
    "The journal does not bind this Reviewer transport retry to its original review.",
    "ERR_REVIEW_TRANSPORT_BINDING",
  );
}

function reviewFingerprint(run, configurationFingerprint) {
  const { workflowState, ...state } = run.pipelineState;
  return sha256(
    JSON.stringify({
      state,
      hashes: run.hashes,
      counters: run.counters,
      projectPath: run.projectPath,
      taskPath: run.taskPath,
      workspace: run.workspace,
      configuration: configurationFingerprint(run),
      roles: run.roles,
      providerPolicies: run.providerPolicies,
      source: run.sessionLineage.source,
      sourceProfile: run.sessionLineage.sourceProfile,
    }),
  );
}

function childLineageFingerprint(run) {
  return sha256(JSON.stringify(run.sessionLineage.children));
}

export function assertReviewTransportRetryStart(
  run,
  proof,
  matchesStart,
  configurationFingerprint,
) {
  if (
    proof?.retryFingerprint == null ||
    !matchesStart ||
    run.pipelineState.workflowState !== "REVIEW" ||
    run.pause !== null ||
    !isDeepStrictEqual(run.activeTurn, REVIEW_TURN) ||
    reviewFingerprint(run, configurationFingerprint) !==
      proof.retryFingerprint ||
    childLineageFingerprint(run) !== proof.childFingerprint
  )
    invalid();
}

function changesOnly(previous, next, fields) {
  return Object.keys(next).every(
    (field) =>
      fields.includes(field) ||
      field === "revision" ||
      field === "updatedAt" ||
      isDeepStrictEqual(previous[field], next[field]),
  );
}

function reviewObservation(run, startRevision) {
  const attempts = run.observations?.attempts ?? [];
  const attempt = attempts.at(-1);
  return attempt?.id > startRevision &&
    (attempts.at(-2)?.id ?? 0) <= startRevision &&
    attempt.role === "reviewer" &&
    attempt.checkpoint === REVIEW_TRANSPORT_CHECKPOINT
    ? attempt
    : null;
}

function advanceChildLineage(
  previous,
  next,
  activity,
  fingerprint,
  startRevision,
) {
  if (childLineageFingerprint(previous) !== fingerprint) invalid();
  const children = next.sessionLineage.children;
  const existing = previous.sessionLineage.children;
  if (isDeepStrictEqual(children, existing)) return fingerprint;

  const child = children.at(-1);
  const observation =
    startRevision === null ? null : reviewObservation(previous, startRevision);
  if (
    previous.pipelineState.workflowState !== "REVIEW" ||
    previous.pause !== null ||
    !isDeepStrictEqual(previous.activeTurn, REVIEW_TURN) ||
    !["active", "completed"].includes(observation?.status) ||
    activity?.actor !== "reviewer" ||
    activity.phase !== "session" ||
    activity.kind !== "started" ||
    child?.role !== "reviewer" ||
    child.sessionId === previous.sessionLineage.source ||
    children.length !== existing.length + 1 ||
    !isDeepStrictEqual(children.slice(0, -1), existing) ||
    !changesOnly(previous, next, ["sessionLineage"])
  )
    invalid();
  return childLineageFingerprint(next);
}

function assertRetryOutcome(
  previous,
  next,
  before,
  after,
  retryFingerprint,
  retryStart,
  fingerprint,
) {
  const approval =
    after.pipelineState.workflowState === "VALIDATE" ||
    after.pipelineState.reviewApproved;
  const findings = after.pipelineState.workflowState === "REVISE";
  const append = after.pipelineState.pendingClarificationAppend;
  const decision =
    append != null &&
    !isDeepStrictEqual(append, before.pipelineState.pendingClarificationAppend);
  const invalidOutput =
    after.pause?.reason === "review_output_invalid" &&
    before.pause?.reason !== "review_output_invalid";
  if (!approval && !findings && !decision && !invalidOutput) return;

  const state = previous.pipelineState;
  if (
    state.workflowState !== "REVIEW" ||
    state.pendingClarificationAppend !== null ||
    previous.pause !== null ||
    previous.activeTurn !== null ||
    fingerprint(previous) !== retryFingerprint
  )
    invalid();

  if (invalidOutput) {
    if (
      next.pipelineState.workflowState !== "WAITING_FOR_USER" ||
      fingerprint(next) !== retryFingerprint ||
      !changesOnly(previous, next, ["pipelineState", "pause"])
    )
      invalid();
    return;
  }

  if (
    retryStart === null ||
    reviewObservation(previous, retryStart.revision)?.status !== "completed" ||
    previous.sessionLineage.children.length <= retryStart.childCount ||
    !changesOnly(previous, next, ["pipelineState", "counters"])
  )
    invalid();

  let pipelineState = state;
  let counters = normalizedCounters(previous.counters);
  if (approval) {
    pipelineState = approvedReviewState(state);
  } else if (findings) {
    if (
      !Array.isArray(after.pipelineState.findings) ||
      after.pipelineState.findings.length === 0
    )
      invalid();
    ({ pipelineState, counters } = blockedRevision(
      state,
      counters,
      "findings",
      { findings: after.pipelineState.findings },
      MAX_DIAGNOSTIC_ITEMS,
    ));
  } else {
    if (
      append.kind !== "product-decision" ||
      append.checkpoint?.workflowState !== "REVIEW" ||
      append.checkpoint.fingerprint !==
        appendCheckpointFingerprint(previous, "REVIEW")
    )
      invalid();
    pipelineState = { ...state, pendingClarificationAppend: append };
  }
  if (
    !isDeepStrictEqual(next.pipelineState, pipelineState) ||
    !isDeepStrictEqual(next.counters, counters)
  )
    invalid();
}

function observationAfterPause(run) {
  const observations = run.observations;
  const last = observations.attempts.at(-1);
  return last.status === "failed"
    ? observations
    : {
        ...observations,
        attempts: [
          ...observations.attempts.slice(0, -1),
          { ...last, status: "interrupted", accounting: "incomplete" },
        ],
      };
}

export function matchesReviewTransportRetirement(
  run,
  proof,
  binding,
  configurationFingerprint,
) {
  const attempt = proof?.attempt;
  if (attempt?.retired == null || !isDeepStrictEqual(attempt.retired, binding))
    return false;
  const observation = reviewObservation(run, attempt.startRevision);
  return (
    run.pipelineState.workflowState === "REVIEW" &&
    run.pause === null &&
    isDeepStrictEqual(run.activeTurn, REVIEW_TURN) &&
    run.executionProcess === null &&
    run.executionResource === null &&
    run.preparation === null &&
    run.workspacePreparation == null &&
    reviewTransportCheckpoint(run) &&
    observation?.id === binding.observationId &&
    ["active", "failed"].includes(observation.status) &&
    observation.responseBinding == null &&
    observation.measurements?.resultBytes == null &&
    observation.measurements?.structuredResultBytes == null &&
    observation.ownershipDiagnostic == null &&
    reviewFingerprint(run, configurationFingerprint) === attempt.fingerprint &&
    (proof.retryFingerprint === null ||
      proof.retryFingerprint === attempt.fingerprint) &&
    isDeepStrictEqual(
      run.modelCompletionReceipts,
      attempt.completionReceipts,
    ) &&
    childLineageFingerprint(run) === proof.childFingerprint
  );
}

// Replay and live append carry only the latest start, its custody and the
// original retry binding. A replacement start cannot renew that binding.
export function assertReviewTransportTransition(
  previous,
  next,
  activity,
  proof,
  processBinding,
  configurationFingerprint,
) {
  const fingerprint = (run) => reviewFingerprint(run, configurationFingerprint);
  const before = effectiveReviewCheckpoint(previous);
  const after = effectiveReviewCheckpoint(next);
  const pausedBefore = before.pause?.reason === REVIEW_TRANSPORT_PAUSE;
  const pausedAfter = after.pause?.reason === REVIEW_TRANSPORT_PAUSE;
  const startsReview =
    next.pipelineState.workflowState === "REVIEW" &&
    isDeepStrictEqual(next.activeTurn, REVIEW_TURN) &&
    activity?.kind === "turn-started" &&
    activity.actor === "reviewer" &&
    activity.phase === "review";
  let {
    attempt = null,
    retryFingerprint = null,
    retryStart = null,
    childFingerprint = null,
  } = proof ?? {};

  if (childFingerprint !== null)
    childFingerprint = advanceChildLineage(
      previous,
      next,
      activity,
      childFingerprint,
      retryStart?.revision ?? attempt?.startRevision ?? null,
    );

  const consumesPause = isDeepStrictEqual(activity, REVIEW_RETRY_ACTIVITY);
  if (consumesPause && (!startsReview || !pausedBefore)) invalid();
  if (startsReview) {
    if (
      retryFingerprint !== null &&
      (fingerprint(before) !== retryFingerprint ||
        fingerprint(next) !== retryFingerprint)
    )
      invalid();
    if (
      pausedBefore &&
      (!consumesPause ||
        previous.pause !== before.pause ||
        retryFingerprint === null ||
        next.pause !== null ||
        !changesOnly(previous, next, ["activeTurn", "pause", "pipelineState"]))
    )
      invalid();
    if (retryFingerprint !== null)
      retryStart = {
        revision: next.revision,
        childCount: next.sessionLineage.children.length,
      };
    // Catalog resume clears its reservation in the start event itself.
    attempt =
      previous.modelCatalogResume === null && reviewTransportCheckpoint(next)
        ? {
            startRevision: next.revision,
            fingerprint: fingerprint(next),
            completionReceipts: next.modelCompletionReceipts,
            process: null,
            retired: null,
          }
        : null;
    if (attempt !== null && childFingerprint === null) {
      if (!isDeepStrictEqual(previous.sessionLineage, next.sessionLineage))
        invalid();
      childFingerprint = childLineageFingerprint(next);
    }
  } else if (
    attempt !== null &&
    (!isDeepStrictEqual(before.activeTurn, REVIEW_TURN) ||
      (!isDeepStrictEqual(after.activeTurn, REVIEW_TURN) && !pausedAfter) ||
      before.pipelineState.workflowState !== "REVIEW")
  ) {
    attempt = null;
  }

  if (attempt !== null && !startsReview) {
    if (
      previous.observations?.attempts.at(-1)?.id !==
      next.observations?.attempts.at(-1)?.id
    )
      attempt = { ...attempt, process: null, retired: null };
    if (
      next.executionProcess !== null &&
      !isDeepStrictEqual(previous.executionProcess, next.executionProcess)
    )
      attempt = { ...attempt, process: null, retired: null };
  }

  if (processBinding !== undefined) {
    const observation =
      attempt === null
        ? null
        : reviewObservation(previous, attempt.startRevision);
    const registering = activity?.kind === "started";
    if (
      attempt === null ||
      previous.pipelineStateVersion < PLAN_AUTHORING_STATE_VERSION ||
      previous.runtimeCompatibility == null ||
      before.pipelineState.workflowState !== "REVIEW" ||
      previous.pause !== null ||
      !isDeepStrictEqual(previous.activeTurn, REVIEW_TURN) ||
      !(
        observation?.status === "active" ||
        (!registering && observation?.status === "failed")
      ) ||
      activity?.actor !== "runner" ||
      activity.phase !== "execution" ||
      !changesOnly(previous, next, ["executionProcess"]) ||
      !isDeepStrictEqual(processBinding, {
        purpose: "codex-app-server",
        turnStartRevision: attempt.startRevision,
        observationId: observation.id,
        registrationRevision: registering
          ? next.revision
          : attempt.process?.registrationRevision,
      }) ||
      (registering
        ? previous.executionProcess !== null ||
          next.executionProcess?.processIdentity == null
        : activity.kind !== "stopped" ||
          previous.executionProcess === null ||
          next.executionProcess !== null ||
          !isDeepStrictEqual(attempt.process, processBinding))
    )
      invalid();
    attempt = {
      ...attempt,
      process: registering ? processBinding : null,
      retired: registering ? null : processBinding,
    };
  } else if (
    attempt !== null &&
    previous.executionProcess !== null &&
    next.executionProcess === null
  ) {
    // Operator and owner-loss recovery clear custody without certifying a retry.
    attempt = { ...attempt, process: null, retired: null };
  }

  if (pausedAfter && !pausedBefore) {
    if (
      !matchesReviewTransportRetirement(
        previous,
        { attempt, retryFingerprint, childFingerprint },
        attempt?.retired,
        configurationFingerprint,
      ) ||
      next.pause !== after.pause ||
      fingerprint(after) !== attempt.fingerprint ||
      !changesOnly(previous, next, [
        "activeTurn",
        "pipelineState",
        "pause",
        "observations",
      ]) ||
      !isDeepStrictEqual(next.observations, observationAfterPause(previous))
    )
      invalid();
    retryFingerprint = attempt.fingerprint;
    retryStart = null;
    attempt = null;
  } else if (pausedAfter) {
    if (
      (previous.pipelineState.workflowState === "CANCELED"
        ? fingerprint(after) !== fingerprint(before)
        : retryFingerprint === null ||
          fingerprint(after) !== retryFingerprint) ||
      !isDeepStrictEqual(before.pause, after.pause)
    )
      invalid();
  } else if (
    pausedBefore &&
    !startsReview &&
    next.pipelineState.workflowState !== "CANCELED"
  ) {
    if (
      after.pipelineState.workflowState !== "WAITING_FOR_USER" ||
      ![
        "input_changed",
        "clarifications_changed",
        "read_only_mutation",
        "workspace_changed",
        "project_configuration_changed",
      ].includes(after.pause?.reason)
    )
      invalid();
  }

  if (retryFingerprint !== null)
    assertRetryOutcome(
      previous,
      next,
      before,
      after,
      retryFingerprint,
      retryStart,
      fingerprint,
    );

  if (
    next.pipelineState.workflowState === "CANCELED" ||
    (after.pipelineState.workflowState !== "REVIEW" &&
      after.pause?.resumeState !== "REVIEW")
  )
    retryFingerprint = null;
  if (retryFingerprint === null || after.pause !== null) retryStart = null;

  return attempt === null && retryFingerprint === null
    ? null
    : { attempt, retryFingerprint, retryStart, childFingerprint };
}
