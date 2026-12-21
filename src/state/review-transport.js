import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";

export const REVIEW_RETRY_ACTIVITY = Object.freeze({
  actor: "reviewer",
  phase: "review",
  kind: "turn-started",
  message: "reviewer review retry started.",
});

const REVIEW_TRANSPORT_PAUSE = "review_transport_lost";
const REVIEW_TURN = Object.freeze({ role: "reviewer", phase: "review" });

function hashJson(value) {
  return createHash("sha256").update(JSON.stringify(value)).digest("hex");
}

function reviewFingerprint(run) {
  const { workflowState, ...state } = run.pipelineState;
  return hashJson({
    state,
    hashes: run.hashes,
    counters: run.counters,
    projectPath: run.projectPath,
    taskPath: run.taskPath,
    workspace: run.workspace,
    configuration: hashJson(run.projectConfigurationProtection ?? null),
    roles: run.roles,
    providerPolicies: run.providerPolicies,
    source: run.sessionLineage.source,
    sourceProfile: run.sessionLineage.sourceProfile,
  });
}

function childLineageFingerprint(run) {
  return hashJson(run.sessionLineage.children);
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

// The state store uses this proof for live appends and replay. The pipeline
// supplies checkpoint eligibility and validates any disposition of the reply.
export function createReviewTransportProof({
  observationCheckpoint,
  minimumStateVersion,
  eligible,
  effectiveCheckpoint,
  assertOutcome,
  singleNativeRetry = false,
  isRetryPreflightPause = () => false,
  allowsPauseInvalidation = (pause) =>
    [
      "input_changed",
      "clarifications_changed",
      "read_only_mutation",
      "workspace_changed",
      "project_configuration_changed",
    ].includes(pause?.reason),
  workflowError,
}) {
  function invalid() {
    throw workflowError(
      "The journal does not bind this Reviewer transport retry to its original review.",
      "ERR_REVIEW_TRANSPORT_BINDING",
    );
  }

  function assertRetryStart(run, proof, matchesStart) {
    if (
      proof?.retryFingerprint == null ||
      !matchesStart ||
      (singleNativeRetry && retryDisposition(run, proof) !== null) ||
      run.pipelineState.workflowState !== "REVIEW" ||
      run.pause !== null ||
      !isDeepStrictEqual(run.activeTurn, REVIEW_TURN) ||
      reviewFingerprint(run) !== proof.retryFingerprint ||
      childLineageFingerprint(run) !== proof.childFingerprint
    )
      invalid();
  }

  function reviewObservation(run, startRevision) {
    const attempts = run.observations?.attempts ?? [];
    const attempt = attempts.at(-1);
    return attempt?.id > startRevision &&
      (attempts.at(-2)?.id ?? 0) <= startRevision &&
      attempt.role === "reviewer" &&
      attempt.checkpoint === observationCheckpoint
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
      startRevision === null
        ? null
        : reviewObservation(previous, startRevision);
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

  function matchesRetirement(run, proof, binding) {
    const attempt = proof?.attempt;
    if (
      attempt?.retired == null ||
      !isDeepStrictEqual(attempt.retired, binding)
    )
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
      eligible(run) &&
      observation?.id === binding.observationId &&
      ["active", "failed"].includes(observation.status) &&
      observation.responseBinding == null &&
      observation.measurements?.resultBytes == null &&
      observation.measurements?.structuredResultBytes == null &&
      observation.ownershipDiagnostic == null &&
      reviewFingerprint(run) === attempt.fingerprint &&
      (proof.retryFingerprint === null ||
        proof.retryFingerprint === attempt.fingerprint) &&
      isDeepStrictEqual(
        run.modelCompletionReceipts,
        attempt.completionReceipts,
      ) &&
      childLineageFingerprint(run) === proof.childFingerprint
    );
  }

  function retryObservationStatus(run, proof) {
    return proof?.retryStart == null
      ? null
      : (reviewObservation(run, proof.retryStart.revision)?.status ?? null);
  }

  function retryDisposition(run, proof) {
    const observation = retryObservationStatus(run, proof);
    if (observation === "failed" || observation === "completed")
      return observation;
    return proof?.retryStart?.dispatched === true ? "dispatched" : null;
  }

  function completedRetry(run, proof) {
    return (
      retryObservationStatus(run, proof) === "completed" &&
      run.sessionLineage.children.length > proof.retryStart.childCount &&
      (!singleNativeRetry ||
        run.sessionLineage.children.length ===
          proof.retryStart.childCount + 1) &&
      childLineageFingerprint(run) === proof.childFingerprint
    );
  }

  // Replay and live append carry only the latest start, its custody and the
  // original retry binding. A replacement start cannot renew that binding.
  function assertTransition(previous, next, activity, proof, processBinding) {
    const before = effectiveCheckpoint(previous);
    const after = effectiveCheckpoint(next);
    const preflightBefore = isRetryPreflightPause(before);
    const preflightAfter = isRetryPreflightPause(after);
    const pausedBefore =
      preflightBefore || before.pause?.reason === REVIEW_TRANSPORT_PAUSE;
    const pausedAfter =
      preflightAfter || after.pause?.reason === REVIEW_TRANSPORT_PAUSE;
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

    if (childFingerprint !== null) {
      const advanced = advanceChildLineage(
        previous,
        next,
        activity,
        childFingerprint,
        retryStart?.revision ?? attempt?.startRevision ?? null,
      );
      if (
        singleNativeRetry &&
        retryStart !== null &&
        advanced !== childFingerprint
      )
        retryStart = { ...retryStart, dispatched: true };
      childFingerprint = advanced;
    }

    const consumesPause = isDeepStrictEqual(activity, REVIEW_RETRY_ACTIVITY);
    if (consumesPause && (!startsReview || !pausedBefore)) invalid();
    if (startsReview) {
      if (singleNativeRetry && retryDisposition(previous, proof) !== null)
        invalid();
      if (
        retryFingerprint !== null &&
        (reviewFingerprint(before) !== retryFingerprint ||
          reviewFingerprint(next) !== retryFingerprint)
      )
        invalid();
      if (
        pausedBefore &&
        (!consumesPause ||
          previous.pause !== before.pause ||
          retryFingerprint === null ||
          next.pause !== null ||
          !changesOnly(previous, next, [
            "activeTurn",
            "pause",
            "pipelineState",
          ]))
      )
        invalid();
      if (retryFingerprint !== null)
        retryStart = {
          revision: next.revision,
          childCount: next.sessionLineage.children.length,
        };
      // Catalog resume clears its reservation in the start event itself.
      attempt =
        previous.modelCatalogResume === null && eligible(next)
          ? {
              startRevision: next.revision,
              fingerprint: reviewFingerprint(next),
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
        previous.pipelineStateVersion < minimumStateVersion ||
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
            next.executionProcess?.processIdentity == null ||
            (singleNativeRetry && retryStart?.dispatched === true)
          : activity.kind !== "stopped" ||
            previous.executionProcess === null ||
            next.executionProcess !== null ||
            !isDeepStrictEqual(attempt.process, processBinding))
      )
        invalid();
      // Registration consumes the dispatch even if stop cleanup later clears
      // process custody and interrupts its observation.
      if (singleNativeRetry && retryStart !== null && registering)
        retryStart = { ...retryStart, dispatched: true };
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

    if (
      preflightAfter &&
      (!preflightBefore || !isDeepStrictEqual(before.pause, after.pause))
    ) {
      if (
        retryFingerprint === null ||
        (!pausedBefore &&
          (before.pipelineState.workflowState !== "REVIEW" ||
            before.pause !== null ||
            retryStart === null)) ||
        retryDisposition(previous, proof) !== null ||
        previous.activeTurn !== null ||
        next.pause !== after.pause ||
        reviewFingerprint(after) !== retryFingerprint ||
        !changesOnly(previous, next, ["pipelineState", "pause"])
      )
        invalid();
      retryStart = null;
      attempt = null;
    } else if (pausedAfter && !pausedBefore) {
      if (
        !matchesRetirement(
          previous,
          { attempt, retryFingerprint, childFingerprint },
          attempt?.retired,
        ) ||
        next.pause !== after.pause ||
        reviewFingerprint(after) !== attempt.fingerprint ||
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
          ? reviewFingerprint(after) !== reviewFingerprint(before)
          : retryFingerprint === null ||
            reviewFingerprint(after) !== retryFingerprint) ||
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
        !allowsPauseInvalidation(after.pause)
      )
        invalid();
    }

    if (
      retryFingerprint !== null &&
      assertOutcome(previous, next, {
        before,
        after,
        matchesBinding: (run) => reviewFingerprint(run) === retryFingerprint,
        completedRetry: completedRetry(previous, {
          retryStart,
          childFingerprint,
        }),
        changesOnly,
        invalid,
      }) === true
    )
      retryFingerprint = null;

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

  return Object.freeze({
    assertTransition,
    assertRetryStart,
    completedRetry,
    retryDisposition,
    matchesRetirement,
    hasRetry: (proof) => proof?.retryFingerprint != null,
    matchesTurn: (run) =>
      isDeepStrictEqual(run.activeTurn, REVIEW_TURN) && eligible(run),
  });
}
