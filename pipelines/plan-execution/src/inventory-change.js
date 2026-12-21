import { isDeepStrictEqual } from "node:util";

import { executionPolicy } from "./mode-policy.js";
import { replacementFindings } from "./replacement-execution.js";
import { validationEvidenceFingerprint } from "./validation-schedule.js";
import {
  INVENTORY_CHANGE_PROVIDER_FIELDS,
  INVENTORY_CHANGE_REQUESTED,
  PLAN_EXECUTION_STATE_VERSION,
  boundProviderEpisode,
  confirmationValidationChangeDiagnostics,
  inventoryChangeBindingDigest,
  inventoryChangeBlocker,
  inventoryChangeCheckpoints,
  inventoryChangeRequestApplies,
  isInventoryChangeBlocker,
  normalizeTerminalReviewResult,
  providerEpisodeDigest,
  sha256,
  workflowError,
} from "./workflow-contract.js";

// Work-report history bounds shared with ordinary report retention.
const MAX_WORK_REPORTS = 256;
const MAX_WORK_REPORT_BYTES = 2 * 1024 * 1024;

function terminalFindingHistory(state) {
  const report = state.workReports.findLast(
    ({ step, phase, findings }) =>
      step === state.currentStep &&
      phase === "CONFIRM" &&
      findings !== undefined,
  );
  return [
    ...replacementFindings(state),
    ...state.previousFindings,
    ...(report?.findings ?? []),
  ];
}

function serializedBytes(value) {
  return Buffer.byteLength(JSON.stringify(value));
}

// Retention follows only the predecessor history and the authenticated report
// length, including the array separator a new entry would add.
function reportRetention(reports, reportDigest, reportBytes) {
  if (reports.some((report) => sha256(JSON.stringify(report)) === reportDigest))
    return "duplicate";
  return reports.length < MAX_WORK_REPORTS &&
    serializedBytes(reports) + reportBytes + (reports.length > 0 ? 1 : 0) <=
      MAX_WORK_REPORT_BYTES
    ? "appended"
    : "receipt";
}

function certifiableCheckpoint(run) {
  const state = run.pipelineState;
  return (
    run.pipelineId === "plan-execution" &&
    run.pipelineStateVersion >= 52 &&
    run.pipelineStateVersion <= PLAN_EXECUTION_STATE_VERSION &&
    run.pause === null &&
    run.activeTurn?.role === "reviewer" &&
    run.activeTurn.phase === "confirm" &&
    state.workflowState === "CONFIRM" &&
    state.preflightComplete === true &&
    state.inventoryChangeCertificate === null &&
    state.finalizationResult?.status === "PASS" &&
    executionPolicy(state.settings).terminalConfirmer === "reviewer"
  );
}

// The terminal Reviewer attempt that produced the reply, by its own identity.
function reviewerAttempt(run, attemptId) {
  const attempt = run.observations?.attempts.find(({ id }) => id === attemptId);
  const { currentStep, pendingConfirmationCorrection } = run.pipelineState;
  const [normal, correction] = inventoryChangeCheckpoints(currentStep);
  const expected = pendingConfirmationCorrection === null ? normal : correction;
  return attempt?.role === "reviewer" && attempt.checkpoint === expected
    ? attempt
    : null;
}

function boundEpisodes(run, checkpoint) {
  return INVENTORY_CHANGE_PROVIDER_FIELDS.flatMap((field) =>
    boundProviderEpisode(run[field], checkpoint)
      ? [{ field, digest: providerEpisodeDigest(run[field]) }]
      : [],
  );
}

// Derive the request from the actual reply. Ordinary and invalid replies,
// including stale identities, have no certificate and keep their routes.
// Leased callers bind the recorded attempt; a workflow-memory prediction
// names a candidate terminal checkpoint, which the digest must then confirm.
export function inventoryChangeCertificateFor(
  run,
  structured,
  { turnStartRevision, attemptId, contextKey = null, predictedCheckpoint },
) {
  if (!certifiableCheckpoint(run)) return null;
  const attempt =
    predictedCheckpoint === undefined
      ? reviewerAttempt(run, attemptId)
      : inventoryChangeCheckpoints(run.pipelineState.currentStep).includes(
            predictedCheckpoint,
          )
        ? { checkpoint: predictedCheckpoint }
        : null;
  if (attempt === null || !(attemptId > turnStartRevision)) return null;
  const state = run.pipelineState;
  let result;
  try {
    result = normalizeTerminalReviewResult(
      structured,
      terminalFindingHistory(state),
    );
  } catch {
    return null;
  }
  const request = result.inventoryChangeRequest?.[0];
  if (
    request === undefined ||
    confirmationValidationChangeDiagnostics(
      result,
      state.finalizationResult.validationChanged,
    ).length !== 0 ||
    !inventoryChangeRequestApplies(state, request)
  )
    return null;
  const report = {
    step: state.currentStep,
    phase: "CONFIRM",
    findings: result.findings,
    validationEvidence: result.validationEvidence,
  };
  const serializedReport = JSON.stringify(report);
  const reportDigest = sha256(serializedReport);
  const reportBytes = Buffer.byteLength(serializedReport);
  const marker = state.authenticationSourceForkRecovery;
  return Object.freeze({
    turnStartRevision,
    attemptId,
    checkpoint: attempt.checkpoint,
    step: state.currentStep,
    request,
    findingDigest: sha256(
      JSON.stringify(
        result.findings.find(({ id }) => id === request.findingId),
      ),
    ),
    reportDigest,
    reportBytes,
    fingerprint: state.finalizedFingerprint,
    validationTupleFingerprint: validationEvidenceFingerprint(
      state.finalizationResult,
    ),
    reportRetention: reportRetention(
      state.workReports,
      reportDigest,
      reportBytes,
    ),
    providerEpisodes: boundEpisodes(run, attempt.checkpoint),
    // Only this turn's own authentication source-fork marker retires.
    sourceForkContextKey:
      contextKey !== null &&
      marker?.role === "reviewer" &&
      marker.contextKey === contextKey
        ? contextKey
        : null,
    report,
  });
}

// Descriptor hook: the private completion binding recorded with the attempt.
export function inventoryChangeResponseBinding(run, structured, identity) {
  const certificate = inventoryChangeCertificateFor(run, structured, identity);
  return certificate === null
    ? null
    : Object.freeze({
        turnStartRevision: identity.turnStartRevision,
        attemptId: identity.attemptId,
        digest: inventoryChangeBindingDigest(certificate),
      });
}

// The pipeline-state patch for certification: the certificate plus the
// whole report when it fits, never a truncated or replaced history.
export function certifiedPipelineState(state, certificate) {
  const { report, ...durable } = certificate;
  return {
    ...state,
    inventoryChangeCertificate: durable,
    workReports:
      durable.reportRetention === "appended"
        ? [...state.workReports, report]
        : state.workReports,
  };
}

// Bound root recovery fields that still await their response-only reset.
export function certifiedProviderEpisodes(run) {
  const certificate = run.pipelineState?.inventoryChangeCertificate;
  if (certificate == null) return [];
  return certificate.providerEpisodes.flatMap(({ field, digest }) =>
    boundProviderEpisode(run[field], certificate.checkpoint) &&
    providerEpisodeDigest(run[field]) === digest
      ? [field]
      : [],
  );
}

// State-only settlement of a durable certificate. It needs no provider,
// validation, repository or finalization work.
export function certifiedSettlement(run) {
  const state = run.pipelineState;
  const certificate = state?.inventoryChangeCertificate;
  if (certificate == null || certifiedProviderEpisodes(run).length !== 0)
    return null;
  const marker = state.authenticationSourceForkRecovery;
  return Object.freeze({
    pipelineState: {
      ...state,
      workflowState: "WAITING_FOR_USER",
      inventoryChangeCertificate: null,
      pendingConfirmationCorrection: null,
      authenticationSourceForkRecovery:
        certificate.sourceForkContextKey !== null &&
        marker?.role === "reviewer" &&
        marker.contextKey === certificate.sourceForkContextKey
          ? null
          : marker,
    },
    pause: inventoryChangeBlocker(certificate),
    activity: Object.freeze({
      actor: "runner",
      phase: "confirmation",
      kind: "paused",
      message: `Plan execution paused: ${INVENTORY_CHANGE_REQUESTED}.`,
    }),
  });
}

function retainedBlocker(run) {
  if (run == null) return null;
  if (isInventoryChangeBlocker(run.pause)) return run.pause;
  return ["operator_paused", "operator_canceled"].includes(run.pause?.reason) &&
    isInventoryChangeBlocker(run.pause.operatorResume?.pause)
    ? run.pause.operatorResume.pause
    : null;
}

function invalid(message) {
  throw workflowError(message);
}

// Root fields every certificate transition preserves apart from the listed
// ones and journal bookkeeping.
function changesOnly(previous, next, fields) {
  const keys = new Set([...Object.keys(previous), ...Object.keys(next)]);
  return [...keys].every(
    (key) =>
      ["revision", "updatedAt", ...fields].includes(key) ||
      (Object.hasOwn(previous, key) === Object.hasOwn(next, key) &&
        isDeepStrictEqual(previous[key], next[key])),
  );
}

// Stop settlement and the operator wrapper own these bookkeeping fields.
const SETTLEMENT_FIELDS = Object.freeze([
  "pipelineState",
  "pause",
  "activeTurn",
  "stopRequest",
]);

// A completed-response binding belongs only to the terminal Reviewer's
// current turn, at its normal or correction checkpoint.
function assertResponseBinding(previous, next, activeTurnStart) {
  const attempt = next.observations?.attempts.at(-1);
  if (attempt?.responseBinding === undefined) return;
  const prior = previous.observations?.attempts.find(
    ({ id }) => id === attempt.id,
  );
  if (prior?.responseBinding !== undefined) return;
  if (
    !certifiableCheckpoint(previous) ||
    reviewerAttempt(previous, attempt.id) === null ||
    activeTurnStart == null ||
    previous.pipelineState.repositoryBaseline.worktreeFingerprint !==
      activeTurnStart.worktreeFingerprint ||
    attempt.responseBinding.turnStartRevision !==
      activeTurnStart.previousRevision + 1
  )
    invalid("A response binding requires the active terminal Reviewer.");
}

function assertCertification(previous, next, activeTurnStart) {
  const certificate = next.pipelineState.inventoryChangeCertificate;
  const attempt = previous.observations?.attempts.at(-1);
  const state = previous.pipelineState;
  const marker = state.authenticationSourceForkRecovery;
  const child = previous.sessionLineage.children.findLast(
    ({ role }) => role === "reviewer",
  );
  const sourceForkContextKey =
    marker?.role === "reviewer" && marker.contextKey === child?.contextKey
      ? marker.contextKey
      : null;
  if (
    !certifiableCheckpoint(previous) ||
    activeTurnStart == null ||
    state.repositoryBaseline.worktreeFingerprint !==
      activeTurnStart.worktreeFingerprint ||
    certificate.turnStartRevision !== activeTurnStart.previousRevision + 1 ||
    attempt?.status !== "completed" ||
    attempt.id !== certificate.attemptId ||
    attempt.id <= certificate.turnStartRevision ||
    reviewerAttempt(previous, attempt.id)?.checkpoint !==
      certificate.checkpoint ||
    attempt.responseBinding?.turnStartRevision !==
      certificate.turnStartRevision ||
    attempt.responseBinding.digest !==
      inventoryChangeBindingDigest(certificate) ||
    !changesOnly(previous, next, ["pipelineState"]) ||
    !isDeepStrictEqual(
      { ...next.pipelineState, workReports: state.workReports },
      { ...state, inventoryChangeCertificate: certificate },
    ) ||
    !isDeepStrictEqual(
      certificate.providerEpisodes,
      boundEpisodes(previous, certificate.checkpoint),
    ) ||
    certificate.sourceForkContextKey !== sourceForkContextKey ||
    certificate.reportRetention !==
      reportRetention(
        state.workReports,
        certificate.reportDigest,
        certificate.reportBytes,
      )
  )
    invalid("Inventory change certification is inconsistent.");
  const appended = next.pipelineState.workReports;
  if (certificate.reportRetention !== "appended") {
    if (!isDeepStrictEqual(appended, state.workReports))
      invalid("Inventory change certification changed retained reports.");
    return;
  }
  const report = appended.at(-1);
  const serialized = JSON.stringify(report);
  if (
    appended.length !== state.workReports.length + 1 ||
    !isDeepStrictEqual(appended.slice(0, -1), state.workReports) ||
    sha256(serialized) !== certificate.reportDigest ||
    Buffer.byteLength(serialized) !== certificate.reportBytes ||
    report.step !== certificate.step ||
    report.phase !== "CONFIRM" ||
    sha256(
      JSON.stringify(
        report.findings?.find(({ id }) => id === certificate.request.findingId),
      ),
    ) !== certificate.findingDigest
  )
    invalid("Inventory change certification report is inconsistent.");
}

function assertCertifiedProgress(previous, next, activity) {
  if (next.pipelineState.inventoryChangeCertificate !== null) {
    // Admission changes only the journal position. Stop admission changes
    // only its request, which the common journal binds to this predecessor.
    if (activity?.actor === "runner") {
      if (
        activity.phase === "recovery" &&
        activity.kind === "dispatch-started" &&
        changesOnly(previous, next, [])
      )
        return;
      if (
        activity.phase === "stop" &&
        ["pause-requested", "cancel-requested"].includes(activity.kind) &&
        changesOnly(previous, next, ["stopRequest"])
      )
        return;
      if (
        activity.phase === "stop" &&
        activity.kind === "stopping" &&
        previous.stopRequest?.reconciledRevision === null &&
        changesOnly(previous, next, [])
      )
        return;
    }
    // One response-only reset of a still-bound episode; nothing else moves.
    const reset = certifiedProviderEpisodes(previous).filter(
      (field) => next[field] === null,
    );
    if (reset.length !== 1 || !changesOnly(previous, next, reset))
      invalid("Certified recovery may clear only one bound provider episode.");
    return;
  }
  const expected = certifiedSettlement(previous);
  const canceled = next.pause?.reason === "operator_canceled";
  if (
    expected === null ||
    !changesOnly(previous, next, SETTLEMENT_FIELDS) ||
    next.activeTurn !== null ||
    !isDeepStrictEqual(next.pipelineState, {
      ...expected.pipelineState,
      workflowState: canceled ? "CANCELED" : "WAITING_FOR_USER",
    }) ||
    !matchesBlockerSettlement(previous, next, expected.pause)
  )
    invalid("Certified inventory change settlement is inconsistent.");
}

function matchesBlockerSettlement(previous, next, blocker) {
  const stop = previous.stopRequest;
  if (stop?.reconciledRevision !== null)
    return (
      isDeepStrictEqual(next.pause, blocker) &&
      isDeepStrictEqual(next.stopRequest, stop)
    );
  const canceled = stop.kind === "cancel_requested";
  return (
    isDeepStrictEqual(next.stopRequest, {
      ...stop,
      reconciledRevision: next.revision,
      settlement:
        stop.identityVersion === 2 ? { kind: "quiescent", commit: null } : null,
    }) &&
    isDeepStrictEqual(next.pause, {
      reason: canceled ? "operator_canceled" : "operator_paused",
      resumeAction: null,
      operatorResume: {
        workflowState: "WAITING_FOR_USER",
        activeTurn: null,
        pause: blocker,
      },
    })
  );
}

function assertRetainedBlocker(previous, next, blocker) {
  const stateBefore = previous.pipelineState;
  const stateAfter = next.pipelineState;
  const samePause = isDeepStrictEqual(previous.pause, next.pause);
  const restore =
    previous.pause.reason === "operator_paused" &&
    isDeepStrictEqual(next.pause, blocker) &&
    previous.stopRequest?.reconciledRevision !== null &&
    isDeepStrictEqual(previous.stopRequest, next.stopRequest);
  const expectedWorkflow =
    next.pause?.reason === "operator_canceled"
      ? "CANCELED"
      : "WAITING_FOR_USER";
  if (
    !isDeepStrictEqual(retainedBlocker(next), blocker) ||
    !changesOnly(previous, next, SETTLEMENT_FIELDS) ||
    next.activeTurn !== null ||
    !isDeepStrictEqual(
      { ...stateAfter, workflowState: stateBefore.workflowState },
      stateBefore,
    ) ||
    (samePause
      ? stateAfter.workflowState !== stateBefore.workflowState ||
        next.stopRequest?.reconciledRevision === next.revision
      : (!restore && !matchesBlockerSettlement(previous, next, blocker)) ||
        stateAfter.workflowState !== expectedWorkflow)
  )
    invalid("A published inventory change request was altered.");
}

function hasInventoryChange(run) {
  return (
    run.pipelineState?.inventoryChangeCertificate != null ||
    retainedBlocker(run) !== null
  );
}

// Neither a certificate nor its blocker can exist without the journal-
// certified journal history that produced them.
export function assertInitialInventoryChange(run) {
  if (run.pipelineId === "plan-execution" && hasInventoryChange(run))
    invalid("A new run cannot hold an inventory change request.");
}

// Journal append and replay rule for every event touching a binding, a
// certificate or a published request; other transitions keep their rules.
export function assertInventoryChangeTransition(
  previous,
  next,
  activeTurnStart,
  activity,
) {
  if (previous?.pipelineId !== "plan-execution") return;
  if (
    previous.pipelineStateVersion === 52 &&
    next.pipelineStateVersion === 53
  ) {
    if (
      activity?.actor !== "runner" ||
      activity.phase !== "runtime" ||
      activity.kind !== "migrated" ||
      previous.schemaVersion !== 35 ||
      next.schemaVersion !== 35 ||
      !isDeepStrictEqual(previous.runtimeCompatibility, {
        runnerVersion: 4,
        runStateVersion: 35,
      }) ||
      !isDeepStrictEqual(next.runtimeCompatibility, {
        runnerVersion: 6,
        runStateVersion: 35,
      }) ||
      !changesOnly(previous, next, [
        "pipelineStateVersion",
        "runtimeCompatibility",
      ])
    )
      invalid("Reviewer control refusal migration changed the checkpoint.");
    return;
  }
  if (
    previous.pipelineStateVersion < 52 ||
    previous.pipelineStateVersion > PLAN_EXECUTION_STATE_VERSION ||
    next.pipelineStateVersion !== previous.pipelineStateVersion
  ) {
    // Predecessor states and their migrations introduce neither.
    if (hasInventoryChange(next))
      invalid("Inventory change requests require plan-execution state 52.");
    return;
  }
  assertResponseBinding(previous, next, activeTurnStart);
  const before = previous.pipelineState.inventoryChangeCertificate;
  const after = next.pipelineState.inventoryChangeCertificate;
  if (before === null && after !== null) {
    assertCertification(previous, next, activeTurnStart);
    return;
  }
  if (before !== null) {
    assertCertifiedProgress(previous, next, activity);
    return;
  }
  const blocker = retainedBlocker(previous);
  if (blocker !== null) {
    assertRetainedBlocker(previous, next, blocker);
    return;
  }
  if (retainedBlocker(next) !== null)
    invalid("An inventory change request requires its certificate.");
}
