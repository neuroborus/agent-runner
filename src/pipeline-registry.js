import { createHash } from "node:crypto";

import { auditPipeline } from "@agent-runner/audit";
import { initPipeline } from "@agent-runner/init";
import { planAuthoringPipeline } from "@agent-runner/plan-authoring";
import { planExecutionPipeline } from "@agent-runner/plan-execution";
import { polishingPipeline } from "@agent-runner/polishing";

import { PROVIDER_REGISTRY } from "./agents/index.js";
import { normalizeReadOnlySnapshotChanges } from "./git/index.js";
import {
  createRunStore as createStateRunStore,
  createReviewTransportProof,
  MODEL_CATALOG_RETRY_CODE,
  matchesRunMigration,
  normalizeRunMigration,
  REVIEW_RETRY_ACTIVITY,
  RUNTIME_COMPATIBILITY,
} from "./state/index.js";
import {
  projectCapabilityBlockerEvidence,
  trustedValidationFailureEvidence,
} from "./trusted-validation/index.js";
import { projectSnapshotPause } from "./workspace/index.js";

const PIPELINES = new Map();
// Root-owned capabilities injected into descriptor projections, so pipelines
// never import root modules to publish canonical diagnostics.
const matchesReviewTransportDiagnostic =
  PROVIDER_REGISTRY.isReviewTransportLoss;

const PROJECTION_CAPABILITIES = Object.freeze({
  matchesReviewTransportDiagnostic,
  readOnlySnapshotChanges: normalizeReadOnlySnapshotChanges,
  capabilityBlockerEvidence: projectCapabilityBlockerEvidence,
  trustedValidationFailureEvidence,
});

function composePipeline(pipeline) {
  const reviewTransport =
    pipeline.reviewTransportPolicy === undefined
      ? undefined
      : createReviewTransportProof(pipeline.reviewTransportPolicy);
  const transportProof =
    pipeline.selectReviewTransportProof ?? ((proof) => proof);
  return Object.freeze({
    ...pipeline,
    ...(reviewTransport === undefined
      ? {}
      : {
          validateResumeAction: (run, action) =>
            pipeline.validateResumeAction(
              run,
              action,
              matchesReviewTransportDiagnostic,
            ),
          validateCheckpoint: (run) =>
            pipeline.validateCheckpoint(run, matchesReviewTransportDiagnostic),
          assertProposedTransition: (...args) =>
            pipeline.assertProposedTransition(...args, reviewTransport),
          reviewRetryActivity: REVIEW_RETRY_ACTIVITY,
          reviewTransportCheckpoint: reviewTransport.matchesTurn,
          assertReviewTransportRetryStart: (run, proof, matchesStart) =>
            reviewTransport.assertRetryStart(
              run,
              transportProof(proof),
              matchesStart,
            ),
          matchesReviewTransportRetirement: (run, proof, binding) =>
            reviewTransport.matchesRetirement(
              run,
              transportProof(proof),
              binding,
            ),
          hasReviewTransportRetry: (proof) =>
            reviewTransport.hasRetry(transportProof(proof)),
          completedReviewTransportRetry: (run, proof) =>
            reviewTransport.completedRetry(run, transportProof(proof)),
          reviewRetryDisposition: (run, proof) =>
            reviewTransport.retryDisposition(run, transportProof(proof)),
        }),
    projections: Object.freeze({
      ...pipeline.projections,
      pause(run) {
        const projected = pipeline.projections.pause(
          run,
          PROJECTION_CAPABILITIES,
        );
        return run.workspace?.kind === "directory" &&
          run.pipelineState.planKind === "custom"
          ? projectSnapshotPause(run.pause, projected)
          : projected;
      },
    }),
  });
}

for (const pipeline of [
  planAuthoringPipeline,
  planExecutionPipeline,
  polishingPipeline,
  auditPipeline,
  initPipeline,
]) {
  if (PIPELINES.has(pipeline.id)) {
    throw new Error(`Duplicate pipeline id: ${pipeline.id}`);
  }

  PIPELINES.set(pipeline.id, composePipeline(pipeline));
}

export function getPipeline(pipelineId) {
  return PIPELINES.get(pipelineId);
}

export function listPipelines() {
  return Object.freeze([...PIPELINES.values()]);
}

export function resolveStopBoundary(run) {
  return getPipeline(run.pipelineId)?.resolveStopBoundary?.(run) ?? null;
}

function matchesCatalogReservation(previous, next, binding) {
  const pipeline = getPipeline(previous.pipelineId);
  return pipeline === undefined
    ? false
    : pipeline.matchesCatalogReservation?.(previous, next, binding);
}

function assertCatalogTransition(
  previous,
  next,
  activity,
  activeTurnStart,
  commitRejection,
  readOnlyAttempt,
  writableAttempt,
  proof,
) {
  const pipeline = getPipeline(previous.pipelineId);
  // Descriptors own exact pause mappings and their retained reservations.
  // Only a pipeline that validates COMMIT catalog proof can accept one.
  if (pipeline?.assertCatalogTransition === undefined) {
    if (commitRejection !== undefined)
      throw new Error("Catalog COMMIT proof has no owning checkpoint.");
    return;
  }
  return pipeline.assertCatalogTransition(
    previous,
    next,
    activity,
    MODEL_CATALOG_RETRY_CODE,
    activeTurnStart,
    commitRejection,
    readOnlyAttempt,
    writableAttempt,
    normalizeRunMigration,
    proof,
  );
}

function matchesAvailabilityRetirement(previous, next, activeTurnStart) {
  return getPipeline(previous.pipelineId)?.matchesAvailabilityRetirement?.(
    previous,
    next,
    activeTurnStart,
  );
}

function readRestatementStart(run) {
  return getPipeline(run.pipelineId)?.readRestatementStart?.(run.pipelineState);
}

function retainedScratchRestatement(previous, next, activity, binding) {
  return getPipeline(previous.pipelineId)?.retainedScratchRestatement?.(
    previous,
    next,
    activity,
    binding,
  );
}

// Replays descriptor migrations to the event's version, which may precede the
// current descriptor validator's state shape.
export function migratePipelineState(run, version, proof) {
  const migrations = getPipeline(run.pipelineId)?.migrations;
  let current = run;
  while (current.pipelineStateVersion < version) {
    const migrate = migrations?.[current.pipelineStateVersion];
    if (typeof migrate !== "function")
      throw new Error("Pipeline state migration is unavailable.");
    current = {
      ...current,
      pipelineState: migrate(current),
      pipelineStateVersion: current.pipelineStateVersion + 1,
    };
  }
  return bindPipelineMigration(run, current.pipelineState, version, proof);
}

function bindPipelineMigration(previous, state, version, proof) {
  return (
    getPipeline(previous.pipelineId)?.bindMigrationState?.(
      previous,
      state,
      version,
      proof,
    ) ?? state
  );
}

// Descriptor checks of a proposed write that report their own live error.
function assertProposedTransition(
  previous,
  next,
  activity,
  proof,
  completedReportRetired,
  activeTurnStart,
  processBinding,
) {
  const pipeline = getPipeline(previous.pipelineId);
  if (
    processBinding !== undefined &&
    (pipeline?.reviewTransportCheckpoint === undefined ||
      PROVIDER_REGISTRY.get(previous.roles.reviewer?.backend)?.failures
        .reviewTransportLosses === undefined)
  )
    throw new Error("The execution process binding has no owning checkpoint.");
  return pipeline?.assertProposedTransition?.(
    previous,
    next,
    activity,
    proof,
    completedReportRetired,
    matchesRunMigration,
    activeTurnStart,
    processBinding,
  );
}

function assertInitialRun(run) {
  getPipeline(run.pipelineId)?.assertInitialRun?.(run);
}

function validatePipelineCheckpoint(run) {
  getPipeline(run.pipelineId)?.validateCheckpoint?.(run);
}

function allowsVolatileAbsence(run) {
  const pipeline = getPipeline(run.pipelineId);
  try {
    pipeline?.validateCheckpoint?.(run);
    return pipeline?.quiescentCheckpoint?.(run) === true;
  } catch {
    return false;
  }
}

function mayRetireConfigurationGuard(run) {
  return (
    getPipeline(run.pipelineId)?.mayRetireConfigurationGuard?.(run) === true
  );
}

// Only an opted-in pipeline can bind a native loss, and only at the exact
// writable checkpoint that it derives from the persisted turn-start state.
function allowsWritableTurnLoss(run, turn, checkpoint) {
  const pipeline = getPipeline(run.pipelineId);
  return (
    pipeline?.writableTurnLoss === true &&
    pipeline.writableLossCheckpoint?.(run, turn) === checkpoint
  );
}

// Provider recovery fields still bound by a durable pipeline certificate.
function certifiedProviderEpisodes(run) {
  return getPipeline(run.pipelineId)?.certifiedProviderEpisodes?.(run) ?? [];
}

function hasPendingCertificate(run) {
  return getPipeline(run.pipelineId)?.hasPendingCertificate?.(run) === true;
}

function hasCertifiedBlocker(run) {
  const pipeline = getPipeline(run.pipelineId);
  return (
    pipeline?.certifiedSettlement !== undefined &&
    pipeline.retainsWorkspaceBlocker?.(
      run.pause?.operatorResume?.pause ?? run.pause,
    ) === true
  );
}

export function createRunStore(options) {
  return createStateRunStore({
    ...options,
    matchesCatalogReservation,
    assertCatalogTransition,
    matchesAvailabilityRetirement,
    readRestatementStart,
    retainedScratchRestatement,
    migratePipelineState,
    bindPipelineMigration,
    assertInitialRun,
    assertProposedTransition,
    mayRetireConfigurationGuard,
    validatePipelineCheckpoint,
    allowsWritableTurnLoss,
    allowsVolatileAbsence,
    certifiedProviderEpisodes,
    hasPendingCertificate,
    hasCertifiedBlocker,
  });
}

export function createDetachedRuntimeCompatibilityToken({
  pipelines = listPipelines(),
  runtimeCompatibility = RUNTIME_COMPATIBILITY,
} = {}) {
  const pipelineVersions = pipelines
    .map(({ id, stateVersion }) => [id, stateVersion])
    .sort(([leftId], [rightId]) =>
      leftId < rightId ? -1 : leftId > rightId ? 1 : 0,
    );
  const canonicalCompatibility = JSON.stringify({
    detachedProtocol: 2,
    runEnvelope: [
      runtimeCompatibility.runnerVersion,
      runtimeCompatibility.runStateVersion,
    ],
    pipelines: pipelineVersions,
  });
  return createHash("sha256").update(canonicalCompatibility).digest("hex");
}

export const DETACHED_RUNTIME_COMPATIBILITY_TOKEN =
  createDetachedRuntimeCompatibilityToken();
