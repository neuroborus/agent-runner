import { isDeepStrictEqual } from "node:util";

import { createOwnershipDiagnostic } from "../platform/index.js";
import { nextCatalogResume } from "./model-completion.js";
import { STOP_TIMINGS } from "./stop-contract.js";
import {
  interruptObservations,
  writableTurnLossAttempt,
} from "./observations.js";
import {
  resolveCommitBoundary,
  assertRunCanAdvance,
  hasExecutionCustody,
  hasSnapshotRaceBlocker,
  retainsCustodyWithRaceBlocker,
  stopIsPending,
} from "./stop-policy.js";
import {
  assertRunId,
  deepFreeze,
  normalizeCallerActivity,
  normalizeRunState,
  normalizePublicActivity,
  normalizeTransitionPatch,
  RUN_STATE_SCHEMA_VERSION,
  RunStoreError,
  runRuntimeCompatibility,
} from "./validation.js";

const KINDS = new Map([
  ["pause_requested", "run_pause"],
  ["cancel_requested", "run_cancel"],
]);
const TERMINAL_STATES = new Set(["DONE", "FAILED", "CANCELED"]);

function reject(message, code) {
  throw new RunStoreError(message, { code });
}

function receipt(runId, request) {
  return {
    runId,
    requestId: request.requestId,
    kind: request.kind,
    expectedRevision: request.expectedRevision,
    revision: request.acceptedRevision,
    ...(request.identityVersion === 2
      ? {
          timing: request.timing,
          effectiveTiming: request.effectiveTiming,
          targetBoundary: request.targetBoundary,
        }
      : {}),
  };
}

function retainsMigrationBlocker(current, blocker) {
  return (
    stopIsPending(current) &&
    [
      "workspace_changed",
      "project_configuration_changed",
      "validation_policy_blocked",
    ].includes(blocker?.reason) &&
    isDeepStrictEqual(
      blocker,
      current.pause?.operatorResume?.pause ?? current.pause,
    )
  );
}

// Only the safety disposition may differ from an otherwise exact migration.
// The journal separately verifies the stop's recorded request and custody.
export function matchesCheckpointSafetyMigration(previous, migrated, next) {
  const pending = stopIsPending(previous);
  const wrapper = next.pause?.operatorResume;
  const blocker = wrapper?.pause ?? next.pause;
  const retained = retainsMigrationBlocker(previous, blocker);
  if (
    previous.workspace?.kind !== "directory" ||
    previous.pipelineState.planKind !== "custom" ||
    hasExecutionCustody(previous) ||
    (!pending && previous.schemaVersion !== next.schemaVersion) ||
    (!retained &&
      (!hasSnapshotRaceBlocker(blocker) ||
        Object.keys(blocker).some(
          (field) =>
            ![
              "reason",
              "code",
              "snapshotRace",
              "workspaceDriftVerified",
            ].includes(field),
        )))
  )
    return false;

  const operatorResume = {
    workflowState: "WAITING_FOR_USER",
    pause: blocker,
    activeTurn:
      retained && wrapper?.activeTurn != null
        ? (previous.pause?.operatorResume?.activeTurn ?? previous.activeTurn)
        : null,
  };
  const canceled = pending && previous.stopRequest.kind === "cancel_requested";
  const settled = {
    ...migrated,
    pipelineState: {
      ...migrated.pipelineState,
      workflowState: canceled ? "CANCELED" : "WAITING_FOR_USER",
    },
    activeTurn: null,
    observations: interruptObservations(migrated.observations),
    pause: pending
      ? {
          reason: canceled ? "operator_canceled" : "operator_paused",
          resumeAction: null,
          operatorResume,
        }
      : previous.pause?.reason === "operator_paused"
        ? { ...previous.pause, operatorResume }
        : blocker,
    stopRequest: pending
      ? {
          ...migrated.stopRequest,
          reconciledRevision: migrated.revision,
          settlement:
            migrated.stopRequest.identityVersion === 2
              ? { kind: "quiescent", commit: null }
              : null,
        }
      : migrated.stopRequest,
  };
  return isDeepStrictEqual(next, {
    ...settled,
    modelCatalogResume: nextCatalogResume(previous, settled),
  });
}

export function createStopService({
  actions,
  getRunDirectory,
  loadSnapshot,
  journal,
  mutate,
  runLeases,
  timestamp,
  resolveStopBoundary,
  preparation,
  bindPipelineMigration,
  appendSettledCheckpoint,
}) {
  async function request(input) {
    if (
      input === null ||
      typeof input !== "object" ||
      Array.isArray(input) ||
      ![4, 5].includes(Object.keys(input).length) ||
      Object.keys(input).some(
        (field) =>
          ![
            "runId",
            "kind",
            "expectedRevision",
            "idempotencyKey",
            "timing",
          ].includes(field),
      ) ||
      !KINDS.has(input.kind) ||
      (Object.hasOwn(input, "timing") && !STOP_TIMINGS.has(input.timing)) ||
      !Number.isSafeInteger(input.expectedRevision) ||
      input.expectedRevision < 1
    ) {
      reject("Operator stop request is invalid.", "ERR_INVALID_STOP_REQUEST");
    }
    const {
      runId,
      kind,
      expectedRevision,
      idempotencyKey,
      timing = "immediate",
    } = input;
    assertRunId(runId);
    const directory = await getRunDirectory(runId);
    await loadSnapshot(directory, runId);
    const action = await actions.begin({
      key: idempotencyKey,
      tool: KINDS.get(kind),
      arguments: { runId, expectedRevision, timing },
      context: { runId },
    });
    try {
      if (action.record.status === "completed")
        return deepFreeze(structuredClone(action.record.result));
      const result = await mutate(directory, async () => {
        const snapshot = await loadSnapshot(directory, runId);
        const requestId = action.record.keyHash;
        // The journal proves acceptance even if receipt publication was interrupted,
        // a competing cancellation won, or the pipeline has since terminated.
        for await (const event of journal.replaySnapshot(directory, snapshot)) {
          if (
            event.state.stopRequest?.requestId === requestId &&
            event.state.stopRequest.acceptedRevision === event.revision
          )
            return receipt(runId, event.state.stopRequest);
        }
        const current = snapshot.state;
        if (
          TERMINAL_STATES.has(current.pipelineState.workflowState) ||
          (current.stopRequest?.kind === "cancel_requested" &&
            !stopIsPending(current))
        ) {
          reject(
            "Terminal runs do not accept new stop requests.",
            "ERR_RUN_TERMINAL",
          );
        }
        // A settled pause accepts only a fresh cancellation at its revision.
        if (
          current.pause?.reason === "operator_paused" &&
          kind === "pause_requested"
        ) {
          reject(
            "An operator pause is already effective; retry its original request.",
            "ERR_STOP_PENDING",
          );
        }
        const supersedes =
          stopIsPending(current) &&
          kind === "cancel_requested" &&
          current.stopRequest.kind === "pause_requested" &&
          [current.revision, current.stopRequest.expectedRevision].includes(
            expectedRevision,
          );
        if (current.revision !== expectedRevision && !supersedes) {
          reject("Operator stop revision is stale.", "ERR_STALE_RUN_REVISION");
        }
        if (stopIsPending(current) && !supersedes) {
          reject(
            "An operator stop is already pending; retry its original request.",
            "ERR_STOP_PENDING",
          );
        }
        const requestedBoundary =
          timing === "after-current-commit"
            ? resolveCommitBoundary(current, resolveStopBoundary)
            : null;
        const effectiveTiming =
          supersedes && current.stopRequest.effectiveTiming === "immediate"
            ? "immediate"
            : timing;
        const targetBoundary =
          effectiveTiming === "immediate"
            ? null
            : supersedes
              ? current.stopRequest.targetBoundary
              : requestedBoundary;
        const stopRequest = {
          requestId,
          kind,
          timing,
          effectiveTiming,
          targetBoundary,
          identityVersion: action.legacyIdentity ? 1 : 2,
          settlement: null,
          expectedRevision,
          acceptedRevision: current.revision + 1,
          requestedAt: timestamp(current.updatedAt),
          checkpoint: supersedes
            ? current.stopRequest.checkpoint
            : {
                revision: current.revision,
                workflowState: current.pipelineState.workflowState,
                activeTurn: current.activeTurn,
                resumeAction: null,
              },
          reconciledRevision: null,
        };
        // Keep supported execution predecessors paired until the execution
        // lease publishes their envelope and pipeline migration together.
        const retainExecutionPair =
          current.schemaVersion >= 23 &&
          current.pipelineId === "plan-execution" &&
          current.pipelineStateVersion < 50;
        const retainWritableLoss =
          current.activeTurn !== null &&
          (snapshot.pendingRetainedWritableLoss !== null ||
            writableTurnLossAttempt(current, snapshot.activeTurnStart) !==
              null);
        const migrating =
          current.schemaVersion !== RUN_STATE_SCHEMA_VERSION &&
          !retainExecutionPair &&
          !retainWritableLoss;
        const next = normalizeRunState(
          {
            ...current,
            ...(migrating
              ? {
                  schemaVersion: RUN_STATE_SCHEMA_VERSION,
                  runtimeCompatibility: runRuntimeCompatibility(current),
                }
              : {}),
            revision: stopRequest.acceptedRevision,
            updatedAt: stopRequest.requestedAt,
            stopRequest,
          },
          runId,
        );
        await preparation.revoke(directory, current, stopRequest);
        await journal.appendTransition(directory, next, snapshot, {
          actor: "runner",
          phase: migrating ? "runtime" : "stop",
          kind: migrating
            ? "migrated"
            : kind === "pause_requested"
              ? "pause-requested"
              : "cancel-requested",
          message:
            effectiveTiming === "after-current-commit"
              ? "Operator stop requested after the current commit."
              : kind === "pause_requested"
                ? "Operator pause requested; reconciliation is required."
                : "Operator cancellation requested; reconciliation is required.",
        });
        return receipt(runId, stopRequest);
      });
      await action.complete(result);
      return deepFreeze(result);
    } finally {
      await action.release();
    }
  }

  // Only the execution owner calls this after runner/Git reconciliation. The
  // state boundary neither signals a process nor performs a repository effect.
  async function complete(lease, { requestId, patch, outcomeMessage }) {
    const normalizedPatch = normalizeTransitionPatch(patch);
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      const current = snapshot.state;
      if (
        current.preparation != null ||
        current.executionProcess !== null ||
        current.executionResource !== null
      ) {
        throw new RunStoreError(
          "Owned execution must stop before reconciliation completes.",
          {
            code: "ERR_EXECUTION_PROCESS_ACTIVE",
            ownershipDiagnostic: createOwnershipDiagnostic("state-custody"),
          },
        );
      }
      if (
        current.stopRequest?.requestId === requestId &&
        !stopIsPending(current) &&
        Object.entries(normalizedPatch).every(([field, value]) =>
          isDeepStrictEqual(current[field], value),
        )
      ) {
        return deepFreeze(current);
      }
      if (
        !stopIsPending(current) ||
        current.stopRequest.requestId !== requestId
      ) {
        reject(
          "Stop reconciliation no longer matches the pending request.",
          "ERR_STOP_REQUEST_CHANGED",
        );
      }
      return persistCheckpoint(runDirectory, snapshot, normalizedPatch, {
        actor: "runner",
        phase: "stop",
        kind: "reconciled",
        message:
          outcomeMessage ??
          (current.stopRequest.kind === "cancel_requested"
            ? "Operator cancellation reconciled."
            : "Operator pause reconciled."),
      });
    });
  }

  // The caller supplies workflow meaning synchronously from the latest snapshot.
  // No provider or repository effects may run inside this serialized boundary.
  async function settleCheckpoint(
    lease,
    resolve,
    {
      validate = () => {},
      retainExecutionCustody = false,
      dispatch = null,
    } = {},
  ) {
    if (typeof resolve !== "function" || typeof validate !== "function") {
      reject("Checkpoint resolver is invalid.", "ERR_INVALID_RUN_TRANSITION");
    }
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      const current = snapshot.state;
      if (
        !retainExecutionCustody &&
        (current.preparation != null ||
          current.executionProcess !== null ||
          current.executionResource !== null)
      ) {
        throw new RunStoreError(
          "Owned execution must stop before checkpoint settlement.",
          {
            code: "ERR_EXECUTION_PROCESS_ACTIVE",
            ownershipDiagnostic: createOwnershipDiagnostic("state-custody"),
          },
        );
      }
      if (!retainExecutionCustody && !stopIsPending(current))
        assertRunCanAdvance(current, resolveStopBoundary);
      const { patch, activity, settlement, pipelineStateVersion } = resolve(
        deepFreeze(structuredClone(current)),
      );
      if (retainExecutionCustody && settlement !== undefined)
        reject(
          "Custody blocker cannot settle a stop.",
          "ERR_INVALID_RUN_TRANSITION",
        );
      return persistCheckpoint(
        runDirectory,
        snapshot,
        normalizeTransitionPatch(patch),
        activity,
        validate,
        settlement,
        pipelineStateVersion,
        retainExecutionCustody,
        dispatch,
      );
    });
  }

  async function persistCheckpoint(
    runDirectory,
    snapshot,
    patch,
    activity,
    validate = () => {},
    settlement = { kind: "quiescent", commit: null },
    pipelineStateVersion,
    retainExecutionCustody = false,
    dispatch = null,
  ) {
    const current = snapshot.state;
    const nextVersion =
      pipelineStateVersion === undefined
        ? current.pipelineStateVersion
        : pipelineStateVersion;
    // A compatible stop checkpoint can upgrade just the common envelope.
    const upgradesEnvelope =
      pipelineStateVersion !== undefined &&
      current.schemaVersion !== RUN_STATE_SCHEMA_VERSION;
    const migrating =
      upgradesEnvelope || nextVersion !== current.pipelineStateVersion;
    if (migrating) {
      const blocker = patch.pause?.operatorResume?.pause ?? patch.pause;
      if (
        !Number.isSafeInteger(nextVersion) ||
        nextVersion < current.pipelineStateVersion ||
        (upgradesEnvelope &&
          (!stopIsPending(current) || retainExecutionCustody)) ||
        current.workspace?.kind !== "directory" ||
        current.pipelineState.planKind !== "custom" ||
        (!hasSnapshotRaceBlocker(blocker) &&
          !retainsMigrationBlocker(current, blocker))
      ) {
        reject(
          "Workspace blocker migration is invalid.",
          "ERR_INVALID_RUN_MIGRATION",
        );
      }
      activity = { ...activity, phase: "runtime", kind: "migrated" };
    }
    const continuesDeferredBoundary =
      stopIsPending(current) &&
      settlement.kind === "commit" &&
      current.stopRequest.effectiveTiming === "after-current-commit" &&
      !["WAITING_FOR_USER", "CANCELED", "FAILED", "DONE"].includes(
        patch.pipelineState?.workflowState,
      ) &&
      isDeepStrictEqual(
        resolveCommitBoundary({ ...current, ...patch }, resolveStopBoundary),
        current.stopRequest.targetBoundary,
      );
    const pending =
      stopIsPending(current) &&
      !continuesDeferredBoundary &&
      !retainExecutionCustody;
    const canceled = current.stopRequest?.kind === "cancel_requested";
    if (
      pending &&
      (patch.pipelineState?.workflowState !==
        (canceled ? "CANCELED" : "WAITING_FOR_USER") ||
        patch.pause?.reason !==
          (canceled ? "operator_canceled" : "operator_paused"))
    ) {
      reject(
        "Stop reconciliation must record the requested outcome.",
        "ERR_INVALID_STOP_RECONCILIATION",
      );
    }
    const reconciled = {
      ...current,
      ...patch,
      activeTurn: null,
      pipelineStateVersion: nextVersion,
      ...(migrating && {
        pipelineState: bindPipelineMigration(
          current,
          patch.pipelineState,
          nextVersion,
          snapshot.pipelineProof,
        ),
      }),
    };
    const next = normalizeRunState(
      {
        ...reconciled,
        ...(migrating
          ? {
              schemaVersion: RUN_STATE_SCHEMA_VERSION,
              runtimeCompatibility: runRuntimeCompatibility(reconciled),
            }
          : {}),
        modelCatalogResume: nextCatalogResume(current, reconciled),
        observations: retainExecutionCustody
          ? current.observations
          : interruptObservations(current.observations),
        stopRequest: pending
          ? {
              ...current.stopRequest,
              reconciledRevision: current.revision + 1,
              settlement:
                current.stopRequest.identityVersion === 2 ? settlement : null,
            }
          : current.stopRequest,
        revision: current.revision + 1,
        updatedAt: timestamp(current.updatedAt),
      },
      current.runId,
    );
    if (retainExecutionCustody && !retainsCustodyWithRaceBlocker(current, next))
      reject("Custody blocker is invalid.", "ERR_INVALID_RUN_TRANSITION");
    validate(deepFreeze(next));
    await appendSettledCheckpoint(
      runDirectory,
      next,
      snapshot,
      normalizeCallerActivity(activity),
      dispatch,
    );
    return deepFreeze(next);
  }

  async function checkpoint(runId) {
    const directory = await getRunDirectory(runId);
    const snapshot = await loadSnapshot(directory, runId);
    const revision = snapshot.state.stopRequest?.checkpoint.revision;
    if (revision !== undefined) {
      for await (const event of journal.replaySnapshot(directory, snapshot)) {
        if (event.revision === revision) return deepFreeze(event.state);
      }
    }
    return null;
  }

  async function activity(lease, value) {
    const normalized = normalizePublicActivity(value);
    if (normalized?.actor !== "runner" || normalized.phase !== "stop") {
      reject(
        "Operator stop activity is invalid.",
        "ERR_INVALID_PUBLIC_ACTIVITY",
      );
    }
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      if (!stopIsPending(snapshot.state)) return snapshot.state;
      const next = normalizeRunState(
        {
          ...snapshot.state,
          revision: snapshot.state.revision + 1,
          updatedAt: timestamp(snapshot.state.updatedAt),
        },
        record.runId,
      );
      await journal.appendTransition(runDirectory, next, snapshot, normalized);
      return deepFreeze(next);
    });
  }

  return Object.freeze({
    request,
    complete,
    checkpoint,
    activity,
    settleCheckpoint,
  });
}
