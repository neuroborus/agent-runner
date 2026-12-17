import { isDeepStrictEqual } from "node:util";

import { createOwnershipDiagnostic } from "../platform/index.js";
import {
  normalizeSnapshotRace,
  SNAPSHOT_RACE_CODE,
} from "../workspace/index.js";
import { validStopBoundary } from "./stop-contract.js";
import { deepFreeze, RunStoreError } from "./validation.js";

export function stopIsPending(state) {
  return (
    state.stopRequest != null && state.stopRequest.reconciledRevision === null
  );
}

export function isTerminalForOperatorStop(state) {
  return (
    ["DONE", "FAILED", "CANCELED"].includes(
      state.pipelineState.workflowState,
    ) ||
    (state.stopRequest?.kind === "cancel_requested" && !stopIsPending(state))
  );
}

export function resolveCommitBoundary(state, resolver) {
  const boundary =
    typeof resolver === "function"
      ? resolver(deepFreeze(structuredClone(state)))
      : null;
  if (!validStopBoundary(boundary)) {
    throw new RunStoreError(
      "Commit-boundary stops are unsupported at this checkpoint.",
      {
        code: "ERR_STOP_BOUNDARY_UNSUPPORTED",
      },
    );
  }
  return structuredClone(boundary);
}

export function stopBlocksExecution(state, resolver) {
  if (!stopIsPending(state)) return false;
  if (state.stopRequest.effectiveTiming !== "after-current-commit") return true;
  return !isDeepStrictEqual(
    resolveCommitBoundary(state, resolver),
    state.stopRequest.targetBoundary,
  );
}

export function assertStopProgress(previous, next, resolver) {
  if (
    stopIsPending(previous) &&
    previous.stopRequest.effectiveTiming === "after-current-commit" &&
    !isDeepStrictEqual(
      resolveCommitBoundary(next, resolver),
      previous.stopRequest.targetBoundary,
    )
  ) {
    throw new RunStoreError(
      "Commit-boundary progress requires atomic settlement.",
      {
        code: "ERR_STOP_BOUNDARY_SETTLEMENT_REQUIRED",
      },
    );
  }
}

export function hasExecutionCustody(state) {
  return (
    state.preparation != null ||
    state.executionProcess != null ||
    state.executionResource != null
  );
}

export function runRetainsOwnership(state) {
  // Pending workspace admission owns no process or effects. Active capture
  // holds the canonical workspace lease; quiescent admission survives release.
  return stopIsPending(state) || hasExecutionCustody(state);
}

export function hasSnapshotRaceBlocker(pause) {
  return (
    normalizeSnapshotRace(pause?.snapshotRace) !== null &&
    ((pause.reason === "workspace_changed" &&
      pause.code === SNAPSHOT_RACE_CODE) ||
      (pause.reason === "project_configuration_changed" &&
        pause.code === "ERR_PROJECT_CONFIGURATION_CHANGED"))
  );
}

export function retainsCustodyWithRaceBlocker(previous, next) {
  return (
    previous.workspace?.kind === "directory" &&
    previous.pipelineState.planKind === "custom" &&
    previous.workspacePreparation == null &&
    !["DONE", "FAILED", "CANCELED"].includes(
      previous.pipelineState.workflowState,
    ) &&
    hasExecutionCustody(previous) &&
    (!stopIsPending(previous) ||
      previous.stopRequest.effectiveTiming === "immediate") &&
    hasSnapshotRaceBlocker(next.pause) &&
    isDeepStrictEqual(next, {
      ...previous,
      pipelineState: {
        ...previous.pipelineState,
        workflowState: "WAITING_FOR_USER",
      },
      activeTurn: null,
      modelCatalogResume: null,
      pause: next.pause,
      revision: next.revision,
      updatedAt: next.updatedAt,
    })
  );
}

export function assertRunCanAdvance(
  state,
  resolver,
  { childRole, allowWorkspacePreparation = false } = {},
) {
  if (stopBlocksExecution(state, resolver)) {
    throw new RunStoreError(
      "Operator stop must be reconciled before further work.",
      { code: "ERR_STOP_RECONCILIATION_REQUIRED" },
    );
  }
  // A live owned process may durably acknowledge only its own turn's child.
  const acknowledgesLiveChild =
    childRole !== undefined &&
    state.preparation == null &&
    state.activeTurn?.role === childRole;
  if (
    state.preparation != null ||
    (state.executionProcess != null && !acknowledgesLiveChild)
  ) {
    throw new RunStoreError(
      "Owned execution must stop before advancing its checkpoint.",
      {
        ownershipDiagnostic: createOwnershipDiagnostic("state-process-active"),
        code: "ERR_EXECUTION_PROCESS_ACTIVE",
      },
    );
  }
  if (state.workspacePreparation != null && !allowWorkspacePreparation) {
    throw new RunStoreError(
      "Workspace capture must finish before workflow or provider work.",
      {
        code: "ERR_WORKSPACE_PREPARATION_PENDING",
      },
    );
  }
  if (
    state.pipelineState.workflowState === "CANCELED" ||
    (state.stopRequest?.kind === "cancel_requested" && !stopIsPending(state))
  ) {
    throw new RunStoreError("A canceled run cannot advance.", {
      code: "ERR_RUN_CANCELED",
    });
  }
}

export function assertRunCanReleaseOwnership(state) {
  if (!runRetainsOwnership(state)) return;
  if (stopIsPending(state)) {
    throw new RunStoreError(
      "Stop reconciliation must finish before releasing ownership.",
      { code: "ERR_STOP_RECONCILIATION_REQUIRED" },
    );
  }
  throw new RunStoreError(
    "Owned execution must stop before releasing ownership.",
    {
      ownershipDiagnostic: createOwnershipDiagnostic("state-process-active"),
      code: "ERR_EXECUTION_PROCESS_ACTIVE",
    },
  );
}
