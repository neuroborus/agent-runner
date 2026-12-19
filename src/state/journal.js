import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";

import {
  advanceRetainedScratchFailure,
  advanceRetainedWritableLoss,
  advanceStorageCleanupPending,
  assertStorageContinuity,
} from "./storage-custody.js";
import {
  assertInactivityContinuity,
  inactivityActivity,
} from "./inactivity.js";
import { changesOnly, restoresCertifiedCheckpoint } from "./dispatch.js";
import {
  assertObservationContinuity,
  assertWritableLossTurnStart,
  writableTurnLossAttempt,
} from "./observations.js";
import { assertPreservationContinuity } from "./preservation-contract.js";
import { isMigrationActivity, matchesExactRunMigration } from "./migration.js";
import { assertWorkspacePreparationContinuity } from "./workspace-preparation.js";
import {
  assertCatalogPauseRetirement,
  assertModelCompletionContinuity,
  hasCompletedModelAttempt,
  readOnlyCatalogAttempt,
  writableCatalogAttempt,
} from "./model-completion.js";
import {
  assertAvailabilityContinuity,
  availabilityActivity,
  isRestatementReplacingActiveTurn,
} from "./availability.js";
import {
  observeJournalDirectory,
  journalFileUnchanged,
  readJournalSegment,
  sameJournalIdentity,
  streamJournalPrefix,
  truncateJournalTail,
  verifyJournalEndpoint,
  withObservedSnapshot,
} from "./journal-files.js";
import {
  collectProjection,
  createProjection,
  projectCertifiedActivity,
} from "./projections.js";
import {
  appendDurableLine,
  atomicWriteFile,
  listManagedDirectory,
  openRegularFile,
  publishExclusiveFile,
  readOptionalText,
  readStableFile,
  syncDirectory,
} from "./files.js";
import {
  resolveCommitBoundary,
  assertStopProgress,
  hasExecutionCustody,
  hasSnapshotRaceBlocker,
  retainsCustodyWithRaceBlocker,
  stopIsPending,
} from "./stop-policy.js";
import {
  CERTIFIED_DISPATCH_READY_KIND,
  CONFIGURATION_REFUSAL_ACTIVITY,
  COMPLETED_REPORT_RETIREMENT_ACTIVITY,
  isCompletedReportRetirementActivity,
  isConfigurationRefusalActivity,
  normalizePublicActivity,
  normalizeRunState,
  deepFreeze,
  RUN_STATE_SCHEMA_VERSION,
  SUPPORTED_RUN_STATE_SCHEMA_VERSIONS,
  RunStoreError,
  runRuntimeCompatibility,
} from "./validation.js";

import { privateStorageFor } from "./private-storage.js";

const STATE_FILENAME = "state.json";
const EVENTS_FILENAME = "events.jsonl";
const PROGRESS_FILENAME = "progress.md";
// The custody prefix is reserved against ordinary run artifacts.
export const configurationRefusalIntentPath = (directory) =>
  join(directory, ".custody-configuration-refusal.json");

export async function readConfigurationRefusalIntent(directory) {
  const path = configurationRefusalIntentPath(directory);
  if (privateStorageFor(path) === null) {
    const text = await readOptionalText(path, { maxBytes: 512 });
    return text === null ? null : { text };
  }
  try {
    return await readStableFile(path, 512);
  } catch (cause) {
    if (cause?.code === "ENOENT") return null;
    throw cause;
  }
}

export function configurationRefusalIntent(runId, binding, checking = false) {
  return `${JSON.stringify({
    runId,
    ...binding,
    ...(checking ? { checking: true } : {}),
  })}\n`;
}

const EVENT_FIELDS = new Set([
  "schemaVersion",
  "revision",
  "runId",
  "recordedAt",
  "state",
  "activity",
  "catalogCheckpoint",
  "writableLossCheckpoint",
  "writableCatalogRejection",
  "commitCatalogRejection",
  "completedReportFingerprint",
  "resourceWitness",
  "certifiedProviderReset",
  "processBinding",
]);
const IMMUTABLE_STATE_FIELDS = [
  "runId",
  "pipelineId",
  "projectPath",
  "taskPath",
  "projectConfigurationProtection",
  "workspace",
  "clientAttribution",
  "clientAttributionFingerprint",
  "roles",
  "availabilityPolicy",
  "providerInactivityTimeoutMs",
  "providerInactivityFingerprint",
  "createdAt",
];
const VERSION_STATE_FIELDS = [
  "schemaVersion",
  "pipelineStateVersion",
  "runtimeCompatibility",
];
const TRANSITION_STATE_FIELDS = [
  "observations",
  "availabilityRetry",
  "inactivityRecovery",
  "counters",
  "hashes",
  "pause",
  "providerPolicies",
  "modelCompletionReceipts",
  "modelCatalogResume",
  "activeTurn",
  "executionProcess",
  "executionResource",
  "preparation",
  "workspacePreparation",
  "preservationRecords",
  "stopRequest",
  "pipelineState",
];
const MAX_EVENT_LOG_BYTES = 64 * 1024 * 1024;
const MAX_EVENT_SEGMENTS = 1024;
const MAX_CHECKPOINT_ENTRIES = 8;
const MAX_CHECKPOINT_BYTES = 16 * 1024 * 1024;
const CUSTOM_SNAPSHOT_RACE_STATE_VERSION = 47;

class CheckpointInvalid extends Error {}

function eventFilename(index) {
  return index === 0
    ? EVENTS_FILENAME
    : `events-${String(index).padStart(6, "0")}.jsonl`;
}

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function parseJson(source, description, code) {
  try {
    return JSON.parse(source);
  } catch (cause) {
    throw new RunStoreError(`${description} contains invalid JSON.`, {
      cause,
      code,
    });
  }
}

function normalizeEvent(value, runId, lineNumber) {
  try {
    if (!isRecord(value)) {
      throw new RunStoreError("Event must be an object.");
    }
    const unknownField = Object.keys(value).find(
      (field) => !EVENT_FIELDS.has(field),
    );
    if (unknownField !== undefined) {
      throw new RunStoreError(`event.${unknownField} is not supported.`);
    }
    if (
      Number.isSafeInteger(value.schemaVersion) &&
      value.schemaVersion > 0 &&
      !SUPPORTED_RUN_STATE_SCHEMA_VERSIONS.has(value.schemaVersion)
    ) {
      throw new RunStoreError(
        `Unsupported event.schemaVersion: ${String(value.schemaVersion)}; ` +
          "use the Agent Runner version that created the run or a version " +
          "with an explicit migration.",
        { code: "ERR_RUNTIME_VERSION_SKEW" },
      );
    }
    if (
      !Number.isSafeInteger(value.revision) ||
      value.revision < 1 ||
      value.runId !== runId ||
      typeof value.recordedAt !== "string"
    ) {
      throw new RunStoreError("Event identity is invalid.");
    }

    const state = normalizeRunState(value.state, runId);
    if (value.schemaVersion !== state.schemaVersion) {
      throw new RunStoreError(
        "Event and run state schema versions are inconsistent.",
        { code: "ERR_RUNTIME_VERSION_SKEW" },
      );
    }
    const recordedAt = new Date(value.recordedAt);
    if (
      Number.isNaN(recordedAt.valueOf()) ||
      recordedAt.toISOString() !== value.recordedAt ||
      state.revision !== value.revision ||
      state.updatedAt !== value.recordedAt
    ) {
      throw new RunStoreError("Event state or timestamp is inconsistent.");
    }

    const activity = normalizePublicActivity(value.activity);
    if (
      isConfigurationRefusalActivity(activity) &&
      !isDeepStrictEqual(value.activity, CONFIGURATION_REFUSAL_ACTIVITY)
    )
      throw new RunStoreError("Configuration refusal activity is invalid.");
    if (
      isCompletedReportRetirementActivity(activity) &&
      !isDeepStrictEqual(value.activity, COMPLETED_REPORT_RETIREMENT_ACTIVITY)
    )
      throw new RunStoreError(
        "Completed report retirement activity is invalid.",
      );
    if (
      Object.hasOwn(value, "completedReportFingerprint") &&
      (!isCompletedReportRetirementActivity(activity) ||
        !isCompletedReportFingerprint(value.completedReportFingerprint))
    )
      throw new RunStoreError("Completed report fingerprint is invalid.");

    return {
      schemaVersion: value.schemaVersion,
      revision: value.revision,
      runId,
      recordedAt: value.recordedAt,
      state,
      activity,
      ...(Object.hasOwn(value, "processBinding")
        ? { processBinding: value.processBinding }
        : {}),
      ...(Object.hasOwn(value, "catalogCheckpoint")
        ? { catalogCheckpoint: value.catalogCheckpoint }
        : {}),
      ...(Object.hasOwn(value, "writableLossCheckpoint")
        ? { writableLossCheckpoint: value.writableLossCheckpoint }
        : {}),
      ...(Object.hasOwn(value, "writableCatalogRejection")
        ? { writableCatalogRejection: value.writableCatalogRejection }
        : {}),
      ...(Object.hasOwn(value, "commitCatalogRejection")
        ? { commitCatalogRejection: value.commitCatalogRejection }
        : {}),
      ...(Object.hasOwn(value, "resourceWitness")
        ? { resourceWitness: value.resourceWitness }
        : {}),
      ...(Object.hasOwn(value, "certifiedProviderReset")
        ? { certifiedProviderReset: value.certifiedProviderReset }
        : {}),
      ...(Object.hasOwn(value, "completedReportFingerprint")
        ? { completedReportFingerprint: value.completedReportFingerprint }
        : {}),
    };
  } catch (cause) {
    if (cause?.code === "ERR_RUNTIME_VERSION_SKEW") {
      throw cause;
    }
    throw new RunStoreError(`Invalid event at line ${lineNumber}.`, {
      cause,
      code: "ERR_INVALID_EVENT_LOG",
    });
  }
}

function assertInitialEvent(event, assertInitialRun) {
  if (event.processBinding !== undefined)
    throw new RunStoreError("An initial event cannot bind a process.", {
      code: "ERR_INVALID_EVENT_LOG",
    });
  if (Object.hasOwn(event, "certifiedProviderReset"))
    throw new RunStoreError("Initial run cannot clear certified recovery.", {
      code: "ERR_INVALID_EVENT_LOG",
    });
  if (isConfigurationRefusalActivity(event.activity))
    throw new RunStoreError("Initial run cannot carry refusal evidence.", {
      code: "ERR_INVALID_EVENT_LOG",
    });
  if (isCompletedReportRetirementActivity(event.activity))
    throw new RunStoreError("Initial run cannot retire a completed report.", {
      code: "ERR_INVALID_EVENT_LOG",
    });
  if (event.state.createdAt !== event.state.updatedAt) {
    throw new RunStoreError("Initial event timestamps are inconsistent.", {
      code: "ERR_INVALID_EVENT_LOG",
    });
  }
  if (
    event.state.inactivityRecovery !== null ||
    event.state.availabilityRetry !== null ||
    event.state.observations !== null ||
    Object.keys(event.state.modelCompletionReceipts).length > 0 ||
    event.state.modelCatalogResume !== null ||
    event.catalogCheckpoint !== undefined ||
    event.writableLossCheckpoint !== undefined ||
    event.writableCatalogRejection !== undefined ||
    event.commitCatalogRejection !== undefined ||
    event.state.preparation != null ||
    event.state.preservationRecords?.length > 0
  ) {
    throw new RunStoreError(
      "Initial run cannot contain recovery, observations, preparation, or preservation.",
      {
        code: "ERR_INVALID_EVENT_LOG",
      },
    );
  }
  try {
    assertInitialRun?.(event.state);
  } catch (cause) {
    throw new RunStoreError("Initial pipeline state is invalid.", {
      code: "ERR_INVALID_EVENT_LOG",
      cause,
    });
  }
}

function assertTerminalOwnershipContinuity(
  previous,
  { state, activity },
  live,
) {
  const before = previous?.pause?.operatorResume?.pause ?? previous?.pause;
  const after = state.pause?.operatorResume?.pause ?? state.pause;
  const invalid = () => {
    throw new RunStoreError("Terminal ownership history is inconsistent.", {
      code: live ? "ERR_INVALID_RUN_STATE" : "ERR_INVALID_EVENT_LOG",
    });
  };
  if (before?.ownershipDiagnostic === undefined) {
    if (
      after?.ownershipDiagnostic !== undefined &&
      (after !== state.pause ||
        !(previous?.pipelineStateVersion >= 51) ||
        previous.pipelineState.planKind !== "commit" ||
        previous.pipelineState.workflowState !== "COMMIT" ||
        previous.pipelineState.pendingCommit !== null ||
        previous.preparation != null ||
        previous.executionProcess != null ||
        state.preparation != null ||
        state.executionProcess != null)
    )
      invalid();
    return;
  }
  if (!isDeepStrictEqual(before, after)) invalid();
  if (isDeepStrictEqual(previous.pause, state.pause)) return;

  // Only stop settlement and restoration may move the already recorded failure.
  if (
    activity?.actor !== "runner" ||
    activity.phase !== "stop" ||
    !isDeepStrictEqual(state.pipelineState, {
      ...previous.pipelineState,
      workflowState: state.pipelineState.workflowState,
    })
  )
    invalid();
  const canceled = previous.stopRequest?.kind === "cancel_requested";
  const settles =
    activity.kind === "reconciled" &&
    stopIsPending(previous) &&
    state.stopRequest?.reconciledRevision === state.revision &&
    state.stopRequest.settlement?.kind === "quiescent" &&
    state.pipelineState.workflowState ===
      (canceled ? "CANCELED" : "WAITING_FOR_USER") &&
    state.pause.reason ===
      (canceled ? "operator_canceled" : "operator_paused") &&
    state.pause.resumeAction === null &&
    state.pause.operatorResume?.activeTurn === null;
  const restores =
    activity.kind === "resumed" &&
    previous.pause.reason === "operator_paused" &&
    !stopIsPending(previous) &&
    isDeepStrictEqual(previous.stopRequest, state.stopRequest) &&
    state.activeTurn === null &&
    after === state.pause;
  if (!settles && !restores) invalid();
}

export function hasCompletedReportAttempt(run, turnStart) {
  const attempts = run.observations?.attempts;
  return (
    hasCompletedModelAttempt(run, run.activeTurn?.role, turnStart) &&
    attempts.at(-1).measurements?.structuredResultBytes > 0 &&
    (attempts.at(-2)?.id ?? 0) <= turnStart.previousRevision + 1
  );
}

export function isCompletedReportFingerprint(value) {
  return typeof value === "string" && /^[a-f0-9]{64}$/u.test(value);
}

function certifiesCompletedReportRetirement(previous, event, turnStart) {
  if (!isCompletedReportRetirementActivity(event.activity)) return false;
  if (
    !isDeepStrictEqual(event.activity, COMPLETED_REPORT_RETIREMENT_ACTIVITY) ||
    !hasCompletedReportAttempt(previous, turnStart) ||
    !isDeepStrictEqual(event.state, {
      ...previous,
      activeTurn: null,
      revision: event.revision,
      updatedAt: event.recordedAt,
    })
  )
    throw new RunStoreError(
      "Completed report retirement requires the current turn's completed response.",
      { code: "ERR_INVALID_EVENT_LOG" },
    );
  return event.completedReportFingerprint ?? true;
}

function assertEventContinuity(
  previous,
  event,
  stopProof,
  resolveStopBoundary,
  matchesCatalogReservation,
  assertCatalogTransition,
  matchesAvailabilityRetirement,
  readRestatementStart,
  migratePipelineState,
  activeTurnStart,
  pipelineProof,
  allowsWritableTurnLoss,
  exactWritableLossMigration,
) {
  const previousState = previous.state;
  const state = event.state;
  if (
    isConfigurationRefusalActivity(event.activity) &&
    !isCertifiedConfigurationRefusal(
      previousState,
      state,
      event.activity,
      activeTurnStart,
    )
  )
    throw new RunStoreError(
      "Configuration refusal evidence has no current agent turn.",
      { code: "ERR_INVALID_EVENT_LOG" },
    );
  if (
    isRestatementReplacingActiveTurn(
      previousState,
      state,
      event.activity,
      readRestatementStart,
    )
  )
    throw new RunStoreError("Restatement replaced an unretired agent turn.", {
      code: "ERR_INVALID_EVENT_LOG",
    });
  try {
    assertModelCompletionContinuity(
      previousState,
      state,
      event,
      matchesCatalogReservation,
      activeTurnStart,
    );
    const readOnlyAttempt = readOnlyCatalogAttempt(
      previousState,
      activeTurnStart,
    );
    const operatorPause = state.pause?.reason === "operator_paused";
    const stopRetirement =
      operatorPause &&
      event.activity?.phase === "stop" &&
      event.activity.kind === "reconciled" &&
      state.stopRequest?.reconciledRevision === state.revision;
    const writableAttempt = writableCatalogAttempt(
      previousState,
      activeTurnStart,
    );
    const verifiedCatalogPause = assertCatalogTransition?.(
      previousState,
      state,
      event.activity,
      activeTurnStart,
      event.commitCatalogRejection,
      operatorPause &&
        (!stopRetirement ||
          readOnlyAttempt?.id !==
            stopProof?.checkpoint.readOnlyRejectionAttemptId)
        ? null
        : readOnlyAttempt,
      writableAttempt?.writableRetryEligible === true ? writableAttempt : null,
      pipelineProof,
    );
    assertCatalogPauseRetirement(previousState, state, verifiedCatalogPause);
    assertAvailabilityContinuity(
      previousState,
      state,
      event.activity,
      matchesAvailabilityRetirement,
      activeTurnStart,
    );
    assertInactivityContinuity(
      previousState,
      state,
      event.activity,
      activeTurnStart,
    );
    assertWritableLossTurnStart(event, allowsWritableTurnLoss);
    assertObservationContinuity(previousState, state, activeTurnStart);
    const recordedLoss = writableTurnLossAttempt(
      previousState,
      activeTurnStart,
    )?.writableTurnLoss;
    const carriedLoss =
      state.activeTurn === null &&
      previousState.observations?.attempts.at(-1)?.status === "active"
        ? state.observations?.attempts.at(-1)?.writableTurnLoss
        : undefined;
    const loss = recordedLoss ?? carriedLoss;
    if (loss !== undefined && !exactWritableLossMigration)
      assertWritableLossDisposition(previousState, event, loss);
    assertPreservationContinuity(previousState, state, event.activity);
  } catch {
    throw new RunStoreError("Run recovery history is inconsistent.", {
      code: "ERR_INVALID_EVENT_LOG",
    });
  }
  assertPreparationContinuity(previousState, state, event.activity);
  assertCustodyRaceBlocker(previousState, state);
  assertQuiescentRaceBlocker(
    previousState,
    state,
    migratePipelineState,
    pipelineProof,
  );
  let workspaceCaptured;
  try {
    workspaceCaptured = assertWorkspacePreparationContinuity(
      previousState,
      state,
      event.activity,
    );
  } catch (cause) {
    throw new RunStoreError("Workspace preparation history is inconsistent.", {
      cause,
      code: "ERR_INVALID_EVENT_LOG",
    });
  }
  const previousChildren = previousState.sessionLineage.children;
  const children = state.sessionLineage.children;
  const readRebinding = isWorkspaceReadRebinding(
    previousState,
    state,
    event.activity,
  );
  const immutableFieldChanged = IMMUTABLE_STATE_FIELDS.some(
    (field) =>
      !(field === "workspace" && (readRebinding || workspaceCaptured)) &&
      !isDeepStrictEqual(state[field], previousState[field]),
  );
  const versionChanged = VERSION_STATE_FIELDS.some(
    (field) => !isDeepStrictEqual(state[field], previousState[field]),
  );
  const migrationIsValid =
    versionChanged &&
    isMigrationActivity(event.activity) &&
    state.schemaVersion <= RUN_STATE_SCHEMA_VERSION &&
    state.schemaVersion >= previousState.schemaVersion &&
    state.pipelineStateVersion >= previousState.pipelineStateVersion &&
    state.runtimeCompatibility?.runnerVersion ===
      runRuntimeCompatibility(state).runnerVersion &&
    state.runtimeCompatibility?.runStateVersion === state.schemaVersion;
  const nextStopProof = assertStopContinuity(
    previousState,
    state,
    migrationIsValid,
    resolveStopBoundary,
    stopProof,
  );
  const lineageChanged =
    state.sessionLineage.source !== previousState.sessionLineage.source ||
    state.sessionLineage.sourceProfile !==
      previousState.sessionLineage.sourceProfile ||
    children.length < previousChildren.length ||
    children.length > previousChildren.length + 1 ||
    previousChildren.some(
      (child, childIndex) => !isDeepStrictEqual(child, children[childIndex]),
    );
  const hasContentChange =
    children.length > previousChildren.length ||
    versionChanged ||
    TRANSITION_STATE_FIELDS.some(
      (field) => !isDeepStrictEqual(state[field], previousState[field]),
    );

  if (
    (previousState.pipelineState.workflowState === "CANCELED" &&
      state.pipelineState.workflowState !== "CANCELED") ||
    immutableFieldChanged ||
    (versionChanged && !migrationIsValid) ||
    lineageChanged ||
    state.updatedAt < previousState.updatedAt ||
    (!hasContentChange && event.activity === null)
  ) {
    throw new RunStoreError(
      `Event state continuity is invalid at line ${event.revision}.`,
      { code: "ERR_INVALID_EVENT_LOG" },
    );
  }
  return nextStopProof;
}

// Refusal evidence is the exact state-owned marker and preserves every state
// field of a certified active turn.
function isCertifiedConfigurationRefusal(
  previous,
  current,
  activity,
  activeTurnStart,
) {
  const omit = ({ revision: _revision, updatedAt: _updatedAt, ...state }) =>
    state;
  return (
    isDeepStrictEqual(activity, CONFIGURATION_REFUSAL_ACTIVITY) &&
    current.activeTurn !== null &&
    activeTurnStart != null &&
    isDeepStrictEqual(omit(previous), omit(current))
  );
}

function isWorkspaceReadRebinding(previous, current, activity) {
  if (
    activity?.actor !== "runner" ||
    activity.phase !== "clarify" ||
    activity.kind !== "read-scopes-bound" ||
    previous.workspace.kind !== "directory" ||
    current.workspace.kind !== "directory" ||
    previous.activeTurn !== null ||
    current.activeTurn !== null ||
    previous.preparation != null ||
    current.preparation != null ||
    previous.executionProcess !== null ||
    current.executionProcess !== null ||
    previous.executionResource !== null ||
    current.executionResource !== null ||
    !isDeepStrictEqual(previous.pipelineState, current.pipelineState)
  )
    return false;
  const before = previous.workspace;
  const after = current.workspace;
  const { infrastructurePaths: oldReads, ...oldPolicy } = before.policy;
  const { infrastructurePaths: newReads, ...newPolicy } = after.policy;
  return (
    before.leasePath === after.leasePath &&
    before.lease === after.lease &&
    isDeepStrictEqual(oldPolicy, newPolicy) &&
    oldReads.every((path) => newReads.includes(path)) &&
    before.ancestorBindings.every((entry) =>
      after.ancestorBindings.some((next) => isDeepStrictEqual(entry, next)),
    ) &&
    isDeepStrictEqual(before.absentInputPaths, after.absentInputPaths) &&
    isDeepStrictEqual(before.retrievalPermissions, after.retrievalPermissions)
  );
}

function assertPreparationContinuity(previous, current, activity) {
  const before = previous.preparation;
  const after = current.preparation;
  if (isDeepStrictEqual(before, after)) return;
  const invalid = () => {
    throw new RunStoreError("Preparation history is inconsistent.", {
      code: "ERR_INVALID_EVENT_LOG",
    });
  };
  if (activity?.actor !== "runner" || activity.phase !== "preparation")
    invalid();
  const stationary = ({ preparation, revision, updatedAt, ...state }) => state;
  if (!isDeepStrictEqual(stationary(previous), stationary(current))) invalid();
  if (before == null) {
    const trusted = previous.pipelineState.trustedValidation;
    if (
      activity.kind !== "reserved" ||
      after.revision !== current.revision ||
      after.settlement !== null ||
      previous.executionProcess !== null ||
      !isDeepStrictEqual(after.resource, previous.executionResource) ||
      !isDeepStrictEqual(after.stopRequest, previous.stopRequest) ||
      after.bindings.commandFingerprint !== trusted?.commandFingerprint ||
      after.bindings.configurationFingerprint !==
        trusted?.configurationFingerprint ||
      !trusted.commands.some(
        ({ identity }) => identity === after.bindings.commandIdentity,
      )
    )
      invalid();
  } else if (after == null) {
    if (activity.kind !== "cleared" || before.settlement === null) invalid();
  } else {
    const { settlement: priorSettlement, ...issued } = before;
    const { settlement, ...retained } = after;
    if (
      activity.kind !== "settled" ||
      priorSettlement !== null ||
      settlement === null ||
      !isDeepStrictEqual(issued, retained)
    )
      invalid();
  }
}

// Under recorded custody, a race blocker changes no other checkpoint field.
function assertCustodyRaceBlocker(previous, current) {
  if (!hasExecutionCustody(previous)) return;
  const custom =
    previous.workspace?.kind === "directory" &&
    previous.pipelineState.planKind === "custom";
  const previousPause = previous.pause?.operatorResume?.pause ?? previous.pause;
  const pause = current.pause?.operatorResume?.pause ?? current.pause;
  const hasRace = hasSnapshotRaceBlocker(pause);
  if (
    // Older writers could migrate with recorded process or resource custody.
    // A snapshot-race blocker always keeps its saved version, even on a
    // predecessor checkpoint.
    (custom &&
      previous.pipelineStateVersion !== current.pipelineStateVersion &&
      (current.pipelineStateVersion >= CUSTOM_SNAPSHOT_RACE_STATE_VERSION ||
        previous.preparation != null ||
        hasRace ||
        hasSnapshotRaceBlocker(previousPause))) ||
    (hasRace &&
      !isDeepStrictEqual(previous.pause, current.pause) &&
      !retainsCustodyWithRaceBlocker(previous, current))
  )
    throw new RunStoreError("Custody blocker history is inconsistent.", {
      code: "ERR_INVALID_EVENT_LOG",
    });
}

const QUIESCENT_BLOCKER_FIXED_FIELDS = [
  "counters",
  "hashes",
  "modelCompletionReceipts",
  "preservationRecords",
  "sessionLineage",
];

// Without custody, a newly saved race blocker may retire the turn, settle a
// pending stop or migrate the checkpoint. It changes no other progress.
function assertQuiescentRaceBlocker(
  previous,
  current,
  migratePipelineState,
  pipelineProof,
) {
  const previousPause = previous.pause?.operatorResume?.pause ?? previous.pause;
  const pause = current.pause?.operatorResume?.pause ?? current.pause;
  if (
    hasExecutionCustody(previous) ||
    !hasSnapshotRaceBlocker(pause) ||
    isDeepStrictEqual(previousPause, pause)
  )
    return;
  const invalid = () => {
    throw new RunStoreError("Workspace blocker history is inconsistent.", {
      code: "ERR_INVALID_EVENT_LOG",
    });
  };
  if (
    hasExecutionCustody(current) ||
    QUIESCENT_BLOCKER_FIXED_FIELDS.some(
      (field) => !isDeepStrictEqual(previous[field], current[field]),
    )
  )
    invalid();
  // Compare an upgrade with the descriptor's exact migrated predecessor. A
  // state-only journal has no migration owner and checks unchanged versions.
  let expected = previous.pipelineState;
  if (previous.pipelineStateVersion !== current.pipelineStateVersion) {
    if (migratePipelineState === null) return;
    try {
      expected = migratePipelineState(
        previous,
        current.pipelineStateVersion,
        pipelineProof,
      );
    } catch {
      invalid();
    }
  }
  const persisted = (pipelineState) =>
    JSON.parse(JSON.stringify(pipelineState));
  if (
    !isDeepStrictEqual(
      persisted({ ...expected, workflowState: null }),
      persisted({ ...current.pipelineState, workflowState: null }),
    )
  )
    invalid();
}

function assertStopContinuity(
  previous,
  current,
  migrating,
  resolveStopBoundary,
  proof,
) {
  const stop = current.stopRequest;
  const prior = previous.stopRequest;
  const invalid = () => {
    throw new RunStoreError("Operator stop history is inconsistent.", {
      code: "ERR_INVALID_EVENT_LOG",
    });
  };
  if (stop === null) {
    if (prior !== null) invalid();
    return null;
  }
  // A new request names the immediately preceding checkpoint. Supersession
  // retains that checkpoint; later transitions retain the accepted request.
  const checkpoint =
    stop.checkpoint.revision === previous.revision
      ? {
          revision: previous.revision,
          workflowState: previous.pipelineState.workflowState,
          activeTurn: previous.activeTurn,
          readOnlyRejectionAttemptId:
            previous.observations?.attempts.at(-1)?.readOnlyRejection ===
            undefined
              ? null
              : previous.observations.attempts.at(-1).id,
        }
      : proof?.checkpoint;
  const accepted =
    prior?.requestId !== stop.requestId &&
    stop.acceptedRevision === current.revision
      ? stop
      : proof?.accepted;
  if (
    checkpoint?.revision !== stop.checkpoint.revision ||
    checkpoint.workflowState !== stop.checkpoint.workflowState ||
    !isDeepStrictEqual(checkpoint.activeTurn, stop.checkpoint.activeTurn) ||
    accepted?.requestId !== stop.requestId ||
    !isDeepStrictEqual(
      { ...stop, reconciledRevision: null, settlement: null },
      { ...accepted, reconciledRevision: null, settlement: null },
    )
  )
    invalid();
  if (
    stop.targetBoundary !== null &&
    typeof resolveStopBoundary !== "function"
  ) {
    resolveCommitBoundary(current, resolveStopBoundary);
  }
  if (prior?.requestId === stop.requestId) {
    if (prior.reconciledRevision !== null) {
      if (!isDeepStrictEqual(prior, stop)) invalid();
    } else if (stop.reconciledRevision !== null) {
      if (
        hasExecutionCustody(previous) ||
        hasExecutionCustody(current) ||
        stop.reconciledRevision !== current.revision ||
        current.activeTurn !== null ||
        (stop.kind === "cancel_requested"
          ? current.pipelineState.workflowState !== "CANCELED"
          : current.pipelineState.workflowState !== "WAITING_FOR_USER" ||
            current.pause?.reason !== "operator_paused")
      )
        invalid();
    } else if (stop.effectiveTiming === "after-current-commit") {
      assertStopProgress(previous, current, resolveStopBoundary);
    } else if (
      !migrating &&
      !isDeepStrictEqual(previous.pipelineState, current.pipelineState) &&
      !retainsCustodyWithRaceBlocker(previous, current)
    )
      invalid();
    return { checkpoint, accepted };
  }
  if (
    prior?.kind === "cancel_requested" ||
    stop.acceptedRevision !== current.revision ||
    stop.reconciledRevision !== null
  )
    invalid();
  if (stop.timing === "after-current-commit") {
    resolveCommitBoundary(previous, resolveStopBoundary);
  }
  const expectedTiming =
    prior?.reconciledRevision === null && prior.effectiveTiming === "immediate"
      ? "immediate"
      : stop.timing;
  if (stop.effectiveTiming !== expectedTiming) invalid();
  if (
    stop.effectiveTiming === "after-current-commit" &&
    !isDeepStrictEqual(
      resolveCommitBoundary(previous, resolveStopBoundary),
      stop.targetBoundary,
    )
  )
    invalid();
  if (prior !== null && prior.reconciledRevision === null) {
    if (
      stop.kind !== "cancel_requested" ||
      (prior.effectiveTiming === "immediate" &&
        stop.effectiveTiming !== "immediate") ||
      (stop.effectiveTiming === "after-current-commit" &&
        !isDeepStrictEqual(stop.targetBoundary, prior.targetBoundary)) ||
      !isDeepStrictEqual(stop.checkpoint, prior.checkpoint) ||
      ![prior.expectedRevision, previous.revision].includes(
        stop.expectedRevision,
      )
    )
      invalid();
  } else if (
    stop.expectedRevision !== previous.revision ||
    stop.checkpoint.revision !== previous.revision
  )
    invalid();
  if (
    [
      "availabilityRetry",
      "inactivityRecovery",
      "pipelineState",
      "pause",
      "activeTurn",
      "executionProcess",
      "executionResource",
      "preparation",
      "counters",
      "hashes",
      "sessionLineage",
    ].some((field) => !isDeepStrictEqual(previous[field], current[field]))
  )
    invalid();
  return { checkpoint, accepted };
}

function assertWritableLossDisposition(previous, event, proof) {
  const { state, activity } = event;
  const invalid = () => {
    throw new TypeError(
      "Proven writable loss cannot change its turn without settlement.",
    );
  };
  if (activity?.kind === "turn-started") invalid();
  if (state.activeTurn !== null) {
    if (
      !isDeepStrictEqual(state.activeTurn, previous.activeTurn) ||
      !isDeepStrictEqual(state.pipelineState, previous.pipelineState) ||
      !isDeepStrictEqual(state.counters, previous.counters) ||
      !isDeepStrictEqual(state.hashes, previous.hashes) ||
      !isDeepStrictEqual(state.pause, previous.pause)
    )
      invalid();
    return;
  }

  let { workflowState } = state.pipelineState;
  let { pause } = state;
  if (["operator_paused", "operator_canceled"].includes(pause?.reason)) {
    const checkpoint = pause.operatorResume;
    if (
      checkpoint?.activeTurn !== null ||
      state.stopRequest?.reconciledRevision !== state.revision ||
      activity?.actor !== "runner" ||
      !(
        (activity.phase === "stop" && activity.kind === "reconciled") ||
        (activity.phase === "runtime" && activity.kind === "migrated")
      )
    )
      invalid();
    ({ pause, workflowState } = checkpoint);
  }
  if (
    workflowState === "FAILED" &&
    pause?.reason === "internal_failure" &&
    pause.code === "ERR_NATIVE_WRITABLE_TURN_LOST" &&
    pause.diagnosticClass === proof.failure.failureClass &&
    pause.resumeState === undefined &&
    state.pipelineState.writableResult === null &&
    !hasExecutionCustody(state)
  )
    return;
  // Input, repository and workspace guards can take precedence, but cannot
  // convert the proven loss into retry or restatement authority.
  if (
    workflowState === "WAITING_FOR_USER" &&
    pause?.resumeState === undefined &&
    [
      "clarifications_changed",
      "plan_revision_required",
      "project_configuration_changed",
      "task_input_changed",
      "unexpected_git_identity_change",
      "unexpected_git_ref_change",
      "unexpected_remote_configuration_change",
      "workspace_changed",
    ].includes(pause?.reason)
  )
    return;
  invalid();
}

function retainsOperatorTurn(previous, event) {
  const { state, activity } = event;
  if (activity?.actor !== "runner" || activity.phase !== "stop") return false;
  if (activity.kind === "reconciled") {
    return (
      previous.activeTurn !== null &&
      state.stopRequest?.reconciledRevision === state.revision &&
      state.pause?.reason === "operator_paused" &&
      state.activeTurn === null &&
      isDeepStrictEqual(
        previous.activeTurn,
        state.stopRequest.checkpoint.activeTurn,
      ) &&
      isDeepStrictEqual(state.pipelineState, {
        ...previous.pipelineState,
        workflowState: "WAITING_FOR_USER",
      }) &&
      isDeepStrictEqual(state.pause.operatorResume, {
        activeTurn: previous.activeTurn,
        workflowState: previous.pipelineState.workflowState,
        pause: previous.pause,
      })
    );
  }
  const suspended = previous.pause?.operatorResume;
  return (
    activity.kind === "resumed" &&
    previous.pause?.reason === "operator_paused" &&
    suspended?.activeTurn != null &&
    isDeepStrictEqual(previous.stopRequest, state.stopRequest) &&
    isDeepStrictEqual(state.activeTurn, suspended.activeTurn) &&
    isDeepStrictEqual(state.pause, suspended.pause) &&
    isDeepStrictEqual(state.pipelineState, {
      ...previous.pipelineState,
      workflowState: suspended.workflowState,
    })
  );
}

async function readJournalFilenames(runDirectory) {
  const filenames = (await listManagedDirectory(runDirectory)).filter(
    (name) => name === EVENTS_FILENAME || /^events-[0-9]+\.jsonl$/iu.test(name),
  );
  // The original journal stays at its historical path; later segments are
  // append-only and contiguous. No authoritative history is compacted away.
  filenames.sort((a, b) =>
    a === EVENTS_FILENAME ? -1 : b === EVENTS_FILENAME ? 1 : a < b ? -1 : 1,
  );
  if (
    filenames.length === 0 ||
    filenames.length > MAX_EVENT_SEGMENTS ||
    filenames.some((name, index) => name !== eventFilename(index))
  ) {
    throw new RunStoreError("Run event segments are inconsistent.", {
      code: "ERR_INVALID_EVENT_LOG",
    });
  }
  return filenames;
}

async function* readEvents(
  runDirectory,
  runId,
  assertContinuity,
  metadata = {},
  checkpoint = null,
  proof = checkpoint,
  captureAppend = false,
  snapshotDirectory = null,
) {
  const directory = await observeJournalDirectory(runDirectory);
  if (snapshotDirectory && !sameJournalIdentity(directory, snapshotDirectory))
    throw new CheckpointInvalid();
  const filenames = await readJournalFilenames(runDirectory);
  const certificate = proof?.certificate;
  if (
    proof &&
    (!certificate ||
      certificate.runId !== runId ||
      certificate.firstRevision !== 1 ||
      certificate.lastRevision !== proof.lastEvent.revision ||
      !sameJournalIdentity(directory, certificate.directory) ||
      certificate.bindings.length > filenames.length ||
      certificate.bindings.some(
        (binding, index) => binding.filename !== filenames[index],
      ))
  )
    throw new CheckpointInvalid();
  let previous = checkpoint?.lastEvent ?? null;
  let stopProof = checkpoint?.stopProof ?? null;
  let activeTurnStart = checkpoint?.activeTurnStart ?? null;
  let prefixDigest = checkpoint?.prefixDigest ?? "";
  let pendingRetainedWritableLoss =
    checkpoint?.pendingRetainedWritableLoss ?? null;
  let retainedScratchFailure = checkpoint?.retainedScratchFailure ?? null;
  let storageCleanupPending = checkpoint?.storageCleanupPending ?? false;
  let pipelineProof = checkpoint?.pipelineProof ?? null;
  let migrationProofs = checkpoint?.migrationProofs ?? {};
  let versionBarrier = checkpoint?.versionBarrier ?? false;
  metadata.previousEvent = checkpoint?.previousEvent ?? null;
  const bindings = [];
  const observations = [];
  for (const [index, filename] of filenames.entries()) {
    const prefix = certificate?.bindings[index] ?? null;
    const firstRevision =
      prefix?.firstRevision ?? (previous?.revision ?? 0) + 1;
    let lastRevision = prefix?.lastRevision;
    let result;
    try {
      result = await readJournalSegment(
        join(runDirectory, filename),
        MAX_EVENT_LOG_BYTES,
        prefix,
        checkpoint === null,
        captureAppend && index === filenames.length - 1,
      );
    } catch (cause) {
      // A bound segment no longer safely openable, such as one gaining a hard
      // link, is a changed binding, as a later link-count change already is.
      if (
        proof &&
        prefix !== null &&
        cause instanceof RunStoreError &&
        cause.code === "ERR_UNSAFE_STATE_FILE"
      )
        throw new CheckpointInvalid();
      if (cause?.code !== "ENOENT") throw cause;
      if (proof) throw new CheckpointInvalid();
      throw new RunStoreError("Run event log is missing.", {
        code: "ERR_INVALID_EVENT_LOG",
      });
    }
    if (
      result === null ||
      (prefix &&
        index < certificate.bindings.length - 1 &&
        result.binding.length !== prefix.length)
    )
      throw new CheckpointInvalid();
    const { source, binding } = result;
    observations.push(result.observation);
    const completeEnd = source.lastIndexOf(10) + 1;
    const hasPartialTail = completeEnd !== source.length;
    if (index < filenames.length - 1 && hasPartialTail) {
      throw new RunStoreError("A sealed event segment is incomplete.", {
        code: "ERR_INVALID_EVENT_LOG",
      });
    }
    if (completeEnd === 0 && prefix === null) {
      throw new RunStoreError("Run event log has no complete records.", {
        code: "ERR_INVALID_EVENT_LOG",
      });
    }
    // Parse and validate one snapshot at a time. Only this finite segment's
    // source, adjacent states, and active ownership proofs survive a yield.
    for (let start = 0; start < completeEnd;) {
      const end = source.indexOf(10, start);
      const revision = (previous?.revision ?? 0) + 1;
      const line = source.toString("utf8", start, end);
      if (line.length === 0) {
        throw new RunStoreError(`Event line ${revision} is empty.`, {
          code: "ERR_INVALID_EVENT_LOG",
        });
      }
      const event = normalizeEvent(
        parseJson(line, `Event line ${revision}`, "ERR_INVALID_EVENT_LOG"),
        runId,
        revision,
      );
      if (event.revision !== revision) {
        throw new RunStoreError(
          `Event revision must be ${revision}; received ${event.revision}.`,
          { code: "ERR_INVALID_EVENT_LOG" },
        );
      }
      const predecessorProof = pipelineProof;
      ({
        stopProof,
        pipelineProof,
        pendingRetainedWritableLoss,
        retainedScratchFailure,
      } = assertContinuity(
        previous,
        event,
        stopProof,
        activeTurnStart,
        pipelineProof,
        prefixDigest,
        pendingRetainedWritableLoss,
        retainedScratchFailure,
      ));
      if (
        predecessorProof !== null &&
        previous !== null &&
        previous.state.pipelineStateVersion < event.state.pipelineStateVersion
      ) {
        migrationProofs = { ...migrationProofs, [revision]: predecessorProof };
      }
      storageCleanupPending = advanceStorageCleanupPending(
        previous?.state,
        event,
        storageCleanupPending,
      );
      prefixDigest = createHash("sha256")
        .update(prefixDigest)
        .update(source.subarray(start, end + 1))
        .digest("hex");
      if (
        previous !== null &&
        event.state.activeTurn !== null &&
        event.activity?.kind === "turn-started"
      ) {
        const { role, phase } = event.state.activeTurn;
        const worktreeFingerprint =
          event.state.pipelineState.repositoryBaseline?.worktreeFingerprint;
        activeTurnStart =
          event.activity.actor === role && event.activity.phase === phase
            ? {
                previousRevision: event.revision - 1,
                pipelineStateVersion: event.state.pipelineStateVersion,
                catalogCheckpoint: event.catalogCheckpoint,
                ...(event.writableLossCheckpoint === undefined
                  ? {}
                  : { writableLossCheckpoint: event.writableLossCheckpoint }),
                // A reconstructed terminal review binds its own start too.
                ...(role === "reviewer" &&
                phase === "confirm" &&
                worktreeFingerprint !== undefined
                  ? { worktreeFingerprint }
                  : {}),
                // Only a start after retirement can prove a restatement.
                pipelineState:
                  previous.state.activeTurn === null
                    ? event.state.pipelineState
                    : null,
              }
            : null;
      } else if (
        previous !== null &&
        (!isDeepStrictEqual(
          previous.state.activeTurn,
          event.state.activeTurn,
        ) ||
          !isDeepStrictEqual(
            previous.state.pause?.operatorResume?.activeTurn,
            event.state.pause?.operatorResume?.activeTurn,
          )) &&
        !retainsOperatorTurn(previous.state, event)
      ) {
        activeTurnStart = null;
      }
      if (index === 0 && event.schemaVersion >= 21) versionBarrier = true;
      metadata.previousEvent = previous;
      previous = event;
      lastRevision = event.revision;
      if (metadata.projection) collectProjection(metadata.projection, event);
      start = end + 1;
      yield event;
    }
    bindings.push(
      binding === null
        ? null
        : { ...binding, filename, firstRevision, lastRevision },
    );
    if (index === 0 && filenames.length > 1 && !versionBarrier) {
      throw new RunStoreError("Segmented history lacks its version barrier.", {
        code: "ERR_INVALID_EVENT_LOG",
      });
    }
    Object.assign(metadata, {
      hasPartialTail,
      validByteLength: (checkpoint ? (prefix?.length ?? 0) : 0) + completeEnd,
      eventFilename: filename,
      segmentCount: filenames.length,
      versionBarrier,
      stopProof,
      activeTurnStart,
      pipelineProof,
      migrationProofs,
      prefixDigest,
      pendingRetainedWritableLoss,
      retainedScratchFailure,
      storageCleanupPending,
    });
  }
  // Directory timestamps include choosing/ready claims and derived files.
  // Prove the relevant namespace explicitly instead of treating that metadata
  // churn as a change to journal history. File observations still cover every
  // consumed range across semantic validation, including restored-mtime edits.
  const filenamesAfter = await readJournalFilenames(runDirectory);
  let stable = isDeepStrictEqual(filenames, filenamesAfter);
  for (const [index, filename] of filenames.entries()) {
    if (
      !(await journalFileUnchanged(
        join(runDirectory, filename),
        observations[index],
      ))
    )
      stable = false;
  }
  const directoryAfter = await observeJournalDirectory(runDirectory);
  stable = stable && sameJournalIdentity(directory, directoryAfter);
  if (proof && !stable && !captureAppend) throw new CheckpointInvalid();
  const capturedPrefix = bindings.every(Boolean)
    ? deepFreeze({
        runId,
        firstRevision: 1,
        lastRevision: previous.revision,
        directory,
        bindings,
      })
    : null;
  Object.assign(metadata, {
    fileObservations: stable ? deepFreeze(observations) : null,
    capturedPrefix: stable ? null : capturedPrefix,
    // Certification belongs to this validated operation even when its snapshot
    // is too large for optional checkpoint retention.
    certificate: stable ? capturedPrefix : null,
  });
}

// The snapshot supplies certificates from complete semantic validation. Fresh
// digests alone never certify new history. Consumers must drain this iterator
// before using its evidence or committing an atomic progress replacement.
async function* streamCertifiedSnapshot(
  runDirectory,
  snapshot,
  mapEvent = projectCertifiedActivity,
  {
    exactNamespace = false,
    exactEndpoint = false,
    requireComplete = false,
    sync = false,
    requireDirectorySync = sync,
    heldSegments,
  } = {},
) {
  const invalid = () => {
    throw new RunStoreError("Run changed during projection streaming.", {
      code: "ERR_INVALID_EVENT_LOG",
    });
  };
  const directory = await observeJournalDirectory(runDirectory);
  const filenames = await readJournalFilenames(runDirectory);
  const certificate = snapshot.certificate;
  const bindings = certificate?.bindings;
  if (
    !certificate ||
    certificate.runId !== snapshot.state.runId ||
    certificate.firstRevision !== 1 ||
    certificate.lastRevision !== snapshot.state.revision ||
    !sameJournalIdentity(directory, certificate.directory) ||
    bindings.length > filenames.length ||
    ((exactNamespace || exactEndpoint) &&
      bindings.length !== filenames.length) ||
    bindings.some((binding, index) => binding.filename !== filenames[index])
  )
    invalid();
  const observations = [];
  let revision = 0;
  for (const binding of bindings) {
    if (binding.firstRevision !== revision + 1) invalid();
    const metadata = {};
    for await (const line of streamJournalPrefix(
      join(runDirectory, binding.filename),
      MAX_EVENT_LOG_BYTES,
      binding,
      metadata,
      !requireComplete && binding === bindings.at(-1),
      {
        decode: mapEvent !== null,
        exactEndpoint,
        sync,
        heldHandle: heldSegments?.get(binding.filename),
      },
    )) {
      if (mapEvent === null) continue;
      const event = parseJson(
        line,
        "Projection event",
        "ERR_INVALID_EVENT_LOG",
      );
      revision += 1;
      if (event?.runId !== snapshot.state.runId || event.revision !== revision)
        invalid();
      let value;
      try {
        value = mapEvent(event, snapshot.state.runId, revision);
      } catch (cause) {
        throw new RunStoreError("Invalid event during projection streaming.", {
          cause,
          code: "ERR_INVALID_EVENT_LOG",
        });
      }
      if (value !== null) yield value;
    }
    if (mapEvent === null) revision = binding.lastRevision;
    if (binding.lastRevision !== revision) invalid();
    observations.push(metadata.observation);
  }
  if (revision !== snapshot.state.revision) invalid();
  if (sync)
    await syncDirectory(runDirectory, { required: requireDirectorySync });
  for (const [index, binding] of bindings.entries())
    if (
      !(await journalFileUnchanged(
        join(runDirectory, binding.filename),
        observations[index],
      ))
    )
      invalid();
  if (
    !isDeepStrictEqual(filenames, await readJournalFilenames(runDirectory)) ||
    !sameJournalIdentity(directory, await observeJournalDirectory(runDirectory))
  )
    invalid();
}

// Only certified replay can prove private event fields from the same
// validated prefix. A matching final state alone cannot prove those fields.
async function* replaySnapshot(
  runDirectory,
  snapshot,
  assertContinuity,
  includeMigrationProof,
  certified,
) {
  if (certified) {
    // Both detached observations and recovery proofs must stay bound to the
    // exact semantically validated prefix, even if a writer appends more.
    yield* streamCertifiedSnapshot(
      runDirectory,
      snapshot,
      (value, id, revision) => {
        const event = normalizeEvent(value, id, revision);
        const migrationProof = includeMigrationProof
          ? snapshot.migrationProofs[revision]
          : undefined;
        return migrationProof === undefined
          ? event
          : { ...event, migrationProof };
      },
    );
    return;
  }
  for await (const event of readEvents(
    runDirectory,
    snapshot.state.runId,
    assertContinuity,
  )) {
    if (event.revision === snapshot.state.revision) {
      if (!isDeepStrictEqual(event.state, snapshot.state)) {
        throw new RunStoreError("Run changed during history replay.", {
          code: "ERR_INVALID_EVENT_LOG",
        });
      }
      yield event;
      return;
    }
    yield event;
  }
  throw new RunStoreError("Run history ended before its snapshot.", {
    code: "ERR_INVALID_EVENT_LOG",
  });
}

function parseStoredState(source, runId) {
  try {
    return normalizeRunState(
      parseJson(source, "Run state", "ERR_INVALID_RUN_STATE"),
      runId,
    );
  } catch (cause) {
    if (cause?.code === "ERR_RUNTIME_VERSION_SKEW") {
      throw cause;
    }
    throw new RunStoreError("Run state is invalid.", {
      cause,
      code: "ERR_INVALID_RUN_STATE",
    });
  }
}

async function replayStoredStates(
  runDirectory,
  runId,
  storedStates,
  assertContinuity,
  checkpoint,
  proof,
  captureAppend,
  snapshotDirectory,
) {
  // A lagging snapshot outside the adjacent retained pair needs canonical
  // replay to prove its exact event. Retain its byte proof through that scan;
  // different valid history cannot replace an operation's original prefix.
  if (
    checkpoint &&
    storedStates.some(
      (state) =>
        state.revision <
        (checkpoint.previousEvent?.revision ?? checkpoint.lastEvent.revision),
    )
  )
    checkpoint = null;
  const eventLog = { projection: createProjection(checkpoint?.projection) };
  let lastEvent = checkpoint?.lastEvent;
  let proofMatched = proof === null || checkpoint !== null;
  const matches = (state, event) =>
    event?.revision === state.revision && isDeepStrictEqual(state, event.state);
  let unmatched = storedStates.filter(
    (state) =>
      !matches(state, checkpoint?.previousEvent) && !matches(state, lastEvent),
  );
  for await (const event of readEvents(
    runDirectory,
    runId,
    assertContinuity,
    eventLog,
    checkpoint,
    proof,
    captureAppend,
    snapshotDirectory,
  )) {
    if (event.revision === proof?.lastEvent.revision)
      proofMatched = isDeepStrictEqual(event, proof.lastEvent);
    if (unmatched.some((state) => state.revision === event.revision))
      unmatched = unmatched.filter((state) => !matches(state, event));
    lastEvent = event;
  }
  if (!proofMatched) throw new CheckpointInvalid();
  if (unmatched.some((state) => state.revision > lastEvent.revision)) {
    throw new RunStoreError("Run state is ahead of its write-ahead log.", {
      code: "ERR_INVALID_RUN_STATE",
    });
  }
  if (unmatched.length > 0) {
    throw new RunStoreError("Run state does not match its write-ahead event.", {
      code: "ERR_INVALID_RUN_STATE",
    });
  }
  return {
    ...eventLog,
    lastEvent,
    state: lastEvent.state,
    stateLagged: (storedStates.at(-1)?.revision ?? 0) < lastEvent.revision,
  };
}

async function verifyPrefix(directory, snapshot, options) {
  for await (const unused of streamCertifiedSnapshot(
    directory,
    snapshot,
    null,
    options,
  )) {
    void unused;
  }
}

async function certifyCapturedPrefix(directory, snapshot) {
  if (snapshot.certificate !== null) return snapshot;
  if (snapshot.capturedPrefix === null) return null;
  const certified = {
    ...snapshot,
    certificate: snapshot.capturedPrefix,
    capturedPrefix: null,
  };
  // An unvalidated rollover, including a newly sealed partial tail, cannot
  // certify this scan. Verify the full captured namespace and exact prefix.
  await verifyPrefix(directory, certified, { exactNamespace: true });
  return certified;
}

async function loadSnapshot(
  runDirectory,
  runId,
  assertContinuity,
  checkpoint = null,
  proof = checkpoint,
  { captureAppend = false, observe = false } = {},
) {
  const path = join(runDirectory, STATE_FILENAME);
  const replay = async (source, successor, snapshotDirectory = null) => {
    const storedStates = [source, successor]
      .filter((text) => text != null)
      .map((text) => parseStoredState(text, runId));
    try {
      let snapshot = await replayStoredStates(
        runDirectory,
        runId,
        storedStates,
        assertContinuity,
        checkpoint,
        proof,
        captureAppend || snapshotDirectory !== null,
        snapshotDirectory,
      );
      if (snapshotDirectory !== null) {
        snapshot = await certifyCapturedPrefix(runDirectory, snapshot);
        if (
          snapshot === null ||
          !sameJournalIdentity(
            snapshot.certificate.directory,
            snapshotDirectory,
          )
        )
          throw new CheckpointInvalid();
      }
      return snapshotDirectory !== null || proof?.detached
        ? { ...snapshot, detached: true }
        : snapshot;
    } catch (cause) {
      // Falling back to a cold snapshot would discard a detached observation's
      // original directory and journal bindings.
      if (snapshotDirectory === null || !(cause instanceof CheckpointInvalid))
        throw cause;
      throw new RunStoreError(
        "Detached snapshot lacks a matching journal proof.",
        { code: "ERR_INVALID_EVENT_LOG" },
      );
    }
  };
  if (privateStorageFor(path) !== null) {
    let captured;
    try {
      // Capture the serialized snapshot, which can exceed compact record bounds.
      captured = await readStableFile(path, null);
    } catch (cause) {
      if (cause?.code !== "ENOENT") throw cause;
      return { ...(await replay(null)), snapshotFile: null };
    }
    return {
      ...(await replay(captured.text)),
      snapshotFile: {
        identity: captured.metadata,
        proof: {
          size: Number(captured.metadata.size),
          digest: createHash("sha256").update(captured.text).digest("hex"),
        },
      },
    };
  }
  return observe
    ? withObservedSnapshot(runDirectory, path, replay)
    : replay(await readOptionalText(path));
}

async function* renderProgress(state, activities) {
  yield [
    "# Agent Runner Progress",
    "",
    `Run: \`${state.runId}\``,
    `Pipeline: \`${state.pipelineId}\``,
    `Revision: ${state.revision}`,
    "",
    "## Activity",
    "",
    "",
  ].join("\n");
  let hasActivity = false;
  for await (const activity of activities) {
    hasActivity = true;
    const { actor, kind, message, phase } = activity;
    yield `- ${activity.recordedAt} — ${actor}/${phase}/${kind}: ${message}\n`;
  }
  if (!hasActivity) yield "No public activity yet.\n";
}

async function writeState(runDirectory, state, options) {
  await atomicWriteFile(
    join(runDirectory, STATE_FILENAME),
    `${JSON.stringify(state, null, 2)}\n`,
    options,
  );
}

export function createStateJournal({
  onTransitionBoundary,
  resolveStopBoundary,
  matchesCatalogReservation = null,
  assertCatalogTransition = null,
  matchesAvailabilityRetirement = null,
  readRestatementStart = null,
  retainedScratchRestatement = null,
  migratePipelineState = null,
  assertInitialRun = null,
  assertProposedTransition = null,
  mayRetireConfigurationGuard = null,
  validatePipelineCheckpoint = null,
  allowsWritableTurnLoss = null,
  hasPendingCertificate = null,
  certifiedProviderEpisodes = null,
  hasCertifiedBlocker = null,
}) {
  function assertCheckpoint(state) {
    try {
      validatePipelineCheckpoint?.(state);
    } catch (cause) {
      throw new RunStoreError("Pipeline checkpoint is invalid.", {
        cause,
        code: "ERR_INVALID_RUN_STATE",
      });
    }
  }
  function assertContinuity(
    previous,
    event,
    stopProof,
    activeTurnStart,
    pipelineProof,
    prefixDigest,
    pendingRetainedWritableLoss,
    retainedScratchFailure,
    live = false,
  ) {
    assertCheckpoint(event.state);
    const before = previous?.state;
    const reset = event.certifiedProviderReset;
    const boundEpisodes =
      before === undefined ? [] : (certifiedProviderEpisodes?.(before) ?? []);
    const clearsBoundEpisode = boundEpisodes.some(
      (field) => event.state[field] === null,
    );
    if (clearsBoundEpisode || reset !== undefined) {
      const activityFor =
        reset === "availabilityRetry"
          ? availabilityActivity
          : inactivityActivity;
      if (
        !["availabilityRetry", "inactivityRecovery"].includes(reset) ||
        !boundEpisodes.includes(reset) ||
        event.state[reset] !== null ||
        !hasPendingCertificate?.(event.state) ||
        hasExecutionCustody(before) ||
        before.activeTurn?.role !== before[reset]?.role ||
        !changesOnly(before, event.state, [reset]) ||
        !isDeepStrictEqual(
          event.activity,
          activityFor(before[reset], "recovered"),
        )
      )
        throw new RunStoreError("Certified provider reset is invalid.", {
          code: live ? "ERR_INVALID_RUN_TRANSITION" : "ERR_INVALID_EVENT_LOG",
        });
    }
    if (
      event.activity?.kind === CERTIFIED_DISPATCH_READY_KIND &&
      (event.activity.actor !== "runner" ||
        event.activity.phase !== "recovery" ||
        previous === null ||
        !(
          (hasPendingCertificate?.(before) === true &&
            !hasPendingCertificate(event.state)) ||
          (before.pause?.reason === "operator_paused" &&
            hasCertifiedBlocker?.(before) === true &&
            restoresCertifiedCheckpoint(before, event.state))
        ))
    )
      throw new RunStoreError(
        "Certified dispatch readiness requires its checkpoint settlement.",
        { code: "ERR_INVALID_EVENT_LOG" },
      );
    assertTerminalOwnershipContinuity(previous?.state, event, live);
    const exactWritableLossMigration =
      previous !== null &&
      event.state.activeTurn !== null &&
      isMigrationActivity(event.activity) &&
      (pendingRetainedWritableLoss !== null ||
        writableTurnLossAttempt(previous.state, activeTurnStart) !== null);
    if (exactWritableLossMigration) {
      try {
        if (
          !matchesExactRunMigration(
            previous.state,
            event.state,
            event.activity,
            migratePipelineState,
            pipelineProof,
          )
        )
          throw new TypeError(
            "Migration changed the writable-loss checkpoint.",
          );
      } catch (cause) {
        throw new RunStoreError("Writable-loss migration is inconsistent.", {
          cause,
          code: live ? "ERR_INVALID_RUN_MIGRATION" : "ERR_INVALID_EVENT_LOG",
        });
      }
    }
    try {
      assertStorageContinuity(
        previous,
        event,
        prefixDigest,
        activeTurnStart,
        resolveStopBoundary,
      );
      pendingRetainedWritableLoss = advanceRetainedWritableLoss(
        previous,
        event,
        pendingRetainedWritableLoss,
        exactWritableLossMigration,
      );
      retainedScratchFailure = advanceRetainedScratchFailure(
        previous?.state,
        event,
        retainedScratchFailure,
        retainedScratchRestatement,
      );
    } catch (cause) {
      if (live) throw cause;
      throw new RunStoreError("Codex storage history is inconsistent.", {
        cause,
        code: "ERR_INVALID_EVENT_LOG",
      });
    }
    if (previous === null) {
      assertInitialEvent(event, assertInitialRun);
      return {
        stopProof,
        pipelineProof,
        pendingRetainedWritableLoss,
        retainedScratchFailure,
      };
    }
    let nextProof;
    try {
      const completedReportRetired = certifiesCompletedReportRetirement(
        previous.state,
        event,
        activeTurnStart,
      );
      if (
        event.processBinding !== undefined &&
        assertProposedTransition === null
      )
        throw new RunStoreError(
          "The execution process binding has no owning registry.",
        );
      nextProof =
        assertProposedTransition?.(
          previous.state,
          event.state,
          event.activity,
          pipelineProof,
          completedReportRetired,
          activeTurnStart,
          event.processBinding,
        ) ?? null;
    } catch (cause) {
      if (live) throw cause;
      throw new RunStoreError("Pipeline transition history is inconsistent.", {
        cause,
        code: "ERR_INVALID_EVENT_LOG",
      });
    }
    stopProof = assertEventContinuity(
      previous,
      event,
      stopProof,
      resolveStopBoundary,
      matchesCatalogReservation,
      assertCatalogTransition,
      matchesAvailabilityRetirement,
      readRestatementStart,
      migratePipelineState,
      activeTurnStart,
      pipelineProof,
      allowsWritableTurnLoss,
      exactWritableLossMigration,
    );
    return {
      stopProof,
      pipelineProof: nextProof,
      pendingRetainedWritableLoss,
      retainedScratchFailure,
    };
  }
  // Owned by this store instance, never a cache of historical state sequences.
  const checkpoints = new Map();
  let checkpointBytes = 0;
  function forget(directory) {
    checkpointBytes -= checkpoints.get(directory)?.bytes ?? 0;
    checkpoints.delete(directory);
  }
  function remember(directory, source) {
    // The destination proof belongs to this read, independently of the cache.
    const { snapshotFile: _snapshotFile, ...snapshot } = source;
    forget(directory);
    if (snapshot.certificate === null || snapshot.hasPartialTail) return;
    // Measure bounded components separately and stop on overflow rather than
    // materializing a string containing several copies of a large state.
    let bytes = 0;
    for (const value of [
      snapshot.lastEvent,
      snapshot.previousEvent,
      snapshot.state,
      { ...snapshot, lastEvent: null, previousEvent: null, state: null },
    ]) {
      bytes += Buffer.byteLength(JSON.stringify(value));
      if (bytes > MAX_CHECKPOINT_BYTES) return;
    }
    while (
      checkpoints.size >= MAX_CHECKPOINT_ENTRIES ||
      checkpointBytes + bytes > MAX_CHECKPOINT_BYTES
    )
      forget(checkpoints.keys().next().value);
    deepFreeze(source);
    checkpoints.set(directory, { snapshot: Object.freeze(snapshot), bytes });
    checkpointBytes += bytes;
  }
  async function loadCheckpoint(directory, runId, observe = false) {
    const checkpoint = checkpoints.get(directory)?.snapshot ?? null;
    const load = (retained) =>
      loadSnapshot(directory, runId, assertContinuity, retained, retained, {
        observe,
      });
    try {
      let snapshot;
      try {
        snapshot = await load(checkpoint);
      } catch (cause) {
        if (!(cause instanceof CheckpointInvalid)) throw cause;
        forget(directory);
        snapshot = await load(null);
      }
      if (!snapshot.detached) remember(directory, snapshot);
      return snapshot;
    } catch (cause) {
      forget(directory);
      throw cause;
    }
  }
  function changedProjection() {
    return new RunStoreError("Run changed during projection publication.", {
      code: "ERR_INVALID_EVENT_LOG",
    });
  }

  async function certifiedSnapshot(directory, snapshot, observe = false) {
    if (snapshot.certificate !== null) return snapshot;
    // Missing stable observations do not erase the original consumed bytes.
    // Canonical validation must prove that capture, not substitute a later
    // self-consistent history (even one ending at the same state).
    const proof = capturedProof(snapshot);
    if (proof === null) throw changedProjection();
    let certified;
    try {
      certified = await loadSnapshot(
        directory,
        snapshot.state.runId,
        assertContinuity,
        null,
        proof,
        { observe },
      );
    } catch (cause) {
      if (cause instanceof CheckpointInvalid) throw changedProjection();
      throw cause;
    }
    if (
      certified.certificate === null ||
      !isDeepStrictEqual(certified.state, snapshot.state)
    )
      throw changedProjection();
    // Recertification may prove the same journal capture but cannot replace
    // the original snapshot observation that authorizes a write.
    return snapshot.snapshotFile === undefined
      ? certified
      : { ...certified, snapshotFile: snapshot.snapshotFile };
  }

  function capturedProof(snapshot) {
    const certificate = snapshot.certificate ?? snapshot.capturedPrefix;
    return certificate ? { ...snapshot, certificate } : null;
  }

  async function verifyRepairCapture(directory, snapshot, heldSegments) {
    const bindings = snapshot.certificate?.bindings;
    if (!bindings || snapshot.fileObservations?.length !== bindings.length)
      throw changedProjection();
    const verifyObservations = async () => {
      if (
        !sameJournalIdentity(
          await observeJournalDirectory(directory),
          snapshot.certificate.directory,
        ) ||
        !isDeepStrictEqual(
          await readJournalFilenames(directory),
          bindings.map((binding) => binding.filename),
        )
      )
        throw changedProjection();
      for (const [index, binding] of bindings.entries())
        if (
          !(await journalFileUnchanged(
            join(directory, binding.filename),
            snapshot.fileObservations[index],
          ))
        )
          throw changedProjection();
    };
    await verifyObservations();
    await verifyPrefix(directory, snapshot, {
      exactEndpoint: heldSegments !== undefined,
      heldSegments,
    });
    await verifyObservations();
  }

  async function removePartialEventTail(directory, snapshot) {
    if (!snapshot.hasPartialTail) return snapshot;
    const binding = snapshot.certificate?.bindings.at(-1);
    if (
      !binding ||
      binding.filename !== snapshot.eventFilename ||
      binding.length !== snapshot.validByteLength
    )
      throw changedProjection();
    const path = join(directory, binding.filename);
    const repair = async (heldSegments) => {
      await verifyRepairCapture(directory, snapshot, heldSegments);
      const observation = await truncateJournalTail(
        path,
        binding.length,
        snapshot.fileObservations.at(-1),
        heldSegments?.get(binding.filename),
      );
      // The semantic certificate still owns the original consumed bytes,
      // state and revision endpoint. Only the filesystem observations change.
      const repaired = {
        ...snapshot,
        fileObservations: [
          ...snapshot.fileObservations.slice(0, -1),
          observation,
        ],
      };
      await verifyRepairCapture(directory, repaired, heldSegments);
      return deepFreeze({ ...repaired, hasPartialTail: false });
    };
    const storage = await privateStorageFor(directory);
    if (storage === null) return repair();
    const handle = await openRegularFile(path, constants.O_RDWR);
    try {
      return await withHeldSegments(directory, snapshot, storage, repair, {
        filename: binding.filename,
        handle,
      });
    } finally {
      await handle.close();
    }
  }

  async function* publicActivities(
    directory,
    snapshot,
    afterRevision = 0,
    observe = false,
  ) {
    try {
      snapshot = await certifiedSnapshot(directory, snapshot, observe);
      if (snapshot.projection.afterRevision <= afterRevision) {
        for (const activity of snapshot.projection.activities)
          if (activity.revision > afterRevision) yield activity;
        await verifyPrefix(directory, snapshot);
      } else {
        for await (const activity of streamCertifiedSnapshot(
          directory,
          snapshot,
        ))
          if (activity.revision > afterRevision) yield activity;
      }
    } catch (cause) {
      forget(directory);
      throw cause;
    }
  }

  // Custody reloads and activity continuations both retain the original byte
  // proof. An activity continuation also needs an authorized later revision.
  async function reloadObservation(
    directory,
    snapshot,
    { observe, requireAdvance = true },
  ) {
    const proof = capturedProof(snapshot);
    if (proof === null) return null;
    let extended;
    try {
      extended = await loadSnapshot(
        directory,
        snapshot.state.runId,
        assertContinuity,
        // An uncertified capture requires complete semantic validation; it
        // cannot skip prior states like an already certified checkpoint.
        snapshot.certificate ? snapshot : null,
        proof,
        { captureAppend: true, observe },
      );
    } catch (cause) {
      // Only unavailable proof is classified; every other failure propagates.
      if (cause instanceof CheckpointInvalid) return null;
      throw cause;
    }
    if (requireAdvance && extended.state.revision <= snapshot.state.revision)
      return null;
    return certifyCapturedPrefix(directory, extended);
  }

  async function writeProgress(directory, snapshot) {
    await atomicWriteFile(
      join(directory, PROGRESS_FILENAME),
      renderProgress(snapshot.state, publicActivities(directory, snapshot)),
    );
  }

  async function verifyFailure(directory, snapshot, cause) {
    try {
      await verifyPrefix(directory, snapshot);
    } catch (proofError) {
      if (!(cause instanceof RunStoreError)) throw proofError;
    }
    throw cause;
  }

  async function publicationBoundary(directory, boundary, snapshot) {
    await onTransitionBoundary(boundary);
    // Callback-populated checkpoints never replace the original certificate.
    await verifyPrefix(directory, snapshot);
  }

  async function appendTransition(
    runDirectory,
    state,
    snapshot,
    activity,
    {
      beforeAppend,
      onCertifiedAppend,
      confirmAppend = false,
      catalogCheckpoint,
      writableLossCheckpoint,
      writableCatalogRejection,
      commitCatalogRejection,
      completedReportFingerprint,
      resourceWitness,
      certifiedProviderReset,
      processBinding,
    } = {},
  ) {
    assertCheckpoint(state);
    const previous = snapshot.state;
    if (
      previous?.activeTurn != null &&
      (!isDeepStrictEqual(previous.activeTurn, state.activeTurn) ||
        activity?.kind === "turn-started")
    ) {
      const intent = await readConfigurationRefusalIntent(runDirectory);
      if (intent !== null) {
        // A certified safety stop or quiescent cancellation may close a turn
        // with an unknown guard outcome. Keep the original intent.
        const checking =
          snapshot.activeTurnStart != null &&
          configurationRefusalIntent(
            previous.runId,
            {
              activeTurn: previous.activeTurn,
              startRevision: snapshot.activeTurnStart.previousRevision + 1,
            },
            true,
          );
        const cancelsQuiescentTurn =
          stopIsPending(previous) &&
          previous.stopRequest.kind === "cancel_requested" &&
          previous.stopRequest.effectiveTiming === "immediate" &&
          state.stopRequest?.reconciledRevision === state.revision &&
          state.stopRequest.settlement?.kind === "quiescent" &&
          state.pause?.reason === "operator_canceled" &&
          state.pause.operatorResume?.pause?.reason !==
            "project_configuration_changed" &&
          activity?.actor === "runner" &&
          activity.phase === "stop" &&
          activity.kind === "reconciled";
        if (
          intent.text !== checking ||
          state.activeTurn !== null ||
          (!cancelsQuiescentTurn &&
            mayRetireConfigurationGuard?.(state) !== true)
        )
          throw new RunStoreError(
            "Configuration guard outcome is unconfirmed. The active turn remains recoverable.",
            { code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED" },
          );
      }
    }
    const event = {
      schemaVersion: state.schemaVersion,
      revision: state.revision,
      runId: state.runId,
      recordedAt: state.updatedAt,
      state,
      activity,
      ...(processBinding === undefined ? {} : { processBinding }),
      ...(catalogCheckpoint === undefined ? {} : { catalogCheckpoint }),
      ...(writableLossCheckpoint === undefined
        ? {}
        : { writableLossCheckpoint }),
      ...(writableCatalogRejection === undefined
        ? {}
        : { writableCatalogRejection }),
      ...(commitCatalogRejection === undefined
        ? {}
        : { commitCatalogRejection }),
      ...(resourceWitness === undefined ? {} : { resourceWitness }),
      ...(certifiedProviderReset === undefined
        ? {}
        : { certifiedProviderReset }),
      ...(completedReportFingerprint === undefined
        ? {}
        : { completedReportFingerprint }),
    };
    if (snapshot.lastEvent == null) {
      if (event.processBinding !== undefined)
        throw new RunStoreError("An initial event cannot bind a process.", {
          code: "ERR_INVALID_EVENT_LOG",
        });
      assertTerminalOwnershipContinuity(null, event, true);
      assertStorageContinuity(null, event);
      assertInitialRun?.(state);
    } else {
      // Live writes surface the owning pipeline's own transition error;
      // replay reports the same violation as an invalid event log.
      assertContinuity(
        snapshot.lastEvent,
        event,
        snapshot.stopProof,
        snapshot.activeTurnStart,
        snapshot.pipelineProof,
        snapshot.prefixDigest,
        snapshot.pendingRetainedWritableLoss,
        snapshot.retainedScratchFailure,
        true,
      );
    }
    const serializedEvent = JSON.stringify(event);
    const eventBytes = Buffer.byteLength(serializedEvent) + 1;
    const rotate = snapshot.validByteLength + eventBytes > MAX_EVENT_LOG_BYTES;
    const segmentCount = snapshot.segmentCount ?? 1;
    // A legacy reader must reject the original journal before any event can
    // be published in a path it cannot discover, even if state.json lags.
    if (
      eventBytes > MAX_EVENT_LOG_BYTES ||
      (rotate &&
        (segmentCount >= MAX_EVENT_SEGMENTS || !snapshot.versionBarrier))
    ) {
      throw new RunStoreError("Run event log exceeds its size limit.", {
        code: "ERR_EVENT_LOG_LIMIT",
      });
    }

    const storage = await privateStorageFor(runDirectory);
    const privateStorage = storage !== null;
    const requireDurability = privateStorage || confirmAppend;
    const publicationOptions = {
      requireDirectorySync: requireDurability,
      ...(privateStorage && {
        beforeDirectorySync: () =>
          onTransitionBoundary("before-journal-directory-sync"),
      }),
    };
    let published;
    let journalSynced = false;
    let writtenSegment;
    try {
      snapshot = await removePartialEventTail(runDirectory, snapshot);
      // Windows certifies and flushes the predecessor on handles held
      // through the actual write. Keep the portable publication sequence.
      if (!privateStorage) {
        if ((requireDurability || rotate) && snapshot.lastEvent != null)
          await verifyPrefix(runDirectory, snapshot, { sync: true });
        await beforeAppend?.();
      }
      const filename = rotate
        ? eventFilename(segmentCount)
        : (snapshot.eventFilename ?? EVENTS_FILENAME);
      const eventPath = join(runDirectory, filename);
      const source = `${serializedEvent}\n`;
      let writtenIdentity;
      let writtenSize;
      let writtenDigest;
      if (privateStorage && (rotate || snapshot.lastEvent == null)) {
        if (!rotate) await beforeAppend?.();
        writtenIdentity = await publishExclusiveFile(eventPath, source, {
          ...publicationOptions,
          ...(rotate && {
            withPublication: (publish) =>
              withHeldPrefix(
                runDirectory,
                snapshot,
                storage,
                async (witnesses) => {
                  await beforeAppend?.();
                  return publish(witnesses);
                },
                { requireComplete: true },
              ),
          }),
        });
        writtenSize = Buffer.byteLength(source);
        writtenDigest = createHash("sha256").update(source).digest("hex");
      } else if (rotate) {
        // Readers see a complete first record in the new segment.
        await atomicWriteFile(eventPath, source, publicationOptions);
      } else {
        const binding = snapshot.certificate?.bindings.at(-1);
        writtenIdentity = await appendDurableLine(eventPath, serializedEvent, {
          ...publicationOptions,
          ...(privateStorage && {
            withAppend: (handle, append) =>
              withHeldPrefix(
                runDirectory,
                snapshot,
                storage,
                async () => {
                  await beforeAppend?.();
                  return append();
                },
                { heldSegment: { filename, handle }, requireComplete: true },
              ),
            verifyAppendHandle: async (handle) => {
              if (
                !binding ||
                binding.filename !== snapshot.eventFilename ||
                binding.length !== snapshot.validByteLength
              )
                throw changedProjection();
              writtenSize = binding.length + Buffer.byteLength(source);
              writtenDigest = await verifyJournalEndpoint(
                eventPath,
                MAX_EVENT_LOG_BYTES,
                binding,
                handle,
                { extendWith: source },
              );
            },
          }),
        });
      }
      if (privateStorage) {
        // Pin the original written endpoint before loading a new certificate.
        // Snapshot publication reflushes the verified prefix under its pins.
        const handle = await storage.openPublicationWitness(eventPath, {
          writable: true,
        });
        writtenSegment = { filename, handle };
        const held = await handle.stat({ bigint: true });
        if (
          storage.identityKey(held) !== storage.identityKey(writtenIdentity) ||
          held.size !== BigInt(writtenSize)
        )
          throw changedProjection();
      }
      journalSynced = true;
      if (snapshot.lastEvent != null)
        await verifyPrefix(runDirectory, snapshot);
      published = await certifiedSnapshot(
        runDirectory,
        await loadSnapshot(
          runDirectory,
          state.runId,
          assertContinuity,
          snapshot.lastEvent == null ? null : snapshot,
        ),
      );
      const activeBinding = published.certificate.bindings.at(-1);
      if (
        !isDeepStrictEqual(published.lastEvent, event) ||
        (writtenSegment !== undefined &&
          (activeBinding.filename !== writtenSegment.filename ||
            activeBinding.digest !== writtenDigest ||
            activeBinding.length !== writtenSize))
      )
        throw changedProjection();
      onCertifiedAppend?.(published.certificate);
      await publicationBoundary(runDirectory, "event-appended", published);
      await publishCertifiedState(
        runDirectory,
        state,
        published,
        snapshot.snapshotFile,
        { writtenSegment },
      );
      await publicationBoundary(runDirectory, "state-replaced", published);
      await writeProgress(runDirectory, published);
      await publicationBoundary(runDirectory, "progress-replaced", published);
      // Snapshot rollback may require canonical matching, but never changes the
      // original byte certificate against which publication must be verified.
      const verified = await loadSnapshot(
        runDirectory,
        state.runId,
        assertContinuity,
        published,
      );
      if (
        !verified.certificate ||
        !sameJournalIdentity(
          verified.certificate.directory,
          published.certificate.directory,
        ) ||
        !isDeepStrictEqual(
          verified.certificate.bindings,
          published.certificate.bindings,
        ) ||
        !isDeepStrictEqual(verified.state, state)
      )
        throw changedProjection();
      remember(runDirectory, verified);
    } catch (cause) {
      if (
        !privateStorage &&
        confirmAppend &&
        journalSynced &&
        snapshot.certificate
      ) {
        // Prove the intended event extends the consumed predecessor. If
        // publication was already certified, its bytes must still match.
        const verified = await reloadObservation(runDirectory, snapshot, {
          observe: false,
        });
        if (published) await verifyPrefix(runDirectory, published);
        if (isDeepStrictEqual(verified?.lastEvent, event)) {
          if (!published) onCertifiedAppend?.(verified.certificate);
          remember(runDirectory, verified);
          return;
        }
      }
      if (published) await verifyFailure(runDirectory, published, cause);
      throw cause;
    } finally {
      await writtenSegment?.handle.close();
    }
  }

  async function publishCertifiedState(
    directory,
    state,
    snapshot,
    snapshotFile,
    { replay = false, writtenSegment } = {},
  ) {
    const storage = await privateStorageFor(directory);
    if (storage === null) return writeState(directory, state);
    if (snapshotFile === undefined) throw changedProjection();
    await writeState(directory, state, {
      priorIdentity: snapshotFile?.identity ?? null,
      priorProof: snapshotFile?.proof,
      async withPublication(publish) {
        await onTransitionBoundary(
          replay ? "replay-snapshot-prepared" : "snapshot-prepared",
        );
        await withHeldPrefix(directory, snapshot, storage, publish, {
          heldSegment: writtenSegment,
        });
      },
    });
  }

  async function withHeldPrefix(
    directory,
    snapshot,
    storage,
    operation,
    { heldSegment, requireComplete = false } = {},
  ) {
    return withHeldSegments(
      directory,
      snapshot,
      storage,
      async (heldSegments) => {
        await verifyPrefix(directory, snapshot, {
          exactEndpoint: true,
          sync: true,
          heldSegments,
          requireComplete,
        });
        // Publication and retirement can pass these pins to the native effect.
        // An append uses its already verified writer and keeps the other pins.
        return operation([...heldSegments.values()]);
      },
      heldSegment,
    );
  }

  async function withHeldSegments(
    directory,
    snapshot,
    storage,
    operation,
    heldSegment,
  ) {
    const heldSegments = new Map();
    try {
      for (const { filename } of snapshot.certificate.bindings) {
        const handle =
          filename === heldSegment?.filename
            ? heldSegment.handle
            : await storage.openPublicationWitness(join(directory, filename), {
                writable: true,
              });
        heldSegments.set(filename, handle);
      }
      return await operation(heldSegments);
    } finally {
      const retired = await Promise.allSettled(
        [...heldSegments.values()]
          .filter((handle) => handle !== heldSegment?.handle)
          .map((handle) => handle.close()),
      );
      const failure = retired.find(({ status }) => status === "rejected");
      if (failure !== undefined) throw failure.reason;
    }
  }

  async function recover(runDirectory, snapshot) {
    snapshot = await certifiedSnapshot(runDirectory, snapshot);
    try {
      snapshot = await removePartialEventTail(runDirectory, snapshot);
      if (snapshot.stateLagged) {
        await publishCertifiedState(
          runDirectory,
          snapshot.state,
          snapshot,
          snapshot.snapshotFile,
          { replay: true },
        );
      }

      await writeProgress(runDirectory, snapshot);
      await verifyPrefix(runDirectory, snapshot);
      return deepFreeze(snapshot);
    } catch (cause) {
      await verifyFailure(runDirectory, snapshot, cause);
    }
  }

  return Object.freeze({
    async withProtectedPrefix(directory, snapshot, operation) {
      const storage = await privateStorageFor(directory);
      if (storage === null) return operation();
      return withHeldPrefix(
        directory,
        await certifiedSnapshot(directory, snapshot),
        storage,
        operation,
      );
    },
    async verifyDurablePrefix(
      directory,
      snapshot,
      { exactEndpoint = false, requireDirectorySync = true } = {},
    ) {
      await verifyPrefix(
        directory,
        await certifiedSnapshot(directory, snapshot),
        { exactEndpoint, sync: true, requireDirectorySync },
      );
    },
    verifyCertificate: (directory, certificate) =>
      verifyPrefix(directory, {
        certificate,
        state: { runId: certificate.runId, revision: certificate.lastRevision },
      }),
    appendTransition: async (
      directory,
      state,
      snapshot,
      activity,
      evidence,
    ) => {
      try {
        if (snapshot.lastEvent != null)
          snapshot = await certifiedSnapshot(directory, snapshot);
        await appendTransition(directory, state, snapshot, activity, evidence);
      } catch (cause) {
        // Only prepublication checkpoints can survive successful publication;
        // failed callbacks must not leave evidence populated by nested reads.
        forget(directory);
        if (cause instanceof CheckpointInvalid) cause = changedProjection();
        if (snapshot.certificate)
          await verifyFailure(directory, snapshot, cause);
        throw cause;
      }
    },
    loadSnapshot: loadCheckpoint,
    extendSnapshot: (directory, snapshot, observe = false) =>
      reloadObservation(directory, snapshot, { observe }),
    reloadObservedSnapshot: (directory, snapshot) =>
      reloadObservation(directory, snapshot, {
        observe: true,
        requireAdvance: false,
      }),
    async *replaySnapshot(
      directory,
      snapshot,
      { includeMigrationProof = false, certify = false } = {},
    ) {
      const certified = certify || includeMigrationProof || snapshot.detached;
      const source = certified
        ? await certifiedSnapshot(directory, snapshot)
        : snapshot;
      yield* replaySnapshot(
        directory,
        source,
        assertContinuity,
        includeMigrationProof,
        certified,
      );
    },
    publicActivities,
    recover: async (directory, snapshot) => {
      try {
        return await recover(directory, snapshot);
      } catch (cause) {
        forget(directory);
        throw cause;
      }
    },
  });
}
