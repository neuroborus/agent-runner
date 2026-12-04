import { isDeepStrictEqual } from "node:util";

import { hasExecutionCustody } from "./stop-policy.js";
import {
  normalizeRunState,
  RUN_STATE_SCHEMA_VERSION,
  runRuntimeCompatibility,
} from "./validation.js";
import { migrateWorkspacePreparation } from "./workspace-preparation.js";

export function isMigrationActivity(activity) {
  return (
    activity?.actor === "runner" &&
    activity.phase === "runtime" &&
    activity.kind === "migrated"
  );
}

export function canMigrateRun(previous, schemaVersion, pipelineStateVersion) {
  return (
    previous.preparation == null &&
    !(
      previous.workspace?.kind === "directory" &&
      previous.pipelineState.planKind === "custom" &&
      hasExecutionCustody(previous)
    ) &&
    Number.isSafeInteger(pipelineStateVersion) &&
    schemaVersion >= previous.schemaVersion &&
    schemaVersion <= RUN_STATE_SCHEMA_VERSION &&
    pipelineStateVersion >= previous.pipelineStateVersion &&
    (schemaVersion > previous.schemaVersion ||
      pipelineStateVersion > previous.pipelineStateVersion)
  );
}

// Both admission and descriptor replay use the envelope's own migration rules.
export function normalizeRunMigration(previous, migrated, metadata, activity) {
  const { schemaVersion, revision, runtimeCompatibility, updatedAt } = metadata;
  return normalizeRunState(
    migrateWorkspacePreparation(
      previous,
      { ...migrated, schemaVersion, revision, runtimeCompatibility, updatedAt },
      activity,
    ),
    previous.runId,
  );
}

// Ordinary migrations under a writable-loss hold may carry only the registered
// transformation. Safety-stop settlement has its own journal checks.
export function matchesExactRunMigration(
  previous,
  next,
  activity,
  migratePipelineState,
  pipelineProof,
) {
  const { schemaVersion, pipelineStateVersion } = next;
  if (
    !isMigrationActivity(activity) ||
    !canMigrateRun(previous, schemaVersion, pipelineStateVersion) ||
    (migratePipelineState === null &&
      pipelineStateVersion !== previous.pipelineStateVersion)
  )
    return false;
  const pipelineState =
    migratePipelineState === null
      ? previous.pipelineState
      : migratePipelineState(previous, pipelineStateVersion, pipelineProof);
  return (
    pipelineState.workflowState === previous.pipelineState.workflowState &&
    isDeepStrictEqual(
      next,
      normalizeRunMigration(
        previous,
        { ...previous, pipelineStateVersion, pipelineState },
        {
          ...next,
          runtimeCompatibility: {
            ...runRuntimeCompatibility(next),
            runStateVersion: schemaVersion,
          },
        },
        activity,
      ),
    )
  );
}
