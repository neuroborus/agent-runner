import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createRunStore } from "../../../../src/pipeline-registry.js";
import { runRuntimeCompatibility } from "../../../../src/state/index.js";

export function atRepairVersions(run, schemaVersion, pipelineStateVersion) {
  return {
    ...run,
    schemaVersion,
    pipelineStateVersion,
    runtimeCompatibility: {
      ...runRuntimeCompatibility({ ...run, pipelineStateVersion }),
      runStateVersion: schemaVersion,
    },
  };
}

export function withoutFindingHistory({ findingHistory: _history, ...state }) {
  return state;
}

export function invalidRepairPause(
  message,
  { code = "ERR_INVALID_RUN_STATE", exact = false } = {},
) {
  return (error) => {
    const refusal = error.cause?.message ?? error.message;
    return (
      (error.code === code ||
        (error.code === "ERR_INVALID_EVENT_LOG" &&
          error.cause?.code === code)) &&
      (exact ? refusal === message : refusal.includes(message))
    );
  };
}

// Seed the resumable predecessor in a real store before callers append its pause.
export async function repairPauseStore(t, saved, pipelineStateVersion) {
  const stateRoot = await mkdtemp(join(tmpdir(), "repair-pause-store-"));
  t.after(() => rm(stateRoot, { recursive: true, force: true }));
  const open = () => createRunStore({ stateRoot });
  const store = open();
  const { directoryPath, lease, state } = await store.createRun({
    runId: saved.runId,
    pipelineId: saved.pipelineId,
    pipelineStateVersion,
    projectPath: saved.projectPath,
    taskPath: saved.taskPath,
    roles: saved.roles,
    hashes: saved.hashes,
    counters: saved.counters,
    childSessions: saved.sessionLineage.children,
    pipelineState: {
      ...saved.pipelineState,
      workflowState:
        saved.pause?.resumeState ?? saved.pipelineState.workflowState,
    },
  });
  t.after(() => lease.release().catch(() => {}));
  const statePath = join(directoryPath, "state.json");
  const eventsPath = join(directoryPath, "events.jsonl");
  const readBytes = () =>
    Promise.all([readFile(statePath, "utf8"), readFile(eventsPath, "utf8")]);
  return {
    store,
    open,
    lease,
    state,
    stateRoot,
    statePath,
    eventsPath,
    readBytes,
  };
}
