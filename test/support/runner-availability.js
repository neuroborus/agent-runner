import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createFixture as createExecutionFixture } from "../../pipelines/plan-execution/test/support/index.js";
import {
  normalizeAdapterFailure,
  PROVIDER_REGISTRY,
} from "../../src/agents/index.js";
import { createRunStore } from "../../src/index.js";
import { createAvailabilityCoordinator } from "../../src/runner/availability.js";
import { modelCatalogMiss } from "./model-catalog.js";

export const fingerprint = "a".repeat(64);

export async function createAvailabilityStoreFixture(
  t,
  backend = "codex",
  model,
  {
    pipelineId = "plan-execution",
    pipelineStateVersion = 1,
    pipelineState = { workflowState: "IMPLEMENT" },
    role = "worker",
    checkpoint,
  } = {},
) {
  const root = await mkdtemp(join(tmpdir(), "runner-availability-"));

  const projectPath = checkpoint?.projectPath ?? join(root, "project");
  const taskPath = checkpoint?.taskPath ?? join(root, "task");
  if (checkpoint === undefined)
    await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
  let now = Date.parse("2026-09-29T10:00:00.000Z");
  const options = {
    stateRoot: join(root, "state"),
    clock: () => new Date(now),
    resolveStopBoundary: () => ({
      capability: "verified-commit-v1",
      step: 1,
      completedCommits: 0,
      baselineHead: null,
    }),
  };
  let store = createRunStore(options);
  let {
    state: run,
    lease,
    directoryPath,
  } = await store.createRun({
    pipelineId,
    pipelineStateVersion,
    projectPath,
    taskPath,
    roles: {
      ...checkpoint?.roles,
      [role]: { backend, ...(model === undefined ? {} : { model }) },
    },
    ...(checkpoint === undefined
      ? {}
      : {
          runId: checkpoint.runId,
          hashes: checkpoint.hashes,
          counters: checkpoint.counters,
        }),
    pipelineState,
    availabilityPolicy: { initialDelayMs: 5_000, maxDelayMs: 7_000 },
  });
  t.after(async () => {
    await lease.release();
    await rm(root, { recursive: true, force: true });
  });
  const events = [];
  const delays = [];
  let changed = false;
  const parameters = {
    runId: run.runId,
    lease,
    runStore: store,
    providers: PROVIDER_REGISTRY,
    git: {
      async assertUnchanged() {
        assert.equal(changed, false, "unsafe repository");
      },
    },
    publish: async (activity) => events.push(activity),
    validateRun() {},
    monitor: {
      async check() {},
      async wait(operation) {
        return operation(new AbortController().signal);
      },
    },
    clock: () => now,
    wait: async (delay) => {
      delays.push(delay);
      now += delay;
    },
  };
  return {
    get store() {
      return store;
    },
    get lease() {
      return lease;
    },
    run,
    directoryPath,
    events,
    delays,
    parameters,
    async restart() {
      await lease.release();
      store = createRunStore(options);
      lease = await store.acquireRunLease(run.runId);
      return createAvailabilityCoordinator({
        ...parameters,
        lease,
        runStore: store,
      });
    },
    coordinator: createAvailabilityCoordinator(parameters),
    input: {
      role: "worker",
      checkpoint: "implement:1",
      repository: { contentFingerprint: fingerprint },
    },
    reopen: () => createRunStore(options),
    advance: (ms) => {
      now += ms;
    },
    changeRepository: () => {
      changed = true;
    },
  };
}

export async function executionCheckpoints(t) {
  const reachedCommit = new Error("Reached the saved COMMIT checkpoint.");
  const checkpoints = {};
  const execution = await createExecutionFixture(t, {
    runId: "11111111-1111-4111-8111-111111111111",
    onTransition(run) {
      const { workflowState } = run.pipelineState;
      if (["REVIEW", "CONFIRM", "COMMIT"].includes(workflowState))
        checkpoints[workflowState] = run;
      if (workflowState === "COMMIT") throw reachedCommit;
    },
  });
  await assert.rejects(execution.run(), (cause) => cause === reachedCommit);
  return checkpoints;
}

export async function assertRejectedJournalTransition(
  f,
  before,
  patch,
  activity = null,
  catalogCheckpoint,
  writableCatalogRejection,
  commitCatalogRejection,
) {
  const eventPath = join(f.directoryPath, "events.jsonl");
  const history = await readFile(eventPath, "utf8");
  const revision = before.revision + 1;
  const event = {
    schemaVersion: before.schemaVersion,
    runId: before.runId,
    revision,
    recordedAt: before.updatedAt,
    activity,
    ...(catalogCheckpoint === undefined ? {} : { catalogCheckpoint }),
    ...(writableCatalogRejection === undefined
      ? {}
      : { writableCatalogRejection }),
    ...(commitCatalogRejection === undefined ? {} : { commitCatalogRejection }),
    state: { ...before, ...patch, revision },
  };
  try {
    await writeFile(eventPath, history + JSON.stringify(event) + "\n");
    await assert.rejects(f.reopen().loadRun(before.runId), {
      code: "ERR_INVALID_EVENT_LOG",
    });
  } finally {
    await writeFile(eventPath, history);
  }
}

export const writableCatalogFailure = normalizeAdapterFailure(
  "codex",
  modelCatalogMiss({ access: "workspace-write" }),
).failure;

export async function recordCatalogAttempt(
  f,
  role,
  checkpoint,
  status = "failed",
  rejection = {},
) {
  const started = await f.store.startObservationAttempt(f.lease, {
    role,
    checkpoint,
  });
  const { id } = started.observations.attempts.at(-1);
  await f.store.recordObservationBatch(f.lease, { id, role, checkpoint }, [], {
    status,
    ...rejection,
  });
  return { attemptId: id, failure: writableCatalogFailure };
}
