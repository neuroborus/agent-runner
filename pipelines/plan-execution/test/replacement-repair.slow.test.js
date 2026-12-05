import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import test from "node:test";

import { preparePipelineMigration } from "../../../src/runner/migration.js";
import {
  restoreOperatorPause,
  stopSettlement,
} from "../../../src/runner/stops.js";
import { RUN_STATE_SCHEMA_VERSION } from "../../../src/state/index.js";
import { planExecutionPipeline, runPlanExecution } from "../src/index.js";
import {
  atRepairVersions,
  createReplacementWorkflowFixture,
  invalidRepairPause,
  repairPauseStore,
  SETTINGS,
} from "./support/index.js";

test("the released fingerprint-free IMPLEMENT repair pause migrates without renewing allowances", async (t) => {
  const { f, turns, commits } = await createReplacementWorkflowFixture(t, {
    mode: "independent",
    exhaustPlanRepairs: true,
    runId: "11111111-1111-4111-8111-111111111111",
  });
  const settings = { ...SETTINGS, maxFixRoundsPerStep: 1 };
  const paused = await f.run(settings);
  assert.equal(paused.pause.reason, "fix_limit_reached");
  await t.test(
    "current repair pauses retain their journal binding",
    async (t) => {
      await assertRepairPausePhaseBinding(t, paused);
    },
  );
  const grant = { type: "extra-fix-rounds", amount: 1 };
  await t.test("envelope 30 before stop admission", async (t) => {
    await migrateLegacyRepairPause(t, paused, grant, 30);
  });
  await t.test("envelope 31 before a read-only retry", async (t) => {
    const migrated = await migrateLegacyRepairPause(t, paused, grant, 31);
    const before = turns.length;
    const { git } = f.runtime;
    const snapshot = await git.snapshot({ allowedPaths: [] });
    const prepareCommit = t.mock.method(git, "prepareCommit");
    const consumeCommit = t.mock.method(git, "consumeCommit");
    const verifyCommit = t.mock.method(git, "verifyCommit");
    const resumed = await runPlanExecution({
      action: grant,
      run: migrated,
      runtime: f.runtime,
      settings,
    });
    assert.equal(resumed.pause.reason, "effective_plan_output_invalid");
    assert.equal(resumed.pause.resumeState, "IMPLEMENT");
    assert.deepEqual(resumed.pipelineState, {
      ...paused.pipelineState,
      additionalFixRounds: 1,
    });
    assert.deepEqual(resumed.counters, paused.counters);
    assert.deepEqual(turns.slice(before), [
      ["worker", "effective-plan", "read-only"],
    ]);
    await git.assertUnchanged(snapshot);
    assert.equal(prepareCommit.mock.callCount(), 0);
    assert.equal(consumeCommit.mock.callCount(), 0);
    assert.equal(verifyCommit.mock.callCount(), 0);
    assert.equal(commits(), 0);
  });
});

async function assertRepairPausePhaseBinding(t, saved) {
  const { store, open, lease, state, statePath, eventsPath, readBytes } =
    await repairPauseStore(t, saved, planExecutionPipeline.stateVersion);
  assert.equal(saved.pause.resumeState, "REVIEW");
  const pause = { ...saved.pause, resumeState: "IMPLEMENT" };
  const unbound = { ...pause };
  delete unbound.proposalFingerprint;
  const ordinary = { reason: "fix_limit_reached", resumeState: "IMPLEMENT" };
  // Both phases are valid for this state in isolation. Only the journal can
  // distinguish the phase that was suspended.
  for (const candidate of [pause, unbound, ordinary])
    planExecutionPipeline.workflow.validateRun({ ...saved, pause: candidate });
  const refused = invalidRepairPause(
    "Replacement proposal repair pause changed its suspended checkpoint.",
    { code: "ERR_INVALID_PLAN_EXECUTION_STATE", exact: true },
  );
  const patch = { pipelineState: saved.pipelineState, pause: saved.pause };
  const before = await readBytes();
  for (const candidate of [pause, unbound]) {
    await assert.rejects(
      store.transitionRun(lease, { ...patch, pause: candidate }),
      refused,
    );
    assert.deepEqual(await readBytes(), before);
  }
  const direct = await store.transitionRun(lease, patch);
  const request = await store.requestOperatorStop({
    runId: state.runId,
    expectedRevision: direct.revision,
    kind: "pause_requested",
    idempotencyKey: "retain-suspended-phase",
  });
  const pending = await store.loadRun(state.runId);
  const { patch: settled } = stopSettlement(pending, patch, null);
  const wrap = (candidate) => ({
    ...settled.pause,
    operatorResume: { ...settled.pause.operatorResume, pause: candidate },
  });
  const pendingBytes = await readBytes();
  for (const candidate of [pause, ordinary]) {
    await assert.rejects(
      store.completeOperatorStop(lease, {
        requestId: request.requestId,
        patch: { ...settled, pause: wrap(candidate) },
      }),
      refused,
    );
    assert.deepEqual(await readBytes(), pendingBytes);
  }
  const retained = await store.completeOperatorStop(lease, {
    requestId: request.requestId,
    patch: settled,
  });
  const restore = restoreOperatorPause(retained);
  const retainedBytes = await readBytes();
  for (const candidate of [pause, ordinary]) {
    await assert.rejects(
      store.transitionRun(lease, { ...restore, pause: candidate }),
      refused,
    );
    assert.deepEqual(await readBytes(), retainedBytes);
  }
  const restored = await store.transitionRun(lease, restore);

  await store.requestOperatorStop({
    runId: state.runId,
    expectedRevision: restored.revision,
    kind: "cancel_requested",
    idempotencyKey: "cancel-during-configuration-drift",
  });
  const canceled = await store.settleCheckpoint(
    lease,
    (current) =>
      stopSettlement(current, patch, null, {
        code: "ERR_PROJECT_CONFIGURATION_CHANGED",
      }),
    { validate: planExecutionPipeline.workflow.validateRun },
  );
  await lease.release();
  assert.deepEqual(await open().loadRun(state.runId), canceled);
  assert.deepEqual(canceled.pause.operatorResume.pause, {
    reason: "project_configuration_changed",
    code: "ERR_PROJECT_CONFIGURATION_CHANGED",
  });

  const [, journal] = await readBytes();
  const events = journal.trimEnd().split("\n");
  for (const [checkpoint, wrongPause] of [
    [direct, pause],
    [direct, unbound],
    [retained, wrap(pause)],
    [retained, wrap(ordinary)],
    [restored, pause],
    [restored, ordinary],
  ]) {
    const index = checkpoint.revision - 1;
    const event = JSON.parse(events[index]);
    const bad = JSON.stringify({
      ...event,
      state: { ...checkpoint, pause: wrongPause },
    });
    const journalBytes = `${[...events.slice(0, index), bad].join("\n")}\n`;
    const stateBytes = JSON.stringify(JSON.parse(events[index - 1]).state);
    await writeFile(eventsPath, journalBytes);
    await writeFile(statePath, stateBytes);
    await assert.rejects(open().loadRun(state.runId), refused);
    assert.deepEqual(await readBytes(), [stateBytes, journalBytes]);
  }
}

async function migrateLegacyRepairPause(t, saved, grant, envelope) {
  const f = await repairPauseStore(t, saved, 47);
  const { store, lease, statePath, eventsPath, readBytes } = f;
  const legacyPause = { ...saved.pause, resumeState: "IMPLEMENT" };
  delete legacyPause.proposalFingerprint;
  const written = await store.transitionRun(lease, {
    pipelineState: saved.pipelineState,
    pause: legacyPause,
  });
  await lease.release();
  const [, journal] = await readBytes();
  const prefix = journal.replace(/[^\n]+/gu, (line) => {
    const event = JSON.parse(line);
    return JSON.stringify({
      ...event,
      schemaVersion: envelope,
      state: atRepairVersions(event.state, envelope, 47),
    });
  });
  const predecessor = atRepairVersions(written, envelope, 47);
  const snapshot = JSON.stringify(predecessor);
  await writeFile(eventsPath, prefix);
  await writeFile(statePath, snapshot);

  const cold = f.open();
  const { runId } = predecessor;
  assert.deepEqual(await cold.loadRun(runId), predecessor);
  assert.deepEqual(await readBytes(), [snapshot, prefix]);
  const compatible = preparePipelineMigration(
    predecessor,
    planExecutionPipeline,
  );
  assert.deepEqual(compatible.pipelineState, predecessor.pipelineState);
  assert.deepEqual(
    planExecutionPipeline.projections.pause(compatible).nextActions,
    [{ type: "resume", action: grant }],
  );
  assert.throws(
    () => planExecutionPipeline.validateResumeAction(compatible, null),
    /extra-fix-rounds/u,
  );
  planExecutionPipeline.validateResumeAction(compatible, grant);
  const stopInput = {
    runId,
    expectedRevision: predecessor.revision,
    kind: "pause_requested",
    idempotencyKey: "pause-before-repair-migration",
  };
  const request = await cold.requestOperatorStop(stopInput);
  const pending = await f.open().loadRun(runId);
  assert.deepEqual(pending, {
    ...predecessor,
    revision: request.revision,
    updatedAt: pending.updatedAt,
    stopRequest: pending.stopRequest,
  });
  assert.deepEqual(await cold.loadStopCheckpoint(runId), predecessor);
  const [, stopPrefix] = await readBytes();
  assert.ok(stopPrefix.startsWith(prefix));
  const migrationLease = await cold.acquireRunLease(runId);
  let migrated;
  try {
    migrated = await cold.migrateRun(migrationLease, compatible, {
      activity: {
        actor: "runner",
        phase: "runtime",
        kind: "migrated",
        message: "Migrated the repair pause.",
      },
    });
    assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
    assert.equal(
      migrated.pipelineStateVersion,
      planExecutionPipeline.stateVersion,
    );
    assert.equal(migrated.revision, request.revision + 1);
    assert.deepEqual(migrated.stopRequest, pending.stopRequest);
    const { patch } = stopSettlement(
      migrated,
      { pipelineState: migrated.pipelineState, pause: migrated.pause },
      null,
    );
    const settled = await cold.completeOperatorStop(migrationLease, {
      requestId: request.requestId,
      patch,
    });
    assert.deepEqual(settled.pause.operatorResume.pause, legacyPause);
    migrated = await cold.transitionRun(
      migrationLease,
      restoreOperatorPause(settled),
    );
  } finally {
    await migrationLease.release();
  }
  assert.deepEqual(migrated.pause, legacyPause);
  assert.deepEqual(migrated.pipelineState, predecessor.pipelineState);
  assert.deepEqual(migrated.counters, predecessor.counters);
  assert.ok((await readFile(eventsPath, "utf8")).startsWith(stopPrefix));
  await writeFile(statePath, snapshot);
  const replay = f.open();
  assert.deepEqual(await replay.loadRun(runId), migrated);
  assert.deepEqual(await replay.requestOperatorStop(stopInput), request);
  planExecutionPipeline.validateResumeAction(migrated, grant);
  return migrated;
}
