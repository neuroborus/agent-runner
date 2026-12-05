import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import test from "node:test";

import { preparePipelineMigration } from "../../../src/runner/migration.js";
import { stopSettlement } from "../../../src/runner/stops.js";
import { normalizeExecutionState } from "../src/bootstrap-progress.js";
import { planExecutionPipeline } from "../src/index.js";
import {
  atRepairVersions,
  createPrimaryFindingAnswerCheckpoints,
  createSiblingDisputeAnswerCheckpoints,
  invalidRepairPause,
  repairPauseStore,
  withoutFindingHistory,
} from "./support/index.js";

test("cancellation retains sibling disputes before and after the compatibility receipt", async (t) => {
  const { compatibilityPending, compatibilityCompleted } =
    await createSiblingDisputeAnswerCheckpoints(t);
  for (const saved of [compatibilityPending, compatibilityCompleted]) {
    await assertAnswerCancellation(t, saved, { predecessorEnvelopes: [33] });
  }
});

test("primary-finding answer checkpoints preserve pause versions and cancellation history", async (t) => {
  const { blocked, resume } = await createPrimaryFindingAnswerCheckpoints(t);
  await assertImplementationPauseVersion(t, blocked);
  await assertAnswerCancellation(t, blocked);

  const { result } = await resume();
  assert.equal(result.pause?.resumeState, "CHECK_AND_FIX");
  await assertAnswerCancellation(
    t,
    {
      ...result,
      pause: null,
      pipelineState: {
        ...result.pipelineState,
        workflowState: "CHECK_AND_FIX",
      },
    },
    { predecessorEnvelopes: [33, 34] },
  );
});

async function assertImplementationPauseVersion(t, saved) {
  const { store, open, lease, state, statePath, eventsPath, readBytes } =
    await repairPauseStore(t, saved, planExecutionPipeline.stateVersion);
  const { runId } = state;
  const patch = { pipelineState: saved.pipelineState, pause: saved.pause };
  const direct = await store.transitionRun(lease, patch);
  const request = await store.requestOperatorStop({
    runId,
    expectedRevision: direct.revision,
    kind: "pause_requested",
    idempotencyKey: "retain-implementation-pause",
  });
  const pending = await store.loadRun(runId);
  const retained = await store.completeOperatorStop(lease, {
    requestId: request.requestId,
    patch: stopSettlement(pending, patch, null).patch,
  });
  await lease.release();
  assert.deepEqual(await open().loadRun(runId), retained);

  const [, journal] = await readBytes();
  const events = journal
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line));
  const refused = invalidRepairPause(
    "Scoped finding evidence requires execution state 50.",
  );
  for (const checkpoint of [direct, retained]) {
    const predecessor = (event, last) => ({
      ...event,
      schemaVersion: 33,
      state: atRepairVersions(
        {
          ...event.state,
          pipelineState: {
            ...withoutFindingHistory(event.state.pipelineState),
            // Present the scoped payload only at the checkpoint under test.
            primaryFindings: last ? saved.pipelineState.primaryFindings : [],
          },
        },
        33,
        49,
      ),
    });
    const prefix = events
      .slice(0, checkpoint.revision - 1)
      .map((event) => predecessor(event, false));
    const last = predecessor(events[checkpoint.revision - 1], true);
    const encode = (values) =>
      `${values.map((entry) => JSON.stringify(entry)).join("\n")}\n`;
    await writeFile(eventsPath, encode(prefix));
    await writeFile(statePath, JSON.stringify(prefix.at(-1).state));
    assert.deepEqual(await open().loadRun(runId), prefix.at(-1).state);
    await writeFile(eventsPath, encode([...prefix, last]));
    await assert.rejects(open().loadRun(runId), refused);
    await writeFile(statePath, JSON.stringify(last.state));
    await assert.rejects(open().loadRun(runId), refused);
  }
}

async function assertAnswerCancellation(
  t,
  saved,
  { predecessorEnvelopes = [] } = {},
) {
  const { store, open, lease, state, statePath, eventsPath, readBytes } =
    await repairPauseStore(
      t,
      { ...saved, pipelineState: withoutFindingHistory(saved.pipelineState) },
      planExecutionPipeline.stateVersion,
    );
  const patch = { pipelineState: saved.pipelineState, pause: saved.pause };
  const checkpoint =
    saved.pause === null && saved.pipelineState.findingHistory === undefined
      ? state
      : await store.transitionRun(lease, patch);
  await store.requestOperatorStop({
    runId: state.runId,
    expectedRevision: checkpoint.revision,
    kind: "cancel_requested",
    idempotencyKey: "cancel-after-compatible-answer",
  });
  const canceled = await store.settleCheckpoint(
    lease,
    (pending) => stopSettlement(pending, patch, null),
    { validate: planExecutionPipeline.workflow.validateRun },
  );
  await lease.release();
  const reloaded = await open().loadRun(state.runId);
  assert.deepEqual(reloaded, canceled);
  assert.equal(reloaded.pipelineState.workflowState, "CANCELED");
  assert.equal(reloaded.pause.reason, "operator_canceled");
  assert.equal(
    reloaded.pause.operatorResume.workflowState,
    saved.pipelineState.workflowState,
  );
  assert.deepEqual(reloaded.pause.operatorResume.pause, saved.pause);
  assert.deepEqual(reloaded.hashes, saved.hashes);
  planExecutionPipeline.workflow.validateRun(reloaded);
  const history = normalizeExecutionState(reloaded.pipelineState);
  assert.deepEqual(history, {
    ...saved.pipelineState,
    workflowState: "CANCELED",
  });
  if (history.primaryFindings.length > 0)
    assert.throws(
      () => normalizeExecutionState({ ...history, workReports: [] }),
      /primary findings are inapplicable/u,
    );

  for (const envelope of predecessorEnvelopes) {
    const [, journal] = await readBytes();
    const events = journal
      .trimEnd()
      .split("\n")
      .map((line) => {
        const event = JSON.parse(line);
        return {
          ...event,
          schemaVersion: envelope,
          state: atRepairVersions(
            {
              ...event.state,
              pipelineState: withoutFindingHistory(event.state.pipelineState),
            },
            envelope,
            49,
          ),
        };
      });
    const prefix = events.slice(0, -1);
    const encode = (records) => records.map(JSON.stringify).join("\n") + "\n";
    await writeFile(eventsPath, encode(prefix));
    await writeFile(statePath, JSON.stringify(prefix.at(-1).state));
    assert.deepEqual(await open().loadRun(state.runId), prefix.at(-1).state);
    await writeFile(eventsPath, encode(events));
    const predecessor = events.at(-1).state;
    const cold = open();
    assert.deepEqual(
      await cold.loadRun(state.runId, { observe: true }),
      predecessor,
    );
    await writeFile(statePath, JSON.stringify(predecessor));
    const compatible = preparePipelineMigration(
      predecessor,
      planExecutionPipeline,
    );
    const migrationLease = await cold.acquireRunLease(state.runId);
    try {
      const migrated = await cold.migrateRun(migrationLease, compatible, {
        activity: {
          actor: "runner",
          phase: "runtime",
          kind: "migrated",
          message: "Migrated the canceled checkpoint.",
        },
      });
      assert.equal(
        migrated.pipelineStateVersion,
        planExecutionPipeline.stateVersion,
      );
      assert.deepEqual(migrated.pipelineState, predecessor.pipelineState);
      assert.deepEqual(migrated.pause, predecessor.pause);
      assert.deepEqual(migrated.counters, predecessor.counters);
      assert.deepEqual(await open().loadRun(state.runId), migrated);
    } finally {
      await migrationLease.release();
      await writeFile(eventsPath, journal);
      await writeFile(statePath, JSON.stringify(canceled));
    }
  }
}
