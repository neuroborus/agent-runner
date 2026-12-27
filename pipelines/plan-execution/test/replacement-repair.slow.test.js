import assert from "node:assert/strict";
import { readFile, readdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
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
  createExhaustedReplacementReviewCheckpoint,
  createReplacementWorkflowFixture as fixture,
  invalidRepairPause,
  repairPauseStore,
  SETTINGS,
} from "./support/index.js";

test("the released fingerprint-free IMPLEMENT repair pause migrates without renewing allowances", async (t) => {
  const { f, turns, commits } = await fixture(t, {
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

test("an exhausted replacement repair reloads at REVIEW and a grant retries only the read-only proposal", async (t) => {
  const {
    f,
    turns,
    captured,
    restored,
    commits,
    settings,
    paused,
    saved,
    grant,
  } = await createExhaustedReplacementReviewCheckpoint(t);
  const state = saved.pipelineState;
  const { revisions } = state.effectivePlanRevisions;

  const override = { type: "override-finding", findingId: "R1" };
  const ordinaryFixPause = {
    ...saved,
    pause: {
      reason: "fix_limit_reached",
      resumeState: "RESOLVE_FINDINGS",
      fixRounds: 1,
    },
  };
  planExecutionPipeline.workflow.validateRun(ordinaryFixPause);
  planExecutionPipeline.validateResumeAction(ordinaryFixPause, override);

  const projected = planExecutionPipeline.projections.pause(saved);
  assert.equal(projected.resumeState, "REVIEW");
  assert.deepEqual(projected.nextActions, [{ type: "resume", action: grant }]);
  const beforeRefusals = turns.length;
  for (const action of [
    null,
    override,
    { ...grant, amount: 0 },
    { ...grant, amount: Number.MAX_SAFE_INTEGER },
    { ...grant, amount: Number.MAX_SAFE_INTEGER - 1 },
  ]) {
    assert.throws(
      () => planExecutionPipeline.validateResumeAction(saved, action),
      /extra-fix-rounds/u,
    );
    await assert.rejects(
      f.run(settings, action),
      /extra-fix-rounds|resume action is invalid/u,
    );
  }
  assert.equal(f.currentRun, paused);
  assert.equal(turns.length, beforeRefusals);
  for (const invalid of [
    {
      ...saved,
      pause: { ...saved.pause, proposalFingerprint: revisions[0].fingerprint },
    },
    { ...saved, pipelineState: { ...state, additionalFixRounds: 1 } },
  ]) {
    assert.throws(
      () => planExecutionPipeline.workflow.validateRun(invalid),
      /Invalid exhausted replacement proposal pause/u,
    );
    assert.deepEqual(
      planExecutionPipeline.projections.pause(invalid).nextActions,
      [],
    );
  }

  for (const envelope of [33, 34]) {
    await t.test(
      `envelope ${envelope} preserves the repair through stop, migration and cold replay`,
      (t) => migrateCumulativeRepairPause(t, saved, envelope),
    );
  }
  const restoredCheckpoint = await roundTripRepairPause(t, saved);
  planExecutionPipeline.validateResumeAction(restoredCheckpoint, grant);
  const before = turns.length;
  const { git } = f.runtime;
  const snapshot = await git.snapshot({ allowedPaths: [] });
  const prepareCommit = t.mock.method(git, "prepareCommit");
  const consumeCommit = t.mock.method(git, "consumeCommit");
  const verifyCommit = t.mock.method(git, "verifyCommit");
  const firstResumeTransition = f.transitions.length;
  const unchanged = await runPlanExecution({
    action: grant,
    run: restoredCheckpoint,
    runtime: f.runtime,
    settings,
  });
  const grantTransition = f.transitions
    .slice(firstResumeTransition)
    .find(({ patch }) => patch.pipelineState?.additionalFixRounds === 1);
  assert.equal(grantTransition.patch.pause, null);
  assert.deepEqual(grantTransition.patch.pipelineState, {
    ...state,
    workflowState: "REVIEW",
    additionalFixRounds: 1,
  });
  planExecutionPipeline.workflow.validateRun(unchanged);
  assert.equal(unchanged.pause?.reason, "effective_plan_output_invalid");
  assert.equal(unchanged.pause.resumeState, "REVIEW");
  assert.deepEqual(unchanged.pipelineState, {
    ...state,
    additionalFixRounds: 1,
  });
  assert.deepEqual(unchanged.counters, saved.counters);
  assert.deepEqual(turns.slice(before), [
    ["worker", "effective-plan", "read-only"],
  ]);

  const beforeRetry = turns.length;
  const resumed = await f.run();
  planExecutionPipeline.workflow.validateRun(resumed);
  assert.equal(resumed.pause?.reason, "fix_limit_reached");
  assert.equal(resumed.pause.resumeState, "REVIEW");
  const after = resumed.pipelineState;
  assert.equal(after.additionalFixRounds, 1);
  assert.equal(after.pendingCorrection, true);
  assert.deepEqual(after.findings, state.findings);
  assert.deepEqual(resumed.counters, saved.counters);
  assert.deepEqual(after.commitSizeAssessment, state.commitSizeAssessment);
  assert.deepEqual(
    after.effectivePlanRevisions.revisions.slice(0, -1),
    revisions,
  );
  const retry = after.effectivePlanRevisions.revisions.at(-1);
  assert.equal(retry.number, 5);
  assert.equal(retry.accepted, false);
  assert.equal(retry.reports[0].status, "FINDINGS");
  assert.deepEqual(turns.slice(beforeRetry), [
    ["worker", "effective-plan", "read-only"],
    ["reviewer", "effective-plan", "read-only"],
  ]);
  await git.assertUnchanged(snapshot);
  assert.equal(captured.size, 0);
  assert.equal(restored.size, 0);
  assert.equal(prepareCommit.mock.callCount(), 0);
  assert.equal(consumeCommit.mock.callCount(), 0);
  assert.equal(verifyCommit.mock.callCount(), 0);
  assert.equal(commits(), 0);
});

test("unchanged and invalid repair drafts preserve the rejected proposal until a valid retry", async (t) => {
  const { f, turns, captured, restored, commits } = await fixture(t, {
    unchangedPlanRepair: true,
  });
  const paused = await f.run();
  assert.equal(paused.pause.reason, "effective_plan_output_invalid");
  assert.doesNotThrow(() =>
    planExecutionPipeline.validateResumeAction(paused, null),
  );
  assert.deepEqual(
    planExecutionPipeline.projections.pause(paused).nextActions,
    [{ type: "resume", action: null }],
  );
  assert.equal(commits(), 0);
  assert.equal(captured.size, 0);
  assert.equal(paused.pipelineState.effectivePlanRevisions.revisions.length, 1);
  const proposal = paused.pipelineState.effectivePlanRevisions.revisions[0];
  assert.equal(proposal.accepted, false);
  assert.equal(proposal.reports[0].status, "FINDINGS");

  const { git, adapters } = f.runtime;
  const snapshot = await git.snapshot({ allowedPaths: [] });
  const turnOffset = turns.length;
  const transitionOffset = f.transitions.length;
  const runWorker = adapters.worker.run;
  t.mock.method(
    adapters.worker,
    "run",
    async (request) => {
      assert.equal(request.access, "read-only");
      const response = await runWorker(request);
      return {
        ...response,
        structured: {
          replacementPlan:
            "## Commit 1: feat(reader): add a redaction witness\n\nKeep this draft private.\n",
        },
      };
    },
    { times: 1 },
  );

  const rejected = await f.run({}, null);
  const projected = planExecutionPipeline.projections.pause(rejected);
  assert.equal(projected.reason, "effective_plan_output_invalid");
  assert.equal(projected.resumeState, paused.pause.resumeState);
  assert.deepEqual(projected.evidence, [
    "Replacement-plan repair field replacementPlan violated two-to-sixteen-scoped-commits.",
  ]);
  assert.deepEqual(projected.nextActions, [{ type: "resume", action: null }]);
  assert.equal(rejected.activeTurn, null);
  assert.deepEqual(rejected.pipelineState, paused.pipelineState);
  assert.deepEqual(rejected.counters, paused.counters);
  assert.deepEqual(turns.slice(turnOffset), [
    ["worker", "effective-plan", "read-only"],
  ]);
  const rejectionTransitions = f.transitions.slice(transitionOffset);
  for (const { patch } of rejectionTransitions) {
    if (patch?.pipelineState)
      assert.deepEqual(
        patch.pipelineState.effectivePlanRevisions,
        paused.pipelineState.effectivePlanRevisions,
      );
  }
  assert.doesNotMatch(
    JSON.stringify([
      rejected.pause,
      planExecutionPipeline.projections.status(rejected),
      rejectionTransitions,
    ]),
    /redaction witness|Keep this draft private|Invalid (?:commit|effective) plan/u,
  );
  await git.assertUnchanged(snapshot);
  assert.equal(captured.size, 0);
  assert.equal(restored.size, 0);
  assert.equal(commits(), 0);

  const retryTurnOffset = turns.length;
  const resumed = await f.run({}, null);
  assert.deepEqual(turns.slice(retryTurnOffset, retryTurnOffset + 4), [
    ["worker", "effective-plan", "read-only"],
    ["worker", "effective-plan", "read-only"],
    ["worker", "effective-plan", "read-only"],
    ["reviewer", "effective-plan", "read-only"],
  ]);
  assert.equal(
    resumed.pipelineState.workflowState,
    "DONE",
    JSON.stringify(resumed.pause),
  );
  assert.equal(commits(), 2);
  assert.equal(captured.size, 1);
  assert.deepEqual(
    resumed.pipelineState.effectivePlanRevisions.revisions[0],
    proposal,
  );
  assert.equal(
    resumed.pipelineState.effectivePlanRevisions.revisions[1].reports.length,
    3,
  );
  assert.equal(
    resumed.pipelineState.commitSizeAssessment.lineages[0].attempts.length,
    1,
  );
});

function withoutCandidateFindingScope(pipelineState) {
  const { findingFingerprints: _scope, ...candidateReviewResult } =
    pipelineState.candidateReviewResult;
  return { ...pipelineState, candidateReviewResult };
}

async function roundTripRepairPause(t, saved) {
  const f = await repairPauseStore(
    t,
    saved,
    planExecutionPipeline.stateVersion,
  );
  const { store, lease, stateRoot, statePath, eventsPath, readBytes } = f;
  const { runId } = f.state;
  const actionsPath = join(stateRoot, "actions");
  async function readActions() {
    const entries = await readdir(actionsPath, {
      recursive: true,
      withFileTypes: true,
    }).catch((error) => {
      if (error.code === "ENOENT") return [];
      throw error;
    });
    return new Map(
      await Promise.all(
        entries.map(async (entry) => {
          const path = join(entry.parentPath, entry.name);
          return [path, entry.isFile() ? await readFile(path) : null];
        }),
      ),
    );
  }
  const patch = { pipelineState: saved.pipelineState, pause: saved.pause };
  const { proposalFingerprint, ...unbound } = saved.pause;
  const invalidPauses = [
    { ...unbound, proposalFingerprint: "0".repeat(proposalFingerprint.length) },
    unbound,
  ];
  const invalid = invalidRepairPause(
    "Invalid exhausted replacement proposal pause.",
  );
  const before = await readBytes();
  const beforeActions = await readActions();
  for (const pause of invalidPauses) {
    await assert.rejects(
      store.transitionRun(lease, { ...patch, pause }),
      invalid,
    );
    assert.deepEqual(await readBytes(), before);
    assert.deepEqual(await readActions(), beforeActions);
  }
  const direct = await store.transitionRun(lease, patch);
  assert.equal(direct.schemaVersion, RUN_STATE_SCHEMA_VERSION);
  assert.equal(direct.pipelineStateVersion, planExecutionPipeline.stateVersion);
  assert.deepEqual(direct.pause, saved.pause);
  assert.deepEqual(direct.pipelineState, saved.pipelineState);
  const request = await store.requestOperatorStop({
    runId,
    expectedRevision: direct.revision,
    kind: "pause_requested",
    idempotencyKey: "retain-repair-pause",
  });
  const pending = await store.loadRun(runId);
  const { patch: settled } = stopSettlement(pending, patch, null);
  const pendingBytes = await readBytes();
  const pendingActions = await readActions();
  assert.ok(pendingActions.size > 0);
  const misplacedFingerprint = invalidRepairPause(
    "An operator pause cannot carry a proposal fingerprint.",
  );
  const invalidRetained = invalidPauses.map((pause) => [
    {
      ...settled.pause,
      operatorResume: { ...settled.pause.operatorResume, pause },
    },
    invalid,
  ]);
  invalidRetained.push([
    { ...settled.pause, proposalFingerprint },
    misplacedFingerprint,
  ]);
  for (const [pause, refused] of invalidRetained) {
    await assert.rejects(
      store.completeOperatorStop(lease, {
        requestId: request.requestId,
        patch: { ...settled, pause },
      }),
      refused,
    );
    assert.deepEqual(await readBytes(), pendingBytes);
    assert.deepEqual(await readActions(), pendingActions);
  }
  const retained = await store.completeOperatorStop(lease, {
    requestId: request.requestId,
    patch: settled,
  });
  await lease.release();
  const cold = f.open();
  assert.deepEqual(await cold.loadRun(runId), retained);
  assert.deepEqual(retained.pause.operatorResume.pause, saved.pause);
  const restorationLease = await cold.acquireRunLease(runId);
  let restored;
  try {
    restored = await cold.transitionRun(
      restorationLease,
      restoreOperatorPause(retained),
    );
  } finally {
    await restorationLease.release();
  }
  assert.deepEqual(restored.pause, direct.pause);
  assert.deepEqual(restored.pipelineState, direct.pipelineState);
  assert.deepEqual(restored.counters, direct.counters);

  const [, exactEvents] = await readBytes();
  const events = exactEvents.trimEnd().split("\n");
  const first = JSON.parse(events[0]);
  await writeFile(statePath, JSON.stringify(first.state));
  const replayed = await f.open().loadRun(runId);
  assert.deepEqual(replayed, restored);
  assert.equal((await readBytes())[1], exactEvents);
  const existingActions = await readActions();
  const floor = invalidRepairPause(
    "requires envelope 33 and execution state 49",
  );
  const belowMinimum = [
    [31, 49],
    [33, 47],
  ];
  for (const [envelope, execution] of belowMinimum) {
    const predecessor = atRepairVersions(
      {
        ...first.state,
        pipelineState: withoutCandidateFindingScope(first.state.pipelineState),
      },
      envelope,
      execution,
    );
    const stateBytes = JSON.stringify(predecessor);
    const eventBytes = `${JSON.stringify({
      ...first,
      schemaVersion: envelope,
      state: predecessor,
    })}\n`;
    await writeFile(statePath, stateBytes);
    await writeFile(eventsPath, eventBytes);
    const writer = f.open();
    const lease = await writer.acquireRunLease(runId);
    try {
      for (const pause of [direct.pause, retained.pause]) {
        await assert.rejects(
          writer.transitionRun(lease, {
            pipelineState: withoutCandidateFindingScope(patch.pipelineState),
            pause,
          }),
          floor,
        );
        assert.deepEqual(await readBytes(), [stateBytes, eventBytes]);
        assert.deepEqual(await readActions(), existingActions);
      }
    } finally {
      await lease.release();
    }
  }

  for (const checkpoint of [direct, retained]) {
    const index = checkpoint.revision - 1;
    const event = JSON.parse(events[index]);
    const invalidCheckpoints =
      checkpoint === direct
        ? invalidPauses.map((pause) => [pause, invalid])
        : invalidRetained;
    for (const [bad, refused] of [
      ...belowMinimum.map(([envelope, execution]) => [
        atRepairVersions(
          {
            ...checkpoint,
            pipelineState: withoutCandidateFindingScope(
              checkpoint.pipelineState,
            ),
          },
          envelope,
          execution,
        ),
        floor,
      ]),
      ...invalidCheckpoints.map(([pause, refused]) => [
        { ...checkpoint, pause },
        refused,
      ]),
    ]) {
      const eventBytes = [
        ...events.slice(0, index),
        JSON.stringify({
          ...event,
          schemaVersion: bad.schemaVersion,
          state: bad,
        }),
        "",
      ].join("\n");
      await writeFile(eventsPath, eventBytes);
      for (const stateBytes of [
        JSON.stringify(bad),
        JSON.stringify(JSON.parse(events[index - 1]).state),
      ]) {
        await writeFile(statePath, stateBytes);
        const reader = f.open();
        await assert.rejects(
          reader.requestOperatorStop({
            runId,
            expectedRevision: checkpoint.revision,
            kind: "cancel_requested",
            idempotencyKey: "refuse-invalid-repair-pause",
          }),
          refused,
        );
        assert.deepEqual(await readBytes(), [stateBytes, eventBytes]);
        assert.deepEqual(await readActions(), existingActions);
      }
    }
  }
  return replayed;
}

async function migrateCumulativeRepairPause(t, saved, envelope) {
  const pipelineState = withoutCandidateFindingScope(saved.pipelineState);
  const { store, open, lease, statePath, eventsPath, readBytes } =
    await repairPauseStore(t, { ...saved, pipelineState }, 49);
  const direct = await store.transitionRun(lease, {
    pipelineState,
    pause: saved.pause,
  });
  await lease.release();
  const [, journal] = await readBytes();
  const prefix = journal.replace(/[^\n]+/gu, (line) => {
    const event = JSON.parse(line);
    return JSON.stringify({
      ...event,
      schemaVersion: envelope,
      state: atRepairVersions(event.state, envelope, 49),
    });
  });
  const predecessor = atRepairVersions(direct, envelope, 49);
  const snapshot = JSON.stringify(predecessor);
  const { runId } = predecessor;
  await writeFile(eventsPath, prefix);
  await writeFile(statePath, snapshot);

  const cold = open();
  assert.deepEqual(await cold.loadRun(runId), predecessor);
  assert.deepEqual(await readBytes(), [snapshot, prefix]);
  const request = await cold.requestOperatorStop({
    runId,
    expectedRevision: predecessor.revision,
    kind: "pause_requested",
    idempotencyKey: "pause-before-scoped-finding-evidence",
  });
  const pending = await open().loadRun(runId);
  assert.equal(pending.schemaVersion, envelope);
  assert.equal(pending.pipelineStateVersion, 49);
  assert.equal(pending.revision, request.revision);
  assert.deepEqual(await cold.loadStopCheckpoint(runId), predecessor);
  const [, stopPrefix] = await readBytes();
  assert.ok(stopPrefix.startsWith(prefix));

  const migrationLease = await cold.acquireRunLease(runId);
  let retained;
  try {
    const migrated = await cold.migrateRun(
      migrationLease,
      preparePipelineMigration(pending, planExecutionPipeline),
      {
        activity: {
          actor: "runner",
          phase: "runtime",
          kind: "migrated",
          message: "Migrated the repair pause.",
        },
      },
    );
    assert.deepEqual(migrated, {
      ...atRepairVersions(
        pending,
        RUN_STATE_SCHEMA_VERSION,
        planExecutionPipeline.stateVersion,
      ),
      revision: pending.revision + 1,
      updatedAt: migrated.updatedAt,
    });
    const { patch } = stopSettlement(
      migrated,
      { pipelineState: migrated.pipelineState, pause: migrated.pause },
      null,
    );
    retained = await cold.completeOperatorStop(migrationLease, {
      requestId: request.requestId,
      patch,
    });
  } finally {
    await migrationLease.release();
  }
  assert.deepEqual(retained.pause.operatorResume.pause, predecessor.pause);
  const [, migratedJournal] = await readBytes();
  assert.ok(migratedJournal.startsWith(stopPrefix));
  await writeFile(statePath, snapshot);
  assert.deepEqual(await open().loadRun(runId), retained);
  assert.equal((await readBytes())[1], migratedJournal);
}
