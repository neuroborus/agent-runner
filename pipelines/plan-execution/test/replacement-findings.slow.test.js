import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import test from "node:test";

import { planExecutionPipeline } from "../src/index.js";
import {
  findingDisputeState,
  retainReplacementFindingAccounting,
} from "../src/replacement-findings.js";
import {
  createFindingOverrideBatch,
  createFixture,
  finalizationPassed,
  findingArbitration,
  hash,
  implementationCompleted,
  reconsideration,
  repairPauseStore,
  resolution,
  reviewFindings,
  withoutFindingHistory,
} from "./support/index.js";

test("append and cold replay protect historical finding decisions", async (t) => {
  const findings = reviewFindings("R1");
  const fix = resolution({ id: "R1", decision: "FIX" });
  const f = await createFixture(t, {
    runId: "11111111-1111-4111-8111-111111111111",
    arbiter: [findingArbitration("REVIEWER_CORRECT")],
    workReviewer: [findings, findings, reconsideration("UPHOLD", "R1")],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      fix,
      resolution({ id: "R1", decision: "DISPUTE" }),
      fix,
    ],
  });
  const transition = f.runtime.transition.bind(f.runtime);
  f.runtime.transition = (patch, options) => {
    const before = f.currentRun;
    planExecutionPipeline.assertProposedTransition(
      before,
      { ...before, ...patch },
      options.activity,
    );
    return transition(patch, options);
  };
  const paused = await f.run({
    maxFixRoundsPerStep: 1,
    maxDisputesPerFinding: 1,
  });
  assert.equal(paused.pause?.reason, "fix_limit_reached");
  const pipelineState = paused.pipelineState;
  const [recorded] = pipelineState.findingHistory.decisions;
  assert.deepEqual(recorded.sameFindingRounds, { R1: 1 });
  assert.deepEqual(recorded.disputeCounts, { R1: 1 });
  assert.equal(recorded.disputeHistory[0].direction, "UPHOLD");
  assert.equal(recorded.findingArbitrations[0].direction, "REVIEWER_CORRECT");

  await t.test(
    "a returning finding restores its decisions at working capacity",
    async (t) => {
      const { findings: batch } = reviewFindings(
        ...Array.from({ length: 32 }, (_, index) => `R${index + 2}`),
      );
      const [pending] = batch;
      const [returning] = pipelineState.findings;
      const { store, open, lease, state } = await repairPauseStore(
        t,
        { ...paused, pipelineState: withoutFindingHistory(pipelineState) },
        planExecutionPipeline.stateVersion,
      );
      await store.transitionRun(lease, { pipelineState, pause: paused.pause });
      const full = {
        ...pipelineState,
        findings: [pending],
        previousFindings: batch,
        pendingDisputes: [
          {
            findingId: pending.id,
            reason: "The active dispute remains open.",
            evidence: ["Inspected the relevant source."],
          },
        ],
        disputeCounts: Object.fromEntries(batch.map(({ id }) => [id, 1])),
        disputeHistory: batch.map(({ id }) => ({
          ...recorded.disputeHistory[0],
          findingId: id,
        })),
        findingArbitrations: batch.map(({ id }) => ({
          ...recorded.findingArbitrations[0],
          findingId: id,
        })),
      };
      const before = await store.transitionRun(lease, { pipelineState: full });
      const projected = retainReplacementFindingAccounting(
        before.pipelineState,
        {
          ...before.pipelineState,
          findings: [returning, pending],
          previousFindings: [returning, pending],
        },
      );
      for (const entries of [
        Object.keys(projected.disputeCounts),
        projected.disputeHistory.map(({ findingId }) => findingId),
        projected.findingArbitrations.map(({ findingId }) => findingId),
      ]) {
        assert.equal(entries.length, 32);
        assert.ok(entries.includes(returning.id));
        assert.ok(entries.includes(pending.id));
      }
      const displaced = batch.find(
        ({ id }) => !Object.hasOwn(projected.disputeCounts, id),
      );
      assert.ok(displaced);
      assert.equal(
        findingDisputeState(projected, displaced).disputeCounts[displaced.id],
        1,
      );
      assert.deepEqual(projected.pendingDisputes, full.pendingDisputes);
      const accepted = await store.transitionRun(lease, {
        pipelineState: projected,
      });
      planExecutionPipeline.workflow.validateRun(accepted);
      await lease.release();
      assert.deepEqual(await open().loadRun(state.runId), accepted);
    },
  );

  const { store, open, lease, eventsPath, readBytes } = await repairPauseStore(
    t,
    { ...paused, pipelineState: withoutFindingHistory(pipelineState) },
    50,
  );
  const saved = await store.transitionRun(lease, {
    pipelineState,
    pause: paused.pause,
  });
  const invalid =
    /Historical finding decisions require matching recorded dispositions/u;
  const unsupported = [
    {
      ...recorded,
      id: "R2",
      sameFindingRounds: { R2: 1 },
      disputeCounts: {},
      disputeHistory: [],
      findingArbitrations: [],
    },
    { ...recorded, fingerprint: hash("another finding payload") },
    { ...recorded, sameFindingRounds: { R1: 2 } },
    {
      ...recorded,
      disputeHistory: [
        { ...recorded.disputeHistory[0], direction: "WITHDRAW" },
      ],
    },
    {
      ...recorded,
      findingArbitrations: [
        {
          findingId: "R1",
          direction: "REVIEWER_CORRECT",
          rationale: "Unrecorded arbitration.",
        },
      ],
    },
    { ...recorded, sameFindingRounds: {} },
    { ...recorded, disputeHistory: [] },
    { ...recorded, findingArbitrations: [] },
  ].map((decision) => ({
    ...pipelineState,
    findingHistory: { ...pipelineState.findingHistory, decisions: [decision] },
  }));
  unsupported.push(withoutFindingHistory(pipelineState));
  const before = await readBytes();
  for (const proposed of unsupported) {
    await assert.rejects(
      store.transitionRun(lease, { pipelineState: proposed }),
      invalid,
    );
    assert.deepEqual(await readBytes(), before);
  }
  await lease.release();
  assert.deepEqual(await open().loadRun(saved.runId), saved);

  const last = JSON.parse(before[1].trimEnd().split("\n").at(-1));
  const recordedAt = new Date(Date.parse(last.recordedAt) + 1).toISOString();
  for (const proposed of unsupported) {
    const revision = saved.revision + 1;
    const event = {
      ...last,
      recordedAt,
      revision,
      state: {
        ...saved,
        pipelineState: proposed,
        updatedAt: recordedAt,
        revision,
      },
    };
    await writeFile(eventsPath, `${before[1]}${JSON.stringify(event)}\n`);
    await assert.rejects(
      open().loadRun(saved.runId),
      (error) =>
        error.code === "ERR_INVALID_EVENT_LOG" &&
        invalid.test(error.cause?.message),
    );
  }
});

test("a full candidate override batch survives strict append and cold replay of a separate terminal grant", async (t) => {
  const {
    paused,
    overrideTransition: { patch, options },
  } = await createFindingOverrideBatch(t, { fullBatch: true });
  const {
    store,
    open,
    lease,
    state: before,
  } = await repairPauseStore(
    t,
    {
      ...paused,
      pipelineState: withoutFindingHistory(paused.pipelineState),
    },
    50,
  );
  await store.transitionRun(lease, {
    pipelineState: paused.pipelineState,
    pause: paused.pause,
  });
  const forged = structuredClone(patch);
  forged.pipelineState.findingHistory.overrides[0].fingerprint =
    hash("unreviewed content");
  await assert.rejects(
    store.transitionRun(lease, forged, options),
    /Retained finding grants require saved dispositions/u,
  );
  const appended = await store.transitionRun(lease, patch, options);
  await lease.release();
  assert.deepEqual(await open().loadRun(before.runId), appended);
});
