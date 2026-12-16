import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { createRunStore } from "../../../src/state/index.js";
import {
  COMMIT_SIZE_ASSESSMENT_SCHEMA,
  recordCommitSizeDecision,
  reserveCommitSizeAssessment,
} from "../src/commit-size-assessment.js";
import { planExecutionPipeline } from "../src/index.js";
import { createReplacementCoordinator } from "../src/replacement-execution.js";
import {
  createFixture,
  overflowingReplacementPlan,
  sizeAssessmentPlan,
} from "./support/index.js";

// Publishes a pending reservation through a strict store, as left by a caller
// interrupted before the assessment invocation.
async function pendingReservationStore(t, plan) {
  let pending;
  const f = await createFixture(t, {
    mode: "combined",
    plan,
    runId: "11111111-1111-4111-8111-111111111111",
    onTransition(run) {
      if (
        run.pipelineState.commitSizeAssessment.lineages[0]?.attempts[0]
          ?.result === null
      ) {
        pending = structuredClone(run);
        throw new Error("Interrupted before assessment invocation");
      }
    },
  });
  const measurement = {
    changedPaths: ["source.js"],
    changedLines: 2701,
    binaryPaths: [],
    gitlinkPaths: [],
  };
  f.runtime.git.measureChanges = async ({
    baseHead,
    expectedContentFingerprint,
  }) => ({
    ...measurement,
    baseHead,
    contentFingerprint: expectedContentFingerprint,
  });
  await assert.rejects(f.run(), /Interrupted before assessment invocation/u);
  const stateRoot = await mkdtemp(join(tmpdir(), "assessment-store-"));
  const context = { f, stateRoot, lease: null };
  t.after(async () => {
    await context.lease?.release();
    await rm(stateRoot, { recursive: true, force: true });
  });
  const initial = createRunStore({ stateRoot });
  const created = await initial.createRun({
    runId: pending.runId,
    pipelineId: "plan-execution",
    pipelineStateVersion: planExecutionPipeline.stateVersion,
    projectPath: f.projectPath,
    taskPath: f.taskPath,
    roles: pending.roles,
    hashes: pending.hashes,
    counters: pending.counters,
    childSessions: pending.sessionLineage.children,
    pipelineState: pending.pipelineState,
  });
  await created.lease.release();
  const store = createRunStore({ stateRoot });
  const saved = await store.loadRun(created.state.runId);
  context.lease = await store.acquireRunLease(saved.runId);
  const reservation = structuredClone(saved.pipelineState.commitSizeAssessment);
  assert.deepEqual(reservation, pending.pipelineState.commitSizeAssessment);
  const [attempt] = reservation.lineages[0].attempts;
  assert.equal(attempt.result, null);
  return { ...context, store, created, saved, reservation, attempt };
}

test("cold pending size assessment continues its durable reservation through the strict store", async (t) => {
  const setup = await pendingReservationStore(t);
  const { f, store, lease, created, reservation, attempt } = setup;
  let { saved } = setup;
  // This is the actual guard that rejected the original caller before invocation.
  await assert.rejects(
    store.transitionRun(lease, { pipelineState: saved.pipelineState }),
    { code: "ERR_EMPTY_RUN_TRANSITION" },
  );
  let invocations = 0;
  let publications = 0;
  const coordinator = createReplacementCoordinator({
    state: () => saved.pipelineState,
    run: () => saved,
    async transition(pipelineState) {
      publications++;
      saved = await store.transitionRun(lease, { pipelineState });
    },
    runtime: { git: { measureChanges: f.runtime.git.measureChanges } },
    async runRole(role, schema, prompt, options) {
      invocations++;
      assert.equal(role, "reviewer");
      assert.equal(schema, COMMIT_SIZE_ASSESSMENT_SCHEMA);
      assert.equal(options.checkpoint, "commit-size:1:1");
      const data = JSON.parse(
        /Assessment binding \(data\):\n([^\n]+)/u.exec(prompt(""))[1],
      );
      assert.deepEqual(data.binding, attempt.binding);
      assert.deepEqual(saved.pipelineState.commitSizeAssessment, reservation);
      assert.equal(publications, 0);
      return {
        bindingFingerprint: data.bindingFingerprint,
        decision: "ATOMIC",
        reason: "The reader and writer share one indivisible format change.",
        replacementPlan: "",
      };
    },
  });
  assert.equal(await coordinator.advance(), "again");
  assert.equal(invocations, 1);
  assert.equal(publications, 1);
  const settled = await store.loadRun(saved.runId);
  const ledger = settled.pipelineState.commitSizeAssessment;
  assert.equal(ledger.lineages.length, 1);
  assert.equal(ledger.lineages[0].attempts.length, 1);
  assert.deepEqual(ledger.lineages[0].attempts[0].binding, attempt.binding);
  assert.equal(
    ledger.lineages[0].attempts[0].result.reason,
    "The reader and writer share one indivisible format change.",
  );
  assert.equal(ledger.lineages[0].attempts[0].result.decision, "ATOMIC");
  assert.equal((await store.loadRunHistory(saved.runId)).events.length, 2);
  assert.deepEqual(settled, saved);
  assert.deepEqual(settled.roles, created.state.roles);
  assert.deepEqual(settled.hashes, created.state.hashes);
  assert.deepEqual(settled.counters, created.state.counters);
  assert.deepEqual(settled.pipelineState, {
    ...created.state.pipelineState,
    commitSizeAssessment: ledger,
  });
  assert.equal(settled.pipelineState.pendingCommit, null);
  assert.deepEqual(settled.pipelineState.replacementExecution.separations, []);
  assert.deepEqual(settled.pipelineState.effectivePlanRevisions.revisions, []);
  assert.equal(await coordinator.advance(), "continue");
  assert.equal(invocations, 1);
  assert.equal(publications, 1);
});

test("cold rejected size output pauses at its durable reservation and an explicit resume settles it once", async (t) => {
  const setup = await pendingReservationStore(t);
  const { f, stateRoot, store, lease, created, reservation, attempt } = setup;
  let { saved } = setup;
  const rejected = "DO_NOT_PERSIST_REJECTED_SIZE_PAYLOAD";
  const reservationBytes = JSON.stringify(reservation);
  let invocations = 0;
  let publications = 0;
  const publish = async (patch) => {
    publications++;
    saved = await store.transitionRun(
      lease,
      patch,
      {},
      { validate: planExecutionPipeline.workflow.validateRun },
    );
  };
  const coordinator = (respond) =>
    createReplacementCoordinator({
      state: () => saved.pipelineState,
      run: () => saved,
      transition: (pipelineState) => publish({ pipelineState }),
      pause: (reason, details) =>
        publish({
          pipelineState: {
            ...saved.pipelineState,
            workflowState: "WAITING_FOR_USER",
          },
          pause: { ...details, reason },
        }),
      runtime: { git: { measureChanges: f.runtime.git.measureChanges } },
      async runRole(role, schema, prompt, options) {
        invocations++;
        assert.equal(role, "reviewer");
        assert.equal(schema, COMMIT_SIZE_ASSESSMENT_SCHEMA);
        assert.equal(options.checkpoint, "commit-size:1:1");
        const data = JSON.parse(
          /Assessment binding \(data\):\n([^\n]+)/u.exec(prompt(""))[1],
        );
        assert.deepEqual(data.binding, attempt.binding);
        assert.equal(
          JSON.stringify(saved.pipelineState.commitSizeAssessment),
          reservationBytes,
        );
        return respond(data);
      },
    });
  const resumeState = saved.pipelineState.workflowState;
  assert.equal(
    await coordinator((data) => ({
      bindingFingerprint: data.bindingFingerprint,
      decision: "SPLIT",
      reason: rejected,
      replacementPlan: `## Commit 1: feat(reader): add the reader\n\n${rejected}\n`,
    })).advance(),
    "stop",
  );
  assert.equal(invocations, 1);
  assert.equal(publications, 1);
  const fresh = () => createRunStore({ stateRoot });
  const paused = await fresh().loadRun(saved.runId);
  planExecutionPipeline.workflow.validateRun(paused);
  assert.deepEqual(paused, saved);
  assert.equal(
    JSON.stringify(paused.pipelineState.commitSizeAssessment),
    reservationBytes,
  );
  assert.deepEqual(paused.pause, {
    reason: "effective_plan_output_invalid",
    code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
    explanation: paused.pause.explanation,
    evidence: [
      "Commit-size assessment field replacementPlan violated two-to-sixteen-scoped-commits.",
    ],
    resumeState,
  });
  assert.deepEqual(paused.pipelineState, {
    ...created.state.pipelineState,
    workflowState: "WAITING_FOR_USER",
  });
  assert.deepEqual(paused.counters, created.state.counters);
  const history = await fresh().loadRunHistory(saved.runId);
  assert.equal(history.events.length, 2);
  assert.equal(history.events.at(-1).state.pause.reason, paused.pause.reason);
  assert.doesNotMatch(
    JSON.stringify([paused, history]),
    new RegExp(rejected, "u"),
  );
  assert.doesNotThrow(() =>
    planExecutionPipeline.validateResumeAction(paused, null),
  );

  await publish({
    pipelineState: { ...saved.pipelineState, workflowState: resumeState },
    pause: null,
  });
  assert.equal(
    await coordinator((data) => ({
      bindingFingerprint: data.bindingFingerprint,
      decision: "ATOMIC",
      reason: "The reader and writer share one indivisible format change.",
      replacementPlan: "",
    })).advance(),
    "again",
  );
  assert.equal(invocations, 2);
  assert.equal(publications, 3);
  const settled = await fresh().loadRun(saved.runId);
  planExecutionPipeline.workflow.validateRun(settled);
  assert.deepEqual(settled, saved);
  const [lineage] = settled.pipelineState.commitSizeAssessment.lineages;
  assert.equal(lineage.attempts.length, 1);
  assert.deepEqual(lineage.attempts[0].binding, attempt.binding);
  assert.equal(lineage.attempts[0].result.decision, "ATOMIC");
  assert.equal((await fresh().loadRunHistory(saved.runId)).events.length, 4);
  assert.deepEqual(settled.pipelineState.effectivePlanRevisions.revisions, []);
  assert.deepEqual(settled.pipelineState.replacementExecution.separations, []);
});

test("cold replay keeps an overflowing split receipt and continues unsplit", async (t) => {
  const { f, stateRoot, store, lease, saved, reservation, attempt } =
    await pendingReservationStore(t, sizeAssessmentPlan);
  const { settings } = saved.pipelineState;
  const { bindingFingerprint } = reserveCommitSizeAssessment(
    reservation,
    attempt.binding,
    settings,
    { reconciled: true, commitPending: false },
  );
  const receipt = {
    bindingFingerprint,
    decision: "SPLIT",
    reason: "Separate the parser from the switch to its callers.",
    replacementPlan: overflowingReplacementPlan,
  };
  const journaled = await store.transitionRun(
    lease,
    {
      pipelineState: {
        ...saved.pipelineState,
        commitSizeAssessment: recordCommitSizeDecision(
          reservation,
          attempt.binding,
          receipt,
          settings,
        ),
      },
    },
    {},
    { validate: planExecutionPipeline.workflow.validateRun },
  );
  const coldStore = createRunStore({ stateRoot });
  const loaded = await coldStore.loadRun(journaled.runId);
  planExecutionPipeline.workflow.validateRun(loaded);
  assert.deepEqual(loaded, journaled);
  const coordinator = createReplacementCoordinator({
    state: () => loaded.pipelineState,
    run: () => loaded,
    transition: () =>
      assert.fail("A journaled overflow attempted publication."),
    pause: () => assert.fail("A journaled overflow paused."),
    runtime: { git: { measureChanges: f.runtime.git.measureChanges } },
    runRole: () => assert.fail("A journaled overflow invoked a role."),
  });
  assert.equal(await coordinator.advance(), "continue");
  const settled = await coldStore.loadRun(loaded.runId);
  assert.deepEqual(settled, journaled);
  assert.deepEqual(settled.pipelineState.effectivePlanRevisions.revisions, []);
  const [lineage] = settled.pipelineState.commitSizeAssessment.lineages;
  assert.equal(
    JSON.stringify(lineage.attempts[0].result),
    JSON.stringify(receipt),
  );
  assert.equal((await coldStore.loadRunHistory(loaded.runId)).events.length, 2);
  const { refinementProgress } =
    planExecutionPipeline.projections.status(settled);
  const [entry] = refinementProgress.originalSteps;
  assert.equal(entry.reasonWithheld, true);
  assert.equal(entry.reason, null);
  assert.deepEqual(entry.proposedReplacements, []);
});
