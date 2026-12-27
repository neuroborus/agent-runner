import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { main } from "../../../src/cli.js";
import { createMcpControlPlane } from "../../../src/mcp/index.js";
import { createRunStore } from "../../../src/state/index.js";

import { attachOutputExhaustion } from "../../../test/support/output-exhaustion.js";

import {
  COMMIT_SIZE_ASSESSMENT_SCHEMA,
  recordCommitSizeDecision,
  reserveCommitSizeAssessment,
} from "../src/commit-size-assessment.js";
import { currentSplitExceedsEffectivePlan } from "../src/effective-plan.js";
import { planExecutionPipeline } from "../src/index.js";
import { effectivePlanAuthority } from "../src/plan-position.js";
import { createReplacementCoordinator } from "../src/replacement-execution.js";
import {
  createFixture,
  createReplacementWorkflowFixture as fixture,
  overflowingReplacementPlan,
  replacementPlan,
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

test("output exhaustion preserves each refinement checkpoint for fresh reconstruction", async (t) => {
  const pauses = [
    { role: "reviewer", checkpoint: "commit-size:read-only:commit-size:1:1" },
    {
      role: "worker",
      checkpoint: "effective-plan:read-only:effective-plan:1:CHECK_AND_FIX",
    },
    { role: "worker", checkpoint: "revision-validation:read-only:bootstrap" },
  ];
  const { f, captured, commits } = await fixture(t, {
    exhaustPhase: ["commit-size", "effective-plan", "revision-validation"],
  });
  attachOutputExhaustion(f);
  // Each pause is reconstructed by a fresh continuation in real workflow order.
  for (const expected of pauses) {
    const paused = await f.run();
    assert.equal(paused.pause.reason, "output_exhausted");
    assert.deepEqual(
      { role: paused.pause.role, checkpoint: paused.pause.checkpoint },
      expected,
    );
    assert.equal(paused.activeTurn, null);
    assert.equal(commits(), 0);
    assert.equal(captured.size, 0);
    for (const patch of [
      { role: "arbiter" },
      { checkpoint: `${paused.pause.checkpoint}:unknown` },
    ])
      assert.throws(
        () =>
          planExecutionPipeline.workflow.validateRun({
            ...paused,
            pause: { ...paused.pause, ...patch },
          }),
        /Invalid output-exhaustion pause/u,
      );
  }
  const resumed = await f.run();
  assert.equal(resumed.pipelineState.workflowState, "DONE");
  assert.equal(commits(), 2);
  assert.equal(captured.size, 1);
  assert.equal(
    resumed.pipelineState.commitSizeAssessment.lineages[0].attempts.length,
    1,
  );
});

// Rejects the first size-assessment turn after its reservation is published and
// records the durable authority that the rejection must leave untouched.
function rejectFirstSizeAssessment(f, reject) {
  const observed = { calls: 0, before: null };
  for (const adapter of Object.values(f.runtime.adapters)) {
    const run = adapter.run;
    adapter.run = async (request) => {
      if (request.schema !== COMMIT_SIZE_ASSESSMENT_SCHEMA) return run(request);
      observed.calls++;
      if (observed.calls > 1) return run(request);
      observed.before = structuredClone(f.currentRun);
      return reject(await run(request));
    };
  }
  return observed;
}

function assertSizeOutputPause(paused, observed, resumeState, evidence) {
  const before = observed.before.pipelineState;
  assert.equal(paused.pause.reason, "effective_plan_output_invalid");
  assert.equal(paused.pause.code, "ERR_INVALID_PLAN_EXECUTION_OUTPUT");
  assert.equal(paused.pause.resumeState, resumeState);
  assert.deepEqual(paused.pause.evidence, evidence);
  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.activeTurn, null);
  const [lineage] = paused.pipelineState.commitSizeAssessment.lineages;
  assert.equal(lineage.attempts.length, 1);
  assert.equal(lineage.attempts[0].result, null);
  assert.deepEqual(
    paused.pipelineState.commitSizeAssessment,
    before.commitSizeAssessment,
  );
  assert.deepEqual(paused.pipelineState.effectivePlanRevisions.revisions, []);
  assert.deepEqual(
    paused.pipelineState.replacementExecution,
    before.replacementExecution,
  );
  assert.deepEqual(paused.counters, observed.before.counters);
  assert.deepEqual(paused.pipelineState.findings, before.findings);
  assert.deepEqual(
    paused.pipelineState.repositoryBaseline,
    before.repositoryBaseline,
  );
  assert.doesNotThrow(() =>
    planExecutionPipeline.validateResumeAction(paused, null),
  );
}

for (const [mode, resumeState] of [
  ["lazy", "CHECK_AND_FIX"],
  ["independent", "REVIEW"],
  ["combined", "CHECK_AND_FIX"],
]) {
  test(`${mode} pauses a semantically invalid size assessment at its exact reservation`, async (t) => {
    const { f, captured, commits } = await fixture(t, {
      mode,
      atomicAssessment: mode === "lazy",
    });
    const observed = rejectFirstSizeAssessment(f, (response) => ({
      ...response,
      structured: {
        ...response.structured,
        bindingFingerprint: "f".repeat(64),
      },
    }));
    const paused = await f.run();
    assertSizeOutputPause(paused, observed, resumeState, [
      "Commit-size assessment field bindingFingerprint violated matches-binding.",
    ]);
    assert.equal(commits(), 0);
    assert.equal(captured.size, 0);
    if (mode === "combined") return;
    const resumed = await f.run();
    assert.equal(
      resumed.pipelineState.workflowState,
      "DONE",
      JSON.stringify(resumed.pause),
    );
    assert.equal(observed.calls, 2);
    const [lineage] = resumed.pipelineState.commitSizeAssessment.lineages;
    assert.equal(lineage.attempts.length, 1);
    assert.deepEqual(
      lineage.attempts[0].binding,
      paused.pipelineState.commitSizeAssessment.lineages[0].attempts[0].binding,
    );
    assert.equal(
      lineage.attempts[0].result.decision,
      mode === "lazy" ? "ATOMIC" : "SPLIT",
    );
    assert.equal(commits(), mode === "lazy" ? 1 : 2);
    assert.equal(captured.size, mode === "lazy" ? 0 : 1);
  });
}

test("a classified provider size-assessment failure pauses with redacted public status", async (t) => {
  const marker = "DO_NOT_PERSIST_SIZE_PROVIDER_OUTPUT";
  const { f, captured, commits } = await fixture(t, { mode: "independent" });
  const observed = rejectFirstSizeAssessment(f, () => {
    throw Object.assign(
      new Error(`Structured output retries ran out: ${marker}`),
      {
        code: "ERR_CLAUDE_STRUCTURED_OUTPUT",
        failureClass: "structured-output",
        providerOutput: marker,
      },
    );
  });
  const paused = await f.run();
  const evidence = [
    "Commit-size assessment field result violated provider-structured-output.",
  ];
  assertSizeOutputPause(paused, observed, "REVIEW", evidence);
  assert.equal(commits(), 0);
  assert.equal(captured.size, 0);
  for (const value of [paused, f.transitions])
    assert.doesNotMatch(JSON.stringify(value), new RegExp(marker, "u"));
  const control = createMcpControlPlane({
    runner: {
      status: async () => ({ run: paused, directoryPath: f.taskPath }),
    },
    runStore: { inspectRunLeaseOwner: async () => ({ status: "none" }) },
  });
  const status = await control.runStatus({ runId: paused.runId });
  assert.doesNotMatch(JSON.stringify(status), new RegExp(marker, "u"));
  assert.equal(status.status, "WAITING_FOR_USER");
  assert.equal(status.pause.reason, "effective_plan_output_invalid");
  assert.equal(status.pause.explanation, paused.pause.explanation);
  assert.deepEqual(status.pause.evidence, evidence);
  assert.deepEqual(status.pause.nextActions, [
    { type: "resume", action: null },
  ]);
  const resumed = await f.run();
  assert.equal(resumed.pipelineState.workflowState, "DONE");
  assert.equal(observed.calls, 2);
  assert.equal(
    resumed.pipelineState.commitSizeAssessment.lineages[0].attempts.length,
    1,
  );
});

function sizeCoordinator(
  measureChanges,
  initial,
  respond,
  { canPause = false } = {},
) {
  let current = initial;
  const published = [];
  const checkpoints = [];
  const coordinator = createReplacementCoordinator({
    state: () => current.pipelineState,
    run: () => current,
    async transition(pipelineState) {
      const next = {
        ...current,
        pipelineState,
        revision: current.revision + 1,
      };
      planExecutionPipeline.workflow.validateRun(next);
      published.push(pipelineState);
      current = next;
    },
    async pause(reason, details) {
      assert.equal(canPause, true, "A settled size assessment paused.");
      const next = {
        ...current,
        pipelineState: {
          ...current.pipelineState,
          workflowState: "WAITING_FOR_USER",
        },
        revision: current.revision + 1,
        pause: { ...details, reason },
      };
      planExecutionPipeline.workflow.validateRun(next);
      current = next;
    },
    runtime: { git: { measureChanges } },
    async runRole(_role, schema, prompt, options) {
      assert.equal(schema, COMMIT_SIZE_ASSESSMENT_SCHEMA);
      checkpoints.push(options.checkpoint);
      const [, data] = /Assessment binding \(data\):\n([^\n]+)/u.exec(
        prompt(""),
      );
      return respond(JSON.parse(data));
    },
  });
  return { coordinator, published, checkpoints, current: () => current };
}

test("an overflowing split retries at the same pending reservation", async (t) => {
  const f = await createFixture(t, { plan: sizeAssessmentPlan });
  f.runtime.git.measureChanges = async () => {
    throw new Error("Interrupted before size measurement");
  };
  await assert.rejects(f.run(), /Interrupted before size measurement/u);
  const checkpoint = f.currentRun;
  const measureChanges = async ({ baseHead, expectedContentFingerprint }) => ({
    baseHead,
    contentFingerprint: expectedContentFingerprint,
    changedPaths: ["source.js"],
    changedLines: 2701,
    binaryPaths: [],
    gitlinkPaths: [],
  });
  const split = (bindingFingerprint, replacementPlan) => ({
    bindingFingerprint,
    decision: "SPLIT",
    reason: "Introduce the reader before switching its caller.",
    replacementPlan,
  });
  let originalBindingFingerprint;
  const initial = sizeCoordinator(
    measureChanges,
    checkpoint,
    ({ bindingFingerprint }) => {
      originalBindingFingerprint = bindingFingerprint;
      return split(bindingFingerprint, overflowingReplacementPlan);
    },
    { canPause: true },
  );
  assert.equal(await initial.coordinator.advance(), "stop");
  assert.deepEqual(initial.checkpoints, ["commit-size:1:1"]);
  const [reservation] = initial.published;
  assert.equal(initial.published.length, 1);
  const [attempt] = reservation.commitSizeAssessment.lineages[0].attempts;
  assert.equal(attempt.result, null);
  assert.deepEqual(reservation.effectivePlanRevisions.revisions, []);
  const paused = initial.current();
  assert.equal(paused.pause.reason, "effective_plan_output_invalid");
  assert.equal(
    paused.pause.resumeState,
    checkpoint.pipelineState.workflowState,
  );
  assert.deepEqual(paused.pause.evidence, [
    "Commit-size assessment field replacementPlan violated fits-effective-plan.",
  ]);
  assert.deepEqual(paused.pipelineState, {
    ...reservation,
    workflowState: "WAITING_FOR_USER",
  });
  planExecutionPipeline.validateResumeAction(paused, null);

  const resumed = { ...paused, pipelineState: reservation, pause: null };
  const retry = sizeCoordinator(measureChanges, resumed, (data) => {
    assert.deepEqual(data.binding, attempt.binding);
    return split(data.bindingFingerprint, replacementPlan);
  });
  assert.equal(await retry.coordinator.advance(), "again");
  assert.deepEqual(retry.checkpoints, initial.checkpoints);
  const [decision, proposal] = retry.published;
  assert.equal(retry.published.length, 2);
  assert.deepEqual(decision.commitSizeAssessment.lineages[0].attempts, [
    {
      binding: attempt.binding,
      result: split(originalBindingFingerprint, replacementPlan),
    },
  ]);
  assert.deepEqual(decision.effectivePlanRevisions.revisions, []);
  assert.equal(
    proposal.effectivePlanRevisions.revisions[0].replacementPlan,
    replacementPlan,
  );
});

// A reservation journaled before the allowance rule existed: reserve under a
// temporarily raised allowance, then restore the spent lineage.
async function pendingUnderSpentAllowance(measureChanges, checkpoint) {
  const { pipelineState } = checkpoint;
  const raised = sizeCoordinator(
    measureChanges,
    {
      ...checkpoint,
      pipelineState: { ...pipelineState, additionalFixRounds: 1 },
    },
    () => {
      throw Object.assign(new Error("Interrupted after reservation"), {
        code: "TEST_INTERRUPTED",
      });
    },
  );
  await assert.rejects(raised.coordinator.advance(), {
    code: "TEST_INTERRUPTED",
  });
  assert.deepEqual(raised.checkpoints, ["commit-size:1:2"]);
  const pending = {
    ...checkpoint,
    pipelineState: {
      ...pipelineState,
      commitSizeAssessment: raised.current().pipelineState.commitSizeAssessment,
    },
  };
  planExecutionPipeline.workflow.validateRun(pending);
  const { attempts } = pending.pipelineState.commitSizeAssessment.lineages[0];
  assert.equal(attempts.length, 2);
  assert.equal(attempts[1].result, null);
  return pending;
}

const withheldReason = "WITHHELD_SIZE_REASON separates the hidden parser.";

test("a spent proposal allowance settles unsplit and replays its pending reservation exactly", async (t) => {
  const { f, turns, captured, commits } = await fixture(t, {
    mode: "independent",
    rejectedProposals: 3,
    postCaptureLines: 2701,
  });
  // Captures the exact run that advance() measures for the first accepted
  // replacement after its lineage spent every proposal (1 + 0 + 3).
  const measureChanges = f.runtime.git.measureChanges;
  let checkpoint;
  f.runtime.git.measureChanges = async (request) => {
    if (captured.size > 0) checkpoint ??= structuredClone(f.currentRun);
    return measureChanges(request);
  };
  const result = await f.run({ maxFixRoundsPerStep: 1 });

  await t.test(
    "a spent proposal allowance settles a changed-scope replacement unsplit without another assessment",
    async () => {
      const state = result.pipelineState;
      assert.equal(state.workflowState, "DONE", JSON.stringify(result.pause));
      assert.equal(state.settings.maxFixRoundsPerStep, 1);
      // The fourth proposal spends the lineage allowance of 1 + 0 + 3.
      const acceptance = f.transitions.find(
        ({ patch }) =>
          patch?.pipelineState?.effectivePlanRevisions.revisions.at(-1)
            ?.accepted,
      ).patch.pipelineState;
      const { revisions } = state.effectivePlanRevisions;
      assert.deepEqual(
        revisions.map(({ accepted }) => accepted),
        [false, false, false, true],
      );
      assert.equal(
        new Set(revisions.map((entry) => entry.replacementPlan)).size,
        4,
      );
      assert.deepEqual(revisions, acceptance.effectivePlanRevisions.revisions);
      assert.deepEqual(
        state.commitSizeAssessment,
        acceptance.commitSizeAssessment,
      );
      assert.equal(state.commitSizeAssessment.lineages[0].attempts.length, 1);
      assert.ok(
        f.transitions.every(
          ({ patch }) =>
            (patch?.pipelineState?.commitSizeAssessment?.lineages[0]?.attempts
              .length ?? 0) <= 1,
        ),
      );
      assert.equal(
        turns.filter(([, phase]) => phase === "commit-size").length,
        1,
      );
      assert.deepEqual(state.findings, []);
      assert.deepEqual(result.counters, {
        clarificationRounds: 0,
        productDecisions: 0,
        fixRounds: 0,
        correctionRounds: 0,
      });
      assert.equal(captured.size, 1);
      assert.equal(commits(), 2);
      assert.equal(state.completedCommits.length, 2);
      assert.deepEqual(
        effectivePlanAuthority(state).steps.map(({ subject }) => subject),
        ["feat(reader): add the reader", "feat(runtime): use the reader"],
      );
      const { head, subject } = await f.runtime.git.inspectHead();
      assert.equal(subject, "feat(runtime): use the reader");
      assert.equal(state.completedCommits[1], head);
      assert.equal(turns.filter(([, phase]) => phase === "review").length, 2);
      assert.equal(turns.filter(([, phase]) => phase === "confirm").length, 2);
    },
  );

  assert.equal(checkpoint.pipelineState.workflowState, "REVIEW");
  assert.equal(checkpoint.pipelineState.currentStep, 1);
  assert.equal(
    checkpoint.pipelineState.effectivePlanRevisions.revisions.length,
    4,
  );
  const pending = await pendingUnderSpentAllowance(measureChanges, checkpoint);

  await t.test(
    "a pending size reservation under a spent allowance records its truthful decision without a proposal",
    async () => {
      assert.equal(
        currentSplitExceedsEffectivePlan(
          pending.pipelineState,
          overflowingReplacementPlan,
        ),
        true,
      );
      const [first, reserved] =
        pending.pipelineState.commitSizeAssessment.lineages[0].attempts;
      for (const [decision, reason, replacementPlan, outcome] of [
        ["SPLIT", withheldReason, overflowingReplacementPlan, "continue"],
        [
          "ATOMIC",
          "The replacement keeps one indivisible behavior.",
          "",
          "again",
        ],
      ]) {
        const branch = structuredClone(pending);
        const settled = sizeCoordinator(measureChanges, branch, (data) => ({
          bindingFingerprint: data.bindingFingerprint,
          decision,
          reason,
          replacementPlan,
        }));
        assert.equal(await settled.coordinator.advance(), outcome);
        assert.deepEqual(settled.checkpoints, ["commit-size:1:2"]);
        assert.equal(settled.published.length, 1);
        const state = settled.current().pipelineState;
        const { attempts } = state.commitSizeAssessment.lineages[0];
        assert.deepEqual(attempts, [
          first,
          {
            binding: reserved.binding,
            result: {
              bindingFingerprint: attempts[1].result.bindingFingerprint,
              decision,
              reason,
              replacementPlan,
            },
          },
        ]);
        assert.deepEqual(state, {
          ...pending.pipelineState,
          commitSizeAssessment: state.commitSizeAssessment,
        });
        assert.equal(await settled.coordinator.advance(), "continue");
        assert.equal(settled.published.length, 1);
      }
    },
  );

  await t.test(
    "a journaled split under a spent allowance continues unsplit and stays withheld from status",
    async () => {
      const settled = sizeCoordinator(
        measureChanges,
        structuredClone(pending),
        (data) => ({
          bindingFingerprint: data.bindingFingerprint,
          decision: "SPLIT",
          reason: withheldReason,
          replacementPlan: overflowingReplacementPlan,
        }),
      );
      assert.equal(await settled.coordinator.advance(), "continue");
      const journaled = structuredClone(settled.current());
      const bytes = JSON.stringify(journaled.pipelineState);
      const fresh = sizeCoordinator(
        measureChanges,
        structuredClone(journaled),
        () => assert.fail("A journaled receipt invoked a role."),
      );
      assert.equal(await fresh.coordinator.advance(), "continue");
      assert.deepEqual(fresh.checkpoints, []);
      assert.deepEqual(fresh.published, []);
      assert.equal(JSON.stringify(fresh.current().pipelineState), bytes);

      const hidden = [withheldReason, "hidden parser"];
      const accepted = [
        "feat(reader): add the reader",
        "feat(runtime): use the reader",
      ];
      const withheldLine =
        "Reason withheld until its replacement proposal is published.";
      const control = createMcpControlPlane({
        runner: {
          status: async () => ({ run: journaled, directoryPath: "/state/run" }),
        },
        runStore: { inspectRunLeaseOwner: async () => ({ status: "none" }) },
      });
      const status = await control.runStatus({ runId: journaled.runId });
      const [entry] = status.refinementProgress.originalSteps;
      assert.equal(entry.decision, "SPLIT");
      assert.equal(entry.reasonWithheld, true);
      assert.equal(entry.reason, null);
      assert.equal(entry.refinement, "executing");
      assert.deepEqual(entry.proposedReplacements, []);
      assert.deepEqual(
        entry.replacements.map(({ subject }) => subject),
        accepted,
      );
      let output = "";
      assert.equal(
        await main(["status", "--run", journaled.runId], {
          runner: {
            status: async () => ({
              run: journaled,
              directoryPath: "/state/run",
            }),
          },
          runtimeAdmission: {
            withAdmission: (_kind, operation) => operation(),
          },
          stdout: { write: (chunk) => (output += chunk) },
          stderr: { write: (chunk) => assert.fail(chunk) },
        }),
        0,
      );
      const { content } =
        planExecutionPipeline.projections.planProgress(journaled);
      for (const rendered of [output, content]) {
        assert.ok(rendered.includes(withheldLine), rendered);
        for (const subject of accepted) assert.ok(rendered.includes(subject));
      }
      for (const text of hidden)
        for (const rendered of [JSON.stringify(status), output, content])
          assert.equal(rendered.includes(text), false, text);
    },
  );
});
