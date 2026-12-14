import assert from "node:assert/strict";
import { appendFile, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { main } from "../../../src/index.js";
import { createMcpControlPlane } from "../../../src/mcp/index.js";
import { attachInactivity } from "../../../test/support/inactivity.js";
import { polishingPipeline } from "../src/index.js";
import { preparePolishingRecovery } from "../src/resolution-recovery.js";
import { POLISH_SCHEMA } from "../src/schemas.js";
import {
  assertPolishRestatementTransition,
  assertRun,
  completedPolishState,
  POLISH_RESTATEMENT_PAIRS,
  polishRestatementEligible,
  retainsRestatementContamination,
} from "../src/workflow-contract.js";
import {
  bootstrapReady,
  clarificationReady,
  CONFIGURATION_REFUSAL_MARKER as MARKER,
  createFixture,
  createIntegrationFixture,
  finalizationPassed,
  invalidPolishCompletion as invalidCompletion,
  polishingBlocked,
  polishingCompleted,
  productDecision,
  reconciliationResolved,
  REJECTED_POLISH_REPORT_CONTEXT as CONTEXTUAL,
  REJECTED_POLISH_REPORT_DIAGNOSTIC as DIAGNOSTIC,
  REJECTED_POLISH_REPORT_FAILURE as FAILURE,
  unconfirmedReportReceipt as receiptUnconfirmed,
} from "./support/index.js";

const CONSUMED_EVIDENCE =
  "The completion-report restatement was already consumed. Resume settles that attempt without another turn: it ends the run with the retained diagnostic, unless a configuration, input, repository or guidance check publishes its safety stop first.";
const isRestatementRequest = (request) =>
  request.schema === POLISH_SCHEMA && request.access === "read-only";
const restatementCalls = (fixture) =>
  fixture.calls.worker.filter(isRestatementRequest);
const failedWrites = (fixture) =>
  fixture.transitions.filter(
    ({ patch }) => patch.pipelineState?.workflowState === "FAILED",
  );
const project = (run) => polishingPipeline.projections.pause(run);

function workerQueue(restatement = [polishingCompleted()]) {
  return [
    clarificationReady(),
    bootstrapReady("Worker"),
    reconciliationResolved(),
    invalidCompletion(),
    ...restatement,
    finalizationPassed(),
  ];
}

async function offeredFixture(t, options = {}) {
  const fixture = await createFixture(t, {
    worker: workerQueue(options.restatement),
    ...options.fixture,
  });
  const offered = await fixture.run();
  assert.equal(offered.pause.reason, "polish_report_rejected");
  return fixture;
}

async function assertTerminal(fixture, run = fixture.run()) {
  await assert.rejects(run, { code: "ERR_INVALID_POLISHING_OUTPUT" });
  const failed = fixture.currentRun;
  assert.equal(failed.pipelineState.workflowState, "FAILED");
  assert.deepEqual(failed.pause, FAILURE);
  assert.equal(failedWrites(fixture).length, 1);
  assert.deepEqual(project(failed).nextActions, []);
  return failed;
}

test("only a supported rejection of the first ordinary COMPLETED report is eligible", () => {
  const cause = (diagnostic) => ({
    code: "ERR_INVALID_POLISHING_OUTPUT",
    diagnostic,
  });
  const state = {
    pendingCorrection: false,
    polishSummary: null,
    findings: [],
    previousFindings: [],
    stagnationDirection: null,
    polishReportRestatement: null,
  };
  const eligible = {
    firstStart: true,
    output: invalidCompletion(),
    cause: cause(DIAGNOSTIC),
    state,
    counters: {},
    source: null,
  };
  for (const pair of POLISH_RESTATEMENT_PAIRS)
    assert.deepEqual(
      polishRestatementEligible({ ...eligible, cause: cause(pair) }),
      pair,
    );
  for (const ineligible of [
    { firstStart: false },
    { output: { ...polishingBlocked(), options: ["Inactive option."] } },
    { output: null },
    { cause: { ...cause(DIAGNOSTIC), code: "ERR_POLISHING_FAILED" } },
    { cause: cause({ field: "summary", constraint: "empty-string" }) },
    { cause: cause({ field: "result", constraint: "exact-field-set" }) },
    { cause: cause({ field: "status", constraint: "supported-status" }) },
    { cause: cause({ field: "evidence[0]", constraint: "empty-array" }) },
    { state: { ...state, pendingCorrection: true } },
    { state: { ...state, polishSummary: "Earlier summary." } },
    { state: { ...state, findings: [{ id: "R1" }] } },
    { state: { ...state, previousFindings: [{ id: "R1" }] } },
    { state: { ...state, stagnationDirection: { direction: "CONTINUE" } } },
    { state: { ...state, polishReportRestatement: { stage: "settled" } } },
    { counters: { fixRounds: 1 } },
    { source: "source-session" },
  ])
    assert.equal(
      polishRestatementEligible({ ...eligible, ...ineligible }),
      null,
      JSON.stringify(ineligible),
    );
});

test("an invalid first COMPLETED report pauses with one restatement offer", async (t) => {
  let atPolish;
  const fixture = await createIntegrationFixture(t, {
    worker: workerQueue(),
    async onRoleRun(role, request, _count, { projectPath }) {
      if (role !== "worker" || request.schema !== POLISH_SCHEMA) return;
      atPolish = structuredClone(fixture.currentRun);
      await writeFile(join(projectPath, "polished.txt"), "polished change\n");
    },
  });
  const before = await fixture.runtime.git.snapshot({
    projectPath: fixture.projectPath,
  });
  const offered = await fixture.run();
  const after = await fixture.runtime.git.snapshot({
    projectPath: fixture.projectPath,
  });
  assert.deepEqual(offered.pause, {
    code: "ERR_INVALID_POLISHING_OUTPUT",
    diagnostic: CONTEXTUAL,
    resumeState: "POLISH",
    reason: "polish_report_rejected",
  });
  const record = offered.pipelineState.polishReportRestatement;
  assert.equal(record.stage, "offered");
  assert.equal(record.startedAfter, null);
  assert.deepEqual(record.diagnostic, DIAGNOSTIC);
  assert.equal(offered.pipelineState.polishStarted, true);
  assert.equal(offered.activeTurn, null);
  assert.deepEqual(offered.counters, atPolish.counters);
  assert.equal(offered.pipelineState.polishSummary, null);
  assert.equal(
    await readFile(join(fixture.projectPath, "polished.txt"), "utf8"),
    "polished change\n",
  );
  assert.equal(after.indexFingerprint, before.indexFingerprint);
  assert.equal(after.head, before.head);

  const recovered = await fixture.recover();
  assert.deepEqual(recovered, offered);
  const projection = project(recovered);
  assert.equal(
    projection.explanation,
    "The initial completion report was rejected. Resume authorizes one read-only restatement for the verified candidate; it cannot accept or stage work.",
  );
  assert.deepEqual(projection.evidence, ["polishing: evidence (empty-array)."]);
  assert.deepEqual(projection.nextActions, [{ type: "resume", action: null }]);
  assert.equal(projection.resumeState, "POLISH");
  const status = { run: recovered, directoryPath: fixture.directoryPath };
  const control = createMcpControlPlane({
    runner: { status: async () => status },
    runStore: { inspectRunLeaseOwner: async () => ({ status: "none" }) },
  });
  assert.deepEqual(
    (await control.runStatus({ runId: recovered.runId })).pause,
    projection,
  );
  let output = "";
  assert.equal(
    await main(["status", "--run", recovered.runId], {
      runner: { status: async () => status },
      stdout: { write: (value) => (output += value) },
      stderr: { write: (value) => assert.fail(value) },
    }),
    0,
  );
  assert.match(output, /polishing: evidence \(empty-array\)\./u);
  assert.throws(
    () =>
      polishingPipeline.validateResumeAction(recovered, {
        type: "extra-fix-rounds",
        amount: 1,
      }),
    /accepts no resume action/u,
  );
});

test("the late offer proof keeps the original terminal rejection", async (t) => {
  for (const drift of [
    "task",
    "clarification",
    "guidance",
    "configuration",
    "infrastructure",
  ]) {
    let fixture;
    let infrastructureFails = false;
    fixture = await createFixture(t, {
      worker: workerQueue([]),
      async onCheckConfiguration({ report }) {
        if (report) return;
        const state = fixture.currentRun.pipelineState;
        if (drift === "task")
          await appendFile(join(fixture.taskPath, "task.md"), "Changed.\n");
        if (drift === "clarification")
          await appendFile(state.clarificationPath, "Changed.\n");
        if (drift === "guidance")
          await appendFile(
            join(fixture.projectPath, ".agents/skills/finalization/SKILL.md"),
            "Replaced.\n",
          );
        if (drift === "configuration")
          throw Object.assign(new Error("Configuration changed."), {
            code: "ERR_PROJECT_CONFIGURATION_CHANGED",
          });
        infrastructureFails = drift === "infrastructure";
      },
    });
    const fingerprint = fixture.runtime.git.validationInfrastructureFingerprint;
    fixture.runtime.git.validationInfrastructureFingerprint = (...args) => {
      if (infrastructureFails) throw new Error("Infrastructure unreadable.");
      return fingerprint(...args);
    };
    const failed = await assertTerminal(fixture);
    assert.equal(failed.pipelineState.polishReportRestatement, null, drift);
  }
});

test("offer resume runs deferred probes only after durable consumption", async (t) => {
  await t.test(
    "drift before consumption keeps the offer unconsumed",
    async (t) => {
      const fixture = await offeredFixture(t);
      const probes = fixture.probes.worker;
      fixture.runtime.adapters.worker.probe = async () => {
        throw new Error("Unexpected probe.");
      };
      await writeFile(join(fixture.projectPath, "drift.txt"), "drift\n");
      const stopped = await fixture.run();
      assert.equal(stopped.pause.reason, "unsafe_git_state");
      assert.equal(
        stopped.pipelineState.polishReportRestatement.stage,
        "offered",
      );
      assert.equal(fixture.probes.worker, probes);
      assert.equal(restatementCalls(fixture).length, 0);
      assert.deepEqual(project(stopped).nextActions, []);
      assert.equal(failedWrites(fixture).length, 0);
    },
  );
  for (const [kind, pause] of [
    ["transient", "backend_unavailable"],
    ["authentication", "authentication_required"],
    ["exhaustion", "output_exhausted"],
  ])
    await t.test(`${kind} probe failure`, async (t) => {
      const fixture = await offeredFixture(t);
      fixture.runtime.authentication = {
        eligible: (cause) => cause?.kind === "authentication",
      };
      fixture.runtime.outputExhaustion = {
        eligible: (cause) => cause?.kind === "exhaustion",
      };
      const probe = fixture.runtime.adapters.worker.probe;
      fixture.runtime.adapters.worker.probe = async () => {
        throw Object.assign(new Error("Probe failed."), {
          kind,
          recoverable: kind === "transient",
        });
      };
      const paused = await fixture.run();
      assert.equal(paused.pause.reason, pause);
      assert.equal(paused.pause.resumeState, "POLISH");
      assert.deepEqual(paused.pipelineState.polishReportRestatement, {
        ...paused.pipelineState.polishReportRestatement,
        stage: "consumed",
        startedAfter: null,
      });
      assert.ok(project(paused).evidence.includes(CONSUMED_EVIDENCE));
      assert.deepEqual(project(paused).nextActions, [
        { type: "resume", action: null },
      ]);
      fixture.runtime.adapters.worker.probe = probe;
      const probes = fixture.probes.worker;
      await assertTerminal(fixture);
      assert.equal(fixture.probes.worker, probes);
      assert.equal(restatementCalls(fixture).length, 0);
    });
  await t.test("terminal probe failure", async (t) => {
    const fixture = await offeredFixture(t);
    fixture.runtime.adapters.worker.probe = async () => {
      throw new Error("Probe rejected the backend.");
    };
    const failed = await assertTerminal(fixture);
    assert.equal(
      failed.pipelineState.polishReportRestatement.stage,
      "consumed",
    );
    assert.equal(restatementCalls(fixture).length, 0);
  });
  await t.test("terminal probe failure under drift", async (t) => {
    const fixture = await offeredFixture(t);
    fixture.runtime.adapters.worker.probe = async () => {
      await writeFile(join(fixture.projectPath, "drift.txt"), "drift\n");
      throw new Error("Probe rejected the backend.");
    };
    const stopped = await fixture.run();
    assert.equal(stopped.pause.reason, "unsafe_git_state");
    assert.equal(
      stopped.pipelineState.polishReportRestatement.stage,
      "consumed",
    );
    assert.equal(failedWrites(fixture).length, 0);
  });
});

test("a valid restatement settles once into ordinary candidate review", async (t) => {
  const fixture = await offeredFixture(t);
  const offered = fixture.currentRun;
  const starts = [];
  const start = fixture.runtime.startAgentTurn;
  fixture.runtime.startAgentTurn = async (turn, options) => {
    const before = fixture.currentRun;
    const started = await start(turn, options);
    starts.push({ before, started });
    return started;
  };
  const settledWrites = () =>
    fixture.transitions.filter(
      ({ patch }) =>
        patch.pipelineState?.polishReportRestatement?.stage === "settled",
    );
  const done = await fixture.run();
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(restatementCalls(fixture).length, 1);
  const [request] = restatementCalls(fixture);
  assert.equal(request.singleNativeTurn, true);
  assert.equal(request.session, undefined);
  assert.match(request.prompt, /Completion-report restatement/u);
  assert.match(request.prompt, /"constraint": "empty-array"/u);
  assert.doesNotMatch(request.prompt, /Completion detail placed/u);
  assert.doesNotMatch(request.prompt, /product decision/iu);
  const [consumption] = fixture.transitions.filter(
    ({ patch }) =>
      patch.pipelineState?.polishReportRestatement?.stage === "consumed",
  );
  assert.equal(consumption.patch.pipelineState.workflowState, "POLISH");
  assert.equal(consumption.patch.pause, null);
  // The start publishes startedAfter in the turn-start write itself.
  const { before, started } = starts[0];
  assert.deepEqual(started.activeTurn, { role: "worker", phase: "polish" });
  assert.equal(
    started.pipelineState.polishReportRestatement.startedAfter,
    before.revision,
  );
  const [settlement] = settledWrites();
  assert.equal(settlement.patch.pipelineState.workflowState, "REVIEW");
  assert.deepEqual(settlement.patch.pipelineState.polishReportRestatement, {
    ...offered.pipelineState.polishReportRestatement,
    stage: "settled",
    startedAfter: before.revision,
  });
  assert.deepEqual(settlement.patch.counters, offered.counters);
  assert.equal(done.pipelineState.polishReportRestatement.stage, "settled");
});

test("lazy work continues the original POLISH child after a restatement", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      invalidCompletion(),
      polishingCompleted(),
    ],
  });
  const offered = await fixture.run();
  const polishChild = offered.sessionLineage.children.at(-1);
  await fixture.run().catch(() => {});
  const checks = fixture.calls.worker.filter(
    ({ schema, access }) =>
      schema !== POLISH_SCHEMA && access === "workspace-write",
  );
  assert.ok(checks.length > 0);
  assert.deepEqual(checks[0].session, {
    id: polishChild.sessionId,
    mode: "continue",
  });
});

test("a settled record grants nothing to later writable POLISH turns", async (t) => {
  let interrupt = false;
  const fixture = await createFixture(t, {
    reviewer: [
      bootstrapReady("Reviewer"),
      productDecision({
        status: "PRODUCT_DECISION_REQUIRED",
        findings: [],
        validationChange: "UNCHANGED",
        finalizationFindingIds: [],
        validationEvidence: [],
      }),
      bootstrapReady("Reviewer"),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      invalidCompletion(),
      polishingCompleted(),
      finalizationPassed(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      invalidCompletion(),
    ],
    onRoleRun(role, request) {
      if (
        interrupt &&
        request.schema === POLISH_SCHEMA &&
        request.access === "workspace-write"
      ) {
        interrupt = false;
        throw receiptUnconfirmed();
      }
    },
  });
  await fixture.run();
  const waiting = await fixture.run();
  assert.equal(waiting.pause.reason, "product_decision_required");
  const settled = waiting.pipelineState.polishReportRestatement;
  assert.equal(settled.stage, "settled");
  const { clarificationPath } = waiting.pipelineState;
  await appendFile(clarificationPath, "Behavior A.\n");
  // The later writable turn keeps ordinary interrupted-turn recovery.
  interrupt = true;
  await assert.rejects(fixture.run(), {
    code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
  });
  assert.deepEqual(fixture.currentRun.activeTurn, {
    role: "worker",
    phase: "polish",
  });
  await fixture.recover();
  const failed = await assertTerminal(fixture);
  assert.deepEqual(failed.pipelineState.polishReportRestatement, settled);
  assert.equal(restatementCalls(fixture).length, 1);
});

test("every restatement failure fails closed after at most one call", async (t) => {
  for (const [name, outcome] of [
    ["invalid", invalidCompletion()],
    ["blocked", polishingBlocked()],
    ["missing", null],
  ])
    await t.test(name, async (t) => {
      const fixture = await offeredFixture(t, { restatement: [outcome] });
      await assertTerminal(fixture);
      assert.equal(restatementCalls(fixture).length, 1);
    });
  await t.test("reused session", async (t) => {
    let reuse = null;
    const fixture = await offeredFixture(t, {
      fixture: {
        sessionIdForRole: (role, index) => reuse ?? `${role}-session-${index}`,
      },
    });
    reuse = fixture.currentRun.sessionLineage.children.at(-1).sessionId;
    await assertTerminal(fixture);
    assert.equal(restatementCalls(fixture).length, 1);
  });
  await t.test("availability", async (t) => {
    const fixture = await offeredFixture(t, {
      restatement: [],
      fixture: {
        onRoleRun(_role, request) {
          if (isRestatementRequest(request))
            throw Object.assign(new Error("Provider failed."), {
              recoverable: true,
            });
        },
      },
    });
    fixture.runtime.availability = {
      eligible: () => true,
      before: async () => {
        throw new Error("No availability retry.");
      },
    };
    await assertTerminal(fixture);
    assert.equal(restatementCalls(fixture).length, 1);
  });
  await t.test("watchdog", async (t) => {
    let inactivity;
    const fixture = await offeredFixture(t, {
      fixture: {
        onRoleRun(_role, request) {
          if (isRestatementRequest(request)) return inactivity.expire(request);
        },
      },
    });
    const recoveries = [];
    inactivity = await attachInactivity(fixture, {
      onRecord(run) {
        recoveries.push(run.inactivityRecovery);
      },
    });
    const failed = await assertTerminal(fixture);
    assert.equal(failed.activeTurn, null);
    assert.deepEqual(
      recoveries.map(({ status, attempt }) => ({ status, attempt })),
      [{ status: "expired", attempt: 1 }],
    );
    assert.equal(restatementCalls(fixture).length, 1);
  });
  await t.test("interruption then recovery", async (t) => {
    const fixture = await offeredFixture(t, {
      restatement: [],
      fixture: {
        onRoleRun(_role, request) {
          if (isRestatementRequest(request))
            throw Object.assign(new Error("Receipt unconfirmed."), {
              code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
            });
        },
      },
    });
    await assert.rejects(fixture.run(), {
      code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
    });
    assert.deepEqual(fixture.currentRun.activeTurn, {
      role: "worker",
      phase: "polish",
    });
    await fixture.recover();
    await assertTerminal(fixture);
    assert.equal(fixture.currentRun.activeTurn, null);
    assert.equal(restatementCalls(fixture).length, 1);
  });
});

test("scope stops end report handling while retiring the started turn", async (t) => {
  for (const [drift, reason] of [
    ["repository", "unsafe_git_state"],
    ["task", "task_input_changed"],
  ])
    await t.test(drift, async (t) => {
      let fixture;
      fixture = await offeredFixture(t, {
        fixture: {
          async onCheckConfiguration({ recordRefusal }) {
            if (!recordRefusal || fixture.currentRun.activeTurn === null)
              return;
            if (drift === "repository")
              await writeFile(join(fixture.projectPath, "drift.txt"), "x\n");
            else
              await appendFile(join(fixture.taskPath, "task.md"), "Changed.\n");
          },
        },
      });
      const stopped = await fixture.run();
      assert.equal(stopped.pause.reason, reason);
      assert.equal(stopped.activeTurn, null);
      const record = stopped.pipelineState.polishReportRestatement;
      assert.equal(record.stage, "consumed");
      assert.notEqual(record.startedAfter, null);
      assert.equal(restatementCalls(fixture).length, 0);
      // The stop is published first; the started turn retires afterwards.
      const stop = fixture.transitions.find(
        ({ patch }) => patch.pause?.reason === reason,
      );
      assert.equal(Object.hasOwn(stop.patch, "activeTurn"), false);
      assert.equal(failedWrites(fixture).length, 0);
    });
  await t.test("lost stop acknowledgement", async (t) => {
    let fixture;
    fixture = await offeredFixture(t, {
      fixture: {
        async onCheckConfiguration({ recordRefusal }) {
          if (recordRefusal && fixture.currentRun.activeTurn !== null)
            await writeFile(join(fixture.projectPath, "drift.txt"), "x\n");
        },
      },
    });
    const transition = fixture.runtime.transition;
    fixture.runtime.transition = async (patch, options) => {
      const next = await transition(patch, options);
      if (patch.pause?.reason === "unsafe_git_state")
        throw new Error("Acknowledgement lost.");
      return next;
    };
    await assert.rejects(fixture.run(), /Acknowledgement lost/u);
    const recovered = fixture.currentRun;
    assert.equal(recovered.pause.reason, "unsafe_git_state");
    assert.notEqual(recovered.activeTurn, null);
    assert.equal(
      recovered.pipelineState.polishReportRestatement.stage,
      "consumed",
    );
    assert.equal(failedWrites(fixture).length, 0);
    assert.equal(restatementCalls(fixture).length, 0);
  });
});

test("a binding mismatch is a terminal report error without a safety stop", async (t) => {
  const changedWorker = (run) => ({
    ...run,
    roles: {
      ...run.roles,
      worker: { ...run.roles.worker, model: "changed-model" },
    },
  });
  const runChanged = (fixture) =>
    polishingPipeline.workflow.run({
      action: null,
      run: changedWorker(fixture.currentRun),
      runtime: fixture.runtime,
      settings: fixture.currentRun.pipelineState.settings,
    });
  await t.test("consumption", async (t) => {
    const fixture = await offeredFixture(t);
    const failed = await assertTerminal(fixture, runChanged(fixture));
    assert.equal(failed.pipelineState.polishReportRestatement.stage, "offered");
    assert.equal(restatementCalls(fixture).length, 0);
  });
  await t.test("pre-invocation hook", async (t) => {
    const fixture = await offeredFixture(t);
    const start = fixture.runtime.startAgentTurn;
    fixture.runtime.startAgentTurn = async (...args) =>
      changedWorker(await start(...args));
    const finish = fixture.runtime.finishAgentTurn;
    let retiredBeforeFailure = false;
    fixture.runtime.finishAgentTurn = async (...args) => {
      retiredBeforeFailure = failedWrites(fixture).length === 0;
      return finish(...args);
    };
    await assertTerminal(fixture);
    assert.equal(retiredBeforeFailure, true);
    assert.equal(fixture.currentRun.activeTurn, null);
    assert.equal(restatementCalls(fixture).length, 0);
  });
  await t.test("consumed settlement", async (t) => {
    const fixture = await offeredFixture(t);
    fixture.runtime.adapters.worker.probe = async () => {
      throw Object.assign(new Error("Probe failed."), { recoverable: true });
    };
    assert.equal((await fixture.run()).pause.reason, "backend_unavailable");
    await assertTerminal(fixture, runChanged(fixture));
    assert.equal(restatementCalls(fixture).length, 0);
  });
});

test("a restatement write publishes contamination with its retirement", async (t) => {
  for (const lost of [false, true])
    await t.test(lost ? "lost acknowledgement" : "acknowledged", async (t) => {
      const fixture = await offeredFixture(t, {
        fixture: {
          async onRoleRun(_role, request, _count, { projectPath }) {
            if (isRestatementRequest(request))
              await writeFile(join(projectPath, "restated.txt"), "write\n");
          },
        },
      });
      const transition = fixture.runtime.transition;
      fixture.runtime.transition = async (patch, options) => {
        const next = await transition(patch, options);
        if (
          lost &&
          patch.pause?.reason === "read_only_agent_mutated_repository"
        )
          throw new Error("Acknowledgement lost.");
        return next;
      };
      if (lost) await assert.rejects(fixture.run(), /Acknowledgement lost/u);
      else await fixture.run();
      const contaminated = fixture.currentRun;
      assert.equal(
        contaminated.pause.reason,
        "read_only_agent_mutated_repository",
      );
      assert.equal(contaminated.activeTurn, null);
      assert.equal(retainsRestatementContamination(contaminated), true);
      const write = fixture.transitions.at(-1);
      assert.equal(write.patch.pause.reason, contaminated.pause.reason);
      assert.equal(write.patch.activeTurn, null);
      assert.deepEqual(project(contaminated).nextActions, [
        { type: "start-new-run", requirement: "uncontaminated-worktree" },
      ]);
      assert.equal(failedWrites(fixture).length, 0);
    });
});

test("restatement transition policy enforces each stage", async (t) => {
  const fixture = await offeredFixture(t);
  const offered = fixture.currentRun;
  const record = offered.pipelineState.polishReportRestatement;
  const at = (run, patch, state = {}) => ({
    ...run,
    ...patch,
    revision: run.revision + 1,
    pipelineState: { ...run.pipelineState, ...state },
  });
  const consumed = at(
    offered,
    { pause: null },
    {
      workflowState: "POLISH",
      polishReportRestatement: { ...record, stage: "consumed" },
    },
  );
  const turnStart = {
    actor: "worker",
    phase: "polish",
    kind: "turn-started",
    message: "worker polish turn started.",
  };
  const started = at(
    consumed,
    { activeTurn: { role: "worker", phase: "polish" } },
    {
      polishReportRestatement: {
        ...record,
        stage: "consumed",
        startedAfter: consumed.revision,
      },
    },
  );
  const retired = at(started, { activeTurn: null });
  const pausedConsumed = at(
    consumed,
    {
      pause: {
        reason: "backend_unavailable",
        code: "ERR_BACKEND_UNAVAILABLE",
        resumeState: "POLISH",
      },
    },
    { workflowState: "WAITING_FOR_USER" },
  );
  const settledState = (run) =>
    completedPolishState(run.pipelineState, "Restated.", {
      ...run.pipelineState.polishReportRestatement,
      stage: "settled",
    });
  const rejects = (previous, next, activity = null) =>
    assert.throws(
      () => assertPolishRestatementTransition(previous, next, activity),
      { code: "ERR_INVALID_POLISHING_STATE" },
    );
  const accepts = (previous, next, activity = null) =>
    assert.doesNotThrow(() =>
      assertPolishRestatementTransition(previous, next, activity),
    );
  for (const checkpoint of [offered, consumed, pausedConsumed]) {
    const wrapped = at(
      checkpoint,
      {
        pause: {
          reason: "operator_paused",
          resumeAction: null,
          operatorResume: {
            pause: checkpoint.pause,
            workflowState: checkpoint.pipelineState.workflowState,
            activeTurn: null,
          },
        },
      },
      { workflowState: "WAITING_FOR_USER" },
    );
    accepts(checkpoint, wrapped);
    accepts(
      wrapped,
      at(wrapped, { pause: checkpoint.pause }, checkpoint.pipelineState),
    );
  }
  accepts(offered, consumed);
  accepts(consumed, started, turnStart);
  accepts(retired, at(retired, {}, settledState(retired)));
  accepts(
    started,
    at(
      started,
      {
        pause: {
          reason: "unsafe_git_state",
          code: "ERR_READ_ONLY_REPOSITORY_CHANGED",
        },
      },
      { workflowState: "WAITING_FOR_USER" },
    ),
  );
  rejects(
    consumed,
    at(consumed, {}, { polishReportRestatement: { ...record } }),
  );
  rejects(
    at(retired, {}, settledState(retired)),
    at(retired, {}, { polishReportRestatement: record }),
  );
  rejects(consumed, at(consumed, {}, { polishReportRestatement: null }));
  rejects(at(offered, {}, { polishReportRestatement: null }), consumed);
  rejects(
    at(offered, {
      pause: {
        reason: "unsafe_git_state",
        code: "ERR_READ_ONLY_REPOSITORY_CHANGED",
      },
    }),
    consumed,
  );
  rejects(consumed, at(started, {}), null);
  rejects(
    started,
    at(started, { activeTurn: { role: "worker", phase: "polish" } }, {}),
    turnStart,
  );
  rejects(
    retired,
    at(retired, { activeTurn: { role: "worker", phase: "polish" } }),
    turnStart,
  );
  rejects(
    retired,
    at(
      retired,
      {
        pause: {
          reason: "operator_paused",
          resumeAction: null,
          operatorResume: {
            workflowState: "POLISH",
            pause: null,
            activeTurn: { role: "worker", phase: "polish" },
          },
        },
      },
      { workflowState: "WAITING_FOR_USER" },
    ),
  );
  rejects(pausedConsumed, at(started, {}), turnStart);
  rejects(
    consumed,
    at(consumed, { activeTurn: { role: "reviewer", phase: "review" } }),
    {
      ...turnStart,
      actor: "reviewer",
      phase: "review",
    },
  );
  rejects(consumed, at(consumed, {}, settledState(consumed)));
  rejects(started, at(started, { activeTurn: null }, settledState(started)));
  rejects(
    at(
      retired,
      {
        pause: {
          reason: "unsafe_git_state",
          code: "ERR_READ_ONLY_REPOSITORY_CHANGED",
        },
      },
      { workflowState: "WAITING_FOR_USER" },
    ),
    at(retired, {}, settledState(retired)),
  );
  rejects(
    retired,
    at(retired, {}, { ...settledState(retired), workflowState: "FINALIZE" }),
  );
  rejects(
    retired,
    at(retired, {}, { ...settledState(retired), workReports: [] }),
  );
  rejects(
    retired,
    at(
      retired,
      {},
      {
        ...settledState(retired),
        polishReportRestatement: {
          ...settledState(retired).polishReportRestatement,
          startedAfter: 1,
        },
      },
    ),
  );
  rejects(
    offered,
    at(
      consumed,
      {},
      {
        polishReportRestatement: {
          ...record,
          stage: "consumed",
          diagnostic: { field: "reason", constraint: "empty-string" },
        },
      },
    ),
  );
  rejects(
    offered,
    at(
      consumed,
      {},
      {
        polishReportRestatement: {
          ...record,
          stage: "consumed",
          bindingFingerprint: "0".repeat(64),
        },
      },
    ),
  );
  rejects(offered, at(offered, {}, { polishStarted: false }));
});

test("operator stops project the offer, consumed attempts and restatement contamination", () => {
  const record = {
    stage: "offered",
    diagnostic: DIAGNOSTIC,
    infrastructureFingerprint: "a".repeat(64),
    bindingFingerprint: "b".repeat(64),
    startedAfter: null,
  };
  const offer = {
    reason: "polish_report_rejected",
    code: "ERR_INVALID_POLISHING_OUTPUT",
    diagnostic: CONTEXTUAL,
    resumeState: "POLISH",
  };
  const contamination = {
    reason: "read_only_agent_mutated_repository",
    code: "ERR_READ_ONLY_REPOSITORY_CHANGED",
    snapshotChanges: ["content"],
  };
  const stopped = (
    reason,
    pause,
    stage,
    workflowState = "WAITING_FOR_USER",
  ) => ({
    pause: {
      reason,
      operatorResume: { workflowState, pause, activeTurn: null },
    },
    pipelineState: {
      workflowState:
        reason === "operator_paused" ? "WAITING_FOR_USER" : "CANCELED",
      polishReportRestatement: { ...record, stage },
    },
  });
  const paused = project(stopped("operator_paused", offer, "offered"));
  assert.deepEqual(paused.evidence, [
    "Retained blocker: A rejected initial completion report has a restatement offer; resume restores the offer without authorizing it.",
    "polishing: evidence (empty-array).",
  ]);
  assert.deepEqual(paused.nextActions, [{ type: "resume", action: null }]);
  const canceled = project(stopped("operator_canceled", offer, "offered"));
  assert.deepEqual(canceled.evidence, [
    "Retained blocker: The initial completion report was rejected; the restatement offer was not used.",
    "polishing: evidence (empty-array).",
  ]);
  assert.deepEqual(canceled.nextActions, []);
  const capabilities = { readOnlySnapshotChanges: (value) => value };
  for (const reason of ["operator_paused", "operator_canceled"]) {
    const contaminated = polishingPipeline.projections.pause(
      stopped(reason, contamination, "consumed"),
      capabilities,
    );
    assert.equal(contaminated.evidence.length, 2);
    assert.match(contaminated.evidence[1], /content/u);
    const ordinary = polishingPipeline.projections.pause(
      {
        ...stopped(reason, contamination, "consumed"),
        pipelineState: {
          workflowState: "WAITING_FOR_USER",
          polishReportRestatement: null,
        },
      },
      capabilities,
    );
    assert.equal(ordinary.evidence.length, 1);
  }
  const during = project(
    stopped("operator_paused", null, "consumed", "POLISH"),
  );
  assert.ok(during.evidence.includes(CONSUMED_EVIDENCE));
});

test("stop reconciliation settles a consumed attempt from refusal evidence", async (t) => {
  const fixture = await offeredFixture(t, {
    restatement: [],
    fixture: {
      onRoleRun(_role, request) {
        if (isRestatementRequest(request))
          throw Object.assign(new Error("Receipt unconfirmed."), {
            code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
          });
      },
    },
  });
  await assert.rejects(fixture.run(), {
    code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
  });
  const interrupted = await fixture.recover();
  const start = interrupted.pipelineState.polishReportRestatement.startedAfter;
  const marker = { ...interrupted, revision: interrupted.revision + 1 };
  const history = {
    events: (async function* () {
      yield { state: { ...interrupted }, activity: null };
      yield { state: marker, activity: MARKER };
    })(),
  };
  assert.ok(marker.revision > start + 1);
  const run = { ...interrupted };
  await preparePolishingRecovery(run, history);
  const reconciled = await polishingPipeline.workflow.run({
    action: null,
    operatorStop: true,
    run,
    runtime: fixture.runtime,
    settings: run.pipelineState.settings,
  });
  assert.equal(reconciled.activeTurn, null);
  assert.deepEqual(reconciled.pause, {
    code: "ERR_PROJECT_CONFIGURATION_CHANGED",
    reason: "project_configuration_changed",
  });
  assertRun(reconciled);
  assert.equal(restatementCalls(fixture).length, 1);
});
