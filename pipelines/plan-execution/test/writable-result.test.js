import assert from "node:assert/strict";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { customExecutionFixture } from "../../../test/support/index.js";
import {
  attachAuthentication,
  authenticationFailure,
} from "../../../test/support/authentication.js";
import {
  attachAvailability,
  availabilityFailure,
} from "../../../test/support/availability.js";
import { modelCatalogMiss } from "../../../test/support/model-catalog.js";
import {
  attachOutputExhaustion,
  outputExhaustion,
} from "../../../test/support/output-exhaustion.js";
import { createClarificationService } from "../../../src/clarifications/index.js";
import { planExecutionPipeline, runPlanExecution } from "../src/index.js";
import {
  assertWritableResult,
  writableResultDiagnostic,
} from "../src/writable-result.js";
import {
  normalizeImplementationResult,
  normalizeResolutionResult,
} from "../src/workflow-contract.js";
import {
  IMPLEMENTATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  FINDING_RECOVERY_SCHEMA,
} from "../src/schemas.js";
import {
  bootstrapReady,
  clarificationReady,
  createFixture,
  implementationCompleted,
  finalizationPassed,
  finalizationFailed,
  resolution,
  reviewFindings,
  reviewApproved,
  reconciliationResolved,
  checkAndFix,
  cleanConfirmation,
  implementationBlocked,
  implementationProductDecision,
  matchesSchemaSubset,
  SOURCE_SESSION,
  stagnation,
} from "./support/index.js";

const malformed = () => ({
  ...implementationCompleted(),
  reason: "PRIVATE_REJECTED_VALUE",
});
const resultCalls = (fixture, schema = IMPLEMENTATION_SCHEMA) =>
  fixture.calls.worker.filter(
    (request) =>
      request.schema === schema ||
      (schema === FINDING_RESOLUTION_SCHEMA &&
        request.schema === FINDING_RECOVERY_SCHEMA),
  );

const unfinished = (id = "R1") => ({
  status: "UNFINISHED",
  decisions: [],
  reason: "The original repair remains necessary.",
  question: "",
  options: [],
  whyBlocked: "",
  evidence: [`The preserved candidate still contains blocker ${id}.`],
});

test("unfinished recovery is strict and unavailable to ordinary Worker turns", () => {
  const value = unfinished();
  const normalize = (payload) =>
    normalizeResolutionResult(payload, [{ id: "R1" }], new Set(), {
      recoveryOnly: true,
    });
  assert.equal(
    matchesSchemaSubset(FINDING_RECOVERY_SCHEMA, { result: value }),
    true,
  );
  assert.doesNotThrow(() => normalize(value));
  assert.equal(
    matchesSchemaSubset(FINDING_RESOLUTION_SCHEMA, { result: value }),
    false,
  );
  assert.throws(() =>
    normalizeResolutionResult(value, [{ id: "R1" }], new Set()),
  );
  assert.throws(() =>
    normalizeImplementationResult({
      ...implementationCompleted(),
      status: "UNFINISHED",
    }),
  );
  for (const change of [
    { decisions: resolution({ id: "R1", decision: "FIX" }).decisions },
    { evidence: [] },
    { reason: "" },
    { question: "New question" },
  ]) {
    assert.equal(
      matchesSchemaSubset(FINDING_RECOVERY_SCHEMA, {
        result: { ...value, ...change },
      }),
      false,
    );
    assert.throws(() => normalize({ ...value, ...change }), {
      code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
    });
  }
});

test("legacy blocked recovery inspects unfinished work before explicitly authorizing one repair", async (t) => {
  let writes = 0;
  const bad = {
    ...resolution({ id: "R1", decision: "FIX" }),
    reason: "invalid",
  };
  const fixture = await createFixture(t, {
    modeSettings: { maxFixRoundsPerStep: 1 },
    workWorker: [
      implementationCompleted(),
      bad,
      {
        ...unfinished(),
        status: "BLOCKED",
        reason: "Required inspection evidence is unavailable.",
      },
      unfinished(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
    ],
    workReviewer: [reviewFindings("R1"), reviewApproved()],
    async onRoleRun(_role, request) {
      if (
        request.schema === FINDING_RESOLUTION_SCHEMA &&
        request.access === "workspace-write"
      ) {
        await writeFile(
          join(request.cwd, "repair.txt"),
          ++writes === 1 ? "unfinished\n" : "repaired\n",
        );
        if (writes === 2)
          throw Object.assign(new Error("Provider prerequisite unavailable"), {
            recoverable: true,
          });
      }
    },
  });
  const blocked = await fixture.run({ maxFixRoundsPerStep: 1 });
  assert.equal(blocked.pause.reason, "environment_blocked");
  assert.equal(blocked.pipelineState.writableResult.stage, "blocked");
  const legacy = structuredClone(blocked.pipelineState);
  legacy.writableResult.schemaVersion = 1;
  delete legacy.writableResult.repair;
  const migrated = planExecutionPipeline.migrations[44]({
    pipelineState: legacy,
  });
  assert.deepEqual(migrated, blocked.pipelineState);
  fixture.persistPipelineState(migrated);
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "finding_repair_required");
  assert.equal(paused.activeTurn, null);
  assert.equal(paused.pipelineState.writableResult.stage, "repair-required");
  assert.equal(paused.pipelineState.writableResult.blockers[0].id, "R1");
  assert.equal(
    await readFile(join(fixture.projectPath, "repair.txt"), "utf8"),
    "unfinished\n",
  );
  assert.equal(paused.counters.fixRounds, 1);
  assert.equal(paused.pipelineState.writableResult.attempts, 2);
  assert.equal(paused.pipelineState.writableResult.additionalAttempts, 1);
  assert.deepEqual(
    planExecutionPipeline.projections.pause(paused).nextActions,
    [{ type: "resume", action: null }],
  );
  for (const mutate of [
    (run) => {
      run.pipelineState.writableResult.repair = null;
    },
    (run) => {
      run.pipelineState.writableResult.attempts--;
    },
    (run) => {
      run.pipelineState.workReports.at(-1).recovery.previous =
        run.pipelineState.writableResult.repair;
    },
    (run) => {
      run.activeTurn = { role: "worker", phase: "resolve-findings" };
    },
  ]) {
    const rejected = structuredClone(paused);
    mutate(rejected);
    assert.throws(() => planExecutionPipeline.workflow.validateRun(rejected), {
      code: "ERR_INVALID_PLAN_EXECUTION_STATE",
    });
  }
  const unavailable = await fixture.run();
  assert.equal(unavailable.pause.reason, "backend_unavailable");
  assert.equal(unavailable.pipelineState.writableResult.stage, "ready");
  assert.equal(unavailable.pipelineState.writableResult.attempts, 2);
  // The new invocation cannot replenish the already consumed inspection allowance.
  const exhausted = await fixture.run();
  assert.equal(exhausted.pause.reason, "writable_output_invalid");
  assert.equal(writes, 2);
  const done = await fixture.run();
  assert.equal(
    done.pipelineState.workflowState,
    "DONE",
    JSON.stringify(done.pause),
  );
  assert.equal(writes, 2);
  assert.equal(done.counters.fixRounds, 1);
  assert.equal(
    await readFile(join(fixture.projectPath, "repair.txt"), "utf8"),
    "repaired\n",
  );
  assert.deepEqual(
    resultCalls(fixture, FINDING_RESOLUTION_SCHEMA).map(({ access }) => access),
    [
      "workspace-write",
      "read-only",
      "read-only",
      "workspace-write",
      "read-only",
    ],
  );
  const reservation = fixture.transitions.find(
    ({ patch }) =>
      patch?.pipelineState.writableResult?.stage === "prepared" &&
      patch.pipelineState.writableResult.repair !== null,
  );
  assert.equal(reservation.patch.pipelineState.writableResult.attempts, 2);
  assert.equal(
    reservation.patch.pipelineState.writableResult.additionalAttempts,
    1,
  );
  const renewed = structuredClone(reservation.patch.pipelineState);
  renewed.writableResult.additionalAttempts++;
  assert.throws(() => assertWritableResult(renewed), {
    code: "ERR_INVALID_PLAN_EXECUTION_STATE",
  });
  assert.ok(
    done.pipelineState.workReports.some(
      ({ status }) => status === "UNFINISHED",
    ),
  );
  assert.equal(done.pipelineState.completedCommits.length, 1);
  assert.equal(fixture.calls.reviewer.length, 4); // Bootstrap, original review, renewed review, terminal confirmation.
});

test("a catalog miss during continued repair offers only a new read-only allowance", async (t) => {
  const miss = modelCatalogMiss();
  let writes = 0;
  const fixture = await createFixture(t, {
    workWorker: [
      implementationCompleted(),
      { ...resolution({ id: "R1", decision: "FIX" }), reason: "invalid" },
      unfinished(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
    ],
    workReviewer: [reviewFindings("R1"), reviewApproved()],
    async onRoleRun(_role, request) {
      if (
        request.schema !== FINDING_RESOLUTION_SCHEMA ||
        request.access !== "workspace-write"
      )
        return;
      if (++writes === 2) throw miss;
      await writeFile(join(request.cwd, "repair.txt"), "unfinished\n");
    },
  });
  fixture.runtime.catalogRetry = {
    code: "ERR_MODEL_CATALOG_RETRY",
    eligible: (cause) => cause === miss,
    hasWritableNoEffect: ({ phase }) => phase === "resolve-findings",
    hasPossibleEffect: () => false,
    resuming: () => false,
    claimResume: () => false,
    details: (role, checkpoint) => ({
      code: "ERR_MODEL_CATALOG_RETRY",
      role,
      checkpoint,
    }),
  };

  const repair = await fixture.run();
  assert.equal(repair.pause.reason, "finding_repair_required");
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "writable_output_invalid");
  assert.equal(paused.activeTurn, null);
  const checkpoint = paused.pipelineState.writableResult;
  assert.equal(checkpoint.stage, "exhausted");
  assert.deepEqual(
    checkpoint.blockers,
    repair.pipelineState.writableResult.blockers,
  );
  assert.equal(checkpoint.attempts, 1);
  assert.equal(checkpoint.additionalAttempts, 0);
  assert.deepEqual(paused.counters, repair.counters);

  const { nextActions } = planExecutionPipeline.projections.pause(paused);
  assert.deepEqual(nextActions, [{ type: "resume", action: null }]);
  const resumed = await runPlanExecution({
    run: structuredClone(paused),
    action: nextActions[0].action,
    runtime: fixture.runtime,
    settings: paused.pipelineState.settings,
  });
  assert.equal(resumed.pipelineState.workflowState, "DONE");
  assert.equal(resumed.counters.fixRounds, paused.counters.fixRounds);
  assert.deepEqual(
    resultCalls(fixture, FINDING_RESOLUTION_SCHEMA).map(({ access }) => access),
    ["workspace-write", "read-only", "workspace-write", "read-only"],
  );
});

test("an uncharged unfinished repair needs the existing explicit fix-budget grant", async (t) => {
  const fixture = await createFixture(t, {
    modeSettings: { maxFixRoundsPerStep: 1 },
    workWorker: [
      implementationCompleted(),
      resolution({ id: "R1", decision: "FIX" }),
      resolution(),
      unfinished("R2"),
      resolution({ id: "R2", decision: "FIX" }),
      finalizationPassed(),
    ],
    workReviewer: [
      reviewFindings("R1"),
      reviewFindings("R2"),
      reviewApproved(),
    ],
    async onRoleRun(_role, request) {
      if (
        request.schema === FINDING_RESOLUTION_SCHEMA &&
        request.access === "workspace-write"
      )
        await writeFile(join(request.cwd, "repair.txt"), "repair\n");
    },
  });
  const paused = await fixture.run({ maxFixRoundsPerStep: 1 });
  assert.equal(paused.pause.reason, "fix_limit_reached");
  assert.equal(paused.pipelineState.writableResult.stage, "repair-required");
  assert.equal(paused.pipelineState.writableResult.budgetExhausted, true);
  assert.equal(paused.pipelineState.pendingCorrection, false);
  const actions = planExecutionPipeline.projections.pause(paused).nextActions;
  assert.deepEqual(actions, [
    { type: "resume", action: { type: "extra-fix-rounds", amount: 1 } },
  ]);
  assert.throws(() => planExecutionPipeline.validateResumeAction(paused, null));
  const done = await fixture.run({}, { type: "extra-fix-rounds", amount: 1 });
  assert.equal(
    done.pipelineState.workflowState,
    "DONE",
    JSON.stringify(done.pause),
  );
  assert.equal(done.counters.fixRounds, 2);
  assert.deepEqual(
    resultCalls(fixture, FINDING_RESOLUTION_SCHEMA).map(({ access }) => access),
    ["workspace-write", "read-only", "read-only", "workspace-write"],
  );
  assert.equal(
    done.pipelineState.workReports.find(({ status }) => status === "UNFINISHED")
      .recovery.budgetExhausted,
    true,
  );
});

for (const phase of ["IMPLEMENT", "RESOLVE_FINDINGS"]) {
  test(`${phase} registration failure reuses the unstarted reservation without a result correction`, async (t) => {
    const schema =
      phase === "IMPLEMENT" ? IMPLEMENTATION_SCHEMA : FINDING_RESOLUTION_SCHEMA;
    const fixture = await createFixture(t, {
      workWorker: [
        implementationCompleted(),
        ...(phase === "IMPLEMENT"
          ? []
          : [resolution({ id: "R1", decision: "FIX" })]),
        finalizationPassed(),
      ],
      workReviewer:
        phase === "IMPLEMENT"
          ? [reviewApproved()]
          : [reviewFindings("R1"), reviewApproved()],
      async onRoleRun(_role, request) {
        if (request.schema === FINDING_RESOLUTION_SCHEMA)
          await writeFile(join(request.cwd, "repair.txt"), "repaired\n");
      },
    });
    const start = fixture.runtime.startAgentTurn.bind(fixture.runtime);
    let failed = false;
    fixture.runtime.startAgentTurn = async (turn, options) => {
      if (!failed && turn.phase === phase.toLowerCase().replaceAll("_", "-")) {
        failed = true;
        throw new Error("Registration publication failed");
      }
      return start(turn, options);
    };
    await assert.rejects(fixture.run(), /Registration publication failed/u);
    const prepared = structuredClone(
      fixture.currentRun.pipelineState.writableResult,
    );
    assert.equal(prepared.stage, "prepared");
    assert.equal(prepared.attempts, 0);
    assert.equal(fixture.currentRun.activeTurn, null);
    assert.equal(resultCalls(fixture, schema).length, 0);
    const done = await fixture.run();
    assert.equal(
      done.pipelineState.workflowState,
      "DONE",
      JSON.stringify(done.pause),
    );
    assert.deepEqual(
      resultCalls(fixture, schema).map(({ access }) => access),
      ["workspace-write"],
    );
    assert.equal(done.counters.fixRounds, phase === "IMPLEMENT" ? 0 : 1);
    assert.equal(done.pipelineState.completedCommits.length, 1);
    assert.ok(
      fixture.transitions.some(
        ({ patch }) =>
          patch?.pipelineState.writableResult?.factsFingerprint ===
            prepared.factsFingerprint &&
          patch.pipelineState.writableResult.stage === "ready" &&
          patch.pipelineState.writableResult.attempts === 0,
      ),
    );
  });

  test(`${phase} legacy continuation binds its reconciled baseline and charges partial fixes once`, async (t) => {
    const schema =
      phase === "IMPLEMENT" ? IMPLEMENTATION_SCHEMA : FINDING_RESOLUTION_SCHEMA;
    let interrupted = false;
    const fixture = await createFixture(t, {
      modeSettings: { maxFixRoundsPerStep: 1 },
      workWorker: [
        implementationCompleted(),
        ...(phase === "IMPLEMENT"
          ? []
          : [resolution({ id: "R1", decision: "FIX" })]),
        finalizationPassed(),
      ],
      workReviewer:
        phase === "IMPLEMENT"
          ? [reviewApproved()]
          : [reviewFindings("R1"), reviewApproved()],
      async onRoleRun(_role, request) {
        if (
          request.schema !== schema &&
          !(
            schema === FINDING_RESOLUTION_SCHEMA &&
            request.schema === FINDING_RECOVERY_SCHEMA
          )
        )
          return;
        if (!interrupted) {
          interrupted = true;
          throw Object.assign(new Error("Legacy provider unavailable"), {
            recoverable: true,
          });
        }
        assert.equal(request.access, "workspace-write");
        await rm(join(request.cwd, "legacy-partial.txt"));
      },
    });
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "backend_unavailable");
    assert.equal(paused.pipelineState.writableResult, null);
    const original = structuredClone(paused.pipelineState.stepImplementation);
    await writeFile(
      join(fixture.projectPath, "legacy-partial.txt"),
      "owned legacy partial work\n",
    );
    Object.assign(fixture.currentRun, {
      activeTurn: {
        role: "worker",
        phase: phase.toLowerCase().replaceAll("_", "-"),
      },
      pause: null,
      pipelineState: { ...paused.pipelineState, workflowState: phase },
    });
    const done = await fixture.run();
    assert.equal(
      done.pipelineState.workflowState,
      "DONE",
      JSON.stringify(done.pause),
    );
    assert.equal(done.counters.fixRounds, phase === "IMPLEMENT" ? 0 : 1);
    assert.equal(done.pipelineState.completedCommits.length, 1);
    const checkpoint = fixture.transitions.find(
      ({ patch }) =>
        patch?.pipelineState.writableResult?.phase === phase &&
        patch.pipelineState.writableResult.originalContentFingerprint !==
          original.contentFingerprint,
    );
    assert.ok(checkpoint);
    assert.equal(
      checkpoint.patch.pipelineState.stepImplementation.contentFingerprint,
      original.contentFingerprint,
    );
    assert.equal(checkpoint.patch.pipelineState.writableResult.attempts, 0);
  });
}

test("repeated operator-stop reconciliation preserves the result checkpoint and original blocker", async (t) => {
  const fixture = await createFixture(t, {
    workWorker: [implementationCompleted(), finalizationFailed("F1")],
    async onRoleRun(_role, request) {
      if (request.schema === FINDING_RESOLUTION_SCHEMA) {
        await writeFile(join(request.cwd, "partial.txt"), "owned repair\n");
        throw Object.assign(new Error("Ownership unresolved"), {
          code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
        });
      }
    },
  });
  await assert.rejects(fixture.run(), {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
  });
  const calls = fixture.calls.worker.length;
  const options = [];
  const reconcile = fixture.runtime.git.reconcileInterrupted.bind(
    fixture.runtime.git,
  );
  fixture.runtime.git.reconcileInterrupted = async (baseline, input) => {
    options.push(input);
    return reconcile(baseline, input);
  };
  const stopped = await runPlanExecution({
    run: fixture.currentRun,
    runtime: fixture.runtime,
    operatorStop: true,
  });
  const repeated = await runPlanExecution({
    run: stopped,
    runtime: fixture.runtime,
    operatorStop: true,
  });
  assert.equal(repeated.pipelineState.workflowState, "RESOLVE_FINDINGS");
  assert.equal(repeated.pipelineState.writableResult.stage, "ready");
  assert.equal(repeated.pipelineState.writableResult.blockers[0].id, "F1");
  assert.equal(repeated.pipelineState.finalizationResult.status, "FAIL");
  assert.equal(repeated.counters.fixRounds, 1);
  assert.equal(repeated.activeTurn, null);
  assert.equal(fixture.calls.worker.length, calls);
  assert.deepEqual(options, [
    { allowWorkspaceChanges: true, allowIndexChanges: false },
    { allowWorkspaceChanges: false, allowIndexChanges: false },
  ]);
});

for (const [phase, restatement, boundary] of [
  ["IMPLEMENT", false, "intent"],
  ["IMPLEMENT", true, "append-reserved"],
  ["IMPLEMENT", true, "appended"],
  ["RESOLVE_FINDINGS", false, "before-suspension"],
  ["RESOLVE_FINDINGS", true, "suspended"],
]) {
  test(`${phase} product decision survives ${boundary} interruption without writable replay`, async (t) => {
    const schema =
      phase === "IMPLEMENT" ? IMPLEMENTATION_SCHEMA : FINDING_RESOLUTION_SCHEMA;
    const product = implementationProductDecision();
    const { summary: _summary, ...decisionFields } = product;
    const reported =
      phase === "IMPLEMENT" ? product : { ...decisionFields, decisions: [] };
    const invalid =
      phase === "IMPLEMENT"
        ? malformed()
        : {
            ...resolution({ id: "R1", decision: "FIX" }),
            reason: "PRIVATE_REJECTED_VALUE",
          };
    const interruption = new Error("Decision settlement response interrupted");
    let stopped = false;
    const fixture = await createFixture(t, {
      workWorker: [
        ...(phase === "IMPLEMENT" ? [] : [implementationCompleted()]),
        ...(restatement ? [invalid] : []),
        reported,
      ],
      workReviewer: phase === "IMPLEMENT" ? [] : [reviewFindings("R1")],
      async onRoleRun(_role, request) {
        if (request.schema === schema && request.access === "workspace-write")
          await writeFile(
            join(request.cwd, "candidate.txt"),
            "preserved candidate\n",
          );
      },
      onTransition(run) {
        const pending = run.pipelineState.writableResult?.productDecision;
        const reached =
          boundary === "intent"
            ? pending?.resultHash === null
            : boundary === "append-reserved"
              ? pending?.resultHash != null
              : boundary === "suspended" &&
                run.pause?.reason === "product_decision_required";
        if (!stopped && reached) {
          stopped = true;
          throw interruption;
        }
      },
    });
    // The real confined service proves journaled append replay against actual
    // bytes; the remaining cases use its existing lightweight capability fixture.
    const clarifications =
      boundary === "appended"
        ? createClarificationService({ interactive: false })
        : fixture.runtime.clarifications;
    fixture.runtime.clarifications = {
      ...clarifications,
      async appendProductDecision(options) {
        const result = await clarifications.appendProductDecision(options);
        if (!stopped && boundary === "appended") {
          stopped = true;
          throw interruption;
        }
        return result;
      },
      async prepareEdit(options) {
        if (
          !stopped &&
          boundary === "before-suspension" &&
          options.action === "product-decision"
        ) {
          stopped = true;
          throw interruption;
        }
        return clarifications.prepareEdit(options);
      },
    };
    await assert.rejects(fixture.run(), (cause) => cause === interruption);
    assert.ok(stopped);
    const saved = fixture.currentRun;
    if (boundary === "suspended") {
      assert.equal(saved.pipelineState.writableResult, null);
      assert.equal(
        saved.pause.inputRequest.questions[0].question,
        product.question,
      );
    } else {
      assert.equal(
        saved.pipelineState.writableResult.productDecision.decision.question,
        product.question,
      );
      assert.equal(
        saved.pipelineState.writableResult.attempts,
        restatement ? 1 : 0,
      );
      assert.equal(saved.counters.productDecisions, 0);
    }
    if (boundary === "intent") {
      for (const mutate of [
        (intent) => {
          intent.number += 1;
        },
        (intent) => {
          intent.expectedHash = "0".repeat(64);
        },
        (intent) => {
          intent.resultHash = intent.expectedHash;
        },
        (intent) => {
          intent.decision.evidence = [];
        },
        (intent) => {
          intent.decision.response = "PRIVATE_REJECTED_VALUE";
        },
      ]) {
        const rejected = structuredClone(saved);
        mutate(rejected.pipelineState.writableResult.productDecision);
        assert.throws(
          () => planExecutionPipeline.workflow.validateRun(rejected),
          { code: "ERR_INVALID_PLAN_EXECUTION_STATE" },
        );
      }
    }
    const calls = fixture.calls.worker.length;
    const fingerprint =
      saved.pipelineState.repositoryBaseline.contentFingerprint;
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "product_decision_required");
    assert.equal(paused.pipelineState.writableResult, null);
    assert.equal(paused.pipelineState.pendingEdit.action, "product-decision");
    assert.equal(
      paused.pause.inputRequest.questions[0].question,
      product.question,
    );
    assert.equal(paused.counters.productDecisions, 1);
    assert.equal(paused.counters.fixRounds, phase === "IMPLEMENT" ? 0 : 1);
    assert.equal(
      paused.pipelineState.repositoryBaseline.contentFingerprint,
      fingerprint,
    );
    assert.equal(fixture.calls.worker.length, calls);
    assert.deepEqual(paused.pipelineState.completedCommits, []);
    assert.equal(
      await readFile(join(fixture.projectPath, "candidate.txt"), "utf8"),
      "preserved candidate\n",
    );
    const transcript = await fixture.runtime.clarifications.inspectTranscript({
      artifactRoot: paused.pipelineState.repositoryBaseline.projectPath,
      transcriptPath: paused.pipelineState.clarificationPath,
    });
    assert.equal(transcript.content.split(product.question).length - 1, 1);
    assert.equal(transcript.hash, paused.hashes.executionClarifications);
    assert.doesNotMatch(
      JSON.stringify(fixture.transitions),
      /PRIVATE_REJECTED_VALUE/u,
    );
  });
}

for (const phase of ["IMPLEMENT", "RESOLVE_FINDINGS"]) {
  test(`${phase} restatement output exhaustion preserves its consumed read-only checkpoint`, async (t) => {
    const schema =
      phase === "IMPLEMENT" ? IMPLEMENTATION_SCHEMA : FINDING_RESOLUTION_SCHEMA;
    const valid =
      phase === "IMPLEMENT"
        ? implementationCompleted()
        : resolution({ id: "R1", decision: "FIX" });
    const invalid = { ...valid, reason: "PRIVATE_REJECTED_VALUE" };
    let exhausted = false;
    let publicationInterrupted = false;
    let resumeInterrupted = false;
    let activeRestatement;
    let retryCheckpoint;
    const fixture = await createFixture(t, {
      workWorker: [
        ...(phase === "IMPLEMENT" ? [] : [implementationCompleted()]),
        invalid,
        valid,
        finalizationPassed(),
      ],
      workReviewer:
        phase === "IMPLEMENT"
          ? [reviewApproved()]
          : [reviewFindings("R1"), reviewApproved()],
      async onRoleRun(_role, request) {
        if (
          request.schema !== schema &&
          !(
            schema === FINDING_RESOLUTION_SCHEMA &&
            request.schema === FINDING_RECOVERY_SCHEMA
          )
        )
          return;
        if (request.access === "workspace-write")
          await writeFile(
            join(request.cwd, "candidate.txt"),
            "preserved candidate\n",
          );
        else if (!exhausted) {
          if (phase === "RESOLVE_FINDINGS" && request.access === "read-only")
            activeRestatement = fixture.currentRun;
          exhausted = true;
          throw outputExhaustion();
        } else {
          retryCheckpoint = fixture.currentRun.pipelineState.writableResult;
        }
      },
      onTransition(run) {
        if (
          phase === "IMPLEMENT" &&
          run.pause?.reason === "output_exhausted" &&
          !publicationInterrupted
        ) {
          publicationInterrupted = true;
          throw new Error("Exhaustion publication response interrupted");
        }
        if (
          phase === "RESOLVE_FINDINGS" &&
          run.pipelineState.writableResult?.stage === "retry-ready" &&
          !resumeInterrupted
        ) {
          resumeInterrupted = true;
          throw Object.assign(
            new Error("Resume publication response interrupted"),
            {
              code: "ERR_RUN_REVISION_CHANGED",
            },
          );
        }
      },
    });
    attachOutputExhaustion(fixture);
    if (phase === "IMPLEMENT")
      await assert.rejects(
        fixture.run(),
        /Exhaustion publication response interrupted/u,
      );
    else await fixture.run();
    const saved = fixture.currentRun;
    assert.equal(saved.pause.reason, "output_exhausted");
    assert.equal(saved.pause.resumeState, phase);
    assert.equal(saved.pause.checkpoint, "writable-result:read-only:commit:1");
    assert.equal(saved.pause.role, "worker");
    assert.equal(saved.activeTurn, null);
    assert.equal(saved.pipelineState.writableResult.attempts, 1);
    assert.equal(saved.pipelineState.writableResult.additionalAttempts, 0);
    assert.doesNotThrow(() =>
      planExecutionPipeline.workflow.validateRun(saved),
    );
    for (const mutate of [
      (run) => {
        run.pause.role = "reviewer";
      },
      (run) => {
        run.pause.resumeState =
          phase === "IMPLEMENT" ? "RESOLVE_FINDINGS" : "IMPLEMENT";
      },
      (run) => {
        run.pause.checkpoint = "writable-result:read-only:commit:2";
      },
      (run) => {
        run.pause.checkpoint = "writable-result:workspace-write:commit:1";
      },
      (run) => {
        run.pause.checkpoint = `${phase.toLowerCase().replaceAll("_", "-")}:read-only:commit:1`;
      },
      (run) => {
        run.pipelineState.writableResult.attempts = 0;
      },
      (run) => {
        run.pipelineState.writableResult = null;
      },
    ]) {
      const rejected = structuredClone(saved);
      mutate(rejected);
      assert.throws(
        () => planExecutionPipeline.workflow.validateRun(rejected),
        { code: "ERR_INVALID_PLAN_EXECUTION_STATE" },
      );
    }
    if (phase === "RESOLVE_FINDINGS") {
      assert.ok(activeRestatement);
      assert.doesNotThrow(() =>
        planExecutionPipeline.workflow.validateRun(activeRestatement),
      );
      assert.equal(activeRestatement.pause, null);
      assert.deepEqual(activeRestatement.activeTurn, {
        role: "worker",
        phase: "writable-result",
      });
      assert.equal(activeRestatement.pipelineState.workflowState, phase);
      assert.equal(activeRestatement.pipelineState.pendingCommit, null);
      assert.equal(activeRestatement.pipelineState.pendingEdit, null);
      assert.equal(
        activeRestatement.pipelineState.pendingClarificationAppend,
        null,
      );
      assert.equal(
        activeRestatement.pipelineState.writableResult.stage,
        "correcting",
      );
      assert.equal(
        planExecutionPipeline.quiescentCheckpoint(activeRestatement),
        false,
      );
      await assert.rejects(
        fixture.run(),
        /Resume publication response interrupted/u,
      );
      assert.equal(retryCheckpoint, undefined);
      assert.equal(fixture.currentRun.activeTurn, null);
    }
    const done = await fixture.run();
    assert.equal(retryCheckpoint.attempts, 1);
    assert.equal(retryCheckpoint.additionalAttempts, 0);
    assert.equal(
      retryCheckpoint.candidateFingerprint,
      saved.pipelineState.writableResult.candidateFingerprint,
    );
    assert.equal(done.pipelineState.workflowState, "DONE");
    assert.equal(done.counters.fixRounds, phase === "IMPLEMENT" ? 0 : 1);
    assert.equal(done.pipelineState.completedCommits.length, 1);
    assert.deepEqual(
      resultCalls(fixture, schema).map(({ access }) => access),
      ["workspace-write", "read-only", "read-only"],
    );
    assert.equal(
      await readFile(join(fixture.projectPath, "candidate.txt"), "utf8"),
      "preserved candidate\n",
    );
  });
}

for (const mode of ["independent", "lazy", "combined"]) {
  test(`${mode} corrects an implementation result read-only before its original gates`, async (t) => {
    const fixture = await createFixture(t, {
      mode,
      sourceSession: SOURCE_SESSION,
      workWorker: [
        malformed(),
        implementationCompleted(),
        ...(mode === "independent" ? [] : [checkAndFix(), cleanConfirmation()]),
        finalizationPassed(),
      ],
    });
    const done = await fixture.run();
    assert.equal(done.pipelineState.workflowState, "DONE");
    assert.deepEqual(
      resultCalls(fixture).map(({ access }) => access),
      ["workspace-write", "read-only"],
    );
    assert.match(resultCalls(fixture)[1].prompt, /not another implementation/u);
    assert.equal(resultCalls(fixture)[1].session, undefined);
    if (mode === "lazy")
      assert.equal(
        fixture.calls.worker.filter(({ session }) => session?.mode === "fork")
          .length,
        1,
      );
    assert.equal(done.pipelineState.completedCommits.length, 1);
    assert.equal(done.pipelineState.writableResult, null);
    assert.equal(done.counters.fixRounds, mode === "independent" ? 0 : 1);
    assert.doesNotMatch(
      JSON.stringify(fixture.transitions),
      /PRIVATE_REJECTED_VALUE/u,
    );
  });
}

test("provider structured-output failure preserves candidate work for a read-only restatement", async (t) => {
  let failed = false;
  const fixture = await createFixture(t, {
    async onRoleRun(_role, request) {
      if (request.schema !== IMPLEMENTATION_SCHEMA || failed) return;
      failed = true;
      await writeFile(join(request.cwd, "candidate.txt"), "candidate bytes\n");
      throw Object.assign(new Error("PRIVATE_NATIVE_VALUE"), {
        failureClass: "structured-output",
      });
    },
  });
  const done = await fixture.run();
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(
    await readFile(join(fixture.projectPath, "candidate.txt"), "utf8"),
    "candidate bytes\n",
  );
  assert.deepEqual(
    resultCalls(fixture).map(({ access }) => access),
    ["workspace-write", "read-only"],
  );
  assert.doesNotMatch(
    JSON.stringify(fixture.transitions),
    /PRIVATE_NATIVE_VALUE/u,
  );
});

test("availability recovery within restatement retains its one consumed output attempt", async (t) => {
  let failed = false;
  const fixture = await createFixture(t, {
    workWorker: [malformed(), implementationCompleted(), finalizationPassed()],
    onRoleRun(_role, request) {
      if (
        request.schema === IMPLEMENTATION_SCHEMA &&
        request.access === "read-only" &&
        !failed
      ) {
        failed = true;
        throw availabilityFailure();
      }
    },
  });
  const availability = attachAvailability(fixture);
  const done = await fixture.run();
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(availability.delays.length, 1);
  assert.deepEqual(
    resultCalls(fixture).map(({ access }) => access),
    ["workspace-write", "read-only", "read-only"],
  );
  const pending = fixture.transitions.filter(
    ({ patch }) => patch?.pipelineState?.writableResult?.stage === "correcting",
  );
  assert.ok(pending.length > 0);
  assert.ok(
    pending.every(
      ({ patch }) => patch.pipelineState.writableResult.attempts === 1,
    ),
  );
});

const SCOPE_ARTIFACT = "LOCAL_ARTIFACTS/check.json";
const scopeFailures = {
  availability: availabilityFailure,
  catalog: modelCatalogMiss,
  authentication: authenticationFailure,
  "output exhaustion": outputExhaustion,
};

async function createScopeFixture(t, failure, { changeDuringAttempt }) {
  const cause = scopeFailures[failure]();
  const infrastructure = [
    ...bootstrapReady("Worker").validationInfrastructure,
    SCOPE_ARTIFACT,
  ];
  let failed = false;
  const fixture = await createFixture(t, {
    async prepareProject(projectPath) {
      await mkdir(join(projectPath, "LOCAL_ARTIFACTS"));
      await writeFile(join(projectPath, SCOPE_ARTIFACT), "{}\n");
    },
    worker: [
      clarificationReady(),
      {
        ...bootstrapReady("Worker"),
        validationInfrastructure: infrastructure,
      },
      reconciliationResolved(),
    ],
    reviewer: [
      {
        ...bootstrapReady("Reviewer"),
        validationInfrastructure: infrastructure,
      },
    ],
    workWorker: [malformed(), implementationCompleted()],
    async onRoleRun(_role, request) {
      if (
        request.schema !== IMPLEMENTATION_SCHEMA ||
        request.access !== "read-only" ||
        failed
      )
        return;
      failed = true;
      if (changeDuringAttempt) await changeScopeArtifact(request.cwd);
      throw cause;
    },
  });
  const availability = attachAvailability(fixture);
  attachAuthentication(fixture);
  attachOutputExhaustion(fixture);
  fixture.runtime.catalogRetry = {
    code: "ERR_MODEL_CATALOG_RETRY",
    eligible: (candidate) => candidate === cause && failure === "catalog",
    hasWritableNoEffect: () => false,
    hasPossibleEffect: () => false,
    resuming: () => false,
    claimResume: () => false,
    details: (role, checkpoint) => ({
      code: "ERR_MODEL_CATALOG_RETRY",
      role,
      checkpoint,
    }),
  };
  return { availability, fixture };
}

function changeScopeArtifact(projectPath) {
  return writeFile(join(projectPath, SCOPE_ARTIFACT), '{"changed":true}\n');
}

function assertScopeDriftPause(fixture, paused) {
  assert.equal(paused.pause.reason, "unsafe_git_state");
  assert.equal(
    paused.pause.code,
    "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
  );
  assert.equal(paused.activeTurn, null);
  const reservation = paused.pipelineState.writableResult;
  assert.equal(reservation.stage, "correcting");
  assert.equal(reservation.attempts, 1);
  assert.equal(reservation.additionalAttempts, 0);
  assert.equal(paused.counters.fixRounds, 0);
  assert.deepEqual(
    resultCalls(fixture).map(({ access }) => access),
    ["workspace-write", "read-only"],
  );
  assert.equal(
    fixture.transitions.some(
      ({ patch }) =>
        patch?.pipelineState?.writableResult?.stage === "retry-ready",
    ),
    false,
  );
}

for (const failure of Object.keys(scopeFailures)) {
  test(`restatement ${failure} recovery rechecks its validation scope before publishing a continuation`, async (t) => {
    const { availability, fixture } = await createScopeFixture(t, failure, {
      changeDuringAttempt: true,
    });
    assertScopeDriftPause(fixture, await fixture.run());
    assert.equal(availability.delays.length, 0);
  });
}

for (const failure of ["authentication", "output exhaustion"]) {
  test(`explicit resume after restatement ${failure} rechecks its validation scope`, async (t) => {
    const { fixture } = await createScopeFixture(t, failure, {
      changeDuringAttempt: false,
    });
    const paused = await fixture.run();
    assert.equal(
      paused.pause.reason,
      failure === "authentication"
        ? "authentication_required"
        : "output_exhausted",
    );
    await changeScopeArtifact(fixture.projectPath);
    assertScopeDriftPause(fixture, await fixture.run());
  });
}

test("frozen input and native-policy changes stop correction before invoking it", async (t) => {
  const fixture = await createFixture(t, {
    workWorker: [malformed(), malformed()],
  });
  await fixture.run();
  const calls = fixture.calls.worker.length;
  await writeFile(join(fixture.taskPath, "task.md"), "Changed frozen input.\n");
  const changed = await fixture.run();
  assert.equal(changed.pause.reason, "task_input_changed");
  assert.equal(fixture.calls.worker.length, calls);

  const policyFixture = await createFixture(t, { workWorker: [malformed()] });
  const probe = policyFixture.runtime.adapters.worker.probe;
  policyFixture.runtime.adapters.worker.probe = async (options) => {
    if (options?.access === "read-only")
      throw Object.assign(new Error("PRIVATE_POLICY_VALUE"), {
        code: "ERR_PROVIDER_POLICY_CHANGED",
      });
    return probe(options);
  };
  await assert.rejects(policyFixture.run(), {
    code: "ERR_PROVIDER_POLICY_CHANGED",
  });
  assert.equal(resultCalls(policyFixture).length, 1);
  assert.equal(
    policyFixture.currentRun.pipelineState.writableResult.attempts,
    0,
  );
  assert.equal(
    policyFixture.currentRun.pipelineState.writableResult.stage,
    "ready",
  );
  assert.doesNotMatch(
    JSON.stringify(policyFixture.transitions),
    /PRIVATE_POLICY_VALUE/u,
  );
});

test("exhaustion offers one explicit read-only retry without renewing the automatic allowance", async (t) => {
  const fixture = await createFixture(t, {
    workWorker: [
      malformed(),
      malformed(),
      malformed(),
      implementationCompleted(),
      finalizationPassed(),
    ],
  });
  const first = await fixture.run();
  assert.equal(first.pause.reason, "writable_output_invalid");
  assert.equal(first.pipelineState.writableResult.attempts, 1);
  assert.equal(first.pipelineState.writableResult.additionalAttempts, 0);
  for (const mutate of [
    (run) => {
      run.pipelineStateVersion += 1;
    },
    (run) => {
      run.pipelineState.writableResult.attempts = 0;
    },
    (run) => {
      run.pipelineState.writableResult.response = "PRIVATE_REJECTED_VALUE";
    },
    (run) => {
      run.pipelineState.writableResult.diagnostic.field =
        "PRIVATE_REJECTED_VALUE";
    },
    (run) => {
      run.counters.fixRounds += 1;
    },
  ]) {
    const rejected = structuredClone(first);
    mutate(rejected);
    assert.throws(() => planExecutionPipeline.workflow.validateRun(rejected), {
      code: "ERR_INVALID_PLAN_EXECUTION_STATE",
    });
  }
  const projected = planExecutionPipeline.projections.pause(first);
  assert.deepEqual(projected.nextActions, [{ type: "resume", action: null }]);
  assert.match(projected.explanation, /one additional read-only/u);
  assert.deepEqual(projected.evidence, [
    "implementation: reason (empty-string).",
  ]);
  const fingerprint = first.pipelineState.repositoryBaseline.contentFingerprint;
  const second = await fixture.run();
  assert.equal(second.pause.reason, "writable_output_invalid");
  assert.equal(second.pipelineState.writableResult.attempts, 2);
  assert.equal(second.pipelineState.writableResult.additionalAttempts, 1);
  assert.equal(
    second.pipelineState.repositoryBaseline.contentFingerprint,
    fingerprint,
  );
  const done = await fixture.run();
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.deepEqual(
    resultCalls(fixture).map(({ access }) => access),
    ["workspace-write", "read-only", "read-only", "read-only"],
  );
  assert.equal(done.counters.fixRounds, 0);
  assert.equal(done.pipelineState.completedCommits.length, 1);
});

test("rejected recovery cannot adopt intervening candidate edits", async (t) => {
  const fixture = await createFixture(t, {
    workWorker: [malformed(), malformed()],
  });
  await fixture.run();
  const count = fixture.calls.worker.length;
  await writeFile(
    join(fixture.projectPath, "outside-edit.txt"),
    "preserve this\n",
  );
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "unsafe_git_state");
  assert.equal(fixture.calls.worker.length, count);
  assert.equal(paused.pipelineState.writableResult.additionalAttempts, 0);
  assert.equal(
    await readFile(join(fixture.projectPath, "outside-edit.txt"), "utf8"),
    "preserve this\n",
  );
});

test("result restatement cannot mutate the candidate", async (t) => {
  const fixture = await createFixture(t, {
    workWorker: [malformed(), implementationCompleted()],
    async onRoleRun(_role, request) {
      if (
        request.schema === IMPLEMENTATION_SCHEMA &&
        request.access === "read-only"
      )
        await writeFile(
          join(request.cwd, "unsafe.txt"),
          "preserved contamination\n",
        );
    },
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "read_only_agent_mutated_repository");
  assert.equal(paused.pipelineState.completedCommits.length, 0);
  assert.equal(paused.pipelineState.writableResult, null);
});

test("a validated blocker after malformed output remains a read-only checkpoint on resume", async (t) => {
  const fixture = await createFixture(t, {
    workWorker: [
      malformed(),
      implementationBlocked(),
      implementationCompleted(),
      finalizationPassed(),
    ],
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "environment_blocked");
  assert.equal(paused.pipelineState.writableResult.stage, "blocked");
  const done = await fixture.run();
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.deepEqual(
    resultCalls(fixture).map(({ access }) => access),
    ["workspace-write", "read-only", "read-only"],
  );
});

test("custom recovery retains earlier receipts and validates criterion evidence and exact output authority", async (t) => {
  let restatements = 0;
  let writes = 0;
  const fixture = await customExecutionFixture(t, "independent", {
    async beforeTurn({ saved, request, output }) {
      if (
        saved.pipelineState.currentStep !== 2 ||
        !["implement", "writable-result"].includes(saved.activeTurn.phase)
      )
        return;
      const customResult = {
        analysis: "The conclusion is supported by the supplied source.",
        evidence: [
          {
            criterionId: "traceability",
            observations: ["The conclusion cites source.md."],
          },
        ],
        outputPaths: [output],
      };
      const value = { ...implementationCompleted(), customResult };
      if (request.access === "workspace-write") {
        writes++;
        await writeFile(output, "preserved custom candidate\n");
        return { ...value, reason: "PRIVATE_REJECTED_VALUE" };
      }
      restatements++;
      return restatements === 1
        ? {
            ...value,
            customResult: { ...customResult, outputPaths: [saved.taskPath] },
          }
        : value;
    },
  });
  const paused = (await fixture.run()).run;
  assert.equal(paused.pause.reason, "writable_output_invalid");
  assert.equal(paused.pause.diagnostic.field, "customResult");
  const receipt = paused.pipelineState.customResults.accepted[0].receipt;
  const done = (await fixture.run()).run;
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(done.pipelineState.customResults.accepted[0].receipt, receipt);
  assert.equal(done.pipelineState.customResults.accepted.length, 2);
  assert.equal(
    await readFile(fixture.output, "utf8"),
    "preserved custom candidate\n",
  );
  assert.equal(writes, 1);
  assert.equal(restatements, 2);
  assert.deepEqual(done.pipelineState.completedCommits, []);
});

test("custom unfinished recovery requests a null result and preserves accepted receipts", async (t) => {
  const fixture = await customExecutionFixture(t, "independent", {
    beforeTurn({ saved, request }) {
      if (saved.pipelineState.currentStep !== 2) return;
      if (saved.activeTurn.phase === "review") {
        const {
          validationChange,
          finalizationFindingIds,
          validationEvidence,
          ...report
        } = reviewFindings("R1");
        return report;
      }
      if (saved.activeTurn.phase === "resolve-findings")
        return {
          ...resolution(),
          customResult: saved.pipelineState.customCandidate,
        };
      if (saved.activeTurn.phase === "writable-result") {
        assert.match(
          request.prompt,
          /Return customResult: null only for [^.]*UNFINISHED/u,
        );
        return { ...unfinished(), customResult: null };
      }
    },
  });
  const paused = (await fixture.run()).run;
  assert.equal(paused.pause.reason, "finding_repair_required");
  assert.equal(paused.pipelineState.customResults.accepted.length, 1);
  assert.equal(paused.pipelineState.writableResult.blockers[0].id, "R1");
});

test("malformed resolution retains original blockers and charges its mutation once", async (t) => {
  const badResolution = {
    ...resolution({ id: "R1", decision: "FIX" }),
    evidence: ["PRIVATE_REJECTED_VALUE"],
  };
  const disposition = resolution({ id: "R1", decision: "FIX" });
  disposition.decisions[0].reason =
    "Retain the historical early execution without validation credit.";
  disposition.decisions[0].evidence = [
    "All later checks remain assigned to FINALIZE.",
  ];
  const fixture = await createFixture(t, {
    workReviewer: [reviewFindings("R1"), reviewApproved()],
    workWorker: [
      implementationCompleted(),
      badResolution,
      disposition,
      finalizationPassed(),
    ],
    async onRoleRun(_role, request) {
      if (
        request.schema === FINDING_RESOLUTION_SCHEMA &&
        request.access === "workspace-write"
      )
        await writeFile(join(request.cwd, "fixed.txt"), "fixed candidate\n");
    },
  });
  const done = await fixture.run();
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(done.counters.fixRounds, 1);
  assert.deepEqual(
    done.pipelineState.workReports.find(
      ({ phase }) => phase === "RESOLVE_FINDINGS",
    ).decisions,
    disposition.decisions,
  );
  const terminal = fixture.calls.reviewer.at(-1);
  assert.ok(terminal.recoveryPrompt.includes(disposition.decisions[0].reason));
  assert.ok(
    terminal.recoveryPrompt.includes(disposition.decisions[0].evidence[0]),
  );
  assert.deepEqual(
    resultCalls(fixture, FINDING_RESOLUTION_SCHEMA).map(({ access }) => access),
    ["workspace-write", "read-only"],
  );
  assert.equal(
    fixture.calls.reviewer.filter(({ access }) => access === "read-only")
      .length > 1,
    true,
  );
  assert.equal(
    await readFile(join(fixture.projectPath, "fixed.txt"), "utf8"),
    "fixed candidate\n",
  );
  const charged = fixture.transitions.filter(
    ({ patch }) => patch?.pipelineState?.writableResult?.fixCharged,
  );
  assert.ok(charged.length > 0);
  assert.ok(charged.every(({ patch }) => patch.counters.fixRounds === 1));
  assert.doesNotMatch(
    JSON.stringify(fixture.transitions),
    /PRIVATE_REJECTED_VALUE/u,
  );
});

test("interrupted resolution reconciliation preserves its charged fix and original blockers", async (t) => {
  let interrupted = false;
  const fixture = await createFixture(t, {
    workReviewer: [reviewFindings("R1"), reviewApproved()],
    workWorker: [
      implementationCompleted(),
      resolution({ id: "R1", decision: "FIX" }),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
    ],
    async onRoleRun(_role, request) {
      if (
        request.schema === FINDING_RESOLUTION_SCHEMA &&
        request.access === "workspace-write"
      )
        await writeFile(join(request.cwd, "fixed.txt"), "preserved fix\n");
    },
    onTransition(run) {
      if (
        !interrupted &&
        run.pipelineState.writableResult?.phase === "RESOLVE_FINDINGS" &&
        run.pipelineState.writableResult.stage === "ready"
      ) {
        interrupted = true;
        throw Object.assign(new Error("Reconciliation response interrupted"), {
          code: "ERR_RUN_REVISION_CHANGED",
        });
      }
    },
  });
  await assert.rejects(fixture.run(), { code: "ERR_RUN_REVISION_CHANGED" });
  assert.equal(fixture.currentRun.counters.fixRounds, 1);
  assert.equal(
    fixture.currentRun.pipelineState.writableResult.blockers[0].id,
    "R1",
  );
  const done = await fixture.run();
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(done.counters.fixRounds, 1);
  assert.deepEqual(
    resultCalls(fixture, FINDING_RESOLUTION_SCHEMA).map(({ access }) => access),
    ["workspace-write", "read-only"],
  );
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    1,
  );
});

test("rework mutation is charged once even when its result requires restatement", async (t) => {
  const fixture = await createFixture(t, {
    arbiter: [stagnation("REWORK_IMPLEMENTATION")],
    workReviewer: [
      reviewFindings("R1"),
      reviewFindings("R2"),
      reviewApproved(),
    ],
    workWorker: [
      implementationCompleted(),
      resolution({ id: "R1", decision: "FIX" }),
      malformed(),
      implementationCompleted(),
      finalizationPassed(),
    ],
    async onRoleRun(_role, request) {
      if (
        request.schema === IMPLEMENTATION_SCHEMA &&
        request.access === "workspace-write" &&
        request.prompt.includes("Required rework direction")
      )
        await writeFile(
          join(request.cwd, "rework.txt"),
          "reworked candidate\n",
        );
    },
  });
  const done = await fixture.run({
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 1,
  });
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(done.counters.fixRounds, 2);
  assert.deepEqual(
    resultCalls(fixture).map(({ access }) => access),
    ["workspace-write", "workspace-write", "read-only"],
  );
});

test("restatement does not invent or dispute finalization blocker dispositions", async (t) => {
  const fixture = await createFixture(t, {
    workWorker: [
      implementationCompleted(),
      finalizationFailed("F1"),
      {
        ...resolution({ id: "F1", decision: "FIX" }),
        reason: "PRIVATE_REJECTED_VALUE",
      },
      resolution({ id: "F1", decision: "DISPUTE" }),
    ],
    async onRoleRun(_role, request) {
      if (
        request.schema === FINDING_RESOLUTION_SCHEMA &&
        request.access === "workspace-write"
      )
        await writeFile(
          join(request.cwd, "finalization-fix.txt"),
          "preserved fix\n",
        );
    },
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "writable_output_invalid");
  assert.equal(paused.pipelineState.writableResult.blockers[0].id, "F1");
  assert.equal(paused.pause.diagnostic.constraint, "disputable-blocker-only");
  assert.deepEqual(paused.pipelineState.pendingDisputes, []);
});

for (const boundary of ["invoking", "ready", "correcting", "accepted"]) {
  test(`interruption at ${boundary} neither replays a writable turn nor renews correction accounting`, async (t) => {
    let interrupted = false;
    let observedWritable = false;
    const fixture = await createFixture(t, {
      workWorker: [
        malformed(),
        implementationCompleted(),
        finalizationPassed(),
      ],
      onTransition(run, patch) {
        const stage = run.pipelineState.writableResult?.stage;
        const matches =
          boundary === "accepted"
            ? observedWritable &&
              run.pipelineState.writableResult === null &&
              run.pipelineState.workflowState === "REVIEW"
            : stage === boundary;
        if (stage !== undefined) observedWritable = true;
        if (matches && !interrupted) {
          interrupted = true;
          throw Object.assign(new Error("Publication response interrupted"), {
            code: "ERR_RUN_REVISION_CHANGED",
          });
        }
      },
    });
    if (boundary === "invoking") {
      // startAgentTurn owns this boundary rather than ordinary transitions.
      const start = fixture.runtime.startAgentTurn.bind(fixture.runtime);
      fixture.runtime.startAgentTurn = async (...args) => {
        const run = await start(...args);
        if (
          !interrupted &&
          run.pipelineState.writableResult?.stage === "invoking"
        ) {
          interrupted = true;
          await writeFile(
            join(fixture.projectPath, "partial.txt"),
            "partial work\n",
          );
          throw Object.assign(new Error("Turn response interrupted"), {
            code: "ERR_RUN_REVISION_CHANGED",
          });
        }
        return run;
      };
      // The interrupted native turn yielded no output; restatement supplies
      // the first queued response, then the explicitly authorized replacement.
    }
    await assert.rejects(fixture.run(), { code: "ERR_RUN_REVISION_CHANGED" });
    assert.ok(interrupted);
    let resumed = await fixture.run();
    if (boundary === "correcting") {
      assert.equal(resumed.pause.reason, "writable_output_invalid");
      assert.equal(resumed.pipelineState.writableResult.attempts, 1);
      resumed = await fixture.run();
    } else if (
      boundary === "invoking" &&
      resumed.pause?.reason === "writable_output_invalid"
    ) {
      resumed = await fixture.run();
    }
    assert.equal(resumed.pipelineState.workflowState, "DONE");
    assert.ok(
      resultCalls(fixture).filter(({ access }) => access === "workspace-write")
        .length <= 1,
    );
    assert.equal(resumed.pipelineState.completedCommits.length, 1);
    assert.equal(
      fixture.calls.worker.filter(({ access }) => access === "local-commit")
        .length,
      1,
    );
  });
}

test("lost session publication preserves the retired writable checkpoint for restatement", async (t) => {
  const interrupted = new Error("Session publication response interrupted");
  const fixture = await createFixture(t, {
    workWorker: [malformed(), implementationCompleted(), finalizationPassed()],
  });
  const record = fixture.runtime.recordChildSession.bind(fixture.runtime);
  let stopped = false;
  fixture.runtime.recordChildSession = async (...args) => {
    const run = await record(...args);
    if (!stopped && run.pipelineState.writableResult?.stage === "ready") {
      stopped = true;
      throw interrupted;
    }
    return run;
  };
  await assert.rejects(fixture.run(), (cause) => cause === interrupted);
  assert.equal(fixture.currentRun.pipelineState.workflowState, "IMPLEMENT");
  assert.equal(fixture.currentRun.pipelineState.writableResult.stage, "ready");
  assert.equal(fixture.currentRun.activeTurn, null);
  const done = await fixture.run();
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.deepEqual(
    resultCalls(fixture).map(({ access }) => access),
    ["workspace-write", "read-only"],
  );
});

test("new recovery diagnostics accept identities only and migration grants no recovery authority", () => {
  const candidate = {
    field: "decisions[31].reason",
    constraint: "empty-string",
  };
  assert.equal(
    writableResultDiagnostic({ diagnostic: candidate }, "RESOLVE_FINDINGS")
      .field,
    candidate.field,
  );
  for (const diagnostic of [
    { field: "decisions[32].reason", constraint: "empty-string" },
    { field: "reason", constraint: "PRIVATE_VALUE" },
    { field: "PRIVATE_VALUE", constraint: "empty-string" },
  ])
    assert.equal(
      writableResultDiagnostic({ diagnostic }, "IMPLEMENT").constraint,
      "semantic-contract",
    );
  const state = planExecutionPipeline.workflow.createState();
  const legacy = { ...state };
  delete legacy.writableResult;
  assert.deepEqual(
    planExecutionPipeline.migrations[37]({ pipelineState: legacy }),
    state,
  );
});
