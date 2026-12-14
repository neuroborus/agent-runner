import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { createMcpControlPlane, main } from "../../../src/index.js";
import { attachInactivity } from "../../../test/support/inactivity.js";

import { polishingPipeline } from "../src/index.js";
import { FINDING_RESOLUTION_SCHEMA } from "../src/schemas.js";
import { assertRun, selectResolutionRoute } from "../src/workflow-contract.js";
import {
  SETTINGS,
  bootstrapReady,
  candidateApproved,
  candidateClean,
  checkAndFix,
  candidateFindings,
  clarificationReady,
  createFixture,
  finalizationPassed,
  polishingCompleted,
  productDecision,
  reconciliationResolved,
  resolution,
  reviewFindings,
  stagnationDirection,
} from "./support/index.js";

const decision = productDecision(
  stagnationDirection("PRODUCT_DECISION_REQUIRED"),
);
const invalidDirection = {
  ...stagnationDirection(),
  direction: "PRIVATE_VALUE",
};
const multilineRationale = (first) => ({
  ...stagnationDirection(),
  rationale: `${first}\nSecond line.`,
});
const rationaleDiagnostic = {
  role: "arbiter",
  phase: "stagnation",
  contract: "stagnation-arbitration",
  field: "rationale",
  constraint: "nonempty-plain-text-up-to-4000-characters",
};

function captureArbiterRetirements(fixture) {
  const saved = [];
  const retire = fixture.runtime.finishAgentTurn;
  fixture.runtime.finishAgentTurn = async (turn, options) => {
    if (turn.role === "arbiter") {
      assert.equal(fixture.currentRun.activeTurn.role, "arbiter");
      saved.push(fixture.currentRun.pipelineState.stagnationCorrection);
    }
    return retire(turn, options);
  };
  return saved;
}

function stagnationFixture(t, { retainedFinalization, ...options } = {}) {
  const combined = options.mode === "combined";
  const finding = combined ? candidateFindings("R1") : reviewFindings();
  const convergence = combined ? [checkAndFix(), candidateClean()] : [];
  const finalization = retainedFinalization ?? finalizationPassed();
  return createFixture(t, {
    modeSettings: { maxSameFindingRounds: 5, stagnationWindowRounds: 1 },
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      ...convergence,
      ...(retainedFinalization === undefined ? [] : [finalization]),
      resolution("FIX", "R1"),
      ...convergence,
    ],
    reviewer: [
      bootstrapReady("Reviewer"),
      ...(retainedFinalization === undefined ? [] : [candidateApproved()]),
      ...(retainedFinalization === undefined
        ? [finding, finding]
        : [
            {
              ...finding,
              validationChange: "ACCEPTED",
              validationEvidence: ["The task permits this infrastructure."],
            },
            candidateApproved(),
            {
              ...finding,
              validationChange: "ACCEPTED",
              validationEvidence: ["The task permits this infrastructure."],
            },
          ]),
    ],
    ...options,
  });
}

test("selects the polishing resolution route in priority order", () => {
  const active = {
    settings: SETTINGS,
    findings: [{ id: "R1" }],
    pendingDisputes: [{ findingId: "R1" }],
    disputeCounts: { R1: SETTINGS.maxDisputesPerFinding },
    disputeHistory: [
      {
        findingId: "R1",
        attempt: SETTINGS.maxDisputesPerFinding,
        direction: "UPHOLD",
      },
    ],
    sameFindingRounds: { R1: SETTINGS.maxSameFindingRounds },
    blockedSinceStagnation: SETTINGS.stagnationWindowRounds,
    stagnationArbitrationUsed: false,
    finalizationResult: null,
  };
  const select = (patch) => selectResolutionRoute({ ...active, ...patch }).kind;
  const fingerprint = "a".repeat(64);
  assert.equal(
    select({
      findings: [],
      finalizedFingerprint: fingerprint,
      finalizationResult: { status: "PASS", fingerprint },
    }),
    "candidate-reconvergence",
  );
  assert.equal(select({}), "finding-arbitration");
  assert.equal(select({ disputeHistory: [] }), "reconsider-disputes");
  assert.equal(
    select({ finalizationResult: { status: "FAIL" } }),
    "stable-findings",
  );
  const unstuckFindings = { pendingDisputes: [], sameFindingRounds: {} };
  assert.equal(select(unstuckFindings), "stagnation-arbitration");
  assert.equal(
    select({ ...unstuckFindings, stagnationArbitrationUsed: true }),
    "recurrent-stagnation",
  );
  const combined = { ...SETTINGS, mode: "combined" };
  assert.equal(
    select({ ...unstuckFindings, settings: combined }),
    "stagnation-arbitration",
  );
  assert.equal(
    select({ ...unstuckFindings, settings: combined, findings: [] }),
    "recurrent-stagnation",
  );
  assert.equal(
    select({
      ...unstuckFindings,
      settings: combined,
      finalizationResult: { status: "FAIL" },
    }),
    "recurrent-stagnation",
  );
  assert.equal(
    select({ ...unstuckFindings, blockedSinceStagnation: 0 }),
    "resolution",
  );
});

for (const [mode, failure] of [
  ["independent", "shape"],
  ["combined", "provider"],
]) {
  test(`publishes ${failure} rejection and corrected stagnation decision before retirement in ${mode} mode`, async (t) => {
    const fixture = await stagnationFixture(t, {
      mode,
      arbiter: failure === "shape" ? [null, decision] : [decision],
      onRoleRun(role, request, count) {
        if (role !== "arbiter") return;
        assert.equal(request.access, "read-only");
        assert.equal(request.session, undefined);
        if (count === 1 && failure === "provider")
          throw Object.assign(new Error("PRIVATE_PROVIDER_TEXT"), {
            failureClass: "structured-output",
          });
      },
    });
    const saved = [];
    const retire = fixture.runtime.finishAgentTurn;
    fixture.runtime.finishAgentTurn = async (turn, options) => {
      if (turn.role === "arbiter") {
        assert.equal(fixture.currentRun.activeTurn.role, "arbiter");
        assert.equal(
          fixture.currentRun.pipelineState.pendingClarificationAppend,
          null,
        );
        saved.push(fixture.currentRun.pipelineState.stagnationCorrection);
      }
      return retire(turn, options);
    };

    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "product_decision_required");
    assert.deepEqual(
      saved.map(({ stage, attempts }) => [stage, attempts]),
      [
        ["ready", 1],
        ["invoked", 2],
      ],
    );
    assert.equal(
      saved[0].outputDiagnostics[0].constraint,
      failure === "shape" ? "single-object" : "provider-structured-output",
    );
    assert.equal(saved[1].decisionIntent.decision.question, decision.question);
    assert.match(fixture.calls.arbiter[1].prompt, /Diagnostic batch/u);
    assert.doesNotMatch(
      fixture.calls.arbiter[1].prompt,
      /PRIVATE_PROVIDER_TEXT/u,
    );
    assert.equal(paused.pipelineState.stagnationCorrection, null);
    assert.equal(paused.pipelineState.pendingEdit.action, "product-decision");
    assert.equal(paused.counters.productDecisions, 1);
  });
}

test("a second stagnation rejection replaces diagnostics and null resume grants one correction", async (t) => {
  const fixture = await stagnationFixture(t, {
    arbiter: [null, invalidDirection, decision],
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "arbitration_output_invalid");
  assert.equal(paused.activeTurn, null);
  assert.equal(paused.pipelineState.stagnationCorrection.stage, "exhausted");
  assert.equal(paused.pipelineState.stagnationCorrection.attempts, 2);
  const projection = polishingPipeline.projections.pause(paused);
  assert.deepEqual(projection.evidence, [
    "Arbiter field direction violated stagnation-direction.",
  ]);
  assert.deepEqual(projection.nextActions, [{ type: "resume", action: null }]);
  assert.equal(projection.resumeState, "RESOLVE_FINDINGS");
  const runner = {
    async status() {
      return { run: paused, directoryPath: fixture.directoryPath };
    },
  };
  const control = createMcpControlPlane({
    runner,
    runStore: {
      async inspectRunLeaseOwner() {
        return null;
      },
    },
  });
  const status = await control.runStatus({ runId: paused.runId });
  assert.deepEqual(status.pause, projection);
  let output = "";
  assert.equal(
    await main(["status", "--run", paused.runId], {
      runner,
      runtimeAdmission: { withAdmission: (_role, operate) => operate() },
      stdout: {
        write(chunk) {
          output += chunk;
        },
      },
      stderr: {
        write(chunk) {
          assert.fail(chunk);
        },
      },
    }),
    0,
  );
  assert.ok(output.includes(projection.evidence[0]));
  assert.ok(output.includes(`agent-run resume --run ${paused.runId}`));
  assert.doesNotMatch(JSON.stringify(paused), /PRIVATE_VALUE/u);
  assert.throws(
    () =>
      assertRun({
        ...paused,
        pipelineState: {
          ...paused.pipelineState,
          stagnationCorrection: {
            ...paused.pipelineState.stagnationCorrection,
            bindingFingerprint: "a".repeat(64),
          },
        },
      }),
    /stagnation correction is invalid/u,
  );

  const retried = await fixture.run();
  assert.equal(retried.pause.reason, "product_decision_required");
  assert.equal(retried.counters.productDecisions, 1);
  assert.equal(fixture.calls.arbiter.length, 3);
});

test("a corrected stagnation rationale applies its direction and clears the checkpoint together", async (t) => {
  const fixture = await stagnationFixture(t, {
    arbiter: [multilineRationale("PRIVATE_RATIONALE"), stagnationDirection()],
  });
  const saved = captureArbiterRetirements(fixture);
  const transition = fixture.runtime.transition;
  const settled = new Error("Stagnation direction settled.");
  let applied;
  fixture.runtime.transition = async (patch, options) => {
    const before = fixture.currentRun.pipelineState.stagnationCorrection;
    const next = await transition(patch, options);
    if (before !== null && next.pipelineState.stagnationCorrection === null) {
      applied = { before, state: next.pipelineState };
      throw settled;
    }
    return next;
  };

  await assert.rejects(fixture.run(), (cause) => cause === settled);
  assert.deepEqual(
    saved.map(({ stage, attempts }) => [stage, attempts]),
    [
      ["ready", 1],
      ["invoked", 2],
    ],
  );
  assert.deepEqual(saved[0].outputDiagnostics, [rationaleDiagnostic]);
  assert.equal(saved[0].direction, null);
  assert.equal(saved[1].direction.rationale, stagnationDirection().rationale);
  assert.match(fixture.calls.arbiter[1].prompt, /Diagnostic batch/u);
  assert.doesNotMatch(fixture.calls.arbiter[1].prompt, /PRIVATE_RATIONALE/u);
  assert.equal(applied.before.stage, "invoked");
  assert.equal(applied.state.stagnationArbitrationUsed, true);
  assert.deepEqual(applied.state.stagnationDirection, {
    direction: "CONTINUE_FIXES",
    rationale: stagnationDirection().rationale,
  });
  assert.equal(fixture.calls.arbiter.length, 2);
});

test("a repeated invalid stagnation rationale exhausts without granting authority", async (t) => {
  const fixture = await stagnationFixture(t, {
    arbiter: [
      multilineRationale("PRIVATE_RATIONALE"),
      multilineRationale("PRIVATE_CORRECTION"),
    ],
  });
  const saved = captureArbiterRetirements(fixture);
  let reviewerCalls;
  const start = fixture.runtime.startAgentTurn;
  fixture.runtime.startAgentTurn = async (turn, options) => {
    if (turn.role === "arbiter")
      reviewerCalls ??= fixture.calls.reviewer.length;
    return start(turn, options);
  };

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "arbitration_output_invalid");
  assert.equal(paused.activeTurn, null);
  assert.equal(paused.pause.resumeState, "RESOLVE_FINDINGS");
  assert.equal(saved.length, 1);
  assert.equal(saved[0].stage, "ready");
  assert.deepEqual(saved[0].outputDiagnostics, [rationaleDiagnostic]);
  const correction = paused.pipelineState.stagnationCorrection;
  assert.equal(correction.stage, "exhausted");
  assert.equal(correction.attempts, 2);
  assert.equal(correction.additionalAttempts, 0);
  assert.equal(correction.retryAuthorized, false);
  assert.deepEqual(correction.outputDiagnostics, [rationaleDiagnostic]);
  assert.equal(correction.direction, null);
  assert.equal(correction.decisionIntent, null);
  assert.equal(paused.pipelineState.stagnationArbitrationUsed, false);
  assert.equal(paused.pipelineState.stagnationDirection, null);
  assert.equal(paused.pipelineState.additionalFixRounds, 0);
  assert.equal(paused.pipelineState.pendingClarificationAppend, null);
  assert.equal(paused.counters.productDecisions, 0);
  assert.deepEqual(
    paused.pipelineState.findings.map(({ id }) => id),
    ["R1"],
  );
  assert.equal(fixture.calls.reviewer.length, reviewerCalls);
  assert.equal(fixture.calls.arbiter.length, 2);
  assert.deepEqual(polishingPipeline.projections.pause(paused).evidence, [
    "Arbiter field rationale violated nonempty-plain-text-up-to-4000-characters.",
  ]);
  assert.doesNotMatch(
    JSON.stringify(paused),
    /PRIVATE_RATIONALE|PRIVATE_CORRECTION/u,
  );
});

test("an uncertain stagnation disposition leaves its turn unretired", async (t) => {
  const fixture = await stagnationFixture(t, { arbiter: [null, decision] });
  const transition = fixture.runtime.transition;
  const failure = new Error("Unacknowledged disposition.");
  let injected = false;
  fixture.runtime.transition = async (patch, options) => {
    const next = await transition(patch, options);
    if (
      !injected &&
      patch.pipelineState.stagnationCorrection?.stage === "ready"
    ) {
      injected = true;
      throw failure;
    }
    return next;
  };
  await assert.rejects(fixture.run(), (cause) => cause === failure);
  assert.equal(fixture.currentRun.activeTurn.role, "arbiter");
  assert.equal(
    fixture.currentRun.pipelineState.stagnationCorrection.stage,
    "ready",
  );
  await fixture.recover();
  assert.equal((await fixture.run()).pause.reason, "product_decision_required");
  assert.equal(fixture.calls.arbiter.length, 2);
});

test("stagnation correction checks finalization-only infrastructure before dispatch", async (t) => {
  const file = "LOCAL_ARTIFACTS/finalization.json";
  const finalization = finalizationPassed();
  const fixture = await stagnationFixture(t, {
    retainedFinalization: {
      ...finalization,
      validationInfrastructure: [
        ...finalization.validationInfrastructure,
        file,
      ],
    },
    arbiter: [null, decision],
    async prepareProject(projectPath) {
      await mkdir(join(projectPath, "LOCAL_ARTIFACTS"), { recursive: true });
      await writeFile(join(projectPath, file), "before\n");
    },
  });
  const transition = fixture.runtime.transition;
  let baseline;
  let established;
  fixture.runtime.transition = async (patch, options) => {
    const producing = patch.pipelineState;
    if (producing.workflowState === "POLISH")
      established = {
        validationInfrastructure: producing.validationInfrastructure,
        validationInfrastructureFingerprint:
          producing.validationInfrastructureFingerprint,
      };
    if (
      producing.blockedSinceStagnation === 1 &&
      producing.stagnationCorrection === null
    ) {
      // Model a retained finalization whose additional inventory is tracked
      // only in its own evidence record.
      patch = { ...patch, pipelineState: { ...producing, ...established } };
    }
    const next = await transition(patch, options);
    const state = next.pipelineState;
    if (state.stagnationCorrection?.stage === "ready") {
      assert.ok(
        state.finalizationResult.validationInfrastructure.includes(file),
      );
      assert.ok(!state.validationInfrastructure.includes(file));
      baseline = state.repositoryBaseline;
      await writeFile(join(fixture.projectPath, file), "changed\n");
    }
    return next;
  };
  const paused = await fixture.run();
  assert.equal(
    paused.pause.code,
    "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
    JSON.stringify(paused.pause),
  );
  assert.deepEqual(paused.pipelineState.repositoryBaseline, baseline);
  assert.equal(paused.pipelineState.stagnationCorrection.stage, "ready");
  assert.equal(fixture.calls.arbiter.length, 1);
});

for (const [coordinator, reason] of [
  ["outputExhaustion", "output_exhausted"],
  ["authentication", "authentication_required"],
]) {
  test(`stagnation preserves the ${reason} provider pause and consumed charge`, async (t) => {
    const disposition = new Error("Provider disposition.");
    const fixture = await stagnationFixture(t, {
      arbiter: [decision],
      onRoleRun(role, _request, count) {
        if (role === "arbiter" && count === 1) throw disposition;
        if (role === "arbiter")
          assert.equal(
            fixture.currentRun.pipelineState.stagnationCorrection.attempts,
            1,
          );
      },
    });
    fixture.runtime[coordinator] = {
      eligible: (error) => error === disposition,
      hasPossibleEffect: () => false,
    };
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, reason);
    if (coordinator === "outputExhaustion")
      assert.equal(
        paused.pause.checkpoint,
        "resolve-findings:read-only:stagnation",
      );
    assert.deepEqual(
      paused.pipelineState.stagnationCorrection.outputDiagnostics,
      [],
    );
    assert.equal(paused.pipelineState.stagnationCorrection.attempts, 1);
    const recovered = await fixture.run();
    assert.equal(recovered.pause.reason, "product_decision_required");
  });
}

test("a resumed stagnation output pause does not exhaust the next Worker fix budget", async (t) => {
  const disposition = new Error("Provider disposition.");
  const stop = new Error("Observed Worker resolution.");
  let observed;
  const fixture = await stagnationFixture(t, {
    arbiter: [stagnationDirection()],
    onRoleRun(role, request, count) {
      if (role === "arbiter" && count === 1) throw disposition;
      if (
        role === "worker" &&
        request.schema === FINDING_RESOLUTION_SCHEMA &&
        fixture.calls.arbiter.length === 2
      ) {
        observed ??= {
          access: request.access,
          fixRounds: fixture.currentRun.counters.fixRounds,
        };
        throw stop;
      }
    },
  });
  fixture.runtime.outputExhaustion = {
    eligible: (error) => error === disposition,
    hasPossibleEffect: () => false,
  };
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "output_exhausted");
  assert.equal(
    paused.pause.checkpoint,
    "resolve-findings:read-only:stagnation",
  );

  await fixture.run().catch((cause) => assert.equal(cause, stop));
  assert.equal(
    fixture.currentRun.pipelineState.stagnationArbitrationUsed,
    true,
  );
  assert.equal(observed?.access, "workspace-write");
  assert.ok(observed.fixRounds < SETTINGS.maxFixRounds);
});

test("stagnation inactivity recovery exhausts an explicitly authorized correction lost after turn start", async (t) => {
  const failure = new Error("Interrupted correction publication.");
  let inactivity;
  let reconstructionCount = 0;
  const fixture = await stagnationFixture(t, {
    arbiter: [decision],
    onRoleRun(role, request, count) {
      if (role === "arbiter" && count === 1) return inactivity.expire(request);
    },
  });
  inactivity = await attachInactivity(fixture, {
    onRecord(run) {
      if (run.inactivityRecovery.status === "reconstructing")
        reconstructionCount++;
    },
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "arbitration_output_invalid");
  assert.equal(paused.inactivityRecovery.status, "expired");
  inactivity.restart();
  const start = fixture.runtime.startAgentTurn;
  fixture.runtime.startAgentTurn = async (turn, options) => {
    const next = await start(turn, options);
    if (turn.role === "arbiter") throw failure;
    return next;
  };

  await assert.rejects(fixture.run(), (cause) => cause === failure);
  const saved = fixture.currentRun;
  assert.equal(saved.inactivityRecovery.status, "reconstructing");
  assert.equal(saved.inactivityRecovery.attempt, 2);
  assert.equal(saved.pipelineState.stagnationCorrection.stage, "invoked");
  assert.equal(saved.pipelineState.stagnationCorrection.attempts, 2);

  inactivity.restart();
  const recovered = await fixture.run();
  assert.equal(recovered.pause.reason, "arbitration_output_invalid");
  assert.equal(recovered.pipelineState.stagnationCorrection.attempts, 2);
  assert.equal(fixture.calls.arbiter.length, 1);
  assert.equal(reconstructionCount, 1);
});
