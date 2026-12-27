import assert from "node:assert/strict";
import test from "node:test";

import {
  CANDIDATE_REVIEW_SCHEMA,
  FINALIZATION_SCHEMA,
} from "../src/schemas.js";
import {
  STAGNATION_FALLBACK,
  STAGNATION_OUTPUT_SETTINGS,
  STAGNATION_SEMANTIC,
  STAGNATION_TEXT_RULE,
  createFixture,
  finalizationFailed,
  finalizationPassed,
  implementationCompleted,
  reconsideration,
  rejectedStagnation,
  resolution,
  reviewApproved,
  reviewFindings,
  stagnation,
  stagnationCorrections,
  stagnationOutputFixture,
  terminalConfirmation,
} from "./support/index.js";

test("preserves a mixed dispute through stagnation rework", async (t) => {
  const fixture = await createFixture(t, {
    arbiter: [stagnation("REWORK_IMPLEMENTATION")],
    workReviewer: [
      reviewFindings("R1", "R2"),
      reconsideration("WITHDRAW", "R2"),
      reviewApproved(),
    ],
    workWorker: [
      implementationCompleted(),
      resolution(
        { id: "R1", decision: "FIX" },
        { id: "R2", decision: "DISPUTE" },
      ),
      finalizationFailed("F1"),
      implementationCompleted(),
      finalizationPassed(),
    ],
  });

  const result = await fixture.run({
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 1,
  });

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 2);
  assert.equal(result.pipelineState.disputeHistory.at(-1).findingId, "R2");
  assert.equal(
    result.pipelineState.disputeHistory.at(-1).direction,
    "WITHDRAW",
  );
  assert.equal(fixture.calls.arbiter.length, 1);
  assert.ok(
    fixture.calls.worker.some(({ prompt, recoveryPrompt }) =>
      /Persisted correction context[\s\S]*pendingDisputes[\s\S]*R2/u.test(
        recoveryPrompt ?? prompt,
      ),
    ),
  );
});

test("keeps terminal stagnation reconsideration inside confirmation", async (t) => {
  const fixture = await createFixture(t, {
    arbiter: [stagnation("RECONSIDER_FINDINGS", ["R3"])],
    workReviewer: [
      terminalConfirmation(reviewFindings("R1")),
      terminalConfirmation(reviewFindings("R2")),
      terminalConfirmation(reviewFindings("R3")),
      terminalConfirmation(reviewApproved()),
    ],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
      resolution({ id: "R2", decision: "FIX" }),
      finalizationPassed(),
    ],
  });

  const result = await fixture.run({
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 2,
  });

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.stagnationArbitrationUsed, true);
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    1,
  );
  const candidateReviews = fixture.calls.reviewer.filter(
    ({ schema }) => schema === CANDIDATE_REVIEW_SCHEMA,
  );
  assert.match(
    candidateReviews.at(-1).prompt,
    /Reconsider these current finding IDs as requested by the Arbiter:\nR3/u,
  );
});

test("preserves stagnation rework while waiting for fix budget", async (t) => {
  const fixture = await createFixture(t, {
    arbiter: [stagnation("REWORK_IMPLEMENTATION")],
    workReviewer: [
      reviewFindings("R1"),
      reviewFindings("R2"),
      reviewApproved(),
    ],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
      implementationCompleted(),
      finalizationPassed(),
    ],
  });

  const paused = await fixture.run({
    maxFixRoundsPerStep: 1,
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 1,
  });

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "fix_limit_reached");
  assert.equal(paused.pause.resumeState, "IMPLEMENT");
  assert.equal(
    paused.pipelineState.implementationDirection.direction,
    "REWORK_IMPLEMENTATION",
  );
  assert.equal(paused.pipelineState.stagnationArbitrationUsed, true);
  assert.equal(fixture.calls.arbiter.length, 1);

  const result = await fixture.run({}, { type: "extra-fix-rounds", amount: 1 });

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 2);
  assert.equal(fixture.calls.arbiter.length, 1);
});

test("pauses after stagnation recurs following its one arbitration", async (t) => {
  const fixture = await createFixture(t, {
    arbiter: [
      {
        ...stagnation("CONTINUE_FIXES"),
        rationale: "Synthetic-multiline-marker first.\nSecond line.",
      },
      stagnation("CONTINUE_FIXES"),
    ],
    workReviewer: [
      reviewFindings("R1"),
      reviewFindings("R2"),
      reviewFindings("R3"),
    ],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
      resolution({ id: "R2", decision: "FIX" }),
      finalizationPassed(),
    ],
  });

  const result = await fixture.run({
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 1,
  });

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "no_progress");
  assert.equal(result.pause.resumeState, "RESOLVE_FINDINGS");
  // The bounded automatic correction accepts a valid single-line rationale.
  assert.equal(fixture.calls.arbiter.length, 2);
  assert.deepEqual(result.pipelineState.stagnationDirection, {
    direction: "CONTINUE_FIXES",
    rationale: "The minimal next direction is CONTINUE_FIXES.",
  });
  assert.deepEqual(
    result.pipelineState.bootstrapCorrections.filter(({ diagnostics }) =>
      diagnostics.every(({ phase }) => phase === "stagnation"),
    ),
    [
      {
        attempt: 1,
        diagnostics: [
          {
            role: "arbiter",
            phase: "stagnation",
            contract: "stagnation",
            field: "result",
            constraint: "stagnation-semantic-contract",
          },
        ],
      },
    ],
  );
  assert.equal(result.pipelineState.pendingBootstrapCorrection, null);
  const correctionPrompt = fixture.calls.arbiter[1].prompt;
  assert.ok(correctionPrompt.includes(STAGNATION_TEXT_RULE));
  assert.ok(
    correctionPrompt.includes(
      "Latest Runner-validated rejection: rationale (single-line-without-control-characters).",
    ),
  );
  assert.ok(!correctionPrompt.includes("Synthetic-multiline-marker"));
});

test("pauses again when the stagnation retry is rejected", async (t) => {
  const fixture = await stagnationOutputFixture(t, [
    rejectedStagnation(),
    { ...stagnation("CONTINUE_FIXES"), reason: "Not applicable." },
    rejectedStagnation(),
  ]);
  const pausedActivities = () =>
    fixture.transitions
      .map(({ options }) => options?.activity)
      .filter((activity) => activity?.kind === "paused");

  const paused = await fixture.run(STAGNATION_OUTPUT_SETTINGS);
  const repaused = await fixture.run(STAGNATION_OUTPUT_SETTINGS);

  assert.equal(repaused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.deepEqual(repaused.pause, paused.pause);
  assert.equal(fixture.calls.arbiter.length, 3);
  // Each pause publishes its own latest rejection, not the first marker.
  const prefix = "Plan execution paused: arbitration_output_invalid.";
  assert.deepEqual(
    pausedActivities(),
    [
      "reason (inactive-for-continue-fixes)",
      "findingIds (nonempty-for-reconsider-findings)",
    ].map((rejection) => ({
      actor: "runner",
      phase: "resolution",
      kind: "paused",
      message: `${prefix} Latest Arbiter rejection: ${rejection}.`,
    })),
  );
  for (const { message } of pausedActivities())
    assert.doesNotMatch(message, /stagnation-semantic-contract/u);
  for (const run of [paused, repaused]) {
    assert.deepEqual(stagnationCorrections(run), [
      { attempt: 1, diagnostics: [STAGNATION_SEMANTIC] },
    ]);
    assert.deepEqual(
      run.pipelineState.pendingBootstrapCorrection,
      stagnationCorrections(run)[0],
    );
  }
  assert.deepEqual(
    repaused.pipelineState.bootstrapCorrections,
    paused.pipelineState.bootstrapCorrections,
  );
});

test("keeps malformed stagnation envelopes on the bounded failure path", async (t) => {
  const { rationale: _, ...missingRationale } = stagnation("CONTINUE_FIXES");
  const extraField = { ...rejectedStagnation(), extra: "" };
  for (const [name, outputs] of [
    ["missing rationale", [missingRationale, missingRationale]],
    ["extra field", [extraField, extraField]],
  ])
    await t.test(name, async (t) => {
      const fixture = await stagnationOutputFixture(t, outputs);

      await assert.rejects(
        fixture.run(STAGNATION_OUTPUT_SETTINGS),
        (error) => error.code === "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
      );

      assert.equal(fixture.calls.arbiter.length, 2);
      assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
      assert.equal(fixture.currentRun.pause.reason, "internal_failure");
      assert.deepEqual(
        fixture.currentRun.pause.diagnostic,
        STAGNATION_FALLBACK,
      );
      assert.deepEqual(stagnationCorrections(fixture.currentRun), [
        { attempt: 1, diagnostics: [STAGNATION_FALLBACK] },
      ]);
    });
});

test("fails a provider structured-output stagnation correction after a semantic rejection", async (t) => {
  const fixture = await stagnationOutputFixture(t, [rejectedStagnation()], {
    onRoleRun(role, request, call) {
      if (role !== "arbiter" || call !== 2) return;
      throw Object.assign(new Error("Provider output was invalid."), {
        code: "ERR_TEST_STAGNATION_OUTPUT",
        failureClass: "structured-output",
      });
    },
  });

  await assert.rejects(
    fixture.run(STAGNATION_OUTPUT_SETTINGS),
    (error) => error.code === "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
  );

  assert.equal(fixture.calls.arbiter.length, 2);
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.equal(fixture.currentRun.pause.reason, "internal_failure");
  assert.notDeepEqual(
    [fixture.currentRun.pause.diagnostic],
    [STAGNATION_SEMANTIC],
  );
});

test("keeps unmarked stagnation failures and provider sequences unchanged", async (t) => {
  const thrown = stagnation("CONTINUE_FIXES");
  Object.defineProperty(thrown, "direction", {
    enumerable: true,
    get() {
      throw Object.assign(new Error("Normalizer input failed."), {
        code: "ERR_TEST_STAGNATION_INPUT",
      });
    },
  });
  await t.test("non-output exception", async (t) => {
    const fixture = await stagnationOutputFixture(t, [thrown]);

    await assert.rejects(
      fixture.run(STAGNATION_OUTPUT_SETTINGS),
      (error) => error.code === "ERR_TEST_STAGNATION_INPUT",
    );

    assert.equal(fixture.calls.arbiter.length, 1);
    assert.equal(fixture.currentRun.pause.reason, "internal_failure");
    assert.equal(fixture.currentRun.pause.code, "ERR_TEST_STAGNATION_INPUT");
    assert.deepEqual(stagnationCorrections(fixture.currentRun), []);
  });
  await t.test("explicit field diagnostic", async (t) => {
    const invalid = { ...stagnation("CONTINUE_FIXES"), stepAssessment: null };
    const fixture = await stagnationOutputFixture(t, [invalid, invalid]);

    await assert.rejects(
      fixture.run(STAGNATION_OUTPUT_SETTINGS),
      (error) => error.code === "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
    );

    const diagnostic = {
      ...STAGNATION_SEMANTIC,
      field: "stepAssessment",
      constraint: "bounded-step-assessment",
    };
    assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
    assert.deepEqual(fixture.currentRun.pause.diagnostic, diagnostic);
    assert.deepEqual(stagnationCorrections(fixture.currentRun), [
      { attempt: 1, diagnostics: [diagnostic] },
    ]);
  });
  await t.test("provider failure on call 1", async (t) => {
    const fixture = await stagnationOutputFixture(t, [rejectedStagnation()], {
      onRoleRun(role, request, call) {
        if (role !== "arbiter" || call !== 1) return;
        throw Object.assign(new Error("Provider output was invalid."), {
          code: "ERR_TEST_STAGNATION_OUTPUT",
          failureClass: "structured-output",
        });
      },
    });

    await assert.rejects(
      fixture.run(STAGNATION_OUTPUT_SETTINGS),
      (error) => error.code === "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
    );

    assert.equal(fixture.calls.arbiter.length, 2);
    assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
    assert.equal(fixture.currentRun.pause.reason, "internal_failure");
    const [correction] = stagnationCorrections(fixture.currentRun);
    assert.notDeepEqual(correction.diagnostics, [STAGNATION_SEMANTIC]);
  });
});
