import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import {
  CANDIDATE_REVIEW_SCHEMA,
  FINALIZATION_SCHEMA,
} from "../src/schemas.js";
import { normalizePipelineState } from "../src/workflow-contract.js";
import {
  assertInventoryOrderRecovery,
  createFinalizationCorrectionFixture,
  createFixture,
  createRevision55Fixture,
  finalizationPassed,
  focusedFinalization,
  implementationCompleted,
  invalidProductionFinalization,
  invalidReviewStatus,
  reconsideration,
  resolution,
  reviewApproved,
  reviewProductDecision,
  reviewRejected,
  terminalConfirmation,
} from "./support/index.js";

test("reconstructs finalization correction before and during interruption", async (t) => {
  await t.test("before correction", async (t) => {
    const processLoss = new Error("Process stopped before correction.");
    const fixture = await createFinalizationCorrectionFixture(t, {
      workWorker: [
        implementationCompleted(),
        invalidProductionFinalization(),
        focusedFinalization(),
      ],
    });
    const transition = fixture.runtime.transition;
    const startAgentTurn = fixture.runtime.startAgentTurn;
    let stopped = false;
    fixture.runtime.transition = async (patch, options) => {
      if (stopped) {
        throw processLoss;
      }
      const next = await transition(patch, options);
      if (options.activity?.kind === "finalization-correction") {
        stopped = true;
      }
      return next;
    };
    fixture.runtime.startAgentTurn = async (turn) => {
      if (stopped) {
        throw processLoss;
      }
      return startAgentTurn(turn);
    };

    await assert.rejects(fixture.run(), (error) => error === processLoss);
    assert.equal(fixture.currentRun.activeTurn, null);
    assert.notEqual(
      fixture.currentRun.pipelineState.pendingFinalizationCorrection,
      null,
    );
    assert.equal(
      fixture.currentRun.pipelineState.pendingFinalizationCorrection.guidance,
      "resolved",
    );
    assert.equal(
      fixture.currentRun.pipelineState.finalizationCorrections.length,
      1,
    );

    stopped = false;
    fixture.runtime.transition = transition;
    fixture.runtime.startAgentTurn = startAgentTurn;
    const completed = await fixture.run();

    assert.equal(completed.pipelineState.workflowState, "DONE");
    const correctionCall = fixture.calls.worker.find(({ prompt }) =>
      prompt.includes("bounded read-only correction"),
    );
    assert.equal(correctionCall.access, "read-only");
    assert.match(correctionCall.prompt, /frozen finalization skill/u);
    assert.match(correctionCall.recoveryPrompt, /Resolved bootstrap context/u);
    assert.equal(correctionCall.session, undefined);
  });

  await t.test("during second correction", async (t) => {
    const processLoss = new Error("Process stopped during second correction.");
    let interruptionTriggered = false;
    let processStopped = false;
    const fixture = await createFinalizationCorrectionFixture(t, {
      onRoleRun(role, request) {
        if (
          role === "worker" &&
          request.prompt.includes("bounded read-only correction") &&
          request.prompt.includes('"attempt": 2') &&
          !interruptionTriggered
        ) {
          interruptionTriggered = true;
          processStopped = true;
          throw processLoss;
        }
      },
      workWorker: [
        implementationCompleted(),
        invalidProductionFinalization("git diff --check"),
        focusedFinalization(
          invalidProductionFinalization(
            "git diff-tree --check HEAD",
            "git ls-files --others --exclude-standard",
          ),
        ),
        focusedFinalization(),
      ],
    });
    const transition = fixture.runtime.transition;
    const finishAgentTurn = fixture.runtime.finishAgentTurn;
    fixture.runtime.transition = async (patch, options) => {
      if (processStopped) {
        throw processLoss;
      }
      return transition(patch, options);
    };
    fixture.runtime.finishAgentTurn = async (turn) => {
      if (processStopped) {
        throw processLoss;
      }
      return finishAgentTurn(turn);
    };

    await assert.rejects(fixture.run(), (error) => error === processLoss);
    assert.deepEqual(fixture.currentRun.activeTurn, {
      role: "worker",
      phase: "finalize",
    });
    assert.notEqual(
      fixture.currentRun.pipelineState.pendingFinalizationCorrection,
      null,
    );
    assert.equal(
      fixture.currentRun.pipelineState.finalizationCorrections.length,
      2,
    );
    assert.equal(
      fixture.currentRun.pipelineState.pendingFinalizationCorrection.attempt,
      2,
    );
    const reconcileInterrupted = fixture.runtime.git.reconcileInterrupted;
    const reconciliation = [];
    fixture.runtime.git.reconcileInterrupted = (snapshot, options) => {
      reconciliation.push(options);
      return reconcileInterrupted.call(fixture.runtime.git, snapshot, options);
    };
    processStopped = false;
    fixture.runtime.transition = transition;
    fixture.runtime.finishAgentTurn = finishAgentTurn;

    const completed = await fixture.run();

    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.deepEqual(reconciliation, [{ allowWorkspaceChanges: false }]);
    const correctionCalls = fixture.calls.worker.filter(
      ({ prompt }) =>
        prompt.includes("bounded read-only correction") &&
        prompt.includes('"attempt": 2'),
    );
    assert.equal(correctionCalls.length, 2);
    assert.ok(correctionCalls.every(({ session }) => session === undefined));
  });
});

test("routes corrected terminal confirmation product decisions and withdrawn validation findings", async (t) => {
  await t.test("product decision", async (t) => {
    const processLoss = new Error(
      "Process stopped between correction and product-decision persistence.",
    );
    const fixture = await createFixture(t, {
      workReviewer: [
        terminalConfirmation(invalidReviewStatus()),
        terminalConfirmation(reviewProductDecision()),
      ],
    });
    const transition = fixture.runtime.transition;
    fixture.runtime.transition = (patch, options) => {
      const next = patch.pipelineState;
      if (
        next.workflowState === "CONFIRM" &&
        next.confirmationCorrection !== null &&
        next.pendingConfirmationCorrection === null
      ) {
        throw processLoss;
      }
      return transition(patch, options);
    };

    const paused = await fixture.run();

    assert.equal(paused.pause.reason, "product_decision_required");
    assert.equal(paused.pipelineState.pendingConfirmationCorrection, null);
    assert.equal(paused.pipelineState.confirmationCorrection, null);
    const correctionState = fixture.transitions.find(
      ({ options }) => options.activity?.kind === "confirmation-correction",
    ).patch.pipelineState;
    assert.throws(
      () =>
        normalizePipelineState({
          ...correctionState,
          pendingConfirmationCorrection: null,
        }),
      /missing its pending marker/u,
    );
  });

  await t.test("withdrawn rejected validation finding", async (t) => {
    const fixture = await createFixture(t, {
      async onRoleRun(role, request) {
        if (
          role === "worker" &&
          request.prompt.includes("Implement the changes")
        ) {
          await writeFile(
            join(request.cwd, "package.json"),
            '{"scripts":{"test":"node --test --test-reporter=spec"}}\n',
          );
        }
      },
      workReviewer: [
        terminalConfirmation(invalidReviewStatus()),
        terminalConfirmation(reviewRejected("R1")),
        reconsideration("WITHDRAW", "R1"),
        reviewApproved(),
        terminalConfirmation(reviewApproved("ACCEPTED")),
      ],
      workWorker: [
        implementationCompleted(),
        finalizationPassed(),
        resolution({ id: "R1", decision: "DISPUTE" }),
        finalizationPassed(),
      ],
    });
    const completed = await fixture.run();

    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.equal(
      fixture.calls.reviewer.filter(
        ({ schema }) => schema === CANDIDATE_REVIEW_SCHEMA,
      ).length,
      2,
    );
    const reReview = fixture.transitions.find(
      ({ patch, options }) =>
        options.activity?.kind === "disputes-reconsidered" &&
        patch.pipelineState.workflowState === "REVIEW",
    ).patch.pipelineState;
    assert.equal(reReview.confirmationCorrection, null);
    assert.equal(reReview.pendingConfirmationCorrection, null);
    assert.equal(reReview.reviewResult, null);
    assert.equal(reReview.reviewedFingerprint, null);
    assert.equal(reReview.finalizationResult, null);
    assert.equal(
      fixture.calls.worker.filter(
        ({ schema }) => schema === FINALIZATION_SCHEMA,
      ).length,
      2,
    );
    assert.equal(
      fixture.transitions.filter(
        ({ options }) => options.activity?.kind === "confirmation-correction",
      ).length,
      1,
    );
  });
});

// The fast finalization-recovery suite owns the default lazy row.
for (const mode of ["independent", "combined"]) {
  test(`${mode} recovers inventory order while Runner executes after Worker return`, (t) =>
    assertInventoryOrderRecovery(t, mode));
}

test("persists repeated terminal finalization after changed content with runner-trusted PASS and FAIL evidence", async (t) => {
  for (const trustedOutcome of ["PASS", "FAIL"]) {
    await t.test(trustedOutcome, async (t) => {
      const expectedOutcomes =
        trustedOutcome === "PASS" ? ["PASS", "PASS"] : ["PASS", "FAIL", "PASS"];
      const { fixture, trustedOutcomes } = await createRevision55Fixture(t, {
        trustedOutcomes: expectedOutcomes,
      });

      const completed = await fixture.run({
        trustedChecks: ["service-check"],
      });
      const finalizationTransitions = fixture.transitions.filter(
        ({ patch, options }) =>
          options.activity?.phase === "finalization" &&
          patch?.pipelineState?.finalizationResult?.checks.some(
            ({ executor }) => executor === "runner",
          ),
      );
      const initialTransition = finalizationTransitions[0];
      const correctedTransition = finalizationTransitions[1];

      assert.equal(completed.pipelineState.workflowState, "DONE");
      assert.notEqual(initialTransition, undefined);
      assert.notEqual(correctedTransition, undefined);
      assert.equal(
        correctedTransition.patch.pipelineState.pendingFinalizationCorrection,
        null,
      );
      assert.equal(
        correctedTransition.patch.pipelineState.finalizationResult.status,
        trustedOutcome,
      );
      assert.notEqual(
        correctedTransition.patch.pipelineState.finalizationResult.fingerprint,
        initialTransition.patch.pipelineState.finalizationResult.fingerprint,
      );
      assert.equal(
        correctedTransition.patch.pipelineState.lazyCorrections.length,
        0,
      );
      assert.equal(
        correctedTransition.patch.pipelineState.pendingLazyCorrection,
        null,
      );
      assert.deepEqual(trustedOutcomes, expectedOutcomes);
      assert.equal(fixture.calls.reviewer.length, 0);
      assert.equal(fixture.calls.arbiter.length, 0);
    });
  }
});
