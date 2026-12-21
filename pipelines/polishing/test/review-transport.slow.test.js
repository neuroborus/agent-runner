import assert from "node:assert/strict";
import { chmod, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { getPipeline } from "../../../src/pipeline-registry.js";
import {
  polishingReviewTransportFixture,
  reviewTransportDiagnostic,
} from "../../../test/support/index.js";
import { candidateApproved } from "./support/index.js";

test("settled Polishing review restarts once across lost start acknowledgements and corrects its reply separately", async (t) => {
  const f = await polishingReviewTransportFixture(t);
  const { run: initial } = await f.runner.create(f.input);
  const { runId } = initial;
  const lostPause = new Error("Lost transport pause acknowledgement.");
  const offer = f.reopen((store) => ({
    ...store,
    async transitionRun(lease, patch, ...args) {
      const next = await store.transitionRun(lease, patch, ...args);
      if (patch.pause?.reason === "review_transport_lost") throw lostPause;
      return next;
    },
  }));
  await assert.rejects(
    offer.runner.resume({ runId }),
    (cause) => cause === lostPause,
  );
  const paused = await f.reopen().runStore.loadRun(runId);
  assert.deepEqual(paused.pause, {
    reason: "review_transport_lost",
    ...reviewTransportDiagnostic,
    role: "reviewer",
    resumeState: "REVIEW",
  });
  assert.equal(paused.activeTurn, null);
  assert.equal(paused.executionProcess, null);
  assert.equal(paused.observations.attempts.at(-1).status, "failed");
  assert.equal(paused.pipelineState.candidateReviewResult, null);
  assert.deepEqual(await readFile(f.indexPath), f.originalIndex);

  const status = await f.runner.status(runId);
  const pause = getPipeline("polishing").projections.pause(status.run);
  assert.deepEqual(pause.nextActions, [{ type: "resume", action: null }]);
  assert.doesNotMatch(
    JSON.stringify(pause),
    /PRIVATE_NATIVE_TRANSPORT_DETAIL|reviewer-before-loss/u,
  );

  for (const append of [false, true]) {
    const lost = new Error("Lost review start acknowledgement.");
    const { runner } = f.reopen((store) => ({
      ...store,
      async startAgentTurn(...args) {
        if (append) await store.startAgentTurn(...args);
        throw lost;
      },
    }));
    await assert.rejects(
      runner.resume({ runId, action: null }),
      (cause) => cause === lost,
    );
    const cold = await f.reopen().runStore.loadRun(runId);
    assert.deepEqual(cold.pause, append ? null : paused.pause);
    assert.deepEqual(
      cold.activeTurn,
      append ? { role: "reviewer", phase: "review" } : null,
    );
    assert.deepEqual(
      cold.pipelineState.reviewTransportScope,
      paused.pipelineState.reviewTransportScope,
    );
    assert.equal(f.reviews.length, 1);
  }

  const stopping = f.reopen();
  const reserved = await stopping.runStore.loadRun(runId);
  await stopping.runner.requestOperatorStop({
    runId,
    expectedRevision: reserved.revision,
    kind: "pause_requested",
    idempotencyKey: "pause-reserved-review",
  });
  const { run: stopped } = await stopping.runner.resume({ runId });
  assert.equal(stopped.pause.reason, "operator_paused");
  assert.equal(stopped.pause.operatorResume.workflowState, "REVIEW");
  assert.deepEqual(
    stopped.pipelineState.reviewTransportScope,
    reserved.pipelineState.reviewTransportScope,
  );
  assert.equal(f.reviews.length, 1);

  f.replies.push((request) => {
    assert.equal(request.access, "read-only");
    assert.equal(request.session, undefined);
    assert.equal(request.singleNativeTurn, true);
    assert.equal(request.prompt, request.recoveryPrompt);
    assert.ok(
      request.prompt.includes(
        paused.pipelineState.repositoryBaseline.contentFingerprint,
      ),
    );
    return {
      sessionId: "fresh-reviewer",
      structured: { ...candidateApproved(), findings: [{ id: "R1" }] },
    };
  });

  const { runner, runStore } = f.reopen();
  const { run: done } = await runner.resume({ runId, action: null });
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(done.pipelineState.reviewTransportScope, undefined);
  assert.deepEqual(done.counters, paused.counters);
  assert.equal(f.reviews.length, 3);
  assert.equal(f.reviews[2].singleNativeTurn, undefined);
  assert.equal(f.reviews[2].session, undefined);
  const { events } = await runStore.loadRunHistory(runId);
  const correction = events.find(
    ({ activity }) => activity?.kind === "review-correction",
  ).state;
  assert.equal(correction.pipelineState.reviewTransportScope, undefined);
  assert.equal(correction.observations.attempts.at(-1).status, "completed");
  assert.equal(
    correction.sessionLineage.children.at(-1).sessionId,
    "fresh-reviewer",
  );
  assert.equal(
    correction.pipelineState.pendingReviewCorrection
      .validationInfrastructureFingerprint,
    paused.pipelineState.reviewTransportScope
      .validationInfrastructureFingerprint,
  );
  assert.equal(
    correction.pipelineState.pendingReviewCorrection.gitModeFingerprint,
    paused.pipelineState.reviewTransportScope.gitModeFingerprint,
  );
  assert.ok(
    done.observations.attempts.some(
      ({ checkpoint }) =>
        checkpoint === "review:read-only:candidate-review-correction",
    ),
  );
  assert.ok(f.observedIndexes.every((index) => index.equals(f.originalIndex)));
  assert.notDeepEqual(await readFile(f.indexPath), f.originalIndex);
});

test("Polishing Reviewer transport recovery rejects custody and candidate drift", async (t) => {
  await t.test("unresolved retirement", async (t) => {
    const f = await polishingReviewTransportFixture(t, { processKind: "held" });
    const { run } = await f.runner.create(f.input);
    await assert.rejects(f.runner.resume({ runId: run.runId }), {
      code: "ERR_EXECUTION_PROCESS_ACTIVE",
    });
    const saved = await f.reopen().runStore.loadRun(run.runId);
    assert.notEqual(saved.pause?.reason, "review_transport_lost");
    assert.ok(saved.executionProcess);
    assert.deepEqual(saved.activeTurn, { role: "reviewer", phase: "review" });
    assert.equal(f.reviews.length, 1);
    assert.deepEqual(await readFile(f.indexPath), f.originalIndex);
  });

  for (const drift of ["content", "mode"]) {
    await t.test(drift, async (t) => {
      const f = await polishingReviewTransportFixture(t);
      const source = join(f.projectPath, "source.js");
      if (drift === "mode") await chmod(source, 0o755);
      const { run } = await f.runner.run(f.input);
      assert.equal(run.pause.reason, "review_transport_lost");
      const original = await readFile(source);
      const cold = f.reopen((store) => ({
        ...store,
        async startObservationAttempt(...args) {
          const started = await store.startObservationAttempt(...args);
          if (drift === "mode") await chmod(source, 0o655);
          return started;
        },
      }));
      if (drift === "content")
        await writeFile(source, "export const value = 2;\n");
      const { run: refused } = await cold.runner.resume({ runId: run.runId });
      if (drift === "mode") {
        assert.deepEqual(await readFile(source), original);
        assert.equal(refused.pause.code, "ERR_REVIEW_TRANSPORT_SCOPE_CHANGED");
      }
      assert.equal(
        refused.pause.reason,
        drift === "mode"
          ? "unsafe_git_state"
          : "read_only_agent_mutated_repository",
      );
      assert.equal(f.reviews.length, 1);
      assert.deepEqual(await readFile(f.indexPath), f.originalIndex);
    });
  }
});

test("a completed retry awaiting its disposition cannot start again after reopening", async (t) => {
  const f = await polishingReviewTransportFixture(t);
  const { run: paused } = await f.runner.run(f.input);
  const { runId } = paused;
  assert.equal(paused.pause.reason, "review_transport_lost");
  const lost = new Error("Approval interrupted before append.");
  const interrupted = f.reopen((store) => ({
    ...store,
    async transitionRun(lease, patch, ...args) {
      if (patch.pipelineState?.candidateReviewResult?.status === "APPROVED")
        throw lost;
      return store.transitionRun(lease, patch, ...args);
    },
  }));
  await assert.rejects(
    interrupted.runner.resume({ runId }),
    (cause) => cause === lost,
  );

  const cold = f.reopen();
  const saved = await cold.runStore.loadRun(runId);
  assert.equal(saved.pipelineState.workflowState, "REVIEW");
  assert.equal(saved.activeTurn, null);
  assert.equal(saved.observations.attempts.at(-1).status, "completed");
  assert.equal(saved.pipelineState.candidateReviewResult, null);
  assert.equal(saved.sessionLineage.children.at(-1).role, "reviewer");
  assert.ok(
    saved.sessionLineage.children.length >
      paused.sessionLineage.children.length,
  );

  const lease = await cold.runStore.acquireRunLease(runId);
  const turn = { role: "reviewer", phase: "review" };
  try {
    await assert.rejects(
      cold.runStore.startAgentTurn(lease, turn, {
        activity: {
          actor: "reviewer",
          phase: "review",
          kind: "turn-started",
          message: "reviewer review turn started.",
        },
      }),
      { code: "ERR_REVIEW_TRANSPORT_BINDING" },
    );
  } finally {
    await lease.release();
  }

  await assert.rejects(cold.runner.resume({ runId }), {
    code: "ERR_REVIEW_TRANSPORT_DISPOSITION_LOST",
  });
  const failed = await f.reopen().runStore.loadRun(runId);
  assert.equal(failed.pipelineState.workflowState, "FAILED");
  assert.equal(failed.pause.code, "ERR_REVIEW_TRANSPORT_DISPOSITION_LOST");
  assert.equal(failed.pipelineState.reviewTransportScope, undefined);
  const projected = getPipeline("polishing").projections.pause(failed);
  assert.match(projected.explanation, /decision was not saved/u);
  assert.deepEqual(projected.nextActions, []);
  assert.equal(f.reviews.length, 2);
  assert.deepEqual(await readFile(f.indexPath), f.originalIndex);
});

test("a reopened Reviewer correction refuses owner-execute drift without transport retry authority", async (t) => {
  const f = await polishingReviewTransportFixture(t);
  const source = join(f.projectPath, "source.js");
  await chmod(source, 0o755);
  const { run: paused } = await f.runner.run(f.input);
  const { runId } = paused;
  assert.equal(paused.pause.reason, "review_transport_lost");
  f.replies.push(() => ({
    sessionId: "fresh-reviewer",
    structured: { ...candidateApproved(), findings: [{ id: "R1" }] },
  }));
  const lost = new Error("Lost correction acknowledgement.");
  const interrupted = f.reopen((store) => ({
    ...store,
    async transitionRun(lease, patch, ...args) {
      const next = await store.transitionRun(lease, patch, ...args);
      if (patch.pipelineState?.pendingReviewCorrection != null) throw lost;
      return next;
    },
  }));
  await assert.rejects(
    interrupted.runner.resume({ runId }),
    (cause) => cause === lost,
  );
  const cold = f.reopen();
  const saved = await cold.runStore.loadRun(runId);
  assert.equal(saved.pipelineState.reviewTransportScope, undefined);
  assert.equal(
    saved.pipelineState.pendingReviewCorrection.gitModeFingerprint,
    paused.pipelineState.reviewTransportScope.gitModeFingerprint,
  );
  const original = await readFile(source);
  await chmod(source, 0o655);
  const { run: refused } = await cold.runner.resume({ runId });
  assert.equal(refused.pause.reason, "unsafe_git_state");
  assert.equal(refused.pause.code, "ERR_REVIEW_TRANSPORT_SCOPE_CHANGED");
  assert.equal(refused.pipelineState.candidateReviewResult, null);
  assert.equal(refused.pipelineState.reviewTransportScope, undefined);
  assert.equal(f.reviews.length, 2);
  assert.deepEqual(await readFile(source), original);
  assert.deepEqual(await readFile(f.indexPath), f.originalIndex);
});

function trustedPreflight(isAvailable) {
  return {
    async preflight() {
      if (!isAvailable())
        throw Object.assign(new Error("PRIVATE_PREFLIGHT_DETAIL"), {
          code: "ERR_TRUSTED_VALIDATION_ISOLATION_UNAVAILABLE",
        });
    },
    execute: () => assert.fail("Trusted checks belong to finalization."),
    inspectRequirements: () => ({ status: "READY" }),
  };
}

test("operator interruption retires custody without renewing a dispatched Reviewer reservation", async (t) => {
  let available = true;
  const f = await polishingReviewTransportFixture(t, {
    trustedValidation: trustedPreflight(() => available),
  });
  const { run: paused } = await f.runner.run(f.input);
  const { runId } = paused;
  assert.equal(paused.pause.reason, "review_transport_lost");
  f.replies.push((request) =>
    f.withAppServer(request, async () => {
      await request.onSessionCreated("interrupted-reviewer");
      const active = await f.runStore.loadRun(runId);
      assert.ok(active.executionProcess);
      assert.equal(active.observations.attempts.at(-1).status, "active");
      await f.runner.requestOperatorStop({
        runId,
        expectedRevision: active.revision,
        kind: "pause_requested",
        idempotencyKey: "pause-dispatched-review",
      });
      if (!request.signal.aborted)
        await new Promise((resolve) =>
          request.signal.addEventListener("abort", resolve, { once: true }),
        );
      request.signal.throwIfAborted();
    }),
  );

  const { run: stopped } = await f.runner.resume({ runId });
  assert.equal(stopped.pause.reason, "operator_paused");
  assert.equal(stopped.executionProcess, null);
  assert.equal(stopped.observations.attempts.at(-1).status, "interrupted");
  assert.equal(
    stopped.sessionLineage.children.at(-1).sessionId,
    "interrupted-reviewer",
  );
  available = false;
  const cold = f.reopen();
  await assert.rejects(cold.runner.resume({ runId }), {
    code: "ERR_REVIEW_TRANSPORT_DISPOSITION_LOST",
  });
  const saved = await cold.runStore.loadRun(runId);
  assert.equal(saved.pipelineState.workflowState, "FAILED");
  assert.equal(saved.pipelineState.reviewTransportScope, undefined);
  assert.equal(f.reviews.length, 2);
});

for (const afterStart of [false, true]) {
  const checkpoint = afterStart
    ? "after the retry start append"
    : "at the transport pause";
  test(`trusted preflight refusal preserves the unconsumed Reviewer reservation ${checkpoint}`, async (t) => {
    let available = true;
    const f = await polishingReviewTransportFixture(t, {
      trustedValidation: trustedPreflight(() => available),
    });
    const { run: paused } = await f.runner.run(f.input);
    const { runId } = paused;
    assert.equal(paused.pause.reason, "review_transport_lost");
    if (afterStart) {
      const lost = new Error("Lost retry-start acknowledgement.");
      const interrupted = f.reopen((store) => ({
        ...store,
        async startAgentTurn(...args) {
          await store.startAgentTurn(...args);
          throw lost;
        },
      }));
      await assert.rejects(
        interrupted.runner.resume({ runId }),
        (cause) => cause === lost,
      );
      const started = await f.reopen().runStore.loadRun(runId);
      assert.equal(started.pause, null);
      assert.deepEqual(started.activeTurn, {
        role: "reviewer",
        phase: "review",
      });
      assert.deepEqual(started.observations, paused.observations);
      assert.equal(f.reviews.length, 1);
    }
    available = false;
    const { run: refused } = await f.reopen().runner.resume({ runId });
    assert.equal(refused.pause.reason, "environment_blocked");
    assert.equal(
      refused.pause.code,
      "ERR_TRUSTED_VALIDATION_ISOLATION_UNAVAILABLE",
    );
    assert.equal(refused.pause.resumeState, "REVIEW");
    assert.equal(refused.pause.checkpoint, "review:read-only:review");
    assert.equal(refused.activeTurn, null);
    assert.deepEqual(refused.observations, paused.observations);
    assert.deepEqual(
      refused.pipelineState.reviewTransportScope,
      paused.pipelineState.reviewTransportScope,
    );

    const cold = f.reopen();
    const saved = await cold.runStore.loadRun(runId);
    const projected = getPipeline("polishing").projections.pause(saved);
    assert.deepEqual(projected.nextActions, [{ type: "resume", action: null }]);
    assert.match(
      projected.evidence.join(" "),
      /preflight failed before provider work/u,
    );
    assert.doesNotMatch(JSON.stringify(projected), /PRIVATE_PREFLIGHT_DETAIL/u);
    assert.equal(f.reviews.length, 1);

    available = true;
    f.replies.push(f.loseAgain);
    const { run: lostAgain } = await cold.runner.resume({ runId });
    assert.equal(lostAgain.pause.reason, "review_transport_lost");
    assert.equal(f.reviews.length, 2);
    assert.equal(f.reviews[1].singleNativeTurn, true);
    assert.equal(f.reviews[1].session, undefined);
  });
}
