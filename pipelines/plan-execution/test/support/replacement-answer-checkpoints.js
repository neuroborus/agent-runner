import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";

import {
  attachOutputExhaustion,
  outputExhaustion,
} from "../../../../test/support/output-exhaustion.js";
import { normalizeExecutionState } from "../../src/bootstrap-progress.js";
import {
  CANDIDATE_CLEAN_CONFIRM_SCHEMA,
  CANDIDATE_REVIEW_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
  DISPUTE_RECONSIDERATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  IMPLEMENTATION_SCHEMA,
  PLAN_COMPATIBILITY_SCHEMA,
} from "../../src/schemas.js";
import { createReplacementWorkflowFixture } from "./replacement-workflow.js";
import {
  checkAndFix,
  implementationBlocked,
  implementationCompleted,
  reconsideration,
  reconsiderationProductDecision,
  resolution,
  reviewFindings,
  reviewProductDecision,
} from "./runtime.js";

export async function createSiblingDisputeAnswerCheckpoints(t) {
  const owned = reviewFindings("R1").findings[0];
  const local = {
    ...owned,
    file: "future.txt",
    problem: "A different issue in the sibling.",
  };
  const { f } = await createReplacementWorkflowFixture(t, {
    runId: "11111111-1111-4111-8111-111111111111",
    ownedFinding: owned,
    modeSettings: { maxFixRoundsPerStep: 8 },
  });
  attachOutputExhaustion(f);
  let requested = false;
  let repaired = false;
  let reportedPrimary = false;
  let compatibilityInterrupted = false;
  let implementationPaused = false;
  let workerTurns = 0;
  const runWorker = f.runtime.adapters.worker.run;
  f.runtime.adapters.worker.run = async (request) => {
    const sessionId = request.session?.id ?? `sibling-worker-${++workerTurns}`;
    if (
      requested &&
      request.schema === PLAN_COMPATIBILITY_SCHEMA &&
      !compatibilityInterrupted
    ) {
      compatibilityInterrupted = true;
      throw outputExhaustion({ effect: "none" });
    }
    if (requested && request.schema === IMPLEMENTATION_SCHEMA) {
      if (!implementationPaused) {
        implementationPaused = true;
        return { structured: { result: implementationBlocked() }, sessionId };
      }
      return { structured: { result: implementationCompleted() }, sessionId };
    }
    if (requested && request.schema === CHECK_AND_FIX_SCHEMA) {
      if (repaired) return { structured: checkAndFix(), sessionId };
      repaired = true;
      await writeFile(join(request.cwd, "repair.txt"), "Candidate repair.\n");
      return { structured: checkAndFix("CHANGED"), sessionId };
    }
    if (request.schema === FINDING_RESOLUTION_SCHEMA) {
      if (requested) throw outputExhaustion({ effect: "none" });
      return {
        structured: {
          result: resolution({ id: local.id, decision: "DISPUTE" }),
        },
        sessionId,
      };
    }
    const response = await runWorker(request);
    if (
      request.schema === CANDIDATE_CLEAN_CONFIRM_SCHEMA &&
      requested &&
      !reportedPrimary
    ) {
      assert.equal(f.currentRun.pipelineState.clarificationFrozen, true);
      assert.deepEqual(f.currentRun.pipelineState.pendingDisputes, disputes);
      assert.deepEqual(f.currentRun.pipelineState.disputeCounts, { R1: 1 });
      reportedPrimary = true;
      return {
        ...response,
        structured: {
          ...response.structured,
          status: "FINDINGS",
          findings: [owned],
        },
      };
    }
    return response;
  };
  const runReviewer = f.runtime.adapters.reviewer.run;
  let reportedLocal = false;
  let conflictReviews = 0;
  f.runtime.adapters.reviewer.run = async (request) => {
    if (request.schema === DISPUTE_RECONSIDERATION_SCHEMA) {
      const currentFindings =
        /Current findings:\n([\s\S]+?)\n\nWorker disputes:/u.exec(
          request.prompt,
        );
      assert.deepEqual(JSON.parse(currentFindings[1]), [local]);
      const structured = requested
        ? reconsideration("WITHDRAW", local.id)
        : reconsiderationProductDecision();
      if (requested) {
        assert.equal(conflictReviews, 1);
        assert.deepEqual(f.currentRun.pipelineState.pendingDisputes, disputes);
        assert.deepEqual(f.currentRun.pipelineState.disputeCounts, { R1: 1 });
      }
      requested = true;
      return {
        structured,
        sessionId: request.session?.id ?? "sibling-reconsideration",
      };
    }
    const response = await runReviewer(request);
    if (
      request.schema === CANDIDATE_REVIEW_SCHEMA &&
      f.currentRun.pipelineState.currentStep === 2 &&
      (!reportedLocal || requested)
    ) {
      const finding = reportedLocal ? owned : local;
      if (reportedLocal) conflictReviews++;
      reportedLocal = true;
      return {
        ...response,
        structured: {
          ...response.structured,
          status: "FINDINGS",
          findings: [finding],
        },
      };
    }
    return response;
  };

  const paused = await f.run();
  assert.equal(paused.pause?.reason, "product_decision_required");
  const disputes = paused.pipelineState.pendingDisputes;
  assert.equal(disputes[0].findingId, local.id);
  assert.deepEqual(paused.pipelineState.disputeCounts, { R1: 1 });
  f.writeClarification(`${f.readClarification()}Behavior A.\n`);

  const compatibilityPending = await f.run();
  const compatibilityCompleted = await f.run();
  for (const [saved, compatibilityCheckRequired] of [
    [compatibilityPending, true],
    [compatibilityCompleted, false],
  ]) {
    assert.equal(
      saved.pause?.reason,
      compatibilityCheckRequired ? "output_exhausted" : "environment_blocked",
    );
    assert.equal(saved.pause.resumeState, "IMPLEMENT");
    assert.equal(
      saved.pipelineState.compatibilityCheckRequired,
      compatibilityCheckRequired,
    );
    assert.equal(
      saved.pipelineState.clarificationFrozen,
      !compatibilityCheckRequired,
    );
    assert.deepEqual(saved.pipelineState.pendingDisputes, disputes);
    assert.deepEqual(saved.pipelineState.primaryFindings, []);
  }
  return {
    f,
    owned,
    local,
    disputes,
    compatibilityPending,
    compatibilityCompleted,
    async resume() {
      const result = await f.run();
      return { result, reportedPrimary, conflictReviews };
    },
  };
}

export async function createPrimaryFindingAnswerCheckpoints(
  t,
  { atomicAssessment = false } = {},
) {
  const owned = reviewFindings("R1").findings[0];
  const local = { ...owned, problem: "A different issue in the sibling." };
  const { f } = await createReplacementWorkflowFixture(t, {
    runId: "11111111-1111-4111-8111-111111111111",
    ownedFinding: owned,
    atomicAssessment,
    modeSettings: { maxSameFindingRounds: 3, maxFixRoundsPerStep: 8 },
  });
  attachOutputExhaustion(f);
  let repairs = 0;
  let confirmations = 0;
  let workerTurns = 0;
  let asked = false;
  let implementationPaused = false;
  let compatibilityTurns = 0;
  const { question, options, whyBlocked, evidence } = reviewProductDecision();
  const runWorker = f.runtime.adapters.worker.run;
  f.runtime.adapters.worker.run = async (request) => {
    const state = f.currentRun.pipelineState;
    const ready = atomicAssessment
      ? state.commitSizeAssessment.lineages.length > 0
      : state.replacementExecution.separations[0]?.phase === "ready";
    const sessionId = request.session?.id ?? `primary-repair-${++workerTurns}`;
    if (asked && request.schema === PLAN_COMPATIBILITY_SCHEMA) {
      assert.deepEqual(state.primaryFindings, [local]);
      assert.deepEqual(state.sameFindingRounds, { R1: 1 });
      assert.equal(state.clarificationFrozen, false);
      assert.throws(
        () => normalizeExecutionState({ ...state, primaryFindings: [owned] }),
        /primary findings are inapplicable/u,
      );
      if (++compatibilityTurns === 1)
        throw outputExhaustion({ effect: "none" });
    }
    if (asked && request.schema === IMPLEMENTATION_SCHEMA) {
      assert.ok(compatibilityTurns >= 2);
      assert.equal(state.clarificationFrozen, true);
      if (!atomicAssessment && !implementationPaused) {
        implementationPaused = true;
        return { structured: { result: implementationBlocked() }, sessionId };
      }
      await writeFile(join(request.cwd, "answer.txt"), "Compatible answer.\n");
      return { structured: { result: implementationCompleted() }, sessionId };
    }
    if (ready && request.schema === CHECK_AND_FIX_SCHEMA) {
      if (confirmations === 1 && !asked) {
        asked = true;
        return {
          sessionId,
          structured: {
            status: "PRODUCT_DECISION_REQUIRED",
            summary: "",
            reason: "",
            question,
            options,
            whyBlocked,
            evidence,
          },
        };
      }
      if (repairs === confirmations) {
        await writeFile(
          join(request.cwd, "repair.txt"),
          `Repair ${++repairs}\n`,
        );
        return {
          structured: checkAndFix("CHANGED"),
          sessionId,
        };
      }
      return {
        structured: checkAndFix(),
        sessionId,
      };
    }
    const response = await runWorker(request);
    if (ready && request.schema === CANDIDATE_CLEAN_CONFIRM_SCHEMA) {
      confirmations++;
      return {
        ...response,
        structured: {
          ...response.structured,
          status: "FINDINGS",
          findings: [local],
        },
      };
    }
    return response;
  };

  const paused = await f.run();
  assert.equal(paused.pause?.reason, "product_decision_required");
  assert.deepEqual(paused.pipelineState.primaryFindings, [local]);
  assert.deepEqual(paused.pipelineState.sameFindingRounds, { R1: 1 });
  f.writeClarification(`${f.readClarification()}Behavior A.\n`);

  const interrupted = JSON.parse(JSON.stringify(await f.run()));
  const blocked = atomicAssessment ? null : await f.run();
  if (blocked !== null) {
    assert.equal(blocked.pause?.reason, "environment_blocked");
    assert.equal(blocked.pause.resumeState, "IMPLEMENT");
    assert.equal(blocked.pipelineState.compatibilityCheckRequired, false);
    assert.deepEqual(blocked.pipelineState.primaryFindings, [local]);
  }
  return {
    paused,
    interrupted,
    blocked,
    local,
    async resume() {
      const result = await f.run();
      return { result, repairs, confirmations };
    },
  };
}
