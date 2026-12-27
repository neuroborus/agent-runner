import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import {
  attachOutputExhaustion,
  outputExhaustion,
} from "../../../test/support/output-exhaustion.js";

import { planExecutionPipeline, runPlanExecution } from "../src/index.js";
import { normalizeExecutionState } from "../src/bootstrap-progress.js";
import {
  createContentFindingOverride,
  findingOverrideApplies,
  MAX_FINDING_OVERRIDES,
} from "../src/replacement-findings.js";
import { commitGatePassed } from "../src/gate-evidence.js";
import {
  CANDIDATE_REVIEW_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
  DISPUTE_RECONSIDERATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  PLAN_COMPATIBILITY_SCHEMA,
} from "../src/schemas.js";
import {
  atRepairVersions,
  checkAndFix,
  createFindingOverrideBatch,
  createFindingOverrideCheckpoint,
  createReplacementWorkflowFixture as fixture,
  hash,
  reconsideration,
  resolution,
  reviewFindings,
  SETTINGS,
} from "./support/index.js";

test("versioned finding decisions survive replacement execution and strict reload without activating in a sibling", async (t) => {
  const finding = reviewFindings("R1").findings[0];
  const { f } = await fixture(t, {
    ownedFinding: finding,
    reconsiderOwnedFinding: true,
    decisionRole: "worker",
    crash: "restore",
  });
  const decision = await f.run();
  assert.equal(decision.pause.reason, "product_decision_required");
  const [owned] = decision.pipelineState.replacementExecution.findingAccounting;
  assert.equal(owned.fingerprint, hash(JSON.stringify(finding)));
  assert.deepEqual(owned.reviewReconsideration, [finding.id]);

  attachOutputExhaustion(f);
  let compatibilityTurns = 0;
  let repaired = false;
  let reviewed = false;
  const runWorker = f.runtime.adapters.worker.run;
  f.runtime.adapters.worker.run = async (request) => {
    if (request.schema === PLAN_COMPATIBILITY_SCHEMA) {
      assert.equal(request.access, "read-only");
      const state = f.currentRun.pipelineState;
      assert.equal(state.workflowState, "IMPLEMENT");
      assert.equal(state.clarificationFrozen, false);
      assert.equal(state.pendingEdit, null);
      assert.deepEqual(state.effectiveValidation, []);
      assert.deepEqual(
        state.replacementExecution.inputChanges.at(-1).reports,
        [],
      );
      assert.deepEqual(state.reviewReconsideration, []);
      assert.deepEqual(state.replacementExecution.findingAccounting[0], owned);
      if (++compatibilityTurns === 1)
        throw outputExhaustion({ effect: "none" });
    }
    if (request.schema === CHECK_AND_FIX_SCHEMA && !repaired) {
      assert.equal(compatibilityTurns, 2);
      repaired = true;
      const response = await runWorker(request);
      await writeFile(join(request.cwd, "repair.txt"), "Candidate repair.\n");
      return { ...response, structured: checkAndFix("CHANGED") };
    }
    return runWorker(request);
  };
  const runReviewer = f.runtime.adapters.reviewer.run;
  f.runtime.adapters.reviewer.run = async (request) => {
    if (request.schema === CANDIDATE_REVIEW_SCHEMA) {
      if (f.currentRun.pipelineState.currentStep === 1) {
        assert.ok(repaired);
        assert.match(request.prompt, /as requested by the Arbiter:\nR1/u);
        reviewed = true;
      } else {
        assert.doesNotMatch(request.prompt, /as requested by the Arbiter/u);
      }
    }
    return runReviewer(request);
  };
  f.writeClarification(`${f.readClarification()}Behavior A.\n`);

  const interrupted = await f.run();
  const reloaded = JSON.parse(JSON.stringify(interrupted));
  planExecutionPipeline.workflow.validateRun(reloaded);
  assert.equal(reloaded.pause.reason, "output_exhausted");
  assert.equal(reloaded.pause.resumeState, "IMPLEMENT");
  assert.equal(reloaded.pipelineState.compatibilityCheckRequired, true);
  assert.deepEqual(reloaded.pipelineState.reviewReconsideration, []);
  assert.deepEqual(
    reloaded.pipelineState.replacementExecution.findingAccounting,
    [owned],
  );
  await assert.rejects(
    runPlanExecution({ run: reloaded, runtime: f.runtime, settings: SETTINGS }),
    /Interrupted restoration/u,
  );
  const result = await f.run();
  assert.equal(compatibilityTurns, 2);
  assert.ok(reviewed);
  assert.equal(
    result.pipelineState.workflowState,
    "DONE",
    JSON.stringify(result.pause),
  );
  const saved = result.pipelineState.replacementExecution.findingAccounting[0];
  assert.equal(saved.fingerprint, hash(JSON.stringify(finding)));
  assert.equal(saved.disputeCounts.R1, 1);
  assert.equal(saved.findingArbitrations[0].direction, "REVIEWER_CORRECT");
  assert.deepEqual(saved.reviewReconsideration, []);
  const ready = f.transitions.find(
    ({ patch }) =>
      patch?.pipelineState?.replacementExecution.separations[0]?.phase ===
      "ready",
  ).patch.pipelineState;
  assert.deepEqual(ready.reviewReconsideration, []);
  assert.deepEqual(
    ready.replacementExecution.findingAccounting[0].reviewReconsideration,
    [finding.id],
  );
  const candidate = f.transitions.find(
    ({ patch }) =>
      patch?.pipelineState?.replacementExecution.separations[0]?.phase ===
        "ready" &&
      patch.pipelineState.stepImplementation?.accepted &&
      patch.pipelineState.workflowState === "CHECK_AND_FIX",
  ).patch.pipelineState;
  assert.deepEqual(candidate.reviewReconsideration, [finding.id]);
  assert.deepEqual(result.pipelineState.disputeCounts, {});
  assert.deepEqual(result.pipelineState.findingArbitrations, []);
  assert.doesNotThrow(() =>
    normalizeExecutionState(structuredClone(result.pipelineState)),
  );
  for (const change of [
    { revision: 999 },
    { fingerprint: hash("unowned version") },
    { disputeCounts: { R2: 1 } },
  ]) {
    const forged = structuredClone(result.pipelineState);
    Object.assign(forged.replacementExecution.findingAccounting[0], change);
    assert.throws(() => normalizeExecutionState(forged));
  }
});

async function assertFullBatchDispute(t, direction) {
  const { f } = await fixture(t, { mode: "independent" });
  const full = reviewFindings(
    "R2",
    ...Array.from({ length: 31 }, (_, index) => `R${index + 4}`),
  );
  const reports = [
    reviewFindings("R2", "R3"),
    reviewFindings("R2", "R3"),
    full,
    reviewFindings("R2"),
  ];
  let reviewCount = 0;
  let resolutions = 0;
  const runReviewer = f.runtime.adapters.reviewer.run;
  f.runtime.adapters.reviewer.run = async (request) => {
    if (f.currentRun.pipelineState.currentStep === 2) {
      if (request.schema === CANDIDATE_REVIEW_SCHEMA) {
        assert.ok(reviewCount < 4);
        const { findings } = reports[reviewCount++];
        return {
          sessionId: request.session?.id ?? "sibling-review",
          structured: {
            status: "FINDINGS",
            findings,
            question: "",
            options: [],
            whyBlocked: "",
            evidence: [],
          },
        };
      }
      if (request.schema === DISPUTE_RECONSIDERATION_SCHEMA) {
        const { pipelineState, counters } = f.currentRun;
        assert.deepEqual(pipelineState.findings, [reports[1].findings.at(-1)]);
        assert.deepEqual(pipelineState.previousFindings, full.findings);
        assert.equal(pipelineState.sameFindingRounds.R2, 2);
        assert.equal(pipelineState.sameFindingRounds.R3, 2);
        assert.equal(Object.keys(pipelineState.sameFindingRounds).length, 33);
        assert.throws(
          () =>
            planExecutionPipeline.validateCheckpoint(
              atRepairVersions(f.currentRun, 33, 49),
            ),
          /Scoped finding evidence requires execution state 50/u,
        );
        assert.equal(counters.correctionRounds, 2);
        return {
          sessionId: request.session.id,
          structured: reconsideration(direction, "R3"),
        };
      }
    }
    return runReviewer(request);
  };
  const runWorker = f.runtime.adapters.worker.run;
  f.runtime.adapters.worker.run = async (request) => {
    if (request.schema === FINDING_RESOLUTION_SCHEMA) {
      assert.ok(++resolutions <= 2);
      return {
        sessionId: request.session?.id ?? "sibling-resolution",
        structured: {
          result: resolution(
            { id: "R2", decision: "FIX" },
            { id: "R3", decision: resolutions === 2 ? "DISPUTE" : "FIX" },
          ),
        },
      };
    }
    return runWorker(request);
  };

  const run = await f.run({ maxSameFindingRounds: 2 });
  assert.equal(run.pause?.reason, "no_progress", JSON.stringify(run.pause));
  const upheld = direction === "UPHOLD";
  assert.deepEqual(run.pause.findingIds, [upheld ? "R3" : "R2"]);
  assert.equal(reviewCount, upheld ? 3 : 4);
  assert.equal(run.counters.correctionRounds, 2);
  assert.equal(run.pipelineState.sameFindingRounds.R2, 2);
  if (upheld) {
    assert.deepEqual(run.pipelineState.findings, [reports[1].findings[1]]);
    assert.equal(run.pipelineState.sameFindingRounds.R3, 2);
  }
  assert.deepEqual(run.pipelineState.pendingDisputes, []);
}

for (const direction of ["UPHOLD", "WITHDRAW"]) {
  test(`a full batch preserves spent rounds when a deferred dispute returns ${direction}`, (t) =>
    assertFullBatchDispute(t, direction));
}

for (const [checkpoint, atomicAssessment, evidenceOnly, unchangedRepair] of [
  ["REVIEW", false, false],
  ["CONFIRM", false, false],
  ["REVIEW", true, false],
  ["REVIEW", true, false, true],
  ["CONFIRM", false, "retry"],
  ["CONFIRM", true, "mixed"],
  ["CONFIRM", true, "bounded"],
]) {
  const behavior =
    evidenceOnly === "mixed"
      ? "mixed evidence rejection preserves the exact candidate override through repair on an atomic lineage"
      : evidenceOnly === "bounded"
        ? "mixed fix and dispute retains its deferred payload with 32 candidate overrides"
        : evidenceOnly
          ? "evidence-only rejection retains exact candidate approval"
          : unchangedRepair
            ? "an unchanged repair after a compatible answer retains the exact candidate override"
            : `a same-ID finding after a compatible answer needs its own override at ${checkpoint}${atomicAssessment ? " on an atomic lineage" : ""}`;
  test(behavior, async (t) => {
    const evidence = await createFindingOverrideCheckpoint(t, {
      checkpoint,
      atomicAssessment,
      evidenceOnly,
      unchangedRepair,
      reuseFinalizationReceipt: true,
    });
    const {
      f,
      commits,
      owned,
      replacement,
      content,
      disputed,
      candidateFindings,
      fingerprint,
      result,
      evidenceRejections,
      evidenceFinalizations,
      unchangedRepairs,
    } = evidence;
    const bounded = evidenceOnly === "bounded";
    const mixed = evidenceOnly === "mixed" || bounded;
    if (unchangedRepair) {
      assert.equal(result.pipelineState.workflowState, "DONE");
      assert.equal(unchangedRepairs, 1);
      assert.equal(commits(), 1);
      assert.deepEqual(result.pipelineState.findingOverrides, [
        createContentFindingOverride(owned, fingerprint),
      ]);
      return;
    }
    if (bounded) {
      assert.equal(result.pause?.reason, "output_exhausted");
      assert.equal(result.pause.resumeState, "REVIEW");
      const saved = JSON.parse(JSON.stringify(result));
      planExecutionPipeline.workflow.validateRun(saved);
      const state = saved.pipelineState;
      assert.deepEqual(
        state.pendingDisputes.map(({ findingId }) => findingId),
        [disputed.id],
      );
      assert.deepEqual(state.previousFindings, [
        content,
        disputed,
        ...candidateFindings,
      ]);
      assert.equal(state.findingOverrides.length, 32);
      assert.ok(
        candidateFindings.every((finding) =>
          findingOverrideApplies(state, finding, fingerprint),
        ),
      );
      assert.throws(
        () =>
          normalizeExecutionState({
            ...state,
            findingOverrides: state.findingOverrides.slice(0, -1),
          }),
        /Supplemental previous findings require candidate overrides/u,
      );
      assert.throws(
        () =>
          planExecutionPipeline.validateCheckpoint(
            atRepairVersions(saved, 33, 49),
          ),
        /Scoped finding evidence requires execution state 50/u,
      );
      assert.equal(commits(), 0);
      return;
    }
    if (mixed) {
      assert.equal(result.pipelineState.workflowState, "DONE");
      assert.equal(commits(), 1);
      assert.equal(evidenceFinalizations, 2);
      assert.deepEqual(
        result.pipelineState.effectivePlanRevisions.revisions,
        [],
      );
      assert.deepEqual(result.pipelineState.candidateReviewResult.findingIds, [
        owned.id,
      ]);
      assert.deepEqual(result.pipelineState.findingOverrides, [
        createContentFindingOverride(owned, fingerprint),
      ]);
      const { patch } = f.transitions.find(
        ({ options }) => options.activity?.kind === "evidence-rejected",
      );
      assert.deepEqual(patch.pipelineState.previousFindings, [content, owned]);
      assert.deepEqual(patch.pipelineState.findings, [content]);
      assert.deepEqual(
        patch.pipelineState.finalizationRecovery.feedback.findings,
        [replacement, content],
      );
      assert.equal(commitGatePassed(result.pipelineState), true);
      return;
    }
    if (evidenceOnly) {
      assert.ok(evidenceRejections > 0);
      const { patch } = f.transitions.find(
        ({ options }) => options.activity?.kind === "evidence-rejected",
      );
      const recovery = patch.pipelineState;
      assert.equal(recovery.workflowState, "FINALIZE");
      assert.deepEqual(recovery.previousFindings, [owned]);
      assert.deepEqual(recovery.findingOverrides, [
        createContentFindingOverride(owned, fingerprint),
      ]);
      assert.deepEqual(recovery.finalizationRecovery.feedback.findings, [
        replacement,
      ]);
      assert.equal(recovery.candidateReviewedFingerprint, fingerprint);
      assert.equal(result.pipelineState.workflowState, "DONE");
      assert.equal(commits(), 2);
      return;
    }
    assert.equal(
      result.pause?.reason,
      "output_exhausted",
      JSON.stringify(result.pause),
    );
    assert.equal(result.pause.resumeState, "RESOLVE_FINDINGS");
    assert.equal(
      result.pipelineState.repositoryBaseline.contentFingerprint,
      fingerprint,
    );
    assert.deepEqual(result.pipelineState.findings, [replacement]);
    assert.deepEqual(result.pipelineState.findingOverrides, []);
    if (atomicAssessment) {
      assert.deepEqual(
        result.pipelineState.effectivePlanRevisions.revisions,
        [],
      );
      assert.equal(
        result.pipelineState.replacementExecution.inputChanges[0].revision,
        0,
      );
      assert.equal(commits(), 0);
    } else {
      assert.deepEqual(
        result.pipelineState.replacementExecution.findingAccounting[0]
          .findingOverrides,
        [createContentFindingOverride(owned, fingerprint)],
      );
      assert.equal(commits(), 1);
    }
  });
}

for (const mode of ["independent", "combined"]) {
  test(`${mode} retains a mixed fix/dispute through interrupted replacement reconstruction until reconsideration`, async (t) => {
    const { f, commits } = await fixture(t, {
      mode,
      boundaryLines: 2700,
      mixedDispute: true,
      crash: "restore",
    });
    await assert.rejects(f.run(), /Interrupted restoration/u);
    const dispute = structuredClone(f.currentRun.pipelineState.pendingDisputes);
    assert.equal(dispute[0].findingId, "R2");
    const result = await f.run();
    assert.equal(
      result.pipelineState.workflowState,
      "DONE",
      JSON.stringify(result.pause),
    );
    assert.equal(commits(), 2);
    const ready = f.transitions.find(
      ({ patch }) =>
        patch?.pipelineState?.replacementExecution.separations[0]?.phase ===
        "ready",
    ).patch.pipelineState;
    const accounting = (state) =>
      state.replacementExecution.findingAccounting.find(
        ({ id }) => id === "R2",
      );
    assert.deepEqual(ready.pendingDisputes, []);
    assert.deepEqual(accounting(ready).pendingDisputes, dispute);
    const candidate = f.transitions.find(
      ({ patch }) =>
        patch?.pipelineState?.stepImplementation?.accepted &&
        patch.pipelineState.replacementExecution.separations[0]?.phase ===
          "ready" &&
        patch.pipelineState.currentStep === 1 &&
        patch.pipelineState.workflowState ===
          (mode === "combined" ? "CHECK_AND_FIX" : "REVIEW"),
    ).patch.pipelineState;
    assert.deepEqual(candidate.pendingDisputes, dispute);
    const saved = accounting(result.pipelineState);
    assert.deepEqual(saved.pendingDisputes, []);
    assert.equal(saved.disputeCounts.R2, 1);
    assert.equal(saved.disputeHistory.length, 1);
    assert.equal(saved.disputeHistory[0].direction, "WITHDRAW");
    assert.equal(saved.disputeHistory[0].workerReason, dispute[0].reason);
    assert.doesNotThrow(() =>
      normalizeExecutionState(structuredClone(result.pipelineState)),
    );
  });
}

test("operator grants for distinct same-ID findings survive replacement reconvergence", async (t) => {
  const { completed, candidate, terminal, fingerprint, commitCount } =
    await createFindingOverrideBatch(t, { fullBatch: false });
  const state = completed.pipelineState;
  assert.equal(state.workflowState, "DONE", JSON.stringify(completed.pause));
  assert.equal(commitCount, 2);
  assert.equal(state.findingOverrides.length <= MAX_FINDING_OVERRIDES, true);
  assert.equal(state.findingHistory.overrides.length > 0, true);
  assert.ok(
    [...candidate, terminal].every((finding) =>
      findingOverrideApplies(state, finding, fingerprint),
    ),
  );
  assert.equal(commitGatePassed(state), true);
});

test("a sibling cannot rename an unchanged owned finding to bypass its prior decisions", async (t) => {
  const { f, commits } = await fixture(t, {
    ownedFinding: reviewFindings("R1").findings[0],
    renamedSiblingFinding: true,
  });
  const result = await f.run();
  assert.equal(result.pause?.reason, "review_output_invalid");
  assert.equal(commits(), 1);
  const saved = result.pipelineState.replacementExecution.findingAccounting[0];
  assert.equal(saved.id, "R1");
  assert.equal(saved.disputeCounts.R1, 1);
  assert.equal(saved.findingArbitrations[0].direction, "REVIEWER_CORRECT");
  assert.equal(
    result.pipelineState.findings.some(({ id }) => id === "R2"),
    false,
  );
});
