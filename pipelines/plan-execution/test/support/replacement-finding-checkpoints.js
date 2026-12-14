import assert from "node:assert/strict";

import {
  attachOutputExhaustion,
  outputExhaustion,
} from "../../../../test/support/output-exhaustion.js";
import {
  createContentFindingOverride,
  findingOverrideApplies,
} from "../../src/replacement-findings.js";
import {
  CANDIDATE_REVIEW_SCHEMA,
  FINALIZATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  IMPLEMENTATION_SCHEMA,
  REVIEW_SCHEMA,
} from "../../src/schemas.js";
import { atRepairVersions } from "./replacement-history.js";
import { createReplacementWorkflowFixture } from "./replacement-workflow.js";
import {
  finalizationPassed,
  implementationCompleted,
  resolution,
  reviewFindings,
  reviewProductDecision,
  reviewRejected,
} from "./runtime.js";

export async function createFindingOverrideCheckpoint(
  t,
  {
    checkpoint,
    atomicAssessment = false,
    evidenceOnly,
    unchangedRepair,
    reuseFinalizationReceipt = false,
  },
) {
  const owned = reviewFindings("R1").findings[0];
  const replacement = {
    ...owned,
    problem: "A different issue in the sibling.",
  };
  const bounded = evidenceOnly === "bounded";
  const mixed = evidenceOnly === "mixed" || bounded;
  const content = reviewFindings("R2").findings[0];
  const disputed = reviewFindings("R34").findings[0];
  const candidateFindings = bounded
    ? [
        owned,
        ...reviewFindings(
          ...Array.from({ length: 31 }, (_, index) => `R${index + 3}`),
        ).findings,
      ]
    : [owned];
  const { f, commits } = await createReplacementWorkflowFixture(t, {
    mode: "independent",
    ownedFinding: owned,
    atomicAssessment,
    reuseFinalizationReceipt,
    ...(evidenceOnly === "override" && {
      runId: "11111111-1111-4111-8111-111111111111",
    }),
  });
  attachOutputExhaustion(f);
  let reviews = 0;
  let answerAccepted = false;
  let evidenceRejections = 0;
  let evidenceFinalizations = 0;
  let unchangedRepairs = 0;
  let workerTurns = 0;
  let consumed;
  const verifyCommit = f.runtime.git.verifyCommit;
  f.runtime.git.verifyCommit = (authorization) => {
    if (f.currentRun.pipelineState.reviewResult?.findingReview !== undefined)
      consumed = structuredClone(f.currentRun);
    return verifyCommit(authorization);
  };
  const runWorker = f.runtime.adapters.worker.run;
  f.runtime.adapters.worker.run = async (request) => {
    const sessionId = request.session?.id ?? `override-worker-${++workerTurns}`;
    if (answerAccepted && request.schema === IMPLEMENTATION_SCHEMA)
      return { structured: { result: implementationCompleted() }, sessionId };
    if (
      answerAccepted &&
      (evidenceOnly || unchangedRepair) &&
      request.schema === FINALIZATION_SCHEMA
    ) {
      evidenceFinalizations++;
      return { structured: finalizationPassed(), sessionId };
    }
    if (request.schema === FINDING_RESOLUTION_SCHEMA) {
      if (answerAccepted && unchangedRepair) {
        unchangedRepairs++;
        assert.deepEqual(f.currentRun.pipelineState.findings, [content]);
        return {
          structured: {
            result: resolution({ id: content.id, decision: "FIX" }),
          },
          sessionId,
        };
      }
      if (answerAccepted && mixed)
        return {
          structured: {
            result: resolution(
              { id: content.id, decision: "FIX" },
              ...(bounded ? [{ id: disputed.id, decision: "DISPUTE" }] : []),
            ),
          },
          sessionId,
        };
      if (answerAccepted) throw outputExhaustion({ effect: "none" });
      return {
        structured: { result: resolution({ id: owned.id, decision: "FIX" }) },
        sessionId,
      };
    }
    return runWorker(request);
  };
  const runReviewer = f.runtime.adapters.reviewer.run;
  f.runtime.adapters.reviewer.run = async (request) => {
    if (
      bounded &&
      request.schema === CANDIDATE_REVIEW_SCHEMA &&
      f.currentRun.pipelineState.pendingDisputes.some(
        ({ findingId }) => findingId === disputed.id,
      )
    )
      throw outputExhaustion({ effect: "none" });
    const response = await runReviewer(request);
    if (f.currentRun.pipelineState.currentStep !== (atomicAssessment ? 1 : 2))
      return response;
    if (request.schema === CANDIDATE_REVIEW_SCHEMA) {
      if (++reviews === 3) {
        const {
          finalizationFindingIds: _,
          validationChange: __,
          validationEvidence: ___,
          ...structured
        } = reviewProductDecision();
        return { ...response, structured };
      }
      if (answerAccepted && unchangedRepair) {
        const current = f.currentRun.pipelineState;
        const fingerprint = current.repositoryBaseline.contentFingerprint;
        assert.equal(findingOverrideApplies(current, owned, fingerprint), true);
        assert.equal(
          findingOverrideApplies(current, replacement, fingerprint),
          false,
        );
        return {
          ...response,
          structured: {
            ...response.structured,
            status: "FINDINGS",
            findings: unchangedRepairs === 0 ? [owned, content] : [owned],
          },
        };
      }
      return {
        ...response,
        structured: {
          ...response.structured,
          status: "FINDINGS",
          findings: !answerAccepted
            ? [owned]
            : checkpoint === "REVIEW"
              ? [replacement]
              : candidateFindings,
        },
      };
    }
    if (answerAccepted && request.schema === REVIEW_SCHEMA) {
      if (unchangedRepair) return response;
      assert.equal(checkpoint, "CONFIRM");
      if (evidenceOnly) {
        if ((evidenceOnly === "retry" || mixed) && evidenceRejections > 0)
          return response;
        evidenceRejections++;
        return {
          ...response,
          structured: {
            ...reviewRejected(owned.id),
            findings: mixed
              ? [replacement, content, ...(bounded ? [disputed] : [])]
              : [replacement],
            finalizationFindingIds: [owned.id],
            inventoryChangeRequest: [],
          },
        };
      }
      return {
        ...response,
        structured: {
          ...reviewFindings(owned.id),
          findings: [replacement],
          inventoryChangeRequest: [],
        },
      };
    }
    return response;
  };

  const settings = { maxSameFindingRounds: 1 };
  const blocked = await f.run(settings);
  assert.equal(blocked.pause?.reason, "no_progress");
  const fingerprint = blocked.pipelineState.candidateReviewedFingerprint;
  const action = { type: "override-finding", findingId: owned.id };
  const paused = await f.run(settings, action);
  assert.equal(paused.pause?.reason, "product_decision_required");
  assert.deepEqual(paused.pipelineState.findingOverrides, [
    createContentFindingOverride(owned, fingerprint),
  ]);
  if (bounded)
    f.persistPipelineState({
      ...paused.pipelineState,
      previousFindings: candidateFindings,
      findingOverrides: candidateFindings.map((finding) =>
        createContentFindingOverride(finding, fingerprint),
      ),
    });
  f.writeClarification(`${f.readClarification()}Behavior A.\n`);
  answerAccepted = true;

  const result = await f.run(settings);
  return {
    f,
    commits,
    owned,
    replacement,
    content,
    disputed,
    candidateFindings,
    fingerprint,
    action,
    result,
    evidenceRejections,
    evidenceFinalizations,
    unchangedRepairs,
    async applyOverride() {
      const completed = await f.run(settings, action);
      return { completed, consumed, evidenceFinalizations, evidenceRejections };
    },
  };
}

export async function createLegacyFindingReviewCheckpoint({
  applyOverride,
  fingerprint,
  owned,
  replacement,
}) {
  const { completed, consumed, evidenceFinalizations, evidenceRejections } =
    await applyOverride();
  // A saved predecessor used its ordinary override for the terminal result.
  const legacy = atRepairVersions(structuredClone(consumed), 33, 49);
  assert.equal(legacy.pipelineState.pendingCommit.status, "consumed");
  delete legacy.pipelineState.reviewResult.findingReview;
  delete legacy.pipelineState.candidateReviewResult.findingFingerprints;
  legacy.pipelineState.findingOverrides = [
    { findingId: owned.id, fingerprint },
  ];
  for (const entry of legacy.pipelineState.replacementExecution
    .findingAccounting)
    entry.findingOverrides = entry.findingOverrides.map(
      ({ findingId, fingerprint }) => ({ findingId, fingerprint }),
    );
  legacy.pipelineState.previousFindings = [replacement];
  return { completed, legacy, evidenceFinalizations, evidenceRejections };
}
