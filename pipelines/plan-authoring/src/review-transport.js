import { isDeepStrictEqual } from "node:util";

import { approvedReviewState, blockedRevision } from "./review-policy.js";
import {
  appendCheckpointFingerprint,
  MAX_DIAGNOSTIC_ITEMS,
  normalizedCounters,
} from "./workflow-contract.js";

export function assertReviewRetryOutcome(
  previous,
  next,
  { before, after, matchesBinding, completedRetry, changesOnly, invalid },
) {
  const approval =
    after.pipelineState.workflowState === "VALIDATE" ||
    after.pipelineState.reviewApproved;
  const findings = after.pipelineState.workflowState === "REVISE";
  const append = after.pipelineState.pendingClarificationAppend;
  const decision =
    append != null &&
    !isDeepStrictEqual(append, before.pipelineState.pendingClarificationAppend);
  const invalidOutput =
    after.pause?.reason === "review_output_invalid" &&
    before.pause?.reason !== "review_output_invalid";
  if (!approval && !findings && !decision && !invalidOutput) return;

  const state = previous.pipelineState;
  if (
    state.workflowState !== "REVIEW" ||
    state.pendingClarificationAppend !== null ||
    previous.pause !== null ||
    previous.activeTurn !== null ||
    !matchesBinding(previous)
  )
    invalid();

  if (invalidOutput) {
    if (
      next.pipelineState.workflowState !== "WAITING_FOR_USER" ||
      !matchesBinding(next) ||
      !changesOnly(previous, next, ["pipelineState", "pause"])
    )
      invalid();
    return;
  }

  if (
    !completedRetry ||
    !changesOnly(previous, next, ["pipelineState", "counters"])
  )
    invalid();

  let pipelineState = state;
  let counters = normalizedCounters(previous.counters);
  if (approval) {
    pipelineState = approvedReviewState(state);
  } else if (findings) {
    if (
      !Array.isArray(after.pipelineState.findings) ||
      after.pipelineState.findings.length === 0
    )
      invalid();
    ({ pipelineState, counters } = blockedRevision(
      state,
      counters,
      "findings",
      { findings: after.pipelineState.findings },
      MAX_DIAGNOSTIC_ITEMS,
    ));
  } else {
    if (
      append.kind !== "product-decision" ||
      append.checkpoint?.workflowState !== "REVIEW" ||
      append.checkpoint.fingerprint !==
        appendCheckpointFingerprint(previous, "REVIEW")
    )
      invalid();
    pipelineState = { ...state, pendingClarificationAppend: append };
  }
  if (
    !isDeepStrictEqual(next.pipelineState, pipelineState) ||
    !isDeepStrictEqual(next.counters, counters)
  )
    invalid();
}
