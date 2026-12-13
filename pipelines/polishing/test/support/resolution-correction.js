import { writeFile } from "node:fs/promises";
import { join } from "node:path";

import {
  FINDING_RESOLUTION_SCHEMA,
  FINDING_RECOVERY_SCHEMA,
} from "../../src/schemas.js";
import {
  bootstrapReady,
  candidateApproved,
  candidateClean,
  checkAndFix,
  clarificationReady,
  finalizationPassed,
  polishingCompleted,
  reconciliationResolved,
  resolution,
  reviewApproved,
  reviewFindings,
} from "./runtime.js";

export const REJECTED = "rejected-report-marker";
export const LOST_EVIDENCE =
  "Worker field result violated interrupted-response.";
export const unfinished = () => ({
  status: "UNFINISHED",
  decisions: [],
  reason: "The original repair remains necessary.",
  question: "",
  options: [],
  whyBlocked: "",
  evidence: ["The preserved candidate still contains blocker R1."],
});

export function invalidResolution(decision = "FIX") {
  const result = resolution(decision, "R1");
  return {
    ...result,
    decisions: result.decisions.map((entry) => ({
      ...entry,
      reason: `First line ${REJECTED}.\nSecond line.`,
    })),
  };
}

// A terminal R1 finding after one passing finalization; `refinalize` adds the
// finalization required after a content-changing correction.
export function terminalFindingFlow(
  mode,
  resolutions,
  { refinalize = true } = {},
) {
  const converge = mode === "combined" ? [checkAndFix(), candidateClean()] : [];
  return {
    mode,
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      ...converge,
      finalizationPassed(),
      ...resolutions,
      ...converge,
      ...(refinalize ? [finalizationPassed()] : []),
    ],
    reviewer: [
      bootstrapReady("Reviewer"),
      candidateApproved(),
      reviewFindings("R1"),
      candidateApproved(),
      reviewApproved(),
    ],
  };
}

export const isResolution = ({ schema }) =>
  [FINDING_RESOLUTION_SCHEMA, FINDING_RECOVERY_SCHEMA].includes(schema);

export function resolutionCalls(fixture) {
  return fixture.calls.worker.filter(isResolution);
}

export async function writeRepair(request, projectPath) {
  if (isResolution(request) && request.access === "workspace-write") {
    await writeFile(join(projectPath, "repair.txt"), "fixed\n");
  }
}
