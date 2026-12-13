import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";

import {
  bootstrapReady,
  checkAndFix,
  clarificationReady,
  cleanConfirmation,
  createFixture,
  finalizationPassed,
  implementationCompleted,
  reconciliationResolved,
  reviewApproved,
  reviewFindings,
  terminalConfirmation,
  terminalLazyConfirmation,
} from "./runtime.js";

export const ESTABLISHED = [
  "package.json",
  ".agents/skills/finalization/SKILL.md",
  "docs/OPERATOR_GUIDE.md",
];
export const SUBSTITUTED = [
  "package.json",
  ".agents/skills/finalization/SKILL.md",
  "docs/ARCHITECTURE.md",
];
export const EXPANDED = [...ESTABLISHED, "docs/ARCHITECTURE.md"];

export function finalized(infrastructure = ESTABLISHED) {
  return { ...finalizationPassed(), validationInfrastructure: infrastructure };
}

export function rejected({ mixed = false, ids = ["R1"] } = {}) {
  const findings = reviewFindings(...ids).findings.map((finding) => ({
    ...finding,
    file: "docs/OPERATOR_GUIDE.md",
    problem: "Finalization omitted or substituted established infrastructure.",
    reason: "The reported inventory does not match the established inventory.",
    suggestedAction:
      "Return corrected finalization evidence; no repository edit is required.",
  }));
  return {
    ...reviewFindings(),
    findings: mixed
      ? [...findings, ...reviewFindings("R9").findings]
      : findings,
    validationChange: "REJECTED",
    validationEvidence: ["The inventory change is not authorized."],
    finalizationFindingIds: ids,
  };
}

export async function recoveryFixture(
  t,
  {
    mode = "lazy",
    initialFinalization = finalized(SUBSTITUTED),
    replacements = [finalized()],
    rejections = [rejected()],
    work = [],
    requiredChecks = finalizationPassed().requiredChecks,
    acceptance = mode === "lazy" ? cleanConfirmation() : reviewApproved(),
    ...options
  } = {},
) {
  const terminal =
    mode === "lazy" ? terminalLazyConfirmation : terminalConfirmation;
  const confirms = [...rejections.map(terminal), terminal(acceptance)];
  return createFixture(t, {
    mode,
    worker: [
      clarificationReady(),
      {
        ...bootstrapReady("Worker"),
        requiredChecks,
        validationInfrastructure: ESTABLISHED,
      },
      ...(mode === "lazy" ? [] : [reconciliationResolved()]),
    ],
    reviewer: [
      {
        ...bootstrapReady("Reviewer"),
        requiredChecks,
        validationInfrastructure: ESTABLISHED,
      },
    ],
    workWorker: [
      implementationCompleted(),
      ...(mode === "independent" ? [] : [checkAndFix()]),
      initialFinalization,
      ...work,
      ...replacements,
      ...(mode === "lazy" ? confirms : []),
    ],
    workReviewer: mode === "lazy" ? [] : confirms,
    async prepareProject(path) {
      await mkdir(join(path, "docs"));
      await writeFile(
        join(path, "docs/OPERATOR_GUIDE.md"),
        "Established guidance.\n",
      );
      await writeFile(join(path, "docs/ARCHITECTURE.md"), "Architecture.\n");
    },
    ...options,
  });
}
