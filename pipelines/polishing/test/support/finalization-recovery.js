import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";

import {
  BOOTSTRAP_SCHEMA,
  BOOTSTRAP_RECONCILIATION_SCHEMA,
  CLARIFICATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  POLISH_SCHEMA,
  CANDIDATE_CLEAN_CONFIRM_SCHEMA,
  CANDIDATE_REVIEW_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
  CLEAN_CONFIRM_SCHEMA,
  FINALIZATION_SCHEMA,
  REVIEW_SCHEMA,
} from "../../src/schemas.js";
import {
  bootstrapReady,
  candidateApproved,
  candidateClean,
  checkAndFix,
  clarificationReady,
  cleanConfirmation,
  createFixture,
  finalizationPassed,
  polishingCompleted,
  reconciliationResolved,
  reviewApproved,
  reviewFindingBatch,
  reviewFindings,
} from "./runtime.js";

const FINALIZATION_SKILL = ".agents/skills/finalization/SKILL.md";
export const ESTABLISHED = [
  FINALIZATION_SKILL,
  "package.json",
  "docs/OPERATOR_GUIDE.md",
];
export const SUBSTITUTED = [
  FINALIZATION_SKILL,
  "package.json",
  "docs/ARCHITECTURE.md",
];

export function finalized(infrastructure = ESTABLISHED) {
  return { ...finalizationPassed(), validationInfrastructure: infrastructure };
}

export function rejected({ mixed = false, ids = ["R1"] } = {}) {
  const findings = reviewFindingBatch(ids).findings.map((finding) => ({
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
    capabilityRequirements = [],
    onRoleRun,
    onTransition,
    ...options
  } = {},
) {
  const fixture = await createFixture(t, {
    mode,
    async prepareProject(path) {
      await mkdir(join(path, "docs"));
      await writeFile(join(path, "package.json"), "{}\n");
      await writeFile(
        join(path, "docs/OPERATOR_GUIDE.md"),
        "Established guidance.\n",
      );
      await writeFile(join(path, "docs/ARCHITECTURE.md"), "Architecture.\n");
    },
    ...options,
  });
  const finalizations = [initialFinalization, ...replacements];
  const confirmations = [...rejections, acceptance];
  let confirmed = false;
  let turn = 0;
  for (const role of ["worker", "reviewer", "arbiter"]) {
    fixture.runtime.adapters[role].run = async (request) => {
      fixture.calls[role].push(request);
      await onRoleRun?.(role, request);
      let structured;
      switch (request.schema) {
        case CLARIFICATION_SCHEMA:
          structured = clarificationReady();
          break;
        case BOOTSTRAP_SCHEMA:
          structured = {
            ...bootstrapReady(role),
            requiredChecks,
            validationInfrastructure: ESTABLISHED,
            capabilityRequirements,
          };
          break;
        case BOOTSTRAP_RECONCILIATION_SCHEMA:
          structured = reconciliationResolved();
          break;
        case POLISH_SCHEMA:
          structured = polishingCompleted();
          break;
        case CANDIDATE_REVIEW_SCHEMA:
          structured = candidateApproved();
          break;
        case CANDIDATE_CLEAN_CONFIRM_SCHEMA:
          structured = candidateClean();
          break;
        case CHECK_AND_FIX_SCHEMA:
          structured = confirmed
            ? (work.shift() ?? checkAndFix())
            : checkAndFix();
          break;
        case FINDING_RESOLUTION_SCHEMA:
          structured = work.shift();
          break;
        case FINALIZATION_SCHEMA:
          structured = finalizations.shift();
          break;
        case CLEAN_CONFIRM_SCHEMA:
        case REVIEW_SCHEMA:
          confirmed = true;
          structured = confirmations.shift();
          break;
        default:
          assert.fail("Unexpected recovery role checkpoint.");
      }
      assert.ok(structured, `Unexpected ${role} recovery turn.`);
      return {
        output: "structured",
        structured,
        sessionId:
          request.session?.mode === "continue"
            ? request.session.id
            : `${role}-recovery-${++turn}`,
      };
    };
  }
  const transition = fixture.runtime.transition;
  fixture.runtime.transition = async (patch, options) => {
    const run = await transition(patch, options);
    await onTransition?.(run);
    return run;
  };
  fixture.handoffs = [];
  const git = fixture.runtime.git;
  fixture.runtime.git = {
    ...git,
    async stagePolishingHandoff(options, witness, scope) {
      fixture.handoffs.push(options);
      return git.stagePolishingHandoff(options, witness, scope);
    },
  };
  return fixture;
}
