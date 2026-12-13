import assert from "node:assert/strict";
import test from "node:test";

import {
  BOOTSTRAP_ARBITRATION_INSTRUCTIONS,
  BOOTSTRAP_CORRECTION_INSTRUCTIONS,
  BOOTSTRAP_INSTRUCTIONS,
  BOOTSTRAP_RECONCILIATION_INSTRUCTIONS,
  CANDIDATE_CLEAN_CONFIRM_INSTRUCTIONS,
  CANDIDATE_REVIEW_INSTRUCTIONS,
  CHECK_AND_FIX_INSTRUCTIONS,
  CLARIFICATION_INSTRUCTIONS,
  CLEAN_CONFIRM_INSTRUCTIONS,
  CONFIRMATION_CORRECTION_INSTRUCTIONS,
  DISPUTE_RECONSIDERATION_INSTRUCTIONS,
  FINALIZATION_CORRECTION_INSTRUCTIONS,
  FINALIZATION_INSTRUCTIONS,
  FINALIZATION_RECOVERY_INSTRUCTIONS,
  FINALIZATION_RECOVERY_REFERENCE_INSTRUCTIONS,
  finalizationBootstrapInstructions,
  finalizationCorrectionGuidanceInstructions,
  finalizationGuidanceInstructions,
  FINDING_ARBITRATION_INSTRUCTIONS,
  FINDING_RESOLUTION_INSTRUCTIONS,
  LAZY_CHECKPOINT_CORRECTION_INSTRUCTIONS,
  POLISH_COMPLETED_RULES,
  POLISH_INSTRUCTIONS,
  POLISH_RESTATEMENT_INSTRUCTIONS,
  PRODUCT_DECISION_INSTRUCTIONS,
  REVIEW_INSTRUCTIONS,
  REVIEW_CORRECTION_INSTRUCTIONS,
  STAGNATION_INSTRUCTIONS,
} from "../src/index.js";
import {
  BOOTSTRAP_ARBITRATION_SCHEMA,
  BOOTSTRAP_RECONCILIATION_SCHEMA,
  BOOTSTRAP_SCHEMA,
  CANDIDATE_CLEAN_CONFIRM_SCHEMA,
  CANDIDATE_REVIEW_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
  CLARIFICATION_SCHEMA,
  CLEAN_CONFIRM_SCHEMA,
  DISPUTE_RECONSIDERATION_SCHEMA,
  FINALIZATION_SCHEMA,
  FINDING_ARBITRATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  FINDING_RECOVERY_SCHEMA,
  POLISH_SCHEMA,
  REVIEW_SCHEMA,
  STAGNATION_SCHEMA,
} from "../src/schemas.js";
import {
  MAX_BOOTSTRAP_ITEMS,
  MAX_ITEMS,
  MAX_OPTIONS,
  MAX_SUMMARY_LENGTH,
  MAX_TEXT_LENGTH,
  MAX_VALIDATION_ITEMS,
} from "../src/workflow-contract.js";

function assertStrictSchema(schema) {
  assert.equal(schema.type, "object");
  assert.equal(schema.additionalProperties, false);
  assert.deepEqual(
    [...schema.required].sort(),
    Object.keys(schema.properties).sort(),
  );
  assert.ok(Object.isFrozen(schema));
}

function assertSchemaBounds(schema, propertyName = null, parentName = null) {
  if (schema.type === "object") {
    assertStrictSchema(schema);
    for (const [name, property] of Object.entries(schema.properties)) {
      assertSchemaBounds(property, name, propertyName);
    }
    return;
  }
  if (schema.type === "array") {
    const reportBound =
      parentName === "environmentBlockers" && propertyName === "evidence"
        ? 8
        : { artifacts: 32, unsupported: 16 }[propertyName];
    assert.ok(
      propertyName === "options"
        ? schema.maxItems === MAX_OPTIONS
        : reportBound !== undefined
          ? schema.maxItems === reportBound
          : [MAX_ITEMS, MAX_BOOTSTRAP_ITEMS, MAX_VALIDATION_ITEMS].includes(
              schema.maxItems,
            ),
      `${propertyName} must have a deterministic collection bound`,
    );
    assertSchemaBounds(schema.items, propertyName, parentName);
    return;
  }
  if (
    schema.type === "string" &&
    schema.enum === undefined &&
    schema.pattern === undefined
  ) {
    assert.equal(
      schema.maxLength,
      propertyName === "summary" ? MAX_SUMMARY_LENGTH : MAX_TEXT_LENGTH,
      `${propertyName} must have the deterministic text bound`,
    );
  }
}

test("polishing prompts preserve role and product-decision boundaries", () => {
  assert.match(CLARIFICATION_INSTRUCTIONS, /Do not modify the repository/u);
  assert.match(CLARIFICATION_INSTRUCTIONS, /existing changes/u);
  assert.match(BOOTSTRAP_INSTRUCTIONS, /independently/u);
  assert.match(BOOTSTRAP_INSTRUCTIONS, /finalization guidance/u);
  assert.match(BOOTSTRAP_INSTRUCTIONS, /IDs must be unique/u);
  assert.match(BOOTSTRAP_INSTRUCTIONS, /unique, single-line/u);
  assert.match(BOOTSTRAP_INSTRUCTIONS, /canonical repository-relative/u);
  assert.match(BOOTSTRAP_INSTRUCTIONS, /symlink alias/u);
  assert.match(BOOTSTRAP_INSTRUCTIONS, /capacity of 256 items/u);
  assert.match(BOOTSTRAP_INSTRUCTIONS, /CAPACITY_EXHAUSTED/u);
  assert.match(BOOTSTRAP_INSTRUCTIONS, /staging-independent/u);
  assert.match(BOOTSTRAP_INSTRUCTIONS, /HEAD or explicit trees/u);
  assert.match(BOOTSTRAP_INSTRUCTIONS, /only to HANDOFF/u);
  assert.match(BOOTSTRAP_INSTRUCTIONS, /sourceProjection: boolean/u);
  assert.match(BOOTSTRAP_INSTRUCTIONS, /frozen exact command/u);
  assert.match(BOOTSTRAP_INSTRUCTIONS, /Do not request projection paths/u);
  assert.match(BOOTSTRAP_CORRECTION_INSTRUCTIONS, /one read-only correction/u);
  assert.match(BOOTSTRAP_CORRECTION_INSTRUCTIONS, /rejected command/u);
  assert.match(BOOTSTRAP_CORRECTION_INSTRUCTIONS, /staging-dependent/u);
  assert.match(BOOTSTRAP_CORRECTION_INSTRUCTIONS, /rejected result/u);
  assert.match(BOOTSTRAP_CORRECTION_INSTRUCTIONS, /fails closed/u);
  assert.match(
    FINALIZATION_CORRECTION_INSTRUCTIONS,
    /one read-only correction/u,
  );
  assert.match(
    FINALIZATION_CORRECTION_INSTRUCTIONS,
    /same finalization schema/u,
  );
  assert.match(
    FINALIZATION_CORRECTION_INSTRUCTIONS,
    /Re-execute only corrected staging-independent checks/u,
  );
  assert.match(
    FINALIZATION_CORRECTION_INSTRUCTIONS,
    /Do not execute the rejected command/u,
  );
  assert.match(
    FINALIZATION_CORRECTION_INSTRUCTIONS,
    /modify repository content, staging, history, refs, remotes, or Git identity/u,
  );
  assert.match(FINALIZATION_CORRECTION_INSTRUCTIONS, /fails closed/u);
  assert.match(
    BOOTSTRAP_RECONCILIATION_INSTRUCTIONS,
    /Do not force agreement/u,
  );
  assert.match(BOOTSTRAP_ARBITRATION_INSTRUCTIONS, /Do not modify/u);
  for (const instructions of [
    BOOTSTRAP_RECONCILIATION_INSTRUCTIONS,
    BOOTSTRAP_ARBITRATION_INSTRUCTIONS,
  ]) {
    assert.match(instructions, /staging-independent/u);
    assert.match(instructions, /input only to the dedicated FINALIZE/u);
    assert.match(instructions, /runner derives the final required-check/u);
    assert.match(instructions, /Do not propose, select, or repeat commands/u);
    assert.match(instructions, /pending external work with its owner/u);
    assert.doesNotMatch(instructions, /provide .*requiredChecks/iu);
  }
  for (const schema of [
    BOOTSTRAP_RECONCILIATION_SCHEMA,
    BOOTSTRAP_ARBITRATION_SCHEMA,
  ]) {
    assert.equal(Object.hasOwn(schema.properties, "requiredChecks"), false);
    assert.equal(
      Object.hasOwn(schema.properties, "validationInfrastructure"),
      false,
    );
  }
  assert.match(PRODUCT_DECISION_INSTRUCTIONS, /Do not ask questions/u);
  assert.match(PRODUCT_DECISION_INSTRUCTIONS, /materially different product/u);
  assert.match(POLISH_INSTRUCTIONS, /Do not create a commit/u);
  assert.match(POLISH_INSTRUCTIONS, /runner alone stages/u);
  assert.match(POLISH_INSTRUCTIONS, /Do not stage or unstage/u);
  assert.match(POLISH_INSTRUCTIONS, /self-review/u);
  assert.match(POLISH_INSTRUCTIONS, /external environment constraints/u);
  assert.match(POLISH_INSTRUCTIONS, /required-check inventory is input only/u);
  assert.match(FINALIZATION_INSTRUCTIONS, /finalization procedure/u);
  assert.match(FINALIZATION_INSTRUCTIONS, /Do not.*stage/u);
  assert.match(FINALIZATION_INSTRUCTIONS, /staged\/index-relative inspection/u);
  assert.match(FINALIZATION_INSTRUCTIONS, /HEAD or explicit trees/u);
  assert.match(FINALIZATION_INSTRUCTIONS, /HANDOFF alone stages/u);
  assert.match(FINALIZATION_INSTRUCTIONS, /external constraints/u);
  assert.match(FINALIZATION_INSTRUCTIONS, /Do not weaken sandboxing/u);
  assert.match(REVIEW_INSTRUCTIONS, /Do not modify/u);
  assert.match(REVIEW_INSTRUCTIONS, /stable IDs/u);
  assert.match(CANDIDATE_REVIEW_INSTRUCTIONS, /semantic candidate/u);
  assert.match(CANDIDATE_REVIEW_INSTRUCTIONS, /Do not run.*finalization/u);
  assert.match(REVIEW_CORRECTION_INSTRUCTIONS, /candidate-review/u);
  assert.match(CONFIRMATION_CORRECTION_INSTRUCTIONS, /terminal-confirmation/u);
  assert.match(
    CHECK_AND_FIX_INSTRUCTIONS,
    /correct, idiomatic, minimal, and consistent/u,
  );
  assert.match(CHECK_AND_FIX_INSTRUCTIONS, /For CHANGED, use only/u);
  assert.match(
    CHECK_AND_FIX_INSTRUCTIONS,
    /no supplied candidate-confirmation finding remains/u,
  );
  assert.match(CHECK_AND_FIX_INSTRUCTIONS, /Do not stage, unstage, or commit/u);
  assert.match(
    CLEAN_CONFIRM_INSTRUCTIONS,
    /correct, idiomatic, minimal, and consistent/u,
  );
  assert.match(CLEAN_CONFIRM_INSTRUCTIONS, /Do not modify the repository/u);
  assert.match(
    LAZY_CHECKPOINT_CORRECTION_INSTRUCTIONS,
    /same checkpoint schema/u,
  );
  assert.match(
    LAZY_CHECKPOINT_CORRECTION_INSTRUCTIONS,
    /CHECK_AND_FIX correction remains workspace-writable/u,
  );
  assert.match(
    LAZY_CHECKPOINT_CORRECTION_INSTRUCTIONS,
    /CLEAN_CONFIRM correction remains repository-read-only/u,
  );
  assert.match(
    LAZY_CHECKPOINT_CORRECTION_INSTRUCTIONS,
    /must not change the index/u,
  );
  assert.match(
    LAZY_CHECKPOINT_CORRECTION_INSTRUCTIONS,
    /handoff evidence early/u,
  );
  assert.match(CLEAN_CONFIRM_INSTRUCTIONS, /Return CLEAN only/u);
  assert.match(CANDIDATE_CLEAN_CONFIRM_INSTRUCTIONS, /Return CLEAN only/u);
  assert.match(
    CANDIDATE_CLEAN_CONFIRM_INSTRUCTIONS,
    /Do not run the project finalization procedure/u,
  );
  assert.match(FINDING_RESOLUTION_INSTRUCTIONS, /one batch/u);
  assert.match(FINDING_RESOLUTION_INSTRUCTIONS, /runner owns final staging/u);
  assert.match(
    FINDING_RESOLUTION_INSTRUCTIONS,
    /established required-check inventory/u,
  );
  assert.match(FINDING_RESOLUTION_INSTRUCTIONS, /For BLOCKED/u);
  assert.match(DISPUTE_RECONSIDERATION_INSTRUCTIONS, /Withdraw/u);
  assert.match(FINDING_ARBITRATION_INSTRUCTIONS, /WORKER_CORRECT/u);
  for (const instructions of [
    DISPUTE_RECONSIDERATION_INSTRUCTIONS,
    FINDING_ARBITRATION_INSTRUCTIONS,
  ]) {
    assert.match(instructions, /Uphold proven historical truth/u);
  }
  assert.match(STAGNATION_INSTRUCTIONS, /cannot approve/u);
  assert.match(
    STAGNATION_INSTRUCTIONS,
    /rationale as nonempty single-line plain text without control characters or line or paragraph separators, at most 4000 UTF-16 code units/u,
  );
  assert.match(
    finalizationBootstrapInstructions({
      selection: "skill",
      skillPath: ".agents/skills/finalization/SKILL.md",
    }),
    /frozen finalization skill/u,
  );
  assert.match(
    finalizationBootstrapInstructions({
      selection: "fallback",
      skillPath: null,
    }),
    /do not skip/u,
  );
  assert.match(
    finalizationGuidanceInstructions({
      skillPath: null,
    }),
    /repository instructions and project-defined checks/u,
  );
  assert.match(
    finalizationGuidanceInstructions({
      skillPath: "checks/finalize/SKILL.md",
    }),
    /repairing guidance requires a new run/u,
  );
});

test("finalization correction is a self-contained read-only phase", () => {
  const writableProcedure = /Run the complete project finalization procedure/u;
  const executorPassage = /Worker runs agent-owned checks in FINALIZE/u;
  assert.match(FINALIZATION_INSTRUCTIONS, writableProcedure);
  assert.match(FINALIZATION_INSTRUCTIONS, /formatting or generated output/u);
  for (const instructions of [
    FINALIZATION_INSTRUCTIONS,
    BOOTSTRAP_INSTRUCTIONS,
  ]) {
    assert.match(instructions, executorPassage);
    assert.match(instructions, /Do not invent a later Worker phase/u);
    assert.match(
      instructions,
      /Runner's serial executor is the only exception/u,
    );
  }
  assert.match(BOOTSTRAP_INSTRUCTIONS, /without modifying the repository/u);

  const correction = FINALIZATION_CORRECTION_INSTRUCTIONS;
  assert.doesNotMatch(correction, writableProcedure);
  assert.doesNotMatch(correction, executorPassage);
  assert.doesNotMatch(correction, /project-required formatting/u);
  assert.doesNotMatch(correction, /formatting or generated output/u);
  assert.match(
    correction,
    /does not run the project finalization procedure, formatting, generation, full builds, or test passes/u,
  );
  assert.match(
    correction,
    /keeps its executor and checkpoint as reference only: agent-owned checks belong to the writable FINALIZE turn, and reserved checks stay NOT_RUN for Runner/u,
  );
  assert.match(correction, /array order proves no execution sequence/u);
  assert.match(
    correction,
    /separately explicit physical sequencing requirement remains binding/u,
  );
  assert.match(correction, /covers only its Worker-owned part/u);
  assert.match(
    correction,
    /Runner receipts and terminal confirmation establish their order/u,
  );
  assert.match(
    correction,
    /record the unproven order in summary or in the relevant per-check evidence, and keep the top-level evidence array \[\]/u,
  );
  assert.match(
    correction,
    /Missing order proof alone never makes a check BLOCKED/u,
  );
  assert.match(
    correction,
    /First, for every agent-owned required check, collect safe, current direct evidence available without executing anything/u,
  );
  assert.match(
    correction,
    /keep PASS with its evidence for each check already evidenced as passing/u,
  );
  assert.match(correction, /naming this turn's read-only access/u);
  assert.match(correction, /deferred because of that blocker/u);
  assert.match(
    correction,
    /If that execution reveals an environment or permission blocker and no check failed, return BLOCKED/u,
  );
  assert.match(
    correction,
    /observed environment or permission failure as its actual cause instead of read-only access/u,
  );
  assert.match(
    correction,
    /return FAIL with PASS and FAIL agent-owned entries and every reserved NOT_RUN entry unchanged/u,
  );
  assert.match(
    correction,
    /When every agent-owned check this turn reports passed, reserved entries stay NOT_RUN, and only proof of procedure order is missing, return PASS/u,
  );
  assert.match(correction, /never relabel a FAIL or BLOCKED entry/u);
  assert.match(
    correction,
    /Return NOT_RUN only for a command explicitly listed as runner-trusted/u,
  );
  assert.match(
    correction,
    /For NOT_RUN, state in plain text that execution is reserved for Runner/u,
  );
  assert.match(
    correction,
    /For BLOCKED, use only when required validation cannot run/u,
  );

  for (const skillPath of [".agents/skills/finalization/SKILL.md", null]) {
    const guidance = finalizationCorrectionGuidanceInstructions({ skillPath });
    assert.doesNotMatch(guidance, /before following it/u);
    assert.doesNotMatch(guidance, /Derive and run the complete gate/u);
  }
  assert.match(
    finalizationCorrectionGuidanceInstructions({ skillPath: null }),
    /only as reference[^\n]*; this correction runs no complete gate/u,
  );
  assert.match(
    finalizationCorrectionGuidanceInstructions({
      skillPath: ".agents/skills/finalization/SKILL.md",
    }),
    /must remain present in validationInfrastructure[^]*set skillPath to "\.agents\/skills\/finalization\/SKILL\.md"/u,
  );
  assert.doesNotMatch(
    FINALIZATION_RECOVERY_REFERENCE_INSTRUCTIONS,
    /complete project finalization procedure again/u,
  );
  assert.match(
    FINALIZATION_RECOVERY_REFERENCE_INSTRUCTIONS,
    /never authorize omitting, substituting, removing, or weakening/u,
  );
});

test("the completion-report restatement is read-only and grants no product decision", () => {
  assert.ok(POLISH_INSTRUCTIONS.includes(POLISH_COMPLETED_RULES));
  assert.ok(POLISH_RESTATEMENT_INSTRUCTIONS.includes(POLISH_COMPLETED_RULES));
  assert.match(POLISH_RESTATEMENT_INSTRUCTIONS, /repository-read-only/u);
  assert.match(
    POLISH_RESTATEMENT_INSTRUCTIONS,
    /Do not edit files, stage or unstage changes, change the index or Git state, run validation, tests or the finalization procedure, or repair anything/u,
  );
  assert.match(
    POLISH_RESTATEMENT_INSTRUCTIONS,
    /Any status other than COMPLETED ends the run/u,
  );
  assert.match(POLISH_RESTATEMENT_INSTRUCTIONS, /do not quote the rejected/u);
  assert.equal(
    POLISH_RESTATEMENT_INSTRUCTIONS.includes(PRODUCT_DECISION_INSTRUCTIONS),
    false,
  );
  assert.doesNotMatch(POLISH_RESTATEMENT_INSTRUCTIONS, /PRODUCT_DECISION/u);
});

test("polishing schemas are strict, bounded, and deeply frozen", () => {
  for (const schema of [
    CLARIFICATION_SCHEMA,
    BOOTSTRAP_SCHEMA,
    BOOTSTRAP_RECONCILIATION_SCHEMA,
    BOOTSTRAP_ARBITRATION_SCHEMA,
    POLISH_SCHEMA,
    CANDIDATE_REVIEW_SCHEMA,
    CANDIDATE_CLEAN_CONFIRM_SCHEMA,
    FINALIZATION_SCHEMA,
    CHECK_AND_FIX_SCHEMA,
    CLEAN_CONFIRM_SCHEMA,
    REVIEW_SCHEMA,
    FINDING_RESOLUTION_SCHEMA,
    FINDING_RECOVERY_SCHEMA,
    DISPUTE_RECONSIDERATION_SCHEMA,
    FINDING_ARBITRATION_SCHEMA,
    STAGNATION_SCHEMA,
  ]) {
    assertSchemaBounds(schema);
  }
});

test("selected guidance requires controlling references within existing read authority", () => {
  for (const render of [
    finalizationBootstrapInstructions,
    finalizationGuidanceInstructions,
    finalizationCorrectionGuidanceInstructions,
  ]) {
    const instructions = render({
      selection: "file",
      skillPath: "checks/finalize.md",
    });
    assert.match(instructions, /checks\/finalize\.md/u);
    assert.match(
      instructions,
      /mandatory repository references under existing read authority/u,
    );
    assert.match(
      instructions,
      /references controlling validation commands or gate behavior in validationInfrastructure/u,
    );
    assert.match(
      instructions,
      /no parent-directory or external sibling access, recursive retrieval, substitution, or late fallback/u,
    );
    assert.doesNotMatch(instructions, /Read only that exact/u);
  }
});

test("terminal recovery instructions distinguish evidence from content without weakening the gate", () => {
  for (const prompt of [REVIEW_INSTRUCTIONS, CLEAN_CONFIRM_INSTRUCTIONS]) {
    assert.match(prompt, /finalizationFindingIds as the unique subset/u);
    assert.match(prompt, /requiring no repository edit/u);
    assert.match(prompt, /Split mixed evidence and content concerns/u);
    assert.match(
      prompt,
      /Evidence rejection is valid even when inventories are unchanged/u,
    );
    assert.match(prompt, /operator or another owner is not an omission/u);
    assert.match(prompt, /missing genuine pipeline-owned check/u);
    assert.match(
      prompt,
      /Source observation or overlap alone is not a violation/u,
    );
  }
  for (const schema of [REVIEW_SCHEMA, CLEAN_CONFIRM_SCHEMA]) {
    assert.ok(schema.required.includes("finalizationFindingIds"));
    assert.equal(schema.properties.finalizationFindingIds.maxItems, MAX_ITEMS);
  }
  for (const schema of [
    CANDIDATE_REVIEW_SCHEMA,
    CANDIDATE_CLEAN_CONFIRM_SCHEMA,
  ]) {
    assert.equal(
      Object.hasOwn(schema.properties, "finalizationFindingIds"),
      false,
    );
  }
  assert.match(
    FINALIZATION_RECOVERY_INSTRUCTIONS,
    /complete project finalization procedure again/u,
  );
  assert.match(
    FINALIZATION_RECOVERY_INSTRUCTIONS,
    /never authorize omitting, substituting, removing, or weakening/u,
  );
  assert.match(
    FINALIZATION_RECOVERY_INSTRUCTIONS,
    /do not reuse the rejected PASS/u,
  );
});

test("writable candidate instructions defer checks without suppressing unrelated blockers", () => {
  for (const instructions of [
    POLISH_INSTRUCTIONS,
    CHECK_AND_FIX_INSTRUCTIONS,
    FINDING_RESOLUTION_INSTRUCTIONS,
  ]) {
    assert.match(instructions, /Do not execute or attest it in this turn/u);
    assert.match(instructions, /must never execute inside an agent turn/u);
    assert.match(instructions, /must not cause BLOCKED/u);
    assert.match(
      instructions,
      /applicable content repairs and semantic review/u,
    );
    assert.match(
      instructions,
      /work not delegated to a selected runner-trusted command/u,
    );
    assert.match(instructions, /never as reserved-check coverage/u);
    assert.doesNotMatch(
      instructions,
      /NOT_RUN|requiredChecks|validationInfrastructure/u,
    );
  }
});

test("polishing discovery and finalization classify infrastructure by responsibility", () => {
  for (const instructions of [
    BOOTSTRAP_INSTRUCTIONS,
    FINALIZATION_INSTRUCTIONS,
  ]) {
    assert.match(
      instructions,
      /own validation commands, discovery, runners, configuration, or mandatory finalization guidance/u,
    );
    assert.match(
      instructions,
      /Exclude ordinary source, individual tests, fixtures, and generated output merely consumed by checks/u,
    );
    assert.match(instructions, /responsibility, not its name or extension/u);
  }
  assert.match(
    BOOTSTRAP_INSTRUCTIONS,
    /Check requiredChecks first, then validationInfrastructure/u,
  );
});
