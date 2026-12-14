import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import {
  MAX_BOOTSTRAP_ITEMS,
  MAX_VALIDATION_ITEMS,
  normalizePipelineState,
} from "../src/workflow-contract.js";
import {
  bootstrapCorrection,
  bootstrapReady,
  clarificationReady,
  createFixture,
  finalizationPassed,
  hash,
  implementationCompleted,
  reconciliationResolved,
} from "./support/index.js";

test("accepts the advertised maximum bootstrap inventory", async (t) => {
  const maximumSummary = "😀".repeat(20_000);
  const requiredChecks = Array.from(
    { length: MAX_BOOTSTRAP_ITEMS },
    (_, index) => ({
      id: `C${index + 1}`,
      command: `node validation/check-${index + 1}.js`,
    }),
  );
  const validationInfrastructure = Array.from(
    { length: MAX_BOOTSTRAP_ITEMS },
    (_, index) => `validation/check-${index + 1}.js`,
  );
  const ready = (role) => ({
    ...bootstrapReady(role),
    ...(role === "Worker" ? { summary: maximumSummary } : {}),
    requiredChecks,
    validationInfrastructure,
  });
  const stop = new Error("implementation turn reached");
  let implementationStarted = false;
  const fixture = await createFixture(t, {
    async prepareProject(projectPath) {
      await mkdir(join(projectPath, "validation"));
      await Promise.all(
        validationInfrastructure.map((path) =>
          writeFile(join(projectPath, path), "// validation fixture\n"),
        ),
      );
    },
    reviewer: [ready("Reviewer")],
    worker: [clarificationReady(), ready("Worker"), reconciliationResolved()],
    onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("Implement the changes")
      ) {
        implementationStarted = true;
        throw stop;
      }
    },
  });

  await assert.rejects(fixture.run(), (cause) => cause === stop);

  assert.equal(implementationStarted, true);
});

test("carries a disjoint maximum inventory through amendment rejection to verified finalization", async (t) => {
  const skillPath = ".agents/skills/finalization/SKILL.md";
  const roleInventory = (role) => ({
    requiredChecks: Array.from({ length: MAX_BOOTSTRAP_ITEMS }, (_, index) => ({
      id: `C${index + 1}`,
      command: `node validation/${role}-${index + 1}.js`,
    })),
    validationInfrastructure: Array.from(
      { length: MAX_BOOTSTRAP_ITEMS },
      (_, index) => `validation/${role}-${index + 1}.js`,
    ),
  });
  const workerInventory = roleInventory("worker");
  const reviewerInventory = roleInventory("reviewer");
  const correctedReviewerInventory = {
    ...reviewerInventory,
    validationInfrastructure: [
      skillPath,
      ...reviewerInventory.validationInfrastructure.slice(1),
    ],
  };
  const derivedCommands = [
    ...workerInventory.requiredChecks,
    ...reviewerInventory.requiredChecks,
  ].map(({ command }, index) => ({ id: `C${index + 1}`, command }));
  const derivedPaths = [
    ...workerInventory.validationInfrastructure,
    ...correctedReviewerInventory.validationInfrastructure,
  ];
  const derived = {
    ...finalizationPassed(),
    requiredChecks: derivedCommands,
    validationInfrastructure: derivedPaths,
    checks: derivedCommands.map(({ id, command }) => ({
      checkId: id,
      command,
      status: "PASS",
      evidence: ["The derived inventory check passed."],
    })),
  };
  const amendedCommands = structuredClone(derivedCommands);
  amendedCommands[0].command = "node replacement-check.js";
  const amended = {
    ...finalizationPassed(),
    requiredChecks: amendedCommands,
    validationInfrastructure: derivedPaths,
    checks: amendedCommands.map(({ id, command }) => ({
      checkId: id,
      command,
      status: "PASS",
      evidence: ["The amended inventory check passed."],
    })),
  };
  const fixture = await createFixture(t, {
    async prepareProject(projectPath) {
      await mkdir(join(projectPath, "validation"));
      await Promise.all(
        [
          ...new Set([
            ...derivedPaths,
            ...reviewerInventory.validationInfrastructure,
          ]),
        ].map((path) => writeFile(join(projectPath, path), `// ${path}\n`)),
      );
    },
    reviewer: [
      { ...bootstrapReady("Reviewer"), ...reviewerInventory },
      {
        ...bootstrapReady("Corrected Reviewer"),
        ...correctedReviewerInventory,
      },
    ],
    worker: [
      clarificationReady(),
      { ...bootstrapReady("Worker"), ...workerInventory },
      reconciliationResolved(),
    ],
    workWorker: [implementationCompleted(), amended, derived],
  });

  const completed = await fixture.run();
  const state = completed.pipelineState;
  const guidance = state.finalizationGuidance;
  const infrastructure =
    await fixture.runtime.git.validationInfrastructureFingerprint({
      paths: derivedPaths.filter((path) => path !== guidance.skillPath),
      projectPath: fixture.projectPath,
    });
  const expectedFingerprint = hash(
    JSON.stringify({
      infrastructure,
      finalizationFile: (
        await fixture.runtime.finalization.inspectFile({
          path: guidance.skillPath,
        })
      ).fingerprint,
    }),
  );

  assert.equal(state.workflowState, "DONE");
  assert.equal(
    state.workerValidation.requiredChecks.length,
    MAX_BOOTSTRAP_ITEMS,
  );
  assert.equal(
    state.reviewerValidation.validationInfrastructure.length,
    MAX_BOOTSTRAP_ITEMS,
  );
  assert.equal(state.requiredChecks.length, MAX_VALIDATION_ITEMS);
  assert.equal(state.validationInfrastructure.length, MAX_VALIDATION_ITEMS);
  assert.equal(
    state.finalizationResult.requiredChecks.length,
    MAX_VALIDATION_ITEMS,
  );
  assert.equal(state.finalizationResult.checks.length, MAX_VALIDATION_ITEMS);
  assert.deepEqual(state.bootstrapCorrections, [
    bootstrapCorrection({
      role: "reviewer",
      phase: "bootstrap",
      contract: "bootstrap",
      field: "validationInfrastructure",
      constraint: "includes-frozen-finalization-guidance",
    }),
  ]);
  for (const field of ["requiredChecks", "validationInfrastructure"]) {
    const extra =
      field === "requiredChecks"
        ? { id: "C513", command: "node validation/extra.js" }
        : "validation/extra.js";
    assert.throws(() =>
      normalizePipelineState({ ...state, [field]: [...state[field], extra] }),
    );
  }

  assert.equal(state.validationInfrastructureFingerprint, expectedFingerprint);
  assert.equal(
    state.finalizationResult.validationInfrastructureFingerprint,
    state.validationInfrastructureFingerprint,
  );
  assert.deepEqual(state.requiredChecks, derivedCommands);
  const correction = fixture.transitions.find(
    ({ patch }) =>
      patch?.pipelineState?.pendingFinalizationCorrection !== null &&
      patch?.pipelineState?.pendingFinalizationCorrection !== undefined,
  );
  assert.equal(
    correction.patch.pipelineState.pendingFinalizationCorrection.diagnostics[0]
      .constraint,
    "maximum-512-catalog-commands",
  );
});
