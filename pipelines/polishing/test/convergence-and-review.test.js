import assert from "node:assert/strict";
import {
  mkdir,
  readdir,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { createTrustedValidationService } from "../../../src/trusted-validation/index.js";
import { HISTORICAL_VALIDATION_INSTRUCTIONS } from "../src/prompts.js";
import { polishingPipeline } from "../src/index.js";
import {
  CANDIDATE_CLEAN_CONFIRM_SCHEMA,
  CANDIDATE_REVIEW_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
  CLEAN_CONFIRM_SCHEMA,
  DISPUTE_RECONSIDERATION_SCHEMA,
  FINALIZATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  POLISH_SCHEMA,
  REVIEW_SCHEMA,
} from "../src/schemas.js";
import {
  assertRun,
  MAX_DISPUTE_HISTORY_BYTES,
  normalizeFinalizationResult,
  normalizePipelineState,
  resolutionFactsFingerprint,
} from "../src/workflow-contract.js";
import {
  SETTINGS,
  REQUIRED_CHECKS,
  bootstrapReady,
  candidateApproved,
  candidateClean,
  candidateFindings,
  checkAndFix,
  checkResults,
  clarificationReady,
  cleanConfirmation,
  cleanConfirmationFindings,
  createFixture,
  createRealGitFixture,
  createRealStoreFixture,
  finalizationBlocked,
  finalizationFailed,
  finalizationPassed,
  finalizationUnavailable,
  findingArbitration,
  invalidProductionFinalization,
  polishingCompleted,
  reconciliationResolved,
  reconsideration,
  resolution,
  resolutionBatch,
  reviewApproved,
  reviewFindingBatch,
  reviewFindings,
  runGit,
  stagnationDirection,
  trustedValidationSnapshot,
  verboseReconsiderationBatch,
  verboseResolutionBatch,
} from "./support/index.js";

function assertEvidenceDelivery(request) {
  for (const prompt of [request.prompt, request.recoveryPrompt]) {
    assert.match(prompt, /project-defined first, final and relative-order/u);
    assert.match(prompt, /Additions are not automatically appended/u);
    if (request.schema !== FINALIZATION_SCHEMA) {
      assert.match(prompt, /actual selected finalization guidance/u);
      assert.match(prompt, /including added checks and their positions/u);
    }
    assert.match(prompt, /Runner owns persisted finalization properties/u);
    assert.match(prompt, /only the supplied closed schema/u);
    assert.match(
      prompt,
      /SHA256\(JSON\.stringify\(\{infrastructure, finalizationFile\}\)\)/u,
    );
    assert.match(prompt, /selected label excluded/u);
    assert.match(prompt, /Legacy "skill" and fallback/u);
    assert.match(prompt, /"finalizationGuidance":/u);
    assert.match(
      prompt,
      /Never rerun reserved checks or manage Runner CLI or admission/u,
    );
  }
}

const INFRASTRUCTURE_MANIFEST = "LOCAL_ARTIFACTS/validation.json";
const MANIFEST_INFRASTRUCTURE = Object.freeze([
  ".agents/skills/finalization/SKILL.md",
  INFRASTRUCTURE_MANIFEST,
]);

async function prepareManifest(projectPath) {
  await mkdir(join(projectPath, "LOCAL_ARTIFACTS"), { recursive: true });
  await writeFile(
    join(projectPath, INFRASTRUCTURE_MANIFEST),
    '{"version":1}\n',
  );
}

function manifestBootstrap(role) {
  return {
    ...bootstrapReady(role),
    validationInfrastructure: MANIFEST_INFRASTRUCTURE,
  };
}

function manifestFinalization() {
  return {
    ...finalizationPassed(),
    validationInfrastructure: MANIFEST_INFRASTRUCTURE,
  };
}

test("finalizes only after a content-changing lazy candidate converges", async (t) => {
  let checkRound = 0;
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      checkAndFix("CHANGED"),
      checkAndFix(),
      candidateClean(),
      finalizationPassed(),
      cleanConfirmation(),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (role === "worker" && request.schema === CHECK_AND_FIX_SCHEMA) {
        checkRound += 1;
        if (checkRound === 1) {
          await writeFile(join(projectPath, "lazy-fix.txt"), "fixed\n");
        }
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    1,
  );
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === CHECK_AND_FIX_SCHEMA)
      .length,
    2,
  );
  assert.equal(result.counters.fixRounds, 2);
});

test("routes lazy candidate findings directly back to Worker fixing", async (t) => {
  let checkRound = 0;
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      checkAndFix(),
      candidateFindings("R1"),
      checkAndFix("CHANGED"),
      checkAndFix(),
      candidateClean(),
      finalizationPassed(),
      cleanConfirmation(),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (role === "worker" && request.schema === CHECK_AND_FIX_SCHEMA) {
        checkRound += 1;
        if (checkRound === 2) {
          await writeFile(join(projectPath, "confirmation-fix.txt"), "fixed\n");
        }
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === CHECK_AND_FIX_SCHEMA)
      .length,
    3,
  );
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    1,
  );
});

test("routes lazy terminal findings through candidate convergence and finalization", async (t) => {
  let checkRound = 0;
  let finalizationRound = 0;
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      checkAndFix(),
      candidateClean(),
      finalizationPassed(),
      cleanConfirmationFindings("R1"),
      checkAndFix("CHANGED"),
      checkAndFix(),
      candidateClean(),
      finalizationPassed(),
      cleanConfirmation(),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (role === "worker" && request.schema === CHECK_AND_FIX_SCHEMA) {
        checkRound += 1;
        if (checkRound === 2) {
          await writeFile(join(projectPath, "terminal-fix.txt"), "fixed\n");
        }
      }
      if (role === "worker" && request.schema === FINALIZATION_SCHEMA) {
        finalizationRound += 1;
        if (finalizationRound === 1) {
          await writeFile(join(projectPath, "formatted.txt"), "formatted\n");
        }
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    2,
  );
  assert.equal(
    fixture.calls.worker.filter(
      ({ schema }) => schema === CANDIDATE_CLEAN_CONFIRM_SCHEMA,
    ).length,
    2,
  );
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === CLEAN_CONFIRM_SCHEMA)
      .length,
    2,
  );
  assert.equal(result.pipelineState.findings.length, 0);
});

test("retains finalization evidence after unchanged lazy terminal resolution", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      { ...checkAndFix(), status: "INVALID" },
      checkAndFix(),
      candidateClean(),
      finalizationPassed(),
      cleanConfirmationFindings("R1"),
      { ...checkAndFix(), status: "INVALID" },
      checkAndFix(),
      candidateClean(),
      cleanConfirmation(),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === CHECK_AND_FIX_SCHEMA)
      .length,
    4,
  );
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    1,
  );
  assert.equal(
    fixture.calls.worker.filter(
      ({ schema }) => schema === CANDIDATE_CLEAN_CONFIRM_SCHEMA,
    ).length,
    2,
  );
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === CLEAN_CONFIRM_SCHEMA)
      .length,
    2,
  );
});

test("pauses atomically when content drifts before lazy terminal confirmation", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      checkAndFix(),
      candidateClean(),
      finalizationPassed(),
    ],
  });
  const transition = fixture.runtime.transition;
  let drifted = false;
  fixture.runtime.transition = async (patch, options) => {
    const run = await transition(patch, options);
    if (
      !drifted &&
      options.activity?.phase === "finalization" &&
      options.activity.kind === "passed"
    ) {
      drifted = true;
    }
    return run;
  };
  const contentFingerprint = fixture.runtime.git.contentFingerprint;
  fixture.runtime.git.contentFingerprint = (options) =>
    drifted ? "d".repeat(64) : contentFingerprint(options);

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "unsafe_git_state");
  assert.equal(paused.pause.code, "ERR_CLEAN_CONFIRMATION_FINGERPRINT_CHANGED");
  assert.equal(paused.pipelineState.finalizationResult, null);
  assert.equal(paused.pipelineState.candidateReviewResult, null);
});

test("requires a fresh run when frozen guidance drifts during lazy reconvergence", async (t) => {
  let candidateRounds = 0;
  let drifted = false;
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      checkAndFix(),
      candidateClean(),
      finalizationPassed(),
      cleanConfirmationFindings("R1"),
      checkAndFix(),
      candidateClean(),
    ],
    onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.schema === CANDIDATE_CLEAN_CONFIRM_SCHEMA
      ) {
        candidateRounds += 1;
        if (candidateRounds === 2) {
          drifted = true;
        }
      }
    },
  });
  const inspectFile = fixture.runtime.finalization.inspectFile;
  fixture.runtime.finalization.inspectFile = async (options) => ({
    ...(await inspectFile(options)),
    ...(drifted ? { fingerprint: "d".repeat(64) } : {}),
  });

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "finalization_skill_invalid");
  assert.equal(paused.pause.code, "ERR_FINALIZATION_GUIDANCE_CHANGED");
  assert.equal(paused.pause.resumeState, undefined);
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    1,
  );
});

test("pauses a guidance-changing check/fix before charging its round", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      checkAndFix("CHANGED"),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (role === "worker" && request.schema === CHECK_AND_FIX_SCHEMA) {
        await writeFile(
          join(projectPath, ".agents", "skills", "finalization", "SKILL.md"),
          "---\nname: finalization\ndescription: Changed checks.\n---\n",
        );
      }
    },
  });

  const paused = await fixture.run();

  assert.equal(paused.pause.reason, "finalization_skill_invalid");
  assert.equal(paused.pause.code, "ERR_FINALIZATION_GUIDANCE_CHANGED");
  assert.equal(paused.counters.fixRounds, 0);
  const baseline = paused.pipelineState.repositoryBaseline;
  const current = await fixture.runtime.git.snapshot({
    allowedPaths: baseline.allowedPaths,
    projectPath: baseline.projectPath,
  });
  assert.equal(baseline.contentFingerprint, current.contentFingerprint);
});

test("pauses guidance-changing finding resolution before charging its round", async (t) => {
  const fixture = await createFixture(t, {
    reviewer: [bootstrapReady("Reviewer"), reviewFindings("R1")],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      resolution("FIX", "R1"),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (role === "worker" && request.schema === FINDING_RESOLUTION_SCHEMA) {
        await writeFile(
          join(projectPath, ".agents", "skills", "finalization", "SKILL.md"),
          "---\nname: finalization\ndescription: Changed checks.\n---\n",
        );
      }
    },
  });

  const paused = await fixture.run();

  assert.equal(paused.pause.reason, "finalization_skill_invalid");
  assert.equal(paused.pause.code, "ERR_FINALIZATION_GUIDANCE_CHANGED");
  assert.equal(paused.counters.fixRounds, 0);
  // The unreconciled resolution turn keeps its reservation and blockers.
  assert.deepEqual(
    paused.pipelineState.findings.map(({ id }) => id),
    ["R1"],
  );
  const correction = paused.pipelineState.resolutionCorrection;
  assert.equal(correction.stage, "invoking");
  assert.equal(
    paused.pipelineState.repositoryBaseline.contentFingerprint,
    correction.beforeFingerprint,
  );
});

test("corrects one invalid lazy candidate check before finalization", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      { ...checkAndFix(), status: "INVALID" },
      checkAndFix(),
      candidateClean(),
      finalizationPassed(),
      cleanConfirmation(),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.lazyCorrections.length, 1);
  assert.equal(result.pipelineState.pendingLazyCorrection, null);
  assert.equal(
    fixture.calls.worker.filter(
      ({ schema }) => schema === CANDIDATE_CLEAN_CONFIRM_SCHEMA,
    ).length,
    1,
  );
  const correctionCall = fixture.calls.worker.filter(
    ({ schema }) => schema === CHECK_AND_FIX_SCHEMA,
  )[1];
  assert.equal(correctionCall.session, undefined);
  assert.match(correctionCall.prompt, /Pending correction diagnostic batch/u);
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
});

test("rejects repository mutation during lazy clean confirmation", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      finalizationPassed(),
      checkAndFix(),
      cleanConfirmation(),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (role === "worker" && request.schema === CLEAN_CONFIRM_SCHEMA) {
        await writeFile(
          join(projectPath, "illegal-confirmation.txt"),
          "changed\n",
        );
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "read_only_agent_mutated_repository");
  assert.equal(result.pipelineState.cleanConfirmationFingerprint, null);
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
});

test("reconciles a content-changing invalid lazy check exactly once", async (t) => {
  let checkTurns = 0;
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      checkAndFix(),
      checkAndFix(),
      candidateClean(),
      finalizationPassed(),
      cleanConfirmation(),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (role === "worker" && request.schema === CHECK_AND_FIX_SCHEMA) {
        checkTurns += 1;
        if (checkTurns === 1) {
          await writeFile(
            join(projectPath, "misreported-lazy-fix.txt"),
            "changed\n",
          );
        }
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 1);
  assert.equal(result.pipelineState.lazyCorrections.length, 1);
  assert.equal(result.pipelineState.lazyCorrections[0].fixRoundCharged, true);
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    1,
  );
});

test("corrects a provider-classified lazy check in a fresh redacted session", async (t) => {
  const sensitiveMarker = "DO_NOT_PERSIST_LAZY_PROVIDER_OUTPUT";
  let rejected = false;
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      finalizationPassed(),
      checkAndFix(),
      cleanConfirmation(),
    ],
    onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.schema === CHECK_AND_FIX_SCHEMA &&
        !rejected
      ) {
        rejected = true;
        const error = new Error(sensitiveMarker);
        error.failureClass = "structured-output";
        error.stderr = sensitiveMarker;
        throw error;
      }
    },
  });

  const result = await fixture.run();
  const checkCalls = fixture.calls.worker.filter(
    ({ schema }) => schema === CHECK_AND_FIX_SCHEMA,
  );

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(checkCalls.length, 2);
  assert.equal(checkCalls[1].session, undefined);
  assert.match(checkCalls[1].prompt, /provider-structured-output/u);
  assert.doesNotMatch(JSON.stringify(result), new RegExp(sensitiveMarker, "u"));
});

test("corrects a lazy candidate confirmation without accepting evidence early", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      checkAndFix(),
      { ...candidateClean(), unexpected: "field" },
      candidateClean(),
      finalizationPassed(),
      cleanConfirmation(),
    ],
  });

  const result = await fixture.run();
  const cleanCalls = fixture.calls.worker.filter(
    ({ schema }) => schema === CANDIDATE_CLEAN_CONFIRM_SCHEMA,
  );

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(cleanCalls.length, 2);
  assert.equal(cleanCalls[1].session, undefined);
  assert.match(cleanCalls[1].prompt, /Pending correction diagnostic batch/u);
  assert.deepEqual(
    result.pipelineState.lazyCorrections.map(({ phase }) => phase),
    ["CLEAN_CONFIRM"],
  );
  assert.equal(
    result.pipelineState.cleanConfirmationFingerprint,
    result.pipelineState.finalizedFingerprint,
  );
});

test("binds a lazy clean-confirmation correction to edited validation infrastructure", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    prepareProject: prepareManifest,
    worker: [
      clarificationReady(),
      manifestBootstrap("Worker"),
      polishingCompleted(),
      checkAndFix(),
      { ...candidateClean(), unexpected: "field" },
      candidateClean(),
      manifestFinalization(),
      cleanConfirmation("ACCEPTED"),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (role === "worker" && request.schema === POLISH_SCHEMA) {
        await writeFile(
          join(projectPath, INFRASTRUCTURE_MANIFEST),
          '{"version":2}\n',
        );
      }
    },
  });

  const result = await fixture.run();
  const { finalizationResult, lazyCorrections } = result.pipelineState;

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pause, null);
  assert.equal(finalizationResult.validationChanged, true);
  assert.deepEqual(
    lazyCorrections.map(({ phase, validationInfrastructureFingerprint }) => ({
      phase,
      validationInfrastructureFingerprint,
    })),
    [
      {
        phase: "CLEAN_CONFIRM",
        validationInfrastructureFingerprint:
          finalizationResult.validationInfrastructureFingerprint,
      },
    ],
  );
});

test("rejects validation-infrastructure drift around a lazy clean-confirmation correction", async (t) => {
  for (const [name, driftCall] of [
    ["between rejection and correction", 1],
    ["during the correction turn", 2],
  ]) {
    await t.test(name, async (t) => {
      let cleanCalls = 0;
      const fixture = await createFixture(t, {
        mode: "lazy",
        worker: [
          clarificationReady(),
          bootstrapReady("Worker"),
          polishingCompleted(),
          checkAndFix(),
          { ...candidateClean(), unexpected: "field" },
          candidateClean(),
        ],
        async onRoleRun(role, request) {
          if (
            role !== "worker" ||
            request.schema !== CANDIDATE_CLEAN_CONFIRM_SCHEMA
          ) {
            return;
          }
          cleanCalls += 1;
          if (cleanCalls === driftCall) {
            const fingerprint =
              fixture.runtime.git.validationInfrastructureFingerprint;
            fixture.runtime.git.validationInfrastructureFingerprint = async (
              options,
            ) => {
              const value = await fingerprint(options);
              return `${value.slice(0, -1)}${value.endsWith("0") ? "1" : "0"}`;
            };
          }
        },
      });

      const result = await fixture.run();

      assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
      assert.equal(result.pause.reason, "unsafe_git_state");
      assert.equal(result.pause.code, "ERR_LAZY_CORRECTION_SCOPE_CHANGED");
      assert.equal(cleanCalls, driftCall);
      assert.equal(result.pipelineState.pendingLazyCorrection, null);
      assert.equal(result.pipelineState.finalizationResult, null);
      assert.equal(
        fixture.calls.worker.filter(
          ({ schema }) => schema === FINALIZATION_SCHEMA,
        ).length,
        0,
      );
    });
  }
});

test("pauses a repeated invalid lazy checkpoint and resumes its null retry", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      { ...checkAndFix(), status: "INVALID" },
      { ...checkAndFix(), status: "INVALID" },
      checkAndFix(),
      candidateClean(),
      finalizationPassed(),
      cleanConfirmation(),
    ],
  });

  const paused = await fixture.run();
  const projected = polishingPipeline.projections.pause(paused);

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "lazy_output_invalid");
  assert.equal(paused.pause.resumeState, "CHECK_AND_FIX");
  assert.equal(paused.counters.fixRounds, 0);
  assert.equal(paused.pipelineState.lazyCorrections.length, 1);
  assert.notEqual(paused.pipelineState.pendingLazyCorrection, null);
  assert.deepEqual(projected.nextActions, [{ type: "resume", action: null }]);
  assert.deepEqual(projected.evidence, [
    "Worker field status violated supported-status.",
  ]);

  await fixture.recover();
  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.lazyCorrections.length, 1);
  assert.equal(completed.pipelineState.pendingLazyCorrection, null);
  assert.equal(completed.counters.fixRounds, 1);
});

test("keeps a precise lazy diagnostic and accepted summaries through a cold null retry", async (t) => {
  const sentinel = "sentinel-value";
  const changed = { ...checkAndFix("CHANGED"), summary: "changed-marker" };
  const unchanged = { ...checkAndFix(), summary: "unchanged-marker" };
  const invalid = {
    ...candidateClean(),
    findings: candidateFindings("R1").findings.map((finding) => ({
      ...finding,
      problem: sentinel,
    })),
  };
  const fixture = await createRealStoreFixture(t, {
    mode: "lazy",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      changed,
      unchanged,
      invalid,
      invalid,
      candidateClean(),
      finalizationPassed(),
      cleanConfirmation(),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (role === "worker" && request.schema === CHECK_AND_FIX_SCHEMA) {
        await writeFile(join(projectPath, "summary-fix.txt"), "fixed\n");
      }
    },
  });
  const diagnostic = {
    role: "worker",
    phase: "clean-confirm",
    contract: "lazy-clean-confirm",
    field: "findings",
    constraint: "empty-when-clean",
  };
  const batch = JSON.stringify([diagnostic], null, 2);
  const cleanCalls = () =>
    fixture.calls.worker.filter(
      ({ schema }) => schema === CANDIDATE_CLEAN_CONFIRM_SCHEMA,
    );
  const persisted = async () => {
    const names = await readdir(fixture.directoryPath, { recursive: true });
    const files = await Promise.all(
      names.map((name) =>
        readFile(join(fixture.directoryPath, name), "utf8").catch(() => ""),
      ),
    );
    return files.join("\n");
  };

  const paused = await fixture.run();
  const pending = paused.pipelineState.pendingLazyCorrection;
  const projected = polishingPipeline.projections.pause(paused);
  const [, secondCheck] = fixture.calls.worker.filter(
    ({ schema }) => schema === CHECK_AND_FIX_SCHEMA,
  );

  assert.equal(paused.pause.reason, "lazy_output_invalid");
  assert.equal(paused.pause.resumeState, "CLEAN_CONFIRM");
  assert.ok(secondCheck.recoveryPrompt.includes(changed.summary));
  assert.equal(
    secondCheck.recoveryPrompt.includes(
      `Worker polishing summary:\n${polishingCompleted().summary}`,
    ),
    false,
  );
  assert.deepEqual(
    paused.pipelineState.workReports.map(({ summary }) => summary),
    [polishingCompleted().summary, changed.summary, unchanged.summary],
  );
  assert.equal(paused.pipelineState.polishSummary, unchanged.summary);
  assert.ok(cleanCalls()[1].prompt.includes(batch));
  assert.deepEqual(pending.diagnostics, [diagnostic]);
  assert.deepEqual(paused.pipelineState.lazyCorrections, [pending]);
  assert.equal(pending.fixRoundCharged, false);
  assert.deepEqual(projected.nextActions, [{ type: "resume", action: null }]);
  assert.deepEqual(projected.evidence, [
    "Worker field findings violated empty-when-clean.",
  ]);
  assert.equal(JSON.stringify(projected).includes(sentinel), false);

  await fixture.recover();
  assert.deepEqual(
    fixture.currentRun.pipelineState.pendingLazyCorrection,
    pending,
  );
  assert.equal(
    fixture.currentRun.pipelineState.polishSummary,
    unchanged.summary,
  );
  const completed = await fixture.run();
  const retry = cleanCalls()[2];

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.lazyCorrections.length, 1);
  assert.equal(completed.pipelineState.pendingLazyCorrection, null);
  assert.equal(completed.counters.fixRounds, paused.counters.fixRounds);
  assert.equal(cleanCalls().length, 3);
  assert.equal(retry.access, "read-only");
  assert.equal(retry.session, undefined);
  assert.ok(retry.prompt.includes(batch));
  assert.ok(retry.recoveryPrompt.includes(unchanged.summary));
  assert.ok(
    retry.prompt.includes(
      `Inspected candidate fingerprint: ${pending.contentFingerprint}`,
    ),
  );
  assert.equal((await persisted()).includes(sentinel), false);
});

test("bounds repeated lazy confirmation findings without arbitration", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    modeSettings: { maxSameFindingRounds: 1 },
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      checkAndFix(),
      candidateFindings("R1"),
      checkAndFix(),
      candidateFindings("R1"),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "no_progress");
  assert.equal(result.pause.resumeState, "CHECK_AND_FIX");
  assert.deepEqual(result.pause.findingIds, ["R1"]);
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
});

test("applies additional lazy fix rounds without arbitration", async (t) => {
  let checkRound = 0;
  const fixture = await createFixture(t, {
    mode: "lazy",
    modeSettings: { maxFixRounds: 1 },
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      finalizationPassed(),
      checkAndFix(),
      cleanConfirmationFindings("R1"),
      checkAndFix("CHANGED"),
      finalizationPassed(),
      checkAndFix(),
      cleanConfirmation(),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (role === "worker" && request.schema === CHECK_AND_FIX_SCHEMA) {
        checkRound += 1;
        if (checkRound === 2) {
          await writeFile(join(projectPath, "extra-lazy-fix.txt"), "fixed\n");
        }
      }
    },
  });

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "fix_limit_reached");
  assert.equal(paused.pause.resumeState, "CHECK_AND_FIX");

  const result = await fixture.run({ type: "extra-fix-rounds", amount: 2 });

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.additionalFixRounds, 2);
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
});

test("runs the dedicated finalization gate without skill guidance", async (t) => {
  const fixture = await createFixture(t, {
    settings: { ...SETTINGS, finalization: "none" },
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(""),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(
    result.pipelineState.finalizationGuidance.configuredPolicy,
    "none",
  );
  assert.equal(result.pipelineState.finalizationGuidance.selection, "fallback");
  assert.equal(result.pipelineState.finalizationGuidance.skillPath, null);
  assert.match(
    result.pipelineState.finalizationGuidance.decisionFingerprint,
    /^[a-f0-9]{64}$/u,
  );
  assert.equal(result.pipelineState.finalizationResult.skillPath, null);
  assert.equal(
    result.pipelineState.finalizedFingerprint,
    result.pipelineState.reviewedFingerprint,
  );
  assert.match(
    fixture.calls.worker.find(({ prompt }) =>
      prompt.includes("Run the complete project finalization procedure"),
    ).prompt,
    /No finalization skill guidance is available/u,
  );
  const finalization = result.pipelineState.finalizationResult;
  assert.equal(
    finalization.validationInfrastructureFingerprint,
    await fixture.runtime.git.validationInfrastructureFingerprint({
      paths: finalization.validationInfrastructure,
      projectPath: fixture.projectPath,
    }),
  );
  for (const request of fixture.calls.worker.filter(
    ({ schema }) => schema === FINALIZATION_SCHEMA,
  ))
    assertEvidenceDelivery(request);
});

test("corrects an invalid finalization inventory into an environment pause", async (t) => {
  const fixture = await createFixture(t, {
    reviewer: [bootstrapReady("Reviewer")],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      invalidProductionFinalization(),
      finalizationBlocked(
        "The required process-isolation facility is unavailable.",
        "The validation process could not start in the sandbox.",
      ),
    ],
  });

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "environment_blocked");
  assert.equal(paused.pause.resumeState, "FINALIZE");
  const correction = paused.pipelineState.finalizationCorrection;
  assert.deepEqual(correction, {
    attempt: 1,
    guidance: "resolved",
    contentFingerprint:
      paused.pipelineState.repositoryBaseline.contentFingerprint,
    gitModeFingerprint:
      paused.pipelineState.repositoryBaseline.contentFingerprint,
    role: "worker",
    phase: "finalization",
    contract: "finalization",
    field: "requiredChecks[2].command",
    constraint: "staging-independent-validation-command",
  });
  assert.equal(paused.pipelineState.pendingFinalizationCorrection, null);
  const finalizationCalls = fixture.calls.worker.filter(
    ({ schema }) => schema === FINALIZATION_SCHEMA,
  );
  assert.equal(finalizationCalls.length, 2);
  assert.equal(finalizationCalls[0].access, "workspace-write");
  assert.equal(finalizationCalls[1].access, "read-only");
  assert.equal(finalizationCalls[0].schema, finalizationCalls[1].schema);
  assert.match(finalizationCalls[1].prompt, /one read-only correction/u);
  assert.equal(finalizationCalls[1].session, undefined);
  assert.match(
    finalizationCalls[1].recoveryPrompt,
    /Resolved bootstrap context/u,
  );
  assert.doesNotMatch(finalizationCalls[1].prompt, /git status/u);
  const correctionActivity = fixture.transitions.find(
    ({ options }) => options.activity?.kind === "finalization-correction",
  )?.options.activity;
  assert.deepEqual(correctionActivity, {
    actor: "worker",
    phase: "finalization",
    kind: "finalization-correction",
    message:
      "worker must correct finalization field requiredChecks[2].command (staging-independent-validation-command).",
  });
  for (const persisted of [paused, fixture.transitions, correctionActivity]) {
    assert.doesNotMatch(JSON.stringify(persisted), /DO_NOT_PERSIST/u);
  }
  assert.throws(
    () =>
      normalizePipelineState({
        ...paused.pipelineState,
        finalizationCorrection: {
          ...correction,
          rawOutput: "DO_NOT_PERSIST",
        },
      }),
    /finalization correction is invalid/u,
  );
});

test("routes corrected finalization PASS and FAIL through the existing gates", async (t) => {
  await t.test("PASS", async (t) => {
    const fixture = await createFixture(t, {
      worker: [
        clarificationReady(),
        bootstrapReady("Worker"),
        reconciliationResolved(),
        polishingCompleted(),
        invalidProductionFinalization(),
        finalizationPassed(),
      ],
    });

    const completed = await fixture.run();

    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.equal(completed.pipelineState.finalizationResult.status, "PASS");
    const requests = fixture.calls.worker.filter(
      ({ schema }) => schema === FINALIZATION_SCHEMA,
    );
    assert.equal(requests.length, 2);
    assert.equal(requests[1].access, "read-only");
    for (const request of requests) assertEvidenceDelivery(request);
    assert.equal(completed.pipelineState.finalizationCorrection, null);
  });

  await t.test("FAIL", async (t) => {
    const fixture = await createFixture(t, {
      worker: [
        clarificationReady(),
        bootstrapReady("Worker"),
        reconciliationResolved(),
        polishingCompleted(),
        invalidProductionFinalization(),
        finalizationFailed(),
        resolution("FIX"),
        finalizationPassed(),
      ],
    });

    const completed = await fixture.run();

    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.ok(
      fixture.transitions.some(
        ({ patch }) =>
          patch.pipelineState.workflowState === "RESOLVE_FINDINGS" &&
          patch.pipelineState.finalizationResult?.status === "FAIL",
      ),
    );
    assert.equal(completed.pipelineState.finalizationResult.status, "PASS");
  });
});

test("uses frozen guidance for bounded finalization correction", async (t) => {
  await t.test("corrects availability without selected guidance", async (t) => {
    const fixture = await createFixture(t, {
      settings: { ...SETTINGS, finalization: "none" },
      worker: [
        clarificationReady(),
        bootstrapReady("Worker"),
        reconciliationResolved(),
        polishingCompleted(),
        { ...finalizationUnavailable("SKILL_MISSING"), skillPath: "" },
        finalizationPassed(""),
      ],
    });

    const completed = await fixture.run();
    const correction = fixture.transitions.find(
      ({ options }) => options.activity?.kind === "finalization-correction",
    ).patch.pipelineState.finalizationCorrection;

    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.equal(correction.guidance, "resolved");
    assert.equal(correction.field, "status");
    assert.equal(correction.constraint, "selected-finalization-guidance");
  });

  await t.test("does not switch away from selected guidance", async (t) => {
    const fixture = await createFixture(t, {
      worker: [
        clarificationReady(),
        bootstrapReady("Worker"),
        reconciliationResolved(),
        polishingCompleted(),
        finalizationUnavailable("SKILL_INVALID"),
      ],
    });

    const paused = await fixture.run();

    assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
    assert.equal(paused.pause.reason, "finalization_skill_invalid");
    assert.equal(paused.pause.resumeState, undefined);
    assert.equal(
      fixture.calls.worker.filter(
        ({ schema }) => schema === FINALIZATION_SCHEMA,
      ).length,
      1,
    );
  });
});

test("fails closed after a repeated invalid finalization result", async (t) => {
  const fixture = await createFixture(t, {
    reviewer: [bootstrapReady("Reviewer")],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      invalidProductionFinalization(),
      invalidProductionFinalization(),
    ],
  });

  await assert.rejects(
    fixture.run(),
    (error) => error.code === "ERR_INVALID_POLISHING_OUTPUT",
  );

  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.deepEqual(fixture.currentRun.pause.diagnostic, {
    role: "worker",
    phase: "finalization",
    contract: "finalization",
    field: "requiredChecks[2].command",
    constraint: "staging-independent-validation-command",
  });
  assert.deepEqual(
    fixture.currentRun.pipelineState.pendingFinalizationCorrection,
    fixture.currentRun.pipelineState.finalizationCorrection,
  );
  assert.doesNotMatch(JSON.stringify(fixture.currentRun), /DO_NOT_PERSIST/u);
  assert.doesNotMatch(JSON.stringify(fixture.transitions), /DO_NOT_PERSIST/u);
});

test("corrects a finalization structured-output failure without provider text", async (t) => {
  const sensitiveMarker = "DO_NOT_PERSIST_FINALIZATION_PROVIDER_OUTPUT";
  let rejected = false;
  const fixture = await createFixture(t, {
    onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes(
          "Run the complete project finalization procedure",
        ) &&
        !request.prompt.includes("one read-only correction") &&
        !rejected
      ) {
        rejected = true;
        const error = new Error(sensitiveMarker);
        error.failureClass = "structured-output";
        error.nativeResponse = { message: sensitiveMarker };
        error.stderr = sensitiveMarker;
        throw error;
      }
    },
  });

  const completed = await fixture.run();
  const correction = fixture.transitions.find(
    ({ options }) => options.activity?.kind === "finalization-correction",
  ).patch.pipelineState.finalizationCorrection;

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(correction.field, "result");
  assert.equal(correction.constraint, "semantic-contract");
  assert.doesNotMatch(
    JSON.stringify(completed),
    new RegExp(sensitiveMarker, "u"),
  );
  assert.doesNotMatch(
    JSON.stringify(fixture.transitions),
    new RegExp(sensitiveMarker, "u"),
  );
});

test("scopes finalization correction attempts to the current content fingerprint", async (t) => {
  let changed = false;
  const fixture = await createFixture(t, {
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (
        role === "worker" &&
        request.prompt.includes("Resolve every current blocker") &&
        !changed
      ) {
        changed = true;
        await writeFile(join(projectPath, "tracked.txt"), "corrected\n");
      }
    },
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      invalidProductionFinalization(),
      finalizationFailed(),
      resolution("FIX"),
      invalidProductionFinalization(),
      finalizationPassed(),
    ],
  });

  const completed = await fixture.run();
  const corrections = fixture.transitions
    .filter(
      ({ options }) => options.activity?.kind === "finalization-correction",
    )
    .map(
      ({ patch }) =>
        patch.pipelineState.finalizationCorrection.contentFingerprint,
    );

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(corrections.length, 2);
  assert.notEqual(corrections[0], corrections[1]);
});

test("scopes correction after an invalid finalization turn changes content", async (t) => {
  let changed = false;
  const fixture = await createFixture(t, {
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (
        role === "worker" &&
        request.prompt.includes(
          "Run the complete project finalization procedure",
        ) &&
        !request.prompt.includes("one read-only correction") &&
        !changed
      ) {
        changed = true;
        await writeFile(join(projectPath, "tracked.txt"), "finalized\n");
      }
    },
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      invalidProductionFinalization(),
      finalizationPassed(),
    ],
  });

  const completed = await fixture.run();
  const correctionState = fixture.transitions.find(
    ({ options }) => options.activity?.kind === "finalization-correction",
  ).patch.pipelineState;

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(
    correctionState.finalizationCorrection.contentFingerprint,
    correctionState.repositoryBaseline.contentFingerprint,
  );
});

for (const backend of ["codex", "claude"]) {
  test(`keeps the ${backend} finalization correction turn index-read-only`, async (t) => {
    let corrected = false;
    const fixture = await createFixture(t, {
      // One real-Git run proves the shared boundary; provider routing uses
      // the same policy with the in-memory Git fixture.
      repository: backend === "codex" ? "git" : "memory",
      roleBackends: {
        worker: backend,
        reviewer: backend === "codex" ? "claude" : "codex",
        arbiter: backend,
      },
      async onRoleRun(role, request, _turn, { projectPath }) {
        if (
          role === "worker" &&
          request.prompt.includes("one read-only correction")
        ) {
          corrected = true;
          assert.equal(request.access, "read-only");
          const current = await fixture.runtime.git.snapshot({ projectPath });
          assert.equal(current.indexFingerprint, baseline.indexFingerprint);
          if (backend === "codex") {
            assert.equal(
              (await runGit(projectPath, "diff", "--cached", "--name-only"))
                .stdout,
              "",
            );
          }
        }
      },
      worker: [
        clarificationReady(),
        bootstrapReady("Worker"),
        reconciliationResolved(),
        polishingCompleted(),
        invalidProductionFinalization(),
        finalizationPassed(),
      ],
    });
    const baseline = await fixture.runtime.git.snapshot({
      projectPath: fixture.projectPath,
    });

    const completed = await fixture.run();

    assert.equal(corrected, true);
    assert.equal(completed.pipelineState.workflowState, "DONE");
  });
}

test("falls back when automatic finalization discovery finds no skill", async (t) => {
  const withoutSkill = (result) => ({
    ...result,
    validationInfrastructure: [],
  });
  const fixture = await createFixture(t, {
    finalizationSkill: false,
    reviewer: [withoutSkill(bootstrapReady("Reviewer")), reviewApproved()],
    worker: [
      clarificationReady(),
      withoutSkill(bootstrapReady("Worker")),
      reconciliationResolved(),
      polishingCompleted(),
      withoutSkill(finalizationPassed("")),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.settings.finalization, "auto");
  assert.equal(result.pipelineState.finalizationGuidance.selection, "fallback");
  assert.equal(result.pipelineState.finalizationGuidance.skillPath, null);
  assert.equal(result.pipelineState.finalizationResult.skillPath, null);
  assert.match(
    fixture.calls.worker.find(({ prompt }) =>
      prompt.includes("Run the complete project finalization procedure"),
    ).prompt,
    /repository instructions and project-defined checks/u,
  );
});

test("uses an explicitly configured finalization skill", async (t) => {
  const skillPath = ".agents/skills/finalization/SKILL.md";
  const fixture = await createFixture(t, {
    settings: { ...SETTINGS, finalization: skillPath },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.settings.finalization, skillPath);
  assert.equal(result.pipelineState.finalizationGuidance.selection, "file");
  assert.equal(result.pipelineState.finalizationGuidance.skillPath, skillPath);
  assert.match(
    result.pipelineState.finalizationGuidance.selectedFileFingerprint,
    /^[a-f0-9]{64}$/u,
  );
  assert.match(
    result.pipelineState.finalizationGuidance.decisionFingerprint,
    /^[a-f0-9]{64}$/u,
  );
  assert.match(
    fixture.calls.worker.find(({ prompt }) =>
      prompt.includes("Run the complete project finalization procedure"),
    ).prompt,
    /frozen finalization skill/u,
  );
  assert.doesNotMatch(JSON.stringify(fixture.calls), /Test validation\./u);
  assert.doesNotMatch(
    JSON.stringify(fixture.transitions),
    /Test validation\./u,
  );
  assert.equal(fixture.calls.worker.length, 5);
  assert.equal(fixture.calls.reviewer.length, 3);
});

test("pauses before invoking a missing explicit finalization skill", async (t) => {
  const skillPath = "checks/finalization/SKILL.md";
  const trustedValidation = trustedValidationSnapshot();
  const fixture = await createFixture(t, {
    settings: {
      ...SETTINGS,
      finalization: skillPath,
      trustedChecks: ["service-check"],
    },
    trustedValidation,
    onTrustedValidation() {
      assert.fail("Guidance preflight must not execute validation commands.");
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "finalization_skill_missing");
  assert.equal(result.pause.resumeState, undefined);
  assert.equal(result.pause.skillPath, skillPath);
  assert.equal(fixture.probes.worker, 0);
  assert.equal(fixture.probes.reviewer, 0);
  assert.equal(fixture.calls.worker.length, 0);
  assert.deepEqual(polishingPipeline.projections.pause(result).nextActions, [
    {
      type: "start-new-run",
      requirement: "resolved-finalization-guidance",
    },
  ]);
});

test("blocks an explicit finalization skill that escapes through a symlink", async (t) => {
  const skillPath = "linked/SKILL.md";
  const fixture = await createFixture(t, {
    settings: { ...SETTINGS, finalization: skillPath },
  });
  await symlink(fixture.taskPath, join(fixture.projectPath, "linked"), "dir");

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "finalization_skill_invalid");
  assert.equal(result.pause.resumeState, undefined);
  assert.equal(result.pause.skillPath, skillPath);
  assert.equal(fixture.probes.worker, 0);
  assert.equal(fixture.probes.reviewer, 0);
  assert.equal(fixture.calls.worker.length, 0);
});

test("selects the first safely inspectable conventional guidance path", async (t) => {
  const skillPath = ".claude/skills/finalization/SKILL.md";
  const fixture = await createFixture(t, {
    finalizationSkill: false,
    async prepareProject(projectPath) {
      await mkdir(join(projectPath, ".claude", "skills", "finalization"), {
        recursive: true,
      });
      await writeFile(
        join(projectPath, skillPath),
        "---\nname: finalization\ndescription: Test validation.\n---\n\nRun tests.\n",
      );
    },
    reviewer: [
      {
        ...bootstrapReady("Reviewer"),
        validationInfrastructure: [skillPath],
      },
      reviewApproved(),
    ],
    worker: [
      clarificationReady(),
      {
        ...bootstrapReady("Worker"),
        validationInfrastructure: [skillPath],
      },
      reconciliationResolved(),
      polishingCompleted(),
      {
        ...finalizationPassed(skillPath),
        validationInfrastructure: [skillPath],
      },
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.finalizationGuidance.skillPath, skillPath);
});

test("corrects finalization that omits frozen guidance before confirmation", async (t) => {
  const fixture = await createFixture(t, {
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      { ...finalizationPassed(), validationInfrastructure: [] },
      finalizationPassed(),
    ],
  });

  const result = await fixture.run();
  const correction = fixture.transitions.find(
    ({ options }) => options.activity?.kind === "finalization-correction",
  ).patch.pipelineState.finalizationCorrection;

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(correction.field, "validationInfrastructure");
  assert.equal(correction.constraint, "includes-frozen-finalization-guidance");
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    2,
  );
});

test("requires a new run after an explicit skill is corrected", async (t) => {
  for (const kind of ["missing", "symlink-invalid"]) {
    await t.test(kind, async (t) => {
      const skillPath = `LOCAL_ARTIFACTS/skills/${kind}/SKILL.md`;
      const fixture = await createFixture(t, {
        settings: { ...SETTINGS, finalization: skillPath },
        worker: [
          clarificationReady(),
          bootstrapReady("Worker"),
          reconciliationResolved(),
          polishingCompleted(),
          finalizationPassed(skillPath),
        ],
      });
      const skillDirectory = join(
        fixture.projectPath,
        "LOCAL_ARTIFACTS",
        "skills",
        kind,
      );
      if (kind === "symlink-invalid") {
        await mkdir(join(fixture.projectPath, "LOCAL_ARTIFACTS", "skills"), {
          recursive: true,
        });
        await symlink(fixture.taskPath, skillDirectory, "dir");
      }

      const paused = await fixture.run();

      assert.equal(
        paused.pause.reason,
        kind === "missing"
          ? "finalization_skill_missing"
          : "finalization_skill_invalid",
      );
      assert.throws(() => polishingPipeline.validateResumeAction(paused, null));
      await rm(skillDirectory, { recursive: true, force: true });
      await mkdir(skillDirectory, { recursive: true });
      await writeFile(
        join(skillDirectory, "SKILL.md"),
        "---\nname: finalization\ndescription: Test validation.\n---\n\nRun tests.\n",
      );

      const unchanged = await fixture.run();
      assert.equal(unchanged.pause.reason, paused.pause.reason);
      assert.equal(unchanged.pipelineState.workflowState, "WAITING_FOR_USER");
    });
  }
});

test("rejects a skill availability status without selected guidance", async (t) => {
  const fixture = await createFixture(t, {
    settings: { ...SETTINGS, finalization: "none" },
    reviewer: [bootstrapReady("Reviewer")],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      { ...finalizationUnavailable("SKILL_MISSING"), skillPath: "" },
      { ...finalizationUnavailable("SKILL_MISSING"), skillPath: "" },
    ],
  });

  await assert.rejects(
    fixture.run(),
    (error) =>
      error.code === "ERR_INVALID_POLISHING_OUTPUT" &&
      error.diagnostic?.field === "status" &&
      error.diagnostic?.constraint === "selected-finalization-guidance",
  );
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
});

for (const [name, mutate] of [
  [
    "content",
    async ({ projectPath }) =>
      writeFile(join(projectPath, "mutated.txt"), "mutated\n"),
  ],
  ["refs", async ({ projectPath }) => runGit(projectPath, "tag", "unexpected")],
  [
    "remotes",
    async ({ projectPath }) =>
      runGit(
        projectPath,
        "remote",
        "add",
        "origin",
        "https://example.invalid/repository.git",
      ),
  ],
  [
    "identity",
    async ({ projectPath }) =>
      runGit(projectPath, "config", "user.name", "Changed Identity"),
  ],
]) {
  test(`detects read-only ${name} mutation`, async (t) => {
    let mutated = false;
    const fixture = await createRealGitFixture(t, {
      async onRoleRun(role, _request, _turn, paths) {
        if (role === "worker" && !mutated) {
          mutated = true;
          await mutate(paths);
        }
      },
    });

    const result = await fixture.run();

    assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
    assert.equal(result.pause.reason, "read_only_agent_mutated_repository");
  });
}

test("resumes and completes runner-trusted polishing validation", async (t) => {
  const trustedValidation = trustedValidationSnapshot();
  const requiredChecks = [
    ...REQUIRED_CHECKS,
    { id: "C2", command: trustedValidation.commands[0].command },
  ];
  const bootstrap = (result) => ({ ...result, requiredChecks });
  const finalization = {
    ...finalizationPassed(),
    requiredChecks,
    checks: [
      ...checkResults("PASS"),
      {
        checkId: "C2",
        command: trustedValidation.commands[0].command,
        status: "NOT_RUN",
        evidence: ["Reserved for the runner-trusted executor."],
      },
    ],
  };
  const trustedCalls = [];
  const fixture = await createFixture(t, {
    settings: { ...SETTINGS, trustedChecks: ["service-check"] },
    trustedValidation,
    reviewer: [bootstrap(bootstrapReady("Reviewer")), reviewApproved()],
    worker: [
      clarificationReady(),
      bootstrap(bootstrapReady("Worker")),
      reconciliationResolved(),
      polishingCompleted(),
      finalization,
      finalization,
    ],
    onTrustedValidation(options) {
      trustedCalls.push(options);
      return {
        status: trustedCalls.length === 1 ? "BLOCKED" : "PASS",
        commandIdentity: options.commandIdentity,
        exitCode: trustedCalls.length === 1 ? null : 0,
        signal: null,
        timedOut: trustedCalls.length === 1,
        evidence: [
          trustedCalls.length === 1
            ? "The isolated temporary service is unavailable."
            : "The isolated temporary service check passed.",
        ],
        ...options.bindings,
      };
    },
  });

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "environment_blocked");
  assert.equal(paused.pause.code, "ERR_TRUSTED_VALIDATION_BLOCKED");
  assert.equal(paused.pause.resumeState, "FINALIZE");
  assert.equal(paused.pipelineState.finalizationResult, null);

  const recovered = await fixture.recover();
  assert.deepEqual(
    recovered.pipelineState.trustedValidation,
    trustedValidation,
  );
  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(trustedCalls.length, 2);
  assert.deepEqual(
    result.pipelineState.finalizationResult.checks.map(
      ({ checkId, executor, commandIdentity }) => ({
        checkId,
        executor,
        commandIdentity,
      }),
    ),
    [
      { checkId: "C1", executor: "agent", commandIdentity: null },
      {
        checkId: "C2",
        executor: "runner",
        commandIdentity: trustedValidation.commands[0].identity,
      },
    ],
  );
  assert.equal(
    result.pipelineState.finalizationResult.trustedCommandFingerprint,
    trustedValidation.commandFingerprint,
  );
  assert.match(fixture.calls.worker[1].prompt, /service-check/u);
  assert.match(
    fixture.calls.worker.find(({ prompt }) =>
      prompt.includes("Run the complete project finalization procedure"),
    ).prompt,
    /return NOT_RUN/u,
  );
});

// Scripted role outcomes prove serial execution, persisted attribution and
// terminal evidence delivery, not real-model compliance.
test("delivers Runner-attributed serial trusted order to terminal review without a rerun", async (t) => {
  const trustedValidation = trustedValidationSnapshot(
    ["first", "second"].map((name) => ({
      alias: `${name}-check`,
      command: `npm run check:${name}`,
      executable: "npm",
      arguments: ["run", `check:${name}`],
    })),
  );
  const aliases = trustedValidation.commands.map(({ alias }) => alias);
  const requiredChecks = trustedValidation.commands.map(
    ({ command }, index) => ({ id: `C${index + 1}`, command }),
  );
  const finalization = {
    ...finalizationPassed(),
    requiredChecks,
    checks: requiredChecks.map(({ id, command }) => ({
      checkId: id,
      command,
      status: "NOT_RUN",
      evidence: ["Reserved for the runner-trusted executor."],
    })),
  };
  const bootstrap = (role) => ({ ...bootstrapReady(role), requiredChecks });
  const events = [];
  const reviews = [];
  let service;
  let executions = 0;
  const fixture = await createFixture(t, {
    settings: { ...SETTINGS, trustedChecks: aliases },
    trustedValidation,
    reviewer: [bootstrap("Reviewer"), candidateApproved(), reviewApproved()],
    worker: [
      clarificationReady(),
      bootstrap("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalization,
    ],
    async prepareProject(projectPath) {
      await writeFile(
        join(projectPath, ".agents/skills/finalization/SKILL.md"),
        "# Finalization\n\nRun the first check (C1) before the second check (C2).\n",
      );
    },
    onRoleRun(_role, request) {
      if (request.schema === FINALIZATION_SCHEMA) events.push("worker-turn");
      if (request.schema === REVIEW_SCHEMA) reviews.push(request);
    },
    async onTrustedValidation(request) {
      executions++;
      return service.execute(request);
    },
  });
  let active = 0;
  service = createTrustedValidationService({
    git: fixture.runtime.git,
    sandboxCommand: (command, { environment }) => ({ command, environment }),
    async runCommand(command) {
      assert.equal(active++, 0);
      events.push(`start ${command.alias}`);
      await new Promise(setImmediate);
      events.push(`end ${command.alias}`);
      active--;
      return {
        status: "PASS",
        exitCode: 0,
        signal: null,
        timedOut: false,
        reason: "exit",
      };
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.deepEqual(events, [
    "worker-turn",
    "start first-check",
    "end first-check",
    "start second-check",
    "end second-check",
  ]);
  const saved = result.pipelineState.finalizationResult;
  assert.deepEqual(
    saved.checks.map(({ executor, commandIdentity }) => ({
      executor,
      commandIdentity,
    })),
    trustedValidation.commands.map(({ identity }) => ({
      executor: "runner",
      commandIdentity: identity,
    })),
  );
  assert.equal(executions, 2);
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    1,
  );
  assert.equal(reviews.length, 1);
  assert.equal(
    fixture.transitions.filter(
      ({ options }) => options.activity?.kind === "evidence-rejected",
    ).length,
    0,
  );
  for (const prompt of [reviews[0].prompt, reviews[0].recoveryPrompt]) {
    assert.match(
      prompt,
      /entries whose Runner-owned executor is "runner" therefore establish their relative physical order/u,
    );
    assert.match(
      prompt,
      /Never make an evidence-only rejection solely for missing timing telemetry or for relative order between Runner-attributed entries/u,
    );
    assert.match(
      prompt,
      /keeps the ordinary-finding route to VALIDATION_POLICY_BLOCKED, never an evidence-only rejection/u,
    );
  }
  assert.ok(reviews[0].prompt.includes(JSON.stringify(saved, null, 2)));
});

test("rejects non-allowlisted polishing finalization placeholders", () => {
  const trustedValidation = trustedValidationSnapshot();
  const requiredChecks = [
    ...REQUIRED_CHECKS,
    { id: "C2", command: trustedValidation.commands[0].command },
  ];
  const result = {
    ...finalizationPassed(),
    requiredChecks,
    checks: [
      { ...checkResults("PASS")[0], status: "NOT_RUN" },
      {
        checkId: "C2",
        command: trustedValidation.commands[0].command,
        status: "PASS",
        evidence: ["The agent substituted a host result."],
      },
    ],
  };

  assert.throws(
    () =>
      normalizeFinalizationResult(result, {
        trustedCommands: [trustedValidation.commands[0].command],
      }),
    /substituted/u,
  );
});

test("replaces failed projected evidence after a content repair", async (t) => {
  const trustedValidation = trustedValidationSnapshot(
    "service-check",
    "npm run test:service",
    { sourceProjection: true },
  );
  const trustedCommand = trustedValidation.commands[0];
  const requiredChecks = [
    ...REQUIRED_CHECKS,
    { id: "C2", command: trustedCommand.command },
  ];
  const capabilityRequirements = [
    {
      command: trustedCommand.command,
      commandIdentity: trustedCommand.identity,
      capabilities: {
        scratch: false,
        cache: false,
        sourceProjection: true,
        artifacts: [],
      },
      unsupported: [],
      basis: "assigned-executor",
    },
  ];
  const finalization = {
    ...finalizationPassed(),
    requiredChecks,
    checks: [
      ...checkResults("PASS"),
      {
        checkId: "C2",
        command: trustedCommand.command,
        status: "NOT_RUN",
        evidence: ["Reserved for the runner-trusted executor."],
      },
    ],
  };
  const executions = [];
  const fixture = await createFixture(t, {
    settings: { ...SETTINGS, trustedChecks: ["service-check"] },
    trustedValidation,
    reviewer: [
      {
        ...bootstrapReady("Reviewer"),
        requiredChecks,
        capabilityRequirements,
      },
      reviewApproved(),
    ],
    worker: [
      clarificationReady(),
      {
        ...bootstrapReady("Worker"),
        requiredChecks,
        capabilityRequirements,
      },
      reconciliationResolved(),
      polishingCompleted(),
      finalization,
      resolution("FIX", "F1"),
      finalization,
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (
        role === "worker" &&
        /Resolve every current blocker/u.test(request.prompt)
      ) {
        await writeFile(
          join(projectPath, "tracked.txt"),
          "fixed service input\n",
        );
      }
    },
    onTrustedValidation(options) {
      executions.push(options);
      const failed = executions.length === 1;
      return {
        status: failed ? "FAIL" : "PASS",
        commandIdentity: options.commandIdentity,
        exitCode: failed ? 7 : 0,
        signal: null,
        timedOut: false,
        evidence: [
          failed
            ? "Runner-trusted command service-check exited with code 7."
            : "Runner-trusted command service-check exited with code 0.",
        ],
        ...options.bindings,
      };
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(executions.length, 2);
  assert.notEqual(
    executions[0].bindings.contentFingerprint,
    executions[1].bindings.contentFingerprint,
  );
  assert.equal(
    executions[1].bindings.contentFingerprint,
    result.pipelineState.finalizationResult.fingerprint,
  );
  assert.ok(
    executions.every(
      ({ sourceHead }) =>
        sourceHead === result.pipelineState.repositoryBaseline.head,
    ),
  );
  assert.equal(result.counters.fixRounds, 1);
  assert.ok(
    fixture.calls.worker.some(({ prompt }) =>
      prompt.includes("A runner-trusted validation command failed."),
    ),
  );
});

for (const [name, code, reason = "unsafe_git_state"] of [
  [
    "unverifiable storage cleanup",
    "ERR_TRUSTED_VALIDATION_RESOURCE_UNVERIFIABLE",
    "environment_blocked",
  ],
  ["binding drift", "ERR_TRUSTED_VALIDATION_BINDING_CHANGED"],
  ["repository mutation", "ERR_TRUSTED_VALIDATION_MUTATED_REPOSITORY"],
]) {
  test(`rejects trusted polishing validation ${name}`, async (t) => {
    const trustedValidation = trustedValidationSnapshot();
    const requiredChecks = [
      ...REQUIRED_CHECKS,
      { id: "C2", command: trustedValidation.commands[0].command },
    ];
    const finalization = {
      ...finalizationPassed(),
      requiredChecks,
      checks: [
        ...checkResults("PASS"),
        {
          checkId: "C2",
          command: trustedValidation.commands[0].command,
          status: "NOT_RUN",
          evidence: ["Reserved for the runner-trusted executor."],
        },
      ],
    };
    const fixture = await createFixture(t, {
      settings: { ...SETTINGS, trustedChecks: ["service-check"] },
      trustedValidation,
      reviewer: [{ ...bootstrapReady("Reviewer"), requiredChecks }],
      worker: [
        clarificationReady(),
        { ...bootstrapReady("Worker"), requiredChecks },
        reconciliationResolved(),
        polishingCompleted(),
        finalization,
      ],
      onTrustedValidation() {
        const error = new Error(`Trusted executor ${name}.`);
        error.code = code;
        throw error;
      },
    });

    const result = await fixture.run();

    assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
    assert.equal(result.pause.reason, reason);
    if (reason === "environment_blocked")
      assert.equal(result.pause.resumeState, "FINALIZE");
    assert.equal(result.pause.code, code);
  });
}

test("rejects validation-infrastructure drift after trusted polishing execution", async (t) => {
  const trustedValidation = trustedValidationSnapshot();
  const infrastructurePath = "LOCAL_ARTIFACTS/validation.json";
  const validationInfrastructure = [
    ".agents/skills/finalization/SKILL.md",
    infrastructurePath,
  ];
  const requiredChecks = [
    ...REQUIRED_CHECKS,
    { id: "C2", command: trustedValidation.commands[0].command },
  ];
  const fixture = await createFixture(t, {
    async prepareProject(projectPath) {
      await mkdir(join(projectPath, "LOCAL_ARTIFACTS"), { recursive: true });
      await writeFile(join(projectPath, infrastructurePath), '{"version":1}\n');
    },
    settings: { ...SETTINGS, trustedChecks: ["service-check"] },
    trustedValidation,
    reviewer: [
      {
        ...bootstrapReady("Reviewer"),
        requiredChecks,
        validationInfrastructure,
      },
    ],
    worker: [
      clarificationReady(),
      {
        ...bootstrapReady("Worker"),
        requiredChecks,
        validationInfrastructure,
      },
      reconciliationResolved(),
      polishingCompleted(),
      {
        ...finalizationPassed(),
        requiredChecks,
        validationInfrastructure,
        checks: [
          ...checkResults("PASS"),
          {
            checkId: "C2",
            command: trustedValidation.commands[0].command,
            status: "NOT_RUN",
            evidence: ["Reserved for the runner-trusted executor."],
          },
        ],
      },
    ],
    async onTrustedValidation(options) {
      await writeFile(
        join(fixture.projectPath, infrastructurePath),
        '{"version":2}\n',
      );
      return {
        status: "PASS",
        commandIdentity: options.commandIdentity,
        exitCode: 0,
        signal: null,
        timedOut: false,
        evidence: ["The runner-trusted check passed."],
        ...options.bindings,
      };
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "unsafe_git_state");
  assert.equal(
    result.pause.code,
    "ERR_TRUSTED_VALIDATION_INFRASTRUCTURE_CHANGED",
  );
  assert.equal(result.pipelineState.finalizationResult, null);
});

test("corrects candidate Reviewer output before terminal finalization", async (t) => {
  const fixture = await createFixture(t, {
    reviewer: [
      bootstrapReady("Reviewer"),
      { ...candidateApproved(), status: "FINDINGS" },
      candidateApproved(),
      reviewApproved(),
    ],
  });

  const result = await fixture.run();
  const candidateCalls = fixture.calls.reviewer.filter(
    ({ schema }) => schema === CANDIDATE_REVIEW_SCHEMA,
  );
  const diagnostics = [
    {
      role: "reviewer",
      phase: "review",
      contract: "candidate-review",
      field: "findings",
      constraint: "nonempty-when-findings",
    },
  ];
  const { reviewCorrection } = fixture.transitions.find(
    ({ patch }) => patch.pipelineState.reviewCorrection !== null,
  ).patch.pipelineState;

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(candidateCalls.length, 2);
  assert.equal(candidateCalls[1].session, undefined);
  assert.equal(candidateCalls[1].access, "read-only");
  assert.deepEqual(reviewCorrection.diagnostics, diagnostics);
  assert.ok(
    candidateCalls[1].prompt.includes(
      JSON.stringify(reviewCorrection, null, 2),
    ),
  );
  assert.equal(result.pipelineState.pendingReviewCorrection, null);
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    1,
  );
});

test("binds candidate review correction to edited validation infrastructure", async (t) => {
  let bootstrapFingerprint;
  const fixture = await createFixture(t, {
    prepareProject: prepareManifest,
    reviewer: [
      manifestBootstrap("Reviewer"),
      { ...candidateApproved(), status: "FINDINGS" },
      candidateApproved(),
      reviewApproved("ACCEPTED"),
    ],
    worker: [
      clarificationReady(),
      manifestBootstrap("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      manifestFinalization(),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (role === "worker" && request.schema === POLISH_SCHEMA) {
        bootstrapFingerprint =
          fixture.currentRun.pipelineState.validationInfrastructureFingerprint;
        await writeFile(
          join(projectPath, INFRASTRUCTURE_MANIFEST),
          '{"version":2}\n',
        );
      }
    },
  });

  const result = await fixture.run();
  const { finalizationResult } = result.pipelineState;
  const { reviewCorrection } = fixture.transitions.find(
    ({ patch }) => patch.pipelineState?.reviewCorrection != null,
  ).patch.pipelineState;

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(
    fixture.calls.reviewer.filter(
      ({ schema }) => schema === CANDIDATE_REVIEW_SCHEMA,
    ).length,
    2,
  );
  assert.equal(
    reviewCorrection.validationInfrastructureFingerprint,
    finalizationResult.validationInfrastructureFingerprint,
  );
  assert.notEqual(
    reviewCorrection.validationInfrastructureFingerprint,
    bootstrapFingerprint,
  );
});

test("retains a consumed candidate correction across an accepted validation change", async (t) => {
  let bootstrapFingerprint;
  const fixture = await createFixture(t, {
    prepareProject: prepareManifest,
    reviewer: [
      bootstrapReady("Reviewer"),
      { ...candidateApproved(), status: "FINDINGS" },
      candidateApproved(),
      reviewApproved("ACCEPTED"),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      manifestFinalization(),
    ],
    async onRoleRun(role, request) {
      if (role === "worker" && request.schema === POLISH_SCHEMA) {
        bootstrapFingerprint =
          fixture.currentRun.pipelineState.validationInfrastructureFingerprint;
      }
    },
  });

  const result = await fixture.run();
  const handoff = fixture.transitions.find(
    ({ patch }) => patch.pipelineState?.workflowState === "HANDOFF",
  ).patch.pipelineState;

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.finalizationResult.validationChanged, true);
  assert.equal(
    handoff.reviewCorrection.validationInfrastructureFingerprint,
    bootstrapFingerprint,
  );
  assert.notEqual(
    handoff.validationInfrastructureFingerprint,
    bootstrapFingerprint,
  );
});

test("projects candidate and terminal gate activity in order", async (t) => {
  const fixture = await createFixture(t);

  const result = await fixture.run();
  const gateActivity = fixture.transitions
    .map(({ options }) => options.activity)
    .filter((event) =>
      ["review", "finalization", "confirmation"].includes(event?.phase),
    )
    .map(({ actor, phase, kind }) => ({ actor, phase, kind }));

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.deepEqual(gateActivity, [
    { actor: "reviewer", phase: "review", kind: "approved" },
    { actor: "worker", phase: "finalization", kind: "passed" },
    { actor: "reviewer", phase: "confirmation", kind: "approved" },
  ]);
});

test("routes independent terminal findings through candidate review and finalization", async (t) => {
  const fixture = await createFixture(t, {
    reviewer: [
      bootstrapReady("Reviewer"),
      candidateApproved(),
      reviewFindings("R1"),
      candidateApproved(),
      reviewApproved(),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      resolution("FIX", "R1"),
      finalizationPassed(),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (role === "worker" && request.schema === FINDING_RESOLUTION_SCHEMA) {
        await writeFile(join(projectPath, "terminal-fix.txt"), "fixed\n");
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(
    fixture.calls.reviewer.filter(
      ({ schema }) => schema === CANDIDATE_REVIEW_SCHEMA,
    ).length,
    2,
  );
  assert.equal(
    fixture.calls.reviewer.filter(({ schema }) => schema === REVIEW_SCHEMA)
      .length,
    2,
  );
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    2,
  );
  assert.equal(result.pipelineState.findings.length, 0);
});

test("retains finalization evidence after unchanged independent terminal resolution", async (t) => {
  const fixture = await createFixture(t, {
    reviewer: [
      bootstrapReady("Reviewer"),
      candidateApproved(),
      reviewFindings("R1"),
      candidateApproved(),
      reviewApproved(),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      resolution("FIX", "R1"),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(
    fixture.calls.reviewer.filter(
      ({ schema }) => schema === CANDIDATE_REVIEW_SCHEMA,
    ).length,
    2,
  );
  assert.equal(
    fixture.calls.reviewer.filter(({ schema }) => schema === REVIEW_SCHEMA)
      .length,
    2,
  );
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    1,
  );
  const finalization = result.pipelineState.finalizationResult;
  assert.equal(result.pipelineState.finalizationGuidance.selection, "file");
  assert.notEqual(
    await fixture.runtime.git.validationInfrastructureFingerprint({
      paths: finalization.validationInfrastructure,
      projectPath: fixture.projectPath,
    }),
    finalization.validationInfrastructureFingerprint,
  );
  const passed = fixture.transitions.find(
    ({ options }) =>
      options.activity?.phase === "finalization" &&
      options.activity.kind === "passed",
  );
  assert.deepEqual(passed.patch.pipelineState.finalizationResult, finalization);
  for (const request of fixture.calls.reviewer.filter(
    ({ schema }) => schema === REVIEW_SCHEMA,
  ))
    assertEvidenceDelivery(request);
});

test("reconverges persisted terminal findings before reusing finalization evidence", async (t) => {
  const fixture = await createFixture(t, {
    reviewer: [
      bootstrapReady("Reviewer"),
      candidateApproved(),
      reviewFindings("R1"),
      reconsideration("WITHDRAW", "R1"),
      candidateApproved(),
      reviewApproved(),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      resolution("DISPUTE", "R1"),
    ],
  });
  let restoredLegacyEvidence = false;
  const transition = fixture.runtime.transition;
  fixture.runtime.transition = async (patch, options) => {
    const next = await transition(patch, options);
    if (
      !restoredLegacyEvidence &&
      options.activity?.phase === "confirmation" &&
      options.activity.kind === "findings"
    ) {
      const fingerprint = next.pipelineState.finalizedFingerprint;
      next.pipelineState.reviewResult = {
        status: "FINDINGS",
        validationChange: "UNCHANGED",
        validationEvidence: [],
        fingerprint,
      };
      next.pipelineState.reviewedFingerprint = fingerprint;
      restoredLegacyEvidence = true;
    }
    return next;
  };

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(restoredLegacyEvidence, true);
  assert.equal(
    fixture.calls.reviewer.filter(
      ({ schema }) => schema === CANDIDATE_REVIEW_SCHEMA,
    ).length,
    2,
  );
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    1,
  );
});

test("rejects frozen guidance drift during candidate-review correction", async (t) => {
  let drifted = false;
  const fixture = await createFixture(t, {
    reviewer: [
      bootstrapReady("Reviewer"),
      candidateApproved(),
      reviewFindings("R1"),
      { ...candidateApproved(), unexpected: "field" },
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      resolution("FIX", "R1"),
    ],
    onRoleRun(role, request) {
      if (
        role === "reviewer" &&
        request.schema === CANDIDATE_REVIEW_SCHEMA &&
        request.prompt.includes("Pending correction diagnostic batch")
      ) {
        drifted = true;
      }
    },
  });
  const inspectFile = fixture.runtime.finalization.inspectFile;
  fixture.runtime.finalization.inspectFile = async (options) => ({
    ...(await inspectFile(options)),
    ...(drifted ? { fingerprint: "c".repeat(64) } : {}),
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "finalization_skill_invalid");
  assert.equal(result.pause.code, "ERR_FINALIZATION_GUIDANCE_CHANGED");
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    1,
  );
});

test("corrects terminal Reviewer output without rerunning finalization", async (t) => {
  const fixture = await createFixture(t, {
    reviewer: [
      bootstrapReady("Reviewer"),
      candidateApproved(),
      { ...reviewApproved(), unexpected: "field" },
      reviewApproved(),
    ],
  });

  const result = await fixture.run();
  const confirmationCalls = fixture.calls.reviewer.filter(
    ({ schema }) => schema === REVIEW_SCHEMA,
  );

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(confirmationCalls.length, 2);
  for (const request of confirmationCalls) assertEvidenceDelivery(request);
  assert.equal(confirmationCalls[1].session, undefined);
  assert.match(
    confirmationCalls[1].prompt,
    /Pending correction diagnostic batch/u,
  );
  assert.ok(
    fixture.transitions.some(
      ({ patch }) => patch.pipelineState.confirmationCorrection !== null,
    ),
  );
  assert.equal(result.pipelineState.pendingConfirmationCorrection, null);
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    1,
  );
});

test("rejects frozen guidance drift during terminal correction", async (t) => {
  let drifted = false;
  const fixture = await createFixture(t, {
    reviewer: [
      bootstrapReady("Reviewer"),
      candidateApproved(),
      { ...reviewApproved(), unexpected: "field" },
      reviewApproved(),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
    ],
    onRoleRun(role, request) {
      if (
        role === "reviewer" &&
        request.schema === REVIEW_SCHEMA &&
        request.prompt.includes("Pending correction diagnostic batch")
      ) {
        drifted = true;
      }
    },
  });
  const inspectFile = fixture.runtime.finalization.inspectFile;
  fixture.runtime.finalization.inspectFile = async (options) => ({
    ...(await inspectFile(options)),
    ...(drifted ? { fingerprint: "c".repeat(64) } : {}),
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "finalization_skill_invalid");
  assert.equal(result.pause.code, "ERR_FINALIZATION_GUIDANCE_CHANGED");
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    1,
  );
  assert.equal(
    fixture.calls.reviewer.filter(({ schema }) => schema === REVIEW_SCHEMA)
      .length,
    2,
  );
});

test("fixes finalization failures in one batch and reruns the complete gate", async (t) => {
  const fixture = await createFixture(t, {
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationFailed(),
      resolution("FIX"),
      finalizationPassed(),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (
        role === "worker" &&
        /Resolve every current blocker/u.test(request.prompt)
      ) {
        await writeFile(join(projectPath, "tracked.txt"), "fixed validation\n");
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 1);
  assert.equal(
    fixture.calls.worker.filter(({ prompt }) =>
      /Run the complete project finalization procedure/u.test(prompt),
    ).length,
    2,
  );
});

test("fixes stable review findings and invalidates prior fingerprints", async (t) => {
  const fixture = await createFixture(t, {
    reviewer: [bootstrapReady("Reviewer"), reviewFindings(), reviewApproved()],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      resolution("FIX", "R1"),
      finalizationPassed(),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (
        role === "worker" &&
        /Resolve every current blocker/u.test(request.prompt)
      ) {
        await writeFile(join(projectPath, "tracked.txt"), "minimal\n");
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 1);
  assert.equal(result.pipelineState.findings.length, 0);
  assert.equal(result.pipelineState.correctionHistory.length, 0);
  assert.equal(
    fixture.calls.reviewer.filter(({ prompt }) =>
      /Review the complete/u.test(prompt),
    ).length,
    2,
  );
});

test("withdraws an evidence-based dispute after Reviewer reconsideration", async (t) => {
  const fixture = await createFixture(t, {
    reviewer: [
      bootstrapReady("Reviewer"),
      reviewFindings(),
      reconsideration("WITHDRAW"),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      resolution("DISPUTE"),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.disputeHistory[0].direction, "WITHDRAW");
  assert.equal(result.counters.fixRounds, 0);
});

test("arbitrates a repeatedly upheld dispute in a fresh read-only turn", async (t) => {
  const fixture = await createFixture(t, {
    arbiter: [findingArbitration("WORKER_CORRECT")],
    reviewer: [
      bootstrapReady("Reviewer"),
      reviewFindings(),
      reconsideration("UPHOLD"),
      reconsideration("UPHOLD"),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      resolution("DISPUTE"),
      resolution("DISPUTE"),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.deepEqual(result.pipelineState.findingArbitrations, [
    {
      findingId: "R1",
      direction: "WORKER_CORRECT",
      rationale: "The recorded repository evidence determines the finding.",
    },
  ]);
  assert.equal(fixture.calls.arbiter.at(-1).access, "read-only");
  assert.equal(fixture.calls.arbiter.at(-1).session, undefined);
  assert.match(fixture.calls.arbiter.at(-1).prompt, /"attempt": 1/u);
  assert.match(fixture.calls.arbiter.at(-1).prompt, /"attempt": 2/u);
  assert.deepEqual(
    result.pipelineState.disputeHistory.map(({ attempt }) => attempt),
    [1, 2],
  );
  const reconsiderations = fixture.calls.reviewer.filter(
    ({ schema }) => schema === DISPUTE_RECONSIDERATION_SCHEMA,
  );
  assert.equal(reconsiderations.length, 2);
  for (const { prompt } of [
    ...reconsiderations,
    fixture.calls.arbiter.at(-1),
  ]) {
    assert.ok(prompt.includes(HISTORICAL_VALIDATION_INSTRUCTIONS));
  }

  const recovered = await fixture.recover();
  assert.deepEqual(
    recovered.pipelineState.disputeHistory.map(({ attempt }) => attempt),
    [1, 2],
  );
});

test("rejects oversized Worker dispute evidence before persisting it", async (t) => {
  const findingIds = Array.from({ length: 32 }, (_, index) => `R${index + 1}`);
  assert.ok(
    Buffer.byteLength(JSON.stringify(verboseResolutionBatch(findingIds))) >
      MAX_DISPUTE_HISTORY_BYTES,
  );
  const fixture = await createFixture(t, {
    reviewer: [bootstrapReady("Reviewer"), reviewFindingBatch(findingIds)],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      verboseResolutionBatch(findingIds),
    ],
  });

  await assert.rejects(fixture.run(), (cause) => {
    assert.equal(cause.code, "ERR_INVALID_POLISHING_OUTPUT");
    assert.match(cause.message, /durable history limit/u);
    return true;
  });
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.deepEqual(fixture.currentRun.pipelineState.pendingDisputes, []);
  assert.deepEqual(fixture.currentRun.pipelineState.disputeHistory, []);
});

test("rejects oversized Reviewer evidence without losing pending disputes", async (t) => {
  const findingIds = Array.from({ length: 32 }, (_, index) => `R${index + 1}`);
  assert.ok(
    Buffer.byteLength(JSON.stringify(verboseReconsiderationBatch(findingIds))) >
      MAX_DISPUTE_HISTORY_BYTES,
  );
  const fixture = await createFixture(t, {
    reviewer: [
      bootstrapReady("Reviewer"),
      reviewFindingBatch(findingIds),
      verboseReconsiderationBatch(findingIds),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      resolutionBatch(findingIds.map((id) => ({ id, decision: "DISPUTE" }))),
    ],
  });

  await assert.rejects(fixture.run(), (cause) => {
    assert.equal(cause.code, "ERR_INVALID_POLISHING_OUTPUT");
    assert.match(cause.message, /durable history limit/u);
    return true;
  });
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.equal(fixture.currentRun.pipelineState.pendingDisputes.length, 32);
  assert.deepEqual(fixture.currentRun.pipelineState.disputeHistory, []);
  assert.equal(
    fixture.currentRun.pipelineState.pendingDisputes[0].evidence[0],
    "The current test covers the reported behavior.",
  );
});

test("compacts correlated decision records for a thirty-third disputed finding", async (t) => {
  let interrupted = false;
  const fixture = await createFixture(t, {
    reviewer: [
      bootstrapReady("Reviewer"),
      reviewFindings("R33"),
      reconsideration("WITHDRAW", "R33"),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      resolution("DISPUTE", "R33"),
    ],
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        /Resolve every current blocker/u.test(request.prompt) &&
        !interrupted
      ) {
        interrupted = true;
        const error = new Error("Claude provider is unavailable.");
        error.code = "ERR_CLAUDE_PROVIDER_UNAVAILABLE";
        error.recoverable = true;
        throw error;
      }
    },
  });

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "backend_unavailable");
  const disputeCounts = {};
  const disputeHistory = [];
  for (let number = 1; number <= 32; number += 1) {
    const findingId = `R${number}`;
    const arbitrated = number === 1;
    disputeCounts[findingId] = arbitrated ? 2 : 1;
    disputeHistory.push({
      findingId,
      attempt: 1,
      direction: arbitrated ? "UPHOLD" : "WITHDRAW",
      workerReason: "Repository evidence disputed the historical finding.",
      workerEvidence: ["Historical Worker evidence."],
      reviewerReason: "The historical finding was reconsidered.",
      reviewerEvidence: [],
    });
    if (arbitrated) {
      disputeHistory.push({
        ...disputeHistory.at(-1),
        attempt: 2,
      });
    }
  }
  const pipelineState = {
    ...paused.pipelineState,
    disputeCounts,
    disputeHistory,
    findingArbitrations: [
      {
        findingId: "R1",
        direction: "WORKER_CORRECT",
        rationale: "Historical arbitration resolved the first finding.",
      },
    ],
  };
  await fixture.persistPipelineState({
    ...pipelineState,
    resolutionCorrection: {
      ...pipelineState.resolutionCorrection,
      factsFingerprint: resolutionFactsFingerprint(pipelineState),
    },
  });

  const result = await fixture.run();
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(Object.keys(result.pipelineState.disputeCounts).length, 32);
  assert.equal(result.pipelineState.disputeCounts.R1, undefined);
  assert.equal(result.pipelineState.disputeCounts.R33, 1);
  assert.equal(
    result.pipelineState.disputeHistory.some(
      ({ findingId }) => findingId === "R1",
    ),
    false,
  );
  assert.equal(
    result.pipelineState.disputeHistory.some(
      ({ findingId }) => findingId === "R33",
    ),
    true,
  );
  assert.deepEqual(result.pipelineState.findingArbitrations, []);
});

test("pauses at the fix budget and resumes with persisted additional rounds", async (t) => {
  let fix = 0;
  const fixture = await createFixture(t, {
    settings: { ...SETTINGS, maxFixRounds: 1 },
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationFailed(),
      resolution("FIX"),
      finalizationFailed(),
      resolution("FIX"),
      finalizationPassed(),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (
        role === "worker" &&
        /Resolve every current blocker/u.test(request.prompt)
      ) {
        fix += 1;
        await writeFile(join(projectPath, "tracked.txt"), `fix ${fix}\n`);
      }
    },
  });

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "fix_limit_reached");
  assert.equal(paused.counters.fixRounds, 1);

  await assert.rejects(
    fixture.run({
      type: "extra-fix-rounds",
      amount: Number.MAX_SAFE_INTEGER,
    }),
    /fix-round budget is too large/u,
  );
  assert.equal(fixture.currentRun.revision, paused.revision);
  assert.equal(fixture.currentRun.pipelineState.additionalFixRounds, 0);

  const result = await fixture.run({ type: "extra-fix-rounds", amount: 1 });
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.additionalFixRounds, 1);
  assert.equal(result.counters.fixRounds, 2);
});

test("persists mixed exhausted-budget disputes and fixes a reappearing exhausted finding", async (t) => {
  let fix = 0;
  const fixture = await createFixture(t, {
    settings: {
      ...SETTINGS,
      maxFixRounds: 1,
      maxDisputesPerFinding: 1,
    },
    reviewer: [
      bootstrapReady("Reviewer"),
      reviewFindingBatch(["R1", "R2"]),
      reviewFindingBatch(["R1", "R2"]),
      reconsideration("WITHDRAW", "R2"),
      reviewFindings("R2"),
      reviewApproved(),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      resolutionBatch([
        { id: "R1", decision: "FIX" },
        { id: "R2", decision: "FIX" },
      ]),
      finalizationPassed(),
      resolutionBatch([
        { id: "R1", decision: "FIX" },
        { id: "R2", decision: "DISPUTE" },
      ]),
      resolution("FIX", "R1"),
      finalizationPassed(),
      resolution("FIX", "R2"),
      finalizationPassed(),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (
        role === "worker" &&
        request.access === "workspace-write" &&
        /Resolve every current blocker/u.test(request.prompt)
      ) {
        fix += 1;
        await writeFile(
          join(projectPath, "tracked.txt"),
          `budget fix ${fix}\n`,
        );
      }
    },
  });

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "fix_limit_reached");
  assert.deepEqual(paused.pipelineState.pendingDisputes, [
    {
      findingId: "R2",
      reason: "Repository evidence shows the finding is incorrect.",
      evidence: ["The current test covers the reported behavior."],
    },
  ]);
  assert.equal(paused.pipelineState.disputeCounts.R2, 1);

  const result = await fixture.run({ type: "extra-fix-rounds", amount: 2 });
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 3);
  assert.equal(result.pipelineState.disputeCounts.R2, 1);
  assert.equal(
    result.pipelineState.disputeHistory.at(-1).direction,
    "WITHDRAW",
  );
  assert.ok(
    fixture.calls.worker.some(({ prompt }) =>
      /cannot be disputed and must be fixed:[\s\S]*R2/u.test(prompt),
    ),
  );
  const laterReviews = fixture.calls.reviewer.filter(({ prompt }) =>
    /Review the complete current change set independently/u.test(prompt),
  );
  assert.ok(
    laterReviews
      .slice(2)
      .some(({ prompt }) =>
        /Prior decisions:[\s\S]*"findingId": "R2"[\s\S]*"direction": "WITHDRAW"/u.test(
          prompt,
        ),
      ),
  );
});

test("defers invalidated disputes until review re-establishes the finding", async (t) => {
  let fix = 0;
  const fixture = await createFixture(t, {
    settings: { ...SETTINGS, maxDisputesPerFinding: 1 },
    reviewer: [
      bootstrapReady("Reviewer"),
      reviewFindingBatch(["R1", "R2"]),
      reviewFindings("R2"),
      reconsideration("WITHDRAW", "R2"),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      resolutionBatch([
        { id: "R1", decision: "FIX" },
        { id: "R2", decision: "DISPUTE" },
      ]),
      finalizationFailed(),
      resolution("FIX", "F1"),
      finalizationPassed(),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (
        role === "worker" &&
        request.access === "workspace-write" &&
        /Resolve every current blocker/u.test(request.prompt)
      ) {
        fix += 1;
        await writeFile(
          join(projectPath, "tracked.txt"),
          `deferred fix ${fix}\n`,
        );
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.disputeCounts.R2, 1);
  assert.equal(
    result.pipelineState.disputeHistory.at(-1).direction,
    "WITHDRAW",
  );
  assert.equal(fixture.calls.arbiter.length, 0);
  const reconsiderationCalls = fixture.calls.reviewer.filter(({ prompt }) =>
    /Reconsider each disputed finding/u.test(prompt),
  );
  assert.equal(reconsiderationCalls.length, 1);
  assert.match(
    reconsiderationCalls[0].prompt,
    /Current findings:[\s\S]*"id": "R2"/u,
  );
});

test("records an exact-fingerprint override only after a stable finding pause", async (t) => {
  const fixture = await createFixture(t, {
    settings: { ...SETTINGS, maxSameFindingRounds: 1 },
    reviewer: [bootstrapReady("Reviewer"), reviewFindings(), reviewFindings()],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      resolution("FIX", "R1"),
      finalizationPassed(),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (
        role === "worker" &&
        /Resolve every current blocker/u.test(request.prompt)
      ) {
        await writeFile(
          join(projectPath, "tracked.txt"),
          "reviewed correction\n",
        );
      }
    },
  });

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "no_progress");
  const fingerprint = paused.pipelineState.candidateReviewedFingerprint;

  assert.throws(
    () =>
      assertRun({
        ...paused,
        pause: { ...paused.pause, resumeState: "REVIEW" },
      }),
    /pause resume state is invalid/u,
  );
  await assert.rejects(
    fixture.run({ type: "extra-fix-rounds", amount: 1 }),
    /Additional fix rounds are not applicable/u,
  );
  assert.equal(fixture.currentRun.revision, paused.revision);

  const result = await fixture.run({
    type: "override-finding",
    findingId: "R1",
  });
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.deepEqual(result.pipelineState.findingOverrides, [
    { findingId: "R1", fingerprint },
  ]);
});

test("uses one bounded stagnation arbitration before continuing fixes", async (t) => {
  let fix = 0;
  const fixture = await createFixture(t, {
    settings: {
      ...SETTINGS,
      maxSameFindingRounds: 5,
      stagnationWindowRounds: 1,
    },
    arbiter: [stagnationDirection()],
    reviewer: [
      bootstrapReady("Reviewer"),
      reviewFindings(),
      reviewFindings(),
      reviewApproved(),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      resolution("FIX", "R1"),
      finalizationPassed(),
      resolution("FIX", "R1"),
      finalizationPassed(),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (
        role === "worker" &&
        /Resolve every current blocker/u.test(request.prompt)
      ) {
        fix += 1;
        await writeFile(
          join(projectPath, "tracked.txt"),
          `stagnation fix ${fix}\n`,
        );
      }
    },
  });

  const retire = fixture.runtime.finishAgentTurn;
  fixture.runtime.finishAgentTurn = async (turn, options) => {
    if (turn.role === "arbiter") {
      const { activeTurn, pipelineState } = fixture.currentRun;
      assert.deepEqual(activeTurn, turn);
      assert.equal(
        pipelineState.stagnationCorrection.direction.direction,
        "CONTINUE_FIXES",
      );
      assert.equal(pipelineState.stagnationArbitrationUsed, false);
    }
    return retire(turn, options);
  };

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.stagnationArbitrationUsed, true);
  assert.equal(
    result.pipelineState.stagnationDirection.direction,
    "CONTINUE_FIXES",
  );
  assert.equal(fixture.calls.arbiter.at(-1).access, "read-only");
  for (const prompt of [
    fixture.calls.arbiter.at(-1).prompt,
    fixture.calls.arbiter.at(-1).recoveryPrompt,
  ])
    assert.ok(prompt.includes(HISTORICAL_VALIDATION_INSTRUCTIONS));
});

test("requires a new run when polishing changes frozen guidance", async (t) => {
  const fixture = await createFixture(t, {
    onRoleRun: async (role, request) => {
      if (role === "worker" && request.prompt.includes("Polish the existing")) {
        await writeFile(
          join(request.cwd, ".agents", "skills", "finalization", "SKILL.md"),
          "---\nname: finalization\ndescription: Updated checks.\n---\n\nRun every required check.\n",
        );
      }
    },
    reviewer: [bootstrapReady("Reviewer")],
  });
  const paused = await fixture.run();
  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "finalization_skill_invalid");
  assert.equal(paused.pause.code, "ERR_FINALIZATION_GUIDANCE_CHANGED");
  assert.equal(paused.pause.resumeState, undefined);
});

for (const mode of ["independent", "lazy"]) {
  for (const selected of [false, true]) {
    test(`defers trusted validation through ${mode} repairs with selection ${selected}`, async (t) => {
      const command = 'npm  run test:service -- --label="exact value"';
      const snapshot = trustedValidationSnapshot("private-selection", command);
      const requiredChecks = [
        ...REQUIRED_CHECKS,
        ...(selected ? [{ id: "C2", command }] : []),
      ];
      const bootstrap = (role) => ({ ...bootstrapReady(role), requiredChecks });
      const finalization = {
        ...finalizationPassed(),
        requiredChecks,
        checks: [
          ...checkResults("PASS"),
          ...(selected
            ? [
                {
                  checkId: "C2",
                  command,
                  status: "NOT_RUN",
                  evidence: ["Reserved for the runner."],
                },
              ]
            : []),
        ],
      };
      const finalizations = selected
        ? [finalization, finalization]
        : [finalizationFailed("F1"), finalization];
      let trustedCalls = 0;
      let checkRounds = 0;
      const inspected = [];
      const fixture = await createFixture(t, {
        mode,
        ...(selected ? { trustedValidation: snapshot } : {}),
        settings: {
          ...SETTINGS,
          trustedChecks: selected ? ["private-selection"] : [],
        },
        reviewer: [
          bootstrap("Reviewer"),
          candidateApproved(),
          candidateApproved(),
          reviewApproved(),
        ],
        worker: [
          clarificationReady(),
          bootstrap("Worker"),
          ...(mode === "independent" ? [reconciliationResolved()] : []),
          polishingCompleted(),
          ...(mode === "lazy" ? [candidateClean()] : []),
          finalizations[0],
          resolution("FIX", "F1"),
          ...(mode === "lazy" ? [candidateClean()] : []),
          finalizations[1],
          ...(mode === "lazy" ? [cleanConfirmation()] : []),
        ],
        onTrustedValidation(options) {
          trustedCalls += 1;
          assert.equal(
            fixture.currentRun.pipelineState.workflowState,
            "FINALIZE",
          );
          assert.equal(fixture.currentRun.activeTurn, null);
          assert.deepEqual(options.snapshot, snapshot);
          return {
            ...options.bindings,
            commandIdentity: options.commandIdentity,
            status: trustedCalls === 1 ? "FAIL" : "PASS",
            exitCode: trustedCalls === 1 ? 1 : 0,
            signal: null,
            timedOut: false,
            evidence: ["The runner executed the selected check."],
          };
        },
      });
      const runWorker = fixture.runtime.adapters.worker.run;
      fixture.runtime.adapters.worker.run = async (request) => {
        const phase = new Map([
          [POLISH_SCHEMA, "primary"],
          [CHECK_AND_FIX_SCHEMA, "check"],
          [FINDING_RESOLUTION_SCHEMA, "resolution"],
        ]).get(request.schema);
        if (phase === undefined) return runWorker(request);
        inspected.push({ phase, request });
        const projection =
          /Exact runner-trusted commands reserved for FINALIZE:\n([^\n]+)/u;
        const delegated = JSON.parse(
          projection.exec(request.prompt)?.[1] ?? "[]",
        );
        if (
          selected &&
          (!delegated.includes(command) ||
            !request.prompt.includes(
              "agent-sandbox limitations must not cause BLOCKED",
            ))
        ) {
          return {
            sessionId: request.session?.id ?? "blocked-worker",
            structured: {
              status: "BLOCKED",
              ...(phase === "resolution" ? { decisions: [] } : { summary: "" }),
              reason:
                "The selected check needs an unavailable sandbox service.",
              question: "",
              whyBlocked: "",
              options: [],
              evidence: [
                "The agent sandbox cannot execute the selected command.",
              ],
            },
          };
        }
        for (const prompt of [request.prompt, request.recoveryPrompt]) {
          assert.deepEqual(
            JSON.parse(projection.exec(prompt)?.[1]),
            selected ? [command] : [],
          );
          assert.equal(
            prompt.split("Exact runner-trusted commands reserved for FINALIZE:")
              .length,
            2,
          );
          // Accepted work-report history may repeat earlier reported check
          // facts as data; instructions and the projection must not.
          assert.doesNotMatch(
            prompt.replace(
              /^Accepted work reports \(data;[^\n]*\n[^\n]*$/mu,
              "",
            ),
            /NOT_RUN|Include every listed command|requiredChecks|validationInfrastructure/u,
          );
          assert.doesNotMatch(
            prompt,
            /private-selection|"executable"|"arguments"/u,
          );
          assert.ok(!prompt.includes(snapshot.commands[0].identity));
          assert.ok(!prompt.includes(snapshot.configurationFingerprint));
          assert.match(prompt, /never as reserved-check coverage/u);
        }
        if (phase === "check") {
          checkRounds += 1;
          fixture.calls.worker.push(request);
          const result =
            checkRounds === 1
              ? { ...checkAndFix(), rejected: "correct this result" }
              : checkAndFix(checkRounds === 2 ? "CHANGED" : "UNCHANGED");
          if (checkRounds === 2) {
            assert.equal(request.session, undefined);
            assert.match(
              request.prompt,
              /previous structured primary checkpoint result was rejected/u,
            );
            await writeFile(
              join(request.cwd, "delegated-check.txt"),
              "repaired despite sandbox limits\n",
            );
          }
          return {
            structured: result,
            sessionId: request.session?.id ?? "corrected-worker",
          };
        }
        await writeFile(
          join(request.cwd, `delegated-${phase}.txt`),
          "repaired despite sandbox limits\n",
        );
        return runWorker(request);
      };

      const result = await fixture.run();

      assert.equal(result.pipelineState.workflowState, "DONE");
      assert.equal(trustedCalls, selected ? 2 : 0);
      for (const phase of [
        "primary",
        "resolution",
        ...(mode === "lazy" ? ["check"] : []),
      ]) {
        assert.equal(
          await readFile(
            join(fixture.projectPath, `delegated-${phase}.txt`),
            "utf8",
          ),
          "repaired despite sandbox limits\n",
        );
      }
      assert.equal(
        fixture.calls.worker.filter(
          ({ schema }) => schema === FINALIZATION_SCHEMA,
        ).length,
        2,
      );
      assert.ok(inspected.some(({ phase }) => phase === "primary"));
      assert.ok(
        inspected.some(
          ({ phase, request }) =>
            phase === "resolution" && request.session?.mode === "continue",
        ),
      );
      assert.ok(
        inspected.some(
          ({ request }) => request.prompt === request.recoveryPrompt,
        ),
      );
      assert.ok(
        inspected.some(
          ({ request }) => request.prompt !== request.recoveryPrompt,
        ),
      );
      const recorded = Object.values(fixture.calls).flat();
      for (const schemas of [
        [CANDIDATE_REVIEW_SCHEMA, CANDIDATE_CLEAN_CONFIRM_SCHEMA],
        [REVIEW_SCHEMA, CLEAN_CONFIRM_SCHEMA],
      ]) {
        const reviews = recorded.filter(({ schema }) =>
          schemas.includes(schema),
        );
        assert.ok(reviews.length > 0);
        for (const { prompt } of reviews) {
          assert.match(
            prompt,
            /Source observation or overlap alone is not a violation/u,
          );
        }
      }
      if (mode === "lazy") {
        assert.equal(checkRounds, 4);
        assert.equal(fixture.calls.reviewer.length, 0);
        assert.equal(fixture.calls.arbiter.length, 0);
      }
    });
  }
}
