import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { createRunStore } from "../../../src/index.js";

import {
  createPolishingState,
  migratePolishingStateV2,
  migratePolishingStateV3,
  migratePolishingStateV4,
  migratePolishingStateV5,
  migratePolishingStateV6,
  migratePolishingStateV7,
  migratePolishingStateV8,
  migratePolishingStateV9,
  migratePolishingStateV10,
  migratePolishingStateV14,
  migratePolishingStateV16,
  migratePolishingStateV17,
  migratePolishingStateV19,
  migratePolishingStateV25,
  migratePolishingStateV26,
  polishingPipeline,
  runPolishing,
} from "../src/index.js";
import {
  hasRecordedConfigurationRefusal,
  preparePolishingRecovery,
} from "../src/resolution-recovery.js";
import {
  CANDIDATE_CLEAN_CONFIRM_SCHEMA,
  CANDIDATE_REVIEW_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
  CLEAN_CONFIRM_SCHEMA,
  FINALIZATION_SCHEMA,
  FINDING_RECOVERY_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  STAGNATION_SCHEMA,
} from "../src/schemas.js";
import {
  appendCheckpointFingerprint,
  assertRun,
  assertRuntime,
  assertSettings,
  classifyResolutionResult,
  createFinalizationGuidanceDecision,
  MAX_BOOTSTRAP_ITEMS,
  MAX_DURABLE_RUN_BYTES,
  MAX_DISPUTES_PER_FINDING,
  normalizeBootstrapResult,
  normalizeCandidateReviewResult,
  normalizeCheckAndFixResult,
  normalizeCleanConfirmationResult,
  normalizeFinalizationResult,
  normalizePipelineState,
  normalizeResolutionResult,
  normalizeReviewResult,
  normalizeStagnationResult,
  polishRestatementBindingFingerprint,
  resolutionCorrectionDiagnostic,
  retainsRestatementContamination,
  RUNNER_HYGIENE_ISSUE_COMMAND,
} from "../src/workflow-contract.js";
import {
  ESTABLISHED,
  SETTINGS,
  REQUIRED_CHECKS,
  VALIDATION_INFRASTRUCTURE,
  arbitrationResolved,
  bootstrapCapacityExhausted,
  bootstrapReady,
  candidateApproved,
  candidateClean,
  candidateFindings,
  checkAndFix,
  clarificationReady,
  cleanConfirmation,
  createFixture,
  createRealStoreFixture,
  finalizationBlocked,
  finalizationFailed,
  finalizationPassed,
  finalized,
  findingArbitration,
  hash,
  matchesSchemaSubset,
  migrateVersionOneState,
  polishingCompleted,
  reconciliationDisagreement,
  reconciliationResolved,
  recoveryFixture,
  rejected,
  resolution,
  reviewApproved,
  reviewFindings,
  trustedValidationSnapshot,
  unfinished,
  versionEightState,
  versionNineState,
  versionOneState,
  versionSevenState,
  versionThreeState,
  versionTwoFailedFinalizationState,
  versionTwoState,
} from "./support/index.js";

const EXPANDED = [...ESTABLISHED, "docs/ARCHITECTURE.md"];

test("persists trusted-validation timeout snapshots and rejects invalid bounds", () => {
  const trustedValidation = trustedValidationSnapshot();
  const settings = { ...SETTINGS, trustedChecks: ["service-check"] };
  const state = createPolishingState({ settings, trustedValidation });
  const legacyCommands = trustedValidation.commands.map(
    ({ identity: _identity, ...command }) => command,
  );
  const { timeoutMs: _timeoutMs, ...legacySnapshot } = trustedValidation;
  const versionTwo = {
    ...legacySnapshot,
    schemaVersion: 2,
    configurationFingerprint: hash(
      JSON.stringify({ schemaVersion: 2, commands: legacyCommands }),
    ),
  };

  assert.deepEqual(state.trustedValidation, trustedValidation);
  assert.deepEqual(
    createPolishingState({ settings, trustedValidation: versionTwo })
      .trustedValidation,
    versionTwo,
  );
  for (const timeoutMs of [0, 2_147_483_648, 1.5]) {
    assert.throws(
      () =>
        normalizePipelineState({
          ...state,
          trustedValidation: { ...trustedValidation, timeoutMs },
        }),
      /trusted validation is invalid/u,
    );
  }
});

test("rejects incomplete or substituted finalization PASS evidence", () => {
  const valid = finalizationPassed();
  assert.throws(
    () => normalizeFinalizationResult({ ...valid, checks: [] }),
    /incomplete/u,
  );
  assert.throws(
    () =>
      normalizeFinalizationResult({
        ...valid,
        checks: [{ ...valid.checks[0], command: "npm test -- --exclude slow" }],
      }),
    /substituted/u,
  );
  assert.throws(
    () =>
      normalizeFinalizationResult({
        ...valid,
        checks: [{ ...valid.checks[0], status: "NOT_RUN" }],
      }),
    /substituted|status does not match/u,
  );
  const blocked = finalizationBlocked(
    "The sandbox blocked the required check.",
    "The subprocess was denied before validation could complete.",
  );
  assert.throws(
    () =>
      normalizeFinalizationResult({
        ...blocked,
        checks: [{ ...blocked.checks[0], status: "FAIL" }],
      }),
    /invalid check evidence/u,
  );
  const exactCommand = `node -e 'process.stdout.write("a  b")'`;
  const exactPath = "config/checks  strict.json";
  const exact = normalizeFinalizationResult({
    ...valid,
    requiredChecks: [{ id: "C1", command: exactCommand }],
    validationInfrastructure: [exactPath],
    checks: [
      {
        checkId: "C1",
        command: exactCommand,
        status: "PASS",
        evidence: ["The exact command passed."],
      },
    ],
  });
  assert.equal(exact.requiredChecks[0].command, exactCommand);
  assert.equal(exact.checks[0].command, exactCommand);
  assert.equal(exact.validationInfrastructure[0], exactPath);
});

test("accepts only runner-owned hygiene failures and exact whitespace handoff stops", async (t) => {
  let hygieneFailed = true;
  const fixture = await createFixture(t, {
    reviewer: [
      bootstrapReady("Reviewer"),
      candidateApproved(),
      candidateApproved(),
      reviewApproved(),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      resolution("FIX", "F1"),
      finalizationPassed(),
    ],
    onContentHygiene() {
      if (!hygieneFailed) return undefined;
      hygieneFailed = false;
      return { status: "whitespace", tracked: false, paths: [], omitted: 3 };
    },
  });
  let handoffRun;
  const transition = fixture.runtime.transition;
  fixture.runtime.transition = async (...args) => {
    const run = await transition(...args);
    if (run.pipelineState.workflowState === "HANDOFF") handoffRun = run;
    return run;
  };
  await fixture.run();
  assert.doesNotThrow(() => polishingPipeline.workflow.validateRun(handoffRun));
  assert.equal(polishingPipeline.quiescentCheckpoint(handoffRun), false);
  const failed = fixture.transitions.find(
    ({ patch }) => patch.pipelineState.finalizationResult?.status === "FAIL",
  ).patch.pipelineState;
  const [issue] = failed.finalizationResult.issues;
  assert.equal(issue.command, RUNNER_HYGIENE_ISSUE_COMMAND);
  assert.deepEqual(issue.evidence, ["3 more paths have whitespace errors."]);
  assert.doesNotThrow(() => normalizePipelineState(failed));
  const agentLabel = {
    ...failed.finalizationResult,
    issues: [{ ...issue, command: "npm test" }],
  };
  assert.throws(
    () => normalizePipelineState({ ...failed, finalizationResult: agentLabel }),
    /finalization result is inconsistent/u,
  );
  const passing = finalizationPassed();
  for (const command of ["npm test", RUNNER_HYGIENE_ISSUE_COMMAND]) {
    assert.throws(
      () =>
        normalizeFinalizationResult({
          ...finalizationFailed(),
          issues: [{ ...finalizationFailed().issues[0], command }],
          checks: passing.checks,
        }),
      (error) =>
        error.diagnostic?.constraint === "fail-status-check-consistency",
    );
  }

  const handoff = handoffRun.pipelineState;
  const stopped = (pause, workflowState = "FAILED") => ({
    ...fixture.currentRun,
    pipelineState: { ...handoff, workflowState },
    pause,
  });
  for (const [code, evidence] of [
    ["ERR_POLISHING_HANDOFF_UNSTAGED_WHITESPACE", "Index effect: none."],
    [
      "ERR_POLISHING_HANDOFF_WHITESPACE",
      "Index effect: verified staged content is retained. The original index comparison is unavailable.",
    ],
  ]) {
    const run = stopped({ reason: "handoff_whitespace_rejected", code });
    assert.doesNotThrow(() => assertRun(run));
    assert.deepEqual(polishingPipeline.projections.pause(run), {
      reason: "handoff_whitespace_rejected",
      code,
      explanation:
        "Finalized content failed Runner handoff whitespace hygiene; this run cannot resume. Repair the whitespace and start a new polishing run.",
      evidence: [evidence],
      resumeState: null,
      nextActions: [],
    });
  }
  for (const run of [
    stopped({
      reason: "handoff_whitespace_rejected",
      code: "ERR_POLISHING_HANDOFF_CONTAMINATED",
    }),
    stopped({
      reason: "handoff_whitespace_rejected",
      code: "ERR_POLISHING_HANDOFF_WHITESPACE",
      evidence: ["Index effect: none."],
    }),
    stopped(
      {
        reason: "handoff_whitespace_rejected",
        code: "ERR_POLISHING_HANDOFF_WHITESPACE",
      },
      "WAITING_FOR_USER",
    ),
  ]) {
    assert.throws(() => assertRun(run), /handoff whitespace disposition/u);
  }
  const legacy = stopped({
    reason: "internal_failure",
    code: "ERR_POLISHING_HANDOFF_WHITESPACE",
  });
  assert.doesNotThrow(() => assertRun(legacy));
  assert.deepEqual(polishingPipeline.projections.pause(legacy), {
    reason: "internal_failure",
    code: "ERR_POLISHING_HANDOFF_WHITESPACE",
    explanation: "Polishing failed.",
    evidence: [],
    resumeState: null,
    nextActions: [],
  });
});

test("requires passing finalization for finalized-fingerprint finding scope", async (t) => {
  let failedState;
  const fixture = await createFixture(t, {
    reviewer: [
      bootstrapReady("Reviewer"),
      candidateApproved(),
      candidateApproved(),
      reviewApproved(),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationFailed(),
      resolution("FIX", "F1"),
      finalizationPassed(),
    ],
  });

  await fixture.run();
  failedState = fixture.transitions.find(
    ({ patch }) =>
      patch.pipelineState.workflowState === "RESOLVE_FINDINGS" &&
      patch.pipelineState.finalizationResult?.status === "FAIL",
  )?.patch.pipelineState;
  assert.notEqual(failedState, undefined);
  const findings = reviewFindings("R1").findings;

  assert.throws(
    () =>
      normalizePipelineState({
        ...failedState,
        candidateReviewResult: null,
        candidateReviewedFingerprint: null,
        findings,
        previousFindings: findings,
      }),
    /review progress is inconsistent/u,
  );
});

test("rejects mixed failed and blocked finalization before persistence", async (t) => {
  const requiredChecks = Object.freeze([
    ...REQUIRED_CHECKS,
    Object.freeze({ id: "C2", command: "npm run lint" }),
  ]);
  const failed = finalizationFailed();
  const mixedFinalization = {
    ...failed,
    requiredChecks,
    checks: [
      ...failed.checks,
      {
        checkId: "C2",
        command: "npm run lint",
        status: "BLOCKED",
        evidence: ["The lint check could not start."],
      },
    ],
  };
  const fixture = await createFixture(t, {
    reviewer: [{ ...bootstrapReady("Reviewer"), requiredChecks }],
    worker: [
      clarificationReady(),
      { ...bootstrapReady("Worker"), requiredChecks },
      reconciliationResolved(),
      polishingCompleted(),
      mixedFinalization,
      mixedFinalization,
    ],
  });

  await assert.rejects(fixture.run(), (error) => {
    assert.equal(error.code, "ERR_INVALID_POLISHING_OUTPUT");
    assert.deepEqual(error.diagnostic, {
      role: "worker",
      phase: "finalization",
      contract: "finalization",
      field: "checks",
      constraint: "fail-status-check-consistency",
    });
    return true;
  });
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.equal(fixture.currentRun.pipelineState.finalizationResult, null);
});

test("rejects staging-dependent validation commands while allowing content checks", () => {
  const unsafeCommands = [
    "git add -A",
    "git -C . add -A",
    "GIT_INDEX_FILE=.alternate-index git add -A",
    "git diff --cached --check",
    "git diff --cached --raw | sha256sum",
    "git diff --exit-code",
    "git status --short",
    "git ls-files --error-unmatch source.js",
    "git apply --index change.patch",
    "git show :source.js",
    "git rev-parse --git-path index",
    "sha256sum .git/index",
    "npm run prepare-commit-message",
  ];
  for (const command of unsafeCommands) {
    assert.throws(
      () =>
        normalizeBootstrapResult(
          {
            ...bootstrapReady("Worker"),
            requiredChecks: [{ id: "C1", command }],
          },
          "Worker",
        ),
      (cause) => {
        assert.deepEqual(cause.diagnostic, {
          field: "requiredChecks[0].command",
          constraint: "staging-independent-validation-command",
        });
        return true;
      },
    );
  }

  for (const command of [
    "npm test",
    "git diff --check HEAD",
    "git diff HEAD --exit-code",
    "git diff-tree --check HEAD",
    "git apply --check change.patch",
  ]) {
    assert.doesNotThrow(() =>
      normalizeBootstrapResult(
        {
          ...bootstrapReady("Worker"),
          requiredChecks: [{ id: "C1", command }],
        },
        "Worker",
      ),
    );
  }

  const command = "git diff --cached --check";
  assert.throws(
    () =>
      normalizeFinalizationResult({
        ...finalizationPassed(),
        requiredChecks: [{ id: "C1", command }],
        checks: [
          {
            checkId: "C1",
            command,
            status: "PASS",
            evidence: ["The staged diff passed."],
          },
        ],
      }),
    (cause) => {
      assert.deepEqual(cause.diagnostic, {
        field: "requiredChecks[0].command",
        constraint: "staging-independent-validation-command",
      });
      return true;
    },
  );
});

test("migrates version-1 polishing state to the fail-closed shape", () => {
  const legacy = versionOneState(createPolishingState());
  const migrated = migrateVersionOneState(legacy);
  assert.doesNotThrow(() => normalizePipelineState(migrated));
  assert.equal(migrated.finalizationResult, null);
  assert.equal(migrated.reviewResult, null);
});

test("migrates version-2 state with empty trust and invalidates its active gate", async (t) => {
  const fixture = await createFixture(t);
  const completed = await fixture.run();
  const legacy = versionTwoState({
    ...completed.pipelineState,
    workflowState: "REVIEW",
  });
  const versionThree = migratePolishingStateV2({ pipelineState: legacy });
  const migrated = migratePolishingStateV3({ pipelineState: versionThree });

  assert.equal(migrated.workflowState, "FINALIZE");
  assert.equal(migrated.polishSummary, completed.pipelineState.polishSummary);
  assert.equal(migrated.finalizationResult, null);
  assert.equal(migrated.reviewResult, null);
  assert.equal(migrated.validationMigrationPending, true);
  assert.deepEqual(migrated.settings.trustedChecks, []);
  assert.deepEqual(migrated.trustedValidation.commands, []);
  assert.doesNotThrow(() => normalizePipelineState(migrated));
  assert.equal(polishingPipeline.stateVersion, 29);
  const legacyAuthenticationState = { ...completed.pipelineState };
  delete legacyAuthenticationState.authenticationSourceForkRecovery;
  const authenticationMigration = polishingPipeline.migrations[17]({
    pipelineState: legacyAuthenticationState,
  });
  assert.deepEqual(authenticationMigration, completed.pipelineState);
  assert.ok(Object.isFrozen(authenticationMigration));
});

test("migrates version-3 state with no consumed bootstrap corrections", () => {
  const current = createPolishingState();
  const migrated = migratePolishingStateV3({
    pipelineState: versionThreeState(current),
  });

  assert.deepEqual(migrated.bootstrapCorrections, []);
  assert.equal(migrated.pendingBootstrapCorrection, null);
  assert.equal(migrated.validationMigrationDisagreement, null);
  assert.doesNotThrow(() => normalizePipelineState(migrated));
});

test("version 14 migration preserves terminal handoff proof", async (t) => {
  const fixture = await createFixture(t);
  const completed = await fixture.run();
  const legacy = { ...completed.pipelineState };
  delete legacy.finalizationGuidance;

  const migrated = migratePolishingStateV14({ pipelineState: legacy });

  assert.equal(migrated.finalizationGuidance, null);
  assert.deepEqual(migrated.finalizationResult, legacy.finalizationResult);
  assert.deepEqual(migrated.workerValidation, legacy.workerValidation);
  assert.deepEqual(migrated.reviewerValidation, legacy.reviewerValidation);
  assert.doesNotThrow(() => normalizePipelineState(migrated));
});

test("version 14 migration makes active validation evidence provisional", async (t) => {
  const fixture = await createFixture(t);
  const completed = await fixture.run();
  const legacy = {
    ...completed.pipelineState,
    workflowState: "FINALIZE",
    finalizationResult: null,
    finalizedFingerprint: null,
    reviewResult: null,
    reviewedFingerprint: null,
  };
  delete legacy.finalizationGuidance;

  const migrated = migratePolishingStateV14({ pipelineState: legacy });

  assert.equal(migrated.finalizationGuidance, null);
  assert.equal(migrated.workerValidation.capabilityRequirements, null);
  assert.equal(migrated.workerValidation.environmentBlockers, null);
  assert.equal(migrated.reviewerValidation.capabilityRequirements, null);
  assert.equal(migrated.reviewerValidation.environmentBlockers, null);
  assert.doesNotThrow(() => normalizePipelineState(migrated));

  const skillPath = ".agents/skills/finalization/SKILL.md";
  const withoutGuidance = {
    ...migrated,
    workerValidation: {
      ...migrated.workerValidation,
      validationInfrastructure:
        migrated.workerValidation.validationInfrastructure.filter(
          (path) => path !== skillPath,
        ),
    },
    reviewerValidation: {
      ...migrated.reviewerValidation,
      validationInfrastructure:
        migrated.reviewerValidation.validationInfrastructure.filter(
          (path) => path !== skillPath,
        ),
    },
    validationInfrastructure: migrated.validationInfrastructure.filter(
      (path) => path !== skillPath,
    ),
    validationInfrastructureFingerprint: hash("legacy validation inventory"),
    finalizationGuidance: createFinalizationGuidanceDecision({
      configuredPolicy: "auto",
      skillPath,
      selectedFileFingerprint: hash("selected guidance"),
    }),
  };
  assert.doesNotThrow(() => normalizePipelineState(withoutGuidance));

  const legacyPaused = {
    ...completed,
    pipelineStateVersion: 14,
    pipelineState: {
      ...legacy,
      workflowState: "WAITING_FOR_USER",
      settings: { ...legacy.settings, finalization: skillPath },
    },
    pause: {
      reason: "finalization_skill_missing",
      explanation: "The explicitly configured finalization skill is missing.",
      evidence: [skillPath],
      resumeState: "FINALIZE",
      skillPath,
    },
  };
  const migratedPaused = {
    ...legacyPaused,
    pipelineStateVersion: polishingPipeline.stateVersion,
    pipelineState: polishingPipeline.migrations[20]({
      pipelineState: migratePolishingStateV19({
        pipelineState: migratePolishingStateV17({
          pipelineState: migratePolishingStateV16({
            pipelineState: migratePolishingStateV14(legacyPaused),
          }),
        }),
      }),
    }),
  };
  assert.doesNotThrow(() => assertRun(migratedPaused));
  assert.throws(() =>
    polishingPipeline.validateResumeAction(migratedPaused, null),
  );
  assert.deepEqual(
    polishingPipeline.projections.pause(migratedPaused).nextActions,
    [
      {
        type: "start-new-run",
        requirement: "resolved-finalization-guidance",
      },
    ],
  );
});

test("migrates version-4 runs through the content-only handoff boundary", async (t) => {
  const fixture = await createFixture(t);
  const completed = await fixture.run();
  const active = {
    ...completed.pipelineState,
    workflowState: "REVIEW",
    reviewResult: null,
    reviewedFingerprint: null,
  };

  const migrated = migratePolishingStateV4({
    pause: null,
    pipelineState: active,
  });
  const terminal = migratePolishingStateV4({
    pause: null,
    pipelineState: completed.pipelineState,
  });

  assert.equal(migrated.workflowState, "FINALIZE");
  assert.equal(migrated.workerValidation, null);
  assert.equal(migrated.reviewerValidation, null);
  assert.equal(migrated.validationMigrationPending, true);
  assert.equal(migrated.finalizationResult, null);
  assert.equal(migrated.finalizedFingerprint, null);
  assert.equal(migrated.reviewResult, null);
  assert.equal(migrated.reviewedFingerprint, null);
  assert.doesNotThrow(() => normalizePipelineState(migrated));
  assert.deepEqual(terminal, completed.pipelineState);
});

test("migrates active version-5 validation through an independent checkpoint", async (t) => {
  const initial = createPolishingState();
  assert.deepEqual(
    migratePolishingStateV5({ pipelineState: initial }),
    initial,
  );

  const fixture = await createFixture(t);
  const completed = await fixture.run();
  const unsafeCommand = "git diff --cached --check";
  const unsafeValidation = {
    capabilityRequirements: null,
    environmentBlockers: null,
    requiredChecks: [{ id: "C1", command: unsafeCommand }],
    validationInfrastructure: VALIDATION_INFRASTRUCTURE,
  };
  const unsafeFinalization = {
    ...completed.pipelineState.finalizationResult,
    requiredChecks: unsafeValidation.requiredChecks,
    checks: completed.pipelineState.finalizationResult.checks.map((check) => ({
      ...check,
      command: unsafeCommand,
    })),
  };
  const active = versionNineState({
    ...completed.pipelineState,
    workflowState: "REVIEW",
    workerValidation: unsafeValidation,
    reviewerValidation: unsafeValidation,
    requiredChecks: unsafeValidation.requiredChecks,
    finalizationResult: unsafeFinalization,
    reviewResult: null,
    reviewedFingerprint: null,
  });

  const versionSix = migratePolishingStateV5({
    pause: null,
    pipelineState: active,
  });
  const migrated = migratePolishingStateV9({
    pause: null,
    pipelineState: versionSix,
  });

  assert.equal(migrated.workflowState, "REVIEW");
  assert.equal(migrated.workerValidation, null);
  assert.equal(migrated.reviewerValidation, null);
  assert.equal(migrated.validationMigrationPending, true);
  assert.equal(migrated.finalizationResult, null);
  assert.equal(migrated.reviewResult, null);
  assert.deepEqual(migrated.requiredChecks, active.requiredChecks);
  assert.deepEqual(migrated.repositoryBaseline, active.repositoryBaseline);
  assert.doesNotThrow(() => normalizePipelineState(migrated));

  const terminal = {
    ...completed.pipelineState,
    workerValidation: unsafeValidation,
    reviewerValidation: unsafeValidation,
    requiredChecks: unsafeValidation.requiredChecks,
    finalizationResult: unsafeFinalization,
  };
  assert.doesNotThrow(() => normalizePipelineState(terminal));
  assert.deepEqual(
    migratePolishingStateV5({ pipelineState: terminal }),
    terminal,
  );
});

test("migrates version-6 state without changing workflow evidence", async (t) => {
  const fixture = await createFixture(t);
  const completed = await fixture.run();
  const legacy = { ...completed.pipelineState };
  delete legacy.finalizationCorrection;
  delete legacy.pendingFinalizationCorrection;

  const migrated = migratePolishingStateV6({ pipelineState: legacy });

  assert.deepEqual(migrated, {
    ...legacy,
    finalizationCorrection: null,
    pendingFinalizationCorrection: null,
  });
  assert.doesNotThrow(() => normalizePipelineState(migrated));
});

test("selects Worker-only lazy mode and migrates version 7 to independent", () => {
  assert.deepEqual(
    polishingPipeline.resolveActiveRoles({ mode: "independent" }),
    ["worker", "reviewer", "arbiter"],
  );
  assert.deepEqual(polishingPipeline.resolveActiveRoles({ mode: "lazy" }), [
    "worker",
  ]);
  assert.equal(polishingPipeline.settings.mode.defaultValue, "independent");
  assert.equal(polishingPipeline.settings.mode.validate("lazy"), true);
  assert.equal(polishingPipeline.settings.mode.validate("automatic"), false);

  const legacy = versionSevenState(
    createPolishingState({ settings: SETTINGS }),
  );
  const migrated = migratePolishingStateV7({
    pipelineState: legacy,
  });

  assert.equal(migrated.settings.mode, "independent");
  assert.equal(migrated.cleanConfirmationFingerprint, null);
  assert.equal(migrated.lazySourceForkConsumed, false);
  assert.doesNotThrow(() =>
    normalizePipelineState(
      migratePolishingStateV17({ pipelineState: migrated }),
    ),
  );
});

test("migrates version-9 active and terminal states through candidate convergence", async (t) => {
  const fixture = await createFixture(t);
  const completed = await fixture.run();
  const cases = [
    {
      name: "active",
      state: {
        ...completed.pipelineState,
        workflowState: "REVIEW",
        reviewResult: null,
        reviewedFingerprint: null,
      },
    },
    {
      name: "HANDOFF",
      state: { ...completed.pipelineState, workflowState: "HANDOFF" },
    },
    { name: "DONE", state: completed.pipelineState },
    {
      name: "FAILED",
      state: { ...completed.pipelineState, workflowState: "FAILED" },
    },
  ];

  for (const migrationCase of cases) {
    await t.test(migrationCase.name, () => {
      const legacy = versionEightState(versionNineState(migrationCase.state));
      const versionNine = migratePolishingStateV8({ pipelineState: legacy });
      const migrated = migratePolishingStateV9({
        pipelineState: versionNine,
      });

      assert.deepEqual(versionNine, {
        ...legacy,
        lazyCorrections: [],
        pendingLazyCorrection: null,
      });
      assert.equal(
        migrated.workflowState,
        migrationCase.name === "active" ? "REVIEW" : legacy.workflowState,
      );
      assert.deepEqual(migrated.repositoryBaseline, legacy.repositoryBaseline);
      assert.deepEqual(
        migrated.finalizationResult,
        migrationCase.name === "active" ? null : legacy.finalizationResult,
      );
      assert.equal(
        migrated.candidateReviewResult?.status ?? null,
        migrationCase.name === "active" ? null : "APPROVED",
      );
      assert.doesNotThrow(() => normalizePipelineState(migrated));
    });
  }
});

test("defers a paused version-9 gate migration until safe resume", async (t) => {
  const fixture = await createFixture(t);
  const completed = await fixture.run();
  const pause = { reason: "no_progress", resumeState: "RESOLVE_FINDINGS" };
  const legacy = versionNineState({
    ...completed.pipelineState,
    workflowState: "WAITING_FOR_USER",
  });

  const migrated = migratePolishingStateV9({
    pause,
    pipelineState: legacy,
  });

  assert.equal(migrated.workflowState, "WAITING_FOR_USER");
  assert.equal(migrated.candidateMigrationPending, true);
  assert.equal(migrated.candidateReviewResult, null);
  assert.equal(migrated.finalizationResult, null);
  assert.equal(migrated.reviewResult, null);
  assert.doesNotThrow(() => normalizePipelineState(migrated));
  assert.doesNotThrow(() =>
    polishingPipeline.validateResumeAction(
      { pause, pipelineState: migrated },
      null,
    ),
  );
  assert.deepEqual(
    polishingPipeline.projections.pause({ pause, pipelineState: migrated })
      .nextActions,
    [{ type: "resume", action: null }],
  );
});

test("resumes a paused version-9 gate migration through candidate convergence", async (t) => {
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
      checkAndFix(),
      candidateClean(),
      finalizationPassed(),
      cleanConfirmation(),
    ],
  });

  const paused = await fixture.run();
  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "no_progress");

  const migrated = migratePolishingStateV9({
    pause: paused.pause,
    pipelineState: versionNineState(paused.pipelineState),
  });
  await fixture.persistPipelineState(migrated, paused.counters, paused.pause);

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.candidateMigrationPending, false);
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    1,
  );
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === CLEAN_CONFIRM_SCHEMA)
      .length,
    1,
  );
});

test("version 10 migration initializes only recovery metadata and validates its durable bounds", async (t) => {
  const fixture = await recoveryFixture(t, {
    replacements: [finalized(EXPANDED), finalized(EXPANDED)],
    rejections: [rejected(), rejected(), rejected()],
  });
  const paused = await fixture.run();
  for (const state of [
    paused.pipelineState,
    { ...paused.pipelineState, finalizationRecovery: undefined },
  ]) {
    const { finalizationRecovery, ...legacy } = state;
    const migrated = migratePolishingStateV10({ pipelineState: legacy });
    assert.deepEqual(
      { ...migrated, finalizationRecovery: undefined },
      { ...legacy, finalizationRecovery: undefined },
    );
    assert.deepEqual(migrated.finalizationRecovery, {
      attempts: 0,
      additionalAttempts: 0,
      required: false,
      pending: false,
      feedback: null,
    });
  }
  const recovery = paused.pipelineState.finalizationRecovery;
  for (const invalid of [
    { ...recovery, attempts: 3 },
    { ...recovery, pending: true },
    { ...recovery, additionalAttempts: -1 },
    {
      ...recovery,
      feedback: { ...recovery.feedback, nativeOutput: "not allowed" },
    },
    {
      ...recovery,
      feedback: { ...recovery.feedback, contentFingerprint: "invalid" },
    },
  ]) {
    assert.throws(() =>
      assertRun({
        ...paused,
        pipelineState: {
          ...paused.pipelineState,
          finalizationRecovery: invalid,
        },
      }),
    );
  }
});

test("normalizes strict lazy polishing convergence results", () => {
  assert.deepEqual(normalizeCheckAndFixResult(checkAndFix()), {
    status: "UNCHANGED",
    summary: "The complete change set is clean.",
  });
  assert.deepEqual(normalizeCleanConfirmationResult(cleanConfirmation()), {
    status: "CLEAN",
    findings: [],
    validationChange: "UNCHANGED",
    finalizationFindingIds: [],
    validationEvidence: [],
  });
  assert.deepEqual(
    normalizeCandidateReviewResult(candidateClean(), [], {
      clean: true,
    }),
    {
      status: "CLEAN",
      findings: [],
    },
  );
  assert.equal(CHECK_AND_FIX_SCHEMA.additionalProperties, false);
  assert.equal(CANDIDATE_CLEAN_CONFIRM_SCHEMA.additionalProperties, false);
  assert.equal(CANDIDATE_REVIEW_SCHEMA.additionalProperties, false);
  assert.equal(CLEAN_CONFIRM_SCHEMA.additionalProperties, false);
});

test("candidate-review rejections carry bounded source-defined diagnostics", () => {
  const sentinel = "sentinel-value";
  const finding = (fields = {}) => ({
    id: "R1",
    file: "source.js",
    problem: `Problem ${sentinel}.`,
    reason: "Reason.",
    suggestedAction: "Fix it.",
    ...fields,
  });
  const result = (status, fields = {}) => ({
    status,
    findings: [],
    question: "",
    options: [],
    whyBlocked: "",
    evidence: [],
    ...fields,
  });
  const decision = { whyBlocked: "Blocked.", evidence: ["Evidence."] };
  const text = "nonempty-plain-text-up-to-4000-characters";
  for (const clean of [true, false]) {
    const accepted = clean ? "CLEAN" : "APPROVED";
    const schema = clean
      ? CANDIDATE_CLEAN_CONFIRM_SCHEMA
      : CANDIDATE_REVIEW_SCHEMA;
    const semantic = [
      [
        result(accepted, { findings: [finding()] }),
        "findings",
        clean ? "empty-when-clean" : "empty-when-approved",
      ],
      [result("FINDINGS"), "findings", "nonempty-when-findings"],
      [
        result(accepted, { question: sentinel }),
        "question",
        "empty-for-review",
      ],
      [
        result(accepted, { evidence: [sentinel] }),
        "evidence",
        "empty-for-review",
      ],
      [
        result(accepted, { options: [sentinel], whyBlocked: sentinel }),
        "whyBlocked",
        "empty-for-review",
      ],
      [
        result("PRODUCT_DECISION_REQUIRED", {
          ...decision,
          question: "Choose?",
          findings: [finding()],
        }),
        "findings",
        "empty-for-product-decision",
      ],
      [result("PRODUCT_DECISION_REQUIRED", decision), "question", text],
      [
        result("FINDINGS", { findings: [finding({ file: `/${sentinel}` })] }),
        "findings[0].file",
        "repository-relative-path-up-to-4000-characters",
      ],
      [
        result("FINDINGS", { findings: [finding({ suggestedAction: "" })] }),
        "findings[0].suggestedAction",
        text,
      ],
      [
        result("FINDINGS", {
          findings: [finding(), finding({ file: "other.js" })],
        }),
        "findings",
        "unique-ids",
      ],
      [
        result("FINDINGS", {
          findings: [finding({ file: "other.js" }), finding({ id: "R3" })],
        }),
        "findings[1].id",
        "stable-finding-id",
      ],
    ];
    const structural = [
      [{ ...result(accepted), extra: sentinel }, "result", "exact-field-set"],
      [result(sentinel), "status", "supported-status"],
      [result("FINDINGS", { findings: [sentinel] }), "findings[0]", "object"],
      [
        result("FINDINGS", { findings: [finding({ id: sentinel })] }),
        "findings[0].id",
        "review-finding-id",
      ],
      [
        result("FINDINGS", { findings: [finding({ extra: sentinel })] }),
        "findings[0]",
        "exact-field-set",
      ],
    ];
    for (const [cases, schemaValid] of [
      [semantic, true],
      [structural, false],
    ]) {
      for (const [payload, field, constraint] of cases) {
        assert.equal(matchesSchemaSubset(schema, payload), schemaValid);
        assert.throws(
          () =>
            normalizeCandidateReviewResult(payload, [finding({ id: "R2" })], {
              clean,
            }),
          (error) => {
            assert.equal(error.code, "ERR_INVALID_POLISHING_OUTPUT");
            assert.deepEqual({ ...error.diagnostic }, { field, constraint });
            assert.equal(
              JSON.stringify(error.diagnostic).includes(sentinel),
              false,
            );
            return true;
          },
        );
      }
    }
    const valid = result("FINDINGS", { findings: [finding()] });
    assert.equal(matchesSchemaSubset(schema, valid), true);
    assert.deepEqual(normalizeCandidateReviewResult(valid, [], { clean }), {
      status: "FINDINGS",
      findings: [finding()],
    });
  }
});

test("terminal evidence classification is structured, bounded, and absent from candidate review", () => {
  const valid = rejected({ mixed: true });
  assert.deepEqual(normalizeReviewResult(valid).finalizationFindingIds, ["R1"]);
  for (const finalizationFindingIds of [
    ["R1", "R1"],
    ["R404"],
    Array(33).fill("R1"),
    null,
  ]) {
    assert.throws(() =>
      normalizeReviewResult({ ...valid, finalizationFindingIds }),
    );
  }
  assert.throws(() =>
    normalizeReviewResult({ ...valid, validationChange: "UNCHANGED" }),
  );
  assert.throws(() =>
    normalizeReviewResult({
      ...reviewApproved(),
      finalizationFindingIds: ["R1"],
    }),
  );
  const {
    validationChange,
    validationEvidence,
    finalizationFindingIds,
    ...candidate
  } = reviewApproved();
  assert.equal(normalizeCandidateReviewResult(candidate).status, "APPROVED");
  assert.throws(() =>
    normalizeCandidateReviewResult({
      ...candidate,
      finalizationFindingIds: [],
    }),
  );
});

test("unfinished is recovery-only and rejects dispositions or unsupported authority claims", () => {
  const normalize = (payload) =>
    normalizeResolutionResult(payload, [{ id: "R1" }], new Set(), {
      recoveryOnly: true,
    });
  assert.doesNotThrow(() => normalize(unfinished()));
  assert.equal(
    matchesSchemaSubset(FINDING_RECOVERY_SCHEMA, unfinished()),
    true,
  );
  assert.equal(
    matchesSchemaSubset(FINDING_RESOLUTION_SCHEMA, unfinished()),
    false,
  );
  assert.throws(() =>
    normalizeResolutionResult(unfinished(), [{ id: "R1" }], new Set()),
  );
  for (const patch of [
    { decisions: resolution("FIX", "R1").decisions },
    { evidence: [] },
    { reason: "" },
    { question: "New question" },
  ]) {
    assert.throws(() => normalize({ ...unfinished(), ...patch }), {
      code: "ERR_INVALID_POLISHING_OUTPUT",
    });
  }
});

test("clears partial bootstrap evidence across polishing migrations", async (t) => {
  let unavailable = false;
  const fixture = await createFixture(t, {
    onRoleRun(role, request) {
      if (
        role === "reviewer" &&
        /concise bootstrap summary/u.test(request.prompt) &&
        !unavailable
      ) {
        unavailable = true;
        const error = new Error("Reviewer unavailable.");
        error.recoverable = true;
        throw error;
      }
    },
  });
  const paused = await fixture.run();
  assert.notEqual(paused.pipelineState.workerSummary, null);

  const migrated = migratePolishingStateV4(paused);
  const stagingIndependent = migratePolishingStateV5(paused);

  assert.equal(migrated.workerSummary, null);
  assert.equal(migrated.reviewerSummary, null);
  assert.equal(migrated.workerValidation, null);
  assert.equal(migrated.requiredChecks, null);
  assert.equal(migrated.validationMigrationPending, false);
  assert.deepEqual(migrated.bootstrapCorrections, []);
  assert.doesNotThrow(() => normalizePipelineState(migrated));
  assert.equal(stagingIndependent.workerSummary, null);
  assert.equal(stagingIndependent.reviewerSummary, null);
  assert.equal(stagingIndependent.workerValidation, null);
  assert.equal(stagingIndependent.requiredChecks, null);
  assert.equal(stagingIndependent.validationMigrationPending, false);
  assert.doesNotThrow(() => normalizePipelineState(stagingIndependent));
});

test("rejects pending bootstrap correction without matching history", () => {
  const current = createPolishingState();
  assert.throws(
    () =>
      normalizePipelineState({
        ...current,
        pendingBootstrapCorrection: {
          attempt: 1,
          role: "worker",
          phase: "bootstrap",
          contract: "bootstrap",
          field: "result",
          constraint: "semantic-contract",
        },
      }),
    /pending bootstrap correction is inconsistent/u,
  );
});

test("rejects unoverridden terminal findings as completion evidence", async (t) => {
  const fixture = await createFixture(t);
  const completed = await fixture.run();
  const fingerprint = completed.pipelineState.reviewedFingerprint;

  assert.throws(
    () =>
      normalizePipelineState({
        ...completed.pipelineState,
        reviewResult: {
          ...completed.pipelineState.reviewResult,
          status: "FINDINGS",
        },
        previousFindings: reviewFindings("R1").findings,
        findingOverrides: [],
        reviewedFingerprint: fingerprint,
      }),
    /Completed polishing state is inconsistent/u,
  );
});

test("migrates incomplete paused and terminal version-2 checks fail closed", async (t) => {
  const fixture = await createFixture(t);
  const completed = await fixture.run();
  const cases = [
    {
      name: "paused BLOCKED check",
      workflowState: "WAITING_FOR_USER",
      incompleteStatus: "BLOCKED",
      migrationPending: true,
    },
    {
      name: "immutable terminal NOT_RUN check",
      workflowState: "FAILED",
      incompleteStatus: "NOT_RUN",
      migrationPending: false,
    },
  ];

  for (const migrationCase of cases) {
    await t.test(migrationCase.name, () => {
      const legacy = versionTwoFailedFinalizationState(
        completed.pipelineState,
        migrationCase,
      );
      const versionThree = migratePolishingStateV2({ pipelineState: legacy });
      const migrated = migratePolishingStateV3({
        pipelineState: versionThree,
      });

      assert.deepEqual(
        migrated.finalizationResult.checks.map(({ status }) => status),
        ["FAIL", "FAIL"],
      );
      assert.deepEqual(migrated.finalizationResult.checks[1].evidence, [
        "The legacy check did not complete.",
      ]);
      assert.equal(
        migrated.validationMigrationPending,
        migrationCase.migrationPending,
      );
      assert.doesNotThrow(() => normalizePipelineState(migrated, 27));
      const current = polishingPipeline.migrations[27]({
        pipelineState: migrated,
      });
      assert.equal(current.indexByteBaseline, null);
      assert.equal(current.priorStaging, "possible");
      assert.equal(current.noChangeCompletion, null);
      assert.deepEqual(current.finalizationResult, migrated.finalizationResult);
      assert.doesNotThrow(() => normalizePipelineState(current));
    });
  }
});

test("invalidates version-1 validation evidence before completed polishing resumes", async (t) => {
  const fixture = await createFixture(t, {
    reviewer: [
      bootstrapReady("Reviewer"),
      candidateApproved(),
      reviewApproved(),
      bootstrapReady("Migrating Reviewer"),
      candidateApproved(),
      reviewApproved(),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      {
        ...bootstrapReady("Invalid Migrating Worker"),
        requiredChecks: [
          { id: "C1", command: "npm test" },
          { id: "C2", command: "npm test" },
        ],
      },
      bootstrapReady("Migrating Worker"),
      reconciliationResolved(),
      finalizationPassed(),
    ],
  });
  const completed = await fixture.run();
  const migrated = migrateVersionOneState(
    versionOneState(completed.pipelineState),
  );

  assert.doesNotThrow(() => normalizePipelineState(migrated));
  assert.equal(migrated.workflowState, "REVIEW");
  assert.equal(migrated.finalizationResult, null);
  assert.equal(migrated.finalizedFingerprint, null);
  assert.equal(migrated.reviewResult, null);
  assert.equal(migrated.reviewedFingerprint, null);
  assert.equal(migrated.validationMigrationPending, true);

  await fixture.persistPipelineState(migrated);
  const revalidated = await fixture.run();
  assert.equal(revalidated.pipelineState.workflowState, "DONE");
  assert.equal(revalidated.pipelineState.validationMigrationPending, false);
  assert.equal(
    revalidated.pipelineState.finalizationGuidance.skillPath,
    ".agents/skills/finalization/SKILL.md",
  );
  assert.deepEqual(revalidated.pipelineState.bootstrapCorrections, [
    {
      attempt: 1,
      role: "worker",
      phase: "validation-migration",
      contract: "bootstrap",
      field: "requiredChecks",
      constraint: "unique-ids-and-commands",
    },
  ]);
  for (const role of ["worker", "reviewer"]) {
    const migrations = fixture.calls[role].filter(({ prompt }) =>
      prompt.includes("versioned-state migration checkpoint"),
    );
    assert.ok(migrations.length > 0);
    for (const { prompt } of migrations) {
      assert.match(
        prompt,
        /The frozen finalization skill or Markdown procedure is \.agents\/skills\/finalization\/SKILL\.md/u,
      );
      assert.match(prompt, /determine the owner and checkpoint/u);
      assert.match(prompt, /mandatory external acceptance, not a pipeline/u);
    }
  }
});

test("corrects staging-dependent validation-migration checks", async (t) => {
  const unsafeCommand = "git diff --cached --raw | sha256sum";
  const fixture = await createFixture(t, {
    reviewer: [
      bootstrapReady("Reviewer"),
      reviewApproved(),
      bootstrapReady("Migrating Reviewer"),
      reviewApproved(),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      {
        ...bootstrapReady("Invalid Migrating Worker"),
        requiredChecks: [{ id: "C1", command: unsafeCommand }],
      },
      bootstrapReady("Corrected Migrating Worker"),
      reconciliationResolved(),
      finalizationPassed(),
    ],
  });
  const completed = await fixture.run();
  const active = {
    ...completed.pipelineState,
    workflowState: "FINALIZE",
    finalizationResult: null,
    finalizedFingerprint: null,
    reviewResult: null,
    reviewedFingerprint: null,
  };
  const migrated = migratePolishingStateV5({
    pause: null,
    pipelineState: active,
  });
  await fixture.persistPipelineState(migrated);

  const revalidated = await fixture.run();

  assert.equal(revalidated.pipelineState.workflowState, "DONE");
  assert.deepEqual(revalidated.pipelineState.bootstrapCorrections, [
    {
      attempt: 1,
      role: "worker",
      phase: "validation-migration",
      contract: "bootstrap",
      field: "requiredChecks[0].command",
      constraint: "staging-independent-validation-command",
    },
  ]);
  assert.doesNotMatch(JSON.stringify(revalidated), /git diff --cached/u);
});

test("pauses on capacity exhaustion during validation migration", async (t) => {
  const capacityField = "validationInfrastructure";
  const fixture = await createFixture(t, {
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      bootstrapCapacityExhausted(capacityField),
    ],
  });
  const completed = await fixture.run();
  const migrated = migrateVersionOneState(
    versionOneState(completed.pipelineState),
  );
  await fixture.persistPipelineState(migrated);

  const paused = await fixture.run();
  const projected = polishingPipeline.projections.pause(paused);

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pipelineState.validationMigrationPending, true);
  assert.equal(paused.pipelineState.workerValidation, null);
  assert.deepEqual(paused.pipelineState.bootstrapCorrections, []);
  assert.equal(paused.pipelineState.pendingBootstrapCorrection, null);
  assert.equal(
    fixture.calls.worker.filter(({ prompt }) =>
      prompt.includes("versioned-state migration checkpoint"),
    ).length,
    1,
  );
  assert.deepEqual(projected, {
    reason: "bootstrap_inventory_capacity_exhausted",
    code: "ERR_BOOTSTRAP_INVENTORY_CAPACITY_EXHAUSTED",
    explanation: `The worker bootstrap reported that the complete ${capacityField} inventory exceeds the supported per-role limit of ${MAX_BOOTSTRAP_ITEMS} items. Increase the bounded Runner contract or reduce the validation-controlling surface, then start a new run.`,
    evidence: [
      "Bootstrap role: worker.",
      `Inventory field: ${capacityField}.`,
      `Per-role item limit: ${MAX_BOOTSTRAP_ITEMS}.`,
    ],
    resumeState: null,
    nextActions: [],
  });
});

test("persists repeated invalid validation-migration output as terminal", async (t) => {
  const unsafeCommand = "git diff --cached --check";
  const rejected = {
    ...bootstrapReady("Invalid Migrating Worker"),
    requiredChecks: [{ id: "C1", command: unsafeCommand }],
  };
  const fixture = await createFixture(t, {
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      rejected,
      rejected,
    ],
  });
  const completed = await fixture.run();
  const migrated = migrateVersionOneState(
    versionOneState(completed.pipelineState),
  );
  assert.throws(
    () => normalizePipelineState({ ...migrated, workflowState: "DONE" }),
    /validation migration is inapplicable/u,
  );
  await fixture.persistPipelineState(migrated);

  await assert.rejects(
    fixture.run(),
    (cause) => cause.code === "ERR_INVALID_POLISHING_OUTPUT",
  );
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.equal(
    fixture.currentRun.pipelineState.validationMigrationPending,
    true,
  );
  assert.deepEqual(fixture.currentRun.pause.diagnostic, {
    role: "worker",
    phase: "validation-migration",
    contract: "bootstrap",
    field: "requiredChecks[0].command",
    constraint: "staging-independent-validation-command",
  });
  assert.equal(fixture.currentRun.pipelineState.bootstrapCorrections.length, 1);
  assert.deepEqual(
    fixture.currentRun.pipelineState.pendingBootstrapCorrection,
    fixture.currentRun.pipelineState.bootstrapCorrections[0],
  );
  assert.doesNotMatch(
    JSON.stringify(fixture.currentRun),
    new RegExp(unsafeCommand, "u"),
  );

  const workerCalls = fixture.calls.worker.length;
  await fixture.recover();
  const terminal = await fixture.run();
  assert.equal(terminal.pipelineState.workflowState, "FAILED");
  assert.equal(fixture.calls.worker.length, workerCalls);
});

test("resumes an interrupted validation-migration Arbiter correction directly", async (t) => {
  let interrupted = false;
  const fixture = await createFixture(t, {
    onRoleRun(role, request) {
      if (
        role === "arbiter" &&
        request.prompt.includes("Make one read-only correction") &&
        !interrupted
      ) {
        interrupted = true;
        const error = new Error("Transient provider interruption.");
        error.code = "ERR_TEST_PROVIDER_INTERRUPTED";
        error.recoverable = true;
        throw error;
      }
    },
    reviewer: [
      bootstrapReady("Reviewer"),
      reviewApproved(),
      bootstrapReady("Migrating Reviewer"),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      bootstrapReady("Migrating Worker"),
      reconciliationDisagreement(),
      reconciliationResolved(),
      finalizationPassed(),
    ],
    arbiter: [{}, arbitrationResolved()],
  });
  const completed = await fixture.run();
  const migrated = migrateVersionOneState(
    versionOneState(completed.pipelineState),
  );
  await fixture.persistPipelineState(migrated);

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.deepEqual(paused.pipelineState.validationMigrationDisagreement, {
    description: "The roles selected different owning modules.",
    evidence: ["The summaries identify different existing boundaries."],
  });
  assert.deepEqual(
    paused.pipelineState.pendingBootstrapCorrection,
    paused.pipelineState.bootstrapCorrections[0],
  );

  await fixture.recover();
  const resumed = await fixture.run();
  assert.equal(resumed.pipelineState.workflowState, "DONE");
  assert.equal(resumed.pause, null);
  assert.equal(resumed.pipelineState.validationMigrationPending, false);
  assert.equal(resumed.pipelineState.validationMigrationDisagreement, null);
  assert.equal(resumed.pipelineState.pendingBootstrapCorrection, null);
  assert.equal(fixture.calls.arbiter.length, 3);
  assert.equal(
    fixture.calls.worker.filter(({ prompt }) =>
      prompt.includes(
        "Reconcile only the independently rediscovered validation requirements.",
      ),
    ).length,
    1,
  );
});

test("re-establishes validation before retrying a migrated finalization pause", async (t) => {
  const fixture = await createFixture(t, {
    reviewer: [
      bootstrapReady("Reviewer"),
      candidateApproved(),
      bootstrapReady("Migrating Reviewer"),
      candidateApproved(),
      reviewApproved(),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationBlocked(
        "The validation service is unavailable.",
        "The service endpoint refused the local connection.",
      ),
      bootstrapReady("Migrating Worker"),
      reconciliationResolved(),
      finalizationPassed(),
    ],
  });
  const paused = await fixture.run();
  const migrated = migrateVersionOneState(
    versionOneState(paused.pipelineState),
  );
  await fixture.persistPipelineState(migrated);

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.validationMigrationPending, false);
  assert.ok(
    fixture.calls.worker.some(({ prompt }) =>
      prompt.includes("versioned-state migration checkpoint"),
    ),
  );
});

test("invalidates migrated findings before applying an override", async (t) => {
  const fixture = await createFixture(t, {
    settings: { ...SETTINGS, maxSameFindingRounds: 1 },
    reviewer: [
      bootstrapReady("Reviewer"),
      reviewFindings(),
      reviewFindings(),
      bootstrapReady("Migrating Reviewer"),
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
      bootstrapReady("Migrating Worker"),
      reconciliationResolved(),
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
  const migrated = migrateVersionOneState(
    versionOneState(paused.pipelineState),
  );
  await fixture.persistPipelineState(migrated);

  const completed = await fixture.run({
    type: "override-finding",
    findingId: "R1",
  });

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.deepEqual(completed.pipelineState.findingOverrides, []);
  assert.equal(completed.pipelineState.validationMigrationPending, false);
});

test("rejects dispute settings that cannot fit bounded durable history", () => {
  const maximumSettings = {
    ...SETTINGS,
    maxDisputesPerFinding: MAX_DISPUTES_PER_FINDING,
  };
  assert.doesNotThrow(() => assertSettings(maximumSettings));
  assert.equal(
    polishingPipeline.settings.maxDisputesPerFinding.validate(
      MAX_DISPUTES_PER_FINDING,
    ),
    true,
  );

  const unrepresentable = MAX_DISPUTES_PER_FINDING + 1;
  assert.throws(
    () =>
      assertSettings({
        ...SETTINGS,
        maxDisputesPerFinding: unrepresentable,
      }),
    /must not exceed/u,
  );
  assert.equal(
    polishingPipeline.settings.maxDisputesPerFinding.validate(unrepresentable),
    false,
  );
});

test("rejects and refuses to recover inconsistent correction progress", async (t) => {
  const oversizedSessionId = "a".repeat(1_024);
  const fixture = await createRealStoreFixture(t, {
    arbiter: [findingArbitration("WORKER_CORRECT")],
    sessionIdForRole: (role) =>
      role === "arbiter" ? oversizedSessionId : undefined,
  });
  const initial = fixture.currentRun;

  for (const pipelineState of [
    { ...initial.pipelineState, pendingCorrection: true },
    { ...initial.pipelineState, additionalFixRounds: 1 },
    {
      ...initial.pipelineState,
      stagnationArbitrationUsed: true,
    },
  ]) {
    assert.throws(
      () => assertRun({ ...initial, pipelineState }),
      /Polishing (pending correction|preflight|stagnation arbitration)/u,
    );
  }

  const completed = await fixture.run();
  assert.throws(
    () =>
      assertRun({
        ...completed,
        pipelineState: {
          ...completed.pipelineState,
          finalizationGuidance: {
            ...completed.pipelineState.finalizationGuidance,
            decisionFingerprint: "0".repeat(64),
          },
        },
      }),
    /finalization guidance is invalid/u,
  );
  assert.throws(
    () =>
      assertRun({
        ...completed,
        pipelineState: {
          ...completed.pipelineState,
          validationInfrastructure: ["package.json"],
        },
      }),
    /omits frozen finalization guidance/u,
  );
  assert.throws(
    () =>
      assertRun({
        ...completed,
        counters: {
          ...completed.counters,
          fixRounds: 1,
          correctionRounds: 1,
        },
      }),
    /persisted progress is invalid/u,
  );
  assert.throws(
    () =>
      assertRun({
        ...completed,
        pipelineState: {
          ...completed.pipelineState,
          correctionHistory: [
            {
              round: 1,
              fingerprint: completed.pipelineState.reviewedFingerprint,
              finalizationIssueIds: [],
              findingIds: [],
            },
          ],
        },
      }),
    /correction history entry is invalid/u,
  );

  const inconsistentState = {
    ...completed.pipelineState,
    workflowState: "RESOLVE_FINDINGS",
    reviewedFingerprint: hash("different reviewed content"),
  };
  assert.throws(
    () => assertRun({ ...completed, pipelineState: inconsistentState }),
    /finalization progress is inconsistent/u,
  );

  const differentFingerprint = hash("different completed content");
  const mismatchedCompletion = {
    ...completed.pipelineState,
    finalizationResult: {
      ...completed.pipelineState.finalizationResult,
      fingerprint: differentFingerprint,
    },
    finalizedFingerprint: differentFingerprint,
    reviewResult: {
      ...completed.pipelineState.reviewResult,
      fingerprint: differentFingerprint,
    },
    reviewedFingerprint: differentFingerprint,
  };
  assert.throws(
    () => assertRun({ ...completed, pipelineState: mismatchedCompletion }),
    /content fingerprints are inconsistent/u,
  );

  const pausedState = {
    ...completed.pipelineState,
    workflowState: "WAITING_FOR_USER",
  };
  const pause = {
    reason: "fix_limit_reached",
    fixRounds: completed.counters.fixRounds,
    resumeState: "RESOLVE_FINDINGS",
  };
  assert.throws(
    () => assertRun({ ...completed, pause, pipelineState: pausedState }),
    /persisted progress is invalid|finding resolution has no blockers/u,
  );

  const finding = reviewFindings().findings[0];
  const pendingDispute = {
    findingId: finding.id,
    reason: "Repository evidence still disputes the finding.",
    evidence: ["The complete evidence must survive recovery."],
  };
  const baseState = {
    ...completed.pipelineState,
    workflowState: "RESOLVE_FINDINGS",
    reviewResult: {
      ...completed.pipelineState.reviewResult,
      status: "FINDINGS",
    },
    findings: [finding],
    pendingDisputes: [pendingDispute],
    disputeCounts: { [finding.id]: 2 },
    disputeHistory: [],
  };

  assert.throws(
    () => assertRun({ ...completed, pipelineState: baseState }),
    /dispute progress is invalid/u,
  );

  const firstAttempt = {
    findingId: finding.id,
    attempt: 1,
    direction: "UPHOLD",
    workerReason: pendingDispute.reason,
    workerEvidence: pendingDispute.evidence,
    reviewerReason: "The finding remains valid.",
    reviewerEvidence: [],
  };
  const secondAttempt = {
    ...firstAttempt,
    attempt: 2,
  };
  const exhaustedDisputeState = {
    ...baseState,
    pendingDisputes: [],
    disputeHistory: [firstAttempt, secondAttempt],
  };
  const contradictoryDisputeState = {
    ...exhaustedDisputeState,
    pendingDisputes: [
      {
        ...pendingDispute,
        reason: "Contradictory Worker evidence.",
      },
    ],
  };

  for (const pipelineState of [
    exhaustedDisputeState,
    contradictoryDisputeState,
  ]) {
    assert.throws(
      () => assertRun({ ...completed, pipelineState }),
      /dispute progress is invalid/u,
    );
    await fixture.persistPipelineState(pipelineState);
    await fixture.recover();
    await assert.rejects(fixture.run(), /dispute progress is invalid/u);
  }

  assert.throws(
    () =>
      assertRun({
        ...completed,
        pipelineState: {
          ...baseState,
          pendingDisputes: [],
          disputeCounts: { [finding.id]: 1 },
          disputeHistory: [firstAttempt],
          findingArbitrations: [
            {
              findingId: finding.id,
              direction: "REVIEWER_CORRECT",
              rationale: "The finding is supported by repository evidence.",
            },
          ],
        },
      }),
    /arbitration history is incomplete/u,
  );

  const detail = "x".repeat(3_900);
  const findings = Array.from({ length: 32 }, (_, index) => ({
    id: `R${index + 1}`,
    file: `src/${"f".repeat(3_900)}-${index + 1}.js`,
    problem: detail,
    reason: detail,
    suggestedAction: detail,
  }));
  const disputeCounts = Object.fromEntries(findings.map(({ id }) => [id, 2]));
  const disputeHistory = findings.flatMap(({ id }) =>
    [1, 2].map((attempt) => ({
      findingId: id,
      attempt,
      direction: "UPHOLD",
      workerReason: "The Worker disputed the finding.",
      workerEvidence: ["Worker evidence."],
      reviewerReason: "The Reviewer upheld the finding.",
      reviewerEvidence: [],
    })),
  );
  const pipelineState = {
    ...completed.pipelineState,
    workflowState: "RESOLVE_FINDINGS",
    reviewResult: {
      ...completed.pipelineState.reviewResult,
      status: "FINDINGS",
    },
    findings,
    previousFindings: findings,
    disputeCounts,
    disputeHistory,
    findingArbitrations: findings.map(({ id }) => ({
      findingId: id,
      direction: "REVIEWER_CORRECT",
      rationale: detail,
    })),
  };
  const oversizedRun = { ...completed, pipelineState };

  assert.ok(Buffer.byteLength(JSON.stringify(oversizedRun)) > 1024 * 1024);
  assert.doesNotThrow(() => assertRun(oversizedRun));

  const nearCapacityDetail = "n".repeat(3_500);
  const nearCapacityEvidence = "e".repeat(3_900);
  const nearCapacityFindings = Array.from({ length: 32 }, (_, index) => ({
    id: `R${index + 1}`,
    file: `src/${"f".repeat(3_500)}-${index + 1}.js`,
    problem: nearCapacityDetail,
    reason: nearCapacityDetail,
    suggestedAction: nearCapacityDetail,
  }));
  const nearCapacityDispute = {
    findingId: "R1",
    reason: nearCapacityEvidence,
    evidence: [nearCapacityEvidence, nearCapacityEvidence],
  };
  const nearCapacityHistory = [1, 2].map((attempt) => ({
    findingId: "R1",
    attempt,
    direction: "UPHOLD",
    workerReason: nearCapacityDispute.reason,
    workerEvidence: nearCapacityDispute.evidence,
    reviewerReason: nearCapacityEvidence,
    reviewerEvidence: [nearCapacityEvidence, nearCapacityEvidence],
  }));
  const nearCapacityBase = {
    ...completed.pipelineState,
    workflowState: "RESOLVE_FINDINGS",
    reviewResult: {
      ...completed.pipelineState.reviewResult,
      status: "FINDINGS",
    },
    backendVersions: {
      ...completed.pipelineState.backendVersions,
      arbiter: "fake-1.0.0",
    },
    findings: nearCapacityFindings,
    previousFindings: nearCapacityFindings,
    pendingDisputes: [nearCapacityDispute],
    disputeCounts: { R1: 2 },
    disputeHistory: nearCapacityHistory,
    findingArbitrations: [],
    workerSummary: "",
  };
  const targetBytes = MAX_DURABLE_RUN_BYTES - 256;
  const paddedChildren = [...fixture.currentRun.sessionLineage.children];
  const paddingChild = (index) => ({
    role: "reviewer",
    sessionId: `padding-${String(index).padStart(5, "0")}-${"界".repeat(1000)}`,
  });
  const sessionEntryBytes =
    Buffer.byteLength(JSON.stringify(paddingChild(0))) + 1;
  const initialBytes = Buffer.byteLength(
    JSON.stringify({ ...fixture.currentRun, pipelineState: nearCapacityBase }),
  );
  const childCount = Math.floor(
    (targetBytes - initialBytes - 10_000) / sessionEntryBytes,
  );
  for (let index = 0; index < childCount; index += 1) {
    paddedChildren.push(paddingChild(index));
  }
  const paddedRun = {
    ...fixture.currentRun,
    sessionLineage: {
      ...fixture.currentRun.sessionLineage,
      children: paddedChildren,
    },
  };
  const baseBytes = Buffer.byteLength(
    JSON.stringify({ ...paddedRun, pipelineState: nearCapacityBase }),
  );
  const paddingLength = targetBytes - baseBytes;
  assert.ok(paddingLength > 0 && paddingLength <= 20_000);
  const nearCapacityState = {
    ...nearCapacityBase,
    workerSummary: "w".repeat(paddingLength),
  };
  const nearCapacityRun = {
    ...paddedRun,
    pipelineState: nearCapacityState,
  };
  assert.doesNotThrow(() => assertRun(nearCapacityRun));
  assert.throws(
    () =>
      assertRun({
        ...nearCapacityRun,
        revision: nearCapacityRun.revision + 1,
        sessionLineage: {
          ...nearCapacityRun.sessionLineage,
          children: [
            ...nearCapacityRun.sessionLineage.children,
            { role: "arbiter", sessionId: oversizedSessionId },
          ],
        },
      }),
    /durable size budget/u,
  );

  const retainedRun = fixture.currentRun;
  const attemptedChildren = [];
  await assert.rejects(
    runPolishing({
      run: nearCapacityRun,
      runtime: {
        ...fixture.runtime,
        async startAgentTurn(activeTurn) {
          return { ...nearCapacityRun, activeTurn };
        },
        async finishAgentTurn() {
          return nearCapacityRun;
        },
        async recordChildSession(child) {
          attemptedChildren.push(child);
          throw new Error("Unexpected session publication.");
        },
        async transition(patch) {
          assertRun({ ...nearCapacityRun, ...patch });
          throw new Error("Unexpected transition.");
        },
      },
      settings: SETTINGS,
    }),
    /durable size budget/u,
  );
  assert.equal(attemptedChildren.length, 0);
  assert.equal(fixture.currentRun, retainedRun);
});

test("preflights digit-boundary transition growth before persistence", async (t) => {
  const fixture = await createFixture(t, {
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      { ...polishingCompleted(), summary: "." },
    ],
  });
  const completed = await fixture.run();
  const pipelineState = {
    ...completed.pipelineState,
    workflowState: "POLISH",
    resolvedSummary: ".",
    polishSummary: null,
    finalizationResult: null,
    finalizedFingerprint: null,
    reviewResult: null,
    reviewedFingerprint: null,
  };
  const targetPipelineState = {
    ...pipelineState,
    workflowState: "FINALIZE",
    polishSummary: ".",
  };
  const paddingChildren = [];
  const buildTargetRun = (resolvedSummary) => ({
    ...completed,
    revision: 9,
    sessionLineage: {
      ...completed.sessionLineage,
      children: [...completed.sessionLineage.children, ...paddingChildren],
    },
    pipelineState: {
      ...targetPipelineState,
      resolvedSummary,
    },
  });

  let targetRun = buildTargetRun(".");
  const paddingEntry = (index) => ({
    role: "reviewer",
    sessionId: `padding-${String(index).padStart(5, "0")}-${"界".repeat(1000)}`,
  });
  const entryBytes = Buffer.byteLength(JSON.stringify(paddingEntry(0))) + 1;
  const count = Math.floor(
    (MAX_DURABLE_RUN_BYTES -
      Buffer.byteLength(JSON.stringify(targetRun)) -
      10_000) /
      entryBytes,
  );
  for (let index = 0; index < count; index += 1)
    paddingChildren.push(paddingEntry(index));
  targetRun = buildTargetRun(".");
  const remainingBytes =
    MAX_DURABLE_RUN_BYTES - Buffer.byteLength(JSON.stringify(targetRun));
  const resolvedSummary = "r".repeat(remainingBytes + 1);
  targetRun = buildTargetRun(resolvedSummary);

  assert.equal(
    Buffer.byteLength(JSON.stringify(targetRun)),
    MAX_DURABLE_RUN_BYTES,
  );
  assert.doesNotThrow(() => assertRun(targetRun));
  assert.throws(
    () => assertRun({ ...targetRun, revision: 10 }),
    /durable size budget/u,
  );

  const nearCapacityRun = {
    ...targetRun,
    pipelineState: {
      ...pipelineState,
      resolvedSummary,
    },
  };
  assert.doesNotThrow(() => assertRun(nearCapacityRun));
  const attemptedTransitions = [];
  await assert.rejects(
    runPolishing({
      run: nearCapacityRun,
      runtime: {
        ...fixture.runtime,
        async startAgentTurn(activeTurn) {
          return {
            ...nearCapacityRun,
            activeTurn,
            revision: nearCapacityRun.revision + 1,
          };
        },
        async transition(patch) {
          attemptedTransitions.push(patch);
          return {
            ...nearCapacityRun,
            ...patch,
            revision: nearCapacityRun.revision + 1,
          };
        },
      },
      settings: SETTINGS,
    }),
    /durable size budget/u,
  );
  assert.deepEqual(attemptedTransitions, []);
  assert.equal(fixture.currentRun, completed);
});

test("normalizes legacy polishing state to the default artifact root", () => {
  const legacySettings = { ...SETTINGS };
  delete legacySettings.finalization;
  const state = {
    ...createPolishingState({ settings: SETTINGS }),
    settings: legacySettings,
  };
  delete state.artifactRoot;

  const normalized = normalizePipelineState(state);
  assert.equal(normalized.artifactRoot, "LOCAL_ARTIFACTS");
  assert.equal(normalized.settings.finalization, "auto");
});

test("finding-resolution reasons follow the strict plain-text contract", () => {
  const blockers = [{ id: "R7" }];
  const resolved = (reason) => ({
    status: "RESOLVED",
    decisions: [{ id: "R7", decision: "FIX", reason, evidence: [] }],
    reason: "",
    question: "",
    options: [],
    whyBlocked: "",
    evidence: [],
  });
  const valid = resolved("Applied the requested correction.");
  assert.equal(matchesSchemaSubset(FINDING_RESOLUTION_SCHEMA, valid), true);
  assert.deepEqual(normalizeResolutionResult(valid, blockers, new Set()), {
    status: "RESOLVED",
    decisions: valid.decisions,
  });
  assert.deepEqual(FINDING_RESOLUTION_SCHEMA.properties.reason, {
    type: "string",
    maxLength: 4000,
  });

  const multiline = "Applied sentinel-value.\nSecond line.";
  assert.equal(
    matchesSchemaSubset(FINDING_RESOLUTION_SCHEMA, resolved(multiline)),
    false,
  );
  for (const reason of ["", multiline]) {
    assert.throws(
      () => normalizeResolutionResult(resolved(reason), blockers, new Set()),
      (error) => {
        assert.equal(error.code, "ERR_INVALID_POLISHING_OUTPUT");
        assert.deepEqual(
          { ...error.diagnostic },
          {
            field: "decisions[0].reason",
            constraint: "nonempty-plain-text-up-to-4000-characters",
          },
        );
        for (const text of [error.message, JSON.stringify(error.diagnostic)]) {
          assert.equal(text.includes("sentinel-value"), false);
          assert.equal(text.includes("R7"), false);
        }
        return true;
      },
    );
  }
});

test("stagnation rationale follows the strict plain-text contract", () => {
  const pipelineState = { findings: [{ id: "R7" }] };
  const directed = (rationale) => ({
    direction: "CONTINUE_FIXES",
    rationale,
    findingIds: [],
    question: "",
    options: [],
    whyBlocked: "",
    evidence: [],
  });
  const valid = directed("Continue the current correction loop.");
  assert.equal(matchesSchemaSubset(STAGNATION_SCHEMA, valid), true);
  assert.deepEqual(normalizeStagnationResult(valid, pipelineState), {
    direction: "CONTINUE_FIXES",
    rationale: "Continue the current correction loop.",
    findingIds: [],
  });
  assert.deepEqual(STAGNATION_SCHEMA.properties.rationale, {
    type: "string",
    maxLength: 4000,
    minLength: 1,
    pattern: "^[^\\u0000-\\u001f\\u007f-\\u009f\\u2028\\u2029]+$",
  });

  const multiline = "Continue with sentinel-value.\nSecond line.";
  const whitespace = "   ";
  assert.equal(
    matchesSchemaSubset(STAGNATION_SCHEMA, directed(multiline)),
    false,
  );
  assert.equal(
    matchesSchemaSubset(STAGNATION_SCHEMA, directed(whitespace)),
    true,
  );
  for (const rationale of [multiline, whitespace]) {
    assert.throws(
      () => normalizeStagnationResult(directed(rationale), pipelineState),
      (error) => {
        assert.equal(error.code, "ERR_INVALID_POLISHING_OUTPUT");
        assert.deepEqual(
          { ...error.diagnostic },
          {
            field: "rationale",
            constraint: "nonempty-plain-text-up-to-4000-characters",
          },
        );
        for (const text of [error.message, JSON.stringify(error.diagnostic)]) {
          assert.equal(text.includes("sentinel-value"), false);
        }
        return true;
      },
    );
  }

  const { evidence: _evidence, ...missing } = valid;
  for (const malformed of [missing, { ...valid, extra: "sentinel-value" }]) {
    assert.throws(
      () => normalizeStagnationResult(malformed, pipelineState),
      (error) => {
        assert.equal(error.code, "ERR_INVALID_POLISHING_OUTPUT");
        assert.deepEqual(
          { ...error.diagnostic },
          { field: "result", constraint: "exact-field-set" },
        );
        assert.equal(error.message.includes("sentinel-value"), false);
        return true;
      },
    );
  }
});

async function exhaustedResolutionRun(t, onRestatement) {
  const invalid = resolution("FIX", "R1");
  invalid.decisions[0].reason = "";
  const fixture = await createFixture(t, {
    onRoleRun(_role, request) {
      if (
        request.schema === FINDING_RECOVERY_SCHEMA &&
        request.access === "read-only"
      )
        onRestatement?.(fixture.currentRun);
    },
    reviewer: [
      bootstrapReady("Reviewer"),
      candidateApproved(),
      reviewFindings("R1"),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      invalid,
      invalid,
    ],
  });
  const run = await fixture.run();
  assert.equal(run.pause.reason, "resolution_output_invalid");
  return run;
}

test("version 20 migrates pending and terminal runs without inferring a report checkpoint", async (t) => {
  const run = await exhaustedResolutionRun(t);
  const completed = await (await createFixture(t)).run();
  const pending = {
    ...run.pipelineState,
    workflowState: "RESOLVE_FINDINGS",
    resolutionCorrection: null,
  };
  for (const state of [
    pending,
    { ...pending, workflowState: "FAILED" },
    completed.pipelineState,
  ]) {
    const legacy = { ...state };
    delete legacy.resolutionCorrection;
    const migrated = migratePolishingStateV19({ pipelineState: legacy });
    assert.deepEqual(migrated, state);
    assert.ok(Object.isFrozen(migrated));
    assert.doesNotThrow(() => normalizePipelineState(migrated));
  }
  assert.throws(() =>
    assertRun({
      ...completed,
      pipelineStateVersion: polishingPipeline.stateVersion + 1,
    }),
  );
});

test("finding-resolution correction checkpoints and pauses stay strictly bound", async (t) => {
  let restating;
  const run = await exhaustedResolutionRun(t, (checkpoint) => {
    restating = checkpoint;
  });
  assert.ok(restating);
  assert.doesNotThrow(() => polishingPipeline.workflow.validateRun(restating));
  assert.equal(restating.pause, null);
  assert.deepEqual(restating.activeTurn, {
    role: "worker",
    phase: "resolve-findings",
  });
  assert.equal(restating.pipelineState.priorStaging, null);
  assert.equal(restating.pipelineState.pendingEdit, null);
  assert.equal(restating.pipelineState.pendingClarificationAppend, null);
  assert.equal(restating.pipelineState.polishReportRestatement, null);
  assert.equal(
    restating.pipelineState.resolutionCorrection.stage,
    "correcting",
  );
  assert.equal(polishingPipeline.quiescentCheckpoint(restating), false);
  const correction = run.pipelineState.resolutionCorrection;
  assert.equal(correction.stage, "exhausted");
  assert.deepEqual(correction.diagnostics, [
    {
      field: "decisions[0].reason",
      constraint: "nonempty-plain-text-up-to-4000-characters",
    },
  ]);
  assert.doesNotThrow(() => assertRun(run));
  const withCorrection = (patch, pipelineState = {}, base = correction) => ({
    ...run,
    pipelineState: {
      ...run.pipelineState,
      ...pipelineState,
      resolutionCorrection: { ...base, ...patch },
    },
  });
  // Only a consumed restatement records where its read-only turn started.
  const unconsumed = { ...correction };
  delete unconsumed.restatementStartedAfter;
  const decision = {
    decision: {
      question: "Which neutral variant applies?",
      options: [],
      whyBlocked: "Both variants remain valid.",
      evidence: ["No repository convention selects one."],
    },
    number: 1,
    expectedHash: hash("expected transcript"),
    resultHash: null,
  };
  const correcting = (productDecision) =>
    withCorrection(
      { stage: "correcting", productDecision },
      { workflowState: "RESOLVE_FINDINGS" },
    ).pipelineState;
  assert.doesNotThrow(() => normalizePipelineState(correcting(decision)));
  const invoking = (patch = {}, pipelineState = {}) => ({
    ...withCorrection(
      {
        stage: "invoking",
        contentChanged: null,
        candidate: null,
        attempts: 0,
        diagnostics: [],
        ...patch,
      },
      { workflowState: "RESOLVE_FINDINGS", ...pipelineState },
      unconsumed,
    ),
    pause: null,
  });
  const earlierRound = { beforeFingerprint: hash("earlier round content") };
  assert.doesNotThrow(() => assertRun(invoking()));
  // A classified retry keeps the round's content after a charged partial write.
  assert.doesNotThrow(() =>
    assertRun(invoking(earlierRound, { pendingCorrection: true })),
  );
  for (const invalid of [
    invoking(earlierRound),
    invoking({ candidate: correction.candidate }),
    invoking({ contentChanged: false }),
    invoking({ diagnostics: correction.diagnostics }),
    invoking({ attempts: 1, additionalAttempts: 1 }),
    invoking({ restatementStartedAfter: correction.restatementStartedAfter }),
  ]) {
    assert.throws(() => assertRun(invalid), /resolution correction/u);
  }
  const lazy = {
    ...run.pipelineState,
    settings: { ...run.pipelineState.settings, mode: "lazy" },
    backendVersions: { worker: run.pipelineState.backendVersions.worker },
    reviewerSummary: null,
    reviewerValidation: null,
  };
  assert.doesNotThrow(() =>
    normalizePipelineState({ ...lazy, resolutionCorrection: null }),
  );
  assert.throws(
    () => normalizePipelineState(lazy),
    /finding-resolution correction is invalid/u,
  );
  for (const invalid of [
    withCorrection({ schemaVersion: 1 }),
    withCorrection({ unexpected: true }),
    withCorrection({ stage: "unknown" }),
    withCorrection({ stage: "ready" }),
    withCorrection({ attempts: 2 }),
    withCorrection({ fixCharged: true }),
    withCorrection({ contentChanged: true }),
    withCorrection({ access: "read-only" }),
    withCorrection({ budgetExhausted: null }),
    withCorrection({ budgetExhausted: 0 }),
    withCorrection({ access: "read-only", budgetExhausted: 1 }),
    withCorrection({ blockers: [] }),
    withCorrection({ diagnostics: [] }),
    withCorrection({
      diagnostics: [{ field: "decisions[0].reason", constraint: "raw value" }],
    }),
    withCorrection({ productDecision: decision }),
    {
      ...withCorrection({}, { workflowState: "RESOLVE_FINDINGS" }),
      pause: null,
    },
    { ...run, pause: { ...run.pause, evidence: [] } },
    {
      ...run,
      pause: { ...run.pause, resumeState: "REVIEW" },
    },
    withCorrection({ stage: "blocked" }, {}),
  ]) {
    assert.throws(() => assertRun(invalid), /resolution|correction/u);
  }
  for (const productDecision of [
    { ...decision, number: 0 },
    { ...decision, resultHash: decision.expectedHash },
    { ...decision, decision: { ...decision.decision, question: "" } },
    { ...decision, unexpected: true },
  ]) {
    assert.throws(() => normalizePipelineState(correcting(productDecision)));
  }
  assert.throws(() =>
    assertRun({
      ...withCorrection({ stage: "blocked" }),
      pause: {
        reason: "environment_blocked",
        explanation: "The report cannot be established.",
        evidence: ["The repository lacks the original disposition."],
        resumeState: "REVIEW",
      },
    }),
  );
});

test("finding-resolution correction diagnostics keep only bounded source identities", () => {
  for (const diagnostic of [
    { field: "result", constraint: "interrupted-response" },
    { field: "status", constraint: "resolution-status" },
    {
      field: "options[15]",
      constraint: "nonempty-plain-text-up-to-4000-characters",
    },
    {
      field: "decisions[31].evidence[31]",
      constraint: "nonempty-plain-text-up-to-4000-characters",
    },
    { field: "decisions", constraint: "every-current-blocker-exactly-once" },
  ]) {
    assert.deepEqual(resolutionCorrectionDiagnostic(diagnostic), diagnostic);
  }
  for (const diagnostic of [
    null,
    {
      field: "decisions[32].reason",
      constraint: "nonempty-plain-text-up-to-4000-characters",
    },
    {
      field: "options[16]",
      constraint: "nonempty-plain-text-up-to-4000-characters",
    },
    { field: "summary", constraint: "empty-string" },
    { field: "decisions[0].reason", constraint: "interrupted-response" },
    { field: "result", constraint: "The provider rejected R7." },
  ]) {
    assert.deepEqual(resolutionCorrectionDiagnostic(diagnostic), {
      field: "result",
      constraint: "semantic-contract",
    });
  }
  const facts = { blockers: [{ id: "R7" }], nonDisputableIds: [] };
  const resolved = resolution("FIX", "R7");
  assert.deepEqual(classifyResolutionResult(resolved, facts), []);
  resolved.decisions[0].reason = "First line.\nSecond line.";
  assert.deepEqual(classifyResolutionResult(resolved, facts), [
    {
      field: "decisions[0].reason",
      constraint: "nonempty-plain-text-up-to-4000-characters",
    },
  ]);
});

test("version 22 migrates append absence without inferring replay authority", () => {
  const current = createPolishingState();
  const legacy = structuredClone(current);
  delete legacy.pendingClarificationAppend;
  assert.throws(() => normalizePipelineState(legacy), {
    code: "ERR_INVALID_POLISHING_STATE",
  });
  const migrated = polishingPipeline.migrations[22]({ pipelineState: legacy });
  assert.deepEqual(migrated, current);
  assert.equal(migrated.pendingClarificationAppend, null);
  assert.doesNotThrow(() => normalizePipelineState(migrated));
  for (const pendingClarificationAppend of [null, {}, { kind: "questions" }]) {
    assert.throws(
      () =>
        polishingPipeline.migrations[22]({
          pipelineState: { ...legacy, pendingClarificationAppend },
        }),
      { code: "ERR_POLISHING_WORKFLOW" },
    );
  }
});

test("legacy clarification ownership is explicit and preflight-paused state never selects current resources", () => {
  const current = createPolishingState();
  const { clarificationRoot: _root, ...legacy } = current;
  assert.throws(() => normalizePipelineState(legacy));
  const migration = polishingPipeline.migrations[23];
  const saved = structuredClone(legacy);
  assert.deepEqual(migration({ pipelineState: legacy }), current);
  assert.deepEqual(legacy, saved);
  assert.throws(() => migration({ pipelineState: current }));
  for (const clarificationRoot of [
    "relative",
    "/workspace/../other",
    3,
    undefined,
  ])
    assert.throws(() =>
      normalizePipelineState({ ...current, clarificationRoot }),
    );
  assert.throws(() =>
    createPolishingState({
      clarificationRoot: "/infrastructure",
      artifactPath: "/elsewhere/LOCAL_ARTIFACTS",
    }),
  );
});

for (const version of [23, 24]) {
  test(`v${version} stagnation append migrates directly to v26 for cold replay`, async (t) => {
    const fixture = await createFixture(t);
    const stateRoot = join(fixture.taskPath, "..", "migration-state");
    const store = createRunStore({ stateRoot });
    const {
      stagnationCorrection: _,
      clarificationRoot,
      indexByteBaseline: _indexBytes,
      priorStaging: _priorStaging,
      noChangeCompletion: _noChange,
      ...versionState
    } = fixture.currentRun.pipelineState;
    const legacyState =
      version === 23 ? versionState : { ...versionState, clarificationRoot };
    const {
      state: created,
      lease,
      directoryPath,
    } = await store.createRun({
      pipelineId: "polishing",
      pipelineStateVersion: version,
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      roles: fixture.currentRun.roles,
      pipelineState: legacyState,
    });
    try {
      const append = {
        kind: "product-decision",
        questions: [],
        decision: {
          question: "Which behavior applies?",
          options: ["Variant A", "Variant B"],
          whyBlocked: "Both behaviors remain valid.",
          evidence: ["No convention chooses a variant."],
        },
        number: 1,
        expectedHash: hash("prior"),
        resultHash: hash("published"),
        checkpoint: {
          workflowState: "RESOLVE_FINDINGS",
          suspendedState: "BOOTSTRAP",
          infrastructureFingerprint: null,
          fingerprint: appendCheckpointFingerprint(created, "RESOLVE_FINDINGS"),
          workReport: {
            phase: "ARBITRATE_STAGNATION",
            arbitration: {
              direction: "PRODUCT_DECISION_REQUIRED",
              rationale: "A product decision is required.",
            },
          },
        },
      };
      const previous = await store.transitionRun(lease, {
        pipelineState: { ...legacyState, pendingClarificationAppend: append },
      });
      const migrateToCurrent = (run) => {
        let chained = run;
        while (chained.pipelineStateVersion < 26) {
          const step = chained.pipelineStateVersion;
          chained = {
            ...chained,
            pipelineStateVersion: step + 1,
            pipelineState: polishingPipeline.migrations[step](chained),
          };
        }
        return chained;
      };
      assert.throws(
        () =>
          migrateToCurrent({
            ...previous,
            pipelineState: {
              ...previous.pipelineState,
              pendingClarificationAppend: {
                ...append,
                checkpoint: {
                  ...append.checkpoint,
                  fingerprint: hash("tampered"),
                },
              },
            },
          }),
        /Legacy clarification append checkpoint changed/u,
      );
      const chained = migrateToCurrent(previous);
      const migrated = chained.pipelineState;
      const { checkpoint: rebound, ...payload } =
        migrated.pendingClarificationAppend;
      const { checkpoint: original, ...originalPayload } = append;
      assert.deepEqual(payload, originalPayload);
      assert.deepEqual(rebound, {
        ...original,
        fingerprint: appendCheckpointFingerprint(chained, "RESOLVE_FINDINGS"),
      });
      const current = await store.migrateRun(
        lease,
        { pipelineStateVersion: 26, pipelineState: migrated },
        {
          activity: {
            actor: "runner",
            phase: "runtime",
            kind: "migrated",
            message: "Migrated polishing state.",
          },
        },
      );
      assert.equal(current.pipelineStateVersion, 26);
      assert.deepEqual(
        await createRunStore({ stateRoot }).loadRun(created.runId),
        current,
      );

      const path = join(directoryPath, "events.jsonl");
      const statePath = join(directoryPath, "state.json");
      const source = await readFile(path, "utf8");
      const stateSource = await readFile(statePath, "utf8");
      const events = source.trimEnd().split("\n").map(JSON.parse);
      const event = events.at(-1);
      const substituted = {
        ...event.state,
        pipelineState: {
          ...migrated,
          pendingClarificationAppend: {
            ...migrated.pendingClarificationAppend,
            number: 2,
          },
        },
      };
      await writeFile(
        path,
        `${[...events.slice(0, -1), { ...event, state: substituted }]
          .map((record) => JSON.stringify(record))
          .join("\n")}\n`,
      );
      await writeFile(statePath, `${JSON.stringify(substituted)}\n`);
      await assert.rejects(
        createRunStore({ stateRoot }).loadRun(created.runId),
        { code: "ERR_INVALID_EVENT_LOG" },
      );
      await writeFile(path, source);
      await writeFile(statePath, stateSource);
    } finally {
      await lease.release();
    }
  });
}

test("v25 polishing append migration rebinds the exact intent for cold replay", async (t) => {
  const fixture = await createFixture(t);
  const stateRoot = join(fixture.taskPath, "..", "migration-state");
  const store = createRunStore({ stateRoot });
  const {
    stagnationCorrection: _,
    indexByteBaseline: _indexBytes,
    priorStaging: _priorStaging,
    noChangeCompletion: _noChange,
    ...legacyState
  } = fixture.currentRun.pipelineState;
  const {
    state: created,
    lease,
    directoryPath,
  } = await store.createRun({
    pipelineId: "polishing",
    pipelineStateVersion: 25,
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    roles: fixture.currentRun.roles,
    pipelineState: legacyState,
  });
  try {
    const append = {
      kind: "questions",
      questions: [
        {
          question: "Which behavior applies?",
          whyItMatters: "The result differs.",
        },
      ],
      decision: null,
      number: 1,
      expectedHash: hash("prior"),
      resultHash: hash("published"),
      checkpoint: {
        workflowState: "CLARIFY",
        suspendedState: "CLARIFY",
        workReport: null,
        infrastructureFingerprint: null,
        fingerprint: appendCheckpointFingerprint(created, "CLARIFY"),
      },
    };
    const previous = await store.transitionRun(lease, {
      pipelineState: { ...legacyState, pendingClarificationAppend: append },
    });
    const migrated = migratePolishingStateV25(previous);
    assert.equal(migrated.stagnationCorrection, null);
    assert.deepEqual(migrated.pendingClarificationAppend, {
      ...append,
      checkpoint: {
        ...append.checkpoint,
        fingerprint: appendCheckpointFingerprint(
          { ...previous, pipelineState: migrated },
          "CLARIFY",
        ),
      },
    });
    assert.notEqual(
      migrated.pendingClarificationAppend.checkpoint.fingerprint,
      append.checkpoint.fingerprint,
    );
    assert.throws(
      () =>
        migratePolishingStateV25({
          ...previous,
          pipelineState: {
            ...previous.pipelineState,
            pendingClarificationAppend: {
              ...append,
              checkpoint: {
                ...append.checkpoint,
                fingerprint: hash("tampered"),
              },
            },
          },
        }),
      /Legacy clarification append checkpoint changed/u,
    );

    const activity = {
      actor: "runner",
      phase: "runtime",
      kind: "migrated",
      message: "Migrated polishing state.",
    };
    const current = await store.migrateRun(
      lease,
      {
        pipelineStateVersion: 26,
        pipelineState: migrated,
      },
      { activity },
    );
    const path = join(directoryPath, "events.jsonl");
    const statePath = join(directoryPath, "state.json");
    const source = await readFile(path, "utf8");
    const stateSource = await readFile(statePath, "utf8");
    const events = source.trimEnd().split("\n").map(JSON.parse);
    assert.deepEqual(
      await createRunStore({ stateRoot }).loadRun(created.runId),
      current,
    );

    for (const patch of [
      {
        pipelineState: {
          ...migrated,
          pendingClarificationAppend: {
            ...migrated.pendingClarificationAppend,
            resultHash: hash("different bytes"),
          },
        },
      },
      {
        providerPolicies: {
          ...current.providerPolicies,
          arbiter: {
            schemaVersion: 1,
            fingerprint: hash("different provider binding"),
            supportedAccess: ["read-only"],
          },
        },
      },
    ]) {
      const event = events.at(-1);
      const substituted = { ...event.state, ...patch };
      await writeFile(
        path,
        `${[...events.slice(0, -1), { ...event, state: substituted }]
          .map((record) => JSON.stringify(record))
          .join("\n")}\n`,
      );
      await writeFile(statePath, `${JSON.stringify(substituted)}\n`);
      await assert.rejects(
        createRunStore({ stateRoot }).loadRun(created.runId),
        { code: "ERR_INVALID_EVENT_LOG" },
      );
      await writeFile(path, source);
      await writeFile(statePath, stateSource);
    }
  } finally {
    await lease.release();
  }
});

test("clarification-check failures validate their fixed labels and project static guidance", async (t) => {
  const fixture = await createFixture(t, { worker: [] });
  const failed = (pause) => ({
    ...fixture.currentRun,
    pipelineState: {
      ...fixture.currentRun.pipelineState,
      workflowState: "FAILED",
    },
    pause: { reason: "internal_failure", ...pause },
  });
  const effect =
    "This failed freeze attempt changed no transcript, index or Git state; earlier authorized transcript edits are retained.";
  for (const [label, guidance] of [
    [
      "control_listing_race_repeated",
      "Stop concurrent Git, IDE or provider-control writers",
    ],
    [
      "control_binding_changed",
      "Verify that the Git metadata, pointers, artifact parents and provider controls are intact",
    ],
    [
      "protected_overlap",
      "Remove the conflicting control or alias, or choose another artifact root",
    ],
    [
      "transcript_not_ignored",
      "The transcript is tracked or no longer ignored by its enclosing worktree. Agent Runner never edits ignore rules: restore an ignore rule covering the artifact root and untrack the transcript",
    ],
    ["control_inspection", "Restore the protected controls"],
  ]) {
    const run = failed({
      code: "ERR_WORKSPACE_SNAPSHOT_RACE",
      clarificationCheck: label,
    });
    assert.doesNotThrow(() => assertRun(run));
    assert.equal(
      polishingPipeline.projections.pause(run).explanation,
      `Polishing failed. Clarification check: ${label}. ${effect} ${guidance}, then start a new polishing run.`,
    );
  }
  for (const [pause, explanation] of [
    [{ code: "ERR_POLISHING_FAILED" }, "Polishing failed."],
    [
      { code: "ERR_BACKEND_FAILED", diagnosticClass: "process_exit" },
      "Polishing failed. Adapter diagnostic: process_exit.",
    ],
  ]) {
    assert.doesNotThrow(() => assertRun(failed(pause)));
    assert.equal(
      polishingPipeline.projections.pause(failed(pause)).explanation,
      explanation,
    );
  }
  for (const pause of [
    { code: "ERR_WORKSPACE_SNAPSHOT_RACE", clarificationCheck: "other" },
    {
      code: "ERR_BACKEND_FAILED",
      diagnosticClass: "process_exit",
      clarificationCheck: "control_inspection",
    },
    {
      code: "ERR_INVALID_POLISHING_OUTPUT",
      diagnostic: {
        role: "worker",
        phase: "finalization",
        contract: "finalization",
        field: "status",
        constraint: "enum",
      },
      clarificationCheck: "control_inspection",
    },
  ])
    assert.throws(
      () => assertRun(failed(pause)),
      /Polishing (clarification check|output diagnostic) is invalid/u,
    );
});

async function restatementOffer(t) {
  const fixture = await createFixture(t, {
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      {
        ...polishingCompleted(),
        evidence: ["Completion detail placed in the wrong field."],
      },
      polishingCompleted(),
      finalizationPassed(),
    ],
  });
  const offered = await fixture.run();
  assert.equal(offered.pause.reason, "polish_report_rejected");
  return { fixture, offered };
}

test("v27 restatement state is initialized, bounded and bound to its offer", async (t) => {
  const initial = createPolishingState({ settings: SETTINGS });
  assert.equal(initial.polishStarted, false);
  assert.equal(initial.polishReportRestatement, null);
  const { fixture, offered } = await restatementOffer(t);
  const record = offered.pipelineState.polishReportRestatement;
  const withRecord = (patch, run = offered) => ({
    ...run,
    pipelineState: {
      ...run.pipelineState,
      polishReportRestatement: { ...record, ...patch },
    },
  });
  for (const patch of [
    { stage: "renewed" },
    { startedAfter: 1 },
    { diagnostic: { field: "summary", constraint: "empty-string" } },
    { diagnostic: { ...record.diagnostic, extra: true } },
    { infrastructureFingerprint: "not-a-hash" },
    { bindingFingerprint: null },
    { stage: "consumed", startedAfter: -1 },
    { stage: "settled", startedAfter: null },
  ])
    assert.throws(
      () => normalizePipelineState(withRecord(patch).pipelineState),
      /restatement is invalid/u,
      JSON.stringify(patch),
    );
  assert.throws(
    () =>
      normalizePipelineState({ ...offered.pipelineState, polishStarted: null }),
    /polishStarted is invalid/u,
  );
  // Offered and consumed records stay at their checkpoints.
  assert.throws(
    () => assertRun(withRecord({ stage: "consumed" })),
    /restatement offer is invalid/u,
  );
  for (const pause of [
    {
      ...offered.pause,
      diagnostic: { ...offered.pause.diagnostic, field: "reason" },
    },
    { ...offered.pause, resumeState: "REVIEW" },
    { ...offered.pause, explanation: "Extra." },
  ])
    assert.throws(() => assertRun({ ...offered, pause }));
  assert.throws(() =>
    assertRun({ ...offered, activeTurn: { role: "worker", phase: "polish" } }),
  );
  assert.throws(
    () =>
      assertRun({
        ...withRecord({ stage: "consumed", startedAfter: offered.revision }),
        pause: null,
        pipelineState: {
          ...withRecord({ stage: "consumed", startedAfter: offered.revision })
            .pipelineState,
          workflowState: "POLISH",
        },
      }),
    /restatement is inconsistent/u,
  );
  assert.throws(() =>
    assertRun({
      ...withRecord({}),
      sessionLineage: { ...offered.sessionLineage, source: "source-session" },
    }),
  );
  const { pause: _pause, ...withoutOffer } = offered;
  assert.throws(() =>
    assertRun({
      ...withoutOffer,
      pause: offered.pause,
      pipelineState: {
        ...offered.pipelineState,
        polishReportRestatement: null,
      },
    }),
  );
  let consumed;
  const transition = fixture.runtime.transition;
  fixture.runtime.transition = async (...args) => {
    const run = await transition(...args);
    if (run.pipelineState.polishReportRestatement?.stage === "consumed")
      consumed = run;
    return run;
  };
  await fixture.run();
  assert.doesNotThrow(() => polishingPipeline.workflow.validateRun(consumed));
  assert.equal(polishingPipeline.quiescentCheckpoint(consumed), false);

  // A settled record is inert beside later ordinary turns.
  const settled = fixture.currentRun;
  assert.equal(settled.pipelineState.polishReportRestatement.stage, "settled");
  assert.doesNotThrow(() =>
    assertRun({
      ...settled,
      activeTurn: { role: "reviewer", phase: "review" },
    }),
  );
  assert.throws(
    () => assertRuntime({ ...fixture.runtime, checkConfiguration: undefined }),
    /checkConfiguration is invalid/u,
  );
});

test("v26 runs migrate without restatement authority and keep their digests", async (t) => {
  const { offered } = await restatementOffer(t);
  const {
    polishStarted: _started,
    polishReportRestatement: _record,
    indexByteBaseline: _indexBytes,
    priorStaging: _priorStaging,
    noChangeCompletion: _noChange,
    ...legacyState
  } = offered.pipelineState;
  const legacy = {
    ...offered,
    pipelineStateVersion: 26,
    pipelineState: legacyState,
  };
  const migrated = migratePolishingStateV26(legacy);
  assert.equal(migrated.polishStarted, true);
  assert.equal(migrated.polishReportRestatement, null);
  assert.throws(() => migratePolishingStateV26(offered), /cannot own/u);
  assert.equal(polishingPipeline.migrations[26], migratePolishingStateV26);
  // Append and stagnation bindings exclude the v27 fields byte for byte.
  assert.equal(
    appendCheckpointFingerprint(legacy, "POLISH"),
    appendCheckpointFingerprint(offered, "POLISH", {
      includeCompletion: false,
    }),
  );
  assert.equal(
    polishRestatementBindingFingerprint(offered),
    offered.pipelineState.polishReportRestatement.bindingFingerprint,
  );
  // Each event replays to its own version: a v26 successor needs no v27
  // fields, while a v27 successor is certified against the migrated state.
  const assertEvent = (next) =>
    polishingPipeline.assertCatalogTransition(
      legacy,
      next,
      {
        actor: "runner",
        phase: "runtime",
        kind: "migrated",
        message: "Migrated.",
      },
      "ERR_MODEL_CATALOG_RETRY",
      undefined,
      undefined,
      null,
      null,
      (_previous, _before, value) => value,
    );
  assert.doesNotThrow(() =>
    assertEvent({ ...legacy, revision: legacy.revision + 1 }),
  );
  const current = {
    ...legacy,
    revision: legacy.revision + 1,
    pipelineStateVersion: 27,
    pipelineState: migrated,
  };
  assert.doesNotThrow(() => assertEvent(current));
  assert.throws(
    () =>
      assertEvent({
        ...current,
        pipelineState: { ...migrated, polishStarted: false },
      }),
    { code: "ERR_INVALID_POLISHING_STATE" },
  );
});

test("the restatement recovery scan trusts only started-turn refusal evidence", async () => {
  const marker = {
    actor: "runner",
    phase: "configuration",
    kind: "refused-during-custody",
    message:
      "Project configuration changed while execution custody was unresolved.",
  };
  const turn = { role: "worker", phase: "polish" };
  const run = (revision, patch = {}) => ({
    revision,
    activeTurn: turn,
    pipelineState: {
      polishReportRestatement: { stage: "consumed", startedAfter: 10 },
    },
    ...patch,
  });
  const scan = async (events) => {
    const current = run(20);
    await preparePolishingRecovery(current, {
      events: (async function* () {
        yield* events;
      })(),
    });
    return hasRecordedConfigurationRefusal(current);
  };
  assert.equal(
    await scan([
      { state: run(13), activity: null },
      { state: run(14), activity: marker },
    ]),
    true,
  );
  for (const events of [
    [
      { state: run(10), activity: null },
      { state: run(11), activity: marker },
    ],
    [
      { state: run(13), activity: null },
      { state: run(14, { activeTurn: null }), activity: marker },
    ],
    [
      { state: run(13), activity: null },
      { state: run(14, { pause: { reason: "changed" } }), activity: marker },
    ],
    [
      { state: run(13), activity: null },
      { state: run(14), activity: { ...marker, kind: "changed" } },
    ],
  ])
    assert.equal(await scan(events), false);
});

test("restatement contamination is read from the effective pause", () => {
  const contamination = { reason: "read_only_agent_mutated_repository" };
  const run = (pause, stage = "consumed") => ({
    pause,
    pipelineState: { polishReportRestatement: { stage } },
  });
  assert.equal(retainsRestatementContamination(run(contamination)), true);
  for (const reason of ["operator_paused", "operator_canceled"])
    assert.equal(
      retainsRestatementContamination(
        run({ reason, operatorResume: { pause: contamination } }),
      ),
      true,
    );
  assert.equal(
    retainsRestatementContamination(run(contamination, "settled")),
    false,
  );
  assert.equal(
    retainsRestatementContamination(run({ reason: "unsafe_git_state" })),
    false,
  );
});
