import assert from "node:assert/strict";
import {
  mkdir,
  mkdtemp,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import test from "node:test";

import {
  FINALIZATION_INSTRUCTIONS,
  HISTORICAL_VALIDATION_INSTRUCTIONS,
} from "../src/prompts.js";
import { REPOSITORY_DISCOVERY_SCHEMA } from "../src/bootstrap-unit-schemas.js";
import { planExecutionPipeline } from "../src/index.js";
import {
  CANDIDATE_CLEAN_CONFIRM_SCHEMA,
  CANDIDATE_REVIEW_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
  CLEAN_CONFIRM_SCHEMA,
  DISPUTE_RECONSIDERATION_SCHEMA,
  FINALIZATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  IMPLEMENTATION_SCHEMA,
  REVIEW_SCHEMA,
} from "../src/schemas.js";
import {
  candidateCheckpoint,
  executionPolicy,
  selectResolutionRoute,
} from "../src/mode-policy.js";
import {
  createContentFindingOverride,
  findingPayloadFingerprint,
  MAX_FINDING_OVERRIDES,
  MAX_WORKING_FINDING_DECISIONS,
} from "../src/replacement-findings.js";
import { canonicalExecutionPlan } from "../src/step-policy.js";
import { deriveValidationSchedule } from "../src/validation-schedule.js";
import {
  createFinalizationGuidanceDecision,
  normalizeInputSnapshot,
  normalizePipelineState,
  sha256,
} from "../src/workflow-contract.js";
import {
  ACTIVE_STAGNATION_OUTPUT_EVIDENCE,
  PLAN,
  REBOOTSTRAPPED_WORKER_SESSION,
  REQUIRED_CHECKS,
  RESTARTED_ROLE_SESSIONS,
  ROLE_SESSIONS,
  SETTINGS,
  SOURCE_SESSION,
  STAGNATION_TEXT_RULE,
  VALIDATION_INFRASTRUCTURE,
  bootstrapCorrection,
  bootstrapReady,
  checkAndFix,
  checkResults,
  clarificationReady,
  cleanConfirmation,
  cleanConfirmationFindings,
  compatibilityPlanRevision,
  compatibilityReady,
  createFixture,
  createRevision55Fixture,
  finalizationBlocked,
  finalizationFailed,
  finalizationPassed,
  finalizationUnavailable,
  finalizationWithTrustedCheck,
  findingArbitration,
  focusedFinalization,
  implementationCompleted,
  implementationProductDecision,
  invalidProductionFinalization,
  invalidReviewStatus,
  reconciliationProductDecision,
  reconciliationResolved,
  reconsideration,
  reconsiderationProductDecision,
  resolution,
  reviewApproved,
  reviewFindings,
  reviewProductDecision,
  reviewRejected,
  stagnation,
  terminalConfirmation,
  terminalLazyConfirmation,
  trustedValidationSnapshot,
} from "./support/index.js";

const EDITED_PACKAGE =
  '{"scripts":{"test":"node --test --test-reporter=spec"}}\n';
const FOCUSED_REQUIRED_CHECKS = focusedFinalization().requiredChecks;

function createFinalizationCorrectionFixture(t, { steps = [1], ...options }) {
  const bootstrap = (role) => ({
    ...bootstrapReady(role, steps),
    requiredChecks: FOCUSED_REQUIRED_CHECKS.map((check) => ({
      ...check,
      steps,
    })),
  });
  return createFixture(t, {
    worker: [
      clarificationReady(),
      bootstrap("Worker"),
      reconciliationResolved(),
    ],
    reviewer: [bootstrap("Reviewer")],
    ...options,
  });
}

// Start after implementation for policy cases with fixed repository bytes.
async function createConvergenceFixture(
  t,
  {
    mode = "independent",
    settings = {},
    requiredChecks = REQUIRED_CHECKS,
    workWorker = [finalizationPassed()],
    ...options
  },
) {
  const fixture = await createFixture(t, {
    ...options,
    mode,
    workWorker,
    worker: [],
    reviewer: [],
  });
  const { runtime, projectPath, clarificationPath, taskPath } = fixture;
  const validation = {
    requiredChecks: requiredChecks.map((check) => ({ ...check, steps: [1] })),
    validationInfrastructure: VALIDATION_INFRASTRUCTURE,
    capabilityRequirements: [],
    environmentBlockers: [],
  };
  const resolvedSettings = { ...SETTINGS, ...settings, mode };
  const reviewerValidation = executionPolicy(resolvedSettings).independentReview
    ? validation
    : null;
  const snapshotOptions = { allowedPaths: [clarificationPath] };
  const initialSnapshot = await runtime.git.snapshot(snapshotOptions);
  await writeFile(
    join(projectPath, "implementation-1.txt"),
    "implemented step 1\n",
  );
  fixture.writeClarification("");
  const repositoryBaseline = await runtime.git.snapshot(snapshotOptions);
  assert.notEqual(
    repositoryBaseline.contentFingerprint,
    initialSnapshot.contentFingerprint,
  );
  fixture.retainFixedContent(repositoryBaseline.contentFingerprint);
  const [packagePath, skillPath] = VALIDATION_INFRASTRUCTURE;
  const { fingerprint: finalizationFile } =
    await runtime.finalization.inspectFile({
      path: skillPath,
      policy: resolvedSettings.finalization,
    });
  const infrastructure = await runtime.git.validationInfrastructureFingerprint({
    paths: [packagePath],
  });
  const { task, plan, taskClarifications, context } = normalizeInputSnapshot(
    await runtime.readInputs(),
    taskPath,
  );
  const seeded = await runtime.transition(
    {
      hashes: {
        task: task.hash,
        plan: plan.hash,
        taskClarifications: taskClarifications?.hash ?? null,
        context: context?.hash ?? null,
        executionClarifications: sha256(""),
      },
      pipelineState: {
        ...fixture.currentRun.pipelineState,
        workflowState: candidateCheckpoint(resolvedSettings),
        settings: resolvedSettings,
        preflightComplete: true,
        proactiveClarificationComplete: true,
        clarificationRoot: projectPath,
        clarificationPath,
        clarificationFrozen: true,
        repositoryBaseline,
        backendVersions: reviewerValidation
          ? { worker: "fake-1.0.0", reviewer: "fake-1.0.0", arbiter: null }
          : { worker: "fake-1.0.0" },
        canonicalPlan: canonicalExecutionPlan(plan.content),
        currentStep: 1,
        stepImplementation: {
          step: 1,
          head: initialSnapshot.head,
          contentFingerprint: initialSnapshot.contentFingerprint,
          accepted: true,
        },
        workerSummary: "Worker established the validation inventory.",
        reviewerSummary: reviewerValidation
          ? "Reviewer confirmed the inventory."
          : null,
        resolvedSummary: "The current step has a scoped validation inventory.",
        workerValidation: validation,
        reviewerValidation,
        requiredChecks,
        validationSchedule: deriveValidationSchedule(
          [validation, reviewerValidation],
          1,
        ),
        validationInfrastructure: VALIDATION_INFRASTRUCTURE,
        validationInfrastructureFingerprint: sha256(
          JSON.stringify({ infrastructure, finalizationFile }),
        ),
        finalizationGuidance: createFinalizationGuidanceDecision({
          configuredPolicy: resolvedSettings.finalization,
          selection: "file",
          skillPath,
          selectedFileFingerprint: finalizationFile,
        }),
      },
    },
    {},
  );
  planExecutionPipeline.workflow.validateRun(seeded);
  return fixture;
}

test("detects repository control drift at fixed finalization fixture teardown", async (t) => {
  const fixture = await createConvergenceFixture(
    {
      after(cleanup) {
        t.after(() =>
          assert.rejects(
            cleanup,
            /Fixed finalization repository controls changed/u,
          ),
        );
      },
    },
    { reuseFinalizationReceipt: true },
  );

  fixture.repository.changeRemote();
});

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

test("runs the dedicated finalization gate without skill guidance", async (t) => {
  const fixture = await createFixture(t, {
    workWorker: [implementationCompleted(), finalizationPassed("")],
  });

  const result = await fixture.run({ finalization: "none" });

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.settings.finalization, "none");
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

test("corrects noncanonical finalization infrastructure before review", async (t) => {
  const aliasPath = ".claude/skills/finalization/SKILL.md";
  const passed = focusedFinalization();
  const fixture = await createFinalizationCorrectionFixture(t, {
    async prepareProject(projectPath) {
      await symlink(".agents", join(projectPath, ".claude"));
    },
    workWorker: [
      implementationCompleted(),
      {
        ...passed,
        validationInfrastructure: [aliasPath],
      },
      passed,
    ],
  });

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  const correction = fixture.transitions.find(
    ({ options }) => options.activity?.kind === "finalization-correction",
  ).patch.pipelineState.finalizationCorrections[0];
  assert.deepEqual(correction.diagnostics, [
    {
      role: "worker",
      phase: "finalization",
      contract: "finalization",
      field: "validationInfrastructure[0]",
      constraint: "existing-canonical-repository-file",
    },
  ]);
  const reviewPrompt = fixture.calls.reviewer.find(({ prompt }) =>
    prompt.includes("Review the changes"),
  ).prompt;
  assert.doesNotMatch(reviewPrompt, /\.claude\/skills/u);
});

test("corrects finalization inventory that omits frozen guidance", async (t) => {
  const passed = focusedFinalization();
  const fixture = await createFinalizationCorrectionFixture(t, {
    workWorker: [
      implementationCompleted(),
      {
        ...passed,
        validationInfrastructure: ["package.json"],
      },
      passed,
    ],
  });

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  const correction = fixture.transitions.find(
    ({ options }) => options.activity?.kind === "finalization-correction",
  ).patch.pipelineState.finalizationCorrections[0];
  assert.deepEqual(correction.diagnostics, [
    {
      role: "worker",
      phase: "finalization",
      contract: "finalization",
      field: "validationInfrastructure",
      constraint: "includes-frozen-finalization-guidance",
    },
  ]);
  const finalizationCalls = fixture.calls.worker.filter(
    ({ schema }) => schema === FINALIZATION_SCHEMA,
  );
  assert.equal(finalizationCalls.length, 2);
  for (const { requiredCheckCommands } of finalizationCalls)
    assert.deepEqual(
      requiredCheckCommands,
      passed.requiredChecks.map(({ command }) => command),
    );
  assert.equal(fixture.calls.worker[0].requiredCheckCommands, undefined);
  assert.equal(
    fixture.calls.reviewer.filter(({ schema }) => schema === REVIEW_SCHEMA)
      .length,
    1,
  );
  assert.deepEqual(
    completed.pipelineState.validationInfrastructure,
    VALIDATION_INFRASTRUCTURE,
  );
});

test("corrects narrative infrastructure in blocked finalization output", async (t) => {
  const narrativePath =
    "TMPDIR and bound HEAD values from this finalization turn";
  const fixture = await createFixture(t, {
    workReviewer: [],
    workWorker: [
      implementationCompleted(),
      {
        ...finalizationBlocked(
          "The required local service is unavailable.",
          "The validation process could not connect to its service.",
        ),
        validationInfrastructure: [narrativePath],
      },
      finalizationBlocked(
        "The required local service is unavailable.",
        "The validation process could not connect to its service.",
      ),
    ],
  });

  const paused = await fixture.run();

  assert.equal(paused.pause.reason, "environment_blocked");
  assert.deepEqual(
    paused.pipelineState.finalizationCorrections[0].diagnostics,
    [
      {
        role: "worker",
        phase: "finalization",
        contract: "finalization",
        field: "validationInfrastructure[0]",
        constraint: "existing-canonical-repository-file",
      },
    ],
  );
  assert.doesNotMatch(JSON.stringify(fixture.currentRun), /TMPDIR and bound/u);
  assert.doesNotMatch(JSON.stringify(fixture.transitions), /TMPDIR and bound/u);
});

test("corrects the production git status finalization inventory into an environment pause", async (t) => {
  const trustedValidation = trustedValidationSnapshot();
  const reserved = finalizationWithTrustedCheck(trustedValidation);
  const requiredChecks = [
    ...reserved.requiredChecks,
    { id: "C3", command: "git diff --check HEAD" },
  ];
  const blocked = finalizationBlocked(
    "The full test pass requires writable finalization.",
    "npm test did not run. A full test pass exceeds correction authority and remains owned by writable FINALIZE.",
  );
  const corrected = {
    ...blocked,
    requiredChecks,
    checks: [
      ...blocked.checks,
      reserved.checks[1],
      {
        checkId: "C3",
        command: "git diff --check HEAD",
        status: "PASS",
        evidence: ["The HEAD-relative diff check exited 0 with no output."],
      },
    ],
  };
  let trustedExecutions = 0;
  const fixture = await createConvergenceFixture(t, {
    settings: { trustedChecks: ["service-check"] },
    trustedValidation,
    requiredChecks,
    workReviewer: [],
    workWorker: [invalidProductionFinalization(), corrected],
    onTrustedValidation() {
      trustedExecutions += 1;
    },
  });

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "environment_blocked");
  const projection = planExecutionPipeline.projections.pause(paused);
  assert.equal(projection.resumeState, "FINALIZE");
  assert.deepEqual(projection.nextActions, [{ type: "resume", action: null }]);
  assert.deepEqual(
    paused.pipelineState.workReports.find(({ phase }) => phase === "FINALIZE")
      .checks,
    corrected.checks,
  );
  assert.equal(trustedExecutions, 0);
  assert.equal(paused.pipelineState.finalizationResult, null);
  const correction = paused.pipelineState.finalizationCorrections[0];
  assert.match(correction.contentFingerprint, /^[a-f0-9]{64}$/u);
  assert.deepEqual(correction, {
    attempt: 1,
    step: 1,
    guidance: "resolved",
    contentFingerprint: correction.contentFingerprint,
    diagnostics: [
      {
        role: "worker",
        phase: "finalization",
        contract: "finalization",
        field: "requiredChecks[2].command",
        constraint: "staging-independent-validation-command",
      },
    ],
  });
  assert.equal(paused.pipelineState.pendingFinalizationCorrection, null);
  const finalizationCalls = fixture.calls.worker.filter(
    ({ schema }) => schema === FINALIZATION_SCHEMA,
  );
  assert.equal(finalizationCalls.length, 2);
  const [writable, readOnly] = finalizationCalls;
  assert.equal(writable.access, "workspace-write");
  assert.equal(readOnly.access, "read-only");
  assert.equal(writable.schema, readOnly.schema);
  for (const prompt of [writable.prompt, writable.recoveryPrompt]) {
    assert.ok(prompt.startsWith(FINALIZATION_INSTRUCTIONS));
    assert.match(
      prompt,
      /Validate that exact confined Markdown file before following it/u,
    );
  }
  for (const prompt of [readOnly.prompt, readOnly.recoveryPrompt]) {
    assert.match(prompt, /bounded read-only correction/u);
    assert.match(prompt, /Current planned commit/u);
    assert.match(
      prompt,
      /For PASS, FAIL or BLOCKED, set skillPath to "\.agents\/skills\/finalization\/SKILL\.md" and keep it in validationInfrastructure/u,
    );
    assert.match(
      prompt,
      /Use SKILL_MISSING or SKILL_INVALID only when the frozen file is actually missing or invalid/u,
    );
    assert.match(prompt, /BLOCKED pauses before any trusted execution/u);
    for (const { command, identity } of trustedValidation.commands) {
      assert.ok(prompt.includes(JSON.stringify(command)));
      assert.ok(prompt.includes(JSON.stringify(identity)));
    }
    assert.match(
      prompt,
      /Each agent-owned check in the replacement needs its own direct evidence from this turn/u,
    );
    assert.match(
      prompt,
      /an explicit execution prerequisite or sequencing requirement in frozen guidance or project instructions that cannot be satisfied with read-only access/u,
    );
    for (const directive of [
      "Run the complete project finalization procedure in this dedicated turn",
      "Worker runs agent-owned checks in FINALIZE",
      "Validate that exact confined Markdown file before following it",
      "Include every listed command exactly once in requiredChecks with its actual canonical plan-step applicability during discovery",
    ])
      assert.equal(prompt.includes(directive), false, directive);
  }
  assert.equal(readOnly.session, undefined);
  assert.doesNotMatch(readOnly.prompt, /git status/u);
  const correctionActivity = fixture.transitions.find(
    ({ options }) => options.activity?.kind === "finalization-correction",
  )?.options.activity;
  assert.deepEqual(correctionActivity, {
    actor: "worker",
    phase: "finalization",
    kind: "finalization-correction",
    message: "worker must correct 1 finalization contract violation.",
  });
  for (const persisted of [
    fixture.currentRun,
    fixture.transitions,
    correctionActivity,
  ]) {
    assert.doesNotMatch(JSON.stringify(persisted), /DO_NOT_PERSIST/u);
  }
});

test("routes corrected finalization PASS and FAIL through the existing gate", async (t) => {
  await t.test("PASS", async (t) => {
    const passed = focusedFinalization();
    const fixture = await createConvergenceFixture(t, {
      requiredChecks: passed.requiredChecks,
      workWorker: [invalidProductionFinalization(), passed],
    });

    const completed = await fixture.run();

    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.equal(completed.pipelineState.finalizationResult.status, "PASS");
    const requests = fixture.calls.worker.filter(
      ({ schema }) => schema === FINALIZATION_SCHEMA,
    );
    assert.equal(requests.length, 2);
    const correction = requests[1];
    assert.equal(correction.access, "read-only");
    assert.deepEqual(
      correction.requiredCheckCommands,
      passed.requiredChecks.map(({ command }) => command),
    );
    for (const prompt of [correction.prompt, correction.recoveryPrompt]) {
      assert.match(
        prompt,
        /Honor explicit execution prerequisites and physical sequencing requirements for checks permitted in this turn/u,
      );
      assert.match(
        prompt,
        /Record the observed sequence in the affected checks' direct evidence/u,
      );
    }
    for (const request of requests) assertEvidenceDelivery(request);
    assert.deepEqual(completed.pipelineState.finalizationCorrections, []);
    assert.equal(
      fixture.transitions.filter(
        ({ options }) => options.activity?.kind === "finalization-correction",
      ).length,
      1,
    );
  });

  await t.test("FAIL", async (t) => {
    const fixture = await createConvergenceFixture(t, {
      requiredChecks: FOCUSED_REQUIRED_CHECKS,
      workWorker: [
        invalidProductionFinalization(),
        focusedFinalization(finalizationFailed("F1")),
        resolution({ id: "F1", decision: "FIX" }),
        focusedFinalization(),
      ],
    });

    const completed = await fixture.run();

    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.ok(
      fixture.transitions.some(
        ({ patch }) =>
          patch?.pipelineState?.workflowState === "RESOLVE_FINDINGS" &&
          patch.pipelineState.finalizationResult?.status === "FAIL",
      ),
    );
    assert.equal(completed.pipelineState.finalizationResult.status, "PASS");
  });
});

test("batches every staging-dependent finalization command into one correction", async (t) => {
  const rejectedCommands = [
    "git diff --check",
    "git status --short",
    "git ls-files --others --exclude-standard",
  ];
  const fixture = await createConvergenceFixture(t, {
    requiredChecks: FOCUSED_REQUIRED_CHECKS,
    workWorker: [
      invalidProductionFinalization(...rejectedCommands),
      focusedFinalization(),
    ],
  });

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  const correctionTransition = fixture.transitions.find(
    ({ options }) => options.activity?.kind === "finalization-correction",
  );
  assert.deepEqual(
    correctionTransition.patch.pipelineState.finalizationCorrections[0]
      .diagnostics,
    rejectedCommands.map((_, index) => ({
      role: "worker",
      phase: "finalization",
      contract: "finalization",
      field: `requiredChecks[${index + 2}].command`,
      constraint: "staging-independent-validation-command",
    })),
  );
  assert.equal(
    correctionTransition.options.activity.message,
    "worker must correct 3 finalization contract violations.",
  );
  const correctionCall = fixture.calls.worker.find(({ prompt }) =>
    prompt.includes("Correction diagnostic batch"),
  );
  for (const rejectedCommand of rejectedCommands) {
    assert.doesNotMatch(
      correctionCall.prompt,
      new RegExp(rejectedCommand, "u"),
    );
  }
  assert.doesNotMatch(correctionCall.prompt, /DO_NOT_PERSIST/u);
  assert.doesNotMatch(JSON.stringify(fixture.transitions), /DO_NOT_PERSIST/u);
});

test("starts a new finalization correction scope after content changes", async (t) => {
  const fixture = await createFinalizationCorrectionFixture(t, {
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("For each finding below")
      ) {
        await writeFile(
          join(request.cwd, "source.js"),
          "export const value = 2;\n",
        );
      }
    },
    workWorker: [
      implementationCompleted(),
      invalidProductionFinalization(),
      focusedFinalization(finalizationFailed("F1")),
      resolution({ id: "F1", decision: "FIX" }),
      invalidProductionFinalization(),
      focusedFinalization(),
    ],
  });

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  const corrections = fixture.transitions
    .filter(
      ({ options }) => options.activity?.kind === "finalization-correction",
    )
    .map(({ patch }) => patch.pipelineState.finalizationCorrections.at(-1));
  assert.deepEqual(
    corrections.map(({ attempt }) => attempt),
    [1, 1],
  );
  assert.notEqual(
    corrections[0].contentFingerprint,
    corrections[1].contentFingerprint,
  );
});

test("reconstructs finalization correction before and during interruption", async (t) => {
  await t.test("before correction", async (t) => {
    const processLoss = new Error("Process stopped before correction.");
    const fixture = await createFinalizationCorrectionFixture(t, {
      workWorker: [
        implementationCompleted(),
        invalidProductionFinalization(),
        focusedFinalization(),
      ],
    });
    const transition = fixture.runtime.transition;
    const startAgentTurn = fixture.runtime.startAgentTurn;
    let stopped = false;
    fixture.runtime.transition = async (patch, options) => {
      if (stopped) {
        throw processLoss;
      }
      const next = await transition(patch, options);
      if (options.activity?.kind === "finalization-correction") {
        stopped = true;
      }
      return next;
    };
    fixture.runtime.startAgentTurn = async (turn) => {
      if (stopped) {
        throw processLoss;
      }
      return startAgentTurn(turn);
    };

    await assert.rejects(fixture.run(), (error) => error === processLoss);
    assert.equal(fixture.currentRun.activeTurn, null);
    assert.notEqual(
      fixture.currentRun.pipelineState.pendingFinalizationCorrection,
      null,
    );
    assert.equal(
      fixture.currentRun.pipelineState.pendingFinalizationCorrection.guidance,
      "resolved",
    );
    assert.equal(
      fixture.currentRun.pipelineState.finalizationCorrections.length,
      1,
    );

    stopped = false;
    fixture.runtime.transition = transition;
    fixture.runtime.startAgentTurn = startAgentTurn;
    const completed = await fixture.run();

    assert.equal(completed.pipelineState.workflowState, "DONE");
    const correctionCall = fixture.calls.worker.find(({ prompt }) =>
      prompt.includes("bounded read-only correction"),
    );
    assert.equal(correctionCall.access, "read-only");
    assert.match(correctionCall.prompt, /frozen finalization skill/u);
    assert.match(correctionCall.recoveryPrompt, /Resolved bootstrap context/u);
    assert.equal(correctionCall.session, undefined);
  });

  await t.test("during second correction", async (t) => {
    const processLoss = new Error("Process stopped during second correction.");
    let interruptionTriggered = false;
    let processStopped = false;
    const fixture = await createFinalizationCorrectionFixture(t, {
      onRoleRun(role, request) {
        if (
          role === "worker" &&
          request.prompt.includes("bounded read-only correction") &&
          request.prompt.includes('"attempt": 2') &&
          !interruptionTriggered
        ) {
          interruptionTriggered = true;
          processStopped = true;
          throw processLoss;
        }
      },
      workWorker: [
        implementationCompleted(),
        invalidProductionFinalization("git diff --check"),
        focusedFinalization(
          invalidProductionFinalization(
            "git diff-tree --check HEAD",
            "git ls-files --others --exclude-standard",
          ),
        ),
        focusedFinalization(),
      ],
    });
    const transition = fixture.runtime.transition;
    const finishAgentTurn = fixture.runtime.finishAgentTurn;
    fixture.runtime.transition = async (patch, options) => {
      if (processStopped) {
        throw processLoss;
      }
      return transition(patch, options);
    };
    fixture.runtime.finishAgentTurn = async (turn) => {
      if (processStopped) {
        throw processLoss;
      }
      return finishAgentTurn(turn);
    };

    await assert.rejects(fixture.run(), (error) => error === processLoss);
    assert.deepEqual(fixture.currentRun.activeTurn, {
      role: "worker",
      phase: "finalize",
    });
    assert.notEqual(
      fixture.currentRun.pipelineState.pendingFinalizationCorrection,
      null,
    );
    assert.equal(
      fixture.currentRun.pipelineState.finalizationCorrections.length,
      2,
    );
    assert.equal(
      fixture.currentRun.pipelineState.pendingFinalizationCorrection.attempt,
      2,
    );
    const reconcileInterrupted = fixture.runtime.git.reconcileInterrupted;
    const reconciliation = [];
    fixture.runtime.git.reconcileInterrupted = (snapshot, options) => {
      reconciliation.push(options);
      return reconcileInterrupted.call(fixture.runtime.git, snapshot, options);
    };
    processStopped = false;
    fixture.runtime.transition = transition;
    fixture.runtime.finishAgentTurn = finishAgentTurn;

    const completed = await fixture.run();

    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.deepEqual(reconciliation, [{ allowWorkspaceChanges: false }]);
    const correctionCalls = fixture.calls.worker.filter(
      ({ prompt }) =>
        prompt.includes("bounded read-only correction") &&
        prompt.includes('"attempt": 2'),
    );
    assert.equal(correctionCalls.length, 2);
    assert.ok(correctionCalls.every(({ session }) => session === undefined));
  });
});

test("scopes finalization correction attempts to the current commit step", async (t) => {
  const plan = `${PLAN}\n\n## Commit 2: fix(test): finish behavior\n\nFinish the requested behavior.`;
  const fixture = await createFinalizationCorrectionFixture(t, {
    plan,
    steps: [1, 2],
    workReviewer: [reviewApproved(), reviewApproved()],
    workWorker: [
      implementationCompleted(),
      invalidProductionFinalization(),
      focusedFinalization(),
      implementationCompleted(),
      invalidProductionFinalization(),
      focusedFinalization(),
    ],
  });

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  const corrections = fixture.transitions
    .filter(
      ({ options }) => options.activity?.kind === "finalization-correction",
    )
    .map(
      ({ patch }) => patch.pipelineState.finalizationCorrections.at(-1).step,
    );
  assert.deepEqual(corrections, [1, 2]);
});

test("corrects invalid terminal confirmation without retaining rejected values", async (t) => {
  const sensitiveMarker = "DO_NOT_PERSIST_REJECTED_REVIEW_VALUE";
  const fixture = await createConvergenceFixture(t, {
    reuseFinalizationReceipt: true,
    workReviewer: [
      terminalConfirmation({
        ...invalidReviewStatus(),
        evidence: [sensitiveMarker],
      }),
      terminalConfirmation(reviewApproved()),
    ],
  });

  const completed = await fixture.run();

  assert.equal(
    completed.pipelineState.workflowState,
    "DONE",
    JSON.stringify({
      pause: completed.pause,
      confirmationCorrection: completed.pipelineState.confirmationCorrection,
      pendingConfirmationCorrection:
        completed.pipelineState.pendingConfirmationCorrection,
      reviewResult: completed.pipelineState.reviewResult,
      finalizedFingerprint: completed.pipelineState.finalizedFingerprint,
      reviewedFingerprint: completed.pipelineState.reviewedFingerprint,
    }),
  );
  const correctionTransition = fixture.transitions.find(
    ({ options }) => options.activity?.kind === "confirmation-correction",
  );
  const correction =
    correctionTransition.patch.pipelineState.confirmationCorrection;
  assert.equal(correction.attempt, 1);
  assert.equal(correction.step, 1);
  assert.equal(
    correction.contentFingerprint,
    correctionTransition.patch.pipelineState.finalizedFingerprint,
  );
  assert.equal(
    correction.validationInfrastructureFingerprint,
    correctionTransition.patch.pipelineState.finalizationResult
      .validationInfrastructureFingerprint,
  );
  assert.deepEqual(
    correctionTransition.patch.pipelineState.finalizationResult,
    completed.pipelineState.finalizationResult,
  );
  assert.deepEqual(correction.diagnostics, [
    {
      role: "reviewer",
      phase: "confirmation",
      contract: "confirmation",
      field: "evidence",
      constraint: "empty-for-review",
    },
  ]);
  const reviewCalls = fixture.calls.reviewer.filter(
    ({ schema }) =>
      schema.type === "object" && schema.properties?.validationChange,
  );
  assert.equal(reviewCalls.length, 2);
  for (const request of reviewCalls) assertEvidenceDelivery(request);
  assert.equal(reviewCalls[0].access, "read-only");
  assert.equal(reviewCalls[1].access, "read-only");
  assert.equal(reviewCalls[0].schema, reviewCalls[1].schema);
  assert.equal(reviewCalls[1].session, undefined);
  assert.match(reviewCalls[1].prompt, /pending read-only correction/u);
  assert.match(reviewCalls[1].recoveryPrompt, /Candidate validation tuple/u);
  assert.doesNotMatch(reviewCalls[1].prompt, new RegExp(sensitiveMarker, "u"));
  assert.doesNotMatch(
    JSON.stringify(fixture.currentRun),
    new RegExp(sensitiveMarker, "u"),
  );
  assert.doesNotMatch(
    JSON.stringify(fixture.transitions),
    new RegExp(sensitiveMarker, "u"),
  );
});

test("rechecks frozen guidance before a bounded confirmation correction", async (t) => {
  const skillPath = ".agents/skills/finalization/SKILL.md";
  let drifted = false;
  const fixture = await createFixture(t, {
    async onTransition(run, _patch, options) {
      if (!drifted && options.activity?.kind === "confirmation-correction") {
        drifted = true;
        await writeFile(
          join(run.projectPath, skillPath),
          "---\nname: finalization\ndescription: Changed validation.\n---\n\nRun another gate.\n",
        );
      }
    },
    workReviewer: [
      terminalConfirmation(invalidReviewStatus()),
      terminalConfirmation(reviewApproved()),
    ],
  });

  const paused = await fixture.run();

  assert.equal(paused.pause.reason, "finalization_skill_invalid");
  assert.equal(paused.pause.code, "ERR_FINALIZATION_GUIDANCE_CHANGED");
  assert.equal(paused.counters.fixRounds ?? 0, 0);
  assert.equal(
    fixture.calls.reviewer.filter(({ schema }) => schema === REVIEW_SCHEMA)
      .length,
    1,
  );
});

test("corrects a classified terminal Reviewer structured-output failure", async (t) => {
  const sensitiveMarker = "DO_NOT_PERSIST_REVIEW_PROVIDER_OUTPUT";
  let rejected = false;
  const fixture = await createConvergenceFixture(t, {
    reuseFinalizationReceipt: true,
    onRoleRun(role, request) {
      if (
        role === "reviewer" &&
        request.schema === REVIEW_SCHEMA &&
        !rejected
      ) {
        rejected = true;
        const error = new Error(sensitiveMarker);
        error.code = "ERR_TEST_REVIEW_OUTPUT";
        error.failureClass = "structured-output";
        error.providerOutput = sensitiveMarker;
        throw error;
      }
    },
    workReviewer: [terminalConfirmation(reviewApproved())],
  });

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  const correction = fixture.transitions.find(
    ({ options }) => options.activity?.kind === "confirmation-correction",
  ).patch.pipelineState.confirmationCorrection;
  assert.deepEqual(correction.diagnostics, [
    {
      role: "reviewer",
      phase: "confirmation",
      contract: "confirmation",
      field: "result",
      constraint: "provider-structured-output",
    },
  ]);
  assert.doesNotMatch(
    JSON.stringify(fixture.currentRun),
    new RegExp(sensitiveMarker, "u"),
  );
  assert.doesNotMatch(
    JSON.stringify(fixture.transitions),
    new RegExp(sensitiveMarker, "u"),
  );
});

test("routes corrected terminal confirmation findings, validation changes, and product decisions", async (t) => {
  await t.test("findings", async (t) => {
    const fixture = await createFixture(t, {
      workReviewer: [
        terminalConfirmation(invalidReviewStatus()),
        terminalConfirmation(reviewFindings("R1")),
        terminalConfirmation(reviewApproved()),
      ],
      workWorker: [
        implementationCompleted(),
        finalizationPassed(),
        resolution({ id: "R1", decision: "FIX" }),
        finalizationPassed(),
      ],
    });

    const completed = await fixture.run();

    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.ok(
      fixture.transitions.some(
        ({ patch }) =>
          patch?.pipelineState?.workflowState === "RESOLVE_FINDINGS" &&
          patch.pipelineState.findings?.[0]?.id === "R1",
      ),
    );
  });

  await t.test("validation change", async (t) => {
    const fixture = await createFixture(t, {
      async onRoleRun(role, request) {
        if (
          role === "worker" &&
          request.prompt.includes("Implement the changes")
        ) {
          await writeFile(
            join(request.cwd, "package.json"),
            '{"scripts":{"test":"node --test --test-reporter=spec"}}\n',
          );
        }
      },
      workReviewer: [
        terminalConfirmation(reviewApproved()),
        terminalConfirmation(reviewApproved("ACCEPTED")),
      ],
    });

    const completed = await fixture.run();

    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.equal(
      completed.pipelineState.reviewResult.validationChange,
      "ACCEPTED",
    );
    const correction = fixture.transitions.find(
      ({ options }) => options.activity?.kind === "confirmation-correction",
    ).patch.pipelineState.confirmationCorrection;
    assert.deepEqual(correction.diagnostics, [
      {
        role: "reviewer",
        phase: "confirmation",
        contract: "confirmation",
        field: "validationChange",
        constraint: "matches-finalization-change",
      },
    ]);
  });

  await t.test("product decision", async (t) => {
    const processLoss = new Error(
      "Process stopped between correction and product-decision persistence.",
    );
    const fixture = await createFixture(t, {
      workReviewer: [
        terminalConfirmation(invalidReviewStatus()),
        terminalConfirmation(reviewProductDecision()),
      ],
    });
    const transition = fixture.runtime.transition;
    fixture.runtime.transition = (patch, options) => {
      const next = patch.pipelineState;
      if (
        next.workflowState === "CONFIRM" &&
        next.confirmationCorrection !== null &&
        next.pendingConfirmationCorrection === null
      ) {
        throw processLoss;
      }
      return transition(patch, options);
    };

    const paused = await fixture.run();

    assert.equal(paused.pause.reason, "product_decision_required");
    assert.equal(paused.pipelineState.pendingConfirmationCorrection, null);
    assert.equal(paused.pipelineState.confirmationCorrection, null);
    const correctionState = fixture.transitions.find(
      ({ options }) => options.activity?.kind === "confirmation-correction",
    ).patch.pipelineState;
    assert.throws(
      () =>
        normalizePipelineState({
          ...correctionState,
          pendingConfirmationCorrection: null,
        }),
      /missing its pending marker/u,
    );
  });

  await t.test("withdrawn rejected validation finding", async (t) => {
    const fixture = await createFixture(t, {
      async onRoleRun(role, request) {
        if (
          role === "worker" &&
          request.prompt.includes("Implement the changes")
        ) {
          await writeFile(
            join(request.cwd, "package.json"),
            '{"scripts":{"test":"node --test --test-reporter=spec"}}\n',
          );
        }
      },
      workReviewer: [
        terminalConfirmation(invalidReviewStatus()),
        terminalConfirmation(reviewRejected("R1")),
        reconsideration("WITHDRAW", "R1"),
        reviewApproved(),
        terminalConfirmation(reviewApproved("ACCEPTED")),
      ],
      workWorker: [
        implementationCompleted(),
        finalizationPassed(),
        resolution({ id: "R1", decision: "DISPUTE" }),
        finalizationPassed(),
      ],
    });
    const completed = await fixture.run();

    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.equal(
      fixture.calls.reviewer.filter(
        ({ schema }) => schema === CANDIDATE_REVIEW_SCHEMA,
      ).length,
      2,
    );
    const reReview = fixture.transitions.find(
      ({ patch, options }) =>
        options.activity?.kind === "disputes-reconsidered" &&
        patch.pipelineState.workflowState === "REVIEW",
    ).patch.pipelineState;
    assert.equal(reReview.confirmationCorrection, null);
    assert.equal(reReview.pendingConfirmationCorrection, null);
    assert.equal(reReview.reviewResult, null);
    assert.equal(reReview.reviewedFingerprint, null);
    assert.equal(reReview.finalizationResult, null);
    assert.equal(
      fixture.calls.worker.filter(
        ({ schema }) => schema === FINALIZATION_SCHEMA,
      ).length,
      2,
    );
    assert.equal(
      fixture.transitions.filter(
        ({ options }) => options.activity?.kind === "confirmation-correction",
      ).length,
      1,
    );
  });
});

test("pauses repeated invalid terminal confirmation and deliberately retries it", async (t) => {
  const fixture = await createConvergenceFixture(t, {
    reuseFinalizationReceipt: true,
    workReviewer: [
      terminalConfirmation(invalidReviewStatus()),
      terminalConfirmation(invalidReviewStatus()),
      terminalConfirmation(reviewApproved()),
    ],
  });

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "confirmation_output_invalid");
  assert.equal(paused.pause.resumeState, "CONFIRM");
  assert.equal(paused.pipelineState.confirmationCorrection.attempt, 1);
  assert.equal(paused.pipelineState.pendingConfirmationCorrection.attempt, 1);
  assert.equal(
    fixture.transitions.filter(
      ({ options }) => options.activity?.kind === "confirmation-correction",
    ).length,
    1,
  );
  const projection = planExecutionPipeline.projections.pause(paused);
  assert.deepEqual(projection.nextActions, [{ type: "resume", action: null }]);
  assert.match(projection.evidence[0], /nonempty-when-findings/u);
  assert.doesNotMatch(JSON.stringify(projection), /invalidReviewStatus/u);

  const completed = await fixture.run({}, null);

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.confirmationCorrection, null);
  assert.equal(completed.pipelineState.pendingConfirmationCorrection, null);
  const correctionCalls = fixture.calls.reviewer.filter(({ prompt }) =>
    prompt.includes("pending read-only correction"),
  );
  assert.equal(correctionCalls.length, 2);
  assert.ok(correctionCalls.every(({ session }) => session === undefined));
});

test("resumes a pending terminal confirmation correction across backend unavailability", async (t) => {
  let unavailable = false;
  const fixture = await createConvergenceFixture(t, {
    reuseFinalizationReceipt: true,
    onRoleRun(role, request) {
      if (
        role === "reviewer" &&
        request.prompt.includes("pending read-only correction") &&
        !unavailable
      ) {
        unavailable = true;
        const error = new Error("DO_NOT_PERSIST_BACKEND_OUTPUT");
        error.code = "ERR_TEST_BACKEND_UNAVAILABLE";
        error.recoverable = true;
        throw error;
      }
    },
    workReviewer: [
      terminalConfirmation(invalidReviewStatus()),
      terminalConfirmation(reviewApproved()),
    ],
  });

  const paused = await fixture.run();

  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pause.resumeState, "CONFIRM");
  assert.equal(paused.pipelineState.confirmationCorrection.attempt, 1);
  assert.equal(paused.pipelineState.pendingConfirmationCorrection.attempt, 1);
  assert.doesNotMatch(JSON.stringify(fixture.currentRun), /DO_NOT_PERSIST/u);

  const completed = await fixture.run({}, null);

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.confirmationCorrection, null);
  assert.equal(completed.pipelineState.pendingConfirmationCorrection, null);
});

test("reconstructs an interrupted pending terminal confirmation correction read-only", async (t) => {
  const processLoss = new Error("Process stopped during review correction.");
  let interrupted = false;
  let processStopped = false;
  const fixture = await createConvergenceFixture(t, {
    reuseFinalizationReceipt: true,
    onRoleRun(role, request) {
      if (
        role === "reviewer" &&
        request.prompt.includes("pending read-only correction") &&
        !interrupted
      ) {
        interrupted = true;
        processStopped = true;
        throw processLoss;
      }
    },
    workReviewer: [
      terminalConfirmation(invalidReviewStatus()),
      terminalConfirmation(reviewApproved()),
    ],
  });
  const finishAgentTurn = fixture.runtime.finishAgentTurn;
  const transition = fixture.runtime.transition;
  fixture.runtime.finishAgentTurn = async (turn) => {
    if (processStopped) {
      throw processLoss;
    }
    return finishAgentTurn(turn);
  };
  fixture.runtime.transition = async (patch, options) => {
    if (processStopped) {
      throw processLoss;
    }
    return transition(patch, options);
  };

  await assert.rejects(fixture.run(), (cause) => cause === processLoss);
  assert.deepEqual(fixture.currentRun.activeTurn, {
    role: "reviewer",
    phase: "confirm",
  });
  assert.equal(
    fixture.currentRun.pipelineState.confirmationCorrection.attempt,
    1,
  );
  assert.equal(
    fixture.currentRun.pipelineState.pendingConfirmationCorrection.attempt,
    1,
  );

  processStopped = false;
  fixture.runtime.finishAgentTurn = finishAgentTurn;
  fixture.runtime.transition = transition;
  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  const correctionCalls = fixture.calls.reviewer.filter(({ prompt }) =>
    prompt.includes("pending read-only correction"),
  );
  assert.equal(correctionCalls.length, 2);
  assert.ok(correctionCalls.every(({ access }) => access === "read-only"));
  assert.ok(correctionCalls.every(({ session }) => session === undefined));
});

test("rejects repository mutation and fingerprint drift during terminal confirmation correction", async (t) => {
  await t.test("read-only mutation", async (t) => {
    const fixture = await createFixture(t, {
      async onRoleRun(role, request) {
        if (
          role === "reviewer" &&
          request.prompt.includes("pending read-only correction")
        ) {
          await writeFile(join(request.cwd, "source.js"), "review mutation\n");
        }
      },
      workReviewer: [
        terminalConfirmation(invalidReviewStatus()),
        terminalConfirmation(reviewApproved()),
      ],
    });

    const paused = await fixture.run();

    assert.equal(paused.pause.reason, "read_only_agent_mutated_repository");
    assert.equal(paused.pipelineState.currentStep, null);
    assert.equal(paused.pipelineState.confirmationCorrection, null);
    assert.equal(paused.pipelineState.pendingConfirmationCorrection, null);
  });

  await t.test("fingerprint drift", async (t) => {
    let drifted = false;
    const fixture = await createFixture(t, {
      async onTransition(run, _patch, options) {
        if (!drifted && options.activity?.kind === "confirmation-correction") {
          drifted = true;
          await writeFile(
            join(run.projectPath, "source.js"),
            "external drift\n",
          );
        }
      },
      workReviewer: [terminalConfirmation(invalidReviewStatus())],
    });

    const paused = await fixture.run();

    assert.equal(paused.pause.reason, "unsafe_git_state");
    assert.equal(paused.pause.code, "ERR_READ_ONLY_REPOSITORY_CHANGED");
    assert.equal(paused.pipelineState.confirmationCorrection, null);
    assert.equal(paused.pipelineState.pendingConfirmationCorrection, null);
    assert.equal(
      fixture.calls.reviewer.filter(({ prompt }) =>
        prompt.includes("Review the changes"),
      ).length,
      1,
    );
  });

  await t.test("validation-infrastructure fingerprint drift", async (t) => {
    let drifted = false;
    const fixture = await createConvergenceFixture(t, {
      reuseFinalizationReceipt: true,
      onTransition(_run, _patch, options) {
        if (options.activity?.kind === "confirmation-correction") {
          drifted = true;
        }
      },
      workReviewer: [
        terminalConfirmation(invalidReviewStatus()),
        terminalConfirmation(reviewApproved("ACCEPTED")),
      ],
      workWorker: [finalizationPassed(), finalizationPassed()],
    });
    const validationInfrastructureFingerprint =
      fixture.runtime.git.validationInfrastructureFingerprint;
    fixture.runtime.git.validationInfrastructureFingerprint = (options) =>
      drifted && options.paths.includes("package.json")
        ? "c".repeat(64)
        : validationInfrastructureFingerprint(options);

    const completed = await fixture.run();

    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.equal(
      fixture.calls.worker.filter(
        ({ schema }) => schema === FINALIZATION_SCHEMA,
      ).length,
      2,
    );
    assert.equal(completed.pipelineState.confirmationCorrection, null);
    assert.equal(completed.pipelineState.pendingConfirmationCorrection, null);
  });
});

test("corrects, blocks, and completes runner-trusted validation", async (t) => {
  const trustedValidation = trustedValidationSnapshot();
  const requiredChecks = [
    ...REQUIRED_CHECKS,
    { id: "C2", command: trustedValidation.commands[0].command },
  ];
  const bootstrap = (role) => ({
    ...bootstrapReady(role),
    requiredChecks,
  });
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
    trustedValidation,
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      bootstrap("Worker"),
      reconciliationResolved(),
    ],
    reviewer: [bootstrap("Reviewer")],
    workWorker: [implementationCompleted(), finalization, finalization],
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
            ? "The selected host service is unavailable."
            : "The temporary runner service check passed.",
        ],
        ...options.bindings,
      };
    },
  });

  const paused = await fixture.run({ trustedChecks: ["service-check"] });

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "environment_blocked");
  assert.equal(paused.pause.code, "ERR_TRUSTED_VALIDATION_BLOCKED");
  assert.equal(paused.pause.resumeState, "FINALIZE");
  assert.equal(paused.pipelineState.finalizationResult, null);
  assert.deepEqual(paused.pipelineState.bootstrapCorrections, [
    bootstrapCorrection({
      role: "worker",
      phase: "bootstrap",
      contract: "bootstrap",
      field: "requiredChecks",
      constraint: "includes-runner-trusted-commands",
    }),
  ]);

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(trustedCalls.length, 2);
  assert.equal(
    result.pipelineState.finalizationResult.checks[1].status,
    "PASS",
  );
  assert.match(fixture.calls.worker[1].prompt, /service-check/u);
  assert.match(
    fixture.calls.worker.find(({ prompt }) =>
      prompt.includes("Run the complete project finalization procedure"),
    ).prompt,
    /return NOT_RUN/u,
  );
});

test("turns a runner-trusted check failure into a bounded finalization issue", async (t) => {
  const trustedValidation = trustedValidationSnapshot();
  const requiredChecks = [
    ...REQUIRED_CHECKS,
    { id: "C2", command: trustedValidation.commands[0].command },
  ];
  const captured = new Error("captured trusted validation failure");
  let failedState;
  const fixture = await createFixture(t, {
    trustedValidation,
    worker: [
      clarificationReady(),
      { ...bootstrapReady("Worker"), requiredChecks },
      reconciliationResolved(),
    ],
    reviewer: [{ ...bootstrapReady("Reviewer"), requiredChecks }],
    workWorker: [
      implementationCompleted(),
      {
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
      },
    ],
    onTrustedValidation(options) {
      return {
        status: "FAIL",
        commandIdentity: options.commandIdentity,
        exitCode: 7,
        signal: null,
        timedOut: false,
        evidence: ["Runner-trusted command service-check exited with code 7."],
        ...options.bindings,
      };
    },
    onTransition(run) {
      if (run.pipelineState.workflowState === "RESOLVE_FINDINGS") {
        failedState = run.pipelineState;
        throw captured;
      }
    },
  });

  await assert.rejects(
    fixture.run({ trustedChecks: ["service-check"] }),
    (cause) => cause === captured,
  );

  assert.equal(failedState.finalizationResult.status, "FAIL");
  assert.equal(failedState.finalizationResult.checks[1].executor, "runner");
  assert.deepEqual(failedState.finalizationResult.issues, [
    {
      id: "F1",
      command: trustedValidation.commands[0].command,
      problem: "A runner-trusted validation command failed.",
      evidence: ["Runner-trusted command service-check exited with code 7."],
    },
  ]);
});

for (const [name, invalidEvidence] of [
  ["inconsistent runner exit status", { exitCode: 7 }],
  ["substituted runner identity", { commandIdentity: "f".repeat(64) }],
]) {
  test(`rejects ${name} before attempting finalization advancement`, async (t) => {
    const trustedValidation = trustedValidationSnapshot();
    const finalization = finalizationWithTrustedCheck(trustedValidation);
    const fixture = await createFixture(t, {
      trustedValidation,
      worker: [
        clarificationReady(),
        {
          ...bootstrapReady("Worker"),
          requiredChecks: finalization.requiredChecks,
        },
        reconciliationResolved(),
      ],
      reviewer: [
        {
          ...bootstrapReady("Reviewer"),
          requiredChecks: finalization.requiredChecks,
        },
      ],
      workReviewer: [],
      workWorker: [implementationCompleted(), finalization],
      onTrustedValidation(options) {
        return {
          status: "PASS",
          commandIdentity: options.commandIdentity,
          exitCode: 0,
          signal: null,
          timedOut: false,
          evidence: ["Invalid runner evidence must not be persisted."],
          ...options.bindings,
          ...invalidEvidence,
        };
      },
    });

    const paused = await fixture.run({ trustedChecks: ["service-check"] });

    assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
    assert.equal(paused.pause.reason, "finalization_transition_invalid");
    assert.equal(paused.pipelineState.finalizationResult, null);
    assert.doesNotMatch(JSON.stringify(paused), /Invalid runner evidence/u);
    assert.equal(
      fixture.transitions.some(
        ({ patch }) =>
          patch?.pipelineState?.finalizationResult !== undefined &&
          patch.pipelineState.finalizationResult !== null,
      ),
      false,
    );
  });
}

test("rejects unsafe trusted execution and pauses unverifiable storage cleanup", async (t) => {
  for (const [name, code, reason = "unsafe_git_state"] of [
    [
      "unverifiable storage cleanup",
      "ERR_TRUSTED_VALIDATION_RESOURCE_UNVERIFIABLE",
      "environment_blocked",
    ],
    ["binding drift", "ERR_TRUSTED_VALIDATION_BINDING_CHANGED"],
    ["repository mutation", "ERR_TRUSTED_VALIDATION_MUTATED_REPOSITORY"],
    ["unterminated process tree", "ERR_TRUSTED_VALIDATION_PROCESS_TREE_ACTIVE"],
  ]) {
    await t.test(name, async (t) => {
      const trustedValidation = trustedValidationSnapshot();
      const requiredChecks = [
        ...REQUIRED_CHECKS,
        { id: "C2", command: trustedValidation.commands[0].command },
      ];
      const fixture = await createFixture(t, {
        trustedValidation,
        worker: [
          clarificationReady(),
          { ...bootstrapReady("Worker"), requiredChecks },
          reconciliationResolved(),
        ],
        reviewer: [{ ...bootstrapReady("Reviewer"), requiredChecks }],
        workWorker: [
          implementationCompleted(),
          {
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
          },
        ],
        onTrustedValidation() {
          const error = new Error(`Trusted executor ${name}.`);
          error.code = code;
          throw error;
        },
      });

      const result = await fixture.run({
        trustedChecks: ["service-check"],
      });

      assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
      assert.equal(result.pause.reason, reason);
      if (reason === "environment_blocked")
        assert.equal(result.pause.resumeState, "FINALIZE");
      assert.equal(result.pause.code, code);
    });
  }
});

test("rejects ignored validation-infrastructure drift after trusted execution", async (t) => {
  const trustedValidation = trustedValidationSnapshot();
  const infrastructurePath = "LOCAL_ARTIFACTS/validation.json";
  const validationInfrastructure = [
    infrastructurePath,
    ".agents/skills/finalization/SKILL.md",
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
    trustedValidation,
    worker: [
      clarificationReady(),
      {
        ...bootstrapReady("Worker"),
        requiredChecks,
        validationInfrastructure,
      },
      reconciliationResolved(),
    ],
    reviewer: [
      {
        ...bootstrapReady("Reviewer"),
        requiredChecks,
        validationInfrastructure,
      },
    ],
    workWorker: [
      implementationCompleted(),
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

  const result = await fixture.run({ trustedChecks: ["service-check"] });

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "unsafe_git_state");
  assert.equal(
    result.pause.code,
    "ERR_TRUSTED_VALIDATION_INFRASTRUCTURE_CHANGED",
  );
  assert.equal(result.pipelineState.finalizationResult, null);
});

test("falls back when automatic finalization discovery finds no skill", async (t) => {
  const fixture = await createFixture(t, {
    finalizationSkill: false,
    worker: [
      clarificationReady(),
      {
        ...bootstrapReady("Worker"),
        validationInfrastructure: ["package.json"],
      },
      reconciliationResolved(),
    ],
    reviewer: [
      {
        ...bootstrapReady("Reviewer"),
        validationInfrastructure: ["package.json"],
      },
    ],
    workWorker: [
      implementationCompleted(),
      {
        ...finalizationPassed(""),
        validationInfrastructure: ["package.json"],
      },
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.settings.finalization, "auto");
  assert.equal(
    result.pipelineState.finalizationGuidance.configuredPolicy,
    "auto",
  );
  assert.equal(result.pipelineState.finalizationGuidance.selection, "fallback");
  assert.equal(result.pipelineState.finalizationResult.skillPath, null);
  assert.match(
    fixture.calls.worker.find(({ prompt }) =>
      prompt.includes("Run the complete project finalization procedure"),
    ).prompt,
    /repository instructions and project-defined checks/u,
  );
});

test("uses an explicit finalization skill under a configured artifact root", async (t) => {
  const skillPath = ".agents/skills/finalization/SKILL.md";
  const fixture = await createFixture(t, { artifactRoot: "IGNORED_RUNS" });

  const result = await fixture.run({ finalization: skillPath });

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.artifactRoot, "IGNORED_RUNS");
  assert.equal(
    result.pipelineState.clarificationPath,
    join(
      fixture.projectPath,
      "IGNORED_RUNS",
      "agent-runner",
      "run-1",
      "clarifications.md",
    ),
  );
  assert.equal(result.pipelineState.settings.finalization, skillPath);
  assert.deepEqual(result.pipelineState.finalizationGuidance, {
    configuredPolicy: skillPath,
    selection: "file",
    skillPath,
    selectedFileFingerprint:
      result.pipelineState.finalizationGuidance.selectedFileFingerprint,
    decisionFingerprint:
      result.pipelineState.finalizationGuidance.decisionFingerprint,
  });
  assert.match(
    result.pipelineState.finalizationGuidance.selectedFileFingerprint,
    /^[a-f0-9]{64}$/u,
  );
  assert.match(
    fixture.calls.worker.find(({ prompt }) =>
      prompt.includes("Run the complete project finalization procedure"),
    ).prompt,
    /frozen finalization skill/u,
  );
  assert.doesNotMatch(
    fixture.calls.worker.find(({ prompt }) =>
      prompt.includes("Study the repository"),
    ).prompt,
    /explicitly configured|discovered automatically/u,
  );
  assert.doesNotMatch(JSON.stringify(fixture.calls), /Test validation\./u);
  assert.doesNotMatch(
    JSON.stringify(fixture.transitions),
    /Test validation\./u,
  );
});

test("selects the first safely inspectable conventional skill", async (t) => {
  const skillPath = ".claude/skills/finalization/SKILL.md";
  const validationInfrastructure = ["package.json", skillPath];
  const fixture = await createFixture(t, {
    finalizationSkill: false,
    async prepareProject(projectPath) {
      await mkdir(dirname(join(projectPath, skillPath)), { recursive: true });
      await writeFile(
        join(projectPath, skillPath),
        "---\nname: finalization\ndescription: Alternate validation.\n---\n\nRun tests.\n",
      );
    },
    worker: [
      clarificationReady(),
      {
        ...bootstrapReady("Worker"),
        validationInfrastructure,
      },
      reconciliationResolved(),
    ],
    reviewer: [
      {
        ...bootstrapReady("Reviewer"),
        validationInfrastructure,
      },
    ],
    workWorker: [
      implementationCompleted(),
      {
        ...finalizationPassed(skillPath),
        validationInfrastructure,
      },
    ],
  });

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(
    completed.pipelineState.finalizationGuidance.skillPath,
    skillPath,
  );
  assert.equal(
    fixture.calls.worker.filter(
      ({ schema }) => schema === REPOSITORY_DISCOVERY_SCHEMA,
    ).length,
    1,
  );
  assert.equal(
    fixture.calls.reviewer.filter(
      ({ schema }) => schema === REPOSITORY_DISCOVERY_SCHEMA,
    ).length,
    1,
  );
  assert.deepEqual(
    completed.pipelineState.validationInfrastructure,
    validationInfrastructure,
  );
});

test("requires a new run when frozen guidance content drifts", async (t) => {
  const skillPath = ".agents/skills/finalization/SKILL.md";
  const fixture = await createFixture(t, {
    workWorker: [implementationCompleted()],
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("Implement the changes")
      ) {
        await writeFile(
          join(request.cwd, skillPath),
          "---\nname: finalization\ndescription: Changed validation.\n---\n\nRun another gate.\n",
        );
      }
    },
  });

  const paused = await fixture.run();

  assert.equal(paused.pause.reason, "finalization_skill_invalid");
  assert.equal(paused.pause.code, "ERR_FINALIZATION_GUIDANCE_CHANGED");
  assert.equal(paused.counters.fixRounds ?? 0, 0);
  assert.equal(
    fixture.calls.reviewer.some(
      ({ schema }) => schema === CANDIDATE_REVIEW_SCHEMA,
    ),
    false,
  );
  assert.deepEqual(
    planExecutionPipeline.projections.pause(paused).nextActions,
    [
      {
        type: "start-new-run",
        requirement: "resolved-finalization-guidance",
      },
    ],
  );
});

test("defers skill-guided commit preparation to the constrained commit turn", async (t) => {
  const skillPath = ".agents/skills/finalization/SKILL.md";
  const fixture = await createFixture(t, {
    async prepareProject(projectPath) {
      await writeFile(
        join(projectPath, skillPath),
        `---
name: finalization
description: Test validation and handoff.
---

Run tests and formatting, then stage changes, inspect the cached diff, and draft a commit message.
`,
      );
    },
    workWorker: [
      implementationCompleted(),
      finalizationFailed("F1"),
      resolution({ id: "F1", decision: "FIX" }),
      finalizationPassed(),
    ],
  });

  const result = await fixture.run({ finalization: skillPath });

  assert.equal(result.pipelineState.workflowState, "DONE");
  const implementationCall = fixture.calls.worker.find(({ prompt }) =>
    prompt.includes("Implement the changes"),
  );
  const resolutionCall = fixture.calls.worker.find(({ prompt }) =>
    prompt.includes("For each finding below"),
  );
  const finalizationCalls = fixture.calls.worker.filter(({ prompt }) =>
    prompt.includes("Run the complete project finalization procedure"),
  );
  const commitCall = fixture.calls.worker.find(
    ({ access }) => access === "local-commit",
  );
  assert.ok(implementationCall);
  assert.ok(resolutionCall);
  assert.equal(finalizationCalls.length, 2);
  assert.ok(commitCall);
  for (const call of [implementationCall, resolutionCall]) {
    assert.match(call.prompt, /Do not run the project finalization procedure/u);
    assert.match(call.prompt, /generic commit preparation/u);
    assert.match(call.prompt, /required-check inventory is input only/u);
    assert.doesNotMatch(call.prompt, /Established required-check inventory:/u);
  }
  for (const call of finalizationCalls) {
    assert.match(call.prompt, /Follow every substantive instruction/u);
    assert.match(call.prompt, /staged\/index-relative inspection/u);
    assert.match(call.prompt, /against HEAD or explicit trees/u);
    assert.match(
      call.prompt,
      /neither a validation blocker nor a skipped required check/u,
    );
    assert.match(
      call.prompt,
      /constrained COMMIT executor alone runs git add -A/u,
    );
    assert.match(call.prompt, /PASS covers only the pipeline-owned inventory/u);
    assert.match(call.prompt, /pending external work with its owner/u);
  }
  const confirmation = fixture.calls.reviewer.find(
    ({ schema }) => schema === REVIEW_SCHEMA,
  );
  assert.match(
    confirmation.prompt,
    /operator or another owner is not an omission/u,
  );
  assert.match(confirmation.prompt, /missing genuine pipeline-owned check/u);
  assert.match(commitCall.prompt, /exact supplied subject/u);
  assert.match(commitCall.prompt, /constrained executor alone stages/u);
  assert.match(
    commitCall.prompt,
    /Authorized planned commit:\nfeat\(test\): add behavior/u,
  );
});

test("pauses before invoking a missing explicit finalization skill", async (t) => {
  const trustedValidation = trustedValidationSnapshot();
  let trustedExecutions = 0;
  const fixture = await createFixture(t, {
    trustedValidation,
    onTrustedValidation() {
      trustedExecutions += 1;
      assert.fail("Guidance preflight must not execute validation commands.");
    },
  });

  const result = await fixture.run({
    finalization: "checks/finalization/SKILL.md",
    trustedChecks: ["service-check"],
  });

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "finalization_skill_missing");
  assert.equal(result.pause.resumeState, undefined);
  assert.equal(result.pause.skillPath, "checks/finalization/SKILL.md");
  assert.equal(fixture.calls.worker.length, 0);
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.probeCalls.worker, 0);
  assert.equal(fixture.probeCalls.reviewer, 0);
  assert.equal(trustedExecutions, 0);
  assert.equal(
    fixture.calls.worker.some(({ prompt }) =>
      prompt.includes("Run the complete project finalization procedure"),
    ),
    false,
  );
});

test("requires a new run after an explicit skill is corrected", async (t) => {
  for (const kind of ["missing", "symlink-invalid"]) {
    await t.test(kind, async (t) => {
      const skillPath = `LOCAL_ARTIFACTS/skills/${kind}/SKILL.md`;
      const fixture = await createFixture(t, {
        workWorker: [implementationCompleted(), finalizationPassed(skillPath)],
      });
      const skillDirectory = dirname(join(fixture.projectPath, skillPath));
      if (kind === "symlink-invalid") {
        const externalSkillDirectory = await mkdtemp(
          join(tmpdir(), "agent-runner-external-skill-"),
        );
        t.after(() =>
          rm(externalSkillDirectory, { recursive: true, force: true }),
        );
        await writeFile(
          join(externalSkillDirectory, "SKILL.md"),
          "---\nname: finalization\ndescription: External validation.\n---\n",
        );
        await mkdir(dirname(skillDirectory), { recursive: true });
        await symlink(externalSkillDirectory, skillDirectory, "dir");
      }

      const paused = await fixture.run({ finalization: skillPath });

      assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
      assert.equal(
        paused.pause.reason,
        kind === "missing"
          ? "finalization_skill_missing"
          : "finalization_skill_invalid",
      );
      assert.throws(() =>
        planExecutionPipeline.validateResumeAction(paused, null),
      );
      await rm(skillDirectory, { recursive: true, force: true });
      await mkdir(skillDirectory, { recursive: true });
      await writeFile(
        join(skillDirectory, "SKILL.md"),
        "---\nname: finalization\ndescription: Test validation.\n---\n\nRun tests.\n",
      );

      const resumed = await fixture.run();

      assert.equal(resumed.pipelineState.workflowState, "WAITING_FOR_USER");
      assert.equal(resumed.pause.reason, paused.pause.reason);
      assert.deepEqual(
        planExecutionPipeline.projections.pause(resumed).nextActions,
        [
          {
            type: "start-new-run",
            requirement: "resolved-finalization-guidance",
          },
        ],
      );
    });
  }
});

test("corrects a skill availability status without selected guidance", async (t) => {
  const fixture = await createFinalizationCorrectionFixture(t, {
    workWorker: [
      implementationCompleted(),
      { ...finalizationUnavailable("SKILL_MISSING"), skillPath: "" },
      focusedFinalization(finalizationPassed("")),
    ],
  });

  const completed = await fixture.run({ finalization: "none" });

  assert.equal(completed.pipelineState.workflowState, "DONE");
  const correction = fixture.transitions
    .find(({ options }) => options.activity?.kind === "finalization-correction")
    .patch.pipelineState.finalizationCorrections.at(-1);
  assert.equal(correction.diagnostics[0].field, "status");
  assert.equal(
    correction.diagnostics[0].constraint,
    "selected-finalization-guidance",
  );
  const request = fixture.calls.worker.find(
    ({ schema, access }) =>
      schema === FINALIZATION_SCHEMA && access === "read-only",
  );
  for (const prompt of [request.prompt, request.recoveryPrompt]) {
    assert.match(
      prompt,
      /For PASS, FAIL or BLOCKED, set skillPath to ""\. Do not use SKILL_MISSING or SKILL_INVALID/u,
    );
    assert.doesNotMatch(prompt, /Derive and run the complete gate/u);
  }
});

test("rejects a child session shared by Worker and Reviewer", async (t) => {
  const fixture = await createFixture(t, {
    sessionIds: {
      ...ROLE_SESSIONS,
      reviewer: ROLE_SESSIONS.worker,
    },
  });

  await assert.rejects(
    fixture.run(),
    (error) => error.code === "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
  );
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
});

test("rejects a fresh role turn that reuses its previous session", async (t) => {
  const fixture = await createFixture(t, {
    sessionIds: {
      ...ROLE_SESSIONS,
      worker: [
        ROLE_SESSIONS.worker,
        RESTARTED_ROLE_SESSIONS.worker,
        REBOOTSTRAPPED_WORKER_SESSION,
        REBOOTSTRAPPED_WORKER_SESSION,
      ],
    },
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationProductDecision(),
      compatibilityReady(),
      bootstrapReady("Worker"),
    ],
  });

  await fixture.run();
  fixture.writeClarification(`${fixture.readClarification()}Behavior A.\n`);

  await assert.rejects(
    fixture.run(),
    (error) => error.code === "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
  );
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
});

test("binds corrected candidate and finalization evidence across formatting", async (t) => {
  const fixture = await createFinalizationCorrectionFixture(t, {
    workReviewer: [{ ...reviewApproved(), unexpected: true }],
    workWorker: [
      implementationCompleted(),
      invalidProductionFinalization(),
      focusedFinalization(),
    ],
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes(
          "Run the complete project finalization procedure",
        )
      ) {
        await writeFile(join(request.cwd, "formatted.js"), "export {}\n");
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.ok(
    fixture.transitions.some(
      ({ options }) => options.activity?.kind === "review-correction",
    ),
  );
  const confirmationState = fixture.transitions.find(
    ({ patch }) => patch?.pipelineState?.workflowState === "CONFIRM",
  ).patch.pipelineState;
  assert.notEqual(
    confirmationState.candidateReviewedFingerprint,
    confirmationState.finalizedFingerprint,
  );
  assert.equal(
    confirmationState.reviewCorrection.contentFingerprint,
    confirmationState.candidateReviewedFingerprint,
  );
  assert.equal(
    confirmationState.finalizationCorrections[0].contentFingerprint,
    confirmationState.finalizedFingerprint,
  );
});

test("corrects candidate Reviewer findings status with a precise diagnostic", async (t) => {
  const fixture = await createConvergenceFixture(t, {
    reuseFinalizationReceipt: true,
    workReviewer: [{ ...reviewApproved(), status: "FINDINGS" }],
  });

  const result = await fixture.run();
  const candidateCalls = fixture.calls.reviewer.filter(
    ({ schema }) => schema === CANDIDATE_REVIEW_SCHEMA,
  );
  const { reviewCorrection } = fixture.transitions.find(
    ({ patch }) => (patch?.pipelineState?.reviewCorrection ?? null) !== null,
  ).patch.pipelineState;

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(candidateCalls.length, 2);
  assert.equal(candidateCalls[1].access, "read-only");
  assert.equal(candidateCalls[1].session, undefined);
  assert.deepEqual(reviewCorrection.diagnostics, [
    {
      role: "reviewer",
      phase: "review",
      contract: "candidate-review",
      field: "findings",
      constraint: "nonempty-when-findings",
    },
  ]);
  assert.ok(
    candidateCalls[1].prompt.includes(
      JSON.stringify(reviewCorrection, null, 2),
    ),
  );
});

test("binds candidate review correction to edited validation infrastructure", async (t) => {
  let establishedFingerprint;
  const fixture = await createFixture(t, {
    workReviewer: [
      { ...reviewApproved(), status: "FINDINGS" },
      reviewApproved(),
      terminalConfirmation(reviewApproved("ACCEPTED")),
    ],
    async onRoleRun(role, request) {
      if (role === "worker" && request.schema === IMPLEMENTATION_SCHEMA) {
        establishedFingerprint =
          fixture.currentRun.pipelineState.validationInfrastructureFingerprint;
        await writeFile(join(request.cwd, "package.json"), EDITED_PACKAGE);
      }
    },
  });

  const completed = await fixture.run();
  const { finalizationResult, reviewCorrection } = fixture.transitions.findLast(
    ({ patch }) => patch?.pipelineState?.workflowState === "COMMIT",
  ).patch.pipelineState;

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.completedCommits.length, 1);
  assert.ok(
    fixture.transitions.some(
      ({ options }) => options.activity?.kind === "review-correction",
    ),
  );
  assert.equal(
    reviewCorrection.validationInfrastructureFingerprint,
    finalizationResult.validationInfrastructureFingerprint,
  );
  assert.notEqual(
    reviewCorrection.validationInfrastructureFingerprint,
    establishedFingerprint,
  );
});

test("retains a consumed candidate correction across an accepted validation change", async (t) => {
  let establishedFingerprint;
  const fixture = await createFixture(t, {
    workReviewer: [
      { ...reviewApproved(), status: "FINDINGS" },
      reviewApproved(),
      terminalConfirmation(reviewApproved("ACCEPTED")),
    ],
    async onRoleRun(role, request) {
      if (role === "worker" && request.schema === FINALIZATION_SCHEMA) {
        establishedFingerprint =
          fixture.currentRun.pipelineState.validationInfrastructureFingerprint;
        await writeFile(join(request.cwd, "package.json"), EDITED_PACKAGE);
      }
    },
  });

  const completed = await fixture.run();
  const committing = fixture.transitions.findLast(
    ({ patch }) => patch?.pipelineState?.workflowState === "COMMIT",
  ).patch.pipelineState;

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.completedCommits.length, 1);
  assert.equal(committing.finalizationResult.validationChanged, true);
  assert.equal(
    committing.reviewCorrection.validationInfrastructureFingerprint,
    establishedFingerprint,
  );
  assert.notEqual(
    committing.validationInfrastructureFingerprint,
    establishedFingerprint,
  );
});

test("runs lazy execution with one Worker source fork and no review roles", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    sourceSession: SOURCE_SESSION,
    worker: [clarificationReady(), bootstrapReady("Worker")],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      checkAndFix(),
      cleanConfirmation(),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.settings.mode, "lazy");
  assert.deepEqual(result.pipelineState.backendVersions, {
    worker: "fake-1.0.0",
  });
  assert.equal(result.pipelineState.lazySourceForkConsumed, true);
  assert.equal(
    result.pipelineState.cleanConfirmationFingerprint,
    result.pipelineState.finalizedFingerprint,
  );
  assert.equal(
    result.pipelineState.reviewedFingerprint,
    result.pipelineState.finalizedFingerprint,
  );
  assert.equal(fixture.probeCalls.worker, 1);
  assert.equal(fixture.probeCalls.reviewer, 0);
  assert.equal(fixture.probeCalls.arbiter, 0);
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
  assert.equal(
    fixture.calls.worker.filter(({ session }) => session?.mode === "fork")
      .length,
    1,
  );
  assert.deepEqual(fixture.calls.worker[0].session, {
    mode: "fork",
    id: SOURCE_SESSION,
  });
  assert.ok(
    fixture.calls.worker
      .slice(1)
      .every(({ session }) => session?.mode === "continue"),
  );
  assert.deepEqual(
    result.sessionLineage.children.map(({ role }) => role),
    ["worker"],
  );
});

for (const mode of ["lazy", "combined"]) {
  test(`automatically corrects invalid ${mode} check output in a fresh session`, async (t) => {
    const fixture = await createConvergenceFixture(t, {
      mode,
      reuseFinalizationReceipt: true,
      workWorker: [
        finalizationPassed(),
        { ...checkAndFix(), rejected: "not retained" },
        checkAndFix(),
        cleanConfirmation(),
      ],
    });

    const completed = await fixture.run();
    const correctionCall = fixture.calls.worker.find(({ prompt }) =>
      prompt.includes(
        "previous structured lazy checkpoint result was rejected",
      ),
    );
    const correctionState = fixture.transitions.find(
      ({ patch }) =>
        patch?.pipelineState?.pendingLazyCorrection !== null &&
        patch?.pipelineState?.pendingLazyCorrection !== undefined,
    ).patch.pipelineState;

    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.equal(correctionCall.session, undefined);
    assert.equal(correctionState.pendingLazyCorrection.phase, "CHECK_AND_FIX");
    assert.equal(correctionState.pendingLazyCorrection.attempt, 1);
    assert.equal(correctionState.pendingLazyCorrection.fixRoundCharged, false);
    assert.equal(correctionState.lazyCorrections.length, 1);
    assert.equal(completed.counters.fixRounds, 1);
  });
}

test("corrects a classified lazy provider failure without retaining diagnostics", async (t) => {
  let rejected = false;
  const fixture = await createConvergenceFixture(t, {
    mode: "lazy",
    reuseFinalizationReceipt: true,
    workWorker: [finalizationPassed(), checkAndFix(), cleanConfirmation()],
    onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("If you find any problems, fix them") &&
        !request.prompt.includes("Pending correction diagnostic batch") &&
        !rejected
      ) {
        rejected = true;
        const error = new Error("DO_NOT_PERSIST provider details");
        error.failureClass = "structured-output";
        throw error;
      }
    },
  });

  const completed = await fixture.run();
  const correctionState = fixture.transitions.find(
    ({ patch }) =>
      patch?.pipelineState?.pendingLazyCorrection?.diagnostics?.[0]
        ?.constraint === "provider-structured-output",
  ).patch.pipelineState;

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(
    correctionState.pendingLazyCorrection.diagnostics[0].constraint,
    "provider-structured-output",
  );
  assert.doesNotMatch(JSON.stringify(fixture.transitions), /DO_NOT_PERSIST/u);
});

for (const mode of ["lazy", "combined"]) {
  test(`rechecks an invalid content-changing ${mode} result before finalization`, async (t) => {
    let changed = false;
    const fixture = await createFixture(t, {
      mode,
      worker: [
        clarificationReady(),
        bootstrapReady("Worker"),
        ...(mode === "combined" ? [reconciliationResolved()] : []),
      ],
      workWorker: [
        implementationCompleted(),
        { ...checkAndFix("CHANGED"), unexpected: "rejected" },
        checkAndFix(),
        cleanConfirmation(),
        finalizationPassed(),
      ],
      async onRoleRun(role, request) {
        if (
          role === "worker" &&
          request.prompt.includes("If you find any problems, fix them") &&
          !changed
        ) {
          changed = true;
          await writeFile(join(request.cwd, "invalid-lazy-fix.txt"), "fixed\n");
        }
      },
    });

    const completed = await fixture.run({ maxFixRoundsPerStep: 1 });
    const finalizations = fixture.calls.worker.filter(({ prompt }) =>
      prompt.includes("Run the complete project finalization procedure"),
    );

    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.equal(finalizations.length, 1);
    assert.equal(completed.counters.fixRounds, 1);
    assert.ok(
      fixture.transitions.some(
        ({ patch }) =>
          patch?.pipelineState?.pendingLazyCorrection?.fixRoundCharged === true,
      ),
    );
  });
}

test("does not recount an invalid lazy mutation when finalization restores its fingerprint", async (t) => {
  let changed = false;
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [clarificationReady(), bootstrapReady("Worker")],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      { ...checkAndFix("CHANGED"), unexpected: "rejected" },
      finalizationPassed(),
      checkAndFix(),
      cleanConfirmation(),
    ],
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("If you find any problems, fix them") &&
        !changed
      ) {
        changed = true;
        await writeFile(join(request.cwd, "restored-lazy-fix.txt"), "fixed\n");
      } else if (
        role === "worker" &&
        changed &&
        request.prompt.includes(
          "Run the complete project finalization procedure",
        )
      ) {
        await rm(join(request.cwd, "restored-lazy-fix.txt"));
      }
    },
  });

  const completed = await fixture.run({ maxFixRoundsPerStep: 1 });

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.counters.fixRounds, 1);
});

test("corrects invalid lazy clean confirmation without changing its scope", async (t) => {
  const fixture = await createConvergenceFixture(t, {
    mode: "lazy",
    reuseFinalizationReceipt: true,
    workWorker: [
      finalizationPassed(),
      checkAndFix(),
      { ...cleanConfirmation(), unexpected: "rejected" },
      cleanConfirmation(),
    ],
  });

  const completed = await fixture.run();
  const correctionCall = fixture.calls.worker.find(({ prompt }) =>
    prompt.includes("Pending correction diagnostic batch"),
  );

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(correctionCall.access, "read-only");
  assert.equal(correctionCall.session, undefined);
  assert.equal(
    completed.pipelineState.cleanConfirmationFingerprint,
    completed.pipelineState.finalizedFingerprint,
  );
});

test("binds a lazy clean-confirmation correction to edited validation infrastructure", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [clarificationReady(), bootstrapReady("Worker")],
    workWorker: [
      implementationCompleted(),
      checkAndFix(),
      { ...cleanConfirmation(), unexpected: "rejected" },
      cleanConfirmation(),
      finalizationPassed(),
      terminalLazyConfirmation(cleanConfirmation("ACCEPTED")),
    ],
    async onRoleRun(role, request) {
      if (role === "worker" && request.schema === IMPLEMENTATION_SCHEMA) {
        await writeFile(join(request.cwd, "package.json"), EDITED_PACKAGE);
      }
    },
  });

  const completed = await fixture.run();
  const { finalizationResult, lazyCorrections } = fixture.transitions.findLast(
    ({ patch }) => patch?.pipelineState?.workflowState === "COMMIT",
  ).patch.pipelineState;

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pause, null);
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
        worker: [clarificationReady(), bootstrapReady("Worker")],
        workWorker: [
          implementationCompleted(),
          checkAndFix(),
          { ...cleanConfirmation(), unexpected: "rejected" },
          cleanConfirmation(),
        ],
        onRoleRun(role, request) {
          if (
            role === "worker" &&
            request.schema === CANDIDATE_CLEAN_CONFIRM_SCHEMA
          ) {
            cleanCalls += 1;
          }
        },
      });
      const validationInfrastructureFingerprint =
        fixture.runtime.git.validationInfrastructureFingerprint;
      fixture.runtime.git.validationInfrastructureFingerprint = (options) =>
        cleanCalls >= driftCall && options.paths.includes("package.json")
          ? "d".repeat(64)
          : validationInfrastructureFingerprint(options);

      const paused = await fixture.run();

      assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
      assert.equal(paused.pause.reason, "unsafe_git_state");
      assert.equal(paused.pause.code, "ERR_LAZY_CORRECTION_SCOPE_CHANGED");
      assert.equal(cleanCalls, driftCall);
      assert.equal(paused.pipelineState.pendingLazyCorrection, null);
      assert.equal(paused.pipelineState.finalizationResult, null);
      assert.equal(
        fixture.calls.worker.filter(
          ({ schema }) => schema === FINALIZATION_SCHEMA,
        ).length,
        0,
      );
    });
  }
});

test("keeps one lazy Worker source fork across multiple commits", async (t) => {
  const plan = `## Commit 1: feat(test): add first lazy behavior

Implement the first behavior.

## Commit 2: fix(test): add second lazy behavior

Implement the second behavior.`;
  const fixture = await createFixture(t, {
    mode: "lazy",
    plan,
    sourceSession: SOURCE_SESSION,
    worker: [clarificationReady(), bootstrapReady("Worker", [1, 2])],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      checkAndFix(),
      cleanConfirmation(),
      implementationCompleted(),
      finalizationPassed(),
      checkAndFix(),
      cleanConfirmation(),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.completedCommits.length, 2);
  assert.equal(
    fixture.calls.worker.filter(({ session }) => session?.mode === "fork")
      .length,
    1,
  );
  assert.deepEqual(
    result.sessionLineage.children.map(({ role }) => role),
    ["worker"],
  );
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    2,
  );
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
});

test("converges a content-changing lazy check before terminal finalization", async (t) => {
  let changed = false;
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [clarificationReady(), bootstrapReady("Worker")],
    workWorker: [
      implementationCompleted(),
      checkAndFix("CHANGED"),
      checkAndFix(),
      cleanConfirmation(),
      finalizationPassed(),
    ],
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("If you find any problems, fix them") &&
        !changed
      ) {
        changed = true;
        await writeFile(join(request.cwd, "lazy-fix.txt"), "fixed\n");
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 2);
  assert.equal(
    fixture.calls.worker.filter(({ prompt }) =>
      prompt.includes("Run the complete project finalization procedure"),
    ).length,
    1,
  );
  const phases = fixture.transitions
    .map(({ patch }) => patch?.pipelineState?.workflowState)
    .filter(Boolean);
  const candidateConfirmation = phases.indexOf(
    "CLEAN_CONFIRM",
    phases.indexOf("CHECK_AND_FIX"),
  );
  const finalization = phases.indexOf("FINALIZE", candidateConfirmation);
  assert.ok(candidateConfirmation >= 0);
  assert.ok(finalization > candidateConfirmation);
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
});

test("routes lazy confirmation findings directly back to Worker fixing", async (t) => {
  let checkRound = 0;
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [clarificationReady(), bootstrapReady("Worker")],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      checkAndFix(),
      terminalLazyConfirmation(cleanConfirmationFindings("R1")),
      checkAndFix("CHANGED"),
      finalizationPassed(),
      checkAndFix(),
      cleanConfirmation(),
    ],
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("If you find any problems, fix them")
      ) {
        checkRound += 1;
        if (checkRound === 2) {
          await writeFile(join(request.cwd, "confirmation-fix.txt"), "fixed\n");
        }
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 3);
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
  assert.ok(
    fixture.transitions.some(
      ({ patch }) =>
        patch?.pipelineState?.workflowState === "CHECK_AND_FIX" &&
        patch.pipelineState.findings.some(({ id }) => id === "R1"),
    ),
  );
});

test("retains corrected finalization evidence for an ordinary unchanged terminal finding", async (t) => {
  const ordinaryFinding = {
    ...cleanConfirmationFindings("R1"),
    findings: [
      {
        id: "R1",
        file: "package.json",
        problem: "The implementation needs a second assessment.",
        reason: "The current behavior may already satisfy the requirement.",
        suggestedAction: "Reassess the implementation against the requirement.",
      },
    ],
  };
  const fixture = await createConvergenceFixture(t, {
    mode: "lazy",
    reuseFinalizationReceipt: true,
    workWorker: [
      { ...checkAndFix(), unexpected: "rejected" },
      checkAndFix(),
      cleanConfirmation(),
      finalizationPassed(),
      terminalLazyConfirmation(ordinaryFinding),
      { ...checkAndFix(), unexpected: "rejected" },
      checkAndFix(),
      cleanConfirmation(),
      terminalLazyConfirmation(cleanConfirmation()),
    ],
  });

  const result = await fixture.run();
  const finalizationCalls = fixture.calls.worker.filter(({ prompt }) =>
    prompt.includes("Run the complete project finalization procedure"),
  );

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 2);
  assert.equal(finalizationCalls.length, 1);
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === CHECK_AND_FIX_SCHEMA)
      .length,
    4,
  );
  assert.equal(
    fixture.calls.worker.filter(
      ({ schema }) => schema === CANDIDATE_CLEAN_CONFIRM_SCHEMA,
    ).length,
    2,
  );
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
});

test("pauses atomically when content drifts before lazy terminal confirmation", async (t) => {
  let drifted = false;
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [clarificationReady(), bootstrapReady("Worker")],
    workWorker: [
      implementationCompleted(),
      checkAndFix(),
      cleanConfirmation(),
      finalizationPassed(),
    ],
    onTransition(_run, _patch, options) {
      if (
        !drifted &&
        options.activity?.phase === "finalization" &&
        options.activity.kind === "passed"
      ) {
        drifted = true;
      }
    },
  });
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

test("reruns finalization when validation infrastructure drifts during lazy reconvergence", async (t) => {
  let candidateRounds = 0;
  let drifted = false;
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [clarificationReady(), bootstrapReady("Worker")],
    workWorker: [
      implementationCompleted(),
      checkAndFix(),
      cleanConfirmation(),
      finalizationPassed(),
      terminalLazyConfirmation(cleanConfirmationFindings("R1")),
      checkAndFix(),
      cleanConfirmation(),
      finalizationPassed(),
      terminalLazyConfirmation(cleanConfirmation("ACCEPTED")),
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
  const validationInfrastructureFingerprint =
    fixture.runtime.git.validationInfrastructureFingerprint;
  fixture.runtime.git.validationInfrastructureFingerprint = (options) =>
    drifted && options.paths.includes("package.json")
      ? "d".repeat(64)
      : validationInfrastructureFingerprint(options);

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    2,
  );
});

test("retains finalization evidence after unchanged independent terminal resolution", async (t) => {
  const fixture = await createFixture(t, {
    workReviewer: [
      reviewApproved(),
      terminalConfirmation(reviewFindings("R1")),
      reviewApproved(),
      terminalConfirmation(reviewApproved()),
    ],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
    ],
  });

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    1,
  );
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
  const finalization = completed.pipelineState.finalizationResult;
  assert.equal(completed.pipelineState.finalizationGuidance.selection, "file");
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

test("terminal review keeps an exact Arbiter decision after working capacity is reached", async (t) => {
  const candidate = reviewFindings("R1", "R2");
  const terminal = reviewFindings("R1");
  const ruling = {
    findingId: "R1",
    direction: "REVIEWER_CORRECT",
    rationale: "The issue still requires a fix.",
  };
  const dispute = (findingId) => ({
    findingId,
    reason: "The implementation already addresses the issue.",
    evidence: ["Inspected the implementation."],
  });
  const priorDispute = dispute("R1");
  const filler = Array.from(
    { length: MAX_WORKING_FINDING_DECISIONS - 1 },
    (_, index) => ({ ...ruling, findingId: `R${index + 3}` }),
  );
  const fixture = await createFixture(t, {
    arbiter: [findingArbitration("REVIEWER_CORRECT")],
    workReviewer: [
      candidate,
      reconsideration("UPHOLD", "R2"),
      reviewApproved(),
      terminalConfirmation(terminal),
    ],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }, { id: "R2", decision: "FIX" }),
    ],
    onTransition(run, _patch, { activity }) {
      const state = run.pipelineState;
      if (activity?.phase === "review" && activity.kind === "findings") {
        fixture.persistPipelineState({
          ...state,
          pendingDisputes: [dispute("R2")],
          disputeCounts: { R1: 1, R2: 1 },
          disputeHistory: [
            {
              findingId: "R1",
              attempt: 1,
              direction: "UPHOLD",
              workerReason: priorDispute.reason,
              workerEvidence: priorDispute.evidence,
              reviewerReason: "The issue still applies.",
              reviewerEvidence: [],
            },
          ],
          findingArbitrations: [ruling, ...filler],
        });
      } else if (activity?.kind === "finding-arbitrated") {
        assert.equal(
          state.findingArbitrations.length,
          MAX_WORKING_FINDING_DECISIONS,
        );
        assert.deepEqual(
          state.findingArbitrations.find(({ findingId }) => findingId === "R1"),
          ruling,
        );
        assert.ok(
          state.findingArbitrations.some(({ findingId }) => findingId === "R2"),
        );
      } else if (
        activity?.phase === "confirmation" &&
        activity.kind === "findings"
      ) {
        assert.deepEqual(state.pendingDisputes, []);
        // A resumed checkpoint can still carry a request from the older router.
        fixture.persistPipelineState({
          ...state,
          pendingDisputes: [priorDispute],
        });
      } else if (state.workflowState === "CONFIRM") {
        // Simulate an older bounded working view. The adjudication remains
        // available in exact history while terminal review runs.
        const findingArbitrations = state.findingArbitrations.filter(
          ({ findingId }) => findingId !== "R1",
        );
        fixture.persistPipelineState({
          ...state,
          findingArbitrations: [
            ...findingArbitrations,
            { ...ruling, findingId: "R34" },
          ],
        });
      }
    },
  });
  const paused = await fixture.run({
    maxDisputesPerFinding: 1,
    maxFixRoundsPerStep: 1,
  });
  const state = paused.pipelineState;
  assert.equal(paused.pause?.reason, "fix_limit_reached");
  assert.deepEqual(state.findings, terminal.findings);
  assert.deepEqual(state.pendingDisputes, []);
  assert.equal(fixture.calls.arbiter.length, 1);
});

test("reruns finalization when retained candidate-review correction scope drifts", async (t) => {
  let drifted = false;
  const fixture = await createFixture(t, {
    workReviewer: [
      reviewApproved(),
      terminalConfirmation(reviewFindings("R1")),
      { ...reviewApproved(), unexpected: "field" },
      reviewApproved(),
      terminalConfirmation(reviewApproved("ACCEPTED")),
    ],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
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
  const validationInfrastructureFingerprint =
    fixture.runtime.git.validationInfrastructureFingerprint;
  fixture.runtime.git.validationInfrastructureFingerprint = (options) =>
    drifted && options.paths.includes("package.json")
      ? "c".repeat(64)
      : validationInfrastructureFingerprint(options);

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    2,
  );
  assert.equal(completed.pipelineState.reviewCorrection, null);
  assert.equal(completed.pipelineState.pendingReviewCorrection, null);
});

test("persists repeated terminal finalization after changed content with runner-trusted PASS and FAIL evidence", async (t) => {
  for (const trustedOutcome of ["PASS", "FAIL"]) {
    await t.test(trustedOutcome, async (t) => {
      const expectedOutcomes =
        trustedOutcome === "PASS" ? ["PASS", "PASS"] : ["PASS", "FAIL", "PASS"];
      const { fixture, trustedOutcomes } = await createRevision55Fixture(t, {
        trustedOutcomes: expectedOutcomes,
      });

      const completed = await fixture.run({
        trustedChecks: ["service-check"],
      });
      const finalizationTransitions = fixture.transitions.filter(
        ({ patch, options }) =>
          options.activity?.phase === "finalization" &&
          patch?.pipelineState?.finalizationResult?.checks.some(
            ({ executor }) => executor === "runner",
          ),
      );
      const initialTransition = finalizationTransitions[0];
      const correctedTransition = finalizationTransitions[1];

      assert.equal(completed.pipelineState.workflowState, "DONE");
      assert.notEqual(initialTransition, undefined);
      assert.notEqual(correctedTransition, undefined);
      assert.equal(
        correctedTransition.patch.pipelineState.pendingFinalizationCorrection,
        null,
      );
      assert.equal(
        correctedTransition.patch.pipelineState.finalizationResult.status,
        trustedOutcome,
      );
      assert.notEqual(
        correctedTransition.patch.pipelineState.finalizationResult.fingerprint,
        initialTransition.patch.pipelineState.finalizationResult.fingerprint,
      );
      assert.equal(
        correctedTransition.patch.pipelineState.lazyCorrections.length,
        0,
      );
      assert.equal(
        correctedTransition.patch.pipelineState.pendingLazyCorrection,
        null,
      );
      assert.deepEqual(trustedOutcomes, expectedOutcomes);
      assert.equal(fixture.calls.reviewer.length, 0);
      assert.equal(fixture.calls.arbiter.length, 0);
    });
  }
});

test("pauses an invalid corrected finalization transition at its resumable checkpoint", async (t) => {
  const rejectedProviderSummary = "DO_NOT_PERSIST_PROVIDER_SUMMARY";
  const rejectedRunnerEvidence = "DO_NOT_PERSIST_RUNNER_EVIDENCE";
  const { fixture } = await createRevision55Fixture(t, {
    refinalizationSummary: rejectedProviderSummary,
    resumeFinalization: true,
    trustedOutcomes: ["PASS", "PASS", "PASS"],
    trustedEvidence: (call) =>
      call === 2 ? rejectedRunnerEvidence : "The runner-trusted check passed.",
  });
  const transition = fixture.runtime.transition;
  let rejectTransition = true;
  fixture.runtime.transition = (patch, options) => {
    if (
      rejectTransition &&
      options.activity?.phase === "finalization" &&
      patch.pipelineState.workflowState === "CONFIRM" &&
      patch.pipelineState.finalizationCorrections.length === 1 &&
      patch.pipelineState.finalizationResult !== null
    ) {
      rejectTransition = false;
      const error = new Error("Unexpected finalization transition invariant.");
      error.code = "ERR_INVALID_PLAN_EXECUTION_STATE";
      throw error;
    }
    return transition(patch, options);
  };

  const paused = await fixture.run({ trustedChecks: ["service-check"] });
  const projected = planExecutionPipeline.projections.pause(paused);

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pipelineState.finalizationResult, null);
  assert.equal(paused.pipelineState.finalizationCorrections.length, 1);
  assert.equal(paused.pipelineState.pendingFinalizationCorrection, null);
  assert.deepEqual(projected, {
    reason: "finalization_transition_invalid",
    code: "ERR_FINALIZATION_TRANSITION_INVALID",
    explanation:
      "The runner could not persist the validated finalization transition. The last valid FINALIZE checkpoint was retained and can be retried.",
    evidence: [
      "The rejected finalization evidence was not persisted.",
      "Resume retries the bounded FINALIZE checkpoint.",
    ],
    resumeState: "FINALIZE",
    nextActions: [{ type: "resume", action: null }],
  });
  assert.doesNotThrow(() =>
    planExecutionPipeline.validateResumeAction(paused, null),
  );
  assert.doesNotMatch(JSON.stringify(paused), /DO_NOT_PERSIST/u);
  assert.doesNotMatch(JSON.stringify(fixture.transitions), /DO_NOT_PERSIST/u);

  const completed = await fixture.run();
  assert.equal(completed.pipelineState.workflowState, "DONE");
});

for (const mode of ["lazy", "combined"]) {
  test(`pauses repeated unsupported ${mode} convergence results`, async (t) => {
    const fixture = await createFixture(t, {
      mode,
      worker: [
        clarificationReady(),
        bootstrapReady("Worker"),
        ...(mode === "combined" ? [reconciliationResolved()] : []),
      ],
      workWorker: [
        implementationCompleted(),
        finalizationPassed(),
        checkAndFix("REFINALIZE"),
        checkAndFix("REFINALIZE"),
      ],
    });

    const paused = await fixture.run();

    assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
    assert.equal(paused.pause.reason, "lazy_output_invalid");
    assert.equal(paused.pause.resumeState, "CHECK_AND_FIX");
    assert.deepEqual(paused.pipelineState.pendingLazyCorrection.diagnostics, [
      {
        role: "worker",
        phase: "check-and-fix",
        contract: "lazy-check-and-fix",
        field: "result",
        constraint: "semantic-contract",
      },
    ]);
  });
}

test("rejects repository mutation during lazy clean confirmation", async (t) => {
  let mutated = false;
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [clarificationReady(), bootstrapReady("Worker")],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      checkAndFix(),
      cleanConfirmation(),
    ],
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("Return CLEAN only") &&
        !mutated
      ) {
        mutated = true;
        await writeFile(
          join(request.cwd, "invalid-confirmation.txt"),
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

test("bounds repeated lazy confirmation findings without arbitration", async (t) => {
  const fixture = await createConvergenceFixture(t, {
    mode: "lazy",
    reuseFinalizationReceipt: true,
    settings: {
      maxFixRoundsPerStep: 5,
      maxSameFindingRounds: 1,
      stagnationWindowRounds: 10,
    },
    workWorker: [
      finalizationPassed(),
      checkAndFix(),
      cleanConfirmationFindings("R1"),
      checkAndFix(),
      cleanConfirmationFindings("R1"),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "no_progress");
  assert.equal(result.pause.resumeState, "CHECK_AND_FIX");
  assert.equal(result.counters.fixRounds, 2);
  assert.equal(result.counters.correctionRounds, 1);
  assert.deepEqual(result.pipelineState.sameFindingRounds, { R1: 1 });
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
  assert.equal(
    planExecutionPipeline.projections
      .pause(fixture.currentRun)
      .nextActions.some(({ action }) => action?.type === "override-finding"),
    false,
  );
  await assert.rejects(
    fixture.run({}, { type: "override-finding", findingId: "R1" }),
    /Finding override is not applicable/u,
  );
});

test("applies additional lazy fix rounds without resetting prior progress", async (t) => {
  let checkRound = 0;
  const fixture = await createFixture(t, {
    mode: "lazy",
    modeSettings: {
      maxFixRoundsPerStep: 1,
      maxSameFindingRounds: 10,
      stagnationWindowRounds: 10,
    },
    worker: [clarificationReady(), bootstrapReady("Worker")],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      checkAndFix(),
      cleanConfirmationFindings("R1"),
      checkAndFix(),
      cleanConfirmationFindings("R1"),
      checkAndFix("CHANGED"),
      finalizationPassed(),
      checkAndFix(),
      cleanConfirmation(),
    ],
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("If you find any problems, fix them")
      ) {
        checkRound += 1;
        if (checkRound === 3) {
          await writeFile(join(request.cwd, "extra-lazy-fix.txt"), "fixed\n");
        }
      }
    },
  });

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "fix_limit_reached");
  assert.equal(paused.pause.resumeState, "CHECK_AND_FIX");
  assert.equal(paused.counters.fixRounds, 1);
  assert.equal(paused.counters.correctionRounds, 0);

  const result = await fixture.run({}, { type: "extra-fix-rounds", amount: 3 });

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.additionalFixRounds, 3);
  assert.equal(result.counters.fixRounds, 4);
  assert.equal(result.counters.correctionRounds, 1);
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
});

test("bounds repeated content-changing lazy checks", async (t) => {
  let checkRound = 0;
  const fixture = await createFixture(t, {
    mode: "lazy",
    modeSettings: {
      maxFixRoundsPerStep: 1,
      maxSameFindingRounds: 10,
      stagnationWindowRounds: 10,
    },
    worker: [clarificationReady(), bootstrapReady("Worker")],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      checkAndFix("CHANGED"),
      finalizationPassed(),
      checkAndFix("CHANGED"),
      finalizationPassed(),
      checkAndFix(),
      cleanConfirmation(),
    ],
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("If you find any problems, fix them")
      ) {
        checkRound += 1;
        if (checkRound <= 2) {
          await writeFile(
            join(request.cwd, `bounded-lazy-fix-${checkRound}.txt`),
            "fixed\n",
          );
        }
      }
    },
  });

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "fix_limit_reached");
  assert.equal(paused.pause.resumeState, "CHECK_AND_FIX");
  assert.equal(paused.counters.fixRounds, 1);

  const result = await fixture.run({}, { type: "extra-fix-rounds", amount: 2 });

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.additionalFixRounds, 2);
  assert.equal(result.counters.fixRounds, 3);
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
});

test("routes finalization failures through a fix and the complete gate", async (t) => {
  const fixture = await createFixture(t, {
    workWorker: [
      implementationCompleted(),
      finalizationFailed("F1"),
      resolution({ id: "F1", decision: "FIX" }),
      finalizationPassed(),
    ],
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("For each finding below")
      ) {
        await writeFile(
          join(request.cwd, "source.js"),
          "export const value = 2;\n",
        );
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 1);
  assert.equal(result.counters.correctionRounds, 0);
  assert.equal(result.pipelineState.finalizationResult.status, "PASS");
  assert.equal(fixture.calls.reviewer.length, 4);
});

test("projects blockers when lazy finalization correction stagnates", async (t) => {
  const privateFailure = {
    ...finalizationFailed("F3"),
    summary: "PRIVATE_FINALIZATION_SUMMARY",
    issues: [
      {
        id: "F3",
        command: "PRIVATE_FINALIZATION_COMMAND",
        problem: "PRIVATE_FINALIZATION_PROBLEM",
        evidence: ["PRIVATE_FINALIZATION_EVIDENCE"],
      },
    ],
  };
  const fixture = await createConvergenceFixture(t, {
    mode: "lazy",
    settings: {
      maxFixRoundsPerStep: 10,
      maxSameFindingRounds: 10,
      stagnationWindowRounds: 1,
    },
    workWorker: [
      checkAndFix(),
      cleanConfirmation(),
      finalizationFailed("F1"),
      resolution({ id: "F1", decision: "FIX" }),
      checkAndFix(),
      cleanConfirmation(),
      privateFailure,
      resolution({ id: "F3", decision: "FIX" }),
      checkAndFix(),
      cleanConfirmation(),
      privateFailure,
    ],
  });

  const result = await fixture.run();
  const projection = planExecutionPipeline.projections.pause(result);

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "no_progress");
  assert.equal(result.pause.resumeState, "RESOLVE_FINDINGS");
  assert.equal(result.counters.fixRounds, 3);
  assert.equal(result.counters.correctionRounds, 1);
  assert.equal(result.pipelineState.blockedSinceStagnation, 1);
  assert.deepEqual(result.pipelineState.sameFindingRounds, {});
  assert.deepEqual(
    result.pipelineState.correctionHistory.map(
      ({ finalizationIssueIds, findingIds }) => ({
        finalizationIssueIds,
        findingIds,
      }),
    ),
    [{ finalizationIssueIds: ["F3"], findingIds: [] }],
  );
  assert.equal(
    result.pipelineState.finalizationResult.issues[0].command,
    "PRIVATE_FINALIZATION_COMMAND",
  );
  assert.deepEqual(result.pipelineState.findings, []);
  assert.deepEqual(projection, {
    reason: "no_progress",
    code: null,
    explanation: "The correction loop reached a bounded no-progress condition.",
    evidence: ["Finalization blocker F3 remains unresolved."],
    resumeState: "RESOLVE_FINDINGS",
    nextActions: [
      {
        type: "start-new-run",
        requirement: "resolved-finalization-blockers",
      },
    ],
  });
  assert.doesNotMatch(
    JSON.stringify(projection),
    /PRIVATE_FINALIZATION_(?:SUMMARY|COMMAND|PROBLEM|EVIDENCE)/u,
  );
  assert.equal(
    fixture.calls.worker.filter(({ prompt }) =>
      prompt.includes("Run the complete project finalization procedure"),
    ).length,
    2,
  );
  assert.equal(
    fixture.calls.worker.filter(({ prompt }) =>
      prompt.includes("For each finding below"),
    ).length,
    1,
  );
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
});

test("invalidates finalization and review after fixing a review finding", async (t) => {
  const validationStates = [];
  const fixture = await createFixture(t, {
    workReviewer: [reviewFindings("R1"), reviewApproved()],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
    ],
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("For each finding below")
      ) {
        await writeFile(
          join(request.cwd, "source.js"),
          "export const value = 2;\n",
        );
      }
    },
    onTransition(run) {
      if (run.pipelineState.workflowState === "FINALIZE") {
        validationStates.push({
          finalizationResult: run.pipelineState.finalizationResult,
          finalizedFingerprint: run.pipelineState.finalizedFingerprint,
          reviewedFingerprint: run.pipelineState.reviewedFingerprint,
        });
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 1);
  assert.ok(
    validationStates.every(
      (entry) =>
        entry.finalizationResult === null &&
        entry.finalizedFingerprint === null &&
        entry.reviewedFingerprint === null,
    ),
  );
  assert.equal(fixture.calls.reviewer.length, 4);
});

test("preserves disputes while accepted findings are fixed", async (t) => {
  const fixture = await createConvergenceFixture(t, {
    workReviewer: [
      reviewFindings("R1", "R2"),
      reconsideration("WITHDRAW", "R2"),
      reviewApproved(),
    ],
    workWorker: [
      finalizationPassed(),
      resolution(
        { id: "R1", decision: "FIX" },
        { id: "R2", decision: "DISPUTE" },
      ),
      finalizationPassed(),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 1);
  assert.equal(result.pipelineState.disputeCounts.R2, 1);
  assert.equal(result.pipelineState.disputeHistory.at(-1).findingId, "R2");
  assert.equal(
    result.pipelineState.disputeHistory.at(-1).direction,
    "WITHDRAW",
  );
  assert.match(
    fixture.calls.reviewer.find(({ prompt }) =>
      prompt.includes("Worker disputes"),
    ).prompt,
    /Worker disputes[\s\S]*R2/u,
  );
  assert.match(
    fixture.calls.reviewer.findLast(({ prompt }) =>
      prompt.includes("Review the changes"),
    ).prompt,
    /Review the changes[\s\S]*Prior decisions for this step[\s\S]*R2/u,
  );
});

test("resumes the complete review after reconsidering a deferred dispute", async (t) => {
  let interruptReview = true;
  let reviewTurns = 0;
  const fixture = await createFixture(t, {
    workReviewer: [
      reviewFindings("R1", "R2"),
      reviewApproved(),
      reconsideration("WITHDRAW", "R2"),
      reviewApproved(),
    ],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution(
        { id: "R1", decision: "FIX" },
        { id: "R2", decision: "DISPUTE" },
      ),
      finalizationPassed(),
    ],
    async onRoleRun(role, request) {
      if (
        role === "reviewer" &&
        request.prompt.includes("Review the changes")
      ) {
        reviewTurns += 1;
        if (reviewTurns === 3 && interruptReview) {
          interruptReview = false;
          const error = new Error(
            "Reviewer backend is temporarily unavailable.",
          );
          error.code = "ERR_PLAN_EXECUTION_BACKEND_UNAVAILABLE";
          throw error;
        }
      }
    },
  });

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pause.resumeState, "REVIEW");
  assert.equal(paused.pipelineState.pendingDisputes.length, 0);
  assert.equal(paused.pipelineState.disputeHistory.at(-1).findingId, "R2");
  assert.equal(paused.pipelineState.reviewedFingerprint, null);

  const resumed = await fixture.run();

  assert.equal(resumed.pipelineState.workflowState, "DONE");
  assert.equal(
    resumed.pipelineState.disputeHistory.at(-1).direction,
    "WITHDRAW",
  );
  assert.match(
    fixture.calls.reviewer.at(-1).prompt,
    /Prior decisions for this step[\s\S]*"findingId": "R2"/u,
  );
});

test("resolves a mixed dispute before finalization pauses", async (t) => {
  const fixture = await createConvergenceFixture(t, {
    workReviewer: [
      reviewFindings("R1", "R2"),
      reviewApproved(),
      reconsideration("WITHDRAW", "R2"),
      reviewApproved(),
    ],
    workWorker: [
      resolution(
        { id: "R1", decision: "FIX" },
        { id: "R2", decision: "DISPUTE" },
      ),
      finalizationUnavailable("SKILL_MISSING"),
    ],
  });

  const result = await fixture.run({
    finalization: ".agents/skills/finalization/SKILL.md",
  });

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "finalization_skill_missing");
  assert.deepEqual(result.pipelineState.pendingDisputes, []);
  assert.equal(result.pipelineState.disputeCounts.R2, 1);
  assert.equal(
    result.pipelineState.disputeHistory.at(-1).direction,
    "WITHDRAW",
  );
});

test("preserves a mixed dispute through a finalization fix", async (t) => {
  const fixture = await createConvergenceFixture(t, {
    workReviewer: [
      reviewFindings("R1", "R2"),
      reconsideration("WITHDRAW", "R2"),
      reviewApproved(),
    ],
    workWorker: [
      resolution(
        { id: "R1", decision: "FIX" },
        { id: "R2", decision: "DISPUTE" },
      ),
      finalizationFailed("F1"),
      resolution({ id: "F1", decision: "FIX" }),
      finalizationPassed(),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 2);
  assert.equal(result.counters.correctionRounds, 1);
  assert.equal(result.pipelineState.disputeHistory.at(-1).findingId, "R2");
  assert.equal(
    result.pipelineState.disputeHistory.at(-1).direction,
    "WITHDRAW",
  );
});

test("preserves a mixed dispute through stagnation rework", async (t) => {
  const fixture = await createFixture(t, {
    arbiter: [stagnation("REWORK_IMPLEMENTATION")],
    workReviewer: [
      reviewFindings("R1", "R2"),
      reconsideration("WITHDRAW", "R2"),
      reviewApproved(),
    ],
    workWorker: [
      implementationCompleted(),
      resolution(
        { id: "R1", decision: "FIX" },
        { id: "R2", decision: "DISPUTE" },
      ),
      finalizationFailed("F1"),
      implementationCompleted(),
      finalizationPassed(),
    ],
  });

  const result = await fixture.run({
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 1,
  });

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 2);
  assert.equal(result.pipelineState.disputeHistory.at(-1).findingId, "R2");
  assert.equal(
    result.pipelineState.disputeHistory.at(-1).direction,
    "WITHDRAW",
  );
  assert.equal(fixture.calls.arbiter.length, 1);
  assert.ok(
    fixture.calls.worker.some(({ prompt, recoveryPrompt }) =>
      /Persisted correction context[\s\S]*pendingDisputes[\s\S]*R2/u.test(
        recoveryPrompt ?? prompt,
      ),
    ),
  );
});

test("arbitrates an upheld mixed dispute after the complete re-review", async (t) => {
  const fixture = await createConvergenceFixture(t, {
    settings: { maxDisputesPerFinding: 1 },
    arbiter: [findingArbitration("WORKER_CORRECT")],
    workReviewer: [
      reviewFindings("R1", "R2"),
      reconsideration("UPHOLD", "R2"),
      reviewFindings("R2"),
    ],
    workWorker: [
      resolution(
        { id: "R1", decision: "FIX" },
        { id: "R2", decision: "DISPUTE" },
      ),
      finalizationPassed(),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.disputeCounts.R2, 1);
  assert.equal(result.pipelineState.disputeHistory.at(-1).direction, "UPHOLD");
  assert.equal(result.pipelineState.findingArbitrations.at(-1).findingId, "R2");
  assert.equal(fixture.calls.arbiter.length, 1);
});

test("rejects oversized finding-arbitration decision text before journaling or append", async (t) => {
  const decision = {
    ...findingArbitration("REQUIREMENT_AMBIGUOUS"),
    question: "Which behavior should the plan require?",
    whyBlocked: "The behaviors are incompatible.",
    options: ["Behavior A", "Behavior B"],
    evidence: ["The plan leaves both behaviors open."],
  };
  const fixture = await createConvergenceFixture(t, {
    settings: { maxDisputesPerFinding: 1 },
    arbiter: [{ ...decision, evidence: ["😀".repeat(2_001)] }, decision],
    workReviewer: [reviewFindings("R1"), reconsideration("UPHOLD", "R1")],
    workWorker: [resolution({ id: "R1", decision: "DISPUTE" })],
  });
  const appendedEvidence = [];
  const { clarifications } = fixture.runtime;
  fixture.runtime.clarifications = {
    ...clarifications,
    appendProductDecision(options) {
      appendedEvidence.push(options.evidence);
      return clarifications.appendProductDecision(options);
    },
  };

  const paused = await fixture.run();

  assert.equal(paused.pause.reason, "product_decision_required");
  assert.equal(paused.counters.productDecisions, 1);
  assert.deepEqual(appendedEvidence, [decision.evidence]);
  const intents = fixture.transitions.flatMap(({ patch }) => {
    const intent = patch?.pipelineState?.pendingClarificationAppend;
    return intent?.kind === "product-decision" ? [intent] : [];
  });
  assert.ok(intents.length > 0);
  for (const { decision: journaled } of intents) {
    assert.deepEqual(journaled.evidence, decision.evidence);
  }
  assert.match(
    fixture.calls.arbiter[1].prompt,
    /"field": "evidence\[0\]"[\s\S]*normalized-text-up-to-4000-utf16-code-units/u,
  );
});

test("lets the Reviewer withdraw an evidenced Worker dispute", async (t) => {
  const fixture = await createConvergenceFixture(t, {
    workReviewer: [reviewFindings("R1"), reconsideration("WITHDRAW", "R1")],
    workWorker: [
      finalizationPassed(),
      resolution({ id: "R1", decision: "DISPUTE" }),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 0);
  assert.equal(result.pipelineState.disputeCounts.R1, 1);
  assert.equal(
    result.pipelineState.disputeHistory.at(-1).direction,
    "WITHDRAW",
  );
  assert.equal(result.pipelineState.findings.length, 0);
});

test("arbitrates an upheld finding only after its dispute budget", async (t) => {
  const fixture = await createConvergenceFixture(t, {
    arbiter: [findingArbitration("WORKER_CORRECT")],
    workReviewer: [
      reviewFindings("R1"),
      reconsideration("UPHOLD", "R1"),
      reconsideration("UPHOLD", "R1"),
    ],
    workWorker: [
      finalizationPassed(),
      resolution({ id: "R1", decision: "DISPUTE" }),
      resolution({ id: "R1", decision: "DISPUTE" }),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.disputeCounts.R1, 2);
  assert.equal(
    result.pipelineState.findingArbitrations[0].direction,
    "WORKER_CORRECT",
  );
  assert.equal(fixture.calls.arbiter.length, 1);
  assert.match(
    fixture.calls.arbiter[0].prompt,
    /Resolve the disputed finding from the task, plan, repository, diff, and evidence, choosing the correct outcome using the provided schema\./u,
  );
  assert.match(
    fixture.calls.arbiter[0].prompt,
    /Do not ask questions after clarification closes\./u,
  );
  assert.match(
    fixture.calls.arbiter[0].prompt,
    /Prior decisions for this finding[\s\S]*"findingId": "R1"/u,
  );
  const reconsiderations = fixture.calls.reviewer.filter(
    ({ schema }) => schema === DISPUTE_RECONSIDERATION_SCHEMA,
  );
  assert.equal(reconsiderations.length, 2);
  for (const { prompt } of [...reconsiderations, fixture.calls.arbiter[0]]) {
    assert.ok(prompt.includes(HISTORICAL_VALIDATION_INSTRUCTIONS));
  }
});

test("requires a fix after the Arbiter upholds the Reviewer", async (t) => {
  const fixture = await createConvergenceFixture(t, {
    arbiter: [findingArbitration("REVIEWER_CORRECT")],
    workReviewer: [
      reviewFindings("R1"),
      reconsideration("UPHOLD", "R1"),
      reconsideration("UPHOLD", "R1"),
      reviewApproved(),
    ],
    workWorker: [
      finalizationPassed(),
      resolution({ id: "R1", decision: "DISPUTE" }),
      resolution({ id: "R1", decision: "DISPUTE" }),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 1);
  assert.equal(
    result.pipelineState.findingArbitrations[0].direction,
    "REVIEWER_CORRECT",
  );
  const requiredFix = fixture.calls.worker
    .filter(({ prompt }) => prompt.includes("For each finding below"))
    .at(-1);
  assert.match(requiredFix.prompt, /"direction": "REVIEWER_CORRECT"/u);
  assert.match(requiredFix.prompt, /"findingId": "R1"/u);
});

test("pauses when the same finding survives the configured correction rounds", async (t) => {
  const fixture = await createConvergenceFixture(t, {
    settings: {
      maxSameFindingRounds: 2,
      stagnationWindowRounds: 10,
    },
    workReviewer: [
      reviewFindings("R1"),
      reviewFindings("R1"),
      reviewFindings("R1"),
    ],
    workWorker: [
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "no_progress");
  assert.deepEqual(result.pause.findingIds, ["R1"]);
  assert.equal(result.counters.fixRounds, 2);
  assert.equal(result.counters.correctionRounds, 2);
});

test("tracks stable findings beyond the bounded diagnostic history", async (t) => {
  const historyLimit = 32;
  const priorFindingRounds = historyLimit - 1;
  const correctionRounds = historyLimit + 1;
  const repeatedFinding = reviewFindings("R1");
  const fixture = await createConvergenceFixture(t, {
    settings: {
      maxFixRoundsPerStep: correctionRounds,
      maxSameFindingRounds: correctionRounds,
      stagnationWindowRounds: correctionRounds + 1,
    },
    workReviewer: [repeatedFinding, repeatedFinding],
    workWorker: [
      resolution({ id: "R1", decision: "FIX" }),
      resolution({ id: "R1", decision: "FIX" }),
    ],
  });
  const { pipelineState } = fixture.currentRun;
  const { contentFingerprint } = pipelineState.repositoryBaseline;
  const { findings } = repeatedFinding;
  const seeded = await fixture.runtime.transition(
    {
      counters: {
        fixRounds: priorFindingRounds,
        correctionRounds: priorFindingRounds,
      },
      pipelineState: {
        ...pipelineState,
        workflowState: "RESOLVE_FINDINGS",
        reviewerStep: 1,
        findings,
        previousFindings: findings,
        workReports: [{ step: 1, phase: "REVIEW", findings }],
        candidateReviewedFingerprint: contentFingerprint,
        candidateReviewResult: {
          status: "FINDINGS",
          findingIds: ["R1"],
          findingFingerprints: findings.map(findingPayloadFingerprint),
          fingerprint: contentFingerprint,
        },
        correctionHistory: Array.from(
          { length: priorFindingRounds },
          (_, index) => ({
            round: index + 1,
            fingerprint: contentFingerprint,
            finalizationIssueIds: [],
            findingIds: ["R1"],
          }),
        ),
        sameFindingRounds: { R1: priorFindingRounds },
        blockedSinceStagnation: priorFindingRounds,
      },
    },
    {},
  );
  planExecutionPipeline.workflow.validateRun(seeded);

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "no_progress");
  assert.deepEqual(result.pause.findingIds, ["R1"]);
  const atCapacity = fixture.transitions.find(
    ({ patch }) => patch?.counters?.correctionRounds === historyLimit,
  ).patch.pipelineState.correctionHistory;
  assert.equal(atCapacity.length, historyLimit);
  assert.equal(atCapacity[0].round, 1);
  const { correctionHistory } = result.pipelineState;
  assert.deepEqual(
    correctionHistory.map(({ round }) => round),
    Array.from({ length: historyLimit }, (_, index) => index + 2),
  );
  assert.equal(result.counters.fixRounds, correctionRounds);
  assert.equal(result.counters.correctionRounds, correctionRounds);
  assert.equal(result.pipelineState.sameFindingRounds.R1, correctionRounds);
  planExecutionPipeline.workflow.validateRun(result);
});

test("uses one stagnation arbitration for finding churn", async (t) => {
  const fixture = await createConvergenceFixture(t, {
    settings: {
      maxSameFindingRounds: 10,
      stagnationWindowRounds: 2,
    },
    arbiter: [stagnation("RECONSIDER_FINDINGS", ["R3"])],
    workReviewer: [
      reviewFindings("R1"),
      reviewFindings("R2"),
      reviewFindings("R3"),
      reviewApproved(),
    ],
    workWorker: [
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
      resolution({ id: "R2", decision: "FIX" }),
      finalizationPassed(),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.stagnationArbitrationUsed, true);
  assert.equal(
    result.pipelineState.stagnationDirection.direction,
    "RECONSIDER_FINDINGS",
  );
  assert.match(
    fixture.calls.arbiter[0].prompt,
    /Diagnose why the implementation correction loop is not converging and choose the minimal valid next direction using the provided schema\./u,
  );
  for (const prompt of [
    fixture.calls.arbiter[0].prompt,
    fixture.calls.arbiter[0].recoveryPrompt,
  ])
    assert.ok(prompt.includes(HISTORICAL_VALIDATION_INSTRUCTIONS));
});

test("keeps terminal stagnation reconsideration inside confirmation", async (t) => {
  const fixture = await createFixture(t, {
    arbiter: [stagnation("RECONSIDER_FINDINGS", ["R3"])],
    workReviewer: [
      terminalConfirmation(reviewFindings("R1")),
      terminalConfirmation(reviewFindings("R2")),
      terminalConfirmation(reviewFindings("R3")),
      terminalConfirmation(reviewApproved()),
    ],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
      resolution({ id: "R2", decision: "FIX" }),
      finalizationPassed(),
    ],
  });

  const result = await fixture.run({
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 2,
  });

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.stagnationArbitrationUsed, true);
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    1,
  );
  const candidateReviews = fixture.calls.reviewer.filter(
    ({ schema }) => schema === CANDIDATE_REVIEW_SCHEMA,
  );
  assert.match(
    candidateReviews.at(-1).prompt,
    /Reconsider these current finding IDs as requested by the Arbiter:\nR3/u,
  );
});

test("routes stagnation rework through Worker, finalization, and review", async (t) => {
  const fixture = await createFixture(t, {
    arbiter: [stagnation("REWORK_IMPLEMENTATION")],
    workReviewer: [
      reviewFindings("R1"),
      reviewFindings("R2"),
      reviewApproved(),
    ],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
      implementationCompleted(),
      finalizationPassed(),
    ],
  });

  const result = await fixture.run({
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 1,
  });

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 2);
  assert.equal(
    result.pipelineState.stagnationDirection.direction,
    "REWORK_IMPLEMENTATION",
  );
  assert.match(
    fixture.calls.worker.findLast(({ prompt }) =>
      prompt.includes("Required rework direction"),
    ).prompt,
    /Required rework direction/u,
  );
});

test("preserves stagnation rework while waiting for fix budget", async (t) => {
  const fixture = await createFixture(t, {
    arbiter: [stagnation("REWORK_IMPLEMENTATION")],
    workReviewer: [
      reviewFindings("R1"),
      reviewFindings("R2"),
      reviewApproved(),
    ],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
      implementationCompleted(),
      finalizationPassed(),
    ],
  });

  const paused = await fixture.run({
    maxFixRoundsPerStep: 1,
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 1,
  });

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "fix_limit_reached");
  assert.equal(paused.pause.resumeState, "IMPLEMENT");
  assert.equal(
    paused.pipelineState.implementationDirection.direction,
    "REWORK_IMPLEMENTATION",
  );
  assert.equal(paused.pipelineState.stagnationArbitrationUsed, true);
  assert.equal(fixture.calls.arbiter.length, 1);

  const result = await fixture.run({}, { type: "extra-fix-rounds", amount: 1 });

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 2);
  assert.equal(fixture.calls.arbiter.length, 1);
});

test("pauses after stagnation recurs following its one arbitration", async (t) => {
  const fixture = await createFixture(t, {
    arbiter: [
      {
        ...stagnation("CONTINUE_FIXES"),
        rationale: "Synthetic-multiline-marker first.\nSecond line.",
      },
      stagnation("CONTINUE_FIXES"),
    ],
    workReviewer: [
      reviewFindings("R1"),
      reviewFindings("R2"),
      reviewFindings("R3"),
    ],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
      resolution({ id: "R2", decision: "FIX" }),
      finalizationPassed(),
    ],
  });

  const result = await fixture.run({
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 1,
  });

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "no_progress");
  assert.equal(result.pause.resumeState, "RESOLVE_FINDINGS");
  // The bounded automatic correction accepts a valid single-line rationale.
  assert.equal(fixture.calls.arbiter.length, 2);
  assert.deepEqual(result.pipelineState.stagnationDirection, {
    direction: "CONTINUE_FIXES",
    rationale: "The minimal next direction is CONTINUE_FIXES.",
  });
  assert.deepEqual(
    result.pipelineState.bootstrapCorrections.filter(({ diagnostics }) =>
      diagnostics.every(({ phase }) => phase === "stagnation"),
    ),
    [
      {
        attempt: 1,
        diagnostics: [
          {
            role: "arbiter",
            phase: "stagnation",
            contract: "stagnation",
            field: "result",
            constraint: "stagnation-semantic-contract",
          },
        ],
      },
    ],
  );
  assert.equal(result.pipelineState.pendingBootstrapCorrection, null);
  const correctionPrompt = fixture.calls.arbiter[1].prompt;
  assert.ok(correctionPrompt.includes(STAGNATION_TEXT_RULE));
  assert.ok(
    correctionPrompt.includes(
      "Latest Runner-validated rejection: rationale (single-line-without-control-characters).",
    ),
  );
  assert.ok(!correctionPrompt.includes("Synthetic-multiline-marker"));
});

const STAGNATION_OUTPUT_SETTINGS = Object.freeze({
  maxSameFindingRounds: 10,
  stagnationWindowRounds: 1,
});
const STAGNATION_SEMANTIC = Object.freeze({
  role: "arbiter",
  phase: "stagnation",
  contract: "stagnation",
  field: "result",
  constraint: "stagnation-semantic-contract",
});
const STAGNATION_FALLBACK = Object.freeze({
  ...STAGNATION_SEMANTIC,
  constraint: "semantic-contract",
});

// An exact-shape reconsideration that names no finding fails only the
// stagnation normalizer's semantic contract.
const rejectedStagnation = () => stagnation("RECONSIDER_FINDINGS", []);

function stagnationOutputFixture(t, arbiter, options = {}) {
  return createFixture(t, {
    arbiter,
    workReviewer: [reviewFindings("R1"), reviewFindings("R2")],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
      resolution({ id: "R2", decision: "FIX" }),
      finalizationPassed(),
    ],
    ...options,
  });
}

function stagnationCorrections(run) {
  return run.pipelineState.bootstrapCorrections.filter(({ diagnostics }) =>
    diagnostics.every(({ phase }) => phase === "stagnation"),
  );
}

test("pauses a repeated proven stagnation rejection and retries it on resume", async (t) => {
  const fixture = await stagnationOutputFixture(t, [
    rejectedStagnation(),
    rejectedStagnation(),
    stagnation("CONTINUE_FIXES"),
  ]);

  const paused = await fixture.run(STAGNATION_OUTPUT_SETTINGS);

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.deepEqual(paused.pause, {
    reason: "arbitration_output_invalid",
    code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
    resumeState: "RESOLVE_FINDINGS",
  });
  assert.equal(paused.activeTurn, null);
  assert.equal(fixture.calls.arbiter.length, 2);
  assert.match(
    fixture.calls.arbiter[1].prompt,
    /Correction diagnostic batch:[\s\S]*stagnation-semantic-contract/u,
  );
  assert.equal(
    fixture.calls.worker.some(({ access }) => access === "local-commit"),
    false,
  );
  assert.equal(paused.pipelineState.pendingCommit, null);
  assert.deepEqual(paused.pipelineState.completedCommits, []);
  const corrected = fixture.transitions.find(
    ({ patch }) => patch?.pipelineState?.pendingBootstrapCorrection != null,
  ).patch;
  const baseline = corrected.pipelineState.repositoryBaseline;
  assert.deepEqual(
    await fixture.runtime.git.snapshot({
      allowedPaths: baseline.allowedPaths,
    }),
    baseline,
  );
  assert.deepEqual(paused.pipelineState.repositoryBaseline, baseline);
  assert.deepEqual(paused.counters, corrected.counters);
  for (const field of [
    "findings",
    "pendingDisputes",
    "blockedSinceStagnation",
    "bootstrapCorrections",
  ])
    assert.deepEqual(
      paused.pipelineState[field],
      corrected.pipelineState[field],
    );
  assert.deepEqual(
    paused.pipelineState.findings.map(({ id }) => id),
    ["R2"],
  );
  assert.deepEqual(stagnationCorrections(paused), [
    { attempt: 1, diagnostics: [STAGNATION_SEMANTIC] },
  ]);
  assert.deepEqual(
    paused.pipelineState.pendingBootstrapCorrection,
    stagnationCorrections(paused)[0],
  );
  assert.equal(paused.pipelineState.stagnationArbitrationUsed, false);
  const projection = planExecutionPipeline.projections.pause(paused);
  assert.deepEqual(projection.evidence, ACTIVE_STAGNATION_OUTPUT_EVIDENCE);
  assert.deepEqual(projection.nextActions, [{ type: "resume", action: null }]);

  const completed = await fixture.run(STAGNATION_OUTPUT_SETTINGS);

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(fixture.calls.arbiter.length, 3);
  assert.match(
    fixture.calls.arbiter[2].prompt,
    /Correction diagnostic batch:[\s\S]*stagnation-semantic-contract/u,
  );
  assert.equal(
    completed.pipelineState.stagnationDirection.direction,
    "CONTINUE_FIXES",
  );
  assert.equal(completed.pipelineState.pendingBootstrapCorrection, null);
  assert.deepEqual(stagnationCorrections(completed), [
    { attempt: 1, diagnostics: [STAGNATION_SEMANTIC] },
  ]);
});

test("pauses again when the stagnation retry is rejected", async (t) => {
  const fixture = await stagnationOutputFixture(t, [
    rejectedStagnation(),
    { ...stagnation("CONTINUE_FIXES"), reason: "Not applicable." },
    rejectedStagnation(),
  ]);
  const pausedActivities = () =>
    fixture.transitions
      .map(({ options }) => options?.activity)
      .filter((activity) => activity?.kind === "paused");

  const paused = await fixture.run(STAGNATION_OUTPUT_SETTINGS);
  const repaused = await fixture.run(STAGNATION_OUTPUT_SETTINGS);

  assert.equal(repaused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.deepEqual(repaused.pause, paused.pause);
  assert.equal(fixture.calls.arbiter.length, 3);
  // Each pause publishes its own latest rejection, not the first marker.
  const prefix = "Plan execution paused: arbitration_output_invalid.";
  assert.deepEqual(
    pausedActivities(),
    [
      "reason (inactive-for-continue-fixes)",
      "findingIds (nonempty-for-reconsider-findings)",
    ].map((rejection) => ({
      actor: "runner",
      phase: "resolution",
      kind: "paused",
      message: `${prefix} Latest Arbiter rejection: ${rejection}.`,
    })),
  );
  for (const { message } of pausedActivities())
    assert.doesNotMatch(message, /stagnation-semantic-contract/u);
  for (const run of [paused, repaused]) {
    assert.deepEqual(stagnationCorrections(run), [
      { attempt: 1, diagnostics: [STAGNATION_SEMANTIC] },
    ]);
    assert.deepEqual(
      run.pipelineState.pendingBootstrapCorrection,
      stagnationCorrections(run)[0],
    );
  }
  assert.deepEqual(
    repaused.pipelineState.bootstrapCorrections,
    paused.pipelineState.bootstrapCorrections,
  );
});

test("keeps malformed stagnation envelopes on the bounded failure path", async (t) => {
  const { rationale: _, ...missingRationale } = stagnation("CONTINUE_FIXES");
  const extraField = { ...rejectedStagnation(), extra: "" };
  for (const [name, outputs, pending] of [
    ["missing rationale", [missingRationale, missingRationale], "fallback"],
    ["extra field", [extraField, extraField], "fallback"],
    ["semantic then malformed", [rejectedStagnation(), missingRationale]],
  ])
    await t.test(name, async (t) => {
      const fixture = await stagnationOutputFixture(t, outputs);

      await assert.rejects(
        fixture.run(STAGNATION_OUTPUT_SETTINGS),
        (error) => error.code === "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
      );

      assert.equal(fixture.calls.arbiter.length, 2);
      assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
      assert.equal(fixture.currentRun.pause.reason, "internal_failure");
      assert.deepEqual(
        fixture.currentRun.pause.diagnostic,
        STAGNATION_FALLBACK,
      );
      assert.deepEqual(stagnationCorrections(fixture.currentRun), [
        {
          attempt: 1,
          diagnostics: [
            pending === "fallback" ? STAGNATION_FALLBACK : STAGNATION_SEMANTIC,
          ],
        },
      ]);
    });
});

test("keeps unmarked stagnation failures and provider sequences unchanged", async (t) => {
  const thrown = stagnation("CONTINUE_FIXES");
  Object.defineProperty(thrown, "direction", {
    enumerable: true,
    get() {
      throw Object.assign(new Error("Normalizer input failed."), {
        code: "ERR_TEST_STAGNATION_INPUT",
      });
    },
  });
  await t.test("non-output exception", async (t) => {
    const fixture = await stagnationOutputFixture(t, [thrown]);

    await assert.rejects(
      fixture.run(STAGNATION_OUTPUT_SETTINGS),
      (error) => error.code === "ERR_TEST_STAGNATION_INPUT",
    );

    assert.equal(fixture.calls.arbiter.length, 1);
    assert.equal(fixture.currentRun.pause.reason, "internal_failure");
    assert.equal(fixture.currentRun.pause.code, "ERR_TEST_STAGNATION_INPUT");
    assert.deepEqual(stagnationCorrections(fixture.currentRun), []);
  });
  await t.test("explicit field diagnostic", async (t) => {
    const invalid = { ...stagnation("CONTINUE_FIXES"), stepAssessment: null };
    const fixture = await stagnationOutputFixture(t, [invalid, invalid]);

    await assert.rejects(
      fixture.run(STAGNATION_OUTPUT_SETTINGS),
      (error) => error.code === "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
    );

    const diagnostic = {
      ...STAGNATION_SEMANTIC,
      field: "stepAssessment",
      constraint: "bounded-step-assessment",
    };
    assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
    assert.deepEqual(fixture.currentRun.pause.diagnostic, diagnostic);
    assert.deepEqual(stagnationCorrections(fixture.currentRun), [
      { attempt: 1, diagnostics: [diagnostic] },
    ]);
  });
  for (const providerCall of [1, 2])
    await t.test(`provider failure on call ${providerCall}`, async (t) => {
      const fixture = await stagnationOutputFixture(t, [rejectedStagnation()], {
        onRoleRun(role, request, call) {
          if (role !== "arbiter" || call !== providerCall) return;
          throw Object.assign(new Error("Provider output was invalid."), {
            code: "ERR_TEST_STAGNATION_OUTPUT",
            failureClass: "structured-output",
          });
        },
      });

      await assert.rejects(
        fixture.run(STAGNATION_OUTPUT_SETTINGS),
        (error) => error.code === "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
      );

      assert.equal(fixture.calls.arbiter.length, 2);
      assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
      assert.equal(fixture.currentRun.pause.reason, "internal_failure");
      const [correction] = stagnationCorrections(fixture.currentRun);
      assert.notDeepEqual(
        providerCall === 1
          ? correction.diagnostics
          : [fixture.currentRun.pause.diagnostic],
        [STAGNATION_SEMANTIC],
      );
    });
});

test("selects resolution routes in their existing order", () => {
  const state = {
    settings: {
      mode: "independent",
      maxDisputesPerFinding: 1,
      maxSameFindingRounds: 2,
      stagnationWindowRounds: 1,
    },
    finalizationResult: null,
    findings: [{ id: "R1" }, { id: "R2" }],
    previousFindings: [],
    pendingDisputes: [],
    disputeCounts: {},
    disputeHistory: [],
    findingArbitrations: [],
    sameFindingRounds: {},
    blockedSinceStagnation: 0,
    stagnationArbitrationUsed: false,
    effectivePlanRevisions: { revisions: [] },
    replacementExecution: { findingAccounting: [] },
  };
  const upheld = (findingId) => ({
    findingId,
    attempt: 1,
    direction: "UPHOLD",
  });
  const disputed = {
    ...state,
    pendingDisputes: [{ findingId: "R1" }, { findingId: "R2" }],
    disputeCounts: { R1: 1, R2: 1 },
    disputeHistory: [upheld("R2"), upheld("R1")],
  };

  assert.deepEqual(selectResolutionRoute(disputed), {
    kind: "finding-arbitration",
    dispute: { findingId: "R1" },
  });
  assert.deepEqual(
    selectResolutionRoute({ ...disputed, disputeCounts: { R1: 0, R2: 0 } }),
    { kind: "dispute-reconsideration" },
  );
  assert.deepEqual(
    selectResolutionRoute({
      ...disputed,
      finalizationResult: { status: "FAIL" },
      sameFindingRounds: { R2: 2 },
    }),
    { kind: "stable-findings", findingIds: ["R2"] },
  );
  const stagnated = { ...state, blockedSinceStagnation: 1 };
  assert.deepEqual(selectResolutionRoute(stagnated), {
    kind: "stagnation-arbitration",
  });
  assert.deepEqual(
    selectResolutionRoute({ ...stagnated, stagnationArbitrationUsed: true }),
    { kind: "stagnation-pause" },
  );
  assert.deepEqual(
    selectResolutionRoute({
      ...stagnated,
      settings: { ...state.settings, mode: "lazy" },
    }),
    { kind: "stagnation-pause" },
  );
  assert.deepEqual(selectResolutionRoute(state), {
    kind: "finding-resolution",
  });
});

test("accepts a finite extra fix budget only after exhaustion", async (t) => {
  const fixture = await createConvergenceFixture(t, {
    settings: {
      maxFixRoundsPerStep: 1,
      maxSameFindingRounds: 10,
      stagnationWindowRounds: 10,
    },
    workReviewer: [
      reviewFindings("R1"),
      reviewFindings("R2"),
      reviewApproved(),
    ],
    workWorker: [
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
      resolution({ id: "R2", decision: "FIX" }),
      resolution({ id: "R2", decision: "FIX" }),
      finalizationPassed(),
    ],
  });

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "fix_limit_reached");

  const result = await fixture.run({}, { type: "extra-fix-rounds", amount: 1 });

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.additionalFixRounds, 1);
  assert.equal(result.counters.fixRounds, 2);
});

test("overrides one current finding only for its reviewed fingerprint", async (t) => {
  const fixture = await createConvergenceFixture(t, {
    settings: {
      maxFixRoundsPerStep: 1,
      maxSameFindingRounds: 10,
      stagnationWindowRounds: 10,
    },
    workReviewer: [reviewFindings("R1"), reviewFindings("R1")],
    workWorker: [
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
    ],
  });

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "fix_limit_reached");

  const result = await fixture.run(
    {},
    { type: "override-finding", findingId: "R1" },
  );

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.deepEqual(result.pipelineState.findingOverrides, [
    createContentFindingOverride(
      paused.pipelineState.findings[0],
      result.pipelineState.reviewedFingerprint,
    ),
  ]);
});

test("requires replacement finalization before resolving a rejected validation change through its exact override", async (t) => {
  const changedInfrastructure = [...VALIDATION_INFRASTRUCTURE, "source.js"];
  const changedFinalization = {
    ...finalizationPassed(),
    validationInfrastructure: changedInfrastructure,
  };
  const fixture = await createFixture(t, {
    workReviewer: [
      terminalConfirmation(reviewRejected("R1")),
      terminalConfirmation(reviewRejected("R1")),
      terminalConfirmation(reviewRejected("R1")),
    ],
    workWorker: [
      implementationCompleted(),
      changedFinalization,
      resolution({ id: "R1", decision: "FIX" }),
      changedFinalization,
      resolution({ id: "R1", decision: "FIX" }),
      changedFinalization,
    ],
  });

  const paused = await fixture.run({
    maxFixRoundsPerStep: 1,
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 10,
  });
  assert.equal(paused.pause.reason, "fix_limit_reached");

  const completed = await fixture.run(
    {},
    { type: "override-finding", findingId: "R1" },
  );

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    3,
  );
  assert.equal(completed.pipelineState.reviewResult.status, "FINDINGS");
  assert.equal(
    completed.pipelineState.reviewResult.validationChange,
    "REJECTED",
  );
  assert.deepEqual(completed.pipelineState.findings, []);
  assert.deepEqual(
    completed.pipelineState.validationInfrastructure,
    VALIDATION_INFRASTRUCTURE,
  );
  assert.deepEqual(completed.pipelineState.findingOverrides, [
    createContentFindingOverride(
      paused.pipelineState.findings[0],
      completed.pipelineState.reviewedFingerprint,
    ),
  ]);
  assert.equal(
    fixture.calls.reviewer.filter(({ prompt }) =>
      prompt.includes("Review the changes"),
    ).length,
    3,
  );
});

test("does not store or offer an applicable override twice", async (t) => {
  const fixture = await createFixture(t, {
    workReviewer: [reviewFindings("R1"), reviewFindings("R1")],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
    ],
  });
  const paused = await fixture.run({
    maxFixRoundsPerStep: 1,
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 10,
  });
  const override = createContentFindingOverride(
    paused.pipelineState.findings[0],
    paused.pipelineState.candidateReviewedFingerprint,
  );
  fixture.persistPipelineState({
    ...paused.pipelineState,
    findingOverrides: [override],
  });

  const projection = planExecutionPipeline.projections.pause(
    fixture.currentRun,
  );
  assert.equal(
    projection.nextActions.some(
      ({ action }) => action?.type === "override-finding",
    ),
    false,
  );
  await assert.rejects(
    fixture.run({}, { type: "override-finding", findingId: "R1" }),
    /stale or inapplicable/u,
  );
  assert.deepEqual(fixture.currentRun.pipelineState.findingOverrides, [
    override,
  ]);
});

test("suppresses a regenerated exact finding without recording approval", async (t) => {
  const fixture = await createFixture(t, {
    workReviewer: [
      reviewFindings("R1"),
      reviewFindings("R1"),
      reviewFindings("R1"),
    ],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
    ],
  });
  const paused = await fixture.run({
    maxFixRoundsPerStep: 1,
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 10,
  });
  const override = createContentFindingOverride(
    paused.pipelineState.findings[0],
    paused.pipelineState.candidateReviewedFingerprint,
  );
  fixture.persistPipelineState(
    {
      ...paused.pipelineState,
      workflowState: "REVIEW",
      findings: [],
      pendingDisputes: [],
      findingOverrides: [override],
    },
    { pause: null },
  );

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(
    completed.pipelineState.candidateReviewResult.status,
    "FINDINGS",
  );
  assert.deepEqual(completed.pipelineState.candidateReviewResult.findingIds, [
    "R1",
  ]);
  assert.deepEqual(completed.pipelineState.findings, []);
  assert.throws(
    () =>
      normalizePipelineState({
        ...completed.pipelineState,
        findingOverrides: [],
      }),
    /completion state is inconsistent/u,
  );
  const lastReviewPrompt = fixture.calls.reviewer.findLast(({ prompt }) =>
    prompt.includes("Review the changes"),
  ).prompt;
  assert.match(lastReviewPrompt, /"overrides"/u);
  assert.match(lastReviewPrompt, /User overrides are runner-owned/u);
  assert.ok(
    fixture.transitions.some(
      ({ options }) => options.activity?.kind === "overrides-applied",
    ),
  );
});

test("a candidate override cannot suppress a different terminal finding with the same ID", async (t) => {
  const candidateReview = reviewFindings("R1");
  const [candidate] = candidateReview.findings;
  const terminal = {
    ...candidate,
    problem: "A distinct issue in the final result.",
  };
  const confirmation = terminalConfirmation({
    ...candidateReview,
    findings: [terminal],
  });
  const fix = resolution({ id: "R1", decision: "FIX" });
  const fixture = await createConvergenceFixture(t, {
    settings: {
      maxFixRoundsPerStep: 1,
      maxSameFindingRounds: 10,
      stagnationWindowRounds: 10,
    },
    workReviewer: [
      candidateReview,
      candidateReview,
      candidateReview,
      confirmation,
      confirmation,
    ],
    workWorker: [finalizationPassed(), fix, finalizationPassed(), fix, fix],
  });
  const first = await fixture.run();
  const fingerprint = first.pipelineState.candidateReviewedFingerprint;
  const action = { type: "override-finding", findingId: "R1" };
  const second = await fixture.run({}, action);
  assert.equal(second.pause?.reason, "fix_limit_reached");
  assert.equal(second.pipelineState.finalizedFingerprint, fingerprint);
  assert.deepEqual(second.pipelineState.findings, [terminal]);
  assert.deepEqual(second.pipelineState.completedCommits, []);
  assert.deepEqual(second.pipelineState.findingOverrides, [
    createContentFindingOverride(candidate, fingerprint),
  ]);
  const completed = await fixture.run({}, action);
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.deepEqual(completed.pipelineState.reviewResult.findingReview, {
    findings: [terminal],
    finalizationFindingIds: [],
  });
  assert.deepEqual(completed.pipelineState.findingOverrides, [
    createContentFindingOverride(candidate, fingerprint),
    createContentFindingOverride(terminal, fingerprint),
  ]);
});

test("does not carry an override across a content fingerprint change", async (t) => {
  let resolutionTurns = 0;
  const fixture = await createFixture(t, {
    workReviewer: [
      reviewFindings("R1", "R2"),
      reviewFindings("R1", "R2"),
      reviewFindings("R1"),
    ],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }, { id: "R2", decision: "FIX" }),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }, { id: "R2", decision: "FIX" }),
      resolution({ id: "R2", decision: "FIX" }),
      resolution({ id: "R2", decision: "FIX" }),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
    ],
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("For each finding below")
      ) {
        resolutionTurns += 1;
        if (resolutionTurns === 4) {
          await writeFile(
            join(request.cwd, "changed-after-override.txt"),
            "new fingerprint\n",
          );
        }
      }
    },
  });
  const settings = {
    maxFixRoundsPerStep: 1,
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 10,
  };
  const paused = await fixture.run(settings);
  const overriddenFingerprint =
    paused.pipelineState.candidateReviewedFingerprint;

  const overridePaused = await fixture.run(settings, {
    type: "override-finding",
    findingId: "R1",
  });
  assert.equal(overridePaused.pause.reason, "fix_limit_reached");

  const changed = await fixture.run(settings, {
    type: "extra-fix-rounds",
    amount: 1,
  });

  assert.equal(changed.pause.reason, "fix_limit_reached");
  assert.deepEqual(
    changed.pipelineState.findings.map(({ id }) => id),
    ["R1"],
  );
  assert.notEqual(
    changed.pipelineState.candidateReviewedFingerprint,
    overriddenFingerprint,
  );
  assert.deepEqual(changed.pipelineState.findingOverrides, [
    createContentFindingOverride(
      paused.pipelineState.findings[0],
      overriddenFingerprint,
    ),
  ]);
});

test("preserves an unresolved dispute count when its finding is overridden", async (t) => {
  const fixture = await createFixture(t, {
    workReviewer: [reviewFindings("R1", "R2"), reviewFindings("R1", "R2")],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }, { id: "R2", decision: "FIX" }),
      finalizationPassed(),
      resolution(
        { id: "R1", decision: "FIX" },
        { id: "R2", decision: "DISPUTE" },
      ),
      resolution({ id: "R1", decision: "FIX" }),
    ],
  });

  const paused = await fixture.run({
    maxFixRoundsPerStep: 1,
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 10,
  });
  assert.equal(paused.pause.reason, "fix_limit_reached");
  assert.equal(paused.pipelineState.disputeCounts.R2, 1);
  assert.deepEqual(paused.pipelineState.disputeHistory, []);
  const overriddenFingerprint =
    paused.pipelineState.candidateReviewedFingerprint;

  const result = await fixture.run(
    {},
    { type: "override-finding", findingId: "R2" },
  );

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "fix_limit_reached");
  assert.equal(result.pipelineState.disputeCounts.R2, 1);
  const retired = createContentFindingOverride(
    paused.pipelineState.findings.find(({ id }) => id === "R2"),
    overriddenFingerprint,
  );
  assert.deepEqual(result.pipelineState.findingOverrides, [retired]);
  const historical = Array.from(
    { length: MAX_FINDING_OVERRIDES - 1 },
    (_, index) =>
      createContentFindingOverride(
        reviewFindings(`R${index + 3}`).findings[0],
        overriddenFingerprint,
      ),
  );
  fixture.persistPipelineState({
    ...result.pipelineState,
    findingOverrides: [retired, ...historical],
  });
  const completed = await fixture.run(
    {},
    { type: "override-finding", findingId: "R1" },
  );
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.deepEqual(completed.pipelineState.disputeCounts, {});
  assert.deepEqual(completed.pipelineState.findingOverrides, [
    ...historical,
    createContentFindingOverride(
      result.pipelineState.findings[0],
      overriddenFingerprint,
    ),
  ]);
  assert.equal(result.pipelineState.disputeCounts.R2, 1);
});

test("checks plan compatibility after a post-start product decision", async (t) => {
  const fixture = await createFixture(t, {
    workWorker: [
      implementationProductDecision(),
      compatibilityReady(),
      implementationCompleted(),
      finalizationPassed(),
    ],
  });

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "product_decision_required");
  assert.equal(paused.pipelineState.pendingEdit.suspendedState, "IMPLEMENT");
  assert.equal(paused.pipelineState.currentStep, 1);
  assert.notEqual(paused.pipelineState.resolvedSummary, null);
  const initialImplementationKey = paused.sessionLineage.children
    .filter(({ role }) => role === "worker")
    .at(-1).contextKey;
  fixture.writeClarification(`${fixture.readClarification()}Behavior A.\n`);

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.productDecisions, 1);
  assert.match(
    fixture.calls.worker[4].prompt,
    /Review the updated clarifications/u,
  );
  const resumedImplementation = fixture.calls.worker
    .filter(({ prompt }) => prompt.includes("Implement the changes described"))
    .at(-1);
  assert.equal(resumedImplementation.session, undefined);
  assert.equal(
    resumedImplementation.prompt,
    resumedImplementation.recoveryPrompt,
  );
  const resumedImplementationKey = result.sessionLineage.children
    .filter(({ role }) => role === "worker")
    .at(-1).contextKey;
  assert.notEqual(initialImplementationKey, resumedImplementationKey);
});

test("preserves previous findings across a review product decision", async (t) => {
  const fixture = await createFixture(t, {
    workReviewer: [
      reviewFindings("R1"),
      reviewProductDecision(),
      reviewApproved(),
    ],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
      compatibilityReady(),
      implementationCompleted(),
      finalizationPassed(),
    ],
  });

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "product_decision_required");
  assert.deepEqual(paused.pipelineState.previousFindings, [
    reviewFindings("R1").findings[0],
  ]);
  fixture.writeClarification(`${fixture.readClarification()}Behavior A.\n`);

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.match(
    fixture.calls.reviewer[3].prompt,
    /Previous candidate findings[\s\S]*"id": "R1"/u,
  );
});

test("starts a new dispute episode after a product decision", async (t) => {
  const fixture = await createFixture(t, {
    workReviewer: [
      reviewFindings("R1"),
      reconsideration("UPHOLD", "R1"),
      reconsiderationProductDecision(),
      reviewFindings("R1"),
      reconsideration("WITHDRAW", "R1"),
    ],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "DISPUTE" }),
      resolution({ id: "R1", decision: "DISPUTE" }),
      compatibilityReady(),
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "DISPUTE" }),
    ],
  });

  const transition = fixture.runtime.transition.bind(fixture.runtime);
  fixture.runtime.transition = (patch, options) => {
    const prior = fixture.currentRun;
    planExecutionPipeline.assertProposedTransition(
      prior,
      { ...prior, ...patch },
      options.activity,
    );
    return transition(patch, options);
  };
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "product_decision_required");
  assert.deepEqual(paused.pipelineState.disputeCounts, {});
  assert.deepEqual(paused.pipelineState.disputeHistory, []);
  fixture.writeClarification(`${fixture.readClarification()}Behavior A.\n`);

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.disputeCounts.R1, 1);
  assert.equal(result.pipelineState.disputeHistory.length, 1);
  assert.equal(result.pipelineState.disputeHistory[0].attempt, 1);
});

test("requires a revised plan when a post-start decision is incompatible", async (t) => {
  const fixture = await createFixture(t, {
    workReviewer: [],
    workWorker: [implementationProductDecision(), compatibilityPlanRevision()],
  });

  await fixture.run();
  fixture.writeClarification(`${fixture.readClarification()}Behavior B.\n`);
  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "plan_revision_required");
  assert.equal(result.pipelineState.currentStep, 1);
  assert.notEqual(result.pipelineState.resolvedSummary, null);
});

test("records a blocking correction when finalization still fails", async (t) => {
  const fixture = await createFixture(t, {
    async onRoleRun(role, request) {
      if (role === "worker" && request.schema === FINDING_RESOLUTION_SCHEMA) {
        await writeFile(join(request.cwd, "terminal-fix.txt"), "fixed\n");
      }
    },
    workReviewer: [terminalConfirmation(reviewFindings("R1"))],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationFailed("F1"),
    ],
  });

  const result = await fixture.run({
    maxFixRoundsPerStep: 1,
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 10,
  });

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "fix_limit_reached");
  assert.equal(result.counters.correctionRounds, 1);
  assert.deepEqual(result.pipelineState.correctionHistory.at(-1), {
    round: 1,
    fingerprint: result.pipelineState.finalizationResult.fingerprint,
    finalizationIssueIds: ["F1"],
    findingIds: [],
  });
  assert.deepEqual(result.pipelineState.sameFindingRounds, {});
});

test("pauses before finalization advances when its skill is unavailable", async (t) => {
  const fixture = await createFixture(t, {
    workReviewer: [],
    workWorker: [
      implementationCompleted(),
      finalizationUnavailable("SKILL_MISSING"),
    ],
  });

  const result = await fixture.run({
    finalization: ".agents/skills/finalization/SKILL.md",
  });

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "finalization_skill_missing");
  assert.equal(result.pipelineState.finalizationResult, null);
  assert.equal(fixture.calls.reviewer.length, 2);
});

test("retries finalization after its environment blocker clears", async (t) => {
  const fixture = await createFixture(t, {
    workWorker: [
      implementationCompleted(),
      finalizationBlocked(
        "The validation IPC endpoint is unavailable.",
        "The test runner could not open its required IPC channel.",
      ),
      finalizationPassed(),
    ],
  });

  const paused = await fixture.run({
    finalization: ".agents/skills/finalization/SKILL.md",
  });

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "environment_blocked");
  assert.equal(paused.pause.resumeState, "FINALIZE");
  const frozenGuidance = structuredClone(
    paused.pipelineState.finalizationGuidance,
  );

  const resumed = await fixture.run({ finalization: "none" });

  assert.equal(resumed.pipelineState.workflowState, "DONE");
  assert.equal(
    resumed.pipelineState.settings.finalization,
    ".agents/skills/finalization/SKILL.md",
  );
  assert.deepEqual(resumed.pipelineState.finalizationGuidance, frozenGuidance);
});

test("does not switch away from frozen automatic guidance", async (t) => {
  const fixture = await createFixture(t, {
    workWorker: [
      implementationCompleted(),
      finalizationUnavailable("SKILL_INVALID"),
      finalizationPassed(""),
    ],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "finalization_skill_invalid");
  assert.equal(result.pipelineState.finalizationResult, null);
  assert.equal(
    fixture.calls.worker.filter(({ prompt }) =>
      prompt.includes("Run the complete project finalization procedure"),
    ).length,
    1,
  );
});

test("rejects finalization changes made before skill validation", async (t) => {
  const fixture = await createFixture(t, {
    workReviewer: [],
    workWorker: [
      implementationCompleted(),
      finalizationUnavailable("SKILL_MISSING"),
    ],
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes(
          "Run the complete project finalization procedure",
        )
      ) {
        await writeFile(
          join(request.cwd, "source.js"),
          "export const value = 2;\n",
        );
      }
    },
  });

  const result = await fixture.run({
    finalization: ".agents/skills/finalization/SKILL.md",
  });

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "finalization_skill_missing");
  assert.equal(result.pause.code, "ERR_FINALIZATION_GUIDANCE_MISSING");
  assert.equal(result.pipelineState.finalizationResult, null);
  assert.equal(fixture.calls.reviewer.length, 2);
});

test("allows project changes before finalization becomes blocked", async (t) => {
  const fixture = await createFixture(t, {
    workReviewer: [],
    workWorker: [
      implementationCompleted(),
      finalizationBlocked(
        "The validation process cannot be isolated on this host.",
        "The required process-isolation facility is unavailable.",
      ),
    ],
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes(
          "Run the complete project finalization procedure",
        )
      ) {
        await writeFile(
          join(request.cwd, "source.js"),
          "export const value = 2;\n",
        );
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "environment_blocked");
  assert.equal(result.pause.resumeState, "FINALIZE");
  assert.equal(result.pause.code, undefined);
  assert.equal(result.pipelineState.finalizationResult, null);
  assert.equal(fixture.calls.reviewer.length, 2);
});

test("corrects a missing resolved skill path when finalization is blocked", async (t) => {
  const fixture = await createFixture(t, {
    workReviewer: [],
    workWorker: [
      implementationCompleted(),
      {
        ...finalizationBlocked(
          "The validation process is externally blocked.",
          "The required validation service is unavailable.",
        ),
        skillPath: "",
      },
      finalizationBlocked(
        "The validation process is externally blocked.",
        "The required validation service is unavailable.",
      ),
    ],
  });

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "environment_blocked");
  const [diagnostic] =
    paused.pipelineState.finalizationCorrections[0].diagnostics;
  assert.equal(diagnostic.field, "skillPath");
  assert.equal(diagnostic.constraint, "resolved-finalization-skill");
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
        modeSettings: { trustedChecks: selected ? ["private-selection"] : [] },
        ...(selected ? { trustedValidation: snapshot } : {}),
        worker: [
          clarificationReady(),
          bootstrap("Worker"),
          ...(mode === "independent" ? [reconciliationResolved()] : []),
        ],
        reviewer: [bootstrap("Reviewer")],
        workWorker: [
          implementationCompleted(),
          finalizations[0],
          resolution({ id: "F1", decision: "FIX" }),
          finalizations[1],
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
          [IMPLEMENTATION_SCHEMA, "primary"],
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
          const blocked = {
            status: "BLOCKED",
            ...(phase === "resolution" ? { decisions: [] } : { summary: "" }),
            reason: "The selected check needs an unavailable sandbox service.",
            question: "",
            whyBlocked: "",
            options: [],
            evidence: [
              "The agent sandbox cannot execute the selected command.",
            ],
          };
          return {
            sessionId: request.session?.id ?? "blocked-worker",
            structured: phase === "check" ? blocked : { result: blocked },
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
              /previous structured lazy checkpoint result was rejected/u,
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

      const result = await fixture.run({
        trustedChecks: selected ? ["private-selection"] : [],
      });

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
