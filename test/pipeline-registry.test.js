import assert from "node:assert/strict";
import test from "node:test";

import * as planAuthoringApi from "@agent-runner/plan-authoring";
import * as planExecutionApi from "@agent-runner/plan-execution";
import * as polishingApi from "@agent-runner/polishing";

import {
  createDetachedRuntimeCompatibilityToken,
  DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
  getPipeline,
  listPipelines,
  RUNTIME_COMPATIBILITY,
} from "../src/index.js";
import { createAdapter, operatorFixture, runnerFor } from "./support/index.js";

test("detached compatibility canonically binds every pipeline state version", () => {
  const pipelines = listPipelines();
  assert.equal(
    createDetachedRuntimeCompatibilityToken({
      pipelines: [...pipelines].reverse(),
    }),
    DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
  );

  const previousExecutionVersion = pipelines.map((pipeline) =>
    pipeline.id === "plan-execution"
      ? { ...pipeline, stateVersion: pipeline.stateVersion - 1 }
      : pipeline,
  );
  assert.notEqual(
    createDetachedRuntimeCompatibilityToken({
      pipelines: previousExecutionVersion,
    }),
    DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
  );
  assert.notEqual(
    createDetachedRuntimeCompatibilityToken({
      runtimeCompatibility: {
        ...RUNTIME_COMPATIBILITY,
        runStateVersion: RUNTIME_COMPATIBILITY.runStateVersion + 1,
      },
    }),
    DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
  );
});

test("registry exposes explicit immutable pipeline descriptors", () => {
  const pipelines = listPipelines();

  assert.deepEqual(
    pipelines.map((pipeline) => pipeline.id),
    ["plan-authoring", "plan-execution", "polishing", "audit", "init"],
  );

  for (const pipeline of pipelines) {
    assert.equal(getPipeline(pipeline.id), pipeline);
    assert.ok(Number.isSafeInteger(pipeline.stateVersion));
    assert.ok(pipeline.stateVersion > 0);
    assert.ok(Object.isFrozen(pipeline.migrations));
    assert.ok(
      Object.entries(pipeline.migrations).every(
        ([version, migration]) =>
          /^[1-9][0-9]*$/u.test(version) &&
          Number(version) < pipeline.stateVersion &&
          typeof migration === "function",
      ),
    );
    assert.ok(Object.isFrozen(pipeline));
    assert.ok(Object.isFrozen(pipeline.roles));
    assert.equal(typeof pipeline.resolveActiveRoles, "function");
    assert.ok(Object.isFrozen(pipeline.settings));
    assert.ok(Object.isFrozen(pipeline.taskInputs));
    assert.ok(Object.isFrozen(pipeline.projections));
    assert.ok(Object.isFrozen(pipeline.runOptions));
    assert.ok(Object.isFrozen(pipeline.requiredRunOptions));
    assert.equal(typeof pipeline.projections.clarification, "function");
    assert.equal(typeof pipeline.projections.pause, "function");
    assert.equal(typeof pipeline.projections.status, "function");
    assert.equal(typeof pipeline.validateResumeAction, "function");
    for (const definition of Object.values(pipeline.taskInputs)) {
      assert.ok(Object.isFrozen(definition));
      assert.equal(typeof definition.filename, "string");
      assert.equal(typeof definition.optional, "boolean");
    }
    for (const role of pipeline.roles) {
      assert.ok(pipeline.runOptions.includes(role));
    }
    const defaultSettings = Object.freeze(
      Object.fromEntries(
        Object.entries(pipeline.settings).map(([name, definition]) => [
          name,
          definition.defaultValue,
        ]),
      ),
    );
    const activeRoles = pipeline.resolveActiveRoles(defaultSettings);
    assert.equal(activeRoles, pipeline.roles);
    assert.ok(Object.isFrozen(activeRoles));
    for (const setting of Object.values(pipeline.settings)) {
      assert.ok(Object.isFrozen(setting));
      assert.equal(typeof setting.errorMessage, "string");
      assert.ok(setting.validate(setting.defaultValue));
    }
    assert.deepEqual(pipeline.settings.mode.values, [
      "independent",
      "lazy",
      "combined",
    ]);
    assert.equal(pipeline.settings.mode.defaultValue, "independent");
    assert.equal(pipeline.settings.mode.recommendedValue, "independent");
    assert.ok(Object.isFrozen(pipeline.settings.mode.values));
    assert.ok(pipeline.runOptions.includes("mode"));
    for (const option of pipeline.requiredRunOptions) {
      assert.ok(pipeline.runOptions.includes(option));
    }
  }
  // A terminal authoring failure never probes a provider on resume.
  assert.deepEqual(getPipeline("plan-authoring").workflow.nonResumableStates, [
    "FAILED",
  ]);
});

function pausedRun(pause, pipelineState = {}) {
  return {
    pause,
    pipelineState: {
      workflowState: "WAITING_FOR_USER",
      pendingEdit: null,
      pendingClarificationAppend: null,
      preflightComplete: true,
      ...pipelineState,
    },
  };
}

function reviewerPauseState(...problems) {
  const { effectivePlanRevisions, replacementExecution } =
    planExecutionApi.createPlanExecutionState();
  return {
    effectivePlanRevisions,
    replacementExecution,
    additionalFixRounds: 0,
    settings: { mode: "independent", maxFixRoundsPerStep: 5 },
    reviewedFingerprint: "a".repeat(64),
    findings: problems.map((problem, index) => ({
      id: `R${index + 1}`,
      file: "example.js",
      problem,
      reason: "The error path is missing.",
      suggestedAction: "Review the error path.",
    })),
    findingOverrides: [],
  };
}

test("pipeline pause projections preserve bounded details and redact private fields", () => {
  const pipeline = getPipeline("plan-execution");
  const projected = pipeline.projections.pause(
    pausedRun({
      reason: "environment_blocked",
      code: "ERR_LOOPBACK_UNAVAILABLE",
      explanation: "Check C2 cannot bind a loopback listener.",
      evidence: ["C2: listener creation was denied."],
      resumeState: "IMPLEMENT",
      prompt: "private prompt",
      transcript: "private transcript",
      credentials: "private credentials",
      nativeResponse: "private native response",
      rawStderr: "private stderr",
    }),
  );

  assert.deepEqual(projected, {
    reason: "environment_blocked",
    code: "ERR_LOOPBACK_UNAVAILABLE",
    explanation: "Check C2 cannot bind a loopback listener.",
    evidence: ["C2: listener creation was denied."],
    resumeState: "IMPLEMENT",
    nextActions: [{ type: "resume", action: null }],
  });
  const serialized = JSON.stringify(projected);
  for (const privateValue of [
    "private prompt",
    "private transcript",
    "private credentials",
    "private native response",
    "private stderr",
  ]) {
    assert.doesNotMatch(serialized, new RegExp(privateValue, "u"));
  }
  assert.ok(Object.isFrozen(projected));
  assert.ok(Object.isFrozen(projected.evidence));
  assert.ok(Object.isFrozen(projected.nextActions));

  for (const pipelineId of ["plan-authoring", "plan-execution", "polishing"]) {
    assert.deepEqual(
      getPipeline(pipelineId).projections.pause(
        pausedRun({
          reason: "__proto__",
          code: "ERR_PRIVATE_PROVIDER_DETAIL",
          explanation: "private unknown explanation",
          evidence: ["private unknown evidence"],
          resumeState: "private unknown state",
        }),
      ),
      {
        reason: "unknown_pause",
        code: null,
        explanation: "No public diagnostic is available for this pause.",
        evidence: [],
        resumeState: null,
        nextActions: [],
      },
    );
  }
});

test("plan-execution projects bounded finalization no-progress blockers", () => {
  const pipeline = getPipeline("plan-execution");
  const issues = [
    {
      id: "PRIVATE_ISSUE_ID",
      command: "private invalid command",
      problem: "private invalid problem",
      evidence: ["private invalid evidence"],
    },
    ...Array.from({ length: 34 }, (_, index) => ({
      id: `F${index + 1}`,
      command: `private command ${index + 1}`,
      problem: `private problem ${index + 1}`,
      evidence: [`private issue evidence ${index + 1}`],
      path: `private/path-${index + 1}`,
    })),
  ];
  const run = pausedRun(
    {
      reason: "no_progress",
      resumeState: "RESOLVE_FINDINGS",
      evidence: ["private pause evidence"],
      prompt: "private prompt",
      transcript: "private transcript",
    },
    {
      finalizationResult: { status: "FAIL", issues },
      findings: [],
      findingOverrides: [],
      reviewedFingerprint: null,
      settings: { mode: "lazy", maxFixRoundsPerStep: 5 },
      validationMigrationPending: false,
    },
  );

  const projected = pipeline.projections.pause(run);

  assert.deepEqual(
    projected.evidence,
    Array.from(
      { length: 32 },
      (_, index) => `Finalization blocker F${index + 1} remains unresolved.`,
    ),
  );
  assert.deepEqual(projected.nextActions, [
    {
      type: "start-new-run",
      requirement: "resolved-finalization-blockers",
    },
  ]);
  assert.deepEqual(
    pipeline.projections.status({ ...run, taskPath: "/task" }).findings,
    [],
  );
  assert.ok(Object.isFrozen(projected.evidence));
  assert.ok(Object.isFrozen(projected.nextActions));
  assert.ok(Object.isFrozen(projected.nextActions[0]));
  assert.throws(
    () =>
      pipeline.validateResumeAction(run, {
        type: "extra-fix-rounds",
        amount: 1,
      }),
    /Additional fix rounds are not applicable/u,
  );
  assert.throws(
    () =>
      pipeline.validateResumeAction(run, {
        type: "override-finding",
        findingId: "R1",
      }),
    /Finding override is not applicable/u,
  );
  const serialized = JSON.stringify(projected);
  assert.doesNotMatch(
    serialized,
    /PRIVATE_ISSUE_ID|private command|private problem|private issue evidence|private\/path|private pause evidence|private prompt|private transcript/u,
  );
});

test("plan-execution preserves valid no-progress recovery and Reviewer actions", () => {
  const pipeline = getPipeline("plan-execution");
  const finalizationState = {
    finalizationResult: {
      status: "FAIL",
      issues: [
        {
          id: "F1",
          command: "private command",
          problem: "private problem",
          evidence: ["private evidence"],
        },
      ],
    },
    findings: [],
    findingOverrides: [],
    reviewedFingerprint: null,
    settings: { mode: "lazy", maxFixRoundsPerStep: 5 },
    validationMigrationPending: true,
  };
  assert.deepEqual(
    pipeline.projections.pause(
      pausedRun(
        { reason: "no_progress", resumeState: "RESOLVE_FINDINGS" },
        finalizationState,
      ),
    ).nextActions,
    [{ type: "resume", action: null }],
  );

  const reviewerRun = pausedRun(
    { reason: "no_progress", resumeState: "RESOLVE_FINDINGS" },
    reviewerPauseState("Review remains incomplete."),
  );
  assert.deepEqual(pipeline.projections.pause(reviewerRun), {
    reason: "no_progress",
    code: null,
    explanation: "The correction loop reached a bounded no-progress condition.",
    evidence: [],
    resumeState: "RESOLVE_FINDINGS",
    nextActions: [
      {
        type: "resume",
        action: { type: "override-finding", findingId: "R1" },
      },
    ],
  });
  assert.deepEqual(
    pipeline.projections.status({ ...reviewerRun, taskPath: "/task" }).findings,
    [{ id: "R1", summary: "Review remains incomplete." }],
  );
});

test("every pipeline projects bounded adapter diagnostics", () => {
  for (const [pipelineId, explanation] of [
    ["plan-authoring", "Plan authoring failed."],
    ["plan-execution", "Plan execution failed."],
    ["polishing", "Polishing failed."],
  ])
    for (const [code, diagnosticClass] of [
      ["ERR_CODEX_ISOLATION", "operation_multi_agent"],
      ["ERR_CLAUDE_PERMISSION_DENIED", "permission_bash_required_check"],
      [
        "ERR_CLAUDE_PERMISSION_DENIED",
        "permission_reason_auto_mode_stop_no_verdict",
      ],
    ])
      assert.deepEqual(
        getPipeline(pipelineId).projections.pause(
          pausedRun(
            { reason: "internal_failure", code, diagnosticClass },
            { workflowState: "FAILED" },
          ),
        ),
        {
          reason: "internal_failure",
          code,
          explanation: `${explanation} Adapter diagnostic: ${diagnosticClass}.`,
          evidence: [],
          resumeState: null,
          nextActions: [],
        },
      );
});

test("plan-execution pause projection distinguishes fresh-run requirements", () => {
  const projectPause = getPipeline("plan-execution").projections.pause;

  assert.deepEqual(
    projectPause(
      pausedRun({
        reason: "plan_revision_required",
        explanation: "Commit 2 conflicts with the accepted clarification.",
        evidence: ["The plan requires the opposite behavior."],
      }),
    ),
    {
      reason: "plan_revision_required",
      code: null,
      explanation: "Commit 2 conflicts with the accepted clarification.",
      evidence: ["The plan requires the opposite behavior."],
      resumeState: null,
      nextActions: [{ type: "start-new-run", requirement: "revised-plan" }],
    },
  );

  assert.deepEqual(
    projectPause(
      pausedRun({
        reason: "read_only_agent_mutated_repository",
        code: "ERR_READ_ONLY_REPOSITORY_CHANGED",
      }),
    ),
    {
      reason: "read_only_agent_mutated_repository",
      code: "ERR_READ_ONLY_REPOSITORY_CHANGED",
      explanation:
        "A read-only check detected repository changes since the saved snapshot. A fresh run from an uncontaminated worktree is required.",
      evidence: ["Changed snapshot domains: unavailable."],
      resumeState: null,
      nextActions: [
        {
          type: "start-new-run",
          requirement: "uncontaminated-worktree",
        },
      ],
    },
  );
});

test("contamination pauses publish only Git-normalized snapshot domains", () => {
  const explanation =
    "A read-only check detected repository changes since the saved snapshot. A fresh run from an uncontaminated worktree is required.";
  const contamination = (snapshotChanges) =>
    pausedRun({
      reason: "read_only_agent_mutated_repository",
      code: "ERR_READ_ONLY_REPOSITORY_CHANGED",
      ...(snapshotChanges === undefined ? {} : { snapshotChanges }),
    });
  const unavailable = ["Changed snapshot domains: unavailable."];
  for (const [id, descriptor] of [
    ["plan-execution", planExecutionApi.planExecutionPipeline],
    ["polishing", polishingApi.polishingPipeline],
  ]) {
    const composed = getPipeline(id);
    assert.ok(Object.isFrozen(composed));
    assert.ok(Object.isFrozen(composed.projections));
    assert.equal(
      listPipelines().find((pipeline) => pipeline.id === id),
      composed,
    );
    assert.notEqual(composed, descriptor);
    assert.equal(composed.workflow, descriptor.workflow);

    const run = contamination(["head", "index", "refs"]);
    const projected = composed.projections.pause(run);
    assert.equal(projected.explanation, explanation);
    assert.deepEqual(projected.evidence, [
      "Changed snapshot domains: head, refs, index.",
    ]);
    assert.equal(projected.reason, "read_only_agent_mutated_repository");
    assert.equal(projected.code, "ERR_READ_ONLY_REPOSITORY_CHANGED");
    assert.equal(projected.resumeState, null);
    assert.deepEqual(projected.nextActions, [
      { type: "start-new-run", requirement: "uncontaminated-worktree" },
    ]);

    const retained = composed.projections.pause(
      pausedRun({
        reason: "operator_paused",
        operatorResume: {
          workflowState: "WAITING_FOR_USER",
          pause: run.pause,
          activeTurn: null,
        },
      }),
    );
    assert.deepEqual(retained.evidence, [`Retained blocker: ${explanation}`]);

    const legacy = composed.projections.pause(contamination());
    assert.equal(legacy.explanation, explanation);
    assert.deepEqual(legacy.evidence, unavailable);

    for (const snapshotChanges of [
      ["unknown-domain"],
      ["head", "unknown-domain"],
      ["head", "head"],
      ["head\nPrivate value"],
      "head",
    ]) {
      assert.deepEqual(
        composed.projections.pause(contamination(snapshotChanges)).evidence,
        unavailable,
      );
    }
    assert.deepEqual(descriptor.projections.pause(run).evidence, unavailable);
  }
});

test("pipeline pause projections expose only applicable response and resume actions", () => {
  const executionPause = getPipeline("plan-execution").projections.pause;
  const polishingPause = getPipeline("polishing").projections.pause;
  const authoringPause = getPipeline("plan-authoring").projections.pause;

  assert.deepEqual(
    authoringPause(
      pausedRun(
        {
          reason: "clarification_answers_required",
          inputRequest: { id: "edit-1" },
        },
        { pendingEdit: { id: "edit-1" } },
      ),
    ).nextActions,
    [{ type: "respond", requestId: "edit-1" }],
  );

  assert.deepEqual(
    executionPause(
      pausedRun(
        { reason: "fix_limit_reached", resumeState: "IMPLEMENT" },
        reviewerPauseState("Missing timeout.", "Missing cleanup."),
      ),
    ).nextActions,
    [
      {
        type: "resume",
        action: { type: "extra-fix-rounds", amount: 1 },
      },
      {
        type: "resume",
        action: { type: "override-finding", findingId: "R1" },
      },
      {
        type: "resume",
        action: { type: "override-finding", findingId: "R2" },
      },
    ],
  );

  assert.deepEqual(
    polishingPause(
      pausedRun(
        { reason: "backend_unavailable", resumeState: "POLISH" },
        { findings: [] },
      ),
    ).nextActions,
    [{ type: "resume", action: null }],
  );

  const restatementState = {
    findings: [{ id: "R1" }],
    findingOverrides: [],
    settings: { mode: "independent" },
  };
  const exhaustedRestatement = polishingPause(
    pausedRun(
      {
        reason: "resolution_output_invalid",
        code: "ERR_INVALID_POLISHING_OUTPUT",
        explanation: "Retained explanation.",
        evidence: [
          "Worker field decisions[0].reason violated nonempty-plain-text-up-to-4000-characters.",
        ],
        resumeState: "RESOLVE_FINDINGS",
      },
      {
        ...restatementState,
        resolutionCorrection: { stage: "exhausted", additionalAttempts: 0 },
      },
    ),
  );
  assert.deepEqual(exhaustedRestatement.evidence, [
    "Worker field decisions[0].reason violated nonempty-plain-text-up-to-4000-characters.",
  ]);
  assert.equal(exhaustedRestatement.resumeState, "RESOLVE_FINDINGS");
  assert.deepEqual(exhaustedRestatement.nextActions, [
    { type: "resume", action: null },
  ]);
  assert.deepEqual(
    polishingPause(
      pausedRun(
        { reason: "environment_blocked", resumeState: "RESOLVE_FINDINGS" },
        {
          ...restatementState,
          resolutionCorrection: { stage: "blocked", additionalAttempts: 0 },
        },
      ),
    ).nextActions,
    [{ type: "resume", action: null }],
  );

  assert.deepEqual(
    executionPause(
      pausedRun(
        {
          reason: "clarification_answers_required",
          inputRequest: { id: "edit-2" },
          inputResponse: { requestId: "edit-2" },
        },
        { pendingEdit: { id: "edit-2" } },
      ),
    ).nextActions,
    [],
  );

  for (const projectPause of [authoringPause, executionPause, polishingPause]) {
    assert.deepEqual(
      projectPause(
        pausedRun(
          {
            reason: "project_configuration_changed",
            code: "ERR_PROJECT_CONFIGURATION_CHANGED",
          },
          { pendingEdit: { id: "superseded-edit" } },
        ),
      ),
      {
        reason: "project_configuration_changed",
        code: "ERR_PROJECT_CONFIGURATION_CHANGED",
        explanation:
          "The resolved project configuration changed; this run cannot continue.",
        evidence: [],
        resumeState: null,
        nextActions: [],
      },
    );
  }
});

test("pipelines own their pipeline-specific run options", () => {
  assert.deepEqual(getPipeline("plan-authoring").roles, [
    "planner",
    "reviewer",
    "arbiter",
  ]);
  assert.deepEqual(getPipeline("plan-execution").roles, [
    "worker",
    "reviewer",
    "arbiter",
  ]);
  assert.deepEqual(getPipeline("polishing").roles, [
    "worker",
    "reviewer",
    "arbiter",
  ]);
  assert.deepEqual(getPipeline("plan-authoring").runOptions, [
    "project",
    "task",
    "mode",
    "plan-kind",
    "criteria",
    "source",
    "output",
    "planner",
    "reviewer",
    "arbiter",
  ]);
  assert.deepEqual(getPipeline("plan-execution").runOptions, [
    "project",
    "task",
    "mode",
    "plan-kind",
    "worker",
    "reviewer",
    "arbiter",
  ]);
  assert.deepEqual(getPipeline("polishing").runOptions, [
    "project",
    "task",
    "mode",
    "worker",
    "reviewer",
    "arbiter",
  ]);
  assert.deepEqual(getPipeline("plan-authoring").requiredRunOptions, [
    "project",
    "task",
  ]);
  assert.equal(
    typeof getPipeline("plan-authoring").workflow.createState,
    "function",
  );
  assert.equal(typeof getPipeline("plan-authoring").workflow.run, "function");
  assert.equal(
    typeof getPipeline("plan-authoring").workflow.validateRun,
    "function",
  );
  assert.ok(Object.isFrozen(getPipeline("plan-authoring").workflow));
  assert.deepEqual(getPipeline("plan-execution").requiredRunOptions, [
    "project",
    "task",
  ]);
  assert.equal(
    typeof getPipeline("plan-execution").workflow.createState,
    "function",
  );
  assert.equal(typeof getPipeline("plan-execution").workflow.run, "function");
  assert.equal(
    typeof getPipeline("plan-execution").workflow.validateRun,
    "function",
  );
  assert.ok(Object.isFrozen(getPipeline("plan-execution").workflow));
  assert.deepEqual(getPipeline("polishing").requiredRunOptions, [
    "project",
    "task",
  ]);
  assert.equal(
    typeof getPipeline("polishing").workflow.createState,
    "function",
  );
  assert.equal(typeof getPipeline("polishing").workflow.run, "function");
  assert.equal(
    typeof getPipeline("polishing").workflow.validateRun,
    "function",
  );
  assert.ok(Object.isFrozen(getPipeline("polishing").workflow));
  assert.equal(getPipeline("unknown"), undefined);
});

test("pipelines do not duplicate the shared validation API", () => {
  assert.equal("assertCommitSubject" in planAuthoringApi, false);
  assert.equal("assertCommitSubject" in planExecutionApi, false);
  assert.equal("assertCommitSubject" in polishingApi, false);
});

test("pipeline validators accept only a pending cancellation over a settled pause", async (t) => {
  const settledPause = (run) => ({
    ...run,
    revision: run.revision + 2,
    pipelineState: { ...run.pipelineState, workflowState: "WAITING_FOR_USER" },
    pause: {
      reason: "operator_paused",
      resumeAction: null,
      operatorResume: {
        workflowState: run.pipelineState.workflowState,
        pause: run.pause,
        activeTurn: run.activeTurn,
      },
    },
    stopRequest: {
      requestId: "a".repeat(64),
      kind: "pause_requested",
      expectedRevision: run.revision,
      acceptedRevision: run.revision + 1,
      checkpoint: {
        revision: run.revision,
        workflowState: run.pipelineState.workflowState,
        activeTurn: run.activeTurn,
        resumeAction: null,
      },
      reconciledRevision: run.revision + 2,
    },
  });
  const pendingStop = (run, kind, checkpoint = {}) => ({
    ...run,
    revision: run.revision + 1,
    stopRequest: {
      requestId: "b".repeat(64),
      kind,
      expectedRevision: run.revision,
      acceptedRevision: run.revision + 1,
      checkpoint: {
        revision: run.revision,
        workflowState: run.pipelineState.workflowState,
        activeTurn: run.activeTurn,
        resumeAction: null,
        ...checkpoint,
      },
      reconciledRevision: null,
    },
  });
  const fixture = await operatorFixture(t, "plan-execution");
  const adapter = createAdapter();
  const runner = runnerFor(fixture, {
    codex: {
      ...adapter,
      probe: async (options) => ({
        ...(await adapter.probe(options)),
        declaredWorkspace: true,
      }),
    },
  });
  for (const pipeline of listPipelines()) {
    const { run } = await runner.create({
      pipelineId: pipeline.id,
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
    });
    const { validateRun } = pipeline.workflow;
    const paused = settledPause(run);
    validateRun(paused);
    validateRun(pendingStop(paused, "cancel_requested"));
    if (pipeline.id === "audit") continue;
    for (const invalid of [
      pendingStop(paused, "pause_requested"),
      pendingStop(paused, "cancel_requested", { workflowState: "CLARIFY" }),
      {
        ...pendingStop(paused, "cancel_requested"),
        pipelineState: { ...paused.pipelineState, workflowState: "CANCELED" },
        pause: { ...paused.pause, reason: "operator_canceled" },
      },
    ]) {
      assert.throws(() => validateRun(invalid), /operator stop/iu);
    }
  }
});
