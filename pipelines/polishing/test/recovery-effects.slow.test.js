import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import {
  ClaudeAdapterError,
  normalizeAdapterFailure,
} from "../../../src/agents/index.js";
import { createRunStore } from "../../../src/state/index.js";
import { polishingPipeline } from "../src/index.js";
import {
  FINALIZATION_SCHEMA,
  FINDING_RECOVERY_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  POLISH_SCHEMA,
} from "../src/schemas.js";
import { createFinalizationGuidanceDecision } from "../src/workflow-contract.js";
import {
  REQUIRED_CHECKS,
  SETTINGS,
  VALIDATION_INFRASTRUCTURE,
  bootstrapReady,
  candidateApproved,
  clarificationReady,
  createIntegrationFixture,
  createRealGitFixture,
  finalizationPassed,
  hash,
  polishingCompleted,
  reconciliationResolved,
  resolution,
  reviewApproved,
  reviewFindings,
  runGit,
} from "./support/index.js";

test("persists terminal Claude finalization diagnoses without acceptance", async (t) => {
  const marker = "PRIVATE_NATIVE_FRAME";
  for (const [code, diagnosticClass] of [
    ["ERR_CLAUDE_PROTOCOL", "protocol_assistant_after_result"],
    ["ERR_CLAUDE_PROTOCOL", "protocol_record_after_result"],
    ["ERR_CLAUDE_PROTOCOL", undefined],
    ["ERR_CLAUDE_PERMISSION_DENIED", "permission_bash_unclassified"],
    ["ERR_CLAUDE_PERMISSION_DENIED", "permission_bash_required_check"],
    [
      "ERR_CLAUDE_PERMISSION_DENIED",
      "permission_reason_auto_mode_stop_no_verdict",
    ],
  ])
    await t.test(diagnosticClass ?? "unclassified", async (t) => {
      let before;
      const fixture = await createIntegrationFixture(t, {
        roleBackends: {
          worker: "claude",
          reviewer: "claude",
          arbiter: "claude",
        },
        async onRoleRun(role, request, _turn, { projectPath }) {
          if (role !== "worker" || request.schema !== FINALIZATION_SCHEMA)
            return;
          before = {
            head: (await runGit(projectPath, "rev-parse", "HEAD")).stdout,
            state: fixture.currentRun.pipelineState,
          };
          throw normalizeAdapterFailure(
            "claude",
            new ClaudeAdapterError(marker, {
              cause: new Error(marker),
              code,
              diagnosticClass,
            }),
          );
        },
      });

      await assert.rejects(fixture.run(), (error) => {
        assert.equal(error.code, code);
        assert.equal(error.recoverable, false);
        return true;
      });

      const store = createRunStore({ stateRoot: fixture.stateRoot });
      const run = await store.loadRun(fixture.currentRun.runId);
      const state = run.pipelineState;
      assert.equal(state.workflowState, "FAILED");
      assert.deepEqual(run.pause, {
        reason: "internal_failure",
        code,
        ...(diagnosticClass === undefined ? {} : { diagnosticClass }),
      });
      const projected = polishingPipeline.projections.pause(run);
      assert.equal(
        projected.explanation,
        diagnosticClass === undefined
          ? "Polishing failed."
          : `Polishing failed. Adapter diagnostic: ${diagnosticClass}.`,
      );
      assert.equal(projected.resumeState, null);
      assert.deepEqual(projected.nextActions, []);
      const { activities } = await store.readPublicActivity(run.runId, {
        afterRevision: run.revision - 1,
      });
      assert.equal(
        activities.at(-1).message,
        diagnosticClass === undefined
          ? `Polishing failed: ${code}.`
          : `Polishing failed: ${code} (${diagnosticClass}).`,
      );
      assert.equal(state.finalizationResult, null);
      assert.equal(state.finalizedFingerprint, null);
      assert.equal(state.reviewedFingerprint, before.state.reviewedFingerprint);
      assert.equal(
        state.candidateReviewedFingerprint,
        before.state.candidateReviewedFingerprint,
      );
      assert.equal(
        (await runGit(fixture.projectPath, "rev-parse", "HEAD")).stdout,
        before.head,
      );
      assert.equal(
        (await runGit(fixture.projectPath, "diff", "--cached", "--name-only"))
          .stdout,
        "",
      );
      assert.equal(
        fixture.calls.worker.filter(
          ({ schema }) => schema === FINALIZATION_SCHEMA,
        ).length,
        1,
      );
      assert.doesNotMatch(
        `${JSON.stringify(run)}\n${await readFile(join(fixture.directoryPath, "events.jsonl"), "utf8")}`,
        new RegExp(marker, "u"),
      );
    });
});

async function createOwnerlessPolishFixture(t, onRoleRun) {
  const fixture = await createIntegrationFixture(t, {
    onRoleRun,
    worker: [polishingCompleted(), finalizationPassed()],
    reviewer: [candidateApproved(), reviewApproved()],
  });
  const { currentRun, projectPath, runtime, taskPath } = fixture;
  const { pipelineState, runId } = currentRun;
  const clarificationPath = join(
    projectPath,
    pipelineState.artifactRoot,
    "agent-runner",
    runId,
    "clarifications.md",
  );
  const transcript = {
    artifactRoot: projectPath,
    transcriptPath: clarificationPath,
  };
  const { snapshot, indexByteBaseline } = await runtime.git.preflight({
    projectPath,
    allowedPaths: [clarificationPath],
    requiredIgnoredPaths: [clarificationPath],
    captureIndexBytes: true,
  });
  const initialClarifications =
    await runtime.clarifications.ensureTranscript(transcript);
  const clarification = await runtime.clarifications.freezeTranscript({
    ...transcript,
    expectedHash: initialClarifications.hash,
  });
  const { task } = await runtime.readInputs({ taskPath });
  const policy = pipelineState.settings.finalization;
  const [skillPath] = VALIDATION_INFRASTRUCTURE;
  const guidance = await runtime.finalization.inspectFile({
    path: skillPath,
    policy,
  });
  const infrastructure = await runtime.git.validationInfrastructureFingerprint({
    projectPath,
    paths: [],
  });
  const validation = {
    requiredChecks: REQUIRED_CHECKS,
    validationInfrastructure: VALIDATION_INFRASTRUCTURE,
    capabilityRequirements: [],
    environmentBlockers: [],
  };
  const worker = await runtime.adapters.worker.probe();
  const reviewer = await runtime.adapters.reviewer.probe();
  const checkpoint = await runtime.transition({
    hashes: {
      task: task.hash,
      taskClarifications: null,
      context: null,
      executionClarifications: clarification.hash,
    },
    pipelineState: {
      ...pipelineState,
      workflowState: "POLISH",
      preflightComplete: true,
      repositoryBaseline: snapshot,
      indexByteBaseline,
      backendVersions: {
        worker: worker.version,
        reviewer: reviewer.version,
        arbiter: null,
      },
      clarificationRoot: projectPath,
      clarificationPath,
      clarificationFrozen: true,
      finalizationGuidance: createFinalizationGuidanceDecision({
        configuredPolicy: policy,
        skillPath,
        selectedFileFingerprint: guidance.fingerprint,
        selection: "file",
      }),
      workerSummary: bootstrapReady("Worker").summary,
      reviewerSummary: bootstrapReady("Reviewer").summary,
      workerValidation: validation,
      reviewerValidation: validation,
      resolvedSummary: reconciliationResolved().summary,
      requiredChecks: validation.requiredChecks,
      validationInfrastructure: validation.validationInfrastructure,
      validationInfrastructureFingerprint: hash(
        JSON.stringify({
          infrastructure,
          finalizationFile: guidance.fingerprint,
        }),
      ),
    },
  });
  polishingPipeline.workflow.validateRun(checkpoint);
  await runtime.startAgentTurn(
    { role: "worker", phase: "polish" },
    { pipelineState: { ...checkpoint.pipelineState, polishStarted: true } },
  );
  return fixture;
}

test("recovers an ownerless writable turn with content-only changes", async (t) => {
  const fixture = await createOwnerlessPolishFixture(
    t,
    async (role, request, _turn, { projectPath }) => {
      if (role !== "worker" || request.schema !== POLISH_SCHEMA) return;
      assert.equal(request.session, undefined);
      assert.equal(request.prompt, request.recoveryPrompt);
      assert.equal(
        await readFile(join(projectPath, "partial.txt"), "utf8"),
        "partial polish\n",
      );
      const staged = await runGit(
        projectPath,
        "diff",
        "--cached",
        "--name-only",
      );
      assert.doesNotMatch(staged.stdout, /^partial\.txt$/mu);
    },
  );

  await writeFile(join(fixture.projectPath, "partial.txt"), "partial polish\n");
  await fixture.recover();
  assert.deepEqual(fixture.currentRun.activeTurn, {
    role: "worker",
    phase: "polish",
  });

  const completed = await fixture.run();
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.activeTurn, null);
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === POLISH_SCHEMA)
      .length,
    1,
  );
  const staged = await runGit(
    fixture.projectPath,
    "diff",
    "--cached",
    "--name-only",
  );
  assert.match(staged.stdout, /^partial\.txt$/mu);
});

test("rejects ownerless writable-turn index drift before replay", async (t) => {
  const fixture = await createOwnerlessPolishFixture(t);
  await writeFile(join(fixture.projectPath, "partial.txt"), "partial polish\n");
  await runGit(fixture.projectPath, "add", "partial.txt");
  await fixture.recover();

  const rejected = await fixture.run();

  assert.equal(rejected.pause.reason, "unexpected_git_index_change");
  assert.deepEqual(rejected.activeTurn, {
    role: "worker",
    phase: "polish",
  });
  assert.deepEqual(fixture.calls, { worker: [], reviewer: [], arbiter: [] });
});

test("rejects Git-control drift before recovering an interrupted writable turn", async (t) => {
  const fixture = await createOwnerlessPolishFixture(t);
  await runGit(
    fixture.projectPath,
    "remote",
    "add",
    "unexpected",
    "https://example.invalid/repository.git",
  );
  await fixture.recover();

  const rejected = await fixture.run();
  assert.equal(rejected.pause.reason, "unexpected_remote_configuration_change");
  assert.deepEqual(rejected.activeTurn, {
    role: "worker",
    phase: "polish",
  });
  assert.deepEqual(fixture.calls, { worker: [], reviewer: [], arbiter: [] });
});

test("preserves interrupted correction accounting after reopening the run store", async (t) => {
  let interrupted = false;
  const fixture = await createIntegrationFixture(t, {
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
        /Resolve every current blocker/u.test(request.prompt) &&
        !interrupted
      ) {
        interrupted = true;
        await writeFile(join(projectPath, "tracked.txt"), "interrupted fix\n");
        const error = new Error("Claude provider is unavailable.");
        error.code = "ERR_CLAUDE_PROVIDER_UNAVAILABLE";
        error.recoverable = true;
        throw error;
      }
    },
  });

  // The lost report retains its charged checkpoint and is restated read-only.
  const interruptedRun = await fixture.run();
  assert.equal(interruptedRun.pause.reason, "backend_unavailable");
  assert.equal(interruptedRun.pause.resumeState, "RESOLVE_FINDINGS");
  assert.equal(interruptedRun.counters.fixRounds, 1);
  assert.equal(interruptedRun.pipelineState.pendingCorrection, true);
  assert.equal(
    interruptedRun.pipelineState.resolutionCorrection.stage,
    "ready",
  );

  const recovered = await fixture.recover();
  assert.equal(recovered.revision, interruptedRun.revision);
  assert.equal(recovered.counters.fixRounds, 1);
  assert.deepEqual(
    recovered.pipelineState.resolutionCorrection,
    interruptedRun.pipelineState.resolutionCorrection,
  );
  const resumed = await fixture.run();
  assert.equal(resumed.pause.reason, "no_progress");
  assert.equal(resumed.counters.fixRounds, 1);
  assert.equal(resumed.counters.correctionRounds, 1);
  assert.deepEqual(
    fixture.calls.worker
      .filter(({ schema }) =>
        [FINDING_RESOLUTION_SCHEMA, FINDING_RECOVERY_SCHEMA].includes(schema),
      )
      .map(({ access }) => access),
    ["workspace-write", "read-only"],
  );
});

test("detects a native remote change even when the Worker reports provider failure", async (t) => {
  const fixture = await createRealGitFixture(t, {
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (
        role === "worker" &&
        /Polish the existing local/u.test(request.prompt)
      ) {
        await runGit(
          projectPath,
          "remote",
          "add",
          "unexpected",
          "https://example.invalid/repository.git",
        );
        const error = new Error("Claude provider is unavailable.");
        error.code = "ERR_CLAUDE_PROVIDER_UNAVAILABLE";
        error.recoverable = true;
        throw error;
      }
    },
  });

  const paused = await fixture.run();

  assert.equal(paused.pause.reason, "unexpected_remote_configuration_change");
  assert.notEqual(paused.pause.reason, "backend_unavailable");
});
