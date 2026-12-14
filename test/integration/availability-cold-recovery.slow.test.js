import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { copyFile, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

import {
  planExecutionPipeline,
  runPlanExecution,
} from "@agent-runner/plan-execution";
import { polishingPipeline, runPolishing } from "@agent-runner/polishing";

import {
  normalizeAdapterFailure,
  PROVIDER_REGISTRY,
} from "../../src/agents/index.js";
import { createRunStore } from "../../src/index.js";
import { createModelCatalogRecovery } from "../../src/runner/model-catalog.js";
import { reconcileOperatorStop } from "../../src/runner/stops.js";
import {
  modelCatalogMiss,
  recordCompletedModelTurn,
  recordReadOnlyCatalogMiss,
} from "../support/model-catalog.js";

import * as execution from "../../pipelines/plan-execution/test/support/index.js";
import * as polishing from "../../pipelines/polishing/test/support/index.js";
import { createCatalogCheckpointRun } from "./support/catalog-checkpoint.js";

for (const [support, workflow, pipelineId] of [
  [execution, runPlanExecution, "plan-execution"],
  [polishing, runPolishing, "polishing"],
]) {
  test(`${pipelineId} pauses a cold catalog confirmation retry on ignored infrastructure drift`, async (t) => {
    const miss = modelCatalogMiss();
    const infrastructure = "LOCAL_ARTIFACTS/validation.json";
    const withInfrastructure = (output) => ({
      ...output,
      validationInfrastructure: [
        ...output.validationInfrastructure,
        infrastructure,
      ],
    });
    const fixture = await support.createFixture(t, {
      async prepareProject(projectPath) {
        await mkdir(join(projectPath, "LOCAL_ARTIFACTS"), { recursive: true });
        await writeFile(join(projectPath, infrastructure), "{}\n");
      },
      worker: [
        support.clarificationReady(),
        withInfrastructure(support.bootstrapReady("Worker")),
        support.reconciliationResolved(),
        ...(support === polishing
          ? [
              polishing.polishingCompleted(),
              withInfrastructure(polishing.finalizationPassed()),
            ]
          : []),
      ],
      reviewer: [
        withInfrastructure(support.bootstrapReady("Reviewer")),
        ...(support === polishing ? [polishing.candidateApproved()] : []),
      ],
      workWorker: [
        execution.implementationCompleted(),
        withInfrastructure(execution.finalizationPassed()),
      ],
      onRoleRun(role) {
        if (
          role === "reviewer" &&
          fixture.currentRun.pipelineState.workflowState === "CONFIRM"
        )
          throw miss;
      },
    });
    const code = "ERR_MODEL_CATALOG_RETRY";
    fixture.runtime.catalogRetry = {
      code,
      eligible: (cause) => cause === miss,
      hasPossibleEffect: () => false,
      details: (role, checkpoint) => ({ code, role, checkpoint }),
      resuming: () => false,
      claimResume: () => false,
    };
    const paused = await fixture.run();
    assert.equal(paused.pause.code, code);
    assert.equal(paused.pause.resumeState, "CONFIRM");
    const { role, checkpoint, resumeState } = paused.pause;
    const runId = randomUUID();
    const clarificationDirectory = join(
      paused.pipelineState.clarificationRoot,
      paused.pipelineState.artifactRoot,
      "agent-runner",
      runId,
    );
    const clarificationPath = join(clarificationDirectory, "clarifications.md");
    if (support === execution) {
      fixture.runtime.clarifications.writeTranscript(
        clarificationPath,
        fixture.readClarification(),
      );
    } else {
      await mkdir(clarificationDirectory, { recursive: true });
      await copyFile(paused.pipelineState.clarificationPath, clarificationPath);
    }
    const baseline = await fixture.runtime.git.snapshot({
      projectPath: paused.projectPath,
      allowedPaths: [clarificationPath],
    });
    const pipelineState = {
      ...paused.pipelineState,
      repositoryBaseline: baseline,
      clarificationPath,
      workflowState: resumeState,
    };
    const stateRoot = await mkdtemp(join(tmpdir(), "confirmation-retry-"));
    t.after(() => rm(stateRoot, { recursive: true, force: true }));
    const store = createRunStore({ stateRoot });
    const lease = await createCatalogCheckpointRun(store, fixture, {
      runId,
      pipelineId,
      pipelineStateVersion: paused.pipelineStateVersion,
      projectPath: paused.projectPath,
      taskPath: paused.taskPath,
      roles: {
        ...paused.roles,
        [role]: { backend: "codex", model: "test-model" },
      },
      hashes: paused.hashes,
      counters: paused.counters,
      pipelineState,
    });
    try {
      const phase = checkpoint.split(":")[0];
      const activity = {
        actor: role,
        phase,
        kind: "turn-started",
        message: "Started terminal review.",
      };
      await store.startAgentTurn(lease, { role, phase }, { activity });
      await recordCompletedModelTurn(
        store,
        lease,
        { role, phase },
        { model: "test-model" },
      );
      await recordReadOnlyCatalogMiss(
        store,
        lease,
        { role, phase },
        { activity, checkpoint },
      );
      await store.transitionRun(lease, {
        activeTurn: null,
        pause: paused.pause,
        pipelineState: { ...pipelineState, workflowState: "WAITING_FOR_USER" },
      });
      await store.transitionRun(lease, { pause: null, pipelineState });
    } finally {
      await lease.release();
    }

    await writeFile(
      join(fixture.projectPath, infrastructure),
      '{"changed":true}\n',
    );
    await fixture.runtime.git.assertUnchanged(baseline);
    const reopened = createRunStore({ stateRoot });
    const resumedLease = await reopened.acquireRunLease(runId);
    try {
      const recovered = await reopened.recoverRun(resumedLease);
      assert.deepEqual(recovered.modelCatalogResume, {
        role,
        checkpoint,
        resumeState,
      });
      await assert.rejects(
        reopened.transitionRun(resumedLease, {
          pipelineState: {
            ...recovered.pipelineState,
            workflowState: "FINALIZE",
          },
        }),
        { code: "ERR_MODEL_CATALOG_CHECKPOINT_CHANGED" },
      );
      const runtime = {
        ...fixture.runtime,
        catalogRetry: createModelCatalogRecovery({
          run: recovered,
          providers: PROVIDER_REGISTRY,
        }),
        transition: (patch, options) =>
          reopened.transitionRun(resumedLease, patch, options),
        startAgentTurn: () =>
          assert.fail("Scope drift must halt before dispatch."),
      };
      const drifted = await workflow({ run: recovered, runtime });
      assert.equal(drifted.pause.reason, "unsafe_git_state");
      assert.equal(
        drifted.pause.code,
        "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
      );
      assert.equal(drifted.pipelineState.workflowState, "WAITING_FOR_USER");
      assert.equal(drifted.pipelineState.finalizationResult, null);
      assert.deepEqual(
        drifted.pipelineState.candidateReviewResult,
        recovered.pipelineState.candidateReviewResult,
      );
      assert.equal(drifted.modelCatalogResume, null);
      assert.equal(drifted.activeTurn, null);
      assert.deepEqual(drifted.counters, recovered.counters);
      assert.deepEqual(await reopened.loadRun(runId), drifted);
    } finally {
      await resumedLease.release();
    }
  });
}

for (const [pipeline, support, phase, checkpoint, reservation] of [
  [
    planExecutionPipeline,
    execution,
    "implement",
    "implement:workspace-write:commit:1",
    "writableResult",
  ],
  [
    polishingPipeline,
    polishing,
    "resolve-findings",
    "resolve-findings:workspace-write:work",
    "resolutionCorrection",
  ],
]) {
  for (const operatorStop of [true, false]) {
    test(`${pipeline.id} cold ${operatorStop ? "stop" : "resume"} preserves the candidate after a recorded writable catalog rejection`, async (t) => {
      const miss = modelCatalogMiss();
      let invocation;
      const fixture = await support.createFixture(t, {
        ...(support === polishing
          ? {
              reviewer: [
                polishing.bootstrapReady("Reviewer"),
                polishing.reviewFindings("R1"),
              ],
            }
          : {}),
        onRoleRun() {
          if (fixture.currentRun.activeTurn?.phase === phase) {
            invocation = fixture.currentRun;
            throw miss;
          }
        },
      });
      await assert.rejects(fixture.run(), (cause) => cause === miss);
      const { projectPath, taskPath, roles, hashes, counters, activeTurn } =
        invocation;
      const runId = randomUUID();
      const saved = invocation.pipelineState;
      const clarificationPath = join(
        saved.clarificationRoot,
        saved.artifactRoot,
        "agent-runner",
        runId,
        "clarifications.md",
      );
      if (support === execution) {
        fixture.runtime.clarifications.writeTranscript(
          clarificationPath,
          fixture.readClarification(),
        );
      } else {
        await mkdir(dirname(clarificationPath), { recursive: true });
        await copyFile(saved.clarificationPath, clarificationPath);
      }
      const repositoryBaseline = await fixture.runtime.git.snapshot({
        projectPath,
        allowedPaths: [clarificationPath],
      });
      const stateRoot = await mkdtemp(join(tmpdir(), "catalog-stop-"));
      t.after(() => rm(stateRoot, { recursive: true, force: true }));
      const store = createRunStore({ stateRoot });
      const pipelineState = { ...saved, clarificationPath, repositoryBaseline };
      const lease = await createCatalogCheckpointRun(store, fixture, {
        runId,
        pipelineId: pipeline.id,
        pipelineStateVersion: pipeline.stateVersion,
        projectPath,
        taskPath,
        roles,
        hashes,
        counters,
        pipelineState,
      });
      try {
        const role = activeTurn.role;
        await store.startAgentTurn(lease, activeTurn, {
          activity: {
            actor: role,
            phase,
            kind: "turn-started",
            message: "Started writable turn.",
          },
        });
        const started = await store.startObservationAttempt(lease, {
          role,
          checkpoint,
        });
        const { id } = started.observations.attempts.at(-1);
        const failure = normalizeAdapterFailure("codex", miss).failure;
        await store.recordObservationBatch(
          lease,
          { id, role, checkpoint },
          [],
          {
            status: "failed",
            writableRejection: failure,
          },
        );
      } finally {
        await lease.release();
      }

      await writeFile(join(projectPath, "concurrent.txt"), "foreign bytes\n");
      const reopened = createRunStore({ stateRoot });
      const before = await reopened.loadRun(runId);
      if (operatorStop) {
        await reopened.requestOperatorStop({
          runId,
          kind: "pause_requested",
          expectedRevision: before.revision,
          idempotencyKey: "cold-catalog-stop",
        });
      }
      const recoveredLease = await reopened.acquireRunLease(runId);
      try {
        let paused;
        if (operatorStop) {
          paused = await reconcileOperatorStop({
            run: before,
            pipeline,
            lease: recoveredLease,
            runStore: reopened,
            runtime: fixture.runtime,
            publish: async () => {},
          });
          assert.equal(paused.pause.reason, "operator_paused");
        } else {
          const history = await reopened.loadRunHistory(runId, {
            stream: true,
          });
          await pipeline.prepareRecovery(history.run, history);
          paused = await pipeline.workflow.run({
            run: history.run,
            settings: history.run.pipelineState.settings,
            interruptedWritableNoEffect: history.hasWritableCatalogRejection,
            runtime: {
              ...fixture.runtime,
              transition: (patch, options) =>
                reopened.transitionRun(recoveredLease, patch, options),
              finishAgentTurn: (turn) =>
                reopened.finishAgentTurn(recoveredLease, turn),
              startAgentTurn: () =>
                assert.fail("Drift must halt before dispatch."),
            },
          });
        }
        const blocker = operatorStop
          ? paused.pause.operatorResume.pause
          : paused.pause;
        assert.equal(blocker?.reason, "unsafe_git_state");
        assert.equal(blocker.code, "ERR_MODEL_CATALOG_WORKSPACE_CHANGED");
        assert.equal(paused.activeTurn, null);
        assert.equal(paused.modelCatalogResume, null);
        assert.deepEqual(paused.hashes, before.hashes);
        assert.deepEqual(paused.counters, before.counters);
        for (const field of [reservation, "repositoryBaseline", "findings"]) {
          assert.deepEqual(
            paused.pipelineState[field],
            before.pipelineState[field],
          );
        }
      } finally {
        await recoveredLease.release();
      }
    });
  }
}
