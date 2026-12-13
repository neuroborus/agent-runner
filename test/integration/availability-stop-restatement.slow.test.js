import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { copyFile, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

import { planExecutionPipeline } from "@agent-runner/plan-execution";
import { polishingPipeline } from "@agent-runner/polishing";

import {
  normalizeAdapterFailure,
  PROVIDER_REGISTRY,
} from "../../src/agents/index.js";
import { createRunStore } from "../../src/index.js";
import { createModelCatalogRecovery } from "../../src/runner/model-catalog.js";
import { createAvailabilityCoordinator } from "../../src/runner/availability.js";
import {
  reconcileOperatorStop,
  restoreOperatorPause,
} from "../../src/runner/stops.js";
import {
  modelCatalogMiss,
  recordCompletedModelTurn,
} from "../support/model-catalog.js";

import * as execution from "../../pipelines/plan-execution/test/support/index.js";
import * as polishing from "../../pipelines/polishing/test/support/index.js";
import { availabilityFailure } from "../support/availability.js";
import { createCatalogCheckpointRun } from "./support/catalog-checkpoint.js";

for (const [pipeline, support, reservation, phase, checkpoint, outcome] of [
  ...[
    "retry",
    "drift",
    "cancel",
    "before dispatch",
    "during dispatch",
    "cold backoff",
  ].map((outcome) => [
    planExecutionPipeline,
    execution,
    "writableResult",
    "writable-result",
    "writable-result:read-only:commit:1",
    outcome,
  ]),
  [
    polishingPipeline,
    polishing,
    "resolutionCorrection",
    "resolve-findings",
    "resolve-findings:read-only:finding-resolution-correction",
    "retry",
  ],
  [
    polishingPipeline,
    polishing,
    "resolutionCorrection",
    "resolve-findings",
    "resolve-findings:read-only:finding-resolution-correction",
    "cancel",
  ],
]) {
  test(`${pipeline.id} rejects or retains a catalog restatement during stop (${outcome})`, async (t) => {
    const originalMiss = modelCatalogMiss({ recovery: true });
    const lost = Object.assign(
      new Error("Owner lost before pause publication."),
      { code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE" },
    );
    const model = "test-model";
    const code = "ERR_MODEL_CATALOG_RETRY";
    const infrastructure = "LOCAL_ARTIFACTS/validation.json";
    const withInfrastructure = (report) => ({
      ...report,
      validationInfrastructure: [
        ...report.validationInfrastructure,
        infrastructure,
      ],
    });
    const fixture = await support.createFixture(t, {
      ...(support === polishing
        ? {
            reviewer: [
              polishing.bootstrapReady("Reviewer"),
              polishing.reviewFindings("R1"),
            ],
          }
        : {
            worker: [
              execution.clarificationReady(),
              withInfrastructure(execution.bootstrapReady("Worker")),
              execution.reconciliationResolved(),
            ],
            reviewer: [
              withInfrastructure(execution.bootstrapReady("Reviewer")),
            ],
            async prepareProject(projectPath) {
              await mkdir(dirname(join(projectPath, infrastructure)), {
                recursive: true,
              });
              await writeFile(join(projectPath, infrastructure), "{}\n");
            },
          }),
      async onRoleRun(role, request) {
        if (role !== "worker") return;
        if (
          request.access === "workspace-write" &&
          fixture.currentRun.activeTurn.phase ===
            (support === execution ? "implement" : "resolve-findings")
        ) {
          if (support === execution)
            await writeFile(
              join(request.cwd, "package.json"),
              '{"scripts":{"test":"node --test test"}}\n',
            );
          else
            await writeFile(
              join(request.cwd, "repair.txt"),
              "Preserved repair.\n",
            );
          throw originalMiss;
        }
        if (
          request.access === "read-only" &&
          fixture.currentRun.activeTurn.phase === phase
        )
          throw lost;
      },
    });
    fixture.runtime.catalogRetry = {
      code,
      eligible: () => false,
      hasWritableNoEffect: () => false,
      hasPossibleEffect: (cause) => cause === originalMiss,
      resuming: () => false,
      claimResume: () => false,
    };
    await assert.rejects(fixture.run(), (cause) => cause === lost);
    const invocation = fixture.currentRun;
    const { activeTurn, projectPath, taskPath, roles, hashes, counters } =
      invocation;
    assert.deepEqual(activeTurn, { role: "worker", phase });
    const saved = invocation.pipelineState;
    assert.equal(saved[reservation].stage, "correcting");
    if (support === execution) {
      assert.match(
        saved.writableResult.restatementValidationFingerprint,
        /^[a-f0-9]{64}$/u,
      );
      assert.notEqual(
        saved.writableResult.restatementValidationFingerprint,
        saved.validationInfrastructureFingerprint,
      );
    }
    const runId = randomUUID();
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
    const stateRoot = await mkdtemp(
      join(tmpdir(), "catalog-restatement-stop-"),
    );
    t.after(() => rm(stateRoot, { recursive: true, force: true }));
    const store = createRunStore({ stateRoot });
    const { restatementStartedAfter, ...reserved } = saved[reservation];
    const pipelineState = {
      ...saved,
      clarificationPath,
      repositoryBaseline,
      [reservation]: reserved,
    };
    const role = "worker";
    const lease = await createCatalogCheckpointRun(store, fixture, {
      runId,
      pipelineId: pipeline.id,
      pipelineStateVersion: pipeline.stateVersion,
      projectPath,
      taskPath,
      roles: { ...roles, worker: { ...roles.worker, model } },
      hashes,
      counters,
      pipelineState,
    });
    const bootstrap = { role, phase: "bootstrap" };
    const activity = (turn) => ({
      actor: role,
      phase: turn.phase,
      kind: "turn-started",
      message: "Worker turn started.",
    });
    try {
      await store.startAgentTurn(lease, bootstrap, {
        activity: activity(bootstrap),
      });
      await recordCompletedModelTurn(store, lease, bootstrap, { model });
      await store.finishAgentTurn(lease, bootstrap);
      await store.startAgentTurn(lease, activeTurn, {
        activity: activity(activeTurn),
        preparePipelineState: (state, revision) => ({
          ...state,
          [reservation]: { ...reserved, restatementStartedAfter: revision },
        }),
      });
      const started = await store.startObservationAttempt(lease, {
        role,
        checkpoint,
      });
      const { id } = started.observations.attempts.at(-1);
      await store.recordObservationBatch(lease, { id, role, checkpoint }, [], {
        status: "failed",
        readOnlyRejection: normalizeAdapterFailure("codex", modelCatalogMiss())
          .failure,
      });
    } finally {
      await lease.release();
    }

    const cold = createRunStore({ stateRoot });
    const before = await cold.loadRun(runId);
    if (outcome === "drift") {
      await writeFile(join(projectPath, infrastructure), '{"changed":true}\n');
      await fixture.runtime.git.assertUnchanged(repositoryBaseline);
    }
    await cold.requestOperatorStop({
      runId,
      kind: "pause_requested",
      expectedRevision: before.revision,
      idempotencyKey: "catalog-restatement-stop",
    });
    const recoveredLease = await cold.acquireRunLease(runId);
    try {
      let cancellation;
      const runStore =
        outcome !== "cancel"
          ? cold
          : {
              ...cold,
              async settleCheckpoint(...args) {
                const latest = await cold.loadRun(runId);
                assert.equal(latest.stopRequest.kind, "pause_requested");
                cancellation = await cold.requestOperatorStop({
                  runId,
                  kind: "cancel_requested",
                  expectedRevision: latest.revision,
                  idempotencyKey: "supersede-catalog-restatement-stop",
                });
                return cold.settleCheckpoint(...args);
              },
            };
      const stopped = await reconcileOperatorStop({
        run: before,
        pipeline:
          outcome !== "cancel"
            ? pipeline
            : {
                ...pipeline,
                workflow: {
                  ...pipeline.workflow,
                  async run(options) {
                    const reconciled = await pipeline.workflow.run(options);
                    assert.equal(reconciled.pause.code, code);
                    return reconciled;
                  },
                },
              },
        lease: recoveredLease,
        runStore,
        runtime: fixture.runtime,
        publish: async () => {},
      });
      const savedStop = await createRunStore({ stateRoot }).loadRun(runId);
      assert.deepEqual(savedStop.pause, stopped.pause);
      assert.equal(stopped.activeTurn, null);
      assert.equal(stopped.pause.operatorResume.activeTurn, null);
      assert.deepEqual(stopped.counters, before.counters);
      assert.deepEqual(stopped.hashes, before.hashes);
      assert.deepEqual(
        stopped.pipelineState.repositoryBaseline,
        before.pipelineState.repositoryBaseline,
      );
      assert.equal(
        stopped.pipelineState.validationInfrastructureFingerprint,
        saved.validationInfrastructureFingerprint,
      );
      if (outcome === "cancel") {
        assert.equal(stopped.pipelineState.workflowState, "CANCELED");
        assert.equal(stopped.pause.reason, "operator_canceled");
        assert.equal(stopped.pause.operatorResume.pause, null);
        assert.equal(stopped.stopRequest.requestId, cancellation.requestId);
        assert.equal(stopped.stopRequest.reconciledRevision, stopped.revision);
        assert.equal(stopped.modelCatalogResume, null);
        assert.deepEqual(
          stopped.pipelineState[reservation],
          before.pipelineState[reservation],
        );
        assert.deepEqual(stopped.observations, before.observations);
        return;
      }
      assert.equal(stopped.pause.reason, "operator_paused");
      if (outcome === "drift") {
        assert.deepEqual(stopped.pause.operatorResume.pause, {
          reason: "unsafe_git_state",
          code: "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
        });
        assert.equal(stopped.modelCatalogResume, null);
        assert.deepEqual(
          stopped.pipelineState[reservation],
          before.pipelineState[reservation],
        );
        return;
      }
      const binding = {
        role,
        checkpoint,
        resumeState: pipelineState.workflowState,
      };
      assert.deepEqual(stopped.pause.operatorResume.pause, {
        reason: "backend_unavailable",
        code,
        ...binding,
      });
      assert.deepEqual(stopped.pipelineState[reservation], {
        ...before.pipelineState[reservation],
        stage: support === execution ? "retry-ready" : "correcting",
      });
      const restored = await cold.transitionRun(
        recoveredLease,
        restoreOperatorPause(stopped),
      );
      const retry = await cold.transitionRun(recoveredLease, {
        pause: null,
        pipelineState: {
          ...restored.pipelineState,
          workflowState: binding.resumeState,
        },
      });
      assert.deepEqual(retry.modelCatalogResume, binding);
      const dispatched = new Error(
        "Explicit retry reached the same restatement.",
      );
      let launched;
      let calls = 0;
      const changeValidation = () =>
        writeFile(join(projectPath, infrastructure), '{"changed":true}\n');
      const transient = availabilityFailure();
      const processLost = new Error("Runner exited during backoff.");
      const availability = (runStore, lease, run, publish) =>
        createAvailabilityCoordinator({
          runId,
          runStore,
          lease,
          initialRun: run,
          providers: PROVIDER_REGISTRY,
          git: fixture.runtime.git,
          validateRun: pipeline.workflow.validateRun,
          publish,
          monitor: {
            async check() {},
            wait: (operation) => operation(new AbortController().signal),
          },
          clock: () =>
            Date.parse(run.availabilityRetry?.nextRetryAt ?? run.updatedAt),
        });
      const retrying = pipeline.workflow.run({
        run: retry,
        settings: retry.pipelineState.settings,
        runtime: {
          ...fixture.runtime,
          catalogRetry: createModelCatalogRecovery({ run: retry }),
          ...(outcome === "cold backoff"
            ? {
                availability: availability(
                  cold,
                  recoveredLease,
                  retry,
                  async ({ kind }) => {
                    assert.equal(kind, "retry-scheduled");
                    throw processLost;
                  },
                ),
              }
            : {}),
          transition: (patch, options) =>
            cold.transitionRun(recoveredLease, patch, options),
          finishAgentTurn: (turn) => cold.finishAgentTurn(recoveredLease, turn),
          recordChildSession: (child, options) =>
            cold.recordChildSession(recoveredLease, child, options),
          adapters: {
            ...fixture.runtime.adapters,
            worker: {
              ...fixture.runtime.adapters.worker,
              async run(request) {
                assert.equal(request.access, "read-only");
                calls++;
                if (outcome === "cold backoff") {
                  const observed = await cold.startObservationAttempt(
                    recoveredLease,
                    { role, checkpoint },
                  );
                  const { id } = observed.observations.attempts.at(-1);
                  await cold.recordObservationBatch(
                    recoveredLease,
                    { id, role, checkpoint },
                    [],
                    { status: "failed" },
                  );
                  throw transient;
                }
                assert.equal(outcome, "during dispatch");
                await changeValidation();
                const sessionId = "restatement-retry";
                await request.onSessionCreated(sessionId);
                return {
                  sessionId,
                  structured: { result: execution.implementationCompleted() },
                };
              },
            },
          },
          async startAgentTurn(turn, options) {
            assert.deepEqual(turn, activeTurn);
            assert.equal(options.catalogCheckpoint, checkpoint);
            launched = await cold.startAgentTurn(recoveredLease, turn, {
              ...options,
              activity: activity(turn),
            });
            assert.deepEqual(launched.counters, before.counters);
            assert.equal(
              launched.pipelineState[reservation].attempts,
              reserved.attempts,
            );
            assert.equal(launched.modelCatalogResume, null);
            if (outcome === "retry") throw dispatched;
            if (outcome === "before dispatch") await changeValidation();
            return launched;
          },
        },
      });
      if (outcome === "retry") {
        await assert.rejects(retrying, (cause) => cause === dispatched);
        return;
      }
      if (outcome === "cold backoff") {
        await assert.rejects(
          retrying,
          (cause) =>
            cause.code === "ERR_AVAILABILITY_RECOVERY" &&
            cause.cause === processLost,
        );
        assert.equal(calls, 1);
        await recoveredLease.release();
        const reopened = createRunStore({ stateRoot });
        const waiting = await reopened.loadRun(runId);
        assert.equal(waiting.modelCatalogResume, null);
        assert.equal(waiting.activeTurn, null);
        assert.equal(waiting.pipelineState.writableResult.stage, "retry-ready");
        assert.equal(waiting.availabilityRetry.checkpoint, checkpoint);
        await changeValidation();
        await fixture.runtime.git.assertUnchanged(repositoryBaseline);

        const lease = await reopened.acquireRunLease(runId);
        try {
          await assert.rejects(
            reopened.transitionRun(lease, {
              pipelineState: {
                ...waiting.pipelineState,
                writableResult: {
                  ...waiting.pipelineState.writableResult,
                  restatementValidationFingerprint: "0".repeat(64),
                },
              },
            }),
            { code: "ERR_INVALID_EVENT_LOG" },
          );
          const paused = await pipeline.workflow.run({
            run: waiting,
            settings: waiting.pipelineState.settings,
            runtime: {
              ...fixture.runtime,
              catalogRetry: createModelCatalogRecovery({ run: waiting }),
              availability: availability(
                reopened,
                lease,
                waiting,
                async () => {},
              ),
              transition: (patch, options) =>
                reopened.transitionRun(lease, patch, options),
              startAgentTurn: () =>
                assert.fail(
                  "A changed validation scope cannot start a new turn.",
                ),
            },
          });
          assert.deepEqual(paused.pause, {
            reason: "unsafe_git_state",
            code: "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
          });
          assert.deepEqual(
            paused.pipelineState.writableResult,
            waiting.pipelineState.writableResult,
          );
          assert.deepEqual(paused.counters, waiting.counters);
          assert.deepEqual(paused.availabilityRetry, waiting.availabilityRetry);
          assert.deepEqual(
            (await createRunStore({ stateRoot }).loadRun(runId)).pipelineState
              .writableResult,
            waiting.pipelineState.writableResult,
          );
        } finally {
          await lease.release();
        }
        return;
      }
      const paused = await retrying;
      assert.equal(calls, outcome === "during dispatch" ? 1 : 0);
      assert.deepEqual(paused.pause, {
        reason: "unsafe_git_state",
        code: "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
      });
      assert.deepEqual(
        paused.pipelineState[reservation],
        launched.pipelineState[reservation],
      );
      assert.deepEqual(
        paused.pipelineState.workReports,
        retry.pipelineState.workReports,
      );
      assert.deepEqual(paused.counters, retry.counters);
      assert.equal(paused.activeTurn, null);
      assert.equal(paused.modelCatalogResume, null);
      await fixture.runtime.git.assertUnchanged(repositoryBaseline);
      assert.deepEqual(
        (await createRunStore({ stateRoot }).loadRun(runId)).pause,
        paused.pause,
      );
    } finally {
      await recoveredLease.release();
    }
  });
}
