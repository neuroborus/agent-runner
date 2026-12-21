import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { readlinkSync } from "node:fs";
import * as fs from "node:fs/promises";
import {
  mkdir,
  readdir,
  readFile,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import test from "node:test";

import {
  createClarificationService,
  createGitService,
  createMcpControlPlane,
  createRunner,
  createRunStore,
  createWorkspaceService,
  DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
  getPipeline,
  main,
  parseRunnerConfiguration,
  RUN_STATE_SCHEMA_VERSION,
  RunnerError,
  RunStoreError,
} from "../src/index.js";
import {
  createOwnershipDiagnostic,
  inspectOwnedSessionProcesses,
} from "../src/platform/index.js";
import { resolveStopBoundary } from "../src/pipeline-registry.js";
import { createStateJournal } from "../src/state/journal.js";
import { createTrustedValidationService } from "../src/trusted-validation/index.js";
import {
  appendReadFailure,
  assertColdReadbackRejection,
  clarificationAppendFixture,
  transcriptHash,
} from "./support/clarification-append.js";
import {
  configurationLoader,
  createAdapter,
  createExecutionAdapter,
  createFixture,
  executeFile,
  operatorFixture,
  publishExecution52Fixture,
  PLAN,
  PLANNER_SESSION,
  PLANNING_SESSION,
  POST_CLARIFICATION_PLANNER_SESSION,
  PREPARED_RUN,
  REVIEWER_SESSION,
  requestedStepAssessment,
  runnerFor,
  RUNNER_CONFIGURATION,
  SOURCE_SESSION,
} from "./support/index.js";
import {
  modelCatalogMiss,
  withModelCompletion,
} from "./support/model-catalog.js";
import { outputExhaustion } from "./support/output-exhaustion.js";
import { authenticationFailure } from "./support/authentication.js";
import {
  CANDIDATE_REVIEW_SCHEMA,
  REVIEW_SCHEMA,
} from "../pipelines/plan-execution/src/schemas.js";
import { reviewRejected } from "../pipelines/plan-execution/test/support/index.js";
import {
  APPLICABILITY_BATCH_SCHEMA,
  REPOSITORY_DISCOVERY_SCHEMA,
} from "../pipelines/plan-execution/src/bootstrap-unit-schemas.js";

test(
  "Git candidate review retains only marked post-turn control refusal evidence",
  {
    skip: process.platform !== "linux",
  },
  async (t) => {
    for (const scenario of [
      "metadata",
      "deferred stop",
      "unclassified",
      "clean",
    ]) {
      await t.test(scenario, async (t) => {
        const fixture = await operatorFixture(t, "plan-execution");
        const projectPath = join(fixture.workspace, "linked");
        const common = join(fixture.projectPath, ".git");
        await executeFile("git", [
          "-C",
          fixture.projectPath,
          "worktree",
          "add",
          "--quiet",
          "--detach",
          projectPath,
        ]);
        const git = (...args) =>
          executeFile("git", ["-C", projectPath, ...args]);
        const index = (
          await git(
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "index",
          )
        ).stdout.trim();
        const gitState = async () => ({
          head: (await git("rev-parse", "HEAD")).stdout,
          refs: (await git("for-each-ref")).stdout,
          index: await readFile(index),
          config: await readFile(join(common, "config")),
        });

        const deferredStop = scenario === "deferred stop";
        const ownerPid = 42424;
        let ownerAlive = true;
        const storeOptions = {
          stateRoot: fixture.stateRoot,
          resolveStopBoundary,
          ...(deferredStop
            ? {
                hostName: "test-host",
                processIdentity: (pid) => ({
                  bootId: SOURCE_SESSION,
                  startTicks: String(pid),
                }),
                processIsAlive: (pid) => pid !== ownerPid || ownerAlive,
              }
            : {}),
        };
        const store = createRunStore({
          ...storeOptions,
          ...(deferredStop ? { processId: ownerPid } : {}),
        });
        const configurationDirectory = join(projectPath, "LOCAL_ARTIFACTS");
        const projectConfigurationPath = join(
          configurationDirectory,
          "agent-runner.json",
        );
        if (deferredStop) {
          await mkdir(configurationDirectory);
          await writeFile(projectConfigurationPath, '{"schemaVersion":1}\n');
        }
        const lost = new RunStoreError("Interrupted before stop settlement.", {
          code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
        });
        const delegate = createExecutionAdapter();
        const stopAtFinalize = new RunnerError(
          "Reached the finalization checkpoint.",
          { code: "ERR_RUN_REVISION_CHANGED" },
        );
        const refusalCode = "ERR_WORKSPACE_SNAPSHOT_RACE";
        const privateDetail = "Synthetic private control refusal";
        const candidate = join(projectPath, "feature.js");
        let reviewed;
        let armed = false;
        let inspecting = false;
        let refused = 0;
        let runId;
        const workspace = createWorkspaceService({
          fileSystem: {
            ...fs,
            async open(path, ...args) {
              const handle = await fs.open(path, ...args);
              if (!inspecting || path !== common) return handle;
              const stat = handle.stat.bind(handle);
              let reads = 0;
              handle.stat = async (options) => {
                const value = await stat(options);
                if (++reads !== 2) return value;
                refused++;
                return Object.assign(value, { mtimeNs: value.mtimeNs + 1n });
              };
              return handle;
            },
          },
        });
        const runner = createRunner({
          adapters: {
            codex: {
              ...delegate,
              async run(request) {
                assert.notEqual(request.access, "local-commit");
                const reply = await delegate.run(request);
                if (request.schema === CANDIDATE_REVIEW_SCHEMA) {
                  reviewed = {
                    git: await gitState(),
                    bytes: await readFile(candidate),
                  };
                  armed = true;
                }
                return reply;
              },
            },
          },
          clarifications: createClarificationService({ interactive: false }),
          loadConfiguration: configurationLoader(),
          runStore: {
            ...store,
            async startAgentTurn(...args) {
              if (args[1].phase === "finalize") throw stopAtFinalize;
              return store.startAgentTurn(...args);
            },
            async finishAgentTurn(...args) {
              const retired = await store.finishAgentTurn(...args);
              if (deferredStop && args[1].phase === "review")
                await store.requestOperatorStop({
                  runId,
                  expectedRevision: retired.revision,
                  idempotencyKey: "stop-after-candidate-review",
                  kind: "pause_requested",
                  timing: "after-current-commit",
                });
              return retired;
            },
            async recordStopActivity(...args) {
              const run = await store.recordStopActivity(...args);
              if (deferredStop && args[1].kind === "reconciling") throw lost;
              return run;
            },
          },
          workspace: {
            ...workspace,
            async inspectControls(request) {
              if (
                !armed ||
                request.workspacePath !== projectPath ||
                request.reacquisition !== undefined ||
                scenario === "clean"
              )
                return workspace.inspectControls(request);
              armed = false;
              if (scenario === "unclassified") {
                refused++;
                throw Object.assign(new Error(privateDetail), {
                  code: refusalCode,
                });
              }
              inspecting = true;
              try {
                return await workspace.inspectControls(request);
              } finally {
                inspecting = false;
              }
            },
          },
        });
        ({
          run: { runId },
        } = await runner.create({
          pipelineId: "plan-execution",
          settingOverrides: { mode: "independent" },
          projectPath,
          ...(deferredStop ? { projectConfigurationPath } : {}),
          taskPath: fixture.taskPath,
        }));
        if (scenario === "clean") {
          await assert.rejects(
            runner.resume({ runId }),
            (cause) => cause === stopAtFinalize,
          );
        } else if (deferredStop) {
          await assert.rejects(
            runner.resume({ runId }),
            (cause) => cause === lost,
          );
          ownerAlive = false;
        } else {
          await assert.rejects(runner.resume({ runId }), { code: refusalCode });
        }

        const coldStore = createRunStore(storeOptions);
        const { run, events } = await coldStore.loadRunHistory(runId);
        assert.deepEqual(await gitState(), reviewed.git);
        assert.deepEqual(await readFile(candidate), reviewed.bytes);
        if (scenario === "clean") {
          assert.equal(refused, 0);
          assert.equal(run.pipelineState.workflowState, "FINALIZE");
          assert.equal(
            run.pipelineState.candidateReviewResult.status,
            "APPROVED",
          );
          return;
        }

        const detail = {
          checkpoint: "review-post-turn",
          guard: "control-directory",
          comparison: "metadata_mismatch",
          scopes: ["external"],
        };
        assert.equal(refused, 1);
        assert.equal(run.pipelineState.workflowState, "FAILED");
        assert.deepEqual(run.pause, {
          reason: "internal_failure",
          code: refusalCode,
          ...(scenario === "unclassified"
            ? {}
            : { reviewControlRefusal: detail }),
        });
        assert.equal(run.activeTurn, null);
        const reviewCompletion = run.observations.attempts.at(-1);
        assert.equal(reviewCompletion.checkpoint, "review:read-only:commit:1");
        assert.equal(reviewCompletion.status, "completed");
        assert.equal(events.at(-2).state.activeTurn, null);
        assert.deepEqual(events.at(-1).state.pause, run.pause);
        for (const { state } of events) {
          for (const field of [
            "candidateReviewResult",
            "candidateReviewedFingerprint",
            "candidateConfirmationFingerprint",
            "reviewResult",
            "pendingCommit",
          ])
            assert.equal(state.pipelineState[field], null, field);
          assert.deepEqual(state.pipelineState.completedCommits, []);
        }

        const gitService = createGitService();
        let reconciledGit = false;
        const cold = runnerFor(
          fixture,
          { codex: { run: assert.fail, probe: assert.fail } },
          {
            runStore: coldStore,
            git: {
              ...gitService,
              async reconcileInterrupted(...args) {
                const reconciled = await gitService.reconcileInterrupted(
                  ...args,
                );
                reconciledGit = true;
                return reconciled;
              },
            },
            trustedValidation: {
              preflight: assert.fail,
              inspectRequirements: assert.fail,
              execute: assert.fail,
            },
          },
        );
        if (deferredStop) {
          const admitted = events[run.stopRequest.acceptedRevision - 1];
          const retired = events[run.stopRequest.checkpoint.revision - 1];
          const failed = events[admitted.revision];
          assert.equal(retired.state.activeTurn, null);
          assert.equal(admitted.activity.kind, "pause-requested");
          assert.equal(failed.state.pipelineState.workflowState, "FAILED");
          assert.deepEqual(failed.state.pause, run.pause);
          assert.equal(run.stopRequest.reconciledRevision, null);
          assert.equal(await coldStore.runLeaseOwnerIsLive(runId), false);
          await writeFile(
            projectConfigurationPath,
            '{"schemaVersion":1,"defaultModel":"changed"}\n',
          );
          const taskFile = join(fixture.taskPath, "task.md");
          const changedTask = "The task changed after the recorded refusal.\n";
          await writeFile(taskFile, changedTask);
          const { run: stopped } = await cold.resume({ runId });
          assert.equal(reconciledGit, true);
          assert.deepEqual(stopped.pause.operatorResume, {
            workflowState: "FAILED",
            activeTurn: null,
            pause: run.pause,
          });
          assert.deepEqual(stopped.stopRequest.settlement, {
            kind: "quiescent",
            commit: null,
          });
          assert.deepEqual(stopped.hashes, run.hashes);
          assert.equal(
            await coldStore.inspectStopRecovery(runId, retired.revision),
            true,
          );
          assert.deepEqual(
            await createRunStore(storeOptions).loadRun(runId),
            stopped,
          );
          const { run: restored } = await cold.resume({ runId });
          assert.deepEqual(restored.pipelineState, run.pipelineState);
          assert.deepEqual(restored.pause, run.pause);
          assert.equal(await readFile(taskFile, "utf8"), changedTask);
          assert.deepEqual(await gitState(), reviewed.git);
          assert.deepEqual(await readFile(candidate), reviewed.bytes);
          return;
        }
        const control = createMcpControlPlane({
          runner: cold,
          runStore: coldStore,
        });
        const status = await control.runStatus({ runId });
        const waited = await control.runWait({
          runId,
          cursor: 0,
          timeoutMs: 0,
        });
        assert.deepEqual(waited.pause, status.pause);
        assert.deepEqual(status.pause.nextActions, []);
        assert.equal(status.pause.code, refusalCode);
        const evidence =
          "Checkpoint review-post-turn. Guard control-directory. Control-directory metadata did not match. Declaration scopes: external.";
        assert.deepEqual(
          status.pause.evidence,
          scenario === "metadata" ? [evidence] : [],
        );
        let output = "";
        assert.equal(
          await main(["status", "--run", runId], {
            runner: cold,
            stdout: {
              write: (value) => {
                output += value;
              },
            },
            stderr: { write: (value) => assert.fail(value) },
          }),
          0,
        );
        assert.ok(output.includes(refusalCode));
        assert.equal(output.includes(evidence), scenario === "metadata");
        for (const value of [common, privateDetail]) {
          assert.ok(!JSON.stringify(run.pause).includes(value));
          assert.ok(!JSON.stringify(status.pause).includes(value));
          assert.ok(!output.includes(value));
        }

        if (scenario === "unclassified") {
          // A completed Reviewer attempt is still in history, but its
          // code-only terminal failure cannot acquire an attribution later.
          const journal = join(
            await coldStore.getRunDirectory(runId),
            "events.jsonl",
          );
          const terminal = events.at(-1);
          const revision = terminal.revision + 1;
          const forged = {
            ...terminal,
            revision,
            state: {
              ...run,
              revision,
              pause: { ...run.pause, reviewControlRefusal: detail },
            },
          };
          await fs.appendFile(journal, JSON.stringify(forged) + "\n");
          await assert.rejects(
            createRunStore({ stateRoot: fixture.stateRoot }).loadRun(runId),
            (cause) =>
              cause.code === "ERR_INVALID_EVENT_LOG" &&
              /Reviewer control refusal lacks its retired candidate turn/u.test(
                cause.cause?.message,
              ),
          );
        }
      });
    }
  },
);

test("a stop immediately before certification follows its admitted timing", async (t) => {
  for (const timing of ["immediate", "after-current-commit"]) {
    await t.test(timing, async (t) => {
      const fixture = await operatorFixture(t, "plan-execution");
      const store = createRunStore({
        stateRoot: fixture.stateRoot,
        resolveStopBoundary,
      });
      const delegate = createExecutionAdapter();
      let runId;
      const runner = runnerFor(
        fixture,
        {
          codex: {
            ...delegate,
            async run(request) {
              assert.notEqual(request.access, "local-commit");
              const reply = await delegate.run(request);
              if (request.schema !== REVIEW_SCHEMA) return reply;
              const { pipelineState } = await store.loadRun(runId);
              const [check] = pipelineState.requiredChecks;
              return {
                ...reply,
                structured: {
                  ...reviewRejected("R1"),
                  inventoryChangeRequest: [
                    {
                      findingId: "R1",
                      checkId: check.id,
                      command: check.command,
                      disposition: "REMOVE",
                    },
                  ],
                },
              };
            },
          },
        },
        {
          runStore: {
            ...store,
            async recordInventoryChangeCertificate(...args) {
              const current = await store.loadRun(runId);
              assert.ok(current.observations.attempts.at(-1).responseBinding);
              await store.requestOperatorStop({
                runId,
                expectedRevision: current.revision,
                idempotencyKey: "stop-before-certification",
                kind: "pause_requested",
                timing,
              });
              return store.recordInventoryChangeCertificate(...args);
            },
          },
        },
      );
      ({
        run: { runId },
      } = await runner.create({
        pipelineId: "plan-execution",
        projectPath: fixture.projectPath,
        taskPath: fixture.taskPath,
      }));
      const { run } = await runner.resume({ runId });
      assert.equal(run.pause.reason, "operator_paused");
      assert.equal(run.stopRequest.effectiveTiming, timing);
      assert.equal(run.pipelineState.completedCommits.length, 0);
      const history = await store.loadRunHistory(runId);
      const certified = history.events.find(
        ({ state }) => state.pipelineState.inventoryChangeCertificate !== null,
      );
      if (timing === "immediate") {
        assert.equal(certified, undefined);
        assert.equal(run.pause.operatorResume.pause, null);
      } else {
        assert.ok(certified.revision > run.stopRequest.acceptedRevision);
        assert.equal(
          run.pause.operatorResume.pause.reason,
          "inventory_change_requested",
        );
      }
    });
  }
});

async function interruptGitConfirmation(
  t,
  { stopDuringCompletion, ...options } = {},
) {
  const fixture = await operatorFixture(t, "plan-execution");
  const store = createRunStore({
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
    ...options,
  });
  let runId;
  const delegate = createExecutionAdapter();
  const adapter = {
    ...delegate,
    async run(request) {
      assert.notEqual(request.access, "local-commit");
      const reply = await delegate.run(request);
      if (request.schema !== REVIEW_SCHEMA) return reply;
      const { pipelineState } = await store.loadRun(runId);
      const [check] = pipelineState.requiredChecks;
      return {
        ...reply,
        structured: {
          ...reviewRejected("R1"),
          inventoryChangeRequest: [
            {
              findingId: "R1",
              checkId: check.id,
              command: check.command,
              disposition: "REMOVE",
            },
          ],
        },
      };
    },
  };
  const runner = runnerFor(
    fixture,
    { codex: adapter },
    {
      runStore: {
        ...store,
        async createRun(input) {
          runId = input.runId;
          return store.createRun(input);
        },
        async recordObservationBatch(...args) {
          if (args[3]?.responseBinding === undefined)
            return store.recordObservationBatch(...args);
          if (stopDuringCompletion) {
            const current = await store.loadRun(runId);
            await store.requestOperatorStop({
              runId,
              expectedRevision: current.revision,
              idempotencyKey: "stop-during-bound-completion",
              kind: "pause_requested",
              timing: "after-current-commit",
            });
          }
          throw new Error("Bound completion publication is unavailable.");
        },
      },
    },
  );
  await assert.rejects(
    runner.run({
      pipelineId: "plan-execution",
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
    }),
    { code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED" },
  );
  const pending = await store.loadRun(runId);
  assert.deepEqual(pending.activeTurn, { role: "reviewer", phase: "confirm" });
  assert.equal(pending.pipelineState.inventoryChangeCertificate, null);
  assert.equal(pending.observations.attempts.at(-1).status, "active");
  return { fixture, pending, runner, store, runId, adapter };
}

test("foreground execution preserves a pending stop when Reviewer completion proof is unavailable", async (t) => {
  const { pending, runner, runId } = await interruptGitConfirmation(t, {
    stopDuringCompletion: true,
  });
  assert.equal(pending.stopRequest.reconciledRevision, null);
  const { run } = await runner.resume({ runId });
  assert.equal(run.pause.reason, "operator_paused");
  assert.deepEqual(run.stopRequest.settlement, {
    kind: "quiescent",
    commit: null,
  });
});

test("cold Git confirmation certifies only the reconstructed Reviewer's reply", async (t) => {
  const { fixture, pending, runId, adapter } =
    await interruptGitConfirmation(t);
  const coldStore = createRunStore({ stateRoot: fixture.stateRoot });
  const cold = runnerFor(fixture, { codex: adapter }, { runStore: coldStore });
  const { run } = await cold.resume({ runId });
  assert.equal(run.pause.reason, "inventory_change_requested");
  assert.deepEqual(run.pipelineState.completedCommits, []);
  const { events } = await createRunStore({
    stateRoot: fixture.stateRoot,
  }).loadRunHistory(runId);
  const certification = events.find(
    ({ state }) => state.pipelineState.inventoryChangeCertificate !== null,
  );
  const certificate =
    certification.state.pipelineState.inventoryChangeCertificate;
  const start = events[certificate.turnStartRevision - 1];
  assert.ok(start.revision > pending.revision);
  assert.equal(start.activity.kind, "turn-started");
  assert.deepEqual(
    events[start.revision - 2].state.activeTurn,
    pending.activeTurn,
  );
  const { worktreeFingerprint } = pending.pipelineState.repositoryBaseline;
  assert.match(worktreeFingerprint, /^[a-f0-9]{64}$/u);
  assert.equal(
    start.state.pipelineState.repositoryBaseline.worktreeFingerprint,
    worktreeFingerprint,
  );
  assert.equal(
    certification.state.observations.attempts.at(-1).responseBinding.attemptId,
    certificate.attemptId,
  );

  const predecessor = await publishExecution52Fixture(coldStore, runId);
  const reader = createRunStore({ stateRoot: fixture.stateRoot });
  assert.deepEqual(await reader.loadRun(runId), predecessor);
  const paused = runnerFor(fixture, {}, { runStore: reader });
  await paused.status(runId);
  await assert.rejects(paused.resume({ runId }), {
    code: "ERR_INAPPLICABLE_RESUME_ACTION",
  });
  assert.deepEqual(await reader.loadRun(runId), predecessor);

  const activity = {
    actor: "runner",
    phase: "runtime",
    kind: "migrated",
    message: "Migrated the fixture checkpoint.",
  };
  const lease = await reader.acquireRunLease(runId);
  try {
    await assert.rejects(
      reader.migrateRun(
        lease,
        {
          pipelineStateVersion: 53,
          pipelineState: { ...predecessor.pipelineState, reviewerStep: null },
        },
        { activity },
      ),
      /migration changed the checkpoint/u,
    );
  } finally {
    await lease.release();
  }
  assert.deepEqual(await reader.loadRun(runId), predecessor);

  await paused.requestOperatorStop({
    runId,
    expectedRevision: predecessor.revision,
    idempotencyKey: "pause-predecessor-inventory-change",
    kind: "pause_requested",
  });
  const stopping = await reader.loadRun(runId);
  const { run: wrapped } = await paused.resume({ runId });
  assert.deepEqual(wrapped.pause.operatorResume.pause, predecessor.pause);
  const { run: reloaded, events: migratedHistory } = await createRunStore({
    stateRoot: fixture.stateRoot,
  }).loadRunHistory(runId);
  assert.deepEqual(reloaded, wrapped);
  const migration = migratedHistory.find(
    ({ activity }) => activity?.kind === "migrated",
  );
  assert.deepEqual(migration.state, {
    ...stopping,
    pipelineStateVersion: 53,
    runtimeCompatibility: { runnerVersion: 6, runStateVersion: 35 },
    revision: migration.revision,
    updatedAt: migration.state.updatedAt,
  });
});

test("a migrated state-51 terminal Reviewer catalog retry captures its worktree identity and certifies", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const store = createRunStore({
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
  });
  const delegate = createExecutionAdapter();
  let runId;
  let confirmations = 0;
  const adapter = {
    ...delegate,
    async run(request) {
      assert.notEqual(request.access, "local-commit");
      if (request.schema === REVIEW_SCHEMA && ++confirmations === 1)
        throw modelCatalogMiss(request);
      const reply = withModelCompletion(await delegate.run(request), request);
      if (request.schema !== REVIEW_SCHEMA) return reply;
      const { pipelineState } = await store.loadRun(runId);
      const [check] = pipelineState.requiredChecks;
      return {
        ...reply,
        structured: {
          ...reviewRejected("R1"),
          inventoryChangeRequest: [
            {
              findingId: "R1",
              checkId: check.id,
              command: check.command,
              disposition: "REMOVE",
            },
          ],
        },
      };
    },
  };
  const runner = runnerFor(fixture, { codex: adapter }, { runStore: store });
  ({
    run: { runId },
  } = await runner.create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    roleOverrides: {
      worker: { model: "worker-model" },
      reviewer: { model: "reviewer-model" },
    },
  }));
  const { run: paused } = await runner.resume({ runId });
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pause.checkpoint, "confirm:read-only:commit:1");

  // Publish the pause as a state-51 writer did: no certificate field and no
  // captured worktree identity.
  const directory = await store.getRunDirectory(runId);
  const { events } = structuredClone(await store.loadRunHistory(runId));
  for (const { state } of events) {
    state.pipelineStateVersion = 51;
    state.runtimeCompatibility = { ...state.runtimeCompatibility };
    state.runtimeCompatibility.runnerVersion = 3;
    delete state.pipelineState.inventoryChangeCertificate;
    if (state.pipelineState.repositoryBaseline != null)
      delete state.pipelineState.repositoryBaseline.worktreeFingerprint;
  }
  await writeFile(
    join(directory, "events.jsonl"),
    events.map((event) => JSON.stringify(event)).join("\n") + "\n",
  );
  await writeFile(
    join(directory, "state.json"),
    JSON.stringify(events.at(-1).state) + "\n",
  );
  const legacy = await createRunStore({
    stateRoot: fixture.stateRoot,
  }).loadRun(runId);
  assert.equal(legacy.pipelineStateVersion, 51);
  assert.equal(
    legacy.pipelineState.repositoryBaseline.worktreeFingerprint,
    undefined,
  );

  const coldStore = createRunStore({
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
  });
  const cold = runnerFor(fixture, { codex: adapter }, { runStore: coldStore });
  const { run } = await cold.resume({ runId });
  assert.equal(run.pipelineStateVersion, 53);
  assert.equal(run.pause.reason, "inventory_change_requested");
  assert.equal(run.pipelineState.inventoryChangeCertificate, null);
  assert.deepEqual(run.pipelineState.completedCommits, []);
  assert.equal(confirmations, 2);
  const history = await coldStore.loadRunHistory(runId);
  const certification = history.events.find(
    ({ state }) => state.pipelineState.inventoryChangeCertificate != null,
  );
  const certificate =
    certification.state.pipelineState.inventoryChangeCertificate;
  assert.equal(certificate.checkpoint, "confirm:read-only:commit:1");
  const start = history.events[certificate.turnStartRevision - 1];
  assert.equal(start.activity.kind, "turn-started");
  assert.match(
    start.state.pipelineState.repositoryBaseline.worktreeFingerprint,
    /^[a-f0-9]{64}$/u,
  );
  assert.deepEqual(
    {
      ...start.state.pipelineState.repositoryBaseline,
      worktreeFingerprint: undefined,
    },
    {
      ...legacy.pipelineState.repositoryBaseline,
      worktreeFingerprint: undefined,
    },
  );
  // The reservation admits only the first identity capture, never a
  // replacement of a recorded one.
  const { matchesCatalogReservation } = getPipeline("plan-execution");
  const reserved = history.events[start.revision - 2].state;
  const binding = reserved.modelCatalogResume;
  assert.equal(binding.checkpoint, certificate.checkpoint);
  assert.equal(matchesCatalogReservation(reserved, start.state, binding), true);
  const recorded = structuredClone(reserved);
  recorded.pipelineState.repositoryBaseline.worktreeFingerprint =
    start.state.pipelineState.repositoryBaseline.worktreeFingerprint;
  const replaced = structuredClone(start.state);
  replaced.pipelineState.repositoryBaseline.worktreeFingerprint = "b".repeat(
    64,
  );
  assert.equal(matchesCatalogReservation(recorded, replaced, binding), false);
});

test("same-key MCP recovery settles an uncertified deferred stop after owner loss", async (t) => {
  const childPid = 42424;
  const hostName = "test-host";
  let childAlive = true;
  const processIdentity = (pid) => ({
    bootId: "11111111-1111-4111-8111-111111111111",
    startTicks: String(pid),
  });
  const ownerOptions = {
    hostName,
    processIdentity,
    processIsAlive: (pid) => pid !== childPid || childAlive,
  };
  const { fixture, pending, store, runId, adapter } =
    await interruptGitConfirmation(t, ownerOptions);
  await store.requestOperatorStop({
    runId,
    expectedRevision: pending.revision,
    idempotencyKey: "deferred-stop-before-certification",
    kind: "pause_requested",
    timing: "after-current-commit",
  });
  const stopping = await store.loadRun(runId);
  const options = {
    ...ownerOptions,
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
  };
  const childStore = createRunStore({ ...options, processId: childPid });
  const coldStore = createRunStore(options);
  const adapters = { codex: { ...adapter, run: assert.fail } };
  const failure = new RunStoreError(
    "Interrupted after recording reconciliation.",
    { code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED" },
  );
  const child = runnerFor(fixture, adapters, {
    runStore: {
      ...childStore,
      async recordStopActivity(lease, activity) {
        const run = await childStore.recordStopActivity(lease, activity);
        if (activity.kind === "reconciling") throw failure;
        return run;
      },
    },
  });
  const cold = runnerFor(fixture, adapters, { runStore: coldStore });
  const dispatches = [];
  const control = createMcpControlPlane({
    runner: cold,
    runStore: coldStore,
    async launchRun(id, action, options) {
      assert.equal(options.stopCheckpointRevision, pending.revision);
      dispatches.push(options.dispatch);
      const input = {
        runId: id,
        action,
        dispatch: options.dispatch,
        expectedRuntimeCompatibility: options.expectedRuntimeCompatibility,
        stopCheckpointRevision: options.stopCheckpointRevision,
      };
      if (dispatches.length === 1) {
        await options.onSpawn({
          pid: childPid,
          hostname: hostName,
          processIdentity: processIdentity(childPid),
        });
        await assert.rejects(child.resume(input), (error) => error === failure);
        childAlive = false;
        options.onExit(1, null);
      } else {
        await cold.resume(input);
        options.onExit(0, null);
      }
    },
  });
  const resume = {
    runId,
    expectedRevision: stopping.revision,
    idempotencyKey: "recover-deferred-stop-before-certification",
    action: null,
  };
  await assert.rejects(control.runResume(resume), {
    code: "ERR_DETACHED_START_FAILED",
  });
  const interrupted = await coldStore.loadRunHistory(runId);
  assert.equal(interrupted.events.at(-1).activity.kind, "reconciling");
  assert.deepEqual(interrupted.run.stopRequest, stopping.stopRequest);
  assert.equal(await coldStore.runLeaseOwnerIsLive(runId), false);
  for (const [checkpoint, retryable] of [
    [pending.revision, true],
    [stopping.revision, false],
    [null, false],
  ]) {
    const proof = await coldStore.inspectRecoveryDispatch(
      runId,
      dispatches[0],
      {
        stopCheckpointRevision: checkpoint,
      },
    );
    assert.equal(proof.retryable, retryable);
  }
  assert.deepEqual(await control.runResume(resume), { runId });
  assert.deepEqual(await control.runResume(resume), { runId });
  assert.equal(dispatches.length, 2);
  const settled = await coldStore.loadRun(runId);
  assert.equal(settled.pause.reason, "operator_paused");
  assert.deepEqual(settled.stopRequest.settlement, {
    kind: "quiescent",
    commit: null,
  });
  assert.equal(settled.pipelineState.inventoryChangeCertificate, null);
  assert.deepEqual(settled.pipelineState.completedCommits, []);
});

test("cold Git stop retains a certified Reviewer response through inactivity recovery and drift", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const delegate = createExecutionAdapter();
  const lost = new Error("Owner stopped after certification.");
  let loseWriteAcknowledgement = false;
  let boundAcknowledgementLost = false;
  let completionActivityLost = false;
  const storeOptions = {
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
    onTransitionBoundary(boundary) {
      if (loseWriteAcknowledgement && boundary === "event-appended") {
        loseWriteAcknowledgement = false;
        throw lost;
      }
    },
  };
  const store = createRunStore(storeOptions);
  let runId;
  let confirmationTurns = 0;
  let correctCandidateReview = true;
  const child = "04efffb0-abd0-41ec-862b-029ba6d0f568";
  const adapter = {
    ...delegate,
    async run(request) {
      assert.notEqual(request.access, "local-commit");
      if (request.schema !== REVIEW_SCHEMA) {
        const reply = await delegate.run(request);
        if (
          request.schema === CANDIDATE_REVIEW_SCHEMA &&
          correctCandidateReview
        ) {
          correctCandidateReview = false;
          // A separate correction context leaves terminal confirmation with
          // its own source fork.
          return {
            ...reply,
            structured: { ...reply.structured, status: "FINDINGS" },
          };
        }
        return reply.sessionId === SOURCE_SESSION
          ? { ...reply, sessionId: randomUUID() }
          : reply;
      }
      if (++confirmationTurns === 1) {
        assert.equal(request.session?.mode, "fork");
        throw authenticationFailure({ effect: "possible" });
      }
      assert.equal(request.access, "read-only");
      assert.notEqual(request.session?.mode, "fork");
      assert.equal(await request.onFreshSession(), true);
      await request.onSessionCreated(child);
      const { pipelineState } = await store.loadRun(runId);
      const [check] = pipelineState.requiredChecks;
      return {
        sessionId: child,
        structured: {
          ...reviewRejected("R1"),
          inventoryChangeRequest: [
            {
              findingId: "R1",
              checkId: check.id,
              command: check.command,
              disposition: "REPLACE",
            },
          ],
        },
      };
    },
  };
  const runner = runnerFor(
    fixture,
    { codex: adapter },
    {
      activities: {
        push({ actor, phase, kind, message }) {
          if (
            actor === "reviewer" &&
            phase === "observations" &&
            kind === "completed" &&
            message.includes("confirm:read-only")
          ) {
            completionActivityLost = true;
            throw lost;
          }
        },
      },
      runStore: {
        ...store,
        async recordObservationBatch(...args) {
          if (args[3]?.responseBinding === undefined)
            return store.recordObservationBatch(...args);
          loseWriteAcknowledgement = true;
          await store.recordObservationBatch(...args);
          assert.equal(loseWriteAcknowledgement, false);
          boundAcknowledgementLost = true;
          throw lost;
        },
        async recordInventoryChangeCertificate(...args) {
          loseWriteAcknowledgement = true;
          const certified = await store.recordInventoryChangeCertificate(
            ...args,
          );
          assert.equal(loseWriteAcknowledgement, false);
          assert.notEqual(
            certified.pipelineState.inventoryChangeCertificate,
            null,
          );
          throw lost;
        },
      },
    },
  );
  ({
    run: { runId },
  } = await runner.create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    sourceSession: { backend: "codex", id: SOURCE_SESSION },
  }));
  const { run: authentication } = await runner.resume({ runId });
  assert.equal(authentication.pause.reason, "authentication_required");
  const marker = authentication.pipelineState.authenticationSourceForkRecovery;
  assert.equal(marker.role, "reviewer");
  await assert.rejects(runner.resume({ runId }), (error) => error === lost);
  assert.equal(boundAcknowledgementLost, true);
  assert.equal(completionActivityLost, true);

  const coldStore = createRunStore(storeOptions);
  const pending = await coldStore.loadRun(runId);
  const certificate = pending.pipelineState.inventoryChangeCertificate;
  assert.equal(certificate.sourceForkContextKey, marker.contextKey);
  assert.equal(pending.inactivityRecovery.role, "reviewer");
  assert.deepEqual(pending.sessionLineage.children.at(-1), {
    role: "reviewer",
    contextKey: marker.contextKey,
    sessionId: child,
  });

  let loseSettlementAcknowledgement = true;
  const substitutedReceipt = { kind: "commit", commit: "a".repeat(40) };
  const cold = runnerFor(
    fixture,
    { codex: adapter },
    {
      runStore: {
        ...coldStore,
        async completeCertifiedInventoryChangeRecovery(...args) {
          loseWriteAcknowledgement = true;
          const reset =
            await coldStore.completeCertifiedInventoryChangeRecovery(...args);
          assert.equal(loseWriteAcknowledgement, false);
          return reset;
        },
        async settleCheckpoint(...args) {
          if (loseSettlementAcknowledgement) {
            loseSettlementAcknowledgement = false;
            const [lease, resolve, options] = args;
            await assert.rejects(
              coldStore.settleCheckpoint(
                lease,
                (current) => ({
                  ...resolve(current),
                  settlement: substitutedReceipt,
                }),
                options,
              ),
              /Certified inventory change settlement is inconsistent/u,
            );
            loseWriteAcknowledgement = true;
          }
          const settled = await coldStore.settleCheckpoint(...args);
          assert.equal(loseWriteAcknowledgement, false);
          return settled;
        },
      },
    },
  );
  const movedTask = join(fixture.workspace, "task-moved");
  await rename(fixture.taskPath, movedTask);
  try {
    await assert.rejects(cold.resume({ runId }));
    assert.deepEqual(await coldStore.loadRun(runId), pending);
  } finally {
    await rename(movedTask, fixture.taskPath);
  }
  const movedProject = join(fixture.workspace, "project-moved");
  await rename(fixture.projectPath, movedProject);
  try {
    await executeFile("git", ["init", "-q", fixture.projectPath]);
    await assert.rejects(cold.resume({ runId }), {
      code: "ERR_RUN_PATH_CHANGED",
    });
    assert.deepEqual(await coldStore.loadRun(runId), pending);
  } finally {
    await rm(fixture.projectPath, { recursive: true, force: true });
    await rename(movedProject, fixture.projectPath);
  }
  await writeFile(
    join(fixture.projectPath, "source.js"),
    "export const value = 2;\n",
  );
  await cold.requestOperatorStop({
    runId,
    expectedRevision: pending.revision,
    idempotencyKey: "pause-certified-git",
    kind: "pause_requested",
    timing: "after-current-commit",
  });
  const stopping = await coldStore.loadRun(runId);
  let launches = 0;
  let loseActionReceipt = true;
  const mcp = createMcpControlPlane({
    runner: cold,
    runStore: {
      ...coldStore,
      async beginAction(input) {
        const action = await coldStore.beginAction(input);
        return {
          ...action,
          get record() {
            return action.record;
          },
          complete(result) {
            if (loseActionReceipt) {
              loseActionReceipt = false;
              throw lost;
            }
            return action.complete(result);
          },
        };
      },
    },
    async launchRun(id, action, options) {
      launches += 1;
      assert.equal(options.stopCheckpointRevision, pending.revision);
      await cold.resume({
        runId: id,
        action,
        dispatch: options.dispatch,
        expectedRuntimeCompatibility: options.expectedRuntimeCompatibility,
        stopCheckpointRevision: options.stopCheckpointRevision,
      });
      options.onExit(1, null);
    },
  });
  const resume = {
    runId,
    expectedRevision: stopping.revision,
    idempotencyKey: "resume-certified-git-stop",
    action: null,
  };
  await assert.rejects(mcp.runResume(resume), (error) => error === lost);
  assert.deepEqual(await mcp.runResume(resume), { runId });
  assert.equal(launches, 1);
  const wrapped = await coldStore.loadRun(runId);
  assert.equal(wrapped.pause.reason, "operator_paused");
  assert.equal(
    wrapped.pause.operatorResume.pause.reason,
    "inventory_change_requested",
  );
  assert.equal(wrapped.inactivityRecovery, null);
  assert.equal(wrapped.pipelineState.authenticationSourceForkRecovery, null);
  assert.deepEqual(wrapped.stopRequest.settlement, {
    kind: "quiescent",
    commit: null,
  });
  const eventsPath = join(
    await coldStore.getRunDirectory(runId),
    "events.jsonl",
  );
  const journal = await readFile(eventsPath, "utf8");
  const lines = journal.trimEnd().split("\n");
  const settlement = JSON.parse(lines[wrapped.revision - 1]);
  settlement.state.stopRequest.settlement = substitutedReceipt;
  lines[wrapped.revision - 1] = JSON.stringify(settlement);
  try {
    await writeFile(eventsPath, lines.join("\n") + "\n");
    const reader = createRunStore(storeOptions);
    await assert.rejects(reader.loadRun(runId), {
      code: "ERR_INVALID_EVENT_LOG",
    });
  } finally {
    await writeFile(eventsPath, journal);
  }
  const { run: restored } = await cold.resume({ runId });
  assert.deepEqual(restored, {
    ...pending,
    activeTurn: null,
    inactivityRecovery: null,
    pause: wrapped.pause.operatorResume.pause,
    pipelineState: {
      ...pending.pipelineState,
      authenticationSourceForkRecovery: null,
      inventoryChangeCertificate: null,
      pendingConfirmationCorrection: null,
      workflowState: "WAITING_FOR_USER",
    },
    revision: restored.revision,
    stopRequest: wrapped.stopRequest,
    updatedAt: restored.updatedAt,
  });
  assert.equal(confirmationTurns, 2);
  const history = await coldStore.loadRunHistory(runId);
  const reset = history.events.find(
    ({ activity }) =>
      activity?.phase === "inactivity" && activity.kind === "recovered",
  );
  assert.ok(
    reset.revision > pending.revision && reset.revision < wrapped.revision,
  );
});

test("terminal commit preparation retains only validated ownership evidence", async (t) => {
  const diagnostic = createOwnershipDiagnostic("trusted-resource-custody");
  const code = "ERR_TRUSTED_VALIDATION_RESOURCE_UNVERIFIABLE";
  const activity = {
    actor: "runner",
    phase: "plan-execution",
    kind: "failed",
    message: "Recorded terminal failure.",
  };
  for (const [label, supplied] of [
    ["valid", diagnostic],
    ["deferred stop", diagnostic],
    [
      "non-enumerable required field",
      Object.defineProperty({ ...diagnostic }, "site", { enumerable: false }),
    ],
  ]) {
    await t.test(label, async (t) => {
      const deferredStop = label === "deferred stop";
      const fixture = await operatorFixture(t, "plan-execution");
      const configurationDirectory = join(
        fixture.projectPath,
        "LOCAL_ARTIFACTS",
      );
      const projectConfigurationPath = join(
        configurationDirectory,
        "agent-runner.json",
      );
      await mkdir(configurationDirectory, { recursive: true });
      await writeFile(projectConfigurationPath, '{"schemaVersion":1}\n');
      const storeOptions = {
        stateRoot: fixture.stateRoot,
        resolveStopBoundary,
      };
      const store = createRunStore(storeOptions);
      const adapter = createExecutionAdapter();
      const delegate = adapter.run;
      adapter.run = (request) => {
        assert.notEqual(request.access, "local-commit");
        return delegate(request);
      };
      const git = createGitService();
      const error = Object.assign(new Error("PRIVATE_PREPARATION_DETAIL"), {
        code,
        ownershipDiagnostic: supplied,
      });
      let predecessor;
      let runId;
      const runner = runnerFor(
        fixture,
        { codex: adapter },
        {
          runStore: store,
          git: { ...git, prepareCommit: assert.fail },
          trustedValidation: {
            async preflight() {},
            async inspectRequirements() {
              const current = await store.loadRun(runId);
              if (current.pipelineState.workflowState === "COMMIT") {
                predecessor = current;
                if (deferredStop) {
                  await store.requestOperatorStop({
                    runId,
                    kind: "pause_requested",
                    expectedRevision: current.revision,
                    idempotencyKey: "precommit-requirements-stop",
                    timing: "after-current-commit",
                  });
                }
                throw error;
              }
              return { status: "READY", blockers: [] };
            },
            execute: assert.fail,
          },
        },
      );
      const { run: initial } = await runner.create({
        pipelineId: "plan-execution",
        projectPath: fixture.projectPath,
        projectConfigurationPath,
        taskPath: fixture.taskPath,
      });
      runId = initial.runId;
      const externalPause = {
        reason: "internal_failure",
        code,
        ownershipDiagnostic: diagnostic,
      };
      if (deferredStop) {
        const { run: stopped } = await runner.resume({ runId });
        assert.deepEqual(stopped.stopRequest.settlement, {
          kind: "quiescent",
          commit: null,
        });
        assert.equal(stopped.pipelineState.workflowState, "WAITING_FOR_USER");
        assert.equal(stopped.pause.reason, "operator_paused");
        assert.deepEqual(stopped.pause.operatorResume, {
          workflowState: "FAILED",
          pause: externalPause,
          activeTurn: null,
        });
        const cold = createRunStore(storeOptions);
        const history = await cold.loadRunHistory(runId);
        assert.deepEqual(history.run, stopped);
        const failed = history.events.find(
          ({ state }) => state.pipelineState.workflowState === "FAILED",
        );
        assert.deepEqual(failed.state.pause, externalPause);
        assert.equal(failed.state.stopRequest.reconciledRevision, null);
        const lease = await cold.acquireRunLease(runId);
        await lease.release();
        const worktree = await cold.acquireWorktreeLease(
          fixture.projectPath,
          runId,
        );
        await worktree.release();

        const restarted = runnerFor(
          fixture,
          { codex: { run: assert.fail, probe: assert.fail } },
          {
            runStore: cold,
            git: { ...git, prepareCommit: assert.fail },
            trustedValidation: {
              preflight: assert.fail,
              inspectRequirements: assert.fail,
              execute: assert.fail,
            },
          },
        );
        const control = createMcpControlPlane({
          runner: restarted,
          runStore: cold,
        });
        const { pause: publicPause } = await control.runStatus({ runId });
        assert.equal(publicPause.code, code);
        assert.deepEqual(publicPause.evidence, [
          "Retained blocker: Plan execution failed.",
          `Ownership diagnostic: ${JSON.stringify(diagnostic)}`,
        ]);
        await writeFile(
          projectConfigurationPath,
          '{"schemaVersion":1,"defaultModel":"changed"}\n',
        );
        const { run: restored } = await restarted.resume({ runId });
        assert.deepEqual(
          await createRunStore(storeOptions).loadRun(runId),
          restored,
        );
        assert.equal(restored.pipelineState.workflowState, "FAILED");
        assert.deepEqual(restored.pause, externalPause);
        assert.equal(restored.pipelineState.pendingCommit, null);
        assert.deepEqual(restored.pipelineState.completedCommits, []);
        await git.assertUnchanged(predecessor.pipelineState.repositoryBaseline);
        return;
      }
      if (label === "valid") {
        const lease = await store.acquireRunLease(runId);
        try {
          await assert.rejects(
            store.transitionRun(
              lease,
              {
                pipelineState: {
                  ...initial.pipelineState,
                  workflowState: "FAILED",
                },
                pause: externalPause,
              },
              { activity },
            ),
            {
              code: "ERR_INVALID_RUN_STATE",
              message: "Terminal ownership history is inconsistent.",
            },
          );
        } finally {
          await lease.release();
        }
      }

      await assert.rejects(
        runner.resume({ runId }),
        (cause) => cause === error,
      );
      assert.equal(predecessor.pipelineState.finalizationResult.status, "PASS");
      assert.equal(predecessor.pipelineState.reviewResult.status, "APPROVED");
      assert.equal(predecessor.pipelineState.pendingCommit, null);
      const cold = createRunStore({ stateRoot: fixture.stateRoot });
      const { run: failed, events } = await cold.loadRunHistory(runId);
      const pause =
        label === "valid"
          ? externalPause
          : { reason: "internal_failure", code };
      assert.deepEqual(failed, {
        ...predecessor,
        revision: failed.revision,
        updatedAt: failed.updatedAt,
        pipelineState: {
          ...predecessor.pipelineState,
          workflowState: "FAILED",
        },
        pause,
      });
      const { repositoryBaseline } = predecessor.pipelineState;
      await git.assertUnchanged(repositoryBaseline);
      assert.equal(failed.activeTurn, null);
      assert.deepEqual(failed.pipelineState.completedCommits, []);
      assert.ok(
        events.every(({ state }) => state.pipelineState.pendingCommit === null),
      );

      const passive = createRunner({
        adapters: { codex: { run: assert.fail, probe: assert.fail } },
        runStore: cold,
        loadConfiguration: assert.fail,
      });
      const control = createMcpControlPlane({
        runner: passive,
        runStore: cold,
      });
      const status = await control.runStatus({ runId });
      const waited = await control.runWait({
        runId,
        cursor: failed.revision,
        timeoutMs: 0,
      });
      const evidence =
        label === "valid"
          ? [`Ownership diagnostic: ${JSON.stringify(diagnostic)}`]
          : [];
      assert.deepEqual(status.pause.evidence, evidence);
      assert.deepEqual(status.pause.nextActions, []);
      assert.equal(status.pause.resumeState, null);
      assert.deepEqual(waited.pause, status.pause);
      assert.equal(waited.timedOut, false);
      let output = "";
      assert.equal(
        await main(["status", "--run", runId], {
          runner: passive,
          stdout: {
            write: (chunk) => {
              output += chunk;
            },
          },
          stderr: { write: assert.fail },
        }),
        0,
      );
      if (evidence.length === 0)
        assert.doesNotMatch(output, /Ownership diagnostic/u);
      else assert.ok(output.includes(evidence[0]));
      assert.doesNotMatch(
        output + JSON.stringify({ status, waited, events }),
        /PRIVATE_PREPARATION_DETAIL/u,
      );
      if (label === "valid") {
        assert.equal(
          failed.projectConfigurationProtection.path,
          projectConfigurationPath,
        );
        await writeFile(
          projectConfigurationPath,
          '{"schemaVersion":1,"defaultModel":"changed"}\n',
        );
      }
      const resumed = await runnerFor(
        fixture,
        { codex: { ...adapter, run: assert.fail } },
        {
          runStore: createRunStore({ stateRoot: fixture.stateRoot }),
          git: { ...git, prepareCommit: assert.fail },
        },
      ).resume({ runId });
      assert.deepEqual(resumed.run, failed);

      if (label !== "valid") return;
      const lease = await cold.acquireRunLease(runId);
      const substituted = {
        ...pause,
        ownershipDiagnostic: createOwnershipDiagnostic("state-custody"),
      };
      const changedCode = { ...pause, code: "ERR_TRUSTED_VALIDATION" };
      const removed = { reason: pause.reason, code: pause.code };
      try {
        const hiddenExtra = Object.defineProperty({ ...diagnostic }, "extra", {
          value: "PRIVATE_PREPARATION_DETAIL",
        });
        await assert.rejects(
          cold.transitionRun(
            lease,
            { pause: { ...pause, ownershipDiagnostic: hiddenExtra } },
            { activity },
          ),
          {
            code: "ERR_INVALID_RUN_STATE",
            message: "Terminal ownership diagnostic is invalid.",
          },
        );
        assert.deepEqual(await cold.loadRun(runId), failed);
        for (const forgedPause of [
          substituted,
          changedCode,
          removed,
          { ...pause, resumeState: "COMMIT" },
        ]) {
          await assert.rejects(
            cold.transitionRun(lease, { pause: forgedPause }, { activity }),
            {
              code: "ERR_INVALID_RUN_STATE",
            },
          );
        }
        await cold.transitionRun(lease, {}, { activity });
      } finally {
        await lease.release();
      }
      const directory = await cold.getRunDirectory(runId);
      const path = join(directory, "events.jsonl");
      const history = (await readFile(path, "utf8"))
        .trimEnd()
        .split("\n")
        .map(JSON.parse);
      const lagging = join(directory, "state.json");
      await writeFile(lagging, JSON.stringify(predecessor));
      const latest = await createRunStore({
        stateRoot: fixture.stateRoot,
      }).loadRun(runId);
      assert.deepEqual(latest.pause, pause);
      for (const [offset, patch] of [
        [
          -3,
          {
            pipelineState: {
              ...predecessor.pipelineState,
              workflowState: "CONFIRM",
            },
          },
        ],
        [-1, { pause: substituted }],
        [-1, { pause: changedCode }],
        [-1, { pause: removed }],
        [
          -2,
          {
            pause: {
              ...pause,
              ownershipDiagnostic: { ...diagnostic, raw: "invalid" },
            },
          },
        ],
      ]) {
        const forged = structuredClone(history);
        Object.assign(forged.at(offset).state, patch);
        await writeFile(path, forged.map(JSON.stringify).join("\n") + "\n");
        await assert.rejects(
          createRunStore({ stateRoot: fixture.stateRoot }).loadRun(runId),
          (cause) =>
            cause.code === "ERR_INVALID_EVENT_LOG" &&
            (patch.pause?.ownershipDiagnostic?.raw === undefined
              ? cause.message === "Terminal ownership history is inconsistent."
              : cause.cause?.message ===
                "Terminal ownership diagnostic is invalid."),
        );
      }
    });
  }
});

test("catalog retries require a completed role and reject a new source fork", async (t) => {
  for (const kind of [
    "first-use",
    "child-only",
    "source-fork",
    "review",
    "implement",
  ]) {
    const sourceFork = kind === "source-fork";
    const pipelineId = kind === "implement" ? "plan-execution" : "polishing";
    const fixture = await operatorFixture(t, pipelineId);
    const adapter = createExecutionAdapter();
    const runRole = adapter.run.bind(adapter);
    let rejected;
    let retry;
    adapter.run = async (request) => {
      const target =
        kind === "implement"
          ? request.access === "workspace-write"
          : ["review", "source-fork"].includes(kind)
            ? request.prompt.includes("semantic candidate")
            : true;
      if (target && rejected === undefined) {
        rejected = request;
        if (kind === "child-only")
          await request.onSessionCreated("child-before-completion");
        throw modelCatalogMiss(request);
      }
      if (target) retry ??= request;
      return withModelCompletion(await runRole(request), request);
    };
    const adapters = { codex: adapter };
    const store = createRunStore({ stateRoot: fixture.stateRoot });
    const runner = runnerFor(fixture, adapters, { runStore: store });
    const { run: created } = await runner.create({
      pipelineId,
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      roleOverrides: {
        worker: { model: "worker-model" },
        reviewer: { model: "reviewer-model" },
      },
      ...(sourceFork
        ? { sourceSession: { backend: "codex", id: SOURCE_SESSION } }
        : {}),
    });
    const retryable = ["review", "implement"].includes(kind);
    if (retryable) {
      await runner.resume({ runId: created.runId });
    } else {
      await assert.rejects(runner.resume({ runId: created.runId }), {
        code: "ERR_CODEX_MODEL_UNAVAILABLE",
      });
    }
    const paused = await store.loadRun(created.runId);
    if (sourceFork) {
      assert.equal(rejected.session.mode, "fork");
      assert.ok(paused.modelCompletionReceipts.reviewer);
    }
    if (retryable) {
      assert.equal(paused.pause.reason, "backend_unavailable");
      assert.equal(
        paused.pause.role,
        kind === "implement" ? "worker" : "reviewer",
      );
      assert.equal(paused.activeTurn, null);
      assert.equal(paused.availabilityRetry, null);
      if (kind === "implement")
        assert.equal(paused.pipelineState.writableResult.stage, "prepared");
      const cold = runnerFor(fixture, adapters);
      const done = (await cold.resume({ runId: paused.runId })).run;
      assert.equal(done.pipelineState.workflowState, "DONE");
      assert.equal(retry.access, rejected.access);
      assert.equal(retry.model, rejected.model);
      assert.notEqual(retry.session?.mode, "fork");
      assert.equal(done.counters.fixRounds, 0);
    } else {
      assert.equal(paused.pipelineState.workflowState, "FAILED");
      assert.equal(paused.pause.diagnosticClass, "model_unavailable");
      if (!sourceFork) assert.deepEqual(paused.modelCompletionReceipts, {});
      if (kind === "child-only")
        assert.equal(paused.sessionLineage.children.length, 1);
      assert.equal(retry, undefined);
    }
  }
});

for (const [pipelineId, kind] of [
  ["plan-authoring", "questions"],
  ["plan-execution", "product-decision"],
]) {
  test(`cold service-readback rejection ${pipelineId} ${kind} preserves the durable blocker`, async (t) => {
    const f = await clarificationAppendFixture(t, pipelineId, { kind });
    await assertColdReadbackRejection(t, f, kind);
  });
}

for (const change of ["changed", "missing", "unchanged"]) {
  test(`cold terminal decision append binds ${change} finalized-only infrastructure`, async (t) => {
    const f = await operatorFixture(t, "plan-execution");
    const guidePath = "LOCAL_ARTIFACTS/finalization.md";
    const extraPath = "LOCAL_ARTIFACTS/finalized-check.js";
    await mkdir(join(f.projectPath, "LOCAL_ARTIFACTS"));
    await writeFile(
      join(f.projectPath, guidePath),
      "# Finalization\n\nInspect content.\n",
    );
    const adapter = createExecutionAdapter();
    const runRole = adapter.run.bind(adapter);
    const calls = [];
    adapter.run = async (request) => {
      calls.push(request);
      assert.notEqual(request.access, "local-commit");
      if (request.prompt.includes("Confirm the finalized changes")) {
        assert.equal(request.access, "read-only");
        return {
          structured: {
            status: "PRODUCT_DECISION_REQUIRED",
            findings: [],
            validationChange: "UNCHANGED",
            finalizationFindingIds: [],
            validationEvidence: [],
            ...(request.schema?.properties?.inventoryChangeRequest
              ? { inventoryChangeRequest: [] }
              : {}),
            question: "Which public behavior should the review require?",
            options: ["Behavior A", "Behavior B"],
            whyBlocked: "The two public behaviors are incompatible.",
            evidence: ["The validated inputs do not select a behavior."],
          },
          sessionId: request.session.id,
        };
      }
      const output = await runRole(request);
      if (
        request.prompt.includes(
          "Run the complete project finalization procedure",
        )
      ) {
        await writeFile(join(f.projectPath, extraPath), "original check\n");
        output.structured.skillPath = guidePath;
        output.structured.validationInfrastructure = [guidePath, extraPath];
      }
      return output;
    };
    let editors = 0;
    let appends = 0;
    const open = (interrupt = false) => {
      const store = createRunStore({ stateRoot: f.stateRoot });
      const service = createClarificationService({ interactive: false });
      return {
        store,
        runner: createRunner({
          runStore: store,
          adapters: { codex: adapter },
          loadConfiguration: configurationLoader({
            ...RUNNER_CONFIGURATION,
            pipelines: { "plan-execution": { finalization: guidePath } },
          }),
          clarifications: {
            ...service,
            async appendProductDecision(options) {
              appends++;
              return service.appendProductDecision(
                interrupt
                  ? {
                      ...options,
                      async persistAppend(proof) {
                        await options.persistAppend(proof);
                        throw appendReadFailure();
                      },
                    }
                  : options,
              );
            },
            async prepareEdit(...args) {
              assert.equal(
                change,
                "unchanged",
                "Drift cannot authorize an editor",
              );
              editors++;
              return service.prepareEdit(...args);
            },
          },
        }),
      };
    };
    const initial = open(true);
    const runId = (
      await initial.runner.create({
        pipelineId: "plan-execution",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
      })
    ).run.runId;
    const interrupted = (await initial.runner.resume({ runId })).run;
    assert.equal(interrupted.pause.reason, "clarification_append_interrupted");
    const intent = interrupted.pipelineState.pendingClarificationAppend;
    assert.equal(intent.checkpoint.workflowState, "CONFIRM");
    assert.equal(intent.checkpoint.suspendedState, "IMPLEMENT");
    const finalization = interrupted.pipelineState.finalizationResult;
    assert.ok(finalization.validationInfrastructure.includes(extraPath));
    assert.ok(
      !interrupted.pipelineState.validationInfrastructure.includes(extraPath),
    );
    assert.equal(
      interrupted.pipelineState.finalizationGuidance.selection,
      "file",
    );
    const transcriptPath = interrupted.pipelineState.clarificationPath;
    const priorBytes = await readFile(transcriptPath, "utf8");
    assert.equal(transcriptHash(priorBytes), intent.expectedHash);
    const producingCalls = calls.length;
    const git = createGitService();
    const content = await git.contentFingerprint({
      projectPath: f.projectPath,
    });
    if (change === "changed")
      await writeFile(join(f.projectPath, extraPath), "changed check\n");
    if (change === "missing") await rm(join(f.projectPath, extraPath));
    assert.equal(
      await git.contentFingerprint({ projectPath: f.projectPath }),
      content,
    );

    // Cold journal proof: every reopen discards the store, service and Runner.
    const cold = open();
    assert.deepEqual(await cold.store.loadRun(runId), interrupted);
    const recovered = (await cold.runner.resume({ runId })).run;
    if (change === "unchanged") {
      assert.equal(recovered.pause.reason, "product_decision_required");
      assert.equal(recovered.pipelineState.pendingClarificationAppend, null);
      assert.equal(recovered.counters.productDecisions, 1);
      assert.equal(recovered.hashes.executionClarifications, intent.resultHash);
      assert.equal(
        recovered.pipelineState.pendingEdit.preEditorHash,
        intent.resultHash,
      );
      assert.equal(
        transcriptHash(await readFile(transcriptPath, "utf8")),
        intent.resultHash,
      );
      assert.equal(editors, 1);
      const repeated = (await open().runner.resume({ runId })).run;
      assert.equal(repeated.counters.productDecisions, 1);
      assert.equal(
        transcriptHash(await readFile(transcriptPath, "utf8")),
        intent.resultHash,
      );
      assert.deepEqual(
        repeated.pipelineState.workReports,
        recovered.pipelineState.workReports,
      );
      assert.deepEqual(repeated.sessionLineage, recovered.sessionLineage);
      const { events } = await cold.store.loadRunHistory(runId);
      assert.equal(
        events.filter(
          ({ state }, index) =>
            index > 0 &&
            events[index - 1].state.pipelineState.pendingClarificationAppend !==
              null &&
            state.pipelineState.pendingClarificationAppend === null,
        ).length,
        1,
      );
      assert.equal(appends, 2);
    } else {
      assert.equal(recovered.pause.reason, "unsafe_git_state");
      assert.equal(
        recovered.pause.code,
        "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
      );
      for (let reconstruction = 0; reconstruction < 2; reconstruction++) {
        const reopened = open();
        const retained = await reopened.store.loadRun(runId);
        assert.deepEqual(retained, recovered);
        await assert.rejects(reopened.runner.resume({ runId }), {
          code: "ERR_INAPPLICABLE_RESUME_ACTION",
        });
        assert.deepEqual(await reopened.store.loadRun(runId), recovered);
        assert.deepEqual(
          retained.pipelineState.pendingClarificationAppend,
          intent,
        );
        assert.deepEqual(
          retained.pipelineState.finalizationResult,
          finalization,
        );
        assert.deepEqual(retained.counters, interrupted.counters);
        assert.deepEqual(retained.hashes, interrupted.hashes);
        assert.deepEqual(retained.sessionLineage, interrupted.sessionLineage);
        assert.equal(retained.pipelineState.pendingEdit, null);
      }
      assert.equal(await readFile(transcriptPath, "utf8"), priorBytes);
      assert.equal(editors, 0);
      assert.equal(appends, 1);
      const projection =
        getPipeline("plan-execution").projections.pause(recovered);
      const control = createMcpControlPlane({
        runner: cold.runner,
        runStore: cold.store,
      });
      assert.deepEqual((await control.runStatus({ runId })).pause, projection);
      assert.deepEqual(
        (await control.runWait({ runId, cursor: 0, timeoutMs: 0 })).pause,
        projection,
      );
      assert.doesNotMatch(
        JSON.stringify(projection),
        /finalized-check|[a-f0-9]{64}/u,
      );
    }
    assert.equal(
      calls.length,
      producingCalls,
      "Recovery must not repeat producing roles",
    );
  });
}

const PROGRESS_PUBLICATION_PAUSE = Object.freeze({
  reason: "environment_blocked",
  code: "ERR_PLAN_PROGRESS_PUBLICATION",
  explanation:
    "Runner could not publish this run's derived plan.progress.md. The saved checkpoint, frozen plan and completed work are preserved. Resolve the publication blocker before resuming: the progress path must be absent or a regular file carrying this run's ownership marker. When the task directory is inside the project repository, that destination and its publication temporaries must also be ignored and untracked. If an untracked artifact of another run or tool occupies the path, preserve that file outside the task directory. Never move or edit tracked content to clear the path.",
  evidence: [
    "Derived progress publication failed after the saved checkpoint was published.",
    "Runner never replaces a progress file that lacks this run's ownership marker.",
    "A null resume retries publication and fails again while the blocker remains.",
  ],
  resumeState: "CLARIFY",
  nextActions: [{ type: "resume", action: null }],
});

test("derived plan publication recovers after durable state and ignores manual completion or effect claims", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const artifactPath = join(fixture.taskPath, "plan.progress.md");
  const foreignRunId = randomUUID();
  const foreign = `<!-- agent-runner plan-progress ${foreignRunId} -->\nPaused run progress.\n`;
  let interrupted = false;
  const adapter = createExecutionAdapter();
  const runner = runnerFor(
    fixture,
    { codex: adapter },
    {
      runStore: {
        ...store,
        async transitionRun(...args) {
          const next = await store.transitionRun(...args);
          if (!interrupted && next.pipelineState.canonicalPlan !== null) {
            interrupted = true;
            await writeFile(artifactPath, foreign);
          }
          return next;
        },
      },
    },
  );
  const owners = [];
  const control = createMcpControlPlane({
    runner,
    runStore: store,
    launchRun(runId, action, options) {
      // The in-process child receives the same input as a detached CLI resume.
      const owner = runner.resume({
        runId,
        action,
        dispatch: options.dispatch,
        expectedRuntimeCompatibility: options.expectedRuntimeCompatibility,
      });
      owner.then(
        () => options.onExit(0, null),
        () => options.onExit(1, null),
      );
      owners.push(owner);
    },
  });
  const receipt = await control.runStart({
    idempotencyKey: "progress-conflict-start",
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  });
  const { runId } = receipt;
  assert.deepEqual(receipt, { runId });
  await owners[0];
  const { activities } = await control.runActivity({
    runId,
    cursor: 0,
    limit: 100,
  });
  const kinds = activities.map(({ phase, kind }) => `${phase}/${kind}`);
  const ready = kinds.indexOf("recovery/dispatch-ready");
  assert.notEqual(ready, -1);
  assert.ok(kinds.indexOf("plan-progress/publication-refused") > ready);
  const status = await control.runStatus({ runId });
  assert.equal(status.status, "WAITING_FOR_USER");
  assert.deepEqual(status.pause, PROGRESS_PUBLICATION_PAUSE);
  assert.equal(status.execution.state, "idle");
  assert.equal(status.execution.leaseOwner, "none");
  const waited = await control.runWait({
    runId,
    cursor: status.activityCursor,
    timeoutMs: 0,
  });
  assert.equal(waited.timedOut, false);
  assert.deepEqual(waited.pause, PROGRESS_PUBLICATION_PAUSE);
  assert.doesNotMatch(
    JSON.stringify([activities, status, waited]),
    new RegExp(foreignRunId, "u"),
  );
  const { run: saved } = await runner.status(runId);
  assert.equal(saved.pipelineState.canonicalPlan, PLAN);
  assert.deepEqual(saved.pipelineState.completedCommits, []);
  assert.deepEqual(saved.pipelineState.effectivePlanRevisions.revisions, []);
  assert.equal(await readFile(artifactPath, "utf8"), foreign);
  assert.equal(await store.runIsLeased(runId), false);
  assert.equal(await store.worktreeIsLeased(fixture.projectPath, runId), false);
  await assert.rejects(runner.resume({ runId }), {
    code: "ERR_PLAN_PROGRESS_PUBLICATION",
  });
  assert.deepEqual((await runner.status(runId)).run, saved);
  // The operator preserves the other run's artifact outside the task directory.
  const preserved = join(fixture.workspace, "plan.progress.preserved.md");
  await rename(artifactPath, preserved);
  assert.equal(await readFile(preserved, "utf8"), foreign);
  const marker = `<!-- agent-runner plan-progress ${runId} -->\n`;
  await writeFile(
    artifactPath,
    `${marker}Accepted revision 99; completed; replay COMMIT.\n`,
  );
  assert.deepEqual((await runner.status(runId)).run, saved);
  assert.deepEqual(
    await control.runResume({
      runId,
      expectedRevision: saved.revision,
      action: null,
      idempotencyKey: "progress-conflict-resume",
    }),
    { runId },
  );
  const completed = await owners[1];
  assert.equal(owners.length, 2);
  assert.equal(completed.run.pipelineState.workflowState, "DONE");
  assert.equal(completed.run.pipelineState.completedCommits.length, 1);
  assert.equal(
    adapter.calls.filter(({ access }) => access === "local-commit").length,
    1,
  );
  const sha = completed.run.pipelineState.completedCommits[0];
  assert.match(
    await readFile(artifactPath, "utf8"),
    new RegExp(`verified SHA: ${sha}`),
  );
  const turns = adapter.calls.length;
  await writeFile(artifactPath, `${marker}Replay COMMIT.\n`);
  const resumed = await runner.resume({ runId });
  assert.deepEqual(resumed.run.pipelineState.completedCommits, [sha]);
  assert.equal(adapter.calls.length, turns);
  assert.match(
    await readFile(artifactPath, "utf8"),
    new RegExp(`verified SHA: ${sha}`),
  );
  assert.equal(await readFile(join(fixture.taskPath, "plan.md"), "utf8"), PLAN);
  assert.equal(await readFile(preserved, "utf8"), foreign);
});

test("progress publication defers consumed COMMIT failures until verified settlement without replay", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const artifactPath = join(fixture.taskPath, "plan.progress.md");
  let interrupted = false;
  const adapter = createExecutionAdapter();
  const runner = runnerFor(
    fixture,
    { codex: adapter },
    {
      runStore: {
        ...store,
        async transitionRun(...args) {
          const next = await store.transitionRun(...args);
          if (
            !interrupted &&
            next.pipelineState.pendingCommit?.status === "consumed"
          ) {
            interrupted = true;
            await rm(artifactPath);
            await mkdir(artifactPath);
          }
          return next;
        },
      },
    },
  );
  const { run: created } = await runner.create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
  });
  await assert.rejects(runner.resume({ runId: created.runId }), {
    code: "ERR_PLAN_PROGRESS_PUBLICATION",
  });
  const { run: saved } = await runner.status(created.runId);
  assert.equal(interrupted, true);
  assert.equal(saved.pipelineState.workflowState, "DONE");
  assert.equal(saved.pipelineState.pendingCommit, null);
  assert.equal(saved.activeTurn, null);
  assert.equal(saved.pipelineState.completedCommits.length, 1);
  assert.equal(
    adapter.calls.filter(({ access }) => access === "local-commit").length,
    1,
  );
  const [head] = saved.pipelineState.completedCommits;
  await rm(artifactPath, { recursive: true });
  const turns = adapter.calls.length;
  const resumed = await runner.resume({ runId: created.runId });
  assert.deepEqual(resumed.run.pipelineState.completedCommits, [head]);
  assert.equal(adapter.calls.length, turns);
  assert.match(
    await readFile(artifactPath, "utf8"),
    new RegExp(`verified SHA: ${head}`),
  );
  assert.equal(await readFile(join(fixture.taskPath, "plan.md"), "utf8"), PLAN);
});

for (const [kind, atRelease] of [
  ["pause_requested", false],
  ["cancel_requested", true],
]) {
  test(`progress ownership conflicts cannot prevent ${kind} settlement or lease release${atRelease ? " during run-lease release" : " during execution"}`, async (t) => {
    const fixture = await operatorFixture(t, "plan-execution");
    const store = createRunStore({
      stateRoot: fixture.stateRoot,
      resolveStopBoundary,
    });
    const artifactPath = join(fixture.taskPath, "plan.progress.md");
    const notes = "Operator-owned notes.\n";
    let runId;
    let requested = false;
    async function requestStop() {
      const current = await store.loadRun(runId);
      await writeFile(artifactPath, notes);
      await store.requestOperatorStop({
        runId,
        kind,
        expectedRevision: current.revision,
        idempotencyKey: "progress-conflict-stop",
      });
      requested = true;
    }
    const runner = createRunner({
      adapters: {
        codex: {
          ...createExecutionAdapter(),
          run: () => assert.fail("Stop settlement must not invoke an agent."),
        },
      },
      clarifications: createClarificationService({ interactive: false }),
      git: createGitService(),
      loadConfiguration: configurationLoader(),
      runStore: {
        ...store,
        async transitionRun(...args) {
          const next = await store.transitionRun(...args);
          if (
            atRelease &&
            !requested &&
            next.pipelineState.canonicalPlan !== null
          )
            await writeFile(artifactPath, notes);
          return next;
        },
        async acquireWorktreeLease(...args) {
          const lease = await store.acquireWorktreeLease(...args);
          return {
            ...lease,
            async release() {
              await lease.release();
              if (atRelease && !requested) await requestStop();
            },
          };
        },
      },
      async onActivity(activity) {
        if (!atRelease && activity.kind === "turn-started") await requestStop();
      },
    });
    const { run: created } = await runner.create({
      pipelineId: "plan-execution",
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
    });
    runId = created.runId;
    await assert.rejects(runner.resume({ runId }), {
      code: "ERR_PLAN_PROGRESS_PUBLICATION",
    });
    const settled = await store.loadRun(runId);
    const canceled = kind === "cancel_requested";
    assert.equal(requested, true);
    assert.equal(
      settled.pipelineState.workflowState,
      canceled ? "CANCELED" : "WAITING_FOR_USER",
    );
    assert.equal(
      settled.pause.reason,
      canceled ? "operator_canceled" : "operator_paused",
    );
    assert.equal(settled.stopRequest.reconciledRevision, settled.revision);
    assert.equal(settled.activeTurn, null);
    assert.equal(settled.pipelineState.pendingCommit, null);
    assert.deepEqual(settled.pipelineState.completedCommits, []);
    assert.equal(await store.runIsLeased(runId), false);
    assert.equal(
      await store.worktreeIsLeased(fixture.projectPath, runId),
      false,
    );
    assert.equal(await readFile(artifactPath, "utf8"), notes);
    assert.equal(
      await readFile(join(fixture.taskPath, "plan.md"), "utf8"),
      PLAN,
    );
  });
}

test("a stop accepted before the progress publication pause keeps stop precedence", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const store = createRunStore({
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
  });
  const artifactPath = join(fixture.taskPath, "plan.progress.md");
  const foreign = `<!-- agent-runner plan-progress ${randomUUID()} -->\nPaused run progress.\n`;
  const activities = [];
  let runId;
  let conflicted = false;
  let requested = false;
  const runner = createRunner({
    adapters: {
      codex: {
        ...createExecutionAdapter(),
        run: () => assert.fail("Stop settlement must not invoke an agent."),
      },
    },
    clarifications: createClarificationService({ interactive: false }),
    git: createGitService(),
    loadConfiguration: configurationLoader(),
    runStore: {
      ...store,
      async transitionRun(lease, patch, ...args) {
        if (
          !requested &&
          patch.pause?.code === "ERR_PLAN_PROGRESS_PUBLICATION"
        ) {
          const current = await store.loadRun(runId);
          await store.requestOperatorStop({
            runId,
            kind: "pause_requested",
            expectedRevision: current.revision,
            idempotencyKey: "progress-pause-race",
          });
          requested = true;
        }
        const next = await store.transitionRun(lease, patch, ...args);
        if (!conflicted && next.pipelineState.canonicalPlan !== null) {
          conflicted = true;
          await writeFile(artifactPath, foreign);
        }
        return next;
      },
    },
    onActivity(activity) {
      activities.push(activity);
    },
  });
  const { run: created } = await runner.create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
  });
  runId = created.runId;
  await assert.rejects(runner.resume({ runId }), {
    code: "ERR_PLAN_PROGRESS_PUBLICATION",
  });
  const settled = await store.loadRun(runId);
  assert.equal(requested, true);
  assert.equal(settled.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(settled.pause.reason, "operator_paused");
  assert.equal(settled.stopRequest.reconciledRevision, settled.revision);
  assert.equal(settled.pause.operatorResume.workflowState, "CLARIFY");
  assert.equal(settled.pause.operatorResume.pause, null);
  const { activities: journaled } = await store.readPublicActivity(runId, {
    limit: 100,
  });
  assert.equal(
    [...activities, ...journaled].some(
      ({ kind }) => kind === "publication-refused",
    ),
    false,
  );
  assert.equal(await store.runIsLeased(runId), false);
  assert.equal(await store.worktreeIsLeased(fixture.projectPath, runId), false);
  assert.equal(await readFile(artifactPath, "utf8"), foreign);
  assert.equal(await readFile(join(fixture.taskPath, "plan.md"), "utf8"), PLAN);
});

async function writeVersion22Preparation(directory, runId) {
  // Rebuild the issued certificate as well as the envelope. Merely changing
  // historical versions would invalidate custody's exact original-prefix proof.
  const eventPath = join(directory, "events.jsonl");
  const statePath = join(directory, "state.json");
  const events = (await readFile(eventPath, "utf8"))
    .trimEnd()
    .split("\n")
    .map(JSON.parse);
  for (const event of events) {
    event.schemaVersion = event.state.schemaVersion = 22;
    event.state.runtimeCompatibility = {
      runnerVersion: 1,
      runStateVersion: 22,
    };
    // Runner generation 1 rows cannot carry versions fenced by later runners.
    if (event.state.pipelineId === "plan-execution")
      event.state.pipelineStateVersion = 49;
    if (event.state.pipelineId === "polishing")
      event.state.pipelineStateVersion = 28;
    if (event.state.observations !== null) {
      event.state.observations.schemaVersion = 1;
      for (const attempt of event.state.observations.attempts)
        delete attempt.ownershipDiagnostic;
    }
    delete event.state.preservationRecords;
    delete event.state.workspace;
  }
  const first = events.findIndex(({ state }) => state.preparation !== null);
  const prefix = events.slice(0, first);
  await writeFile(eventPath, prefix.map(JSON.stringify).join("\n") + "\n");
  await writeFile(statePath, JSON.stringify(prefix.at(-1).state));
  const journal = createStateJournal({
    onTransitionBoundary: async () => {},
  });
  const { certificate } = await journal.loadSnapshot(directory, runId);
  const reservation = { ...events[first].state.preparation, certificate };
  const { digest, settlement, ...issued } = reservation;
  reservation.digest = createHash("sha256")
    .update(JSON.stringify(issued))
    .digest("hex");
  const custodyPath = join(directory, ".preparation-custody.jsonl");
  const records = (await readFile(custodyPath, "utf8"))
    .trimEnd()
    .split("\n")
    .map(JSON.parse);
  records[0].value.digest = reservation.digest;
  let endpoint = null;
  for (const record of records) {
    record.previous = endpoint;
    endpoint = createHash("sha256")
      .update(JSON.stringify(record))
      .digest("hex");
  }
  await writeFile(custodyPath, records.map(JSON.stringify).join("\n") + "\n");
  for (const event of events.slice(first)) {
    event.state.preparation = {
      ...reservation,
      settlement:
        event.state.preparation.settlement === null
          ? null
          : { records, endpoint },
    };
  }
  await writeFile(eventPath, events.map(JSON.stringify).join("\n") + "\n");
  await writeFile(statePath, JSON.stringify(events.at(-1).state));
  return { certificate, records };
}

for (const [pipelineId, custody] of [
  ["plan-execution", "current"],
  ["polishing", "current"],
  ["plan-execution", "unsettled"],
  ["polishing", "settled"],
]) {
  const legacy = custody !== "current";
  test(`${pipelineId} resume recovers ${legacy ? `version-22 ${custody}` : custody} custody before its pending stop`, async (t) => {
    const fixture = await operatorFixture(t, pipelineId);
    const bootId = "11111111-1111-4111-8111-111111111111";
    const options = {
      stateRoot: fixture.stateRoot,
      resolveStopBoundary,
      processId: 100,
      processIsAlive: () => true,
      processIdentity: (pid) => ({ bootId, startTicks: String(pid) }),
    };
    const store = createRunStore({
      ...options,
      onPreparationBoundary({ phase }) {
        if (phase === "before-removal") throw new Error("Removal interrupted");
      },
    });
    const trustedValidation = {
      preflight: async () => {},
      execute: assert.fail,
      inspectRequirements: assert.fail,
    };
    const adapter = { ...createExecutionAdapter(), run: assert.fail };
    const configuration = {
      ...RUNNER_CONFIGURATION,
      trustedCommands: {
        probe: {
          command: "node required-check",
          executable: process.execPath,
          arguments: ["--eval", "throw new Error('must not execute')"],
        },
      },
      pipelines: { [pipelineId]: { trustedChecks: ["probe"] } },
    };
    const { run } = await runnerFor(
      fixture,
      { codex: adapter },
      { runStore: store, trustedValidation, configuration },
    ).create({
      pipelineId,
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      proactiveClarification: false,
      roleOverrides: {},
      sourceSession: null,
    });
    const git = createGitService();
    const repository = await git.snapshot({ projectPath: fixture.projectPath });
    const lease = await store.acquireRunLease(run.runId);
    const trusted = run.pipelineState.trustedValidation;
    const authority = await store.reservePreparation(lease, {
      commandIdentity: trusted.commands[0].identity,
      commandFingerprint: trusted.commandFingerprint,
      configurationFingerprint: trusted.configurationFingerprint,
      contentFingerprint: repository.contentFingerprint,
    });
    const identity = options.processIdentity(4242);
    await store.recordPreparationProcess(
      lease,
      authority,
      4242,
      {
        processIdentity: identity,
        launchCutoff: identity,
        namespaceId: readlinkSync("/proc/self/ns/pid"),
        ancestryBaseline: [{ ...identity, pid: 4242 }],
        controlGroup: "a".repeat(64),
      },
      { canRelease: () => false },
    );
    if (custody === "settled") {
      await store.recordPreparationProcess(lease, authority, null);
      await assert.rejects(
        store.settlePreparation(lease),
        /Removal interrupted/u,
      );
    }
    const before = await store.loadRun(run.runId);
    assert.equal(before.preparation.targetBoundary, null);
    await store.requestOperatorStop({
      runId: run.runId,
      kind: "cancel_requested",
      expectedRevision: before.revision,
      idempotencyKey: "preparation-stop",
    });
    const issued = legacy
      ? await writeVersion22Preparation(
          await store.getRunDirectory(run.runId),
          run.runId,
        )
      : null;
    const replacement = createRunStore({
      ...options,
      processId: 200,
      processIdentity: (pid) => ({
        bootId: "22222222-2222-4222-8222-222222222222",
        startTicks: String(pid),
      }),
    });
    const result = await runnerFor(
      fixture,
      { codex: adapter },
      { runStore: replacement, trustedValidation, configuration },
    ).resume({ runId: run.runId, action: null });
    assert.equal(result.run.pipelineState.workflowState, "CANCELED");
    assert.equal(result.run.preparation, null);
    assert.equal(result.run.schemaVersion, RUN_STATE_SCHEMA_VERSION);
    assert.deepEqual(result.run.preservationRecords, []);
    assert.deepEqual(result.run.counters, before.counters);
    assert.deepEqual(result.run.pipelineState.trustedValidation, trusted);
    assert.equal(await replacement.runIsLeased(run.runId), false);
    const { events } = await replacement.loadRunHistory(run.runId);
    const settled = events.filter(
      ({ activity }) =>
        activity?.phase === "preparation" && activity.kind === "settled",
    );
    assert.equal(settled.length, 1);
    if (legacy) {
      assert.deepEqual(
        settled[0].state.preparation.certificate,
        issued.certificate,
      );
      assert.deepEqual(
        settled[0].state.preparation.settlement.records.slice(
          0,
          issued.records.length,
        ),
        issued.records,
      );
      const cleared = events.find(
        ({ activity }) =>
          activity?.phase === "preparation" && activity.kind === "cleared",
      );
      const migrated = events.find(
        ({ activity }) =>
          activity?.phase === "runtime" && activity.kind === "migrated",
      );
      assert.equal(cleared.state.schemaVersion, 22);
      assert.ok(migrated.revision > cleared.revision);
    }
    assert.equal(
      settled[0].state.preparation.settlement.records.at(-1).kind,
      "retired",
    );
    await git.assertUnchanged(repository);
  });
}

test("combined bootstrap retains exhausted observations and exact coverage across runner replacement before writable entry", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  await writeFile(
    join(fixture.taskPath, "plan.md"),
    Array.from(
      { length: 5 },
      (_, index) =>
        `## Commit ${index + 1}: feat(test): add part ${index + 1}\n\nImplement part ${index + 1}.`,
    ).join("\n\n"),
  );
  const git = createGitService();
  const baseline = await git.snapshot({ projectPath: fixture.projectPath });
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const discoveryRoles = [];
  const reviewerUnits = [];
  let exhausted = false;
  let writableEntries = 0;
  let writableRun;
  let runId;
  const stop = Object.assign(new Error("Inspected first writable entry."), {
    code: "ERR_TEST_WRITABLE_ENTRY",
  });
  const observation = {
    attempt: 1,
    turn: 1,
    kind: "primary",
    outcome: "failed",
    accounting: "incomplete",
    last: null,
    cumulative: {
      inputTokens: 100,
      cachedInputTokens: 40,
      cacheWriteInputTokens: null,
      outputTokens: 20,
      reasoningOutputTokens: 10,
      totalTokens: 120,
    },
    cumulativeScope: "thread",
    inputIncludesCached: true,
    outputIncludesReasoning: true,
    contextCapacity: null,
    commandCompletions: 2,
    compactions: 0,
    factsIncomplete: false,
  };
  function adapter(reader) {
    const delegate = createExecutionAdapter();
    return {
      ...delegate,
      async run(request) {
        const run = await reader.loadRun(runId);
        const role = run.activeTurn.role;
        if (request.schema === REPOSITORY_DISCOVERY_SCHEMA)
          discoveryRoles.push(role);
        if (request.access !== "read-only") {
          writableEntries++;
          assert.equal(request.access, "workspace-write");
          writableRun = run;
          throw stop;
        }
        if (
          role === "reviewer" &&
          request.schema === APPLICABILITY_BATCH_SCHEMA
        ) {
          const unit = JSON.parse(
            /Applicability request \(data\):\n([^\n]+)/u.exec(
              request.prompt,
            )[1],
          );
          reviewerUnits.push(unit.unitId);
          if (!exhausted && unit.steps[0].number === 5) {
            exhausted = true;
            request.onObservation(observation);
            throw outputExhaustion({ effect: "none" });
          }
        }
        return delegate.run(request);
      },
    };
  }
  const runner = runnerFor(
    fixture,
    { codex: adapter(store) },
    {
      runStore: store,
      configuration: {
        ...RUNNER_CONFIGURATION,
        pipelines: { "plan-execution": { mode: "combined" } },
      },
    },
  );
  ({
    run: { runId },
  } = await runner.create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  }));
  const paused = (await runner.resume({ runId, action: null })).run;
  assert.equal(writableEntries, 0);
  assert.deepEqual(paused.pause, {
    reason: "output_exhausted",
    code: "ERR_OUTPUT_EXHAUSTED",
    resumeState: "BOOTSTRAP",
    role: "reviewer",
    checkpoint: "bootstrap:read-only:bootstrap",
  });
  const reader = createRunStore({ stateRoot: fixture.stateRoot });
  const reloaded = await reader.loadRun(runId);
  const attempt = reloaded.observations.attempts.at(-1);
  assert.equal(attempt.role, paused.pause.role);
  assert.equal(attempt.checkpoint, paused.pause.checkpoint);
  assert.equal(attempt.status, "failed");
  assert.equal(attempt.accounting, "incomplete");
  assert.deepEqual(attempt.observations, [observation]);
  assert.equal(attempt.measurements.structuredResultBytes, null);
  assert.deepEqual(reloaded.pipelineState, paused.pipelineState);
  assert.ok(reloaded.pipelineState.workerValidation);
  assert.equal(reloaded.pipelineState.reviewerValidation, null);
  assert.equal(
    reloaded.pipelineState.bootstrapProgress.reviewer.work.accepted.length,
    1,
  );
  await git.assertUnchanged(baseline);
  const replacement = runnerFor(
    fixture,
    { codex: adapter(reader) },
    { runStore: reader },
  );
  await assert.rejects(replacement.resume({ runId, action: null }), {
    code: stop.code,
  });
  const recovered = await reader.loadRun(runId);
  assert.equal(writableEntries, 1);
  assert.equal(writableRun.pipelineState.settings.mode, "combined");
  assert.deepEqual(
    writableRun.pipelineState.workerValidation,
    paused.pipelineState.workerValidation,
  );
  for (const owner of ["worker", "reviewer"]) {
    assert.deepEqual(
      writableRun.pipelineState[`${owner}Validation`].requiredChecks,
      [{ id: "C1", command: "git diff --check HEAD", steps: [1, 2, 3, 4, 5] }],
    );
  }
  assert.deepEqual(
    writableRun.pipelineState.validationSchedule.steps.map(({ step }) => step),
    [1, 2, 3, 4, 5],
  );
  assert.deepEqual(discoveryRoles, ["worker", "reviewer"]);
  assert.equal(reviewerUnits.length, 3);
  assert.equal(reviewerUnits[1], reviewerUnits[2]);
  assert.notEqual(reviewerUnits[0], reviewerUnits[1]);
  assert.deepEqual(
    recovered.observations.attempts.find(({ id }) => id === attempt.id),
    attempt,
  );
  assert.deepEqual(recovered.counters, paused.counters);
  assert.deepEqual(recovered.pipelineState.bootstrapCorrections, []);
  await git.assertUnchanged(baseline);
});

async function rewriteRunAsLegacy(directoryPath) {
  const statePath = join(directoryPath, "state.json");
  const eventsPath = join(directoryPath, "events.jsonl");
  const events = (await readFile(eventsPath, "utf8"))
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line));
  let previousActiveTurn = null;
  for (const event of events) {
    const activeTurn = event.state.activeTurn;
    if (
      event.activity === null &&
      activeTurn === null &&
      previousActiveTurn !== null
    ) {
      event.activity = {
        actor: previousActiveTurn.role,
        phase: previousActiveTurn.phase,
        kind: "turn-finished",
        message: `${previousActiveTurn.role} turn finished.`,
      };
    }
    previousActiveTurn = activeTurn;
    event.schemaVersion = 1;
    event.state.schemaVersion = 1;
    delete event.state.workspace;
    delete event.state.clientAttribution;
    delete event.state.clientAttributionFingerprint;
    delete event.state.providerPolicies;
    delete event.state.runtimeCompatibility;
    delete event.state.activeTurn;
    delete event.state.observations;
    for (const role of Object.values(event.state.roles)) delete role.effort;
  }
  const comparable = ({ revision, updatedAt, ...value }) => value;
  const legacyEvents = events.filter(
    (event, index) =>
      index === 0 ||
      event.activity !== null ||
      !isDeepStrictEqual(
        comparable(events[index - 1].state),
        comparable(event.state),
      ),
  );
  legacyEvents.forEach((event, index) => {
    event.revision = event.state.revision = index + 1;
  });
  const state = legacyEvents.at(-1).state;
  await Promise.all([
    writeFile(statePath, `${JSON.stringify(state, null, 2)}\n`),
    writeFile(
      eventsPath,
      `${legacyEvents.map((event) => JSON.stringify(event)).join("\n")}\n`,
    ),
  ]);
  return state;
}

test("validates the canonical Git root before creating external state", async (t) => {
  const fixture = await createFixture(t);
  const nestedProjectPath = join(fixture.projectPath, "nested");
  const unsafeStateRoot = join(fixture.projectPath, ".state");
  await mkdir(nestedProjectPath);
  const runner = runnerFor(
    fixture,
    { codex: createAdapter() },
    { runStore: createRunStore({ stateRoot: unsafeStateRoot }) },
  );

  await assert.rejects(
    runner.validateBoundary({
      projectPath: nestedProjectPath,
      taskPath: fixture.taskPath,
    }),
    (error) => error.code === "ERR_UNSAFE_STATE_ROOT",
  );
  await assert.rejects(readdir(unsafeStateRoot), /ENOENT/u);
});

test("serializes execution and polishing runs for one temporary worktree", async (t) => {
  const fixture = await createFixture(t);
  const runStore = createRunStore({ stateRoot: fixture.stateRoot });
  const runner = runnerFor(fixture, { codex: createAdapter() }, { runStore });
  const preparedRuns = await Promise.all(
    ["plan-execution", "polishing"].map((pipelineId) =>
      runner.create({
        pipelineId,
        projectPath: fixture.projectPath,
        taskPath: fixture.taskPath,
        proactiveClarification: false,
        roleOverrides: {},
        sourceSession: null,
      }),
    ),
  );
  const ownerLease = await runStore.acquireWorktreeLease(
    fixture.projectPath,
    PREPARED_RUN,
  );

  for (const prepared of preparedRuns) {
    await assert.rejects(
      runner.resume({ runId: prepared.run.runId, action: null }),
      (error) => error.code === "ERR_WORKTREE_LEASED",
    );
    assert.equal((await runner.status(prepared.run.runId)).run.revision, 1);
    const runLease = await runStore.acquireRunLease(prepared.run.runId);
    await runLease.release();
  }

  await ownerLease.release();
});

test("publishes blocking provider activity before a representative pipeline turn", async (t) => {
  const fixture = await createFixture(t);
  const delegate = createAdapter();
  const started = Promise.withResolvers();
  let blockFirstTurn = true;
  const runStore = createRunStore({ stateRoot: fixture.stateRoot });
  const adapter = {
    ...delegate,
    async run(request) {
      if (blockFirstTurn) {
        blockFirstTurn = false;
        const [runId] = await readdir(join(fixture.stateRoot, "runs"));
        const active = await runStore.loadRun(runId);
        assert.deepEqual(active.activeTurn, {
          role: "planner",
          phase: "clarify",
        });
        started.resolve({ runId, revision: active.revision });
        return new Promise((_, reject) => {
          request.signal.addEventListener(
            "abort",
            () => reject(request.signal.reason),
            { once: true },
          );
        });
      }
      return delegate.run(request);
    },
  };
  const activities = [];
  const runner = runnerFor(
    fixture,
    { codex: adapter },
    { activities, runStore },
  );
  const executing = runner.run({
    pipelineId: "plan-authoring",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  });
  const active = await Promise.race([
    started.promise,
    executing.then(
      () => assert.fail("Pipeline completed before its first provider turn."),
      (cause) => Promise.reject(cause),
    ),
  ]);
  assert.equal(await runStore.runIsLeased(active.runId), true);
  assert.deepEqual((await runner.status(active.runId)).run.activeTurn, {
    role: "planner",
    phase: "clarify",
  });

  await runner.requestOperatorStop({
    runId: active.runId,
    kind: "cancel_requested",
    expectedRevision: active.revision,
    idempotencyKey: "activity-boundary-stop",
  });
  const stopped = await executing;
  assert.equal(stopped.run.pipelineState.workflowState, "CANCELED");
  assert.equal(stopped.run.activeTurn, null);
  assert.equal(
    activities.filter(({ kind }) => kind === "turn-started").length,
    1,
  );
});

test("runs and resumes a registered pipeline from persisted configuration", async (t) => {
  const fixture = await createFixture(t);
  const adapter = createAdapter({ questionFirst: true });
  const activities = [];
  const clientAttribution = {
    name: "example/agent-runner",
    title: "Example Agent Runner",
  };
  const firstRunner = runnerFor(
    fixture,
    { codex: adapter },
    {
      activities,
      configuration: {
        ...RUNNER_CONFIGURATION,
        clientAttribution,
        defaultEffort: "max",
        pipelines: { "plan-authoring": { preferredCommitLineLimit: 650 } },
      },
    },
  );

  const paused = await firstRunner.run({
    pipelineId: "plan-authoring",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: { planner: { model: "planner-model" } },
    sourceSession: { backend: "codex", id: SOURCE_SESSION },
  });

  assert.equal(paused.run.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(
    paused.run.pipelineState.pendingEdit.transcriptPath,
    join(fixture.taskPath, "clarifications.md"),
  );
  assert.equal(paused.run.pause.reason, "clarification_answers_required");
  assert.equal(paused.run.sessionLineage.source, SOURCE_SESSION);
  assert.equal(paused.run.sessionLineage.sourceProfile, null);
  assert.deepEqual(paused.run.clientAttribution, clientAttribution);
  assert.match(paused.run.clientAttributionFingerprint, /^[a-f0-9]{64}$/u);
  assert.deepEqual(paused.run.roles.planner, {
    backend: "codex",
    profile: "current",
    model: "planner-model",
    contextSize: "current",
    effort: "max",
  });
  assert.deepEqual(paused.run.pipelineState.settings, {
    planKind: "commit",
    criteriaPath: null,
    sourceReferences: [],
    outputPaths: [],
    maxRevisionRounds: 20,
    mode: "independent",
    preferredCommitLineLimit: 650,
    stagnationWindowRounds: 3,
  });
  assert.deepEqual(adapter.calls[0].session, {
    mode: "fork",
    id: SOURCE_SESSION,
  });

  const clarificationPath = join(fixture.taskPath, "clarifications.md");
  await writeFile(
    clarificationPath,
    `${await readFile(clarificationPath, "utf8")}\nUse behavior A.\n`,
  );
  const secondRunner = runnerFor(
    fixture,
    { codex: adapter },
    {
      activities,
      configuration: {
        schemaVersion: 1,
        clientAttribution: {
          name: "changed/agent-runner",
          title: "Changed Agent Runner",
        },
        defaultBackend: "claude",
        defaultEffort: "low",
        pipelines: { "plan-authoring": { preferredCommitLineLimit: 1200 } },
      },
    },
  );
  const beforeResume = await secondRunner.status(paused.run.runId);
  const completed = await secondRunner.resume({
    runId: paused.run.runId,
    action: null,
  });

  assert.equal(
    beforeResume.run.pipelineState.workflowState,
    "WAITING_FOR_USER",
  );
  assert.equal(completed.run.pipelineState.workflowState, "DONE");
  assert.equal(await readFile(join(fixture.taskPath, "plan.md"), "utf8"), PLAN);
  assert.deepEqual(completed.run.roles, paused.run.roles);
  assert.deepEqual(completed.run.clientAttribution, clientAttribution);
  assert.equal(
    completed.run.clientAttributionFingerprint,
    paused.run.clientAttributionFingerprint,
  );
  assert.ok(adapter.calls.every(({ effort }) => effort === "max"));
  assert.ok(adapter.probes.every(({ effort }) => effort === "max"));
  assert.deepEqual(completed.run.pipelineState.settings, {
    planKind: "commit",
    criteriaPath: null,
    sourceReferences: [],
    outputPaths: [],
    maxRevisionRounds: 20,
    mode: "independent",
    preferredCommitLineLimit: 650,
    stagnationWindowRounds: 3,
  });
  assert.deepEqual(
    completed.run.sessionLineage.children.map(({ role, sessionId }) => ({
      role,
      sessionId,
    })),
    [
      { role: "planner", sessionId: PLANNER_SESSION },
      { role: "planner", sessionId: POST_CLARIFICATION_PLANNER_SESSION },
      { role: "planner", sessionId: PLANNING_SESSION },
      { role: "reviewer", sessionId: REVIEWER_SESSION },
    ],
  );
  assert.deepEqual(
    adapter.calls.find((call) =>
      call.prompt.includes("Review the plan and verify that it is correct"),
    ).session,
    { mode: "fork", id: SOURCE_SESSION },
  );
  assert.ok(activities.some(({ actor }) => actor === "planner"));
  assert.ok(activities.some(({ actor }) => actor === "reviewer"));
  assert.ok(activities.every(({ runId }) => runId === paused.run.runId));
  for (const projection of [activities, adapter.calls]) {
    const serialized = JSON.stringify(projection);
    assert.doesNotMatch(serialized, /example\/agent-runner/u);
    assert.doesNotMatch(serialized, /Example Agent Runner/u);
    assert.ok(!serialized.includes(paused.run.clientAttributionFingerprint));
  }
});

test("same-run recovery ignores an unassociated session and journals retirement before continuing its pending request", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  await writeFile(
    join(fixture.taskPath, "plan.md"),
    `${PLAN}

## Commit 2: feat(test): extend behavior

Extend the requested behavior.
`,
  );
  const bootId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  const executionPid = 2_000_000_001;
  const identity = { bootId, startTicks: "9000" };
  const baseline = [{ bootId, pid: 303, startTicks: "6789" }];
  const group = "0::/shared.scope\n";
  const storeOptions = {
    stateRoot: fixture.stateRoot,
    hostName: "recovery-host",
    processId: 100,
    processIsAlive: () => true,
    processIdentity: (pid) =>
      pid === executionPid ? identity : { bootId, startTicks: String(pid) },
  };
  const store = createRunStore(storeOptions);
  const delegate = createExecutionAdapter();
  let implementations = 0;
  const original = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run(request) {
          if (
            request.prompt.includes(
              "Run the complete project finalization procedure",
            ) &&
            (await store.loadRun(run.runId)).pipelineState.completedCommits
              .length === 1
          )
            throw Object.assign(new Error("Interrupted finalization"), {
              code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
            });
          const result = await delegate.run(request);
          if (
            request.prompt.includes("Implement the changes described") &&
            ++implementations === 2
          )
            await writeFile(
              join(fixture.projectPath, "feature.js"),
              "export const value = 2;\n",
            );
          return result;
        },
      },
    },
    { runStore: store },
  );
  const { run } = await original.create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  });
  await assert.rejects(original.resume({ runId: run.runId, action: null }), {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
  });
  const accepted = await store.loadRun(run.runId);
  assert.equal(accepted.pipelineState.workflowState, "FINALIZE");
  assert.equal(accepted.pipelineState.completedCommits.length, 1);
  assert.equal(accepted.pipelineState.candidateReviewResult.status, "APPROVED");
  assert.match(
    accepted.pipelineState.candidateReviewedFingerprint,
    /^[a-f0-9]{64}$/u,
  );
  const lease = await store.acquireRunLease(run.runId);
  await store.acquireWorktreeLease(fixture.projectPath, run.runId);
  const checkpoint = await store.recordExecutionProcess(lease, executionPid, {
    processIdentity: identity,
    namespaceId: readlinkSync("/proc/self/ns/pid"),
    ancestryBaseline: baseline,
    controlGroup: createHash("sha256").update(group).digest("hex"),
  });
  await assert.rejects(lease.release(), {
    code: "ERR_EXECUTION_PROCESS_ACTIVE",
  });
  const request = {
    key: "pending-resume",
    tool: "run_resume",
    arguments: {
      runId: run.runId,
      action: null,
      expectedRevision: checkpoint.revision,
    },
    context: { runId: run.runId },
  };
  const pending = await store.beginAction(request);
  const intent = pending.record;
  await pending.release();
  const git = createGitService();
  const repository = await git.snapshot({ projectPath: fixture.projectPath });
  const replacement = createRunStore({
    ...storeOptions,
    processId: 200,
    processIsAlive: (pid) => pid === 200,
  });
  let inspected = false;
  let continued = false;
  const runner = runnerFor(
    fixture,
    {
      codex: {
        ...createExecutionAdapter(),
        async run() {
          assert.equal(inspected, true);
          assert.equal(
            (await replacement.loadRun(run.runId)).executionProcess,
            null,
          );
          assert.deepEqual(await replacement.readAction(request), intent);
          continued = true;
          throw outputExhaustion({ effect: "none" });
        },
      },
    },
    {
      runStore: replacement,
      inspectSessionProcesses(sessionId, token, options) {
        assert.equal(sessionId, executionPid);
        const { onInspection, ...inspectionOptions } = options;
        assert.deepEqual(inspectionOptions, { includeSession: true });
        if (onInspection !== undefined)
          assert.equal(typeof onInspection, "function");
        inspected = true;
        return inspectOwnedSessionProcesses(sessionId, token, {
          ...options,
          getuid: () => 1000,
          now: () => 0,
          list: () => ["101", "202", "303"],
          read(path) {
            if (path === "/proc/sys/kernel/random/boot_id")
              return `${bootId}\n`;
            if (path.endsWith("/stat")) {
              const pid = Number(path.split("/")[2]);
              const fields = Array(20).fill("0");
              fields[0] = "S";
              fields[1] = String({ 101: 202, 202: 303, 303: 1 }[pid]);
              fields[3] = pid === 101 ? "101" : "303";
              fields[19] = { 101: "9999", 202: "5678", 303: "6789" }[pid];
              return `${pid} (process) ${fields.join(" ")}`;
            }
            if (path.endsWith("/status"))
              return "Uid:\t1000\t1000\t1000\t1000\n";
            if (path.endsWith("/cgroup")) return group;
            throw Object.assign(new Error("inaccessible environment"), {
              code: "EACCES",
            });
          },
        });
      },
    },
  );
  const dispatch = {
    id: REVIEWER_SESSION,
    expectedRevision: checkpoint.revision,
  };
  const resumed = await runner.resume({
    ...request.arguments,
    dispatch,
    expectedRuntimeCompatibility: DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
  });
  assert.equal(resumed.run.runId, run.runId);
  assert.equal(resumed.run.pause.reason, "output_exhausted");
  assert.equal(continued, true);
  const history = await replacement.loadRunHistory(run.runId);
  const retirement = history.events.find(
    ({ activity }) =>
      activity?.phase === "execution" && activity.kind === "stopped",
  );
  assert.ok(retirement);
  const unchanged = ({ revision, updatedAt, executionProcess, ...state }) =>
    state;
  assert.deepEqual(unchanged(retirement.state), unchanged(checkpoint));
  assert.equal(retirement.state.executionProcess, null);
  assert.deepEqual(retirement.state.counters, accepted.counters);
  assert.deepEqual(retirement.state.hashes, accepted.hashes);
  assert.deepEqual(retirement.state.pipelineState, accepted.pipelineState);
  assert.equal(
    await readFile(join(fixture.projectPath, "feature.js"), "utf8"),
    "export const value = 2;\n",
  );
  assert.equal(
    history.events.filter(
      ({ activity }) =>
        activity?.phase === "execution" && activity.kind === "stopped",
    ).length,
    1,
  );
  assert.deepEqual(await replacement.readAction(request), intent);
  assert.equal(
    (await replacement.inspectRecoveryDispatch(run.runId, dispatch)).ready,
    true,
  );
  await git.assertUnchanged(repository);
});

test("migrates legacy authoring line targets under the lease without configuration reload", async (t) => {
  const fixture = await createFixture(t);
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const delegate = createAdapter();
  const initialRunner = runnerFor(
    fixture,
    { codex: delegate },
    { runStore: store },
  );
  const prepared = await initialRunner.create({
    pipelineId: "plan-authoring",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  });
  const statePath = join(prepared.directoryPath, "state.json");
  const eventsPath = join(prepared.directoryPath, "events.jsonl");
  const state = JSON.parse(await readFile(statePath, "utf8"));
  const events = (await readFile(eventsPath, "utf8"))
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line));
  for (const legacy of [state, ...events.map((event) => event.state)]) {
    legacy.pipelineStateVersion = 3;
    legacy.runtimeCompatibility.runnerVersion = 1;
    delete legacy.pipelineState.settings.preferredCommitLineLimit;
    delete legacy.pipelineState.pendingClarificationAppend;
  }
  await writeFile(statePath, `${JSON.stringify(state)}\n`);
  await writeFile(
    eventsPath,
    `${events.map((event) => JSON.stringify(event)).join("\n")}\n`,
  );
  const before = await Promise.all([readFile(statePath), readFile(eventsPath)]);
  const runner = createRunner({
    adapters: {
      codex: {
        ...delegate,
        async run(request) {
          const saved = await store.loadRun(prepared.run.runId);
          assert.equal(await store.runIsLeased(prepared.run.runId), true);
          assert.equal(
            saved.pipelineStateVersion,
            prepared.run.pipelineStateVersion,
          );
          assert.equal(
            saved.pipelineState.settings.preferredCommitLineLimit,
            900,
          );
          return delegate.run(request);
        },
      },
    },
    clarifications: createClarificationService({ interactive: false }),
    git: createGitService(),
    runStore: store,
    async loadConfiguration() {
      throw new Error("Migration reloaded configuration.");
    },
  });
  const lease = await store.acquireRunLease(prepared.run.runId);
  try {
    const status = await runner.status(prepared.run.runId);
    assert.equal(
      status.run.pipelineState.settings.preferredCommitLineLimit,
      900,
    );
    await assert.rejects(runner.resume({ runId: prepared.run.runId }), {
      code: "ERR_RUN_LEASED",
    });
    assert.deepEqual(
      await Promise.all([readFile(statePath), readFile(eventsPath)]),
      before,
    );
  } finally {
    await lease.release();
  }
  const completed = await runner.resume({ runId: prepared.run.runId });
  assert.equal(completed.run.pipelineState.workflowState, "DONE");
  const persistedEvents = (await readFile(eventsPath, "utf8"))
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.equal(persistedEvents[1].activity.kind, "migrated");
  assert.equal(
    persistedEvents[1].state.pipelineState.settings.preferredCommitLineLimit,
    900,
  );
});

test("migrates a legacy runtime envelope under the run lease before resume", async (t) => {
  const fixture = await createFixture(t);
  const adapter = createAdapter();
  const activities = [];
  const runner = runnerFor(fixture, { codex: adapter }, { activities });
  const prepared = await runner.create({
    pipelineId: "plan-authoring",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  });
  await rewriteRunAsLegacy(prepared.directoryPath);

  const probeCount = adapter.probes.length;
  const callCount = adapter.calls.length;
  const legacyStatus = await runner.status(prepared.run.runId);
  assert.equal(adapter.probes.length, probeCount);
  assert.equal(adapter.calls.length, callCount);
  assert.ok(
    Object.values(legacyStatus.run.roles).every(
      ({ effort }) => effort === "current",
    ),
  );
  assert.equal(legacyStatus.run.schemaVersion, 1);
  assert.equal(legacyStatus.run.runtimeCompatibility, null);
  assert.deepEqual(legacyStatus.run.clientAttribution, {
    name: "agent_runner",
    title: "Agent Runner",
  });
  assert.equal(legacyStatus.run.revision, 1);

  const completed = await runner.resume({
    runId: prepared.run.runId,
    action: null,
  });
  assert.equal(completed.run.pipelineState.workflowState, "DONE");
  assert.equal(completed.run.schemaVersion, RUN_STATE_SCHEMA_VERSION);
  assert.deepEqual(completed.run.clientAttribution, {
    name: "agent_runner",
    title: "Agent Runner",
  });
  assert.equal(
    completed.run.runtimeCompatibility.runStateVersion,
    RUN_STATE_SCHEMA_VERSION,
  );
  assert.ok(
    activities.some(
      ({ actor, kind, phase }) =>
        actor === "runner" && kind === "migrated" && phase === "runtime",
    ),
  );
  const events = (
    await readFile(join(prepared.directoryPath, "events.jsonl"), "utf8")
  )
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.equal(events[0].schemaVersion, 1);
  assert.equal(events[1].activity.kind, "migrated");
});

test("rejects a detached runtime mismatch before touching a durable run", async (t) => {
  const fixture = await createFixture(t);
  const runner = runnerFor(fixture, { codex: createAdapter() });
  const prepared = await runner.create({
    pipelineId: "plan-authoring",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  });
  const statePath = join(prepared.directoryPath, "state.json");
  const eventsPath = join(prepared.directoryPath, "events.jsonl");
  const before = await Promise.all([
    readFile(statePath, "utf8"),
    readFile(eventsPath, "utf8"),
  ]);

  await assert.rejects(
    runner.resume({
      runId: prepared.run.runId,
      action: null,
      expectedRuntimeCompatibility: `${DETACHED_RUNTIME_COMPATIBILITY_TOKEN}-other`,
    }),
    (error) =>
      error instanceof RunnerError &&
      error.code === "ERR_RUNTIME_VERSION_SKEW" &&
      /restart the Agent Runner MCP server/u.test(error.message),
  );
  assert.deepEqual(
    await Promise.all([
      readFile(statePath, "utf8"),
      readFile(eventsPath, "utf8"),
    ]),
    before,
  );
});

test("prepares a durable run and submits identified input before continuation", async (t) => {
  const fixture = await createFixture(t);
  const adapter = createAdapter({ questionFirst: true });
  const runner = runnerFor(fixture, { codex: adapter });
  const input = {
    pipelineId: "plan-authoring",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  };

  const prepared = await runner.create(input, { runId: PREPARED_RUN });
  assert.equal(prepared.run.runId, PREPARED_RUN);
  assert.equal(prepared.run.pipelineState.workflowState, "CLARIFY");
  assert.equal(
    (await runner.status(PREPARED_RUN)).run.pipelineState.workflowState,
    "CLARIFY",
  );
  assert.equal(adapter.calls.length, 0);

  const paused = await runner.resume({ runId: PREPARED_RUN, action: null });
  assert.equal(paused.run.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.deepEqual(paused.run.pause.inputRequest.questions, [
    {
      id: "q1",
      question: "Which behavior is required?",
      options: [],
      rationale: "The answer changes the commit plan.",
    },
  ]);
  const response = {
    runId: PREPARED_RUN,
    requestId: paused.run.pause.inputRequest.id,
    expectedRevision: paused.run.revision,
    answers: [{ questionId: "q1", answer: "Use behavior A exactly." }],
  };
  const preview = await runner.previewInput(response);
  const submitted = await runner.submitInput({
    ...response,
    responseHash: preview.responseHash,
  });
  assert.equal(
    submitted.run.pause.inputResponse.transcriptHash,
    preview.responseHash,
  );

  const completed = await runner.resume({ runId: PREPARED_RUN, action: null });
  assert.equal(completed.run.pipelineState.workflowState, "DONE");
  assert.match(
    await readFile(join(fixture.taskPath, "clarifications.md"), "utf8"),
    /### A1\n\nUse behavior A exactly\./u,
  );
});

test("resumes plan execution from its durable trusted-command snapshot", async (t) => {
  const fixture = await createFixture(t);
  await writeFile(
    join(fixture.projectPath, ".gitignore"),
    "/LOCAL_ARTIFACTS/\n",
  );
  await writeFile(
    join(fixture.projectPath, "source.js"),
    "export const value = 1;\n",
  );
  await writeFile(join(fixture.taskPath, "plan.md"), PLAN);
  await executeFile("git", [
    "-C",
    fixture.projectPath,
    "config",
    "user.name",
    "Test",
  ]);
  await executeFile("git", [
    "-C",
    fixture.projectPath,
    "config",
    "user.email",
    "test@example.com",
  ]);
  await executeFile("git", ["-C", fixture.projectPath, "add", "."]);
  await executeFile("git", [
    "-C",
    fixture.projectPath,
    "commit",
    "-qm",
    "test: fixture",
  ]);
  const configuration = {
    schemaVersion: 1,
    defaultBackend: "codex",
    trustedCommandTimeoutMs: 12_345,
    trustedCommands: {
      "service-check": {
        command: "npm run test:service",
        executable: "npm",
        arguments: ["run", "test:service"],
        capabilities: { sourceProjection: true },
      },
    },
    pipelines: {
      "plan-execution": {
        trustedChecks: ["service-check"],
        automaticCommitSplitting: false,
        commitSizeAssessmentMultiplier: 4,
      },
    },
  };
  let configurationLoads = 0;
  const trustedPreflights = [];
  const trustedValidation = {
    async execute() {
      throw new Error("Trusted validation unexpectedly executed.");
    },
    async preflight(options) {
      trustedPreflights.push(options);
    },
  };
  const runStore = createRunStore({ stateRoot: fixture.stateRoot });
  const adapter = {
    async probe() {
      return {
        version: "fake-1.0.0",
        structuredOutput: true,
        readOnly: true,
        autonomousWrite: true,
        gitMetadataWriteBlocked: true,
        workspaceWrite: true,
        localCommit: true,
        remoteWriteBlocked: true,
        nativeSessionContinuation: true,
        nativeSessionFork: true,
      };
    },
    async run(request) {
      return {
        output: "structured",
        structured: {
          status: "PLAN_REVISION_REQUIRED",
          stepAssessment: requestedStepAssessment(request),
          questions: [],
          reason: "The durable test intentionally stops before bootstrap.",
          question: "",
          options: [],
          whyBlocked: "",
          evidence: ["No provider continuation is required."],
        },
        sessionId: PLANNER_SESSION,
      };
    },
  };
  const firstRunner = createRunner({
    adapters: { codex: adapter },
    clarifications: createClarificationService({ interactive: false }),
    git: createGitService(),
    async loadConfiguration() {
      configurationLoads += 1;
      return parseRunnerConfiguration(JSON.stringify(configuration));
    },
    runStore,
    trustedValidation,
  });
  const prepared = await firstRunner.create(
    {
      pipelineId: "plan-execution",
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      proactiveClarification: false,
      roleOverrides: {},
      sourceSession: null,
    },
    { runId: PREPARED_RUN },
  );
  const durableSnapshot = prepared.run.pipelineState.trustedValidation;
  const frozenSettings = prepared.run.pipelineState.settings;
  assert.equal(frozenSettings.automaticCommitSplitting, false);
  assert.equal(frozenSettings.commitSizeAssessmentMultiplier, 4);
  assert.equal(prepared.run.pipelineState.commitSizeAssessment.eligible, false);
  assert.equal(durableSnapshot.schemaVersion, 4);
  assert.equal(durableSnapshot.timeoutMs, 12_345);
  assert.deepEqual(durableSnapshot.commands[0].capabilities, {
    sourceProjection: true,
  });
  assert.equal(configurationLoads, 1);

  const resumed = await createRunner({
    adapters: { codex: adapter },
    clarifications: createClarificationService({ interactive: false }),
    git: createGitService(),
    async loadConfiguration() {
      throw new Error("Resume reloaded runner configuration.");
    },
    runStore,
    trustedValidation,
  }).resume({ runId: PREPARED_RUN, action: null });

  assert.equal(resumed.run.pause.reason, "plan_revision_required");
  assert.deepEqual(
    resumed.run.pipelineState.trustedValidation,
    durableSnapshot,
  );
  assert.deepEqual(resumed.run.pipelineState.settings, frozenSettings);
  assert.equal(resumed.run.pipelineState.commitSizeAssessment.eligible, false);
  assert.equal(configurationLoads, 1);
  assert.deepEqual(trustedPreflights, [
    {
      projectPath: fixture.projectPath,
      workspacePolicy: undefined,
      snapshot: durableSnapshot,
      storageForbiddenPaths: [
        fixture.projectPath,
        fixture.taskPath,
        runStore.rootPath,
      ],
    },
    {
      projectPath: fixture.projectPath,
      workspacePolicy: undefined,
      snapshot: durableSnapshot,
      storageForbiddenPaths: [
        fixture.projectPath,
        fixture.taskPath,
        runStore.rootPath,
      ],
    },
  ]);
});

test("unavailable trusted capabilities persist early pauses and retry frozen requests before providers", async (t) => {
  for (const pipelineId of ["plan-execution", "polishing"]) {
    await t.test(pipelineId, async (t) => {
      const fixture = await createFixture(t);
      await writeFile(
        join(fixture.projectPath, ".gitignore"),
        "/LOCAL_ARTIFACTS/\n",
      );
      await writeFile(
        join(fixture.projectPath, "source.js"),
        "export const value = 1;\n",
      );
      await writeFile(join(fixture.taskPath, "plan.md"), PLAN);
      await executeFile("git", [
        "-C",
        fixture.projectPath,
        "config",
        "user.name",
        "Test",
      ]);
      await executeFile("git", [
        "-C",
        fixture.projectPath,
        "config",
        "user.email",
        "test@example.com",
      ]);
      await executeFile("git", ["-C", fixture.projectPath, "add", "."]);
      await executeFile("git", [
        "-C",
        fixture.projectPath,
        "commit",
        "-qm",
        "test: fixture",
      ]);
      if (pipelineId === "polishing")
        await writeFile(
          join(fixture.projectPath, "source.js"),
          "export const value = 2;\n",
        );
      const configuration = {
        schemaVersion: 1,
        defaultBackend: "codex",
        trustedCommands: {
          build: {
            command: "npm run build",
            executable: "npm",
            arguments: ["run", "build"],
            capabilities: { scratch: true },
          },
        },
        pipelines: { [pipelineId]: { trustedChecks: ["build"] } },
      };
      let unavailable = true;
      let providerCalls = 0;
      let loads = 0;
      const requests = [];
      const adapter = {
        async probe() {
          providerCalls += 1;
          return {
            version: "fake-1.0.0",
            structuredOutput: true,
            readOnly: true,
            autonomousWrite: true,
            gitMetadataWriteBlocked: true,
            workspaceWrite: true,
            localCommit: true,
            remoteWriteBlocked: true,
            nativeSessionContinuation: true,
            nativeSessionFork: true,
          };
        },
        async run(request) {
          providerCalls += 1;
          if (request.prompt.startsWith("Validate the proposed context"))
            return {
              structured: { stepAssessment: requestedStepAssessment(request) },
              sessionId: PLANNER_SESSION,
            };
          return {
            output: "structured",
            sessionId: PLANNER_SESSION,
            structured: {
              status: "PRODUCT_DECISION_REQUIRED",
              ...(request.schema.properties.stepAssessment
                ? { stepAssessment: requestedStepAssessment(request) }
                : {}),
              questions: [],
              reason: "",
              question: "Which behavior should the fixture implement?",
              options: [],
              whyBlocked: "The fixture intentionally stops at clarification.",
              evidence: ["The fixture task leaves behavior unspecified."],
            },
          };
        },
      };
      const trustedValidation = {
        async preflight({ snapshot }) {
          requests.push(snapshot);
          if (unavailable)
            throw Object.assign(new Error("Unavailable fixture capability"), {
              code: "ERR_TRUSTED_VALIDATION_CAPABILITY_UNAVAILABLE",
            });
        },
        async execute() {
          assert.fail("Preflight must not execute checks.");
        },
      };
      const runStore = createRunStore({ stateRoot: fixture.stateRoot });
      const open = () =>
        createRunner({
          adapters: { codex: adapter },
          clarifications: createClarificationService({ interactive: false }),
          trustedValidation,
          runStore,
          async loadConfiguration() {
            loads += 1;
            assert.equal(loads, 1);
            return parseRunnerConfiguration(JSON.stringify(configuration));
          },
        });
      const runner = open();
      const input = {
        pipelineId,
        projectPath: fixture.projectPath,
        taskPath: fixture.taskPath,
        proactiveClarification: false,
        roleOverrides: {},
        sourceSession: null,
      };
      const blocked =
        pipelineId === "plan-execution"
          ? await runner.run(input)
          : await runner.create(input);
      assert.equal(blocked.run.pause.reason, "environment_blocked");
      assert.equal(blocked.run.pipelineState.preflightComplete, false);
      assert.equal(blocked.run.pipelineState.repositoryBaseline, null);
      assert.equal(blocked.run.pipelineState.backendVersions, null);
      assert.deepEqual(blocked.run.hashes, {});
      assert.equal(providerCalls, 0);
      const runId = blocked.run.runId;
      await runner.status(runId);
      assert.equal(requests.length, 1);
      const retried = await open().resume({ runId });
      assert.equal(retried.run.pause.reason, "environment_blocked");
      assert.equal(providerCalls, 0);
      assert.equal(requests.length, 2);
      configuration.trustedCommands.build.capabilities = { cache: true };
      unavailable = false;
      const resumed = await open().resume({ runId });
      assert.equal(resumed.run.pause.reason, "product_decision_required");
      assert.ok(providerCalls > 0);
      assert.equal(loads, 1);
      assert.equal(requests.length, 3);
      for (const request of requests)
        assert.deepEqual(request, blocked.run.pipelineState.trustedValidation);
      assert.deepEqual(
        resumed.run.pipelineState.trustedValidation,
        blocked.run.pipelineState.trustedValidation,
      );
    });
  }
});

test("cold reconstruction retains event-local capability diagnostics without changing checkpoints", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  await writeFile(
    join(fixture.taskPath, "plan.md"),
    `${PLAN}\n\n## Commit 2: feat(test): add more behavior\n\nImplement more behavior.`,
  );
  const checkPath = "LOCAL_ARTIFACTS/fixture-check.js";
  const check = { id: "C1", command: `node ${checkPath}` };
  await mkdir(join(fixture.projectPath, "LOCAL_ARTIFACTS"));
  await writeFile(
    join(fixture.projectPath, checkPath),
    "process.exitCode = 0;\n",
  );
  const configuration = {
    ...RUNNER_CONFIGURATION,
    trustedCommands: {
      "fixture-check": {
        command: check.command,
        executable: process.execPath,
        arguments: [checkPath],
      },
    },
    pipelines: { "plan-execution": { trustedChecks: ["fixture-check"] } },
  };
  const durable = createRunStore({ stateRoot: fixture.stateRoot });
  const interruption = new Error(
    "Interrupted after preparing commit authority",
  );
  let interrupt = true;
  let consumedCheckpoint;
  // Interrupt once after durable commit preparation to retain pending effects.
  const store = {
    ...durable,
    async transitionRun(...args) {
      const next = await durable.transitionRun(...args);
      if (next.pipelineState.pendingCommit?.status === "consumed")
        consumedCheckpoint = next;
      if (
        interrupt &&
        next.pipelineState.currentStep === 2 &&
        next.pipelineState.pendingCommit?.status === "prepared"
      ) {
        interrupt = false;
        throw interruption;
      }
      return next;
    },
  };
  const delegate = createExecutionAdapter();
  let implementations = 0;
  const adapter = {
    ...delegate,
    async run(request) {
      const result = await delegate.run(request);
      if (request.schema === REPOSITORY_DISCOVERY_SCHEMA) {
        result.structured.result.requiredChecks = [check];
        result.structured.result.validationInfrastructure = [checkPath];
      }
      if (result.structured.checks !== undefined) {
        result.structured.requiredChecks = [check];
        result.structured.validationInfrastructure = [checkPath];
        result.structured.checks = [
          {
            checkId: check.id,
            command: check.command,
            status: "NOT_RUN",
            evidence: ["Reserved for the runner-trusted executor."],
          },
        ];
      }
      if (request.prompt.includes("Implement the changes described"))
        await writeFile(
          join(request.cwd, `part-${++implementations}.js`),
          "export const part = true;\n",
        );
      return result;
    },
  };
  const receipts = [];
  let now = 0n;
  const trusted = createTrustedValidationService({
    monotonicNow: () => (now += 1_000_000n),
    sandboxCommand: (command, { environment }) => ({ command, environment }),
    async runCommand(command, { preparationOnly, onNoLaunch }) {
      assert.equal(command.executable, process.execPath);
      assert.deepEqual(command.arguments, [checkPath]);
      if (preparationOnly) await onNoLaunch();
      return {
        status: "PASS",
        exitCode: 0,
        signal: null,
        timedOut: false,
        reason: "exit",
      };
    },
  });
  let runId;
  const trustedValidation = {
    ...trusted,
    async execute(options) {
      const receipt = await trusted.execute(options);
      receipts.push(receipt);
      return receipt;
    },
    // Refuse only the resumed COMMIT comparison, after the first commit,
    // the second step's receipts and its prepared authority are durable.
    async inspectRequirements(options) {
      const { pipelineState } = await store.loadRun(runId);
      if (pipelineState.pendingCommit?.status !== "prepared")
        return trusted.inspectRequirements(options);
      return {
        status: "BLOCKED",
        blockers: [
          {
            command: check.command,
            reason: "insufficient-authority",
          },
        ],
      };
    },
  };
  const runner = runnerFor(
    fixture,
    { codex: adapter },
    { configuration, runStore: store, trustedValidation },
  );
  ({
    run: { runId },
  } = await runner.create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  }));
  await assert.rejects(
    runner.resume({ runId, action: null }),
    (cause) => cause === interruption,
  );
  const paused = (await runner.resume({ runId, action: null })).run;
  assert.equal(paused.pause.code, "ERR_REQUIRED_CHECK_CAPABILITY_UNAVAILABLE");
  assert.equal(paused.pause.resumeState, "COMMIT");
  const { pendingCommit, completedCommits } = paused.pipelineState;
  assert.equal(pendingCommit.status, "prepared");
  assert.deepEqual(completedCommits, [
    (
      await executeFile("git", ["-C", fixture.projectPath, "rev-parse", "HEAD"])
    ).stdout.trim(),
  ]);
  assert.equal(receipts.length, 2);
  // Supply typed comparison evidence at the state boundary under test.
  const diagnostic = {
    schemaVersion: 1,
    blockers: [
      {
        checkIndex: 0,
        reason: "insufficient-authority",
        missingCapabilities: ["cache"],
        unmatchedArtifactDigests: ["b".repeat(64)],
        commandIdentityMismatch: false,
        omittedArtifactDigests: 0,
      },
    ],
    omittedBlockers: 0,
  };
  const typed = {
    ...paused.pause,
    capabilityDiagnostic: diagnostic,
    capabilityChecks: [{ checkIndex: 0, label: check.id }],
  };
  const lease = await durable.acquireRunLease(runId);
  let saved;
  try {
    saved = await durable.transitionRun(
      lease,
      { pause: typed },
      {
        activity: {
          actor: "runner",
          phase: "plan-execution",
          kind: "paused",
          message: "Required check capabilities are unavailable.",
        },
      },
    );
  } finally {
    await lease.release();
  }

  const cold = createRunStore({ stateRoot: fixture.stateRoot });
  const unused = () => assert.fail("Cold reconstruction must stay passive.");
  const { run } = await createRunner({
    adapters: { codex: { probe: unused, run: unused } },
    clarifications: createClarificationService({ interactive: false }),
    trustedValidation: {
      preflight: unused,
      inspectRequirements: unused,
      execute: unused,
    },
    runStore: cold,
    loadConfiguration: unused,
  }).status(runId);
  assert.deepEqual(run, saved);
  assert.deepEqual(run, {
    ...paused,
    revision: saved.revision,
    updatedAt: saved.updatedAt,
    pause: typed,
  });
  const { events } = await cold.loadRunHistory(runId);
  assert.deepEqual(
    events.map(({ state }) =>
      Object.hasOwn(state.pause ?? {}, "capabilityDiagnostic"),
    ),
    events.map(({ revision }) => revision === saved.revision),
  );
  // Historical revisions keep their own receipts and effect records.
  assert.deepEqual(
    events.find(({ revision }) => revision === paused.revision).state
      .pipelineState,
    paused.pipelineState,
  );
  const consumed = events.find(
    ({ revision }) => revision === consumedCheckpoint.revision,
  ).state;
  assert.deepEqual(consumed, consumedCheckpoint);
  assert.equal(consumed.pipelineState.pendingCommit.status, "consumed");
  for (const [step, { pipelineState }] of [consumed, run].entries()) {
    const receipt = receipts[step];
    const { finalizationResult, pendingCommit, trustedValidation } =
      pipelineState;
    assert.equal(pipelineState.currentStep, step + 1);
    assert.equal(finalizationResult.step, step + 1);
    assert.deepEqual(finalizationResult.checks, [
      {
        checkId: check.id,
        command: check.command,
        status: "PASS",
        executor: "runner",
        commandIdentity: trustedValidation.commands[0].identity,
        exitCode: 0,
        signal: null,
        timedOut: false,
        evidence: receipt.evidence,
      },
    ]);
    assert.equal(
      receipt.commandIdentity,
      trustedValidation.commands[0].identity,
    );
    assert.deepEqual(finalizationResult.validationInfrastructure, [checkPath]);
    assert.equal(
      receipt.validationInfrastructureFingerprint,
      pipelineState.validationInfrastructureFingerprint,
    );
    assert.equal(
      receipt.commandFingerprint,
      trustedValidation.commandFingerprint,
    );
    assert.equal(
      receipt.configurationFingerprint,
      trustedValidation.configurationFingerprint,
    );
    assert.deepEqual(
      {
        contentFingerprint: finalizationResult.fingerprint,
        validationInfrastructureFingerprint:
          finalizationResult.validationInfrastructureFingerprint,
        commandFingerprint: finalizationResult.trustedCommandFingerprint,
        configurationFingerprint:
          finalizationResult.trustedConfigurationFingerprint,
      },
      {
        contentFingerprint: receipt.contentFingerprint,
        validationInfrastructureFingerprint:
          receipt.validationInfrastructureFingerprint,
        commandFingerprint: receipt.commandFingerprint,
        configurationFingerprint: receipt.configurationFingerprint,
      },
    );
    assert.equal(
      receipt.contentFingerprint,
      pendingCommit.authorization.expectedContentFingerprint,
    );
  }
  const activities = [];
  for (let afterRevision = 0; afterRevision < saved.revision;) {
    const page = await cold.readPublicActivity(runId, { afterRevision });
    activities.push(...page.activities);
    afterRevision = page.cursor;
  }
  // Each activity projects only its own event's pause: the earlier real pause
  // saved no diagnostic and stays unknown.
  assert.equal(activities.at(-1).revision, saved.revision);
  assert.deepEqual(
    activities
      .filter((activity) => Object.hasOwn(activity, "capabilityDiagnostic"))
      .map(({ revision, capabilityDiagnostic, capabilityChecks }) => [
        revision,
        capabilityDiagnostic,
        capabilityChecks,
      ]),
    [
      [paused.revision, null, []],
      [saved.revision, diagnostic, [{ checkIndex: 0, label: check.id }]],
    ],
  );
});

test("submits input previewed from a compatible legacy run", async (t) => {
  const fixture = await createFixture(t);
  const runner = runnerFor(fixture, {
    codex: createAdapter({ questionFirst: true }),
  });
  const paused = await runner.run({
    pipelineId: "plan-authoring",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  });
  const legacy = await rewriteRunAsLegacy(paused.directoryPath);

  const response = {
    runId: paused.run.runId,
    requestId: paused.run.pause.inputRequest.id,
    expectedRevision: legacy.revision,
    answers: [{ questionId: "q1", answer: "Use behavior A exactly." }],
  };
  const preview = await runner.previewInput(response);
  await assert.rejects(
    runner.submitInput({
      ...response,
      expectedRevision: response.expectedRevision + 1,
      responseHash: preview.responseHash,
    }),
    (error) => error.code === "ERR_STALE_INPUT_REQUEST",
  );
  const unchanged = await runner.status(paused.run.runId);
  assert.equal(unchanged.run.schemaVersion, 1);
  assert.equal(unchanged.run.revision, legacy.revision);

  const submitted = await runner.submitInput({
    ...response,
    responseHash: preview.responseHash,
  });

  assert.equal(submitted.run.schemaVersion, RUN_STATE_SCHEMA_VERSION);
  assert.equal(submitted.run.revision, legacy.revision + 2);
  assert.equal(
    submitted.run.pause.inputResponse.transcriptHash,
    preview.responseHash,
  );
  const events = (
    await readFile(join(paused.directoryPath, "events.jsonl"), "utf8")
  )
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.equal(events.at(-2).activity.kind, "migrated");
  assert.equal(events.at(-1).activity.kind, "submitted");
});

test("rejects incompatible or unsupported source sessions before creating a run", async (t) => {
  const fixture = await createFixture(t);
  const adapter = createAdapter();
  const runner = runnerFor(fixture, { codex: adapter });

  await assert.rejects(
    runner.run({
      pipelineId: "plan-authoring",
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      roleOverrides: {
        planner: { backend: "codex" },
        reviewer: { backend: "codex" },
      },
      sourceSession: { backend: "claude", id: SOURCE_SESSION },
    }),
    (error) =>
      error instanceof RunnerError &&
      error.code === "ERR_SOURCE_BACKEND_MISMATCH",
  );

  const noForkRunner = runnerFor(fixture, {
    codex: createAdapter({ fork: false }),
  });
  await assert.rejects(
    noForkRunner.run({
      pipelineId: "plan-authoring",
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      roleOverrides: {},
      sourceSession: { backend: "codex", id: SOURCE_SESSION },
    }),
    (error) =>
      error instanceof RunnerError &&
      error.code === "ERR_UNSUPPORTED_SOURCE_SESSION",
  );

  assert.deepEqual(
    await readdir(join(fixture.stateRoot, "runs")).catch((error) => {
      if (error?.code === "ENOENT") {
        return [];
      }
      throw error;
    }),
    [],
  );
});

test("persists a trusted source profile and applies resolved turn preferences", async (t) => {
  const fixture = await createFixture(t);
  const adapter = createAdapter();
  const profileDirectory = join(fixture.workspace, "claude-profile");
  const runner = runnerFor(
    fixture,
    { claude: adapter },
    {
      configuration: {
        schemaVersion: 1,
        profiles: {
          "claude-primary": {
            backend: "claude",
            configDirectory: profileDirectory,
          },
        },
        pipelines: {
          "plan-authoring": {
            roles: { arbiter: { profile: "claude-primary" } },
          },
        },
      },
    },
  );

  const result = await runner.run({
    pipelineId: "plan-authoring",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    roleOverrides: {},
    executionOverrides: { model: "sonnet", contextSize: "200000" },
    sourceSession: {
      backend: "claude",
      id: SOURCE_SESSION,
      profile: "claude-primary",
    },
  });

  assert.equal(result.run.pipelineState.workflowState, "DONE");
  assert.equal(result.run.sessionLineage.sourceProfile, "claude-primary");
  assert.deepEqual(result.run.roles.planner, {
    backend: "claude",
    profile: profileDirectory,
    model: "sonnet",
    contextSize: "200000",
    effort: "current",
  });
  assert.deepEqual(adapter.probes, [
    {
      profile: profileDirectory,
      model: "sonnet",
      contextSize: "200000",
      effort: "current",
    },
  ]);
  assert.ok(
    adapter.calls.every(
      ({ profile, model, contextSize }) =>
        profile === profileDirectory &&
        model === "sonnet" &&
        contextSize === "200000",
    ),
  );
  assert.deepEqual(adapter.calls[0].session, {
    mode: "fork",
    id: SOURCE_SESSION,
  });
});

test("persists project overrides and blocks later configuration changes", async (t) => {
  const fixture = await createFixture(t);
  const adapter = createAdapter({ questionFirst: true });
  const projectConfigurationDirectory = join(
    fixture.projectPath,
    "LOCAL_ARTIFACTS",
  );
  const projectConfigurationPath = join(
    projectConfigurationDirectory,
    "agent-runner.json",
  );
  await Promise.all([
    mkdir(projectConfigurationDirectory),
    writeFile(join(fixture.projectPath, ".gitignore"), "/LOCAL_ARTIFACTS/\n"),
  ]);
  await writeFile(
    projectConfigurationPath,
    JSON.stringify({
      schemaVersion: 1,
      artifactRoot: "project-artifacts",
      defaultProfile: "codex-work",
      defaultModel: "project-model",
      defaultEffort: "high",
      pipelines: {
        "plan-authoring": {
          mode: "lazy",
          maxRevisionRounds: 4,
          preferredCommitLineLimit: 450,
          roles: { reviewer: { contextSize: "200000" } },
        },
      },
    }),
  );
  const configuration = {
    schemaVersion: 1,
    defaultBackend: "claude",
    defaultModel: "runner-model",
    profiles: {
      "codex-work": { backend: "codex", profile: "native-work" },
    },
    pipelines: {
      "plan-authoring": {
        maxRevisionRounds: 9,
        preferredCommitLineLimit: 700,
        roles: { reviewer: { model: "runner-reviewer" } },
      },
    },
  };
  const runner = runnerFor(fixture, { codex: adapter }, { configuration });

  const paused = await runner.run({
    pipelineId: "plan-authoring",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: { planner: { model: "cli-planner" } },
    settingOverrides: { mode: "independent" },
    sourceSession: null,
  });

  assert.equal(paused.run.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.deepEqual(paused.run.pipelineState.settings, {
    planKind: "commit",
    criteriaPath: null,
    sourceReferences: [],
    outputPaths: [],
    maxRevisionRounds: 4,
    mode: "independent",
    preferredCommitLineLimit: 450,
    stagnationWindowRounds: 3,
  });
  assert.equal(
    paused.run.pipelineState.pendingEdit.transcriptPath,
    join(fixture.taskPath, "clarifications.md"),
  );
  assert.deepEqual(paused.run.roles.planner, {
    backend: "codex",
    profile: "native-work",
    model: "cli-planner",
    contextSize: "current",
    effort: "high",
  });
  assert.deepEqual(paused.run.roles.reviewer, {
    backend: "codex",
    profile: "native-work",
    model: "project-model",
    contextSize: "200000",
    effort: "high",
  });
  assert.equal(
    paused.run.projectConfigurationProtection.path,
    projectConfigurationPath,
  );
  assert.match(
    paused.run.projectConfigurationProtection.contentHash,
    /^[a-f0-9]{64}$/u,
  );
  const preparedPolishing = await runner.create({
    pipelineId: "polishing",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  });
  assert.equal(
    preparedPolishing.run.pipelineState.artifactRoot,
    "project-artifacts",
  );

  await Promise.all([
    writeFile(
      projectConfigurationPath,
      '{"schemaVersion":1,"defaultEffort":"low"}\n',
    ),
    writeFile(
      join(fixture.taskPath, "clarifications.md"),
      `${await readFile(join(fixture.taskPath, "clarifications.md"), "utf8")}\nUse behavior A.\n`,
    ),
  ]);
  const completed = await runner.resume({
    runId: paused.run.runId,
    action: null,
  });

  assert.equal(completed.run.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.deepEqual(completed.run.pause, {
    reason: "project_configuration_changed",
    code: "ERR_PROJECT_CONFIGURATION_CHANGED",
  });
  assert.equal(
    (await runner.status(completed.run.runId)).run.pause.reason,
    "project_configuration_changed",
  );
  assert.deepEqual(completed.run.roles, paused.run.roles);
  assert.deepEqual(
    completed.run.pipelineState.settings,
    paused.run.pipelineState.settings,
  );
});

test("configuration drift cannot revive a canceled run", async (t) => {
  const fixture = await createFixture(t);
  const configurationDirectory = join(fixture.projectPath, "LOCAL_ARTIFACTS");
  const configurationPath = join(configurationDirectory, "agent-runner.json");
  await mkdir(configurationDirectory);
  await Promise.all([
    writeFile(join(fixture.projectPath, ".gitignore"), "/LOCAL_ARTIFACTS/\n"),
    writeFile(configurationPath, '{"schemaVersion":1}\n'),
  ]);
  const runner = runnerFor(fixture, { codex: createAdapter() });
  const created = await runner.create({
    pipelineId: "plan-authoring",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  });
  await runner.requestOperatorStop({
    runId: created.run.runId,
    kind: "cancel_requested",
    expectedRevision: created.run.revision,
    idempotencyKey: "cancel-before-configuration-drift",
  });
  const canceled = await runner.resume({
    runId: created.run.runId,
    action: null,
  });
  assert.equal(canceled.run.pipelineState.workflowState, "CANCELED");

  await writeFile(
    configurationPath,
    '{"schemaVersion":1,"artifactRoot":"changed"}\n',
  );
  await assert.rejects(
    runner.resume({ runId: created.run.runId, action: null }),
    { code: "ERR_RUN_CANCELED" },
  );
  const unchanged = await runner.status(created.run.runId);
  assert.equal(unchanged.run.pipelineState.workflowState, "CANCELED");
  assert.equal(unchanged.run.revision, canceled.run.revision);
});

test("guards project configuration after a representative provider turn", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const configurationDirectory = join(fixture.projectPath, "LOCAL_ARTIFACTS");
  const configurationPath = join(configurationDirectory, "agent-runner.json");
  await mkdir(configurationDirectory, { recursive: true });
  await writeFile(configurationPath, '{"schemaVersion":1}\n');
  const delegate = createExecutionAdapter();
  let calls = 0;
  const runner = runnerFor(fixture, {
    codex: {
      ...delegate,
      async run(request) {
        calls += 1;
        const response = await delegate.run(request);
        await writeFile(
          configurationPath,
          '{"schemaVersion":1,"artifactRoot":"changed"}\n',
        );
        return response;
      },
    },
  });

  const result = await runner.run({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  });

  assert.equal(calls, 1);
  assert.equal(result.run.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.deepEqual(result.run.pause, {
    reason: "project_configuration_changed",
    code: "ERR_PROJECT_CONFIGURATION_CHANGED",
  });
});

test("retains protected-configuration drift through stop reconciliation", async (t) => {
  const fixture = await operatorFixture(t, "plan-authoring");
  const configurationDirectory = join(fixture.projectPath, "LOCAL_ARTIFACTS");
  const configurationPath = join(configurationDirectory, "agent-runner.json");
  await mkdir(configurationDirectory, { recursive: true });
  await writeFile(configurationPath, '{"schemaVersion":1}\n');
  const entered = Promise.withResolvers();
  let releaseProvider;
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const runner = runnerFor(
    fixture,
    {
      codex: {
        ...createAdapter(),
        async run(request) {
          entered.resolve();
          return new Promise((resolve, reject) => {
            const onAbort = () => reject(request.signal.reason);
            releaseProvider = () => {
              request.signal.removeEventListener("abort", onAbort);
              reject(new Error("Test provider retired."));
            };
            request.signal.addEventListener("abort", onAbort, { once: true });
          });
        },
      },
    },
    { runStore: store },
  );
  const active = runner.run({
    pipelineId: "plan-authoring",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  });
  try {
    await Promise.race([
      entered.promise,
      active.then(() => {
        throw new Error("Run completed before the expected provider turn.");
      }),
    ]);
    await writeFile(
      configurationPath,
      '{"schemaVersion":1,"artifactRoot":"changed"}\n',
    );
    const [runId] = await readdir(join(fixture.stateRoot, "runs"));
    const current = (await runner.status(runId)).run;
    await runner.requestOperatorStop({
      runId: current.runId,
      kind: "pause_requested",
      expectedRevision: current.revision,
      idempotencyKey: "configuration-stop",
    });

    const stopped = (await active).run;
    assert.equal(stopped.pause.reason, "operator_paused");
    assert.deepEqual(stopped.pause.operatorResume.pause, {
      reason: "project_configuration_changed",
      code: "ERR_PROJECT_CONFIGURATION_CHANGED",
    });
    assert.equal(
      stopped.pause.operatorResume.workflowState,
      "WAITING_FOR_USER",
    );
    const resumed = await runner.resume({ runId: stopped.runId, action: null });
    assert.equal(resumed.run.pause.reason, "project_configuration_changed");
  } finally {
    releaseProvider?.();
    await active.catch(() => {});
  }
});

test("never reads an Agent Runner configuration file in the target repository", async (t) => {
  const fixture = await createFixture(t);
  await writeFile(
    join(fixture.projectPath, ".agent-runner.json"),
    '{"schemaVersion":99}\n',
  );
  const roleOverrides = {
    planner: { backend: "codex", model: "planner-model" },
    reviewer: { backend: "codex", model: "reviewer-model" },
    arbiter: { backend: "codex", model: "arbiter-model" },
  };
  const runner = createRunner({
    adapters: { codex: createAdapter() },
    clarifications: createClarificationService({ interactive: false }),
    git: createGitService(),
    loadConfiguration: configurationLoader(),
    runStore: createRunStore({ stateRoot: fixture.stateRoot }),
  });

  const result = await runner.run({
    pipelineId: "plan-authoring",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    roleOverrides,
    sourceSession: null,
  });

  assert.equal(result.run.pipelineState.workflowState, "DONE");
  assert.deepEqual(result.run.roles, {
    planner: {
      ...roleOverrides.planner,
      profile: "current",
      contextSize: "current",
      effort: "current",
    },
    reviewer: {
      ...roleOverrides.reviewer,
      profile: "current",
      contextSize: "current",
      effort: "current",
    },
    arbiter: {
      ...roleOverrides.arbiter,
      profile: "current",
      contextSize: "current",
      effort: "current",
    },
  });
});

test("releases a new run lease when activity delivery fails", async (t) => {
  const fixture = await createFixture(t);
  const runStore = createRunStore({ stateRoot: fixture.stateRoot });
  const deliveryError = new Error("Activity delivery failed.");
  const runner = createRunner({
    adapters: { codex: createAdapter() },
    clarifications: createClarificationService({ interactive: false }),
    git: createGitService(),
    loadConfiguration: configurationLoader(),
    onActivity() {
      throw deliveryError;
    },
    runStore,
  });

  await assert.rejects(
    runner.run({
      pipelineId: "plan-authoring",
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      roleOverrides: {},
      sourceSession: null,
    }),
    (error) => error === deliveryError,
  );

  const [runId] = await readdir(join(fixture.stateRoot, "runs"));
  const lease = await runStore.acquireRunLease(runId);
  await lease.release();
});

for (const stopKind of [null, "pause_requested", "cancel_requested"]) {
  test(`replacement preparation recovers durable restoration before ${stopKind ?? "dispatching only the active replacement"}`, async (t) => {
    const fixture = await operatorFixture(t, "plan-execution");
    let interrupted = false;
    let runId;
    let measurements = 0;
    let commits = 0;
    let agentTurns = 0;
    let requestedStop = false;
    const store = createRunStore({
      stateRoot: fixture.stateRoot,
      resolveStopBoundary,
      onPreservationBoundary({ phase }) {
        if (
          phase === (stopKind === null ? "restored" : "path-applied") &&
          !interrupted
        ) {
          interrupted = true;
          throw new Error("Restoration receipt interrupted");
        }
      },
    });
    const realGit = createGitService();
    const git = {
      ...realGit,
      async measureChanges(request) {
        const measured = await realGit.measureChanges(request);
        return {
          ...measured,
          changedLines: measurements++ === 0 ? 2701 : measured.changedLines,
        };
      },
    };
    const plan =
      "## Commit 1: feat(reader): add the reader\n\nAdd the reader.\n\n## Commit 2: feat(runtime): use the reader\n\nIntegrate the reader.\n";
    let generation = 0;
    function adapter() {
      const adapterGeneration = ++generation;
      const delegate = createExecutionAdapter();
      let session = 0;
      return {
        ...delegate,
        async run(request) {
          agentTurns++;
          const current = await store.loadRun(runId);
          if (
            !requestedStop &&
            request.access === "workspace-write" &&
            current.pipelineState.effectivePlanRevisions.revisions.at(-1)
              ?.accepted
          ) {
            requestedStop = true;
            await store.requestOperatorStop({
              runId,
              kind: "pause_requested",
              expectedRevision: current.revision,
              idempotencyKey: "replacement-boundary-stop",
              timing: "after-current-commit",
            });
          }
          const properties = request.schema?.properties;
          if (properties?.bindingFingerprint || properties?.preserves) {
            const review = properties.preserves !== undefined;
            const data = JSON.parse(
              (review
                ? /Proposed authority \(data\):\n([^\n]+)/u
                : /Assessment binding \(data\):\n([^\n]+)/u
              ).exec(request.prompt)[1],
            );
            return {
              sessionId: `refinement-${adapterGeneration}-${++session}`,
              structured: review
                ? {
                    fingerprint: data.fingerprint,
                    status: "CLEAN",
                    reason: "Requirements and checks are preserved.",
                    preserves: {
                      requirements: true,
                      dependencies: true,
                      laterSteps: true,
                      checks: true,
                      findings: true,
                    },
                  }
                : {
                    bindingFingerprint: data.bindingFingerprint,
                    decision: "SPLIT",
                    reason: "Introduce the reader before integration.",
                    replacementPlan: plan,
                  },
            };
          }
          if (request.access === "local-commit") commits++;
          const result = await delegate.run(request);
          if (request.prompt.includes("Implement the changes described")) {
            if (
              current.pipelineState.effectivePlanRevisions.revisions.length ===
              0
            )
              await writeFile(
                join(request.cwd, "future.js"),
                "export const integrated = true;\n",
              );
            else if (current.pipelineState.currentStep === 2) {
              assert.match(request.prompt, /Preserved unfinished work/u);
              await writeFile(
                join(request.cwd, "future.js"),
                "export const integrated = true;\n",
              );
            }
          }
          return {
            ...result,
            sessionId:
              request.session?.mode === "continue"
                ? request.session.id
                : `generation-${adapterGeneration}-${result.sessionId}`,
          };
        },
      };
    }
    const first = runnerFor(
      fixture,
      { codex: adapter() },
      { runStore: store, git },
    );
    ({
      run: { runId },
    } = await first.create({
      pipelineId: "plan-execution",
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      proactiveClarification: false,
      roleOverrides: {},
      sourceSession: null,
    }));
    await assert.rejects(
      first.resume({ runId, action: null }),
      /Restoration receipt interrupted/u,
    );
    assert.equal(commits, 0);
    const checkpoint = await store.loadRun(runId);
    assert.equal(
      checkpoint.pipelineState.replacementExecution.separations[0].phase,
      "restore",
    );
    if (stopKind === null)
      assert.equal(
        (await realGit.snapshot({ projectPath: fixture.projectPath })).clean,
        true,
      );
    if (stopKind !== null) {
      requestedStop = true;
      await store.requestOperatorStop({
        runId,
        kind: stopKind,
        expectedRevision: checkpoint.revision,
        idempotencyKey: "restoration-stop",
      });
    }
    const restarted = createRunStore({
      stateRoot: fixture.stateRoot,
      resolveStopBoundary,
    });
    const resumedRunner = runnerFor(
      fixture,
      { codex: adapter() },
      { runStore: restarted, git },
    );
    const beforeStopTurns = agentTurns;
    const paused = (await resumedRunner.resume({ runId, action: null })).run;
    if (stopKind !== null) {
      const canceled = stopKind === "cancel_requested";
      assert.equal(
        paused.pause.reason,
        canceled ? "operator_canceled" : "operator_paused",
      );
      assert.equal(
        paused.pipelineState.workflowState,
        canceled ? "CANCELED" : "WAITING_FOR_USER",
      );
      assert.equal(
        paused.pipelineState.replacementExecution.separations[0].phase,
        "ready",
      );
      assert.equal(paused.pipelineState.repositoryBaseline.clean, true);
      assert.equal(paused.stopRequest.reconciledRevision, paused.revision);
      assert.equal(commits, 0);
      assert.equal(agentTurns, beforeStopTurns);
      const preserved = await restarted.readPreservation(
        runId,
        paused.pipelineState.replacementExecution.separations[0].preservationId,
      );
      assert.ok(preserved.ready);
      if (!canceled) {
        const completed = (await resumedRunner.resume({ runId, action: null }))
          .run;
        assert.equal(
          completed.pipelineState.workflowState,
          "DONE",
          JSON.stringify(completed.pause),
        );
        assert.equal(commits, 2);
      }
      return;
    }
    assert.equal(
      paused.pause?.reason,
      "operator_paused",
      JSON.stringify(paused.pause),
    );
    assert.equal(paused.pipelineState.completedCommits.length, 2);
    assert.deepEqual(paused.stopRequest.settlement, {
      kind: "commit",
      commit: paused.pipelineState.completedCommits[1],
    });
    const completed = (await resumedRunner.resume({ runId, action: null })).run;
    assert.equal(
      completed.pipelineState.workflowState,
      "DONE",
      JSON.stringify(completed.pause),
    );
    assert.equal(commits, 2);
    assert.equal(completed.pipelineState.completedCommits.length, 2);
    const separation =
      completed.pipelineState.replacementExecution.separations[0];
    const saved = await restarted.readPreservation(
      runId,
      separation.preservationId,
      { includeSources: true },
    );
    assert.equal(saved.record.binding.revision, separation.captureRevision);
    assert.equal(
      await readFile(
        join(
          saved.source.blobDirectory,
          saved.changes.find(({ after }) => after.path === "future.js").after
            .hash,
        ),
        "utf8",
      ),
      "export const integrated = true;\n",
    );
  });
}
