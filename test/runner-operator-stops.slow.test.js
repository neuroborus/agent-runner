import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readlinkSync } from "node:fs";
import {
  cp,
  lstat,
  mkdir,
  readFile,
  readdir,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import test, { after, before } from "node:test";

import {
  createClarificationService,
  createGitService,
  createMcpControlPlane,
  createRunner,
  createRunStore,
  createTrustedValidationService,
  DETACHED_RUNTIME_COMPATIBILITY_ENV,
  DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
  DETACHED_STOP_CHECKPOINT_ENV,
  main,
} from "../src/index.js";
import { spawnOwnedProcess } from "../src/platform/index.js";
import {
  CODEX_STORAGE_IDENTITY,
  CodexAdapterError,
} from "../src/agents/index.js";
import { CLAUDE_STORAGE_IDENTITY } from "../src/agents/claude/index.js";
import { resolveStopBoundary } from "../src/pipeline-registry.js";
import {
  CHECK_AND_FIX_SCHEMA,
  CANDIDATE_CLEAN_CONFIRM_SCHEMA,
  CANDIDATE_REVIEW_SCHEMA,
  FINALIZATION_SCHEMA,
  FINDING_RECOVERY_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  REVIEW_SCHEMA,
} from "../pipelines/plan-execution/src/schemas.js";
import {
  checkAndFix,
  cleanConfirmation,
  resolution,
  reviewFindings,
} from "../pipelines/plan-execution/test/support/index.js";
import {
  appendReadFailure,
  clarificationAppendFixture,
  configurationLoader,
  createAdapter,
  createExecutionAdapter,
  executeFile,
  operatorFixture,
  PLAN,
  PREPARED_RUN,
  requestedStepAssessment,
  runnerFor,
  RUNNER_CONFIGURATION,
  SOURCE_SESSION,
  strandedPreWorkOwner,
} from "./support/index.js";

import { availabilityFailure } from "./support/availability.js";
import {
  claudeRecoveryProviders,
  provingTopology,
} from "./support/claude-storage-evidence.js";
import {
  modelCatalogMiss,
  withModelCompletion,
} from "./support/model-catalog.js";

test("catalog commit misses renew only after a journaled pre-executor proof", async (t) => {
  for (const kind of [
    "proven",
    "without-receipt",
    "pre-journal-stop",
    "pre-journal-stop-after-availability",
    "post-journal-stop",
  ]) {
    const retried = kind === "pre-journal-stop-after-availability";
    const stops = kind.endsWith("-stop") || retried;
    const fixture = await operatorFixture(t, "plan-execution");
    let now = Date.now();
    const store = createRunStore({
      stateRoot: fixture.stateRoot,
      resolveStopBoundary,
      clock: () => new Date(now),
    });
    const adapter = createExecutionAdapter();
    const runRole = adapter.run.bind(adapter);
    const authorizations = [];
    const missAt = retried ? 2 : 1;
    let raced = false;
    adapter.run = async (request) => {
      if (request.access === "local-commit") {
        authorizations.push(request.authorizationId);
        if (retried && authorizations.length === 1)
          throw availabilityFailure({ commit: true });
        if (authorizations.length === missAt) throw modelCatalogMiss(request);
      }
      const response = await runRole(request);
      return kind === "without-receipt"
        ? response
        : withModelCompletion(response, request);
    };
    const runStore = {
      ...store,
      async transitionRun(lease, patch, options) {
        if (
          !stops ||
          raced ||
          patch.pipelineState?.pendingCommit?.preEffectRejection?.catalog ===
            undefined
        )
          return store.transitionRun(lease, patch, options);
        raced = true;
        const journaled = kind === "post-journal-stop";
        const run = journaled
          ? await store.transitionRun(lease, patch, options)
          : await store.loadRun(lease.runId);
        await store.requestOperatorStop({
          runId: run.runId,
          kind: "pause_requested",
          expectedRevision: run.revision,
          idempotencyKey: "catalog-proof-race",
        });
        if (journaled)
          throw new Error("Owner interrupted after proof publication.");
        return store.transitionRun(lease, patch, options);
      },
    };
    const adapters = { codex: adapter };
    const runner = createRunner({
      adapters,
      availabilityClock: () => now,
      availabilityWait: async (delay) => {
        now += delay;
      },
      clarifications: createClarificationService({ interactive: false }),
      loadConfiguration: configurationLoader(),
      runStore,
    });
    const { run: created } = await runner.create({
      pipelineId: "plan-execution",
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      roleOverrides: { worker: { model: "worker-model" } },
    });
    const { runId } = created;
    const { run: paused } = await runner.resume({ runId });
    const cold = runnerFor(fixture, adapters, { runStore: store });
    assert.equal(authorizations.length, missAt);
    assert.equal(new Set(authorizations).size, missAt);
    assert.equal(paused.pipelineState.completedCommits.length, 0);
    if (stops) assert.equal(raced, true);
    if (kind === "proven" || kind === "post-journal-stop") {
      const retry = stops ? (await cold.resume({ runId })).run : paused;
      assert.equal(retry.pause.reason, "backend_unavailable");
      assert.equal(retry.pipelineState.pendingCommit, null);
      assert.equal(authorizations.length, 1);
      const done = (await cold.resume({ runId })).run;
      assert.equal(done.pipelineState.completedCommits.length, 1);
      assert.equal(authorizations.length, 2);
    } else {
      assert.equal(
        paused.pause.reason,
        stops ? "operator_paused" : "commit_failed",
      );
      assert.equal(paused.pipelineState.pendingCommit.status, "consumed");
      assert.equal(
        paused.pipelineState.pendingCommit.authorization.id,
        authorizations.at(-1),
      );
      assert.equal(paused.pipelineState.pendingCommit.preEffectRejection, null);
      if (stops) await cold.resume({ runId });
      const verified = (await cold.resume({ runId })).run;
      assert.equal(verified.pipelineState.pendingCommit.status, "consumed");
      assert.equal(verified.pipelineState.completedCommits.length, 0);
      assert.equal(authorizations.length, missAt);
    }
  }
});

test("operator stop after a writable catalog miss retains the original candidate on drift", async (t) => {
  for (const pipelineId of ["plan-execution", "polishing"]) {
    const implementing = pipelineId === "plan-execution";
    const fixture = await operatorFixture(t, pipelineId);
    const store = createRunStore({ stateRoot: fixture.stateRoot });
    const adapter = createExecutionAdapter();
    const runRole = adapter.run.bind(adapter);
    adapter.run = async (request) => {
      if (
        !implementing &&
        request.prompt.includes("Review the complete current change set")
      ) {
        return {
          structured: {
            status: "FINDINGS",
            findings: [
              {
                id: "R1",
                file: "source.js",
                problem: "The candidate needs a repair.",
                reason: "The repair is required by the task.",
                suggestedAction: "Add the repair.",
              },
            ],
            question: "",
            options: [],
            whyBlocked: "",
            evidence: [],
          },
          sessionId: request.session?.id ?? "review-session",
        };
      }
      if (
        request.access === "workspace-write" &&
        request.prompt.includes(
          implementing
            ? "Implement the changes described"
            : "Resolve every current blocker",
        )
      )
        throw modelCatalogMiss(request);
      return runRole(request);
    };
    let beforeStop;
    const runStore = {
      ...store,
      async recordObservationBatch(lease, identity, records, options) {
        const run = await store.recordObservationBatch(
          lease,
          identity,
          records,
          options,
        );
        if (options.status === "failed") {
          beforeStop = run;
          await writeFile(
            join(fixture.projectPath, "concurrent.txt"),
            "drift\n",
          );
          await store.requestOperatorStop({
            runId: run.runId,
            kind: "pause_requested",
            expectedRevision: run.revision,
            idempotencyKey: "stop-after-catalog-miss",
          });
        }
        return run;
      },
    };
    const { run: stopped } = await runnerFor(
      fixture,
      { codex: adapter },
      { runStore },
    ).run({
      pipelineId,
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      roleOverrides: { worker: { model: "worker-model" } },
    });
    assert.ok(beforeStop, pipelineId);
    assert.equal(
      beforeStop.activeTurn.phase,
      implementing ? "implement" : "resolve-findings",
    );
    assert.equal(stopped.pause.reason, "operator_paused");
    assert.equal(
      stopped.pause.operatorResume.pause?.code,
      "ERR_MODEL_CATALOG_WORKSPACE_CHANGED",
    );
    assert.equal(stopped.activeTurn, null);
    assert.deepEqual(stopped.counters, beforeStop.counters);
    const reservation = implementing
      ? "writableResult"
      : "resolutionCorrection";
    for (const field of [reservation, "repositoryBaseline", "findings"]) {
      assert.deepEqual(
        stopped.pipelineState[field],
        beforeStop.pipelineState[field],
      );
    }
  }
});

const checkpointCleanups = [];

for (const [pipelineId, kind, boundary] of [
  ["plan-execution", "pause_requested", "prior"],
  ["polishing", "cancel_requested", "result"],
]) {
  test(`cold clarification append ${pipelineId} stop only verifies ${boundary} bytes`, async (t) => {
    const f = await clarificationAppendFixture(t, pipelineId, {
      mode: "combined",
    });
    const service = createClarificationService({ interactive: false });
    const initial = f.open({
      clarifications: {
        ...service,
        async appendQuestionRound(options) {
          if (boundary === "prior")
            return service.appendQuestionRound({
              ...options,
              async persistAppend(proof) {
                await options.persistAppend(proof);
                throw appendReadFailure();
              },
            });
          await service.appendQuestionRound(options);
          throw appendReadFailure();
        },
      },
    });
    const runId = (await initial.runner.create(f.input)).run.runId;
    const interrupted = (await initial.runner.resume({ runId })).run;
    assert.equal(interrupted.pause.reason, "clarification_append_interrupted");
    const bytes = await f.transcript(interrupted);
    const cold = f.open({
      clarifications: {
        ...service,
        appendQuestionRound() {
          assert.fail("Stop reconciliation cannot append");
        },
        prepareEdit() {
          assert.fail("Stop reconciliation cannot authorize an editor");
        },
        openEditor() {
          assert.fail("Stop reconciliation cannot open an editor");
        },
        acceptEdit() {
          assert.fail("Stop reconciliation cannot accept answers");
        },
      },
    });
    const receipt = await cold.store.requestOperatorStop({
      runId,
      kind,
      expectedRevision: interrupted.revision,
      idempotencyKey: "stop-pending-append",
    });
    const stopped = (await cold.runner.resume({ runId })).run;
    assert.equal(
      stopped.pause.reason,
      kind === "pause_requested" ? "operator_paused" : "operator_canceled",
    );
    assert.deepEqual(
      stopped.pipelineState.pendingClarificationAppend,
      interrupted.pipelineState.pendingClarificationAppend,
    );
    assert.equal(stopped.pipelineState.pendingEdit, null);
    assert.equal(stopped.counters.clarificationRounds, 0);
    assert.equal(stopped.stopRequest.reconciledRevision, stopped.revision);
    assert.equal(await f.transcript(stopped), bytes);
    const delayed = (
      await cold.runner.resume({
        runId,
        stopCheckpointRevision: receipt.expectedRevision,
        expectedRuntimeCompatibility: DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
      })
    ).run;
    assert.deepEqual(delayed, stopped);
    assert.equal(await f.transcript(delayed), bytes);
    assert.equal(f.calls.length, 1);
  });
}
const POLISHING_TRUSTED_CONFIGURATION = {
  ...RUNNER_CONFIGURATION,
  trustedCommands: {
    hygiene: {
      command: "git diff --check HEAD",
      executable: "git",
      arguments: ["diff", "--check", "HEAD"],
    },
  },
  pipelines: { polishing: { trustedChecks: ["hygiene"] } },
};
const RECOVERED_FINALIZATION_SESSION = "recovered-finalization-session";
let executionLifecycle;
let polishingLifecycle;

async function removeCopiedLeases(directoryPath) {
  const entries = await readdir(directoryPath, { withFileTypes: true });
  await Promise.all(
    entries.map(async (entry) => {
      const path = join(directoryPath, entry.name);
      if (entry.isDirectory()) {
        await removeCopiedLeases(path);
      } else if ([".lease", ".lease-reclaiming"].includes(entry.name)) {
        await rm(path, { force: true });
      }
    }),
  );
}

async function createCheckpointFixture(pipelineId) {
  return operatorFixture(
    { after: (cleanup) => checkpointCleanups.push(cleanup) },
    pipelineId,
  );
}

async function captureCheckpoint(fixture, store, runId, name, validate) {
  const directory = join(fixture.workspace, "checkpoints", name);
  const projectSnapshot = join(directory, "project");
  const stateSnapshot = join(directory, "state");
  validate(await store.loadRun(runId));
  await mkdir(directory, { recursive: true });
  await Promise.all([
    cp(fixture.projectPath, projectSnapshot, { recursive: true }),
    cp(fixture.stateRoot, stateSnapshot, { recursive: true }),
  ]);
  await removeCopiedLeases(stateSnapshot);
  return {
    async restore() {
      await Promise.all([
        rm(fixture.projectPath, { recursive: true, force: true }),
        rm(fixture.stateRoot, { recursive: true, force: true }),
      ]);
      await Promise.all([
        cp(projectSnapshot, fixture.projectPath, { recursive: true }),
        cp(stateSnapshot, fixture.stateRoot, { recursive: true }),
      ]);
      validate(
        await createRunStore({ stateRoot: fixture.stateRoot }).loadRun(runId),
      );
      return { ...fixture, runId };
    },
  };
}

async function createExecutionLifecycle() {
  const fixture = await createCheckpointFixture("plan-execution");
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const git = createGitService();
  const delegate = createExecutionAdapter();
  const checkpoints = {};
  let runId;
  const runner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run(request) {
          if (
            request.access === "workspace-write" &&
            checkpoints.implementation === undefined
          )
            checkpoints.implementation = await captureCheckpoint(
              fixture,
              store,
              runId,
              "implementation",
              (run) => {
                assert.equal(run.pipelineState.workflowState, "IMPLEMENT");
                assert.notEqual(run.activeTurn, null);
              },
            );
          return delegate.run(request);
        },
      },
    },
    {
      runStore: {
        ...store,
        async startAgentTurn(lease, turn, options) {
          if (
            turn.phase === "implement" &&
            checkpoints.preImplementation === undefined
          )
            checkpoints.preImplementation = await captureCheckpoint(
              fixture,
              store,
              runId,
              "pre-implementation",
              (run) => {
                assert.equal(run.pipelineState.workflowState, "IMPLEMENT");
                assert.equal(
                  run.pipelineState.writableResult.stage,
                  "prepared",
                );
                assert.equal(run.activeTurn, null);
              },
            );
          return store.startAgentTurn(lease, turn, options);
        },
      },
      git: {
        ...git,
        async prepareCommit(options) {
          return git.prepareCommit({
            ...options,
            persistPendingCommit: async (authorization) => {
              await options.persistPendingCommit(authorization);
              checkpoints.commit ??= await captureCheckpoint(
                fixture,
                store,
                runId,
                "commit",
                (run) => {
                  assert.equal(run.pipelineState.workflowState, "COMMIT");
                  assert.equal(
                    run.pipelineState.pendingCommit.status,
                    "prepared",
                  );
                },
              );
            },
          });
        },
      },
    },
  );
  runId = (
    await runner.create({
      pipelineId: "plan-execution",
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      proactiveClarification: false,
      roleOverrides: {},
      sourceSession: { backend: "codex", id: SOURCE_SESSION },
    })
  ).run.runId;
  const completed = (await runner.resume({ runId, action: null })).run;
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.notEqual(checkpoints.implementation, undefined);
  assert.notEqual(checkpoints.preImplementation, undefined);
  assert.notEqual(checkpoints.commit, undefined);
  return checkpoints;
}

async function createPolishingLifecycle() {
  const fixture = await createCheckpointFixture("polishing");
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const git = createGitService();
  const delegate = createExecutionAdapter();
  const checkpoints = {};
  let runId;
  const runner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run(request) {
          if (
            request.prompt.includes(
              "Run the complete project finalization procedure",
            ) &&
            checkpoints.validation === undefined
          )
            checkpoints.validation = await captureCheckpoint(
              fixture,
              store,
              runId,
              "validation",
              (run) => {
                assert.equal(run.pipelineState.workflowState, "FINALIZE");
                assert.notEqual(run.activeTurn, null);
                assert.equal(run.pipelineState.finalizationResult, null);
              },
            );
          const response = await delegate.run(request);
          if (
            request.prompt.includes(
              "Run the complete project finalization procedure",
            )
          ) {
            (
              response.structured.result ?? response.structured
            ).checks[0].status = "NOT_RUN";
          }
          return response;
        },
      },
    },
    {
      runStore: store,
      configuration: POLISHING_TRUSTED_CONFIGURATION,
      git: {
        ...git,
        async stagePolishingHandoff(options) {
          checkpoints.handoff ??= await captureCheckpoint(
            fixture,
            store,
            runId,
            "handoff",
            (run) => {
              assert.equal(run.pipelineState.workflowState, "HANDOFF");
              assert.notEqual(run.pipelineState.finalizedFingerprint, null);
            },
          );
          return git.stagePolishingHandoff(options);
        },
      },
      trustedValidation: {
        async preflight() {},
        async inspectRequirements() {
          return { status: "READY", blockers: [] };
        },
        async execute(request) {
          return {
            ...request.bindings,
            status: "PASS",
            commandIdentity: request.commandIdentity,
            exitCode: 0,
            signal: null,
            timedOut: false,
            evidence: ["Fixture trusted check passed."],
          };
        },
      },
    },
  );
  runId = (
    await runner.create({
      pipelineId: "polishing",
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      proactiveClarification: false,
      roleOverrides: {},
      sourceSession: null,
    })
  ).run.runId;
  const completed = (await runner.resume({ runId, action: null })).run;
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.notEqual(checkpoints.validation, undefined);
  assert.notEqual(checkpoints.handoff, undefined);
  return checkpoints;
}

before(async () => {
  executionLifecycle = await createExecutionLifecycle();
  polishingLifecycle = await createPolishingLifecycle();
});

after(async () => {
  await Promise.all(checkpointCleanups.map((cleanup) => cleanup()));
});

test("initial execution stop recovery settles before preflight despite a distinct stranded worktree owner", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const { store, olderRunId, input } = await strandedPreWorkOwner(fixture);
  const olderStop = (await store.loadRun(olderRunId)).stopRequest;
  const delegate = {
    ...createExecutionAdapter(),
    run: () => assert.fail("Pre-work settlement must not invoke an agent."),
  };
  let worktreeAcquisitions = 0;
  const runner = createRunner({
    adapters: { codex: delegate },
    clarifications: createClarificationService({ interactive: false }),
    git: createGitService(),
    loadConfiguration: configurationLoader(),
    runStore: {
      ...store,
      async acquireWorktreeLease(...args) {
        worktreeAcquisitions += 1;
        return store.acquireWorktreeLease(...args);
      },
    },
  });
  const created = await runner.create(input);
  await store.acquireRunLease(created.run.runId);
  await store.requestOperatorStop({
    runId: created.run.runId,
    kind: "cancel_requested",
    expectedRevision: created.run.revision,
    idempotencyKey: "initial-stop",
  });
  await assert.rejects(runner.resume({ runId: created.run.runId }), {
    code: "ERR_RUN_LEASED",
  });
  const recoveredStore = createRunStore({
    stateRoot: fixture.stateRoot,
    hostName: "stop-recovery-host",
    processId: 300,
    processIsAlive: (pid) => pid === 300,
    processIdentity: (pid) => ({
      bootId: SOURCE_SESSION,
      startTicks: String(pid),
    }),
  });
  const recoveredRunner = runnerFor(
    fixture,
    { codex: delegate },
    {
      runStore: {
        ...recoveredStore,
        async acquireWorktreeLease(...args) {
          worktreeAcquisitions += 1;
          return recoveredStore.acquireWorktreeLease(...args);
        },
      },
    },
  );
  const stopped = (
    await recoveredRunner.resume({
      runId: created.run.runId,
      action: null,
    })
  ).run;
  assert.equal(await recoveredStore.runLeaseOwnerIsLive(stopped.runId), false);
  assert.equal(stopped.pipelineState.workflowState, "CANCELED");
  assert.equal(stopped.stopRequest.reconciledRevision, stopped.revision);
  assert.deepEqual(stopped.stopRequest.settlement, {
    kind: "quiescent",
    commit: null,
  });
  assert.equal(stopped.pause.operatorResume.workflowState, "CLARIFY");
  assert.equal(stopped.pipelineState.preflightComplete, false);
  assert.equal(stopped.pipelineState.repositoryBaseline, null);
  assert.equal(stopped.pipelineState.clarificationPath, null);
  assert.equal(worktreeAcquisitions, 0);
  await assert.rejects(lstat(join(fixture.projectPath, "LOCAL_ARTIFACTS")), {
    code: "ENOENT",
  });
  assert.equal(
    await store.worktreeLeaseOwner(fixture.projectPath, stopped.runId),
    olderRunId,
  );
  assert.deepEqual((await store.loadRun(olderRunId)).stopRequest, olderStop);
  await assert.rejects(
    store.acquireWorktreeLease(fixture.projectPath, stopped.runId),
    (error) =>
      error.code === "ERR_WORKTREE_LEASED" &&
      error.message.includes(olderRunId) &&
      error.message.includes(stopped.runId),
  );
  await assert.rejects(runner.resume({ runId: stopped.runId }), {
    code: "ERR_RUN_CANCELED",
  });
  assert.deepEqual((await store.loadRun(stopped.runId)).pause, stopped.pause);
});

test("delayed detached stop child preserves settlement without resuming work", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const delegate = createExecutionAdapter();
  const runner = runnerFor(fixture, { codex: delegate }, { runStore: store });
  const { run } = await runner.create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
  });
  const stop = await store.requestOperatorStop({
    runId: run.runId,
    kind: "pause_requested",
    expectedRevision: run.revision,
    idempotencyKey: "delayed-pause",
  });
  const settled = (await runner.resume({ runId: run.runId })).run;
  const exitCode = await main(["resume", "--run", run.runId], {
    runner,
    environment: {
      [DETACHED_RUNTIME_COMPATIBILITY_ENV]:
        DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
      [DETACHED_STOP_CHECKPOINT_ENV]: String(stop.expectedRevision),
    },
    stdout: { write() {} },
    stderr: {
      write(message) {
        assert.fail(message);
      },
    },
  });
  assert.equal(exitCode, 2);
  assert.deepEqual(await store.loadRun(run.runId), settled);
  assert.equal(delegate.calls.length, 0);
});

test("non-quiescent stop recovery retains worktree exclusion and identifies the other owner", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const runner = runnerFor(fixture, { codex: createExecutionAdapter() });
  const created = await runner.create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: true,
    roleOverrides: {},
    sourceSession: null,
  });
  const paused = (await runner.resume({ runId: created.run.runId })).run;
  assert.equal(paused.pipelineState.preflightComplete, true);
  assert.notEqual(paused.pipelineState.clarificationPath, null);
  const { store, olderRunId } = await strandedPreWorkOwner(fixture);
  await store.requestOperatorStop({
    runId: paused.runId,
    kind: "cancel_requested",
    expectedRevision: paused.revision,
    idempotencyKey: "non-quiescent-stop",
  });
  const recovering = runnerFor(
    fixture,
    { codex: createExecutionAdapter() },
    { runStore: store },
  );
  await assert.rejects(
    recovering.resume({ runId: paused.runId }),
    (error) =>
      error.code === "ERR_WORKTREE_LEASED" &&
      error.message.includes(olderRunId) &&
      error.message.includes(paused.runId),
  );
  assert.equal(
    (await store.loadRun(paused.runId)).stopRequest.reconciledRevision,
    null,
  );
  assert.equal(
    await store.worktreeLeaseOwner(fixture.projectPath, paused.runId),
    olderRunId,
  );
  await assert.rejects(recovering.resume({ runId: paused.runId }), {
    code: "ERR_RUN_LEASED",
  });
});

test("operator pause aborts an active read-only turn and preserves its resume state", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const delegate = createExecutionAdapter();
  const started = Promise.withResolvers();
  let requests = 0;
  const runner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run(request) {
          requests += 1;
          started.resolve();
          return new Promise((resolve, reject) => {
            request.signal.addEventListener(
              "abort",
              () => reject(request.signal.reason),
              { once: true },
            );
          });
        },
      },
    },
    { runStore: store },
  );
  const prepared = await runner.create({
    pipelineId: "plan-execution",
    settingOverrides: { mode: "lazy" },
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  });
  const runId = prepared.run.runId;
  const executing = runner.resume({ runId, action: null });
  await Promise.race([
    started.promise,
    executing.then(() => assert.fail("Turn did not start")),
  ]);
  const before = await store.loadRun(runId);
  const input = {
    runId,
    kind: "pause_requested",
    expectedRevision: before.revision,
    idempotencyKey: "pause-active-turn",
  };
  const receipt = await runner.requestOperatorStop(input);
  const stopped = (await executing).run;
  assert.equal(requests, 1);
  assert.equal(stopped.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.deepEqual(stopped.pause.operatorResume.activeTurn, before.activeTurn);
  assert.equal(stopped.pause.operatorResume.workflowState, "CLARIFY");
  assert.equal(stopped.pause.resumeAction, null);
  assert.equal(stopped.activeTurn, null);
  assert.deepEqual(stopped.roles, before.roles);
  assert.deepEqual(stopped.sessionLineage, before.sessionLineage);
  assert.deepEqual((await runner.status(runId)).run, stopped);
  assert.equal(await store.runIsLeased(runId), false);
  assert.equal(await store.worktreeIsLeased(fixture.projectPath, runId), false);
  assert.deepEqual(await runner.requestOperatorStop(input), receipt);
});

test("pre-work retry releases the worktree lease held at reconciliation", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const store = createRunStore({
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
  });
  const reconciliationFailure = Object.assign(
    new Error("Simulated interrupted pre-work reconciliation"),
    { code: "ERR_TEST_RECONCILIATION_INTERRUPTED" },
  );
  let reconciliationFailures = 0;
  let runId;
  let worktreeAcquisitions = 0;
  const runner = createRunner({
    adapters: {
      codex: {
        ...createExecutionAdapter(),
        run: () => assert.fail("Pre-work settlement must not invoke an agent."),
      },
    },
    clarifications: createClarificationService({ interactive: false }),
    git: createGitService(),
    loadConfiguration: configurationLoader(),
    runStore: {
      ...store,
      async acquireWorktreeLease(...argumentsList) {
        worktreeAcquisitions += 1;
        return store.acquireWorktreeLease(...argumentsList);
      },
      async recordStopActivity(lease, activity) {
        if (activity.kind === "reconciling" && reconciliationFailures < 1) {
          reconciliationFailures += 1;
          throw reconciliationFailure;
        }
        return store.recordStopActivity(lease, activity);
      },
    },
    async onActivity(activity) {
      if (activity.kind !== "created") return;
      runId = activity.runId;
      await store.requestOperatorStop({
        runId,
        kind: "pause_requested",
        expectedRevision: activity.revision,
        idempotencyKey: "pre-work-retry-stop",
      });
    },
  });

  await assert.rejects(
    runner.run({
      pipelineId: "plan-execution",
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      proactiveClarification: false,
      roleOverrides: {},
      sourceSession: null,
    }),
    (cause) => cause === reconciliationFailure,
  );
  const stopped = await store.loadRun(runId);
  assert.deepEqual(
    {
      pause: stopped.pause?.reason ?? null,
      reconciliationFailures,
      reconciledRevision: stopped.stopRequest.reconciledRevision,
      revision: stopped.revision,
      runLeased: await store.runIsLeased(runId),
      worktreeAcquisitions,
      worktreeLeased: await store.worktreeIsLeased(fixture.projectPath, runId),
    },
    {
      pause: "operator_paused",
      reconciliationFailures: 1,
      reconciledRevision: stopped.revision,
      revision: stopped.revision,
      runLeased: false,
      worktreeAcquisitions: 1,
      worktreeLeased: false,
    },
  );
});

test("release-time stop settlement releases its worktree lease after publication failure", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const store = createRunStore({
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
  });
  const publicationFailure = new Error(
    "Simulated reconciled activity publication failure",
  );
  let runId;
  const runner = createRunner({
    adapters: {
      codex: {
        ...createExecutionAdapter(),
        run: () => assert.fail("Pre-work settlement must not invoke an agent."),
      },
    },
    clarifications: createClarificationService({ interactive: false }),
    git: createGitService(),
    loadConfiguration: configurationLoader(),
    runStore: store,
    async onActivity(activity) {
      if (activity.kind === "created") {
        runId = activity.runId;
        await store.requestOperatorStop({
          runId,
          kind: "pause_requested",
          expectedRevision: activity.revision,
          idempotencyKey: "publication-failure-stop",
        });
      } else if (activity.kind === "reconciled") {
        throw publicationFailure;
      }
    },
  });

  await assert.rejects(
    runner.run({
      pipelineId: "plan-execution",
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      proactiveClarification: false,
      roleOverrides: {},
      sourceSession: null,
    }),
    (cause) => cause === publicationFailure,
  );
  const settled = await store.loadRun(runId);
  assert.equal(settled.pause.reason, "operator_paused");
  assert.equal(settled.stopRequest.reconciledRevision, settled.revision);
  assert.equal(await store.runIsLeased(runId), false);
  assert.equal(await store.worktreeIsLeased(fixture.projectPath, runId), false);
});

test("operator pause resume restores active state only after worktree ownership", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const delegate = createExecutionAdapter();
  const started = Promise.withResolvers();
  let first = true;
  const runner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run(request) {
          if (!first) return delegate.run(request);
          first = false;
          started.resolve();
          return new Promise((resolve, reject) => {
            request.signal.addEventListener(
              "abort",
              () => reject(request.signal.reason),
              { once: true },
            );
          });
        },
      },
    },
    { runStore: store },
  );
  const prepared = await runner.create({
    pipelineId: "plan-execution",
    settingOverrides: { mode: "lazy" },
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  });
  const runId = prepared.run.runId;
  const executing = runner.resume({ runId, action: null });
  await Promise.race([
    started.promise,
    executing.then(() => assert.fail("Turn did not start")),
  ]);
  const active = await store.loadRun(runId);
  await runner.requestOperatorStop({
    runId,
    kind: "pause_requested",
    expectedRevision: active.revision,
    idempotencyKey: "pause-before-competing-owner",
  });
  const paused = (await executing).run;
  const competing = await store.acquireWorktreeLease(
    fixture.projectPath,
    PREPARED_RUN,
  );
  try {
    await assert.rejects(runner.resume({ runId, action: null }), {
      code: "ERR_WORKTREE_LEASED",
    });
    assert.deepEqual(await store.loadRun(runId), paused);
  } finally {
    await competing.release();
  }
});

test("runner fails closed when operator stop monitoring fails", async (t) => {
  const fixture = await operatorFixture(t, "plan-authoring");
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const watchStarted = Promise.withResolvers();
  const operationStarted = Promise.withResolvers();
  const monitorAborted = Promise.withResolvers();
  const releaseOperation = Promise.withResolvers();
  const delegate = createAdapter();
  const prepared = await runnerFor(
    fixture,
    { codex: delegate },
    { runStore: store },
  ).create({
    pipelineId: "plan-authoring",
    settingOverrides: { mode: "lazy" },
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  });
  const runner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run(request) {
          request.signal.addEventListener(
            "abort",
            () => monitorAborted.resolve(),
            { once: true },
          );
          operationStarted.resolve();
          await releaseOperation.promise;
          return delegate.run(request);
        },
      },
    },
    {
      runStore: {
        ...store,
        async waitForRunChange() {
          watchStarted.resolve();
          await operationStarted.promise;
          throw new Error("watch failed");
        },
      },
    },
  );

  const executing = runner.resume({ runId: prepared.run.runId, action: null });
  await Promise.all([
    watchStarted.promise,
    operationStarted.promise,
    monitorAborted.promise,
  ]);
  releaseOperation.resolve();

  await assert.rejects(executing, { code: "ERR_STOP_MONITOR_FAILED" });
  assert.equal(await store.runIsLeased(prepared.run.runId), false);
});

test("operator pause retains an independently held writable loss even after a rejected attempt write", async (t) => {
  for (const rejectObservation of [false, true]) {
    await t.test(
      rejectObservation
        ? "rejected observation append"
        : "durable observation append",
      async () => {
        const fixture = await executionLifecycle.preImplementation.restore();
        const store = createRunStore({ stateRoot: fixture.stateRoot });
        const { runId } = fixture;
        const head = await executeFile("git", [
          "-C",
          fixture.projectPath,
          "rev-parse",
          "HEAD",
        ]);
        const delegate = createExecutionAdapter();
        let writableCalls = 0;
        let proofWrites = 0;
        let runner;
        const adapters = {
          codex: {
            ...delegate,
            async run(request) {
              if (request.access !== "workspace-write")
                return delegate.run(request);
              writableCalls++;
              assert.equal(writableCalls, 1);
              await writeFile(join(request.cwd, "partial.txt"), "preserved\n");
              const loss = new CodexAdapterError(
                "Private synthetic provider failure.",
                {
                  code: "ERR_CODEX_TURN_INTERRUPTED",
                  diagnosticClass: "app_server_stdin_fault",
                  ambiguous: true,
                },
              );
              const stopped = Promise.withResolvers();
              request.signal.addEventListener("abort", stopped.resolve, {
                once: true,
              });
              const current = await store.loadRun(runId);
              await runner.requestOperatorStop({
                runId,
                kind: "pause_requested",
                expectedRevision: current.revision,
                idempotencyKey: "pause-during-native-loss",
              });
              await stopped.promise;
              throw loss;
            },
          },
        };
        runner = runnerFor(fixture, adapters, {
          runStore: {
            ...store,
            recordObservationBatch(lease, identity, records, options) {
              if (options.writableTurnLoss !== undefined) {
                proofWrites++;
                assert.equal(options.status, "interrupted");
                if (rejectObservation && proofWrites === 1)
                  throw new Error("Synthetic observation append rejection.");
              }
              return store.recordObservationBatch(
                lease,
                identity,
                records,
                options,
              );
            },
          },
        });
        const { run: paused } = await runner.resume({ runId, action: null });
        assert.equal(proofWrites, rejectObservation ? 2 : 1);
        assert.equal(paused.pause.reason, "operator_paused");
        assert.equal(paused.pause.operatorResume.workflowState, "FAILED");
        assert.equal(
          paused.pause.operatorResume.pause.code,
          "ERR_NATIVE_WRITABLE_TURN_LOST",
        );
        assert.equal(
          paused.pause.operatorResume.pause.diagnosticClass,
          "app_server_stdin_fault",
        );
        const attempt = paused.observations.attempts.at(-1);
        assert.equal(attempt.status, "interrupted");
        assert.deepEqual(attempt.writableTurnLoss.failure, {
          failureClass: "app_server_stdin_fault",
          checkpoint: "turn",
          outcome: "ambiguous",
          effect: "possible",
          retry: "terminal",
        });
        const { events } = await store.loadRunHistory(runId);
        const proofEvent = events.find(
          ({ state }) =>
            state.observations?.attempts.at(-1)?.writableTurnLoss !== undefined,
        );
        assert.equal(
          proofEvent.state.pipelineState.writableResult.stage,
          "invoking",
        );
        assert.equal(proofEvent.state.activeTurn.phase, "implement");
        assert.equal(paused.pipelineState.writableResult, null);
        assert.equal(paused.activeTurn, null);
        assert.equal(paused.counters.fixRounds, 0);
        const cold = runnerFor(fixture, adapters);
        assert.equal(
          (await cold.status(runId)).run.pause.reason,
          "operator_paused",
        );
        const { run: restored } = await cold.resume({ runId, action: null });
        assert.equal(restored.pipelineState.workflowState, "FAILED");
        assert.deepEqual(restored.pause, paused.pause.operatorResume.pause);
        assert.deepEqual(restored.observations.attempts.at(-1), attempt);
        assert.equal(writableCalls, 1);
        assert.equal(
          await readFile(join(fixture.projectPath, "partial.txt"), "utf8"),
          "preserved\n",
        );
        assert.equal(
          (
            await executeFile("git", [
              "-C",
              fixture.projectPath,
              "rev-parse",
              "HEAD",
            ])
          ).stdout,
          head.stdout,
        );
      },
    );
  }
});

test("a stop first accepted at worktree release still settles the held native loss", async () => {
  const fixture = await executionLifecycle.preImplementation.restore();
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const { runId } = fixture;
  const interrupted = new Error("Initial loss publication did not complete.");
  const publicationFailure = new Error("Stop acknowledgement unavailable.");
  let exactProof;
  let confirmationWrites = 0;
  let releaseAttempts = 0;
  let settlementPublicationFailed = false;
  let settlementWrites = 0;
  let writableCalls = 0;
  let stopAccepted = false;
  const worktreeHandles = new WeakMap();
  const delegate = createExecutionAdapter();
  const adapters = {
    codex: {
      ...delegate,
      async run(request) {
        if (request.access !== "workspace-write") return delegate.run(request);
        assert.equal(++writableCalls, 1);
        await writeFile(join(request.cwd, "partial.txt"), "preserved\n");
        throw new CodexAdapterError("Synthetic lost writable turn.", {
          code: "ERR_CODEX_TURN_INTERRUPTED",
          diagnosticClass: "app_server_stdin_fault",
          ambiguous: true,
        });
      },
    },
  };
  const runner = createRunner({
    adapters,
    clarifications: createClarificationService({ interactive: false }),
    loadConfiguration: configurationLoader(),
    async onActivity(activity) {
      if (activity.kind !== "reconciled") return;
      const history = await store.loadRunHistory(runId);
      assert.deepEqual(
        history.run.observations.attempts.at(-1).writableTurnLoss,
        exactProof,
      );
      assert.equal(await store.runIsLeased(runId), true);
      assert.equal(
        await store.worktreeIsLeased(fixture.projectPath, runId),
        true,
      );
      settlementPublicationFailed = true;
      throw publicationFailure;
    },
    runStore: {
      ...store,
      async acquireWorktreeLease(...args) {
        const lease = await store.acquireWorktreeLease(...args);
        const handle = {
          runId: lease.runId,
          async release() {
            releaseAttempts++;
            const { run: current } = await store.loadRunHistory(runId);
            const attempt = current.observations.attempts.at(-1);
            assert.ok(exactProof);
            assert.deepEqual(attempt.writableTurnLoss, exactProof);
            assert.equal(attempt.status, "interrupted");
            if (!stopAccepted) {
              assert.equal(current.stopRequest, null);
              assert.equal(current.activeTurn.phase, "implement");
              assert.equal(
                current.pipelineState.writableResult.stage,
                "invoking",
              );
              await store.requestOperatorStop({
                runId,
                kind: "pause_requested",
                expectedRevision: current.revision,
                idempotencyKey: "late-pause-held-native-loss",
              });
              stopAccepted = true;
            }
            await lease.release();
          },
        };
        worktreeHandles.set(handle, lease);
        return handle;
      },
      assertWorkspaceLease(lease, worktreeLease, path) {
        return store.assertWorkspaceLease(
          lease,
          worktreeHandles.get(worktreeLease),
          path,
        );
      },
      async recordObservationBatch(lease, identity, records, options) {
        if (options.writableTurnLoss !== undefined) {
          assert.equal(stopAccepted, false);
          assert.equal(releaseAttempts, 0);
          assert.equal(await store.runIsLeased(runId), true);
          assert.equal(
            await store.worktreeIsLeased(fixture.projectPath, runId),
            true,
          );
          if (exactProof === undefined) exactProof = options.writableTurnLoss;
          assert.deepEqual(options.writableTurnLoss, exactProof);
          if (!options.confirmHeldLoss || ++confirmationWrites === 1)
            throw interrupted;
          assert.equal(options.status, "interrupted");
        }
        return store.recordObservationBatch(lease, identity, records, options);
      },
      transitionRun(lease, patch, options, guard) {
        if (
          guard?.retireTurnObservation &&
          patch.pause?.code === "ERR_NATIVE_WRITABLE_TURN_LOST"
        ) {
          settlementWrites++;
          throw interrupted;
        }
        return store.transitionRun(lease, patch, options, guard);
      },
    },
  });
  await assert.rejects(
    runner.resume({ runId, action: null }),
    (cause) => cause === publicationFailure,
  );
  assert.equal(stopAccepted, true);
  assert.equal(confirmationWrites, 2);
  assert.equal(settlementPublicationFailed, true);
  assert.equal(releaseAttempts, 2);
  assert.equal(settlementWrites, 2);
  assert.equal(await store.runIsLeased(runId), false);
  assert.equal(await store.worktreeIsLeased(fixture.projectPath, runId), false);
  const cold = runnerFor(fixture, adapters);
  const { run: paused } = await cold.status(runId);
  assert.equal(paused.pause.reason, "operator_paused");
  assert.equal(paused.pause.operatorResume.workflowState, "FAILED");
  const attempt = paused.observations.attempts.at(-1);
  assert.equal(attempt.status, "interrupted");
  assert.equal(
    attempt.writableTurnLoss.failure.failureClass,
    "app_server_stdin_fault",
  );
  assert.equal(paused.pipelineState.writableResult, null);
  const { run: restored } = await cold.resume({ runId, action: null });
  assert.equal(restored.pipelineState.workflowState, "FAILED");
  assert.deepEqual(restored.observations.attempts.at(-1), attempt);
  assert.equal(writableCalls, 1);
  assert.equal(
    await readFile(join(fixture.projectPath, "partial.txt"), "utf8"),
    "preserved\n",
  );
});

test("operator stop contains native provider work and preserves writable content", async (t) => {
  const fixture = await executionLifecycle.preImplementation.restore();
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const delegate = createExecutionAdapter();
  const started = Promise.withResolvers();
  let child;
  const runner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run(request) {
          if (request.access !== "workspace-write")
            return delegate.run(request);
          const source = `require('node:fs').writeFileSync('partial.txt', 'preserved');
          require('node:fs').writeSync(1, 'ready');
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0);`;
          child = spawnOwnedProcess(process.execPath, ["-e", source], {
            cwd: request.cwd,
            env: process.env,
            signal: request.signal,
            onProcess: request.onProcess,
          });
          child.stdout.once("data", () => started.resolve());
          child.stderr.resume();
          child.stdin.end();
          await child.ownedCompletion;
          request.signal.throwIfAborted();
          assert.fail("The native turn must be interrupted");
        },
      },
    },
    { runStore: store },
  );
  t.after(async () => {
    child?.kill();
    await child?.ownedCompletion.catch(() => {});
  });
  const executing = runner.resume({ runId: fixture.runId, action: null });
  await Promise.race([
    started.promise,
    executing.then(() => assert.fail("Provider did not start")),
  ]);
  const before = await store.loadRun(fixture.runId);
  assert.equal(before.executionProcess.pid, child.ownedPid);
  assert.equal(before.executionProcess.ancestryBaseline, null);
  assert.equal(before.executionProcess.controlGroup, null);
  assert.equal(await store.runIsLeased(fixture.runId), true);
  await runner.requestOperatorStop({
    runId: fixture.runId,
    kind: "pause_requested",
    expectedRevision: before.revision,
    idempotencyKey: "native-stop",
  });
  const stopped = (await executing).run;
  assert.equal(stopped.pause.reason, "operator_paused");
  assert.equal(stopped.executionProcess, null);
  assert.equal(await store.runIsLeased(fixture.runId), false);
  assert.equal(
    await store.worktreeIsLeased(fixture.projectPath, fixture.runId),
    false,
  );
  assert.throws(() => process.kill(-child.pid, 0), { code: "ESRCH" });
  assert.equal(
    await readFile(join(fixture.projectPath, "partial.txt"), "utf8"),
    "preserved",
  );
});

test("combined finding repair survives an owned stop and cold continuation publication loss", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  await writeFile(
    join(fixture.taskPath, "plan.md"),
    `${PLAN}\n\n## Commit 2: fix(test): refine behavior\n\nRefine the behavior.\n`,
  );
  const configuration = {
    ...RUNNER_CONFIGURATION,
    pipelines: { "plan-execution": { mode: "combined" } },
  };
  const delegate = createExecutionAdapter();
  const started = Promise.withResolvers();
  let store = createRunStore({ stateRoot: fixture.stateRoot });
  let runId;
  let writes = 0;
  let sessions = 0;
  let found = false;
  let fault = null;
  const loss = new Error(
    "Synthetic continuation publication acknowledgement loss.",
  );
  const turns = [];
  const candidate = () =>
    readFile(join(fixture.projectPath, "repair.txt"), "utf8");
  const adapter = {
    ...delegate,
    async run(request) {
      const step = requestedStepAssessment(request)?.step;
      turns.push({ step, schema: request.schema, access: request.access });
      const respond = (result) => ({
        structured:
          request.schema?.properties?.result?.anyOf === undefined
            ? result
            : { result },
        sessionId: `repair-session-${++sessions}`,
      });
      if (request.schema === CHECK_AND_FIX_SCHEMA)
        return respond(checkAndFix());
      if (request.schema === CANDIDATE_CLEAN_CONFIRM_SCHEMA) {
        const {
          validationChange,
          validationEvidence,
          finalizationFindingIds,
          ...clean
        } = cleanConfirmation();
        return respond(clean);
      }
      if (step === 2 && request.schema === CANDIDATE_REVIEW_SCHEMA && !found) {
        found = true;
        const {
          validationChange,
          validationEvidence,
          finalizationFindingIds,
          ...findings
        } = reviewFindings("R1");
        return respond(findings);
      }
      if (request.schema === FINDING_RECOVERY_SCHEMA) {
        assert.equal(request.access, "read-only");
        assert.equal(request.session, undefined);
        assert.equal(await candidate(), "unfinished repair\n");
        assert.match(
          request.recoveryPrompt,
          /original repair|original blocker/iu,
        );
        return respond({
          status: "UNFINISHED",
          decisions: [],
          reason:
            "The original repair is still necessary under frozen authority.",
          question: "",
          options: [],
          whyBlocked: "",
          evidence: [
            "The preserved repair.txt still contains unfinished content for R1.",
          ],
        });
      }
      if (request.schema === FINDING_RESOLUTION_SCHEMA) {
        assert.equal(request.access, "workspace-write");
        writes++;
        if (writes === 1) {
          await writeFile(
            join(fixture.projectPath, "repair.txt"),
            "unfinished repair\n",
          );
          const stopped = new Promise((_resolve, reject) => {
            request.signal.addEventListener(
              "abort",
              () => reject(request.signal.reason),
              { once: true },
            );
          });
          started.resolve();
          return stopped;
        }
        assert.equal(
          writes,
          2,
          "A consumed invocation must never be replayed.",
        );
        const saved = await store.loadRun(runId);
        for (const report of saved.pipelineState.workReports.filter(
          ({ status }) => status === "UNFINISHED",
        )) {
          assert.ok(request.recoveryPrompt.includes(report.reason));
          assert.ok(request.recoveryPrompt.includes(report.evidence[0]));
        }
        await writeFile(
          join(fixture.projectPath, "repair.txt"),
          "completed repair\n",
        );
        return respond(resolution({ id: "R1", decision: "FIX" }));
      }
      const response = await delegate.run(request);
      if (
        step === 2 &&
        request.prompt.includes("Implement the changes described")
      )
        await writeFile(
          join(fixture.projectPath, "feature.js"),
          "export const value = 2;\n",
        );
      return response;
    },
  };
  const open = () =>
    runnerFor(
      fixture,
      { codex: adapter },
      {
        configuration,
        runStore: {
          ...store,
          async transitionRun(...args) {
            const next = await store.transitionRun(...args);
            if (
              fault === "authorization" &&
              next.pipelineState.writableResult?.stage === "repair-authorized"
            ) {
              fault = null;
              throw loss;
            }
            return next;
          },
          async startAgentTurn(...args) {
            const next = await store.startAgentTurn(...args);
            if (
              fault === "invocation" &&
              next.pipelineState.writableResult?.repair != null &&
              next.pipelineState.writableResult.stage === "invoking"
            ) {
              fault = null;
              throw loss;
            }
            return next;
          },
        },
      },
    );
  const runner = open();
  runId = (
    await runner.create({
      pipelineId: "plan-execution",
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      sourceSession: null,
    })
  ).run.runId;
  const executing = runner.resume({ runId });
  let invoking;
  let stopped;
  try {
    await Promise.race([
      started.promise,
      executing.then(() => assert.fail("The finding repair did not start.")),
    ]);
    invoking = await store.loadRun(runId);
    assert.equal(invoking.activeTurn.phase, "resolve-findings");
    assert.equal(invoking.pipelineState.completedCommits.length, 1);
    await assert.rejects(open().resume({ runId }), { code: "ERR_RUN_LEASED" });
    await runner.requestOperatorStop({
      runId,
      kind: "pause_requested",
      expectedRevision: invoking.revision,
      idempotencyKey: "unfinished-repair-stop",
    });
    stopped = (await executing).run;
  } finally {
    if (await store.runIsLeased(runId)) {
      await runner.requestOperatorStop({
        runId,
        kind: "pause_requested",
        idempotencyKey: "repair-cleanup",
      });
    }
    await executing;
  }
  const [accepted] = invoking.pipelineState.completedCommits;
  assert.equal(stopped.pause.reason, "operator_paused");
  assert.equal(stopped.activeTurn, null);
  assert.equal(stopped.executionProcess, null);
  assert.equal(stopped.stopRequest.reconciledRevision, stopped.revision);
  assert.equal(stopped.pipelineState.writableResult.stage, "ready");
  assert.equal(stopped.pipelineState.pendingCorrection, true);
  assert.equal(stopped.counters.fixRounds, invoking.counters.fixRounds + 1);
  assert.equal(await store.runIsLeased(runId), false);
  assert.equal(await store.worktreeIsLeased(fixture.projectPath, runId), false);

  store = createRunStore({ stateRoot: fixture.stateRoot });
  assert.deepEqual(await store.loadRun(runId), stopped);
  const required = (
    await open().resume({ runId, expectedRevision: stopped.revision })
  ).run;
  assert.equal(required.pause.reason, "finding_repair_required");
  assert.equal(required.pipelineState.writableResult.stage, "repair-required");
  assert.equal(required.pipelineState.writableResult.attempts, 1);
  assert.equal(required.pipelineState.writableResult.additionalAttempts, 0);
  assert.deepEqual(
    required.pipelineState.writableResult.blockers,
    stopped.pipelineState.writableResult.blockers,
  );
  assert.equal(required.counters.fixRounds, stopped.counters.fixRounds);
  assert.equal(writes, 1);
  assert.equal(await candidate(), "unfinished repair\n");
  const originalReport = required.pipelineState.workReports.at(-1);
  assert.equal(originalReport.status, "UNFINISHED");
  assert.equal(originalReport.recovery.previous, null);

  // Reopen only from the real journal. Authorization is reusable only before invocation.
  fault = "authorization";
  await assert.rejects(
    open().resume({ runId, expectedRevision: required.revision }),
    (cause) => cause === loss,
  );
  store = createRunStore({ stateRoot: fixture.stateRoot });
  const authorized = await store.loadRun(runId);
  assert.equal(
    authorized.pipelineState.writableResult.stage,
    "repair-authorized",
  );
  assert.equal(authorized.activeTurn, null);
  assert.deepEqual(authorized.pipelineState.writableResult, {
    ...required.pipelineState.writableResult,
    stage: "repair-authorized",
  });
  assert.equal(writes, 1);
  fault = "invocation";
  await assert.rejects(
    open().resume({ runId, expectedRevision: authorized.revision }),
    (cause) => cause === loss,
  );
  store = createRunStore({ stateRoot: fixture.stateRoot });
  const published = await store.loadRun(runId);
  assert.equal(published.pipelineState.writableResult.stage, "invoking");
  assert.equal(published.activeTurn.phase, "resolve-findings");
  assert.equal(published.counters.fixRounds, required.counters.fixRounds);
  assert.equal(writes, 1);
  const exhausted = (
    await open().resume({ runId, expectedRevision: published.revision })
  ).run;
  assert.equal(exhausted.pause.reason, "writable_output_invalid");
  assert.equal(exhausted.activeTurn, null);
  assert.equal(exhausted.pipelineState.writableResult.attempts, 1);
  assert.equal(writes, 1);
  const reinspected = (
    await open().resume({ runId, expectedRevision: exhausted.revision })
  ).run;
  assert.equal(reinspected.pause.reason, "finding_repair_required");
  assert.equal(reinspected.pipelineState.writableResult.attempts, 2);
  assert.equal(reinspected.pipelineState.writableResult.additionalAttempts, 1);
  assert.equal(
    reinspected.pipelineState.workReports.at(-1).recovery.previous,
    required.pipelineState.writableResult.repair,
  );
  assert.equal(await candidate(), "unfinished repair\n");
  for (const snapshot of [
    required,
    authorized,
    published,
    exhausted,
    reinspected,
  ]) {
    for (const field of [
      "roles",
      "hashes",
      "projectConfigurationProtection",
      "providerPolicies",
    ])
      assert.deepEqual(snapshot[field], stopped[field], field);
    assert.equal(snapshot.sessionLineage.source, null);
    for (const field of [
      "settings",
      "completedCommits",
      "requiredChecks",
      "validationSchedule",
      "disputeCounts",
      "additionalFixRounds",
      "repositoryBaseline",
    ])
      assert.deepEqual(
        snapshot.pipelineState[field],
        stopped.pipelineState[field],
        field,
      );
    assert.deepEqual(
      snapshot.pipelineState.writableResult.blockers,
      stopped.pipelineState.writableResult.blockers,
    );
    assert.equal(snapshot.pipelineState.pendingCommit, null);
    for (const field of [
      "candidateReviewedFingerprint",
      "finalizedFingerprint",
      "reviewedFingerprint",
    ])
      assert.equal(snapshot.pipelineState[field], null, field);
    assert.equal(snapshot.counters.fixRounds, stopped.counters.fixRounds);
    assert.equal(snapshot.pipelineState.pendingCorrection, true);
  }
  const beforeRepair = turns.length;
  const done = (
    await open().resume({ runId, expectedRevision: reinspected.revision })
  ).run;
  assert.equal(
    done.pipelineState.workflowState,
    "DONE",
    JSON.stringify(done.pause),
  );
  assert.equal(writes, 2);
  assert.equal(await candidate(), "completed repair\n");
  assert.deepEqual(
    done.pipelineState.workReports.find(
      ({ status }) => status === "UNFINISHED",
    ),
    originalReport,
  );
  assert.equal(done.pipelineState.completedCommits.length, 2);
  assert.equal(done.pipelineState.completedCommits[0], accepted);
  assert.deepEqual(done.roles, stopped.roles);
  assert.deepEqual(done.hashes, stopped.hashes);
  // The resumed logical repair is already charged; only renewed convergence adds a round.
  assert.equal(done.counters.fixRounds, stopped.counters.fixRounds + 1);
  const resumedGates = turns
    .slice(beforeRepair)
    .filter(
      ({ schema, access }) =>
        access === "local-commit" ||
        [
          FINDING_RESOLUTION_SCHEMA,
          CHECK_AND_FIX_SCHEMA,
          CANDIDATE_CLEAN_CONFIRM_SCHEMA,
          CANDIDATE_REVIEW_SCHEMA,
          FINALIZATION_SCHEMA,
          REVIEW_SCHEMA,
        ].includes(schema),
    );
  assert.deepEqual(
    resumedGates.map(({ schema, access }) =>
      access === "local-commit" ? "commit" : schema,
    ),
    [
      FINDING_RESOLUTION_SCHEMA,
      CHECK_AND_FIX_SCHEMA,
      CANDIDATE_CLEAN_CONFIRM_SCHEMA,
      CANDIDATE_REVIEW_SCHEMA,
      FINALIZATION_SCHEMA,
      REVIEW_SCHEMA,
      "commit",
    ],
  );
  const history = await store.loadRunHistory(runId);
  const commitGate = history.events.findLast(
    ({ state }) => state.pipelineState.workflowState === "COMMIT",
  ).state.pipelineState;
  assert.equal(
    commitGate.candidateConfirmationFingerprint,
    commitGate.candidateReviewedFingerprint,
  );
  assert.equal(commitGate.finalizedFingerprint, commitGate.reviewedFingerprint);
  assert.ok(
    history.events.some(
      ({ state }) => state.pause?.reason === "operator_paused",
    ),
  );
  assert.ok(
    history.events.some(
      ({ state }) =>
        state.pipelineState.writableResult?.stage === "invoking" &&
        state.pipelineState.writableResult.repair !== null,
    ),
  );
  assert.equal(
    turns.filter(({ access }) => access === "local-commit").length,
    2,
  );
  const git = (...args) =>
    executeFile("git", ["-C", fixture.projectPath, ...args]);
  assert.equal((await git("rev-parse", "HEAD^")).stdout.trim(), accepted);
  assert.equal((await git("rev-list", "--count", "HEAD")).stdout.trim(), "3");
  assert.equal(await store.runIsLeased(runId), false);
  assert.equal(await store.worktreeIsLeased(fixture.projectPath, runId), false);
});

test("operator pause preserves partial content and restates the result read-only without reforking", async () => {
  const fixture = await executionLifecycle.preImplementation.restore();
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const delegate = createExecutionAdapter();
  let primaryTurns = 0;
  let restatements = 0;
  let runner;
  runner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run(request) {
          if (
            request.prompt.startsWith(
              "Restate the result of the retired Worker turn",
            )
          ) {
            assert.equal(request.access, "read-only");
            assert.equal(request.session, undefined);
            restatements++;
            const current = await store.loadRun(fixture.runId);
            await runner.requestOperatorStop({
              runId: fixture.runId,
              expectedRevision: current.revision,
              kind: "cancel_requested",
              idempotencyKey: "stop-restatement",
            });
            return {
              sessionId: "recovered-result",
              structured: {
                result: {
                  status: "COMPLETED",
                  summary: "Inspected the preserved candidate.",
                  reason: "",
                  question: "",
                  whyBlocked: "",
                  options: [],
                  evidence: [],
                },
              },
            };
          }
          if (request.access !== "workspace-write")
            return delegate.run(request);
          primaryTurns += 1;
          assert.equal(primaryTurns, 1);
          await writeFile(
            join(fixture.projectPath, "partial.js"),
            "export const partial = true;\n",
          );
          const current = await store.loadRun(fixture.runId);
          await runner.requestOperatorStop({
            runId: fixture.runId,
            expectedRevision: current.revision,
            kind: "pause_requested",
            idempotencyKey: `stop-${primaryTurns}`,
          });
          return delegate.run(request);
        },
      },
    },
    { runStore: store },
  );
  const paused = (await runner.resume({ runId: fixture.runId, action: null }))
    .run;
  assert.equal(paused.pause.reason, "operator_paused");
  assert.equal(paused.pause.operatorResume.workflowState, "IMPLEMENT");
  assert.match(
    await readFile(join(fixture.projectPath, "partial.js"), "utf8"),
    /partial = true/u,
  );
  assert.equal(paused.pipelineState.finalizedFingerprint, null);
  const canceled = (await runner.resume({ runId: fixture.runId, action: null }))
    .run;
  assert.equal(canceled.pipelineState.workflowState, "CANCELED");
  assert.equal(primaryTurns, 1);
  assert.equal(restatements, 1);
  assert.deepEqual(canceled.sessionLineage, paused.sessionLineage);
});

test("operator pause over existing pending input restores the blocker without consuming its authorization", async (t) => {
  const fixture = await operatorFixture(t, "plan-authoring");
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const delegate = createAdapter({ questionFirst: true });
  const runner = runnerFor(fixture, { codex: delegate }, { runStore: store });
  const original = (
    await runner.run({
      pipelineId: "plan-authoring",
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      proactiveClarification: false,
      roleOverrides: {},
      sourceSession: null,
    })
  ).run;
  const runId = original.runId;
  await runner.requestOperatorStop({
    runId,
    kind: "pause_requested",
    expectedRevision: original.revision,
    idempotencyKey: "pause",
  });
  const paused = (await runner.resume({ runId, action: null })).run;
  assert.equal(paused.pause.reason, "operator_paused");
  assert.deepEqual(
    paused.pipelineState.pendingEdit,
    original.pipelineState.pendingEdit,
  );
  const calls = delegate.calls.length;
  const restored = (await runner.resume({ runId, action: null })).run;
  assert.deepEqual(restored.pause, original.pause);
  assert.deepEqual(
    restored.pipelineState.pendingEdit,
    original.pipelineState.pendingEdit,
  );
  assert.equal(delegate.calls.length, calls);
});

test("ownerless cancellation of a settled pause reconciles its blocker without provider work", async (t) => {
  const fixture = await operatorFixture(t, "plan-authoring");
  const delegate = createAdapter({ questionFirst: true });
  const original = (
    await runnerFor(fixture, { codex: delegate }).run({
      pipelineId: "plan-authoring",
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
    })
  ).run;
  const runId = original.runId;
  const pause = {
    runId,
    kind: "pause_requested",
    expectedRevision: original.revision,
    idempotencyKey: "pause",
  };
  const pauseReceipt = await runnerFor(fixture, {
    codex: delegate,
  }).requestOperatorStop(pause);
  const paused = (
    await runnerFor(fixture, { codex: delegate }).resume({
      runId,
      action: null,
    })
  ).run;
  assert.equal(paused.pause.reason, "operator_paused");
  const gitState = () =>
    Promise.all(
      [
        ["rev-parse", "HEAD"],
        ["for-each-ref"],
        ["ls-files", "--stage"],
        ["remote", "-v"],
        ["status", "--porcelain", "--ignored"],
      ].map(
        async (args) =>
          (await executeFile("git", ["-C", fixture.projectPath, ...args]))
            .stdout,
      ),
    );
  const gitBefore = await gitState();
  const delegateCalls = delegate.calls.length;
  // A changed provider policy must not block cancellation of the checkpoint.
  const providerCalls = [];
  const changed = runnerFor(fixture, {
    codex: {
      ...delegate,
      async probe() {
        providerCalls.push("probe");
        throw new Error("Provider policy changed.");
      },
      async run() {
        providerCalls.push("run");
        throw new Error("Provider policy changed.");
      },
    },
  });
  const cancel = {
    runId,
    kind: "cancel_requested",
    expectedRevision: paused.revision,
    idempotencyKey: "cancel",
  };
  const cancelReceipt = await changed.requestOperatorStop(cancel);
  assert.equal(cancelReceipt.revision, paused.revision + 1);
  const pending = (await changed.status(runId)).run;
  assert.deepEqual(pending.pause, paused.pause);
  assert.equal(pending.stopRequest.kind, "cancel_requested");
  assert.equal(pending.stopRequest.reconciledRevision, null);
  assert.deepEqual(await changed.requestOperatorStop(cancel), cancelReceipt);

  const canceled = (await changed.resume({ runId, action: null })).run;
  assert.equal(canceled.pipelineState.workflowState, "CANCELED");
  assert.equal(canceled.pause.reason, "operator_canceled");
  assert.deepEqual(canceled.pause.operatorResume, {
    workflowState: "WAITING_FOR_USER",
    pause: original.pause,
    activeTurn: null,
  });
  assert.deepEqual(canceled.pipelineState, {
    ...paused.pipelineState,
    workflowState: "CANCELED",
  });
  for (const field of [
    "hashes",
    "roles",
    "providerPolicies",
    "sessionLineage",
    "counters",
    "preservationRecords",
  ])
    assert.deepEqual(canceled[field], paused[field]);
  assert.deepEqual(providerCalls, []);
  assert.equal(delegate.calls.length, delegateCalls);
  assert.deepEqual(await gitState(), gitBefore);
  assert.deepEqual(await changed.requestOperatorStop(pause), pauseReceipt);
  assert.deepEqual(await changed.requestOperatorStop(cancel), cancelReceipt);
  await assert.rejects(changed.resume({ runId, action: null }), {
    code: "ERR_RUN_CANCELED",
  });
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  await (await store.acquireRunLease(runId)).release();
  await (
    await store.acquireWorktreeLease(fixture.projectPath, runId)
  ).release();
});

test("operator cancellation racing a consumed commit verifies and records its effect exactly once", async () => {
  const fixture = await executionLifecycle.commit.restore();
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const delegate = createExecutionAdapter();
  let runner,
    commits = 0;
  runner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run(request) {
          const response = await delegate.run(request);
          if (request.access === "local-commit") {
            commits += 1;
            const current = await store.loadRun(fixture.runId);
            await runner.requestOperatorStop({
              runId: fixture.runId,
              kind: "cancel_requested",
              expectedRevision: current.revision,
              idempotencyKey: "cancel-commit",
            });
          }
          return response;
        },
      },
    },
    { runStore: store },
  );
  const stopped = (await runner.resume({ runId: fixture.runId, action: null }))
    .run;
  assert.equal(stopped.pipelineState.workflowState, "CANCELED");
  assert.equal(stopped.pipelineState.completedCommits.length, 1);
  assert.equal(stopped.pipelineState.pendingCommit, null);
  assert.equal(stopped.pause.operatorResume.workflowState, "DONE");
  assert.equal(
    (
      await executeFile("git", ["-C", fixture.projectPath, "rev-parse", "HEAD"])
    ).stdout.trim(),
    stopped.pipelineState.completedCommits[0],
  );
  await assert.rejects(runner.resume({ runId: fixture.runId, action: null }), {
    code: "ERR_RUN_CANCELED",
  });
  assert.equal(commits, 1);
});

test("operator pause after commit consumption but before invocation retires only the unused authorization", async () => {
  const fixture = await executionLifecycle.commit.restore();
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const git = createGitService();
  const delegate = createExecutionAdapter();
  let runner,
    consumptions = 0;
  runner = runnerFor(
    fixture,
    { codex: delegate },
    {
      runStore: store,
      git: {
        ...git,
        async consumeCommit(...args) {
          const request = await git.consumeCommit(...args);
          consumptions += 1;
          if (consumptions === 1) {
            const current = await store.loadRun(fixture.runId);
            await runner.requestOperatorStop({
              runId: fixture.runId,
              kind: "pause_requested",
              expectedRevision: current.revision,
              idempotencyKey: "before-commit",
            });
          }
          return request;
        },
      },
    },
  );
  const paused = (await runner.resume({ runId: fixture.runId, action: null }))
    .run;
  assert.equal(paused.pause.reason, "operator_paused");
  assert.equal(paused.pause.operatorResume.workflowState, "COMMIT");
  assert.equal(paused.pause.operatorResume.pause, null);
  assert.equal(paused.pipelineState.pendingCommit, null);
  assert.equal(
    delegate.calls.filter((request) => request.access === "local-commit")
      .length,
    0,
  );
  const completed = (
    await runner.resume({ runId: fixture.runId, action: null })
  ).run;
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.completedCommits.length, 1);
  assert.equal(
    delegate.calls.filter((request) => request.access === "local-commit")
      .length,
    1,
  );
});

test("operator pauses preserve wrapped pre-effect abort proof without discarding unrelated failures", async (t) => {
  for (const aborted of [true, false]) {
    await t.test(
      aborted ? "wrapped abort" : "unrelated rejection",
      async () => {
        const fixture = await executionLifecycle.commit.restore();
        const store = createRunStore({ stateRoot: fixture.stateRoot });
        const delegate = createExecutionAdapter();
        let runner,
          attempts = 0;
        runner = runnerFor(
          fixture,
          {
            codex: {
              ...delegate,
              async run(request) {
                if (request.access === "local-commit" && ++attempts === 1) {
                  const stopped = new Promise((resolve) => {
                    request.signal.addEventListener("abort", resolve, {
                      once: true,
                    });
                    if (request.signal.aborted) resolve();
                  });
                  const current = await store.loadRun(fixture.runId);
                  await runner.requestOperatorStop({
                    runId: fixture.runId,
                    kind: "pause_requested",
                    expectedRevision: current.revision,
                    idempotencyKey: "during-commit-readiness",
                  });
                  await stopped;
                  const cause = aborted
                    ? request.signal.reason
                    : new Error("PRIVATE_NATIVE_FAILURE");
                  throw Object.assign(
                    new Error("PRIVATE_PROVIDER_WRAPPER", {
                      cause: new Error("PRIVATE_PROCESS_WRAPPER", { cause }),
                    }),
                    {
                      code: "ERR_CODEX_LOCAL_COMMIT_INTERRUPTED",
                      effectStarted: false,
                    },
                  );
                }
                return delegate.run(request);
              },
            },
          },
          { runStore: store },
        );
        const paused = (
          await runner.resume({ runId: fixture.runId, action: null })
        ).run;
        assert.equal(paused.pause.reason, "operator_paused");
        assert.equal(paused.pipelineState.completedCommits.length, 0);
        assert.doesNotMatch(JSON.stringify(paused), /PRIVATE_/u);
        if (aborted) {
          assert.equal(paused.pause.operatorResume.pause, null);
          assert.equal(paused.pipelineState.pendingCommit, null);
          const completed = (
            await runner.resume({ runId: fixture.runId, action: null })
          ).run;
          assert.equal(completed.pipelineState.workflowState, "DONE");
          assert.equal(completed.pipelineState.completedCommits.length, 1);
          assert.equal(attempts, 2);
        } else {
          assert.equal(
            paused.pause.operatorResume.pause.reason,
            "commit_failed",
          );
          assert.equal(paused.pipelineState.pendingCommit, null);
          assert.equal(
            paused.pause.operatorResume.pause.code,
            "ERR_CODEX_LOCAL_COMMIT_INTERRUPTED",
          );
          const restored = (
            await runner.resume({ runId: fixture.runId, action: null })
          ).run;
          assert.equal(restored.pause.reason, "commit_failed");
          assert.equal(attempts, 1);
        }
      },
    );
  }
});

test("operator pause racing handoff preserves staged content without staging again on resume", async () => {
  const fixture = await polishingLifecycle.handoff.restore();
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const git = createGitService();
  let runner,
    handoffs = 0;
  runner = runnerFor(
    fixture,
    { codex: createExecutionAdapter() },
    {
      runStore: store,
      configuration: POLISHING_TRUSTED_CONFIGURATION,
      trustedValidation: {
        async preflight() {},
        async inspectRequirements() {
          return { status: "READY", blockers: [] };
        },
        execute: () =>
          assert.fail("Handoff recovery must not repeat trusted validation."),
      },
      git: {
        ...git,
        async stagePolishingHandoff(options) {
          handoffs += 1;
          const inspected = await git.stagePolishingHandoff(options);
          const current = await store.loadRun(fixture.runId);
          await runner.requestOperatorStop({
            runId: fixture.runId,
            kind: "pause_requested",
            expectedRevision: current.revision,
            idempotencyKey: "pause-handoff",
          });
          return inspected;
        },
      },
    },
  );
  const stopped = (await runner.resume({ runId: fixture.runId, action: null }))
    .run;
  assert.equal(stopped.pause.reason, "operator_paused");
  assert.equal(stopped.pause.operatorResume.workflowState, "DONE");
  assert.equal(
    (await runner.resume({ runId: fixture.runId, action: null })).run
      .pipelineState.workflowState,
    "DONE",
  );
  assert.equal(handoffs, 1);
});

test("operator cancellation supersedes pause during trusted validation without accepting check evidence", async () => {
  const fixture = await polishingLifecycle.validation.restore();
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const delegate = createExecutionAdapter();
  let runner,
    executions = 0;
  const activities = [];
  runner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run(request) {
          const response = await delegate.run(request);
          if (
            request.prompt.includes(
              "Run the complete project finalization procedure",
            )
          ) {
            assert.equal(request.session, undefined);
            response.sessionId = RECOVERED_FINALIZATION_SESSION;
            (
              response.structured.result ?? response.structured
            ).checks[0].status = "NOT_RUN";
          }
          return response;
        },
      },
    },
    {
      runStore: store,
      activities,
      configuration: POLISHING_TRUSTED_CONFIGURATION,
      trustedValidation: {
        async preflight() {},
        async inspectRequirements() {
          return { status: "READY", blockers: [] };
        },
        async execute(request) {
          executions += 1;
          assert.equal(typeof request.onProcess, "function");
          const current = await store.loadRun(fixture.runId);
          const stopped = new Promise((resolve, reject) =>
            request.signal.addEventListener(
              "abort",
              () => reject(request.signal.reason),
              { once: true },
            ),
          );
          // Attach rejection handling before asynchronously accepting both requests.
          stopped.catch(() => {});
          for (const kind of ["pause_requested", "cancel_requested"]) {
            await runner.requestOperatorStop({
              runId: fixture.runId,
              kind,
              expectedRevision: current.revision,
              idempotencyKey: kind,
            });
          }
          return stopped;
        },
      },
    },
  );
  const canceled = (await runner.resume({ runId: fixture.runId, action: null }))
    .run;
  assert.equal(canceled.pipelineState.workflowState, "CANCELED");
  assert.equal(canceled.pipelineState.finalizedFingerprint, null);
  assert.equal(executions, 1);
  assert.equal(await store.runIsLeased(fixture.runId), false);
  assert.deepEqual(
    activities.filter((item) => item.phase === "stop").map((item) => item.kind),
    ["stopping", "reconciling", "reconciled"],
  );
});

test("operator stop after host loss reclaims ownership and reconciles before further provider work", async () => {
  const fixture = await executionLifecycle.implementation.restore();
  const bootA = "11111111-1111-4111-8111-111111111111";
  const bootB = "22222222-2222-4222-8222-222222222222";
  const options = {
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
    hostName: "recovery-host",
    processId: 100,
    processIsAlive: () => true,
    processIdentity: (pid) => ({ bootId: bootA, startTicks: String(pid) }),
  };
  const store = createRunStore(options);
  const lease = await store.acquireRunLease(fixture.runId);
  await store.acquireWorktreeLease(fixture.projectPath, fixture.runId);
  const checkpoint = await store.recordExecutionProcess(lease, 4242, {
    processIdentity: { bootId: bootA, startTicks: "4242" },
    namespaceId: "pid:[4026533000]",
  });
  await assert.rejects(lease.release(), {
    code: "ERR_EXECUTION_PROCESS_ACTIVE",
  });
  assert.equal(checkpoint.executionProcess.namespaceId, "pid:[4026533000]");
  assert.deepEqual(checkpoint.executionProcess.processIdentity, {
    bootId: bootA,
    startTicks: "4242",
  });
  assert.deepEqual(
    checkpoint.executionProcess.launchCutoff,
    checkpoint.executionProcess.processIdentity,
  );

  const rebooted = createRunStore({
    ...options,
    processId: 200,
    processIdentity: (pid) => ({ bootId: bootB, startTicks: String(pid) }),
  });
  const delegate = createExecutionAdapter();
  const recoveredRunner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run() {
          assert.fail("Stop recovery must not invoke a provider");
        },
      },
    },
    { runStore: rebooted },
  );
  await recoveredRunner.requestOperatorStop({
    runId: fixture.runId,
    kind: "cancel_requested",
    expectedRevision: checkpoint.revision,
    idempotencyKey: "reboot-stop",
    timing: "after-current-commit",
  });
  const canceled = (
    await recoveredRunner.resume({ runId: fixture.runId, action: null })
  ).run;
  assert.equal(canceled.pipelineState.workflowState, "CANCELED");
  assert.equal(canceled.executionProcess, null);
  assert.deepEqual(canceled.stopRequest.settlement, {
    kind: "quiescent",
    commit: null,
  });
  assert.equal(canceled.pipelineState.completedCommits.length, 0);
  assert.equal(canceled.pause.operatorResume.activeTurn, null);
  assert.equal(canceled.pipelineState.writableResult.stage, "ready");
  assert.equal(await rebooted.runIsLeased(fixture.runId), false);
  assert.equal(
    await rebooted.worktreeIsLeased(fixture.projectPath, fixture.runId),
    false,
  );
});

test("action-free recovery retires a dead session before further provider work", async () => {
  const fixture = await executionLifecycle.implementation.restore();
  const bootId = "11111111-1111-4111-8111-111111111111";
  const executionPid = 2_000_000_001;
  const launchIdentity = { bootId, startTicks: String(executionPid) };
  const ancestryBaseline = [{ bootId, pid: 100, startTicks: "100" }];
  const namespaceId = readlinkSync("/proc/self/ns/pid");
  const options = {
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
    hostName: "current-boot-recovery-host",
    processId: 100,
    processIsAlive: () => true,
    processIdentity: (pid) =>
      pid === executionPid
        ? launchIdentity
        : { bootId, startTicks: String(pid) },
  };
  const store = createRunStore(options);
  const lease = await store.acquireRunLease(fixture.runId);
  await store.acquireWorktreeLease(fixture.projectPath, fixture.runId);
  const checkpoint = await store.recordExecutionProcess(lease, executionPid, {
    processIdentity: launchIdentity,
    namespaceId,
    ancestryBaseline,
  });
  await assert.rejects(lease.release(), {
    code: "ERR_EXECUTION_PROCESS_ACTIVE",
  });
  assert.deepEqual(checkpoint.executionProcess.launchCutoff, launchIdentity);
  assert.deepEqual(
    checkpoint.executionProcess.ancestryBaseline,
    ancestryBaseline,
  );
  const { stdout: repositoryBeforeRecovery } = await executeFile(
    "git",
    ["status", "--short"],
    { cwd: fixture.projectPath },
  );

  const recoveredStore = createRunStore({
    ...options,
    processId: 200,
    processIsAlive: (pid) => pid === 200,
  });
  let resumedTurns = 0;
  let retirementInspections = 0;
  const delegate = createExecutionAdapter();
  const recoveredRunner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run(request) {
          resumedTurns++;
          assert.equal(request.access, "read-only");
          assert.match(
            request.prompt,
            /^Restate the result of the retired Worker turn/u,
          );
          const current = await recoveredStore.loadRun(fixture.runId);
          assert.equal(current.executionProcess, null);
          const interrupted = checkpoint.observations.attempts.at(-1).id;
          assert.equal(
            current.observations.attempts.find(({ id }) => id === interrupted)
              .status,
            "interrupted",
          );
          throw Object.assign(new Error("Retryable proof failure"), {
            code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
          });
        },
      },
    },
    {
      runStore: recoveredStore,
      inspectSessionProcesses(sessionId, _token, inspection) {
        assert.equal(sessionId, executionPid);
        const { onInspection, ...inspectionOptions } = inspection;
        assert.deepEqual(inspectionOptions, {
          includeSession: true,
        });
        if (onInspection !== undefined)
          assert.equal(typeof onInspection, "function");
        retirementInspections++;
        return [];
      },
    },
  );
  await assert.rejects(
    recoveredRunner.resume({
      runId: fixture.runId,
      action: null,
      expectedRevision: checkpoint.revision,
    }),
    { code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE" },
  );

  const settled = await recoveredStore.loadRun(fixture.runId);
  assert.equal(
    settled.pipelineState.workflowState,
    checkpoint.pipelineState.workflowState,
  );
  assert.equal(settled.executionProcess, null);
  assert.equal(retirementInspections, 1);
  assert.equal(resumedTurns, 1);
  assert.deepEqual(settled.activeTurn, {
    role: "worker",
    phase: "writable-result",
  });
  assert.equal(settled.pipelineState.writableResult.attempts, 1);
  assert.equal(settled.pause, null);
  assert.equal(await recoveredStore.runIsLeased(fixture.runId), false);
  assert.equal(
    await recoveredStore.worktreeIsLeased(fixture.projectPath, fixture.runId),
    false,
  );
  const { stdout: repositoryAfterRecovery } = await executeFile(
    "git",
    ["status", "--short"],
    { cwd: fixture.projectPath },
  );
  assert.equal(repositoryAfterRecovery, repositoryBeforeRecovery);
});

test("recovery without the required namespace remains non-mutating and blocked", async () => {
  const fixture = await executionLifecycle.implementation.restore();
  const bootId = "11111111-1111-4111-8111-111111111111";
  const executionPid = 2_000_000_002;
  const launchIdentity = { bootId, startTicks: String(executionPid) };
  const options = {
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
    hostName: "legacy-recovery-host",
    processId: 100,
    processIsAlive: () => true,
    processIdentity: (pid) =>
      pid === executionPid
        ? launchIdentity
        : { bootId, startTicks: String(pid) },
  };
  const store = createRunStore(options);
  const lease = await store.acquireRunLease(fixture.runId);
  await store.acquireWorktreeLease(fixture.projectPath, fixture.runId);
  const checkpoint = await store.recordExecutionProcess(lease, executionPid, {
    processIdentity: launchIdentity,
    namespaceId: null,
  });
  await assert.rejects(lease.release(), {
    code: "ERR_EXECUTION_PROCESS_ACTIVE",
  });
  assert.equal(checkpoint.executionProcess.ancestryBaseline, null);

  const recoveredStore = createRunStore({
    ...options,
    processId: 200,
    processIsAlive: (pid) => pid === 200,
  });
  const delegate = createExecutionAdapter();
  const recoveredRunner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        run: () =>
          assert.fail("Incomplete ownership must not invoke a provider."),
      },
    },
    { runStore: recoveredStore },
  );
  await recoveredRunner.requestOperatorStop({
    runId: fixture.runId,
    kind: "pause_requested",
    expectedRevision: checkpoint.revision,
    idempotencyKey: "legacy-evidence-stop",
    timing: "immediate",
  });
  const durableBefore = await recoveredStore.loadRun(fixture.runId);
  const { stdout: repositoryBefore } = await executeFile(
    "git",
    ["status", "--short"],
    { cwd: fixture.projectPath },
  );
  await assert.rejects(
    recoveredRunner.resume({ runId: fixture.runId, action: null }),
    {
      code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
      message: "Owned execution process cannot be safely reconciled.",
    },
  );
  assert.deepEqual(await recoveredStore.loadRun(fixture.runId), durableBefore);
  assert.equal(await recoveredStore.runIsLeased(fixture.runId), true);
  const { stdout: repositoryAfter } = await executeFile(
    "git",
    ["status", "--short"],
    { cwd: fixture.projectPath },
  );
  assert.equal(repositoryAfter, repositoryBefore);
});

test("stop recovery preserves containment failure without reacquiring its held worktree lease", async () => {
  const fixture = await executionLifecycle.preImplementation.restore();
  const bootA = "11111111-1111-4111-8111-111111111111";
  const bootB = "22222222-2222-4222-8222-222222222222";
  let originalOwnerAlive = true;
  const options = {
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
    hostName: "recovery-host",
    processId: 100,
    processIsAlive: (pid) => (pid === 100 ? originalOwnerAlive : pid === 4242),
    processIdentity: (pid) => ({ bootId: bootA, startTicks: String(pid) }),
  };
  const store = createRunStore(options);
  const delegate = createExecutionAdapter();
  let worktreeAcquisitions = 0;
  const runner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run(request) {
          if (!request.prompt.includes("Implement the changes described")) {
            return delegate.run(request);
          }
          const registered = await request.onProcess(4242, {
            processIdentity: { bootId: bootA, startTicks: "4242" },
            namespaceId: "pid:[4026533000]",
          });
          await store.requestOperatorStop({
            runId: fixture.runId,
            kind: "pause_requested",
            expectedRevision: registered.revision,
            idempotencyKey: "containment-stop",
            timing: "immediate",
          });
          throw new Error("Simulated provider interruption");
        },
      },
    },
    {
      runStore: {
        ...store,
        async acquireWorktreeLease(...argumentsList) {
          worktreeAcquisitions += 1;
          return store.acquireWorktreeLease(...argumentsList);
        },
      },
    },
  );
  await assert.rejects(runner.resume({ runId: fixture.runId, action: null }), {
    code: "ERR_EXECUTION_PROCESS_ACTIVE",
  });
  assert.equal(worktreeAcquisitions, 1);
  assert.equal(
    await store.worktreeLeaseOwner(fixture.projectPath, fixture.runId),
    fixture.runId,
  );
  assert.equal((await store.loadRun(fixture.runId)).executionProcess.pid, 4242);

  originalOwnerAlive = false;
  const recoveredStore = createRunStore({
    ...options,
    processId: 200,
    processIsAlive: (pid) => pid === 200,
    processIdentity: (pid) => ({ bootId: bootB, startTicks: String(pid) }),
  });
  const recovered = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        run: () => assert.fail("Recovery must not invoke a provider."),
      },
    },
    { runStore: recoveredStore },
  );
  const paused = (
    await recovered.resume({ runId: fixture.runId, action: null })
  ).run;
  assert.equal(paused.pause.reason, "operator_paused");
  assert.equal(paused.executionProcess, null);
  assert.equal(paused.stopRequest.reconciledRevision, paused.revision);
  assert.equal(await recoveredStore.runIsLeased(fixture.runId), false);
  assert.equal(
    await recoveredStore.worktreeIsLeased(fixture.projectPath, fixture.runId),
    false,
  );
});

test("stop recovery retries settlement after process retirement was journaled", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const bootA = "11111111-1111-4111-8111-111111111111";
  const bootB = "22222222-2222-4222-8222-222222222222";
  let originalOwnerAlive = true;
  const options = {
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
    hostName: "recovery-host",
    processId: 100,
    processIsAlive: (pid) => pid === 100 && originalOwnerAlive,
    processIdentity: (pid) => ({ bootId: bootA, startTicks: String(pid) }),
  };
  const store = createRunStore(options);
  const delegate = createExecutionAdapter();
  const prepared = await runnerFor(
    fixture,
    { codex: delegate },
    { runStore: store },
  ).create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  });
  const runId = prepared.run.runId;
  const originalLease = await store.acquireRunLease(runId);
  let current = await store.recordExecutionProcess(originalLease, 4242, {
    processIdentity: { bootId: bootA, startTicks: "4242" },
    namespaceId: "pid:[4026533000]",
  });
  await store.requestOperatorStop({
    runId,
    kind: "pause_requested",
    expectedRevision: current.revision,
    idempotencyKey: "retirement-settlement-stop",
    timing: "immediate",
  });
  await assert.rejects(originalLease.release(), {
    code: "ERR_STOP_RECONCILIATION_REQUIRED",
  });

  originalOwnerAlive = false;
  const interruptedStore = createRunStore({
    ...options,
    processId: 200,
    processIsAlive: (pid) => pid === 200,
    processIdentity: (pid) => ({ bootId: bootB, startTicks: String(pid) }),
  });
  const settlementCrash = Object.assign(
    new Error("Simulated crash before stop settlement"),
    { code: "ERR_TEST_SETTLEMENT_CRASH" },
  );
  const interruptedRunner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        run: () => assert.fail("Recovery must not invoke a provider."),
      },
    },
    {
      runStore: {
        ...interruptedStore,
        settleCheckpoint: () => {
          throw settlementCrash;
        },
      },
    },
  );
  await assert.rejects(
    interruptedRunner.resume({ runId, action: null }),
    settlementCrash,
  );
  current = await interruptedStore.loadRun(runId);
  assert.equal(current.executionProcess, null);
  assert.equal(current.stopRequest.reconciledRevision, null);

  const recoveredStore = createRunStore({
    ...options,
    processId: 300,
    processIsAlive: (pid) => pid === 300,
    processIdentity: (pid) => ({ bootId: bootB, startTicks: String(pid) }),
  });
  const recovered = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        run: () => assert.fail("Recovery must not invoke a provider."),
      },
    },
    { runStore: recoveredStore },
  );
  const paused = (await recovered.resume({ runId, action: null })).run;
  assert.equal(paused.pause.reason, "operator_paused");
  assert.equal(paused.executionProcess, null);
  assert.equal(paused.stopRequest.reconciledRevision, paused.revision);
  assert.equal(await recoveredStore.runIsLeased(runId), false);
  assert.equal(
    await recoveredStore.worktreeIsLeased(fixture.projectPath, runId),
    false,
  );
});

test("settled stop releases its recovered worktree lease after publication failure", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const bootA = "11111111-1111-4111-8111-111111111111";
  const bootB = "22222222-2222-4222-8222-222222222222";
  const options = {
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
    hostName: "recovery-host",
    processId: 100,
    processIsAlive: (pid) => pid === 100,
    processIdentity: (pid) => ({ bootId: bootA, startTicks: String(pid) }),
  };
  const store = createRunStore(options);
  const delegate = createExecutionAdapter();
  const prepared = await runnerFor(
    fixture,
    { codex: delegate },
    { runStore: store },
  ).create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  });
  const runId = prepared.run.runId;
  const originalLease = await store.acquireRunLease(runId);
  const registered = await store.recordExecutionProcess(originalLease, 4242, {
    processIdentity: { bootId: bootA, startTicks: "4242" },
    namespaceId: "pid:[4026533000]",
  });
  await store.requestOperatorStop({
    runId,
    kind: "pause_requested",
    expectedRevision: registered.revision,
    idempotencyKey: "publication-failure-stop",
    timing: "immediate",
  });
  await assert.rejects(originalLease.release(), {
    code: "ERR_STOP_RECONCILIATION_REQUIRED",
  });

  const recoveredStore = createRunStore({
    ...options,
    processId: 200,
    processIsAlive: (pid) => pid === 200,
    processIdentity: (pid) => ({ bootId: bootB, startTicks: String(pid) }),
  });
  const publicationFailure = new Error(
    "Simulated reconciled activity publication failure",
  );
  const recovered = createRunner({
    adapters: {
      codex: {
        ...delegate,
        run: () => assert.fail("Recovery must not invoke a provider."),
      },
    },
    clarifications: createClarificationService({ interactive: false }),
    git: createGitService(),
    loadConfiguration: configurationLoader(),
    onActivity(activity) {
      if (activity.kind === "reconciled") throw publicationFailure;
    },
    runStore: recoveredStore,
  });

  await assert.rejects(
    recovered.resume({ runId, action: null }),
    (cause) => cause === publicationFailure,
  );
  const settled = await recoveredStore.loadRun(runId);
  assert.equal(settled.pause.reason, "operator_paused");
  assert.equal(settled.executionProcess, null);
  assert.equal(settled.stopRequest.reconciledRevision, settled.revision);
  assert.equal(await recoveredStore.runIsLeased(runId), false);
  assert.equal(
    await recoveredStore.worktreeIsLeased(fixture.projectPath, runId),
    false,
  );
});

test("retired Claude execution storage is inode-verified and cleaned after owner loss", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const bootA = "11111111-1111-4111-8111-111111111111";
  const bootB = "22222222-2222-4222-8222-222222222222";
  const options = {
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
    hostName: "recovery-host",
    processId: 100,
    processIsAlive: () => true,
    processIdentity: (pid) => ({ bootId: bootA, startTicks: String(pid) }),
  };
  const store = createRunStore(options);
  const delegate = createExecutionAdapter();
  const runner = runnerFor(fixture, { codex: delegate }, { runStore: store });
  const { run } = await runner.create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  });
  const lease = await store.acquireRunLease(run.runId);
  const root = join(tmpdir(), `agent-runner-claude-${process.getuid()}`);
  await mkdir(root, { mode: 0o700 }).catch((cause) => {
    if (cause.code !== "EEXIST") throw cause;
  });
  const rootInfo = await lstat(root, { bigint: true });
  const intent = {
    id: randomUUID(),
    hostname: hostname(),
    commandIdentity: CLAUDE_STORAGE_IDENTITY,
    phase: "allocating",
    root: {
      path: root,
      device: String(rootInfo.dev),
      inode: String(rootInfo.ino),
    },
    directory: null,
  };
  await store.recordExecutionResource(lease, intent);
  const path = join(root, intent.id);
  t.after(async () => {
    await rm(path, { force: true, recursive: true });
    await rm(`${path}-retained`, { force: true, recursive: true });
  });
  await mkdir(path, { mode: 0o700 });
  const directory = await lstat(path, { bigint: true });
  await store.recordExecutionResource(lease, {
    ...intent,
    phase: "allocated",
    directory: {
      device: String(directory.dev),
      inode: String(directory.ino),
    },
  });
  await writeFile(join(path, "interrupted-cache"), "must not be reused");
  await store.recordExecutionProcess(lease, 4242, {
    processIdentity: { bootId: bootA, startTicks: "4242" },
    namespaceId: "pid:[4026533000]",
  });
  await assert.rejects(lease.release(), {
    code: "ERR_EXECUTION_PROCESS_ACTIVE",
  });

  const recoveredStore = createRunStore({
    ...options,
    processId: 200,
    processIdentity: (pid) => ({ bootId: bootB, startTicks: String(pid) }),
  });
  const interruption = new Error("Reached provider after recovery");
  const leaseInspectionFailure = new Error(
    "Transient lease inspection failure",
  );
  let failLeaseInspection = false;
  let providerCalls = 0;
  const recoveredRunner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run(request) {
          providerCalls++;
          const saved = await recoveredStore.loadRun(run.runId);
          assert.equal(saved.executionProcess, null);
          assert.equal(saved.executionResource, null);
          await assert.rejects(lstat(path), { code: "ENOENT" });
          // A terminal provider failure may also leave a cleanup record.
          // Resume must retire it without invoking another provider turn.
          await request.onResource(intent);
          await mkdir(path, { mode: 0o700 });
          const allocated = await lstat(path, { bigint: true });
          await request.onResource({
            ...intent,
            phase: "allocated",
            directory: {
              device: String(allocated.dev),
              inode: String(allocated.ino),
            },
          });
          throw interruption;
        },
      },
    },
    {
      runStore: {
        ...recoveredStore,
        async acquireRunLease(...args) {
          if (failLeaseInspection) {
            failLeaseInspection = false;
            throw leaseInspectionFailure;
          }
          return recoveredStore.acquireRunLease(...args);
        },
      },
      providers: claudeRecoveryProviders({
        readTopology: () => provingTopology(root),
      }),
      trustedValidation: createTrustedValidationService(),
    },
  );

  const ownedPath = `${path}-retained`;
  await rename(path, ownedPath);
  await mkdir(path, { mode: 0o700 });
  await writeFile(join(path, "replacement"), "unowned");
  const beforeCleanup = await recoveredStore.loadRun(run.runId);
  await assert.rejects(
    recoveredRunner.resume({ runId: run.runId, action: null }),
    { code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE" },
  );
  const blocked = await recoveredStore.loadRun(run.runId);
  assert.deepEqual(blocked.pipelineState, beforeCleanup.pipelineState);
  assert.deepEqual(blocked.executionResource, beforeCleanup.executionResource);
  assert.ok(
    (await recoveredStore.loadRunHistory(run.runId)).events.some(
      (event) => event.activity?.kind === "cleanup-pending",
    ),
  );
  assert.equal(providerCalls, 0);
  failLeaseInspection = true;
  await assert.rejects(
    recoveredRunner.resume({ runId: run.runId, action: null }),
    (cause) => cause === leaseInspectionFailure,
  );
  await assert.rejects(
    recoveredRunner.resume({
      runId: run.runId,
      action: null,
      expectedRevision: blocked.revision - 1,
    }),
    { code: "ERR_RUN_REVISION_CHANGED" },
  );
  assert.equal(await readFile(join(path, "replacement"), "utf8"), "unowned");
  await rm(path, { recursive: true });
  await rename(ownedPath, path);

  await assert.rejects(
    recoveredRunner.resume({ runId: run.runId, action: null }),
    (cause) => {
      assert.equal(cause.name, "AgentBoundaryError", cause.code);
      return true;
    },
  );
  assert.equal(providerCalls, 1);
  const failed = await recoveredStore.loadRun(run.runId);
  assert.equal(failed.pipelineState.workflowState, "FAILED");
  assert.notEqual(failed.executionResource, null);
  const recovered = await recoveredRunner.resume({
    runId: run.runId,
    action: null,
  });
  assert.equal(recovered.run.pipelineState.workflowState, "FAILED");
  assert.equal(recovered.run.pause.code, failed.pause.code);
  assert.equal(providerCalls, 1);
  assert.equal(recovered.run.executionProcess, null);
  assert.equal(recovered.run.executionResource, null);
  await assert.rejects(lstat(path), { code: "ENOENT" });
  assert.equal(await recoveredStore.runIsLeased(run.runId), false);
});

test("failed writable-loss publication retains both leases for same-owner resume", async () => {
  const fixture = await executionLifecycle.preImplementation.restore();
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const { runId } = fixture;
  const rejected = new Error("Writable-loss publication unavailable.");
  let fail = true;
  let calls = 0;
  const delegate = createExecutionAdapter();
  const runner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run(request) {
          if (request.access !== "workspace-write")
            return delegate.run(request);
          assert.equal(++calls, 1);
          await writeFile(join(request.cwd, "partial.txt"), "preserved\n");
          throw new CodexAdapterError("Synthetic writable turn loss.", {
            code: "ERR_CODEX_TURN_INTERRUPTED",
            diagnosticClass: "app_server_stdin_fault",
            ambiguous: true,
          });
        },
      },
    },
    {
      runStore: {
        ...store,
        recordObservationBatch(lease, identity, records, options) {
          if (fail && options.writableTurnLoss !== undefined) throw rejected;
          return store.recordObservationBatch(
            lease,
            identity,
            records,
            options,
          );
        },
        transitionRun(lease, patch, options, guard) {
          if (
            fail &&
            guard?.retireTurnObservation &&
            patch.pause?.code === "ERR_NATIVE_WRITABLE_TURN_LOST"
          )
            throw rejected;
          return store.transitionRun(lease, patch, options, guard);
        },
      },
    },
  );
  await assert.rejects(runner.resume({ runId }), (cause) => cause === rejected);
  const pending = await store.loadRun(runId);
  assert.equal(pending.activeTurn.phase, "implement");
  assert.equal(pending.observations.attempts.at(-1).status, "active");
  assert.equal(await store.runIsLeased(runId), true);
  assert.equal(await store.worktreeIsLeased(fixture.projectPath, runId), true);

  fail = false;
  const { run } = await runner.resume({ runId });
  assert.equal(run.pipelineState.workflowState, "FAILED");
  assert.equal(run.pause.code, "ERR_NATIVE_WRITABLE_TURN_LOST");
  assert.equal(calls, 1);
  assert.equal(await store.runIsLeased(runId), false);
  assert.equal(await store.worktreeIsLeased(fixture.projectPath, runId), false);
  const { events } = await store.loadRunHistory(runId);
  const published = events.find(
    ({ activity }) => activity?.kind === "held-writable-loss-confirmed",
  );
  assert.equal(published.state.activeTurn.phase, "implement");
  assert.deepEqual(
    published.state.observations.attempts.at(-1).writableTurnLoss,
    run.observations.attempts.at(-1).writableTurnLoss,
  );
  assert.equal(
    await readFile(join(fixture.projectPath, "partial.txt"), "utf8"),
    "preserved\n",
  );
});

test("an exact MCP retry recovers an interrupted retained clear through Runner without another write", async () => {
  const fixture = await executionLifecycle.preImplementation.restore();
  const { runId } = fixture;
  const originalPid = 41001;
  let live = true;
  let interrupt = false;
  const lost = new Error("Owner lost before loss observation flush.");
  const processes = {
    stateRoot: fixture.stateRoot,
    processIdentity: (pid) => ({
      bootId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      startTicks: String(pid),
    }),
    processIsAlive: (pid) => pid !== originalPid || live,
  };
  const writer = createRunStore({
    ...processes,
    processId: originalPid,
    onTransitionBoundary(phase) {
      if (interrupt && phase === "event-appended") {
        interrupt = false;
        throw lost;
      }
    },
  });
  const id = randomUUID();
  const root = {
    path: "/tmp/agent-runner-codex-1000",
    device: "1",
    inode: "2",
  };
  const request = {
    id,
    hostname: hostname(),
    commandIdentity: CODEX_STORAGE_IDENTITY,
    phase: "allocating",
    path: join(root.path, `agent-runner-codex-workspace-${id}`),
    root,
    directory: null,
    children: null,
  };
  let ownerLease;
  let writes = 0;
  let input;
  let original;
  const delegate = createExecutionAdapter();
  const first = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run(turn) {
          if (turn.access !== "workspace-write") return delegate.run(turn);
          assert.equal(++writes, 1);
          await writeFile(join(turn.cwd, "partial.txt"), "preserved\n");
          const intent = await turn.onResource(request, {
            kind: "intent",
            cleanup: assert.fail,
          });
          await turn.onResource(intent, {
            kind: "mkdir",
            canIssue: () => true,
            verify() {},
            initiate() {},
          });
          const resource = await turn.onResource(intent, {
            kind: "allocated",
            verify() {},
            directory: { device: "1", inode: "3" },
            children: {
              tmp: { device: "1", inode: "4" },
              cache: { device: "1", inode: "5" },
              runtime: { device: "1", inode: "6" },
            },
          });
          const current = await writer.loadRun(runId);
          input = {
            runId,
            expectedRevision: current.revision,
            action: null,
            idempotencyKey: "retained-scratch-dispatch",
          };
          original = { id: randomUUID(), expectedRevision: current.revision };
          const saved = await writer.beginAction({
            key: input.idempotencyKey,
            tool: "run_resume",
            arguments: {
              runId,
              expectedRevision: current.revision,
              action: null,
            },
            context: {
              runId,
              expectedRevision: current.revision,
              dispatch: {
                ...original,
                owner: {
                  pid: originalPid,
                  hostname: request.hostname,
                  processIdentity: processes.processIdentity(originalPid),
                },
              },
            },
          });
          await saved.release();
          await writer.recordRecoveryDispatch(ownerLease, original);
          const failure = new CodexAdapterError(
            "Synthetic writable turn loss.",
            {
              code: "ERR_CODEX_TURN_INTERRUPTED",
              diagnosticClass: "app_server_stdin_fault",
              ambiguous: true,
            },
          );
          await turn.onNativeAttemptSettled(1, failure);
          interrupt = true;
          await assert.rejects(
            turn.onResource(resource, {
              kind: "clear",
              settle: () => ({
                kind: "retained-without-removal",
                reason: "helper-unavailable",
              }),
            }),
            (cause) => cause === lost,
          );
          throw failure;
        },
      },
    },
    {
      runStore: {
        ...writer,
        recordStorageCustody(lease, ...args) {
          ownerLease = lease;
          return writer.recordStorageCustody(lease, ...args);
        },
        recordObservationBatch(lease, identity, records, options) {
          if (options.writableTurnLoss !== undefined) throw lost;
          return writer.recordObservationBatch(
            lease,
            identity,
            records,
            options,
          );
        },
      },
    },
  );
  await assert.rejects(first.resume({ runId }));
  const interrupted = await writer.loadRunHistory(runId);
  const proof = interrupted.pendingRetainedWritableLoss;
  assert.ok(proof);
  assert.equal(proof.failure.failureClass, "app_server_stdin_fault");
  assert.equal(interrupted.run.executionResource, null);
  const clear = interrupted.events.at(-1);
  assert.deepEqual(clear.resourceWitness.writableLoss, proof);

  const replacement = createRunStore({ ...processes, processId: 41002 });
  await assert.rejects(replacement.acquireRunLease(runId), {
    code: "ERR_RUN_LEASED",
  });
  live = false;
  const runner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        probe() {
          assert.fail("Confirmed writable loss requires no provider probe.");
        },
        run(turn) {
          if (turn.access === "workspace-write") writes++;
          assert.fail(
            "Writable-loss recovery must settle before provider work.",
          );
        },
      },
    },
    {
      runStore: {
        ...replacement,
        async recordObservationBatch(lease, ...args) {
          await assert.rejects(replacement.acquireRunLease(runId), {
            code: "ERR_RUN_LEASED",
          });
          return replacement.recordObservationBatch(lease, ...args);
        },
      },
    },
  );
  const launches = [];
  const control = createMcpControlPlane({
    runner,
    runStore: replacement,
    async launchRun(id, action, { dispatch, expectedRuntimeCompatibility }) {
      launches.push(dispatch);
      assert.notEqual(dispatch.id, original.id);
      assert.equal(dispatch.expectedRevision, clear.revision);
      await runner.resume({
        runId: id,
        action,
        expectedRevision: dispatch.expectedRevision,
        expectedRuntimeCompatibility,
        dispatch,
      });
    },
  });
  assert.deepEqual(await control.runResume(input), { runId });
  assert.deepEqual(await control.runResume(input), { runId });
  assert.equal(launches.length, 1);
  assert.equal(writes, 1);
  const { run, pendingRetainedWritableLoss, events } =
    await replacement.loadRunHistory(runId);
  assert.equal(pendingRetainedWritableLoss, null);
  assert.equal(run.pipelineState.workflowState, "FAILED");
  assert.equal(run.pause.code, "ERR_NATIVE_WRITABLE_TURN_LOST");
  assert.deepEqual(run.observations.attempts.at(-1).writableTurnLoss, proof);
  assert.equal(
    events.filter(({ resourceWitness }) => resourceWitness !== undefined)
      .length,
    1,
  );
  assert.equal(
    events.filter(
      ({ activity }) => activity?.kind === "held-writable-loss-confirmed",
    ).length,
    1,
  );
  assert.equal(await replacement.runIsLeased(runId), false);
  assert.equal(
    await replacement.worktreeIsLeased(fixture.projectPath, runId),
    false,
  );
  assert.equal(
    await readFile(join(fixture.projectPath, "partial.txt"), "utf8"),
    "preserved\n",
  );
});
