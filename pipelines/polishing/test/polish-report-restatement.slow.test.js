import assert from "node:assert/strict";
import {
  appendFile,
  lstat,
  mkdir,
  readFile,
  writeFile,
} from "node:fs/promises";
import { hostname } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { isDeepStrictEqual } from "node:util";

import {
  createClarificationService,
  createGitService,
  createRunner,
  createRunStore,
  createTrustedValidationService,
  GitSafetyError,
} from "../../../src/index.js";
import { createMcpControlPlane } from "../../../src/mcp/index.js";
import { migratePipelineState } from "../../../src/pipeline-registry.js";
import { runObservedAttempt } from "../../../src/runner/observations.js";
import { modelCatalogMiss } from "../../../test/support/model-catalog.js";
import {
  configurationLoader,
  createExecutionAdapter,
  operatorFixture,
  RUNNER_CONFIGURATION,
} from "../../../test/support/runner.js";
import { polishingPipeline } from "../src/index.js";
import {
  assertRun,
  completedPolishState,
  completedRestatementFingerprint,
  polishRestatementBindingFingerprint,
} from "../src/workflow-contract.js";
import {
  CONFIGURATION_REFUSAL_MARKER as MARKER,
  invalidPolishCompletion as invalidCompletion,
  polishingCompleted,
  REJECTED_POLISH_REPORT_DIAGNOSTIC as DIAGNOSTIC,
  REJECTED_POLISH_REPORT_FAILURE as FAILURE,
  unconfirmedReportReceipt as receiptUnconfirmed,
} from "./support/index.js";

async function restatementRunner(
  t,
  {
    restate = [],
    polish,
    offer = true,
    storeOptions = {},
    roleOverrides = {},
    settingOverrides = {},
    git = createGitService(),
    onActivity = () => {},
    externalGuidance = false,
  } = {},
) {
  const fixture = await operatorFixture(t, "polishing");
  const configurationRoot = externalGuidance
    ? join(fixture.workspace, "infrastructure")
    : join(fixture.projectPath, "LOCAL_ARTIFACTS");
  const configurationPath = join(configurationRoot, "agent-runner.json");
  const guidancePath = externalGuidance
    ? join(configurationRoot, "finalization.md")
    : null;
  await mkdir(configurationRoot);
  if (guidancePath !== null)
    await writeFile(guidancePath, "# Finalization guidance\n");
  await writeFile(
    configurationPath,
    JSON.stringify({
      schemaVersion: 1,
      ...(externalGuidance
        ? {
            infrastructure: {
              schemaVersion: 1,
              placement: "external",
              projectPath: fixture.projectPath,
              rootPath: configurationRoot,
            },
            pipelines: { polishing: { finalization: "finalization.md" } },
          }
        : {}),
    }) + "\n",
  );
  const adapter = createExecutionAdapter();
  const fallback = adapter.run.bind(adapter);
  const restatements = [];
  const ordinaryPolish = [];
  let sessions = 0;
  adapter.run = async (request) => {
    if (
      request.prompt.includes("Polish the existing local repository changes")
    ) {
      ordinaryPolish.push(request);
      await polish?.(request);
      await writeFile(
        join(request.cwd, "feature.js"),
        "export const value = 1;\n",
      );
      return {
        output: "structured",
        structured: invalidCompletion(),
        sessionId: `polish-${++sessions}`,
      };
    }
    if (!request.prompt.includes("Completion-report restatement"))
      return fallback(request);
    restatements.push(request);
    const outcome = restate.shift() ?? polishingCompleted();
    if (outcome instanceof Error) throw outcome;
    if (typeof outcome === "function") return outcome(request);
    return {
      output: "structured",
      structured: outcome,
      sessionId: `restatement-${++sessions}`,
    };
  };
  const configuration = {
    ...RUNNER_CONFIGURATION,
    pipelines: { polishing: { finalization: "none" } },
  };
  const store = createRunStore({
    stateRoot: fixture.stateRoot,
    ...storeOptions,
  });
  const open = (runStore = store, options = {}) =>
    createRunner({
      adapters: { codex: adapter },
      clarifications: createClarificationService({ interactive: false }),
      git,
      loadConfiguration: configurationLoader(configuration),
      onActivity,
      runStore,
      ...options,
    });
  const { run } = await open(store).create({
    pipelineId: "polishing",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    ...(externalGuidance
      ? { projectConfigurationPath: configurationPath }
      : {}),
    roleOverrides,
    settingOverrides,
  });
  const f = {
    fixture,
    adapter,
    configurationPath,
    guidancePath,
    store,
    open,
    run,
    restatements,
    ordinaryPolish,
  };
  if (offer) {
    f.run = (await open(store).resume({ runId: run.runId })).run;
    assert.equal(f.run.pause.reason, "polish_report_rejected");
  }
  return f;
}

// Loses only the restatement turn's retirement acknowledgement.
function lossyRetirement(store) {
  return {
    ...store,
    async finishAgentTurn(lease, turn) {
      const next = await store.finishAgentTurn(lease, turn);
      if (turn.phase === "polish") throw new Error("Acknowledgement lost.");
      return next;
    },
  };
}

test("Runner settlement replays with the normalized restatement report", async (t) => {
  const f = await restatementRunner(t, {
    restate: [{ ...polishingCompleted(), summary: "  Restated.  " }],
  });
  const { runId } = f.run;
  const received = new Error("Stopped after restatement settlement.");
  await assert.rejects(
    f
      .open({
        ...f.store,
        async transitionRun(lease, patch, options) {
          const next = await f.store.transitionRun(lease, patch, options);
          if (patch.pipelineState?.polishReportRestatement?.stage === "settled")
            throw received;
          return next;
        },
      })
      .resume({ runId }),
    (cause) => cause === received,
  );
  const reopened = createRunStore({ stateRoot: f.fixture.stateRoot });
  const { run, events } = await reopened.loadRunHistory(runId);
  assert.equal(run.pipelineState.workflowState, "REVIEW");
  assert.equal(run.pipelineState.polishSummary, "Restated.");
  assert.equal(run.pipelineState.polishReportRestatement.stage, "settled");
  const retirementIndex = events.findIndex(
    ({ completedReportFingerprint }) =>
      completedReportFingerprint !== undefined,
  );
  assert.ok(retirementIndex > 0);
  const missingFingerprint = structuredClone(events);
  delete missingFingerprint[retirementIndex].completedReportFingerprint;
  await replayRejects(f, missingFingerprint);
});

test("lost restatement acknowledgements settle without another Worker call", async (t) => {
  await Promise.all(
    ["consumption", "child session"].map((boundary) =>
      t.test(boundary, async (t) => {
        const f = await restatementRunner(t);
        const { runId } = f.run;
        const lost = new Error("Acknowledgement lost.");
        const store = {
          ...f.store,
          async transitionRun(lease, patch, options) {
            const next = await f.store.transitionRun(lease, patch, options);
            if (
              boundary === "consumption" &&
              patch.pipelineState?.polishReportRestatement?.stage === "consumed"
            )
              throw lost;
            return next;
          },
          async recordChildSession(...args) {
            await f.store.recordChildSession(...args);
            throw lost;
          },
        };
        await assert.rejects(
          f.open(store).resume({ runId }),
          (error) => error === lost,
        );
        const reopened = createRunStore({ stateRoot: f.fixture.stateRoot });
        const interrupted = await reopened.loadRun(runId);
        const record = interrupted.pipelineState.polishReportRestatement;
        const calls = boundary === "consumption" ? 0 : 1;
        assert.equal(record.stage, "consumed");
        assert.equal(record.startedAfter === null, calls === 0);
        assert.equal(interrupted.activeTurn, null);
        assert.equal(
          interrupted.sessionLineage.children.length,
          f.run.sessionLineage.children.length + calls,
        );
        assert.equal(f.restatements.length, calls);
        await assert.rejects(f.open(reopened).resume({ runId }), {
          code: "ERR_INVALID_POLISHING_OUTPUT",
        });
        const { run: terminal } = await f.open().status(runId);
        assert.equal(terminal.pipelineState.workflowState, "FAILED");
        assert.deepEqual(terminal.pause, FAILURE);
        assert.deepEqual(
          terminal.pipelineState.polishReportRestatement,
          record,
        );
        assert.equal(terminal.activeTurn, null);
        const { run: resumed } = await f.open(reopened).resume({ runId });
        assert.equal(resumed.revision, terminal.revision);
        assert.equal(f.restatements.length, calls);
      }),
    ),
  );
});

async function hasRefusalMarker(f) {
  const { events } = await f.store.loadRunHistory(f.run.runId);
  return events.some(({ activity }) => isDeepStrictEqual(activity, MARKER));
}

const CONFIGURATION_PAUSE = Object.freeze({
  reason: "project_configuration_changed",
  code: "ERR_PROJECT_CONFIGURATION_CHANGED",
});

const changeConfiguration = (f) =>
  writeFile(f.configurationPath, '{"schemaVersion":1,"pipelines":{}}\n');
const restoreConfiguration = (f) =>
  writeFile(f.configurationPath, '{"schemaVersion":1}\n');

async function recordResource(fixture, record) {
  const path = join(fixture.workspace, "storage");
  const id = "11111111-1111-4111-8111-111111111111";
  await mkdir(path, { mode: 0o700 });
  const identity = async (path) => {
    const stat = await lstat(path, { bigint: true });
    return { device: String(stat.dev), inode: String(stat.ino) };
  };
  const intent = {
    id,
    hostname: hostname(),
    commandIdentity: "a".repeat(64),
    phase: "allocating",
    root: { path, ...(await identity(path)) },
    directory: null,
  };
  await record(intent);
  const directory = join(path, id);
  await mkdir(directory, { mode: 0o700 });
  await record({
    ...intent,
    phase: "allocated",
    directory: await identity(directory),
  });
}

// Use MCP's real intent and dispatch receipts with an injected detached launcher.
async function retryDetachedRestatement(f, store, resume, boundary) {
  const { runId } = f.run;
  const before = await store.loadRun(runId);
  const input = {
    runId,
    expectedRevision: before.revision,
    action: null,
    idempotencyKey: `restatement-${boundary}`,
  };
  let launches = 0;
  let dispatch;
  let interruption;
  const options = {
    runner: f.open(store),
    runStore: store,
    async launchRun(id, action, launch) {
      launches++;
      dispatch = launch.dispatch;
      try {
        await resume(
          {
            runId: id,
            action,
            dispatch,
            expectedRuntimeCompatibility: launch.expectedRuntimeCompatibility,
          },
          launches === 1,
        );
      } catch (cause) {
        if (launches === 1) interruption = cause;
        throw cause;
      }
    },
  };
  const probes = f.adapter.probes.length;
  await assert.rejects(createMcpControlPlane(options).runResume(input), {
    code: "ERR_DETACHED_START_FAILED",
  });
  assert.equal(interruption?.code, "ERR_EXECUTION_RECEIPT_UNPUBLISHED");
  assert.deepEqual(await store.inspectRecoveryDispatch(runId, dispatch), {
    started: true,
    ready: false,
    retryable: true,
  });
  assert.equal(await hasRefusalMarker(f), true);
  await restoreConfiguration(f);
  for (let repeat = 0; repeat < 2; repeat++)
    assert.deepEqual(await createMcpControlPlane(options).runResume(input), {
      runId,
    });
  const { run } = await f
    .open(createRunStore({ stateRoot: f.fixture.stateRoot }))
    .status(runId);
  assert.deepEqual(run.pause, CONFIGURATION_PAUSE);
  assert.equal(run.activeTurn, null);
  assert.equal(run.executionProcess, null);
  assert.equal(run.executionResource, null);
  assert.deepEqual(
    run.pipelineState.polishReportRestatement,
    before.pipelineState.polishReportRestatement,
  );
  assert.equal(f.restatements.length, 1);
  assert.equal(f.adapter.probes.length, probes);
  assert.equal(launches, 2);
}

test("the Runner records refusal evidence only for the consumed attempt", async (t) => {
  await Promise.all([
    t.test(
      "offer resume defers Runner probes and stops on drift",
      async (t) => {
        const f = await restatementRunner(t);
        const probes = f.adapter.probes.length;
        await writeFile(join(f.fixture.projectPath, "drift.txt"), "drift\n");
        const { run } = await f.open().resume({ runId: f.run.runId });
        assert.equal(run.pause.reason, "unsafe_git_state");
        assert.equal(
          run.pipelineState.polishReportRestatement.stage,
          "offered",
        );
        assert.equal(f.adapter.probes.length, probes);
        assert.equal(f.restatements.length, 0);
      },
    ),
    t.test(
      "adapter-exit refusal survives a lost retirement acknowledgement",
      async (t) => {
        const f = await restatementRunner(t, {
          restate: [
            async () => {
              await changeConfiguration(f);
              return {
                output: "structured",
                structured: polishingCompleted(),
                sessionId: "restated",
              };
            },
          ],
        });
        await assert.rejects(
          f.open(lossyRetirement(f.store)).resume({ runId: f.run.runId }),
          /Acknowledgement lost/u,
        );
        assert.equal(await hasRefusalMarker(f), true);
        await restoreConfiguration(f);
        const { run } = await f.open().resume({ runId: f.run.runId });
        assert.deepEqual(run.pause, CONFIGURATION_PAUSE);
        assert.equal(run.activeTurn, null);
        assert.equal(f.restatements.length, 1);
      },
    ),
    t.test(
      "contamination survives later stops and resume admission",
      async (t) => {
        const f = await restatementRunner(t, {
          restate: [
            async (request) => {
              await writeFile(join(request.cwd, "restated.txt"), "write\n");
              await changeConfiguration(f);
              return {
                output: "structured",
                structured: polishingCompleted(),
                sessionId: "restated",
              };
            },
          ],
        });
        const { run: contaminated } = await f
          .open()
          .resume({ runId: f.run.runId });
        assert.equal(
          contaminated.pause.reason,
          "read_only_agent_mutated_repository",
        );
        const stopRunner = f.open();
        await stopRunner.requestOperatorStop({
          runId: contaminated.runId,
          kind: "pause_requested",
          expectedRevision: contaminated.revision,
          idempotencyKey: "contamination-stop",
        });
        const { run: stopped } = await f
          .open()
          .resume({ runId: contaminated.runId });
        assert.equal(stopped.pause.reason, "operator_paused");
        const explanation =
          "A read-only check detected repository changes since the saved snapshot. A fresh run from an uncontaminated worktree is required.";
        const evidence = "Changed snapshot domains: untracked-content.";
        const control = createMcpControlPlane({
          runner: f.open(),
          runStore: f.store,
        });
        const publicPause = async ({ runId, revision }) => {
          const status = await control.runStatus({ runId });
          const waited = await control.runWait({
            runId,
            cursor: revision,
            timeoutMs: 0,
          });
          assert.equal(waited.timedOut, false);
          assert.deepEqual(waited.pause, status.pause);
          return status.pause;
        };
        const pause = await publicPause(stopped);
        assert.deepEqual(pause.evidence, [
          `Retained blocker: ${explanation}`,
          evidence,
        ]);
        assert.deepEqual(pause.nextActions, [{ type: "resume", action: null }]);
        const { run: restored } = await f
          .open()
          .resume({ runId: contaminated.runId });
        assert.deepEqual(restored.pause, contaminated.pause);
        assert.equal(f.restatements.length, 1);
        const restoredPause = await publicPause(restored);
        assert.equal(
          restoredPause.reason,
          "read_only_agent_mutated_repository",
        );
        assert.equal(restoredPause.explanation, explanation);
        assert.deepEqual(restoredPause.evidence, [evidence]);
        assert.deepEqual(restoredPause.nextActions, [
          { type: "start-new-run", requirement: "uncontaminated-worktree" },
        ]);
      },
    ),
  ]);
});

const TURN = Object.freeze({ role: "worker", phase: "polish" });
const TURN_STARTED = Object.freeze({
  actor: "worker",
  phase: "polish",
  kind: "turn-started",
  message: "worker polish turn started.",
});
const PERSISTED = Object.freeze({
  actor: "runner",
  phase: "test",
  kind: "persisted",
  message: "Persisted a restatement test state.",
});

test("a pending restatement stop retains refusal evidence through failed cleanup", async (t) => {
  const f = await restatementRunner(t, {
    restate: [
      async (request) => {
        await recordResource(f.fixture, request.onResource);
        await changeConfiguration(f);
        const current = await f.store.loadRun(f.run.runId);
        await f.store.requestOperatorStop({
          runId: current.runId,
          kind: "pause_requested",
          expectedRevision: current.revision,
          idempotencyKey: "restatement-cleanup-stop",
        });
        throw receiptUnconfirmed();
      },
    ],
  });
  const service = createTrustedValidationService({ git: createGitService() });
  let canRecover = false;
  const runner = f.open(f.store, {
    trustedValidation: {
      ...service,
      async recoverResources(request) {
        if (!canRecover)
          throw Object.assign(new Error("Cleanup proof unavailable."), {
            code: "ERR_TRUSTED_VALIDATION_RESOURCE_UNVERIFIABLE",
          });
        return service.recoverResources(request);
      },
    },
  });
  const { runId } = f.run;
  await assert.rejects(runner.resume({ runId }), {
    code: "ERR_TRUSTED_VALIDATION_RESOURCE_UNVERIFIABLE",
  });
  const coldStore = createRunStore({ stateRoot: f.fixture.stateRoot });
  const interrupted = await coldStore.loadRun(runId);
  assert.equal(interrupted.stopRequest.reconciledRevision, null);
  assert.equal(interrupted.executionResource?.phase, "allocated");
  assert.deepEqual(interrupted.activeTurn, TURN);
  assert.equal(await hasRefusalMarker(f), true);

  await restoreConfiguration(f);
  canRecover = true;
  const { run: settled } = await runner.resume({ runId });
  assert.equal(settled.pause.reason, "operator_paused");
  assert.deepEqual(settled.pause.operatorResume.pause, CONFIGURATION_PAUSE);
  assert.equal(settled.activeTurn, null);
  assert.equal(settled.executionResource, null);
  assert.deepEqual((await coldStore.loadRun(runId)).pause, settled.pause);
  assert.equal(f.restatements.length, 1);
});

async function interruptedRefusalPublication(
  t,
  method,
  { operatorStop = true, git = createGitService(), settingOverrides } = {},
) {
  let configurationRefused = false;
  const owner = (processId) => ({
    hostName: "refusal-fixture",
    processId,
    processIsAlive: (pid) => pid === processId,
    processIdentity: (pid) => ({
      bootId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      startTicks: String(pid),
    }),
  });
  const f = await restatementRunner(t, {
    storeOptions: owner(101),
    settingOverrides,
    git: {
      ...git,
      async inspectPath(options) {
        const inspection = await git.inspectPath(options);
        return configurationRefused && options.path === f.configurationPath
          ? { ...inspection, ignored: false }
          : inspection;
      },
    },
    restate: [
      async () => {
        configurationRefused = true;
        if (operatorStop) {
          const current = await f.store.loadRun(f.run.runId);
          await f.store.requestOperatorStop({
            runId: current.runId,
            kind: "pause_requested",
            expectedRevision: current.revision,
            idempotencyKey: "unpublished-refusal-stop",
          });
        }
        return {
          output: "structured",
          structured: polishingCompleted(),
          sessionId: "restated",
        };
      },
    ],
  });
  const runner = f.open({
    ...f.store,
    async [method]() {
      configurationRefused = false;
      throw new Error("Refusal write failed before append.");
    },
  });
  const { runId } = f.run;
  await assert.rejects(runner.resume({ runId }), {
    code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
  });
  const coldStore = createRunStore({
    stateRoot: f.fixture.stateRoot,
    ...owner(202),
  });
  const interrupted = await coldStore.loadRun(runId);
  if (operatorStop)
    assert.equal(interrupted.stopRequest.reconciledRevision, null);
  else assert.equal(interrupted.stopRequest, null);
  assert.deepEqual(interrupted.activeTurn, TURN);
  assert.equal(await hasRefusalMarker(f), false);
  return { f, coldStore, runId };
}

test("a pending stop cannot retire a restatement with an unpublished refusal", async (t) => {
  const { f, coldStore, runId } = await interruptedRefusalPublication(
    t,
    "recordConfigurationRefusal",
  );
  const { run: settled } = await f.open(coldStore).resume({ runId });
  assert.equal(settled.pause.reason, "operator_paused");
  assert.deepEqual(settled.pause.operatorResume.pause, CONFIGURATION_PAUSE);
  assert.equal(settled.activeTurn, null);
  assert.equal(await hasRefusalMarker(f), true);
  assert.deepEqual((await coldStore.loadRun(runId)).pause, settled.pause);
  const { run: restored } = await f.open(coldStore).resume({ runId });
  assert.deepEqual(restored.pause, CONFIGURATION_PAUSE);
  assert.equal(f.restatements.length, 1);
});

test("cold recovery retains a guard interrupted before the refusal intent is saved", async (t) => {
  const { f, coldStore, runId } = await interruptedRefusalPublication(
    t,
    "prepareConfigurationRefusal",
  );
  const replacement = f.open(coldStore);
  await assert.rejects(replacement.resume({ runId }), {
    code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
  });
  const pending = await coldStore.loadRun(runId);
  assert.equal(pending.stopRequest.reconciledRevision, null);
  assert.deepEqual(pending.activeTurn, TURN);
  assert.equal(await hasRefusalMarker(f), false);

  await writeFile(join(f.fixture.projectPath, "contamination.txt"), "drift\n");
  const { run: stopped } = await replacement.resume({ runId });
  assert.equal(stopped.activeTurn, null);
  assert.equal(stopped.pause.reason, "operator_paused");
  assert.equal(
    stopped.pause.operatorResume.pause.reason,
    "read_only_agent_mutated_repository",
  );
  assert.equal(await hasRefusalMarker(f), false);
  assert.equal(f.restatements.length, 1);
});

test("cold cancellation retains an unknown guard outcome with clean bindings", async (t) => {
  const { f, coldStore, runId } = await interruptedRefusalPublication(
    t,
    "prepareConfigurationRefusal",
    { operatorStop: false },
  );
  const interrupted = await coldStore.loadRun(runId);
  const guardPath = join(
    await coldStore.getRunDirectory(runId),
    ".custody-configuration-refusal.json",
  );
  const guard = await readFile(guardPath, "utf8");
  assert.equal(JSON.parse(guard).checking, true);
  await coldStore.requestOperatorStop({
    runId,
    kind: "cancel_requested",
    expectedRevision: interrupted.revision,
    idempotencyKey: "unknown-guard-cancel",
  });
  const { run: canceled } = await f.open(coldStore).resume({ runId });
  assert.equal(canceled.pipelineState.workflowState, "CANCELED");
  assert.equal(canceled.stopRequest.reconciledRevision, canceled.revision);
  assert.equal(canceled.stopRequest.settlement.kind, "quiescent");
  assert.equal(canceled.activeTurn, null);
  assert.equal(canceled.pause.reason, "operator_canceled");
  assert.equal(canceled.pause.operatorResume.pause, null);
  assert.deepEqual(
    canceled.pipelineState.polishReportRestatement,
    interrupted.pipelineState.polishReportRestatement,
  );
  assert.equal(await readFile(guardPath, "utf8"), guard);
  assert.equal(await hasRefusalMarker(f), false);
  const reopened = createRunStore({ stateRoot: f.fixture.stateRoot });
  await assert.rejects(f.open(reopened).resume({ runId }), {
    code: "ERR_RUN_CANCELED",
  });
  assert.deepEqual(await reopened.loadRun(runId), canceled);
  assert.equal(f.restatements.length, 1);
});

test("a live snapshot race keeps a journaled configuration refusal recoverable", async (t) => {
  const git = createGitService();
  const race = new GitSafetyError("Repository changed while being inspected.", {
    code: "ERR_GIT_SNAPSHOT_RACE",
  });
  let configurationRefused = false;
  const f = await restatementRunner(t, {
    settingOverrides: { mode: "combined" },
    git: {
      ...git,
      async inspectPath(options) {
        const inspection = await git.inspectPath(options);
        return configurationRefused && options.path === f.configurationPath
          ? { ...inspection, ignored: false }
          : inspection;
      },
      async assertUnchanged(snapshot, observeEntries) {
        if (!configurationRefused)
          return git.assertUnchanged(snapshot, observeEntries);
        assert.equal(await hasRefusalMarker(f), true);
        configurationRefused = false;
        throw race;
      },
    },
    restate: [
      () => {
        configurationRefused = true;
        return {
          output: "structured",
          structured: polishingCompleted(),
          sessionId: "restated",
        };
      },
    ],
  });
  const { runId } = f.run;
  await assert.rejects(f.open().resume({ runId }), (cause) => cause === race);
  const coldStore = createRunStore({ stateRoot: f.fixture.stateRoot });
  const interrupted = await coldStore.loadRun(runId);
  assert.equal(interrupted.pipelineState.workflowState, "POLISH");
  assert.equal(
    interrupted.pipelineState.polishReportRestatement.stage,
    "consumed",
  );
  assert.deepEqual(interrupted.activeTurn, TURN);
  assert.equal(interrupted.pause, null);

  const { run: paused } = await f.open(coldStore).resume({ runId });
  assert.deepEqual(paused.pause, CONFIGURATION_PAUSE);
  assert.equal(paused.activeTurn, null);
  assert.equal(f.restatements.length, 1);
  const { events } = await coldStore.loadRunHistory(runId);
  assert.equal(
    events.filter(({ activity }) => isDeepStrictEqual(activity, MARKER)).length,
    1,
  );
  assert.ok(
    events.every(({ state }) => state.pipelineState.workflowState !== "FAILED"),
  );
});

test("cold recovery retries a snapshot race before settling external task drift", async (t) => {
  const git = createGitService();
  let race = false;
  const { f, coldStore, runId } = await interruptedRefusalPublication(
    t,
    "prepareConfigurationRefusal",
    {
      operatorStop: false,
      settingOverrides: { mode: "combined" },
      git: {
        ...git,
        async reconcileInterrupted(...args) {
          if (race) {
            race = false;
            throw new GitSafetyError(
              "Repository changed while being inspected.",
              { code: "ERR_GIT_SNAPSHOT_RACE" },
            );
          }
          return git.reconcileInterrupted(...args);
        },
      },
    },
  );
  const replacement = f.open(coldStore);
  await assert.rejects(replacement.resume({ runId }), {
    code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
  });
  const pending = await coldStore.loadRun(runId);
  assert.deepEqual(pending.activeTurn, TURN);
  assert.equal(pending.pause, null);
  assert.equal(pending.pipelineState.settings.mode, "combined");
  const guardPath = join(
    await coldStore.getRunDirectory(runId),
    ".custody-configuration-refusal.json",
  );
  const guard = await readFile(guardPath, "utf8");
  await writeFile(
    join(f.fixture.taskPath, "task.md"),
    "# Changed task input\n",
  );
  race = true;
  await assert.rejects(replacement.resume({ runId }), {
    code: "ERR_GIT_SNAPSHOT_RACE",
  });
  const raced = await coldStore.loadRun(runId);
  assert.equal(raced.pipelineState.workflowState, "POLISH");
  assert.deepEqual(raced.activeTurn, TURN);
  assert.deepEqual(
    raced.pipelineState.polishReportRestatement,
    pending.pipelineState.polishReportRestatement,
  );
  assert.equal(raced.pause, null);
  assert.equal(await readFile(guardPath, "utf8"), guard);

  const { run: paused } = await f.open(coldStore).resume({ runId });
  assert.equal(paused.stopRequest, null);
  assert.equal(paused.activeTurn, null);
  assert.equal(paused.pause.reason, "task_input_changed");
  assert.equal(await readFile(guardPath, "utf8"), guard);
  assert.equal(await hasRefusalMarker(f), false);
  const { events } = await coldStore.loadRunHistory(runId);
  const retirement = events.find(
    ({ state }) =>
      state.revision > pending.revision && state.activeTurn === null,
  );
  assert.equal(retirement.state.pause.reason, "task_input_changed");
  assert.ok(
    events.every(({ state }) => state.pipelineState.workflowState !== "FAILED"),
  );
  assert.equal(f.restatements.length, 1);
});

for (const [drift, reason, code] of [
  [
    "external guidance",
    "finalization_skill_invalid",
    "ERR_FINALIZATION_GUIDANCE_CHANGED",
  ],
  [
    "validation infrastructure",
    "unsafe_git_state",
    "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
  ],
]) {
  test(`cold recovery settles changed ${drift} before retiring an unresolved guard`, async (t) => {
    let infrastructureChanged = false;
    const git = createGitService();
    const f = await restatementRunner(t, {
      externalGuidance: true,
      restate: [receiptUnconfirmed()],
      git: {
        ...git,
        async validationInfrastructureFingerprint(options) {
          const fingerprint =
            await git.validationInfrastructureFingerprint(options);
          if (!infrastructureChanged) return fingerprint;
          const firstDigit = fingerprint[0] === "a" ? "b" : "a";
          return firstDigit + fingerprint.slice(1);
        },
      },
    });
    const { runId } = f.run;
    assert.equal(
      f.run.pipelineState.finalizationGuidance.skillPath,
      "finalization://finalization.md",
    );
    await assert.rejects(f.open().resume({ runId }), {
      code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
    });
    // Leave the durable guard in its pre-inspection state and replace the Runner.
    const lease = await f.store.acquireRunLease(runId);
    try {
      await f.store.beginConfigurationGuard(lease, TURN);
    } finally {
      await lease.release();
    }
    const coldStore = createRunStore({ stateRoot: f.fixture.stateRoot });
    const pending = await coldStore.loadRun(runId);
    assert.deepEqual(pending.activeTurn, TURN);
    assert.equal(pending.stopRequest, null);
    const task = join(f.fixture.taskPath, "task.md");
    const taskBefore = await readFile(task, "utf8");
    if (drift === "external guidance")
      await appendFile(f.guidancePath, "\nReview the updated guidance.\n");
    else infrastructureChanged = true;
    await git.assertUnchanged(pending.pipelineState.repositoryBaseline);
    assert.equal(await readFile(task, "utf8"), taskBefore);

    const { run: paused } = await f.open(coldStore).resume({ runId });
    assert.equal(paused.activeTurn, null);
    assert.deepEqual(paused.hashes, pending.hashes);
    assert.equal(paused.pause.reason, reason);
    assert.equal(paused.pause.code, code);
    assert.equal(await hasRefusalMarker(f), false);
    const { events } = await coldStore.loadRunHistory(runId);
    const retirement = events.find(
      ({ state }) =>
        state.revision > pending.revision && state.activeTurn === null,
    );
    assert.deepEqual(retirement.state.pause, paused.pause);
    assert.equal(f.restatements.length, 1);
  });
}

function nextEvent(previous, activity, change) {
  const event = structuredClone(previous);
  delete event.catalogCheckpoint;
  delete event.writableCatalogRejection;
  delete event.commitCatalogRejection;
  delete event.completedReportFingerprint;
  event.revision += 1;
  event.state.revision += 1;
  event.recordedAt = event.state.updatedAt = new Date(
    Date.parse(previous.recordedAt) + 1,
  ).toISOString();
  event.activity = activity;
  change(event.state);
  return event;
}

async function replayRejects(f, events, code = "ERR_INVALID_EVENT_LOG") {
  const directory = await f.store.getRunDirectory(f.run.runId);
  await writeFile(
    join(directory, "events.jsonl"),
    `${events.map((event) => JSON.stringify(event)).join("\n")}\n`,
  );
  await writeFile(
    join(directory, "state.json"),
    `${JSON.stringify(events.at(-1).state)}\n`,
  );
  const load = createRunStore({ stateRoot: f.fixture.stateRoot }).loadRun(
    f.run.runId,
  );
  if (code === null) return load;
  await assert.rejects(load, { code });
}

function omitCompletionFields(state) {
  delete state.indexByteBaseline;
  delete state.priorStaging;
  delete state.noChangeCompletion;
}

test("the initial checkpoint rejects a well-formed restatement offer before append and on replay", async (t) => {
  const f = await restatementRunner(t);
  const { events } = await f.store.loadRunHistory(f.run.runId);
  assert.equal(events[0].state.pipelineState.polishStarted, false);
  assert.equal(events[0].state.pipelineState.polishReportRestatement, null);
  const { pipelineState, pause, hashes, counters } = f.run;
  const initialOffer = structuredClone(events[0]);
  Object.assign(initialOffer.state, { pipelineState, pause, hashes, counters });
  assert.doesNotThrow(() => assertRun({ ...initialOffer.state, revision: 2 }));

  const activities = [];
  const store = createRunStore({
    stateRoot: f.fixture.stateRoot,
    onTransitionBoundary: (stage) => activities.push(stage),
  });
  const { pipelineId, pipelineStateVersion, projectPath, taskPath, roles } =
    initialOffer.state;
  const initialStart = structuredClone(events[0]);
  initialStart.state.pipelineState.polishStarted = true;
  for (const { state } of [initialOffer, initialStart]) {
    await assert.rejects(
      store.createRun({
        pipelineId,
        pipelineStateVersion,
        projectPath,
        taskPath,
        roles,
        pipelineState: state.pipelineState,
        pause: state.pause,
        hashes: state.hashes,
        counters: state.counters,
      }),
      { code: "ERR_INVALID_POLISHING_STATE" },
    );
    assert.deepEqual(activities, []);
  }
  await replayRejects(f, [initialOffer]);
  await replayRejects(f, [initialStart]);

  const legacy = structuredClone(events[0]);
  legacy.state.pipelineStateVersion = 26;
  legacy.state.runtimeCompatibility.runnerVersion = 1;
  delete legacy.state.pipelineState.polishStarted;
  delete legacy.state.pipelineState.polishReportRestatement;
  omitCompletionFields(legacy.state.pipelineState);
  await replayRejects(f, [legacy], null);
  const { run: migrated } = await f.open(store).status(f.run.runId);
  assert.equal(migrated.revision, 1);
  assert.equal(migrated.pipelineState.polishStarted, true);
  assert.equal(migrated.pipelineState.polishReportRestatement, null);
});

function refusalReadFault(store) {
  const failure = new Error("Refusal evidence read unavailable.");
  let reads = 0;
  return {
    failure,
    get reads() {
      return reads;
    },
    store: {
      ...store,
      async loadRun(...args) {
        // The monitor queues the guard callback, so its original async
        // caller can be absent. Match the callback that performs the read.
        const caller = new Error().stack.split("\n")[2];
        if (/\bat check \(.*\/src\/runner\/service\.js:/u.test(caller)) {
          reads++;
          throw failure;
        }
        return store.loadRun(...args);
      },
    },
  };
}

test("a consumed restatement guard faults its queued refusal read", async (t) => {
  const f = await restatementRunner(t);
  const { runId } = f.run;
  const fault = refusalReadFault(f.store);
  await assert.rejects(f.open(fault.store).resume({ runId }), {
    code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
    cause: fault.failure,
  });
  assert.equal(fault.reads, 1);
  const interrupted = await f.store.loadRun(runId);
  assert.deepEqual(interrupted.activeTurn, TURN);
  assert.equal(
    interrupted.pipelineState.polishReportRestatement.stage,
    "consumed",
  );
  assert.equal(f.restatements.length, 0);
  assert.equal(await hasRefusalMarker(f), false);
});

for (const guard of ["entry", "exit"]) {
  test(`an ordinary POLISH ${guard} guard records no refusal`, async (t) => {
    let refusalCalls = 0;
    const f = await restatementRunner(t, {
      offer: false,
      polish: guard === "exit" ? () => changeConfiguration(f) : undefined,
      onActivity: (activity) =>
        guard === "entry" &&
        activity.kind === "turn-started" &&
        activity.phase === "polish"
          ? changeConfiguration(f)
          : undefined,
    });
    const fault = refusalReadFault(f.store);
    const counted = {
      ...fault.store,
      async inspectActiveTurnStart(...args) {
        refusalCalls++;
        return f.store.inspectActiveTurnStart(...args);
      },
      async recordConfigurationRefusal(...args) {
        refusalCalls++;
        return f.store.recordConfigurationRefusal(...args);
      },
    };
    const { run } = await f.open(counted).resume({ runId: f.run.runId });
    assert.deepEqual(run.pause, CONFIGURATION_PAUSE);
    assert.equal(run.activeTurn, null);
    assert.equal(run.pipelineState.polishReportRestatement, null);
    assert.equal(fault.reads, 0);
    assert.equal(refusalCalls, 0);
    assert.equal(await hasRefusalMarker(f), false);
    assert.equal(f.ordinaryPolish.length, guard === "entry" ? 0 : 1);
    const reopened = createRunStore({ stateRoot: f.fixture.stateRoot });
    assert.deepEqual(
      (await f.open(reopened).status(run.runId)).run.pause,
      CONFIGURATION_PAUSE,
    );
  });
}

test("illegal transitions fail live and on cold replay", async (t) => {
  const f = await restatementRunner(t, { offer: false });
  const { runId } = f.run;
  let lease = await f.store.acquireRunLease(runId);
  let record;
  const state = (run, patch = {}, restatement = {}) => ({
    ...run.pipelineState,
    ...patch,
    polishReportRestatement: { ...record, ...restatement },
  });
  const transition = (patch, activity = PERSISTED) =>
    f.store.transitionRun(lease, patch, { activity });
  const start = (pipelineState, revision) => ({
    ...pipelineState,
    polishReportRestatement: {
      ...pipelineState.polishReportRestatement,
      startedAfter: revision,
    },
  });
  const settle = (run, patch = {}, summary = "Restated.") => ({
    activeTurn: null,
    pause: null,
    pipelineState: {
      ...completedPolishState(run.pipelineState, summary, {
        ...run.pipelineState.polishReportRestatement,
        stage: "settled",
      }),
      ...patch,
    },
  });
  const unsafePause = {
    reason: "unsafe_git_state",
    code: "ERR_READ_ONLY_REPOSITORY_CHANGED",
  };
  const unpause = (run) => ({
    pause: null,
    pipelineState: { ...run.pipelineState, workflowState: "POLISH" },
  });
  const consume = (run) => ({
    ...unpause(run),
    pipelineState: state(
      run,
      { workflowState: "POLISH" },
      {
        stage: "consumed",
      },
    ),
  });

  let run = f.run;
  const rejections = [];
  async function reject(label, patch, activity = PERSISTED) {
    const before = run;
    await assert.rejects(
      transition(patch, activity),
      { code: "ERR_INVALID_POLISHING_STATE" },
      label,
    );
    assert.deepEqual(await f.store.loadRun(runId), before, label);
    rejections.push({
      label,
      revision: before.revision,
      patch,
      activity,
    });
  }

  await reject("skip the offer", {
    pause: null,
    pipelineState: {
      ...run.pipelineState,
      workflowState: "POLISH",
      polishStarted: true,
      polishReportRestatement: {
        stage: "consumed",
        diagnostic: DIAGNOSTIC,
        infrastructureFingerprint: "a".repeat(64),
        bindingFingerprint: "b".repeat(64),
        startedAfter: null,
      },
    },
  });
  await lease.release();
  ({ run } = await f.open().resume({ runId }));
  assert.equal(run.pause.reason, "polish_report_rejected");
  record = run.pipelineState.polishReportRestatement;
  lease = await f.store.acquireRunLease(runId);
  await reject("discard the offer", {
    pipelineState: {
      ...run.pipelineState,
      polishReportRestatement: null,
    },
  });
  for (const changed of [
    { diagnostic: { field: "reason", constraint: "empty-string" } },
    { bindingFingerprint: "0".repeat(64) },
  ])
    await reject("consume with changed binding", {
      ...consume(run),
      pipelineState: state(
        run,
        { workflowState: "POLISH" },
        {
          stage: "consumed",
          ...changed,
        },
      ),
    });
  const offerPause = run.pause;
  const offeredRevision = run.revision;
  run = await transition(consume(run));
  const consumedRevision = run.revision;

  await reject("settle before start", settle(run));
  await reject("renew the offer", { pipelineState: state(run) });
  await reject("set the start revision without a turn", {
    pipelineState: start(run.pipelineState, run.revision),
  });
  await reject("start without activity", { activeTurn: TURN }, null);
  await reject("start under unrelated activity", { activeTurn: TURN });
  await reject(
    "start without an atomic revision",
    {
      activeTurn: TURN,
    },
    TURN_STARTED,
  );

  run = await f.store.startAgentTurn(lease, TURN, {
    activity: TURN_STARTED,
    preparePipelineState: start,
  });
  await reject("settle while active", settle(run));
  await reject("replace an active turn", {
    activeTurn: { role: "reviewer", phase: "review" },
  });
  await reject("assign the start revision twice", {
    pipelineState: start(run.pipelineState, run.revision),
  });

  const startedRevision = run.revision;
  const report = { ...polishingCompleted(), summary: "Restated." };
  await runObservedAttempt({
    runStore: f.store,
    lease,
    role: TURN.role,
    checkpoint: "polish:read-only:completion-report-restatement",
    request: { access: "read-only" },
    operation: async () => ({ structured: report }),
  });
  run = await f.store.finishCompletedReportTurn(
    lease,
    TURN,
    completedRestatementFingerprint(report),
  );
  const cleanRevision = run.revision;
  await reject("start again without activity", { activeTurn: TURN }, null);
  await reject("start again under unrelated activity", {
    activeTurn: TURN,
  });
  await reject(
    "start again after retirement",
    { activeTurn: TURN },
    TURN_STARTED,
  );
  await reject(
    "substitute a different summary and matching work report",
    settle(run, {}, "Different summary."),
  );
  const differentHashes = {
    ...run.hashes,
    executionClarifications: "0".repeat(64),
  };
  await reject("settle with changed inputs", {
    ...settle(run),
    hashes: differentHashes,
  });
  await reject(
    "settle with a different candidate",
    settle(run, {
      repositoryBaseline: {
        ...run.pipelineState.repositoryBaseline,
        contentFingerprint: "0".repeat(64),
      },
    }),
  );
  const hashes = run.hashes;
  run = await transition({ hashes: differentHashes });
  await reject("settle an already drifted binding", settle(run));
  run = await transition({ hashes });
  run = await transition(settle(run));
  await reject("renew after settlement", {
    pause: offerPause,
    pipelineState: state(run, {
      workflowState: "WAITING_FOR_USER",
      polishSummary: null,
    }),
  });
  await lease.release();

  const { events } = await f.store.loadRunHistory(runId);
  assert.deepEqual(await replayRejects(f, events, null), run);
  const restatementStart = events.slice(0, startedRevision);
  await replayRejects(f, restatementStart, null);
  const noReportStore = createRunStore({
    stateRoot: f.fixture.stateRoot,
  });
  const noReportLease = await noReportStore.acquireRunLease(runId);
  let noReportEvents;
  try {
    const retired = await noReportStore.finishAgentTurn(noReportLease, TURN);
    await assert.rejects(
      noReportStore.transitionRun(noReportLease, settle(retired), {
        activity: PERSISTED,
      }),
      { code: "ERR_INVALID_POLISHING_STATE" },
    );
    ({ events: noReportEvents } = await noReportStore.loadRunHistory(runId));
  } finally {
    await noReportLease.release();
  }
  await replayRejects(f, [
    ...noReportEvents,
    nextEvent(noReportEvents.at(-1), PERSISTED, (next) =>
      Object.assign(next, settle(next)),
    ),
  ]);
  const offerIndex = events.findIndex(
    ({ state }) => state.pause?.reason === "polish_report_rejected",
  );
  const wrongOffer = structuredClone(events[offerIndex]);
  wrongOffer.state.pipelineState.polishReportRestatement.bindingFingerprint =
    "0".repeat(64);
  await replayRejects(f, [...events.slice(0, offerIndex), wrongOffer]);

  const firstStartIndex = events.findIndex(({ activity }) =>
    isDeepStrictEqual(activity, TURN_STARTED),
  );
  const beforeFirstStart = events.slice(0, firstStartIndex);
  const checkpoint = beforeFirstStart.at(-1);
  assert.equal(checkpoint.state.pipelineState.workflowState, "POLISH");
  assert.equal(checkpoint.state.pipelineState.polishStarted, false);
  const unsupportedStart = nextEvent(checkpoint, PERSISTED, (next) => {
    next.pipelineState.polishStarted = true;
  });
  const unsupportedOfferFrom = (predecessor) =>
    nextEvent(predecessor, PERSISTED, (next) => {
      next.pause = offerPause;
      next.pipelineState.workflowState = "WAITING_FOR_USER";
      next.pipelineState.polishReportRestatement = {
        ...record,
        bindingFingerprint: polishRestatementBindingFingerprint(
          predecessor.state,
        ),
      };
    });
  const unsupportedOffer = unsupportedOfferFrom(unsupportedStart);
  await replayRejects(f, beforeFirstStart, null);
  const unstartedStore = createRunStore({
    stateRoot: f.fixture.stateRoot,
  });
  const unstartedLease = await unstartedStore.acquireRunLease(runId);
  try {
    for (const { state } of [unsupportedStart, unsupportedOffer]) {
      await assert.rejects(
        unstartedStore.transitionRun(
          unstartedLease,
          { pipelineState: state.pipelineState, pause: state.pause },
          { activity: PERSISTED },
        ),
        { code: "ERR_INVALID_POLISHING_STATE" },
      );
      assert.deepEqual(await unstartedStore.loadRun(runId), checkpoint.state);
    }
  } finally {
    await unstartedLease.release();
  }
  await replayRejects(f, [
    ...beforeFirstStart,
    unsupportedStart,
    unsupportedOffer,
  ]);

  const legacyV26 = structuredClone(beforeFirstStart);
  for (const { state } of legacyV26) {
    state.pipelineStateVersion = 26;
    state.runtimeCompatibility.runnerVersion = 1;
    delete state.pipelineState.polishStarted;
    delete state.pipelineState.polishReportRestatement;
    omitCompletionFields(state.pipelineState);
  }
  await replayRejects(f, legacyV26, null);
  const legacyStore = createRunStore({ stateRoot: f.fixture.stateRoot });
  const legacyLease = await legacyStore.acquireRunLease(runId);
  let migratedHistory;
  try {
    const legacyRun = await legacyStore.loadRun(runId);
    const migratedRun = await legacyStore.migrateRun(
      legacyLease,
      {
        pipelineState: polishingPipeline.migrations[26](legacyRun),
        pipelineStateVersion: 27,
      },
      { activity: { ...PERSISTED, phase: "runtime", kind: "migrated" } },
    );
    assert.equal(migratedRun.pipelineState.polishStarted, true);
    ({ events: migratedHistory } = await legacyStore.loadRunHistory(runId));
    const { state: forged } = unsupportedOfferFrom(migratedHistory.at(-1));
    await assert.rejects(
      legacyStore.transitionRun(
        legacyLease,
        { pipelineState: forged.pipelineState, pause: forged.pause },
        { activity: PERSISTED },
      ),
      { code: "ERR_INVALID_POLISHING_STATE" },
    );
    assert.deepEqual(await legacyStore.loadRun(runId), migratedRun);
  } finally {
    await legacyLease.release();
  }
  await replayRejects(f, [
    ...migratedHistory,
    unsupportedOfferFrom(migratedHistory.at(-1)),
  ]);

  const startedHistory = events.slice(0, firstStartIndex + 1);
  await replayRejects(f, startedHistory, null);
  const interruptedStore = createRunStore({
    stateRoot: f.fixture.stateRoot,
  });
  const interruptedLease = await interruptedStore.acquireRunLease(runId);
  const completedActivity = events.find(
    ({ activity }) => activity?.kind === "completed-report-retired",
  ).activity;
  let interruptedHistory;
  try {
    await interruptedStore.startObservationAttempt(interruptedLease, {
      role: TURN.role,
      checkpoint: "polish:workspace-write:work",
    });
    await assert.rejects(
      interruptedStore.finishAgentTurn(interruptedLease, TURN, {
        activity: completedActivity,
      }),
      { code: "ERR_INVALID_PUBLIC_ACTIVITY" },
    );
    await assert.rejects(
      interruptedStore.finishCompletedReportTurn(interruptedLease, TURN),
      { code: "ERR_INVALID_AGENT_TURN" },
    );
    await interruptedStore.finishAgentTurn(interruptedLease, TURN);
    ({ events: interruptedHistory } =
      await interruptedStore.loadRunHistory(runId));
    const { state: forged } = unsupportedOfferFrom(interruptedHistory.at(-1));
    await assert.rejects(
      interruptedStore.transitionRun(
        interruptedLease,
        { pipelineState: forged.pipelineState, pause: forged.pause },
        { activity: PERSISTED },
      ),
      { code: "ERR_INVALID_POLISHING_STATE" },
    );
  } finally {
    await interruptedLease.release();
  }
  await replayRejects(f, [
    ...interruptedHistory,
    unsupportedOfferFrom(interruptedHistory.at(-1)),
  ]);
  const interruptedRetirement = interruptedHistory.at(-1);
  assert.equal(
    interruptedRetirement.state.observations.attempts.at(-1).status,
    "interrupted",
  );
  const forgedRetirement = {
    ...interruptedRetirement,
    activity: completedActivity,
  };
  await replayRejects(f, [
    ...interruptedHistory.slice(0, -1),
    forgedRetirement,
  ]);
  for (const { revision, patch, activity } of rejections) {
    const prefix = events.slice(0, revision);
    await replayRejects(f, [
      ...prefix,
      nextEvent(prefix.at(-1), activity, (next) => Object.assign(next, patch)),
    ]);
  }

  async function rejectPauseBypass(
    revision,
    pause,
    clearPause,
    dispatch,
    dispatchActivity,
  ) {
    const prefix = events.slice(0, revision);
    await replayRejects(f, prefix, null);
    const branch = createRunStore({ stateRoot: f.fixture.stateRoot });
    const branchLease = await branch.acquireRunLease(runId);
    let stopped;
    let pausedEvents;
    try {
      stopped = await branch.transitionRun(
        branchLease,
        {
          pipelineState: {
            ...prefix.at(-1).state.pipelineState,
            workflowState: "WAITING_FOR_USER",
          },
          pause,
        },
        { activity: PERSISTED },
      );
      for (const [patch, activity] of [
        [dispatch(stopped), dispatchActivity],
        [clearPause(stopped), PERSISTED],
      ]) {
        await assert.rejects(
          branch.transitionRun(branchLease, patch, { activity }),
          { code: "ERR_INVALID_POLISHING_STATE" },
        );
        assert.deepEqual(await branch.loadRun(runId), stopped);
      }
      ({ events: pausedEvents } = await branch.loadRunHistory(runId));
    } finally {
      await branchLease.release();
    }
    const paused = pausedEvents.at(-1);
    await replayRejects(f, [
      ...pausedEvents,
      nextEvent(paused, dispatchActivity, (next) =>
        Object.assign(next, dispatch(stopped)),
      ),
    ]);
    const unpaused = nextEvent(paused, PERSISTED, (next) =>
      Object.assign(next, clearPause(stopped)),
    );
    await replayRejects(f, [
      ...pausedEvents,
      unpaused,
      nextEvent(unpaused, dispatchActivity, (next) =>
        Object.assign(next, dispatch(unpaused.state)),
      ),
    ]);
  }

  await rejectPauseBypass(
    offeredRevision,
    unsafePause,
    () => ({ pause: offerPause }),
    consume,
    PERSISTED,
  );
  for (const pause of [
    {
      reason: "backend_unavailable",
      code: "ERR_BACKEND_UNAVAILABLE",
      resumeState: "POLISH",
    },
    {
      reason: "authentication_required",
      code: "ERR_AUTHENTICATION_REQUIRED",
      resumeState: "POLISH",
    },
    {
      reason: "output_exhausted",
      code: "ERR_OUTPUT_EXHAUSTED",
      role: "worker",
      checkpoint: "polish:read-only:completion-report-restatement",
      resumeState: "POLISH",
    },
  ]) {
    await rejectPauseBypass(
      consumedRevision,
      pause,
      unpause,
      (run) => ({
        activeTurn: TURN,
        pause: null,
        pipelineState: start(unpause(run).pipelineState, run.revision),
      }),
      TURN_STARTED,
    );
  }

  const cleanPrefix = events.slice(0, cleanRevision);
  const retired = cleanPrefix.at(-1);
  for (const pause of [
    unsafePause,
    CONFIGURATION_PAUSE,
    {
      reason: "read_only_agent_mutated_repository",
      code: "ERR_READ_ONLY_REPOSITORY_CHANGED",
    },
  ]) {
    const stopped = nextEvent(retired, PERSISTED, (state) => {
      state.pipelineState.workflowState = "WAITING_FOR_USER";
      state.pause = pause;
    });
    for (const patch of [unpause(stopped.state), settle(stopped.state)])
      await replayRejects(f, [
        ...cleanPrefix,
        stopped,
        nextEvent(stopped, PERSISTED, (state) => Object.assign(state, patch)),
      ]);
  }

  // A direct legacy migration grants no restatement authority.
  const index = events.findIndex(
    ({ activity }) =>
      activity?.kind === "turn-started" && activity.phase === "polish",
  );
  const legacy = structuredClone(events.slice(0, index));
  for (const { state: legacyState } of legacy) {
    legacyState.schemaVersion = 27;
    legacyState.runtimeCompatibility = {
      runnerVersion: 1,
      runStateVersion: 27,
    };
    delete legacyState.modelCompletionReceipts;
    delete legacyState.modelCatalogResume;
    legacyState.pipelineStateVersion = 24;
    for (const field of [
      "stagnationCorrection",
      "polishStarted",
      "polishReportRestatement",
    ])
      delete legacyState.pipelineState[field];
    omitCompletionFields(legacyState.pipelineState);
  }
  for (const event of legacy) event.schemaVersion = 27;
  const saved = await replayRejects(f, legacy, null);
  const pipelineStateVersion = polishingPipeline.stateVersion;
  const pipelineState = migratePipelineState(saved, pipelineStateVersion);
  assert.equal(pipelineState.polishStarted, true);
  assert.equal(pipelineState.indexByteBaseline, null);
  assert.equal(pipelineState.priorStaging, "possible");
  assert.equal(pipelineState.noChangeCompletion, null);
  const legacyMismatches = [
    { indexByteBaseline: { kind: "absent", sha256: null } },
    { priorStaging: null },
  ];
  const migrationActivity = {
    actor: "runner",
    phase: "runtime",
    kind: "migrated",
    message: "Migrated a legacy polishing run.",
  };
  const migrationStore = createRunStore({ stateRoot: f.fixture.stateRoot });
  const migrationLease = await migrationStore.acquireRunLease(runId);
  let migrationEvent;
  try {
    for (const mismatch of legacyMismatches) {
      await assert.rejects(
        migrationStore.migrateRun(
          migrationLease,
          {
            pipelineStateVersion,
            pipelineState: { ...pipelineState, ...mismatch },
          },
          { activity: migrationActivity },
        ),
        { code: "ERR_INVALID_POLISHING_STATE" },
      );
    }
    assert.deepEqual(await migrationStore.loadRun(runId), saved);
    await migrationStore.migrateRun(
      migrationLease,
      { pipelineStateVersion, pipelineState },
      { activity: migrationActivity },
    );
    const { events: migratedHistory } =
      await migrationStore.loadRunHistory(runId);
    migrationEvent = migratedHistory.at(-1);
  } finally {
    await migrationLease.release();
  }
  const accepted = await replayRejects(f, [...legacy, migrationEvent], null);
  assert.deepEqual(accepted.pipelineState, pipelineState);
  for (const mismatch of [...legacyMismatches, { polishStarted: false }]) {
    const forged = structuredClone(migrationEvent);
    Object.assign(forged.state.pipelineState, mismatch);
    await replayRejects(f, [...legacy, forged]);
  }
});

test("consumed restatement attempts hold across Runner and store boundaries", async (t) => {
  await Promise.all([
    t.test("adapter-entry refusal makes no adapter call", async (t) => {
      // Configuration is clean at the workflow scope check and changes
      // before the Runner's adapter-entry guard.
      let watching = false;
      let started = false;
      let changed = false;
      const base = createGitService();
      const git = {
        ...base,
        async validationInfrastructureFingerprint(options) {
          const value = await base.validationInfrastructureFingerprint(options);
          if (started && !changed) {
            changed = true;
            await changeConfiguration(f);
          }
          return value;
        },
      };
      const f = await restatementRunner(t, {
        git,
        onActivity(activity) {
          if (watching && activity.kind === "turn-started") started = true;
        },
      });
      watching = true;
      await assert.rejects(
        f.open(lossyRetirement(f.store)).resume({ runId: f.run.runId }),
        /Acknowledgement lost/u,
      );
      assert.equal(await hasRefusalMarker(f), true);
      assert.equal((await f.store.loadRun(f.run.runId)).activeTurn, null);
      await restoreConfiguration(f);
      const { run } = await f.open().resume({ runId: f.run.runId });
      assert.deepEqual(run.pause, CONFIGURATION_PAUSE);
      assert.equal(f.restatements.length, 0);
    }),
    t.test(
      "a catalog rejection with exit drift takes no catalog retry",
      async (t) => {
        const f = await restatementRunner(t, {
          roleOverrides: { worker: { model: "worker-model" } },
          restate: [
            async () => {
              await changeConfiguration(f);
              throw modelCatalogMiss();
            },
          ],
        });
        await assert.rejects(
          f.open(lossyRetirement(f.store)).resume({ runId: f.run.runId }),
          /Acknowledgement lost/u,
        );
        const retired = await f.store.loadRun(f.run.runId);
        assert.equal(retired.modelCatalogResume, null);
        assert.equal(retired.pause, null);
        assert.equal(await hasRefusalMarker(f), true);
        await restoreConfiguration(f);
        const { run } = await f.open().resume({ runId: f.run.runId });
        assert.deepEqual(run.pause, CONFIGURATION_PAUSE);
        assert.equal(run.modelCatalogResume, null);
        assert.equal(f.restatements.length, 1);
      },
    ),
    t.test(
      "detached retry settles a refusal observed at admission",
      async (t) => {
        const f = await restatementRunner(t, {
          restate: [receiptUnconfirmed()],
        });
        await assert.rejects(f.open().resume({ runId: f.run.runId }), {
          code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
        });
        assert.notEqual((await f.store.loadRun(f.run.runId)).activeTurn, null);
        await changeConfiguration(f);
        const interrupted = {
          ...f.store,
          async recordConfigurationRefusal(...args) {
            await f.store.recordConfigurationRefusal(...args);
            throw receiptUnconfirmed();
          },
        };
        await retryDetachedRestatement(
          f,
          f.store,
          (input, first) => f.open(first ? interrupted : f.store).resume(input),
          "admission",
        );
      },
    ),
    t.test(
      "detached retry settles a refusal observed during custody cleanup",
      async (t) => {
        const bootA = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        const bootB = "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee";
        const owner = (processId, bootId) => ({
          hostName: "fixture-host",
          processId,
          processIsAlive: (pid) => pid === processId,
          processIdentity: (pid) => ({ bootId, startTicks: String(pid) }),
        });
        const f = await restatementRunner(t, {
          storeOptions: owner(100, bootA),
          restate: [receiptUnconfirmed()],
        });
        const { runId } = f.run;
        await assert.rejects(f.open().resume({ runId }), {
          code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
        });
        // The lost owner leaves recorded storage and a process from its boot.
        const lease = await f.store.acquireRunLease(runId);
        await recordResource(f.fixture, (resource) =>
          f.store.recordExecutionResource(lease, resource),
        );
        await f.store.recordExecutionProcess(lease, 300, {
          processIdentity: { bootId: bootA, startTicks: "300" },
          namespaceId: "pid:[1234]",
        });
        const recovered = createRunStore({
          stateRoot: f.fixture.stateRoot,
          ...owner(200, bootB),
        });
        let changed = false;
        const terminating = {
          ...recovered,
          async inspectExecutionProcess(...args) {
            if (!changed) {
              changed = true;
              await changeConfiguration(f);
            }
            return recovered.inspectExecutionProcess(...args);
          },
        };
        const service = createTrustedValidationService({
          git: createGitService(),
        });
        let cleanups = 0;
        const trustedValidation = {
          ...service,
          async recoverResources(request) {
            await service.recoverResources(request);
            cleanups++;
          },
        };
        await retryDetachedRestatement(
          f,
          recovered,
          (input, first) =>
            f
              .open(first ? terminating : recovered, { trustedValidation })
              .resume(input, {
                onRecoveryStage(stage) {
                  if (first && cleanups === 1 && stage === "state-recovery")
                    throw receiptUnconfirmed();
                },
              }),
          "cleanup",
        );
        assert.equal(cleanups, 1);
      },
    ),
    t.test(
      "a published input stop survives configuration refusal and input restoration",
      async (t) => {
        const f = await restatementRunner(t, {
          restate: [
            async () => {
              await appendFile(task, "Changed.\n");
              await changeConfiguration(f);
              return {
                output: "structured",
                structured: polishingCompleted(),
                sessionId: "restated",
              };
            },
          ],
        });
        const task = join(f.fixture.taskPath, "task.md");
        const originalTask = await readFile(task);
        const { runId } = f.run;
        const cold = () => createRunStore({ stateRoot: f.fixture.stateRoot });
        const { run } = await f.open().resume({ runId });
        assert.deepEqual(run.pause, { reason: "task_input_changed" });
        assert.equal(run.activeTurn, null);
        assert.equal(await hasRefusalMarker(f), true);
        assert.deepEqual((await cold().loadRun(runId)).pause, run.pause);

        const lease = await f.store.acquireRunLease(runId);
        try {
          await assert.rejects(
            f.store.transitionRun(lease, {
              pause: null,
              pipelineState: {
                ...run.pipelineState,
                workflowState: "POLISH",
              },
            }),
            { code: "ERR_INVALID_POLISHING_STATE" },
          );
          assert.equal((await f.store.loadRun(runId)).revision, run.revision);
        } finally {
          await lease.release();
        }
        await writeFile(task, originalTask);
        await restoreConfiguration(f);
        await f.open().requestOperatorStop({
          runId,
          kind: "pause_requested",
          expectedRevision: run.revision,
          idempotencyKey: "restored-input-stop",
        });
        const { run: stopped } = await f.open(cold()).resume({ runId });
        assert.equal(stopped.pause.reason, "operator_paused");
        assert.deepEqual(stopped.pause.operatorResume.pause, run.pause);
        await changeConfiguration(f);
        const { run: restored } = await f.open(cold()).resume({ runId });
        assert.deepEqual(restored.pause, run.pause);
        assert.equal(restored.activeTurn, null);
        assert.deepEqual((await cold().loadRun(runId)).pause, run.pause);
        assert.equal(f.restatements.length, 1);
      },
    ),
    t.test(
      "a pending stop keeps the input blocker over configuration drift",
      async (t) => {
        const f = await restatementRunner(t, {
          restate: [
            async () => {
              await appendFile(
                join(f.fixture.taskPath, "task.md"),
                "Changed.\n",
              );
              await changeConfiguration(f);
              const current = await f.store.loadRun(f.run.runId);
              await f.store.requestOperatorStop({
                runId: current.runId,
                kind: "pause_requested",
                expectedRevision: current.revision,
                idempotencyKey: "input-and-configuration",
              });
              return {
                output: "structured",
                structured: polishingCompleted(),
                sessionId: "restated",
              };
            },
          ],
        });
        const { run } = await f.open().resume({ runId: f.run.runId });
        assert.equal(run.pause.reason, "operator_paused");
        assert.equal(
          run.pause.operatorResume.pause.reason,
          "task_input_changed",
        );
        assert.equal(run.activeTurn, null);
        assert.equal(await hasRefusalMarker(f), true);
        assert.equal(f.restatements.length, 1);
      },
    ),
  ]);
});
