import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import {
  CLAUDE_STORAGE_IDENTITY,
  createProviderRegistry,
  PROVIDER_REGISTRY,
} from "../src/agents/index.js";
import { createClarificationService } from "../src/clarifications/index.js";
import { parseRunnerConfiguration } from "../src/config/index.js";
import {
  createRunStore,
  DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
  getPipeline,
} from "../src/pipeline-registry.js";
import { createRunner } from "../src/runner/index.js";
import { createWorkspaceService } from "../src/workspace/index.js";
import { directoryFixture, noGit } from "./support/runner-directory.js";

const originalBoot = "11111111-1111-4111-8111-111111111111";
const recoveryBoot = "22222222-2222-4222-8222-222222222222";
const coldBoot = "33333333-3333-4333-8333-333333333333";
const resourceId = "44444444-4444-4444-8444-444444444444";
const dispatchId = "55555555-5555-4555-8555-555555555555";

async function fixture(
  t,
  {
    pipelineId = "plan-authoring",
    gitRun = false,
    historical = false,
    emptySlot = false,
    olderPipeline = false,
    operatorPaused = false,
    prepareCheckpoint,
  } = {},
) {
  const f = await directoryFixture(t);
  const primary = pipelineId === "audit" ? "auditor" : "planner";
  const pipeline = getPipeline(pipelineId);
  const hostName = "fixture-host";
  const makeStore = (bootId, processId) =>
    createRunStore({
      stateRoot: f.stateRoot,
      hostName,
      processId,
      processIsAlive: (pid) => pid === processId,
      processIdentity: async (pid) => ({ bootId, startTicks: String(pid) }),
    });
  const original = makeStore(originalBoot, 41001);
  const recovery = makeStore(recoveryBoot, 41002);
  const counts = {
    boundDiscovery: [],
    gitControls: 0,
    hooks: 0,
    recoveries: 0,
    continuation: 0,
  };
  const injections = {};
  const workspace = createWorkspaceService();
  const git = gitRun
    ? {
        preflight: async () => ({ snapshot: { projectPath: f.projectPath } }),
        inspectPath: workspace.inspectPath,
      }
    : noGit;
  const claude = PROVIDER_REGISTRY.get("claude");
  const providers = createProviderRegistry([
    {
      ...claude,
      resources: {
        identity: CLAUDE_STORAGE_IDENTITY,
        async recover({ resource, onResource }) {
          counts.recoveries++;
          assert.equal(resource.id, resourceId);
          await injections.onLegacyRecovery?.();
          await onResource(null);
        },
        async reconcileAbsence(request) {
          counts.hooks++;
          assert.ok(request.resource.provenance);
          if (injections.probe !== undefined) return injections.probe(request);
          const sample = await request.sampleControls();
          await request.commit(async () => {
            const replay = await request.replayControls(sample.evidence);
            assert.deepEqual(replay.controlPaths, sample.controlPaths);
            for (let check = 0; check < 2; check++)
              request.verifyControlRoutes({ evidence: sample.evidence });
            return "absent";
          });
          return "cleared";
        },
      },
    },
  ]);
  const configuration = parseRunnerConfiguration(
    JSON.stringify({ schemaVersion: 1, defaultBackend: "claude" }),
    providers,
  );
  function runner(runStore = recovery, overrides) {
    return createRunner({
      runStore,
      git,
      providers,
      clarifications: createClarificationService({ interactive: false }),
      adapters: {
        claude: {
          ...f.adapter,
          probe: (options) =>
            f.adapter.probe({ access: "read-only", ...options }),
        },
      },
      loadConfiguration: async () => configuration,
      workspace: {
        ...workspace,
        async inspect(options, traversal) {
          if (options.reacquisition !== undefined)
            counts.boundDiscovery.push(
              options.reacquisition === null ? "sample" : "replay",
            );
          return workspace.inspect(options, traversal);
        },
        async inspectControls(...args) {
          counts.gitControls++;
          if (injections.gitControlsRefuse)
            assert.fail("Unexpected Git control query.");
          return workspace.inspectControls(...args);
        },
      },
      getPipeline: () => ({
        ...pipeline,
        ...overrides,
        workflow: {
          ...pipeline.workflow,
          async run({ run, operatorStop }) {
            assert.equal(run.executionResource, null);
            if (!operatorStop) counts.continuation++;
            return run;
          },
        },
      }),
    });
  }

  await writeFile(
    join(f.projectPath, "criteria.md"),
    "Inspect the agreed input.\n",
  );
  const creator = runner(
    original,
    olderPipeline ? { stateVersion: pipeline.stateVersion - 1 } : undefined,
  );
  let { run: created } = await creator.create({
    ...f.input,
    pipelineId,
    settingOverrides: {
      ...(pipelineId === "plan-authoring" && !gitRun
        ? { planKind: "custom", criteriaPath: "criteria.md" }
        : {}),
    },
  });
  if (created.workspacePreparation !== null) {
    ({ run: created } = await creator.resume({ runId: created.runId }));
    counts.continuation = 0;
  }
  if (!gitRun) assert.equal(created.workspace.lease, "exclusive");
  const { runId } = created;
  let paused;
  if (operatorPaused) {
    await original.requestOperatorStop({
      runId,
      expectedRevision: created.revision,
      idempotencyKey: "restore-pause",
      kind: "pause_requested",
    });
    ({ run: paused } = await creator.resume({ runId }));
    assert.equal(paused.pause.reason, "operator_paused");
  }
  const lease = await original.acquireRunLease(runId);
  if (paused !== undefined)
    await original.transitionRun(lease, {
      pipelineState: created.pipelineState,
      pause: null,
    });
  const phase = "clarify";
  await original.startAgentTurn(
    lease,
    { role: primary, phase },
    {
      activity: {
        actor: primary,
        phase,
        kind: "turn-started",
        message: "Role started.",
      },
    },
  );
  const checkpoint =
    pipelineId === "audit"
      ? "audit:clarify:read-only:0"
      : "clarify:read-only:clarification";
  await original.startObservationAttempt(lease, { role: primary, checkpoint });
  const intent = {
    id: resourceId,
    commandIdentity: CLAUDE_STORAGE_IDENTITY,
    hostname: hostName,
    phase: "allocating",
    root: { path: join(f.root, "retired"), device: "1", inode: "2" },
    directory: null,
    ...(historical
      ? {}
      : { provenance: { bootId: originalBoot, fileSystem: "tmpfs" } }),
  };
  await original.recordExecutionResource(lease, intent, { readOnly: true });
  const { executionResource } = await original.recordExecutionResource(lease, {
    ...intent,
    phase: "allocated",
    directory: { device: "1", inode: "3" },
  });
  const process = emptySlot
    ? null
    : (await original.recordExecutionProcess(lease, 41003)).executionProcess;
  if (paused !== undefined)
    await original.transitionRun(lease, {
      pipelineState: paused.pipelineState,
      pause: paused.pause,
      activeTurn: null,
    });
  await prepareCheckpoint?.({ original, lease, runId });
  return {
    ...f,
    runner,
    counts,
    injections,
    recovery,
    runId,
    process,
    executionResource,
    cold: () => makeStore(coldBoot, 41004),
    load: () => recovery.loadRun(runId),
    history: () => recovery.loadRunHistory(runId),
    async requestStop() {
      return recovery.requestOperatorStop({
        runId,
        expectedRevision: (await recovery.loadRun(runId)).revision,
        idempotencyKey: "pause-recovery",
        kind: "pause_requested",
      });
    },
    resume(options, continuation) {
      return runner().resume({ runId, ...options }, continuation);
    },
  };
}

test("ordinary directory resumes clear certified storage and continue the saved read-only checkpoint", async (t) => {
  for (const pipelineId of ["plan-authoring", "audit"])
    await t.test(pipelineId, async (t) => {
      const f = await fixture(t, { pipelineId });
      const { status, previousBoot, ...persisted } =
        await f.recovery.inspectExecutionProcess(f.runId);
      assert.equal(previousBoot, true);
      assert.equal(status, "dead");
      assert.deepEqual(persisted, f.process);
      const { run } = await f.resume();
      assert.equal(run.executionResource, null);
      assert.equal(run.observations.attempts.at(-1).status, "interrupted");
      assert.deepEqual(f.counts, {
        boundDiscovery: ["sample", "replay"],
        gitControls: 0,
        hooks: 1,
        recoveries: 0,
        continuation: 1,
      });
    });
});

test("detached admission is recorded before process retirement and clears the same allocation", async (t) => {
  const f = await fixture(t);
  const revision = (await f.load()).revision;
  const { run } = await f.resume({
    dispatch: { id: dispatchId, expectedRevision: revision },
    expectedRuntimeCompatibility: DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
  });
  assert.equal(run.executionResource, null);
  const { events } = await f.history();
  const kinds = events
    .filter((event) => event.revision > revision)
    .map(({ activity }) => activity.kind);
  assert.ok(kinds.includes("resource-cleaned"));
  assert.deepEqual(kinds.slice(0, 3), [
    "dispatch-started",
    "stopped",
    "resource-cleaned",
  ]);
  assert.equal(kinds.at(-1), "dispatch-ready");
  assert.equal(f.counts.hooks, 1);
  assert.equal(f.counts.continuation, 1);
});

test("a cold resume can use retirement persisted before assessment", async (t) => {
  const f = await fixture(t);
  const interrupted = new Error("Interrupted after retirement.");
  let reachedBoundary = false;
  await assert.rejects(
    f.resume(
      {},
      {
        onRecoveryStage(stage) {
          if (stage === "resource-recovery") {
            reachedBoundary = true;
            throw interrupted;
          }
        },
      },
    ),
    { code: "ERR_EXECUTION_PROCESS_ACTIVE" },
  );
  assert.equal(reachedBoundary, true);
  const stopped = await f.load();
  assert.equal(stopped.executionProcess, null);
  assert.deepEqual(stopped.executionResource, f.executionResource);
  assert.equal((await f.history()).events.at(-1).activity.kind, "stopped");
  assert.equal(f.counts.hooks, 0);
  const { run } = await f.runner(f.cold()).resume({ runId: f.runId });
  assert.equal(run.executionResource, null);
  assert.equal(f.counts.hooks, 1);
  assert.equal(f.counts.continuation, 1);
});

test("a present Git allocation reaches legacy recovery without a Git control query", async (t) => {
  const f = await fixture(t, { gitRun: true });
  f.injections.gitControlsRefuse = true;
  f.injections.probe = () => "present";
  const { run } = await f.resume();
  assert.equal(run.executionResource, null);
  assert.equal(f.counts.hooks, 1);
  assert.equal(f.counts.recoveries, 1);
  assert.equal(f.counts.gitControls, 0);
});

test("Git absence sampling requires an existing workspace route and includes external metadata", async (t) => {
  for (const linked of [true, false]) {
    await t.test(linked ? "linked metadata" : "missing .git", async (t) => {
      const f = await fixture(t, { gitRun: true });
      if (!linked) {
        await assert.rejects(f.resume(), /Git control route is unavailable/u);
        assert.deepEqual(
          (await f.load()).executionResource,
          f.executionResource,
        );
        assert.equal(
          (await f.history()).events.at(-1).activity.kind,
          "cleanup-pending",
        );
        assert.equal(f.counts.gitControls, 1);
        assert.equal(f.counts.recoveries, 0);
        return;
      }
      const gitdir = join(f.root, "gitdir");
      const commondir = join(f.root, "commondir");
      await mkdir(gitdir);
      await mkdir(commondir);
      await writeFile(join(f.projectPath, ".git"), "gitdir: ../gitdir\n");
      await writeFile(join(gitdir, "commondir"), "../commondir\n");
      f.injections.probe = async ({
        sampleControls,
        replayControls,
        commit,
      }) => {
        const sample = await sampleControls();
        assert.ok(sample.controlPaths.includes(gitdir));
        assert.ok(sample.controlPaths.includes(commondir));
        await commit(async () => {
          const replay = await replayControls(sample.evidence);
          assert.deepEqual(replay.controlPaths, sample.controlPaths);
          return "absent";
        });
        return "cleared";
      };
      assert.equal((await f.resume()).run.executionResource, null);
      assert.equal(f.counts.gitControls, 2);
      assert.equal(f.counts.recoveries, 0);
    });
  }
});

test("operator stops arriving during absence recovery own the existing cleanup", async (t) => {
  for (const timing of ["before assessment", "before presence returns"])
    await t.test(timing, async (t) => {
      const f = await fixture(t, { gitRun: true });
      const store = {
        ...f.recovery,
        async assessVolatileAbsence(...args) {
          if (timing === "before assessment") await f.requestStop();
          return f.recovery.assessVolatileAbsence(...args);
        },
      };
      f.injections.probe = async () => {
        await f.requestStop();
        return "present";
      };
      f.injections.onLegacyRecovery = async () => {
        const run = await f.load();
        assert.equal(run.executionProcess, null);
        assert.equal(run.stopRequest.reconciledRevision, null);
        assert.deepEqual(run.executionResource, f.executionResource);
      };
      const { run } = await f.runner(store).resume({ runId: f.runId });
      assert.equal(run.pause.reason, "operator_paused");
      assert.notEqual(run.stopRequest.reconciledRevision, null);
      const { events } = await f.history();
      const request = events.findIndex(
        ({ state }) => state.stopRequest !== null,
      );
      const retirement = events.findIndex(
        ({ activity }) => activity.kind === "stopped",
      );
      const cleanup = events.findIndex(
        ({ activity }) => activity.kind === "resource-cleaned",
      );
      assert.ok(retirement < request && request < cleanup);
      assert.ok(
        events.every(({ activity }) => activity.kind !== "cleanup-pending"),
      );
      assert.equal(f.counts.hooks, timing === "before assessment" ? 0 : 1);
      assert.equal(f.counts.recoveries, 1);
      assert.equal(f.counts.continuation, 0);
    });
});

test("ineligible resumes use legacy storage recovery", async (t) => {
  for (const scenario of [
    "operator pause restore",
    "pending stop",
    "non-null action",
    "pipeline migration",
    "empty slot without retirement",
    "mismatched inspected owner",
    "prior cleanup refusal",
    "historical resource",
    "terminal run",
  ]) {
    await t.test(scenario, async (t) => {
      const f = await fixture(t, {
        gitRun: scenario !== "operator pause restore",
        olderPipeline: scenario === "pipeline migration",
        operatorPaused: scenario === "operator pause restore",
        historical: scenario === "historical resource",
        emptySlot: [
          "empty slot without retirement",
          "operator pause restore",
          "terminal run",
        ].includes(scenario),
        async prepareCheckpoint({ original, lease, runId }) {
          const run = await original.loadRun(runId);
          if (scenario === "prior cleanup refusal") {
            await original.recordExecutionProcess(lease, null);
            await original.transitionRun(
              lease,
              {},
              {
                activity: {
                  actor: "runner",
                  phase: "environment",
                  kind: "cleanup-pending",
                  message: "Environment cleanup is pending.",
                },
              },
            );
          }
          if (scenario === "terminal run")
            await original.transitionRun(lease, {
              pipelineState: { ...run.pipelineState, workflowState: "FAILED" },
              activeTurn: null,
              pause: {
                reason: "internal_failure",
                code: "ERR_FIXTURE_FAILURE",
              },
            });
        },
      });
      if (scenario === "pending stop") await f.requestStop();
      let assessments = 0;
      const store = {
        ...f.recovery,
        async assessVolatileAbsence(...args) {
          assessments++;
          return f.recovery.assessVolatileAbsence(...args);
        },
        async inspectExecutionProcess(...args) {
          const owner = await f.recovery.inspectExecutionProcess(...args);
          return scenario === "mismatched inspected owner"
            ? { ...owner, namespaceId: "pid:[12345]" }
            : owner;
        },
      };
      const overrides =
        scenario === "non-null action"
          ? {
              validateResumeAction: (_, action) =>
                assert.equal(action, "fixture-action"),
            }
          : undefined;
      const { run } = await f.runner(store, overrides).resume({
        runId: f.runId,
        ...(scenario === "non-null action" ? { action: "fixture-action" } : {}),
      });
      assert.equal(run.executionResource, null);
      assert.equal(f.counts.hooks, 0);
      assert.equal(f.counts.recoveries, 1);
      assert.equal(f.counts.gitControls, 0);
      assert.equal(
        assessments,
        Number(
          ["empty slot without retirement", "prior cleanup refusal"].includes(
            scenario,
          ),
        ),
      );
      if (scenario === "terminal run") assert.equal(f.counts.continuation, 0);
      if (scenario === "pipeline migration")
        assert.equal(
          run.pipelineStateVersion,
          getPipeline("plan-authoring").stateVersion,
        );
    });
  }
});
