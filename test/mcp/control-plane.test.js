import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import { constants } from "node:fs";
import filesystem, { appendFile, mkdir, mkdtemp, rm } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

import { CLAUDE_STORAGE_IDENTITY } from "../../src/agents/claude/index.js";
import { createOwnershipDiagnostic } from "../../src/platform/index.js";
import { assertOwnedLaunchAvailable } from "../../src/platform/windows/index.js";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";

import {
  createRunner,
  createRunStore,
  DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
  getPipeline,
  main,
  RUNTIME_VERSION_SKEW_EXIT_CODE,
} from "../../src/index.js";
import {
  awaitDetachedDispatch,
  createDetachedLauncher,
  createMcpControlPlane,
  createMcpServer,
  DETACHED_RUNTIME_COMPATIBILITY_ENV,
  DETACHED_STOP_CHECKPOINT_ENV,
  MCP_INSTRUCTIONS,
} from "../../src/mcp/index.js";
import {
  RunObservationBusyError,
  RunStoreError,
} from "../../src/state/index.js";
import {
  at,
  createExecutionAdapter,
  executeFile,
  managedFixture,
  operatorFixture,
  refusal,
  RESERVATION,
  runnerFor,
} from "../support/index.js";

const RUN_ID = "11111111-1111-4111-8111-111111111111";

test("terminal native process loss projects only the bounded MCP diagnosis", async () => {
  const run = {
    runId: RUN_ID,
    revision: 5,
    pipelineId: "plan-execution",
    taskPath: "/task",
    activeTurn: null,
    executionProcess: null,
    pipelineState: { workflowState: "FAILED", completedCommits: [] },
    pause: {
      reason: "internal_failure",
      code: "ERR_NATIVE_WRITABLE_TURN_LOST",
      diagnosticClass: "app_server_unexpected_close",
    },
    observations: {
      omittedAttempts: 0,
      attempts: [
        {
          role: "worker",
          checkpoint: "implement:workspace-write:commit:1",
          id: 3,
          status: "failed",
          accounting: "incomplete",
          incomplete: true,
          observations: [],
          writableTurnLoss: {
            failure: { failureClass: "app_server_unexpected_close" },
          },
        },
      ],
    },
    processOutcome: { exitCode: 23 },
    providerMessage: "private frame",
  };
  const control = createMcpControlPlane({
    runner: { status: async () => ({ run, directoryPath: "/state/run" }) },
    runStore: { inspectRunLeaseOwner: async () => ({ status: "none" }) },
  });
  const status = await control.runStatus({ runId: RUN_ID });
  assert.equal(status.status, "FAILED");
  assert.equal(status.pause.code, "ERR_NATIVE_WRITABLE_TURN_LOST");
  assert.match(status.pause.explanation, /app_server_unexpected_close/u);
  assert.deepEqual(status.pause.nextActions, []);
  assert.equal(status.pause.resumeState, null);
  assert.doesNotMatch(
    JSON.stringify(status),
    /writableTurnLoss|processOutcome|private frame/u,
  );
});

test("MCP exposes only proved observation exhaustion as a retryable tool result", async (t) => {
  let failure;
  let calls = 0;
  const observe = async () => {
    calls += 1;
    throw failure;
  };
  const control = { runWait: observe, runActivity: observe };
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const server = createMcpServer({ control, issueReportingEnabled: false });
  const client = new Client({ name: "observation-test", version: "1.0.0" });
  t.after(async () => {
    await client.close();
    await server.close();
  });
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  for (const name of ["run_wait", "run_activity"]) {
    for (const proved of [true, false]) {
      failure = proved
        ? new RunObservationBusyError()
        : Object.assign(
            new RunStoreError("Unclassified observation failure.", {
              code: "ERR_RUN_OBSERVATION_BUSY",
            }),
            { retryable: true },
          );
      const before = calls;
      const response = await client.callTool({
        name,
        arguments: { runId: RUN_ID },
      });
      assert.equal(calls, before + 1, "MCP never retries observation errors");
      assert.equal(response.isError, true);
      if (proved) {
        assert.deepEqual(response.structuredContent, {
          code: "ERR_RUN_OBSERVATION_BUSY",
          message: failure.message,
          retryable: true,
        });
      } else {
        assert.equal(response.structuredContent, undefined);
      }
    }
  }
});

test("status, wait and activity share derived revision progress with an explicit current-snapshot revision", async () => {
  const run = {
    runId: RUN_ID,
    revision: 5,
    pipelineId: "plan-execution",
    taskPath: "/task",
    activeTurn: null,
    executionProcess: null,
    pause: null,
    pipelineState: {
      workflowState: "DONE",
      currentStep: null,
      completedCommits: ["a".repeat(40)],
      findings: [],
      findingOverrides: [],
      canonicalPlan:
        "## Commit 1: feat(core): add behavior\n\nImplement behavior.",
      settings: {
        mode: "combined",
        preferredCommitLineLimit: 900,
        commitSizeAssessmentMultiplier: 3,
      },
    },
  };
  const control = createMcpControlPlane({
    runner: { status: async () => ({ run, directoryPath: "/state/run" }) },
    runStore: {
      inspectRunLeaseOwner: async () => ({ status: "none" }),
      readPublicActivity: async () => ({ cursor: 5, activities: [] }),
    },
  });
  const status = await control.runStatus({ runId: RUN_ID });
  const page = await control.runActivity({
    runId: RUN_ID,
    cursor: 0,
    limit: 10,
  });
  const waited = await control.runWait({
    runId: RUN_ID,
    cursor: 5,
    timeoutMs: 0,
  });
  assert.deepEqual(page.refinementProgress, status.refinementProgress);
  assert.deepEqual(waited.refinementProgress, status.refinementProgress);
  assert.equal(page.refinementProgressRevision, 5);
  assert.equal(
    status.refinementProgress.artifactPath,
    "/task/plan.progress.md",
  );
  assert.equal(status.refinementProgress.effectiveRevision, 0);
  assert.equal(status.refinementProgress.threshold, 2700);
  assert.equal(status.refinementProgress.originalSteps[0].head, "a".repeat(40));
});

test("status and wait expose bounded observation evidence without private run or session data", async () => {
  const diagnostic = createOwnershipDiagnostic("parent-completion-inspection", {
    startRequested: true,
    terminationRequested: true,
    ownershipHandedOff: true,
  });
  const run = {
    runId: RUN_ID,
    revision: 5,
    pipelineId: "plan-execution",
    taskPath: "/task",
    activeTurn: null,
    executionProcess: null,
    pause: null,
    providerMessage: "private arbitrary error",
    sessionId: "private-native-id",
    pipelineState: {
      workflowState: "DONE",
      settings: { mode: "combined" },
      currentStep: null,
      findings: [],
      findingOverrides: [],
      completedCommits: [],
    },
    observations: {
      schemaVersion: 2,
      omittedAttempts: 2,
      attempts: [
        {
          id: 3,
          role: "worker",
          checkpoint: "implement:workspace-write:1",
          status: "failed",
          ownershipDiagnostic: diagnostic,
          accounting: "incomplete",
          incomplete: false,
          observations: [],
          prompt: "private prompt",
          transcript: "private transcript",
        },
      ],
    },
  };
  const control = createMcpControlPlane({
    runner: { status: async () => ({ run, directoryPath: "/state/run" }) },
    runStore: { inspectRunLeaseOwner: async () => ({ status: "none" }) },
  });
  const status = await control.runStatus({ runId: RUN_ID });
  assert.deepEqual(status.observations, {
    omittedAttempts: 2,
    attempts: [
      {
        id: 3,
        role: "worker",
        checkpoint: "implement:workspace-write:1",
        status: "failed",
        accounting: "incomplete",
        incomplete: false,
        measurements: null,
        observations: [],
        ownershipDiagnostic: diagnostic,
      },
    ],
  });
  assert.doesNotMatch(
    JSON.stringify(status),
    /private|sessionId|transcript|providerMessage/u,
  );
  const waited = await control.runWait({
    runId: RUN_ID,
    cursor: 5,
    timeoutMs: 0,
  });
  assert.deepEqual(waited.observations, status.observations);
});

test("status reports journaled agent environment cleanup only for the unchanged current resource", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "environment-cleanup-"));
  let lease;
  let store;
  let runId;
  t.after(async () => {
    try {
      if (lease !== undefined) {
        // A failed assertion can leave a synthetic allocation recorded.
        if ((await store.loadRun(runId)).executionResource !== null)
          await store.recordExecutionResource(lease, null);
        await lease.release();
      }
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
  const projectPath = join(root, "project");
  const stateRoot = join(root, "state");
  await mkdir(projectPath);
  // Synthetic owner facts; no host boot, PID or liveness state is consulted.
  const storeOptions = {
    stateRoot,
    hostName: "fixture-host",
    processId: 100,
    processIsAlive: (pid) => pid === 100,
    processIdentity: (pid) => ({
      bootId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      startTicks: String(pid),
    }),
  };
  store = createRunStore(storeOptions);
  const pipeline = getPipeline("plan-authoring");
  const created = await store.createRun({
    pipelineId: pipeline.id,
    pipelineStateVersion: pipeline.stateVersion,
    projectPath,
    taskPath: projectPath,
    roles: Object.fromEntries(
      pipeline.roles.map((role) => [role, { backend: "claude" }]),
    ),
    counters: {},
    hashes: {},
    pipelineState: pipeline.workflow.createState(),
  });
  ({ lease } = created);
  ({ runId } = created.state);
  // Synthetic allocations only; nothing is created below this root.
  const storagePath = join(root, "claude-storage");
  const allocation = (id) => ({
    id,
    hostname: "fixture-host",
    commandIdentity: CLAUDE_STORAGE_IDENTITY,
    phase: "allocating",
    root: { path: storagePath, device: "1", inode: "2" },
    directory: null,
  });
  const firstId = "33333333-3333-4333-8333-333333333333";
  const inspect = async (runStore = store) => {
    const runner = createRunner({ runStore });
    const status = await createMcpControlPlane({ runner, runStore }).runStatus({
      runId,
    });
    let output = "";
    assert.equal(
      await main(["status", "--run", runId], {
        runner,
        stdout: { write: (chunk) => (output += chunk) },
        stderr: { write: (chunk) => assert.fail(chunk) },
      }),
      0,
    );
    return { status, output };
  };
  const line =
    "Agent environment cleanup is pending for the current execution resource.";
  const assertAbsent = ({ status, output }) => {
    assert.equal(status.environmentCleanup, null);
    assert.ok(!output.includes(line));
  };

  await store.recordExecutionResource(lease, allocation(firstId));
  assertAbsent(await inspect());
  await store.transitionRun(
    lease,
    {},
    {
      activity: {
        actor: "runner",
        phase: "environment",
        kind: "cleanup-pending",
        message:
          "Agent environment_cleanup remains pending before checkpoint acceptance.",
      },
    },
  );
  const pending = await inspect(createRunStore(storeOptions));
  assert.deepEqual(pending.status.environmentCleanup, { status: "pending" });
  assert.equal(pending.status.storageCustody, null);
  assert.ok(pending.output.includes(line));
  for (const value of [storagePath, firstId, "Resume"])
    assert.ok(!pending.output.includes(value));

  await store.recordExecutionResource(lease, null);
  assertAbsent(await inspect());
  await store.recordExecutionResource(
    lease,
    allocation("44444444-4444-4444-8444-444444444444"),
  );
  assertAbsent(await inspect(createRunStore(storeOptions)));
  await store.recordExecutionResource(lease, null);
});

test("empty checkpoint projections preserve terminal, input and conservative ownership semantics", async () => {
  const run = {
    runId: RUN_ID,
    revision: 5,
    pipelineId: "plan-authoring",
    taskPath: "/task",
    activeTurn: null,
    executionProcess: null,
    preparation: null,
    pause: null,
    pipelineState: { workflowState: "CLARIFY" },
  };
  let leaseOwner;
  const control = createMcpControlPlane({
    runner: { status: async () => ({ run, directoryPath: "/state/run" }) },
    runStore: { inspectRunLeaseOwner: async () => ({ status: leaseOwner }) },
  });
  const inspect = async (state, timedOut) => {
    const status = await control.runStatus({ runId: RUN_ID });
    const waited = await control.runWait({
      runId: RUN_ID,
      cursor: run.revision,
      timeoutMs: 0,
    });
    assert.deepEqual(status.execution, {
      state,
      leaseOwner,
      processRecord: "none",
      role: null,
      phase: null,
    });
    assert.deepEqual(waited.execution, status.execution);
    assert.deepEqual(waited.pendingInput, status.pendingInput);
    assert.equal(waited.timedOut, timedOut);
    assert.equal(waited.revision, run.revision);
    return status;
  };
  for (const [owner, state] of [
    ["live", "running"],
    ["unverifiable", "running"],
    ["none", "idle"],
  ]) {
    leaseOwner = owner;
    await inspect(state, true);
  }
  const inputRequest = {
    id: "request-1",
    kind: "clarification",
    questions: [{ id: "q1", question: "Choose?", options: ["A", "B"] }],
    rationale: "Required for scope.",
    artifactPath: "/task/clarifications.md",
  };
  for (const owner of ["dead", "replaced"]) {
    leaseOwner = owner;
    for (const workflowState of ["DONE", "FAILED", "CANCELED"]) {
      run.pipelineState.workflowState = workflowState;
      run.pause = null;
      await inspect("idle", false);
    }
    run.pipelineState.workflowState = "WAITING_FOR_USER";
    run.pause = { reason: "backend_unavailable" };
    await inspect("idle", false);
    run.pause = { reason: "clarification_answers_required", inputRequest };
    const pending = await inspect("idle", false);
    assert.deepEqual(pending.pendingInput, { ...inputRequest, revision: 5 });
    assert.deepEqual(pending.pause.nextActions, [
      { type: "respond", requestId: inputRequest.id },
    ]);
    run.pause.inputResponse = {
      requestId: inputRequest.id,
      transcriptHash: "a".repeat(64),
    };
    assert.equal((await inspect("interrupted", false)).pendingInput, null);
  }
});

test("a wait reaching its deadline reports an owner lost before it", async (t) => {
  t.mock.timers.enable({ apis: ["Date"] });
  const run = {
    runId: RUN_ID,
    revision: 5,
    pipelineId: "plan-execution",
    taskPath: "/task",
    activeTurn: { role: "worker", phase: "implement" },
    executionProcess: {},
    pause: null,
    pipelineState: {
      workflowState: "IMPLEMENTING",
      settings: { mode: "combined" },
      currentStep: null,
      findings: [],
      findingOverrides: [],
      completedCommits: [],
    },
  };
  const owners = ["live", "dead"];
  const control = createMcpControlPlane({
    runner: { status: async () => ({ run, directoryPath: "/state/run" }) },
    runStore: {
      inspectRunLeaseOwner: async () => ({ status: owners.shift() }),
      async waitForRunChange(_runId, { timeoutMs, ownerBaseline }) {
        assert.equal(ownerBaseline, "live");
        // The owner dies, but no probe observes it before the deadline.
        t.mock.timers.tick(timeoutMs);
        return run;
      },
    },
  });
  const waited = await control.runWait({
    runId: RUN_ID,
    cursor: 5,
    timeoutMs: 1_000,
  });
  assert.equal(waited.timedOut, false);
  assert.equal(waited.execution.state, "interrupted");
  assert.equal(waited.execution.leaseOwner, "dead");
  assert.deepEqual(owners, []);
});

test("action acquisition returns retryable contention without polling", async () => {
  const failure = Object.assign(new Error("Action is owned"), {
    code: "ERR_MCP_ACTION_IN_PROGRESS",
  });
  let attempts = 0;
  const control = createMcpControlPlane({
    runner: { async status() {} },
    runStore: {
      async readAction() {
        return null;
      },
      async beginAction() {
        assert.equal(++attempts, 1);
        throw failure;
      },
    },
  });
  await assert.rejects(
    control.runResume({
      runId: RUN_ID,
      expectedRevision: 1,
      action: null,
      idempotencyKey: "owned",
    }),
    (error) => error === failure,
  );
  assert.equal(attempts, 1);
});

test("admits a detached child only after its identity is durable", async () => {
  const registered = Promise.withResolvers();
  const persist = Promise.withResolvers();
  const messages = [];
  let killed = false;
  const child = Object.assign(new EventEmitter(), {
    pid: process.pid,
    send(message, callback) {
      messages.push(message);
      callback();
    },
    unref() {},
    kill() {
      killed = true;
    },
  });
  const launch = createDetachedLauncher({
    environment: {
      [DETACHED_RUNTIME_COMPATIBILITY_ENV]: "stale-compatibility",
      [DETACHED_STOP_CHECKPOINT_ENV]: "3",
    },
    spawnProcess(_command, _args, options) {
      assert.deepEqual(options.stdio, ["ignore", "ignore", "ignore", "ipc"]);
      assert.deepEqual(options.env, {
        AGENT_RUNNER_PARENT_DISPATCH: "1",
        [DETACHED_RUNTIME_COMPATIBILITY_ENV]:
          DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
      });
      queueMicrotask(() => {
        child.emit("spawn");
        child.emit("message", { type: "dispatch-listening" });
      });
      return child;
    },
  });
  const dispatch = { id: RUN_ID, expectedRevision: 7 };
  const admitted = launch(RUN_ID, null, {
    dispatch,
    async onSpawn(owner) {
      assert.equal(owner.pid, child.pid);
      assert.ok(owner.processIdentity.bootId);
      registered.resolve();
      await persist.promise;
    },
  });
  await registered.promise;
  assert.deepEqual(messages, []);
  persist.resolve();
  assert.equal(await admitted, child.pid);
  assert.deepEqual(messages, [{ type: "dispatch", dispatch }]);
  assert.equal(killed, false);
});

test("refuses a dispatched continuation before spawning without owned launch", async (t) => {
  const spawnProcess = t.mock.fn(() => assert.fail("Unexpected spawn."));
  const launch = createDetachedLauncher({
    spawnProcess,
    assertOwnedLaunchAvailable,
  });
  await assert.rejects(
    launch(RUN_ID, null, {
      dispatch: { id: RUN_ID, expectedRevision: 7 },
      onSpawn: () => assert.fail("Unexpected registration."),
    }),
    { code: "ERR_DETACHED_OWNERSHIP_PENDING" },
  );
  assert.equal(spawnProcess.mock.callCount(), 0);
});

test("refuses a received dispatch marker before listening without owned launch", async (t) => {
  const assertLaunch = t.mock.fn(assertOwnedLaunchAvailable);
  const environment = { AGENT_RUNNER_PARENT_DISPATCH: "1" };
  await assert.rejects(
    awaitDetachedDispatch(environment, {
      assertOwnedLaunchAvailable: assertLaunch,
    }),
    (error) =>
      error.code === "ERR_DETACHED_OWNERSHIP_PENDING" &&
      error.cause?.code === "ERR_OWNED_LAUNCH_UNAVAILABLE",
  );
  assert.equal(assertLaunch.mock.callCount(), 1);
  assert.deepEqual(environment, {});
  assert.equal(
    await awaitDetachedDispatch(environment, {
      assertOwnedLaunchAvailable: assertLaunch,
    }),
    undefined,
  );
  assert.equal(assertLaunch.mock.callCount(), 1);
});

test("detached admission requires a live dispatcher", async () => {
  for (const status of ["dead", "replaced", "unverifiable", "rejected"]) {
    const intent = {
      created: true,
      record: { status: "intent", context: {} },
      async updateContext(context) {
        this.record.context = context;
      },
      async complete() {
        assert.fail("A refused dispatcher cannot complete the request.");
      },
      async release() {},
    };
    let registration;
    const control = createMcpControlPlane({
      runner: {
        async status() {
          return {
            run: {
              runId: RUN_ID,
              revision: 1,
              pause: null,
              pipelineId: "plan-authoring",
              pipelineState: { workflowState: "CLARIFY" },
            },
          };
        },
      },
      runStore: {
        async readAction() {
          return null;
        },
        async beginAction() {
          return intent;
        },
        async runLeaseOwnerIsLive() {
          return false;
        },
        async inspectDispatchOwner() {
          if (status === "rejected")
            throw new RunStoreError("Owner inspection failed.", {
              code: "ERR_INVALID_EVENT_LOG",
            });
          return status;
        },
        async inspectRecoveryDispatch() {
          return { ready: false, started: false };
        },
        async readRecoveryFailure() {
          return null;
        },
      },
      async launchRun(_id, _action, options) {
        registration = options.onSpawn({ pid: 42 });
        await registration;
      },
    });
    await assert.rejects(
      control.runResume({
        runId: RUN_ID,
        expectedRevision: 1,
        action: null,
        idempotencyKey: `dispatcher-${status}`,
      }),
      { code: "ERR_DETACHED_OWNERSHIP_PENDING" },
    );
    await assert.rejects(registration, {
      code: "ERR_DETACHED_OWNERSHIP_PENDING",
    });
    assert.equal(intent.record.context.dispatch.owner, null);
  }
});

test("projects descriptor-owned pipeline mode guidance", async () => {
  assert.match(
    MCP_INSTRUCTIONS,
    /independent is the default and recommended mode/u,
  );
  assert.match(MCP_INSTRUCTIONS, /more provider context and tokens/u);
  assert.match(MCP_INSTRUCTIONS, /lazy is opt-in/u);
  assert.match(MCP_INSTRUCTIONS, /does not provide independent review/u);
  assert.match(MCP_INSTRUCTIONS, /never select it automatically/u);
  assert.match(MCP_INSTRUCTIONS, /run_pause or run_cancel/u);
  assert.match(MCP_INSTRUCTIONS, /never refresh a stale revision silently/u);
  assert.match(MCP_INSTRUCTIONS, /ownerless applicable stop/u);
  assert.match(MCP_INSTRUCTIONS, /original stop key is unnecessary/u);
  assert.match(MCP_INSTRUCTIONS, /durable stop settlement or child exit/u);

  const control = createMcpControlPlane({ runner: {}, runStore: {} });
  const { pipelines } = await control.pipelinesList();
  assert.deepEqual(
    pipelines.find(({ id }) => id === "plan-authoring").settings
      .preferredCommitLineLimit,
    { defaultValue: 900 },
  );
  for (const pipeline of pipelines) {
    assert.deepEqual(pipeline.settings.mode, {
      defaultValue: "independent",
      recommendedValue: "independent",
      values: ["independent", "lazy", "combined"],
    });
    assert.ok(pipeline.runOptions.includes("mode"));
  }
});

test("launches continuation independently from the MCP process streams", async () => {
  const calls = [];
  const exitCallbacks = [];
  let unreferenced = false;
  const launch = createDetachedLauncher({
    environment: {
      XDG_STATE_HOME: "/state",
      [DETACHED_STOP_CHECKPOINT_ENV]: "ambient-value-must-not-leak",
    },
    executablePath: "/agent-run",
    spawnProcess(command, args, options) {
      calls.push({ command, args, options });
      return {
        pid: 42,
        once(event, callback) {
          if (event === "spawn") {
            queueMicrotask(callback);
          } else if (event === "exit") {
            exitCallbacks.push(callback);
          }
        },
        unref() {
          unreferenced = true;
        },
      };
    },
  });

  let exit;
  assert.equal(
    await launch(RUN_ID, null, {
      onExit(code, signal) {
        exit = { code, signal };
      },
    }),
    42,
  );
  exitCallbacks[0](null, "SIGTERM");
  assert.deepEqual(exit, { code: null, signal: "SIGTERM" });
  await launch(RUN_ID, { type: "extra-fix-rounds", amount: 2 });
  await launch(RUN_ID, { type: "override-finding", findingId: "finding-1" });
  await launch(RUN_ID, null, { stopCheckpointRevision: 7 });
  assert.equal(unreferenced, true);
  assert.deepEqual(calls[0].args, ["/agent-run", "resume", "--run", RUN_ID]);
  assert.deepEqual(calls[1].args, [
    "/agent-run",
    "resume",
    "--run",
    RUN_ID,
    "--extra-fix-rounds",
    "2",
  ]);
  assert.deepEqual(calls[2].args, [
    "/agent-run",
    "resume",
    "--run",
    RUN_ID,
    "--override-finding",
    "finding-1",
  ]);
  assert.deepEqual(calls[3].args, ["/agent-run", "resume", "--run", RUN_ID]);
  assert.equal(calls[0].options.detached, true);
  assert.equal(calls[0].options.stdio, "ignore");
  assert.deepEqual(calls[0].options.env, {
    XDG_STATE_HOME: "/state",
    [DETACHED_RUNTIME_COMPATIBILITY_ENV]: DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
  });
  assert.deepEqual(calls[3].options.env, {
    XDG_STATE_HOME: "/state",
    [DETACHED_RUNTIME_COMPATIBILITY_ENV]: DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
    [DETACHED_STOP_CHECKPOINT_ENV]: "7",
  });
  await assert.rejects(
    launch(
      RUN_ID,
      { type: "extra-fix-rounds", amount: 1 },
      { stopCheckpointRevision: 7 },
    ),
    { code: "ERR_INVALID_RUNNER_INPUT" },
  );
  await assert.rejects(
    launch(RUN_ID, null, { expectedRuntimeCompatibility: "other" }),
    (error) => error.code === "ERR_RUNTIME_VERSION_SKEW",
  );
});

function storedDetachedLauncher(admit) {
  return createDetachedLauncher({
    assertOwnedLaunchAvailable() {}, // The transport below spawns no process.
    spawnProcess() {
      const processHandle = Object.assign(new EventEmitter(), {
        pid: process.pid,
        send({ dispatch }, callback) {
          Promise.resolve()
            .then(() => admit(dispatch))
            .then(() => callback(), callback);
        },
        kill() {},
        unref() {},
      });
      queueMicrotask(() => {
        processHandle.emit("spawn");
        processHandle.emit("message", { type: "dispatch-listening" });
      });
      return processHandle;
    },
  });
}

test("first action-free resume receipt follows the verified post-commit dispatch", async (t) => {
  let action;
  let child;
  let client;
  let server;
  // Register before the fixture and filesystem mock cleanups.
  t.after(async () => {
    try {
      try {
        await client?.close();
      } finally {
        await server?.close();
      }
    } finally {
      // The action can start the child after the client disconnects.
      await Promise.allSettled([action]);
      await Promise.allSettled([child]);
    }
  });
  const fixture = await operatorFixture(t, "plan-execution");
  const storeOptions = { stateRoot: fixture.stateRoot };
  const store = createRunStore(storeOptions);
  const adapter = createExecutionAdapter();
  const setup = runnerFor(
    fixture,
    {
      codex: {
        ...adapter,
        async run(request) {
          const result = await adapter.run(request);
          if (request.access === "local-commit") {
            const current = await store.loadRun(runId);
            await setup.requestOperatorStop({
              runId,
              kind: "pause_requested",
              expectedRevision: current.revision,
              idempotencyKey: "pause-after-commit",
            });
          }
          return result;
        },
      },
    },
    { runStore: store },
  );
  const {
    run: { runId },
    directoryPath,
  } = await setup.create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
  });
  const { run: paused } = await setup.resume({ runId, action: null });
  assert.equal(paused.pause.reason, "operator_paused");
  assert.equal(paused.pause.operatorResume.workflowState, "DONE");
  assert.notEqual(paused.stopRequest.reconciledRevision, null);
  const git = async (...args) =>
    (
      await executeFile("git", ["-C", fixture.projectPath, ...args])
    ).stdout.trim();
  const head = await git("rev-parse", "HEAD");
  const count = await git("rev-list", "--count", "HEAD");
  assert.deepEqual(paused.pipelineState.completedCommits, [head]);

  const childStore = createRunStore(storeOptions);
  let owners = 0;
  const childRunner = runnerFor(
    fixture,
    { codex: { ...adapter, run: () => assert.fail("Unexpected role turn.") } },
    {
      runStore: {
        ...childStore,
        async acquireRunLease(...args) {
          const lease = await childStore.acquireRunLease(...args);
          owners += 1;
          return lease;
        },
      },
    },
  );
  let launches = 0;
  let dispatch;
  const launchRun = storedDetachedLauncher((admitted) => {
    launches += 1;
    dispatch = admitted;
  });
  function observed(name, operation) {
    return async (...args) => {
      try {
        return await operation(...args);
      } catch (error) {
        t.diagnostic(`${name} threw ${error.constructor.name} ${error.code}`);
        throw error;
      }
    };
  }
  const parentStore = createRunStore(storeOptions);
  let proofReads = 0;
  let inspectProof = false;
  const journalPath = join(directoryPath, "events.jsonl");
  const nativeOpen = filesystem.open;
  const mocked = t.mock.method(filesystem, "open", async (path, ...args) => {
    const handle = await nativeOpen(path, ...args);
    // Let the parent capture the snapshot on its first open. Interleave
    // publication after the certified replay reads the original bytes.
    if (path === journalPath && inspectProof && ++proofReads === 2) {
      const read = handle.read.bind(handle);
      t.mock.method(handle, "read", async (...args) => {
        const block = await read(...args);
        if (child === undefined) {
          child = childRunner.resume({
            runId,
            action: null,
            dispatch,
            expectedRevision: dispatch.expectedRevision,
            expectedRuntimeCompatibility: DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
          });
          await child;
        }
        return block;
      });
    }
    return handle;
  });
  syncBuiltinESMExports();
  t.after(() => {
    mocked.mock.restore();
    syncBuiltinESMExports();
  });
  const parent = runnerFor(fixture, {}, { runStore: parentStore });
  const control = createMcpControlPlane({
    launchRun,
    runner: { status: observed("runner.status", parent.status) },
    runStore: {
      ...parentStore,
      inspectRecoveryDispatch: observed(
        "store.inspectRecoveryDispatch",
        async (...args) => {
          inspectProof = true;
          try {
            return await parentStore.inspectRecoveryDispatch(...args);
          } finally {
            inspectProof = false;
          }
        },
      ),
    },
  });
  const input = {
    runId,
    action: null,
    expectedRevision: paused.revision,
  };
  const key = "resume-after-verified-commit";
  const identity = { key, tool: "run_resume", arguments: input };
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  server = createMcpServer({
    control: {
      ...control,
      runResume(input, context) {
        // Keep the underlying action as well as the cancelable request wait.
        action = control.runResume(input);
        return control.runResume(input, context);
      },
    },
    issueReportingEnabled: false,
  });
  client = new Client({ name: "resume-receipt-test", version: "1.0.0" });
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  const response = await client.callTool({
    name: "run_resume",
    arguments: { ...input, idempotencyKey: key },
  });
  const receipt = { runId };
  assert.notEqual(
    response.isError,
    true,
    JSON.stringify(response.structuredContent),
  );
  assert.deepEqual(response.structuredContent, receipt);
  const freshStore = createRunStore(storeOptions);
  const saved = await freshStore.readAction(identity);
  assert.equal(saved.status, "completed");
  assert.deepEqual(saved.result, receipt);
  const { run: done } = await child;
  assert.equal(done.pipelineState.workflowState, "DONE");
  const { events } = await freshStore.loadRunHistory(runId);
  const [started, resumed, ready] = events.slice(paused.revision);
  assert.deepEqual(
    [started, resumed, ready].map(({ activity }) => [
      activity.phase,
      activity.kind,
    ]),
    [
      ["recovery", "dispatch-started"],
      ["stop", "resumed"],
      ["recovery", "dispatch-ready"],
    ],
  );
  assert.equal(dispatch.expectedRevision, paused.revision);
  assert.equal(
    started.activity.message,
    `Detached recovery ${dispatch.id} started.`,
  );
  assert.equal(
    ready.activity.message,
    `Detached recovery ${dispatch.id} ready.`,
  );
  const freshControl = createMcpControlPlane({
    launchRun,
    runner: runnerFor(fixture, {}, { runStore: freshStore }),
    runStore: freshStore,
  });
  assert.deepEqual(
    await freshControl.runResume({ ...input, idempotencyKey: key }),
    receipt,
  );
  assert.equal(launches, 1);
  assert.equal(owners, 1);
  assert.equal((await freshStore.loadRun(runId)).revision, done.revision);
  assert.equal(await git("rev-parse", "HEAD"), head);
  assert.equal(await git("rev-list", "--count", "HEAD"), count);
});

async function ordinaryResumeFixture(t) {
  const root = await mkdtemp(join(tmpdir(), "resume-flush-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const projectPath = join(root, "project");
  await mkdir(projectPath);
  const storeOptions = { stateRoot: join(root, "state") };
  const childStore = createRunStore(storeOptions);
  const pipeline = getPipeline("plan-authoring");
  const {
    directoryPath,
    lease,
    state: run,
  } = await childStore.createRun({
    pipelineId: pipeline.id,
    pipelineStateVersion: pipeline.stateVersion,
    projectPath,
    taskPath: projectPath,
    roles: Object.fromEntries(
      pipeline.roles.map((role) => [role, { backend: "codex" }]),
    ),
    pipelineState: pipeline.workflow.createState(),
  });
  await lease.release();
  const { runId } = run;
  const args = { runId, action: null, expectedRevision: run.revision };
  const key = "ordinary-resume";
  const identity = { key, tool: "run_resume", arguments: args };
  const input = { ...args, idempotencyKey: key };
  const journalPath = join(directoryPath, "events.jsonl");
  let launches = 0;
  function makeControl(launchRun) {
    const runStore = createRunStore(storeOptions);
    return createMcpControlPlane({
      runner: createRunner({ runStore }),
      runStore,
      launchRun,
    });
  }
  const control = makeControl(
    storedDetachedLauncher(async (dispatch) => {
      launches += 1;
      const lease = await childStore.acquireRunLease(runId);
      try {
        await childStore.recordRecoveryDispatch(lease, dispatch);
        await childStore.recordRecoveryDispatch(lease, dispatch, true);
      } finally {
        await lease.release();
      }
    }),
  );
  const unexpectedLaunch = () => assert.fail("Unexpected replacement launch.");
  return {
    childStore,
    journalPath,
    runId,
    start: () => control.runResume(input),
    retry: () => makeControl(unexpectedLaunch).runResume(input),
    readAction: () => childStore.readAction(identity),
    launches: () => launches,
  };
}

const resumeInspectionError = {
  code: "ERR_DETACHED_START_FAILED",
  message:
    "Detached recovery inspection failed; retry the same idempotency key. The recovery cause is unavailable.",
  dispatchFailure: { exitCode: null, signal: null },
  recoveryCause: null,
};

function mockJournalFlush(t, journalPath, beforeOpen, afterOpen = () => {}) {
  const nativeOpen = filesystem.open;
  const mocked = t.mock.method(
    filesystem,
    "open",
    async (path, flags, ...args) => {
      const flush = path === journalPath && (flags & constants.O_RDWR) !== 0;
      if (flush) await beforeOpen();
      const handle = await nativeOpen(path, flags, ...args);
      if (flush) afterOpen(handle);
      return handle;
    },
  );
  syncBuiltinESMExports();
  t.after(() => {
    mocked.mock.restore();
    syncBuiltinESMExports();
  });
}

test("ordinary readiness cannot complete a resume receipt while journal flush is denied", async (t) => {
  const fixture = await ordinaryResumeFixture(t);
  const { childStore, journalPath, runId } = fixture;
  let denyFlush = true;
  let refusedFlushes = 0;
  mockJournalFlush(
    t,
    journalPath,
    () => {},
    (handle) => {
      if (denyFlush)
        t.mock.method(handle, "sync", () => {
          refusedFlushes += 1;
          throw Object.assign(new Error("Fixture denied journal sync."), {
            code: "EACCES",
          });
        });
    },
  );
  await assert.rejects(fixture.start(), resumeInspectionError);
  const incomplete = await fixture.readAction();
  assert.equal(incomplete.status, "intent");
  const { events, run: ready } = await childStore.loadRunHistory(runId);
  assert.equal(events.at(-1).activity.kind, "dispatch-ready");
  await assert.rejects(fixture.retry(), resumeInspectionError);
  assert.deepEqual(await fixture.readAction(), incomplete);
  assert.equal(refusedFlushes, 2);

  denyFlush = false;
  assert.deepEqual(await fixture.retry(), { runId });
  const completed = await fixture.readAction();
  assert.equal(completed.status, "completed");
  assert.deepEqual(completed.context, incomplete.context);
  assert.deepEqual(completed.result, { runId });
  assert.equal((await childStore.loadRun(runId)).revision, ready.revision);
  assert.equal(fixture.launches(), 1);
});

test("resume receipt certifies journal growth between readiness replay and flush", async (t) => {
  await t.test(
    "valid progress is replayed before acknowledgement",
    async (t) => {
      const fixture = await ordinaryResumeFixture(t);
      const { childStore, journalPath, runId } = fixture;
      let flushes = 0;
      mockJournalFlush(t, journalPath, async () => {
        if (++flushes !== 1) return;
        const lease = await childStore.acquireRunLease(runId);
        try {
          await childStore.transitionRun(
            lease,
            {},
            {
              activity: {
                actor: "runner",
                phase: "runtime",
                kind: "continued",
                message: "Continuation advanced after readiness.",
              },
            },
          );
        } finally {
          await lease.release();
        }
      });

      assert.deepEqual(await fixture.start(), { runId });
      assert.equal(flushes, 2);
      assert.equal((await fixture.readAction()).status, "completed");
      assert.equal(fixture.launches(), 1);
    },
  );

  for (const filename of ["events.jsonl", "events-000001.jsonl"]) {
    await t.test(
      `an invalid record in ${filename} prevents receipt`,
      async (t) => {
        const fixture = await ordinaryResumeFixture(t);
        const path = join(dirname(fixture.journalPath), filename);
        let flushes = 0;
        mockJournalFlush(t, fixture.journalPath, async () => {
          if (++flushes === 1) await appendFile(path, "{}\n");
        });

        await assert.rejects(fixture.start(), resumeInspectionError);
        assert.equal(flushes, 1);
        const incomplete = await fixture.readAction();
        assert.equal(incomplete.status, "intent");
        await assert.rejects(fixture.retry(), resumeInspectionError);
        assert.deepEqual(await fixture.readAction(), incomplete);
        assert.equal(fixture.launches(), 1);
      },
    );
  }
});

test("MCP separates dispatch exit facts from safe correlated causes and leaves failures incomplete", async (t) => {
  const cause = {
    stage: "process-recovery",
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    explanation: "Execution process ownership could not be verified.",
    ownershipDiagnostic: createOwnershipDiagnostic("recovery-inspection"),
  };
  const journalCause = {
    stage: "state-recovery",
    code: "ERR_INVALID_EVENT_LOG",
    explanation: "The saved run journal is invalid.",
    ownershipDiagnostic: null,
  };
  const policyCause = {
    stage: "checkpoint-continuation",
    code: "ERR_PROVIDER_POLICY_CHANGED",
    explanation: "The frozen provider policy changed.",
    ownershipDiagnostic: null,
  };
  const otherRun = "22222222-2222-4222-8222-222222222222";
  const policyGuidance = `Detached continuation for run ${RUN_ID} exited before durable acknowledgement. The run's frozen provider policy cannot be refreshed; retry the same idempotency key only after the provider and workspace readiness it recorded is restored. Otherwise inspect run ${RUN_ID} with run_status and cancel it with run_cancel at the inspected revision; after cancellation settles, start a replacement run with a new idempotency key.`;
  for (const [
    exitCode,
    signal,
    diagnostic,
    admissionFailure = false,
    inspection,
    stop = false,
    worktreeOwner = null,
  ] of [
    [1, null, cause],
    [0, null, null],
    [null, "SIGTERM", null],
    [RUNTIME_VERSION_SKEW_EXIT_CODE, null, null, true],
    [1, null, journalCause, false, "status"],
    [null, "SIGTERM", journalCause, false, "proof"],
    [1, null, policyCause],
    [1, null, policyCause, false, undefined, false, otherRun],
    [1, null, policyCause, false, undefined, true],
  ]) {
    let completed = false;
    let released = false;
    let launched = false;
    function inspect(boundary) {
      if (launched && inspection === boundary)
        throw Object.assign(new Error("private journal error"), {
          code: "ERR_INVALID_EVENT_LOG",
        });
    }
    const intent = {
      created: true,
      record: { status: "intent", context: {} },
      async updateContext(context) {
        this.record.context = context;
      },
      async complete() {
        completed = true;
      },
      async release() {
        released = true;
      },
    };
    const control = createMcpControlPlane({
      runner: {
        async status() {
          inspect("status");
          return {
            run: {
              runId: RUN_ID,
              revision: 1,
              pause: null,
              pipelineId: "plan-authoring",
              pipelineState: { workflowState: "CLARIFY" },
              ...(worktreeOwner === null
                ? {}
                : { workspace: { lease: "exclusive", leasePath: "/lease" } }),
              ...(stop
                ? {
                    stopRequest: {
                      reconciledRevision: null,
                      checkpoint: { revision: 1 },
                    },
                  }
                : {}),
            },
          };
        },
      },
      runStore: {
        async readAction() {
          return null;
        },
        async beginAction() {
          return intent;
        },
        async runLeaseOwnerIsLive() {
          return false;
        },
        async worktreeLeaseOwner(leasePath, id) {
          assert.deepEqual([leasePath, id], ["/lease", RUN_ID]);
          // Only the post-exit inspection sees the conflicting owner.
          return launched ? worktreeOwner : null;
        },
        async inspectDispatchOwner() {
          return "live";
        },
        async inspectRecoveryDispatch() {
          inspect("proof");
          return { ready: false, started: false };
        },
        async readRecoveryFailure(id, dispatch) {
          assert.equal(id, RUN_ID);
          assert.deepEqual(dispatch, intent.record.context.dispatch);
          assert.equal(dispatch.owner.pid, 42);
          return diagnostic === null
            ? null
            : { ...diagnostic, transcript: "private transcript" };
        },
      },
      async launchRun(_id, _action, options) {
        await options.onSpawn({ pid: 42 });
        launched = true;
        options.onExit(exitCode, signal);
        if (admissionFailure) throw new Error("private admission error");
      },
    });
    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    const server = createMcpServer({ control, issueReportingEnabled: false });
    const client = new Client({ name: "dispatch-test", version: "1.0.0" });
    t.after(async () => {
      await client.close();
      await server.close();
    });
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    const response = await client.callTool({
      name: "run_resume",
      arguments: {
        runId: RUN_ID,
        expectedRevision: 1,
        action: null,
        idempotencyKey: "dispatch-failure",
      },
    });
    assert.equal(response.isError, true);
    assert.equal(
      response.structuredContent.code,
      exitCode === RUNTIME_VERSION_SKEW_EXIT_CODE
        ? "ERR_RUNTIME_VERSION_SKEW"
        : "ERR_DETACHED_START_FAILED",
    );
    if (exitCode === RUNTIME_VERSION_SKEW_EXIT_CODE)
      assert.match(
        response.structuredContent.message,
        /restart the Agent Runner MCP server/u,
      );
    assert.deepEqual(response.structuredContent.dispatchFailure, {
      exitCode,
      signal,
    });
    assert.deepEqual(response.structuredContent.recoveryCause, diagnostic);
    assert.ok(
      response.structuredContent.message.includes(
        diagnostic?.explanation ?? "The recovery cause is unavailable.",
      ),
    );
    if (diagnostic === policyCause && !stop) {
      assert.equal(
        response.structuredContent.message,
        `${policyGuidance}${worktreeOwner === null ? "" : ` The conflicting canonical worktree lease belongs to run ${worktreeOwner}.`} ${policyCause.explanation}`,
      );
      assert.doesNotMatch(
        response.structuredContent.message,
        /; retry the same idempotency key\./u,
      );
    } else
      assert.doesNotMatch(
        response.structuredContent.message,
        /cannot be refreshed/u,
      );
    if (stop)
      assert.equal(
        response.structuredContent.message,
        `Detached stop reconciliation for run ${RUN_ID} exited before durable stop settlement; retry the same idempotency key. ${policyCause.explanation}`,
      );
    assert.doesNotMatch(
      JSON.stringify(response),
      /private|transcript|processIdentity/u,
    );
    assert.equal(completed, false);
    assert.equal(released, true);
  }
});

test("exact-key resume rechecks the original dispatch after its owner exits", async (t) => {
  for (const ready of [true, false]) {
    await t.test(ready ? "ready receipt" : "stale checkpoint", async () => {
      const dispatch = { id: RUN_ID, expectedRevision: 1, owner: { pid: 42 } };
      const record = {
        status: "intent",
        context: { runId: RUN_ID, dispatch },
      };
      let published = false;
      const control = createMcpControlPlane({
        runner: {
          async status() {
            return {
              run: {
                runId: RUN_ID,
                pipelineId: "plan-authoring",
                revision: published ? 3 : 2,
                pipelineState: { workflowState: "CLARIFY" },
                stopRequest: null,
              },
            };
          },
        },
        runStore: {
          async readAction() {
            return record;
          },
          async beginAction() {
            return {
              record,
              async complete(result) {
                Object.assign(record, { status: "completed", result });
              },
              async updateContext() {
                assert.fail("Unexpected dispatch replacement.");
              },
              async release() {},
            };
          },
          async inspectRecoveryDispatch(runId, binding) {
            assert.equal(runId, RUN_ID);
            assert.deepEqual(binding, { id: dispatch.id, expectedRevision: 1 });
            return {
              started: true,
              ready: published && ready,
              retryable: !published,
            };
          },
          async runLeaseOwnerIsLive() {
            // The child publishes and releases its lease after the proof read.
            published = true;
            return false;
          },
          async inspectDispatchOwner(owner) {
            assert.deepEqual(owner, dispatch.owner);
            return "dead";
          },
        },
        launchRun() {
          assert.fail("Unexpected replacement launch.");
        },
      });
      const resume = () =>
        control.runResume({
          runId: RUN_ID,
          action: null,
          expectedRevision: 1,
          idempotencyKey: "resume-after-owner-exit",
        });

      if (ready) {
        assert.deepEqual(await resume(), { runId: RUN_ID });
        assert.deepEqual(await resume(), { runId: RUN_ID });
        assert.equal(record.status, "completed");
      } else {
        await assert.rejects(resume(), { code: "ERR_RUN_REVISION_CHANGED" });
        assert.equal(record.status, "intent");
      }
      assert.deepEqual(record.context.dispatch, dispatch);
    });
  }
});

test("settled run receipts replay before run inspection or admission", async (t) => {
  for (const [tool, method, argumentsWithoutKey, receipt] of [
    [
      "run_start",
      "runStart",
      {
        pipelineId: "plan-authoring",
        projectPath: "/workspace",
        taskPath: "/task",
      },
      { runId: RUN_ID },
    ],
    [
      "run_respond",
      "runRespond",
      { runId: RUN_ID, requestId: "review", expectedRevision: 1, answers: [] },
      { runId: RUN_ID, requestId: "review" },
    ],
    [
      "run_resume",
      "runResume",
      { runId: RUN_ID, expectedRevision: 1, action: null },
      { runId: RUN_ID },
    ],
  ]) {
    await t.test(tool, async () => {
      const unexpected = () =>
        assert.fail("Recovered receipt must replay directly.");
      const control = createMcpControlPlane({
        runner: { status: unexpected, validateBoundary: unexpected },
        launchCapabilityCheck: unexpected,
        launchRun: unexpected,
        runStore: {
          readAction(identity, options) {
            assert.deepEqual(identity, {
              key: "acknowledged-request",
              tool,
              arguments: argumentsWithoutKey,
            });
            return options?.settlePending === true
              ? { status: "completed", result: receipt }
              : null;
          },
          beginAction: unexpected,
        },
      });
      assert.deepEqual(
        await control[method]({
          ...argumentsWithoutKey,
          idempotencyKey: "acknowledged-request",
        }),
        receipt,
      );
    });
  }
});

test("exact-key resume recovers interrupted ordinary dispatch acknowledgments", async (t) => {
  for (const scenario of ["before admission", "ready child", "live owner"]) {
    await t.test(scenario, async (t) => {
      let originalOwnerLives = true;
      const f = await managedFixture(t, {
        tools: "ordinary",
        actionsPath: "ordinary-actions",
        hostName: "fixture",
        processId: 101,
        processIdentity: async (pid) => ({
          bootId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
          startTicks: String(pid),
        }),
        processIsAlive: async (pid) => pid !== 101 || originalOwnerLives,
      });
      const input = {
        runId: RUN_ID,
        expectedRevision: 1,
        action: null,
        idempotencyKey: "resume-after-interruption",
      };
      const identity = {
        key: input.idempotencyKey,
        tool: "run_resume",
        arguments: { runId: RUN_ID, expectedRevision: 1, action: null },
      };
      const owner = {
        pid: 303,
        hostname: "fixture",
        processIdentity: {
          bootId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
          startTicks: "303",
        },
      };
      const replaceAction = at("replace", "action.json");
      const writeFailure = refusal("Action publication interrupted");
      if (scenario === "before admission") {
        f.fs.fault(
          (entry) => replaceAction(entry) && entry.guarded,
          writeFailure,
          { when: "after" },
        );
        f.fs.fault(
          at("remove", ".lease"),
          refusal("Action release interrupted"),
        );
      }

      let clock = 0;
      let reservation;
      let statusReads = 0;
      const launches = [];
      const resume = (store) =>
        createMcpControlPlane({
          runner: {
            status() {
              statusReads++;
              if (reservation !== undefined)
                assert.equal(f.fs.text(reservation), undefined);
              return {
                run: {
                  runId: RUN_ID,
                  pipelineId: "plan-authoring",
                  revision: input.expectedRevision,
                  pause: null,
                  pipelineState: { workflowState: "CLARIFY" },
                  stopRequest: null,
                },
              };
            },
          },
          runStore: {
            readAction: store.read,
            beginAction: store.begin,
            inspectRecoveryDispatch(runId, dispatch) {
              assert.equal(runId, RUN_ID);
              const ready =
                scenario !== "live owner" &&
                launches.some((launch) => launch.id === dispatch.id);
              return { started: ready, ready };
            },
            runLeaseOwnerIsLive: () =>
              scenario === "live owner" && launches.length > 0,
            inspectDispatchOwner(candidate) {
              assert.deepEqual(candidate, owner);
              return "live";
            },
            async waitForRunChange() {
              assert.equal(scenario, "live owner");
              clock += 30_000;
            },
          },
          dispatchClock: () => clock,
          async launchRun(runId, action, { dispatch, onSpawn }) {
            assert.equal(runId, RUN_ID);
            assert.equal(action, null);
            assert.equal(launches.length, 0, "Only one child may be launched.");
            await onSpawn(owner);
            launches.push(dispatch);
            if (scenario === "ready child")
              f.fs.fault(replaceAction, writeFailure);
          },
        }).runResume(input);

      await assert.rejects(
        resume(f.store),
        scenario === "live owner"
          ? { code: "ERR_DETACHED_OWNERSHIP_PENDING" }
          : (error) => error === writeFailure,
      );
      const target = f.fs.log.findLast(replaceAction).destination;
      reservation = join(dirname(target), RESERVATION);
      const saved = JSON.parse(f.fs.text(target));
      assert.equal(saved.status, "intent");
      if (scenario === "before admission") {
        assert.deepEqual(launches, []);
        assert.equal(saved.context.dispatch.owner, null);
        assert.ok(f.fs.log.some(at("remove", ".lease")));
      } else {
        assert.equal(launches[0].id, saved.context.dispatch.id);
        assert.deepEqual(saved.context.dispatch.owner, owner);
      }
      if (scenario !== "live owner")
        await assert.rejects(f.store.read(identity), {
          code: "ERR_MCP_ACTION_IN_PROGRESS",
        });
      originalOwnerLives = false;
      const retryStore = f.createStore({ processId: 202 });
      statusReads = 0;
      if (scenario === "live owner") {
        await assert.rejects(resume(retryStore), {
          code: "ERR_DETACHED_OWNERSHIP_PENDING",
        });
        assert.deepEqual(await retryStore.read(identity), saved);
      } else {
        const receipt = { runId: RUN_ID };
        assert.deepEqual(await resume(retryStore), receipt);
        const settled = await retryStore.read(identity);
        assert.equal(settled.status, "completed");
        assert.deepEqual(settled.result, receipt);
        assert.equal(settled.context.dispatch.id, launches[0].id);
        if (scenario === "before admission") {
          assert.notEqual(launches[0].id, saved.context.dispatch.id);
        } else {
          assert.equal(
            statusReads,
            1,
            "Ready dispatch completes before continuation.",
          );
        }
      }
      assert.equal(launches.length, 1);
      await f.untouched();
    });
  }
});

test("recorded dispatch inspection failures retain safe causes on identical-key retries after restart", async () => {
  const dispatch = { id: RUN_ID, expectedRevision: 1, owner: { pid: 42 } };
  const recoveryCause = {
    stage: "state-recovery",
    code: "ERR_INVALID_EVENT_LOG",
    explanation: "The saved run journal is invalid.",
    ownershipDiagnostic: null,
  };
  for (const tool of ["runResume", "runRespond", "runStart"]) {
    for (const boundary of ["status", "proof"]) {
      let released = false;
      const record = { status: "intent", context: { runId: RUN_ID, dispatch } };
      function inspect(name) {
        if (name === boundary)
          throw Object.assign(new Error("private journal error"), {
            code: "ERR_INVALID_EVENT_LOG",
          });
      }
      const options = {
        runner: {
          async status() {
            inspect("status");
            return { run: {} };
          },
          async validateBoundary() {
            return {};
          },
        },
        runStore: {
          async readAction() {
            return record;
          },
          async beginAction() {
            return {
              record,
              async complete() {
                assert.fail("Inspection failure must not complete the intent.");
              },
              async release() {
                released = true;
              },
            };
          },
          async inspectRecoveryDispatch() {
            inspect("proof");
            return { ready: false };
          },
          async readRecoveryFailure(runId, saved) {
            assert.equal(runId, RUN_ID);
            assert.deepEqual(saved, dispatch);
            return recoveryCause;
          },
        },
        launchRun() {
          assert.fail("Unreadable evidence excludes a replacement child.");
        },
      };
      for (let attempt = 0; attempt < 2; attempt++) {
        await assert.rejects(
          createMcpControlPlane(options)[tool]({
            runId: RUN_ID,
            expectedRevision: 1,
            action: null,
            idempotencyKey: "same-request",
          }),
          (error) => {
            assert.equal(error.code, "ERR_DETACHED_START_FAILED");
            assert.deepEqual(error.dispatchFailure, {
              exitCode: null,
              signal: null,
            });
            assert.deepEqual(error.recoveryCause, recoveryCause);
            assert.doesNotMatch(error.message, /private/u);
            return true;
          },
        );
        assert.equal(record.status, "intent");
        assert.equal(released, boundary === "proof" || tool === "runStart");
      }
    }
  }
});

test("pause settles its recovery receipt before inspecting the run", async () => {
  const receipt = {
    runId: RUN_ID,
    requestId: "a".repeat(64),
    expectedRevision: 2,
    revision: 3,
  };
  const dispatch = { id: RUN_ID, expectedRevision: 3, owner: { pid: 42 } };
  const context = { runId: RUN_ID, stopCheckpointRevision: 1, dispatch };
  const unexpected = () =>
    assert.fail("Completed stop recovery must not reacquire or launch.");
  let unreadable = false;
  const calls = [];
  const control = createMcpControlPlane({
    runner: {
      requestOperatorStop: () => receipt,
      status(runId) {
        assert.equal(runId, RUN_ID);
        calls.push("inspect");
        if (unreadable)
          throw new RunStoreError("Run is missing.", {
            code: "ERR_RUN_NOT_FOUND",
          });
        return {
          run: {
            stopRequest: {
              requestId: receipt.requestId,
              reconciledRevision: 4,
              checkpoint: { revision: context.stopCheckpointRevision },
            },
          },
        };
      },
    },
    runStore: {
      readAction(identity, options) {
        if (options?.settlePending !== true) return null;
        calls.push("settle");
        assert.deepEqual(identity.arguments(context), {
          runId: RUN_ID,
          stopCheckpointRevision: 1,
        });
        return { status: "completed", context, result: { runId: RUN_ID } };
      },
      beginAction: unexpected,
      inspectStopRecovery: unexpected,
      readRecoveryFailure(runId, saved) {
        assert.equal(runId, RUN_ID);
        assert.deepEqual(saved, dispatch);
        calls.push("diagnose");
        return null;
      },
    },
    launchRun: unexpected,
  });
  const pause = () =>
    control.runPause({
      runId: RUN_ID,
      idempotencyKey: "pause-after-receipt",
      expectedRevision: receipt.expectedRevision,
    });
  assert.deepEqual(await pause(), receipt);
  assert.deepEqual(calls, ["settle", "inspect"]);
  unreadable = true;
  await assert.rejects(pause(), { code: "ERR_DETACHED_START_FAILED" });
  assert.deepEqual(calls, [
    "settle",
    "inspect",
    "settle",
    "inspect",
    "diagnose",
  ]);
});

test("retry-time lease and stop inspections retain correlated causes without completing recovery", async () => {
  const dispatch = { id: RUN_ID, expectedRevision: 3, owner: { pid: 42 } };
  const recoveryCause = {
    stage: "execution-lease",
    code: "ERR_INVALID_RUN_LEASE",
    explanation: "Execution lease evidence is invalid.",
    ownershipDiagnostic: createOwnershipDiagnostic("state-custody"),
  };
  for (const [tool, boundary, applicableStop = false] of [
    ["runResume", "lease"],
    ["runResume", "lease", true],
    ["runPause", "status"],
    ["runPause", "lease"],
    ["runCancel", "status"],
    ["runCancel", "lease"],
  ]) {
    const stopTool = tool !== "runResume";
    // A superseding cancellation can retain an earlier stop checkpoint.
    const receipt = {
      runId: RUN_ID,
      requestId: "a".repeat(64),
      expectedRevision: 2,
      revision: 3,
    };
    const record = {
      status: "intent",
      result: null,
      context: {
        runId: RUN_ID,
        expectedRevision: 3,
        dispatch,
        ...(stopTool ? { stopCheckpointRevision: 1 } : {}),
      },
    };
    let releases = 0;
    let diagnostics = 0;
    function inspect(name) {
      if (name === boundary)
        throw Object.assign(new Error("private inspection error"), {
          code: "ERR_INVALID_RUN_LEASE",
        });
    }
    const options = {
      runner: {
        async requestOperatorStop() {
          return receipt;
        },
        async status() {
          inspect("status");
          return {
            run: {
              runId: RUN_ID,
              revision: 3,
              pause: null,
              pipelineState: { workflowState: "CLARIFY" },
              stopRequest:
                stopTool || applicableStop
                  ? {
                      requestId: receipt.requestId,
                      reconciledRevision: null,
                      checkpoint: { revision: 1 },
                    }
                  : null,
            },
          };
        },
      },
      runStore: {
        async readAction(identity) {
          if (stopTool) {
            assert.equal(
              identity.key,
              `stop-recovery-${createHash("sha256").update(receipt.requestId).digest("hex")}`,
            );
            assert.equal(identity.tool, "run_resume");
            assert.deepEqual(identity.arguments(record.context), {
              runId: RUN_ID,
              stopCheckpointRevision: 1,
            });
          }
          return record;
        },
        async beginAction() {
          assert.equal(
            stopTool,
            false,
            "Failed stop inspection must not acquire an intent.",
          );
          return {
            record,
            async complete() {
              assert.fail("Inspection failure must not complete recovery.");
            },
            async release() {
              releases++;
            },
          };
        },
        async inspectRecoveryDispatch() {
          return { ready: false };
        },
        async runLeaseOwnerIsLive() {
          inspect("lease");
          return false;
        },
        async readRecoveryFailure(runId, saved) {
          assert.equal(runId, RUN_ID);
          assert.deepEqual(saved, dispatch);
          diagnostics++;
          return { ...recoveryCause, transcript: "private transcript" };
        },
      },
      launchRun() {
        assert.fail("Failed inspection must exclude a replacement child.");
      },
    };
    for (let attempt = 0; attempt < 2; attempt++) {
      await assert.rejects(
        createMcpControlPlane(options)[tool]({
          runId: RUN_ID,
          expectedRevision: 3,
          ...(stopTool ? {} : { action: null }),
          idempotencyKey: "same-request",
        }),
        (error) => {
          assert.equal(error.code, "ERR_DETACHED_START_FAILED");
          assert.deepEqual(error.dispatchFailure, {
            exitCode: null,
            signal: null,
          });
          assert.deepEqual(error.recoveryCause, recoveryCause);
          assert.ok(error.message.includes(recoveryCause.explanation));
          assert.doesNotMatch(error.message, /private/u);
          assert.doesNotMatch(JSON.stringify(error), /private|transcript/u);
          return true;
        },
      );
      assert.equal(record.status, "intent");
      assert.equal(record.result, null);
      assert.equal(diagnostics, attempt + 1);
      assert.equal(releases, stopTool ? 0 : attempt + 1);
    }
  }
});

test("MCP selections reach descriptor settings before start mutation", async () => {
  let selection;
  const inspected = new Error("Boundary inspected");
  const control = createMcpControlPlane({
    runStore: {
      async readAction() {
        return null;
      },
    },
    runner: {
      async validateBoundary(input) {
        selection = input;
        throw inspected;
      },
    },
  });
  const input = {
    idempotencyKey: "custom-authoring",
    pipelineId: "plan-authoring",
    projectPath: "/workspace",
    taskPath: "/task",
    planKind: "custom",
    criteriaPath: "criteria.md",
    sourceReferences: ["sources/a.md"],
    outputPaths: ["reports/a.md"],
  };
  await assert.rejects(control.runStart(input), (cause) => cause === inspected);
  assert.deepEqual(selection.settingOverrides, {
    planKind: "custom",
    criteriaPath: "criteria.md",
    sourceReferences: ["sources/a.md"],
    outputPaths: ["reports/a.md"],
  });
  assert.equal(Object.hasOwn(selection, "planKind"), false);
  await assert.rejects(
    control.runStart({
      idempotencyKey: "custom-execution",
      pipelineId: "plan-execution",
      projectPath: "/workspace",
      taskPath: "/task",
      planKind: "custom",
    }),
    (cause) => cause === inspected,
  );
  assert.deepEqual(selection.settingOverrides, { planKind: "custom" });
  await assert.rejects(
    control.runStart({
      idempotencyKey: "audit-sources",
      pipelineId: "audit",
      projectPath: "/workspace",
      taskPath: "/task",
      sourceScope: "directory",
      excludePaths: ["generated", "cache"],
    }),
    (cause) => cause === inspected,
  );
  assert.deepEqual(selection.settingOverrides, {
    sourceScope: "directory",
    excludePaths: ["generated", "cache"],
  });
  assert.equal(Object.hasOwn(selection, "sourceScope"), false);
  assert.equal(Object.hasOwn(selection, "excludePaths"), false);
});

test("MCP advertises and strictly accepts audit source fields", async (t) => {
  const calls = [];
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const server = createMcpServer({
    issueReportingEnabled: false,
    control: {
      runStart: async (input) => {
        calls.push(input);
        return { runId: RUN_ID };
      },
    },
  });
  const client = new Client({ name: "audit-scope-test", version: "1.0.0" });
  t.after(async () => {
    await client.close();
    await server.close();
  });
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  const tool = (await client.listTools()).tools.find(
    ({ name }) => name === "run_start",
  );
  assert.deepEqual(tool.inputSchema.properties.sourceScope.enum, [
    "directory",
    "git",
  ]);
  assert.equal(tool.inputSchema.properties.excludePaths.type, "array");
  const input = {
    idempotencyKey: "audit-sources",
    pipelineId: "audit",
    projectPath: "/workspace",
    taskPath: "/task",
    sourceScope: "directory",
    excludePaths: ["generated"],
  };
  assert.notEqual(
    (await client.callTool({ name: "run_start", arguments: input })).isError,
    true,
  );
  assert.deepEqual(calls[0].excludePaths, ["generated"]);
  assert.equal(calls[0].sourceScope, "directory");
  for (const patch of [{ sourceScope: "other" }, { excludePaths: "generated" }])
    assert.equal(
      (
        await client.callTool({
          name: "run_start",
          arguments: { ...input, ...patch },
        })
      ).isError,
      true,
    );
  assert.equal(calls.length, 1);
});

test("MCP refuses starts that need native launch and preserves receipt recovery", async (t) => {
  const refusal = {
    code: "ERR_OWNED_LAUNCH_UNAVAILABLE",
    message:
      "Native owned process launch is unavailable on this host; this request was refused before creating or dispatching a run.",
    ownershipDiagnostic: createOwnershipDiagnostic("launcher-setup"),
  };
  const receipt = { runId: RUN_ID };
  const dispatch = {
    id: "22222222-2222-4222-8222-222222222222",
    expectedRevision: 1,
    owner: {
      pid: 42,
      hostname: "fixture-host",
      processIdentity: {
        bootId: "33333333-3333-4333-8333-333333333333",
        startTicks: "101",
      },
    },
  };
  const pending = { status: "intent", context: { ...receipt, dispatch } };
  const completed = { status: "completed", result: receipt };
  const recoveryDiagnostic = createOwnershipDiagnostic("state-custody");
  const ownershipFailure = new RunStoreError("discarded private error", {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    ownershipDiagnostic: recoveryDiagnostic,
  });
  assert.throws(
    () => createMcpControlPlane({ launchCapabilityCheck: null }),
    TypeError,
  );

  async function rejectAfterAwait() {
    await Promise.resolve();
    assertOwnedLaunchAvailable();
  }

  for (const [name, launchCapabilityCheck] of [
    ["synchronous refusal", assertOwnedLaunchAvailable],
    ["asynchronous refusal", rejectAfterAwait],
  ]) {
    await t.test(name, async (t) => {
      let existing = null;
      let acquiredRecord = pending;
      let ready = false;
      const released = [];
      const receipts = [];
      const originalContext = structuredClone(pending.context);
      const control = createMcpControlPlane({
        launchCapabilityCheck,
        runner: {
          validateBoundary: () => assert.fail("Unexpected preflight."),
          status: () => assert.fail("Unexpected run inspection."),
          create: () => assert.fail("Unexpected run creation."),
        },
        runStore: {
          async readAction({ key }) {
            if (key === "ownership-failure") throw ownershipFailure;
            return existing;
          },
          async beginAction() {
            assert.equal(existing, pending, "Only a retry can acquire intent.");
            return {
              record: acquiredRecord,
              async complete(value) {
                receipts.push(value);
              },
              async release() {
                released.push(acquiredRecord);
              },
            };
          },
          async inspectRecoveryDispatch(runId, binding) {
            assert.equal(runId, RUN_ID);
            assert.deepEqual(binding, {
              id: dispatch.id,
              expectedRevision: dispatch.expectedRevision,
            });
            return { started: true, ready };
          },
        },
        launchRun: () => assert.fail("Unexpected detached launch."),
      });
      const [clientTransport, serverTransport] =
        InMemoryTransport.createLinkedPair();
      const server = createMcpServer({ control, issueReportingEnabled: false });
      const client = new Client({ name: "launch-test", version: "1.0.0" });
      t.after(async () => {
        await client.close();
        await server.close();
      });
      await server.connect(serverTransport);
      await client.connect(clientTransport);

      const start = (idempotencyKey) =>
        client.callTool({
          name: "run_start",
          arguments: {
            idempotencyKey,
            pipelineId: "plan-authoring",
            projectPath: "/workspace",
            taskPath: "/task",
          },
        });
      for (const key of ["fresh", "retry"]) {
        if (key === "retry") existing = pending;
        const response = await start(key);
        assert.equal(response.isError, true);
        assert.deepEqual(response.structuredContent, refusal);
        assert.deepEqual(JSON.parse(response.content[0].text), refusal);
      }
      assert.deepEqual(released, [pending]);
      assert.deepEqual(receipts, []);
      assert.deepEqual(pending.context, originalContext);

      if (launchCapabilityCheck === rejectAfterAwait) {
        ready = true;
        const repaired = await start("retry");
        assert.notEqual(repaired.isError, true);
        assert.deepEqual(repaired.structuredContent, receipt);
        assert.deepEqual(receipts, [receipt]);

        existing = completed;
        const replayed = await start("retry");
        assert.notEqual(replayed.isError, true);
        assert.deepEqual(replayed.structuredContent, receipt);
        assert.deepEqual(released, [pending, pending]);

        existing = pending;
        acquiredRecord = completed;
        const acquired = await start("retry");
        assert.notEqual(acquired.isError, true);
        assert.deepEqual(acquired.structuredContent, receipt);
        assert.deepEqual(receipts, [receipt]);
        assert.deepEqual(released, [pending, pending, completed]);

        const response = await start("ownership-failure");
        assert.equal(response.isError, true);
        assert.deepEqual(response.structuredContent, {
          code: ownershipFailure.code,
          message:
            "Execution ownership could not be verified. Use status and supported recovery before retrying.",
          ownershipDiagnostic: recoveryDiagnostic,
        });
      }
    });
  }
});

test("MCP direct ownership failures keep status/wait text and structured evidence identical and redacted", async (t) => {
  const diagnostic = createOwnershipDiagnostic("state-custody");
  const failure = new RunStoreError("discarded private error", {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    ownershipDiagnostic: diagnostic,
  });
  let calls = 0;
  const observe = async () => {
    calls++;
    throw failure;
  };
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const server = createMcpServer({
    control: { runStatus: observe, runWait: observe },
    issueReportingEnabled: false,
  });
  const client = new Client({ name: "ownership-test", version: "1.0.0" });
  t.after(async () => {
    await client.close();
    await server.close();
  });
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  for (const name of ["run_status", "run_wait"]) {
    const response = await client.callTool({
      name,
      arguments: { runId: RUN_ID },
    });
    assert.equal(response.isError, true);
    assert.equal(response.structuredContent.code, failure.code);
    assert.deepEqual(
      response.structuredContent.ownershipDiagnostic,
      diagnostic,
    );
    assert.deepEqual(
      JSON.parse(response.content[0].text),
      response.structuredContent,
    );
    assert.doesNotMatch(JSON.stringify(response), /discarded|private error/u);
  }
  assert.equal(calls, 2, "diagnostics add no retry");
});
