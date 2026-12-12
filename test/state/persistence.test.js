import assert from "node:assert/strict";
import {
  access,
  appendFile,
  cp,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import test from "node:test";

import { auditPipeline, createAuditState } from "@agent-runner/audit";
import {
  createPlanAuthoringState,
  planAuthoringPipeline,
} from "@agent-runner/plan-authoring";
import {
  createPlanExecutionState,
  planExecutionPipeline,
} from "@agent-runner/plan-execution";

import {
  READY,
  complete,
  finding,
  fixture as auditFixture,
  recheck,
  withLegacyOverlap,
} from "../../pipelines/audit/test/support/index.js";
import { appendCheckpointFingerprint } from "../../pipelines/plan-authoring/src/workflow-contract.js";

import { largeFinalizationResult } from "../support/index.js";
import {
  recordCompletedModelTurn,
  recordReadOnlyCatalogMiss,
} from "../support/model-catalog.js";
import {
  createRunStore as createRegistryRunStore,
  migratePipelineState,
} from "../../src/pipeline-registry.js";
import { bootstrapReady } from "../../pipelines/plan-execution/test/support/index.js";
import { normalizeBootstrapResult } from "../../pipelines/plan-execution/src/workflow-contract.js";
import {
  deriveValidationSchedule,
  scheduledChecks,
} from "../../pipelines/plan-execution/src/validation-schedule.js";

import {
  CLAUDE_STORAGE_IDENTITY,
  clientAttributionFingerprint,
  DEFAULT_CLIENT_ATTRIBUTION,
} from "../../src/agents/index.js";
import {
  loadProjectConfiguration,
  parseRunnerConfiguration,
} from "../../src/config/index.js";
import {
  restoreOperatorPause,
  stopSettlement,
} from "../../src/runner/stops.js";
import { createRunner } from "../../src/runner/index.js";
import { createWorkspaceService } from "../../src/workspace/index.js";
import {
  createRunStore,
  normalizeLaunchRecovery,
  projectLaunchRecovery,
  resolveStateRoot,
  RUNTIME_COMPATIBILITY,
  RUN_STATE_SCHEMA_VERSION,
  runRuntimeCompatibility,
  RunStoreError,
} from "../../src/state/index.js";
import { normalizeExecutionResource } from "../../src/state/validation.js";
import { availabilityActivity } from "../../src/state/availability.js";
import { dispatchActivity } from "../../src/state/dispatch.js";
import { certifyVolatileAbsence } from "../../src/state/volatile-absence.js";

function runInput(projectPath, taskPath) {
  return {
    pipelineId: "plan-execution",
    pipelineStateVersion: 1,
    projectPath,
    taskPath,
    roles: {
      reviewer: { backend: "claude", model: "sonnet" },
      worker: { backend: "codex", model: null },
    },
    counters: { fixRounds: 0 },
    hashes: { plan: "sha256:plan", task: "sha256:task" },
    pause: null,
    sourceSession: "codex:source-session",
    pipelineState: {
      arbitrationEpisodes: [],
      correctionRounds: [],
      workflowState: "CLARIFY",
    },
  };
}

// The bare store binds a native loss only with affirmative authorization.
const workerLoss = Object.freeze({
  allowsWritableTurnLoss: (_run, { role }) => role === "worker",
});

async function createFixture(
  t,
  {
    taskInsideProject = false,
    effort,
    storeOptions = {},
    makeInput = runInput,
    makeStore = createRunStore,
  } = {},
) {
  const workspace = await mkdtemp(join(tmpdir(), "agent-runner-state-"));
  const projectPath = join(workspace, "project");
  const taskPath = taskInsideProject
    ? join(projectPath, "LOCAL_ARTIFACTS", "task")
    : join(workspace, "task");
  const stateRoot = join(workspace, "state");
  await Promise.all([
    mkdir(projectPath, { recursive: true }),
    mkdir(taskPath, { recursive: true }),
  ]);
  t.after(() => rm(workspace, { recursive: true, force: true }));

  const store = makeStore({ stateRoot, ...storeOptions });
  const input = makeInput(projectPath, taskPath);
  if (effort !== undefined) input.roles.worker.effort = effort;
  const created = await store.createRun(input);
  t.after(() => created.lease.release().catch(() => {}));
  return { created, projectPath, stateRoot, store, taskPath, workspace };
}

test("external configuration protection round-trips and rejects malformed bindings", async (t) => {
  const { projectPath, taskPath, store, workspace } = await createFixture(t);
  const infrastructureRoot = join(workspace, "infrastructure");
  await mkdir(infrastructureRoot);
  const configurationPath = join(infrastructureRoot, "agent-runner.json");
  await writeFile(
    configurationPath,
    JSON.stringify({
      schemaVersion: 1,
      infrastructure: {
        schemaVersion: 1,
        placement: "external",
        projectPath,
        rootPath: infrastructureRoot,
      },
    }),
  );
  const { protection } = await loadProjectConfiguration({
    configurationPath,
    projectPath,
    inspectPath() {
      assert.fail("External configuration does not inspect Git.");
    },
    runnerConfiguration: parseRunnerConfiguration('{"schemaVersion":1}'),
  });
  const input = {
    ...runInput(projectPath, taskPath),
    projectConfigurationProtection: protection,
  };
  const created = await store.createRun(input);
  t.after(() => created.lease.release().catch(() => {}));
  assert.deepEqual(
    (await store.loadRun(created.state.runId)).projectConfigurationProtection,
    protection,
  );
  for (const change of [
    { schemaVersion: 3 },
    { infrastructureRoot: projectPath },
    { infrastructureRoot: 1 },
    { infrastructureRoot: workspace },
    { relativePath: "../agent-runner.json" },
    { projectPath: taskPath },
    { ancestors: protection.ancestors.slice(1) },
    { projectAncestors: [] },
    { projectAncestors: protection.projectAncestors.slice(0, -1) },
    { authority: true },
  ]) {
    await assert.rejects(
      store.createRun({
        ...input,
        projectConfigurationProtection: { ...protection, ...change },
      }),
      { code: "ERR_INVALID_RUN_STATE" },
    );
  }
});

test("retains large result copies across journal rotation, interruption, and rejected publication", async (t) => {
  const { created, projectPath, taskPath, stateRoot } = await createFixture(t);
  await created.lease.release();
  // Seed a pre-segmentation run, then interrupt its explicit migration before
  // state replacement. The original journal must already reject old readers.
  const statePath = join(created.directoryPath, "state.json");
  const eventsPath = join(created.directoryPath, "events.jsonl");
  const legacy = structuredClone(created.state);
  legacy.schemaVersion = 20;
  legacy.runtimeCompatibility.runStateVersion = 20;
  const initialEvent = JSON.parse((await readFile(eventsPath, "utf8")).trim());
  initialEvent.schemaVersion = 20;
  initialEvent.state = legacy;
  await writeFile(statePath, JSON.stringify(legacy));
  await writeFile(eventsPath, `${JSON.stringify(initialEvent)}\n`);
  let crash = false;
  const store = createRunStore({
    stateRoot,
    onTransitionBoundary(boundary) {
      if (crash && boundary === "event-appended") {
        crash = false;
        throw new Error("Interrupted publication.");
      }
    },
  });
  const lease = await store.acquireRunLease(created.state.runId);
  t.after(() => lease.release().catch(() => {}));
  const migrate = () =>
    store.migrateRun(
      lease,
      {
        pipelineState: legacy.pipelineState,
        pipelineStateVersion: legacy.pipelineStateVersion,
      },
      {
        activity: {
          actor: "runner",
          phase: "runtime",
          kind: "migrated",
          message: "Migrated journal capacity.",
        },
      },
    );
  const originalEvent = `${JSON.stringify(initialEvent)}\n`;
  // JSON whitespace fills a valid legacy segment without enlarging its state.
  await writeFile(
    eventsPath,
    " ".repeat(64 * 1024 * 1024 - Buffer.byteLength(originalEvent)) +
      originalEvent,
  );
  await assert.rejects(migrate(), { code: "ERR_EVENT_LOG_LIMIT" });
  assert.equal((await store.loadRun(created.state.runId)).revision, 1);
  assert.ok(
    !(await readdir(created.directoryPath)).includes("events-000001.jsonl"),
  );
  await writeFile(eventsPath, originalEvent);
  crash = true;
  await assert.rejects(migrate(), /Interrupted publication/u);
  assert.equal(JSON.parse(await readFile(statePath, "utf8")).schemaVersion, 20);
  const barrierEvents = (await readFile(eventsPath, "utf8"))
    .trim()
    .split("\n")
    .map(JSON.parse);
  assert.deepEqual(
    barrierEvents.map(({ schemaVersion }) => schemaVersion),
    [20, RUN_STATE_SCHEMA_VERSION],
  );
  assert.equal(
    (await store.recoverRun(lease)).schemaVersion,
    RUN_STATE_SCHEMA_VERSION,
  );
  const result = largeFinalizationResult("é");
  const retained = {
    workflowState: "FINALIZE",
    results: Array(4).fill(result),
    summary: "x".repeat(20_000),
  };
  for (let index = 1; index <= 7; index += 1) {
    await store.transitionRun(lease, {
      pipelineState: retained,
      counters: { fixRounds: index },
    });
  }
  const originalJournal = await readFile(
    join(created.directoryPath, "events.jsonl"),
  );
  // A wait installs its watcher before its timeout. Observe registration
  // before publishing the new segment, and reject timeout-only wakeups.
  const waitReady = Promise.withResolvers();
  const scheduleTimeout = globalThis.setTimeout;
  let timedOut = false;
  const timeoutMock = t.mock.method(
    globalThis,
    "setTimeout",
    (callback, ...args) => {
      const timer = scheduleTimeout(
        () => {
          timedOut = true;
          callback();
        },
        ...args,
      );
      waitReady.resolve();
      return timer;
    },
  );
  const abort = new AbortController();
  t.after(() => abort.abort());
  const waiting = store.waitForRunChange(created.state.runId, {
    afterRevision: 9,
    timeoutMs: 30_000,
    signal: abort.signal,
  });
  await waitReady.promise;
  timeoutMock.mock.restore();
  crash = true;
  await assert.rejects(
    store.transitionRun(lease, {
      counters: { fixRounds: 8 },
    }),
    /Interrupted publication/u,
  );
  assert.equal((await waiting).revision, 10);
  assert.equal(timedOut, false);
  const segmentPath = join(created.directoryPath, "events-000001.jsonl");
  const publishedSegment = await readFile(segmentPath);
  assert.ok(originalJournal.length <= 64 * 1024 * 1024);
  assert.ok(publishedSegment.length <= 64 * 1024 * 1024);
  assert.ok(
    originalJournal.length + publishedSegment.length > 64 * 1024 * 1024,
  );
  assert.deepEqual(
    await readFile(join(created.directoryPath, "events.jsonl")),
    originalJournal,
  );
  // A reader can recover the complete new segment before state replacement.
  const reloaded = createRunStore({ stateRoot });
  const history = await reloaded.loadRunHistory(created.state.runId);
  assert.deepEqual(
    history.events.map(({ revision }) => revision),
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
  );
  assert.deepEqual(history.run.pipelineState, retained);
  assert.equal(history.run.projectPath, projectPath);
  assert.equal(history.run.taskPath, taskPath);
  await appendFile(segmentPath, '{"revision":11');
  const recovered = await store.recoverRun(lease);
  assert.equal(recovered.revision, 10);
  assert.deepEqual(await readFile(segmentPath), publishedSegment);
  await assert.rejects(
    store.transitionRun(lease, {
      pipelineState: { ...retained, results: Array(17).fill(result) },
    }),
    { code: "ERR_INVALID_RUN_STATE" },
  );
  assert.equal((await store.loadRun(created.state.runId)).revision, 10);
  assert.deepEqual(await readFile(segmentPath), publishedSegment);
  // Missing, discontinuous, and incomplete sealed history fail closed.
  await writeFile(
    join(created.directoryPath, "events-000003.jsonl"),
    publishedSegment,
  );
  await assert.rejects(store.loadRun(created.state.runId), {
    code: "ERR_INVALID_EVENT_LOG",
  });
  await rm(join(created.directoryPath, "events-000003.jsonl"));
  const discontinuous = JSON.parse(publishedSegment.toString("utf8"));
  discontinuous.state.roles.worker.model = "other-model";
  await writeFile(segmentPath, `${JSON.stringify(discontinuous)}\n`);
  await assert.rejects(store.loadRun(created.state.runId), {
    code: "ERR_INVALID_EVENT_LOG",
  });
  await writeFile(segmentPath, publishedSegment);
  await appendFile(join(created.directoryPath, "events.jsonl"), "partial");
  await assert.rejects(store.loadRun(created.state.runId), {
    code: "ERR_INVALID_EVENT_LOG",
  });
});

test("ownership waits end on owner loss", { timeout: 10_000 }, async (t) => {
  const workspace = await mkdtemp(join(tmpdir(), "agent-runner-owner-wait-"));
  const projectPath = join(workspace, "project");
  const taskPath = join(workspace, "task");
  await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
  const owner = { alive: true, identity: true, startTicks: "4242" };
  const reset = () =>
    Object.assign(owner, { alive: true, identity: true, startTicks: "4242" });
  let onLivenessCheck = () => {};
  const store = createRunStore({
    stateRoot: join(workspace, "state"),
    hostName: "owner-host",
    processId: 4242,
    processIsAlive(pid) {
      onLivenessCheck();
      return pid === 4242 && owner.alive;
    },
    processIdentity: (pid) =>
      pid === 4242 && owner.identity
        ? {
            bootId: "44444444-4444-4444-8444-444444444444",
            startTicks: owner.startTicks,
          }
        : null,
    ownerProbeIntervalMs: 5,
  });
  const created = await store.createRun(runInput(projectPath, taskPath));
  const { revision, runId } = created.state;
  const abort = new AbortController();
  t.after(async () => {
    abort.abort();
    reset();
    await created.lease.release();
    await rm(workspace, { recursive: true, force: true });
  });
  // The controlled clock never reaches the wait timeout, so only a probe can
  // settle a wait; a missed probe or loss stays pending until the test fails.
  t.mock.timers.enable({ apis: ["setInterval", "setTimeout"] });
  const wait = (options) =>
    store.waitForRunChange(runId, {
      afterRevision: revision,
      timeoutMs: 60_000,
      includeOwnership: true,
      signal: abort.signal,
      ...options,
    });
  const livenessCheck = () =>
    new Promise((resolvePromise) => {
      onLivenessCheck = resolvePromise;
    });
  // Owner inspection performs no I/O after its injected reads, so one
  // immediate turn after a probe's liveness check observes its completion.
  const probeCompleted = async (checked) => {
    await checked;
    await new Promise(setImmediate);
  };
  const nextProbe = async () => {
    const checked = livenessCheck();
    t.mock.timers.tick(5);
    await probeCompleted(checked);
  };

  for (const lose of [
    () => (owner.alive = false),
    () => (owner.startTicks = "4343"),
  ]) {
    reset();
    const checked = livenessCheck();
    const waiting = wait();
    await probeCompleted(checked);
    await nextProbe();
    lose();
    t.mock.timers.tick(5);
    assert.equal((await waiting).revision, revision);
  }

  // The owner can die between the caller's inspection and the first probe.
  reset();
  owner.alive = false;
  assert.equal((await wait({ ownerBaseline: "live" })).revision, revision);

  // Unverifiable identity and a loss already present in the baseline keep
  // waiting through several completed probes.
  for (const [state, ownerBaseline] of [
    [{ identity: false }, "live"],
    [{ alive: false }, undefined],
    [{ alive: false }, "dead"],
  ]) {
    reset();
    Object.assign(owner, state);
    const aborting = new AbortController();
    const checked = livenessCheck();
    const waiting = wait({ ownerBaseline, signal: aborting.signal });
    await probeCompleted(checked);
    for (let probe = 0; probe < 3; probe += 1) await nextProbe();
    aborting.abort();
    await assert.rejects(waiting, { name: "AbortError" });
  }

  reset();
  const setProbe = t.mock.method(globalThis, "setInterval");
  const clearProbe = t.mock.method(globalThis, "clearInterval");
  const aborting = new AbortController();
  const checked = livenessCheck();
  const aborted = wait({ signal: aborting.signal });
  await probeCompleted(checked);
  const [probeTimer] = setProbe.mock.calls.map(({ result }) => result);
  assert.ok(probeTimer);
  const probeCleared = () =>
    clearProbe.mock.calls.some(
      ({ arguments: [timer] }) => timer === probeTimer,
    );
  assert.equal(probeCleared(), false);
  aborting.abort();
  assert.equal(probeCleared(), true);
  await assert.rejects(aborted, { name: "AbortError" });
  setProbe.mock.restore();
  clearProbe.mock.restore();
  t.mock.timers.reset();

  for (const options of [
    { ownerBaseline: "gone" },
    { ownerBaseline: "live", includeOwnership: false },
  ]) {
    await assert.rejects(wait(options), { code: "ERR_INVALID_RUN_WAIT" });
  }
  for (const ownerProbeIntervalMs of [0, 2_147_483_648, 1.5]) {
    assert.throws(
      () =>
        createRunStore({
          stateRoot: join(workspace, "state"),
          ownerProbeIntervalMs,
        }),
      { code: "ERR_INVALID_RUN_STORE_OPTIONS" },
    );
  }
});

test("persists accepted large bootstrap inventories without repeating commands per step", async (t) => {
  const { created, stateRoot } = await createFixture(t);
  await created.lease.release();
  const steps = Array.from({ length: 40 }, (_, index) => index + 1);
  const validations = ["Worker", "Reviewer"].map((role) => {
    const result = {
      ...bootstrapReady(role, steps),
      requiredChecks: Array.from({ length: 256 }, (_, index) => ({
        id: `C${index + 1}`,
        command: `node validation/${role.toLowerCase()}-${index}.js ${"x".repeat(2300)}`,
        steps,
      })),
    };
    assert.ok(Buffer.byteLength(JSON.stringify(result)) > 256 * 1024);
    return normalizeBootstrapResult(result, role, steps.length);
  });
  const validationSchedule = deriveValidationSchedule(
    validations,
    steps.length,
  );
  const expanded = validationSchedule.steps.map(({ step }) => ({
    step,
    requiredChecks: scheduledChecks({ validationSchedule }, step),
  }));
  assert.ok(Buffer.byteLength(JSON.stringify(expanded)) > 32 * 1024 * 1024);
  const retained = {
    workflowState: "IMPLEMENT",
    workerValidation: validations[0],
    reviewerValidation: validations[1],
    validationSchedule,
    requiredChecks: scheduledChecks({ validationSchedule }, 1),
  };
  const store = createRunStore({
    stateRoot,
    onTransitionBoundary(boundary) {
      if (boundary === "event-appended")
        throw new Error("Interrupted publication.");
    },
  });
  const lease = await store.acquireRunLease(created.state.runId);
  t.after(() => lease.release().catch(() => {}));
  await assert.rejects(
    store.transitionRun(lease, { pipelineState: retained }),
    /Interrupted publication/u,
  );
  const recovered = await store.recoverRun(lease);
  const reloaded = await createRunStore({ stateRoot }).loadRun(
    created.state.runId,
  );
  assert.deepEqual(recovered, reloaded);
  assert.deepEqual(reloaded.pipelineState, retained);
  for (const step of steps) {
    assert.deepEqual(
      scheduledChecks(reloaded.pipelineState, step),
      expanded[step - 1].requiredChecks,
    );
  }
});

test("resolves the external state root and creates a complete run", async (t) => {
  const workspace = await mkdtemp(join(tmpdir(), "agent-runner-root-"));
  t.after(() => rm(workspace, { recursive: true, force: true }));

  assert.equal(
    resolveStateRoot({
      env: { XDG_STATE_HOME: join(workspace, "xdg") },
      homeDirectory: join(workspace, "home"),
    }),
    join(workspace, "xdg", "agent-runner"),
  );
  assert.equal(
    resolveStateRoot({
      env: {},
      homeDirectory: join(workspace, "home"),
    }),
    join(workspace, "home", ".local", "state", "agent-runner"),
  );
  assert.equal(
    resolveStateRoot({
      env: { XDG_STATE_HOME: "relative" },
      homeDirectory: join(workspace, "home"),
    }),
    join(workspace, "home", ".local", "state", "agent-runner"),
  );
  assert.throws(
    () => resolveStateRoot({ env: {}, homeDirectory: null }),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_INVALID_STATE_ROOT",
  );

  const { created, projectPath, stateRoot, store, taskPath } =
    await createFixture(t, { taskInsideProject: true });
  const files = await readdir(created.directoryPath);
  const persistedState = JSON.parse(
    await readFile(join(created.directoryPath, "state.json"), "utf8"),
  );

  assert.match(created.state.runId, /^[0-9a-f]{8}-[0-9a-f-]{27}$/u);
  assert.equal(created.state.schemaVersion, RUN_STATE_SCHEMA_VERSION);
  assert.deepEqual(created.state.runtimeCompatibility, RUNTIME_COMPATIBILITY);
  assert.equal(created.state.revision, 1);
  assert.equal(created.state.projectPath, projectPath);
  assert.equal(created.state.taskPath, taskPath);
  assert.equal(created.state.projectConfigurationProtection, null);
  assert.deepEqual(created.state.clientAttribution, DEFAULT_CLIENT_ATTRIBUTION);
  assert.equal(
    created.state.clientAttributionFingerprint,
    clientAttributionFingerprint(DEFAULT_CLIENT_ATTRIBUTION),
  );
  assert.deepEqual(created.state.sessionLineage, {
    source: "codex:source-session",
    sourceProfile: null,
    children: [],
  });
  assert.deepEqual(persistedState, created.state);
  assert.deepEqual(files.sort(), [
    ".lease",
    "events.jsonl",
    "progress.md",
    "state.json",
  ]);
  assert.equal(
    await store.getRunDirectory(created.state.runId),
    created.directoryPath,
  );
  assert.deepEqual(await store.loadRun(created.state.runId), created.state);
  assert.ok(Object.isFrozen(created.state));
  assert.ok(Object.isFrozen(created.state.pipelineState));
  assert.ok(created.directoryPath.startsWith(stateRoot));

  const progress = await readFile(
    join(created.directoryPath, "progress.md"),
    "utf8",
  );
  assert.match(progress, /Revision: 1/u);
  assert.match(progress, /runner\/run\/created: Run created\./u);
});

test("persists a validated immutable client-attribution snapshot", async (t) => {
  const { projectPath, store, taskPath } = await createFixture(t);
  const clientAttribution = {
    name: "example/agent-runner",
    title: "Example Agent Runner",
  };
  const input = {
    ...runInput(projectPath, taskPath),
    clientAttribution,
    clientAttributionFingerprint:
      clientAttributionFingerprint(clientAttribution),
  };
  const created = await store.createRun(input);
  t.after(() => created.lease.release().catch(() => {}));
  assert.deepEqual(created.state.clientAttribution, clientAttribution);
  assert.equal(
    created.state.clientAttributionFingerprint,
    clientAttributionFingerprint(clientAttribution),
  );
  assert.notEqual(
    created.state.clientAttributionFingerprint,
    clientAttributionFingerprint(DEFAULT_CLIENT_ATTRIBUTION),
  );
  assert.ok(Object.isFrozen(created.state.clientAttribution));

  await assert.rejects(
    store.createRun({
      ...input,
      clientAttributionFingerprint: "a".repeat(64),
    }),
    { code: "ERR_INVALID_RUN_STATE" },
  );
  await assert.rejects(
    store.createRun({
      ...runInput(projectPath, taskPath),
      clientAttribution: { name: " invalid", title: "Invalid" },
    }),
    { code: "ERR_INVALID_RUN_STATE" },
  );
  await assert.rejects(
    store.createRun({
      ...runInput(projectPath, taskPath),
      clientAttribution: null,
    }),
    { code: "ERR_INVALID_RUN_STATE" },
  );
});

test("pins one bounded provider policy receipt per role", async (t) => {
  const { created, store } = await createFixture(t);
  const receipt = {
    schemaVersion: 1,
    fingerprint: "a".repeat(64),
    supportedAccess: ["read-only", "workspace-write", "local-commit"],
  };

  const recorded = await store.recordProviderPolicy(
    created.lease,
    "worker",
    receipt,
  );
  assert.deepEqual(recorded.providerPolicies, {
    reviewer: null,
    worker: receipt,
  });
  const repeated = await store.recordProviderPolicy(
    created.lease,
    "worker",
    receipt,
  );
  assert.equal(repeated.revision, recorded.revision);
  assert.ok(Object.isFrozen(repeated));
  await assert.rejects(
    store.recordProviderPolicy(created.lease, "worker", {
      ...receipt,
      fingerprint: "b".repeat(64),
    }),
    { code: "ERR_PROVIDER_POLICY_CHANGED" },
  );
  await assert.rejects(
    store.recordProviderPolicy(created.lease, "missing", receipt),
    { code: "ERR_INVALID_PROVIDER_POLICY" },
  );
  await assert.rejects(
    store.recordProviderPolicy(created.lease, "reviewer", null),
    { code: "ERR_INVALID_PROVIDER_POLICY" },
  );
});

test("explicit-model completion receipts require the exact retired role and survive journal replay", async (t) => {
  const { projectPath, taskPath, stateRoot, store } = await createFixture(t);
  const preferences = { profile: "profile", model: "model", effort: "high" };
  const input = runInput(projectPath, taskPath);
  input.roles.worker = { ...input.roles.worker, ...preferences };
  const { state, lease, directoryPath } = await store.createRun(input);
  try {
    const turn = { role: "worker", phase: "clarify" };
    const startTurn = () =>
      store.startAgentTurn(lease, turn, {
        activity: {
          actor: turn.role,
          phase: turn.phase,
          kind: "turn-started",
          message: "Worker turn started.",
        },
      });
    await startTurn();
    await store.recordChildSession(lease, {
      role: "worker",
      sessionId: "acknowledged-child",
      contextKey: "a".repeat(64),
    });
    assert.deepEqual(
      (await store.loadRun(state.runId)).modelCompletionReceipts,
      {},
    );
    const beforeDispatch = await store.loadRun(state.runId);
    const startAttempt = () =>
      store.startObservationAttempt(lease, {
        role: turn.role,
        checkpoint: "clarify:read-only:0",
      });
    const recordReceipt = () =>
      store.recordModelCompletion(lease, turn.role, preferences);
    await assert.rejects(recordReceipt(), { code: "ERR_INVALID_AGENT_TURN" });
    const started = await startAttempt();
    const { id, role, checkpoint } = started.observations.attempts.at(-1);
    const failed = await store.recordObservationBatch(
      lease,
      { id, role, checkpoint },
      [],
      { status: "failed" },
    );
    await assert.rejects(recordReceipt(), { code: "ERR_INVALID_AGENT_TURN" });
    const completeAttempt = async () => {
      const current = await startAttempt();
      await store.recordObservationBatch(
        lease,
        { id: current.revision, role, checkpoint },
        [],
        { status: "completed" },
      );
    };
    await completeAttempt();
    await store.finishAgentTurn(lease, turn);
    const newerTurn = await startTurn();
    await assert.rejects(recordReceipt(), { code: "ERR_INVALID_AGENT_TURN" });
    await completeAttempt();
    for (const field of Object.keys(preferences)) {
      await assert.rejects(
        store.recordModelCompletion(lease, "worker", {
          ...preferences,
          [field]: "mismatch",
        }),
        { code: "ERR_INVALID_AGENT_TURN" },
      );
    }
    const completed = await store.recordModelCompletion(
      lease,
      "worker",
      preferences,
    );
    assert.match(completed.modelCompletionReceipts.worker, /^[a-f0-9]{64}$/u);
    assert.equal(
      (await store.recordModelCompletion(lease, "worker", preferences))
        .revision,
      completed.revision,
    );
    await store.finishAgentTurn(lease, turn);
    const cold = createRunStore({ stateRoot });
    assert.deepEqual(
      (await cold.loadRun(state.runId)).modelCompletionReceipts,
      completed.modelCompletionReceipts,
    );
    const eventsPath = join(directoryPath, "events.jsonl");
    const original = await readFile(eventsPath, "utf8");
    const events = original
      .trimEnd()
      .split("\n")
      .map((line) => JSON.parse(line));
    const event = events.find(
      ({ revision }) => revision === completed.revision,
    );
    try {
      for (const snapshot of [beforeDispatch, started, failed, newerTurn]) {
        await writeFile(
          eventsPath,
          [
            ...events.slice(0, snapshot.revision),
            {
              ...event,
              revision: snapshot.revision + 1,
              recordedAt: snapshot.updatedAt,
              state: {
                ...snapshot,
                revision: snapshot.revision + 1,
                modelCompletionReceipts: completed.modelCompletionReceipts,
              },
            },
          ]
            .map((item) => JSON.stringify(item))
            .join("\n") + "\n",
        );
        await assert.rejects(
          createRunStore({ stateRoot }).loadRun(state.runId),
          {
            code: "ERR_INVALID_EVENT_LOG",
            message: "Run recovery history is inconsistent.",
          },
        );
      }
      event.state.modelCompletionReceipts.worker = "0".repeat(64);
      await writeFile(
        eventsPath,
        events.map((item) => JSON.stringify(item)).join("\n") + "\n",
      );
      await assert.rejects(createRunStore({ stateRoot }).loadRun(state.runId), {
        code: "ERR_INVALID_EVENT_LOG",
      });
    } finally {
      await writeFile(eventsPath, original);
    }
  } finally {
    await lease.release();
  }
});

test("a catalog migration resume cannot silently move to a different phase", async (t) => {
  const { projectPath, taskPath, stateRoot } = await createFixture(t);
  const store = createRegistryRunStore({ stateRoot });
  const { state, lease, directoryPath } = await store.createRun({
    pipelineId: "polishing",
    pipelineStateVersion: 25,
    projectPath,
    taskPath,
    roles: { arbiter: { backend: "codex", model: "model" } },
    pipelineState: {
      workflowState: "FINALIZE",
      validationMigrationPending: true,
      validationMigrationDisagreement: {
        description: "Different checks.",
        evidence: ["The reports disagree."],
      },
    },
  });
  try {
    const turn = { role: "arbiter", phase: "finalize" };
    const activity = {
      actor: "arbiter",
      phase: "finalize",
      kind: "turn-started",
      message: "Started arbitration.",
    };
    await store.startAgentTurn(lease, turn, { activity });
    await recordCompletedModelTurn(store, lease, turn, { model: "model" });
    const checkpoint = "finalize:read-only:validation-migration";
    await recordReadOnlyCatalogMiss(store, lease, turn, {
      activity,
      checkpoint,
    });
    const paused = await store.transitionRun(lease, {
      activeTurn: null,
      pause: {
        reason: "backend_unavailable",
        code: "ERR_MODEL_CATALOG_RETRY",
        role: "arbiter",
        checkpoint,
        resumeState: "FINALIZE",
      },
      pipelineState: {
        ...state.pipelineState,
        workflowState: "WAITING_FOR_USER",
      },
    });
    const resume = (workflowState) =>
      store.transitionRun(lease, {
        pause: null,
        pipelineState: { ...paused.pipelineState, workflowState },
      });
    await assert.rejects(resume("REVIEW"), {
      code: "ERR_MODEL_CATALOG_CHECKPOINT_CHANGED",
    });
    await assert.rejects(
      store.transitionRun(lease, {
        pause: null,
        pipelineState: {
          ...paused.pipelineState,
          workflowState: "FINALIZE",
          validationMigrationDisagreement: null,
        },
      }),
      { code: "ERR_MODEL_CATALOG_CHECKPOINT_CHANGED" },
    );
    const accepted = await resume("FINALIZE");
    const cold = createRegistryRunStore({ stateRoot });
    assert.deepEqual((await cold.loadRun(state.runId)).modelCatalogResume, {
      role: "arbiter",
      checkpoint,
      resumeState: "FINALIZE",
    });

    const eventsPath = join(directoryPath, "events.jsonl");
    const original = await readFile(eventsPath, "utf8");
    const events = original.trimEnd().split("\n").map(JSON.parse);
    const event = events.at(-1);
    assert.equal(event.revision, accepted.revision);
    event.state.pipelineState.workflowState = "REVIEW";
    event.state.modelCatalogResume = null;
    try {
      await writeFile(
        eventsPath,
        events.map((item) => JSON.stringify(item)).join("\n") + "\n",
      );
      await assert.rejects(
        createRegistryRunStore({ stateRoot }).loadRun(state.runId),
        {
          code: "ERR_INVALID_EVENT_LOG",
        },
      );
    } finally {
      await writeFile(eventsPath, original);
    }
  } finally {
    await lease.release();
  }
});

test("watchdog expiry must match the current invocation's provider checkpoint", async (t) => {
  const { created, store, stateRoot } = await createFixture(t);
  const { state, lease, directoryPath } = created;
  const turn = { role: "worker", phase: "writable-result" };
  await store.startAgentTurn(lease, turn, {
    activity: {
      actor: turn.role,
      phase: turn.phase,
      kind: "turn-started",
      message: "Started read-only restatement.",
    },
  });
  const checkpoint = "writable-result:read-only:commit:1";
  await store.startObservationAttempt(lease, { role: turn.role, checkpoint });
  const expiry = {
    role: turn.role,
    checkpoint,
    attempt: 1,
    status: "expired",
    configurationFingerprint: state.providerInactivityFingerprint,
    contentFingerprint: "a".repeat(64),
  };
  const originalCheckpoint = "implement:workspace-write:commit:1";
  await assert.rejects(
    store.recordInactivity(
      lease,
      { ...expiry, checkpoint: originalCheckpoint },
      "expired",
    ),
    { code: "ERR_INVALID_EVENT_LOG" },
  );
  const recorded = await store.recordInactivity(lease, expiry, "expired");
  assert.equal(
    (await createRunStore({ stateRoot }).loadRun(state.runId))
      .inactivityRecovery.checkpoint,
    checkpoint,
  );

  const eventsPath = join(directoryPath, "events.jsonl");
  const original = await readFile(eventsPath, "utf8");
  const events = original.trimEnd().split("\n").map(JSON.parse);
  const event = events.at(-1);
  assert.equal(event.revision, recorded.revision);
  event.state.inactivityRecovery.checkpoint = originalCheckpoint;
  try {
    await writeFile(
      eventsPath,
      events.map((item) => JSON.stringify(item)).join("\n") + "\n",
    );
    await assert.rejects(createRunStore({ stateRoot }).loadRun(state.runId), {
      code: "ERR_INVALID_EVENT_LOG",
    });
  } finally {
    await writeFile(eventsPath, original);
  }
});

test("migrates legacy provider policy state before a receipt is recorded", async (t) => {
  for (const schemaVersion of [12, 13, 27]) {
    const { created, store } = await createFixture(t);
    await created.lease.release();
    const statePath = join(created.directoryPath, "state.json");
    const eventsPath = join(created.directoryPath, "events.jsonl");
    const legacy = JSON.parse(await readFile(statePath, "utf8"));
    legacy.schemaVersion = schemaVersion;
    legacy.runtimeCompatibility.runStateVersion = schemaVersion;
    delete legacy.modelCompletionReceipts;
    if (schemaVersion === 12) delete legacy.providerPolicies;
    const event = JSON.parse((await readFile(eventsPath, "utf8")).trim());
    event.schemaVersion = schemaVersion;
    event.state = legacy;
    await writeFile(statePath, JSON.stringify(legacy));
    await writeFile(eventsPath, `${JSON.stringify(event)}\n`);

    const loaded = await store.loadRun(legacy.runId);
    assert.deepEqual(loaded.modelCompletionReceipts, {});
    assert.deepEqual(loaded.providerPolicies, {
      reviewer: null,
      worker: null,
    });
    const lease = await store.acquireRunLease(legacy.runId);
    try {
      const migrated = await store.migrateRun(
        lease,
        {
          pipelineState: loaded.pipelineState,
          pipelineStateVersion: loaded.pipelineStateVersion,
        },
        {
          activity: {
            actor: "runner",
            phase: "runtime",
            kind: "migrated",
            message: "Migrated provider policy state.",
          },
        },
      );
      assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
      assert.deepEqual(migrated.modelCompletionReceipts, {});
      assert.deepEqual(migrated.providerPolicies, loaded.providerPolicies);
    } finally {
      await lease.release();
    }
  }
});

test("normalizes legacy role records for every pipeline without rewriting history", async (t) => {
  const roleNames = {
    "plan-authoring": ["planner", "reviewer", "arbiter"],
    "plan-execution": ["worker", "reviewer", "arbiter"],
    polishing: ["worker", "reviewer", "arbiter"],
  };

  for (const [pipelineId, roles] of Object.entries(roleNames)) {
    const workspace = await mkdtemp(
      join(tmpdir(), `agent-runner-legacy-${pipelineId}-`),
    );
    t.after(() => rm(workspace, { recursive: true, force: true }));
    const projectPath = join(workspace, "project");
    const taskPath = join(workspace, "task");
    await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
    const store = createRunStore({ stateRoot: join(workspace, "state") });
    const created = await store.createRun({
      pipelineId,
      pipelineStateVersion: 1,
      projectPath,
      taskPath,
      roles: Object.fromEntries(
        roles.map((role, index) => [
          role,
          {
            backend: "codex",
            profile: "current",
            model: index === 0 ? "current" : "model",
            contextSize: "current",
          },
        ]),
      ),
      pipelineState: { workflowState: "CLARIFY" },
    });
    await created.lease.release();

    const statePath = join(created.directoryPath, "state.json");
    const eventsPath = join(created.directoryPath, "events.jsonl");
    const legacyState = JSON.parse(await readFile(statePath, "utf8"));
    delete legacyState.sessionLineage.sourceProfile;
    for (const [index, role] of roles.entries()) {
      delete legacyState.roles[role].profile;
      delete legacyState.roles[role].contextSize;
      if (index === 0) {
        legacyState.roles[role].model = null;
      } else if (index === 1) {
        delete legacyState.roles[role].model;
      }
    }
    const legacyEvent = JSON.parse((await readFile(eventsPath, "utf8")).trim());
    legacyEvent.state = legacyState;
    const legacyStateSource = `${JSON.stringify(legacyState, null, 2)}\n`;
    const legacyEventSource = `${JSON.stringify(legacyEvent)}\n`;
    await Promise.all([
      writeFile(statePath, legacyStateSource),
      writeFile(eventsPath, legacyEventSource),
    ]);

    const loaded = await store.loadRun(created.state.runId);
    for (const [index, role] of roles.entries()) {
      assert.equal(loaded.roles[role].profile, "current");
      assert.equal(loaded.roles[role].model, index === 2 ? "model" : "current");
      assert.equal(loaded.roles[role].contextSize, "current");
    }
    assert.equal(loaded.sessionLineage.sourceProfile, null);
    assert.equal(await readFile(statePath, "utf8"), legacyStateSource);
    assert.equal(await readFile(eventsPath, "utf8"), legacyEventSource);
  }
});

test("migrates version-7 active role effort without rewriting journal history", async (t) => {
  for (const pipelineId of ["plan-authoring", "plan-execution", "polishing"]) {
    for (const mode of ["independent", "lazy"]) {
      const { created, store } = await createFixture(t);
      await created.lease.release();
      const statePath = join(created.directoryPath, "state.json");
      const eventsPath = join(created.directoryPath, "events.jsonl");
      const progressPath = join(created.directoryPath, "progress.md");
      const legacy = JSON.parse(await readFile(statePath, "utf8"));
      const event = JSON.parse((await readFile(eventsPath, "utf8")).trim());
      const primary = pipelineId === "plan-authoring" ? "planner" : "worker";
      const active =
        mode === "lazy" ? [primary] : [primary, "reviewer", "arbiter"];
      legacy.pipelineId = pipelineId;
      legacy.schemaVersion = 7;
      delete legacy.providerPolicies;
      legacy.runtimeCompatibility.runStateVersion = 7;
      legacy.roles = Object.fromEntries(
        active.map((role) => [
          role,
          {
            backend: "codex",
            model: "current",
            profile: "current",
            contextSize: "current",
          },
        ]),
      );
      legacy.pipelineState.settings = { mode };
      event.schemaVersion = 7;
      event.state = legacy;
      const stateSource = `${JSON.stringify(legacy)}\n`;
      const eventSource = `${JSON.stringify(event)}\n`;
      await writeFile(statePath, stateSource);
      await writeFile(eventsPath, eventSource);
      const progress = await readFile(progressPath, "utf8");

      const loaded = await store.loadRun(legacy.runId);
      assert.deepEqual(Object.keys(loaded.roles), active);
      assert.ok(
        Object.values(loaded.roles).every(({ effort }) => effort === "current"),
      );
      assert.equal(await readFile(statePath, "utf8"), stateSource);
      assert.equal(await readFile(eventsPath, "utf8"), eventSource);
      assert.equal(await readFile(progressPath, "utf8"), progress);
      const lease = await store.acquireRunLease(legacy.runId);
      const migrated = await store.migrateRun(
        lease,
        {
          pipelineState: loaded.pipelineState,
          pipelineStateVersion: loaded.pipelineStateVersion,
        },
        {
          activity: {
            actor: "runner",
            phase: "runtime",
            kind: "migrated",
            message: "Migrate saved effort.",
          },
        },
      );
      await lease.release();
      assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
      assert.equal(migrated.revision, loaded.revision + 1);
      assert.deepEqual(migrated.roles, loaded.roles);
      for (const field of [
        "pipelineState",
        "sessionLineage",
        "activeTurn",
        "executionProcess",
        "counters",
        "hashes",
        "stopRequest",
      ])
        assert.deepEqual(migrated[field], loaded[field]);
      assert.ok((await readFile(eventsPath, "utf8")).startsWith(eventSource));
      assert.deepEqual((await store.loadRun(legacy.runId)).roles, loaded.roles);
    }
  }
});

test("persists explicit max effort across cold journal reads", async (t) => {
  const { created, stateRoot, store } = await createFixture(t, {
    effort: "max",
  });
  await store.transitionRun(created.lease, { counters: { fixRounds: 1 } });
  await created.lease.release();
  const loaded = await createRunStore({ stateRoot }).loadRun(
    created.state.runId,
  );
  assert.equal(loaded.roles.worker.effort, "max");
  assert.deepEqual(loaded.roles, created.state.roles);
  assert.equal(loaded.counters.fixRounds, 1);
});

test("current persisted role effort is required and cannot change across events", async (t) => {
  const { created, store } = await createFixture(t);
  await created.lease.release();
  const statePath = join(created.directoryPath, "state.json");
  const eventsPath = join(created.directoryPath, "events.jsonl");
  const initial = JSON.parse(await readFile(statePath, "utf8"));
  const event = JSON.parse((await readFile(eventsPath, "utf8")).trim());
  for (const effort of [undefined, null, "ultra", "HIGH", 1]) {
    const invalid = structuredClone(initial);
    if (effort === undefined) delete invalid.roles.worker.effort;
    else invalid.roles.worker.effort = effort;
    await writeFile(statePath, JSON.stringify(invalid));
    await writeFile(
      eventsPath,
      `${JSON.stringify({ ...event, state: invalid })}\n`,
    );
    await assert.rejects(store.loadRun(initial.runId), {
      code: "ERR_INVALID_RUN_STATE",
    });
  }
  const changed = structuredClone(initial);
  changed.revision += 1;
  changed.roles.worker.effort = "high";
  const nextEvent = { ...event, revision: changed.revision, state: changed };
  await writeFile(statePath, JSON.stringify(changed));
  await writeFile(
    eventsPath,
    `${JSON.stringify(event)}\n${JSON.stringify(nextEvent)}\n`,
  );
  await assert.rejects(store.loadRun(initial.runId), {
    code: "ERR_INVALID_EVENT_LOG",
  });
});

test("migrates legacy process evidence without inventing ancestry authority", async (t) => {
  for (const schemaVersion of [10, 11]) {
    for (const processIdentity of [
      {
        bootId: "55555555-5555-4555-8555-555555555555",
        startTicks: "4242",
      },
      null,
    ]) {
      const { created, store } = await createFixture(t);
      await created.lease.release();
      const statePath = join(created.directoryPath, "state.json");
      const eventsPath = join(created.directoryPath, "events.jsonl");
      const legacy = JSON.parse(await readFile(statePath, "utf8"));
      legacy.schemaVersion = schemaVersion;
      delete legacy.providerPolicies;
      legacy.runtimeCompatibility.runStateVersion = schemaVersion;
      legacy.executionProcess = {
        pid: 4242,
        hostname: "legacy-host",
        processIdentity,
        namespaceId: "pid:[4026531836]",
        ...(schemaVersion === 11 ? { launchCutoff: processIdentity } : {}),
      };
      const event = JSON.parse((await readFile(eventsPath, "utf8")).trim());
      event.schemaVersion = schemaVersion;
      event.state = legacy;
      const stateSource = `${JSON.stringify(legacy)}\n`;
      const eventSource = `${JSON.stringify(event)}\n`;
      await writeFile(statePath, stateSource);
      await writeFile(eventsPath, eventSource);

      const loaded = await store.loadRun(legacy.runId);
      assert.deepEqual(loaded.executionProcess.launchCutoff, processIdentity);
      assert.equal(loaded.executionProcess.ancestryBaseline, null);
      assert.equal(loaded.executionProcess.controlGroup, null);
      assert.equal(await readFile(statePath, "utf8"), stateSource);
      assert.equal(await readFile(eventsPath, "utf8"), eventSource);

      const lease = await store.acquireRunLease(legacy.runId);
      try {
        const migrated = await store.migrateRun(
          lease,
          {
            pipelineState: loaded.pipelineState,
            pipelineStateVersion: loaded.pipelineStateVersion,
          },
          {
            activity: {
              actor: "runner",
              phase: "runtime",
              kind: "migrated",
              message: "Migrated process launch evidence.",
            },
          },
        );
        assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
        assert.deepEqual(
          migrated.executionProcess.launchCutoff,
          processIdentity,
        );
        assert.equal(migrated.executionProcess.ancestryBaseline, null);
        assert.equal(migrated.executionProcess.controlGroup, null);
        assert.deepEqual(
          JSON.parse(await readFile(statePath, "utf8")).executionProcess,
          migrated.executionProcess,
        );
      } finally {
        await store.recordExecutionProcess(lease, null);
        await lease.release();
      }
    }
  }
});

test("rejects missing, malformed, and widened current launch cutoffs", async (t) => {
  const { created, store } = await createFixture(t);
  await created.lease.release();
  const statePath = join(created.directoryPath, "state.json");
  const eventsPath = join(created.directoryPath, "events.jsonl");
  const current = JSON.parse(await readFile(statePath, "utf8"));
  const event = JSON.parse((await readFile(eventsPath, "utf8")).trim());
  const processIdentity = {
    bootId: "55555555-5555-4555-8555-555555555555",
    startTicks: "4242",
  };
  const variants = [
    undefined,
    null,
    { ...processIdentity, extra: true },
    { ...processIdentity, startTicks: "4243" },
    { ...processIdentity, bootId: "invalid" },
  ];
  for (const launchCutoff of variants) {
    const invalid = structuredClone(current);
    invalid.executionProcess = {
      pid: 4242,
      hostname: "current-host",
      processIdentity,
      namespaceId: "pid:[4026531836]",
      ...(launchCutoff === undefined ? {} : { launchCutoff }),
      ancestryBaseline: null,
      controlGroup: "a".repeat(64),
    };
    await writeFile(statePath, JSON.stringify(invalid));
    await writeFile(
      eventsPath,
      `${JSON.stringify({ ...event, state: invalid })}\n`,
    );
    await assert.rejects(store.loadRun(current.runId), {
      code: "ERR_INVALID_RUN_STATE",
    });
  }
});

test("validates historical ancestry baselines strictly and bounds their size", async (t) => {
  const { created, store } = await createFixture(t);
  await created.lease.release();
  const statePath = join(created.directoryPath, "state.json");
  const eventsPath = join(created.directoryPath, "events.jsonl");
  const current = JSON.parse(await readFile(statePath, "utf8"));
  const event = JSON.parse((await readFile(eventsPath, "utf8")).trim());
  const processIdentity = {
    bootId: "55555555-5555-4555-8555-555555555555",
    startTicks: "4242",
  };
  const entry = (pid, startTicks = String(pid)) => ({
    bootId: processIdentity.bootId,
    pid,
    startTicks,
  });
  const variants = [
    undefined,
    [],
    [entry(2), entry(1)],
    [entry(1), entry(1)],
    [{ ...entry(1), bootId: "66666666-6666-4666-8666-666666666666" }],
    [{ ...entry(1), extra: true }],
    Array.from({ length: 4_097 }, (_, index) => entry(index + 1)),
  ];
  for (const ancestryBaseline of variants) {
    const invalid = structuredClone(current);
    invalid.executionProcess = {
      pid: 4242,
      hostname: "current-host",
      processIdentity,
      namespaceId: "pid:[4026531836]",
      launchCutoff: processIdentity,
      ...(ancestryBaseline === undefined ? {} : { ancestryBaseline }),
      controlGroup: "a".repeat(64),
    };
    await writeFile(statePath, JSON.stringify(invalid));
    await writeFile(
      eventsPath,
      `${JSON.stringify({ ...event, state: invalid })}\n`,
    );
    await assert.rejects(store.loadRun(current.runId), {
      code: "ERR_INVALID_RUN_STATE",
    });
  }
});

test("validates historical execution control-group evidence", async (t) => {
  const { created, store } = await createFixture(t);
  await created.lease.release();
  const statePath = join(created.directoryPath, "state.json");
  const eventsPath = join(created.directoryPath, "events.jsonl");
  const current = JSON.parse(await readFile(statePath, "utf8"));
  const event = JSON.parse((await readFile(eventsPath, "utf8")).trim());
  const processIdentity = {
    bootId: "55555555-5555-4555-8555-555555555555",
    startTicks: "4242",
  };
  for (const controlGroup of [undefined, "", "A".repeat(64), "a".repeat(63)]) {
    const invalid = structuredClone(current);
    invalid.executionProcess = {
      pid: 4242,
      hostname: "current-host",
      processIdentity,
      namespaceId: "pid:[4026531836]",
      launchCutoff: processIdentity,
      ancestryBaseline: null,
      ...(controlGroup === undefined ? {} : { controlGroup }),
    };
    await writeFile(statePath, JSON.stringify(invalid));
    await writeFile(
      eventsPath,
      `${JSON.stringify({ ...event, state: invalid })}\n`,
    );
    await assert.rejects(store.loadRun(current.runId), {
      code: "ERR_INVALID_RUN_STATE",
    });
  }
});

test("projects version-2 activity state for every pipeline without rewriting", async (t) => {
  for (const pipelineId of ["plan-authoring", "plan-execution", "polishing"]) {
    const workspace = await mkdtemp(
      join(tmpdir(), `agent-runner-v2-${pipelineId}-`),
    );
    t.after(() => rm(workspace, { recursive: true, force: true }));
    const projectPath = join(workspace, "project");
    const taskPath = join(workspace, "task");
    await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
    const store = createRunStore({ stateRoot: join(workspace, "state") });
    const created = await store.createRun({
      pipelineId,
      pipelineStateVersion: 1,
      projectPath,
      taskPath,
      roles: {},
      pipelineState: { workflowState: "CLARIFY" },
    });
    await created.lease.release();

    const statePath = join(created.directoryPath, "state.json");
    const eventsPath = join(created.directoryPath, "events.jsonl");
    const versionTwoState = JSON.parse(await readFile(statePath, "utf8"));
    versionTwoState.schemaVersion = 2;
    delete versionTwoState.providerPolicies;
    versionTwoState.runtimeCompatibility.runStateVersion = 2;
    delete versionTwoState.activeTurn;
    const versionTwoEvent = JSON.parse(
      (await readFile(eventsPath, "utf8")).trim(),
    );
    versionTwoEvent.schemaVersion = 2;
    versionTwoEvent.state = versionTwoState;
    const stateSource = `${JSON.stringify(versionTwoState, null, 2)}\n`;
    const eventSource = `${JSON.stringify(versionTwoEvent)}\n`;
    await Promise.all([
      writeFile(statePath, stateSource),
      writeFile(eventsPath, eventSource),
    ]);

    const loaded = await store.loadRun(created.state.runId);
    assert.equal(loaded.schemaVersion, 2);
    assert.equal(loaded.activeTurn, null);
    assert.equal(await readFile(statePath, "utf8"), stateSource);
    assert.equal(await readFile(eventsPath, "utf8"), eventSource);
  }
});

test("persists bounded agent turns until owner-checked reconciliation", async (t) => {
  const { created, stateRoot, store } = await createFixture(t);
  const turn = { role: "worker", phase: "implement" };
  const started = await store.startAgentTurn(created.lease, turn, {
    activity: {
      actor: "worker",
      phase: "implement",
      kind: "turn-started",
      message: "worker implement turn started.",
    },
  });
  assert.deepEqual(started.activeTurn, turn);
  assert.deepEqual((await store.loadRun(started.runId)).activeTurn, turn);
  await assert.rejects(
    store.finishAgentTurn(created.lease, {
      role: "reviewer",
      phase: "review",
    }),
    (error) => error.code === "ERR_INVALID_AGENT_TURN",
  );

  await created.lease.release();
  const resumedStore = createRunStore({ stateRoot });
  assert.deepEqual(
    (await resumedStore.loadRun(started.runId)).activeTurn,
    turn,
  );
  const lease = await resumedStore.acquireRunLease(started.runId);
  const recovered = await resumedStore.recoverRun(lease);
  assert.deepEqual(recovered.activeTurn, turn);
  const resumedTurn = { role: "worker", phase: "finalize" };
  const restarted = await resumedStore.startAgentTurn(lease, resumedTurn, {
    activity: {
      actor: "worker",
      phase: "finalize",
      kind: "turn-started",
      message: "worker finalize turn started.",
    },
  });
  assert.deepEqual(restarted.activeTurn, resumedTurn);
  const finished = await resumedStore.finishAgentTurn(lease, resumedTurn);
  assert.equal(finished.activeTurn, null);
  await lease.release();

  const activities = await resumedStore.readPublicActivity(started.runId);
  assert.equal(
    activities.activities.filter(({ kind }) => kind === "turn-started").length,
    2,
  );
  assert.equal(activities.cursor, finished.revision);
});

test("version 19 journals remain readable across the expiry-proof migration", async (t) => {
  const { created, store } = await createFixture(t);
  await created.lease.release();
  const statePath = join(created.directoryPath, "state.json");
  const eventsPath = join(created.directoryPath, "events.jsonl");
  const legacy = JSON.parse(await readFile(statePath, "utf8"));
  legacy.schemaVersion = 19;
  legacy.runtimeCompatibility.runStateVersion = 19;
  const event = JSON.parse((await readFile(eventsPath, "utf8")).trim());
  event.schemaVersion = 19;
  event.state = legacy;
  await writeFile(statePath, JSON.stringify(legacy));
  await writeFile(eventsPath, `${JSON.stringify(event)}\n`);
  const loaded = await store.loadRun(legacy.runId);
  const lease = await store.acquireRunLease(legacy.runId);
  try {
    const migrated = await store.migrateRun(
      lease,
      {
        pipelineState: loaded.pipelineState,
        pipelineStateVersion: loaded.pipelineStateVersion,
      },
      {
        activity: {
          actor: "runner",
          phase: "runtime",
          kind: "migrated",
          message: "Migrated expiry proof.",
        },
      },
    );
    assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
    assert.deepEqual(await store.loadRun(legacy.runId), migrated);
  } finally {
    await lease.release();
  }
});

test("migrates a legacy run envelope as one leased journal transition", async (t) => {
  const { created, stateRoot, store } = await createFixture(t);
  await created.lease.release();
  const statePath = join(created.directoryPath, "state.json");
  const eventsPath = join(created.directoryPath, "events.jsonl");
  const legacyState = JSON.parse(await readFile(statePath, "utf8"));
  legacyState.schemaVersion = 1;
  delete legacyState.clientAttribution;
  delete legacyState.clientAttributionFingerprint;
  delete legacyState.providerPolicies;
  delete legacyState.runtimeCompatibility;
  delete legacyState.activeTurn;
  delete legacyState.projectConfigurationProtection;
  const legacyEvent = JSON.parse((await readFile(eventsPath, "utf8")).trim());
  legacyEvent.schemaVersion = 1;
  legacyEvent.state = legacyState;
  const legacyStateSource = `${JSON.stringify(legacyState, null, 2)}\n`;
  const legacyEventSource = `${JSON.stringify(legacyEvent)}\n`;
  await Promise.all([
    writeFile(statePath, legacyStateSource),
    writeFile(eventsPath, legacyEventSource),
  ]);

  const legacyRun = await store.loadRun(created.state.runId);
  assert.equal(legacyRun.schemaVersion, 1);
  assert.equal(legacyRun.runtimeCompatibility, null);
  assert.equal(legacyRun.projectConfigurationProtection, null);
  assert.deepEqual(legacyRun.clientAttribution, DEFAULT_CLIENT_ATTRIBUTION);
  assert.equal(
    legacyRun.clientAttributionFingerprint,
    clientAttributionFingerprint(DEFAULT_CLIENT_ATTRIBUTION),
  );
  assert.equal(await readFile(statePath, "utf8"), legacyStateSource);
  assert.equal(await readFile(eventsPath, "utf8"), legacyEventSource);

  const resumedStore = createRunStore({ stateRoot });
  const lease = await resumedStore.acquireRunLease(created.state.runId);
  const migrated = await resumedStore.migrateRun(
    lease,
    {
      pipelineState: legacyRun.pipelineState,
      pipelineStateVersion: legacyRun.pipelineStateVersion,
    },
    {
      activity: {
        actor: "runner",
        phase: "runtime",
        kind: "migrated",
        message: "Migrated legacy run state.",
      },
    },
  );
  await lease.release();

  assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
  assert.equal(migrated.revision, 2);
  assert.deepEqual(migrated.runtimeCompatibility, RUNTIME_COMPATIBILITY);
  assert.equal(migrated.projectConfigurationProtection, null);
  assert.deepEqual(migrated.clientAttribution, DEFAULT_CLIENT_ATTRIBUTION);
  assert.deepEqual(await resumedStore.loadRun(created.state.runId), migrated);
  const events = (await readFile(eventsPath, "utf8"))
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.equal(events[0].schemaVersion, 1);
  assert.equal(events[1].schemaVersion, RUN_STATE_SCHEMA_VERSION);
  assert.equal(events[1].activity.kind, "migrated");
});

test("preserves actionable runtime skew errors from state and journal reads", async (t) => {
  const { created, store } = await createFixture(t);
  await created.lease.release();
  const statePath = join(created.directoryPath, "state.json");
  const eventsPath = join(created.directoryPath, "events.jsonl");
  const originalState = await readFile(statePath, "utf8");
  const originalEvent = await readFile(eventsPath, "utf8");
  const incompatibleState = JSON.parse(originalState);
  incompatibleState.runtimeCompatibility.runnerVersion += 1;
  await writeFile(statePath, `${JSON.stringify(incompatibleState, null, 2)}\n`);

  await assert.rejects(
    store.loadRun(created.state.runId),
    (error) =>
      error instanceof RunStoreError &&
      error.code === "ERR_RUNTIME_VERSION_SKEW" &&
      /use the Agent Runner version/u.test(error.message),
  );

  const incompatibleEvent = JSON.parse(originalEvent.trim());
  incompatibleEvent.state.runtimeCompatibility.runnerVersion += 1;
  await Promise.all([
    writeFile(statePath, originalState),
    writeFile(eventsPath, `${JSON.stringify(incompatibleEvent)}\n`),
  ]);
  await assert.rejects(
    store.loadRun(created.state.runId),
    (error) =>
      error instanceof RunStoreError &&
      error.code === "ERR_RUNTIME_VERSION_SKEW" &&
      !/Run state is invalid/u.test(error.message) &&
      !/Invalid event/u.test(error.message),
  );
  assert.equal(await readFile(statePath, "utf8"), originalState);
  assert.equal(
    await readFile(eventsPath, "utf8"),
    `${JSON.stringify(incompatibleEvent)}\n`,
  );
});

test("rejects a state root inside the project before creating it", async (t) => {
  const workspace = await mkdtemp(join(tmpdir(), "agent-runner-root-"));
  const projectPath = join(workspace, "project");
  const taskPath = join(workspace, "task");
  const unsafeRoot = join(projectPath, ".state", "agent-runner");
  await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
  t.after(() => rm(workspace, { recursive: true, force: true }));

  const store = createRunStore({ stateRoot: unsafeRoot });
  await assert.rejects(
    store.createRun(runInput(projectPath, taskPath)),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_UNSAFE_STATE_ROOT",
  );
  await assert.rejects(access(unsafeRoot), /ENOENT/u);
});

test("persists child sessions, opaque pipeline state, and public activity", async (t) => {
  const { created, stateRoot, store } = await createFixture(t);
  await assert.rejects(
    store.recordChildSession(created.lease, {
      role: "worker",
      sessionId: "codex:invalid-child",
      contextKey: "invalid",
    }),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_INVALID_RUN_STATE",
  );
  const contextKey = "a".repeat(64);
  const withWorkerSession = await store.recordChildSession(created.lease, {
    role: "worker",
    sessionId: "codex:worker-child",
    contextKey,
  });
  assert.equal(withWorkerSession.revision, 2);
  await created.lease.release();

  const resumedStore = createRunStore({ stateRoot });
  const loaded = await resumedStore.loadRun(created.state.runId);
  assert.deepEqual(loaded.sessionLineage.children, [
    { role: "worker", sessionId: "codex:worker-child", contextKey },
  ]);

  const lease = await resumedStore.acquireRunLease(created.state.runId);
  t.after(() => lease.release().catch(() => {}));
  await resumedStore.recoverRun(lease);
  const transitioned = await resumedStore.transitionRun(
    lease,
    {
      counters: { fixRounds: 1 },
      hashes: { plan: "sha256:plan", task: "sha256:task-v2" },
      pause: { reason: "review_required" },
      pipelineState: {
        arbitrationEpisodes: [{ findingId: "R1", outcome: "WITHDRAW" }],
        correctionRounds: [{ findingIds: ["R1"], round: 1 }],
        internalDecision: "This is not part of the public projection.",
        workflowState: "REVIEW",
      },
    },
    {
      activity: {
        actor: "reviewer",
        phase: "review",
        kind: "decision",
        message: "Finding R1 was withdrawn.",
      },
    },
  );

  assert.equal(transitioned.revision, 3);
  assert.deepEqual(transitioned.counters, { fixRounds: 1 });
  assert.deepEqual(transitioned.pause, { reason: "review_required" });

  const firstPage = await resumedStore.readPublicActivity(created.state.runId, {
    limit: 1,
  });
  const secondPage = await resumedStore.readPublicActivity(
    created.state.runId,
    { afterRevision: firstPage.cursor, limit: 1 },
  );
  assert.equal(firstPage.cursor, 1);
  assert.equal(firstPage.activities[0].message, "Run created.");
  assert.deepEqual(secondPage, {
    cursor: 3,
    activities: [
      {
        revision: 3,
        recordedAt: transitioned.updatedAt,
        actor: "reviewer",
        phase: "review",
        kind: "decision",
        message: "Finding R1 was withdrawn.",
      },
    ],
  });
  assert.ok(Object.isFrozen(secondPage));
  assert.ok(Object.isFrozen(secondPage.activities));

  const publicOutput = JSON.stringify(secondPage);
  const progress = await readFile(
    join(created.directoryPath, "progress.md"),
    "utf8",
  );
  assert.doesNotMatch(publicOutput, /internalDecision/u);
  assert.doesNotMatch(progress, /not part of the public projection/u);
  assert.match(progress, /Finding R1 was withdrawn\./u);
  await assert.rejects(
    resumedStore.recordChildSession(lease, {
      role: "reviewer",
      sessionId: "codex:worker-child",
    }),
    (error) =>
      error instanceof RunStoreError &&
      error.code === "ERR_DUPLICATE_CHILD_SESSION",
  );
});

test("validates the shared structured input envelope", async (t) => {
  const { created, taskPath, store } = await createFixture(t);
  const inputRequest = {
    id: "request-1",
    kind: "clarification",
    questions: [
      {
        id: "q1",
        question: "Which behavior is required?",
        options: [],
        rationale: "The answer changes behavior.",
      },
    ],
    rationale: "Answer the blocking question.",
    artifactPath: join(taskPath, "clarifications.md"),
  };

  await assert.rejects(
    store.transitionRun(created.lease, {
      pause: {
        reason: "clarification_answers_required",
        inputRequest,
        inputResponse: {
          requestId: "different-request",
          transcriptHash: "a".repeat(64),
        },
      },
    }),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_INVALID_RUN_STATE",
  );
});

test("accepts only finite adapter diagnostics in durable pause state", async (t) => {
  const { created, stateRoot, store } = await createFixture(t);

  const transitioned = await store.transitionRun(created.lease, {
    pause: {
      reason: "internal_failure",
      code: "ERR_CODEX_ISOLATION",
      diagnosticClass: "operation_multi_agent",
    },
  });
  assert.equal(transitioned.pause.diagnosticClass, "operation_multi_agent");

  for (const [code, diagnosticClass] of [
    ["ERR_CLAUDE_PROTOCOL", "protocol_assistant_after_result"],
    ["ERR_CLAUDE_PROTOCOL", "protocol_user_after_result"],
    ["ERR_CLAUDE_PROTOCOL", "protocol_stream_event_after_result"],
    ["ERR_CLAUDE_PROTOCOL", "protocol_record_after_result"],
    ["ERR_CLAUDE_PERMISSION_DENIED", "permission_bash_unclassified"],
    ["ERR_CLAUDE_PERMISSION_DENIED", "permission_bash_required_check"],
    [
      "ERR_CLAUDE_PERMISSION_DENIED",
      "permission_reason_auto_mode_stop_no_verdict",
    ],
    ["ERR_CLAUDE_PERMISSION_DENIED", "permission_forbidden_operation"],
  ]) {
    const pause = {
      reason: "internal_failure",
      code,
      diagnosticClass,
    };
    await store.transitionRun(created.lease, { pause });
    const reloaded = await createRunStore({ stateRoot }).loadRun(
      created.state.runId,
    );
    assert.deepEqual(reloaded.pause, pause);
  }

  for (const [code, diagnosticClass] of [
    ["ERR_CODEX_ISOLATION", "native_provider_value"],
    ["ERR_CLAUDE_PROTOCOL", "protocol_native_value"],
    ["ERR_CLAUDE_PERMISSION_DENIED", "permission_native_value"],
  ])
    await assert.rejects(
      store.transitionRun(created.lease, {
        pause: { reason: "internal_failure", code, diagnosticClass },
      }),
      (error) =>
        error instanceof RunStoreError &&
        error.code === "ERR_INVALID_RUN_STATE",
    );
});

test("persists only canonical read-only snapshot change labels", async (t) => {
  const { created, stateRoot, store } = await createFixture(t);
  const contamination = {
    reason: "read_only_agent_mutated_repository",
    code: "ERR_READ_ONLY_REPOSITORY_CHANGED",
  };
  await store.transitionRun(created.lease, { pause: contamination });
  const legacy = await createRunStore({ stateRoot }).loadRun(
    created.state.runId,
  );
  assert.deepEqual(legacy.pause, contamination);

  const labeled = { ...contamination, snapshotChanges: ["head", "index"] };
  await store.transitionRun(created.lease, { pause: labeled });
  const reloaded = await createRunStore({ stateRoot }).loadRun(
    created.state.runId,
  );
  assert.deepEqual(reloaded.pause, labeled);
  const retained = (pause) => ({
    reason: "operator_paused",
    resumeAction: null,
    operatorResume: {
      workflowState: "WAITING_FOR_USER",
      pause,
      activeTurn: null,
    },
  });
  await store.transitionRun(created.lease, { pause: retained(labeled) });

  for (const snapshotChanges of [
    ["unknown-domain"],
    ["head", "unknown-domain"],
    ["index", "head"],
    ["head", "head"],
    [],
    "head",
    null,
  ]) {
    const invalid = { ...contamination, snapshotChanges };
    for (const pause of [invalid, retained(invalid)]) {
      await assert.rejects(
        store.transitionRun(created.lease, { pause }),
        (error) =>
          error instanceof RunStoreError &&
          error.code === "ERR_INVALID_RUN_STATE",
      );
    }
  }
});

test("persists typed capability diagnostics only on coding required-check pauses", async (t) => {
  const { created, projectPath, stateRoot, store, taskPath } =
    await createFixture(t);
  const { runId } = created.state;
  const blocked = {
    reason: "environment_blocked",
    code: "ERR_REQUIRED_CHECK_CAPABILITY_UNAVAILABLE",
    explanation: "Required check capabilities are unavailable.",
    evidence: ["Required checks: insufficient-authority"],
    resumeState: "IMPLEMENT",
  };
  const diagnostic = {
    schemaVersion: 1,
    blockers: [
      {
        checkIndex: 2,
        reason: "insufficient-authority",
        missingCapabilities: ["scratch", "sourceProjection"],
        unmatchedArtifactDigests: ["a".repeat(64)],
        commandIdentityMismatch: false,
        omittedArtifactDigests: 0,
      },
    ],
    omittedBlockers: 0,
  };
  const typed = { ...blocked, capabilityDiagnostic: diagnostic };
  const retained = (pause) => ({
    reason: "operator_paused",
    resumeAction: null,
    operatorResume: {
      workflowState: "WAITING_FOR_USER",
      pause,
      activeTurn: null,
    },
  });
  const rejected = (error) =>
    error instanceof RunStoreError &&
    error.code === "ERR_INVALID_RUN_STATE" &&
    !error.message.includes("example.com");

  // Historical pauses without the additive field remain valid as unknown.
  await store.transitionRun(created.lease, { pause: blocked });
  assert.deepEqual(
    (await createRunStore({ stateRoot }).loadRun(runId)).pause,
    blocked,
  );
  let reads = 0;
  const saved = await store.transitionRun(created.lease, {
    pause: {
      ...blocked,
      get capabilityDiagnostic() {
        reads++;
        return diagnostic;
      },
    },
  });
  assert.equal(reads, 1);
  assert.ok(Object.isFrozen(saved.pause.capabilityDiagnostic.blockers[0]));
  assert.deepEqual(
    (await createRunStore({ stateRoot }).loadRun(runId)).pause,
    typed,
  );
  const url = "https://example.com/artifact.tgz";
  const [blocker] = diagnostic.blockers;
  for (const pause of [
    { ...typed, reason: "backend_unavailable" },
    { ...typed, code: "ERR_TRUSTED_VALIDATION_CAPABILITY_UNAVAILABLE" },
    { ...blocked, capabilityDiagnostic: null },
    { ...blocked, capabilityDiagnostic: { ...diagnostic, blockers: [] } },
    { ...blocked, capabilityDiagnostic: { ...diagnostic, url } },
    // The owner sees the original before generic cloning could echo a
    // private field name or drop an own key.
    {
      ...blocked,
      capabilityDiagnostic: {
        ...diagnostic,
        ...JSON.parse(`{"${url}":{"__proto__":1}}`),
      },
    },
    {
      ...blocked,
      capabilityDiagnostic: { ...diagnostic, [Symbol(url)]: true },
    },
    {
      ...blocked,
      capabilityDiagnostic: {
        ...diagnostic,
        blockers: [{ ...blocker, missingCapabilities: [url] }],
      },
    },
  ])
    for (const candidate of [pause, retained(pause)])
      await assert.rejects(
        store.transitionRun(created.lease, { pause: candidate }),
        rejected,
      );

  const throwing = {
    ...blocked,
    get capabilityDiagnostic() {
      throw new Error(url);
    },
  };
  for (const pause of [throwing, retained(throwing)])
    await assert.rejects(store.transitionRun(created.lease, { pause }), {
      name: "RunStoreError",
      code: "ERR_INVALID_RUN_STATE",
      message: "run.pause.capabilityDiagnostic is invalid.",
    });
  const changesCheckpoint = {
    ...blocked,
    get capabilityDiagnostic() {
      this.operatorResume = { pause: throwing };
      return diagnostic;
    },
  };
  let diagnosticRead = false;
  const obscuresCheckpoint = new Proxy(
    {
      ...blocked,
      get capabilityDiagnostic() {
        diagnosticRead = true;
        return diagnostic;
      },
    },
    {
      getOwnPropertyDescriptor(target, key) {
        if (diagnosticRead && key === "operatorResume") throw new Error(url);
        return Reflect.getOwnPropertyDescriptor(target, key);
      },
    },
  );
  for (const pause of [
    retained(retained(throwing)),
    retained(changesCheckpoint),
    retained(obscuresCheckpoint),
  ])
    await assert.rejects(store.transitionRun(created.lease, { pause }), {
      name: "RunStoreError",
      code: "ERR_INVALID_RUN_STATE",
      message: "Operator resume checkpoint is invalid.",
    });

  await t.test(
    "rejects an invalid workflow state before reading its pause",
    async () => {
      const pause = retained(null);
      pause.operatorResume.workflowState = "invalid";
      let reads = 0;
      Object.defineProperty(pause.operatorResume, "pause", {
        get() {
          reads++;
          throw new Error(url);
        },
      });
      await assert.rejects(store.transitionRun(created.lease, { pause }), {
        name: "RunStoreError",
        code: "ERR_INVALID_RUN_STATE",
        message: "Operator resume checkpoint is invalid.",
      });
      assert.equal(reads, 0);
    },
  );
  await t.test(
    "rejects hidden and nested checkpoints before reading them",
    async () => {
      let reads = 0;
      const forbidden = {
        get() {
          reads++;
          throw new Error(url);
        },
      };
      const hidden = { reason: "operator_paused", resumeAction: null };
      Object.defineProperty(hidden, "operatorResume", forbidden);
      const nested = retained(retained(blocked));
      Object.defineProperty(nested.operatorResume, "activeTurn", {
        ...forbidden,
        enumerable: true,
      });
      const { workflowState: _state, ...checkpoint } =
        retained(blocked).operatorResume;
      const hiddenState = { ...retained(blocked), operatorResume: checkpoint };
      Object.defineProperty(checkpoint, "workflowState", forbidden);
      const { reason: _reason, ...hiddenReason } = retained(blocked);
      Object.defineProperty(hiddenReason, "reason", forbidden);
      const { reason: _retainedReason, ...hiddenRetained } = blocked;
      Object.defineProperty(hiddenRetained, "reason", forbidden);
      const hiddenNested = retained(hiddenRetained);
      for (const pause of [
        hidden,
        nested,
        hiddenState,
        hiddenReason,
        hiddenNested,
      ])
        await assert.rejects(store.transitionRun(created.lease, { pause }), {
          name: "RunStoreError",
          code: "ERR_INVALID_RUN_STATE",
          message: "Operator resume checkpoint is invalid.",
        });
      assert.equal(reads, 0);
    },
  );
  await t.test("reads each visible pause reason once", async () => {
    let reads = 0;
    const readOnce = (pause, reason) =>
      Object.defineProperty(pause, "reason", {
        enumerable: true,
        get() {
          reads++;
          if (reason === undefined || reads > 1) throw new Error(url);
          return reason;
        },
      });
    const outer = (reason) => {
      const { reason: _reason, ...pause } = retained(blocked);
      return readOnce(pause, reason);
    };
    const inner = (reason) => {
      const { reason: _reason, ...pause } = blocked;
      const checkpoint = retained(readOnce(pause, reason));
      checkpoint.operatorResume.workflowState = "IMPLEMENT";
      return checkpoint;
    };
    const implement = retained(blocked);
    implement.operatorResume.workflowState = "IMPLEMENT";
    for (const [pause, expected] of [
      [outer("operator_paused"), retained(blocked)],
      [inner("environment_blocked"), implement],
    ]) {
      reads = 0;
      const next = await store.transitionRun(created.lease, { pause });
      assert.equal(reads, 1);
      assert.deepEqual(next.pause, expected);
    }
    for (const pause of [outer(), inner()]) {
      reads = 0;
      await assert.rejects(store.transitionRun(created.lease, { pause }), {
        name: "RunStoreError",
        code: "ERR_INVALID_RUN_STATE",
        message: "Operator resume checkpoint is invalid.",
      });
      assert.equal(reads, 1);
    }
  });
  await t.test(
    "checks exact fields from one key snapshot before reading",
    async () => {
      let reads = 0;
      const shifting = (target) => {
        let passes = 0;
        return new Proxy(target, {
          ownKeys(record) {
            return passes++ === 0
              ? Reflect.ownKeys(record)
              : [...Reflect.ownKeys(record), "extra"];
          },
          getOwnPropertyDescriptor(record, key) {
            return key === "extra"
              ? { value: true, enumerable: true, configurable: true }
              : Reflect.getOwnPropertyDescriptor(record, key);
          },
        });
      };
      const hiddenGetter = (record, key) =>
        Object.defineProperty(record, key, {
          get() {
            reads++;
            throw new Error(url);
          },
        });
      const { workflowState: _state, ...checkpoint } =
        retained(blocked).operatorResume;
      const turn = retained(blocked);
      turn.operatorResume.activeTurn = shifting(
        hiddenGetter({ phase: "implement" }, "role"),
      );
      for (const pause of [
        {
          ...retained(blocked),
          operatorResume: shifting(hiddenGetter(checkpoint, "workflowState")),
        },
        turn,
      ])
        await assert.rejects(store.transitionRun(created.lease, { pause }), {
          name: "RunStoreError",
          code: "ERR_INVALID_RUN_STATE",
          message: "Operator resume checkpoint is invalid.",
        });
      assert.equal(reads, 0);
    },
  );
  await t.test(
    "clones prepared pauses without rereading their reason",
    async () => {
      let reads = 0;
      const readOnce = (pause, reason) =>
        Object.defineProperty(pause, "reason", {
          enumerable: true,
          get() {
            if (reads++ > 0) throw new Error(url);
            return reason;
          },
        });
      const { reason: _reason, ...outer } = retained(blocked);
      readOnce(outer, "operator_paused").evidence = [outer];
      const { reason: _retainedReason, ...inner } = blocked;
      readOnce(inner, "environment_blocked").evidence = [inner];
      const nested = retained(inner);
      nested.operatorResume.workflowState = "IMPLEMENT";
      for (const [pause, path] of [
        [outer, "run.pause.evidence[0]"],
        [nested, "run.pause.operatorResume.pause.evidence[0]"],
      ]) {
        reads = 0;
        await assert.rejects(store.transitionRun(created.lease, { pause }), {
          name: "RunStoreError",
          code: "ERR_INVALID_RUN_STATE",
          message: `${path} must not contain circular references.`,
        });
        assert.equal(reads, 1);
      }

      let reflections = 0;
      const reflectedOnce = new Proxy(retained(blocked), {
        getOwnPropertyDescriptor(target, key) {
          if (key === "reason" && reflections++ > 0) throw new Error(url);
          return Reflect.getOwnPropertyDescriptor(target, key);
        },
      });
      const next = await store.transitionRun(created.lease, {
        pause: reflectedOnce,
      });
      assert.equal(reflections, 1);
      assert.deepEqual(next.pause, retained(blocked));
    },
  );
  await t.test("rejects sibling references to raw pause records", async () => {
    let reads = 0;
    const { capabilityDiagnostic: _diagnostic, ...inner } = typed;
    Object.defineProperty(inner, "capabilityDiagnostic", {
      enumerable: true,
      get() {
        reads++;
        return diagnostic;
      },
    });
    const pause = retained(inner);
    pause.operatorResume.workflowState = "IMPLEMENT";
    for (const reference of [inner, pause.operatorResume]) {
      reads = 0;
      await assert.rejects(
        store.transitionRun(created.lease, {
          pause: { ...pause, evidence: [reference] },
        }),
        {
          name: "RunStoreError",
          code: "ERR_INVALID_RUN_STATE",
          message: "run.pause.evidence[0] must not reference a pause record.",
        },
      );
      assert.equal(reads, 0);
    }
  });
  await t.test(
    "binds checkpoint reads to the checked descriptors",
    async () => {
      let reads = 0;
      // Redefining an existing field keeps it visible unless hidden explicitly.
      const forbidden = {
        configurable: true,
        enumerable: false,
        get() {
          reads++;
          throw new Error(url);
        },
      };
      const { reason: _reason, ...swapped } = retained(blocked);
      Object.defineProperty(swapped, "reason", {
        enumerable: true,
        get() {
          Object.defineProperty(this, "operatorResume", forbidden);
          return "operator_paused";
        },
      });
      const { workflowState: _state, ...checkpoint } =
        retained(blocked).operatorResume;
      Object.defineProperty(checkpoint, "workflowState", {
        enumerable: true,
        get() {
          Object.defineProperty(this, "pause", forbidden);
          return "WAITING_FOR_USER";
        },
      });
      const { reason: _retainedReason, ...inner } = blocked;
      Object.defineProperty(inner, "reason", {
        enumerable: true,
        get() {
          this.operatorResume = retained(blocked).operatorResume;
          return "environment_blocked";
        },
      });
      const nests = retained(inner);
      Object.defineProperty(nests.operatorResume, "activeTurn", {
        ...forbidden,
        enumerable: true,
      });
      const turn = retained(blocked);
      turn.operatorResume.activeTurn = {
        get role() {
          Object.defineProperty(this, "phase", forbidden);
          return "worker";
        },
        phase: "implement",
      };
      for (const pause of [
        swapped,
        { ...retained(blocked), operatorResume: checkpoint },
        nests,
        turn,
      ])
        await assert.rejects(store.transitionRun(created.lease, { pause }), {
          name: "RunStoreError",
          code: "ERR_INVALID_RUN_STATE",
          message: "Operator resume checkpoint is invalid.",
        });
      assert.equal(reads, 0);
    },
  );
  await t.test(
    "redacts failures while checking diagnostic presence",
    async () => {
      const pause = new Proxy(typed, {
        getOwnPropertyDescriptor(target, key) {
          if (key === "capabilityDiagnostic") throw new Error(url);
          return Reflect.getOwnPropertyDescriptor(target, key);
        },
      });
      await assert.rejects(store.transitionRun(created.lease, { pause }), {
        name: "RunStoreError",
        code: "ERR_INVALID_RUN_STATE",
        message: "run.pause.capabilityDiagnostic is invalid.",
      });
    },
  );
  await t.test(
    "snapshots ordinary fields before reading the diagnostic",
    async () => {
      const failOnRead = () => {
        throw new Error(url);
      };
      const evidence = ["Original evidence."];
      const pause = {
        ...blocked,
        evidence: [...evidence],
        get capabilityDiagnostic() {
          Object.defineProperty(this, "explanation", { get: failOnRead });
          Object.defineProperty(this.evidence, 0, { get: failOnRead });
          return diagnostic;
        },
      };
      const next = await store.transitionRun(created.lease, { pause });
      assert.deepEqual(next.pause, { ...typed, evidence });
    },
  );
  await t.test(
    "snapshots evidence before checking diagnostic presence",
    async () => {
      const evidence = ["Evidence before the presence check."];
      const pause = new Proxy(
        { ...typed, evidence: [...evidence] },
        {
          getOwnPropertyDescriptor(target, key) {
            if (key === "capabilityDiagnostic") {
              Object.defineProperty(target.evidence, 0, {
                get() {
                  throw new Error(url);
                },
              });
            }
            return Reflect.getOwnPropertyDescriptor(target, key);
          },
        },
      );
      const next = await store.transitionRun(created.lease, { pause });
      assert.deepEqual(next.pause, { ...typed, evidence });
    },
  );

  for (const kind of ["pause_requested", "cancel_requested"]) {
    const settlement = stopSettlement(
      {
        stopRequest: {
          kind,
          reconciledRevision: null,
          effectiveTiming: "immediate",
        },
      },
      {
        pipelineState: { workflowState: "WAITING_FOR_USER" },
        pause: saved.pause,
        activeTurn: null,
      },
      null,
    );
    const settled = await store.transitionRun(created.lease, {
      pipelineState: {
        ...created.state.pipelineState,
        workflowState: settlement.patch.pipelineState.workflowState,
      },
      pause: settlement.patch.pause,
      activeTurn: null,
    });
    assert.deepEqual(restoreOperatorPause(settled).pause, typed);
  }

  const audit = await store.createRun({
    ...runInput(projectPath, taskPath),
    pipelineId: "audit",
  });
  t.after(() => audit.lease.release().catch(() => {}));
  await store.transitionRun(
    audit.lease,
    { pause: blocked },
    {
      activity: {
        actor: "runner",
        phase: "audit",
        kind: "paused",
        message: "Fixture paused.",
      },
    },
  );
  const auditActivity = (
    await store.readPublicActivity(audit.state.runId)
  ).activities.at(-1);
  assert.equal(Object.hasOwn(auditActivity, "capabilityDiagnostic"), false);
  for (const pause of [typed, retained(typed)])
    await assert.rejects(store.transitionRun(audit.lease, { pause }), rejected);
});

test("persists only strict launch recovery and applies operator stop semantics", async (t) => {
  const { created, store } = await createFixture(t);
  const launchRecovery = {
    failureClass: "launch_process_exited",
    checkpoint: "initialize",
  };
  assert.deepEqual(normalizeLaunchRecovery(launchRecovery), launchRecovery);

  const recovered = await store.transitionRun(created.lease, {
    pause: {
      reason: "backend_unavailable",
      code: "ERR_BACKEND_UNAVAILABLE",
      resumeState: "IMPLEMENT",
      launchRecovery,
    },
  });
  assert.deepEqual(projectLaunchRecovery(recovered), launchRecovery);
  assert.ok(Object.isFrozen(recovered.pause.launchRecovery));

  const resumed = await store.transitionRun(created.lease, { pause: null });
  assert.equal(projectLaunchRecovery(resumed), null);

  for (const invalidPause of [
    {
      reason: "environment_blocked",
      launchRecovery,
    },
    {
      reason: "backend_unavailable",
      launchRecovery: { ...launchRecovery, native: "private" },
    },
    {
      reason: "backend_unavailable",
      launchRecovery: { ...launchRecovery, checkpoint: "turn" },
    },
    {
      reason: "backend_unavailable",
      launchRecovery: {
        ...launchRecovery,
        failureClass: "native_provider_value",
      },
    },
  ]) {
    await assert.rejects(
      store.transitionRun(created.lease, { pause: invalidPause }),
      (error) =>
        error instanceof RunStoreError &&
        error.code === "ERR_INVALID_RUN_STATE",
    );
  }

  const checkpoint = {
    workflowState: "WAITING_FOR_USER",
    pause: recovered.pause,
    activeTurn: null,
  };
  const paused = await store.transitionRun(created.lease, {
    pause: {
      reason: "operator_paused",
      resumeAction: null,
      operatorResume: checkpoint,
    },
  });
  assert.deepEqual(projectLaunchRecovery(paused), launchRecovery);
  assert.deepEqual(restoreOperatorPause(paused).pause, recovered.pause);

  for (const [kind, expectedRecovery] of [
    ["pause_requested", launchRecovery],
    ["cancel_requested", null],
  ]) {
    const settlement = stopSettlement(
      {
        stopRequest: {
          kind,
          reconciledRevision: null,
          effectiveTiming: "immediate",
        },
      },
      {
        pipelineState: { workflowState: "WAITING_FOR_USER" },
        pause: recovered.pause,
        activeTurn: null,
      },
      null,
    );
    const settled = await store.transitionRun(created.lease, {
      pipelineState: {
        ...created.state.pipelineState,
        workflowState: settlement.patch.pipelineState.workflowState,
      },
      pause: settlement.patch.pause,
      activeTurn: null,
    });
    assert.deepEqual(projectLaunchRecovery(settled), expectedRecovery);
    assert.equal(
      Object.hasOwn(settled.pause.operatorResume.pause, "launchRecovery"),
      expectedRecovery !== null,
    );
  }
});

test("recovers every transition write boundary from the complete event", async (t) => {
  const workspace = await mkdtemp(join(tmpdir(), "agent-runner-crash-"));
  t.after(() => rm(workspace, { recursive: true, force: true }));

  for (const boundary of [
    "event-appended",
    "state-replaced",
    "progress-replaced",
  ]) {
    const casePath = join(workspace, boundary);
    const projectPath = join(casePath, "project");
    const taskPath = join(casePath, "task");
    const stateRoot = join(casePath, "state");
    await Promise.all([
      mkdir(projectPath, { recursive: true }),
      mkdir(taskPath, { recursive: true }),
    ]);

    let crashAt;
    const crashingStore = createRunStore({
      stateRoot,
      onTransitionBoundary(currentBoundary) {
        if (currentBoundary === crashAt) {
          crashAt = undefined;
          throw new Error(`crash after ${currentBoundary}`);
        }
      },
    });
    const created = await crashingStore.createRun(
      runInput(projectPath, taskPath),
    );
    crashAt = boundary;
    await assert.rejects(
      crashingStore.transitionRun(
        created.lease,
        { counters: { fixRounds: 1 } },
        {
          activity: {
            actor: "worker",
            phase: "implement",
            kind: "summary",
            message: `Recovered ${boundary}.`,
          },
        },
      ),
      new RegExp(`crash after ${boundary}`, "u"),
    );
    await created.lease.release();

    const recoveringStore = createRunStore({ stateRoot });
    assert.equal(
      (await recoveringStore.loadRun(created.state.runId)).revision,
      2,
    );
    const lease = await recoveringStore.acquireRunLease(created.state.runId);
    const recovered = await recoveringStore.recoverRun(lease);
    assert.equal(recovered.revision, 2);
    assert.equal(
      JSON.parse(
        await readFile(join(created.directoryPath, "state.json"), "utf8"),
      ).revision,
      2,
    );
    assert.match(
      await readFile(join(created.directoryPath, "progress.md"), "utf8"),
      new RegExp(`Recovered ${boundary}\\.`, "u"),
    );
    assert.equal(
      (await readFile(join(created.directoryPath, "events.jsonl"), "utf8"))
        .trimEnd()
        .split("\n").length,
      2,
    );
    await lease.release();
  }
});

test("repairs only a partial final event and rejects invalid durable state", async (t) => {
  const { created, stateRoot, store } = await createFixture(t);
  await created.lease.release();
  const eventPath = join(created.directoryPath, "events.jsonl");
  await appendFile(eventPath, '{"partial":');

  assert.equal((await store.loadRun(created.state.runId)).revision, 1);
  const lease = await store.acquireRunLease(created.state.runId);
  await store.recoverRun(lease);
  const transitioned = await store.transitionRun(
    lease,
    { counters: { fixRounds: 1 } },
    {
      activity: {
        actor: "worker",
        phase: "implement",
        kind: "summary",
        message: "Continued after recovery.",
      },
    },
  );
  assert.equal(transitioned.revision, 2);
  assert.equal(
    (await readFile(eventPath, "utf8")).trimEnd().split("\n").length,
    2,
  );
  await lease.release();

  await writeFile(join(created.directoryPath, "state.json"), "{}\n");
  const reopenedStore = createRunStore({ stateRoot });
  await assert.rejects(
    reopenedStore.loadRun(created.state.runId),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_INVALID_RUN_STATE",
  );
});

test("loads revision-bound private history without repairing files and rejects stale transitions", async (t) => {
  const { created, store } = await createFixture(t);
  const next = await store.transitionRun(created.lease, {
    counters: { fixRounds: 1 },
  });
  const statePath = join(created.directoryPath, "state.json");
  const eventsPath = join(created.directoryPath, "events.jsonl");
  await writeFile(statePath, JSON.stringify(created.state));
  await appendFile(eventsPath, '{"partial":');
  const before = await Promise.all([
    readFile(statePath, "utf8"),
    readFile(eventsPath, "utf8"),
  ]);
  const history = await store.loadRunHistory(created.state.runId);
  assert.deepEqual(history.run, next);
  assert.equal(history.events.length, 2);
  assert.deepEqual(history.events.at(-1).state, history.run);
  assert.ok(Object.isFrozen(history.events[0].state.pipelineState));
  const streamed = await store.loadRunHistory(created.state.runId, {
    stream: true,
  });
  await assert.rejects(
    store.transitionRun(
      created.lease,
      { counters: { fixRounds: 2 } },
      {
        expectedRevision: created.state.revision,
      },
    ),
    { code: "ERR_RUN_REVISION_CHANGED" },
  );
  assert.deepEqual(
    await Promise.all([
      readFile(statePath, "utf8"),
      readFile(eventsPath, "utf8"),
    ]),
    before,
  );
  await store.transitionRun(
    created.lease,
    { counters: { fixRounds: 2 } },
    { expectedRevision: next.revision },
  );
  assert.equal(
    (await store.loadRunHistory(created.state.runId)).run.revision,
    3,
  );
  for (let replay = 0; replay < 2; replay += 1) {
    const revisions = await Array.fromAsync(streamed.events, (event) => {
      assert.ok(Object.isFrozen(event.state.pipelineState));
      return event.revision;
    });
    assert.deepEqual(revisions, [1, 2]);
  }
});

test("storage ownership rejects non-string identifiers without a transition", async (t) => {
  const { created, store, workspace } = await createFixture(t);
  const resource = {
    id: "55555555-5555-4555-8555-555555555555",
    hostname: "fixture-host",
    commandIdentity: "a".repeat(64),
    phase: "allocating",
    root: { path: join(workspace, "storage"), device: "1", inode: "2" },
    directory: null,
  };
  const before = await store.loadRun(created.state.runId);
  for (const field of ["id", "commandIdentity"]) {
    await assert.rejects(
      store.recordExecutionResource(created.lease, {
        ...resource,
        [field]: [resource[field]],
      }),
      { code: "ERR_INVALID_RUN_STATE" },
    );
    assert.deepEqual(await store.loadRun(created.state.runId), before);
  }
});

test("legacy storage ownership migrates to null without allocating resources", async (t) => {
  const { created, stateRoot, store, workspace } = await createFixture(t);
  await created.lease.release();
  const statePath = join(created.directoryPath, "state.json");
  const eventsPath = join(created.directoryPath, "events.jsonl");
  const legacy = JSON.parse(await readFile(statePath, "utf8"));
  legacy.schemaVersion = 8;
  delete legacy.providerPolicies;
  legacy.runtimeCompatibility.runStateVersion = 8;
  delete legacy.executionResource;
  const event = JSON.parse((await readFile(eventsPath, "utf8")).trim());
  event.schemaVersion = 8;
  event.state = legacy;
  await writeFile(statePath, JSON.stringify(legacy));
  await writeFile(eventsPath, `${JSON.stringify(event)}\n`);
  const before = await readdir(workspace);
  const loaded = await store.loadRun(legacy.runId);
  assert.equal(loaded.executionResource, null);
  assert.equal(
    JSON.parse(await readFile(statePath, "utf8")).executionResource,
    undefined,
  );
  const resumed = createRunStore({ stateRoot });
  const lease = await resumed.acquireRunLease(legacy.runId);
  try {
    const migrated = await resumed.migrateRun(
      lease,
      {
        pipelineState: loaded.pipelineState,
        pipelineStateVersion: loaded.pipelineStateVersion,
      },
      {
        activity: {
          actor: "runner",
          phase: "runtime",
          kind: "migrated",
          message: "Migrated storage ownership.",
        },
      },
    );
    assert.equal(migrated.executionResource, null);
    assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
    assert.deepEqual(migrated.sessionLineage, loaded.sessionLineage);
    assert.deepEqual(migrated.counters, loaded.counters);
    assert.deepEqual(await readdir(workspace), before);
  } finally {
    await lease.release();
  }
});

for (const phase of ["allocating", "allocated"]) {
  test(`version-9 ${phase} ownership migrates unchanged without resource effects`, async (t) => {
    const { created, store, workspace } = await createFixture(t);
    await created.lease.release();
    const statePath = join(created.directoryPath, "state.json");
    const eventsPath = join(created.directoryPath, "events.jsonl");
    const legacy = JSON.parse(await readFile(statePath, "utf8"));
    legacy.schemaVersion = 9;
    delete legacy.providerPolicies;
    legacy.runtimeCompatibility.runStateVersion = 9;
    legacy.executionResource = {
      id: "55555555-5555-4555-8555-555555555555",
      hostname: "fixture-host",
      commandIdentity: "a".repeat(64),
      phase,
      root: { path: join(workspace, "storage"), device: "1", inode: "2" },
      directory: phase === "allocated" ? { device: "1", inode: "3" } : null,
    };
    const event = JSON.parse((await readFile(eventsPath, "utf8")).trim());
    event.schemaVersion = 9;
    event.state = legacy;
    await writeFile(statePath, JSON.stringify(legacy));
    await writeFile(eventsPath, `${JSON.stringify(event)}\n`);
    const original = await readFile(statePath, "utf8");
    const loaded = await store.loadRun(legacy.runId);
    assert.equal(loaded.schemaVersion, 9);
    assert.deepEqual(loaded.executionResource, legacy.executionResource);
    assert.equal(await readFile(statePath, "utf8"), original);
    const lease = await store.acquireRunLease(legacy.runId);
    try {
      const migrated = await store.migrateRun(
        lease,
        {
          pipelineState: loaded.pipelineState,
          pipelineStateVersion: loaded.pipelineStateVersion,
        },
        {
          activity: {
            actor: "runner",
            phase: "runtime",
            kind: "migrated",
            message: "Migrated acquisition ownership contract.",
          },
        },
      );
      assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
      assert.deepEqual(migrated.executionResource, legacy.executionResource);
      assert.deepEqual(migrated.counters, loaded.counters);
      assert.deepEqual(migrated.sessionLineage, loaded.sessionLineage);
      await assert.rejects(access(legacy.executionResource.root.path), {
        code: "ENOENT",
      });
      await assert.rejects(lease.release(), {
        code: "ERR_EXECUTION_PROCESS_ACTIVE",
      });
    } finally {
      // The fixture owns no filesystem allocation; retire its synthetic record.
      await store.recordExecutionResource(lease, null);
      await lease.release();
    }
  });
}

test("version-9 state cannot carry the version-10 acquiring phase", async (t) => {
  const { created, store, workspace } = await createFixture(t);
  const statePath = join(created.directoryPath, "state.json");
  const eventsPath = join(created.directoryPath, "events.jsonl");
  const legacy = JSON.parse(await readFile(statePath, "utf8"));
  legacy.schemaVersion = 9;
  delete legacy.providerPolicies;
  legacy.runtimeCompatibility.runStateVersion = 9;
  legacy.executionResource = {
    id: "55555555-5555-4555-8555-555555555555",
    hostname: "fixture-host",
    commandIdentity: "a".repeat(64),
    phase: "acquiring",
    root: { path: join(workspace, "storage"), device: "1", inode: "2" },
    directory: { device: "1", inode: "3" },
    owner: {
      pid: process.pid,
      processIdentity: {
        bootId: "55555555-5555-4555-8555-555555555555",
        startTicks: "1",
      },
    },
  };
  const event = JSON.parse((await readFile(eventsPath, "utf8")).trim());
  event.schemaVersion = 9;
  event.state = legacy;
  await writeFile(statePath, JSON.stringify(legacy));
  await writeFile(eventsPath, `${JSON.stringify(event)}\n`);
  await assert.rejects(store.loadRun(legacy.runId), {
    code: "ERR_INVALID_RUN_STATE",
  });
});

test("guarded agent retirement validates its settlement before publishing one event", async (t) => {
  const { created, store, workspace, stateRoot } = await createFixture(t);
  const {
    lease,
    directoryPath,
    state: { runId },
  } = created;
  const eventsPath = join(directoryPath, "events.jsonl");
  const turn = { role: "worker", phase: "clarify" };
  const started = await store.startAgentTurn(lease, turn, {
    activity: {
      actor: turn.role,
      phase: turn.phase,
      kind: "turn-started",
      message: "Worker turn started.",
    },
  });
  const patch = {
    pause: { reason: "workspace_changed" },
    pipelineState: {
      ...started.pipelineState,
      workflowState: "WAITING_FOR_USER",
    },
  };
  const finish = (options = { patch }, activeTurn = turn) =>
    store.finishAgentTurn(lease, activeTurn, options);
  async function reject(operation, expected) {
    const before = await readFile(eventsPath, "utf8");
    await assert.rejects(operation(), expected);
    assert.equal(await readFile(eventsPath, "utf8"), before);
  }
  for (const extra of [
    { ...patch, hashes: {} },
    Object.defineProperty({ ...patch }, "hashes", { value: {} }),
  ]) {
    await reject(() => finish({ patch: extra }), {
      code: "ERR_INVALID_AGENT_TURN",
    });
  }
  await reject(() => finish({ patch }, { ...turn, phase: "bootstrap" }), {
    code: "ERR_INVALID_AGENT_TURN",
  });
  await reject(() => finish({ patch: { pipelineState: null } }), {
    code: "ERR_INVALID_RUN_STATE",
  });
  const denied = new Error("Pipeline refused the settlement");
  await reject(
    () =>
      finish({
        patch,
        validate() {
          throw denied;
        },
      }),
    (cause) => cause === denied,
  );

  await store.recordExecutionProcess(lease, 4242);
  try {
    await reject(
      () =>
        finish(
          { patch: { pipelineState: null } },
          { ...turn, phase: "bootstrap" },
        ),
      {
        code: "ERR_EXECUTION_PROCESS_ACTIVE",
      },
    );
  } finally {
    await store.recordExecutionProcess(lease, null);
  }

  await store.recordExecutionResource(lease, {
    id: "55555555-5555-4555-8555-555555555555",
    hostname: "fixture-host",
    commandIdentity: "a".repeat(64),
    phase: "allocating",
    root: { path: join(workspace, "storage"), device: "1", inode: "2" },
    directory: null,
  });
  try {
    await reject(() => finish(), { code: "ERR_INVALID_AGENT_TURN" });
    const retired = await store.finishAgentTurn(lease, turn);
    assert.equal(retired.activeTurn, null);
    assert.equal(retired.pause, null);
    assert.deepEqual(retired.pipelineState, started.pipelineState);
    assert.equal(retired.executionResource.phase, "allocating");
  } finally {
    await store.recordExecutionResource(lease, null);
  }
  await store.startAgentTurn(lease, turn, {
    activity: {
      actor: turn.role,
      phase: turn.phase,
      kind: "turn-started",
      message: "Worker turn started.",
    },
  });
  const observing = await store.startObservationAttempt(lease, {
    role: "worker",
    checkpoint: "clarify:read-only:0",
  });
  const activity = {
    actor: "runner",
    phase: "workflow",
    kind: "failed",
    message: "Synthetic checkpoint settled.",
  };
  const retired = await finish({
    patch,
    activity,
    validate(next, prior) {
      assert.deepEqual(prior, observing);
      assert.equal(next.activeTurn, null);
      assert.deepEqual(next.pause, patch.pause);
      assert.equal(next.observations.attempts.at(-1).status, "interrupted");
    },
  });
  assert.equal(retired.revision, observing.revision + 1);
  const replay = await createRunStore({ stateRoot }).loadRunHistory(runId);
  assert.deepEqual(replay.run, retired);
  assert.deepEqual(replay.events.at(-1).activity, activity);
});

test("pending operator stops take precedence over a patched retirement", async (t) => {
  const { created, store } = await createFixture(t);
  const {
    lease,
    directoryPath,
    state: { runId },
  } = created;
  const turn = { role: "worker", phase: "clarify" };
  const started = await store.startAgentTurn(lease, turn, {
    activity: {
      actor: turn.role,
      phase: turn.phase,
      kind: "turn-started",
      message: "Worker turn started.",
    },
  });
  const owned = await store.recordExecutionProcess(lease, 4242);
  try {
    await store.requestOperatorStop({
      runId,
      kind: "pause_requested",
      expectedRevision: owned.revision,
      idempotencyKey: "retirement-stop",
    });
    const eventsPath = join(directoryPath, "events.jsonl");
    const before = await readFile(eventsPath, "utf8");
    await assert.rejects(
      store.finishAgentTurn(
        lease,
        { ...turn, phase: "bootstrap" },
        {
          patch: { pipelineState: null },
        },
      ),
      { code: "ERR_STOP_RECONCILIATION_REQUIRED" },
    );
    assert.equal(await readFile(eventsPath, "utf8"), before);
    assert.deepEqual(
      (await store.loadRun(runId)).activeTurn,
      started.activeTurn,
    );
  } finally {
    await store.recordExecutionProcess(lease, null);
    await store.settleCheckpoint(lease, (current) =>
      stopSettlement(current, {
        pipelineState: started.pipelineState,
        pause: null,
        activeTurn: null,
      }),
    );
  }
});

test("audit version-10 pauses replay and migrate through the version-28 envelope", async (t) => {
  const { store, projectPath, taskPath } = await createFixture(t);
  for (const [workflowState, pause] of [
    [
      "WAITING_FOR_USER",
      { reason: "workspace_changed", resumeState: "CLARIFY" },
    ],
    [
      "FAILED",
      { reason: "internal_failure", code: "ERR_WORKSPACE_SNAPSHOT_RACE" },
    ],
  ]) {
    const { state, directoryPath, lease } = await store.createRun({
      ...runInput(projectPath, taskPath),
      pipelineId: "audit",
      pipelineStateVersion: 10,
      roles: { auditor: { backend: "codex" }, reviewer: { backend: "codex" } },
      pipelineState: { ...createAuditState(), workflowState },
      pause,
    });
    await lease.release();
    const eventsPath = join(directoryPath, "events.jsonl");
    const statePath = join(directoryPath, "state.json");
    const predecessor = {
      ...state,
      schemaVersion: 28,
      runtimeCompatibility: {
        ...state.runtimeCompatibility,
        runStateVersion: 28,
      },
    };
    const event = JSON.parse((await readFile(eventsPath, "utf8")).trim());
    const prefix = `${JSON.stringify({ ...event, schemaVersion: 28, state: predecessor })}\n`;
    await writeFile(eventsPath, prefix);
    await writeFile(statePath, JSON.stringify(predecessor));
    const loaded = await store.loadRun(state.runId);
    assert.deepEqual(loaded, predecessor);
    const migratedState = migratePipelineState(
      loaded,
      auditPipeline.stateVersion,
    );
    const locked = await store.acquireRunLease(state.runId);
    try {
      const migrated = await store.migrateRun(
        locked,
        {
          pipelineState: migratedState,
          pipelineStateVersion: auditPipeline.stateVersion,
        },
        {
          activity: {
            actor: "runner",
            phase: "runtime",
            kind: "migrated",
            message: "Migrated the audit checkpoint.",
          },
        },
      );
      assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
      assert.equal(
        migrated.runtimeCompatibility.runStateVersion,
        RUN_STATE_SCHEMA_VERSION,
      );
      assert.equal(migrated.pipelineStateVersion, auditPipeline.stateVersion);
      assert.deepEqual(migrated.pipelineState, loaded.pipelineState);
      assert.deepEqual(migrated.pause, pause);
      auditPipeline.workflow.validateRun(migrated);
      assert.ok((await readFile(eventsPath, "utf8")).startsWith(prefix));
    } finally {
      await locked.release();
    }
  }
});

test("envelope 29 migrates by identity with a saved audit snapshot-race pause", async (t) => {
  const { store, projectPath, stateRoot, taskPath } = await createFixture(t);
  const pause = {
    reason: "workspace_changed",
    resumeState: "CLARIFY",
    code: "ERR_WORKSPACE_SNAPSHOT_RACE",
    auditSnapshotRace: {
      guard: "audit-workflow",
      checkpoint: "audit-pre-turn-baseline",
    },
  };
  const { state, directoryPath, lease } = await store.createRun({
    ...runInput(projectPath, taskPath),
    pipelineId: "audit",
    pipelineStateVersion: auditPipeline.stateVersion,
    roles: { auditor: { backend: "codex" }, reviewer: { backend: "codex" } },
    pipelineState: { ...createAuditState(), workflowState: "WAITING_FOR_USER" },
    pause,
  });
  await lease.release();
  const eventsPath = join(directoryPath, "events.jsonl");
  const statePath = join(directoryPath, "state.json");
  const event = JSON.parse(await readFile(eventsPath, "utf8"));
  const predecessor = {
    ...state,
    schemaVersion: 29,
    pipelineStateVersion: 11,
    runtimeCompatibility: {
      ...state.runtimeCompatibility,
      runStateVersion: 29,
    },
  };
  const prefix = `${JSON.stringify({ ...event, schemaVersion: 29, state: predecessor })}\n`;
  await writeFile(eventsPath, prefix);
  await writeFile(statePath, JSON.stringify(predecessor));
  assert.deepEqual(await store.loadRun(state.runId), predecessor);
  const locked = await store.acquireRunLease(state.runId);
  try {
    const migrated = await store.migrateRun(
      locked,
      {
        pipelineState: auditPipeline.migrations[11](predecessor),
        pipelineStateVersion: state.pipelineStateVersion,
      },
      {
        activity: {
          actor: "runner",
          phase: "runtime",
          kind: "migrated",
          message:
            "Migrated the envelope without changing the saved audit pause.",
        },
      },
    );
    assert.equal(
      migrated.runtimeCompatibility.runStateVersion,
      RUN_STATE_SCHEMA_VERSION,
    );
    assert.equal(migrated.pipelineStateVersion, state.pipelineStateVersion);
    assert.deepEqual(migrated.pause, pause);
    assert.deepEqual(migrated.pipelineState, state.pipelineState);
    assert.ok((await readFile(eventsPath, "utf8")).startsWith(prefix));
    await writeFile(statePath, JSON.stringify(predecessor));
    const cold = createRunStore({ stateRoot });
    assert.deepEqual(await cold.loadRun(state.runId), migrated);
  } finally {
    await locked.release();
  }
});

test("guarded failed settlement validates its carried observation before append", async (t) => {
  const {
    store,
    created: { lease, directoryPath, state },
    stateRoot,
  } = await createFixture(t, { storeOptions: workerLoss });
  const turn = { role: "worker", phase: "implement" };
  const checkpoint = "implement:workspace-write:commit:1";
  const started = await store.startAgentTurn(lease, turn, {
    pipelineState: { ...state.pipelineState, workflowState: "IMPLEMENT" },
    activity: {
      actor: turn.role,
      phase: turn.phase,
      kind: "turn-started",
      message: "Worker started.",
    },
    writableLossCheckpoint: checkpoint,
  });
  const attempted = await store.startObservationAttempt(lease, {
    role: turn.role,
    checkpoint,
  });
  const writableTurnLoss = {
    attemptId: attempted.revision,
    turnStartRevision: started.revision,
    role: turn.role,
    access: "workspace-write",
    checkpoint,
    failure: {
      failureClass: "app_server_stdin_fault",
      checkpoint: "turn",
      outcome: "ambiguous",
      effect: "possible",
      retry: "terminal",
    },
  };
  const eventsPath = join(directoryPath, "events.jsonl");
  const prefix = await readFile(eventsPath, "utf8");
  const patch = {
    pipelineState: {
      ...attempted.pipelineState,
      workflowState: "FAILED",
      writableResult: null,
    },
    activeTurn: null,
    pause: {
      reason: "internal_failure",
      code: "ERR_NATIVE_WRITABLE_TURN_LOST",
      diagnosticClass: writableTurnLoss.failure.failureClass,
    },
  };
  const settle = (options = {}) =>
    store.transitionRun(
      lease,
      patch,
      { expectedRevision: attempted.revision },
      {
        retireTurnObservation: true,
        writableTurnLoss,
        validate() {},
        ...options,
      },
    );
  await assert.rejects(
    settle({ writableTurnLoss: { ...writableTurnLoss, turnStartRevision: 1 } }),
    /observations are invalid/u,
  );
  await assert.rejects(
    settle({
      validate(next, prior) {
        assert.equal(next.activeTurn, null);
        assert.deepEqual(
          next.observations.attempts.at(-1).writableTurnLoss,
          writableTurnLoss,
        );
        assert.equal(prior.observations.attempts.at(-1).status, "active");
        throw new Error("test validator rejected candidate");
      },
    }),
    /test validator rejected candidate/u,
  );
  assert.equal(await readFile(eventsPath, "utf8"), prefix);
  const failed = await settle();
  const cold = createRunStore({ stateRoot, ...workerLoss });
  assert.deepEqual(await cold.loadRun(state.runId), failed);
  assert.equal(failed.revision, attempted.revision + 1);
  assert.equal(failed.observations.attempts.at(-1).status, "interrupted");
  assert.deepEqual(
    failed.observations.attempts.at(-1).writableTurnLoss,
    writableTurnLoss,
  );
});

test("separately retiring a durable writable loss leaves the authoritative attempt intact", async (t) => {
  const {
    store,
    created: { lease, state, directoryPath },
  } = await createFixture(t, { storeOptions: workerLoss });
  const turn = { role: "worker", phase: "implement" };
  const checkpoint = "implement:workspace-write:commit:1";
  const started = await store.startAgentTurn(lease, turn, {
    writableLossCheckpoint: checkpoint,
    activity: {
      actor: turn.role,
      phase: turn.phase,
      kind: "turn-started",
      message: "Worker started.",
    },
    pipelineState: { ...state.pipelineState, workflowState: "IMPLEMENT" },
  });
  const { revision: id } = await store.startObservationAttempt(lease, {
    role: turn.role,
    checkpoint,
  });
  const recorded = await store.recordObservationBatch(
    lease,
    { id, role: turn.role, checkpoint },
    [],
    {
      status: "failed",
      writableTurnLoss: {
        turnStartRevision: started.revision,
        attemptId: id,
        role: turn.role,
        access: "workspace-write",
        checkpoint,
        failure: {
          failureClass: "app_server_stdin_fault",
          checkpoint: "turn",
          outcome: "ambiguous",
          effect: "possible",
          retry: "terminal",
        },
      },
    },
  );
  const eventsPath = join(directoryPath, "events.jsonl");
  const prefix = await readFile(eventsPath, "utf8");
  await assert.rejects(store.finishAgentTurn(lease, turn), {
    code: "ERR_INVALID_EVENT_LOG",
  });
  assert.equal(await readFile(eventsPath, "utf8"), prefix);
  assert.deepEqual(await store.loadRun(state.runId), recorded);
});

test("registered writable-loss authority binds only the exact writable checkpoint", async (t) => {
  const { projectPath, taskPath, stateRoot } = await createFixture(t);
  const store = createRegistryRunStore({ stateRoot });
  // Bypasses pipeline authority to append history that replay must refuse.
  const permissive = createRunStore({
    stateRoot,
    allowsWritableTurnLoss: () => true,
  });
  const reservation = (phase, budgetExhausted = false) => ({
    stage: "invoking",
    phase,
    step: 1,
    budgetExhausted,
  });
  const implement = {
    role: "worker",
    phase: "implement",
    checkpoint: "commit:1",
    state: { writableResult: reservation("IMPLEMENT") },
  };
  const checkAndFix = {
    role: "worker",
    phase: "check-and-fix",
    checkpoint: "lazy-commit:1",
    state: { workflowState: "CHECK_AND_FIX", settings: { mode: "lazy" } },
  };
  for (const [label, scenario, accepted] of [
    ["implementation", implement, true],
    ["reviewer", { ...implement, role: "reviewer" }, false],
    ["polishing", { ...implement, pipelineId: "polishing" }, false],
    [
      "exhausted rework",
      {
        ...implement,
        fixRounds: 1,
        state: { ...implement.state, implementationDirection: "Rework." },
      },
      false,
    ],
    [
      "waiting reservation",
      {
        ...implement,
        state: { ...implement.state, workflowState: "WAITING_FOR_USER" },
      },
      false,
    ],
    [
      "exhausted resolution",
      {
        ...implement,
        phase: "resolve-findings",
        state: {
          workflowState: "RESOLVE_FINDINGS",
          writableResult: reservation("RESOLVE_FINDINGS", true),
        },
      },
      false,
    ],
    [
      "finalization",
      { ...implement, phase: "finalize", state: { workflowState: "FINALIZE" } },
      true,
    ],
    [
      "finalization correction",
      {
        ...implement,
        phase: "finalize",
        state: {
          workflowState: "FINALIZE",
          pendingFinalizationCorrection: { step: 1 },
        },
      },
      false,
    ],
    ["check and fix", checkAndFix, true],
    ["exhausted check and fix", { ...checkAndFix, fixRounds: 1 }, false],
    [
      "clean confirmation",
      {
        ...implement,
        phase: "clean-confirm",
        checkpoint: "primary:1",
        state: { workflowState: "CLEAN_CONFIRM" },
      },
      false,
    ],
  ]) {
    await t.test(label, async () => {
      const { pipelineId = "plan-execution", role, phase } = scenario;
      const input = runInput(projectPath, taskPath);
      const { state: created, lease } = await store.createRun({
        ...input,
        pipelineId,
        counters: { fixRounds: scenario.fixRounds ?? 0 },
      });
      const start = (owner, ownerLease) =>
        owner.startAgentTurn(
          ownerLease,
          { role, phase },
          {
            writableLossCheckpoint: `${phase}:workspace-write:${scenario.checkpoint}`,
            pipelineState: {
              ...input.pipelineState,
              workflowState: "IMPLEMENT",
              currentStep: 1,
              writableResult: null,
              implementationDirection: null,
              pendingFinalizationCorrection: null,
              pendingLazyCorrection: null,
              availabilityCorrectionCharged: false,
              additionalFixRounds: 0,
              ...scenario.state,
              settings: { maxFixRoundsPerStep: 1, ...scenario.state.settings },
            },
            activity: {
              actor: role,
              phase,
              kind: "turn-started",
              message: "Started.",
            },
          },
        );
      try {
        if (accepted) await start(store, lease);
        else
          await assert.rejects(start(store, lease), {
            code: "ERR_INVALID_EVENT_LOG",
          });
      } finally {
        await lease.release();
      }
      const reader = () =>
        createRegistryRunStore({ stateRoot }).loadRun(created.runId);
      if (accepted) {
        assert.equal((await reader()).activeTurn.phase, phase);
        return;
      }
      const forged = await permissive.acquireRunLease(created.runId);
      try {
        await start(permissive, forged);
      } finally {
        await forged.release();
      }
      await assert.rejects(reader(), { code: "ERR_INVALID_EVENT_LOG" });
    });
  }
});

test("an audit race from a newer runtime or pipeline is refused before writing", async (t) => {
  const { projectPath, taskPath, store, stateRoot } = await createFixture(t);
  const configurationPath = join(projectPath, "project.json");
  const configuration = parseRunnerConfiguration('{"schemaVersion":1}');
  await writeFile(configurationPath, '{"schemaVersion":1}\n');
  const { protection } = await loadProjectConfiguration({
    configurationPath,
    projectPath,
    runnerConfiguration: configuration,
    workspaceKind: "directory",
    inspectPath: createWorkspaceService().inspectPath,
  });
  const pause = {
    reason: "workspace_changed",
    resumeState: "CLARIFY",
    code: "ERR_WORKSPACE_SNAPSHOT_RACE",
    auditSnapshotRace: {
      guard: "audit-workflow",
      checkpoint: "audit-pre-turn-baseline",
    },
  };
  const { state, directoryPath, lease } = await store.createRun({
    ...runInput(projectPath, taskPath),
    pipelineId: "audit",
    pipelineStateVersion: auditPipeline.stateVersion,
    roles: { auditor: { backend: "codex" }, reviewer: { backend: "codex" } },
    projectConfigurationProtection: protection,
    pipelineState: { ...createAuditState(), workflowState: "WAITING_FOR_USER" },
    pause,
  });
  await lease.release();
  const eventsPath = join(directoryPath, "events.jsonl");
  const statePath = join(directoryPath, "state.json");
  const event = JSON.parse((await readFile(eventsPath, "utf8")).trim());
  await writeFile(
    configurationPath,
    '{"schemaVersion":1,"defaultModel":"changed"}\n',
  );
  const { runId, revision: expectedRevision } = state;
  for (const code of [
    "ERR_RUNTIME_VERSION_SKEW",
    "ERR_PIPELINE_VERSION_SKEW",
  ]) {
    const runtimeSkew = code === "ERR_RUNTIME_VERSION_SKEW";
    const ahead = structuredClone(state);
    if (runtimeSkew) {
      ahead.schemaVersion++;
      ahead.runtimeCompatibility.runStateVersion = ahead.schemaVersion;
    } else {
      ahead.pipelineStateVersion++;
    }
    const stateBytes = `${JSON.stringify(ahead)}\n`;
    const eventBytes = `${JSON.stringify({
      ...event,
      schemaVersion: ahead.schemaVersion,
      state: ahead,
    })}\n`;
    await writeFile(statePath, stateBytes);
    await writeFile(eventsPath, eventBytes);
    const cold = createRunStore({ stateRoot });
    const runner = createRunner({
      runStore: cold,
      loadConfiguration: async () => configuration,
    });
    if (runtimeSkew) {
      await assert.rejects(cold.loadRun(runId), { code });
      await assert.rejects(
        cold.requestOperatorStop({
          runId,
          expectedRevision,
          kind: "pause_requested",
          idempotencyKey: "skew-stop",
        }),
        { code },
      );
    }
    await assert.rejects(runner.status(runId), { code });
    await assert.rejects(runner.resume({ runId, action: null }), { code });
    assert.equal(await readFile(statePath, "utf8"), stateBytes);
    assert.equal(await readFile(eventsPath, "utf8"), eventBytes);
  }
});

const resourceClaim = {
  bootId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
  fileSystem: "tmpfs",
};

function claudeAllocation(root) {
  return {
    id: "55555555-5555-4555-8555-555555555555",
    hostname: "fixture-host",
    commandIdentity: CLAUDE_STORAGE_IDENTITY,
    phase: "allocating",
    root: { path: root, device: "1", inode: "2" },
    directory: null,
    provenance: resourceClaim,
  };
}

test("only envelope 35 Claude resources accept an exact stamped claim", () => {
  const intent = claudeAllocation("/fixture");
  const provenance = { ...resourceClaim, attemptId: 3, turnStartRevision: 2 };
  const resource = { ...intent, provenance };
  assert.deepEqual(normalizeExecutionResource(resource), resource);
  for (const invalid of [
    resourceClaim,
    { ...provenance, extra: true },
    { ...provenance, fileSystem: "ext4" },
    { ...provenance, bootId: "unknown" },
    { ...provenance, attemptId: 0 },
    { ...provenance, turnStartRevision: Number.MAX_SAFE_INTEGER + 1 },
  ]) {
    assert.throws(
      () => normalizeExecutionResource({ ...resource, provenance: invalid }),
      { code: "ERR_INVALID_RUN_STATE" },
    );
  }
  assert.throws(() => normalizeExecutionResource(resource, 34), {
    code: "ERR_INVALID_RUN_STATE",
  });
  assert.throws(
    () =>
      normalizeExecutionResource({
        ...resource,
        commandIdentity: "a".repeat(64),
      }),
    { code: "ERR_INVALID_RUN_STATE" },
  );
});

test("Claude provenance rejects hidden keys and keeps the first validated reads", () => {
  const intent = claudeAllocation("/fixture");
  for (const allocationClaim of [true, false]) {
    const provenance = allocationClaim
      ? resourceClaim
      : { ...resourceClaim, attemptId: 3, turnStartRevision: 2 };
    const normalize = (resource) =>
      normalizeExecutionResource(resource, RUN_STATE_SCHEMA_VERSION, {
        allocationClaim,
      });
    for (const extra of ["hidden", Symbol("extra")]) {
      assert.throws(
        () =>
          normalize({
            ...intent,
            provenance: Object.defineProperty({ ...provenance }, extra, {
              value: true,
            }),
          }),
        { code: "ERR_INVALID_RUN_STATE" },
      );
    }

    let fileSystemReads = 0;
    const changingClaim = {
      ...provenance,
      get fileSystem() {
        return ++fileSystemReads === 1 ? "tmpfs" : "ext4";
      },
    };
    assert.deepEqual(normalize({ ...intent, provenance: changingClaim }), {
      ...intent,
      provenance,
    });
    assert.equal(fileSystemReads, 1);

    let claimReads = 0;
    assert.deepEqual(
      normalize({
        ...intent,
        get provenance() {
          return ++claimReads === 1
            ? provenance
            : { ...provenance, fileSystem: "ext4" };
        },
      }),
      { ...intent, provenance },
    );
    assert.equal(claimReads, 1);
  }
});

test("binds Claude allocation claims to the read-only request's own attempt", async (t) => {
  const { store, workspace, projectPath, taskPath, stateRoot } =
    await createFixture(t);
  for (const [pipelineId, role, checkpoint, readOnly, orphaned] of [
    ["plan-authoring", "planner", "clarify:read-only:0", true, false],
    ["audit", "auditor", "audit:clarify:read-only:0", true, false],
    ["init", "planner", "init:planner:CLARIFY:0", true, false],
    ["plan-authoring", "planner", "clarify:read-only:0", false, false],
    ["init", "planner", "init:planner:CLARIFY:0", true, true],
  ]) {
    await t.test(
      `${pipelineId}, readOnly=${readOnly}, orphaned=${orphaned}`,
      async () => {
        const { state, lease } = await store.createRun({
          pipelineId,
          pipelineStateVersion: 1,
          projectPath,
          taskPath,
          roles: { [role]: { backend: "claude" } },
          pipelineState: { workflowState: "CLARIFY" },
        });
        const turn = { role, phase: "clarify" };
        const start = () =>
          store.startAgentTurn(lease, turn, {
            activity: {
              actor: role,
              phase: turn.phase,
              kind: "turn-started",
              message: "Role started.",
            },
          });
        const started = await start();
        const attempted = await store.startObservationAttempt(lease, {
          role,
          checkpoint,
        });
        if (orphaned) await start();
        const intent = claudeAllocation(join(workspace, "storage"));
        const allocated = {
          ...intent,
          phase: "allocated",
          directory: { device: "1", inode: "3" },
        };
        const expected =
          readOnly && !orphaned
            ? {
                ...resourceClaim,
                attemptId: attempted.revision,
                turnStartRevision: started.revision,
              }
            : undefined;
        try {
          await assert.rejects(
            store.recordExecutionResource(
              lease,
              {
                ...intent,
                provenance: { ...resourceClaim, attemptId: attempted.revision },
              },
              { readOnly },
            ),
            { code: "ERR_INVALID_RUN_STATE" },
          );
          const recorded = await store.recordExecutionResource(lease, intent, {
            readOnly,
          });
          assert.deepEqual(recorded.executionResource.provenance, expected);
          if (expected !== undefined) {
            const { provenance: _claim, ...missingClaim } = allocated;
            for (const invalid of [
              missingClaim,
              {
                ...allocated,
                provenance: {
                  ...resourceClaim,
                  bootId: "aaaaaaaa-bbbb-cccc-dddd-ffffffffffff",
                },
              },
            ]) {
              await assert.rejects(
                store.recordExecutionResource(lease, invalid, { readOnly }),
                {
                  code: "ERR_EXECUTION_RESOURCE_ACTIVE",
                },
              );
              assert.deepEqual(await store.loadRun(state.runId), recorded);
            }
          }
          const completed = await store.recordExecutionResource(
            lease,
            allocated,
            { readOnly },
          );
          assert.deepEqual(completed.executionResource.provenance, expected);
          assert.deepEqual(
            await createRunStore({ stateRoot }).loadRun(state.runId),
            completed,
          );
        } finally {
          await store.recordExecutionResource(lease, null);
          await lease.release();
        }
      },
    );
  }
});

const nextBoot = "11111111-2222-3333-4444-555555555555";

async function volatileAbsenceFixture(t) {
  let bootId = resourceClaim.bootId;
  let now = Date.parse("2025-01-01T00:00:00.000Z");
  const processIdentity = async (pid) =>
    bootId === null ? null : { bootId, startTicks: String(pid) };
  const storeOptions = {
    clock: () => new Date(now),
    hostName: "fixture-host",
    processIdentity,
  };
  const { created, store, stateRoot, workspace } = await createFixture(t, {
    storeOptions,
    makeStore: createRegistryRunStore,
    makeInput: (projectPath, taskPath) => ({
      pipelineId: planAuthoringPipeline.id,
      pipelineStateVersion: planAuthoringPipeline.stateVersion,
      projectPath,
      taskPath,
      roles: { planner: { backend: "claude" } },
      hashes: { clarifications: "a".repeat(64) },
      pipelineState: createPlanAuthoringState(),
    }),
  });
  const {
    lease,
    directoryPath,
    state: { runId },
  } = created;
  const load = () => store.loadRun(runId);
  const eventsPath = join(directoryPath, "events.jsonl");
  const journal = () => readFile(eventsPath, "utf8");
  const role = "planner";
  const checkpoint = "clarify:read-only:0";
  const intent = claudeAllocation(join(workspace, "storage"));
  const observe = () =>
    store.startObservationAttempt(lease, { role, checkpoint });
  const transition = (activity, patch = {}) =>
    store.transitionRun(lease, patch, { activity });
  return {
    lease,
    load,
    journal,
    store,
    runId,
    cold: () => createRegistryRunStore({ stateRoot, ...storeOptions }),
    reboot(boot = nextBoot) {
      bootId = boot;
    },
    async open(blocker) {
      let state = await load();
      if (blocker === "availability") {
        state = await store.scheduleAvailabilityRetry(lease, {
          role,
          checkpoint,
          reason: "temporarily_overloaded",
          contentFingerprint: "b".repeat(64),
          expectedRevision: state.revision,
        });
        now = Date.parse(state.availabilityRetry.nextRetryAt);
        await transition(
          availabilityActivity(state.availabilityRetry, "retry-started"),
        );
      } else if (blocker === "append") {
        await transition(null, {
          pipelineState: {
            ...state.pipelineState,
            pendingClarificationAppend: {
              kind: "questions",
              questions: [
                {
                  question: "Which behavior applies?",
                  whyItMatters: "Both are available.",
                },
              ],
              decision: null,
              number: 1,
              expectedHash: state.hashes.clarifications,
              resultHash: "c".repeat(64),
              checkpoint: {
                workflowState: "CLARIFY",
                fingerprint: appendCheckpointFingerprint(state, "CLARIFY"),
                arbitrationUsed: false,
              },
            },
          },
        });
      }
      await store.startAgentTurn(
        lease,
        { role, phase: "clarify" },
        {
          activity: {
            actor: role,
            phase: "clarify",
            kind: "turn-started",
            message: "Planner started.",
          },
        },
      );
      return observe();
    },
    observe,
    async extend() {
      const { observations } = await load();
      return store.recordObservationBatch(
        lease,
        { id: observations.attempts.at(-1).id, role, checkpoint },
        [],
        { incomplete: true },
      );
    },
    async allocate() {
      await store.recordExecutionResource(lease, intent, { readOnly: true });
      return store.recordExecutionResource(lease, {
        ...intent,
        phase: "allocated",
        directory: { device: "1", inode: "3" },
      });
    },
    start: () => store.recordExecutionProcess(lease, 41001),
    stop: () => store.recordExecutionProcess(lease, null),
    stopRequest: async () =>
      store.requestOperatorStop({
        runId,
        kind: "pause_requested",
        expectedRevision: (await load()).revision,
        idempotencyKey: "pause-recovery",
      }),
    async admit(id = "66666666-6666-4666-8666-666666666666") {
      const dispatch = { id, expectedRevision: (await load()).revision };
      await store.recordRecoveryDispatch(lease, dispatch);
      return dispatch;
    },
    transition,
    async addObservationDrift(attemptRevision) {
      const events = (await journal())
        .trimEnd()
        .split("\n")
        .map((line) => JSON.parse(line));
      for (const event of events)
        if (event.revision >= attemptRevision)
          event.state.counters = { ...event.state.counters, fixture: 1 };
      await writeFile(
        eventsPath,
        `${events.map((event) => JSON.stringify(event)).join("\n")}\n`,
      );
      await writeFile(
        join(directoryPath, "state.json"),
        `${JSON.stringify(events.at(-1).state)}\n`,
      );
    },
  };
}

const replacementDispatchId = "77777777-7777-4777-8777-777777777777";

test("volatile absence clears a certified retirement and cold-replays the journal", async (t) => {
  for (const mode of ["supplied", "journal-only", "detached", "superseded"]) {
    await t.test(mode, async (t) => {
      const f = await volatileAbsenceFixture(t);
      await f.open();
      const { executionResource } = await f.allocate();
      const { executionProcess } = await f.start();
      await f.extend();
      let dispatch = null;
      if (mode === "detached" || mode === "superseded")
        dispatch = await f.admit();
      if (mode === "superseded")
        dispatch = await f.admit(replacementDispatchId);
      const stopped = await f.stop();
      f.reboot();
      const before = await f.journal();
      const candidate = await f.store.assessVolatileAbsence(f.lease, {
        retired: mode === "journal-only" ? null : executionProcess,
        dispatch,
      });
      assert.deepEqual(candidate, {
        kind: "candidate",
        revision: stopped.revision,
        resource: executionResource,
        retired: executionProcess,
      });
      assert.equal(await f.journal(), before);
      let calls = 0;
      const cleared = await f.store.clearAbsentExecutionResource(
        f.lease,
        { ...candidate, dispatch },
        async () => {
          calls++;
          assert.equal(await f.journal(), before);
          return "absent";
        },
      );
      assert.equal(calls, 1);
      assert.equal(cleared.revision, stopped.revision + 1);
      assert.equal(cleared.executionResource, null);
      await f.lease.release();
      const cold = await f.cold().loadRunHistory(f.runId);
      assert.deepEqual(cold.run, cleared);
      assert.equal(cold.events.at(-1).activity.kind, "resource-cleaned");
    });
  }
});

test(
  "volatile absence refuses an unproven history without touching custody",
  { concurrency: 4 },
  async (t) => {
    const faults = [
      "unavailable boot",
      "same boot",
      "process boot differs from provenance",
      "different retirement",
      "inspection-only retirement fields",
      "no retirement",
      "start before allocation",
      "second process",
      "observation drift",
      "ready receipt",
      "non-preparation between admissions",
      "unbound dispatch",
      "cleanup pending",
      "attempt mismatch",
    ];
    const checks = faults.map((fault) =>
      t.test(fault, async (t) => {
        const f = await volatileAbsenceFixture(t);
        const attempt = await f.open();
        if (fault !== "start before allocation") await f.allocate();
        let retired = null;
        let dispatch = null;
        if (fault !== "no retirement") {
          if (fault === "process boot differs from provenance")
            f.reboot("99999999-8888-7777-6666-555555555555");
          ({ executionProcess: retired } = await f.start());
          if (
            [
              "ready receipt",
              "non-preparation between admissions",
              "unbound dispatch",
            ].includes(fault)
          )
            dispatch = await f.admit();
          if (fault === "non-preparation between admissions") {
            await f.extend();
            dispatch = await f.admit(replacementDispatchId);
          }
          await f.stop();
        }
        switch (fault) {
          case "different retirement":
            retired = { ...retired, pid: retired.pid + 1 };
            break;
          case "inspection-only retirement fields":
            retired = { ...retired, status: "dead", previousBoot: true };
            break;
          case "start before allocation":
            await f.allocate();
            break;
          case "second process":
            await f.start();
            await f.stop();
            break;
          case "observation drift":
            await f.addObservationDrift(attempt.revision);
            break;
          case "ready receipt":
            await f.transition(dispatchActivity(dispatch, true));
            dispatch = await f.admit(replacementDispatchId);
            break;
          case "unbound dispatch":
            dispatch = null;
            break;
          case "cleanup pending":
            await f.transition({
              actor: "runner",
              phase: "environment",
              kind: "cleanup-pending",
              message: "Execution storage remains pending.",
            });
            break;
          case "attempt mismatch":
            await f.observe();
            break;
        }
        if (fault !== "same boot")
          f.reboot(fault === "unavailable boot" ? null : nextBoot);
        const before = await f.journal();
        const state = await f.load();
        assert.equal(
          await f.store.assessVolatileAbsence(f.lease, { retired, dispatch }),
          null,
        );
        await assert.rejects(
          f.store.clearAbsentExecutionResource(
            f.lease,
            {
              revision: state.revision,
              resource: state.executionResource,
              retired,
              dispatch,
            },
            assert.fail,
          ),
          { code: "ERR_EXECUTION_RESOURCE_ACTIVE" },
        );
        assert.equal(await f.journal(), before);
        assert.deepEqual(await f.load(), state);
      }),
    );
    await Promise.all(checks);
  },
);

test("volatile absence refuses blockers that predate the attempt", async (t) => {
  for (const blocker of ["availability", "append"]) {
    await t.test(blocker, async (t) => {
      const f = await volatileAbsenceFixture(t);
      await f.open(blocker);
      await f.allocate();
      await f.start();
      const retired = await f.stop();
      f.reboot();
      const before = await f.journal();
      assert.equal(await f.store.assessVolatileAbsence(f.lease), null);
      await assert.rejects(
        f.store.clearAbsentExecutionResource(
          f.lease,
          { revision: retired.revision, resource: retired.executionResource },
          assert.fail,
        ),
        { code: "ERR_EXECUTION_RESOURCE_ACTIVE" },
      );
      assert.equal(await f.journal(), before);
    });
  }
});

test("volatile absence refuses retained writable-loss and scratch metadata", async (t) => {
  const f = await volatileAbsenceFixture(t);
  await f.open();
  await f.allocate();
  await f.start();
  await f.stop();
  f.reboot();
  const { run: state, ...history } = await f.store.loadRunHistory(f.runId, {
    stream: true,
    includeMigrationProof: true,
  });
  assert.equal(
    (await f.store.assessVolatileAbsence(f.lease)).kind,
    "candidate",
  );
  // Journal continuity restricts new attempts and resource transitions while
  // these proofs are retained. Exercise the certificate's metadata guard on
  // an otherwise qualifying prefix from the real store.
  for (const field of [
    "pendingRetainedWritableLoss",
    "retainedScratchFailure",
  ]) {
    assert.equal(
      await certifyVolatileAbsence(
        { ...history, state, [field]: { retained: true } },
        {},
        nextBoot,
        () => true,
      ),
      null,
    );
  }
});

test("volatile absence clear requires the same revision and exact confirmation", async (t) => {
  const f = await volatileAbsenceFixture(t);
  await f.open();
  await f.allocate();
  await f.start();
  await f.stop();
  f.reboot();
  const candidate = await f.store.assessVolatileAbsence(f.lease);
  assert.equal(candidate.kind, "candidate");
  const before = await f.journal();
  for (const confirm of [undefined, "absent", () => "present"]) {
    await assert.rejects(
      f.store.clearAbsentExecutionResource(f.lease, candidate, confirm),
      { code: "ERR_EXECUTION_RESOURCE_ACTIVE" },
    );
  }
  await assert.rejects(
    f.store.clearAbsentExecutionResource(f.lease, candidate, () => {
      throw new Error("Confirmation failed.");
    }),
    /Confirmation failed/u,
  );
  await assert.rejects(
    f.store.clearAbsentExecutionResource(
      f.lease,
      {
        ...candidate,
        resource: {
          ...candidate.resource,
          directory: { device: "1", inode: "7" },
        },
      },
      assert.fail,
    ),
    { code: "ERR_EXECUTION_RESOURCE_ACTIVE" },
  );
  assert.equal(await f.journal(), before);

  const changed = await f.extend();
  assert.equal(
    (await f.store.assessVolatileAbsence(f.lease)).kind,
    "candidate",
  );
  const edited = await f.journal();
  await assert.rejects(
    f.store.clearAbsentExecutionResource(f.lease, candidate, assert.fail),
    { code: "ERR_RUN_REVISION_CHANGED" },
  );
  assert.equal(await f.journal(), edited);

  const current = await f.store.assessVolatileAbsence(f.lease);
  await f.stopRequest();
  const stopped = await f.journal();
  assert.deepEqual(await f.store.assessVolatileAbsence(f.lease), {
    kind: "stop",
  });
  await assert.rejects(
    f.store.clearAbsentExecutionResource(f.lease, current, assert.fail),
    { code: "ERR_STOP_RECONCILIATION_REQUIRED" },
  );
  assert.equal(await f.journal(), stopped);
  const replayed = await f.cold().loadRun(f.runId);
  assert.deepEqual(replayed.executionResource, changed.executionResource);
  assert.equal(replayed.stopRequest.kind, "pause_requested");
});

function atEnvelope(
  state,
  schemaVersion,
  pipelineStateVersion = state.pipelineStateVersion,
) {
  const version = { pipelineId: state.pipelineId, pipelineStateVersion };
  return {
    ...state,
    schemaVersion,
    pipelineStateVersion,
    runtimeCompatibility: {
      ...runRuntimeCompatibility(version),
      runStateVersion: schemaVersion,
    },
  };
}

test("envelope 30 writable loss proof survives an identity migration and cold journal replay", async (t) => {
  const { projectPath, taskPath, stateRoot } = await createFixture(t);
  // The registered descriptor authorizes this exact finalization checkpoint.
  const store = createRegistryRunStore({ stateRoot });
  const input = runInput(projectPath, taskPath);
  const { state, directoryPath, lease } = await store.createRun({
    ...input,
    pipelineId: "plan-execution",
  });
  t.after(() => lease.release().catch(() => {}));
  const turn = { role: "worker", phase: "finalize" };
  const checkpoint = "finalize:workspace-write:commit:1";
  const started = await store.startAgentTurn(lease, turn, {
    writableLossCheckpoint: checkpoint,
    activity: {
      actor: turn.role,
      phase: turn.phase,
      kind: "turn-started",
      message: "Worker started.",
    },
    pipelineState: {
      ...input.pipelineState,
      workflowState: "FINALIZE",
      currentStep: 1,
      pendingFinalizationCorrection: null,
    },
  });
  const attempted = await store.startObservationAttempt(lease, {
    role: turn.role,
    checkpoint,
  });
  const proof = {
    turnStartRevision: started.revision,
    attemptId: attempted.revision,
    role: turn.role,
    access: "workspace-write",
    checkpoint,
    failure: {
      failureClass: "app_server_stdin_fault",
      checkpoint: "turn",
      outcome: "ambiguous",
      effect: "possible",
      retry: "terminal",
    },
  };
  const recorded = await store.recordObservationBatch(
    lease,
    { id: attempted.revision, role: turn.role, checkpoint },
    [],
    { status: "failed", writableTurnLoss: proof },
  );
  const eventsPath = join(directoryPath, "events.jsonl");
  const statePath = join(directoryPath, "state.json");
  const prefix = `${(await readFile(eventsPath, "utf8"))
    .trimEnd()
    .split("\n")
    .map(JSON.parse)
    .map((event) =>
      JSON.stringify({
        ...event,
        schemaVersion: 30,
        state: atEnvelope(event.state, 30),
      }),
    )
    .join("\n")}\n`;
  const predecessor = atEnvelope(recorded, 30);
  await writeFile(eventsPath, prefix);
  await writeFile(statePath, JSON.stringify(predecessor));
  assert.deepEqual(await store.loadRun(state.runId), predecessor);
  const migrated = await store.migrateRun(
    lease,
    {
      pipelineState: predecessor.pipelineState,
      pipelineStateVersion: predecessor.pipelineStateVersion,
    },
    {
      activity: {
        actor: "runner",
        phase: "runtime",
        kind: "migrated",
        message: "Migrated the envelope.",
      },
    },
  );
  assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
  assert.deepEqual(migrated.observations, predecessor.observations);
  assert.ok((await readFile(eventsPath, "utf8")).startsWith(prefix));
  await writeFile(statePath, JSON.stringify(predecessor));
  const cold = createRegistryRunStore({ stateRoot });
  const history = await cold.loadRunHistory(state.runId);
  assert.deepEqual(history.run, migrated);
  assert.deepEqual(history.writableTurnLoss, proof);
});

async function legacyCombinedAudit(t, predecessorEnvelope = 30) {
  const { store, workspace, projectPath, taskPath, stateRoot } =
    await createFixture(t);
  const f = auditFixture(
    [
      READY,
      complete({ candidates: [finding()] }),
      recheck,
      recheck,
      complete(),
      complete(),
    ],
    { mode: "combined" },
  );
  const saved = await f.execute();
  const configurationPath = join(projectPath, "project.json");
  const configuration = parseRunnerConfiguration('{"schemaVersion":1}');
  await writeFile(configurationPath, '{"schemaVersion":1}\n');
  const { protection } = await loadProjectConfiguration({
    configurationPath,
    projectPath,
    runnerConfiguration: configuration,
    workspaceKind: "directory",
    inspectPath: createWorkspaceService().inspectPath,
  });
  const { state, directoryPath, lease } = await store.createRun({
    pipelineId: "audit",
    pipelineStateVersion: 11,
    projectPath,
    taskPath,
    roles: { auditor: { backend: "codex" }, reviewer: { backend: "codex" } },
    hashes: saved.hashes,
    childSessions: saved.sessionLineage.children,
    pipelineState: withLegacyOverlap(saved.pipelineState),
    projectConfigurationProtection: protection,
  });
  await lease.release();
  const eventsPath = join(directoryPath, "events.jsonl");
  const statePath = join(directoryPath, "state.json");
  const first = JSON.parse(await readFile(eventsPath, "utf8"));
  const predecessor = atEnvelope(state, predecessorEnvelope);
  const prefix = `${JSON.stringify({ ...first, schemaVersion: predecessorEnvelope, state: predecessor })}\n`;
  await writeFile(eventsPath, prefix);
  await writeFile(statePath, JSON.stringify(predecessor));
  const writer = createRegistryRunStore({ stateRoot });
  const locked = await writer.acquireRunLease(state.runId);
  const pause = {
    reason: "audit_report_identity_conflict",
    resumeState: "DISCOVERY_CLEAN",
  };
  let paused;
  try {
    await writer.migrateRun(
      locked,
      {
        pipelineState: auditPipeline.migrations[11](predecessor),
        pipelineStateVersion: 12,
      },
      {
        activity: {
          actor: "runner",
          phase: "runtime",
          kind: "migrated",
          message: "Migrated audit and envelope.",
        },
      },
    );
    paused = await writer.transitionRun(locked, {
      pipelineState: {
        ...state.pipelineState,
        workflowState: "WAITING_FOR_USER",
      },
      pause,
    });
  } finally {
    await locked.release();
  }
  const exactState = await readFile(statePath, "utf8");
  const exactEvents = await readFile(eventsPath, "utf8");
  assert.ok(exactEvents.startsWith(prefix));
  return {
    workspace,
    stateRoot,
    configuration,
    configurationPath,
    statePath,
    eventsPath,
    predecessor,
    prefix,
    pause,
    paused,
    exactState,
    exactEvents,
  };
}

async function copyEnvelopeReader(workspace, ceiling, generation = 1) {
  const source = fileURLToPath(new URL("../../src", import.meta.url));
  const reader = join(workspace, `envelope-${generation}-${ceiling}`, "src");
  await cp(source, reader, { recursive: true });
  await symlink(
    fileURLToPath(new URL("../../node_modules", import.meta.url)),
    join(reader, "../node_modules"),
  );
  await writeFile(join(reader, "../package.json"), '{"type":"module"}\n');
  const path = join(reader, "state", "validation.js");
  const code = await readFile(path, "utf8");
  const predecessor = code
    .replace(/^ +(31|33|34),\n/gmu, (line, version) =>
      Number(version) >= ceiling ? "" : line,
    )
    .replace(
      `RUN_STATE_SCHEMA_VERSION = ${RUN_STATE_SCHEMA_VERSION}`,
      `RUN_STATE_SCHEMA_VERSION = ${ceiling}`,
    )
    .replace(
      "value.runnerVersion !== runRuntimeCompatibility(run).runnerVersion",
      generation === 1
        ? "value.runnerVersion !== RUNTIME_COMPATIBILITY.runnerVersion"
        : "value.runnerVersion !== (usesScopedFindingEvidence(run) ? 2 : 1)",
    );
  assert.notEqual(predecessor, code);
  await writeFile(path, predecessor);
  const state = await import(pathToFileURL(join(reader, "state/index.js")));
  const runner = await import(pathToFileURL(join(reader, "runner/index.js")));
  assert.equal(state.RUN_STATE_SCHEMA_VERSION, ceiling);
  return { oldStore: state.createRunStore, oldRunner: runner.createRunner };
}

async function assertEnvelopeSkewBeforeWrites(
  f,
  { oldStore, oldRunner },
  { stateBytes, eventBytes, runId, expectedRevision },
) {
  const store = oldStore({ stateRoot: f.stateRoot });
  const runner = oldRunner({
    runStore: store,
    loadConfiguration: async () => f.configuration,
  });
  const skew = { code: "ERR_RUNTIME_VERSION_SKEW" };
  await assert.rejects(store.loadRun(runId), skew);
  await assert.rejects(
    store.requestOperatorStop({
      runId,
      expectedRevision,
      kind: "pause_requested",
      idempotencyKey: "envelope-skew",
    }),
    skew,
  );
  await assert.rejects(runner.resume({ runId, action: null }), skew);
  assert.equal(await readFile(f.statePath, "utf8"), stateBytes);
  assert.equal(await readFile(f.eventsPath, "utf8"), eventBytes);
  await assert.rejects(access(join(f.stateRoot, "actions")), {
    code: "ENOENT",
  });
}

test("an envelope-30 reader rejects envelope 31 before stop admission or drifted resume", async (t) => {
  const f = await legacyCombinedAudit(t);
  const reader = await copyEnvelopeReader(f.workspace, 30);
  // Use real envelope-31 records for both the snapshot and journal witnesses.
  const state = atEnvelope(f.paused, 31);
  const eventBytes = f.exactEvents.replace(/[^\n]+/gu, (line) => {
    const event = JSON.parse(line);
    return event.schemaVersion === 30
      ? line
      : JSON.stringify({
          ...event,
          schemaVersion: 31,
          state: atEnvelope(event.state, 31),
        });
  });
  await writeFile(f.eventsPath, eventBytes);
  await writeFile(f.statePath, JSON.stringify(state));
  assert.deepEqual(
    await createRegistryRunStore({ stateRoot: f.stateRoot }).loadRun(
      state.runId,
    ),
    state,
  );
  await writeFile(
    f.configurationPath,
    '{"schemaVersion":1,"defaultModel":"changed"}\n',
  );
  for (const stateBytes of [
    JSON.stringify(state),
    JSON.stringify(f.predecessor),
  ]) {
    await writeFile(f.statePath, stateBytes);
    await assertEnvelopeSkewBeforeWrites(f, reader, {
      stateBytes,
      eventBytes,
      runId: state.runId,
      expectedRevision: state.revision,
    });
  }
});

test("the released envelope-31 reader fences 33/49 and the current reader refuses reserved versions 32 and 48", async (t) => {
  const { projectPath, taskPath, stateRoot, workspace } =
    await createFixture(t);
  const input = runInput(projectPath, taskPath);
  const store = createRegistryRunStore({ stateRoot });
  const { directoryPath, lease, state } = await store.createRun({
    ...input,
    pipelineStateVersion: 47,
    roles: { ...input.roles, arbiter: { backend: "codex" } },
    hashes: {},
    pipelineState: createPlanExecutionState(),
  });
  t.after(() => lease.release().catch(() => {}));
  const { runId } = state;
  const statePath = join(directoryPath, "state.json");
  const eventsPath = join(directoryPath, "events.jsonl");
  const first = JSON.parse(await readFile(eventsPath, "utf8"));
  const predecessor = atEnvelope(state, 31, 47);
  const predecessorBytes = JSON.stringify(predecessor);
  const prefix = `${JSON.stringify({
    ...first,
    schemaVersion: 31,
    state: predecessor,
  })}\n`;
  await writeFile(statePath, predecessorBytes);
  await writeFile(eventsPath, prefix);
  const current = await store.migrateRun(
    lease,
    { pipelineState: predecessor.pipelineState, pipelineStateVersion: 49 },
    {
      activity: {
        actor: "runner",
        phase: "runtime",
        kind: "migrated",
        message: "Migrated the execution checkpoint.",
      },
    },
  );
  await lease.release();
  const currentEvents = await readFile(eventsPath, "utf8");
  assert.equal(current.schemaVersion, RUN_STATE_SCHEMA_VERSION);
  assert.equal(current.pipelineStateVersion, 49);
  assert.ok(currentEvents.startsWith(prefix));
  assert.deepEqual(
    await createRegistryRunStore({ stateRoot }).loadRun(runId),
    current,
  );
  const last = JSON.parse(currentEvents.trimEnd().split("\n").at(-1));
  const cumulative = atEnvelope(current, 33, 49);
  const cumulativeState = JSON.stringify(cumulative);
  const cumulativeEvents = `${prefix}${JSON.stringify({
    ...last,
    schemaVersion: 33,
    state: cumulative,
  })}\n`;
  await writeFile(eventsPath, cumulativeEvents);
  await writeFile(statePath, cumulativeState);
  assert.deepEqual(
    await createRegistryRunStore({ stateRoot }).loadRun(runId),
    cumulative,
  );
  const f = { stateRoot, statePath, eventsPath };
  const reader = await copyEnvelopeReader(workspace, 31);
  for (const stateBytes of [cumulativeState, predecessorBytes]) {
    await writeFile(statePath, stateBytes);
    await assertEnvelopeSkewBeforeWrites(f, reader, {
      stateBytes,
      eventBytes: cumulativeEvents,
      runId,
      expectedRevision: current.revision,
    });
  }

  for (const [schemaVersion, executionVersion] of [
    [32, 49],
    [33, 48],
    [RUN_STATE_SCHEMA_VERSION, 48],
  ]) {
    const withdrawn = atEnvelope(current, schemaVersion, executionVersion);
    const eventBytes = `${prefix}${JSON.stringify({
      ...last,
      schemaVersion,
      state: withdrawn,
    })}\n`;
    await writeFile(eventsPath, eventBytes);
    for (const stateBytes of [JSON.stringify(withdrawn), predecessorBytes]) {
      await writeFile(statePath, stateBytes);
      await assertEnvelopeSkewBeforeWrites(
        f,
        { oldStore: createRegistryRunStore, oldRunner: createRunner },
        { stateBytes, eventBytes, runId, expectedRevision: withdrawn.revision },
      );
    }
  }
});

test("envelope 31 migrates directly with its original journal prefix", async (t) => {
  const f = await legacyCombinedAudit(t, 31);
  assert.equal(f.paused.schemaVersion, RUN_STATE_SCHEMA_VERSION);
  assert.ok(f.exactEvents.startsWith(f.prefix));
  await writeFile(f.statePath, JSON.stringify(f.predecessor));
  const recovered = await createRegistryRunStore({
    stateRoot: f.stateRoot,
  }).loadRun(f.paused.runId);
  assert.deepEqual(recovered, f.paused);
});

test("envelope 34 predecessor readers fence direct migrations from execution 49 before admission", async (t) => {
  const { projectPath, taskPath, stateRoot, workspace } =
    await createFixture(t);
  const input = runInput(projectPath, taskPath);
  const store = createRegistryRunStore({ stateRoot });
  const { directoryPath, lease, state } = await store.createRun({
    ...input,
    pipelineStateVersion: planExecutionPipeline.stateVersion,
    roles: { ...input.roles, arbiter: { backend: "codex" } },
    hashes: {},
    pipelineState: createPlanExecutionState(),
  });
  t.after(() => lease.release().catch(() => {}));
  const statePath = join(directoryPath, "state.json");
  const eventsPath = join(directoryPath, "events.jsonl");
  const first = JSON.parse(await readFile(eventsPath, "utf8"));
  assert.deepEqual(state.runtimeCompatibility, {
    runnerVersion: 3,
    runStateVersion: RUN_STATE_SCHEMA_VERSION,
  });
  const predecessor = atEnvelope(state, 34, 49);
  const predecessorBytes = JSON.stringify(predecessor);
  const prefix = `${JSON.stringify({
    ...first,
    schemaVersion: 34,
    state: predecessor,
  })}\n`;
  await writeFile(statePath, predecessorBytes);
  await writeFile(eventsPath, prefix);
  const reader = await copyEnvelopeReader(workspace, 34);
  const v50Reader = await copyEnvelopeReader(workspace, 34, 2);
  assert.deepEqual(
    await reader.oldStore({ stateRoot }).loadRun(state.runId),
    predecessor,
  );
  assert.deepEqual(
    await createRegistryRunStore({ stateRoot }).loadRun(state.runId),
    predecessor,
  );
  const mismatched = structuredClone(state);
  mismatched.runtimeCompatibility.runnerVersion = 1;
  for (const bad of [atEnvelope(state, 33, 50), mismatched]) {
    await writeFile(statePath, JSON.stringify(bad));
    await assert.rejects(store.loadRun(state.runId), {
      code: "ERR_RUNTIME_VERSION_SKEW",
    });
  }
  await writeFile(statePath, predecessorBytes);

  const migration = {
    pipelineState: planExecutionPipeline.migrations[49](predecessor),
    pipelineStateVersion: planExecutionPipeline.stateVersion,
  };
  const activity = {
    actor: "runner",
    phase: "runtime",
    kind: "migrated",
    message: "Migrated the finding evidence boundary.",
  };
  const findingOverrides = [{ findingId: "R1", fingerprint: "a".repeat(64) }];
  const injected = { ...migration.pipelineState, findingOverrides };
  const invalidAuthority =
    /Migrated finding authority must match the predecessor/u;
  await assert.rejects(
    store.migrateRun(
      lease,
      { ...migration, pipelineState: injected },
      { activity },
    ),
    invalidAuthority,
  );
  assert.equal(await readFile(eventsPath, "utf8"), prefix);
  assert.equal(await readFile(statePath, "utf8"), predecessorBytes);

  const migrated = await store.migrateRun(lease, migration, { activity });
  await lease.release();
  assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
  assert.equal(migrated.pipelineStateVersion, 51);
  assert.deepEqual(migrated.runtimeCompatibility, state.runtimeCompatibility);
  assert.deepEqual(migrated.pipelineState, predecessor.pipelineState);
  planExecutionPipeline.workflow.validateRun(migrated);
  const eventBytes = await readFile(eventsPath, "utf8");
  assert.ok(eventBytes.startsWith(prefix));
  const migratedBytes = await readFile(statePath, "utf8");
  const event = JSON.parse(eventBytes.slice(prefix.length));
  const forgedEvent = {
    ...event,
    state: { ...event.state, pipelineState: injected },
  };
  await writeFile(eventsPath, `${prefix}${JSON.stringify(forgedEvent)}\n`);
  await writeFile(statePath, predecessorBytes);
  await assert.rejects(
    createRegistryRunStore({ stateRoot }).loadRun(state.runId),
    (error) =>
      error.code === "ERR_INVALID_EVENT_LOG" &&
      invalidAuthority.test(error.cause?.message),
  );
  await writeFile(eventsPath, eventBytes);
  await writeFile(statePath, predecessorBytes);
  // The reader can replay the prefix through version 49, but must reject the
  // version-51 event before reaching the migration callback.
  await assert.rejects(
    v50Reader
      .oldStore({ stateRoot, assertProposedTransition: assert.fail })
      .loadRun(state.runId),
    { code: "ERR_RUNTIME_VERSION_SKEW" },
  );
  const version50 = {
    ...atEnvelope(migrated, 34, 50),
    pipelineState: migratePipelineState(predecessor, 50),
  };
  assert.deepEqual(version50.runtimeCompatibility, {
    runnerVersion: 2,
    runStateVersion: 34,
  });
  const version50Event = {
    ...event,
    schemaVersion: version50.schemaVersion,
    state: version50,
  };
  const version50Events = `${prefix}${JSON.stringify(version50Event)}\n`;
  const version51 = {
    ...atEnvelope(migrated, 34),
    revision: event.revision + 1,
  };
  const version51Event = {
    ...event,
    schemaVersion: version51.schemaVersion,
    revision: version51.revision,
    state: version51,
  };
  const version51Events = `${version50Events}${JSON.stringify(version51Event)}\n`;
  for (const [head, prior, journal, predecessorReaders] of [
    [version50, predecessor, version50Events, [reader]],
    [version51, version50, version51Events, [v50Reader]],
    [migrated, predecessor, eventBytes, [reader, v50Reader]],
  ]) {
    await writeFile(eventsPath, journal);
    for (const stateBytes of [JSON.stringify(head), JSON.stringify(prior)]) {
      await writeFile(statePath, stateBytes);
      for (const predecessorReader of predecessorReaders) {
        await assertEnvelopeSkewBeforeWrites(
          { stateRoot, statePath, eventsPath },
          predecessorReader,
          {
            stateBytes,
            eventBytes: journal,
            runId: state.runId,
            expectedRevision: head.revision,
          },
        );
      }
    }
    assert.deepEqual(await store.loadRun(state.runId), head);
  }
  await writeFile(statePath, migratedBytes);

  const pending = await store.requestOperatorStop({
    runId: state.runId,
    expectedRevision: migrated.revision,
    kind: "pause_requested",
    idempotencyKey: "current-reader",
  });
  const stopped = await store.loadRun(state.runId);
  assert.equal(stopped.revision, pending.revision);
  assert.deepEqual(stopped.runtimeCompatibility, migrated.runtimeCompatibility);
});

test("stop admission refuses direct and retained identity pauses below either saved minimum", async (t) => {
  const f = await legacyCombinedAudit(t);
  const event = JSON.parse(f.exactEvents.trimEnd().split("\n").at(-1));
  const prefix = f.exactEvents.slice(
    0,
    f.exactEvents.trimEnd().lastIndexOf("\n") + 1,
  );
  const retained = {
    reason: "operator_paused",
    operatorResume: {
      workflowState: "WAITING_FOR_USER",
      pause: f.pause,
      activeTurn: null,
    },
  };
  for (const pause of [f.pause, retained]) {
    for (const [envelope, audit] of [
      [30, 12],
      [31, 11],
    ]) {
      const bad = atEnvelope({ ...f.paused, pause }, envelope, audit);
      const eventBytes = `${prefix}${JSON.stringify({ ...event, schemaVersion: envelope, state: bad })}\n`;
      await writeFile(f.eventsPath, eventBytes);
      for (const stateBytes of [
        JSON.stringify(bad),
        JSON.stringify(f.predecessor),
      ]) {
        await writeFile(f.statePath, stateBytes);
        const cold = createRunStore({ stateRoot: f.stateRoot });
        await assert.rejects(
          cold.requestOperatorStop({
            runId: bad.runId,
            expectedRevision: bad.revision,
            kind: "cancel_requested",
            idempotencyKey: "invalid-identity-minimum",
          }),
          (error) =>
            /requires envelope 31 and audit state 12/u.test(
              error.cause?.message ?? "",
            ),
        );
        assert.equal(await readFile(f.statePath, "utf8"), stateBytes);
        assert.equal(await readFile(f.eventsPath, "utf8"), eventBytes);
      }
    }
  }
});

test("identity pauses whose clean passes bind different reports are refused on append and cold replay", async (t) => {
  const f = await legacyCombinedAudit(t);
  const mismatched = structuredClone(f.paused.pipelineState);
  mismatched.history.at(-2).reportFingerprint = "b".repeat(64);
  const refused = (error) =>
    error.code === "ERR_INVALID_RUN_STATE" &&
    /settled combined discovery checkpoint/u.test(error.cause?.message);
  const writer = createRegistryRunStore({ stateRoot: f.stateRoot });
  const lease = await writer.acquireRunLease(f.paused.runId);
  try {
    await assert.rejects(
      writer.transitionRun(
        lease,
        { pipelineState: mismatched },
        { expectedRevision: f.paused.revision },
      ),
      refused,
    );
  } finally {
    await lease.release();
  }
  assert.equal(await readFile(f.statePath, "utf8"), f.exactState);
  assert.equal(await readFile(f.eventsPath, "utf8"), f.exactEvents);

  const lines = f.exactEvents.trimEnd().split("\n");
  const event = JSON.parse(lines.at(-1));
  const state = { ...event.state, pipelineState: mismatched };
  const eventBytes = `${[...lines.slice(0, -1), JSON.stringify({ ...event, state })].join("\n")}\n`;
  await writeFile(f.eventsPath, eventBytes);
  for (const stateBytes of [JSON.stringify(state), f.exactState]) {
    await writeFile(f.statePath, stateBytes);
    const cold = createRegistryRunStore({ stateRoot: f.stateRoot });
    await assert.rejects(cold.loadRunHistory(f.paused.runId), refused);
    assert.equal(await readFile(f.statePath, "utf8"), stateBytes);
    assert.equal(await readFile(f.eventsPath, "utf8"), eventBytes);
  }
});
