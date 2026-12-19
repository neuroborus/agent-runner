import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { hostname, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

import { planAuthoringPipeline } from "@agent-runner/plan-authoring";
import { planExecutionPipeline } from "@agent-runner/plan-execution";

import {
  AgentBoundaryError,
  AUTHENTICATION_REQUIRED_DISPOSITION,
  ClaudeAdapterError,
  CodexAdapterError,
  createProviderRegistry,
  deriveLaunchRecovery,
  normalizeAdapterFailure,
  normalizeFailureRecord,
  PROVIDER_REGISTRY,
} from "../src/agents/index.js";
import { main } from "../src/cli.js";
import { createClarificationService } from "../src/clarifications/index.js";
import { parseRunnerConfiguration } from "../src/config/index.js";
import { createMcpControlPlane } from "../src/mcp/index.js";
import { readProcessIdentity } from "../src/platform/index.js";
import { createRunner } from "../src/runner/index.js";
import { createDispositionPolicy } from "../src/runner/dispositions.js";
import { createAuthenticationPolicy } from "../src/runner/authentication.js";
import { RunnerError } from "../src/runner/input.js";
import { probeRequiredRoles, roleAdapters } from "../src/runner/roles.js";
import { createRunStore, projectLaunchRecovery } from "../src/state/index.js";
import { createFixture as createExecutionFixture } from "../pipelines/plan-execution/test/support/index.js";
import { executeFile, operatorFixture } from "./support/runner.js";

const CONFIGURATION = Object.freeze({
  backend: "codex",
  contextSize: "current",
  effort: "current",
  model: "current",
  profile: "current",
});

function capabilities(overrides = {}) {
  return {
    version: "fixture-1",
    structuredOutput: true,
    readOnly: true,
    autonomousWrite: true,
    gitMetadataWriteBlocked: true,
    workspaceWrite: true,
    localCommit: true,
    remoteWriteBlocked: true,
    nativeSessionContinuation: true,
    nativeSessionFork: true,
    ...overrides,
  };
}

function failureProviders(classify) {
  const descriptor = PROVIDER_REGISTRY.list()[0];
  return createProviderRegistry([
    {
      ...descriptor,
      id: "fixture",
      failures: {
        classes: new Set(["fixture_failure"]),
        classify,
      },
    },
  ]);
}

const FAILURE_CONFIGURATION = Object.freeze({
  ...CONFIGURATION,
  backend: "fixture",
});

function failureAdapter(classify, run) {
  return roleAdapters(
    {
      runId: "11111111-1111-4111-8111-111111111111",
      projectPath: "/workspace/project",
      pipelineId: planExecutionPipeline.id,
      roles: { worker: FAILURE_CONFIGURATION },
      sessionLineage: { source: null },
    },
    planExecutionPipeline,
    {
      fixture: {
        async probe() {
          return capabilities();
        },
        run,
      },
    },
    failureProviders(classify),
    async () => {},
  ).worker;
}

function projectionFixture(launchRecovery) {
  const runId = "11111111-1111-4111-8111-111111111111";
  return {
    directoryPath: `/state/runs/${runId}`,
    run: {
      runId,
      revision: 7,
      pipelineId: "plan-execution",
      taskPath: "/task",
      pause: {
        reason: "backend_unavailable",
        code: "ERR_BACKEND_UNAVAILABLE",
        resumeState: "IMPLEMENT",
        launchRecovery,
      },
      activeTurn: null,
      executionProcess: null,
      stopRequest: null,
      pipelineState: {
        workflowState: "WAITING_FOR_USER",
        pendingEdit: null,
        preflightComplete: true,
        clarificationPath: "/project/clarifications.md",
        currentStep: 1,
        additionalFixRounds: 0,
        settings: { maxFixRoundsPerStep: 5, mode: "lazy" },
        finalizationResult: null,
        findings: [],
        findingOverrides: [],
        finalizedFingerprint: null,
        reviewedFingerprint: null,
        completedCommits: [],
      },
    },
  };
}

test("pipeline access requirements produce one bounded policy receipt", async () => {
  const receipt = await probeRequiredRoles(
    planExecutionPipeline,
    { worker: CONFIGURATION },
    {
      codex: {
        async probe() {
          return capabilities();
        },
        async run() {},
      },
    },
    null,
    PROVIDER_REGISTRY,
  );

  assert.equal(receipt.worker.schemaVersion, 1);
  assert.match(receipt.worker.fingerprint, /^[a-f0-9]{64}$/u);
  assert.deepEqual(receipt.worker.supportedAccess, [
    "read-only",
    "workspace-write",
    "local-commit",
  ]);
});

test("requested access fails through one provider-neutral diagnosis", async () => {
  await assert.rejects(
    probeRequiredRoles(
      planExecutionPipeline,
      { worker: CONFIGURATION },
      {
        codex: {
          async probe() {
            return capabilities({
              autonomousWrite: false,
              gitMetadataWriteBlocked: false,
              localCommit: false,
              workspaceWrite: false,
            });
          },
          async run() {},
        },
      },
      null,
      PROVIDER_REGISTRY,
    ),
    (error) => {
      assert.equal(error.code, "ERR_UNSUPPORTED_BACKEND");
      assert.equal(
        error.message,
        "Backend cannot safely run plan-execution.worker: codex " +
          "(unsupported: workspace-write, local-commit).",
      );
      assert.doesNotMatch(error.message, /payload|stderr|prompt|credential/u);
      return true;
    },
  );
});

test("adapter probing verifies the immutable receipt before provider work", async () => {
  const order = [];
  const run = {
    runId: "11111111-1111-4111-8111-111111111111",
    projectPath: "/workspace/project",
    pipelineId: planExecutionPipeline.id,
    roles: { worker: CONFIGURATION },
    sessionLineage: { source: null },
  };
  const selected = roleAdapters(
    run,
    planExecutionPipeline,
    {
      codex: {
        async probe() {
          order.push("probe");
          return capabilities();
        },
        async run() {
          order.push("run");
          return { output: "done", sessionId: "session" };
        },
      },
    },
    PROVIDER_REGISTRY,
    async (_role, receipt) => {
      assert.deepEqual(receipt.supportedAccess, [
        "read-only",
        "workspace-write",
        "local-commit",
      ]);
      order.push("receipt");
    },
  );

  const proof = await selected.worker.probe();
  assert.deepEqual(
    new Set(proof.requiredCapabilities),
    new Set([
      "structuredOutput",
      "remoteWriteBlocked",
      "readOnly",
      "autonomousWrite",
      "gitMetadataWriteBlocked",
      "workspaceWrite",
      "localCommit",
    ]),
  );
  assert.equal(proof.policyReceipt.schemaVersion, 1);
  assert.ok(Object.isFrozen(proof));
  assert.ok(Object.isFrozen(proof.requiredCapabilities));
  await selected.worker.run({});
  assert.deepEqual(order, ["probe", "receipt", "run"]);

  let providerRuns = 0;
  const drifted = roleAdapters(
    run,
    planExecutionPipeline,
    {
      codex: {
        async probe() {
          return capabilities();
        },
        async run() {
          providerRuns += 1;
        },
      },
    },
    PROVIDER_REGISTRY,
    async () => {
      throw Object.assign(new Error("Provider policy changed."), {
        code: "ERR_PROVIDER_POLICY_CHANGED",
      });
    },
  );
  await assert.rejects(drifted.worker.probe(), {
    code: "ERR_PROVIDER_POLICY_CHANGED",
  });
  assert.equal(providerRuns, 0);
});

test("exact-file admission uses the selected adapter only after policy receipt validation", async () => {
  const order = [];
  const request = { access: "workspace-write", paths: ["/state/saved/blob"] };
  const adapter = {
    async probe() {
      order.push("probe");
      return capabilities();
    },
    async canReadFiles(value) {
      assert.deepEqual(value, request);
      order.push("read-access");
      return true;
    },
    async run() {
      assert.fail("Read admission cannot start a model turn.");
    },
  };
  const selected = roleAdapters(
    {
      runId: "11111111-1111-4111-8111-111111111111",
      projectPath: "/workspace/project",
      pipelineId: planExecutionPipeline.id,
      roles: { worker: CONFIGURATION },
      sessionLineage: { source: null },
    },
    planExecutionPipeline,
    { codex: adapter },
    PROVIDER_REGISTRY,
    async () => order.push("receipt"),
  );
  assert.equal(await selected.worker.canReadFiles(request), true);
  assert.deepEqual(order, ["probe", "receipt", "read-access"]);
  delete adapter.canReadFiles;
  assert.equal(await selected.worker.canReadFiles(request), false);
});

test("an abort race does not derive stop proof from raw cause fields", async () => {
  const controller = new AbortController();
  const stopReason = Object.assign(new Error("Operator stop requested."), {
    code: "ERR_OPERATOR_STOP_BEFORE_COMMIT",
  });
  controller.abort(stopReason);
  const adapter = failureAdapter(
    () => ({
      failureClass: "fixture_failure",
      checkpoint: "commit",
      outcome: "ambiguous",
      effect: "possible",
      retry: "transient",
    }),
    async () => {
      throw Object.assign(new Error("Unrelated rejection."), {
        cause: stopReason,
        code: "ERR_UNRELATED_REJECTION",
        effectStarted: false,
      });
    },
  );

  await assert.rejects(adapter.run({ signal: controller.signal }), (error) => {
    assert.equal(error.code, "ERR_UNRELATED_REJECTION");
    assert.equal(error.effectStarted, undefined);
    assert.equal(Object.hasOwn(error, "effectStarted"), false);
    assert.equal(error.ambiguous, true);
    assert.equal(error.recoverable, true);
    assert.equal(error.diagnosticClass, "fixture_failure");
    return true;
  });
});

test("runner stop proof follows normalized commit-executor evidence", async () => {
  const controller = new AbortController();
  const stopReason = Object.assign(new Error("Operator stop requested."), {
    code: "ERR_OPERATOR_STOP_BEFORE_COMMIT",
  });
  controller.abort(stopReason);
  const adapter = failureAdapter(
    () => ({
      failureClass: "fixture_failure",
      checkpoint: "commit",
      outcome: "ambiguous",
      effect: "possible",
      retry: "transient",
      commitExecutor: "not_started",
    }),
    async () => {
      throw Object.assign(new Error("Interrupted provider turn."), {
        cause: stopReason,
        code: "ERR_PROVIDER_INTERRUPTED",
        effectStarted: true,
      });
    },
  );

  await assert.rejects(adapter.run({ signal: controller.signal }), (error) => {
    assert.equal(error.code, "ERR_OPERATOR_STOP_BEFORE_COMMIT");
    assert.equal(error.effectStarted, false);
    assert.equal(error.ambiguous, false);
    assert.equal(error.recoverable, false);
    assert.equal(error.diagnosticClass, undefined);
    assert.deepEqual(error.failure, {
      failureClass: "adapter_failure",
      checkpoint: "commit",
      outcome: "rejected",
      effect: "none",
      retry: "terminal",
      commitExecutor: "not_started",
    });
    return true;
  });
});

test("matching stop codes without cause identity do not prove a stop", async () => {
  const controller = new AbortController();
  controller.abort(
    Object.assign(new Error("Operator stop requested."), {
      code: "ERR_OPERATOR_STOP_BEFORE_COMMIT",
    }),
  );
  const adapter = failureAdapter(
    () => ({
      failureClass: "fixture_failure",
      checkpoint: "commit",
      outcome: "ambiguous",
      effect: "possible",
      retry: "transient",
      commitExecutor: "not_started",
    }),
    async () => {
      throw Object.assign(new Error("Independent provider rejection."), {
        code: "ERR_OPERATOR_STOP_BEFORE_COMMIT",
      });
    },
  );

  await assert.rejects(adapter.run({ signal: controller.signal }), (error) => {
    assert.equal(error.code, "ERR_OPERATOR_STOP_BEFORE_COMMIT");
    assert.equal(error.effectStarted, false);
    assert.equal(error.ambiguous, true);
    assert.equal(error.recoverable, true);
    assert.equal(error.diagnosticClass, "fixture_failure");
    assert.equal(error.failure.effect, "possible");
    return true;
  });
});

test("launch recovery is derived only from eligible normalized failures", () => {
  const eligible = normalizeFailureRecord(
    {
      failureClass: "fixture_failure",
      checkpoint: "spawn",
      outcome: "not_started",
      effect: "none",
      retry: "transient",
    },
    ["fixture_failure"],
  );
  assert.deepEqual(deriveLaunchRecovery(eligible), {
    failureClass: "fixture_failure",
    checkpoint: "spawn",
  });
  assert.ok(Object.isFrozen(deriveLaunchRecovery(eligible)));

  for (const record of [
    { ...eligible, retry: "terminal" },
    { ...eligible, effect: "possible", outcome: "ambiguous" },
    { ...eligible, outcome: "rejected" },
    { ...eligible, checkpoint: "turn" },
    {
      ...eligible,
      checkpoint: "commit",
      commitExecutor: "not_started",
    },
  ]) {
    assert.equal(deriveLaunchRecovery(record), undefined);
  }
});

test("authentication policy accepts only the normalized terminal disposition", () => {
  const policy = createAuthenticationPolicy({ providers: PROVIDER_REGISTRY });
  const failure = normalizeFailureRecord(
    {
      failureClass: "adapter_failure",
      checkpoint: "turn",
      outcome: "rejected",
      effect: "possible",
      retry: "terminal",
      disposition: AUTHENTICATION_REQUIRED_DISPOSITION,
    },
    [],
  );
  const eligible = new AgentBoundaryError(
    new Error("DO_NOT_RETAIN_AUTHENTICATION_EVIDENCE"),
    failure,
  );

  assert.equal(policy.eligible(eligible), true);
  assert.equal(policy.hasPossibleEffect(eligible), true);
  assert.equal(policy.preEffect(eligible), null);
  assert.equal(
    policy.hasPossibleEffect(
      new AgentBoundaryError(new Error("rejected before effect"), {
        ...failure,
        effect: "none",
      }),
    ),
    false,
  );
  const commit = new AgentBoundaryError(new Error("commit authentication"), {
    ...failure,
    checkpoint: "commit",
    effect: "none",
    commitExecutor: "not_started",
  });
  assert.deepEqual(policy.preEffect(commit), {
    disposition: "authentication_required",
    commitExecutor: "not_started",
  });
  assert.equal(policy.eligible(new Error("authentication required")), false);
  assert.equal(
    policy.eligible(
      new AgentBoundaryError(new Error("unavailable"), {
        failureClass: "adapter_failure",
        checkpoint: "turn",
        outcome: "rejected",
        effect: "possible",
        retry: "transient",
        availabilityReason: "server_unavailable",
      }),
    ),
    false,
  );
});

test("source forks retain recovery only before native forking can start", async () => {
  for (const checkpoint of ["spawn", "initialize", "session", "turn_start"]) {
    const adapter = failureAdapter(
      () => ({
        failureClass: "fixture_failure",
        checkpoint,
        outcome: "not_started",
        effect: "none",
        retry: "transient",
      }),
      async () => {
        throw Object.assign(new Error("DO_NOT_RETAIN_NATIVE_MESSAGE"), {
          code: "ERR_FIXTURE_UNAVAILABLE",
          launchRecovery: { native: "DO_NOT_RETAIN" },
        });
      },
    );

    await assert.rejects(
      adapter.run({ session: { id: "source", mode: "fork" } }),
      (error) => {
        assert.deepEqual(
          error.launchRecovery,
          ["spawn", "initialize"].includes(checkpoint)
            ? { failureClass: "fixture_failure", checkpoint }
            : undefined,
        );
        assert.equal(
          error.recoverable,
          ["spawn", "initialize"].includes(checkpoint),
        );
        assert.equal(error.failure.retry, "transient");
        assert.doesNotMatch(JSON.stringify(error), /DO_NOT_RETAIN/u);
        return true;
      },
    );
  }

  const continued = failureAdapter(
    () => ({
      failureClass: "fixture_failure",
      checkpoint: "session",
      outcome: "exited",
      effect: "none",
      retry: "transient",
    }),
    async () => {
      throw new Error("Provider exited.");
    },
  );
  await assert.rejects(
    continued.run({ session: { id: "child", mode: "continue" } }),
    (error) => {
      assert.deepEqual(error.launchRecovery, {
        failureClass: "fixture_failure",
        checkpoint: "session",
      });
      assert.equal(error.recoverable, true);
      return true;
    },
  );
});

test("CLI and MCP project the same persisted launch recovery", async () => {
  const launchRecovery = Object.freeze({
    failureClass: "launch_process_exited",
    checkpoint: "initialize",
  });
  const fixture = projectionFixture(launchRecovery);
  fixture.run.clientAttribution = {
    name: "DO_NOT_PROJECT_CLIENT_NAME",
    title: "DO_NOT_PROJECT_CLIENT_TITLE",
  };
  fixture.run.clientAttributionFingerprint = "f".repeat(64);
  fixture.run.inactivityRecovery = {
    role: "worker",
    checkpoint: "implement:workspace-write:1",
    attempt: 2,
    status: "expired",
    reconstructionRevision: 23,
    expiryRevision: 24,
    configurationFingerprint: "DO_NOT_PROJECT_INACTIVITY_BINDING",
    contentFingerprint: "DO_NOT_PROJECT_INACTIVITY_CONTENT",
  };
  fixture.run.availabilityRetry = {
    role: "worker",
    checkpoint: "implement:1",
    reason: "transport_unavailable",
    attempt: 2,
    delayMs: 10000,
    nextRetryAt: "2026-09-29T10:00:00.000Z",
  };
  let output = "";
  const runner = {
    async status() {
      return fixture;
    },
  };

  assert.equal(
    await main(["status", "--run", fixture.run.runId], {
      runner,
      stdout: {
        write(value) {
          output += value;
        },
      },
      stderr: { write() {} },
    }),
    0,
  );
  assert.match(
    output,
    /Launch recovery: initialize \(launch_process_exited\)/u,
  );

  const control = createMcpControlPlane({
    runner,
    runStore: {
      async inspectRunLeaseOwner() {
        return { status: "none" };
      },
    },
  });
  const status = await control.runStatus({ runId: fixture.run.runId });
  assert.deepEqual(status.launchRecovery, projectLaunchRecovery(fixture.run));
  assert.deepEqual(status.launchRecovery, launchRecovery);
  assert.deepEqual(status.availabilityRetry, fixture.run.availabilityRetry);
  assert.deepEqual(status.inactivityRecovery, {
    role: "worker",
    checkpoint: "implement:workspace-write:1",
    attempt: 2,
    status: "expired",
    expiryProven: true,
  });
  assert.match(
    output,
    /Provider inactivity: worker implement:workspace-write:1; expired; attempt 2 of 2/u,
  );
  assert.doesNotMatch(
    JSON.stringify({ output, status }),
    /DO_NOT_PROJECT_INACTIVITY/u,
  );
  assert.doesNotMatch(
    JSON.stringify({ output, status }),
    /DO_NOT_PROJECT_CLIENT/u,
  );
  assert.doesNotMatch(JSON.stringify({ output, status }), /clientAttribution/u);
  assert.match(
    output,
    /Availability retry: worker implement:1; transport_unavailable; attempt 2; delay 10000ms; deadline 2026-09-29T10:00:00.000Z/u,
  );
});

test("CLI and MCP project one fixed authentication recovery action", async () => {
  const fixture = projectionFixture(undefined);
  fixture.run.pause = {
    reason: "authentication_required",
    code: "ERR_AUTHENTICATION_REQUIRED",
    resumeState: "IMPLEMENT",
  };
  fixture.run.providerPrivateDiagnostics =
    "DO_NOT_PROJECT_PROVIDER_AUTHENTICATION_EVIDENCE";
  let output = "";
  const runner = {
    async status() {
      return fixture;
    },
  };

  assert.equal(
    await main(["status", "--run", fixture.run.runId], {
      runner,
      stdout: {
        write(value) {
          output += value;
        },
      },
      stderr: { write() {} },
    }),
    0,
  );
  const control = createMcpControlPlane({
    runner,
    runStore: {
      async inspectRunLeaseOwner() {
        return { status: "none" };
      },
    },
  });
  const status = await control.runStatus({ runId: fixture.run.runId });

  assert.equal(status.pause.reason, "authentication_required");
  assert.equal(status.pause.code, "ERR_AUTHENTICATION_REQUIRED");
  assert.equal(status.pause.resumeState, "IMPLEMENT");
  assert.deepEqual(status.pause.nextActions, [
    { type: "resume", action: null },
  ]);
  assert.match(output, /Provider authentication is required/u);
  assert.doesNotMatch(
    JSON.stringify({ output, status }),
    /DO_NOT_PROJECT_PROVIDER_AUTHENTICATION_EVIDENCE/u,
  );
});

test("Runner recreation retains frozen availability policy and rejects same-version provider policy drift", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "agent-runner-policy-resume-"));
  const projectPath = join(root, "project");
  const taskPath = join(root, "task");
  const stateRoot = join(root, "state");
  await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
  await writeFile(join(taskPath, "task.md"), "Inspect policy drift.\n");
  t.after(() => rm(root, { force: true, recursive: true }));

  let configuration = parseRunnerConfiguration(
    JSON.stringify({
      schemaVersion: 1,
      defaultBackend: "codex",
      availabilityRetryMaxDelayMs: 9_000,
    }),
  );
  const git = {
    async assertUnchanged() {},
    async inspectPath({ path }) {
      return { exists: false, path: resolve(path) };
    },
    async preflight({ allowedPaths, projectPath: requestedProjectPath }) {
      return {
        snapshot: {
          schemaVersion: 1,
          projectPath: resolve(requestedProjectPath),
          allowedPaths: [...allowedPaths],
        },
      };
    },
    async snapshot({ allowedPaths, projectPath: requestedProjectPath }) {
      return {
        schemaVersion: 1,
        projectPath: resolve(requestedProjectPath),
        allowedPaths: [...allowedPaths],
      };
    },
  };
  const services = {
    git,
    loadConfiguration: async () => configuration,
    trustedValidation: {
      async execute() {},
      async preflight() {},
    },
  };
  const policyReceipt = {
    schemaVersion: 1,
    fingerprint: "a".repeat(64),
    supportedAccess: ["read-only", "workspace-write", "local-commit"],
  };
  const original = createRunner({
    ...services,
    adapters: {
      codex: {
        async probe() {
          return capabilities({ policyReceipt });
        },
        async run() {
          assert.fail("Creation must not execute provider work.");
        },
      },
    },
    runStore: createRunStore({ stateRoot }),
  });
  const created = await original.create({
    pipelineId: "plan-authoring",
    projectPath,
    taskPath,
    settingOverrides: { mode: "lazy" },
  });
  const receipt = created.run.providerPolicies.planner;
  assert.deepEqual(receipt, policyReceipt);
  assert.equal(created.run.availabilityPolicy.maxDelayMs, 9_000);
  assert.equal(created.run.availabilityRetry, null);
  configuration = parseRunnerConfiguration(
    JSON.stringify({
      schemaVersion: 1,
      defaultBackend: "codex",
      availabilityRetryMaxDelayMs: 17_000,
    }),
  );

  let providerRuns = 0;
  const recreated = createRunner({
    ...services,
    adapters: {
      codex: {
        async probe() {
          return capabilities({
            policyReceipt: { ...policyReceipt, fingerprint: "b".repeat(64) },
          });
        },
        async run() {
          providerRuns += 1;
        },
      },
    },
    runStore: createRunStore({ stateRoot }),
  });
  await assert.rejects(
    recreated.resume({ runId: created.run.runId }),
    (error) => {
      assert.equal(error.code, "ERR_PROVIDER_POLICY_CHANGED");
      assert.doesNotMatch(error.message, /fixture-1|[ab]{64}/u);
      return true;
    },
  );
  assert.equal(providerRuns, 0);
  const persisted = await recreated.status(created.run.runId);
  assert.deepEqual(persisted.run.providerPolicies.planner, receipt);
  assert.deepEqual(
    persisted.run.availabilityPolicy,
    created.run.availabilityPolicy,
  );
});

test("CLI and MCP preserve the same bounded capability diagnosis", async () => {
  const failure = () =>
    new RunnerError(
      "Backend cannot safely run plan-authoring.planner: claude " +
        "(unsupported: remote-write-blocked, read-only).",
      { code: "ERR_UNSUPPORTED_BACKEND" },
    );
  let standardError = "";
  const exitCode = await main(
    ["run", "plan-authoring", "--project", "/project", "--task", "/task"],
    {
      runner: {
        async run() {
          throw failure();
        },
      },
      stdout: { write() {} },
      stderr: {
        write(value) {
          standardError += value;
        },
      },
    },
  );
  assert.equal(exitCode, 1);
  assert.equal(
    standardError,
    "Backend cannot safely run plan-authoring.planner: claude " +
      "(unsupported: remote-write-blocked, read-only).\n",
  );

  const action = {
    record: { status: "pending", context: { runId: "fixture-run" } },
    async complete() {},
    async release() {},
  };
  const control = createMcpControlPlane({
    runIdFactory: () => "fixture-run",
    runStore: {
      async beginAction() {
        return action;
      },
      async readAction() {
        return null;
      },
    },
    runner: {
      async create() {
        throw failure();
      },
      async status() {
        throw Object.assign(new Error("missing"), {
          code: "ERR_RUN_NOT_FOUND",
        });
      },
      async validateBoundary() {
        return { projectPath: "/project", taskPath: "/task" };
      },
    },
  });
  await assert.rejects(
    control.runStart({
      idempotencyKey: "capability-diagnosis",
      pipelineId: "plan-authoring",
      projectPath: "/project",
      proactiveClarification: false,
      taskPath: "/task",
    }),
    (error) => {
      assert.equal(error.code, "ERR_UNSUPPORTED_BACKEND");
      assert.equal(error.message, standardError.trim());
      return true;
    },
  );
});

test("a late failed source fork retains availability eligibility without authorizing another fork", async () => {
  const adapter = failureAdapter(
    () => ({
      failureClass: "fixture_failure",
      checkpoint: "session",
      outcome: "exited",
      effect: "none",
      retry: "transient",
      availabilityReason: "transport_unavailable",
    }),
    async () => {
      throw new Error("offline");
    },
  );
  await assert.rejects(
    adapter.run({ session: { id: "source", mode: "fork" } }),
    (error) => {
      assert.equal(error.recoverable, true);
      assert.equal(error.failure.availabilityReason, "transport_unavailable");
      return true;
    },
  );
});

test("output-exhaustion policy rejects raw causes and contradictory commit proof", () => {
  const policy = createDispositionPolicy({
    providers: PROVIDER_REGISTRY,
    disposition: "output_exhausted",
  });
  const record = {
    failureClass: "turn_output_exhausted",
    checkpoint: "commit",
    outcome: "rejected",
    effect: "possible",
    retry: "terminal",
    disposition: "output_exhausted",
    commitExecutor: "not_started",
  };
  const cause = new AgentBoundaryError(
    { code: "ERR_CODEX_OUTPUT_EXHAUSTED" },
    record,
  );
  assert.equal(policy.eligible(cause), true);
  assert.deepEqual(policy.preEffect(cause), {
    disposition: "output_exhausted",
    commitExecutor: "not_started",
  });
  assert.equal(
    policy.eligible({ failure: record, effectStarted: false }),
    false,
  );
  for (const override of [
    { effect: "started" },
    { retry: "transient" },
    { checkpoint: "turn" },
    { process: { exitCode: 1 } },
  ]) {
    const invalid = Object.assign(Object.create(AgentBoundaryError.prototype), {
      failure: { ...record, ...override },
      effectStarted: false,
    });
    assert.equal(policy.eligible(invalid), false);
    assert.equal(policy.preEffect(invalid), null);
  }
});

test("settings capacity fails an ordinary turn once with one CLI and MCP diagnostic", async (t) => {
  const capacityError = () =>
    new ClaudeAdapterError("PRIVATE_SETTINGS_PAYLOAD", {
      code: "ERR_CLAUDE_SETTINGS_CAPACITY",
      diagnosticClass: "operation_settings_capacity",
    });
  const requests = [];
  const receipts = [];
  const worker = roleAdapters(
    {
      runId: "11111111-1111-4111-8111-111111111111",
      projectPath: "/workspace/project",
      pipelineId: planExecutionPipeline.id,
      roles: { worker: { ...CONFIGURATION, backend: "claude" } },
      sessionLineage: { source: null },
    },
    planExecutionPipeline,
    {
      claude: {
        async probe() {
          return capabilities();
        },
        async run(request) {
          requests.push(request);
          throw capacityError();
        },
      },
    },
    PROVIDER_REGISTRY,
    async (_role, receipt) => receipts.push(receipt),
  ).worker;
  await worker.probe();
  const request = { access: "workspace-write", prompt: "Implement." };
  await assert.rejects(worker.run(request), (error) => {
    assert.equal(error.code, "ERR_CLAUDE_SETTINGS_CAPACITY");
    assert.equal(error.diagnosticClass, "operation_settings_capacity");
    assert.equal(error.recoverable, false);
    assert.equal(error.launchRecovery, undefined);
    assert.deepEqual(error.failure, {
      failureClass: "operation_settings_capacity",
      checkpoint: "turn",
      outcome: "rejected",
      effect: "possible",
      retry: "terminal",
    });
    assert.doesNotMatch(JSON.stringify(error), /PRIVATE_SETTINGS/u);
    return true;
  });
  // The rejection neither widens access nor renews the policy receipt.
  assert.equal(requests.length, 1);
  assert.equal(requests[0].access, "workspace-write");
  await worker.probe();
  assert.equal(receipts.length, 1);

  const cause = normalizeAdapterFailure("claude", capacityError());
  const fixture = await createExecutionFixture(t, {
    onRoleRun(_role, turn) {
      if (turn.access === "workspace-write") throw cause;
    },
  });
  await assert.rejects(fixture.run(), (error) => error === cause);
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.deepEqual(fixture.currentRun.pause, {
    reason: "internal_failure",
    code: "ERR_CLAUDE_SETTINGS_CAPACITY",
    diagnosticClass: "operation_settings_capacity",
  });
  assert.equal((await fixture.run()).pipelineState.workflowState, "FAILED");
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "workspace-write")
      .length,
    1,
  );

  const projected = projectionFixture(undefined);
  projected.run.pause = fixture.currentRun.pause;
  projected.run.pipelineState.workflowState = "FAILED";
  const runner = {
    async status() {
      return projected;
    },
  };
  let output = "";
  assert.equal(
    await main(["status", "--run", projected.run.runId], {
      runner,
      stdout: {
        write(value) {
          output += value;
        },
      },
      stderr: { write() {} },
    }),
    0,
  );
  const control = createMcpControlPlane({
    runner,
    runStore: {
      async inspectRunLeaseOwner() {
        return { status: "none" };
      },
    },
  });
  const status = await control.runStatus({ runId: projected.run.runId });
  const explanation =
    "Plan execution failed. Adapter diagnostic: operation_settings_capacity.";
  assert.equal(status.pause.explanation, explanation);
  assert.ok(output.includes(explanation));
  assert.equal(status.launchRecovery, null);
  assert.doesNotMatch(output, /Launch recovery/u);
});

// Adapters memoize their native inspection like the production adapters do;
// only the version reported by the next inspection follows `native.version`.
function versionedProviders(native) {
  const adapters = [];
  const descriptors = PROVIDER_REGISTRY.list().map((descriptor) =>
    descriptor.id !== "codex"
      ? descriptor
      : {
          ...descriptor,
          createAdapter() {
            let probePromise;
            const adapter = {
              inspections: 0,
              requests: [],
              probe() {
                probePromise ??= Promise.resolve().then(() => {
                  adapter.inspections += 1;
                  return capabilities({ version: native.version });
                });
                return probePromise;
              },
              async run(request) {
                adapter.requests.push(request.access);
                throw new CodexAdapterError("Synthetic unavailable backend.", {
                  code: "ERR_CODEX_SESSION_UNAVAILABLE",
                  recoverable: true,
                });
              },
            };
            adapters.push(adapter);
            return adapter;
          },
        },
  );
  return { adapters, providers: createProviderRegistry(descriptors) };
}

test("a long-lived service binds each fresh start to current provider policy", async (t) => {
  const children = [];
  const settlementErrors = [];
  const drain = () => Promise.all(children.splice(0));
  const report = () => {
    const [error] = settlementErrors.splice(0);
    if (error !== undefined) throw error;
  };
  const settle = async () => {
    await drain();
    report();
  };
  // Hooks run in registration order and a throwing hook skips later ones:
  // drain children before fixture removal, and report errors only after it.
  t.after(drain);
  const paths = await operatorFixture(t, "plan-authoring");
  t.after(report);
  const native = { version: "fixture-1" };
  const { adapters, providers } = versionedProviders(native);
  const services = (runStore) => ({
    clarifications: createClarificationService({ interactive: false }),
    loadConfiguration: async () =>
      parseRunnerConfiguration(
        JSON.stringify({ schemaVersion: 1, defaultBackend: "codex" }),
        providers,
      ),
    providers,
    runStore,
  });
  const store = createRunStore({ stateRoot: paths.stateRoot });
  const runner = createRunner(services(store));
  let creations = 0;
  const launches = [];
  const childFailures = [];
  let beforeChild = () => {};
  const control = createMcpControlPlane({
    runner: {
      ...runner,
      create(...args) {
        creations += 1;
        return runner.create(...args);
      },
    },
    runStore: store,
    providers,
    async launchRun(runId, action, options) {
      launches.push({
        runId,
        dispatch: options.dispatch,
        stopCheckpointRevision: options.stopCheckpointRevision,
        sets: adapters.length,
      });
      await options.onSpawn({
        pid: process.pid,
        hostname: hostname(),
        processIdentity: await readProcessIdentity(process.pid),
      });
      beforeChild();
      // The admitted child is a fresh context; it settles after admission.
      const childStore = createRunStore({ stateRoot: paths.stateRoot });
      const child = createRunner(services(childStore));
      let stage;
      children.push(
        child
          .resume(
            {
              runId,
              action,
              dispatch: options.dispatch,
              expectedRuntimeCompatibility:
                options.expectedRuntimeCompatibility,
              // Like the real launcher, bind a stop child to its checkpoint.
              ...(options.stopCheckpointRevision === null
                ? {}
                : { stopCheckpointRevision: options.stopCheckpointRevision }),
            },
            {
              onRecoveryStage(value) {
                stage = value;
              },
            },
          )
          .then(
            ({ run }) =>
              options.onExit(
                run.pipelineState.workflowState === "WAITING_FOR_USER" ? 2 : 0,
              ),
            async (error) => {
              childFailures.push(error);
              try {
                await childStore.recordRecoveryFailure(
                  runId,
                  options.dispatch,
                  { stage, error },
                );
              } finally {
                options.onExit(1);
              }
            },
          )
          .catch((error) => settlementErrors.push(error)),
      );
    },
  });
  const sourceBytes = await readFile(join(paths.projectPath, "source.js"));
  const gitStatus = () =>
    executeFile("git", ["-C", paths.projectPath, "status", "--porcelain"]);
  const statusBefore = (await gitStatus()).stdout;
  const start = (idempotencyKey) =>
    control.runStart({
      pipelineId: "plan-authoring",
      projectPath: paths.projectPath,
      taskPath: paths.taskPath,
      proactiveClarification: false,
      roleOverrides: {},
      sourceSession: null,
      idempotencyKey,
    });
  const creationSets = (from) => adapters.slice(from, launches.at(-1).sets);
  // MCP must receive the correlated child exit, not another start failure.
  const policyChangedExit = (error) => {
    assert.equal(error.code, "ERR_DETACHED_START_FAILED");
    assert.deepEqual(error.dispatchFailure, { exitCode: 1, signal: null });
    assert.equal(error.recoveryCause?.stage, "checkpoint-continuation");
    assert.equal(error.recoveryCause?.code, "ERR_PROVIDER_POLICY_CHANGED");
    return true;
  };
  const journal = async (runId, dispatch) =>
    (await store.loadRunHistory(runId)).events
      .filter(({ activity }) => activity?.message?.includes(dispatch.id))
      .map(({ activity }) => activity.kind);

  let sets = adapters.length;
  const { runId: first } = await start("start-a");
  await settle();
  assert.equal(creationSets(sets).length, 1);
  const paused = await store.loadRun(first);
  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.resumeState, "CLARIFY");
  assert.deepEqual(childFailures, []);

  native.version = "fixture-2";
  sets = adapters.length;
  const receipt = await start("start-b");
  const second = receipt.runId;
  const bound = creationSets(sets);
  assert.equal(bound.length, 1);
  assert.equal(bound[0].inspections, 1);
  assert.deepEqual(await journal(second, launches.at(-1).dispatch), [
    "dispatch-started",
    "dispatch-ready",
  ]);
  await settle();
  assert.deepEqual(childFailures, []);
  const current = await store.loadRun(second);
  assert.notDeepEqual(current.providerPolicies, paused.providerPolicies);
  const direct = await probeRequiredRoles(
    planAuthoringPipeline,
    current.roles,
    providers.createAdapters(),
    null,
    providers,
  );
  assert.deepEqual(current.providerPolicies, direct);
  const launched = launches.length;
  const created = creations;
  assert.deepEqual(await start("start-b"), receipt);
  assert.equal(launches.length, launched);
  assert.equal(creations, created);

  // The old run keeps its frozen receipt; the fresh child rejects it.
  const requests = adapters.flatMap((adapter) => adapter.requests).length;
  await assert.rejects(
    control.runResume({
      runId: first,
      action: null,
      expectedRevision: paused.revision,
      idempotencyKey: "resume-a",
    }),
    policyChangedExit,
  );
  await settle();
  assert.deepEqual(
    childFailures.splice(0).map(({ code }) => code),
    ["ERR_PROVIDER_POLICY_CHANGED"],
  );
  assert.deepEqual(await journal(first, launches.at(-1).dispatch), [
    "dispatch-started",
  ]);
  const rejected = await store.loadRun(first);
  assert.equal(rejected.revision, paused.revision + 1);
  assert.deepEqual(rejected.providerPolicies, paused.providerPolicies);
  assert.deepEqual(rejected.pipelineState, paused.pipelineState);
  assert.deepEqual(rejected.pause, paused.pause);

  // A binary change between a fresh probe and launch remains a mismatch.
  beforeChild = () => {
    native.version = "fixture-3";
  };
  let startFailure;
  await assert.rejects(start("start-c"), (error) => {
    startFailure = error;
    return policyChangedExit(error);
  });
  await settle();
  assert.deepEqual(
    childFailures.splice(0).map(({ code }) => code),
    ["ERR_PROVIDER_POLICY_CHANGED"],
  );
  const third = launches.at(-1).runId;
  // The child-exit projection qualifies the plain same-key retry.
  assert.ok(
    startFailure.message.includes(
      `Detached continuation for run ${third} exited before durable acknowledgement. The run's frozen provider policy cannot be refreshed; retry the same idempotency key only after the provider and workspace readiness it recorded is restored. Otherwise inspect run ${third} with run_status and cancel it with run_cancel at the inspected revision; after cancellation settles, start a replacement run with a new idempotency key.`,
    ),
  );
  assert.deepEqual(await journal(third, launches.at(-1).dispatch), [
    "dispatch-started",
  ]);
  assert.deepEqual(
    (await store.loadRun(third)).providerPolicies,
    current.providerPolicies,
  );
  assert.equal(
    adapters.flatMap((adapter) => adapter.requests).length,
    requests,
  );
  assert.deepEqual(
    [...new Set(adapters.flatMap((adapter) => adapter.requests))],
    ["read-only"],
  );

  // The qualified guidance settles C and admits a fresh-key replacement.
  beforeChild = () => {};
  const inspected = await control.runStatus({ runId: third });
  await control.runCancel({
    runId: third,
    expectedRevision: inspected.revision,
    idempotencyKey: "cancel-c",
  });
  assert.equal(launches.at(-1).runId, third);
  assert.equal(launches.at(-1).stopCheckpointRevision, inspected.revision);
  await settle();
  assert.deepEqual(childFailures, []);
  assert.equal(
    (await store.loadRun(third)).pipelineState.workflowState,
    "CANCELED",
  );
  const replacement = await start("start-d");
  assert.notEqual(replacement.runId, third);
  await settle();
  assert.deepEqual(childFailures, []);
  const fresh = await store.loadRun(replacement.runId);
  assert.deepEqual(
    fresh.providerPolicies,
    await probeRequiredRoles(
      planAuthoringPipeline,
      fresh.roles,
      providers.createAdapters(),
      null,
      providers,
    ),
  );
  assert.deepEqual(
    await readFile(join(paths.projectPath, "source.js")),
    sourceBytes,
  );
  assert.equal((await gitStatus()).stdout, statusBefore);
});
