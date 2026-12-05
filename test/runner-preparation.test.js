import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import * as filesystem from "node:fs/promises";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import test from "node:test";

import {
  createClaudeAdapter,
  createCodexAdapter,
} from "../src/agents/index.js";
import { parseRunnerConfiguration } from "../src/config/index.js";
import { main } from "../src/index.js";
import { createMcpControlPlane } from "../src/mcp/index.js";
import { createRunner } from "../src/runner/index.js";
import { createRunStore } from "../src/state/index.js";
import { createWorkspaceService } from "../src/workspace/index.js";

const digest = (value) =>
  createHash("sha256").update(JSON.stringify(value)).digest("hex");

function captureGate() {
  const entered = Promise.withResolvers();
  const released = Promise.withResolvers();
  return {
    entered: entered.promise,
    release: released.resolve,
    async hold(signal) {
      entered.resolve();
      const aborted = Promise.withResolvers();
      const abort = () => aborted.reject(signal.reason);
      signal.addEventListener("abort", abort, { once: true });
      try {
        signal.throwIfAborted();
        await Promise.race([released.promise, aborted.promise]);
      } finally {
        signal.removeEventListener("abort", abort);
      }
    },
  };
}

// Early completion/failure must fail the event wait instead of hanging a test.
function until(event, operation) {
  return Promise.race([
    event,
    operation.then(() =>
      assert.fail("Operation completed before its controlled event."),
    ),
  ]);
}

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), "runner-preparation-"));
  const projectPath = join(root, "project");
  const taskPath = join(root, "task");
  const stateRoot = join(root, "state");
  await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
  await writeFile(join(projectPath, "source.txt"), "Original source\n");
  await writeFile(join(taskPath, "task.md"), "Audit the whole workspace.\n");
  t.after(() => rm(root, { recursive: true, force: true }));
  const store = createRunStore({ stateRoot });
  const workspace = createWorkspaceService();
  const f = {
    root,
    projectPath,
    taskPath,
    stateRoot,
    store,
    gate: null,
    scans: 0,
    probes: [],
    calls: [],
  };
  const adapter = {
    async probe(request) {
      f.probes.push(request);
      assert.equal(request.workspacePolicy.kind, "directory");
      return {
        version: "fixture",
        readOnly: true,
        structuredOutput: true,
        declaredWorkspace: true,
        remoteWriteBlocked: true,
        nativeSessionContinuation: true,
        policyReceipt: {
          schemaVersion: 1,
          fingerprint: digest(request),
          supportedAccess: ["read-only"],
        },
      };
    },
    async run(request) {
      f.calls.push(request);
      assert.equal(request.access, "read-only");
      const evidence = JSON.parse(request.prompt.split("\n").at(-1));
      return {
        sessionId: "audit-child",
        structured:
          f.calls.length === 1
            ? {
                status: "READY",
                questions: [],
                reason: "",
                inputs: {
                  scope: ["Whole workspace"],
                  references: [],
                  exclusions: [],
                  criteria: ["Established rules"],
                },
              }
            : {
                status: "COMPLETE",
                snapshotFingerprint: evidence.snapshotFingerprint,
                candidates: [],
                limitations: [],
                hypotheses: [],
                reportCorrections: [],
              },
      };
    },
  };
  f.adapter = adapter;
  f.runner = (options = {}) =>
    createRunner({
      runStore: store,
      git: new Proxy(
        {},
        {
          get: () =>
            assert.fail("Ordinary audit preparation must not invoke Git."),
        },
      ),
      adapters: { codex: adapter },
      loadConfiguration: async () =>
        parseRunnerConfiguration(
          JSON.stringify({ schemaVersion: 1, defaultBackend: "codex" }),
        ),
      workspace: {
        ...workspace,
        async inspect(declarations, traversal = {}) {
          f.scans++;
          const gate = f.gate;
          if (gate !== null) {
            f.gate = null;
            assert.ok(
              traversal.signal,
              "Preparation traversal must be cancellable.",
            );
          }
          return workspace.inspect(declarations, {
            ...traversal,
            ...(gate === null
              ? {}
              : { onProgress: () => gate.hold(traversal.signal) }),
          });
        },
      },
      ...options,
    });
  f.input = {
    pipelineId: "audit",
    projectPath,
    taskPath,
    settingOverrides: { mode: "lazy" },
  };
  return f;
}

test("admission applies the project overlay before source-scope relationships and retains strict final validation", async (t) => {
  const f = await fixture(t);
  await writeFile(
    join(f.projectPath, "runner.json"),
    JSON.stringify({
      schemaVersion: 1,
      pipelines: { audit: { sourceScope: "directory" } },
    }),
  );
  const runner = f.runner({
    loadConfiguration: async () =>
      parseRunnerConfiguration(
        JSON.stringify({
          schemaVersion: 1,
          defaultBackend: "codex",
          pipelines: { audit: { sourceScope: "git" } },
        }),
      ),
  });
  const input = {
    ...f.input,
    projectConfigurationPath: "runner.json",
    settingOverrides: {
      ...f.input.settingOverrides,
      excludePaths: ["generated"],
    },
  };
  assert.equal(
    (await runner.validateBoundary(input)).projectPath,
    f.projectPath,
  );
  const { run } = await runner.create(input);
  assert.equal(run.pipelineState.settings.sourceScope, "directory");
  assert.deepEqual(run.pipelineState.settings.excludePaths, ["generated"]);
  assert.deepEqual(run.workspacePreparation.policy.excludePaths, ["generated"]);
  for (const settings of [
    { sourceScope: "git", excludePaths: ["generated"] },
    { excludePaths: ["../outside"] },
  ])
    await assert.rejects(
      runner.create({ ...input, settingOverrides: settings }),
      { code: "ERR_INVALID_CONFIGURATION" },
    );
  assert.equal(f.scans, 0);
  assert.equal(f.probes.length, 0);
  assert.equal(f.calls.length, 0);
});

test("CLI exposes durable preparation and cancellation stops traversal before provider work", async (t) => {
  const f = await fixture(t);
  const gate = captureGate();
  f.gate = gate;
  let output = "";
  let runId;
  const runner = f.runner();
  // Forward creation activity through the CLI's normal runner factory.
  const running = main(
    [
      "run",
      "audit",
      "--project",
      f.projectPath,
      "--task",
      f.taskPath,
      "--mode",
      "lazy",
    ],
    {
      createCommandRunner(options) {
        return f.runner({
          ...options,
          onActivity(activity) {
            runId ??= activity.runId;
            return options.onActivity(activity);
          },
        });
      },
      stdout: {
        write: (value) => {
          output += value;
        },
      },
      stderr: { write: (value) => assert.fail(value) },
    },
  );
  try {
    await until(gate.entered, running);
    assert.ok(output.includes(`Run: ${runId}.`));
    assert.match(output, /Workspace preparation pending/u);
    assert.ok(output.includes(`agent-run pause --run ${runId}`));
    assert.ok(output.includes(`agent-run cancel --run ${runId}`));
    const { run } = await runner.status(runId);
    assert.equal(run.pipelineState.workflowState, "CLARIFY");
    assert.equal(run.workspace, null);
    assert.ok(run.workspacePreparation);
    await runner.requestOperatorStop({
      runId,
      kind: "cancel_requested",
      expectedRevision: run.revision,
      idempotencyKey: "cancel-capture",
    });
    await running;
    const canceled = (await runner.status(runId)).run;
    assert.equal(canceled.pipelineState.workflowState, "CANCELED");
    assert.deepEqual(canceled.workspacePreparation, run.workspacePreparation);
    assert.equal(canceled.workspace, null);
    assert.equal(canceled.stopRequest.settlement.kind, "quiescent");
    assert.equal(f.probes.length, 0);
    assert.equal(f.calls.length, 0);
    assert.equal(await f.store.runLeaseOwnerIsLive(runId), false);
    assert.equal(await f.store.worktreeLeaseOwner(f.projectPath, runId), null);
  } finally {
    gate.release();
    await running.catch(() => {});
  }
});

test("excluded directory trees stay opaque through audit completion and deliberate issue capture", async (t) => {
  const f = await fixture(t);
  const opaque = join(f.projectPath, "generated");
  await mkdir(opaque);
  await writeFile(join(opaque, "unread.txt"), "Outside the selected scope\n");
  const touched = [];
  const fileSystem = { ...filesystem };
  for (const name of [
    "lstat",
    "open",
    "readdir",
    "readFile",
    "readlink",
    "realpath",
  ])
    fileSystem[name] = async (path, ...args) => {
      let actual = String(path);
      const descriptor = /^\/proc\/self\/fd\/\d+/u.exec(actual)?.[0];
      if (descriptor)
        actual =
          (await filesystem.realpath(descriptor)) +
          actual.slice(descriptor.length);
      if (actual === opaque || actual.startsWith(`${opaque}/`)) {
        touched.push(actual);
        assert.fail("Excluded descendants must stay opaque.");
      }
      return filesystem[name](path, ...args);
    };
  const runner = f.runner({
    workspace: createWorkspaceService({ fileSystem }),
  });
  const result = await runner.run({
    ...f.input,
    settingOverrides: { mode: "lazy", excludePaths: ["generated"] },
  });
  assert.equal(result.run.pipelineState.workflowState, "DONE");
  assert.match(
    await readFile(join(f.taskPath, "audit.md"), "utf8"),
    /Literal excluded paths\*\*\n\n- generated/u,
  );
  assert.deepEqual(touched, []);
  for (const request of [...f.probes, ...f.calls])
    assert.deepEqual(request.workspacePolicy.excludePaths, ["generated"]);
  assert.notEqual(process.cwd(), f.projectPath);
  const request = f.calls[0];
  assert.ok(request.storageForbiddenPaths.includes(f.projectPath));
  assert.ok(
    request.storageForbiddenPaths.every(
      (path) => isAbsolute(path) && resolve(path) === path,
    ),
  );
  // Real adapters must accept Runner's request before the controlled CLI blocker;
  // neither this normalization proof nor the audit fixture invokes a provider.
  for (const [createAdapter, code] of [
    [createCodexAdapter, "ERR_CODEX_UNAVAILABLE"],
    [createClaudeAdapter, "ERR_CLAUDE_UNAVAILABLE"],
  ]) {
    let inspections = 0;
    const adapter = createAdapter({
      env: {},
      execute: async () => {
        inspections++;
        throw new Error("Controlled CLI unavailability.");
      },
    });
    await assert.rejects(adapter.run(request), { code });
    assert.equal(inspections, 2);
  }
  assert.deepEqual(
    JSON.parse(f.calls[0].prompt.split("\n").at(-1)).sourceSelection,
    {
      sourceScope: "directory",
      excludePaths: ["generated"],
      fingerprint: null,
    },
  );
  const control = createMcpControlPlane({
    runner,
    runStore: f.store,
    reportingOptions: {
      platform: "linux",
      homeDirectory: join(f.root, "home"),
      env: {
        HOME: join(f.root, "home"),
        XDG_DATA_HOME: join(f.root, "data"),
        XDG_CONFIG_HOME: join(f.root, "config"),
        XDG_STATE_HOME: join(f.root, "runtime"),
      },
      git: {
        resolveProject: () =>
          assert.fail("Directory issue capture must not invoke Git."),
      },
      // Model the declared ordinary issue origin independently of temporary
      // storage's enclosing controls. Issue tests own real origin discovery.
      workspace: {
        ...createWorkspaceService(),
        exclusionPath: async ({ workspacePath }) => {
          assert.equal(workspacePath, f.projectPath);
          return workspacePath;
        },
        inspectControls: async ({ workspacePath, paths }) => {
          assert.equal(workspacePath, f.projectPath);
          assert.deepEqual(paths, []);
          return [];
        },
      },
    },
  });
  const status = await control.runStatus({ runId: result.run.runId });
  assert.deepEqual(status.auditSource, {
    sourceScope: "directory",
    excludePaths: ["generated"],
    selectionFingerprint: null,
  });
  await assert.rejects(filesystem.access(join(f.root, "data")), {
    code: "ENOENT",
  });
  const input = {
    idempotencyKey: "directory-issue",
    projectPath: f.projectPath,
    runId: result.run.runId,
    summary: "A caller observed a separate Runner inconsistency.",
    expectedBehavior: "The documented result remains available.",
    actualBehavior: "The result was unavailable.",
    occurrence: "Observed once by the caller.",
    unexpectedReason: "The result contradicted the documented contract.",
  };
  const receipt = await control.unexpectedIssueReport(input);
  assert.deepEqual(await control.unexpectedIssueReport(input), receipt);
  const issue = JSON.parse(await readFile(receipt.issuePath, "utf8"));
  assert.equal(issue.tracking.origin.path, f.projectPath);
  assert.equal(f.calls.length, 2);
  assert.equal(
    (await runner.status(result.run.runId)).run.pipelineState.workflowState,
    "DONE",
  );
});

test("Git source selection is visible and cancellable before membership or capture is published", async (t) => {
  const f = await fixture(t);
  const gate = captureGate();
  let admitted = false;
  const runner = f.runner({
    git: {
      resolveProject: async () => f.projectPath,
      selectSources({ signal }) {
        assert.ok(admitted, "Admission must defer Git membership selection.");
        return gate.hold(signal);
      },
    },
  });
  const { run } = await runner.create({
    ...f.input,
    settingOverrides: { mode: "lazy", sourceScope: "git" },
  });
  admitted = true;
  const running = runner.resume({ runId: run.runId });
  try {
    await until(gate.entered, running);
    const pending = (await runner.status(run.runId)).run;
    assert.equal(pending.workspace, null);
    assert.equal(
      pending.workspacePreparation.sourceSelection.fingerprint,
      null,
    );
    await runner.requestOperatorStop({
      runId: run.runId,
      kind: "cancel_requested",
      expectedRevision: pending.revision,
      idempotencyKey: "cancel-selection",
    });
    const canceled = (await running).run;
    assert.equal(canceled.pipelineState.workflowState, "CANCELED");
    assert.deepEqual(
      canceled.workspacePreparation,
      pending.workspacePreparation,
    );
    assert.equal(f.scans, 0);
    assert.equal(f.probes.length, 0);
    assert.equal(f.calls.length, 0);
    assert.equal(
      await f.store.worktreeLeaseOwner(f.projectPath, run.runId),
      null,
    );
  } finally {
    gate.release();
    await running.catch(() => {});
  }
});
