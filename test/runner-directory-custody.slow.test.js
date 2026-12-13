import assert from "node:assert/strict";
import { lstat, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { hostname } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { CODEX_STORAGE_IDENTITY } from "../src/agents/codex/index.js";
import {
  createProviderRegistry,
  PROVIDER_REGISTRY,
} from "../src/agents/index.js";
import { main } from "../src/index.js";
import { createMcpControlPlane } from "../src/mcp/index.js";
import { createRunStore } from "../src/state/index.js";
import {
  createTrustedValidationService,
  createTrustedValidationSnapshot,
} from "../src/trusted-validation/index.js";
import {
  digest,
  directoryFixture as fixture,
  noGit,
  turn,
} from "./support/runner-directory.js";

test("directory drift retires interrupted execution before durably blocking further work", async (t) => {
  for (const drift of [
    "configuration",
    "input",
    "missing-input",
    "stopping-configuration",
  ]) {
    await t.test(drift, async (t) => {
      const bootA = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
      const bootB = "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee";
      const f = await fixture(t, {
        shouldDeclareClarificationArtifact: false,
        storeOptions: {
          hostName: "fixture-host",
          processId: 100,
          processIsAlive: (pid) => pid === 100,
          processIdentity: (pid) => ({
            bootId: bootA,
            startTicks: String(pid),
          }),
        },
      });
      const configurationPath = join(f.projectPath, "project.json");
      await writeFile(configurationPath, JSON.stringify({ schemaVersion: 1 }));
      const workflow = () =>
        assert.fail("Drift must block workflow and provider work.");
      const { run } = await f.runner(workflow).create({
        ...f.input,
        projectConfigurationPath: configurationPath,
      });
      const lease = await f.store.acquireRunLease(run.runId);
      await f.store.acquireWorktreeLease(f.projectPath, run.runId);
      await f.store.transitionRun(lease, {
        activeTurn: { role: "planner", phase: "implement" },
      });
      const storagePath = join(f.root, "storage");
      const id = "11111111-1111-4111-8111-111111111111";
      await mkdir(storagePath, { mode: 0o700 });
      const root = await lstat(storagePath, { bigint: true });
      const intent = {
        id,
        hostname: hostname(),
        commandIdentity: "a".repeat(64),
        phase: "allocating",
        root: {
          path: storagePath,
          device: String(root.dev),
          inode: String(root.ino),
        },
        directory: null,
      };
      await f.store.recordExecutionResource(lease, intent);
      await mkdir(join(storagePath, id), { mode: 0o700 });
      const directory = await lstat(join(storagePath, id), { bigint: true });
      const resource = {
        ...intent,
        phase: "allocated",
        directory: {
          device: String(directory.dev),
          inode: String(directory.ino),
        },
      };
      await f.store.recordExecutionResource(lease, resource);
      await f.store.recordExecutionProcess(lease, 300, {
        processIdentity: { bootId: bootA, startTicks: "300" },
        namespaceId: "pid:[1234]",
      });
      await assert.rejects(lease.release(), {
        code: "ERR_EXECUTION_PROCESS_ACTIVE",
      });
      const configurationDrift = drift.includes("configuration");
      const stopping =
        drift === "missing-input" || drift === "stopping-configuration";
      if (stopping)
        await f.store.requestOperatorStop({
          runId: run.runId,
          kind: "pause_requested",
          idempotencyKey: "pause-drift",
          expectedRevision: (await f.store.loadRun(run.runId)).revision,
        });
      if (drift === "missing-input") await rm(join(f.projectPath, "input.txt"));
      else
        await writeFile(
          configurationDrift
            ? configurationPath
            : join(f.projectPath, "input.txt"),
          "changed\n",
        );
      const recoveredStore = createRunStore({
        stateRoot: f.stateRoot,
        hostName: "fixture-host",
        processId: 200,
        processIsAlive: (pid) => pid === 200,
        processIdentity: (pid) => ({ bootId: bootB, startTicks: String(pid) }),
      });
      let cleanups = 0;
      const probes = f.probes.length;
      const trustedValidation = createTrustedValidationService({ git: noGit });
      const runner = f.runner(workflow, {
        runStore: recoveredStore,
        trustedValidation: {
          ...trustedValidation,
          async recoverResources(request) {
            assert.deepEqual(request.resource, resource);
            assert.equal(
              (await recoveredStore.loadRun(run.runId)).executionProcess,
              null,
            );
            cleanups += 1;
            await trustedValidation.recoverResources(request);
          },
        },
      });
      const paused = (await runner.resume({ runId: run.runId })).run;
      assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
      const blocker = configurationDrift
        ? "project_configuration_changed"
        : "workspace_changed";
      assert.equal(paused.pause.reason, stopping ? "operator_paused" : blocker);
      if (stopping) {
        assert.equal(paused.pause.operatorResume.pause.reason, blocker);
        assert.equal(paused.stopRequest.reconciledRevision, paused.revision);
      }
      assert.equal(paused.executionProcess, null);
      assert.equal(paused.executionResource, null);
      assert.equal(paused.activeTurn, null);
      await assert.rejects(lstat(join(storagePath, id)), { code: "ENOENT" });
      assert.equal(cleanups, 1);
      assert.equal(f.calls.length, 0);
      assert.equal(f.probes.length, probes);
      const resumed = (await runner.resume({ runId: run.runId })).run;
      assert.equal(resumed.pause.reason, blocker);
      assert.equal(cleanups, 1);
      const releasedRun = await recoveredStore.acquireRunLease(run.runId);
      const releasedWorkspace = await recoveredStore.acquireWorktreeLease(
        f.projectPath,
        run.runId,
      );
      await releasedWorkspace.release();
      await releasedRun.release();
    });
  }
});

test("trusted directory cleanup retains Runner leases across control and configuration drift", async (t) => {
  for (const [entry, operation, target, configurationDrift] of [
    ["run", "execute", "allocation", false],
    ["resume", "inspectRequirements", "malformed", false],
    ["run", "execute", "malformed", true],
    ["resume", "inspectRequirements", "allocation", true],
  ]) {
    const name = `${entry}/${operation}: ${target}, configuration drift: ${configurationDrift}`;
    await t.test(name, async (t) => {
      const f = await fixture(t, {
        shouldDeclareClarificationArtifact: false,
      });
      const configurationPath = join(f.projectPath, "project.json");
      const configuration = JSON.stringify({ schemaVersion: 1 });
      if (configurationDrift) await writeFile(configurationPath, configuration);
      const metadata = join(f.root, "metadata");
      await mkdir(metadata);
      const pointer = join(f.projectPath, ".git");
      const original = `gitdir: ${metadata}\n`;
      await writeFile(pointer, original);
      const snapshot = createTrustedValidationSnapshot(
        {
          verify: {
            command: "node verify.js",
            executable: "node",
            arguments: ["verify.js"],
            capabilities: { scratch: true },
          },
        },
        ["verify"],
      );
      let runId;
      let allocation;
      let executions = 0;
      let workflows = 0;
      const service = createTrustedValidationService({
        git: noGit,
        environment: {},
        storageRoot: join(f.root, "validation-storage"),
        sandboxCommand: (command) => ({ command, environment: {} }),
        async runCommand(_command, { onNoLaunch }) {
          executions += 1;
          // The preparation fixture launches no process; settle its real custody.
          await onNoLaunch?.();
          const { executionResource: resource } = await f.store.loadRun(runId);
          allocation = join(resource.root.path, resource.id);
          await writeFile(
            join(allocation, "scratch", "retained.txt"),
            "owned\n",
          );
          await writeFile(
            pointer,
            target === "allocation" ? `gitdir: ${allocation}\n` : "invalid\n",
          );
          if (configurationDrift)
            await writeFile(configurationPath, `${configuration}\n`);
          return {
            status: "PASS",
            exitCode: 0,
            signal: null,
            timedOut: false,
            reason: "exit",
          };
        },
      });
      const runner = f.runner(
        async ({ run, runtime }) => {
          runId = run.runId;
          workflows += 1;
          await runtime.transition({
            pipelineState: {
              ...run.pipelineState,
              trustedValidation: snapshot,
            },
          });
          if (operation === "execute") {
            const before = await runtime.workspace.snapshot();
            return runtime.trustedValidation.execute({
              snapshot,
              commandIdentity: snapshot.commands[0].identity,
              bindings: {
                contentFingerprint: before.contentFingerprint,
                validationInfrastructureFingerprint: digest("infrastructure"),
                commandFingerprint: snapshot.commandFingerprint,
                configurationFingerprint: snapshot.configurationFingerprint,
              },
            });
          }
          return runtime.trustedValidation.inspectRequirements({
            inventory: [snapshot.commands[0].command],
          });
        },
        { trustedValidation: service },
      );
      const createInput = {
        ...f.input,
        ...(configurationDrift
          ? { projectConfigurationPath: configurationPath }
          : {}),
      };
      const input =
        entry === "run"
          ? createInput
          : { runId: (await runner.create(createInput)).run.runId };
      let failure;
      await assert.rejects(runner[entry](input), (cause) => {
        failure = cause;
        return true;
      });
      const retained = await f.store.loadRun(runId);
      assert.equal(retained.executionResource.phase, "allocated");
      assert.equal(retained.executionProcess, null);
      assert.equal(retained.preparation, null);
      await assert.rejects(f.store.acquireRunLease(runId), {
        code: "ERR_RUN_LEASED",
      });
      await assert.rejects(f.store.acquireWorktreeLease(f.projectPath, runId), {
        code: "ERR_WORKTREE_LEASED",
      });
      assert.equal(
        await readFile(join(allocation, "scratch", "retained.txt"), "utf8"),
        "owned\n",
      );
      const probes = f.probes.length;
      if (configurationDrift) {
        assert.equal(failure.code, "ERR_EXECUTION_PROCESS_ACTIVE");
        assert.equal(retained.pause.reason, "project_configuration_changed");
        // A saved safety pause must still attempt cleanup, retaining its
        // exact leases while current controls make removal unsafe.
        await assert.rejects(runner.resume({ runId }), {
          code:
            target === "allocation"
              ? "ERR_EXECUTION_PROCESS_ACTIVE"
              : "ERR_WORKSPACE_PATH",
        });
        assert.deepEqual(await f.store.loadRun(runId), retained);
        assert.equal(
          await readFile(join(allocation, "scratch", "retained.txt"), "utf8"),
          "owned\n",
        );
      }
      await writeFile(pointer, original);
      // Exercise cleanup with configuration both still changed and restored;
      // neither permits replay of the suspended workflow.
      if (configurationDrift && target === "malformed")
        await writeFile(configurationPath, configuration);
      const recovered = (await runner.resume({ runId })).run;
      assert.equal(
        recovered.pause.reason,
        configurationDrift
          ? "project_configuration_changed"
          : "workspace_changed",
      );
      assert.equal(recovered.executionResource, null);
      await assert.rejects(lstat(allocation), { code: "ENOENT" });
      if (!configurationDrift) {
        assert.equal(failure.executionResourceRetained, true);
        assert.ok(failure.code.startsWith("ERR_WORKSPACE_"));
      }
      if (configurationDrift) await writeFile(configurationPath, configuration);
      assert.deepEqual((await runner.resume({ runId })).run, recovered);
      assert.equal(executions, 1);
      assert.equal(workflows, 1);
      assert.equal(f.calls.length, 0);
      assert.equal(f.probes.length, probes);
      const runLease = await f.store.acquireRunLease(runId);
      const workspaceLease = await f.store.acquireWorktreeLease(
        f.projectPath,
        runId,
      );
      await workspaceLease.release();
      await runLease.release();
    });
  }
});

test("cold Codex allocation intent holds the same run and excludes foreign work without a recovery hook", async (t) => {
  const bootId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  const identity = (pid) => ({ bootId, startTicks: String(pid) });
  let firstOwnerAlive = true;
  const f = await fixture(t, {
    storeOptions: {
      processId: 100,
      processIsAlive: (pid) => firstOwnerAlive && pid === 100,
      processIdentity: identity,
    },
  });
  await mkdir(join(f.projectPath, "out"));
  const loss = new Error("Owner lost before scratch allocation.");
  const id = "11111111-1111-4111-8111-111111111111";
  // The fixture's state directory can live under the real managed scratch root.
  const parent = "/tmp/agent-runner-codex-4294967294";
  let runId;
  let issued = false;
  f.adapter.run = async (request) => {
    const intent = await request.onResource(
      {
        id,
        hostname: hostname(),
        commandIdentity: CODEX_STORAGE_IDENTITY,
        phase: "allocating",
        path: join(parent, `agent-runner-codex-workspace-${id}`),
        root: { path: parent, device: "1", inode: "2" },
        directory: null,
        children: null,
      },
      {
        kind: "intent",
        cleanup: () =>
          assert.fail("Unpublished live custody cannot cross owners."),
      },
    );
    await request.onResource(intent, {
      kind: "mkdir",
      canIssue: () => true,
      verify() {},
      initiate() {
        issued = true;
      },
    });
    throw loss;
  };
  const writer = f.runner(async ({ run, runtime }) => {
    runId = run.runId;
    await turn(runtime, run, "workspace-write", "implement");
  });
  await assert.rejects(writer.run(f.input), { name: "AgentBoundaryError" });
  firstOwnerAlive = false;
  const runStore = createRunStore({
    stateRoot: f.stateRoot,
    processId: 200,
    processIsAlive: (pid) => pid === 200,
    processIdentity: identity,
  });
  const builtin = PROVIDER_REGISTRY.get("codex");
  const { resources: _resources, ...withoutRecovery } = builtin;
  const providers = createProviderRegistry([
    withoutRecovery,
    PROVIDER_REGISTRY.get("claude"),
  ]);
  const trustedValidation = {
    ...createTrustedValidationService(),
    recoverResources: () =>
      assert.fail("A Codex reservation cannot reach trusted validation."),
  };
  const runner = f.runner(
    () => assert.fail("A held resource cannot reenter the workflow."),
    {
      runStore,
      providers,
      trustedValidation,
    },
  );
  const held = await runStore.loadRun(runId);
  assert.equal(issued, true);
  assert.equal(held.executionProcess, null);
  assert.equal(held.executionResource.phase, "allocating");
  const control = createMcpControlPlane({ runner, runStore });
  const { storageCustody } = await control.runStatus({ runId });
  assert.deepEqual(storageCustody, {
    status: "held",
    code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
  });
  let output = "";
  assert.equal(
    await main(["status", "--run", runId], {
      runner,
      stdout: {
        write: (chunk) => {
          output += chunk;
        },
      },
      stderr: { write: (chunk) => assert.fail(chunk) },
    }),
    0,
  );
  assert.match(output, /Codex writable-attempt storage custody is held/u);
  assert.match(output, /Resume the same run without an action/u);
  assert.ok(!output.includes(parent));
  await assert.rejects(runner.resume({ runId }), {
    code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
    message: "Codex writable-attempt storage custody is held.",
  });
  assert.deepEqual(
    (await control.runStatus({ runId })).storageCustody,
    storageCustody,
  );
  assert.deepEqual(
    (await runStore.loadRun(runId)).executionResource,
    held.executionResource,
  );
  await assert.rejects(
    runStore.acquireWorktreeLease(
      f.projectPath,
      "22222222-2222-4222-8222-222222222222",
    ),
    { code: "ERR_WORKTREE_LEASED" },
  );
});
