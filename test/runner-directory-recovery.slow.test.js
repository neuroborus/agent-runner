import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import filesystem from "node:fs";
import filesystemPromises, {
  lstat,
  mkdir,
  readFile,
  readlink,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { hostname } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

import {
  CLAUDE_STORAGE_IDENTITY,
  recoverClaudeStorage,
} from "../src/agents/claude/index.js";
import { CODEX_STORAGE_IDENTITY } from "../src/agents/codex/index.js";
import { parseRunnerConfiguration } from "../src/config/index.js";
import { main } from "../src/index.js";
import { createMcpControlPlane } from "../src/mcp/index.js";
import { createRunStore } from "../src/state/index.js";
import { createWorkspaceService } from "../src/workspace/index.js";
import {
  claudeRecoveryProviders,
  mountRow,
  provingTopology,
  UNAVAILABLE_STORAGE_EVIDENCE,
} from "./support/claude-storage-evidence.js";
import { writeExternalClarificationConfiguration } from "./support/clarification-append.js";
import {
  directoryFixture as fixture,
  turn,
} from "./support/runner-directory.js";

test("confined Git control aliases retain exact-key exclusion against a legacy root lease", async (t) => {
  for (const alias of ["HEAD", "objects", "refs"]) {
    await t.test(alias, async (t) => {
      const f = await fixture(t, { contained: true });
      const metadata = join(f.repository, ".git");
      await mkdir(metadata);
      for (const name of ["objects", "refs"]) {
        const target = name === alias ? `${name}-data` : name;
        await mkdir(join(metadata, target));
        if (name === alias) await symlink(target, join(metadata, name));
      }
      await mkdir(join(metadata, "refs", "heads"));
      await writeFile(
        join(metadata, "refs", "heads", "main"),
        `${"a".repeat(40)}\n`,
      );
      if (alias === "HEAD")
        await symlink("refs/heads/main", join(metadata, "HEAD"));
      else await writeFile(join(metadata, "HEAD"), "ref: refs/heads/main\n");

      // Pre-scope leases have only their canonical key and owner record.
      const key = createHash("sha256").update(f.repository).digest("hex");
      const leaseDirectory = join(f.stateRoot, "worktrees", key);
      await mkdir(leaseDirectory, { recursive: true });
      await writeFile(
        join(leaseDirectory, ".lease"),
        JSON.stringify({
          runId: "11111111-1111-4111-8111-111111111111",
          token: "22222222-2222-4222-8222-222222222222",
          pid: process.pid,
          hostname: hostname(),
          acquiredAt: "2026-01-01T00:00:00.000Z",
        }),
      );
      await assert.rejects(readFile(join(leaseDirectory, "scope.json")), {
        code: "ENOENT",
      });
      const runner = f.runner(() =>
        assert.fail(
          "A held root lease must prevent directory workflow execution.",
        ),
      );
      const { run } = await runner.create(f.input);
      assert.equal(run.workspace.leasePath, f.repository);
      await assert.rejects(runner.resume({ runId: run.runId }), {
        code: "ERR_WORKTREE_LEASED",
      });
      assert.equal(f.calls.length, 0);
    });
  }
});

test("parent and child directory lifecycles cannot own the same declared output concurrently", async (t) => {
  const f = await fixture(t);
  const child = join(f.projectPath, "child");
  await mkdir(child);
  const output = join(child, "result.txt");
  const runner = f.runner(
    async ({ run, runtime }) =>
      runtime.transition({
        pipelineState: { ...run.pipelineState, workflowState: "COMPLETED" },
      }),
    {
      selection: () => ({
        kind: "directory",
        lease: "exclusive",
        outputPaths: [output],
      }),
    },
  );
  const parentRun = (await runner.create(f.input)).run;
  const childRun = (await runner.create({ ...f.input, projectPath: child }))
    .run;
  const held = await f.store.acquireWorktreeLease(
    f.projectPath,
    parentRun.runId,
  );
  try {
    assert.equal(
      await f.store.worktreeLeaseOwner(child, childRun.runId),
      parentRun.runId,
    );
    await assert.rejects(runner.resume({ runId: childRun.runId }), {
      code: "ERR_WORKTREE_LEASED",
    });
    assert.equal(f.calls.length, 0);
  } finally {
    await held.release();
  }
  assert.equal(
    (await runner.resume({ runId: childRun.runId })).run.pipelineState
      .workflowState,
    "COMPLETED",
  );

  // Separate service instances share admission; simultaneous attempts cannot
  // both pass an overlap check before either publishes its lease.
  const other = createRunStore({ stateRoot: f.stateRoot });
  const admitted = await Promise.allSettled([
    f.store.acquireWorktreeLease(f.projectPath, parentRun.runId),
    other.acquireWorktreeLease(child, childRun.runId),
  ]);
  try {
    assert.equal(
      admitted.filter(({ status }) => status === "fulfilled").length,
      1,
    );
    assert.equal(
      admitted.find(({ status }) => status === "rejected").reason.code,
      "ERR_WORKTREE_LEASED",
    );
  } finally {
    for (const result of admitted)
      if (result.status === "fulfilled") await result.value.release();
  }

  const bootId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  const oldStore = createRunStore({
    stateRoot: f.stateRoot,
    processId: 100,
    processIsAlive: (pid) => pid === 100,
    processIdentity: (pid) => ({ bootId, startTicks: String(pid) }),
  });
  await oldStore.acquireWorktreeLease(f.projectPath, parentRun.runId);
  const replacement = createRunStore({
    stateRoot: f.stateRoot,
    processId: 200,
    processIsAlive: (pid) => pid === 200,
    processIdentity: (pid) => ({ bootId, startTicks: String(pid) }),
  });
  // Dead reservations remain barriers to a different scope until ordinary
  // same-key recovery reconciles and releases them.
  await assert.rejects(
    replacement.acquireWorktreeLease(child, childRun.runId),
    {
      code: "ERR_WORKTREE_LEASED",
    },
  );
  const recovered = await replacement.acquireWorktreeLease(
    f.projectPath,
    parentRun.runId,
  );
  await recovered.release();
  const releasedChild = await replacement.acquireWorktreeLease(
    child,
    childRun.runId,
  );
  await releasedChild.release();
});

test("directory output publication returns retired process revisions and preserves arriving roots", async (t) => {
  for (const arriving of [false, true]) {
    await t.test(
      arriving ? "arriving empty root" : "absent root",
      async (t) => {
        const f = await fixture(t);
        const path = join(f.projectPath, "out");
        let inode;
        let runId;
        let intent;
        let registrations = 0;
        const store = {
          ...f.store,
          async recordExecutionProcess(lease, pid, proof) {
            const next = await f.store.recordExecutionProcess(
              lease,
              pid,
              proof,
            );
            if (pid !== null) {
              registrations += 1;
              assert.deepEqual(next.pipelineState.outputIntent, intent);
              await assert.rejects(lstat(path), { code: "ENOENT" });
              inode = (await lstat(intent.staging.path, { bigint: true })).ino;
              if (arriving) {
                await mkdir(path);
                inode = (await lstat(path, { bigint: true })).ino;
              }
            }
            return next;
          },
        };
        const runner = f.runner(
          async ({ run, runtime }) => {
            runId = run.runId;
            intent = await runtime.workspace.inspectOutputDirectory(path);
            const journaled = await runtime.transition({
              pipelineState: { ...run.pipelineState, outputIntent: intent },
            });
            const response =
              await runtime.workspace.prepareOutputDirectory(intent);
            assert.equal(response.run.executionProcess, null);
            assert.ok(response.run.revision > journaled.revision);
            assert.equal(response.prepared.identity.inode, String(inode));
            return runtime.transition(
              {
                pipelineState: {
                  ...response.run.pipelineState,
                  workflowState: "COMPLETED",
                },
              },
              { expectedRevision: response.run.revision },
            );
          },
          {
            runStore: store,
            assertOutputPreparation(run, supplied) {
              assert.deepEqual(run.pipelineState.outputIntent, supplied);
            },
          },
        );
        if (arriving) {
          await assert.rejects(runner.run(f.input), {
            code: "ERR_WORKSPACE_OUTPUT_AMBIGUOUS",
          });
          assert.equal((await lstat(intent.staging.path)).isDirectory(), true);
        } else {
          assert.equal(
            (await runner.run(f.input)).run.pipelineState.workflowState,
            "COMPLETED",
          );
          await assert.rejects(lstat(intent.staging.path), { code: "ENOENT" });
        }
        assert.equal(registrations, 1);
        assert.equal((await lstat(path, { bigint: true })).ino, inode);
        assert.equal((await f.store.loadRun(runId)).executionProcess, null);
        assert.equal(f.calls.length, 0);
      },
    );
  }
});

test("initial directory execution retains process-only ownership for same-instance resume", async (t) => {
  const bootId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  let executionAlive = true;
  const f = await fixture(t, {
    storeOptions: {
      hostName: "fixture-host",
      processId: 100,
      processIsAlive: (pid) => pid === 100 || (pid === 300 && executionAlive),
      processIdentity: (pid) => ({ bootId, startTicks: String(pid) }),
    },
  });
  await mkdir(join(f.projectPath, "out"));
  const namespaceId = await readlink("/proc/self/ns/pid");
  const failure = Object.assign(new Error("Fixture process ownership lost."), {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
  });
  f.adapter.run = async (request) => {
    f.calls.push(request);
    await request.onProcess(300, {
      processIdentity: { bootId, startTicks: "300" },
      namespaceId,
      ancestryBaseline: [{ bootId, pid: 100, startTicks: "100" }],
    });
    throw failure;
  };
  let runId;
  let recoveries = 0;
  const runner = f.runner(
    async ({ run, runtime }) => {
      if (runId === undefined) {
        runId = run.runId;
        await turn(runtime, run, "workspace-write", "implement");
        assert.fail("Unresolved ownership must reject the initial turn.");
      }
      assert.equal(run.executionProcess, null);
      assert.equal(run.activeTurn.phase, "implement");
      await runtime.finishAgentTurn(run.activeTurn);
      return runtime.transition({
        pipelineState: { ...run.pipelineState, workflowState: "COMPLETED" },
      });
    },
    {
      inspectSessionProcesses(pid) {
        assert.equal(pid, 300);
        recoveries += 1;
        return [];
      },
    },
  );
  await assert.rejects(runner.run(f.input), {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
  });
  const retained = await f.store.loadRun(runId);
  assert.equal(retained.executionProcess.pid, 300);
  assert.equal(retained.executionResource, null);
  assert.equal(retained.preparation, null);
  await assert.rejects(f.store.acquireRunLease(runId), {
    code: "ERR_RUN_LEASED",
  });

  executionAlive = false;
  const resumed = (await runner.resume({ runId })).run;
  assert.equal(resumed.pipelineState.workflowState, "COMPLETED");
  assert.equal(resumed.executionProcess, null);
  assert.equal(resumed.activeTurn, null);
  assert.equal(recoveries, 1);
  assert.equal(f.calls.length, 1);
  const releasedRun = await f.store.acquireRunLease(runId);
  const releasedWorkspace = await f.store.acquireWorktreeLease(
    f.projectPath,
    runId,
  );
  await releasedWorkspace.release();
  await releasedRun.release();
});

test("directory inspection failure retains process-only ownership for same-instance recovery", async (t) => {
  const bootA = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  const bootB = "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee";
  const f = await fixture(t, {
    storeOptions: {
      hostName: "fixture-host",
      processId: 100,
      processIsAlive: (pid) => pid === 100,
      processIdentity: (pid) => ({ bootId: bootA, startTicks: String(pid) }),
    },
  });
  const controls = join(f.root, "metadata");
  const pointer = join(f.projectPath, ".git");
  await mkdir(controls);
  const original = `gitdir: ${controls}\n`;
  await writeFile(pointer, original);
  const workflow = () => assert.fail("Recovery must not invoke the workflow.");
  const { run } = await f.runner(workflow).create(f.input);
  const lease = await f.store.acquireRunLease(run.runId);
  await f.store.transitionRun(lease, {
    activeTurn: { role: "planner", phase: "implement" },
  });
  await f.store.recordExecutionProcess(lease, 300, {
    processIdentity: { bootId: bootA, startTicks: "300" },
    namespaceId: "pid:[1234]",
  });
  await assert.rejects(lease.release(), {
    code: "ERR_EXECUTION_PROCESS_ACTIVE",
  });
  const recoveredStore = createRunStore({
    stateRoot: f.stateRoot,
    hostName: "fixture-host",
    processId: 200,
    processIsAlive: (pid) => pid === 200,
    processIdentity: (pid) => ({ bootId: bootB, startTicks: String(pid) }),
  });
  const runner = f.runner(workflow, { runStore: recoveredStore });
  const probes = f.probes.length;
  await writeFile(pointer, "invalid\n");
  await assert.rejects(runner.resume({ runId: run.runId }), {
    code: "ERR_WORKSPACE_PATH",
  });
  const retained = await recoveredStore.loadRun(run.runId);
  assert.equal(retained.executionProcess.pid, 300);
  assert.equal(retained.executionResource, null);
  await assert.rejects(recoveredStore.acquireRunLease(run.runId), {
    code: "ERR_RUN_LEASED",
  });

  await writeFile(pointer, original);
  await rm(join(f.projectPath, "input.txt"));
  const paused = (await runner.resume({ runId: run.runId })).run;
  assert.equal(paused.pause.reason, "workspace_changed");
  assert.equal(paused.executionProcess, null);
  assert.equal(paused.executionResource, null);
  assert.equal(paused.activeTurn, null);
  assert.equal(f.probes.length, probes);
  assert.equal(f.calls.length, 0);
  const released = await recoveredStore.acquireRunLease(run.runId);
  await released.release();
});

test("live directory storage cleanup retains Runner ownership for same-instance recovery", async (t) => {
  const f = await fixture(t);
  await mkdir(join(f.projectPath, "out"));
  const metadata = join(f.root, "metadata");
  const pointer = join(f.projectPath, ".git");
  await mkdir(metadata);
  const original = `gitdir: ${metadata}\n`;
  await writeFile(pointer, original);
  const storagePath = join(f.root, `agent-runner-claude-${process.getuid()}`);
  const id = "11111111-1111-4111-8111-111111111111";
  await mkdir(storagePath, { mode: 0o700 });
  const root = await lstat(storagePath, { bigint: true });
  const allocation = join(storagePath, id);
  let resource;
  f.adapter.run = async (request) => {
    f.calls.push(request);
    const intent = {
      id,
      hostname: hostname(),
      commandIdentity: CLAUDE_STORAGE_IDENTITY,
      phase: "allocating",
      root: {
        path: storagePath,
        device: String(root.dev),
        inode: String(root.ino),
      },
      directory: null,
    };
    await request.onResource(intent);
    await mkdir(allocation, { mode: 0o700 });
    const directory = await lstat(allocation, { bigint: true });
    resource = {
      ...intent,
      phase: "allocated",
      directory: {
        device: String(directory.dev),
        inode: String(directory.ino),
      },
    };
    await request.onResource(resource);
    await writeFile(join(allocation, "protected.txt"), "Preserve.\n");
    await writeFile(pointer, `gitdir: ${allocation}\n`);
    await recoverClaudeStorage(
      { ...request, resource },
      UNAVAILABLE_STORAGE_EVIDENCE,
    );
    assert.fail("Changed controls must prevent live storage cleanup.");
  };
  let runId;
  const runner = f.runner(
    async ({ run, runtime }) => {
      runId = run.runId;
      await turn(runtime, run, "workspace-write", "implement");
    },
    {
      adapters: { claude: f.adapter },
      providers: claudeRecoveryProviders(UNAVAILABLE_STORAGE_EVIDENCE),
      loadConfiguration: async () =>
        parseRunnerConfiguration(
          JSON.stringify({
            schemaVersion: 1,
            defaultBackend: "claude",
            pipelines: { "plan-authoring": { mode: "lazy" } },
          }),
        ),
    },
  );
  await assert.rejects(runner.run(f.input), {
    code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
  });
  const retained = await f.store.loadRun(runId);
  assert.deepEqual(retained.executionResource, resource);
  assert.equal(retained.executionProcess, null);
  assert.equal(retained.activeTurn.phase, "implement");
  assert.equal(
    await readFile(join(allocation, "protected.txt"), "utf8"),
    "Preserve.\n",
  );
  await assert.rejects(f.store.acquireRunLease(runId), {
    code: "ERR_RUN_LEASED",
  });
  await assert.rejects(f.store.acquireWorktreeLease(f.projectPath, runId), {
    code: "ERR_WORKTREE_LEASED",
  });
  const probes = f.probes.length;
  await assert.rejects(runner.resume({ runId }), {
    code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
  });

  await writeFile(pointer, original);
  await rm(join(f.projectPath, "input.txt"));
  const paused = (await runner.resume({ runId })).run;
  assert.equal(paused.pause.reason, "workspace_changed");
  assert.equal(paused.executionResource, null);
  assert.equal(paused.activeTurn, null);
  await assert.rejects(lstat(allocation), { code: "ENOENT" });
  assert.equal(f.calls.length, 1);
  assert.equal(f.probes.length, probes);
  const runLease = await f.store.acquireRunLease(runId);
  const workspaceLease = await f.store.acquireWorktreeLease(
    f.projectPath,
    runId,
  );
  await workspaceLease.release();
  await runLease.release();
});

test("interrupted Claude recovery retains allocations referenced by changed directory controls", async (t) => {
  const bootA = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  const bootB = "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee";
  const f = await fixture(t, {
    storeOptions: {
      hostName: "fixture-host",
      processId: 100,
      processIsAlive: (pid) => pid === 100,
      processIdentity: (pid) => ({ bootId: bootA, startTicks: String(pid) }),
    },
  });
  const controls = join(f.root, "metadata");
  const pointer = join(f.projectPath, ".git");
  await mkdir(controls);
  await writeFile(pointer, `gitdir: ${controls}\n`);
  const workflow = () => assert.fail("Recovery must not invoke the workflow.");
  const { run } = await f.runner(workflow).create(f.input);
  const lease = await f.store.acquireRunLease(run.runId);
  await f.store.acquireWorktreeLease(run.workspace.leasePath, run.runId);
  await f.store.transitionRun(lease, {
    activeTurn: { role: "planner", phase: "implement" },
  });
  const storagePath = join(f.root, `agent-runner-claude-${process.getuid()}`);
  const id = "11111111-1111-4111-8111-111111111111";
  await mkdir(storagePath, { mode: 0o700 });
  const root = await lstat(storagePath, { bigint: true });
  const intent = {
    id,
    hostname: hostname(),
    commandIdentity: CLAUDE_STORAGE_IDENTITY,
    phase: "allocating",
    root: {
      path: storagePath,
      device: String(root.dev),
      inode: String(root.ino),
    },
    directory: null,
  };
  await f.store.recordExecutionResource(lease, intent);
  const allocation = join(storagePath, id);
  await mkdir(allocation, { mode: 0o700 });
  const directory = await lstat(allocation, { bigint: true });
  const resource = {
    ...intent,
    phase: "allocated",
    directory: { device: String(directory.dev), inode: String(directory.ino) },
  };
  await f.store.recordExecutionResource(lease, resource);
  await writeFile(
    join(allocation, "protected.txt"),
    "retain control content\n",
  );
  await assert.rejects(lease.release(), {
    code: "ERR_EXECUTION_PROCESS_ACTIVE",
  });
  await writeFile(pointer, `gitdir: ${allocation}\n`);
  assert.equal(
    await createWorkspaceService().exclusionPath({
      workspacePath: f.projectPath,
    }),
    run.workspace.leasePath,
  );
  const recoveredStore = createRunStore({
    stateRoot: f.stateRoot,
    hostName: "fixture-host",
    processId: 200,
    processIsAlive: (pid) => pid === 200,
    processIdentity: (pid) => ({ bootId: bootB, startTicks: String(pid) }),
  });
  const runner = f.runner(workflow, {
    runStore: recoveredStore,
    providers: claudeRecoveryProviders(UNAVAILABLE_STORAGE_EVIDENCE),
  });
  const probes = f.probes.length;
  // Boundary inspection can fail before resource cleanup is reached. Retain
  // the same owner's lease handle so repairing the pointer permits recovery.
  await writeFile(pointer, "invalid\n");
  await assert.rejects(runner.resume({ runId: run.runId }), {
    code: "ERR_WORKSPACE_PATH",
  });
  assert.deepEqual(
    (await recoveredStore.loadRun(run.runId)).executionResource,
    resource,
  );
  await writeFile(pointer, `gitdir: ${allocation}\n`);
  await assert.rejects(runner.resume({ runId: run.runId }), {
    code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
  });
  assert.equal(
    await readFile(join(allocation, "protected.txt"), "utf8"),
    "retain control content\n",
  );
  const retained = await recoveredStore.loadRun(run.runId);
  assert.deepEqual(retained.executionResource, resource);
  assert.deepEqual(retained.activeTurn, {
    role: "planner",
    phase: "implement",
  });
  assert.equal(f.probes.length, probes);
  assert.equal(f.calls.length, 0);

  // Restoring the pointer permits cleanup, even if a frozen input was deleted.
  await writeFile(pointer, `gitdir: ${controls}\n`);
  await rm(join(f.projectPath, "input.txt"));
  const paused = (await runner.resume({ runId: run.runId })).run;
  assert.equal(paused.pause.reason, "workspace_changed");
  assert.equal(paused.executionResource, null);
  await assert.rejects(lstat(allocation), { code: "ENOENT" });
  assert.equal(f.probes.length, probes);
  assert.equal(f.calls.length, 0);
});

test("interrupted Claude recovery refuses contradictory mount evidence before deletion", async (t) => {
  const bootA = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  const bootB = "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee";
  const f = await fixture(t, {
    storeOptions: {
      hostName: "fixture-host",
      processId: 100,
      processIsAlive: (pid) => pid === 100,
      processIdentity: (pid) => ({ bootId: bootA, startTicks: String(pid) }),
    },
  });
  const workflow = () => assert.fail("Recovery must not invoke the workflow.");
  const { run } = await f.runner(workflow).create(f.input);
  const lease = await f.store.acquireRunLease(run.runId);
  await f.store.acquireWorktreeLease(run.workspace.leasePath, run.runId);
  await f.store.transitionRun(lease, {
    activeTurn: { role: "planner", phase: "implement" },
  });
  const storagePath = join(f.root, `agent-runner-claude-${process.getuid()}`);
  const id = "11111111-1111-4111-8111-111111111111";
  await mkdir(storagePath, { mode: 0o700 });
  const root = await lstat(storagePath, { bigint: true });
  const intent = {
    id,
    hostname: hostname(),
    commandIdentity: CLAUDE_STORAGE_IDENTITY,
    phase: "allocating",
    root: {
      path: storagePath,
      device: String(root.dev),
      inode: String(root.ino),
    },
    directory: null,
  };
  await f.store.recordExecutionResource(lease, intent);
  const allocation = join(storagePath, id);
  await mkdir(allocation, { mode: 0o700 });
  const directory = await lstat(allocation, { bigint: true });
  const resource = {
    ...intent,
    phase: "allocated",
    directory: { device: String(directory.dev), inode: String(directory.ino) },
  };
  await f.store.recordExecutionResource(lease, resource);
  await writeFile(
    join(allocation, "protected.txt"),
    "retain mounted content\n",
  );
  await assert.rejects(lease.release(), {
    code: "ERR_EXECUTION_PROCESS_ACTIVE",
  });

  // A bind view inside the project maps onto the allocation's backing path.
  // Path-only checks cannot observe it.
  const proving = provingTopology(storagePath);
  const [mountId, , device] = proving.split(" ");
  const view = join(f.projectPath, "view");
  let topology =
    proving + mountRow(BigInt(mountId) + 1n, allocation, view, device);
  const recoveredStore = createRunStore({
    stateRoot: f.stateRoot,
    hostName: "fixture-host",
    processId: 200,
    processIsAlive: (pid) => pid === 200,
    processIdentity: (pid) => ({ bootId: bootB, startTicks: String(pid) }),
  });
  const competitor = createRunStore({
    stateRoot: f.stateRoot,
    hostName: "fixture-host",
    processId: 300,
    processIsAlive: (pid) => pid === 200 || pid === 300,
    processIdentity: (pid) => ({ bootId: bootB, startTicks: String(pid) }),
  });
  const runner = f.runner(workflow, {
    runStore: recoveredStore,
    providers: claudeRecoveryProviders({ readTopology: () => topology }),
  });
  const probes = f.probes.length;
  await assert.rejects(runner.resume({ runId: run.runId }), {
    code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
  });
  const retained = await recoveredStore.loadRun(run.runId);
  assert.deepEqual(retained.executionResource, resource);
  assert.deepEqual(retained.activeTurn, {
    role: "planner",
    phase: "implement",
  });
  assert.equal(
    await readFile(join(allocation, "protected.txt"), "utf8"),
    "retain mounted content\n",
  );
  assert.equal(f.probes.length, probes);
  assert.equal(f.calls.length, 0);
  await assert.rejects(competitor.acquireRunLease(run.runId), {
    code: "ERR_RUN_LEASED",
  });
  await assert.rejects(
    competitor.acquireWorktreeLease(f.projectPath, run.runId),
    { code: "ERR_WORKTREE_LEASED" },
  );

  // Stable proving evidence settles custody before the input-change pause.
  topology = proving;
  await rm(join(f.projectPath, "input.txt"));
  const paused = (await runner.resume({ runId: run.runId })).run;
  assert.equal(paused.pause.reason, "workspace_changed");
  assert.equal(paused.executionResource, null);
  await assert.rejects(lstat(allocation), { code: "ENOENT" });
  assert.equal(f.probes.length, probes);
  assert.equal(f.calls.length, 0);
  const runLease = await competitor.acquireRunLease(run.runId);
  const workspaceLease = await competitor.acquireWorktreeLease(
    f.projectPath,
    run.runId,
  );
  await workspaceLease.release();
  await runLease.release();
});

async function allocateScratch(
  request,
  cleanup,
  parent = "/tmp/agent-runner-codex-1000",
) {
  const id = "11111111-1111-4111-8111-111111111111";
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
    { kind: "intent", cleanup },
  );
  await request.onResource(intent, {
    kind: "mkdir",
    canIssue: () => true,
    verify() {},
    initiate() {},
  });
  return request.onResource(intent, {
    kind: "allocated",
    verify() {},
    directory: { device: "1", inode: "3" },
    children: {
      tmp: { device: "1", inode: "4" },
      cache: { device: "1", inode: "5" },
      runtime: { device: "1", inode: "6" },
    },
  });
}

async function assertScratchRecovery(t, failPreparation) {
  const f = await fixture(t);
  await mkdir(join(f.projectPath, "out"));
  let runId;
  let clearCalls = 0;
  let removals = 0;
  let nativeCalls = 0;
  let liveStatus;
  const runStore = {
    ...f.store,
    async recordStorageCustody(lease, scope, value, operation, role) {
      if (operation.kind === "clear") clearCalls += 1;
      const result = await f.store.recordStorageCustody(
        lease,
        scope,
        value,
        operation,
        role,
      );
      if (!failPreparation && operation.kind === "clear" && clearCalls === 1)
        throw new Error("Lost scratch clear acknowledgement.");
      return result;
    },
  };
  const observerStore = createRunStore({ stateRoot: f.stateRoot });
  const observer = f.runner(
    () => assert.fail("Status cannot enter the workflow."),
    { runStore: observerStore },
  );
  const observerControl = createMcpControlPlane({
    runner: observer,
    runStore: observerStore,
  });
  f.adapter.run = async (request) => {
    assert.equal(++nativeCalls, 1);
    let value;
    const cleanup = () =>
      request.onResource(value, {
        kind: "clear",
        async prepare() {
          if (clearCalls !== 1) return;
          const current = await runStore.loadRun(runId);
          assert.equal(current.executionResource.phase, "allocated");
          assert.equal(current.executionProcess, null);
          liveStatus = await observerControl.runStatus({ runId });
          if (failPreparation)
            throw new Error("Scratch helper could not settle.");
        },
        discardPreparation() {},
        settle() {
          removals += 1;
          return "synced-removal";
        },
      });
    value = await allocateScratch(request, cleanup);
    await cleanup();
    assert.fail("Scratch preparation or acknowledgement must fail.");
  };
  const runner = f.runner(
    async ({ run, runtime }) => {
      runId = run.runId;
      if (run.activeTurn === null) {
        await turn(runtime, run, "workspace-write", "implement");
        assert.fail("An unconfirmed clear cannot accept the attempt.");
      }
      assert.equal(clearCalls, 2);
      assert.equal(removals, 1);
      await runtime.finishAgentTurn(run.activeTurn);
      return runtime.transition({
        pipelineState: { ...run.pipelineState, workflowState: "DONE" },
      });
    },
    { runStore },
  );
  const control = createMcpControlPlane({ runner, runStore });
  await assert.rejects(runner.run(f.input), { name: "AgentBoundaryError" });
  assert.deepEqual(liveStatus.storageCustody, { status: "active", code: null });
  const expectedHold = {
    status: "held",
    code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
  };
  assert.deepEqual(
    (await control.runStatus({ runId })).storageCustody,
    expectedHold,
  );
  if (failPreparation) {
    const observed = await observerControl.runStatus({ runId });
    assert.equal(observed.execution.leaseOwner, "live");
    assert.deepEqual(observed.storageCustody, expectedHold);
    assert.equal((await observer.status(runId)).canReconcileStorage, false);
    assert.equal((await runner.status(runId)).canReconcileStorage, true);
    assert.equal(
      (await observerStore.loadRun(runId)).executionResource.phase,
      "allocated",
    );
  } else {
    assert.equal((await f.store.loadRun(runId)).executionResource, null);
  }
  assert.equal(await f.store.runIsLeased(runId), true);
  assert.equal(await f.store.worktreeIsLeased(f.projectPath, runId), true);
  assert.equal(
    (await runner.resume({ runId })).run.pipelineState.workflowState,
    "DONE",
  );
  assert.equal(await f.store.runIsLeased(runId), false);
  assert.equal(await f.store.worktreeIsLeased(f.projectPath, runId), false);
  assert.equal(
    (await observerControl.runStatus({ runId })).storageCustody,
    null,
  );
}

test("same-owner resume verifies an appended Codex clear before releasing custody", async (t) => {
  await assertScratchRecovery(t, false);
});

test("a separate observer reports journaled scratch cleanup pending under a live lease", async (t) => {
  await assertScratchRecovery(t, true);
});

function traceRecoveryLeases(store, trace) {
  const originalLeases = new WeakMap();
  const scopes = {
    acquireRunLease: "run",
    acquireWorktreeLease: "workspace",
    acquireInfrastructureLease: "infrastructure",
  };
  return new Proxy(
    {},
    {
      get(_target, name) {
        const method = store[name];
        if (typeof method !== "function") return method;
        const unwrap = (args) =>
          args.map((arg) => originalLeases.get(arg) ?? arg);
        if (!Object.hasOwn(scopes, name))
          return (...args) => method(...unwrap(args));
        return async (...args) => {
          const result = await method(...unwrap(args));
          const scope = scopes[name];
          trace.acquisitions.push([scope, args[0]]);
          const handle = {
            ...result,
            async release() {
              try {
                await result.release();
                trace.releases.push([scope, null, null]);
              } catch (error) {
                trace.releases.push([
                  scope,
                  error.code,
                  error.ownershipDiagnostic?.site,
                ]);
                throw error;
              }
            },
          };
          originalLeases.set(handle, result);
          return handle;
        };
      },
    },
  );
}

async function guardColdScratch(
  t,
  recordedParent,
  fixtureRoot,
  attempts,
  operation,
) {
  const managedParent = `/tmp/agent-runner-codex-${process.geteuid()}`;
  const mocks = [];
  const { O_RDWR, O_WRONLY, O_CREAT, O_TRUNC, O_APPEND } = filesystem.constants;
  const writeFlags = O_RDWR | O_WRONLY | O_CREAT | O_TRUNC | O_APPEND;
  const controlNames = new Set([
    ".git",
    ".agents",
    ".codex",
    ".claude",
    ".claude.json",
  ]);

  function isScratchPath(path, method, flags) {
    if (typeof path !== "string") return false;
    const descriptor = /^\/proc\/self\/fd\/\d+(?=\/|$)/u.exec(path)?.[0];
    if (descriptor !== undefined) {
      try {
        path =
          filesystem.readlinkSync(descriptor) + path.slice(descriptor.length);
      } catch {
        // An unavailable descriptor cannot address a pinned scratch entry.
        return false;
      }
    }
    const absolute = resolve(path);
    if (
      absolute === recordedParent ||
      absolute.startsWith(`${recordedParent}/`)
    )
      return true;
    if (absolute === managedParent) return true;
    if (!absolute.startsWith(`${managedParent}/`)) return false;

    // When TMPDIR is under the managed parent, Runner can still use the
    // disposable fixture and inspect its ancestors' controls read-only.
    if (absolute.startsWith(`${fixtureRoot}/`)) return false;
    if (
      (method === "open" || method === "openSync") &&
      (flags === "r" ||
        (typeof flags === "number" && (flags & writeFlags) === 0))
    ) {
      const pathParts = absolute.split("/");
      const control = pathParts.findIndex((part) => controlNames.has(part));
      if (control !== -1) {
        const ancestor = pathParts.slice(0, control).join("/");
        return !fixtureRoot.startsWith(`${ancestor}/`);
      }
    }
    return true;
  }
  function guard(fs, method, pathCount) {
    const original = fs[method];
    mocks.push(
      t.mock.method(fs, method, (...args) => {
        if (
          args
            .slice(0, pathCount)
            .some((path) => isScratchPath(path, method, args[1]))
        ) {
          attempts.push(method);
          assert.fail(`Cold recovery attempted scratch access via ${method}.`);
        }
        return original(...args);
      }),
    );
  }
  // Guard descriptor acquisition for pinned cleanup as well as direct removal
  // and staging of a retirement entry beneath either scratch parent.
  for (const [method, pathCount] of [
    ["open", 1],
    ["mkdir", 1],
    ["rename", 2],
    ["rm", 1],
    ["rmdir", 1],
    ["unlink", 1],
  ]) {
    guard(filesystem, method, pathCount);
    guard(filesystem, `${method}Sync`, pathCount);
    guard(filesystemPromises, method, pathCount);
  }
  syncBuiltinESMExports();
  try {
    return await operation();
  } finally {
    for (const mock of mocks) mock.mock.restore();
    syncBuiltinESMExports();
  }
}

test("cold Codex scratch custody survives external infrastructure recovery twice", async (t) => {
  const bootId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  const live = new Set([100, 300, 400]);
  const ownerOptions = (processId) => ({
    processId,
    processIsAlive: (pid) => live.has(pid),
    processIdentity: (pid) => ({ bootId, startTicks: String(pid) }),
  });
  const f = await fixture(t, {
    storeOptions: ownerOptions(100),
    bindClarificationRoot: true,
  });
  const infrastructure = join(f.root, "infrastructure");
  const projectConfigurationPath =
    await writeExternalClarificationConfiguration({
      projectPath: f.projectPath,
      rootPath: infrastructure,
      artifactRoot: "artifacts",
    });
  const output = join(f.projectPath, "out");
  await mkdir(output);
  const candidate = join(output, "candidate.txt");
  const bytes = Buffer.from("Retain candidate.\n");
  const namespaceId = await readlink("/proc/self/ns/pid");
  const failure = Object.assign(new Error("Fixture process ownership lost."), {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
  });
  const scratchParent = "/tmp/agent-runner-codex-4294967294";
  let resource;
  f.adapter.run = async (request) => {
    f.calls.push(request);
    resource = await allocateScratch(
      request,
      () => assert.fail("The original owner cannot settle this fixture."),
      scratchParent,
    );
    await request.onProcess(300, {
      processIdentity: { bootId, startTicks: "300" },
      namespaceId,
      ancestryBaseline: [{ bootId, pid: 100, startTicks: "100" }],
    });
    await writeFile(candidate, bytes);
    throw failure;
  };
  const initial = f.runner(({ run, runtime }) =>
    turn(runtime, run, "workspace-write", "implement"),
  );
  const { run: created } = await initial.create({
    ...f.input,
    projectConfigurationPath,
  });
  const { runId } = created;
  assert.equal(created.pipelineState.clarificationRoot, infrastructure);
  assert.equal(
    created.projectConfigurationProtection.infrastructureRoot,
    infrastructure,
  );
  await assert.rejects(initial.resume({ runId }), { code: failure.code });
  const interrupted = await f.store.loadRun(runId);
  assert.equal(interrupted.executionProcess.pid, 300);
  assert.deepEqual(interrupted.executionResource, resource);
  live.delete(300);
  live.delete(100);

  const openStore = (pid) =>
    createRunStore({ stateRoot: f.stateRoot, ...ownerOptions(pid) });
  const observer = openStore(400);
  const foreign = "22222222-2222-4222-8222-222222222222";
  async function assertRetained() {
    const saved = await observer.loadRun(runId);
    assert.equal(saved.executionProcess, null);
    assert.equal(saved.preparation, null);
    assert.deepEqual(saved.executionResource, resource);
    assert.deepEqual(saved.activeTurn, interrupted.activeTurn);
    assert.deepEqual(saved.pipelineState, interrupted.pipelineState);
    assert.deepEqual(await readFile(candidate), bytes);
    await assert.rejects(
      observer.acquireWorktreeLease(f.projectPath, foreign),
      { code: "ERR_WORKTREE_LEASED" },
    );
    await assert.rejects(
      observer.acquireInfrastructureLease(infrastructure, foreign),
      { code: "ERR_WORKTREE_LEASED" },
    );
    assert.equal(f.calls.length, 1);
    return saved;
  }

  const traces = [];
  let processInspections = 0;
  function openRecovery(pid) {
    live.add(pid);
    const store = openStore(pid);
    const trace = {
      stage: null,
      acquisitions: [],
      releases: [],
      scratchAttempts: [],
    };
    traces.push(trace);
    const runner = f.runner(
      () => assert.fail("Recovery cannot replay the writable checkpoint."),
      {
        runStore: traceRecoveryLeases(store, trace),
        inspectSessionProcesses(pid) {
          assert.equal(pid, 300);
          processInspections += 1;
          return [];
        },
      },
    );
    async function resume(input, { onRecoveryStage = () => {} } = {}) {
      try {
        return await guardColdScratch(
          t,
          scratchParent,
          f.root,
          trace.scratchAttempts,
          () =>
            runner.resume(input, {
              onRecoveryStage(stage) {
                trace.stage = stage;
                onRecoveryStage(stage);
              },
            }),
        );
      } catch (error) {
        trace.error = error;
        throw error;
      }
    }
    return { store, trace, runner: { ...runner, resume } };
  }

  const first = openRecovery(200);
  let stderr = "";
  const exitCode = await main(["resume", "--run", runId], {
    runner: first.runner,
    environment: {},
    stdout: { write: () => assert.fail("Recovery must not report success.") },
    stderr: {
      write(text) {
        stderr += text;
      },
    },
  });
  assert.deepEqual(first.trace.scratchAttempts, []);
  assert.equal(processInspections, 1);
  const { activities } = await observer.readPublicActivity(runId, {
    afterRevision: interrupted.revision,
  });
  assert.ok(
    activities.some(
      ({ phase, kind }) => phase === "execution" && kind === "stopped",
    ),
  );
  assert.equal(await observer.runLeaseOwnerIsLive(runId), true);
  live.delete(200);
  assert.equal(await observer.runLeaseOwnerIsLive(runId), false);
  const retired = await assertRetained();

  const second = openRecovery(201);
  let sidecar;
  const control = createMcpControlPlane({
    runner: second.runner,
    runStore: observer,
    async launchRun(
      id,
      action,
      { dispatch, expectedRuntimeCompatibility, onSpawn, onExit },
    ) {
      const owner = {
        pid: 201,
        hostname: hostname(),
        processIdentity: { bootId, startTicks: "201" },
      };
      await onSpawn(owner);
      await assert.rejects(
        second.runner.resume({
          runId: id,
          action,
          dispatch,
          expectedRuntimeCompatibility,
        }),
      );
      sidecar = await second.store.recordRecoveryFailure(id, dispatch, {
        stage: second.trace.stage,
        error: second.trace.error,
      });
      assert.deepEqual(
        await observer.readRecoveryFailure(id, { ...dispatch, owner }),
        sidecar,
      );
      live.delete(201);
      onExit(1, null);
    },
  });
  let mcpFailure;
  await assert.rejects(
    control.runResume({
      runId,
      expectedRevision: retired.revision,
      action: null,
      idempotencyKey: "cold-scratch-recovery",
    }),
    (error) => {
      mcpFailure = error;
      return true;
    },
  );
  await assertRetained();
  assert.equal(processInspections, 1);
  for (const trace of traces) {
    assert.deepEqual(trace.scratchAttempts, []);
    assert.deepEqual(trace.acquisitions, [
      ["run", runId],
      ["workspace", f.projectPath],
      ["infrastructure", infrastructure],
    ]);
    assert.deepEqual(
      trace.releases,
      ["infrastructure", "infrastructure", "run"].map((scope) => [
        scope,
        "ERR_EXECUTION_PROCESS_ACTIVE",
        "state-process-active",
      ]),
    );
    assert.equal(trace.stage, "resource-recovery");
    assert.equal(trace.error.code, "ERR_EXECUTION_RESOURCE_UNVERIFIABLE");
    assert.equal(
      trace.error.ownershipDiagnostic?.site,
      "codex-cold-scratch-custody",
    );
  }
  const explanation =
    "Codex writable-attempt scratch remains held because live custody is unavailable.";
  assert.equal(exitCode, 1);
  assert.equal(
    stderr,
    `Recovery failed at resource-recovery (ERR_EXECUTION_RESOURCE_UNVERIFIABLE): ${explanation}\n` +
      `Ownership diagnostic: ${JSON.stringify(first.trace.error.ownershipDiagnostic)}\n`,
  );
  assert.equal(mcpFailure.code, "ERR_DETACHED_START_FAILED");
  assert.deepEqual(mcpFailure.dispatchFailure, { exitCode: 1, signal: null });
  assert.deepEqual(mcpFailure.recoveryCause, {
    stage: "resource-recovery",
    code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
    explanation,
    ownershipDiagnostic: sidecar.ownershipDiagnostic,
  });
  assert.ok(mcpFailure.message.endsWith(explanation));
});
