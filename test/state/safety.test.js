import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdirSync, readdirSync, renameSync, writeFileSync } from "node:fs";
import filesystem, {
  access,
  appendFile,
  link,
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rename,
  rm,
  rmdir,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, join, win32 } from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import {
  atomicWriteFile,
  openHeldRecord,
  preparePrivatePublication,
  publishExclusiveFile,
  readStableFile,
} from "../../src/state/files.js";
import { createRunStore, RunStoreError } from "../../src/state/index.js";
import {
  bindPrivateStorage,
  privateStorageFor,
  withStorageCleanup,
} from "../../src/state/private-storage.js";

import { createStubFilesystem } from "./private-storage-stub.js";
import {
  privateStateFixture,
  privateStateRootFixture,
  windowsPrivateStateTest,
} from "./windows-private-state-fixture.js";

const execFileAsync = promisify(execFile);
const TEST_BOOT_ID = "11111111-1111-4111-8111-111111111111";

function processIdentity(pid, bootId = TEST_BOOT_ID) {
  return { bootId, startTicks: String(pid) };
}

function leaseRecord({ acquiredAt, hostname, pid, runId, token }) {
  return {
    schemaVersion: 2,
    processIdentity: processIdentity(pid),
    runId,
    token,
    pid,
    hostname,
    acquiredAt,
  };
}

function createPublicationBarrier() {
  let pending;
  return {
    async onBoundary(boundary) {
      if (pending === undefined || !pending.matches(boundary)) {
        return;
      }
      const current = pending;
      pending = undefined;
      current.reached(boundary);
      await current.continuation;
    },
    pause(matches) {
      let continuePublication;
      let publicationReached;
      const reached = new Promise((resolve) => {
        publicationReached = resolve;
      });
      const continuation = new Promise((resolve) => {
        continuePublication = resolve;
      });
      pending = {
        continuation,
        matches,
        reached: publicationReached,
      };
      return { reached, release: continuePublication };
    },
  };
}

function runInput(projectPath, taskPath, overrides = {}) {
  return {
    pipelineId: "plan-authoring",
    pipelineStateVersion: 1,
    projectPath,
    taskPath,
    roles: {
      planner: { backend: "codex", model: null },
      reviewer: { backend: "claude", model: "sonnet" },
    },
    ...overrides,
  };
}

async function createFixture(t, storeOptions = {}) {
  const workspace = await mkdtemp(join(tmpdir(), "agent-runner-state-safe-"));
  const projectPath = join(workspace, "project");
  const taskPath = join(workspace, "task");
  const stateRoot = join(workspace, "state");
  await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
  t.after(() => rm(workspace, { recursive: true, force: true }));

  const store = createRunStore({ stateRoot, ...storeOptions });
  const created = await store.createRun(runInput(projectPath, taskPath));
  t.after(() => created.lease.release().catch(() => {}));
  return { created, projectPath, stateRoot, store, taskPath, workspace };
}

test("rejects invalid run-store options", async (t) => {
  for (const options of [
    { hostName: "invalid\nhost" },
    { onLeasePublicationBoundary: null },
  ]) {
    assert.throws(
      () => createRunStore(options),
      (error) =>
        error instanceof RunStoreError &&
        error.code === "ERR_INVALID_RUN_STORE_OPTIONS",
    );
  }
  await assert.rejects(
    createFixture(t, { clock: () => Symbol("invalid") }),
    (error) =>
      error instanceof RunStoreError &&
      error.code === "ERR_INVALID_RUN_STORE_OPTIONS",
  );
});

test("state resolution accepts appearing directories while rejecting links and files", async (t) => {
  for (const kind of ["root", "ancestor", "symlink", "dangling-link", "file"]) {
    await t.test(kind, async (t) => {
      const { projectPath, taskPath, workspace } = await createFixture(t);
      const parentPath = join(workspace, "concurrent");
      const stateRoot = join(parentPath, "state");
      const linkTarget = join(workspace, "link-target");
      const appearingPath = kind === "ancestor" ? parentPath : stateRoot;
      const nativeRealpath = filesystem.realpath;
      let appeared = false;
      const mockedRealpath = t.mock.method(
        filesystem,
        "realpath",
        async (path, ...options) => {
          try {
            return await nativeRealpath(path, ...options);
          } catch (cause) {
            if (
              cause?.code === "ENOENT" &&
              path === appearingPath &&
              !appeared
            ) {
              // Reproduce another creator winning between realpath and lstat.
              appeared = true;
              await mkdir(parentPath, { recursive: true });
              if (kind === "root") await mkdir(stateRoot);
              if (kind === "symlink") {
                await mkdir(linkTarget);
                await symlink(linkTarget, stateRoot);
              }
              if (kind === "dangling-link")
                await symlink(linkTarget, stateRoot);
              if (kind === "file")
                await writeFile(stateRoot, "Not a directory.");
            }
            throw cause;
          }
        },
      );
      syncBuiltinESMExports();
      try {
        const store = createRunStore({ stateRoot });
        if (kind === "root" || kind === "ancestor") {
          const created = await store.createRun(
            runInput(projectPath, taskPath),
          );
          t.after(() => created.lease.release().catch(() => {}));
          assert.equal(
            created.directoryPath,
            join(stateRoot, "runs", created.state.runId),
          );
          assert.deepEqual(
            await store.loadRun(created.state.runId),
            created.state,
          );
        } else {
          await assert.rejects(
            store.createRun(runInput(projectPath, taskPath)),
            {
              code: "ERR_UNSAFE_STATE_ROOT",
            },
          );
          await assert.rejects(access(join(linkTarget, "runs")), {
            code: "ENOENT",
          });
          if (kind === "dangling-link")
            await assert.rejects(access(linkTarget), { code: "ENOENT" });
        }
        assert.equal(appeared, true);
      } finally {
        mockedRealpath.mock.restore();
        syncBuiltinESMExports();
      }
    });
  }
});

test("guidance publication shares execution ownership and releases it on failure", async (t) => {
  const fixture = await createFixture(t);
  const { projectPath, store, created } = fixture;
  await assert.rejects(
    store.withGuidanceLease(projectPath, async (assertOwnership) => {
      await assertOwnership();
      await assert.rejects(
        store.acquireWorktreeLease(projectPath, created.state.runId),
        { code: "ERR_WORKTREE_LEASED" },
      );
      await assert.rejects(
        store.withGuidanceLease(projectPath, async () => {}),
        { code: "ERR_WORKTREE_LEASED" },
      );
      throw new Error("Publication interrupted.");
    }),
    /Publication interrupted/u,
  );
  const lease = await store.acquireWorktreeLease(
    projectPath,
    created.state.runId,
  );
  await lease.release();
});

test("state boundaries reject containing project or task trees before initialization", async (t) => {
  const workspace = await mkdtemp(
    join(tmpdir(), "agent-runner-state-overlap-"),
  );
  t.after(() => rm(workspace, { recursive: true, force: true }));
  const stateRoot = join(workspace, "state");
  const nested = join(stateRoot, "actions");
  const outside = join(workspace, "outside");
  await mkdir(nested, { recursive: true });
  await mkdir(outside);
  const store = createRunStore({ stateRoot });
  for (const [projectPath, taskPath] of [
    [nested, outside],
    [outside, nested],
  ]) {
    await assert.rejects(
      store.validateStateBoundary({ projectPath, taskPath }),
      { code: "ERR_UNSAFE_STATE_ROOT" },
    );
    await assert.rejects(store.createRun(runInput(projectPath, taskPath)), {
      code: "ERR_UNSAFE_STATE_ROOT",
    });
  }
  await assert.rejects(
    store.withGuidanceLease(nested, async () => {}),
    {
      code: "ERR_UNSAFE_STATE_ROOT",
    },
  );
  assert.deepEqual(await readdir(stateRoot), ["actions"]);
  assert.deepEqual(await readdir(nested), []);
});

test("guidance action intents preserve metadata and replay bounded receipts", async (t) => {
  const { store } = await createFixture(t);
  const identity = {
    key: "guidance-test-key",
    tool: "guidance_update",
    arguments: { localContentHash: "a".repeat(64), expectedHash: null },
    context: { phase: "reserved" },
  };
  const action = await store.beginAction(identity);
  const result = { localHash: "a".repeat(64), updated: true };
  try {
    assert.equal(action.record.status, "intent");
    await action.complete(result);
  } finally {
    await action.release();
  }
  assert.deepEqual((await store.readAction(identity)).result, result);
  await assert.rejects(
    store.readAction({
      ...identity,
      arguments: { localContentHash: "b".repeat(64), expectedHash: null },
    }),
    { code: "ERR_MCP_IDEMPOTENCY_CONFLICT" },
  );
});

test("action inspection resolves exact arguments from immutable saved context", async (t) => {
  const { store, created } = await createFixture(t);
  const runId = created.state.runId;
  const identity = {
    key: "stop-recovery-context",
    tool: "run_resume",
    arguments: { runId, stopCheckpointRevision: 1 },
    context: { runId, stopCheckpointRevision: 1 },
  };
  const inspection = {
    ...identity,
    arguments(context) {
      assert.equal(Object.isFrozen(context), true);
      return { runId, stopCheckpointRevision: context.stopCheckpointRevision };
    },
  };
  assert.equal(await store.readAction(inspection), null);
  const action = await store.beginAction(identity);
  try {
    assert.deepEqual(await store.readAction(inspection), action.record);
    await assert.rejects(
      store.readAction({
        ...inspection,
        arguments: () => ({ runId, stopCheckpointRevision: 2 }),
      }),
      { code: "ERR_MCP_IDEMPOTENCY_CONFLICT" },
    );
    await assert.rejects(
      store.readAction({ ...inspection, tool: "run_respond" }),
      { code: "ERR_MCP_IDEMPOTENCY_CONFLICT" },
    );
    assert.equal((await store.readAction(identity)).status, "intent");
  } finally {
    await action.release();
  }
});

test("writes only confined run artifacts with atomic replacement", async (t) => {
  const { created, store, workspace } = await createFixture(t);
  const artifactPath = await store.writeRunArtifact(
    created.lease,
    "context/worker.md",
    "first\n",
  );
  await store.writeRunArtifact(created.lease, "context/worker.md", "second\n");

  assert.equal(await readFile(artifactPath, "utf8"), "second\n");
  await store.writeRunArtifact(
    created.lease,
    "events-summary.md",
    "Summary only.\n",
  );
  assert.equal(
    (await store.loadRun(created.state.runId)).revision,
    created.state.revision,
  );
  assert.deepEqual(await readdir(join(created.directoryPath, "context")), [
    "worker.md",
  ]);

  for (const relativePath of [
    "/tmp/outside",
    "../outside",
    "context/../outside.md",
    "context\\..\\outside.md",
    "state.json",
    "STATE.JSON",
    "./state.json",
    "events.jsonl",
    "events-000001.jsonl",
    "EVENTS-000001.JSONL",
    ".lease",
    "context/",
    "context\\",
    "new/.",
    "new\\.",
  ]) {
    await assert.rejects(
      store.writeRunArtifact(created.lease, relativePath, "unsafe"),
      (error) =>
        error instanceof RunStoreError &&
        error.code === "ERR_UNSAFE_RUN_ARTIFACT_PATH",
      relativePath,
    );
  }

  const outsideDirectory = join(workspace, "outside");
  const outsideFile = join(workspace, "outside.md");
  await mkdir(outsideDirectory);
  await writeFile(outsideFile, "outside\n");
  await symlink(outsideDirectory, join(created.directoryPath, "linked"));
  await symlink(
    outsideFile,
    join(created.directoryPath, "context", "linked.md"),
  );

  for (const relativePath of ["linked/escape.md", "context/linked.md"]) {
    await assert.rejects(
      store.writeRunArtifact(created.lease, relativePath, "unsafe"),
      (error) =>
        error instanceof RunStoreError &&
        error.code === "ERR_UNSAFE_RUN_ARTIFACT_PATH",
    );
  }
  assert.equal(await readFile(outsideFile, "utf8"), "outside\n");
});

test("keeps status lock-free and rejects concurrent mutating ownership", async (t) => {
  const { created, stateRoot, store, workspace } = await createFixture(t);
  const competingStore = createRunStore({ stateRoot });
  const missingStateRoot = join(workspace, "missing-state");
  const missingStore = createRunStore({ stateRoot: missingStateRoot });

  assert.equal((await competingStore.loadRun(created.state.runId)).revision, 1);
  await assert.rejects(
    missingStore.loadRun("11111111-1111-4111-8111-111111111111"),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_RUN_NOT_FOUND",
  );
  await assert.rejects(access(missingStateRoot), /ENOENT/u);
  await assert.rejects(
    competingStore.acquireRunLease(created.state.runId),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_RUN_LEASED",
  );
  await assert.rejects(
    competingStore.transitionRun(
      { runId: created.state.runId },
      { counters: { attempts: 1 } },
    ),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_INVALID_RUN_LEASE",
  );

  await created.lease.release();
  const resumedLease = await competingStore.acquireRunLease(
    created.state.runId,
  );
  t.after(() => resumedLease.release().catch(() => {}));
  const resumed = await competingStore.recoverRun(resumedLease);
  assert.equal(resumed.revision, 1);
  assert.equal(
    (
      await competingStore.transitionRun(resumedLease, {
        pipelineState: { workflowState: "DRAFT" },
      })
    ).revision,
    2,
  );
});

test("publishes a complete run lease before contention can observe it", async (t) => {
  const barrier = createPublicationBarrier();
  const { created, stateRoot, store } = await createFixture(t, {
    onLeasePublicationBoundary: (boundary) => barrier.onBoundary(boundary),
  });
  await created.lease.release();
  const leasePath = join(created.directoryPath, ".lease");
  const paused = barrier.pause(
    (boundary) =>
      boundary.filePath === leasePath && boundary.phase === "prepared",
  );
  const acquisition = store.acquireRunLease(created.state.runId);
  await paused.reached;

  await assert.rejects(access(leasePath), (error) => error.code === "ENOENT");
  const [temporaryName] = (await readdir(created.directoryPath)).filter(
    (name) => name.includes(".lease.publish."),
  );
  assert.ok(temporaryName);
  assert.equal(
    (await lstat(join(created.directoryPath, temporaryName))).nlink,
    1,
  );
  assert.equal(
    JSON.parse(
      await readFile(join(created.directoryPath, temporaryName), "utf8"),
    ).runId,
    created.state.runId,
  );

  const competingStore = createRunStore({ stateRoot });
  assert.equal(await competingStore.runIsLeased(created.state.runId), false);
  const winner = await competingStore.acquireRunLease(created.state.runId);
  assert.equal(await competingStore.runIsLeased(created.state.runId), true);
  assert.equal(
    JSON.parse(await readFile(leasePath, "utf8")).runId,
    created.state.runId,
  );
  assert.equal((await lstat(leasePath)).nlink, 1);

  paused.release();
  await assert.rejects(
    acquisition,
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_RUN_LEASED",
  );
  await winner.release();
  assert.equal(
    (await readdir(created.directoryPath)).some((name) =>
      name.includes(".lease.publish."),
    ),
    false,
  );
});

test("retries lease publication that races its initial file inspection", async (t) => {
  const { created, store } = await createFixture(t);
  const leasePath = join(created.directoryPath, ".lease");
  const temporaryPath = join(
    created.directoryPath,
    `..lease.publish.${process.pid}.11111111-1111-4111-8111-111111111111.tmp`,
  );
  await writeFile(temporaryPath, await readFile(leasePath));
  const nativeLstat = filesystem.lstat;
  let armed = true;
  const mockedLstat = t.mock.method(
    filesystem,
    "lstat",
    async (path, ...options) => {
      const metadata = await nativeLstat(path, ...options);
      if (armed && path === leasePath) {
        armed = false;
        await rm(leasePath);
        await link(temporaryPath, leasePath);
      }
      return metadata;
    },
  );
  syncBuiltinESMExports();
  t.after(() => {
    mockedLstat.mock.restore();
    syncBuiltinESMExports();
  });
  assert.equal(await store.runIsLeased(created.state.runId), true);
  assert.equal((await lstat(leasePath)).nlink, 1);
  await assert.rejects(access(temporaryPath), { code: "ENOENT" });
  const unsafeLink = join(created.directoryPath, "unexpected-lease-link");
  await link(leasePath, unsafeLink);
  await assert.rejects(store.runIsLeased(created.state.runId), {
    code: "ERR_UNSAFE_STATE_FILE",
  });
  await rm(unsafeLink);
});

test("serializes ownership by canonical worktree without locking status", async (t) => {
  const { created, projectPath, stateRoot, store, workspace } =
    await createFixture(t);
  const aliasPath = join(workspace, "project-alias");
  const otherProjectPath = join(workspace, "other-project");
  const competingRunId = "11111111-1111-4111-8111-111111111111";
  await Promise.all([
    symlink(projectPath, aliasPath, "dir"),
    mkdir(otherProjectPath),
  ]);
  const competingStore = createRunStore({ stateRoot });
  const lease = await store.acquireWorktreeLease(
    projectPath,
    created.state.runId,
  );

  assert.equal((await competingStore.loadRun(created.state.runId)).revision, 1);
  assert.equal(
    await competingStore.worktreeIsLeased(aliasPath, competingRunId),
    true,
  );
  await assert.rejects(
    competingStore.acquireWorktreeLease(aliasPath, competingRunId),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_WORKTREE_LEASED",
  );
  const unrelatedLease = await competingStore.acquireWorktreeLease(
    otherProjectPath,
    competingRunId,
  );
  await unrelatedLease.release();

  await lease.release();
  const resumedLease = await competingStore.acquireWorktreeLease(
    aliasPath,
    competingRunId,
  );
  await resumedLease.release();
});

test("reads a complete worktree lease during no-replace publication", async (t) => {
  const barrier = createPublicationBarrier();
  const { created, projectPath, stateRoot, store } = await createFixture(t, {
    onLeasePublicationBoundary: (boundary) => barrier.onBoundary(boundary),
  });
  const paused = barrier.pause(
    (boundary) =>
      boundary.filePath.endsWith("/.lease") && boundary.phase === "published",
  );
  const acquisition = store.acquireWorktreeLease(
    projectPath,
    created.state.runId,
  );
  const { filePath: leasePath } = await paused.reached;

  assert.equal((await lstat(leasePath)).nlink, 2);
  const competingStore = createRunStore({ stateRoot });
  assert.equal(
    await competingStore.worktreeLeaseOwner(projectPath, created.state.runId),
    created.state.runId,
  );
  assert.equal(
    JSON.parse(await readFile(leasePath, "utf8")).runId,
    created.state.runId,
  );
  assert.equal((await lstat(leasePath)).nlink, 1);

  paused.release();
  const lease = await acquisition;
  await assert.rejects(
    competingStore.acquireWorktreeLease(projectPath, created.state.runId),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_WORKTREE_LEASED",
  );
  const hardLinkPath = join(stateRoot, "unexpected-lease-link");
  await link(leasePath, hardLinkPath);
  await assert.rejects(
    competingStore.worktreeLeaseOwner(projectPath, created.state.runId),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_UNSAFE_STATE_FILE",
  );
  await rm(hardLinkPath);
  await lease.release();
});

test("recovers exact dead worktree ownership immediately and checks release ownership", async (t) => {
  const { created, projectPath, stateRoot } = await createFixture(t);
  const initialStore = createRunStore({ stateRoot });
  const initialLease = await initialStore.acquireWorktreeLease(
    projectPath,
    created.state.runId,
  );
  await initialLease.release();
  const [worktreeKey] = await readdir(join(stateRoot, "worktrees"));
  const leasePath = join(stateRoot, "worktrees", worktreeKey, ".lease");
  const staleLease = leaseRecord({
    runId: created.state.runId,
    token: "11111111-1111-4111-8111-111111111111",
    pid: 111,
    hostname: "test-host",
    acquiredAt: "2099-01-01T00:00:00.000Z",
  });
  await writeFile(leasePath, `${JSON.stringify(staleLease)}\n`);

  const recoveringRunId = "22222222-2222-4222-8222-222222222222";
  const recoveringStore = createRunStore({
    stateRoot,
    clock: () => new Date("2026-08-16T00:00:00.000Z"),
    hostName: "test-host",
    processId: 222,
    processIsAlive: (pid) => pid !== 111,
    processIdentity,
  });
  const recoveredLease = await recoveringStore.acquireWorktreeLease(
    projectPath,
    recoveringRunId,
  );
  const recoveredRecord = JSON.parse(await readFile(leasePath, "utf8"));
  assert.equal(recoveredRecord.runId, recoveringRunId);
  assert.equal(recoveredRecord.pid, 222);

  await writeFile(
    leasePath,
    `${JSON.stringify({
      ...recoveredRecord,
      runId: "33333333-3333-4333-8333-333333333333",
      token: "33333333-3333-4333-8333-333333333333",
    })}\n`,
  );
  await assert.rejects(
    recoveredLease.release(),
    (error) =>
      error instanceof RunStoreError &&
      error.code === "ERR_INVALID_WORKTREE_LEASE",
  );
  await writeFile(leasePath, `${JSON.stringify(recoveredRecord)}\n`);
  await recoveredLease.release();

  await writeFile(
    leasePath,
    `${JSON.stringify({ ...staleLease, hostname: "other-host" })}\n`,
  );
  await assert.rejects(
    recoveringStore.acquireWorktreeLease(projectPath, recoveringRunId),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_WORKTREE_LEASED",
  );
});

test("reads the durable event while a state replacement is pending", async (t) => {
  let continueTransition;
  let transitionPaused;
  let pauseNextTransition = false;
  const paused = new Promise((resolve) => {
    transitionPaused = resolve;
  });
  const continuation = new Promise((resolve) => {
    continueTransition = resolve;
  });
  const { created, store } = await createFixture(t, {
    async onTransitionBoundary(boundary) {
      if (pauseNextTransition && boundary === "event-appended") {
        transitionPaused();
        await continuation;
      }
    },
  });

  pauseNextTransition = true;
  const transition = store.transitionRun(
    created.lease,
    { pipelineState: { workflowState: "DRAFT" } },
    {
      activity: {
        actor: "planner",
        phase: "draft",
        kind: "summary",
        message: "Draft created.",
      },
    },
  );
  await paused;

  assert.equal((await store.loadRun(created.state.runId)).revision, 2);
  assert.equal((await store.readPublicActivity(created.state.runId)).cursor, 2);

  continueTransition();
  await transition;
});

test("revalidates the state root before every run lookup", async (t) => {
  const { created, stateRoot, store, workspace } = await createFixture(t);
  await created.lease.release();
  const outsideRuns = join(workspace, "outside-runs");
  const originalRuns = join(workspace, "original-runs");
  await Promise.all([
    mkdir(join(outsideRuns, created.state.runId), { recursive: true }),
    rename(join(stateRoot, "runs"), originalRuns),
  ]);
  await symlink(outsideRuns, join(stateRoot, "runs"));

  await assert.rejects(
    store.getRunDirectory(created.state.runId),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_UNSAFE_STATE_ROOT",
  );
});

test("recovers only a current exact dead execution lease immediately", async (t) => {
  const { created, stateRoot } = await createFixture(t);
  await created.lease.release();
  const leasePath = join(created.directoryPath, ".lease");
  const staleLease = leaseRecord({
    runId: created.state.runId,
    token: "11111111-1111-4111-8111-111111111111",
    pid: 111,
    hostname: "test-host",
    acquiredAt: "2099-01-01T00:00:00.000Z",
  });
  await writeFile(leasePath, `${JSON.stringify(staleLease)}\n`);

  const recoveringStore = createRunStore({
    stateRoot,
    clock: () => new Date("2026-08-16T00:00:00.000Z"),
    hostName: "test-host",
    processId: 222,
    processIsAlive: (pid) => pid !== 111,
    processIdentity,
  });
  const recoveredLease = await recoveringStore.acquireRunLease(
    created.state.runId,
  );
  assert.equal(JSON.parse(await readFile(leasePath, "utf8")).pid, 222);
  await recoveredLease.release();

  await writeFile(leasePath, `${JSON.stringify(staleLease)}\n`);
  const liveOwnerStore = createRunStore({
    stateRoot,
    clock: () => new Date("2026-08-16T00:00:00.000Z"),
    hostName: "test-host",
    processId: 222,
    processIsAlive: () => true,
    processIdentity,
  });
  await assert.rejects(
    liveOwnerStore.acquireRunLease(created.state.runId),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_RUN_LEASED",
  );

  await writeFile(
    leasePath,
    `${JSON.stringify({ ...staleLease, hostname: "other-host" })}\n`,
  );
  await assert.rejects(
    recoveringStore.acquireRunLease(created.state.runId),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_RUN_LEASED",
  );

  for (const identityFreeLease of [
    {
      runId: staleLease.runId,
      token: staleLease.token,
      pid: staleLease.pid,
      hostname: staleLease.hostname,
      acquiredAt: staleLease.acquiredAt,
    },
    { ...staleLease, processIdentity: null },
  ]) {
    await writeFile(leasePath, `${JSON.stringify(identityFreeLease)}\n`);
    assert.equal(
      (await recoveringStore.inspectRunLeaseOwner(created.state.runId)).status,
      "unverifiable",
    );
    await assert.rejects(
      recoveringStore.acquireRunLease(created.state.runId),
      (error) =>
        error instanceof RunStoreError && error.code === "ERR_RUN_LEASED",
    );
  }

  await writeFile(
    leasePath,
    `${JSON.stringify({
      ...staleLease,
      processIdentity: { bootId: "invalid", startTicks: "111" },
    })}\n`,
  );
  await assert.rejects(
    recoveringStore.acquireRunLease(created.state.runId),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_INVALID_RUN_LEASE",
  );
});

test("serializes dead-owner recovery with an owned marker", async (t) => {
  const { created, stateRoot } = await createFixture(t);
  await created.lease.release();
  const leasePath = join(created.directoryPath, ".lease");
  const markerPath = join(created.directoryPath, ".lease-reclaiming");
  const existingLease = leaseRecord({
    runId: created.state.runId,
    token: "11111111-1111-4111-8111-111111111111",
    pid: 111,
    hostname: "test-host",
    acquiredAt: "2099-01-01T00:00:00.000Z",
  });
  const recoveryMarker = leaseRecord({
    runId: created.state.runId,
    token: "22222222-2222-4222-8222-222222222222",
    pid: 222,
    hostname: "test-host",
    acquiredAt: "2026-08-16T00:00:00.000Z",
  });
  await Promise.all([
    writeFile(leasePath, `${JSON.stringify(existingLease)}\n`),
    writeFile(markerPath, `${JSON.stringify(recoveryMarker)}\n`),
  ]);

  const store = createRunStore({
    stateRoot,
    clock: () => new Date("2026-08-16T00:01:00.000Z"),
    hostName: "test-host",
    processId: 333,
    processIsAlive: (pid) => pid === 222,
    processIdentity,
  });
  await assert.rejects(
    store.acquireRunLease(created.state.runId),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_RUN_LEASED",
  );
  assert.deepEqual(
    JSON.parse(await readFile(markerPath, "utf8")),
    recoveryMarker,
  );
  assert.deepEqual(
    JSON.parse(await readFile(leasePath, "utf8")),
    existingLease,
  );
});

test("publishes reclaiming ownership before dead-owner contention", async (t) => {
  const { created, stateRoot } = await createFixture(t);
  await created.lease.release();
  const leasePath = join(created.directoryPath, ".lease");
  const markerPath = join(created.directoryPath, ".lease-reclaiming");
  const staleLease = leaseRecord({
    runId: created.state.runId,
    token: "11111111-1111-4111-8111-111111111111",
    pid: 111,
    hostname: "test-host",
    acquiredAt: "2099-01-01T00:00:00.000Z",
  });
  await writeFile(leasePath, `${JSON.stringify(staleLease)}\n`);

  const barrier = createPublicationBarrier();
  const storeOptions = {
    stateRoot,
    clock: () => new Date("2026-08-16T00:00:00.000Z"),
    hostName: "test-host",
    processId: 222,
    processIsAlive: (pid) => pid !== 111,
    processIdentity,
  };
  const recoveringStore = createRunStore({
    ...storeOptions,
    onLeasePublicationBoundary: (boundary) => barrier.onBoundary(boundary),
  });
  const paused = barrier.pause(
    (boundary) =>
      boundary.filePath === markerPath && boundary.phase === "prepared",
  );
  const acquisition = recoveringStore.acquireRunLease(created.state.runId);
  await paused.reached;

  await assert.rejects(access(markerPath), (error) => error.code === "ENOENT");
  assert.deepEqual(JSON.parse(await readFile(leasePath, "utf8")), staleLease);
  assert.equal(await recoveringStore.runIsLeased(created.state.runId), false);

  const competingStore = createRunStore({ ...storeOptions, processId: 333 });
  const winner = await competingStore.acquireRunLease(created.state.runId);
  assert.equal(JSON.parse(await readFile(leasePath, "utf8")).pid, 333);
  assert.equal((await lstat(leasePath)).nlink, 1);

  paused.release();
  await assert.rejects(
    acquisition,
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_RUN_LEASED",
  );
  await assert.rejects(access(markerPath), (error) => error.code === "ENOENT");
  await winner.release();
});

test("rechecks exact owner state after reclaim-marker publication", async (t) => {
  for (const { afterPublication, beforePublication, recoverable } of [
    {
      beforePublication: "dead",
      afterPublication: "replaced",
      recoverable: true,
    },
    {
      beforePublication: "replaced",
      afterPublication: "dead",
      recoverable: true,
    },
    {
      beforePublication: "replaced",
      afterPublication: "live",
      recoverable: false,
    },
  ]) {
    await t.test(`${beforePublication} to ${afterPublication}`, async (t) => {
      const { created, stateRoot } = await createFixture(t);
      await created.lease.release();
      const leasePath = join(created.directoryPath, ".lease");
      const markerPath = join(created.directoryPath, ".lease-reclaiming");
      const recorded = leaseRecord({
        runId: created.state.runId,
        token: "11111111-1111-4111-8111-111111111111",
        pid: 111,
        hostname: "test-host",
        acquiredAt: "2099-01-01T00:00:00.000Z",
      });
      await writeFile(leasePath, `${JSON.stringify(recorded)}\n`);

      let ownerState = beforePublication;
      const store = createRunStore({
        stateRoot,
        hostName: "test-host",
        processId: 222,
        processIsAlive(pid) {
          return pid === 111 ? ownerState !== "dead" : true;
        },
        processIdentity(pid) {
          return pid === 111 && ownerState === "replaced"
            ? processIdentity(999)
            : processIdentity(pid);
        },
        onLeasePublicationBoundary({ filePath, phase }) {
          if (filePath === markerPath && phase === "published") {
            ownerState = afterPublication;
          }
        },
      });

      if (recoverable) {
        const lease = await store.acquireRunLease(created.state.runId);
        assert.equal(JSON.parse(await readFile(leasePath, "utf8")).pid, 222);
        await lease.release();
      } else {
        await assert.rejects(store.acquireRunLease(created.state.runId), {
          code: "ERR_RUN_LEASED",
        });
        assert.deepEqual(
          JSON.parse(await readFile(leasePath, "utf8")),
          recorded,
        );
      }
      await assert.rejects(access(markerPath), { code: "ENOENT" });
    });
  }
});

test("publishes complete MCP action leases under contention", async (t) => {
  const barrier = createPublicationBarrier();
  const { stateRoot, store } = await createFixture(t, {
    onLeasePublicationBoundary: (boundary) => barrier.onBoundary(boundary),
  });
  const input = {
    key: "action-lease-race",
    tool: "run_start",
    arguments: { pipelineId: "plan-authoring" },
    context: { runId: "11111111-1111-4111-8111-111111111111" },
  };
  const paused = barrier.pause((boundary) => boundary.phase === "prepared");
  const acquisition = store.beginAction(input);
  const { filePath: leasePath } = await paused.reached;

  await assert.rejects(access(leasePath), (error) => error.code === "ENOENT");
  assert.equal(await store.readAction(input), null);
  const competingStore = createRunStore({ stateRoot });
  const winner = await competingStore.beginAction(input);
  assert.equal((await competingStore.readAction(input)).status, "intent");
  assert.match(
    JSON.parse(await readFile(leasePath, "utf8")).token,
    /^[0-9a-f-]{36}$/u,
  );
  assert.equal((await lstat(leasePath)).nlink, 1);

  paused.release();
  await assert.rejects(
    acquisition,
    (error) =>
      error instanceof RunStoreError &&
      error.code === "ERR_MCP_ACTION_IN_PROGRESS",
  );
  await winner.release();
});

test("grants one owner during concurrent dead-owner recovery", async (t) => {
  const { created, stateRoot } = await createFixture(t);
  await created.lease.release();
  const staleLease = {
    schemaVersion: 2,
    processIdentity: processIdentity(111),
    runId: created.state.runId,
    pid: 111,
    hostname: "test-host",
    acquiredAt: "2099-01-01T00:00:00.000Z",
  };
  await Promise.all([
    writeFile(
      join(created.directoryPath, ".lease"),
      `${JSON.stringify({
        ...staleLease,
        token: "11111111-1111-4111-8111-111111111111",
      })}\n`,
    ),
    writeFile(
      join(created.directoryPath, ".lease-reclaiming"),
      `${JSON.stringify({
        ...staleLease,
        token: "22222222-2222-4222-8222-222222222222",
      })}\n`,
    ),
  ]);

  const attempts = await Promise.allSettled(
    Array.from({ length: 8 }, (_, index) =>
      createRunStore({
        stateRoot,
        clock: () => new Date("2026-08-16T00:00:00.000Z"),
        hostName: "test-host",
        processId: 200 + index,
        processIsAlive: (pid) => pid !== 111,
        processIdentity,
      }).acquireRunLease(created.state.runId),
    ),
  );
  const acquired = attempts.filter(({ status }) => status === "fulfilled");
  const rejected = attempts.filter(({ status }) => status === "rejected");

  assert.equal(acquired.length, 1);
  assert.equal(rejected.length, 7);
  for (const { reason } of rejected) {
    assert.ok(
      reason instanceof RunStoreError && reason.code === "ERR_RUN_LEASED",
      reason,
    );
  }
  await acquired[0].value.release();
});

test("reports opaque run-ID collisions without taking another run", async (t) => {
  const workspace = await mkdtemp(join(tmpdir(), "agent-runner-state-id-"));
  const projectPath = join(workspace, "project");
  const taskPath = join(workspace, "task");
  const stateRoot = join(workspace, "state");
  const runId = "11111111-1111-4111-8111-111111111111";
  await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
  t.after(() => rm(workspace, { recursive: true, force: true }));

  const store = createRunStore({ stateRoot, runIdFactory: () => runId });
  const created = await store.createRun(runInput(projectPath, taskPath));
  t.after(() => created.lease.release().catch(() => {}));
  await assert.rejects(
    store.createRun(runInput(projectPath, taskPath)),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_RUN_ID_COLLISION",
  );
  assert.equal((await store.loadRun(runId)).runId, runId);
});

test("removes an incomplete run when initialization fails", async (t) => {
  const workspace = await mkdtemp(join(tmpdir(), "agent-runner-state-init-"));
  const projectPath = join(workspace, "project");
  const taskPath = join(workspace, "task");
  const stateRoot = join(workspace, "state");
  await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
  t.after(() => rm(workspace, { recursive: true, force: true }));

  const store = createRunStore({
    stateRoot,
    onTransitionBoundary(boundary) {
      if (boundary === "event-appended") {
        throw new Error("initialization interrupted");
      }
    },
  });
  await assert.rejects(
    store.createRun(runInput(projectPath, taskPath)),
    /initialization interrupted/u,
  );
  assert.deepEqual(await readdir(join(stateRoot, "runs")), []);
});

test("live process custody admits only the active role's child acknowledgement", async (t) => {
  const { created, store } = await createFixture(t, {
    hostName: "test-host",
    processIsAlive: () => true,
    processIdentity,
  });
  const { lease } = created;
  const child = { role: "reviewer", sessionId: "codex:reviewer-child" };
  const turn = { role: "reviewer", phase: "review" };
  const processActive = { code: "ERR_EXECUTION_PROCESS_ACTIVE" };
  await store.transitionRun(lease, {
    pipelineState: { workflowState: "REVIEW" },
  });

  await store.recordExecutionProcess(lease, 4242);
  await assert.rejects(store.recordChildSession(lease, child), processActive);
  await store.recordExecutionProcess(lease, null);
  await store.startAgentTurn(lease, turn, {
    activity: {
      actor: "reviewer",
      phase: "review",
      kind: "turn-started",
      message: "Reviewer turn started.",
    },
  });
  const live = await store.recordExecutionProcess(lease, 4242);

  await assert.rejects(
    store.recordChildSession(lease, { ...child, role: "planner" }),
    processActive,
  );
  await assert.rejects(
    store.recordChildSession(lease, { ...child, contextKey: "invalid" }),
    { code: "ERR_INVALID_RUN_STATE" },
  );
  const acknowledged = await store.recordChildSession(lease, child);
  assert.deepEqual(acknowledged.sessionLineage.children, [child]);
  const custody = ({ revision, updatedAt, sessionLineage, ...state }) => state;
  assert.deepEqual(custody(acknowledged), custody(live));
  await assert.rejects(store.recordChildSession(lease, child), {
    code: "ERR_DUPLICATE_CHILD_SESSION",
  });
  for (const operation of [
    () => store.finishAgentTurn(lease, turn),
    () => store.transitionRun(lease, { counters: { rounds: 1 } }),
    () => lease.release(),
  ]) {
    await assert.rejects(operation(), processActive);
  }

  await store.requestOperatorStop({
    runId: live.runId,
    kind: "pause_requested",
    expectedRevision: acknowledged.revision,
    idempotencyKey: "pause-key",
  });
  await assert.rejects(
    store.recordChildSession(lease, {
      ...child,
      sessionId: "codex:late-child",
    }),
    { code: "ERR_STOP_RECONCILIATION_REQUIRED" },
  );
  await store.recordExecutionProcess(lease, null);
});

test("live process custody admits only the active role's session naming", async (t) => {
  const { created, store } = await createFixture(t, {
    hostName: "test-host",
    processIsAlive: () => true,
    processIdentity,
  });
  const { lease } = created;
  const child = { role: "reviewer", sessionId: "codex:reviewer-child" };
  const naming = { ...child, status: "named" };
  const activity = {
    actor: "reviewer",
    phase: "session",
    kind: "session-naming",
    message: "Session naming: named.",
  };
  const processActive = { code: "ERR_EXECUTION_PROCESS_ACTIVE" };
  await store.transitionRun(lease, {
    pipelineState: { workflowState: "REVIEW" },
  });
  await store.startAgentTurn(
    lease,
    { role: "reviewer", phase: "review" },
    {
      activity: {
        actor: "reviewer",
        phase: "review",
        kind: "turn-started",
        message: "Reviewer turn started.",
      },
    },
  );
  await store.recordExecutionProcess(lease, 4242);
  const live = await store.recordChildSession(lease, child);

  await assert.rejects(
    store.transitionRun(lease, {}, { activity }),
    processActive,
  );
  await assert.rejects(
    store.recordSessionNaming(lease, { ...naming, status: "renamed" }),
    { code: "ERR_INVALID_RUN_STATE" },
  );
  await assert.rejects(
    store.recordSessionNaming(lease, {
      ...naming,
      sessionId: "codex:unknown-child",
    }),
    { code: "ERR_INVALID_CHILD_SESSION" },
  );
  await assert.rejects(
    store.recordSessionNaming(lease, { ...naming, role: "planner" }),
    processActive,
  );
  const named = await store.recordSessionNaming(lease, naming);
  const custody = ({ revision, updatedAt, ...state }) => state;
  assert.deepEqual(custody(named), custody(live));
  const { events } = await store.loadRunHistory(live.runId);
  assert.deepEqual(events.at(-1).activity, activity);
  await assert.rejects(lease.release(), processActive);

  await store.requestOperatorStop({
    runId: live.runId,
    kind: "pause_requested",
    expectedRevision: named.revision,
    idempotencyKey: "pause-key",
  });
  await assert.rejects(store.recordSessionNaming(lease, naming), {
    code: "ERR_STOP_RECONCILIATION_REQUIRED",
  });
  await store.recordExecutionProcess(lease, null);
});

test("validates opaque state and public activity without interpreting it", async (t) => {
  const { created, projectPath, store, taskPath } = await createFixture(t);
  const initialState = await store.loadRun(created.state.runId);

  for (const activity of [
    {
      actor: "worker",
      phase: "implement",
      kind: "summary",
      message: "line one\nline two",
    },
    {
      actor: "Worker",
      phase: "implement",
      kind: "summary",
      message: "Invalid actor.",
    },
    {
      actor: "worker",
      phase: "implement",
      kind: "summary",
      message: "x".repeat(501),
    },
    {
      actor: "worker",
      phase: "implement",
      kind: "summary",
      message: "line one\u2028line two",
    },
    Object.create({
      actor: "worker",
      phase: "implement",
      kind: "summary",
      message: "Inherited activity.",
    }),
  ]) {
    await assert.rejects(
      store.transitionRun(created.lease, {}, { activity }),
      (error) =>
        error instanceof RunStoreError &&
        error.code === "ERR_INVALID_PUBLIC_ACTIVITY",
    );
  }
  await assert.rejects(
    store.transitionRun(created.lease, {
      pipelineState: { invalid: () => {} },
    }),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_INVALID_RUN_STATE",
  );
  await assert.rejects(
    store.createRun(
      runInput(projectPath, taskPath, { childSessions: Array(1) }),
    ),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_INVALID_RUN_STATE",
  );
  await assert.rejects(
    store.createRun(runInput(projectPath, taskPath, { pipelineState: null })),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_INVALID_RUN_STATE",
  );
  await assert.rejects(
    store.transitionRun(created.lease, {
      pipelineState: { sparse: Array(1) },
    }),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_INVALID_RUN_STATE",
  );
  assert.deepEqual(await store.loadRun(created.state.runId), initialState);
  await assert.rejects(
    store.transitionRun(created.lease, { pipelineState: {} }),
    (error) =>
      error instanceof RunStoreError &&
      error.code === "ERR_EMPTY_RUN_TRANSITION",
  );
  assert.deepEqual(
    (
      await store.transitionRun(created.lease, {
        pipelineState: { normalizedNumber: -0 },
      })
    ).pipelineState,
    { normalizedNumber: 0 },
  );
  await assert.rejects(
    store.readPublicActivity(created.state.runId, { limit: 101 }),
    (error) =>
      error instanceof RunStoreError &&
      error.code === "ERR_INVALID_ACTIVITY_CURSOR",
  );
  await assert.rejects(
    store.readPublicActivity(created.state.runId, { afterRevision: 3 }),
    (error) =>
      error instanceof RunStoreError &&
      error.code === "ERR_INVALID_ACTIVITY_CURSOR",
  );
  await assert.rejects(
    store.writeRunArtifact(
      created.lease,
      "context/oversized.md",
      "x".repeat(1024 * 1024 + 1),
    ),
    (error) =>
      error instanceof RunStoreError &&
      error.code === "ERR_INVALID_RUN_ARTIFACT",
  );
  assert.deepEqual((await store.loadRun(created.state.runId)).pipelineState, {
    normalizedNumber: 0,
  });
});

test("rejects a durable malformed event instead of hiding it as a partial tail", async (t) => {
  const { created, store } = await createFixture(t);
  await created.lease.release();
  await appendFile(join(created.directoryPath, "events.jsonl"), "{}\n");

  await assert.rejects(
    store.loadRun(created.state.runId),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_INVALID_EVENT_LOG",
  );
});

test("rejects discontinuous durable event history", async (t) => {
  const { created, store, workspace } = await createFixture(t);
  await created.lease.release();
  const eventPath = join(created.directoryPath, "events.jsonl");
  const firstEvent = JSON.parse((await readFile(eventPath, "utf8")).trim());
  const recordedAt = new Date(
    Date.parse(firstEvent.recordedAt) + 1,
  ).toISOString();
  const secondEvent = {
    ...firstEvent,
    revision: 2,
    recordedAt,
    state: {
      ...firstEvent.state,
      revision: 2,
      projectPath: join(workspace, "different-project"),
      updatedAt: recordedAt,
    },
  };
  await appendFile(eventPath, `${JSON.stringify(secondEvent)}\n`);

  await assert.rejects(
    store.loadRun(created.state.runId),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_INVALID_EVENT_LOG",
  );
});

test("rejects empty durable transitions", async (t) => {
  const { created, store } = await createFixture(t);
  await created.lease.release();
  const eventPath = join(created.directoryPath, "events.jsonl");
  const firstEvent = JSON.parse((await readFile(eventPath, "utf8")).trim());
  const recordedAt = new Date(
    Date.parse(firstEvent.recordedAt) + 1,
  ).toISOString();
  const secondEvent = {
    ...firstEvent,
    revision: 2,
    recordedAt,
    state: {
      ...firstEvent.state,
      revision: 2,
      updatedAt: recordedAt,
    },
    activity: null,
  };
  await appendFile(eventPath, `${JSON.stringify(secondEvent)}\n`);

  await assert.rejects(
    store.loadRun(created.state.runId),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_INVALID_EVENT_LOG",
  );
});

test("rejects linked managed state files", async (t) => {
  const { created, store, workspace } = await createFixture(t);
  await created.lease.release();
  const eventPath = join(created.directoryPath, "events.jsonl");
  const outsidePath = join(workspace, "outside-events.jsonl");
  const outsideContent = await readFile(eventPath, "utf8");
  await Promise.all([rm(eventPath), writeFile(outsidePath, outsideContent)]);
  await symlink(outsidePath, eventPath);

  await assert.rejects(
    store.loadRun(created.state.runId),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_UNSAFE_STATE_FILE",
  );
  assert.equal(await readFile(outsidePath, "utf8"), outsideContent);

  await rm(eventPath);
  await link(outsidePath, eventPath);
  await assert.rejects(
    store.loadRun(created.state.runId),
    (error) =>
      error instanceof RunStoreError && error.code === "ERR_UNSAFE_STATE_FILE",
  );
  assert.equal(await readFile(outsidePath, "utf8"), outsideContent);
});

test("private storage cleanup keeps the first failure; Linux keeps its precedence", async () => {
  const cleanups = [];
  const rejected = (name) => async () => {
    cleanups.push(name);
    throw new Error(`${name} cleanup refused`);
  };
  const failure = new Error("operation failed", { cause: new Error("lost") });
  await assert.rejects(
    withStorageCleanup({}, () => Promise.reject(failure), rejected("private")),
    (error) => error === failure && error.cause === failure.cause,
  );
  await assert.rejects(
    withStorageCleanup({}, async () => "done", rejected("succeeded")),
    { message: "succeeded cleanup refused" },
  );
  await assert.rejects(
    withStorageCleanup(null, () => Promise.reject(failure), rejected("linux")),
    { message: "linux cleanup refused" },
  );
  assert.deepEqual(cleanups, ["private", "succeeded", "linux"]);
});

// Paths sit below a directory absent from the ordinary filesystem, and the
// stub driver offers no path stat, so every read, metadata stat and name
// binding must use its handles.
async function privateDriverFixture(t) {
  const workspace = await mkdtemp(join(tmpdir(), "agent-runner-state-driver-"));
  t.after(() => rm(workspace, { recursive: true, force: true }));
  const directory = join(workspace, "absent");
  const stub = createStubFilesystem(directory);
  const record = join(directory, "record.json");
  stub.write(record, "record\n");
  const storage = stub.session();
  const expected = {
    text: "record\n",
    metadata: await storage.fileIdentity(record),
  };
  return { workspace, directory, stub, storage, record, expected };
}

test("private stable and held reads use only their supplied driver", async (t) => {
  const { workspace, stub, storage, record, expected } =
    await privateDriverFixture(t);
  const read = await readStableFile(record, 100, { storage });
  assert.equal(read.text, "record\n");
  assert.equal(
    storage.identityKey(read.metadata),
    storage.identityKey(expected.metadata),
  );
  const held = await openHeldRecord(storage, record, 100, expected);
  await held.close();
  await assert.rejects(
    openHeldRecord(storage, record, 100, { ...expected, text: "other\n" }),
    { code: "ERR_UNSAFE_STATE_FILE" },
  );
  // Each read binds the name through the handle stats around its bytes.
  const bound = ["stat", "read", "read", "stat", "close"];
  assert.deepEqual(
    stub.log.filter(({ op }) => op !== "identity").map(({ op }) => op),
    [...["open", ...bound], ...["witness", ...bound], ...["witness", ...bound]],
  );
  assert.deepEqual(await readdir(workspace), []);
});

test("private file helpers keep the first failure through a lost host's closes", async (t) => {
  const { workspace, directory, stub, record, expected } =
    await privateDriverFixture(t);
  const lose = (op, matches) => {
    const failure = new Error(`${op} lost`, { cause: new Error("host") });
    stub.fault((entry) => entry.op === op && matches(entry.path), failure, {
      lose: true,
    });
    return (error) => error === failure && error.cause === failure.cause;
  };
  const closedAfterLoss = (session) =>
    stub.log.slice(session).some(({ op, lost }) => op === "close" && lost);

  // The preparation also attempts its discard on the lost host.
  const temporary = (path) => basename(path).startsWith(".prepared.json.");
  let session = stub.log.length;
  let original = lose("sync", temporary);
  await assert.rejects(
    preparePrivatePublication(
      join(directory, "prepared.json"),
      "prepared\n",
      stub.session(),
    ),
    original,
  );
  assert.ok(closedAfterLoss(session));
  assert.ok(
    stub.log
      .slice(session)
      .some(({ op, path, lost }) => op === "remove" && temporary(path) && lost),
  );

  session = stub.log.length;
  original = lose("read", (path) => path === record);
  await assert.rejects(
    openHeldRecord(stub.session(), record, 100, expected),
    original,
  );
  assert.ok(closedAfterLoss(session));

  session = stub.log.length;
  original = lose("read", (path) => path === record);
  await assert.rejects(
    readStableFile(record, 100, { storage: stub.session() }),
    original,
  );
  assert.ok(closedAfterLoss(session));
  assert.deepEqual(await readdir(workspace), []);
});

test("private publication keeps a lost parent flush through its rejected discard", async (t) => {
  const { workspace, directory, stub } = await privateDriverFixture(t);
  // Bind a scope to the stub so the helpers resolve it as their driver.
  const scoped = bindPrivateStorage(
    directory,
    { path: directory, base: dirname(directory) },
    async () => stub.session(),
  );
  for (const [name, write] of [
    ["atomic.json", atomicWriteFile],
    ["exclusive.json", publishExclusiveFile],
  ]) {
    const path = join(directory, name);
    const failure = new Error("flush lost", { cause: new Error("host") });
    stub.fault(({ op }) => op === "flush", failure, { lose: true });
    const session = stub.log.length;
    await assert.rejects(
      scoped.wrap(() => write(path, "published\n"))(),
      (error) => error === failure && error.cause === failure.cause,
    );
    // The name became visible before the loss; its discard was attempted.
    assert.ok(stub.files.has(path));
    assert.ok(
      stub.log.slice(session).some(({ op, lost }) => op === "remove" && lost),
    );
  }
  assert.deepEqual(await readdir(workspace), []);
});

windowsPrivateStateTest(
  "Windows private state grants exactly one durable execution lease",
  async (t, native) => {
    const { created, stateRoot, store, start } = await privateStateFixture(
      t,
      native,
    );
    const { runId } = created.state;
    const inspect = () => store.inspectRunLeaseOwner(runId, { observe: true });
    await created.lease.release();
    const first = start("hold");
    assert.deepEqual(await first.next(), { phase: "reserved" });
    const marker = join(created.directoryPath, ".lease-publication");
    const leasePath = join(created.directoryPath, ".lease");
    const pending = await readFile(marker);
    assert.deepEqual(await inspect(), { status: "unverifiable" });
    await native.withDeleteWitness(
      stateRoot,
      runId,
      ".lease-publication",
      async () => {
        assert.deepEqual(await inspect(), { status: "unverifiable" });
      },
    );
    const second = start("claim");
    assert.deepEqual(await second.next(), { failure: "ERR_RUN_LEASED" });
    assert.deepEqual(await second.exit, [0, null]);
    assert.deepEqual(await readFile(marker), pending);
    await assert.rejects(access(leasePath), { code: "ENOENT" });
    first.child.send("publish");
    assert.deepEqual(await first.next(), { acquired: true });
    await assert.rejects(access(marker), { code: "ENOENT" });
    await native.withDeleteWitness(stateRoot, runId, ".lease", async () => {
      assert.deepEqual(await inspect(), { status: "unverifiable" });
      const waiting = await store.waitForRunChange(runId, {
        afterRevision: created.state.revision,
        includeOwnership: true,
        ownerBaseline: "live",
        observe: true,
        signal: AbortSignal.timeout(30_000),
        timeoutMs: 60_000,
      });
      assert.equal(waiting.revision, created.state.revision);
    });
    const published = await inspect();
    assert.equal(published.status, "live");
    assert.equal(published.pid, first.child.pid);
    assert.equal((await lstat(leasePath)).nlink, 1);
    first.child.send("release");
    assert.deepEqual(await first.exit, [0, null]);
    function watchReservationRetirement(assertPinned) {
      native.beforeRequest(
        ({ type, name }) =>
          type === "state-remove" && name === ".lease-publication",
        () => {
          native.beforeRequest(
            ({ type }) => type === "state-flush",
            () => {
              assert.throws(() => renameSync(leasePath, `${leasePath}.saved`), {
                code: /^(?:EPERM|EACCES|EBUSY)$/u,
              });
              assertPinned();
            },
          );
        },
      );
    }

    let reservationPinned = false;
    let publicationFlushPinned = false;
    let liveLeasePinned = false;
    native.beforeRequest(
      ({ type, destination }) =>
        type === "state-replace" && destination === ".lease",
      () => {
        assert.throws(() => renameSync(marker, `${marker}.saved`), {
          code: /^(?:EPERM|EACCES|EBUSY)$/u,
        });
        reservationPinned = true;
        native.beforeRequest(
          ({ type }) => type === "state-flush",
          () => {
            assert.throws(() => renameSync(marker, `${marker}.saved`), {
              code: /^(?:EPERM|EACCES|EBUSY)$/u,
            });
            publicationFlushPinned = true;
            watchReservationRetirement(() => {
              liveLeasePinned = true;
            });
          },
        );
      },
    );
    const reacquired = await store.acquireRunLease(runId);
    try {
      assert.equal(reservationPinned, true);
      assert.equal(publicationFlushPinned, true);
      assert.equal(liveLeasePinned, true);
      assert.equal((await inspect()).status, "live");
      assert.equal((await inspect()).pid, process.pid);
      await assert.rejects(access(marker), { code: "ENOENT" });
      await store.writeRunArtifact(reacquired, "lease-copy.txt", "fixture");
    } finally {
      await reacquired.release();
    }
    const interrupted = start("abandon-publication");
    assert.deepEqual(await interrupted.next(), {
      failure: "Interrupted after lease publication.",
    });
    assert.deepEqual(await interrupted.exit, [0, null]);
    assert.deepEqual(await inspect(), { status: "unverifiable" });
    let reconciledLeasePinned = false;
    watchReservationRetirement(() => {
      reconciledLeasePinned = true;
    });
    const reconciled = await createRunStore({ stateRoot }).acquireRunLease(
      runId,
    );
    try {
      assert.equal(reconciledLeasePinned, true);
      await assert.rejects(access(marker), { code: "ENOENT" });
    } finally {
      await reconciled.release();
    }
  },
);

windowsPrivateStateTest(
  "Windows private state reclaims abandoned leases and serializes worktree release",
  async (t, native) => {
    const { created, stateRoot, store, start } = await privateStateFixture(
      t,
      native,
    );
    const { runId } = created.state;
    const marker = join(created.directoryPath, ".lease-publication");
    const leasePath = join(created.directoryPath, ".lease");
    try {
      await store.writeRunArtifact(created.lease, "lease-copy.txt", "fixture");
    } finally {
      await created.lease.release();
    }

    const abandoned = start("abandon");
    const retiredPid = abandoned.child.pid;
    assert.deepEqual(await abandoned.next(), { acquired: true });
    assert.deepEqual(await abandoned.exit, [0, null]);

    const copy = join(created.directoryPath, "lease-copy.txt");
    const original = join(created.directoryPath, "original-lease.txt");
    const bytes = await readFile(leasePath);
    await writeFile(copy, bytes);
    const substitute = (await lstat(copy, { bigint: true })).ino;
    let exchanged = false;
    const reclaim = createRunStore({
      stateRoot,
      processIsAlive(pid) {
        if (pid !== retiredPid) return true;
        if (!exchanged) {
          renameSync(leasePath, original);
          renameSync(copy, leasePath);
          exchanged = true;
        }
        return false;
      },
    });
    await assert.rejects(reclaim.acquireRunLease(runId), {
      code: "ERR_RUN_LEASED",
    });
    assert.equal(exchanged, true);
    assert.equal((await lstat(leasePath, { bigint: true })).ino, substitute);
    assert.deepEqual(await readFile(leasePath), bytes);
    await assert.rejects(access(marker), { code: "ENOENT" });
    await rename(leasePath, copy);
    await rename(original, leasePath);
    const reclaimed = await store.acquireRunLease(runId);
    await reclaimed.release();

    const workspace = created.state.projectPath;
    const workspaceLease = await store.acquireWorktreeLease(workspace, runId);
    let ownerSerialized = false;
    native.beforeRequest(
      ({ type, name }) => type === "state-remove" && name === ".lease",
      () => {
        assert.equal(
          readdirSync(created.directoryPath).filter(
            (name) => name.startsWith(".mutation-") && name.endsWith(".ticket"),
          ).length,
          1,
        );
        ownerSerialized = true;
      },
    );
    await workspaceLease.release();
    assert.equal(ownerSerialized, true);
  },
);

windowsPrivateStateTest(
  "Windows private state retains unacknowledged lease publication across reopen",
  async (t, native) => {
    const { created, start } = await privateStateFixture(t, native);
    await created.lease.release();
    const failed = start("fail-lease");
    const interruption = await failed.next();
    assert.equal(typeof interruption.failure, "string");
    assert.equal(interruption.interruptions, 1);
    assert.deepEqual(await failed.exit, [0, null]);
    const marker = join(created.directoryPath, ".lease-publication");
    const leasePath = join(created.directoryPath, ".lease");
    const pending = await readFile(marker);
    const markerIdentity = (await lstat(marker, { bigint: true })).ino;
    assert.deepEqual(
      (await readdir(created.directoryPath)).filter((name) =>
        name.startsWith(".lease"),
      ),
      [".lease-publication"],
    );
    const reopened = start("observe");
    assert.deepEqual(await reopened.next(), {
      observation: { status: "unverifiable" },
    });
    assert.deepEqual(await readFile(marker), pending);
    await assert.rejects(access(leasePath), { code: "ENOENT" });
    reopened.child.send("claim");
    assert.deepEqual(await reopened.next(), { failure: "ERR_RUN_LEASED" });
    assert.deepEqual(await reopened.exit, [0, null]);
    assert.deepEqual(await readFile(marker), pending);
    assert.equal((await lstat(marker, { bigint: true })).ino, markerIdentity);
    await assert.rejects(access(leasePath), { code: "ENOENT" });
  },
);

windowsPrivateStateTest(
  "Windows private state refuses unsafe root and file bindings",
  async (t, native) => {
    const { created, input, root, stateRoot, store } =
      await privateStateFixture(t, native);
    const { runId } = created.state;
    await created.lease.release();
    assert.equal((await store.loadRun(runId)).taskPath, input.taskPath);

    native.restrictNextHost();
    await assert.rejects(
      createRunStore({ stateRoot }).acquireRunLease(runId),
      (error) =>
        error.code === "ERR_UNSAFE_STATE_ROOT" &&
        error.cause?.reason === "denied",
    );
    await assert.rejects(access(join(created.directoryPath, ".lease")), {
      code: "ENOENT",
    });
    const ordinary = await createRunStore({ stateRoot }).acquireRunLease(runId);
    await ordinary.release();

    const state = join(created.directoryPath, "state.json");
    const alias = join(root, "state-link");
    await link(state, alias);
    await assert.rejects(store.loadRun(runId), {
      code: "ERR_UNSAFE_STATE_FILE",
    });
    await rm(alias);
    const stream = `${state}:foreign`;
    await writeFile(stream, "alternate stream");
    await assert.rejects(store.loadRun(runId), {
      code: "ERR_UNSAFE_STATE_FILE",
    });
    await unlink(stream);

    const grant = (path, ...args) =>
      execFileAsync(join(process.env.SystemRoot, "System32", "icacls.exe"), [
        path,
        ...args,
      ]);
    for (const [path, rights] of [
      [stateRoot, "RX"],
      [root, "DC"],
    ]) {
      await grant(path, "/grant", `*S-1-5-32-545:(${rights})`);
      try {
        await assert.rejects(
          createRunStore({ stateRoot }).acquireRunLease(runId),
          { code: "ERR_UNSAFE_STATE_ROOT" },
        );
        await assert.rejects(access(join(created.directoryPath, ".lease")), {
          code: "ENOENT",
        });
      } finally {
        await grant(path, "/remove:g", "*S-1-5-32-545");
      }
    }

    await assert.rejects(
      createRunStore({ stateRoot: join(root, "STATE") }).loadRun(runId),
      { code: "ERR_UNSAFE_STATE_ROOT" },
    );
    const junction = join(root, "junction");
    await symlink(stateRoot, junction, "junction");
    await assert.rejects(
      createRunStore({ stateRoot: junction }).loadRun(runId),
      {
        code: "ERR_UNSAFE_STATE_ROOT",
      },
    );
    await rm(junction);

    const overlapRoot = join(root, "overlap");
    const containedTask = join(overlapRoot, "task");
    await mkdir(containedTask, { recursive: true });
    const otherRoot = join(root, "replacement");
    const replacement = createRunStore({ stateRoot: otherRoot });
    const other = await replacement.createRun({
      ...input,
      runId,
      taskPath: containedTask,
    });
    await other.lease.release();
    const moved = join(root, "moved");
    await rename(stateRoot, moved);
    await rename(otherRoot, stateRoot);
    try {
      const substitute = join(stateRoot, "runs", runId);
      const originalNames = await readdir(substitute);
      const originalState = await readFile(join(substitute, "state.json"));
      await assert.rejects(store.acquireRunLease(runId), {
        code: "ERR_UNSAFE_STATE_ROOT",
      });
      assert.deepEqual(await readdir(substitute), originalNames);
      assert.deepEqual(
        await readFile(join(substitute, "state.json")),
        originalState,
      );
    } finally {
      await rename(stateRoot, otherRoot);
      await rename(moved, stateRoot);
    }

    let mutationPublications = 0;
    let afterProgress;
    const leaseStore = createRunStore({
      stateRoot,
      onTransitionBoundary(phase) {
        if (phase === "progress-replaced") afterProgress?.();
      },
      onLeasePublicationBoundary({ filePath, phase }) {
        if (phase === "prepared" && basename(filePath).startsWith(".mutation-"))
          mutationPublications++;
      },
    });
    const retained = await leaseStore.acquireRunLease(runId);
    try {
      let authorityPinned = false;
      afterProgress = () => {
        afterProgress = undefined;
        const tickets = readdirSync(created.directoryPath).filter(
          (name) => name.startsWith(".mutation-") && name.endsWith(".ticket"),
        );
        assert.equal(tickets.length, 1);
        for (const name of [
          tickets[0],
          tickets[0].slice(0, -".ticket".length),
          ".lease",
        ]) {
          const path = join(created.directoryPath, name);
          assert.throws(() => renameSync(path, `${path}.saved`), {
            code: /^(?:EPERM|EACCES|EBUSY)$/u,
          });
        }
        authorityPinned = true;
      };
      await leaseStore.transitionRun(retained, {
        pipelineState: { cleanupWitness: true },
      });
      assert.equal(authorityPinned, true);

      const oldDirectory = join(root, "original-run");
      const directory = created.directoryPath;
      const substituteNames = await readdir(other.directoryPath);
      await rename(directory, oldDirectory);
      await rename(other.directoryPath, directory);
      const leasePath = join(directory, ".lease");
      const originalLeasePath = join(oldDirectory, ".lease");
      await rename(originalLeasePath, leasePath);
      mutationPublications = 0;
      try {
        await assert.rejects(leaseStore.recoverRun(retained), {
          code: "ERR_INVALID_RUN_LEASE",
        });
        assert.equal(mutationPublications, 0);
        assert.deepEqual(
          (await readdir(directory)).sort(),
          [".lease", ...substituteNames].sort(),
        );
      } finally {
        await rename(leasePath, originalLeasePath);
        await rename(directory, other.directoryPath);
        await rename(oldDirectory, directory);
      }
    } finally {
      await retained.release();
    }

    // Relocate the restored substitute so its saved task is inside its root.
    await rename(overlapRoot, moved);
    await rename(otherRoot, overlapRoot);
    await rename(join(moved, "task"), containedTask);
    const overlapping = createRunStore({ stateRoot: overlapRoot });
    await assert.rejects(overlapping.acquireRunLease(runId), {
      code: "ERR_UNSAFE_STATE_ROOT",
      message: /State root and task directory must remain disjoint/u,
    });
    await assert.rejects(access(join(overlapRoot, "runs", runId, ".lease")), {
      code: "ENOENT",
    });
  },
);

windowsPrivateStateTest(
  "Windows private state protects artifact and directory publication",
  async (t, native) => {
    const { created, root, store } = await privateStateFixture(t, native);
    const { runId } = created.state;
    await created.lease.release();
    const retained = await store.acquireRunLease(runId);
    try {
      await store.writeRunArtifact(retained, "notes.txt", "original");
      await store.writeRunArtifact(
        retained,
        "next.txt",
        "separate publication",
      );
      const notesPath = join(created.directoryPath, "notes.txt");
      const originalNotesPath = join(root, "original-notes.txt");
      let notesChanged = false;
      native.beforeRequest(
        ({ type, destination }) =>
          type === "state-replace" && destination === "notes.txt",
        () => {
          renameSync(notesPath, originalNotesPath);
          renameSync(join(created.directoryPath, "next.txt"), notesPath);
          notesChanged = true;
        },
      );
      await assert.rejects(
        store.writeRunArtifact(retained, "notes.txt", "new notes"),
        { code: "ERR_UNSAFE_STATE_FILE" },
      );
      assert.equal(notesChanged, true);
      assert.equal(await readFile(notesPath, "utf8"), "separate publication");
      assert.equal(await readFile(originalNotesPath, "utf8"), "original");

      for (const [file, type] of [
        ["notes.txt", "state-replace"],
        ["new-notes.txt", "state-rename"],
      ]) {
        native.beforeRequest(
          (request) => request.type === type && request.destination === file,
          ({ name }) => {
            writeFileSync(join(created.directoryPath, name), "bad notes");
          },
        );
        await assert.rejects(
          store.writeRunArtifact(retained, file, "new notes"),
          {
            code: "ERR_UNSAFE_STATE_FILE",
          },
        );
      }
      assert.equal(await readFile(notesPath, "utf8"), "separate publication");
      await assert.rejects(
        access(join(created.directoryPath, "new-notes.txt")),
        { code: "ENOENT" },
      );

      const newDirectory = join(created.directoryPath, "new-directory");
      let directoryPinned = false;
      native.enableFlushFault();
      native.beforeRequest(
        ({ type, name, create }) =>
          type === "state-open" && name === "new-directory" && create === "yes",
        () => {
          native.beforeRequest(
            ({ type, name }) =>
              type === "state-flush" ||
              (type === "state-open" && name === "nested"),
            ({ type }) => {
              assert.equal(type, "state-flush");
              assert.throws(
                () => renameSync(newDirectory, `${newDirectory}.saved`),
                {
                  code: /^(?:EPERM|EACCES|EBUSY)$/u,
                },
              );
              directoryPinned = true;
              native.failNextFlush();
            },
          );
        },
      );
      const artifact = "new-directory/nested/note.txt";
      await assert.rejects(
        store.writeRunArtifact(retained, artifact, "held parent"),
        {
          code: "ERR_STATE_SYNC_UNCONFIRMED",
        },
      );
      assert.equal(directoryPinned, true);
      assert.equal(native.flushAttempts(), 1);
      await assert.rejects(access(join(newDirectory, "nested")), {
        code: "ENOENT",
      });

      let parentsFlushed = 0;
      native.beforeRequest(
        ({ type, name }) => type === "state-open" && name === "new-directory",
        () => {
          native.beforeRequest(
            ({ type, name }) =>
              type === "state-flush" ||
              (type === "state-open" && name === "nested"),
            ({ type }) => {
              assert.equal(type, "state-flush");
              parentsFlushed++;
              native.beforeRequest(
                ({ type, destination }) =>
                  type === "state-flush" ||
                  (type === "state-rename" && destination === "note.txt"),
                ({ type }) => {
                  assert.equal(type, "state-flush");
                  parentsFlushed++;
                },
              );
            },
          );
        },
      );
      const writtenArtifact = await store.writeRunArtifact(
        retained,
        artifact,
        "held parent",
      );
      assert.equal(await readFile(writtenArtifact, "utf8"), "held parent");
      assert.equal(parentsFlushed, 2);
    } finally {
      await retained.release();
    }
  },
);

// Open private storage once for a disposable location through the
// production scope.
function openStateLocation(path, base, create) {
  return bindPrivateStorage(path, { path, base }).wrap(async () => {
    await privateStorageFor(path, { create });
  })();
}

// Effect requests named relative to the fixture root.
function relativeEffects(native, from, root) {
  return native
    .effects()
    .slice(from)
    .map(({ type, path, create, outcome }) => ({
      type,
      name: win32.relative(root, path),
      ...(create ? { create } : {}),
      outcome,
    }));
}

function hasCode(error, code) {
  for (let cause = error; cause; cause = cause.cause)
    if (cause.code === code) return true;
  return false;
}

function stateInput(root) {
  const projectPath = join(root, "project");
  return {
    pipelineId: "plan-authoring",
    pipelineStateVersion: 1,
    projectPath,
    taskPath: join(projectPath, "task"),
    roles: {
      planner: { backend: "codex", model: null },
      reviewer: { backend: "claude", model: null },
    },
  };
}

const icacls = (...args) =>
  execFileSync(join(process.env.SystemRoot, "System32", "icacls.exe"), args);

windowsPrivateStateTest(
  "Windows private state prepares missing parents below the base",
  async (t, native) => {
    const { root } = await privateStateRootFixture(t, native);
    const stateRoot = join(root, "one", "two", "state");

    // A read-only open neither creates nor flushes.
    let from = native.effects().length;
    await assert.rejects(openStateLocation(stateRoot, root, false), {
      code: "ENOENT",
    });
    assert.deepEqual(relativeEffects(native, from, root), []);
    await assert.rejects(access(join(root, "one")), { code: "ENOENT" });

    // Each creation flushes its held parent in the same request. A refused
    // flush leaves the created parent behind.
    native.refuseNextCreateFlush();
    from = native.effects().length;
    await assert.rejects(openStateLocation(stateRoot, root, true), {
      code: "ERR_STATE_SYNC_UNCONFIRMED",
    });
    assert.deepEqual(relativeEffects(native, from, root), [
      { type: "state-parent", name: "one", create: true, outcome: "flush" },
    ]);
    await access(join(root, "one"));
    await assert.rejects(access(join(root, "one", "two")), {
      code: "ENOENT",
    });

    // A fresh host flushes the surviving parent's held parent before
    // anything is created beneath it.
    from = native.effects().length;
    await openStateLocation(stateRoot, root, true);
    assert.deepEqual(relativeEffects(native, from, root), [
      { type: "state-flush-parents", name: "one", outcome: "verified" },
      {
        type: "state-parent",
        name: win32.join("one", "two"),
        create: true,
        outcome: "verified",
      },
      {
        type: "state-root",
        name: win32.relative(root, stateRoot),
        create: true,
        outcome: "verified",
      },
    ]);

    // An ancestor above the base refuses before any creation.
    const unsafe = join(root, "one", "three", "state");
    icacls(root, "/grant", "*S-1-5-32-545:(DC)");
    try {
      from = native.effects().length;
      await assert.rejects(openStateLocation(unsafe, join(root, "one"), true), {
        code: "ERR_UNSAFE_STATE_ROOT",
      });
      assert.deepEqual(relativeEffects(native, from, root), []);
    } finally {
      icacls(root, "/remove:g", "*S-1-5-32-545");
    }
    await assert.rejects(access(join(root, "one", "three")), {
      code: "ENOENT",
    });
  },
);

windowsPrivateStateTest(
  "Windows private state adopts only a verified root winner",
  async (t, native) => {
    const { root } = await privateStateRootFixture(t, native);
    for (const [name, protect] of [
      ["verified", true],
      ["inherited", false],
    ]) {
      const stateRoot = join(root, name);
      // The winner appears between the absent open and the exclusive create.
      native.beforeRequest(
        (frame) => frame.type === "state-root" && frame.create === "yes",
        () => {
          mkdirSync(stateRoot);
          // A protected copy of the fixture root's account-only entry.
          if (protect) icacls(stateRoot, "/inheritance:d");
        },
      );
      const from = native.requestCount();
      const opening = openStateLocation(stateRoot, root, true);
      if (protect) await opening;
      else await assert.rejects(opening, { code: "ERR_UNSAFE_STATE_ROOT" });
      const requests = native
        .requests(from)
        .map(({ type, create, outcome }) => [type, create, outcome]);
      assert.deepEqual(requests.slice(0, 4), [
        ["open", undefined, "verified"],
        ["state-root", false, "missing"],
        ["state-root", true, "exists"],
        ["state-root", false, protect ? "verified" : "denied"],
      ]);
      // A verified winner reaches its parent flush before any other request.
      // An unverified winner reaches no flush and no state operation.
      assert.deepEqual(
        requests.slice(4, 5),
        protect
          ? [["state-flush-parents", undefined, "verified"]]
          : [["close", undefined, "verified"]],
      );
      if (!protect) assert.equal(requests.length, 5);
    }
  },
);

windowsPrivateStateTest(
  "Windows private state refuses lost or substituted parents after binding",
  async (t, native) => {
    const { root } = await privateStateRootFixture(t, native);
    const parent = join(root, "parent");
    const stateRoot = join(parent, "state");
    const input = stateInput(root);
    await mkdir(input.taskPath, { recursive: true });
    await openStateLocation(stateRoot, root, true);

    // A writable open paused before the gate sees the latest binding.
    const store = createRunStore({ stateRoot });
    const startup = native.holdNextHostStartup();
    // Observed at once, so an early outcome is never unhandled.
    const writable = store.createRun(input).then(
      () => null,
      (error) => error,
    );
    let from;
    let refusal;
    try {
      await Promise.race([
        startup.reached,
        writable.then((error) =>
          assert.fail(`Writable open settled before its pause: ${error?.code}`),
        ),
      ]);
      await store.readRuntime();
      await rmdir(stateRoot);
      from = native.effects().length;
      await assert.rejects(store.readRuntime(), {
        code: "ERR_UNSAFE_STATE_ROOT",
      });
    } finally {
      startup.release();
      refusal = await writable;
    }
    assert.equal(refusal?.code, "ERR_UNSAFE_STATE_ROOT");
    assert.deepEqual(relativeEffects(native, from, root), []);
    await assert.rejects(access(stateRoot), { code: "ENOENT" });

    // The original root returns to its path beneath a substituted parent.
    await openStateLocation(stateRoot, root, true);
    const bound = createRunStore({ stateRoot });
    await bound.readRuntime();
    const moved = join(root, "moved");
    await rename(parent, moved);
    await mkdir(parent);
    await rename(join(moved, "state"), stateRoot);
    try {
      const substituted = native.effects().length;
      await assert.rejects(bound.readRuntime(), {
        code: "ERR_UNSAFE_STATE_ROOT",
      });
      await assert.rejects(bound.createRun(input), {
        code: "ERR_UNSAFE_STATE_ROOT",
      });
      assert.deepEqual(relativeEffects(native, substituted, root), []);
      assert.deepEqual(await readdir(stateRoot), []);
    } finally {
      await rename(stateRoot, join(moved, "state"));
      await rmdir(parent);
      await rename(moved, parent);
    }
  },
);

windowsPrivateStateTest(
  "Windows private state confirms parent setup before lease effects",
  async (t, native) => {
    const { created, stateRoot } = await privateStateFixture(t, native);
    const { runId } = created.state;
    await created.lease.release();
    const names = await readdir(created.directoryPath);

    // A missing run is refused without any effect.
    let from = native.effects().length;
    await assert.rejects(
      createRunStore({ stateRoot }).acquireRunLease(randomUUID()),
      {
        code: "ERR_RUN_NOT_FOUND",
      },
    );
    assert.deepEqual(native.effects().slice(from), []);

    // A refused setup flush precedes every claim, ticket, temporary file and
    // reservation creation or write.
    const store = createRunStore({ stateRoot });
    native.refuseParentFlushAfter(() => true);
    from = native.effects().length;
    await assert.rejects(store.acquireRunLease(runId), (error) =>
      hasCode(error, "ERR_STATE_SYNC_UNCONFIRMED"),
    );
    assert.deepEqual(
      native
        .effects()
        .slice(from)
        .map(({ type, outcome }) => [type, outcome]),
      [["state-flush-parents", "flush"]],
    );
    assert.deepEqual(await readdir(created.directoryPath), names);

    // The retry confirms setup before its first claim write.
    from = native.effects().length;
    const lease = await store.acquireRunLease(runId);
    const effects = native.effects().slice(from);
    assert.deepEqual(
      effects.slice(0, 1).map(({ type, outcome }) => [type, outcome]),
      [["state-flush-parents", "verified"]],
    );
    assert.ok(effects.length > 1);
    assert.equal(
      effects.filter(({ type }) => type === "state-flush-parents").length,
      1,
    );
    await lease.release();
  },
);
