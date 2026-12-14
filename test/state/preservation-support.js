import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";

import { createGitService } from "../../src/git/index.js";
import { createRunStore } from "../../src/state/index.js";
import { createPreservationStore } from "../../src/state/preservation.js";

const execute = promisify(execFile);
export const RECORD_NAME = /^\.preservation-record-([0-9a-f-]{36})\.json$/u;
export const recordPath = (directory, fileId) =>
  join(directory, `.preservation-record-${fileId}.json`);

export async function recordFiles(directory) {
  const names = (await readdir(directory)).filter((name) =>
    RECORD_NAME.test(name),
  );
  return new Map(
    await Promise.all(
      names.map(async (name) => [name, await readFile(join(directory, name))]),
    ),
  );
}

async function repository({ linked = false } = {}) {
  const root = await mkdtemp(join(tmpdir(), "agent-runner-preservation-"));
  let projectPath = join(root, "project");
  const taskPath = join(root, "task");
  await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
  const env = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([name]) => !name.startsWith("GIT_")),
    ),
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_OPTIONAL_LOCKS: "0",
    HOME: root,
    XDG_CONFIG_HOME: root,
  };
  const command = (...args) =>
    execute("git", ["-C", projectPath, ...args], { env });
  const write = (path, bytes) => writeFile(join(projectPath, path), bytes);
  await command("init", "-q", "-b", "main");
  await command("config", "user.name", "Fixture User");
  await command("config", "user.email", "fixture@example.com");
  await write(".gitignore", "ignored.txt\n");
  for (const path of ["first.txt", "removed.txt", "script.sh"])
    await write(path, "baseline\n");
  await mkdir(join(projectPath, "old-directory", "one", "two"), {
    recursive: true,
  });
  await write("old-directory/one/two/child.txt", "baseline child\n");
  await command("add", ".");
  await command("commit", "-qm", "fixture");
  if (linked) {
    const linkedPath = join(root, "linked");
    await command("worktree", "add", "-q", "-b", "linked", linkedPath);
    projectPath = linkedPath;
  }
  return {
    root,
    projectPath,
    taskPath,
    env,
    command,
    write,
    git: createGitService({ env }),
  };
}

export const withoutApplication = (git) => ({
  ...git,
  applyRestoration: () => assert.fail("A receipt must not reapply effects."),
});

export async function fixture(t, { linked = false } = {}) {
  const { root, projectPath, taskPath, env, command, write, git } =
    await repository({ linked });
  let boundary = () => {};
  let transitionBoundary = () => {};
  const options = {
    stateRoot: join(root, "state"),
    onPreservationBoundary: (event) => boundary(event),
    onTransitionBoundary: (phase) => transitionBoundary(phase),
  };
  let store = createRunStore(options);
  const created = await store.createRun({
    pipelineId: "plan-execution",
    pipelineStateVersion: 1,
    projectPath,
    taskPath,
    roles: { worker: { backend: "codex", model: null } },
  });
  let lease = created.lease;
  let worktreeLease = await store.acquireWorktreeLease(
    projectPath,
    created.state.runId,
  );
  t.after(async () => {
    await worktreeLease.release();
    await lease.release();
    await rm(root, { recursive: true, force: true });
  });
  const preservationId = randomUUID();
  let captureInput;
  return {
    root,
    projectPath,
    created,
    get store() {
      return store;
    },
    get lease() {
      return lease;
    },
    async release() {
      await worktreeLease.release();
      await lease.release();
    },
    git,
    env,
    command,
    write,
    preservationId,
    boundary(callback) {
      boundary = callback;
    },
    transitionBoundary(callback) {
      transitionBoundary = callback;
    },
    async capture(overrides = {}) {
      captureInput ??= {
        preservationId,
        expectedRevision: created.state.revision,
        expectedSnapshot: await git.snapshot({ projectPath }),
        git,
      };
      return store.capturePreservation(lease, {
        ...captureInput,
        ...overrides,
        worktreeLease,
      });
    },
    async restore(paths, target, { git: restorationGit = git, ...input } = {}) {
      const request = {
        preservationId,
        operationId: randomUUID(),
        paths,
        target,
        expectedSnapshot: await git.snapshot({ projectPath }),
        ...input,
      };
      return {
        request,
        result: await store.restorePreservation(lease, {
          ...request,
          worktreeLease,
          git: restorationGit,
        }),
      };
    },
    retry(request, { git: restorationGit = git } = {}) {
      return store.restorePreservation(lease, {
        ...request,
        worktreeLease,
        git: restorationGit,
      });
    },
    async published(operationId) {
      const reference = (
        await store.loadRun(created.state.runId)
      ).preservationRecords.find(({ id }) => id === operationId);
      const path = recordPath(created.directoryPath, reference.fileId);
      return {
        reference,
        path,
        record: JSON.parse(await readFile(path, "utf8")),
      };
    },
    reconcile(request, { git: restorationGit = git } = {}) {
      return store.reconcilePreservation(lease, {
        ...request,
        worktreeLease,
        git: restorationGit,
      });
    },
    async restart() {
      await worktreeLease.release();
      await lease.release();
      const restarted = createRunStore(options);
      lease = await restarted.acquireRunLease(created.state.runId);
      worktreeLease = await restarted.acquireWorktreeLease(
        projectPath,
        created.state.runId,
      );
      store = restarted;
      return restarted;
    },
    read(options) {
      return store.readPreservation(
        created.state.runId,
        preservationId,
        options,
      );
    },
  };
}

// No public run or leases: the injected session owns publication.
export async function harness(t) {
  const f = await repository();
  t.after(() => rm(f.root, { recursive: true, force: true }));
  const runDirectory = await realpath(await mkdtemp(join(f.root, "harness-")));
  const state = {
    runId: randomUUID(),
    revision: 1,
    projectPath: f.projectPath,
    taskPath: f.taskPath,
    preservationRecords: [],
  };
  const published = [];
  const phases = [];
  let refuse = () => false;
  let boundary = () => {};
  let afterPublish = () => {};
  const store = createPreservationStore({
    getRunDirectory: async () => runDirectory,
    loadRun: async () => structuredClone(state),
    onBoundary: (event) => {
      phases.push(event.phase);
      return boundary(event);
    },
    withLease: (lease, worktreeLease, operation) =>
      operation({
        runDirectory,
        state: structuredClone(state),
        async publish(reference) {
          if (await refuse(reference)) throw new Error("Refused publication");
          state.preservationRecords = [
            ...state.preservationRecords.filter(
              ({ id }) => id !== reference.id,
            ),
            reference,
          ];
          state.revision += 1;
          published.push(reference);
          await afterPublish(reference);
        },
      }),
  });
  const preservationId = randomUUID();
  const read = async (fileId) =>
    JSON.parse(await readFile(recordPath(runDirectory, fileId), "utf8"));
  return {
    f,
    state,
    runDirectory,
    published,
    phases,
    preservationId,
    read,
    refuse(callback) {
      refuse = callback;
    },
    boundary(callback) {
      boundary = callback;
    },
    afterPublish(callback) {
      afterPublish = callback;
    },
    async capture() {
      await store.capture(null, {
        preservationId,
        expectedRevision: state.revision,
        expectedSnapshot: await f.git.snapshot({ projectPath: f.projectPath }),
        git: f.git,
      });
    },
    async request(paths, target) {
      return {
        preservationId,
        operationId: randomUUID(),
        paths,
        target,
        expectedSnapshot: await f.git.snapshot({ projectPath: f.projectPath }),
      };
    },
    restore(request, git = f.git) {
      return store.restore(null, { ...request, git });
    },
    head(operationId) {
      return state.preservationRecords.find(({ id }) => id === operationId);
    },
    setHead(operationId, link) {
      state.preservationRecords = [
        ...state.preservationRecords.filter(({ id }) => id !== operationId),
        { id: operationId, ...link },
      ];
    },
  };
}
