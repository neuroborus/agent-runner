import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import filesystem, {
  chmod,
  cp,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readdir,
  readFile,
  readlink,
  realpath,
  rename,
  rm,
  symlink,
  utimes,
  writeFile,
} from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import { createGitService } from "../../src/git/index.js";
import {
  createRunStore,
  RUN_STATE_SCHEMA_VERSION,
  RUNTIME_COMPATIBILITY,
} from "../../src/state/index.js";
import { createPreservationStore } from "../../src/state/preservation.js";

const execute = promisify(execFile);
const RECORD_NAME = /^\.preservation-record-([0-9a-f-]{36})\.json$/u;
const recordPath = (directory, fileId) =>
  join(directory, `.preservation-record-${fileId}.json`);

async function recordFiles(directory) {
  const names = (await readdir(directory)).filter((name) =>
    RECORD_NAME.test(name),
  );
  return new Map(
    await Promise.all(
      names.map(async (name) => [name, await readFile(join(directory, name))]),
    ),
  );
}

async function writeRecordFile(directory, value) {
  const fileId = randomUUID();
  const bytes = JSON.stringify(value) + "\n";
  await writeFile(recordPath(directory, fileId), bytes, {
    flag: "wx",
    mode: 0o600,
  });
  const stat = await lstat(recordPath(directory, fileId), { bigint: true });
  return {
    fileId,
    hash: createHash("sha256").update(bytes).digest("hex"),
    identity: { device: String(stat.dev), inode: String(stat.ino) },
  };
}

// Same inode and hash; the explicit mtime keeps coarse clocks from hiding it.
async function rewriteInPlace(path) {
  const { mtimeMs } = await lstat(path);
  await writeFile(path, await readFile(path));
  await utimes(path, new Date(), new Date(mtimeMs + 1000));
}

async function substitute(path) {
  const bytes = await readFile(path);
  await rename(path, `${path}.original`);
  await writeFile(path, bytes, { mode: 0o600 });
  return async () => {
    await rm(path);
    await rename(`${path}.original`, path);
  };
}

const withoutApplication = (git) => ({
  ...git,
  applyRestoration: () => assert.fail("A receipt must not reapply effects."),
});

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

async function fixture(t, { linked = false } = {}) {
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
    reconcile(request) {
      return store.reconcilePreservation(lease, {
        ...request,
        worktreeLease,
        git,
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
    read() {
      return store.readPreservation(created.state.runId, preservationId);
    },
  };
}

test("preserves raw changes, deletions, modes and link targets without changing the index", async (t) => {
  const f = await fixture(t);
  await f.write("first.txt", "staged\n");
  await f.command("add", "first.txt");
  await f.write("first.txt", "workspace\n");
  await rm(join(f.projectPath, "removed.txt"));
  await chmod(join(f.projectPath, "script.sh"), 0o755);
  const binary = Buffer.alloc(1024 * 1024 + 1, 0xff);
  binary[0] = 0;
  await f.write("binary.dat", binary);
  await f.write("ignored.txt", "private\n");
  await symlink("/unavailable/reference", join(f.projectPath, "link"));
  const before = await f.git.snapshot({ projectPath: f.projectPath });
  await assert.rejects(
    f.store.capturePreservation(f.created.lease, {
      preservationId: f.preservationId,
      expectedRevision: f.created.state.revision,
      expectedSnapshot: before,
      git: f.git,
    }),
    { code: "ERR_INVALID_WORKTREE_LEASE" },
  );
  const record = await f.capture();
  await assert.rejects(
    f.capture({ expectedRevision: f.created.state.revision + 1 }),
    { code: "ERR_INVALID_PRESERVATION" },
  );
  assert.deepEqual(
    await f.git.snapshot({ projectPath: f.projectPath }),
    before,
  );
  const savedPath = join(
    f.created.directoryPath,
    `.preservation-${record.directoryId}`,
    record.ready.payloadId,
  );
  const payload = JSON.parse(
    await readFile(join(savedPath, "manifest.json"), "utf8"),
  );
  assert.deepEqual(
    payload.manifest.entries.map(({ after }) => after.path).sort(),
    ["binary.dat", "first.txt", "link", "removed.txt", "script.sh"],
  );
  const inspected = await f.store.readPreservation(
    f.created.state.runId,
    f.preservationId,
    { includeSources: true },
  );
  assert.deepEqual(inspected.record, record);
  assert.deepEqual(
    inspected.changes.map(({ after }) => after.path).sort(),
    payload.manifest.entries.map(({ after }) => after.path).sort(),
  );
  const savedBinary = inspected.changes.find(
    ({ after }) => after.path === "binary.dat",
  );
  assert.deepEqual(
    await readFile(
      join(inspected.source.blobDirectory, savedBinary.after.hash),
    ),
    binary,
  );
  assert.equal(inspected.source.manifestPath, join(savedPath, "manifest.json"));
  assert.equal(inspected.source.manifestHash, record.ready.manifestHash);
  assert.equal(
    inspected.changes.find(({ after }) => after.path === "removed.txt").after
      .kind,
    "deleted",
  );
  const state = await f.store.loadRun(f.created.state.runId);
  assert.equal(state.preservationRecords.length, 1);
  assert.deepEqual(state.pipelineState, f.created.state.pipelineState);
  assert.ok(JSON.stringify(state).length < 16000);
  const paths = payload.manifest.entries.map(({ after }) => after.path);
  await f.restore(paths, "before");
  assert.equal(
    await readFile(join(f.projectPath, "first.txt"), "utf8"),
    "baseline\n",
  );
  await f.restore(paths, "after");
  assert.equal(
    await readFile(join(f.projectPath, "first.txt"), "utf8"),
    "workspace\n",
  );
  assert.deepEqual(await readFile(join(f.projectPath, "binary.dat")), binary);
  assert.equal(
    await readlink(join(f.projectPath, "link")),
    "/unavailable/reference",
  );
  assert.ok((await lstat(join(f.projectPath, "script.sh"))).mode & 0o111);
  await assert.rejects(lstat(join(f.projectPath, "removed.txt")), {
    code: "ENOENT",
  });
  assert.equal(
    (await f.git.snapshot({ projectPath: f.projectPath })).indexFingerprint,
    before.indexFingerprint,
  );
  await assert.rejects(
    f.store.writeRunArtifact(
      f.created.lease,
      `.preservation-${f.preservationId}.json`,
      "{}",
    ),
    { code: "ERR_UNSAFE_RUN_ARTIFACT_PATH" },
  );
});

test("restores missing parents with permissions from the process umask", async (t) => {
  const f = await fixture(t);
  const ancestor = join(f.projectPath, "old-directory");
  const parent = join(ancestor, "new-parent");
  const path = "old-directory/new-parent/child.txt";
  await chmod(ancestor, 0o750);
  const before = await lstat(ancestor);
  await mkdir(parent);
  await f.write(path, "unfinished\n");
  await f.capture();
  await rm(parent, { recursive: true });
  await f.release();

  const program = `
    import assert from "node:assert/strict";
    import { randomUUID } from "node:crypto";

    const [
      gitModule, stateModule, stateRoot, runId, projectPath, preservationId, path,
    ] = process.argv.slice(1);
    const { createGitService } = await import(gitModule);
    const { createRunStore } = await import(stateModule);
    process.umask(0o022);
    const git = createGitService();
    const store = createRunStore({ stateRoot });
    const lease = await store.acquireRunLease(runId);
    let worktreeLease;
    try {
      worktreeLease = await store.acquireWorktreeLease(projectPath, runId);
      const result = await store.restorePreservation(lease, {
        preservationId,
        operationId: randomUUID(),
        paths: [path],
        target: "after",
        expectedSnapshot: await git.snapshot({ projectPath }),
        worktreeLease,
        git,
      });
      assert.equal(result.complete, true);
    } finally {
      await worktreeLease?.release();
      await lease.release();
    }
  `;
  await execute(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      program,
      new URL("../../src/git/index.js", import.meta.url).href,
      new URL("../../src/state/index.js", import.meta.url).href,
      join(f.root, "state"),
      f.created.state.runId,
      f.projectPath,
      f.preservationId,
      path,
    ],
    { env: f.env },
  );

  assert.equal(
    await readFile(join(f.projectPath, path), "utf8"),
    "unfinished\n",
  );
  assert.equal((await lstat(parent)).mode & 0o7777, 0o755);
  const after = await lstat(ancestor);
  assert.equal(after.mode, before.mode);
  assert.equal(after.uid, before.uid);
  assert.equal(after.gid, before.gid);
});

test("restores a baseline file over an inspected empty directory", async (t) => {
  const f = await fixture(t);
  await rm(join(f.projectPath, "first.txt"));
  await mkdir(join(f.projectPath, "first.txt"));
  await f.capture();
  await f.restore(["first.txt"], "before");
  assert.equal(
    await readFile(join(f.projectPath, "first.txt"), "utf8"),
    "baseline\n",
  );
});

test("restores deeply nested file/directory replacements by checked leaves", async (t) => {
  const f = await fixture(t);
  await rm(join(f.projectPath, "first.txt"));
  await mkdir(join(f.projectPath, "first.txt", "one", "two"), {
    recursive: true,
  });
  await f.write("first.txt/one/two/child.txt", "new child\n");
  await rm(join(f.projectPath, "old-directory"), { recursive: true });
  await f.write("old-directory", "new file\n");
  await f.capture();
  const paths = [
    "first.txt",
    "first.txt/one/two/child.txt",
    "old-directory",
    "old-directory/one/two/child.txt",
  ];
  await f.write("first.txt/one/two/ignored.txt", "uninspected\n");
  const request = {
    preservationId: f.preservationId,
    operationId: randomUUID(),
    paths,
    target: "before",
    expectedSnapshot: await f.git.snapshot({ projectPath: f.projectPath }),
  };
  await assert.rejects(f.retry(request), {
    code: "ERR_GIT_PRESERVATION_CHANGED",
  });
  assert.equal(
    await readFile(
      join(f.projectPath, "first.txt/one/two/ignored.txt"),
      "utf8",
    ),
    "uninspected\n",
  );
  await rm(join(f.projectPath, "first.txt/one/two/ignored.txt"));
  const nested = join(f.projectPath, "first.txt", "one");
  const originalNested = join(f.root, "original-nested");
  await rename(nested, originalNested);
  await mkdir(join(nested, "two"), { recursive: true });
  await assert.rejects(f.retry(request), {
    code: "ERR_GIT_PRESERVATION_CHANGED",
  });
  await rm(nested, { recursive: true });
  await rename(originalNested, nested);
  await f.restart();
  await f.retry(request);
  assert.equal(
    await readFile(join(f.projectPath, "first.txt"), "utf8"),
    "baseline\n",
  );
  assert.equal(
    await readFile(
      join(f.projectPath, "old-directory/one/two/child.txt"),
      "utf8",
    ),
    "baseline child\n",
  );
  await f.restore(paths, "after");
  assert.equal(
    await readFile(join(f.projectPath, "first.txt/one/two/child.txt"), "utf8"),
    "new child\n",
  );
  assert.equal(
    await readFile(join(f.projectPath, "old-directory"), "utf8"),
    "new file\n",
  );
});

for (const baselineLink of [true, false]) {
  test(`round-trips deeply nested ${baselineLink ? "symlink/directory" : "directory/symlink"} replacements without following the link`, async (t) => {
    const f = await fixture(t);
    const path = baselineLink ? "link" : "old-directory";
    const reference = join(f.root, "reference");
    await mkdir(join(reference, "one", "two"), { recursive: true });
    await writeFile(
      join(reference, "one/two/child.txt"),
      "unrelated reference\n",
    );
    if (baselineLink) {
      await symlink("../reference", join(f.projectPath, path));
      await f.command("add", path);
      await f.command("commit", "-qm", "fixture link");
      await rm(join(f.projectPath, path));
      await mkdir(join(f.projectPath, path, "one", "two"), { recursive: true });
      await f.write(`${path}/one/two/child.txt`, "unfinished child\n");
    } else {
      await rm(join(f.projectPath, path), { recursive: true });
      await symlink("../reference", join(f.projectPath, path));
    }
    const candidate = await f.git.snapshot({ projectPath: f.projectPath });
    await f.capture();
    const paths = [path, `${path}/one/two/child.txt`];
    for (const target of ["before", "after"]) {
      const request = {
        preservationId: f.preservationId,
        operationId: randomUUID(),
        paths,
        target,
        expectedSnapshot: await f.git.snapshot({ projectPath: f.projectPath }),
      };
      f.boundary(({ phase }) => {
        if (phase === "path-applied")
          throw new Error("Interrupted replacement");
      });
      await assert.rejects(f.retry(request), /Interrupted replacement/u);
      f.boundary(() => {});
      await f.restart();
      assert.equal((await f.retry(request)).complete, true);
      if (baselineLink === (target === "before")) {
        assert.equal(await readlink(join(f.projectPath, path)), "../reference");
        await assert.rejects(
          f.restore(
            [`${path}/one/two/child.txt`],
            target === "before" ? "after" : "before",
          ),
          { code: "ERR_GIT_PRESERVATION_CHANGED" },
        );
      } else {
        assert.equal(
          await readFile(
            join(f.projectPath, path, "one/two/child.txt"),
            "utf8",
          ),
          baselineLink ? "unfinished child\n" : "baseline child\n",
        );
      }
      assert.equal(
        await readFile(join(reference, "one/two/child.txt"), "utf8"),
        "unrelated reference\n",
      );
    }
    assert.deepEqual(
      await f.git.snapshot({ projectPath: f.projectPath }),
      candidate,
    );
  });
}

test("stop reconciliation settles only an existing restoration intent with its exact authority", async (t) => {
  const f = await fixture(t);
  await f.write("first.txt", "unfinished\n");
  await f.capture();
  const request = {
    preservationId: f.preservationId,
    operationId: randomUUID(),
    paths: ["first.txt"],
    target: "before",
    expectedSnapshot: await f.git.snapshot({ projectPath: f.projectPath }),
  };
  await assert.rejects(
    f.retry({
      ...request,
      signal: AbortSignal.abort(new Error("Interrupted restoration")),
    }),
    /Interrupted restoration/u,
  );
  const current = await f.store.transitionRun(f.lease, {
    pipelineState: { workflowState: "IMPLEMENT" },
  });
  await f.store.requestOperatorStop({
    runId: current.runId,
    kind: "cancel_requested",
    expectedRevision: current.revision,
    idempotencyKey: "preservation-stop",
  });
  const stopped = await f.store.loadRun(current.runId);
  const unstarted = { ...request, operationId: randomUUID() };
  assert.equal(await f.reconcile(unstarted), null);
  assert.deepEqual(await f.store.loadRun(current.runId), stopped);
  await assert.rejects(f.retry(unstarted), {
    code: "ERR_STOP_RECONCILIATION_REQUIRED",
  });
  await assert.rejects(f.reconcile({ ...request, target: "after" }), {
    code: "ERR_INVALID_PRESERVATION",
  });
  assert.equal((await f.reconcile(request)).complete, true);
  assert.equal(
    await readFile(join(f.projectPath, "first.txt"), "utf8"),
    "baseline\n",
  );
  assert.ok((await f.read()).ready);
  await f.store.settleCheckpoint(f.lease, (latest) => ({
    patch: {
      pipelineState: { ...latest.pipelineState, workflowState: "CANCELED" },
      pause: {
        reason: "operator_canceled",
        resumeAction: null,
        operatorResume: {
          workflowState: "IMPLEMENT",
          pause: null,
          activeTurn: null,
        },
      },
    },
  }));
});

test("capture interruption and cancellation retain saved work across reconstruction", async (t) => {
  const f = await fixture(t);
  await f.write("first.txt", "unfinished\n");
  for (const phase of ["capture-intent", "captured"]) {
    f.boundary((event) => {
      if (event.phase === phase) throw new Error("Interrupted capture");
    });
    await assert.rejects(f.capture(), /Interrupted capture/u);
    assert.equal(
      await readFile(join(f.projectPath, "first.txt"), "utf8"),
      "unfinished\n",
    );
    if (phase === "capture-intent") {
      f.boundary(() => {});
      const interrupted = {
        ...f.git,
        captureChanges: (input) =>
          f.git.captureChanges({
            ...input,
            async writeBlob(...args) {
              await input.writeBlob(...args);
              throw new Error("Interrupted blob capture");
            },
          }),
      };
      await assert.rejects(
        f.capture({ git: interrupted }),
        /Interrupted blob capture/u,
      );
      assert.equal((await f.read()).ready, null);
    }
  }
  f.boundary(() => {});
  const saved = await f.capture();
  const restarted = await f.restart();
  assert.deepEqual(
    await restarted.readPreservation(f.created.state.runId, f.preservationId),
    saved,
  );
  const aborted = AbortSignal.abort(new Error("Canceled restoration"));
  await assert.rejects(
    f.restore(["first.txt"], "before", { signal: aborted }),
    /Canceled restoration/u,
  );
  assert.deepEqual(await f.read(), saved);
  assert.equal(
    await readFile(join(f.projectPath, "first.txt"), "utf8"),
    "unfinished\n",
  );
});

test("resumes prepared and partially applied restorations without replaying completed writes", async (t) => {
  const f = await fixture(t);
  await f.write("first.txt", "first remainder\n");
  await f.write("script.sh", "second remainder\n");
  await f.capture();
  for (const phase of ["path-prepared", "path-applied"]) {
    const request = {
      preservationId: f.preservationId,
      operationId: randomUUID(),
      paths: ["first.txt", "script.sh"],
      target: "before",
      expectedSnapshot: await f.git.snapshot({ projectPath: f.projectPath }),
    };
    let interrupted = false;
    f.boundary((event) => {
      if (!interrupted && event.phase === phase) {
        interrupted = true;
        throw new Error("Interrupted restore");
      }
    });
    await assert.rejects(f.retry(request), /Interrupted restore/u);
    f.boundary(() => {});
    if (phase === "path-prepared") {
      const temporary = join(
        f.projectPath,
        `.preservation-${request.operationId}-0.tmp`,
      );
      const original = join(f.root, "original-temporary");
      const bytes = await readFile(temporary);
      await rename(temporary, original);
      await writeFile(temporary, bytes);
      await assert.rejects(f.retry(request), {
        code: "ERR_GIT_PRESERVATION_CHANGED",
      });
      await rm(temporary);
      await assert.rejects(f.retry(request), {
        code: "ERR_GIT_PRESERVATION_CHANGED",
      });
      await rename(original, temporary);
    }
    await f.restart();
    assert.equal((await f.retry(request)).complete, true);
    const inode = (await lstat(join(f.projectPath, "first.txt"))).ino;
    await f.retry(request);
    assert.equal((await lstat(join(f.projectPath, "first.txt"))).ino, inode);
    let appends = 0;
    f.transitionBoundary((phase) => {
      if (phase === "event-appended") appends += 1;
    });
    await f.restore(["first.txt", "script.sh"], "after");
    f.transitionBoundary(() => {});
    assert.equal(appends, 8);
  }
});

test("recovery syncs already-applied replacements and deletions before completion", async (t) => {
  const f = await fixture(t);
  await f.write("first.txt", "unfinished\n");
  await f.write("new.txt", "new work\n");
  await f.capture();
  const handle = await open(f.projectPath, "r");
  const prototype = Object.getPrototypeOf(handle);
  const sync = prototype.sync;
  await handle.close();
  for (const path of ["first.txt", "new.txt"]) {
    const request = {
      preservationId: f.preservationId,
      operationId: randomUUID(),
      paths: [path],
      target: "before",
      expectedSnapshot: await f.git.snapshot({ projectPath: f.projectPath }),
    };
    let interrupted = false;
    let synced = false;
    const mocked = t.mock.method(prototype, "sync", async function () {
      if ((await realpath(`/proc/self/fd/${this.fd}`)) === f.projectPath) {
        const applied =
          path === "first.txt"
            ? (await readFile(join(f.projectPath, path), "utf8")) ===
              "baseline\n"
            : (await lstat(join(f.projectPath, path)).catch((cause) => {
                if (cause.code !== "ENOENT") throw cause;
                return null;
              })) === null;
        if (applied) {
          if (!interrupted) {
            interrupted = true;
            throw new Error("Interrupted directory sync");
          }
          await sync.call(this);
          synced = true;
          return;
        }
      }
      return sync.call(this);
    });
    await assert.rejects(f.retry(request), /Interrupted directory sync/u);
    assert.equal(interrupted, true);
    await f.restart();
    // A deletion is applied under incomplete intent authority.
    if (path === "new.txt")
      assert.equal(
        (await f.published(request.operationId)).record.kind,
        "restore",
      );
    f.boundary(({ phase }) => {
      if (phase === "restored") assert.equal(synced, true);
    });
    assert.equal((await f.retry(request)).complete, true);
    assert.equal(
      (await f.published(request.operationId)).record.kind,
      "restore-complete",
    );
    mocked.mock.restore();
    f.boundary(() => {});
  }
});

test("recovers temporary creation before its identity is published", async (t) => {
  const f = await fixture(t);
  await f.write("first.txt", "first remainder\n");
  await f.write("script.sh", "second remainder\n");
  await symlink("saved-target", join(f.projectPath, "saved-link"));
  await f.capture();
  await f.restore(["saved-link"], "before");
  for (const [paths, target] of [
    [["first.txt", "script.sh"], "before"],
    [["saved-link"], "after"],
  ]) {
    const request = {
      preservationId: f.preservationId,
      operationId: randomUUID(),
      paths,
      target,
      expectedSnapshot: await f.git.snapshot({ projectPath: f.projectPath }),
    };
    const interruptedIndex = paths.length - 1;
    const git = {
      ...f.git,
      applyRestoration: (input) =>
        f.git.applyRestoration({
          ...input,
          async recordPrepared(index, entry) {
            if (index === interruptedIndex && entry.identity !== null)
              throw new Error("Interrupted temporary publication");
            await input.recordPrepared(index, entry);
          },
        }),
    };
    await assert.rejects(
      f.restore(paths, target, { ...request, git }),
      /Interrupted temporary publication/u,
    );
    const temporary = join(
      f.projectPath,
      `.preservation-${request.operationId}-${interruptedIndex}.tmp`,
    );
    if (target === "before") await writeFile(temporary, "unrelated\n");
    else {
      await rm(temporary);
      await symlink("unrelated-target", temporary);
    }
    await f.restart();
    await assert.rejects(f.retry(request), {
      code: "ERR_GIT_PRESERVATION_CHANGED",
    });
    if (target === "before") await writeFile(temporary, "");
    else {
      await rm(temporary);
      await symlink("saved-target", temporary);
    }
    const applied = await lstat(join(f.projectPath, "first.txt"));
    await f.restart();
    assert.equal((await f.retry(request)).complete, true);
    assert.equal(
      (await lstat(join(f.projectPath, "first.txt"))).ino,
      applied.ino,
    );
  }
  assert.equal(
    await readFile(join(f.projectPath, "script.sh"), "utf8"),
    "baseline\n",
  );
  assert.equal(
    await readlink(join(f.projectPath, "saved-link")),
    "saved-target",
  );
});

test("recovers a partially written temporary only under its journaled identity", async (t) => {
  const f = await fixture(t);
  await f.write("first.txt", "unfinished\n");
  await f.capture();
  const request = {
    preservationId: f.preservationId,
    operationId: randomUUID(),
    paths: ["first.txt"],
    target: "before",
    expectedSnapshot: await f.git.snapshot({ projectPath: f.projectPath }),
  };
  f.boundary(({ phase }) => {
    if (phase === "path-created")
      throw new Error("Interrupted temporary write");
  });
  await assert.rejects(f.retry(request), /Interrupted temporary write/u);
  f.boundary(() => {});
  const temporary = join(
    f.projectPath,
    `.preservation-${request.operationId}-0.tmp`,
  );
  await writeFile(temporary, "base");
  const original = join(f.root, "original-temporary");
  await rename(temporary, original);
  await writeFile(temporary, "base", { mode: 0o600 });
  await f.restart();
  await assert.rejects(f.retry(request), {
    code: "ERR_GIT_PRESERVATION_CHANGED",
  });
  await rm(temporary);
  await rename(original, temporary);
  assert.equal((await f.retry(request)).complete, true);
  assert.equal(
    await readFile(join(f.projectPath, "first.txt"), "utf8"),
    "baseline\n",
  );
});

test("rejects replacement of a parent created during an interrupted restoration", async (t) => {
  const f = await fixture(t);
  await rm(join(f.projectPath, "first.txt"));
  await mkdir(join(f.projectPath, "first.txt"));
  await f.write("first.txt/child.txt", "unfinished\n");
  await f.capture();
  const paths = ["first.txt", "first.txt/child.txt"];
  await f.restore(paths, "before");
  const request = {
    preservationId: f.preservationId,
    operationId: randomUUID(),
    paths,
    target: "after",
    expectedSnapshot: await f.git.snapshot({ projectPath: f.projectPath }),
  };
  let preparedIndex;
  f.boundary(({ phase, index }) => {
    if (phase === "path-prepared") {
      preparedIndex = index;
      throw new Error("Interrupted new parent");
    }
  });
  await assert.rejects(f.retry(request), /Interrupted new parent/u);
  f.boundary(() => {});
  const parent = join(f.projectPath, "first.txt");
  const originalParent = join(f.root, "original-parent");
  const temporary = `.preservation-${request.operationId}-${preparedIndex}.tmp`;
  await rename(parent, originalParent);
  await mkdir(parent);
  await rename(join(originalParent, temporary), join(parent, temporary));
  await f.restart();
  await assert.rejects(f.retry(request), {
    code: "ERR_GIT_PRESERVATION_CHANGED",
  });
  await assert.rejects(lstat(join(parent, "child.txt")), { code: "ENOENT" });
  await rename(join(parent, temporary), join(originalParent, temporary));
  await rm(parent, { recursive: true });
  await rename(originalParent, parent);
  assert.equal((await f.retry(request)).complete, true);
  assert.equal(
    await readFile(join(parent, "child.txt"), "utf8"),
    "unfinished\n",
  );
});

for (const phase of ["blob read", "parent identity publication"]) {
  test(`rejects parent substitution after interrupted ${phase}`, async (t) => {
    const f = await fixture(t);
    await mkdir(join(f.projectPath, "new-parent"));
    await f.write("new-parent/child.txt", "unfinished\n");
    await f.capture();
    await f.restore(["new-parent/child.txt"], "before");
    await rm(join(f.projectPath, "new-parent"), { recursive: true });
    const request = {
      preservationId: f.preservationId,
      operationId: randomUUID(),
      paths: ["new-parent/child.txt"],
      target: "after",
      expectedSnapshot: await f.git.snapshot({ projectPath: f.projectPath }),
    };
    let reads = 0;
    const git = {
      ...f.git,
      applyRestoration: (input) =>
        f.git.applyRestoration({
          ...input,
          async readBlob(entry) {
            const bytes = await input.readBlob(entry);
            if (++reads === 2 && phase === "blob read")
              throw new Error("Interrupted parent preparation");
            return bytes;
          },
          async recordPrepared(index, entry) {
            if (
              phase === "parent identity publication" &&
              entry.ancestors["new-parent"]
            )
              throw new Error("Interrupted parent preparation");
            await input.recordPrepared(index, entry);
          },
        }),
    };
    await assert.rejects(
      f.restore(request.paths, request.target, { ...request, git }),
      /Interrupted parent preparation/u,
    );
    const parent = join(f.projectPath, "new-parent");
    const original = join(f.root, "original-parent");
    await rename(parent, original);
    await mkdir(parent);
    await f.restart();
    await assert.rejects(f.retry(request), {
      code: "ERR_GIT_PRESERVATION_CHANGED",
    });
    await assert.rejects(lstat(join(parent, "child.txt")), { code: "ENOENT" });
    await rm(parent, { recursive: true });
    await rename(original, parent);
    if (phase === "parent identity publication") {
      await assert.rejects(f.retry(request), {
        code: "ERR_GIT_PRESERVATION_CHANGED",
      });
      await rm(parent, { recursive: true });
    }
    assert.equal((await f.retry(request)).complete, true);
  });
}

test("rejects a changed missing-parent checkpoint before creating the parent", async (t) => {
  const f = await fixture(t);
  await mkdir(join(f.projectPath, "new-parent"));
  await f.write("new-parent/child.txt", "unfinished\n");
  await f.capture();
  await f.restore(["new-parent/child.txt"], "before");
  await rm(join(f.projectPath, "new-parent"), { recursive: true });
  const request = {
    preservationId: f.preservationId,
    operationId: randomUUID(),
    paths: ["new-parent/child.txt"],
    target: "after",
    expectedSnapshot: await f.git.snapshot({ projectPath: f.projectPath }),
  };
  let records;
  let original = null;
  f.boundary(async ({ phase }) => {
    if (phase !== "path-preparing" || original !== null) return;
    const { path, record } = await f.published(request.operationId);
    if (record.prepared.ancestors["new-parent"] !== null) return;
    records = (await f.store.loadRun(f.created.state.runId))
      .preservationRecords;
    original = await substitute(path);
  });
  await assert.rejects(f.retry(request), {
    code: "ERR_INVALID_PRESERVATION",
  });
  f.boundary(() => {});
  assert.deepEqual(
    (await f.store.loadRun(f.created.state.runId)).preservationRecords,
    records,
  );
  const parent = join(f.projectPath, "new-parent");
  await assert.rejects(lstat(parent), { code: "ENOENT" });
  await original();
  await f.restart();
  assert.equal((await f.retry(request)).complete, true);
  assert.equal(
    await readFile(join(parent, "child.txt"), "utf8"),
    "unfinished\n",
  );
});

test("retains the remainder after a verified child commit and rejects drift before restoring", async (t) => {
  const f = await fixture(t);
  await f.write("first.txt", "child change\n");
  await f.write("script.sh", "future change\n");
  await f.capture();
  await f.restore(["script.sh"], "before");
  await f.command("add", "first.txt");
  await f.command("commit", "-qm", "child fixture");
  await f.restart();
  await f.restore(["script.sh"], "after");
  assert.equal(
    await readFile(join(f.projectPath, "first.txt"), "utf8"),
    "child change\n",
  );
  assert.equal(
    await readFile(join(f.projectPath, "script.sh"), "utf8"),
    "future change\n",
  );
  const request = {
    preservationId: f.preservationId,
    operationId: randomUUID(),
    paths: ["script.sh"],
    target: "before",
    expectedSnapshot: await f.git.snapshot({ projectPath: f.projectPath }),
  };
  f.boundary((event) => {
    if (event.phase === "restore-intent") throw new Error("Stop before apply");
  });
  await assert.rejects(f.retry(request), /Stop before apply/u);
  f.boundary(() => {});
  await f.write("unrelated.txt", "unexpected\n");
  await assert.rejects(f.retry(request), {
    code: "ERR_GIT_PRESERVATION_CHANGED",
  });
  await rm(join(f.projectPath, "unrelated.txt"));
  await f.command("add", "script.sh");
  await assert.rejects(f.retry(request), {
    code: "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED",
  });
  assert.equal(
    await readFile(join(f.projectPath, "script.sh"), "utf8"),
    "future change\n",
  );
});

test("rejects substituted durable storage and escaping workspace parents", async (t) => {
  const f = await fixture(t);
  await mkdir(join(f.projectPath, "nested"));
  await f.write("nested/new.txt", "remainder\n");
  const record = await f.capture();
  const rootPath = join(
    f.created.directoryPath,
    `.preservation-${record.directoryId}`,
  );
  const payloadPath = join(rootPath, record.ready.payloadId);
  const payload = JSON.parse(
    await readFile(join(payloadPath, "manifest.json"), "utf8"),
  );
  const blobPath = join(payloadPath, payload.manifest.entries[0].after.hash);
  const bytes = await readFile(blobPath);
  await rename(blobPath, `${blobPath}.original`);
  await writeFile(blobPath, bytes);
  await assert.rejects(f.read(), { code: "ERR_INVALID_PRESERVATION" });
  await rm(blobPath);
  await rename(`${blobPath}.original`, blobPath);
  await f.restore(["nested/new.txt"], "before");
  await rm(join(f.projectPath, "nested"), { recursive: true });
  await symlink(f.root, join(f.projectPath, "nested"));
  await assert.rejects(f.restore(["nested/new.txt"], "after"), {
    code: "ERR_GIT_PRESERVATION_CHANGED",
  });
  await rename(rootPath, `${rootPath}.original`);
  await mkdir(rootPath, { mode: 0o700 });
  await assert.rejects(f.read(), { code: "ERR_INVALID_PRESERVATION" });
});

test("rejects storage substitution before applying a prepared replacement", async (t) => {
  const f = await fixture(t);
  const substitutions = ["manifest", "content", "record", "record-content"];
  const files = await changedFiles(f, substitutions.length);
  const newPath = "new.txt";
  await f.write(newPath, "new work\n");
  const record = await f.capture();
  await f.restore([newPath], "before");
  const storageRoot = join(
    f.created.directoryPath,
    `.preservation-${record.directoryId}`,
  );
  const originalRoot = join(f.created.directoryPath, "original-storage");
  const manifestPath = join(
    storageRoot,
    record.ready.payloadId,
    "manifest.json",
  );
  const manifestBytes = await readFile(manifestPath);
  const state = await f.store.loadRun(f.created.state.runId);
  const reference = state.preservationRecords.find(
    ({ id }) => id === f.preservationId,
  );
  const capturePath = recordPath(f.created.directoryPath, reference.fileId);
  const recordBytes = await readFile(capturePath);
  const expected = contentsOf(files, false);
  for (const [substitution, path] of [
    ["directory", newPath],
    ...substitutions.map((substitution, index) => [substitution, files[index]]),
  ]) {
    const request = {
      preservationId: f.preservationId,
      operationId: randomUUID(),
      paths: [path],
      target: substitution === "directory" ? "after" : "before",
      expectedSnapshot: await f.git.snapshot({ projectPath: f.projectPath }),
    };
    f.boundary(async ({ phase }) => {
      if (phase !== "path-prepared") return;
      if (substitution === "directory") {
        await rename(storageRoot, originalRoot);
        await mkdir(storageRoot, { mode: 0o700 });
        await rename(
          join(originalRoot, record.ready.payloadId),
          join(storageRoot, record.ready.payloadId),
        );
      } else if (substitution === "manifest") {
        await rename(manifestPath, `${manifestPath}.original`);
        await writeFile(manifestPath, manifestBytes, { mode: 0o600 });
      } else if (substitution === "record") {
        await rename(capturePath, `${capturePath}.original`);
        await writeFile(capturePath, recordBytes, { mode: 0o600 });
      } else if (substitution === "record-content") {
        await writeFile(capturePath, "{}\n");
      } else {
        const changed = Buffer.from(manifestBytes);
        changed[0] = 0x5b;
        await writeFile(manifestPath, changed);
      }
    });
    await assert.rejects(f.retry(request), {
      code: "ERR_INVALID_PRESERVATION",
    });
    await assertContents(f, expected);
    if (substitution === "directory")
      await assert.rejects(lstat(join(f.projectPath, newPath)), {
        code: "ENOENT",
      });
    f.boundary(() => {});
    if (substitution === "directory") {
      await rename(
        join(storageRoot, record.ready.payloadId),
        join(originalRoot, record.ready.payloadId),
      );
      await rm(storageRoot, { recursive: true });
      await rename(originalRoot, storageRoot);
    } else if (substitution === "manifest") {
      await rm(manifestPath);
      await rename(`${manifestPath}.original`, manifestPath);
    } else if (substitution === "record") {
      await rm(capturePath);
      await rename(`${capturePath}.original`, capturePath);
    } else if (substitution === "record-content") {
      await writeFile(capturePath, recordBytes);
    } else {
      await writeFile(manifestPath, manifestBytes);
    }
    await f.restart();
    assert.equal((await f.retry(request)).complete, true);
    expected[path] = substitution === "directory" ? "new work\n" : "baseline\n";
    await assertContents(f, expected);
  }
});

test("rejects identical record, ancestor and Git control replacements", async (t) => {
  const f = await fixture(t);
  await mkdir(join(f.projectPath, "__proto__"));
  await f.write("__proto__/new.txt", "unfinished\n");
  await f.capture();
  const state = await f.store.loadRun(f.created.state.runId);
  const reference = state.preservationRecords.find(
    ({ id }) => id === f.preservationId,
  );
  const recordPath = join(
    f.created.directoryPath,
    `.preservation-record-${reference.fileId}.json`,
  );
  const recordBytes = await readFile(recordPath);
  await rename(recordPath, `${recordPath}.original`);
  await writeFile(recordPath, recordBytes);
  await assert.rejects(f.read(), { code: "ERR_INVALID_PRESERVATION" });
  await rm(recordPath);
  await rename(`${recordPath}.original`, recordPath);

  const request = {
    preservationId: f.preservationId,
    operationId: randomUUID(),
    paths: ["__proto__/new.txt"],
    target: "before",
    expectedSnapshot: await f.git.snapshot({ projectPath: f.projectPath }),
  };
  f.boundary(({ phase }) => {
    if (phase === "restore-intent") throw new Error("Interrupted intent");
  });
  await assert.rejects(f.retry(request), /Interrupted intent/u);
  f.boundary(() => {});
  const nested = join(f.projectPath, "__proto__");
  await rename(nested, join(f.root, "original-parent"));
  await mkdir(nested);
  await f.write("__proto__/new.txt", "unfinished\n");
  await assert.rejects(f.retry(request), {
    code: "ERR_GIT_PRESERVATION_CHANGED",
  });
  await rm(nested, { recursive: true });
  await rename(join(f.root, "original-parent"), nested);
  const controls = join(f.projectPath, ".git");
  await rename(controls, join(f.root, "original-controls"));
  await cp(join(f.root, "original-controls"), controls, { recursive: true });
  await assert.rejects(f.retry(request), {
    code: "ERR_GIT_PRESERVATION_CHANGED",
  });
  assert.equal(await readFile(join(nested, "new.txt"), "utf8"), "unfinished\n");
});

test("recovers a journaled capture intent when state publication is interrupted", async (t) => {
  const f = await fixture(t);
  await f.write("first.txt", "unfinished\n");
  let interrupted = false;
  f.transitionBoundary((phase) => {
    if (!interrupted && phase === "event-appended") {
      interrupted = true;
      throw new Error("Interrupted publication");
    }
  });
  await assert.rejects(f.capture(), /Interrupted publication/u);
  f.transitionBoundary(() => {});
  await f.restart();
  assert.equal((await f.read()).ready, null);
  await f.capture();
  await f.restore(["first.txt"], "before");
  await f.restore(["first.txt"], "after");
  assert.equal(
    await readFile(join(f.projectPath, "first.txt"), "utf8"),
    "unfinished\n",
  );
});

test("migrates version-22 state without inventing preservation authority", async (t) => {
  const f = await fixture(t);
  await f.release();
  const legacy = structuredClone(f.created.state);
  legacy.schemaVersion = 22;
  legacy.runtimeCompatibility.runStateVersion = 22;
  delete legacy.preservationRecords;
  const eventPath = join(f.created.directoryPath, "events.jsonl");
  const event = JSON.parse(await readFile(eventPath, "utf8"));
  event.schemaVersion = 22;
  event.state = legacy;
  await writeFile(eventPath, JSON.stringify(event) + "\n");
  await writeFile(
    join(f.created.directoryPath, "state.json"),
    JSON.stringify(legacy) + "\n",
  );
  await f.restart();
  assert.deepEqual(
    (await f.store.loadRun(legacy.runId)).preservationRecords,
    [],
  );
  // Migration uses the existing leased transition and preserves pipeline progress.
  const migrated = await f.store.migrateRun(
    f.lease,
    {
      pipelineStateVersion: legacy.pipelineStateVersion,
      pipelineState: legacy.pipelineState,
    },
    {
      activity: {
        actor: "runner",
        phase: "runtime",
        kind: "migrated",
        message: "Migrated legacy preservation state.",
      },
    },
  );
  assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
  assert.deepEqual(migrated.runtimeCompatibility, RUNTIME_COMPATIBILITY);
  assert.deepEqual(migrated.preservationRecords, []);
  assert.deepEqual(migrated.pipelineState, legacy.pipelineState);
});

test("rejects a changed linked-worktree pointer even when it resolves to the same controls", async (t) => {
  const f = await fixture(t, { linked: true });
  await f.write("first.txt", "unfinished\n");
  await f.capture();
  const expectedSnapshot = await f.git.snapshot({ projectPath: f.projectPath });
  const request = {
    preservationId: f.preservationId,
    operationId: randomUUID(),
    paths: ["first.txt"],
    target: "before",
    expectedSnapshot,
  };
  f.boundary(({ phase }) => {
    if (phase === "restore-intent")
      throw new Error("Interrupted pointer restore");
  });
  await assert.rejects(f.retry(request), /Interrupted pointer restore/u);
  f.boundary(() => {});
  const pointer = join(f.projectPath, ".git");
  const original = await readFile(pointer, "utf8");
  await writeFile(pointer, original.trimEnd() + "/.\n");
  assert.deepEqual(
    await f.git.snapshot({ projectPath: f.projectPath }),
    expectedSnapshot,
  );
  await assert.rejects(f.retry(request), {
    code: "ERR_GIT_PRESERVATION_CHANGED",
  });
  assert.equal(
    await readFile(join(f.projectPath, "first.txt"), "utf8"),
    "unfinished\n",
  );
});

test("rejects index drift during temporary publication before replacing workspace content", async (t) => {
  const f = await fixture(t);
  await f.write("first.txt", "unfinished\n");
  await f.capture();
  f.boundary(async ({ phase }) => {
    if (phase === "path-prepared") await f.command("add", "first.txt");
  });
  await assert.rejects(f.restore(["first.txt"], "before"), {
    code: "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED",
  });
  assert.equal(
    await readFile(join(f.projectPath, "first.txt"), "utf8"),
    "unfinished\n",
  );
  assert.ok((await f.read()).ready);
});

for (const path of ["new.txt", "first.txt"]) {
  test(`retains edits during the final blob read before restoring ${path}`, async (t) => {
    const f = await fixture(t);
    const unfinished = Buffer.from("unfinished\n");
    await f.write(path, unfinished);
    await f.capture();
    let changed = false;
    const git = {
      ...f.git,
      applyRestoration: (input) =>
        f.git.applyRestoration({
          ...input,
          async readBlob(entry) {
            const bytes = await input.readBlob(entry);
            if (bytes.equals(unfinished)) {
              await f.write(path, "concurrent edit\n");
              changed = true;
            }
            return bytes;
          },
        }),
    };
    await assert.rejects(f.restore([path], "before", { git }), {
      code: "ERR_GIT_PRESERVATION_CHANGED",
    });
    assert.equal(changed, true);
    assert.equal(
      await readFile(join(f.projectPath, path), "utf8"),
      "concurrent edit\n",
    );
    assert.ok((await f.read()).ready);
  });
}

test("bounds restoration record volume by logarithmic checkpoint dependencies", async (t) => {
  const h = await harness(t);
  const { f, runDirectory } = h;
  const names = Array.from(
    { length: 16 },
    (_, index) => `f-${String(index).padStart(2, "0")}.txt`,
  );
  for (const [index, name] of names.entries())
    await f.write(name, `baseline ${String(index).padStart(2, "0")}\n`);
  await f.command("add", ".");
  await f.command("commit", "-qm", "volume fixture");
  for (const [index, name] of names.entries())
    await f.write(name, `modified ${String(index).padStart(2, "0")}\n`);
  await h.capture();
  const work = new Map();
  const usage = (path) => {
    const fileId = /\.preservation-record-([0-9a-f-]{36})\.json/u.exec(
      String(path),
    )?.[1];
    if (fileId === undefined) return null;
    if (!work.has(fileId))
      work.set(fileId, { written: 0, read: 0, metadata: 0 });
    return work.get(fileId);
  };
  const nativeOpen = filesystem.open;
  const nativeLstat = filesystem.lstat;
  t.mock.method(filesystem, "lstat", (path, ...args) => {
    const counted = usage(path);
    if (counted) counted.metadata += 1;
    return nativeLstat(path, ...args);
  });
  t.mock.method(filesystem, "open", async (path, ...args) => {
    const counted = usage(path);
    if (counted) counted.metadata += 1;
    const handle = await nativeOpen(path, ...args);
    if (!counted) return handle;
    const read = handle.read.bind(handle);
    const write = handle.writeFile.bind(handle);
    handle.read = async (...values) => {
      const result = await read(...values);
      counted.read += result.bytesRead;
      return result;
    };
    handle.writeFile = (data, ...rest) => {
      counted.written += Buffer.byteLength(data);
      return write(data, ...rest);
    };
    return handle;
  });
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });
  // Unmeasured: same-byte rewrites and substitutions change stable metadata.
  const retained = async () => {
    const files = await recordFiles(runDirectory);
    for (const [name, bytes] of files) {
      const stat = await nativeLstat(join(runDirectory, name), {
        bigint: true,
      });
      const fields = ["dev", "ino", "mode", "nlink", "size", "mtimeNs"];
      files.set(name, {
        bytes,
        stat: [...fields, "ctimeNs"].map((key) => stat[key]),
      });
    }
    return files;
  };
  for (const count of [2, 4, 8, 16]) {
    const paths = names.slice(0, count);
    const levels = Math.ceil(Math.log2(count));
    const earlier = await retained();
    const request = await h.request(paths, "before");
    const publicationsBefore = h.published.length;
    work.clear();
    await h.restore(request);
    const measured = structuredClone(work);
    const current = await retained();
    for (const [name, state] of earlier)
      assert.deepEqual(current.get(name), state);
    const records = { restore: [], "restore-checkpoint": [] };
    Object.assign(records, { "restore-batch": [], "restore-complete": [] });
    let total = 0;
    let metadata = 0;
    for (const [name, { bytes }] of current) {
      if (earlier.has(name)) continue;
      const counted = measured.get(RECORD_NAME.exec(name)[1]);
      assert.equal(counted.written, bytes.length);
      assert.equal(counted.read, bytes.length);
      total += bytes.length;
      metadata += counted.metadata;
      const record = JSON.parse(bytes);
      records[record.kind].push({ record, size: bytes.length, bytes });
    }
    const known = new Set(
      [...current.keys()].map((name) => RECORD_NAME.exec(name)[1]),
    );
    assert.ok([...measured.keys()].every((fileId) => known.has(fileId)));
    assert.equal(h.published.length - publicationsBefore, 3 * count + 2);
    const [intent, ...others] = Object.values(records).flat();
    assert.equal(records.restore.length, 1);
    assert.equal(intent.record.operation.sourceEntries.length, 16);
    assert.ok(
      others.every(({ record }) => !Object.hasOwn(record, "operation")),
    );
    assert.equal(records["restore-checkpoint"].length, 3 * count);
    for (const { size } of records["restore-checkpoint"])
      assert.ok(size <= 512 + 160 * (levels + 1));
    assert.equal(records["restore-batch"].length, count - 1);
    let entries = 0;
    for (const { record, size } of records["restore-batch"]) {
      assert.equal(Object.keys(record.entries).length, 2 ** record.level);
      assert.ok(size <= 256 + 256 * 2 ** record.level);
      entries += 2 ** record.level;
    }
    assert.ok(entries <= count * (levels + 1));
    const [completion] = records["restore-complete"];
    assert.equal(records["restore-complete"].length, 1);
    assert.ok(completion.size <= 4096);
    assert.doesNotMatch(String(completion.bytes), /writes|sourceEntries/u);
    assert.ok(
      total - intent.size <=
        3 * count * (512 + 160 * (levels + 1)) +
          256 * (count - 1) +
          256 * count * (levels + 1) +
          4096,
    );
    assert.ok(metadata <= 32 * count * (levels + 3) + 64);
    assert.equal(
      await readFile(join(f.projectPath, paths.at(-1)), "utf8"),
      `baseline ${String(count - 1).padStart(2, "0")}\n`,
    );
    // Unmeasured setup: Git preparation accepts the captured after bytes.
    if (count < names.length)
      for (const [index, name] of paths.entries())
        await f.write(name, `modified ${String(index).padStart(2, "0")}\n`);
  }
});

// Distinct committed paths let each case restore without resetting another.
async function changedFiles(f, count) {
  const files = ["first.txt", "script.sh", "removed.txt"].slice(0, count);
  const extra = Array.from(
    { length: Math.max(0, count - files.length) },
    (_, index) => `extra-${index}.txt`,
  );
  if (extra.length > 0) {
    for (const path of extra) await f.write(path, "baseline\n");
    await f.command("add", ...extra);
    await f.command("commit", "-qm", "extra fixture");
  }
  files.push(...extra);
  for (const path of files) await f.write(path, `unfinished ${path}\n`);
  return files;
}

const contentsOf = (paths, restored) =>
  Object.fromEntries(
    paths.map((path) => [
      path,
      restored ? "baseline\n" : `unfinished ${path}\n`,
    ]),
  );

async function assertContents(f, expected) {
  const actual = {};
  for (const path of Object.keys(expected))
    actual[path] = await readFile(join(f.projectPath, path), "utf8");
  assert.deepEqual(actual, expected);
}

test("replays a journaled completion receipt without reapplying restoration", async (t) => {
  const f = await fixture(t);
  await f.write("first.txt", "unfinished\n");
  await f.capture();
  const request = {
    preservationId: f.preservationId,
    operationId: randomUUID(),
    paths: ["first.txt"],
    target: "before",
    expectedSnapshot: await f.git.snapshot({ projectPath: f.projectPath }),
  };
  let applied = false;
  f.boundary(({ phase }) => {
    if (phase === "path-applied") applied = true;
  });
  f.transitionBoundary((phase) => {
    if (applied && phase === "event-appended")
      throw new Error("Interrupted receipt publication");
  });
  await assert.rejects(f.retry(request), /Interrupted receipt publication/u);
  f.boundary(() => {});
  f.transitionBoundary(() => {});
  await f.restart();
  const state = await f.store.loadRun(f.created.state.runId);
  const { path, record } = await f.published(request.operationId);
  const intentPath = recordPath(f.created.directoryPath, record.intent.fileId);
  // Substitute the receipt while replay reads its linked intent.
  const nativeOpen = filesystem.open;
  let original = null;
  const mocked = t.mock.method(filesystem, "open", async (opened, ...args) => {
    if (original === null && String(opened) === intentPath)
      original = await substitute(path);
    return nativeOpen(opened, ...args);
  });
  syncBuiltinESMExports();
  try {
    await assert.rejects(f.retry(request, { git: withoutApplication(f.git) }), {
      code: "ERR_INVALID_PRESERVATION",
    });
  } finally {
    mocked.mock.restore();
    syncBuiltinESMExports();
  }
  await original();
  const listing = await recordFiles(f.created.directoryPath);
  const replayed = await f.retry(request, {
    git: withoutApplication(f.git),
  });
  assert.deepEqual(replayed.result, record.result);
  const after = await f.store.loadRun(f.created.state.runId);
  assert.equal(after.revision, state.revision);
  assert.deepEqual(after.preservationRecords, state.preservationRecords);
  assert.deepEqual(await recordFiles(f.created.directoryPath), listing);
});

test("recovers a rewritten journaled checkpoint by hash after reopening the store", async (t) => {
  const f = await fixture(t);
  const files = await changedFiles(f, 1);
  await f.capture();
  const request = {
    preservationId: f.preservationId,
    operationId: randomUUID(),
    paths: files,
    target: "before",
    expectedSnapshot: await f.git.snapshot({ projectPath: f.projectPath }),
  };
  const phases = [];
  let listing;
  let rewrittenPath;
  f.boundary(async ({ phase }) => {
    phases.push(phase);
    if (phase === "path-preparing")
      listing = await recordFiles(f.created.directoryPath);
  });
  f.transitionBoundary(async (phase) => {
    if (phase !== "event-appended" || listing === undefined) return;
    const records = await recordFiles(f.created.directoryPath);
    const created = [...records.keys()].filter((name) => !listing.has(name));
    assert.equal(created.length, 1);
    const [name] = created;
    assert.equal(JSON.parse(records.get(name)).kind, "restore-checkpoint");
    rewrittenPath = join(f.created.directoryPath, name);
    listing = undefined;
    await rewriteInPlace(rewrittenPath);
  });
  await assert.rejects(f.retry(request), {
    code: "ERR_INVALID_PRESERVATION",
  });
  assert.ok(rewrittenPath);
  assert.equal(phases.includes("path-created"), false);
  await assertContents(f, contentsOf(files, false));
  f.boundary(() => {});
  f.transitionBoundary(() => {});
  await f.restart();
  const { path, reference } = await f.published(request.operationId);
  assert.equal(path, rewrittenPath);
  assert.equal(
    createHash("sha256")
      .update(await readFile(path))
      .digest("hex"),
    reference.hash,
  );
  assert.equal((await f.retry(request)).complete, true);
  await assertContents(f, contentsOf(files, true));
});

test("rejects in-place predecessor and receipt rewrites before further effects", async (t) => {
  const h = await harness(t);
  const cases = ["predecessor", "receipt", "restored"];
  const files = await changedFiles(h.f, cases.length);
  await h.capture();
  for (const [position, rewritten] of cases.entries()) {
    const path = files[position];
    const request = await h.request([path], "before");
    const receipt = rewritten !== "predecessor";
    h.phases.length = 0;
    let predecessor = null;
    let armed = false;
    h.boundary(async ({ phase }) => {
      if (rewritten === "predecessor" && phase === "path-preparing") {
        predecessor = h.head(request.operationId);
        armed = true;
      } else if (rewritten === "receipt" && phase === "path-applied") {
        armed = true;
      } else if (rewritten === "restored" && phase === "restored") {
        const { fileId } = h.head(request.operationId);
        await rewriteInPlace(recordPath(h.runDirectory, fileId));
      }
    });
    h.afterPublish(async (reference) => {
      if (!armed) return;
      armed = false;
      await rewriteInPlace(
        recordPath(h.runDirectory, (predecessor ?? reference).fileId),
      );
    });
    await assert.rejects(h.restore(request), {
      code: "ERR_INVALID_PRESERVATION",
    });
    h.boundary(() => {});
    h.afterPublish(() => {});
    if (!receipt) {
      assert.equal(h.phases.includes("path-created"), false);
      await assertContents(h.f, contentsOf([path], false));
    } else {
      assert.equal(h.phases.includes("restored"), rewritten === "restored");
      await assertContents(h.f, contentsOf([path], true));
    }
    assert.equal(
      (
        await h.restore(
          request,
          receipt ? withoutApplication(h.f.git) : h.f.git,
        )
      ).complete,
      true,
    );
    await assertContents(h.f, contentsOf([path], true));
  }
});

test("rejects substituted restoration dependencies before pending replacement", async (t) => {
  const h = await harness(t);
  const cases = [
    [2, "path-prepared", 0, "intent"],
    [2, "path-prepared", 0, "head"],
    [3, "path-created", 2, "batch"],
    [1, "path-prepared", 0, "intent"],
  ];
  const files = await changedFiles(
    h.f,
    cases.reduce((total, [count]) => total + count, 0),
  );
  await h.capture();
  // Every changed path, so an unexpected write elsewhere also fails.
  const expected = contentsOf(files, false);
  for (const [count, phase, index, dependency] of cases) {
    const paths = files.splice(0, count);
    const request = await h.request(paths, "before");
    let records;
    let original;
    let writes;
    h.boundary(async (event) => {
      if (event.phase !== phase || event.index !== index || original) return;
      records = structuredClone(h.state.preservationRecords);
      const { fileId } = h.head(request.operationId);
      const record = await h.read(fileId);
      const intent = await h.read(record.intent.fileId);
      writes = intent.operation.writes.map(({ to }) => to.path);
      if (dependency === "head")
        original = await substitute(recordPath(h.runDirectory, fileId));
      else {
        const link =
          dependency === "intent" ? record.intent : record.batches[0];
        if (dependency === "batch")
          assert.ok(Object.hasOwn((await h.read(link.fileId)).entries, "0"));
        original = await substitute(recordPath(h.runDirectory, link.fileId));
      }
    });
    await assert.rejects(h.restore(request), {
      code: "ERR_INVALID_PRESERVATION",
    });
    h.boundary(() => {});
    assert.deepEqual(h.state.preservationRecords, records);
    // Only writes before the interrupted index were applied.
    assert.deepEqual(writes.toSorted(), paths.toSorted());
    Object.assign(expected, contentsOf(writes.slice(0, index), true));
    await assertContents(h.f, expected);
    await original();
    assert.equal((await h.restore(request)).complete, true);
    Object.assign(expected, contentsOf(paths, true));
    await assertContents(h.f, expected);
  }
});

test("settles a batch once across journaled or changed head publication", async (t) => {
  const f = await fixture(t);
  const files = await changedFiles(f, 6);
  await f.capture();
  for (const interruption of ["journaled", "changed"]) {
    const paths = files.splice(0, 3);
    const request = {
      preservationId: f.preservationId,
      operationId: randomUUID(),
      paths,
      target: "before",
      expectedSnapshot: await f.git.snapshot({ projectPath: f.projectPath }),
    };
    const listing = await recordFiles(f.created.directoryPath);
    let ready = null;
    f.boundary(async ({ phase, index }) => {
      if (phase === "path-prepared" && index === 1)
        ready = (await f.published(request.operationId)).reference;
    });
    if (interruption === "journaled") {
      f.transitionBoundary((phase) => {
        if (ready !== null && phase === "event-appended")
          throw new Error("Interrupted settlement publication");
      });
      await assert.rejects(
        f.retry(request),
        /Interrupted settlement publication/u,
      );
      f.transitionBoundary(() => {});
      await f.restart();
      const { record } = await f.published(request.operationId);
      assert.equal(record.index, 2);
      assert.equal(record.batches.length, 1);
    } else {
      const nativeRename = filesystem.rename;
      let candidate = null;
      let changed = false;
      t.mock.method(filesystem, "rename", async (from, to, ...rest) => {
        if (!changed && RECORD_NAME.test(basename(String(to)))) {
          const record = JSON.parse(await readFile(from, "utf8"));
          if (record.kind === "restore-batch" && record.entries[1])
            candidate = to;
          else if (candidate !== null) {
            changed = true;
            await rewriteInPlace(candidate);
          }
        }
        return nativeRename(from, to, ...rest);
      });
      syncBuiltinESMExports();
      try {
        await assert.rejects(f.retry(request), {
          code: "ERR_INVALID_PRESERVATION",
        });
      } finally {
        t.mock.restoreAll();
        syncBuiltinESMExports();
      }
      assert.equal(changed, true);
      assert.deepEqual(
        (await f.published(request.operationId)).reference,
        ready,
      );
      await f.restart();
    }
    f.boundary(() => {});
    assert.equal((await f.retry(request)).complete, true);
    await assertContents(f, contentsOf(paths, true));
    const batches = [...(await recordFiles(f.created.directoryPath))]
      .filter(([name]) => !listing.has(name))
      .map(([, bytes]) => JSON.parse(bytes))
      .filter(({ kind, entries }) => kind === "restore-batch" && entries[1]);
    assert.equal(batches.length, interruption === "journaled" ? 1 : 2);
  }
});

// No public run or leases: the injected session owns publication.
async function harness(t) {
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

test("resumes refused or changed intent, settlement and completion publications", async (t) => {
  const h = await harness(t);
  const [last, ...files] = (await changedFiles(h.f, 4)).reverse();
  await h.capture();
  const request = await h.request(files, "before");
  let refused = null;
  h.refuse(async (reference) => {
    const record = await h.read(reference.fileId);
    if (refused !== null || record.kind !== "restore-checkpoint") return false;
    if (record.index !== 2) return false;
    refused = record.batches.at(-1);
    return true;
  });
  await assert.rejects(h.restore(request), /Refused publication/u);
  const ready = await h.read(h.head(request.operationId).fileId);
  assert.equal(ready.index, 1);
  assert.equal(ready.prepared.ready, true);
  const refusedPath = recordPath(h.runDirectory, refused.fileId);
  const refusedBytes = await readFile(refusedPath);
  assert.equal(JSON.parse(refusedBytes).level, 1);
  assert.equal((await h.restore(request)).complete, true);
  await assertContents(h.f, contentsOf(files, true));
  assert.deepEqual(await readFile(refusedPath), refusedBytes);
  const heads = await Promise.all(
    h.published.map(({ fileId }) => h.read(fileId)),
  );
  const links = heads.flatMap((record) => record.batches ?? []);
  assert.equal(
    links.some(({ fileId }) => fileId === refused.fileId),
    false,
  );
  const settled = await h.read(links.at(-1).fileId);
  assert.deepEqual(Object.keys(settled.entries), ["0", "1"]);

  // Intent changed after readback, before publication: nothing is published.
  const unpublished = await h.request([last], "before");
  const nativeLstat = filesystem.lstat;
  const checks = new Map();
  let changed = false;
  const mocked = t.mock.method(filesystem, "lstat", async (path, ...args) => {
    if (!changed && RECORD_NAME.test(basename(String(path)))) {
      // Readback stats the record twice; the third stat is the pin check.
      const count = (checks.get(String(path)) ?? 0) + 1;
      checks.set(String(path), count);
      if (count === 3 && JSON.parse(await readFile(path)).kind === "restore") {
        changed = true;
        await substitute(String(path));
      }
    }
    return nativeLstat(path, ...args);
  });
  syncBuiltinESMExports();
  try {
    await assert.rejects(h.restore(unpublished), {
      code: "ERR_INVALID_PRESERVATION",
    });
  } finally {
    mocked.mock.restore();
    syncBuiltinESMExports();
  }
  assert.equal(changed, true);
  assert.equal(h.head(unpublished.operationId), undefined);

  // Intent changed after journaling: it stays the authority for recovery.
  const completion = await h.request([last], "before");
  let restoreOriginal = null;
  h.refuse(async (reference) => {
    if (restoreOriginal === null)
      restoreOriginal = await substitute(
        recordPath(h.runDirectory, reference.fileId),
      );
    return false;
  });
  h.phases.length = 0;
  await assert.rejects(h.restore(completion), {
    code: "ERR_INVALID_PRESERVATION",
  });
  assert.deepEqual(h.phases, []);
  const intent = h.head(completion.operationId);
  assert.equal((await h.read(intent.fileId)).kind, "restore");
  await restoreOriginal();
  await assertContents(h.f, contentsOf([last], false));
  let refusedReceipt = false;
  h.refuse(async (reference) => {
    if (refusedReceipt) return false;
    refusedReceipt =
      (await h.read(reference.fileId)).kind === "restore-complete";
    return refusedReceipt;
  });
  await assert.rejects(h.restore(completion), /Refused publication/u);
  const head = await h.read(h.head(completion.operationId).fileId);
  assert.equal(head.kind, "restore-checkpoint");
  assert.equal(head.intent.fileId, intent.fileId);
  assert.equal((await h.restore(completion)).complete, true);
  await assertContents(h.f, contentsOf([last], true));
});

test("recovers legacy restoration records and rejects malformed checkpoint authority", async (t) => {
  const h = await harness(t);
  const files = await changedFiles(h.f, 6);
  const [legacyPaths, seedPaths] = [files.slice(0, 2), files.slice(2)];
  await h.capture();

  // A legacy head folded from records stopped at path-prepared and path-created.
  const legacyRequest = await h.request(legacyPaths, "before");
  h.boundary(({ phase, index }) => {
    if (phase === "path-created" && index === 1)
      throw new Error("Interrupted restore");
  });
  await assert.rejects(h.restore(legacyRequest), /Interrupted restore/u);
  h.boundary(() => {});
  const stopped = await h.read(h.head(legacyRequest.operationId).fileId);
  const settled = await h.read(stopped.batches[0].fileId);
  const intent = await h.read(stopped.intent.fileId);
  const legacy = await writeRecordFile(h.runDirectory, {
    ...intent,
    prepared: { 0: settled.entries[0], 1: stopped.prepared },
  });
  const legacyPath = recordPath(h.runDirectory, legacy.fileId);
  const legacyBytes = await readFile(legacyPath);
  h.setHead(legacyRequest.operationId, legacy);
  const count = h.published.length;
  assert.equal((await h.restore(legacyRequest)).complete, true);
  const overlays = await Promise.all(
    h.published.slice(count).map(({ fileId }) => h.read(fileId)),
  );
  assert.deepEqual(
    overlays.map(({ kind, intent: link }) => [kind, link.fileId]),
    [
      ["restore-checkpoint", legacy.fileId],
      ["restore-complete", legacy.fileId],
    ],
  );
  assert.deepEqual(await readFile(legacyPath), legacyBytes);
  await assertContents(h.f, contentsOf(legacyPaths, true));

  const completeRequest = await h.request(legacyPaths, "before");
  const result = await h.f.git.snapshot({ projectPath: h.f.projectPath });
  h.setHead(
    completeRequest.operationId,
    await writeRecordFile(h.runDirectory, {
      ...intent,
      request: {
        expectedSnapshot: completeRequest.expectedSnapshot,
        paths: completeRequest.paths,
        target: completeRequest.target,
      },
      operation: {
        ...intent.operation,
        snapshot: completeRequest.expectedSnapshot,
      },
      complete: true,
      result,
    }),
  );
  assert.deepEqual(
    (await h.restore(completeRequest, withoutApplication(h.f.git))).result,
    result,
  );

  // Record shapes are rejected before Git application. Real preparation of
  // four distinct paths publishes the valid intent every compact record binds.
  const request = await h.request(seedPaths, "before");
  await assert.rejects(
    h.restore(request, {
      ...h.f.git,
      applyRestoration: async () => {
        throw new Error("Prepared only");
      },
    }),
    /Prepared only/u,
  );
  const { fileId, hash, identity } = h.head(request.operationId);
  const bound = await h.read(fileId);
  assert.equal(bound.operation.writes.length, 4);
  await assertContents(h.f, contentsOf(seedPaths, false));
  const write = (value) => writeRecordFile(h.runDirectory, value);
  const ready = settled.entries[0];
  const entry = { 0: ready, 1: ready, 2: ready };
  const records = {
    schemaVersion: 1,
    kind: "restore-batch",
    preservationId: h.preservationId,
    intent: { fileId, hash, identity },
  };
  const pairBatch = { ...records, level: 1, entries: { 0: ready, 1: ready } };
  const singleBatch = { ...records, level: 0, entries: { 2: ready } };
  const [pair, single] = [await write(pairBatch), await write(singleBatch)];
  const head = {
    ...records,
    kind: "restore-checkpoint",
    batches: [pair, single],
    index: 3,
    prepared: stopped.prepared,
  };
  const original = await write(head);
  h.setHead(request.operationId, original);
  // The seeded authority itself folds and reaches Git application.
  let folded;
  await assert.rejects(
    h.restore(request, {
      ...h.f.git,
      applyRestoration: async ({ readPrepared }) => {
        folded = [0, 1, 2, 3].map(readPrepared);
        throw new Error("Accepted authority");
      },
    }),
    /Accepted authority/u,
  );
  assert.deepEqual(folded, [ready, ready, ready, stopped.prepared]);
  const withHead = (value) => write({ ...head, ...value });
  const withBatch = (value) => write({ ...singleBatch, ...value });
  const withBase = async (prepared) =>
    withHead({ intent: await write({ ...bound, prepared }), batches: [] });
  const cases = [
    () => withHead({ kind: { toString: 1 } }),
    async () => withHead({ batches: [pair, await withBatch({ entries: {} })] }),
    () => withHead({ batches: [{ ...pair, extra: true }, single] }),
    async () => ({
      ...(await withHead({ batches: [pair] })),
      hash: original.hash,
    }),
    async () =>
      withHead({
        batches: [
          pair,
          { ...(await withBatch({ level: 1 })), hash: single.hash },
        ],
      }),
    () => withHead({ index: 4 }),
    async () =>
      withHead({
        batches: [
          pair,
          await withBatch({ entries: { 2: { ...entry[2], ready: false } } }),
        ],
      }),
    () => withHead({ index: 2 }),
    async () =>
      withHead({
        batches: [
          await withBatch({ level: 1, entries: { 1: entry[1], 2: entry[2] } }),
          await withBatch({ entries: { 0: entry[0] } }),
        ],
      }),
    async () =>
      withHead({ batches: [await write({ ...pairBatch, level: 2 }), single] }),
    async () =>
      withHead({
        batches: [
          await withBatch({ entries: { 0: entry[0] } }),
          await withBatch({ entries: { 1: entry[1] } }),
          single,
        ],
      }),
    () =>
      withHead({
        prepared: { ...head.prepared, ancestors: { "../outside": null } },
      }),
    () => withBase({ 3: { ...head.prepared, ready: true } }),
    () =>
      withBase({
        3: { ...head.prepared, identity: { device: "1", inode: "1" } },
      }),
    async () =>
      withHead({
        batches: [pair, await withBatch({ intent: await write(bound) })],
      }),
    async () =>
      withHead({
        intent: await write({ ...bound, complete: true, result }),
        batches: [],
      }),
    () =>
      write({
        schemaVersion: 1,
        kind: "restore-complete",
        preservationId: h.preservationId,
        intent: head.intent,
        result: { ...result, contentFingerprint: "invalid" },
      }),
  ];
  const published = h.published.length;
  h.phases.length = 0;
  for (const malformed of cases) {
    h.setHead(request.operationId, await malformed());
    await assert.rejects(h.restore(request), {
      code: "ERR_INVALID_PRESERVATION",
    });
  }
  assert.equal(h.published.length, published);
  assert.deepEqual(h.phases, []);
});
