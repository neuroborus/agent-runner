import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import filesystem, {
  link,
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import { createGitService, isolateGitEnvironment } from "../src/git/index.js";
import {
  createPlanProgressPublisher,
  publishPlanProgress,
} from "../src/runner/plan-progress.js";

const executeFile = promisify(execFile);

async function fixture(t, task = "task") {
  const workspace = await mkdtemp(join(tmpdir(), "plan-progress-"));
  t.after(() => rm(workspace, { recursive: true, force: true }));
  const root = join(workspace, "project");
  const taskPath = join(root, task);
  await mkdir(taskPath, { recursive: true });
  const run = {
    runId: "11111111-1111-4111-8111-111111111111",
    revision: 1,
    pipelineState: {},
    taskPath,
    projectPath: root,
  };
  const marker = `<!-- agent-runner plan-progress ${run.runId} -->\n`;
  const artifact = {
    path: join(taskPath, "plan.progress.md"),
    content: `${marker}Accepted revision 1; pending.\n`,
  };
  const git = {
    async inspectPathMetadata() {
      return { tracked: false, ignored: true };
    },
  };
  return { workspace, root, run, marker, artifact, git };
}

async function gitFixture(
  t,
  task,
  ignore = "plan.progress.md\n.plan.progress-*.tmp\n",
) {
  const f = await fixture(t, task);
  const recordPath = join(f.workspace, "git-calls");
  const gitBinary = join(f.workspace, "record-git");
  const env = {
    ...isolateGitEnvironment(process.env),
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    HOME: f.workspace,
    LC_ALL: "C",
    XDG_CONFIG_HOME: f.workspace,
    PROGRESS_GIT_RECORD: recordPath,
  };
  const gitAt = (cwd, ...args) =>
    executeFile(
      "git",
      [
        "-C",
        cwd,
        "-c",
        "user.name=Fixture User",
        "-c",
        "user.email=fixture@example.test",
        ...args,
      ],
      { env },
    );
  const git = (...args) => gitAt(f.root, ...args);
  await git("init", "-q", "-b", "main");
  await writeFile(join(f.root, ".gitignore"), ignore);
  await git("add", ".gitignore");
  await writeFile(
    gitBinary,
    '#!/bin/sh\nprintf "%s\\0" "$@" "" >> "$PROGRESS_GIT_RECORD"\nexec git "$@"\n',
    { mode: 0o700 },
  );
  return {
    ...f,
    env,
    git,
    gitAt,
    gitBinary,
    service: createGitService({ env, gitBinary }),
    async calls() {
      return (await readFile(recordPath, "utf8"))
        .split("\0\0")
        .filter(Boolean)
        .map((call) => call.split("\0"));
    },
  };
}

async function supportsSparseListing(git) {
  try {
    await git("ls-files", "--sparse", "--stage", "--", ".gitignore");
    return true;
  } catch (cause) {
    if (
      cause.code === 129 &&
      /^error: unknown option `sparse'\n/u.test(cause.stderr)
    )
      return false;
    throw cause;
  }
}

async function legacyGit(f) {
  const gitBinary = join(f.workspace, "legacy-git");
  await writeFile(
    gitBinary,
    [
      "#!/bin/sh",
      "for arg do",
      '  if [ "$arg" = --sparse ]; then',
      '    printf "%s\\n" "$PROGRESS_SPARSE_ERROR" >&2',
      "    exit 129",
      "  fi",
      "done",
      'case " $* " in',
      '  *" ls-files --stage "*)',
      '    [ "$GIT_OBJECT_DIRECTORY" = /proc/self/fdinfo ] &&',
      '      [ "${GIT_ALTERNATE_OBJECT_DIRECTORIES-unset}" = "" ] &&',
      '      [ "${GIT_ALLOW_PROTOCOL-unset}" = "" ] &&',
      '      [ "$GIT_NO_LAZY_FETCH" = 1 ] || exit 90 ;;',
      "esac",
      'exec "$PROGRESS_GIT_BINARY" "$@"',
      "",
    ].join("\n"),
    { mode: 0o700 },
  );
  return (error = "error: unknown option `sparse'") =>
    createGitService({
      env: {
        ...f.env,
        PROGRESS_GIT_BINARY: f.gitBinary,
        PROGRESS_SPARSE_ERROR: error,
      },
      gitBinary,
    });
}

test("publication falls back to scoped metadata on Git without ls-files --sparse", async (t) => {
  const f = await gitFixture(t);
  const serviceFor = await legacyGit(f);
  // A write preference is not proof that the current index is sparse.
  await f.git("config", "index.sparse", "true");
  const unrelated = join(f.root, "unrelated");
  await mkdir(unrelated);
  await Promise.all(
    Array.from({ length: 128 }, (_, i) =>
      writeFile(join(unrelated, `file-${i}.txt`), "unrelated\n"),
    ),
  );
  await f.git("add", "unrelated");
  await f.git("-c", "index.threads=1", "update-index", "--index-version", "4");
  const unexpectedFailure = serviceFor("error: invalid pathspec");
  await assert.rejects(
    publishPlanProgress(f.run, f.artifact, unexpectedFailure),
    { code: "ERR_PLAN_PROGRESS_PUBLICATION" },
  );
  const service = serviceFor();
  const indexPath = join(f.root, ".git/index");
  const { size } = await lstat(indexPath);
  assert.ok(size > 4096);
  const withoutNodeIndexReads = async (operation) => {
    const nativeOpen = filesystem.open;
    const mocked = t.mock.method(filesystem, "open", (path, ...args) => {
      assert.notEqual(path, indexPath, "Node must not scan the index");
      return nativeOpen(path, ...args);
    });
    syncBuiltinESMExports();
    try {
      await operation();
    } finally {
      mocked.mock.restore();
      syncBuiltinESMExports();
    }
  };
  await withoutNodeIndexReads(() =>
    publishPlanProgress(f.run, f.artifact, service),
  );
  assert.equal(await readFile(f.artifact.path, "utf8"), f.artifact.content);
  const indexQueries = (await f.calls()).filter((args) =>
    args.includes("ls-files"),
  );
  assert.equal(indexQueries.length, 6);
  for (const query of indexQueries) {
    const pathspec = query[query.indexOf("--") + 1];
    assert.match(
      pathspec,
      /^:\(top,literal\)task(?:\/(?:plan\.progress\.md|\.plan\.progress-[a-f0-9-]+\.tmp))?$/u,
    );
  }
  await f.git("add", "-f", "--", f.artifact.path);
  await assert.rejects(publishPlanProgress(f.run, f.artifact, service), {
    code: "ERR_PLAN_PROGRESS_PUBLICATION",
  });

  await writeFile(join(unrelated, "sdir"), "ordinary\n");
  await f.git("add", "unrelated/sdir");
  await f.git("-c", "index.threads=1", "update-index", "--index-version", "2");
  const inspectPaddedName = async (version) => {
    const paddedNameIndex = await readFile(indexPath);
    assert.equal(paddedNameIndex.readUInt32BE(4), version);
    assert.deepEqual(
      paddedNameIndex.subarray(-28, -20),
      Buffer.from("sdir\0\0\0\0"),
    );
    assert.deepEqual(
      await service.inspectPathMetadata({
        projectPath: f.root,
        path: f.artifact.path,
      }),
      { tracked: true, ignored: true },
    );
  };
  await inspectPaddedName(2);
  await f.git(
    "-c",
    "index.threads=1",
    "update-index",
    "--skip-worktree",
    "--",
    ".gitignore",
  );
  const callsBefore = (await f.calls()).length;
  await withoutNodeIndexReads(() => inspectPaddedName(3));
  const lookups = (await f.calls())
    .slice(callsBefore)
    .filter((args) => args.includes("ls-files"));
  assert.deepEqual(
    lookups.map((args) => args[args.indexOf("--") + 1]),
    [":(top,literal)task", ":(top,literal)task/plan.progress.md"],
  );
});

test("publication keeps unrelated sparse index directories collapsed", async (t) => {
  const f = await gitFixture(t, "active/task");
  if (!(await supportsSparseListing(f.git))) {
    t.skip("Git lacks ls-files --sparse");
    return;
  }
  const sparseDirectory = join(f.root, "active/inactive");
  const sparseTask = join(sparseDirectory, "task");
  await mkdir(sparseTask, { recursive: true });
  await writeFile(join(sparseTask, "tracked.txt"), "initial\n");
  await f.git("add", "active/inactive");
  await f.git("commit", "-qm", "fixture");
  await f.git("sparse-checkout", "set", "--sparse-index", "active/task");

  const sparseArtifact = join(sparseTask, "plan.progress.md");
  await mkdir(sparseTask, { recursive: true });
  await writeFile(sparseArtifact, f.artifact.content);
  await f.git("add", "--sparse", "-f", "--", sparseArtifact);
  await rm(sparseArtifact);
  await f.git("sparse-checkout", "reapply");
  const { stdout } = await f.git(
    "-c",
    "sparse.expectFilesOutsideOfPatterns=true",
    "ls-files",
    "--sparse",
    "--stage",
    "--",
    "active/inactive",
  );
  assert.match(stdout, /^040000 [a-f0-9]+ 0\tactive\/inactive\/\n$/u);
  const { stdout: configKeys } = await f.git("help", "--config");
  if (
    configKeys
      .toLowerCase()
      .split("\n")
      .includes("sparse.expectfilesoutsideofpatterns")
  ) {
    await mkdir(sparseTask, { recursive: true });
  } else {
    await rm(sparseDirectory, { recursive: true, force: true });
  }

  const tracePath = join(f.workspace, "publication-trace");
  const service = createGitService({
    env: { ...f.env, GIT_TRACE2_EVENT: tracePath },
  });
  await publishPlanProgress(f.run, f.artifact, service);
  assert.equal(await readFile(f.artifact.path, "utf8"), f.artifact.content);
  assert.deepEqual(
    await service.inspectPathMetadata({
      projectPath: f.root,
      path: sparseArtifact,
    }),
    { tracked: true, ignored: true },
  );
  const events = (await readFile(tracePath, "utf8"))
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.ok(events.some(({ event }) => event === "cmd_name"));
  assert.ok(
    !events.some(
      ({ event, label }) =>
        event === "region_enter" &&
        ["ensure_full_index", "expand_index"].includes(label),
    ),
    "Publication metadata must leave the sparse index collapsed",
  );

  // Change only the write preference while retaining the existing index bytes.
  const indexPath = join(f.root, ".git/index");
  const indexBefore = await readFile(indexPath);
  await f.git("config", "--worktree", "index.sparse", "false");
  const { stdout: sparseSetting } = await f.git(
    "config",
    "--bool",
    "--get",
    "index.sparse",
  );
  assert.equal(sparseSetting.trim(), "false");
  assert.deepEqual(await readFile(indexPath), indexBefore);
  const serviceFor = await legacyGit(f);
  const refuse = () =>
    assert.rejects(
      serviceFor().inspectPathMetadata({
        projectPath: f.root,
        path: f.artifact.path,
      }),
      { code: "ERR_UNSUPPORTED_GIT_PATH" },
    );
  await refuse();

  await f.git("config", "--worktree", "index.sparse", "true");
  await f.git(
    "-c",
    "index.threads=1",
    "-c",
    "sparse.expectFilesOutsideOfPatterns=true",
    "update-index",
    "--index-version",
    "4",
    "--force-write-index",
  );
  const compressedIndex = await readFile(indexPath);
  assert.equal(compressedIndex.readUInt32BE(4), 4);
  assert.deepEqual(
    compressedIndex.subarray(-28, -20),
    Buffer.from("sdir\0\0\0\0"),
  );
  await refuse();

  await f.git(
    "-c",
    "index.threads=2",
    "-c",
    "sparse.expectFilesOutsideOfPatterns=true",
    "update-index",
    "--force-write-index",
  );
  const locatedIndex = await readFile(indexPath);
  assert.equal(locatedIndex.subarray(-52, -48).toString("ascii"), "EOIE");
  await refuse();
  assert.deepEqual(
    (await f.calls())
      .filter((args) => args.includes("ls-files"))
      .map((args) => args[args.indexOf("--") + 1]),
    Array(3).fill(":(top,literal)active"),
  );
});

test("publication uses only literal Git metadata and never opens unrelated content", async (t) => {
  const task = "jobs[1]/task";
  const f = await gitFixture(t, task);
  const hasSparseListing = await supportsSparseListing(f.git);
  const tracked = join(f.run.taskPath, "tracked.txt");
  await writeFile(tracked, "initial\n");
  await f.git("add", "--", tracked);
  await f.git("commit", "-qm", "fixture");
  const { stdout } = await f.git("rev-parse", "HEAD");
  const head = stdout.trim();
  await writeFile(tracked, "modified\n");
  await writeFile(join(f.run.taskPath, "untracked.txt"), "untracked\n");
  const nativeOpen = filesystem.open;
  const allowedDirectories = new Set([
    f.root,
    join(f.root, "jobs[1]"),
    f.run.taskPath,
  ]);
  const mocked = t.mock.method(filesystem, "open", (path, ...args) => {
    assert.ok(
      allowedDirectories.has(path) ||
        /^\/proc\/self\/fd\/\d+\/\.plan\.progress-[a-f0-9-]+\.tmp$/u.test(path),
      `Unexpected file open: ${path}`,
    );
    return nativeOpen(path, ...args);
  });
  syncBuiltinESMExports();
  try {
    await publishPlanProgress(f.run, f.artifact, f.service);
  } finally {
    mocked.mock.restore();
    syncBuiltinESMExports();
  }
  assert.equal(await readFile(f.artifact.path, "utf8"), f.artifact.content);
  const calls = await f.calls();
  const tempCall = calls.find((args) =>
    args.at(-1).startsWith(`./${task}/.plan.progress-`),
  );
  assert.ok(tempCall);
  const temporary = tempCall.at(-1).slice(2);
  const destination = `${task}/plan.progress.md`;
  const expected = [];
  for (const path of [destination, temporary, destination]) {
    expected.push(
      ["rev-parse", "--show-toplevel"],
      ["rev-parse", "--verify", "HEAD"],
    );
    for (const [entry, exclude] of [
      ["jobs[1]", "jobs\\[1]"],
      [task, "jobs\\[1]/task"],
      [path, null],
    ]) {
      const literal = `:(top,literal)${entry}`;
      const indexArgs = ["--stage", "-z", "--", literal];
      if (exclude !== null)
        indexArgs.push(
          `:(top,glob,exclude)${exclude}/**/?*`,
          `:(top,glob,exclude)${exclude}/?*/**`,
        );
      if (hasSparseListing || entry === "jobs[1]")
        expected.push([
          "-c",
          "sparse.expectFilesOutsideOfPatterns=true",
          "ls-files",
          "--sparse",
          ...indexArgs,
        ]);
      if (!hasSparseListing)
        expected.push([
          "-c",
          "core.sparseCheckout=false",
          "ls-files",
          ...indexArgs,
        ]);
      expected.push([
        "--no-replace-objects",
        "ls-tree",
        "-z",
        head,
        "--",
        literal,
      ]);
    }
    expected.push(["check-ignore", "--no-index", "-q", "--", `./${path}`]);
  }
  assert.deepEqual(
    calls,
    expected.map((args) => [
      "-c",
      "core.fsmonitor=false",
      "-c",
      "submodule.recurse=false",
      "-C",
      f.root,
      ...args,
    ]),
  );
});

test("publication refuses artifacts tracked only in the index or only in HEAD", async (t) => {
  const f = await gitFixture(t);
  const inspect = () =>
    f.service.inspectPathMetadata({
      projectPath: f.root,
      path: f.artifact.path,
    });
  const refuse = () =>
    assert.rejects(publishPlanProgress(f.run, f.artifact, f.service), {
      code: "ERR_PLAN_PROGRESS_PUBLICATION",
    });
  assert.deepEqual(await inspect(), { tracked: false, ignored: true });
  await writeFile(f.artifact.path, f.artifact.content);
  await f.git("add", "-f", "--", f.artifact.path);
  assert.deepEqual(await inspect(), { tracked: true, ignored: true });
  await refuse();
  await f.git("commit", "-qm", "fixture");
  await f.git("rm", "--cached", "--", f.artifact.path);
  await rm(f.artifact.path);
  assert.deepEqual(await inspect(), { tracked: true, ignored: true });
  await refuse();
  await assert.rejects(lstat(f.artifact.path), { code: "ENOENT" });
});

test("publication checks a colon-prefixed task path literally", async (t) => {
  const f = await gitFixture(t, ":task", "task/\n");
  await mkdir(join(f.root, "task"));
  await f.git(
    "check-ignore",
    "--no-index",
    "-q",
    "--",
    "task/plan.progress.md",
  );
  await assert.rejects(publishPlanProgress(f.run, f.artifact, f.service), {
    code: "ERR_PLAN_PROGRESS_PUBLICATION",
  });
  assert.deepEqual(await readdir(f.run.taskPath), []);
});

test("publication refuses embedded repositories and index-only or HEAD-only ancestor gitlinks", async (t) => {
  const f = await gitFixture(t, "nested/task");
  const nested = join(f.root, "nested");
  await f.git("commit", "-qm", "fixture");
  const refuse = () =>
    assert.rejects(
      publishPlanProgress(f.run, f.artifact, f.service),
      (error) => {
        assert.equal(error.code, "ERR_PLAN_PROGRESS_PUBLICATION");
        assert.equal(error.cause?.code, "ERR_UNSUPPORTED_GIT_PATH");
        return true;
      },
    );
  await f.gitAt(nested, "init", "-q", "-b", "main");
  await f.gitAt(nested, "commit", "--allow-empty", "-qm", "nested fixture");
  await refuse();
  await f.git("add", "--", nested);
  await rm(nested, { recursive: true });
  await mkdir(f.run.taskPath, { recursive: true });
  await refuse();
  await f.git("commit", "-qm", "record gitlink");
  await f.git("rm", "--cached", "--", nested);
  await f.git("replace", "HEAD", "HEAD^");
  await f.git(
    "check-ignore",
    "--no-index",
    "-q",
    "--",
    "./nested/task/plan.progress.md",
  );
  await refuse();
  assert.deepEqual(await readdir(f.run.taskPath), []);
});

test("overlapping publications serialize per run and older snapshots cannot replace newer progress", async (t) => {
  const f = await fixture(t);
  const paused = Promise.withResolvers();
  const release = Promise.withResolvers();
  t.after(() => release.resolve());
  let inspections = 0;
  const publish = createPlanProgressPublisher({
    git: {
      async inspectPathMetadata() {
        if (++inspections === 3) {
          paused.resolve();
          await release.promise;
        }
        return { tracked: false, ignored: true };
      },
    },
  });
  const older = publish(f.run, f.artifact);
  await paused.promise;
  const next = { ...f.artifact, content: `${f.marker}Verified completion.\n` };
  const newer = publish({ ...f.run, revision: 2 }, next);
  release.resolve();
  await Promise.all([older, newer]);
  assert.equal(await readFile(f.artifact.path, "utf8"), next.content);
  const before = inspections;
  await publish(f.run, f.artifact);
  assert.equal(inspections, before);
  assert.equal(await readFile(f.artifact.path, "utf8"), next.content);
  assert.deepEqual(await readdir(f.run.taskPath), ["plan.progress.md"]);
});

test("publication failure permits same-revision regeneration and consumed commits defer writes", async (t) => {
  const f = await fixture(t);
  let interrupted = false;
  const publish = createPlanProgressPublisher({
    git: {
      async inspectPathMetadata() {
        if (!interrupted) {
          interrupted = true;
          throw new Error("Interrupted publication");
        }
        return { tracked: false, ignored: true };
      },
    },
  });
  await assert.rejects(publish(f.run, f.artifact), {
    code: "ERR_PLAN_PROGRESS_PUBLICATION",
  });
  await publish(f.run, f.artifact);
  const consumed = {
    ...f.run,
    revision: 2,
    pipelineState: { pendingCommit: { status: "consumed" } },
  };
  const next = { ...f.artifact, content: `${f.marker}Verified completion.\n` };
  await publish(consumed, next);
  assert.equal(await readFile(f.artifact.path, "utf8"), f.artifact.content);
  await publish({ ...f.run, revision: 3 }, next);
  assert.equal(await readFile(f.artifact.path, "utf8"), next.content);
});

test("derived publication repairs stale/missing files after interruption without reading Markdown as authority", async (t) => {
  const f = await fixture(t);
  await publishPlanProgress(f.run, f.artifact, f.git);
  const authoritative = structuredClone(f.run);
  await writeFile(
    f.artifact.path,
    `${f.marker}Manual claims: accepted revision 99; completed; replay COMMIT.\n`,
  );
  let inspections = 0;
  const interrupted = {
    async inspectPathMetadata() {
      if (++inspections === 3)
        throw new Error("Interrupted before replacement");
      return { tracked: false, ignored: true };
    },
  };
  await assert.rejects(publishPlanProgress(f.run, f.artifact, interrupted), {
    code: "ERR_PLAN_PROGRESS_PUBLICATION",
  });
  assert.match(await readFile(f.artifact.path, "utf8"), /Manual claims/u);
  assert.deepEqual(await readdir(f.run.taskPath), ["plan.progress.md"]);
  await publishPlanProgress(f.run, f.artifact, f.git);
  assert.equal(await readFile(f.artifact.path, "utf8"), f.artifact.content);
  await rm(f.artifact.path);
  await publishPlanProgress(f.run, f.artifact, f.git);
  assert.equal(await readFile(f.artifact.path, "utf8"), f.artifact.content);
  assert.deepEqual(f.run, authoritative);
});

test("progress refuses unowned files, links, escaping parents and nonignored or tracked destinations", async (t) => {
  const f = await fixture(t);
  const refuse = () =>
    assert.rejects(publishPlanProgress(f.run, f.artifact, f.git), {
      code: "ERR_PLAN_PROGRESS_PUBLICATION",
    });
  await writeFile(f.artifact.path, "User notes\n");
  await refuse();
  assert.equal(await readFile(f.artifact.path, "utf8"), "User notes\n");
  await rm(f.artifact.path);
  const other = join(f.root, "other.md");
  await writeFile(other, f.artifact.content);
  await symlink(other, f.artifact.path);
  await refuse();
  await rm(f.artifact.path);
  await link(other, f.artifact.path);
  await refuse();
  await rm(f.artifact.path);
  await mkdir(f.artifact.path);
  await refuse();
  await rm(f.artifact.path, { recursive: true });
  for (const inspected of [
    { tracked: true, ignored: true },
    { tracked: false, ignored: false },
  ])
    await assert.rejects(
      publishPlanProgress(f.run, f.artifact, {
        async inspectPathMetadata() {
          return inspected;
        },
      }),
      { code: "ERR_PLAN_PROGRESS_PUBLICATION" },
    );
  await assert.rejects(readFile(f.artifact.path), { code: "ENOENT" });
  await publishPlanProgress(f.run, f.artifact, f.git);
  for (const inspected of [
    { tracked: true, ignored: true },
    { tracked: false, ignored: false },
  ])
    await assert.rejects(
      publishPlanProgress(f.run, f.artifact, {
        async inspectPathMetadata() {
          return inspected;
        },
      }),
      { code: "ERR_PLAN_PROGRESS_PUBLICATION" },
    );
  await assert.rejects(
    publishPlanProgress(
      { ...f.run, runId: "22222222-2222-4222-8222-222222222222" },
      {
        ...f.artifact,
        content: f.artifact.content.replace(
          f.run.runId,
          "22222222-2222-4222-8222-222222222222",
        ),
      },
      f.git,
    ),
    { code: "ERR_PLAN_PROGRESS_PUBLICATION" },
  );
  const alias = join(f.root, "alias");
  await symlink(f.run.taskPath, alias);
  await assert.rejects(
    publishPlanProgress(
      { ...f.run, taskPath: alias },
      { ...f.artifact, path: join(alias, "plan.progress.md") },
      f.git,
    ),
    { code: "ERR_PLAN_PROGRESS_PUBLICATION" },
  );
  assert.equal(await readFile(other, "utf8"), f.artifact.content);
});

test("publication rechecks the destination and requires ignored temporary paths", async (t) => {
  const f = await fixture(t);
  await publishPlanProgress(f.run, f.artifact, f.git);
  const next = { ...f.artifact, content: `${f.marker}Accepted revision 2.\n` };
  const paths = [];
  const recordingGit = {
    async inspectPathMetadata({ path }) {
      paths.push(path);
      if (path !== f.artifact.path)
        await assert.rejects(lstat(path), { code: "ENOENT" });
      return { tracked: false, ignored: true };
    },
  };
  const before = await lstat(f.artifact.path, { bigint: true });
  await publishPlanProgress(f.run, f.artifact, recordingGit);
  assert.deepEqual(paths, [f.artifact.path]);
  const after = await lstat(f.artifact.path, { bigint: true });
  assert.equal(after.ino, before.ino);
  assert.equal(after.mtimeNs, before.mtimeNs);
  paths.length = 0;
  await publishPlanProgress(f.run, next, recordingGit);
  assert.equal(paths.length, 3);
  assert.equal(paths[0], f.artifact.path);
  assert.match(
    paths[1].slice(f.run.taskPath.length),
    /^\/\.plan\.progress-[a-f0-9-]+\.tmp$/u,
  );
  assert.equal(paths[2], f.artifact.path);
  assert.equal(await readFile(f.artifact.path, "utf8"), next.content);

  const concurrent = `${f.marker}Concurrent edit.\n`;
  let inspections = 0;
  await assert.rejects(
    publishPlanProgress(f.run, f.artifact, {
      async inspectPathMetadata() {
        if (++inspections === 3) await writeFile(f.artifact.path, concurrent);
        return { tracked: false, ignored: true };
      },
    }),
    { code: "ERR_PLAN_PROGRESS_PUBLICATION" },
  );
  assert.equal(await readFile(f.artifact.path, "utf8"), concurrent);
  await assert.rejects(
    publishPlanProgress(f.run, next, {
      async inspectPathMetadata({ path }) {
        return { tracked: false, ignored: path === f.artifact.path };
      },
    }),
    { code: "ERR_PLAN_PROGRESS_PUBLICATION" },
  );
  assert.deepEqual(await readdir(f.run.taskPath), ["plan.progress.md"]);
});

test("ancestor substitution during ignore checks cannot redirect publication or temporary cleanup", async (t) => {
  for (const substituteAt of [2, 3]) {
    const f = await fixture(t);
    const parent = join(f.root, "parent");
    const moved = join(f.root, "moved");
    const outside = join(f.root, "outside");
    await mkdir(parent);
    await rename(f.run.taskPath, join(parent, "task"));
    f.run.taskPath = join(parent, "task");
    f.artifact.path = join(f.run.taskPath, "plan.progress.md");
    await mkdir(join(outside, "task"), { recursive: true });
    let inspections = 0;
    await assert.rejects(
      publishPlanProgress(f.run, f.artifact, {
        async inspectPathMetadata() {
          if (++inspections === substituteAt) {
            await rename(parent, moved);
            await symlink(outside, parent);
          }
          return { tracked: false, ignored: true };
        },
      }),
      { code: "ERR_PLAN_PROGRESS_PUBLICATION" },
    );
    assert.deepEqual(await readdir(join(outside, "task")), []);
    assert.deepEqual(await readdir(join(moved, "task")), []);
  }
});
