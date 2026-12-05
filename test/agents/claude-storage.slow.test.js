import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  access,
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rename,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import test from "node:test";

import { recoverClaudeStorage } from "../../src/agents/claude/index.js";
import { createClaudeCommandLauncher } from "../../src/agents/claude/command-launcher.js";
import { createWorkspaceService } from "../../src/workspace/index.js";
import {
  CHILD_SESSION,
  PROJECT_PATH,
  createFixture,
  directoryCommandArguments,
  directoryWorkspace,
  executeFile,
  option,
  request,
  scopedDirectoryWorkspace,
  turnCalls,
} from "./claude-fixture.js";
import {
  createFakeBubblewrap,
  directSeccompBubblewrap,
  includesSequence,
  shellArgument,
} from "./claude-launcher-fixture.js";

test(
  "keeps Claude's literal temporary directory and cwd receipt under both policies",
  { skip: process.platform !== "linux" },
  async (t) => {
    const bubblewrapBinary = await directSeccompBubblewrap();
    if (bubblewrapBinary === undefined) {
      t.skip("Bubblewrap with direct seccomp support is required.");
      return;
    }
    const projectPath = await realpath(
      await mkdtemp(join(tmpdir(), "agent-runner-claude-receipt-project-")),
    );
    t.after(() => rm(projectPath, { force: true, recursive: true }));
    await mkdir(join(projectPath, ".git"));
    await writeFile(join(projectPath, "content.txt"), "Unchanged.\n");
    for (const isolationPolicy of ["native", "runner-boundary"]) {
      const directory = await realpath(
        await mkdtemp(join(tmpdir(), "agent-runner-claude-receipt-")),
      );
      t.after(() => rm(directory, { force: true, recursive: true }));
      const providerCwd = join(directory, "native");
      const temporaryPath = join(directory, "tmp", "claude-fixture");
      const receiptPath = join(temporaryPath, "cwd-fixture");
      await mkdir(temporaryPath, { mode: 0o700, recursive: true });
      await mkdir(providerCwd, { mode: 0o700 });
      const launcher = await createClaudeCommandLauncher({
        access: "read-only",
        bubblewrapBinary,
        cwd: projectPath,
        providerCwd,
        directory,
        environment: process.env,
        gitDirectories: [join(projectPath, ".git")],
        isolationPolicy,
        unsetEnvironmentNames: [],
      });
      // Claude's shell exports its selected path and writes the cwd receipt
      // there, rather than using the injected environment TMPDIR.
      const hiddenLauncher =
        isolationPolicy === "runner-boundary"
          ? `test ! -e ${shellArgument(launcher.path)} || exit 24; `
          : "";
      const payload =
        `export TMPDIR=${shellArgument(temporaryPath)}; ` +
        `test -d "$TMPDIR" || exit 23; ${hiddenLauncher}` +
        `pwd -P >| ${shellArgument(receiptPath)}`;
      const gitDirectory = join(projectPath, ".git");
      const outcome = spawnSync(
        launcher.path,
        [
          "--new-session",
          "--die-with-parent",
          "--unshare-net",
          "--ro-bind",
          "/",
          "/",
          "--tmpfs",
          "/tmp",
          "--bind",
          temporaryPath,
          temporaryPath,
          "--ro-bind",
          projectPath,
          projectPath,
          "--ro-bind",
          gitDirectory,
          gitDirectory,
          "--dev",
          "/dev",
          "--unshare-pid",
          "--unshare-user",
          "--bind",
          "/proc",
          "/proc",
          "--",
          launcher.shell,
          "-c",
          payload,
        ],
        {
          encoding: "utf8",
          env: launcher.environment({
            ...process.env,
            TMPDIR: join(directory, "tmp"),
            PWD: providerCwd,
          }),
          timeout: 10_000,
        },
      );
      try {
        assert.equal(outcome.error, undefined);
        assert.equal(outcome.status, 0, isolationPolicy);
        assert.equal(await readFile(receiptPath, "utf8"), `${projectPath}\n`);
        assert.equal(
          await readFile(join(projectPath, "content.txt"), "utf8"),
          "Unchanged.\n",
        );
      } finally {
        await launcher.remove();
      }
    }
  },
);

test("isolates native initialization before directory commands and retains it until retirement", async (t) => {
  for (const native of [true, false]) {
    const directory = native
      ? await scopedDirectoryWorkspace(t)
      : await directoryWorkspace(t);
    if (native) await rm(directory.control, { recursive: true });
    else {
      await mkdir(join(directory.control, ".cc-writes"), { mode: 0o700 });
      await writeFile(
        join(directory.control, ".cc-writes", "keep"),
        "User data.\n",
      );
    }
    const workspace = createWorkspaceService();
    const { kind: _kind, ...declarations } = directory.workspacePolicy;
    const inspection = await workspace.inspect(declarations);
    const before = await workspace.snapshot({ inspection });
    const fake = await createFakeBubblewrap(t);
    const providerHome = join(directory.root, "provider-home");
    const profile = join(providerHome, "profile");
    await mkdir(profile, { recursive: true });
    let resource;
    let allocation;
    let interrupted = false;
    let launchError;
    const providerDirectories = [];
    const records = [];
    t.after(async () => {
      if (resource)
        await recoverClaudeStorage({
          resource,
          storageForbiddenPaths: [directory.cwd],
          workspacePolicy: directory.workspacePolicy,
        });
    });
    const fixture = createFixture({
      version: "2.1.317",
      nativeSandbox: native ? true : "nested-denied",
      env: {
        ...process.env,
        HOME: providerHome,
        CLAUDE_CONFIG_DIR: profile,
        AGENT_RUNNER_FAKE_BWRAP_NATIVE: native ? "1" : "0",
        AGENT_RUNNER_FAKE_BWRAP_LOG: fake.logPath,
        PATH: `${fake.directory}${delimiter}${process.env.PATH ?? ""}`,
      },
      async handle({ call }) {
        if (call.file !== "claude" || !call.argumentsList.includes("-p"))
          return;
        try {
          assert.equal(resource.phase, "allocated");
          allocation = join(resource.root.path, resource.id);
          providerDirectories.push(call.options.cwd);
          // Model only the public CLI's cwd-relative atomic staging setup.
          // It runs in the actual adapter launch options, before any tool
          // launcher, and collects neither provider output nor model work.
          await executeFile(
            process.execPath,
            [
              "--input-type=module",
              "-e",
              `
            import { mkdirSync } from "node:fs";
            import { join } from "node:path";
            mkdirSync(join(process.cwd(), ".claude"), { recursive: true });
            mkdirSync(join(process.cwd(), ".claude", ".cc-writes"), { mode: 0o700 });
            mkdirSync(join(process.env.CLAUDE_CONFIG_DIR, ".cc-writes"), { recursive: true, mode: 0o700 });
          `,
            ],
            { cwd: call.options.cwd, env: call.options.env },
          );
          assert.equal(
            (await stat(join(call.options.cwd, ".claude", ".cc-writes"))).mode &
              0o777,
            0o700,
          );
          workspace.assertUnchanged({
            before,
            after: await workspace.snapshot({ inspection }),
          });
          assert.equal(call.options.cwd, join(allocation, "native"));
          assert.equal(call.options.env.HOME, providerHome);
          assert.equal(call.options.env.CLAUDE_CONFIG_DIR, profile);
          assert.equal(option(call.argumentsList, "--add-dir"), directory.cwd);
          assert.ok(
            option(call.argumentsList, "--append-system-prompt").includes(
              JSON.stringify(directory.cwd),
            ),
          );
          const settings = JSON.parse(option(call.argumentsList, "--settings"));
          assert.deepEqual(settings.sandbox.filesystem.allowWrite, []);
          for (const path of [
            directory.cwd,
            call.options.cwd,
            directory.input,
            directory.source,
          ])
            assert.ok(settings.sandbox.filesystem.denyWrite.includes(path));
          const args = directoryCommandArguments(directory, native);
          if (native) {
            const mask = args.indexOf("/dev/null") - 1;
            args.splice(mask, 3);
          }
          args.splice(
            args.indexOf("--ro-bind", args.indexOf("--unshare-net")) + 3,
            0,
            "--bind",
            call.options.cwd,
            call.options.cwd,
            "--ro-bind",
            call.options.cwd,
            call.options.cwd,
          );
          const staging = join(call.options.cwd, ".claude", ".cc-writes");
          for (const path of [staging, join(profile, ".cc-writes")])
            args.splice(args.indexOf("--dev"), 0, "--bind", path, path);
          args.splice(args.indexOf("--"), 0, "--chdir", call.options.cwd);
          await executeFile(call.commandLauncherPath, args, {
            env: call.options.env,
          });
          const mounts = JSON.parse(
            (await readFile(fake.logPath, "utf8")).trim().split("\n").at(-1),
          );
          assert.equal(option(mounts, "--chdir"), directory.cwd);
          assert.ok(
            includesSequence(mounts, [
              "--ro-bind",
              directory.cwd,
              directory.cwd,
            ]),
          );
          assert.ok(!mounts.includes(call.options.cwd));
          assert.equal(mounts.includes("--bind"), false);
          // A startup path redirected into source cannot be discarded as
          // owned bookkeeping; refuse it before invoking bubblewrap.
          const held = `${staging}-held`;
          await rename(staging, held);
          await symlink(directory.cwd, staging);
          try {
            await assert.rejects(
              executeFile(call.commandLauncherPath, args, {
                env: call.options.env,
              }),
              { code: 125 },
            );
          } finally {
            await rm(staging);
            await rename(held, staging);
          }
          if (interrupted) {
            await call.options.onProcess(4242, {});
            throw Object.assign(new Error("retirement unavailable"), {
              code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
            });
          }
        } catch (cause) {
          launchError = cause;
          throw cause;
        }
      },
    });
    const run = (session) =>
      fixture.adapter
        .run(
          request({
            cwd: directory.cwd,
            workspacePolicy: directory.workspacePolicy,
            readPaths: [directory.input],
            onProcess: async () => {},
            onResource: async (value) => {
              resource = value;
              records.push(value?.phase ?? "cleaned");
            },
            ...(session === undefined ? {} : { session }),
          }),
        )
        .catch((cause) => {
          throw launchError ?? cause;
        });
    await run();
    assert.equal(resource, null);
    await assert.rejects(access(allocation), { code: "ENOENT" });
    interrupted = true;
    await assert.rejects(run({ id: CHILD_SESSION, mode: "continue" }), {
      code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    });
    assert.equal(
      option(turnCalls(fixture)[1].argumentsList, "--resume"),
      CHILD_SESSION,
    );
    assert.notEqual(providerDirectories[0], providerDirectories[1]);
    assert.equal(resource.phase, "allocated");
    assert.equal(
      (
        await stat(join(providerDirectories[1], ".claude", ".cc-writes"))
      ).isDirectory(),
      true,
    );
    workspace.assertUnchanged({
      before,
      after: await workspace.snapshot({ inspection }),
    });
    // Runner recovery follows independent process-retirement proof. The
    // adapter keeps the existing ownership journal and exact allocation.
    await recoverClaudeStorage({
      resource,
      storageForbiddenPaths: [directory.cwd],
      workspacePolicy: directory.workspacePolicy,
      onResource: async (value) => {
        resource = value;
      },
    });
    assert.equal(resource, null);
    await assert.rejects(access(allocation), { code: "ENOENT" });
    assert.deepEqual(records, [
      "allocating",
      "allocated",
      "cleaned",
      "allocating",
      "allocated",
    ]);
    workspace.assertUnchanged({
      before,
      after: await workspace.snapshot({ inspection }),
    });
  }
});

test("retains storage until process retirement and rejects replacement during owner recovery", async (t) => {
  let resource;
  const fixture = createFixture({
    async handle({ call }) {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) return;
      await call.options.onProcess(4242, {});
      throw Object.assign(new Error("unverifiable retirement"), {
        code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
      });
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        onProcess: async () => {},
        onResource: async (value) => {
          resource = value;
        },
      }),
    ),
    { code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE" },
  );
  assert.equal(resource.phase, "allocated");
  const directory = join(resource.root.path, resource.id);
  const moved = `${directory}-moved`;
  t.after(async () => {
    await rm(directory, { recursive: true, force: true });
    await rm(moved, { recursive: true, force: true });
  });
  // The runner calls recovery only after independently retiring the process.
  await rename(directory, moved);
  await mkdir(directory, { mode: 0o700 });
  await writeFile(join(directory, "unowned"), "preserve");
  await assert.rejects(
    recoverClaudeStorage({
      resource,
      storageForbiddenPaths: [PROJECT_PATH],
      onResource: async () => assert.fail("must retain ownership"),
    }),
    { code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE" },
  );
  assert.equal(await readFile(join(directory, "unowned"), "utf8"), "preserve");
  await rm(directory, { recursive: true });
  await rename(moved, directory);
  await recoverClaudeStorage({
    resource,
    storageForbiddenPaths: [PROJECT_PATH],
    onResource: async (value) => {
      resource = value;
    },
  });
  assert.equal(resource, null);
  await assert.rejects(access(directory), { code: "ENOENT" });
});
