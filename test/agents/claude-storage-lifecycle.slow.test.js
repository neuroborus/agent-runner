import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import {
  access,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readFile,
  realpath,
  rename,
  rm,
  rmdir,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { registerHooks } from "node:module";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { recoverClaudeStorage } from "../../src/agents/claude/index.js";
import { createWorkspaceService } from "../../src/workspace/index.js";
import { UNAVAILABLE_STORAGE_EVIDENCE } from "../support/claude-storage-evidence.js";
import {
  FRESH_SESSION,
  READ_ONLY_TOOLS,
  SOURCE_SESSION,
  createFixture,
  directoryCommandArguments,
  directoryWorkspace,
  executeFile,
  hasCode,
  option,
  processFailure,
  request,
  result,
  scopedDirectoryWorkspace,
  turnCalls,
} from "./claude-fixture.js";
import {
  createFakeBubblewrap,
  createFallbackProject,
  includesSequence,
} from "./claude-launcher-fixture.js";

function directoryIdentity(info) {
  assert.ok(info.isDirectory(), "Expected a fixture directory.");
  return { device: String(info.dev), inode: String(info.ino) };
}

async function storageFixture(t) {
  const temporaryParent = await realpath(
    await mkdtemp(join(tmpdir(), "claude-custody-")),
  );
  const parentIdentity = directoryIdentity(
    await lstat(temporaryParent, { bigint: true }),
  );
  const rootName = `agent-runner-claude-${process.getuid()}`;
  const root = join(temporaryParent, rootName);
  let rootIdentity;
  async function verifyParent() {
    assert.equal(await realpath(temporaryParent), temporaryParent);
    assert.deepEqual(
      directoryIdentity(await lstat(temporaryParent, { bigint: true })),
      parentIdentity,
    );
  }
  t.after(async () => {
    await verifyParent();
    const parent = await open(
      temporaryParent,
      constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW,
    );
    try {
      assert.deepEqual(
        directoryIdentity(await parent.stat({ bigint: true })),
        parentIdentity,
      );
      const entry = join(`/proc/self/fd/${parent.fd}`, rootName);
      const info = await lstat(entry, { bigint: true }).catch((cause) => {
        if (cause.code !== "ENOENT") throw cause;
      });
      // Only recorded-path recovery may remove allocations beneath this root.
      if (info !== undefined) {
        assert.deepEqual(directoryIdentity(info), rootIdentity);
        await rmdir(entry);
      }
      await verifyParent();
      await rmdir(temporaryParent);
    } finally {
      await parent.close();
    }
  });
  function recordRoot(resource) {
    if (resource === null) return;
    const { path, device, inode } = resource.root;
    assert.equal(path, root);
    const identity = { device, inode };
    rootIdentity ??= identity;
    assert.deepEqual(identity, rootIdentity);
  }

  // Give this fixture its own adapter without changing other storage imports.
  const adapter = new URL(
    "../../src/agents/claude/adapter.js",
    import.meta.url,
  );
  adapter.searchParams.set("fixture", randomUUID());
  const storage = JSON.stringify(new URL("./storage.js", adapter).href);
  const wrapper = `data:text/javascript,${encodeURIComponent(`
    import { allocateClaudeStorage as allocate } from ${storage};
    export * from ${storage};
    export function allocateClaudeStorage(request, evidence) {
      return allocate(request, { ...evidence, temporaryParent: ${JSON.stringify(temporaryParent)} });
    }
  `)}`;
  const hook = registerHooks({
    resolve(specifier, context, nextResolve) {
      return nextResolve(
        context.parentURL === adapter.href && specifier === "./storage.js"
          ? wrapper
          : specifier,
        context,
      );
    },
  });
  try {
    const { createClaudeAdapter: createAdapter } = await import(adapter.href);
    return { createAdapter, recordRoot };
  } finally {
    hook.deregister();
  }
}

test("isolates native initialization before directory commands and retains it until retirement", async (t) => {
  for (const native of [true, false]) {
    let resource;
    const recover = () =>
      recoverClaudeStorage(
        {
          resource,
          storageForbiddenPaths: [directory.cwd],
          workspacePolicy: directory.workspacePolicy,
          onResource: async (value) => {
            resource = value;
          },
        },
        UNAVAILABLE_STORAGE_EVIDENCE,
      );
    // Recorded-path recovery still needs the declared workspace to exist.
    t.after(async () => {
      if (resource) await recover();
    });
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
    const { createAdapter, recordRoot } = await storageFixture(t);
    let allocation;
    let interrupted = false;
    let launchError;
    const providerDirectories = [];
    const records = [];
    const fixture = createFixture({
      createAdapter,
      version: "2.1.317",
      nativeSandbox: native ? true : "nested-denied",
      env: {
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
          assert.ok(!call.argumentsList.includes("--add-dir"));
          assert.equal(option(call.argumentsList, "--tools"), READ_ONLY_TOOLS);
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
              recordRoot(value);
              resource = value;
              records.push(value?.phase ?? "cleaned");
            },
            ...(session === undefined ? {} : { session }),
          }),
        )
        .catch((cause) => {
          throw launchError ?? cause;
        });
    const { sessionId } = await run();
    assert.equal(sessionId, FRESH_SESSION);
    assert.equal(resource, null);
    await assert.rejects(access(allocation), { code: "ENOENT" });
    interrupted = true;
    await assert.rejects(run({ id: sessionId, mode: "continue" }), {
      code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    });
    assert.equal(
      option(turnCalls(fixture)[1].argumentsList, "--resume"),
      sessionId,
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
    await recover();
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
  const recover = (onResource) =>
    recoverClaudeStorage(
      { resource, storageForbiddenPaths: [projectPath], onResource },
      UNAVAILABLE_STORAGE_EVIDENCE,
    );
  const clearResource = async (value) => {
    resource = value;
  };
  t.after(async () => {
    if (resource) await recover(clearResource);
  });
  const projectPath = await createFallbackProject(t);
  const providerHome = join(projectPath, "provider-home");
  await mkdir(providerHome);
  const { createAdapter, recordRoot } = await storageFixture(t);
  const fixture = createFixture({
    createAdapter,
    env: { HOME: providerHome, PATH: process.env.PATH },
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
        cwd: projectPath,
        onProcess: async () => {},
        onResource: async (value) => {
          recordRoot(value);
          resource = value;
        },
      }),
    ),
    { code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE" },
  );
  assert.equal(resource.phase, "allocated");
  const directory = join(resource.root.path, resource.id);
  const moved = `${directory}-moved`;
  const marker = join(directory, "unowned");
  // The runner calls recovery only after independently retiring the process.
  await rename(directory, moved);
  try {
    await mkdir(directory, { mode: 0o700 });
    try {
      await writeFile(marker, "preserve");
      const retained = structuredClone(resource);
      const updates = [];
      await assert.rejects(
        recover((value) => updates.push(value)),
        { code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE" },
      );
      assert.deepEqual(updates, []);
      assert.deepEqual(resource, retained);
      assert.equal(await readFile(marker, "utf8"), "preserve");
    } finally {
      await rm(marker, { force: true });
      await rmdir(directory);
    }
  } finally {
    await rename(moved, directory);
  }
  await recover(clearResource);
  assert.equal(resource, null);
  await assert.rejects(access(directory), { code: "ENOENT" });
});

test("retains retiring directory turns when current controls reference storage or cannot be inspected", async (t) => {
  for (const outcome of ["completed", "failed", "malformed-control"]) {
    await t.test(outcome, async (t) => {
      let directory;
      let pointer;
      let original;
      let resource;
      const onResource = (value) => {
        resource = value;
      };
      t.after(async () => {
        if (resource) {
          await writeFile(pointer, original);
          await recoverClaudeStorage(
            {
              resource,
              workspacePolicy: directory.workspacePolicy,
              storageForbiddenPaths: [directory.cwd],
              onResource,
            },
            UNAVAILABLE_STORAGE_EVIDENCE,
          );
        }
      });
      directory = await scopedDirectoryWorkspace(t);
      const metadata = join(directory.root, "metadata");
      pointer = join(directory.cwd, ".git");
      await mkdir(metadata);
      original = `gitdir: ${metadata}\n`;
      await writeFile(pointer, original);
      let retained;
      let allocation;
      const fixture = createFixture({
        async handle({ call }) {
          if (call.file !== "claude" || !call.argumentsList.includes("-p"))
            return;
          retained = resource;
          allocation = join(resource.root.path, resource.id);
          await writeFile(join(allocation, "protected.txt"), "Preserve.\n");
          await writeFile(
            pointer,
            outcome === "malformed-control"
              ? "invalid\n"
              : `gitdir: ${allocation}\n`,
          );
          if (outcome === "failed")
            throw processFailure(
              result({ error: true, output: "authentication failed" }),
            );
        },
      });
      await assert.rejects(
        fixture.adapter.run(
          request({
            cwd: directory.cwd,
            access: "workspace-write",
            workspacePolicy: directory.workspacePolicy,
            onResource,
          }),
        ),
        {
          code:
            outcome === "failed"
              ? "ERR_CLAUDE_AUTHENTICATION_UNAVAILABLE"
              : "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
        },
      );
      assert.equal(resource, retained);
      assert.equal(resource.phase, "allocated");
      assert.equal(
        await readFile(join(allocation, "protected.txt"), "utf8"),
        "Preserve.\n",
      );
      await assert.rejects(
        recoverClaudeStorage(
          {
            resource,
            workspacePolicy: directory.workspacePolicy,
            storageForbiddenPaths: [directory.cwd],
            onResource,
          },
          UNAVAILABLE_STORAGE_EVIDENCE,
        ),
        { code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE" },
      );
      assert.equal(resource, retained);

      // The same owner can retire storage after controls are restored, even
      // when a frozen input disappeared. Cleanup grants no turn replay.
      await writeFile(pointer, original);
      await rm(directory.input);
      await recoverClaudeStorage(
        {
          resource,
          workspacePolicy: directory.workspacePolicy,
          storageForbiddenPaths: [directory.cwd],
          onResource,
        },
        UNAVAILABLE_STORAGE_EVIDENCE,
      );
      assert.equal(resource, null);
      await assert.rejects(stat(allocation), { code: "ENOENT" });
      assert.equal(turnCalls(fixture).length, 1);
    });
  }
});

test("rejects read-only directory drift after a failed attempt before reconstruction", async (t) => {
  const directory = await scopedDirectoryWorkspace(t);
  const checkout = await realpath(
    fileURLToPath(new URL("../..", import.meta.url)),
  );
  const selected = await realpath(tmpdir());
  const expected =
    selected === checkout || selected.startsWith(`${checkout}/`)
      ? await realpath("/tmp")
      : selected;
  assert.equal(dirname(directory.root), expected);
  assert.ok(
    directory.root !== checkout && !directory.root.startsWith(`${checkout}/`),
  );

  let fresh = 0;
  const observations = [];
  const fixture = createFixture({
    async handle({ call }) {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) return;
      await writeFile(
        join(directory.output, "result.md"),
        "Unexpected change.\n",
      );
      throw processFailure(
        undefined,
        `No conversation found with session ID: ${SOURCE_SESSION}`,
      );
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        cwd: directory.cwd,
        access: "read-only",
        workspacePolicy: directory.workspacePolicy,
        session: { mode: "continue", id: SOURCE_SESSION },
        recoveryPrompt: "Complete durable context.",
        onFreshSession() {
          fresh += 1;
        },
        onObservation(value) {
          observations.push(value);
        },
      }),
    ),
    (error) =>
      hasCode("ERR_CLAUDE_ISOLATION")(error) &&
      error.diagnosticClass === "isolation_workspace_policy",
  );
  assert.equal(turnCalls(fixture).length, 1);
  assert.equal(fresh, 0);
  assert.equal(observations.length, 1);
  assert.equal(observations[0].outcome, "incomplete");
  await assert.rejects(stat(turnCalls(fixture)[0].commandLauncherPath), {
    code: "ENOENT",
  });
});
