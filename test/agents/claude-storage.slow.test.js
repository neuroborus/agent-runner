import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { createClaudeCommandLauncher } from "../../src/agents/claude/command-launcher.js";
import { claudeCustodyFixture } from "./claude-custody-fixture.js";
import {
  directSeccompBubblewrap,
  shellArgument,
} from "./claude-launcher-fixture.js";

test(
  "refuses bind aliases and file and directory mounts in owned custody fixtures",
  { skip: process.platform !== "linux" },
  async (t) => {
    const bubblewrapBinary = await directSeccompBubblewrap();
    if (bubblewrapBinary === undefined) {
      t.skip("Bubblewrap with direct seccomp support is required.");
      return;
    }
    const tree = claudeCustodyFixture(t);
    const fixture = tree.path;
    for (const name of [
      "storage",
      "storage/branch",
      "outer",
      "inner",
      "file-root",
      "dir-root",
      "dir-root/item",
      "outside",
      "outside/dir",
    ])
      tree.directory(name);
    for (const name of [
      "storage/marker",
      "file-root/marker",
      "dir-root/marker",
      "file-root/item",
      "outside/file",
      "outside/dir/marker",
    ])
      tree.file(name, "fixture");

    const source = fileURLToPath(new URL("../../src", import.meta.url));
    const result = spawnSync(
      bubblewrapBinary,
      [
        "--new-session",
        "--die-with-parent",
        "--unshare-user",
        "--unshare-pid",
        "--unshare-net",
        "--as-pid-1",
        "--cap-drop",
        "ALL",
        "--proc",
        "/proc",
        "--ro-bind-try",
        "/lib",
        "/lib",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        "--ro-bind-try",
        "/usr/lib",
        "/usr/lib",
        "--ro-bind",
        process.execPath,
        "/node",
        "--ro-bind",
        source,
        "/source",
        "--bind",
        fixture,
        "/fixture",
        "--ro-bind",
        fixture,
        "/fixture/outer",
        "--ro-bind",
        join(fixture, "storage/branch"),
        "/fixture/inner",
        "--ro-bind",
        join(fixture, "outside/file"),
        "/fixture/file-root/item",
        "--ro-bind",
        join(fixture, "outside/dir"),
        "/fixture/dir-root/item",
        "--chdir",
        "/fixture",
        "--",
        "/node",
        "--input-type=module",
        "--eval",
        `
          import assert from "node:assert/strict";
          import { closeSync, lstatSync, openSync, readFileSync } from "node:fs";
          import { readMountId } from "/source/agents/claude/storage-mounts.js";
          import {
            assertClaudeStorageDisjoint, removeClaudeStorageContents,
          } from "/source/agents/claude/storage-tree.js";
          const identity = (path) => {
            const { dev, ino } = lstatSync(path, { bigint: true });
            return { path, device: String(dev), inode: String(ino) };
          };
          const mountId = (path) => {
            const fd = openSync(path, "r");
            try { return readMountId(fd); } finally { closeSync(fd); }
          };
          const refusesBeforeReading = (root, exclusions) => {
            let directoryReads = 0;
            assert.throws(
              () => removeClaudeStorageContents(identity(root), exclusions, {
                readDirectory() {
                  directoryReads += 1;
                  throw new Error("Unexpected fixture enumeration.");
                },
              }),
              { code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE" },
            );
            assert.equal(directoryReads, 0);
          };
          const storage = "/fixture/storage";
          assertClaudeStorageDisjoint(storage, ["/fixture/outside"]);
          assert.equal(identity(storage + "/branch").device, identity("/fixture/inner").device);
          assert.notEqual(mountId(storage + "/branch"), mountId("/fixture/inner"));
          for (const alias of ["/fixture/outer/storage/future", "/fixture/inner/future"]) {
            assert.throws(
              () => assertClaudeStorageDisjoint(storage, [alias]),
              { code: "ERR_AGENT_ENVIRONMENT_PREPARATION" },
            );
            refusesBeforeReading(storage, [alias]);
            assert.equal(readFileSync(storage + "/marker", "utf8"), "fixture");
          }
          for (const root of ["/fixture/file-root", "/fixture/dir-root"]) {
            refusesBeforeReading(root, []);
            assert.equal(readFileSync(root + "/marker", "utf8"), "fixture");
          }
        `,
      ],
      { encoding: "utf8", env: {}, timeout: 10_000 },
    );
    assert.equal(result.error, undefined);
    assert.equal(result.status, 0, result.stderr);
    for (const name of ["outside/file", "outside/dir/marker"])
      assert.equal(await readFile(join(fixture, name), "utf8"), "fixture");
  },
);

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
