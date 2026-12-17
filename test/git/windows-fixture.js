import assert from "node:assert/strict";
import childProcess, { execFile } from "node:child_process";
import { realpathSync } from "node:fs";
import { mkdir, writeFile } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { win32 } from "node:path";
import { promisify } from "node:util";

import { createGitService } from "../../src/git/index.js";
import { workspaceInspection } from "../../src/platform/index.js";
import { observeNativeHost, within } from "../support/windows/index.js";
import {
  createWindowsQueryFixture,
  retainUnsettledQueryFixture,
} from "../support/windows/query-fixture.js";

const executeFile = promisify(execFile);
export const windowsX64 =
  process.platform === "win32" && process.arch === "x64";

export async function createWindowsGitFixture(t) {
  const { path: root, cleanup } =
    await createWindowsQueryFixture("agent-runner-git-");
  const hosts = [];
  t.after(async () => {
    try {
      for (const host of hosts) await host.ensureClosed();
    } catch (error) {
      t.diagnostic("Retained fixture with unverified retirement.");
      throw error;
    }
    await cleanup();
  });
  const gitBinary = realpathSync.native(
    process.env.AGENT_RUNNER_TEST_GIT_FOR_WINDOWS ??
      win32.join(process.env.ProgramFiles, "Git", "cmd", "git.exe"),
  );
  await observe(async () => {
    const session = await workspaceInspection.openSession();
    try {
      await session.openDirectory(root);
      await session.openFile(gitBinary);
      await session.verify();
    } finally {
      await session.close();
    }
  });
  const globalConfig = win32.join(root, "global.gitconfig");
  await writeFile(globalConfig, "");
  const env = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(
        ([name]) => !/^(?:GIT_|HOME$|XDG_CONFIG_HOME$|EMAIL$)/iu.test(name),
      ),
    ),
    HOME: root,
    XDG_CONFIG_HOME: win32.join(root, "xdg"),
    GIT_CONFIG_GLOBAL: globalConfig,
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_ATTR_NOSYSTEM: "1",
  };
  const git = async (...args) =>
    (
      await executeFile(gitBinary, args, {
        cwd: root,
        env,
        encoding: "utf8",
        windowsHide: true,
      })
    ).stdout.trim();
  assert.equal(await git("--version"), "git version 2.56.1.windows.2");
  async function createRepository(name, subject) {
    const repositoryPath = win32.join(root, name);
    await git(
      "init",
      "-q",
      "--template=",
      "-b",
      "main",
      "--object-format=sha1",
      "--ref-format=files",
      repositoryPath,
    );
    await git(
      "-C",
      repositoryPath,
      "config",
      "--local",
      "core.autocrlf",
      "true",
    );
    await git(
      "-C",
      repositoryPath,
      "config",
      "--local",
      "core.filemode",
      "false",
    );
    await git(
      "-C",
      repositoryPath,
      "config",
      "--local",
      "core.ignorecase",
      "true",
    );
    await git(
      "-C",
      repositoryPath,
      "config",
      "--local",
      "core.symlinks",
      "false",
    );
    await writeFile(win32.join(repositoryPath, "tracked.txt"), "initial\r\n");
    await git("-C", repositoryPath, "add", "tracked.txt");
    await git(
      "-C",
      repositoryPath,
      "-c",
      "user.name=Fixture User",
      "-c",
      "user.email=fixture@example.com",
      "commit",
      "-qm",
      subject,
    );
    return repositoryPath;
  }
  const repositoryPath = await createRepository(
    "repository",
    "Initial subject",
  );

  // Filesystem anchors and restricted jobs both use the bound Platform host.
  async function observe(
    action,
    beforeRequest = () => {},
    beforeSpawn = () => {},
  ) {
    const first = hosts.length;
    const spawn = childProcess.spawn;
    const mock = t.mock.method(childProcess, "spawn", (file, ...args) => {
      beforeSpawn();
      assert.match(win32.basename(file), /^powershell\.exe$/iu);
      const child = spawn(file, ...args);
      hosts.push(observeNativeHost(child));
      const write = child.stdin.write.bind(child.stdin);
      let bootstrap = true;
      child.stdin.write = (frame, ...rest) => {
        if (bootstrap) {
          bootstrap = false;
          // The Job launch's bootstrap write also contains its initial
          // request. The filesystem host writes its requests separately.
          const request = frame.split("\n")[1];
          if (request?.startsWith("{")) beforeRequest(JSON.parse(request));
        } else if (frame.startsWith("{")) {
          beforeRequest(JSON.parse(frame.split("\n", 1)[0]));
        }
        return write(frame, ...rest);
      };
      return child;
    });
    syncBuiltinESMExports();
    try {
      return await action();
    } catch (cause) {
      retainUnsettledQueryFixture(cause);
      throw cause;
    } finally {
      mock.mock.restore();
      syncBuiltinESMExports();
      for (const host of hosts.slice(first)) {
        assert.ok(
          host.child.exitCode !== null || host.child.signalCode !== null,
          "The native host must retire before the observation settles.",
        );
        await within(host.closed, 5000, "The native host pipes did not close.");
      }
    }
  }

  return {
    env,
    root,
    repositoryPath,
    git,
    gitBinary,
    createRepository,
    observe,
    service: createGitService({
      env,
      gitBinary: win32.join(root, "unavailable.exe"),
    }),
  };
}

export async function initWindowsUnborn(fixture) {
  const projectPath = win32.join(fixture.root, "unborn");
  await fixture.git(
    "init",
    "-q",
    "--template=",
    "-b",
    "main",
    "--object-format=sha1",
    "--ref-format=files",
    projectPath,
  );
  await mkdir(win32.join(projectPath, ".git", "refs", "heads"), {
    recursive: true,
  });
  return projectPath;
}
