import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  access,
  chmod,
  lstat,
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
import { basename, delimiter, dirname, join, parse } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { createClaudeCommandLauncher } from "../../src/agents/claude/command-launcher.js";
import { createClaudeAdapter } from "../../src/agents/claude/index.js";
import {
  COMMAND_LAUNCHER_TOKEN,
  HELP,
  PROJECT_PATH,
  READ_ONLY_TOOLS,
  createFixture,
  directoryCommandArguments,
  directoryWorkspace,
  executeFile,
  hasCode,
  isCommandShell,
  isNativeSandboxProbe,
  isRunnerBoundaryProbe,
  option,
  request,
  turnCalls,
} from "./claude-fixture.js";
import {
  assertGitWorkspaceWriteMounts,
  claudeBubblewrapArguments,
  createFakeBubblewrap,
  createFallbackProject,
  createGitMountFixture,
  effectiveMountTree,
  directSeccompBubblewrap,
  expectedSeccompFilter,
  includesSequence,
  policyFingerprint,
  shellArgument,
} from "./claude-launcher-fixture.js";

async function present(path) {
  try {
    await lstat(path);
    return true;
  } catch (cause) {
    if (cause?.code === "ENOENT") return false;
    throw cause;
  }
}

// The checkout's tracked .claude/skills link to .agents/skills gives a
// deterministic cover alias without fixture writes. The ordinary nearest
// parent passes the canonical nearest-parent check before the nested guard.
async function checkoutCoverAlias(t, name) {
  const root = await realpath(fileURLToPath(new URL("../..", import.meta.url)));
  // A cover inside a Runner-private tree is discarded or refused first.
  if (
    ["/tmp", "/run", "/dev", "/proc"].some(
      (tree) => root === tree || root.startsWith(`${tree}/`),
    )
  ) {
    t.diagnostic(
      "Checkout lies in a Runner-private tree; cover alias omitted.",
    );
    return undefined;
  }
  assert.equal(
    (await lstat(join(root, ".claude/skills"))).isSymbolicLink(),
    true,
  );
  const parent = join(root, ".claude/skills/test-authoring");
  const metadata = await lstat(parent);
  assert.equal(metadata.isDirectory() && !metadata.isSymbolicLink(), true);
  const target = join(parent, name);
  await assert.rejects(lstat(target), { code: "ENOENT" });
  const canonical = join(await realpath(parent), name);
  assert.equal(canonical, join(root, ".agents/skills/test-authoring", name));
  assert.notEqual(target, canonical);
  for (const spelling of [target, canonical])
    assert.equal(spelling.startsWith(`${root}/`), true);
  return { root, target };
}

test("refuses commands that another selected bubblewrap starts", async (t) => {
  const projectPath = await createFallbackProject(t);
  const fake = await createFakeBubblewrap(t);
  const proof = "AGENT_RUNNER_CLAUDE_COMMAND_SHELL_PROOF";
  let checked = false;
  const fixture = createFixture({
    nativeSandbox: "nested-denied",
    executeCommandShell: executeFile,
    env: {
      ...process.env,
      ANTHROPIC_API_KEY: "provider-token",
      AGENT_RUNNER_FAKE_BWRAP_LOG: fake.logPath,
      PATH: `${fake.directory}${delimiter}${process.env.PATH ?? ""}`,
    },
    async handle({ call }) {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) return;
      const shell = call.options.env.CLAUDE_CODE_SHELL;
      const settings = JSON.parse(option(call.argumentsList, "--settings"));
      assert.deepEqual(
        settings.sandbox.credentials.envVars.find(({ name }) => name === proof),
        { mode: "deny", name: proof },
      );
      const marker = join(fake.directory, "command-ran");
      const payload = `printf ran > '${marker}'`;
      // A higher policy tier, such as server-managed settings, may name
      // another bubblewrap; Claude still removes the proof inside it.
      const { [proof]: _proof, ...bypassed } = call.options.env;
      await assert.rejects(
        executeFile(shell, ["-c", payload], { env: bypassed }),
        { code: 125 },
      );
      await assert.rejects(access(marker), { code: "ENOENT" });
      // Claude's unsandboxed shell use keeps the proof.
      await executeFile(shell, ["-c", "exit 0"], { env: call.options.env });
      // The authenticated launcher restores it after Claude's removal.
      const argumentsList = claudeBubblewrapArguments({
        access: "workspace-write",
        payload,
        projectPath,
      }).map((value) => (value === "/bin/sh" ? shell : value));
      argumentsList.splice(2, 0, "--unsetenv", proof);
      await executeFile(call.commandLauncherPath, argumentsList, {
        env: {
          ...call.options.env,
          AGENT_RUNNER_FAKE_BWRAP_EXECUTE_PAYLOAD: "1",
        },
      });
      assert.equal(await readFile(marker, "utf8"), "ran");
      checked = true;
    },
  });
  await fixture.adapter.run(
    request({ cwd: projectPath, access: "workspace-write" }),
  );
  assert.equal(checked, true);
});

test("preserves Git mount ordering and rejects unsafe mount compositions", async (t) => {
  const mounts = await createGitMountFixture(t);
  const { root, project, nested, selected, control, notes, source } = mounts;
  // The rejected compositions show that the model catches both failures: an
  // earlier nested restriction hidden by the grant left its ancestor movable,
  // and a later ancestor pin made the selected file writable again.
  const rejectedHidden = effectiveMountTree([
    ...["--ro-bind", "/", "/", "--ro-bind", nested, nested],
    ...["--bind", project, project, "--ro-bind", control, control, "--"],
  ]);
  assert.equal(rejectedHidden.replaceable(control, project), true);
  const rejectedOrder = effectiveMountTree([
    ...["--ro-bind", "/", "/", "--bind", project, project],
    ...["--ro-bind", selected, selected, "--bind", nested, nested, "--"],
  ]);
  assert.equal(rejectedOrder.hostWritable(selected), true);

  for (const native of [true, false]) {
    await mounts.runTurn(
      { native, access: "workspace-write" },
      async ({ launch, producer }) => {
        const hidden = await mounts.launchTree(
          launch,
          producer({ before: ["--ro-bind", nested, nested] }),
        );
        assertGitWorkspaceWriteMounts(hidden, mounts);
        assert.deepEqual(hidden.covering(notes), {
          destination: nested,
          source: nested,
          writable: false,
        });

        // A later read-only ancestor no longer hides an earlier file mask.
        const masked = await mounts.launchTree(
          launch,
          producer({
            before: ["--ro-bind", "/dev/null", notes],
            after: ["--ro-bind", nested, nested],
          }),
        );
        assertGitWorkspaceWriteMounts(masked, mounts);
        assert.equal(masked.covering(notes).source, "/dev/null");
        assert.equal(masked.hostWritable(notes), false);

        const accepted = await mounts.readLog();
        const rejected = async (args, name) => {
          await assert.rejects(launch(args), { code: 125 }, name);
          assert.equal(await mounts.readLog(), accepted, name);
        };
        const link = join(project, "src", ".bashrc");
        await symlink("module.js", link);
        try {
          await rejected(producer(), "symlinked control");
        } finally {
          await rm(link);
        }
        await rejected(
          producer({ after: ["--ro-bind", root, root] }),
          "enclosing bind",
        );
        await rejected(
          producer({ before: ["--tmpfs", join(project, "src")] }),
          "hidden tmpfs",
        );
        await rejected(
          producer({ after: ["--tmpfs", nested] }),
          "tmpfs over protections",
        );
        await rejected(
          producer({
            before: ["--ro-bind", "/dev/null", notes],
            after: ["--ro-bind", notes, notes],
          }),
          "bind over a file mask",
        );
        await rejected(
          producer({
            after: [
              "--ro-bind",
              "/dev/null",
              source,
              "--bind",
              join(project, "src"),
              join(project, "src"),
            ],
          }),
          "writable bind over a restriction",
        );
        if (native) {
          for (const operation of ["--dir", "--tmpfs", "--dev", "--proc"]) {
            const args = claudeBubblewrapArguments({
              projectPath: project,
              access: "workspace-write",
              payload: "inspect",
            });
            args.splice(
              args.indexOf("--"),
              0,
              operation,
              join(project, "absent-mount-target"),
            );
            await rejected(args, operation);
          }
        }
      },
    );
  }
  assert.equal((await mounts.readLog()).trim().split("\n").length, 4);
});

test("rejects unauthenticated and invalid fallback arguments before execution", async (t) => {
  // Keep the enclosing mask distinct from permitted system mounts such as /tmp.
  const projectRoot = await mkdtemp(join(tmpdir(), "claude-fallback-root-"));
  t.after(() => rm(projectRoot, { force: true, recursive: true }));
  const projectPath = await createFallbackProject(t, projectRoot);
  const maskFile = join(projectPath, "README.md");
  const maskAlias = join(projectPath, "readme-alias");
  await symlink(maskFile, maskAlias);
  const fakeBubblewrap = await createFakeBubblewrap(t);
  // Owner-only and empty, but outside every turn's private TMPDIR.
  const ambientMaskPath = await mkdtemp(join(tmpdir(), "claude-empty-"));
  await chmod(ambientMaskPath, 0o700);
  const markerDirectory = await mkdtemp(
    join(tmpdir(), "agent-runner-claude-rejected-command-"),
  );
  const outsideDirectory = await mkdtemp(
    join(tmpdir(), "agent-runner-claude-outside-"),
  );
  // A uniquely named root child that is never created.
  const missingTmpfsTarget = join(
    "/",
    `agent-runner-missing-tmpfs-${basename(outsideDirectory)}`,
  );
  const nestedTmpfsTarget = join("/etc", basename(missingTmpfsTarget));
  const coverAlias = await checkoutCoverAlias(t, basename(missingTmpfsTarget));
  t.after(() => rm(ambientMaskPath, { force: true, recursive: true }));
  t.after(() => rm(markerDirectory, { force: true, recursive: true }));
  t.after(() => rm(outsideDirectory, { force: true, recursive: true }));
  // Claude self-binds its temporary directory after the read-only root.
  const temporaryBind = (argumentsList, path) =>
    argumentsList.splice(
      argumentsList.indexOf("--ro-bind") + 3,
      0,
      "--bind",
      path,
      path,
    );
  const cases = [
    {
      name: "unauthenticated",
      transform({ environment }) {
        delete environment[COMMAND_LAUNCHER_TOKEN];
      },
    },
    {
      access: "workspace-write",
      name: "relative-optional-mask",
      stage: "projection",
      transform({ argumentsList }) {
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--ro-bind",
          "/dev/null",
          ".mcp.json",
        );
      },
    },
    {
      access: "workspace-write",
      name: "unknown-absent-mask",
      transform({ argumentsList }) {
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--ro-bind",
          "/dev/null",
          `${PROJECT_PATH}/unknown-optional-mask`,
        );
      },
    },
    {
      name: "writable-root",
      transform({ argumentsList }) {
        argumentsList[argumentsList.indexOf("--ro-bind")] = "--bind";
      },
    },
    {
      access: "workspace-write",
      name: "missing-read-only-root",
      stage: "mount_root",
      transform({ argumentsList }) {
        argumentsList.splice(
          argumentsList.indexOf("--ro-bind") + 1,
          2,
          "/etc",
          "/etc",
        );
      },
    },
    {
      name: "conflicting-environment",
      transform({ argumentsList }) {
        argumentsList.splice(4, 0, "--unsetenv", "ANTHROPIC_API_KEY");
      },
    },
    {
      name: "protected-environment-assignment",
      transform({ argumentsList }) {
        argumentsList[2] = "--setenv";
        argumentsList.splice(4, 0, "restored-provider-token");
      },
    },
    {
      name: "native-seccomp-dispatch",
      transform({ argumentsList }) {
        argumentsList.splice(2, 0, "--setenv", "ARGV0", "apply-seccomp");
      },
    },
    {
      name: "unsupported-option",
      transform({ argumentsList }) {
        argumentsList[argumentsList.indexOf("--unshare-net")] = "--share-net";
      },
    },
    {
      name: "missing-user-namespace",
      transform({ argumentsList }) {
        argumentsList.splice(argumentsList.indexOf("--unshare-user"), 1);
      },
    },
    {
      name: "malformed-user-namespace",
      transform({ argumentsList }) {
        argumentsList[argumentsList.indexOf("--unshare-user")] =
          "--unshare-uts";
      },
    },
    {
      name: "duplicate-user-namespace",
      transform({ argumentsList }) {
        const index = argumentsList.indexOf("--unshare-user");
        argumentsList.splice(index, 0, "--unshare-user");
      },
    },
    {
      access: "workspace-write",
      name: "conflicting-workspace-access",
      stage: "projection",
      transform({ argumentsList }) {
        const workspaceParent = parse(projectPath).dir;
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--ro-bind",
          workspaceParent,
          workspaceParent,
        );
      },
    },
    {
      access: "workspace-write",
      name: "unexpected-outside-write",
      stage: "projection",
      transform({ argumentsList }) {
        const workspaceParent = parse(projectPath).dir;
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--bind",
          workspaceParent,
          workspaceParent,
        );
      },
    },
    {
      name: "write-in-read-only-turn",
      stage: "grammar_mounts",
      transform({ argumentsList }) {
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--bind",
          maskFile,
          maskFile,
        );
      },
    },
    {
      access: "workspace-write",
      name: "weakened-workspace-mask",
      stage: "projection",
      transform({ argumentsList }) {
        const maskedPath = `${projectPath}/package.json`;
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--bind",
          maskedPath,
          maskedPath,
        );
      },
    },
    {
      access: "workspace-write",
      name: "reexposed-private-mask",
      stage: "projection",
      transform({ argumentsList }) {
        const maskedPath = `${projectPath}/.claude`;
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--ro-bind",
          "/dev/null",
          maskedPath,
        );
      },
    },
    {
      access: "workspace-write",
      name: "reexposed-file-mask",
      stage: "projection",
      transform({ argumentsList }) {
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--ro-bind",
          "/dev/null",
          maskFile,
          "--ro-bind",
          maskFile,
          maskFile,
        );
      },
    },
    {
      access: "workspace-write",
      name: "directory-mask-on-file",
      stage: "mount_dir_mask_on_file",
      transform({ argumentsList, emptyMaskPath }) {
        const sourceIndex = argumentsList.indexOf(emptyMaskPath);
        argumentsList[sourceIndex + 1] = maskFile;
      },
    },
    {
      access: "workspace-write",
      name: "file-mask-on-directory",
      stage: "mount_file_mask_on_dir",
      transform({ argumentsList, emptyMaskPath }) {
        argumentsList[argumentsList.indexOf(emptyMaskPath)] = "/dev/null";
      },
    },
    {
      access: "workspace-write",
      name: "overlapping-file-masks",
      stage: "mount_mask_overlap",
      transform({ argumentsList }) {
        // Projection compares the sources and canonical target. The parser
        // also checks the destination spelling of each otherwise valid mask.
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--ro-bind",
          "/dev/null",
          maskFile,
          "--ro-bind",
          "/dev/null",
          maskAlias,
        );
      },
    },
    {
      access: "workspace-write",
      name: "ambient-empty-mask",
      stage: "mount_mask_source",
      transform({ argumentsList, emptyMaskPath }) {
        argumentsList[argumentsList.indexOf(emptyMaskPath)] = ambientMaskPath;
      },
    },
    {
      name: "private-runtime-rebind",
      transform({ argumentsList }) {
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--ro-bind",
          "/run",
          "/run",
        );
      },
    },
    {
      name: "private-process-rebind",
      transform({ argumentsList }) {
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--ro-bind",
          "/proc/self",
          "/proc/self",
        );
      },
    },
    {
      name: "relocated-read-only-bind",
      transform({ argumentsList }) {
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--ro-bind",
          "/etc",
          projectPath,
        );
      },
    },
    {
      access: "workspace-write",
      name: "tmpfs-on-file",
      stage: "mount_tmpfs_not_directory",
      transform({ argumentsList }) {
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--tmpfs",
          maskFile,
        );
      },
    },
    {
      access: "workspace-write",
      name: "tmpfs-on-missing",
      stage: "mount_tmpfs_out_out",
      transform({ argumentsList }) {
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--tmpfs",
          missingTmpfsTarget,
        );
      },
    },
    ...(coverAlias === undefined
      ? []
      : [
          {
            access: "workspace-write",
            name: "tmpfs-in-tmpfs-through-cover-alias",
            stage: "mount_tmpfs_in_tmpfs",
            transform({ argumentsList }) {
              argumentsList.splice(
                argumentsList.indexOf("--dev"),
                0,
                "--tmpfs",
                coverAlias.root,
                "--tmpfs",
                coverAlias.target,
              );
            },
          },
        ]),
    {
      access: "workspace-write",
      name: "tmpfs-in-tmpfs-after-aliased-mask",
      stage: "mount_tmpfs_in_tmpfs",
      transform({ argumentsList }) {
        // The mask lies in the host-backed workspace, so it does not land.
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--ro-bind",
          "/dev/null",
          maskAlias,
          "--tmpfs",
          "/etc",
          "--tmpfs",
          nestedTmpfsTarget,
        );
      },
    },
    {
      access: "workspace-write",
      name: "tmpfs-in-tmpfs-after-rebind",
      stage: "mount_tmpfs_in_tmpfs",
      transform({ argumentsList }) {
        // The intervening host bind is the effective cover.
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--tmpfs",
          "/etc",
          "--ro-bind",
          "/etc",
          "/etc",
          "--tmpfs",
          nestedTmpfsTarget,
        );
      },
    },
    {
      access: "workspace-write",
      name: "rebind-over-nested-tmpfs",
      stage: "mount_tmpfs_in_tmpfs",
      transform({ argumentsList }) {
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--tmpfs",
          "/etc",
          "--tmpfs",
          nestedTmpfsTarget,
          "--ro-bind",
          "/etc",
          "/etc",
        );
      },
    },
    {
      name: "aliased-mask-after-nested-tmpfs",
      stage: "mount_tmpfs_in_tmpfs",
      transform({ argumentsList }) {
        // Only the later-placement guard refuses this unlanded mask.
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--tmpfs",
          "/etc",
          "--tmpfs",
          nestedTmpfsTarget,
          "--ro-bind",
          "/dev/null",
          maskAlias,
        );
      },
    },
    ...[
      ["missing-operand", ["--tmpfs", "/etc", "--remount-ro"], "projection"],
      ["non-normalized", ["--tmpfs", "/etc", "--remount-ro", "/etc/"]],
      ["unmatched", ["--remount-ro", "/etc"]],
      ...(coverAlias === undefined
        ? []
        : [
            [
              "aliased",
              [
                "--tmpfs",
                coverAlias.root,
                "--tmpfs",
                dirname(coverAlias.target),
                "--remount-ro",
                dirname(coverAlias.target),
              ],
            ],
          ]),
      [
        "discarded",
        [
          "--tmpfs",
          "/etc",
          "--tmpfs",
          nestedTmpfsTarget,
          "--remount-ro",
          nestedTmpfsTarget,
        ],
      ],
      [
        "rebound",
        [
          "--tmpfs",
          "/etc",
          "--ro-bind",
          "/etc",
          "/etc",
          "--remount-ro",
          "/etc",
        ],
      ],
      [
        "unproved-placement",
        [
          "--ro-bind",
          "/dev/null",
          maskAlias,
          "--tmpfs",
          "/etc",
          "--remount-ro",
          "/etc",
        ],
      ],
      [
        "repeated",
        ["--tmpfs", "/etc", "--remount-ro", "/etc", "--remount-ro", "/etc"],
      ],
    ].map(([kind, suffix, stage = "grammar_mounts"]) => ({
      name: `remount-${kind}`,
      stage,
      transform({ argumentsList }) {
        argumentsList.splice(argumentsList.indexOf("--dev"), 0, ...suffix);
      },
    })),
    {
      access: "workspace-write",
      name: "remount-before-workspace-mount",
      stage: "projection",
      transform({ argumentsList }) {
        const path = join(projectPath, "package.json");
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--tmpfs",
          "/etc",
          "--remount-ro",
          "/etc",
          "--ro-bind",
          path,
          path,
        );
      },
    },
    {
      access: "workspace-write",
      name: "remount-before-discarded-preparation-bind",
      stage: "projection",
      transform({ argumentsList }) {
        const preparation = argumentsList.findIndex(
          (argument, index) =>
            argument === "--ro-bind" &&
            argumentsList[index + 1] === projectPath &&
            argumentsList[index + 2] === projectPath,
        );
        assert.ok(preparation >= 0);
        const bind = argumentsList.splice(preparation, 3);
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--tmpfs",
          "/etc",
          "--remount-ro",
          "/etc",
          ...bind,
        );
      },
    },
    {
      access: "workspace-write",
      name: "tmpfs-in-device-tree",
      stage: "mount_tmpfs_priv_priv",
      transform({ argumentsList }) {
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--tmpfs",
          join("/dev", basename(missingTmpfsTarget)),
        );
      },
    },
    {
      access: "workspace-write",
      name: "tmpfs-through-private-alias",
      stage: "mount_tmpfs_priv_out",
      async transform({ argumentsList, environment }) {
        // The missing leaf lies beneath the real /etc reached through the alias.
        const alias = join(environment.TMPDIR, "claude-alias");
        await symlink("/", alias);
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--tmpfs",
          join(alias, "etc", basename(missingTmpfsTarget)),
        );
      },
    },
    {
      access: "workspace-write",
      name: "tmpfs-through-protected-alias",
      stage: "mount_tmpfs_priv_prot",
      async transform({ argumentsList, environment }) {
        // The canonical target lies in the workspace, so it is not discarded.
        const alias = join(environment.TMPDIR, "claude-project");
        await symlink(projectRoot, alias);
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--tmpfs",
          join(alias, basename(projectPath), basename(missingTmpfsTarget)),
        );
      },
    },
    {
      access: "workspace-write",
      name: "workspace-enclosing-tmpfs",
      stage: "mount_tmpfs_overlap",
      transform({ argumentsList }) {
        // An enclosing mount before the workspace grant survives projection.
        argumentsList.splice(
          argumentsList.indexOf("--ro-bind") + 3,
          0,
          "--tmpfs",
          parse(projectPath).dir,
        );
      },
    },
    {
      name: "extra-payload-argument",
      transform({ argumentsList }) {
        argumentsList.push("unsupported");
      },
    },
    {
      name: "substituted-temporary-bind",
      async transform({ argumentsList, environment }) {
        const path = join(environment.TMPDIR, "claude-substituted");
        await symlink(outsideDirectory, path);
        temporaryBind(argumentsList, path);
      },
    },
    {
      access: "workspace-write",
      name: "non-directory-temporary-bind",
      stage: "mount_tmp_open",
      async transform({ argumentsList, environment }) {
        const path = join(environment.TMPDIR, "claude-file");
        await writeFile(path, "", { mode: 0o600 });
        temporaryBind(argumentsList, path);
      },
    },
  ];
  let accessMode;
  let representativeError;
  let batchError;
  let initialProbes;
  const fixture = createFixture({
    env: {
      ...process.env,
      AGENT_RUNNER_FAKE_BWRAP_LOG: fakeBubblewrap.logPath,
      ANTHROPIC_API_KEY: "provider-token",
      PATH: `${fakeBubblewrap.directory}${delimiter}${process.env.PATH ?? ""}`,
    },
    executeFallbackLauncher: true,
    async handle({ call }) {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) return;
      const managedSettings = JSON.parse(
        option(call.argumentsList, "--managed-settings"),
      );
      const batch = cases.filter(
        (current) => (current.access ?? "read-only") === accessMode,
      );
      let firstRefusal;
      try {
        for (const current of batch) {
          const markerPath = join(markerDirectory, current.name);
          const emptyMaskPath = await mkdtemp(
            join(call.options.env.TMPDIR, "claude-empty-"),
          );
          await chmod(emptyMaskPath, 0o700);
          const argumentsList = claudeBubblewrapArguments({
            projectPath,
            access: accessMode,
            emptyMaskPath,
            payload: `printf executed > ${shellArgument(markerPath)}`,
          });
          const environment = {
            ...call.options.env,
            AGENT_RUNNER_FAKE_BWRAP_EXECUTE_PAYLOAD: "1",
          };
          await current.transform({
            argumentsList,
            environment,
            emptyMaskPath,
          });
          await assert.rejects(
            executeFile(managedSettings.sandbox.bwrapPath, argumentsList, {
              encoding: "utf8",
              env: environment,
              timeout: 10_000,
            }),
            (error) => {
              assert.equal(error.code, 125, current.name);
              if (current.stage !== undefined) {
                assert.equal(
                  error.stderr,
                  `agent-runner-claude-command: refused stage=${current.stage}\n`,
                  current.name,
                );
              }
              firstRefusal ??= error;
              return true;
            },
          );
          await assert.rejects(readFile(markerPath), { code: "ENOENT" });
          assert.equal(
            await readFile(fakeBubblewrap.logPath, "utf8"),
            initialProbes,
            current.name,
          );
        }
      } catch (cause) {
        batchError = cause;
        throw cause;
      }
      // Exercise the adapter's rejection with the first refusal per access.
      representativeError = firstRefusal;
      throw representativeError;
    },
    nativeSandbox: "nested-denied",
  });

  assert.equal((await fixture.adapter.probe()).readOnly, true);
  initialProbes = await readFile(fakeBubblewrap.logPath, "utf8");
  assert.equal(initialProbes.trim().split("\n").length, 3);
  for (accessMode of ["read-only", "workspace-write"]) {
    representativeError = undefined;
    await assert.rejects(
      fixture.adapter.run(request({ cwd: projectPath, access: accessMode })),
      (error) => {
        if (batchError !== undefined) throw batchError;
        assert.ok(representativeError, accessMode);
        return hasCode("ERR_CLAUDE_PROCESS_INTERRUPTED")(error);
      },
    );
  }
  assert.equal(await readFile(fakeBubblewrap.logPath, "utf8"), initialProbes);
});

test("discards a missing tmpfs nested in its still-effective accepted tmpfs", async (t) => {
  const projectPath = await createFallbackProject(t, await realpath(tmpdir()));
  const maskAlias = join(projectPath, "readme-alias");
  await symlink(join(projectPath, "README.md"), maskAlias);
  const fakeBubblewrap = await createFakeBubblewrap(t);
  const markerDirectory = await mkdtemp(
    join(tmpdir(), "agent-runner-claude-nested-command-"),
  );
  t.after(() => rm(markerDirectory, { force: true, recursive: true }));
  const markerPath = join(markerDirectory, "marker");
  const nestedTarget = join("/etc", `agent-runner-nested-${randomUUID()}`);
  const coverAlias = await checkoutCoverAlias(t, basename(nestedTarget));
  const claudeDirectoryPresent = await present("/tmp/claude");
  // Each refusal row's vector without its nested target reaches bubblewrap,
  // so only the nested guard refuses that row.
  const runs = {
    "workspace-write": {
      nested: ["--tmpfs", "/etc", "--tmpfs", nestedTarget],
      plain: ["--tmpfs", "/etc"],
      remounted: [
        "--tmpfs",
        "/etc",
        "--tmpfs",
        "/usr/share",
        "--remount-ro",
        "/usr/share",
        "--remount-ro",
        "/etc",
      ],
      aliasedMask: ["--ro-bind", "/dev/null", maskAlias, "--tmpfs", "/etc"],
      rebind: ["--tmpfs", "/etc", "--ro-bind", "/etc", "/etc"],
      ...(coverAlias === undefined
        ? {}
        : { cover: ["--tmpfs", coverAlias.root] }),
    },
    "read-only": {
      maskAfter: ["--tmpfs", "/etc", "--ro-bind", "/dev/null", maskAlias],
    },
  };
  const vectors = {};
  let currentAccess;
  const fixture = createFixture({
    env: {
      ...process.env,
      AGENT_RUNNER_FAKE_BWRAP_LOG: fakeBubblewrap.logPath,
      ANTHROPIC_API_KEY: "provider-token",
      PATH: `${fakeBubblewrap.directory}${delimiter}${process.env.PATH ?? ""}`,
    },
    async handle({ call }) {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) return;
      const emptyMaskPath = await mkdtemp(
        join(call.options.env.TMPDIR, "claude-empty-"),
      );
      await chmod(emptyMaskPath, 0o700);
      for (const [name, mounts] of Object.entries(runs[currentAccess])) {
        const argumentsList = claudeBubblewrapArguments({
          access: currentAccess,
          emptyMaskPath,
          payload: `printf executed > '${markerPath}'`,
          projectPath,
        });
        argumentsList.splice(argumentsList.indexOf("--dev"), 0, ...mounts);
        await executeFile(call.commandLauncherPath, argumentsList, {
          env: {
            ...call.options.env,
            AGENT_RUNNER_FAKE_BWRAP_EXECUTE_PAYLOAD: "1",
          },
        });
        assert.equal(await readFile(markerPath, "utf8"), "executed", name);
        await rm(markerPath);
        vectors[name] = JSON.parse(
          (await readFile(fakeBubblewrap.logPath, "utf8"))
            .trim()
            .split("\n")
            .at(-1),
        );
      }
    },
    nativeSandbox: "nested-denied",
  });

  for (currentAccess of Object.keys(runs)) {
    await fixture.adapter.run(
      request({ cwd: projectPath, access: currentAccess }),
    );
  }
  assert.deepEqual(
    Object.keys(vectors),
    Object.values(runs).flatMap((mounts) => Object.keys(mounts)),
  );
  assert.deepEqual(vectors.nested, vectors.plain);
  assert.ok(
    includesSequence(vectors.remounted, [
      ...runs["workspace-write"].remounted,
      "--dev",
      "/dev",
      "--unshare-pid",
      "--unshare-user",
      "--as-pid-1",
      "--cap-drop",
      "ALL",
      "--proc",
      "/proc",
    ]),
  );
  await assert.rejects(lstat(nestedTarget), { code: "ENOENT" });
  assert.equal(await present("/tmp/claude"), claudeDirectoryPresent);
});

test(
  "keeps a discarded nested tmpfs empty and writable through direct bubblewrap",
  { skip: process.platform !== "linux" },
  async (t) => {
    const bubblewrapBinary = await directSeccompBubblewrap();
    if (bubblewrapBinary === undefined) {
      t.skip("Bubblewrap with direct seccomp support is required.");
      return;
    }
    const projectPath = await realpath(
      await mkdtemp(join(tmpdir(), "agent-runner-claude-nested-project-")),
    );
    t.after(() => rm(projectPath, { force: true, recursive: true }));
    const gitDirectory = join(projectPath, ".git");
    await mkdir(gitDirectory);
    const directory = await realpath(
      await mkdtemp(join(tmpdir(), "agent-runner-claude-nested-")),
    );
    t.after(() => rm(directory, { force: true, recursive: true }));
    const hostEntry = "/etc/passwd";
    assert.ok((await stat(hostEntry)).isFile());
    const nestedTarget = join("/etc", `agent-runner-nested-${randomUUID()}`);
    const nestedFile = join(nestedTarget, "file");
    const claudeDirectoryPresent = await present("/tmp/claude");
    const launcher = await createClaudeCommandLauncher({
      access: "read-only",
      bubblewrapBinary,
      cwd: projectPath,
      directory,
      environment: process.env,
      gitDirectories: [gitDirectory],
      unsetEnvironmentNames: [],
    });
    const payload = [
      `test ! -e ${shellArgument(hostEntry)} || exit 21`,
      `test ! -e ${shellArgument(nestedTarget)} || exit 22`,
      `mkdir ${shellArgument(nestedTarget)} || exit 23`,
      `printf 'written\\n' > ${shellArgument(nestedFile)} || exit 24`,
      `IFS= read -r value < ${shellArgument(nestedFile)} || exit 25`,
      `test "$value" = written || exit 26`,
    ].join("; ");
    let outcome;
    try {
      outcome = spawnSync(
        launcher.path,
        [
          "--new-session",
          "--die-with-parent",
          "--unshare-net",
          "--ro-bind",
          "/",
          "/",
          "--ro-bind",
          projectPath,
          projectPath,
          "--ro-bind",
          gitDirectory,
          gitDirectory,
          "--tmpfs",
          "/etc",
          "--tmpfs",
          nestedTarget,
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
          env: launcher.environment(process.env),
          timeout: 10_000,
        },
      );
    } finally {
      await launcher.remove();
    }
    assert.equal(outcome.error, undefined);
    assert.equal(outcome.status, 0, outcome.stderr);
    for (const path of [nestedTarget, nestedFile])
      await assert.rejects(lstat(path), { code: "ENOENT" });
    assert.equal(await present("/tmp/claude"), claudeDirectoryPresent);
  },
);

test("serializes every supported fallback seccomp instruction", async (t) => {
  const fakeBubblewrap = await createFakeBubblewrap(t);
  for (const architecture of ["x64", "arm64"]) {
    const fixture = createFixture({
      architecture,
      env: {
        ...process.env,
        AGENT_RUNNER_FAKE_BWRAP_LOG: fakeBubblewrap.logPath,
        PATH: `${fakeBubblewrap.directory}${delimiter}${process.env.PATH ?? ""}`,
      },
      executeFallbackLauncher: true,
      nativeSandbox: "nested-denied",
    });
    const capabilities = await fixture.adapter.probe();
    assert.equal(
      capabilities.policyReceipt.fingerprint,
      policyFingerprint(
        "claude-command-boundary-v15",
        {
          "read-only": "runner-boundary",
          "workspace-write": "runner-boundary",
          "local-commit": "runner-boundary",
        },
        capabilities.version,
        architecture,
      ),
    );
  }
  const filters = (await readFile(fakeBubblewrap.filterLogPath, "utf8"))
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.equal(filters.length, 6);
  for (const [index, filter] of filters.entries()) {
    const architecture = index < 3 ? "x64" : "arm64";
    assert.deepEqual(
      Buffer.from(filter.base64, "base64"),
      expectedSeccompFilter(architecture),
    );
  }
});

test("fails closed before bubblewrap when the direct filter is tampered", async (t) => {
  const fakeBubblewrap = await createFakeBubblewrap(t);
  const fixture = createFixture({
    architecture: "x64",
    env: {
      ...process.env,
      AGENT_RUNNER_FAKE_BWRAP_LOG: fakeBubblewrap.logPath,
      PATH: `${fakeBubblewrap.directory}${delimiter}${process.env.PATH ?? ""}`,
    },
    handle: async ({ call }) => {
      if (!isRunnerBoundaryProbe(call)) return;
      const launcherDirectory = parse(call.file).dir;
      await chmod(launcherDirectory, 0o700);
      await chmod(call.file, 0o700);
      const source = await readFile(call.file, "utf8");
      const changed = source.replace(
        "    fsyncSync(writeDescriptor);\n",
        "    writeSync(writeDescriptor, Buffer.from([expectedFilter[0] ^ 0xff]), 0, 1, 0);\n" +
          "    fsyncSync(writeDescriptor);\n",
      );
      assert.notEqual(changed, source);
      await writeFile(call.file, changed);
      await chmod(call.file, 0o500);
      await chmod(launcherDirectory, 0o500);
      return executeFile(call.file, call.argumentsList, {
        ...call.options,
        env: { ...call.options.env, PATH: "" },
      });
    },
    nativeSandbox: "nested-denied",
  });

  const capabilities = await fixture.adapter.probe();
  assert.deepEqual(capabilities.policyReceipt.supportedAccess, []);
  await assert.rejects(readFile(fakeBubblewrap.logPath), { code: "ENOENT" });
});

test("fails closed when bubblewrap rejects direct seccomp setup", async (t) => {
  const fakeBubblewrap = await createFakeBubblewrap(t);
  const fixture = createFixture({
    architecture: "x64",
    env: {
      ...process.env,
      AGENT_RUNNER_FAKE_BWRAP_LOG: fakeBubblewrap.logPath,
      AGENT_RUNNER_FAKE_BWRAP_REJECT_SECCOMP: "1",
      PATH: `${fakeBubblewrap.directory}${delimiter}${process.env.PATH ?? ""}`,
    },
    executeFallbackLauncher: true,
    nativeSandbox: "nested-denied",
  });

  const capabilities = await fixture.adapter.probe();
  assert.deepEqual(capabilities.policyReceipt.supportedAccess, []);
  const invocations = (await readFile(fakeBubblewrap.logPath, "utf8"))
    .trim()
    .split("\n");
  assert.equal(invocations.length, 3);
});

test(
  "runs read-only inspection and denies mutations through direct bubblewrap seccomp",
  { skip: process.platform !== "linux" },
  async (t) => {
    const bubblewrapBinary = await directSeccompBubblewrap();
    if (bubblewrapBinary === undefined) {
      t.skip("Bubblewrap with direct seccomp support is required.");
      return;
    }

    let fallbackProbeCount = 0;
    let realProbeCount = 0;
    const execute = async (file, argumentsList, options) => {
      const call = { file, argumentsList, options };
      if (isCommandShell(file)) {
        return executeFile(file, argumentsList, options);
      }
      if (file === process.execPath && argumentsList.at(-1) === "--version") {
        return { stdout: "2.1.233 (Claude Code)\n", stderr: "" };
      }
      if (file === process.execPath && argumentsList[0] === "--help") {
        return { stdout: HELP, stderr: "" };
      }
      if (file === "socat") {
        return { stdout: "socat version 1.8", stderr: "" };
      }
      if (file === "git") {
        return executeFile(file, argumentsList, options);
      }
      if (isNativeSandboxProbe(call)) {
        const error = new Error("Claude isolation probe failed.");
        error.stderr =
          "apply-seccomp: write /proc/self/setgroups (nested userns is " +
          "capability-restricted; caller must provide CAP_SYS_ADMIN) " +
          "Permission denied";
        throw error;
      }
      if (isRunnerBoundaryProbe(call)) {
        fallbackProbeCount += 1;
        // Real syscalls confirm compound Git inspection and Git mutation
        // denial under both accesses, read-only denial, and writable source
        // changes beside a pinned nested control.
        if (realProbeCount < 2) {
          realProbeCount += 1;
          return executeFile(file, argumentsList, options);
        }
        return { stdout: "agent-runner-claude-isolation-ok", stderr: "" };
      }
      if (file === "bwrap") {
        return { stdout: "agent-runner-claude-commit-ok", stderr: "" };
      }
      throw new Error(`Unexpected command: ${file} ${argumentsList.join(" ")}`);
    };
    const adapter = createClaudeAdapter({
      claudeBinary: process.execPath,
      env: {
        ...process.env,
        PATH: `${dirname(bubblewrapBinary)}${delimiter}${process.env.PATH ?? ""}`,
      },
      execute,
      platform: "linux",
    });

    const capabilities = await adapter.probe();
    assert.equal(capabilities.readOnly, true);
    assert.equal(capabilities.workspaceWrite, true);
    assert.equal(fallbackProbeCount, 3);
    assert.equal(realProbeCount, 2);
  },
);

test("projects native and fallback directory commands onto declared outputs only", async (t) => {
  const directory = await directoryWorkspace(t);
  const metadata = join(directory.root, "metadata");
  const shared = join(directory.root, "shared");
  const pointer = join(directory.cwd, "nested", ".git");
  await mkdir(dirname(pointer));
  await mkdir(metadata);
  await mkdir(shared);
  await writeFile(pointer, `gitdir: ${metadata}\n`);
  await writeFile(join(metadata, "commondir"), `${shared}\n`);
  await writeFile(join(shared, "config"), "Control.\n");
  for (const nativeSandbox of [true, "nested-denied"]) {
    const fake = await createFakeBubblewrap(t);
    const native = nativeSandbox === true;
    const privateWrites = [];
    for (const access of ["read-only", "workspace-write"]) {
      let launcherError;
      const fixture = createFixture({
        nativeSandbox,
        env: {
          ...process.env,
          ANTHROPIC_API_KEY: "provider-token",
          CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR: "0",
          CLAUDE_CODE_DISABLE_BACKGROUND_TASKS: "0",
          AGENT_RUNNER_FAKE_BWRAP_NATIVE: native ? "1" : "0",
          AGENT_RUNNER_FAKE_BWRAP_LOG: fake.logPath,
          PATH: `${fake.directory}${delimiter}${process.env.PATH ?? ""}`,
        },
        async handle({ call }) {
          if (call.file !== "claude" || !call.argumentsList.includes("-p"))
            return;
          try {
            assert.equal(call.options.env.ANTHROPIC_API_KEY, "provider-token");
            assert.equal(
              option(call.argumentsList, "--tools"),
              READ_ONLY_TOOLS,
            );
            const settings = JSON.parse(
              option(call.argumentsList, "--settings"),
            );
            for (const name of [
              "CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR",
              "CLAUDE_CODE_DISABLE_BACKGROUND_TASKS",
            ]) {
              assert.equal(call.options.env[name], "1");
              assert.equal(settings.env[name], "1");
            }
            assert.deepEqual(settings.sandbox.filesystem.allowWrite, []);
            assert.ok(
              settings.sandbox.filesystem.denyWrite.includes(directory.source),
            );
            const args = directoryCommandArguments(directory, native);
            // Claude's own temporary bind stays inside the private allocation.
            const privateWrite = join(call.options.env.TMPDIR, "claude-temp");
            privateWrites.push(privateWrite);
            args.splice(
              args.indexOf("--dev"),
              0,
              "--bind",
              privateWrite,
              privateWrite,
            );
            const runLauncher = (argumentsList) =>
              executeFile(call.commandLauncherPath, argumentsList, {
                env: call.options.env,
                encoding: "utf8",
                timeout: 10_000,
              });
            // Write access comes from the declared outputs at the reservation,
            // never from a whole-workspace grant.
            await runLauncher(args);
            for (const forbidden of [
              directory.input,
              directory.source,
              directory.control,
              metadata,
              directory.root,
            ]) {
              const forged = [...args];
              forged.splice(
                forged.indexOf("--dev"),
                0,
                "--bind",
                forbidden,
                forbidden,
              );
              await assert.rejects(runLauncher(forged), { code: 125 });
            }
            if (access === "workspace-write") {
              // A missing reservation, even replaced by a whole-workspace
              // grant, is refused before bubblewrap starts.
              const log = await readFile(fake.logPath, "utf8");
              const reservation = args.indexOf(directory.cwd) - 1;
              for (const unreserved of [
                args.toSpliced(reservation, 3),
                args.toSpliced(reservation, 1, "--bind"),
              ])
                await assert.rejects(runLauncher(unreserved), { code: 125 });
              assert.equal(await readFile(fake.logPath, "utf8"), log);
              const held = join(directory.root, "original-output");
              await rename(directory.output, held);
              await mkdir(directory.output);
              await assert.rejects(runLauncher(args), { code: 125 });
              await rm(held, { recursive: true });
              await writeFile(
                join(directory.output, "result.md"),
                "Written.\n",
              );
            }
          } catch (cause) {
            launcherError = cause;
            throw cause;
          }
        },
      });
      await fixture.adapter
        .run(
          request({
            cwd: directory.cwd,
            access,
            workspacePolicy: directory.workspacePolicy,
          }),
        )
        .catch((cause) => {
          throw launcherError ?? cause;
        });
      const turn = turnCalls(fixture)[0];
      await assert.rejects(stat(turn.commandLauncherPath), { code: "ENOENT" });
      assert.equal(
        fixture.calls.some(({ file }) => file === "git"),
        false,
      );
    }
    const boundaries = (await readFile(fake.logPath, "utf8"))
      .trim()
      .split("\n")
      .map(JSON.parse);
    assert.equal(boundaries.length, 2);
    for (const [index, args] of boundaries.entries()) {
      const writes = args.flatMap((arg, i) =>
        arg === "--bind" ? [args.slice(i + 1, i + 3)] : [],
      );
      // The fallback discards private mounts with its replaced runtime trees.
      assert.deepEqual(writes, [
        ...(index === 0 ? [] : [[directory.output, directory.output]]),
        ...(native ? [[privateWrites[index], privateWrites[index]]] : []),
      ]);
      assert.ok(
        includesSequence(args, ["--ro-bind", directory.cwd, directory.cwd]),
      );
      assert.ok(
        includesSequence(args, [
          "--ro-bind",
          directory.control,
          directory.control,
        ]),
      );
      assert.ok(
        includesSequence(args, [
          "--ro-bind",
          directory.source,
          directory.source,
        ]),
      );
      for (const control of [pointer, metadata, shared])
        assert.ok(includesSequence(args, ["--ro-bind", control, control]));
      const maskTarget = join(directory.control, "settings.json");
      assert.ok(includesSequence(args, ["--ro-bind", "/dev/null", maskTarget]));
      assert.ok(args.lastIndexOf(directory.control) < args.indexOf(maskTarget));
      assert.ok(includesSequence(args, ["--setenv", "HOME"]));
      if (!native) {
        assert.ok(includesSequence(args, ["--seccomp", "3"]));
        assert.ok(includesSequence(args, ["--unshare-net"]));
      }
    }
  }
});
