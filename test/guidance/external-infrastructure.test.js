import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  lstat,
  mkdir,
  readFile,
  readdir,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { dirname, join, relative } from "node:path";
import test from "node:test";

import { createRunStore, MAX_GUIDANCE_BYTES } from "../../src/index.js";
import { externalFixture } from "./support/external.js";
import { executeFile, fixture } from "./support/index.js";

const hash = (content) => createHash("sha256").update(content).digest("hex");
const noGit = {
  inspectPath() {
    assert.fail(
      "External or ordinary guidance needs no target Git inspection.",
    );
  },
};

test("selected external guidance reads complete documents and publishes without target or Git-control writes", async (t) => {
  for (const gitWorkspace of [true, false]) {
    const f = await externalFixture(t, { gitWorkspace });
    const before = await readdir(f.projectPath);
    const controls = gitWorkspace
      ? await readFile(join(f.projectPath, ".git", "config"))
      : null;
    const ignore = await readFile(join(f.projectPath, ".gitignore"));
    const service = f.createService({ git: noGit });
    const read = await service.read(f.selectors);
    assert.equal(read.localPath, f.externalPath);
    assert.equal(read.localHash, null);
    assert.equal(read.localContent, "");
    assert.equal(
      read.commonContent,
      await readFile(
        new URL("../../docs/OPERATOR_GUIDE.md", import.meta.url),
        "utf8",
      ),
    );
    assert.ok(
      Buffer.byteLength(read.commonContent) < MAX_GUIDANCE_BYTES - 1024,
    );
    await assert.rejects(lstat(f.stateRoot), { code: "ENOENT" });
    assert.deepEqual(await readdir(f.rootPath), ["agent-runner.json"]);
    const localContent =
      "# Local additions\r\n\r\n" +
      "Résumé of a useful lesson.\r\n".repeat(400);
    const input = f.updateInput(localContent, {
      projectConfigurationPath: relative(
        f.projectPath,
        f.selectors.projectConfigurationPath,
      ),
    });
    const receipt = await service.update(input);
    assert.equal(receipt.localPath, f.externalPath);
    const after = await service.read(f.selectors);
    assert.equal(after.localContent, localContent);
    assert.equal(after.localHash, hash(localContent));
    assert.ok(after.combinedContent.includes(after.commonContent));
    assert.ok(after.combinedContent.endsWith(localContent));
    assert.equal((await lstat(f.externalPath)).mode & 0o777, 0o600);
    assert.deepEqual(await readdir(f.projectPath), before);
    assert.deepEqual(await readFile(join(f.projectPath, ".gitignore")), ignore);
    if (gitWorkspace)
      assert.deepEqual(
        await readFile(join(f.projectPath, ".git", "config")),
        controls,
      );
    assert.equal(
      await readFile(f.selectors.projectConfigurationPath, "utf8"),
      JSON.stringify(f.configuration),
    );
  }
});

test("ordinary-directory guidance uses integrated configuration without Git prerequisites", async (t) => {
  const f = await fixture(t, { gitWorkspace: false, ignored: false });
  const service = f.createService({ git: noGit });
  assert.equal(
    (await service.read({ projectPath: f.projectPath })).localPath,
    f.localPath,
  );
  await mkdir(join(f.projectPath, "LOCAL_ARTIFACTS"));
  await writeFile(
    join(f.projectPath, "LOCAL_ARTIFACTS", "agent-runner.json"),
    '{"schemaVersion":1,"artifactRoot":"CUSTOM_ARTIFACTS"}',
  );
  const receipt = await service.update(f.request("Directory lesson."));
  assert.equal(
    receipt.localPath,
    join(f.projectPath, "CUSTOM_ARTIFACTS", "agent-runner", "rules.md"),
  );
  assert.equal(
    (await service.read({ projectPath: f.projectPath })).localContent,
    "Directory lesson.",
  );
});

test("explicit placement replaces competing integrated guidance and rejects a wrong-target binding", async (t) => {
  const f = await externalFixture(t, { initialContent: "Integrated lesson." });
  assert.equal(
    (await f.service.read({ projectPath: f.projectPath })).localContent,
    "Integrated lesson.",
  );
  await f.service.update(f.updateInput("External lesson."));
  assert.equal(
    (await f.service.read(f.selectors)).localContent,
    "External lesson.",
  );
  assert.equal(await readFile(f.localPath, "utf8"), "Integrated lesson.");
  await writeFile(
    f.selectors.projectConfigurationPath,
    JSON.stringify({
      ...f.configuration,
      infrastructure: {
        ...f.configuration.infrastructure,
        projectPath: join(f.root, "other"),
      },
    }),
  );
  await assert.rejects(f.service.read(f.selectors), {
    code: "ERR_PROJECT_CONFIGURATION_BINDING",
  });
  await assert.rejects(f.service.update(f.updateInput("Rejected.")), {
    code: "ERR_PROJECT_CONFIGURATION_BINDING",
  });
  assert.equal(await readFile(f.externalPath, "utf8"), "External lesson.");
});

test("Git subdirectory selectors retain integrated and external worktree-bound configurations", async (t) => {
  for (const placement of ["integrated", "external"]) {
    await t.test(placement, async (t) => {
      const f = await externalFixture(t);
      const subdirectory = join(f.projectPath, "directory");
      await mkdir(subdirectory);
      const projectConfigurationPath =
        placement === "external"
          ? f.selectors.projectConfigurationPath
          : join(f.projectPath, "LOCAL_ARTIFACTS", "agent-runner.json");
      if (placement === "integrated") {
        await mkdir(dirname(projectConfigurationPath));
        await writeFile(projectConfigurationPath, '{"schemaVersion":1}');
      }
      const localPath = placement === "external" ? f.externalPath : f.localPath;
      const selectors = { projectPath: subdirectory, projectConfigurationPath };
      const relativePath = relative(
        placement === "external" ? subdirectory : f.projectPath,
        projectConfigurationPath,
      );
      for (const selectedPath of [projectConfigurationPath, relativePath]) {
        const guidance = await f.service.read({
          ...selectors,
          projectConfigurationPath: selectedPath,
        });
        assert.equal(guidance.projectPath, f.projectPath);
        assert.equal(guidance.localPath, localPath);
      }
      const input = f.request("Root-bound lesson.", {
        ...selectors,
        projectConfigurationPath: relativePath,
      });
      await assert.rejects(
        f
          .createService({
            async onPublicationBoundary(phase) {
              if (phase === "prepared") throw new Error("Interrupted.");
            },
          })
          .update(input),
        { code: "ERR_GUIDANCE_STORAGE" },
      );
      assert.notEqual(
        await f.store.readAction({
          key: input.idempotencyKey,
          tool: "guidance_update",
          arguments: {
            projectPath: f.projectPath,
            projectConfigurationPath,
            localContentHash: hash(input.localContent),
            expectedHash: input.expectedHash,
          },
        }),
        null,
      );
      const receipt = await f.createService().update(input);
      assert.equal(receipt.projectPath, f.projectPath);
      assert.equal(receipt.localPath, localPath);
      assert.equal(
        (await f.service.read(selectors)).localContent,
        "Root-bound lesson.",
      );
      const replay = f.createService({
        loadConfiguration() {
          assert.fail("Completed receipts must not reload configuration.");
        },
      });
      assert.deepEqual(await replay.update(input), receipt);
      assert.deepEqual(
        await replay.update({
          ...input,
          projectPath: f.projectPath,
          projectConfigurationPath,
        }),
        receipt,
      );
      if (placement === "external") {
        await assert.rejects(
          replay.update({
            ...input,
            projectConfigurationPath: relative(
              f.projectPath,
              projectConfigurationPath,
            ),
          }),
          { code: "ERR_MCP_IDEMPOTENCY_CONFLICT" },
        );
      }
    });
  }
});

test("external confinement rejects linked ancestors and state overlapping infrastructure before effects", async (t) => {
  const f = await externalFixture(t, { gitWorkspace: false });
  const outside = join(f.root, "outside");
  await mkdir(outside);
  await writeFile(join(outside, "rules.md"), "Outside sentinel.");
  await symlink(outside, join(f.rootPath, "artifacts"));
  await assert.rejects(f.service.update(f.updateInput("Rejected.")), {
    code: "ERR_UNSAFE_GUIDANCE_PATH",
  });
  assert.equal(
    await readFile(join(outside, "rules.md"), "utf8"),
    "Outside sentinel.",
  );
  await rm(join(f.rootPath, "artifacts"));
  const stateRoot = join(f.rootPath, "state");
  await assert.rejects(
    f
      .createService({ runStore: createRunStore({ stateRoot }) })
      .update(f.updateInput("Rejected.")),
    { code: "ERR_UNSAFE_STATE_ROOT" },
  );
  await assert.rejects(lstat(stateRoot), { code: "ENOENT" });
  assert.deepEqual(await readdir(f.rootPath), ["agent-runner.json"]);
});

test("external guidance cannot publish inside pointer-resolved Git metadata", async (t) => {
  const f = await externalFixture(t, { gitWorkspace: false });
  await executeFile("git", [
    "init",
    "--quiet",
    "--separate-git-dir",
    f.rootPath,
    f.projectPath,
  ]);
  const marker = await readFile(join(f.projectPath, ".git"));
  const configuration = await readFile(join(f.rootPath, "config"));
  const service = f.createService({ git: noGit });
  await assert.rejects(service.read(f.selectors), {
    code: "ERR_UNSAFE_GUIDANCE_PATH",
  });
  await assert.rejects(service.update(f.updateInput("Rejected.")), {
    code: "ERR_UNSAFE_GUIDANCE_PATH",
  });
  await assert.rejects(lstat(join(f.rootPath, "artifacts")), {
    code: "ENOENT",
  });
  assert.deepEqual(await readFile(join(f.projectPath, ".git")), marker);
  assert.deepEqual(await readFile(join(f.rootPath, "config")), configuration);
});

test("external guidance rejects metadata reached through Git pointers nested in protected control trees", async (t) => {
  for (const control of [".agents", ".git"]) {
    await t.test(control, async (t) => {
      const f = await externalFixture(t, { gitWorkspace: false });
      const service = f.createService({ git: noGit });
      const unrelated = join(f.projectPath, "content");
      await mkdir(unrelated);
      await writeFile(join(unrelated, ".git"), "Not a metadata pointer.\n");
      assert.equal((await service.read(f.selectors)).localHash, null);
      const nestedControl = join(f.projectPath, control, "nested");
      const metadata = join(f.root, "metadata", "nested");
      await mkdir(nestedControl, { recursive: true });
      await mkdir(metadata, { recursive: true });
      const pointer = join(nestedControl, ".git");
      const dependency = join(metadata, ".git");
      const pointerContent = `gitdir: ${dirname(metadata)}\n`;
      const dependencyContent = `gitdir: ${f.rootPath}\n`;
      await writeFile(pointer, pointerContent);
      await writeFile(dependency, dependencyContent);
      const configuration = await readFile(
        f.selectors.projectConfigurationPath,
      );

      await assert.rejects(service.read(f.selectors), {
        code: "ERR_UNSAFE_GUIDANCE_PATH",
      });
      await assert.rejects(service.update(f.updateInput("Rejected.")), {
        code: "ERR_UNSAFE_GUIDANCE_PATH",
      });

      assert.deepEqual(await readdir(f.rootPath), ["agent-runner.json"]);
      assert.deepEqual(
        await readFile(f.selectors.projectConfigurationPath),
        configuration,
      );
      assert.equal(await readFile(pointer, "utf8"), pointerContent);
      assert.equal(await readFile(dependency, "utf8"), dependencyContent);
      await assert.rejects(lstat(f.stateRoot), { code: "ENOENT" });
    });
  }
});

test("external guidance rejects metadata reached only through a state-ancestor Git pointer", async (t) => {
  const f = await externalFixture(t, {
    gitWorkspace: false,
    stateRoot: (root) => join(root, "state-owner", "state"),
  });
  await mkdir(dirname(f.stateRoot));
  const pointer = join(dirname(f.stateRoot), ".git");
  const pointerContent = `gitdir: ${f.rootPath}\n`;
  await writeFile(pointer, pointerContent);
  await mkdir(dirname(f.externalPath), { recursive: true });
  const content = "Git metadata sentinel.";
  await writeFile(f.externalPath, content);
  const entries = await readdir(f.rootPath, { recursive: true });
  const configuration = await readFile(f.selectors.projectConfigurationPath);
  const service = f.createService({ git: noGit });

  await assert.rejects(service.read(f.selectors), {
    code: "ERR_UNSAFE_GUIDANCE_PATH",
  });
  await assert.rejects(
    service.update(f.updateInput("Rejected.", { expectedHash: hash(content) })),
    { code: "ERR_UNSAFE_GUIDANCE_PATH" },
  );

  assert.equal(await readFile(f.externalPath, "utf8"), content);
  assert.deepEqual(await readdir(f.rootPath, { recursive: true }), entries);
  assert.deepEqual(
    await readFile(f.selectors.projectConfigurationPath),
    configuration,
  );
  assert.equal(await readFile(pointer, "utf8"), pointerContent);
  await assert.rejects(lstat(f.stateRoot), { code: "ENOENT" });
});

test("external guidance rejects canonical ancestor provider alias targets without changing provider storage", async (t) => {
  const f = await externalFixture(t, { gitWorkspace: false });
  await mkdir(dirname(f.externalPath), { recursive: true });
  await writeFile(f.externalPath, "Provider storage sentinel.");
  await symlink(f.rootPath, join(f.root, ".codex"));
  const entries = await readdir(f.rootPath, { recursive: true });
  const configuration = await readFile(f.selectors.projectConfigurationPath);
  const service = f.createService({ git: noGit });

  await assert.rejects(service.read(f.selectors), {
    code: "ERR_UNSAFE_GUIDANCE_PATH",
  });
  await assert.rejects(
    service.update(
      f.updateInput("Rejected.", {
        expectedHash: hash("Provider storage sentinel."),
      }),
    ),
    { code: "ERR_UNSAFE_GUIDANCE_PATH" },
  );

  assert.equal(
    await readFile(f.externalPath, "utf8"),
    "Provider storage sentinel.",
  );
  assert.deepEqual(await readdir(f.rootPath, { recursive: true }), entries);
  assert.deepEqual(
    await readFile(f.selectors.projectConfigurationPath),
    configuration,
  );
  await assert.rejects(lstat(f.stateRoot), { code: "ENOENT" });
});
