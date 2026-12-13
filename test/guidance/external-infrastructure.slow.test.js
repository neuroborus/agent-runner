import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import {
  lstat,
  mkdir,
  readFile,
  readdir,
  rename,
  writeFile,
} from "node:fs/promises";
import { dirname, join, relative } from "node:path";
import test from "node:test";

import { externalFixture } from "./support/external.js";
import { executeFile, fixture } from "./support/index.js";

const hash = (content) => createHash("sha256").update(content).digest("hex");

test("external publication recovers partial writes, prepared files and unacknowledged renames", async (t) => {
  for (const stopAt of ["writing", "prepared", "renamed"]) {
    await t.test(stopAt, async (t) => {
      const f = await externalFixture(t, { gitWorkspace: false });
      const input = f.updateInput("Published lesson.");
      await assert.rejects(
        f
          .createService({
            async onPublicationBoundary(phase) {
              if (phase === stopAt) throw new Error("Interrupted.");
            },
          })
          .update(input),
      );
      const inode = await lstat(f.externalPath).then(
        (stat) => stat.ino,
        () => null,
      );
      const receipt = await f.createService().update(input);
      assert.equal(receipt.localPath, f.externalPath);
      assert.equal(await readFile(f.externalPath, "utf8"), "Published lesson.");
      if (stopAt === "renamed")
        assert.equal((await lstat(f.externalPath)).ino, inode);
      assert.deepEqual(await readdir(dirname(f.externalPath)), ["rules.md"]);
    });
  }
});

test("unpublished external intents reject configuration and ancestor substitution on restart", async (t) => {
  for (const drift of ["configuration", "ancestor", "target", "root"]) {
    await t.test(drift, async (t) => {
      const f = await externalFixture(t, { gitWorkspace: false });
      const input = f.updateInput("Pinned lesson.");
      await assert.rejects(
        f
          .createService({
            async onPublicationBoundary(phase) {
              if (phase === "prepared") throw new Error("Interrupted.");
            },
          })
          .update(input),
      );
      if (drift === "configuration") {
        await writeFile(
          f.selectors.projectConfigurationPath,
          JSON.stringify({ ...f.configuration, artifactRoot: "other" }),
        );
      } else {
        const path =
          drift === "ancestor"
            ? dirname(f.externalPath)
            : drift === "target"
              ? f.projectPath
              : f.rootPath;
        await rename(path, `${path}-original`);
        await mkdir(path);
        if (drift === "root")
          await writeFile(
            f.selectors.projectConfigurationPath,
            JSON.stringify(f.configuration),
          );
      }
      await assert.rejects(f.createService().update(input), {
        code: "ERR_GUIDANCE_CONFIGURATION_CHANGED",
      });
      await assert.rejects(lstat(f.externalPath), { code: "ENOENT" });
      await assert.rejects(lstat(join(f.rootPath, "other")), {
        code: "ENOENT",
      });
    });
  }
});

test("a published external intent completes its original receipt after configuration changes", async (t) => {
  const f = await externalFixture(t, { gitWorkspace: false });
  const input = f.updateInput("Published.");
  await assert.rejects(
    f
      .createService({
        async onPublicationBoundary(phase) {
          if (phase === "published") throw new Error("Interrupted.");
        },
      })
      .update(input),
  );
  await writeFile(f.externalPath, "Manual later edit.");
  await rename(f.rootPath, `${f.rootPath}-original`);
  const restarted = f.createService({
    loadConfiguration() {
      assert.fail("Published effects must only complete their receipt.");
    },
  });
  const receipt = await restarted.update(input);
  assert.equal(receipt.localPath, f.externalPath);
  assert.equal(receipt.localHash, hash("Published."));
  assert.deepEqual(await restarted.update(input), receipt);
  assert.equal(
    await readFile(
      join(`${f.rootPath}-original`, "artifacts", "agent-runner", "rules.md"),
      "utf8",
    ),
    "Manual later edit.",
  );
});

test("external updates share the target lease across placements and stale writers", async (t) => {
  const f = await externalFixture(t);
  const competing = f.updateInput("Contender.");
  await f
    .createService({
      async onPublicationBoundary(phase) {
        if (phase !== "prepared") return;
        for (const input of [competing, f.request("Integrated contender.")]) {
          await assert.rejects(f.createService().update(input), {
            code: "ERR_WORKTREE_LEASED",
          });
        }
      },
    })
    .update(f.updateInput("Owner."));
  await assert.rejects(f.service.update(competing), {
    code: "ERR_GUIDANCE_STALE",
  });
  await assert.rejects(lstat(f.localPath), { code: "ENOENT" });
});

test("different targets sharing external guidance exclude concurrent publication", async (t) => {
  const f = await externalFixture(t, { gitWorkspace: false });
  const otherProject = join(f.root, "other-project");
  const otherConfiguration = join(f.rootPath, "other-project.json");
  await mkdir(otherProject);
  await writeFile(
    otherConfiguration,
    JSON.stringify({
      ...f.configuration,
      infrastructure: {
        ...f.configuration.infrastructure,
        projectPath: otherProject,
      },
    }),
  );
  const competing = f.updateInput("Contender.", {
    projectPath: otherProject,
    projectConfigurationPath: otherConfiguration,
  });
  await f
    .createService({
      async onPublicationBoundary(phase) {
        if (phase === "prepared") {
          await assert.rejects(f.createService().update(competing), {
            code: "ERR_WORKTREE_LEASED",
          });
        }
      },
    })
    .update(f.updateInput("Owner."));
  await assert.rejects(f.service.update(competing), {
    code: "ERR_GUIDANCE_STALE",
  });
  assert.equal(await readFile(f.externalPath, "utf8"), "Owner.");
  const receipt = await f.service.update({
    ...competing,
    expectedHash: hash("Owner."),
    idempotencyKey: randomUUID(),
  });
  assert.equal(receipt.localPath, f.externalPath);
  assert.equal(await readFile(f.externalPath, "utf8"), "Contender.");
  assert.deepEqual(await readdir(f.projectPath), [".gitignore"]);
  assert.deepEqual(await readdir(otherProject), []);
});

test("directory targets inside a worktree retain their binding and share its execution exclusion", async (t) => {
  const f = await externalFixture(t);
  const projectPath = join(f.projectPath, "directory");
  await mkdir(projectPath);
  await writeFile(
    f.selectors.projectConfigurationPath,
    JSON.stringify({
      ...f.configuration,
      infrastructure: { ...f.configuration.infrastructure, projectPath },
    }),
  );
  const input = {
    ...f.updateInput("After execution."),
    projectPath,
    projectConfigurationPath: relative(
      projectPath,
      f.selectors.projectConfigurationPath,
    ),
  };
  const lease = await f.store.acquireWorktreeLease(f.projectPath, randomUUID());
  try {
    assert.equal(
      (await f.service.read({ ...f.selectors, projectPath })).projectPath,
      projectPath,
    );
    assert.equal(
      (
        await f.service.read({
          projectPath,
          projectConfigurationPath: input.projectConfigurationPath,
        })
      ).localPath,
      f.externalPath,
    );
    await assert.rejects(f.service.update(input), {
      code: "ERR_WORKTREE_LEASED",
    });
  } finally {
    await lease.release();
  }
  const receipt = await f.service.update(input);
  assert.equal(receipt.updated, true);
  const replay = f.createService({
    loadConfiguration() {
      assert.fail(
        "Directory-bound receipts must retain their target without configuration reload.",
      );
    },
  });
  assert.deepEqual(await replay.update(input), receipt);
  assert.deepEqual(await readdir(projectPath), []);
  assert.equal(
    (
      await executeFile("git", ["status", "--porcelain"], {
        cwd: f.projectPath,
      })
    ).stdout,
    "?? .gitignore\n",
  );
});

test("directory-bound infrastructure inside the enclosing worktree needs no second exclusion lease", async (t) => {
  const f = await fixture(t);
  const projectPath = join(f.projectPath, "directory");
  const rootPath = join(f.projectPath, "infrastructure");
  const projectConfigurationPath = join(rootPath, "agent-runner.json");
  await mkdir(projectPath);
  await mkdir(rootPath);
  await writeFile(
    projectConfigurationPath,
    JSON.stringify({
      schemaVersion: 1,
      infrastructure: {
        schemaVersion: 1,
        placement: "external",
        projectPath,
        rootPath,
      },
      artifactRoot: "artifacts",
    }),
  );
  const selectors = { projectPath, projectConfigurationPath };
  const localPath = join(rootPath, "artifacts", "agent-runner", "rules.md");
  assert.equal((await f.service.read(selectors)).localPath, localPath);
  assert.equal(
    (
      await f.service.read({
        ...selectors,
        projectConfigurationPath: relative(
          projectPath,
          projectConfigurationPath,
        ),
      })
    ).localPath,
    localPath,
  );
  const receipt = await f.service.update(
    f.request("Sibling lesson.", selectors),
  );
  assert.equal(receipt.projectPath, projectPath);
  assert.equal(receipt.localPath, localPath);
  assert.equal(await readFile(localPath, "utf8"), "Sibling lesson.");
  assert.deepEqual(await readdir(projectPath), []);
  assert.equal(
    await readFile(join(f.projectPath, ".gitignore"), "utf8"),
    "LOCAL_ARTIFACTS/\nCUSTOM_ARTIFACTS/\n",
  );
});
