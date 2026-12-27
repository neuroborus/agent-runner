import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { constants } from "node:fs";
import * as filesystem from "node:fs/promises";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import {
  AUDIT_RACE_SCOPES,
  AUDIT_RACE_WORKSPACE_GUARDS,
} from "../pipelines/audit/src/verification-contract.js";
import {
  createWorkspaceService,
  SNAPSHOT_RACE_SCOPES,
  SNAPSHOT_RACE_WORKSPACE_GUARDS,
} from "../src/workspace/index.js";

const execute = promisify(execFile);

test("exclusive report temporary creation failure preserves the destination and leaves no custody", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "audit-artifact-create-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const projectPath = join(root, "project");
  await mkdir(projectPath);
  const path = join(projectPath, "audit.md");
  const temporaryPath = join(projectPath, ".audit.md.tmp");
  const original = Buffer.from("# Audit report\n");
  await writeFile(path, original);
  const { dev, ino, mode, birthtimeNs } = await filesystem.stat(path, {
    bigint: true,
  });
  const failure = Object.assign(new Error("Synthetic device failure"), {
    code: "EIO",
  });
  const effects = [];
  const workspace = createWorkspaceService({
    fileSystem: {
      ...filesystem,
      async open(candidate, flags, ...args) {
        if (candidate.endsWith("/.audit.md.tmp") && flags === "wx") {
          effects.push("exclusive create");
          throw failure;
        }
        return filesystem.open(candidate, flags, ...args);
      },
      async rename(...args) {
        effects.push("rename");
        return filesystem.rename(...args);
      },
      async unlink(...args) {
        effects.push("unlink");
        return filesystem.unlink(...args);
      },
    },
  });
  const inspection = await workspace.inspect({
    workspacePath: projectPath,
    artifactPaths: [path, temporaryPath],
    stateRoot: join(root, "state"),
  });

  await assert.rejects(
    workspace.reportArtifact(
      {
        inspection,
        path,
        temporaryPath,
        content: "New report\n",
        expectedHash: createHash("sha256").update(original).digest("hex"),
      },
      { recordTemporary: async () => effects.push("record custody") },
    ),
    (error) =>
      error.code === "ERR_WORKSPACE_INSPECTION" && error.cause === failure,
  );
  assert.partialDeepStrictEqual(await filesystem.stat(path, { bigint: true }), {
    dev,
    ino,
    mode,
    birthtimeNs,
  });
  assert.deepEqual(await readFile(path), original);
  await assert.rejects(filesystem.lstat(temporaryPath), { code: "ENOENT" });
  assert.deepEqual(effects, ["exclusive create"]);
});

test("report readback observer ignores adverse parent runtime options", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "audit-artifact-observer-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const projectPath = join(root, "project");
  await mkdir(projectPath);
  const content = "# Audit report\n";
  await writeFile(join(projectPath, "audit.md"), content);
  // Any preload reaching the observer thread could share its native queue.
  const preload = join(root, "preload.cjs");
  await writeFile(
    preload,
    'if (!require("node:worker_threads").isMainThread)\n' +
      '  throw new Error("Preload reached the readback observer.");\n',
  );
  const script = `
    const [, service, projectPath, stateRoot, expectedHash] = process.argv;
    const { createWorkspaceService } = await import(service);
    const workspace = createWorkspaceService();
    const path = projectPath + "/audit.md";
    const temporaryPath = projectPath + "/.audit.md.tmp";
    const inspection = await workspace.inspect({
      workspacePath: projectPath,
      artifactPaths: [path, temporaryPath],
      stateRoot,
    });
    const receipt = await workspace.reportArtifact(
      { inspection, path, temporaryPath, content: ${JSON.stringify(content)}, expectedHash },
      { recordTemporary: () => { throw new Error("Unexpected custody write"); } },
    );
    process.stdout.write(JSON.stringify(receipt));
  `;
  const contentHash = createHash("sha256").update(content).digest("hex");
  const { stdout } = await execute(
    process.execPath,
    [
      "--input-type=module",
      "--require",
      preload,
      "--eval",
      script,
      new URL("../src/workspace/index.js", import.meta.url).href,
      projectPath,
      join(root, "state"),
      contentHash,
    ],
    {
      env: {
        ...process.env,
        NODE_OPTIONS: `--require ${JSON.stringify(preload)}`,
      },
    },
  );
  assert.deepEqual(JSON.parse(stdout), {
    path: join(projectPath, "audit.md"),
    contentHash,
  });
});

test("artifact inspection rejects special-file substitution and growing reads before publication", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "audit-artifact-read-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const projectPath = join(root, "project");
  await mkdir(projectPath);
  const path = join(projectPath, "audit.md");
  const temporaryPath = join(projectPath, ".audit.md.tmp");
  for (const regular of [false, true]) {
    let opened = false;
    const workspace = createWorkspaceService({
      fileSystem: {
        ...filesystem,
        async open(candidate, flags, ...args) {
          // The absent report has no snapshot read; substitution occurs at publication inspection.
          if (!candidate.endsWith("/audit.md"))
            return filesystem.open(candidate, flags, ...args);
          opened = true;
          assert.ok(flags & constants.O_NONBLOCK);
          return {
            stat: async () => ({ isFile: () => regular, nlink: 1n, size: 0n }),
            read: async (buffer) => {
              assert.ok(regular, "Special files must never be read");
              buffer[0] = 120;
              return { bytesRead: 1 };
            },
            readFile: async () => Buffer.from("x"),
            close: async () => {},
          };
        },
      },
    });
    const inspection = await workspace.inspect({
      workspacePath: projectPath,
      artifactPaths: [path, temporaryPath],
      stateRoot: join(root, "state"),
    });
    await assert.rejects(
      workspace.reportArtifact(
        {
          inspection,
          path,
          temporaryPath,
          content: "x",
          expectedHash: null,
        },
        { recordTemporary: async () => {} },
      ),
      { code: regular ? "ERR_WORKSPACE_REPORT_CHANGED" : "ERR_WORKSPACE_PATH" },
    );
    assert.equal(opened, true);
    await assert.rejects(filesystem.stat(path), { code: "ENOENT" });
    await assert.rejects(filesystem.stat(temporaryPath), { code: "ENOENT" });
  }
});

test("audit owns the same closed workspace race vocabularies as workspace inspection", () => {
  assert.deepEqual(AUDIT_RACE_WORKSPACE_GUARDS, SNAPSHOT_RACE_WORKSPACE_GUARDS);
  assert.deepEqual(AUDIT_RACE_SCOPES, SNAPSHOT_RACE_SCOPES);
});
