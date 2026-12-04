import assert from "node:assert/strict";
import {
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import test from "node:test";

import {
  createRunStore,
  RUN_STATE_SCHEMA_VERSION,
} from "../../src/state/index.js";
import { executeFile } from "../support/index.js";

test("the deployed reader rejects envelope 34 before stop or resume can change its files", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "runner-predecessor-barrier-"));
  t.after(() => rm(root, { force: true, recursive: true }));
  const projectPath = join(root, "project");
  const taskPath = join(root, "task");
  const stateRoot = join(root, "state");
  const reader = join(root, "deployed");
  await Promise.all([projectPath, taskPath, reader].map((path) => mkdir(path)));

  const archive = join(root, "deployed.tar");
  await executeFile("git", [
    "-C",
    fileURLToPath(new URL("../..", import.meta.url)),
    "archive",
    "--format=tar",
    `--output=${archive}`,
    "9d1ec56f054c8ca4e91d3a50e98efcbc2771f392",
    "package.json",
    "src",
    "packages",
    "pipelines",
  ]);
  await executeFile("tar", ["-xf", archive, "-C", reader]);
  const scope = join(reader, "node_modules", "@agent-runner");
  await mkdir(scope, { recursive: true });
  for (const group of ["packages", "pipelines"]) {
    const parent = join(reader, group);
    for (const entry of await readdir(parent, { withFileTypes: true }))
      if (entry.isDirectory())
        await symlink(join(parent, entry.name), join(scope, entry.name));
  }
  const load = (path) => import(pathToFileURL(join(reader, "src", path)));
  const {
    createRunStore: createDeployedStore,
    RUN_STATE_SCHEMA_VERSION: deployedVersion,
  } = await load("state/index.js");
  const { createRunner: createDeployedRunner } = await load("runner/index.js");
  assert.equal(deployedVersion, 31);

  const oldStore = createDeployedStore({ stateRoot });
  const {
    state: predecessor,
    directoryPath,
    lease: oldLease,
  } = await oldStore.createRun({
    pipelineId: "plan-execution",
    pipelineStateVersion: 1,
    projectPath,
    taskPath,
    roles: { worker: { backend: "codex" } },
    pipelineState: { workflowState: "IMPLEMENT" },
  });
  await oldLease.release();
  const { runId } = predecessor;
  const eventsPath = join(directoryPath, "events.jsonl");
  const statePath = join(directoryPath, "state.json");
  const oldBytes = await readFile(statePath);
  const oldPrefix = await readFile(eventsPath, "utf8");
  assert.deepEqual(await oldStore.loadRun(runId), predecessor);

  const store = createRunStore({ stateRoot });
  const lease = await store.acquireRunLease(runId);
  const migrated = await store.migrateRun(
    lease,
    {
      pipelineState: predecessor.pipelineState,
      pipelineStateVersion: predecessor.pipelineStateVersion,
    },
    {
      activity: {
        actor: "runner",
        phase: "runtime",
        kind: "migrated",
        message: "Migrated the envelope.",
      },
    },
  );
  await lease.release();
  assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
  assert.equal(migrated.schemaVersion, 34);
  assert.deepEqual(migrated.pipelineState, predecessor.pipelineState);
  const newBytes = await readFile(statePath);
  const newJournal = await readFile(eventsPath, "utf8");
  assert.ok(newJournal.startsWith(oldPrefix));

  for (const [bytes, message] of [
    [newBytes, /^Unsupported run\.schemaVersion: 34/u],
    [oldBytes, /^Unsupported event\.schemaVersion: 34/u],
  ]) {
    await writeFile(statePath, bytes);
    const deployed = createDeployedStore({ stateRoot });
    const runner = createDeployedRunner({ runStore: deployed });
    const code = "ERR_RUNTIME_VERSION_SKEW";
    await assert.rejects(deployed.loadRun(runId), { code, message });
    await assert.rejects(
      deployed.requestOperatorStop({
        runId,
        expectedRevision: migrated.revision,
        kind: "pause_requested",
        idempotencyKey: "reader-barrier",
      }),
      { code },
    );
    await assert.rejects(runner.resume({ runId, action: null }), { code });
    assert.deepEqual(await readFile(statePath), bytes);
    assert.equal(await readFile(eventsPath, "utf8"), newJournal);
  }
});
