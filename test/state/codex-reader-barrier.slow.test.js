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
import { createRunStore as createRegistryRunStore } from "../../src/pipeline-registry.js";
import { executeFile } from "../support/index.js";
import {
  polishingReviewTransportFixture,
  reviewTransportFixture,
} from "../support/review-transport.js";
import {
  saveEnvelope34,
  writableLossMigrationFixture,
} from "./writable-loss-migration-fixture.js";

async function archiveReader(root, sourceCommit) {
  const reader = join(root, "deployed");
  await mkdir(reader);
  const archive = join(root, "deployed.tar");
  await executeFile("git", [
    "-C",
    fileURLToPath(new URL("../..", import.meta.url)),
    "archive",
    "--format=tar",
    `--output=${archive}`,
    sourceCommit,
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
  return (path) => import(pathToFileURL(join(reader, "src", path)));
}

test("the deployed reader rejects the current envelope before stop or resume can change its files", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "runner-predecessor-barrier-"));
  t.after(() => rm(root, { force: true, recursive: true }));
  const projectPath = join(root, "project");
  const taskPath = join(root, "task");
  const stateRoot = join(root, "state");
  await Promise.all([projectPath, taskPath].map((path) => mkdir(path)));
  const load = await archiveReader(
    root,
    "9d1ec56f054c8ca4e91d3a50e98efcbc2771f392",
  );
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
  assert.deepEqual(migrated.pipelineState, predecessor.pipelineState);
  const newBytes = await readFile(statePath);
  const newJournal = await readFile(eventsPath, "utf8");
  const progressPath = join(directoryPath, "progress.md");
  const progress = await readFile(progressPath);
  const files = (await readdir(stateRoot, { recursive: true })).sort();
  assert.ok(newJournal.startsWith(oldPrefix));

  for (const [bytes, message] of [
    [newBytes, `Unsupported run.schemaVersion: ${RUN_STATE_SCHEMA_VERSION};`],
    [oldBytes, `Unsupported event.schemaVersion: ${RUN_STATE_SCHEMA_VERSION};`],
  ]) {
    await writeFile(statePath, bytes);
    const deployed = createDeployedStore({ stateRoot });
    const runner = createDeployedRunner({ runStore: deployed });
    const code = "ERR_RUNTIME_VERSION_SKEW";
    await assert.rejects(
      deployed.loadRun(runId),
      (error) => error.code === code && error.message.startsWith(message),
    );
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
    assert.deepEqual(await readFile(progressPath), progress);
    assert.deepEqual(
      (await readdir(stateRoot, { recursive: true })).sort(),
      files,
    );
  }
});

test("the exact base reader refuses writable-loss migrations before stop or resume writes", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "runner-writable-loss-reader-"));
  t.after(() => rm(root, { force: true, recursive: true }));
  const load = await archiveReader(
    root,
    "923fe01f7d6124e1a5b06c52b1012c283efc50d9",
  );
  const { createRunStore: createDeployedStore, getPipeline } = await load(
    "pipeline-registry.js",
  );
  const { createRunner: createDeployedRunner } = await load("runner/index.js");
  const { runRuntimeCompatibility } = await load("state/index.js");

  for (const [disposition, message] of [
    ["pending", "Codex storage history is inconsistent."],
    ["recorded", "Run recovery history is inconsistent."],
  ]) {
    await t.test(disposition, async (t) => {
      const f = await writableLossMigrationFixture(t, disposition, {
        envelope34: true,
      });
      try {
        const { runId, stateRoot, statePath, eventsPath } = f;
        const deployed = createDeployedStore({ stateRoot });
        assert.deepEqual(await deployed.loadRun(runId), f.predecessor.run);
        await f.migrate();
        // Keep the historical reader focused on writable loss, within its envelope.
        await saveEnvelope34(f);
        const migrated = await createRegistryRunStore({ stateRoot }).loadRun(
          runId,
        );
        assert.equal(migrated.schemaVersion, 34);
        assert.equal(
          getPipeline(migrated.pipelineId).stateVersion,
          migrated.pipelineStateVersion,
        );
        assert.deepEqual(
          runRuntimeCompatibility(migrated),
          migrated.runtimeCompatibility,
        );
        assert.equal(
          Object.hasOwn(migrated.pipelineState, "inventoryChangeCertificate"),
          false,
        );
        const currentBytes = await readFile(statePath);
        const journal = await readFile(eventsPath);
        const progressPath = join(
          await deployed.getRunDirectory(runId),
          "progress.md",
        );
        const progress = await readFile(progressPath);
        const files = (await readdir(stateRoot, { recursive: true })).sort();
        for (const bytes of [currentBytes, f.saved]) {
          await writeFile(statePath, bytes);
          const cold = createRegistryRunStore({ stateRoot });
          assert.deepEqual(await cold.loadRun(runId), migrated);

          const oldStore = createDeployedStore({ stateRoot });
          const runner = createDeployedRunner({ runStore: oldStore });
          const error = { code: "ERR_INVALID_EVENT_LOG", message };
          await assert.rejects(oldStore.loadRun(runId), error);
          await assert.rejects(
            oldStore.requestOperatorStop({
              runId,
              expectedRevision: migrated.revision,
              kind: "pause_requested",
              idempotencyKey: "writable-loss-reader-barrier",
            }),
            error,
          );
          await assert.rejects(runner.resume({ runId, action: null }), error);
          assert.deepEqual(await readFile(statePath), bytes);
          assert.deepEqual(await readFile(eventsPath), journal);
          assert.deepEqual(await readFile(progressPath), progress);
          assert.deepEqual(
            (await readdir(stateRoot, { recursive: true })).sort(),
            files,
          );
        }
      } finally {
        await f.release();
      }
    });
  }
});

for (const { pipeline, version, commit, createFixture } of [
  {
    pipeline: "plan-authoring",
    version: 12,
    commit: "fa13f5358c00184329dbac9de010168634edfc93",
    createFixture: reviewTransportFixture,
  },
  {
    pipeline: "polishing",
    version: 28,
    commit: "50fa71672a55cb9c8363a3d1f4d44840ea033dd3",
    createFixture: polishingReviewTransportFixture,
  },
]) {
  test(`the version-${version} ${pipeline} reader stops before parsing private process bindings`, async (t) => {
    const f = await createFixture(t);
    const load = await archiveReader(f.root ?? f.workspace, commit);
    const { createRunStore: buildStore, getPipeline } = await load(
      "pipeline-registry.js",
    );
    const { createRunner: buildRunner } = await load("runner/index.js");
    assert.equal(getPipeline(pipeline).stateVersion, version);

    const old = f.reopen(undefined, { buildStore, buildRunner });
    const { run: initial, directoryPath } = await old.runner.create(f.input);
    const { runId } = initial;
    const statePath = join(directoryPath, "state.json");
    const eventsPath = join(directoryPath, "events.jsonl");
    const progressPath = join(directoryPath, "progress.md");
    const oldBytes = await readFile(statePath);
    assert.deepEqual(await old.runStore.loadRun(runId), initial);

    const { run: current } = await f.runner.resume({ runId, action: null });
    assert.equal(current.pipelineStateVersion, version + 1);
    assert.equal(current.pause.reason, "review_transport_lost");
    const { events } = await f.runStore.loadRunHistory(runId);
    const migration = events.findIndex(
      ({ state }) => state.pipelineStateVersion === version + 1,
    );
    assert.equal(events[migration].activity.kind, "migrated");
    assert.ok(migration > 0);
    assert.ok(
      events
        .slice(migration + 1)
        .some(
          ({ processBinding }) =>
            processBinding?.purpose === "codex-app-server",
        ),
    );

    const currentBytes = await readFile(statePath);
    const journal = await readFile(eventsPath);
    const progress = await readFile(progressPath);
    for (const bytes of [currentBytes, oldBytes]) {
      await writeFile(statePath, bytes);
      const deployed = f.reopen(undefined, { buildStore, buildRunner });
      const error = { code: "ERR_RUNTIME_VERSION_SKEW" };
      await assert.rejects(deployed.runStore.loadRun(runId), error);
      await assert.rejects(
        deployed.runStore.requestOperatorStop({
          runId,
          expectedRevision: current.revision,
          kind: "pause_requested",
          idempotencyKey: "review-reader-barrier",
        }),
        error,
      );
      await assert.rejects(
        deployed.runner.resume({ runId, action: null }),
        error,
      );
      assert.deepEqual(await readFile(statePath), bytes);
      assert.deepEqual(await readFile(eventsPath), journal);
      assert.deepEqual(await readFile(progressPath), progress);
    }
  });
}
