import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import {
  lstat,
  readFile,
  readdir,
  realpath,
  writeFile,
} from "node:fs/promises";
import { hostname } from "node:os";
import {
  basename,
  dirname,
  join,
  relative,
  sep,
  toNamespacedPath,
} from "node:path";
import { pathToFileURL } from "node:url";

import { openWindowsStateFilesystem } from "../../../src/platform/windows/filesystem.js";
import { payloadDirectoryId } from "../../../src/runtime/contract.js";
import { RECORD_PUBLICATION_NAME } from "../../../src/state/runtime-selection/index.js";
import { fixtureTreeTargets } from "./fixture-acls.js";

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const fields = (metadata, keys) =>
  Object.fromEntries(keys.map((key) => [key, String(metadata[key])]));
const fileIdentity = (metadata) =>
  fields(metadata, ["dev", "ino", "size", "mtimeNs", "ctimeNs"]);
const importInstalled = (root, path) =>
  import(pathToFileURL(join(root, path)).href);

async function hashFile(path, signal) {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(path, { signal }))
    hash.update(chunk);
  return hash.digest("hex");
}

export async function fileEvidence(path, signal) {
  const stat = await lstat(path, { bigint: true });
  assert.ok(stat.isFile(), `Expected a regular file: ${path}`);
  const observed = fileIdentity(stat);
  const digest = await hashFile(path, signal);
  assert.deepEqual(fileIdentity(await lstat(path, { bigint: true })), observed);
  return { path: await realpath(path), sha256: digest, identity: observed };
}

// Record names, identities and file bytes without following links. Missing
// roots are evidence too. The caller must keep the original roots quiescent.
export async function snapshotTree(root) {
  const signal = AbortSignal.timeout(120_000);
  const hash = createHash("sha256");
  let entries = 0;
  let bytes = 0n;
  async function visit(path, stat) {
    signal.throwIfAborted();
    assert.ok(++entries <= 100_000, "Snapshot entry limit exceeded.");
    const directory = stat.isDirectory();
    assert.ok(
      directory || stat.isFile(),
      `Unexpected snapshot member: ${path}`,
    );
    const identity = fields(stat, [
      "dev",
      "ino",
      "birthtimeNs",
      "mtimeNs",
      "ctimeNs",
    ]);
    let digest = null;
    if (directory) {
      // Refuse redirected ancestors and junctions before enumerating.
      assert.equal((await realpath(path)).toLowerCase(), path.toLowerCase());
      for (const name of (await readdir(path)).sort()) {
        const child = join(path, name);
        await visit(child, await lstat(child, { bigint: true }));
      }
    } else {
      bytes += stat.size;
      assert.ok(bytes <= 2n * 1024n ** 3n, "Snapshot byte limit exceeded.");
      digest = await hashFile(path, signal);
    }
    const after = await lstat(path, { bigint: true });
    assert.equal(after.isDirectory(), directory);
    assert.deepEqual(fields(after, Object.keys(identity)), identity);
    assert.equal(after.size, stat.size);
    hash.update(
      JSON.stringify([relative(root, path), directory, identity, digest]),
    );
  }
  const stat = await lstat(root, { bigint: true }).catch((error) => {
    if (error.code !== "ENOENT") throw error;
    return null;
  });
  if (stat === null) return { root, present: false };
  await visit(root, stat);
  return {
    root,
    present: true,
    entries,
    bytes: String(bytes),
    sha256: hash.digest("hex"),
  };
}

export async function seedIdleRun(fixture, installed, stateRoot) {
  const [{ createRunStore }, { getPipeline }] = await Promise.all([
    importInstalled(installed, "src/state/index.js"),
    importInstalled(installed, "src/pipeline-registry.js"),
  ]);
  const store = createRunStore({ stateRoot });
  const pipeline = getPipeline("plan-authoring");
  const taskPath = fixture.paths.holding;
  await writeFile(join(taskPath, "task.md"), "Describe the fixture change.\n", {
    flag: "wx",
  });
  const settings = Object.fromEntries(
    Object.entries(pipeline.settings).map(([name, setting]) => [
      name,
      setting.defaultValue,
    ]),
  );
  const created = await store.createRun({
    pipelineId: pipeline.id,
    pipelineStateVersion: pipeline.stateVersion,
    projectPath: fixture.paths.work,
    taskPath,
    roles: Object.fromEntries(
      pipeline.roles.map((role) => [role, { backend: "codex" }]),
    ),
    pipelineState: pipeline.workflow.createState({ settings }),
  });
  await created.lease.release();
  const { runId, revision } = created.state;
  async function snapshot() {
    const run = await store.loadRun(runId, { observe: true });
    pipeline.workflow.validateRun(run);
    assert.deepEqual(run, created.state);
    assert.equal(run.pipelineState.workflowState, "CLARIFY");
    for (const name of [
      "activeTurn",
      "executionProcess",
      "executionResource",
      "pause",
      "preparation",
    ])
      assert.equal(run[name], null, name);
    assert.equal(
      await store.inspectRunLeaseOwner(runId, { observe: true }),
      null,
    );
    const page = await store.readPublicActivity(runId, {
      afterRevision: 0,
      observe: true,
    });
    assert.equal(revision, 1);
    assert.equal(page.cursor, revision);
    assert.equal(page.activities.length, 1);
    const [activity] = page.activities;
    assert.deepEqual(
      {
        revision: activity.revision,
        actor: activity.actor,
        phase: activity.phase,
        kind: activity.kind,
        message: activity.message,
      },
      {
        revision,
        actor: "runner",
        phase: "run",
        kind: "created",
        message: "Run created.",
      },
    );
    return { activity, tree: await snapshotTree(created.directoryPath) };
  }
  return { runId, revision, snapshot };
}

export async function openAdmissionEvidence(installed, stateRoot) {
  const [
    { runtimeActionIdentity },
    { validateReceipt },
    { normalizeRuntimeSelection },
  ] = await Promise.all([
    importInstalled(installed, "src/state/actions.js"),
    importInstalled(installed, "src/state/runtime-admission.js"),
    importInstalled(installed, "src/state/runtime-selection/index.js"),
  ]);
  const root = join(stateRoot, "runtime-admission");
  const actions = join(root, "actions");
  const expected = [];
  async function projection() {
    await assert.rejects(lstat(join(root, RECORD_PUBLICATION_NAME)), {
      code: "ENOENT",
    });
    const bytes = await readFile(join(root, "runtime.json"));
    const state = normalizeRuntimeSelection(
      JSON.parse(bytes),
      (message) => new Error(message),
    );
    return { state, bytes };
  }
  async function action(operation, id, runtime, kind) {
    const tool = `runtime_${operation}`;
    const binding = runtimeActionIdentity({
      key: `runtime-${operation}:${id}`,
      tool,
      arguments: { id, runtime, kind },
    });
    const { keyHash } = binding;
    const directory = join(actions, keyHash);
    assert.deepEqual(await readdir(directory), ["action.json"]);
    const record = JSON.parse(await readFile(join(directory, "action.json")));
    for (const [field, value] of Object.entries(binding))
      assert.equal(record[field], value, field);
    assert.equal(record.status, "completed");
    validateReceipt(record, operation, id, { managed: true });
    expected.push(keyHash);
    return record;
  }
  function assertProjection(record, bytes) {
    assert.equal(record.context.projection.digest, sha256(bytes));
    assert.equal(record.context.projection.size, bytes.length);
  }
  return {
    projection,
    async settled(launch, kind, fromRevision, liveProjection) {
      const { state, bytes } = await projection();
      const id = /^release:(.+)$/u.exec(state.lastOperation)?.[1];
      assert.ok(id, "Missing release for the installed Node generation.");
      assert.equal(state.revision, fromRevision + 2);
      assert.deepEqual(state.users, []);
      assert.equal(state.pending, null);
      const admit = await action("admit", id, state.active, kind);
      const release = await action("release", id, null, null);
      const owner = {
        pid: launch.live.pid,
        hostname: hostname(),
        processIdentity: launch.live.identity,
        namespace: null,
      };
      assert.deepEqual(admit.context.owner, owner);
      assert.deepEqual(release.context.owner, owner);
      assert.equal(admit.context.fromRevision, fromRevision);
      assert.equal(release.context.fromRevision, fromRevision + 1);
      assert.equal(admit.result.status, "admitted");
      assert.deepEqual(release.result, { status: "released", id });
      assert.deepEqual(admit.result.runtime, state.active);
      assertProjection(release, bytes);
      if (liveProjection !== undefined) {
        const active = liveProjection.state;
        assert.equal(active.revision, fromRevision + 1);
        assert.equal(active.lastOperation, `admit:${id}`);
        assert.deepEqual(active.active, state.active);
        assert.deepEqual(active.users, [
          { id, owner, runtime: state.active, kind },
        ]);
        assertProjection(admit, liveProjection.bytes);
      }
      assert.deepEqual((await readdir(actions)).sort(), expected.toSorted());
      return {
        admit,
        release,
        revision: state.revision,
        runtime: state.active,
        users: state.users,
      };
    },
  };
}

export async function captureCleanupTargets(
  runtimeRoot,
  runtime,
  manifest,
  signal,
) {
  const name = basename(runtime.rootPath);
  assert.equal(runtime.rootPath, join(runtimeRoot, "payloads", name));
  const session = await openWindowsStateFilesystem({ signal });
  try {
    const parent = await session.openDirectory(dirname(runtimeRoot));
    const root = await parent.openState(basename(runtimeRoot), "directory", {
      root: true,
    });
    const payloads = await root.openState("payloads", "directory");
    const targets = await fixtureTreeTargets(session, payloads, name, "sealed");
    const path = toNamespacedPath(runtime.rootPath);
    const expected = new Map([
      ["", true],
      ["release-manifest.json", false],
    ]);
    for (const entry of manifest.files) {
      const leaf = entry.path.split("/").join(sep);
      expected.set(leaf, false);
      for (let parent = dirname(leaf); parent !== "."; parent = dirname(parent))
        expected.set(parent, true);
    }
    assert.deepEqual(
      new Map(
        targets.map((target) => [
          relative(path, target.path),
          target.directory,
        ]),
      ),
      expected,
    );
    await payloads.verifyState();
    return targets.reverse();
  } finally {
    await session.close();
    assert.equal((await session.retired).verified, true);
  }
}

export async function pinnedEvidence(
  runtime,
  candidate,
  installed,
  runtimeRoot,
  signal,
) {
  const manifest = "release-manifest.json";
  const entry = "bin/agent-run.js";
  const payloads = join(runtimeRoot, "payloads");
  const name = await readFile(join(payloads, candidate.manifestSha256), "utf8");
  assert.equal(payloadDirectoryId(name), candidate.manifestSha256);
  assert.equal(runtime.rootPath, join(payloads, name));
  assert.equal(runtime.executablePath, join(runtime.rootPath, entry));
  const [outerManifest, pinnedManifest, outerEntry, pinnedEntry] =
    await Promise.all([
      fileEvidence(join(installed, manifest), signal),
      fileEvidence(join(runtime.rootPath, manifest), signal),
      fileEvidence(join(installed, entry), signal),
      fileEvidence(runtime.executablePath, signal),
    ]);
  assert.equal(runtime.payloadId, candidate.manifestSha256);
  assert.equal(outerManifest.sha256, candidate.manifestSha256);
  assert.equal(pinnedManifest.sha256, candidate.manifestSha256);
  const declaration = candidate.manifest.files.find(
    ({ path }) => path === entry,
  );
  assert.equal(outerEntry.sha256, declaration.sha256);
  assert.equal(pinnedEntry.sha256, declaration.sha256);
  assert.notDeepEqual(outerEntry.identity, pinnedEntry.identity);
  return { outerManifest, pinnedManifest, outerEntry, pinnedEntry };
}
