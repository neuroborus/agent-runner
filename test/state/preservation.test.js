import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import {
  chmod,
  lstat,
  readFile,
  readlink,
  rm,
  symlink,
} from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { assertPreservationContinuity } from "../../src/state/preservation-contract.js";
import {
  fixture,
  recordFiles,
  withoutApplication,
} from "./preservation-support.js";

test("preserves raw changes, deletions, modes and link targets without changing the index", async (t) => {
  const f = await fixture(t);
  await f.write("first.txt", "staged\n");
  await f.command("add", "first.txt");
  await f.write("first.txt", "workspace\n");
  await rm(join(f.projectPath, "removed.txt"));
  await chmod(join(f.projectPath, "script.sh"), 0o755);
  const binary = Buffer.alloc(1024 * 1024 + 1, 0xff);
  binary[0] = 0;
  await f.write("binary.dat", binary);
  await f.write("ignored.txt", "private\n");
  await symlink("/unavailable/reference", join(f.projectPath, "link"));
  const before = await f.git.snapshot({ projectPath: f.projectPath });
  await assert.rejects(
    f.store.capturePreservation(f.created.lease, {
      preservationId: f.preservationId,
      expectedRevision: f.created.state.revision,
      expectedSnapshot: before,
      git: f.git,
    }),
    { code: "ERR_INVALID_WORKTREE_LEASE" },
  );
  const record = await f.capture();
  await assert.rejects(
    f.capture({ expectedRevision: f.created.state.revision + 1 }),
    { code: "ERR_INVALID_PRESERVATION" },
  );
  assert.deepEqual(
    await f.git.snapshot({ projectPath: f.projectPath }),
    before,
  );
  const savedPath = join(
    f.created.directoryPath,
    `.preservation-${record.directoryId}`,
    record.ready.payloadId,
  );
  const payload = JSON.parse(
    await readFile(join(savedPath, "manifest.json"), "utf8"),
  );
  assert.deepEqual(
    payload.manifest.entries.map(({ after }) => after.path).sort(),
    ["binary.dat", "first.txt", "link", "removed.txt", "script.sh"],
  );
  const inspected = await f.store.readPreservation(
    f.created.state.runId,
    f.preservationId,
    { includeSources: true },
  );
  assert.deepEqual(inspected.record, record);
  assert.deepEqual(
    inspected.changes.map(({ after }) => after.path).sort(),
    payload.manifest.entries.map(({ after }) => after.path).sort(),
  );
  const savedBinary = inspected.changes.find(
    ({ after }) => after.path === "binary.dat",
  );
  assert.deepEqual(
    await readFile(
      join(inspected.source.blobDirectory, savedBinary.after.hash),
    ),
    binary,
  );
  assert.equal(inspected.source.manifestPath, join(savedPath, "manifest.json"));
  assert.equal(inspected.source.manifestHash, record.ready.manifestHash);
  assert.equal(
    inspected.changes.find(({ after }) => after.path === "removed.txt").after
      .kind,
    "deleted",
  );
  const state = await f.store.loadRun(f.created.state.runId);
  assert.equal(state.preservationRecords.length, 1);
  assert.deepEqual(state.pipelineState, f.created.state.pipelineState);
  assert.ok(JSON.stringify(state).length < 16000);
  const paths = payload.manifest.entries.map(({ after }) => after.path);
  await f.restore(paths, "before");
  assert.equal(
    await readFile(join(f.projectPath, "first.txt"), "utf8"),
    "baseline\n",
  );
  await f.restore(paths, "after");
  assert.equal(
    await readFile(join(f.projectPath, "first.txt"), "utf8"),
    "workspace\n",
  );
  assert.deepEqual(await readFile(join(f.projectPath, "binary.dat")), binary);
  assert.equal(
    await readlink(join(f.projectPath, "link")),
    "/unavailable/reference",
  );
  assert.ok((await lstat(join(f.projectPath, "script.sh"))).mode & 0o111);
  await assert.rejects(lstat(join(f.projectPath, "removed.txt")), {
    code: "ENOENT",
  });
  assert.equal(
    (await f.git.snapshot({ projectPath: f.projectPath })).indexFingerprint,
    before.indexFingerprint,
  );
  await assert.rejects(
    f.store.writeRunArtifact(
      f.created.lease,
      `.preservation-${f.preservationId}.json`,
      "{}",
    ),
    { code: "ERR_UNSAFE_RUN_ARTIFACT_PATH" },
  );
});

test("stop reconciliation settles only an existing restoration intent with its exact authority", async (t) => {
  const f = await fixture(t);
  const path = "first.txt";
  const workspaceFile = join(f.projectPath, path);
  const unfinished = Buffer.from("unfinished\n");
  await f.write(path, unfinished);
  const captured = await f.capture();
  const assertSavedWork = async () => {
    const saved = await f.read({ includeSources: true });
    assert.deepEqual(saved.record, captured);
    const entry = saved.changes.find(({ after }) => after.path === path);
    assert.deepEqual(
      await readFile(join(saved.source.blobDirectory, entry.after.hash)),
      unfinished,
    );
  };
  const request = {
    preservationId: f.preservationId,
    operationId: randomUUID(),
    paths: [path],
    target: "before",
    expectedSnapshot: await f.git.snapshot({ projectPath: f.projectPath }),
  };
  await assert.rejects(
    f.retry({
      ...request,
      signal: AbortSignal.abort(new Error("Interrupted restoration")),
    }),
    /Interrupted restoration/u,
  );
  const current = await f.store.transitionRun(f.lease, {
    pipelineState: { workflowState: "IMPLEMENT" },
  });
  await f.store.requestOperatorStop({
    runId: current.runId,
    kind: "cancel_requested",
    expectedRevision: current.revision,
    idempotencyKey: "preservation-stop",
  });
  const stopped = await f.store.loadRun(current.runId);
  const unstarted = { ...request, operationId: randomUUID() };
  assert.equal(await f.reconcile(unstarted), null);
  assert.deepEqual(await f.store.loadRun(current.runId), stopped);
  await assert.rejects(f.retry(unstarted), {
    code: "ERR_STOP_RECONCILIATION_REQUIRED",
  });
  const noApplication = { git: withoutApplication(f.git) };
  await assert.rejects(
    f.reconcile({ ...request, target: "after" }, noApplication),
    { code: "ERR_INVALID_PRESERVATION" },
  );
  assert.deepEqual(await f.store.loadRun(current.runId), stopped);
  assert.deepEqual(await readFile(workspaceFile), unfinished);
  await assertSavedWork();
  const receipt = await f.reconcile(request);
  assert.equal(receipt.complete, true);
  assert.equal(await readFile(workspaceFile, "utf8"), "baseline\n");
  const settled = await f.store.loadRun(current.runId);
  const records = await recordFiles(f.created.directoryPath);
  assert.deepEqual(await f.reconcile(request, noApplication), receipt);
  assert.deepEqual(await f.store.loadRun(current.runId), settled);
  assert.deepEqual(await recordFiles(f.created.directoryPath), records);
  assert.equal(await readFile(workspaceFile, "utf8"), "baseline\n");
  await assertSavedWork();
  await f.store.settleCheckpoint(f.lease, (latest) => ({
    patch: {
      pipelineState: { ...latest.pipelineState, workflowState: "CANCELED" },
      pause: {
        reason: "operator_canceled",
        resumeAction: null,
        operatorResume: {
          workflowState: "IMPLEMENT",
          pause: null,
          activeTurn: null,
        },
      },
    },
  }));
});

test("preservation journal continuity permits only one runner-owned record change", () => {
  const reference = () => ({
    id: randomUUID(),
    fileId: randomUUID(),
    hash: "a".repeat(64),
    identity: { device: "1", inode: "2" },
  });
  const first = reference();
  const second = reference();
  const appended = reference();
  const updatedFirst = { ...reference(), id: first.id };
  const updatedSecond = { ...reference(), id: second.id };
  const previous = {
    preservationRecords: [first, second],
    revision: 1,
    updatedAt: "2026-01-01T00:00:00.000Z",
    pipelineState: { workflowState: "IMPLEMENT" },
  };
  const next = {
    ...previous,
    revision: 2,
    updatedAt: "2026-01-01T00:00:01.000Z",
  };
  const publication = { actor: "runner", phase: "preservation" };
  const append = { ...next, preservationRecords: [first, second, appended] };
  assertPreservationContinuity(previous, append, publication);
  assertPreservationContinuity(
    previous,
    { ...next, preservationRecords: [updatedFirst, second] },
    publication,
  );
  assertPreservationContinuity(
    previous,
    { ...next, pipelineState: { workflowState: "REVIEW" } },
    { actor: "worker", phase: "implement" },
  );

  for (const [label, current, activity = publication] of [
    ["wrong actor", append, { ...publication, actor: "worker" }],
    ["wrong phase", append, { ...publication, phase: "implement" }],
    [
      "concurrent workflow change",
      { ...append, pipelineState: { workflowState: "REVIEW" } },
    ],
    ["removed record", { ...next, preservationRecords: [first] }],
    ["reordered records", { ...next, preservationRecords: [second, first] }],
    [
      "two appended records",
      { ...next, preservationRecords: [first, second, appended, reference()] },
    ],
    [
      "two updated records",
      { ...next, preservationRecords: [updatedFirst, updatedSecond] },
    ],
    [
      "append and update",
      { ...append, preservationRecords: [updatedFirst, second, appended] },
    ],
  ]) {
    assert.throws(
      () => assertPreservationContinuity(previous, current, activity),
      { code: "ERR_INVALID_PRESERVATION" },
      label,
    );
  }
});

test("rejects index drift during temporary publication before replacing workspace content", async (t) => {
  const f = await fixture(t);
  const path = "first.txt";
  const workspaceFile = join(f.projectPath, path);
  const unfinished = Buffer.from("unfinished\n");
  await f.write(path, unfinished);
  const { ino } = await lstat(workspaceFile);
  const captured = await f.capture();
  f.boundary(async ({ phase }) => {
    if (phase === "path-prepared") await f.command("add", path);
  });
  await assert.rejects(f.restore([path], "before"), {
    code: "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED",
    changes: ["index"],
  });
  assert.equal((await lstat(workspaceFile)).ino, ino);
  assert.deepEqual(await readFile(workspaceFile), unfinished);
  const saved = await f.read({ includeSources: true });
  assert.deepEqual(saved.record, captured);
  const entry = saved.changes.find(({ after }) => after.path === path);
  assert.deepEqual(
    await readFile(join(saved.source.blobDirectory, entry.after.hash)),
    unfinished,
  );
});
