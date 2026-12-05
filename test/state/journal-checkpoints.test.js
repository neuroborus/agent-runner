import assert from "node:assert/strict";
import { ChildProcess, execFile } from "node:child_process";
import crypto from "node:crypto";
import nativeFilesystem, {
  constants,
  copyFileSync,
  mkdirSync,
  readdirSync,
  renameSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import {
  appendFile,
  copyFile,
  cp,
  link,
  mkdir,
  mkdtemp,
  open,
  readFile,
  readdir,
  rename,
  rm,
  stat,
  utimes,
  writeFile,
} from "node:fs/promises";
import filesystem from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import {
  createPlanAuthoringState,
  planAuthoringPipeline,
} from "@agent-runner/plan-authoring";
import {
  createPlanExecutionState,
  planExecutionPipeline,
} from "@agent-runner/plan-execution";

import {
  createOwnershipDiagnostic,
  readProcessIdentity,
  resolveOwnedProcessLauncher,
  spawnOwnedProcess,
  terminateOwnedProcess,
} from "../../src/platform/index.js";
import { createStopMonitor } from "../../src/runner/stops.js";
import { inspectTrustedRequirements } from "../../src/runner/trusted-requirements.js";
import {
  createTrustedValidationService,
  createTrustedValidationSnapshot,
  runExactCommand,
} from "../../src/trusted-validation/index.js";
import { sandboxTrustedCommand } from "../../src/trusted-validation/execution.js";

import {
  createRunStore,
  RunObservationBusyError,
} from "../../src/state/index.js";
import { createStateJournal } from "../../src/state/journal.js";
import { createRunner } from "../../src/runner/index.js";
import { createMcpControlPlane } from "../../src/mcp/index.js";
import { main } from "../../src/index.js";

async function fixture(
  t,
  { pipelineId = "plan-execution", runInput = {}, ...options } = {},
) {
  const root = await mkdtemp(join(tmpdir(), "agent-runner-checkpoint-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = {
    pipelineId,
    pipelineStateVersion: 1,
    projectPath: join(root, "project"),
    taskPath: join(root, "task"),
    roles: { worker: { backend: "codex", model: "base" } },
    pipelineState: { workflowState: "IMPLEMENT" },
    ...runInput,
  };
  await Promise.all([mkdir(input.projectPath), mkdir(input.taskPath)]);
  const stateRoot = join(root, "state");
  const store = createRunStore({ stateRoot, ...options });
  const created = await store.createRun(input);
  t.after(() => created.lease.release().catch(() => {}));
  return { store, created, input, stateRoot };
}

// Count decoding separately from full state validation's project-path access.
// No elapsed-time assertions or production cache-inspection API are needed.
function eventDecodes(t, onEvent = () => {}) {
  const parse = JSON.parse;
  const revisions = [];
  const normalized = [];
  Object.defineProperty(revisions, "normalized", { value: normalized });
  t.mock.method(JSON, "parse", (...args) => {
    const value = parse(...args);
    if (value?.state?.runId && value?.recordedAt) {
      revisions.push(value.revision);
      onEvent(value);
      const projectPath = value.state.projectPath;
      let inspected = false;
      Object.defineProperty(value.state, "projectPath", {
        enumerable: true,
        get() {
          if (!inspected) normalized.push(value.revision);
          inspected = true;
          return projectPath;
        },
      });
    }
    return value;
  });
  return revisions;
}

async function seedActivities(f, count, message, base = f.created.state) {
  const expected = [];
  const segments = [""];
  let latest;
  for (let index = 0; index <= count; index += 1) {
    const revision = base.revision + index + 1;
    latest = { ...base, revision, counters: { rounds: index + 1 } };
    const activity =
      index === count
        ? null
        : {
            actor: "runner",
            phase: "run",
            kind: "recorded",
            message,
          };
    if (activity)
      expected.push({ revision, recordedAt: latest.updatedAt, ...activity });
    const segment = Math.floor(index / 100);
    segments[segment] =
      (segments[segment] ?? "") +
      `${JSON.stringify({
        schemaVersion: latest.schemaVersion,
        revision,
        runId: latest.runId,
        recordedAt: latest.updatedAt,
        state: latest,
        activity,
      })}\n`;
  }
  for (const [index, source] of segments.entries())
    await appendFile(
      join(
        f.created.directoryPath,
        index === 0
          ? "events.jsonl"
          : `events-${String(index).padStart(6, "0")}.jsonl`,
      ),
      source,
    );
  await writeFile(
    join(f.created.directoryPath, "state.json"),
    JSON.stringify(latest),
  );
  return { expected, latest };
}

test("repeated control claims preserve unchanged journal certification during warm and cold reads", async (t) => {
  let publications = 0;
  const { store, created, stateRoot } = await fixture(t, {
    onLeasePublicationBoundary: async ({ filePath, phase }) => {
      if (filePath.includes("/.mutation-") && phase === "published")
        publications += 1;
    },
  });
  const { runId } = created.state;
  const latest = await store.transitionRun(created.lease, {
    counters: { rounds: 1 },
  });
  const journalPath = join(created.directoryPath, "events.jsonl");
  const original = await readFile(journalPath);
  await store.loadRun(runId);
  const decoded = eventDecodes(t);
  const nativeLstat = filesystem.lstat;
  let publishing = false;
  const mockedLstat = t.mock.method(
    filesystem,
    "lstat",
    async (path, options) => {
      const metadata = await nativeLstat(path, options);
      if (path === created.directoryPath && options?.bigint && !publishing) {
        publishing = true;
        try {
          // The public artifact operation runs the real choosing/ready protocol
          // without appending a journal event. Await every publication at the
          // observation boundary, independently of filesystem scheduling.
          for (let index = 0; index < 4; index += 1)
            await store.writeRunArtifact(
              created.lease,
              "control-note.md",
              "Note.\n",
            );
        } finally {
          publishing = false;
        }
      }
      return metadata;
    },
  );
  syncBuiltinESMExports();
  try {
    publications = 0;
    assert.deepEqual(await store.loadRun(runId), latest);
    assert.ok(publications >= 4);
    assert.deepEqual(
      decoded,
      [],
      "control publications do not revalidate history",
    );
    assert.equal(
      (await store.readPublicActivity(runId)).cursor,
      latest.revision,
    );
    assert.deepEqual(decoded, [], "covered projections need no event decoding");
    assert.deepEqual(
      await createRunStore({ stateRoot }).loadRun(runId),
      latest,
    );
    assert.deepEqual(
      decoded,
      [1, 2],
      "cold reads still validate every event once",
    );
    assert.deepEqual(await readFile(journalPath), original);
  } finally {
    mockedLstat.mock.restore();
    syncBuiltinESMExports();
  }
});

test("repeated validated reads decode only appended records across transitions and segments", async (t) => {
  const { store, created, stateRoot } = await fixture(t);
  const { runId } = created.state;
  await store.loadRun(runId);
  const decoded = eventDecodes(t);
  for (let rounds = 1; rounds <= 4; rounds += 1) {
    decoded.length = 0;
    const next = await store.transitionRun(created.lease, {
      counters: { rounds },
    });
    assert.deepEqual(decoded, [next.revision]);
    decoded.length = 0;
    assert.deepEqual(await store.loadRun(runId), next);
    assert.deepEqual(await store.readPublicActivity(runId), {
      cursor: next.revision,
      activities: [
        {
          revision: 1,
          recordedAt: created.state.createdAt,
          actor: "runner",
          phase: "run",
          kind: "created",
          message: "Run created.",
        },
      ],
    });
    assert.deepEqual(await store.recoverRun(created.lease), next);
    assert.deepEqual(await store.loadRun(runId), next);
    assert.deepEqual(decoded, []);
  }
  // Small legal segments exercise suffix continuity without a large fixture.
  const previous = await store.loadRun(runId);
  const state = {
    ...previous,
    revision: previous.revision + 1,
    counters: { rounds: 5 },
  };
  await writeFile(
    join(created.directoryPath, "events-000001.jsonl"),
    `${JSON.stringify({
      schemaVersion: state.schemaVersion,
      revision: state.revision,
      runId,
      recordedAt: state.updatedAt,
      state,
      activity: null,
    })}\n`,
  );
  decoded.length = 0;
  assert.deepEqual(await store.loadRun(runId), state);
  assert.deepEqual(decoded, [state.revision]);
  assert.deepEqual(
    await createRunStore({ stateRoot }).loadRunHistory(runId),
    await store.loadRunHistory(runId),
  );
  await store.recoverRun(created.lease);
  const progress = await readFile(join(created.directoryPath, "progress.md"));
  await created.lease.release();
  const coldStore = createRunStore({ stateRoot });
  const coldLease = await coldStore.acquireRunLease(runId);
  try {
    await coldStore.recoverRun(coldLease);
  } finally {
    await coldLease.release();
  }
  assert.deepEqual(
    await readFile(join(created.directoryPath, "progress.md")),
    progress,
  );
});

test("changed prefix bytes, restored mtimes, and replacements never bypass validation", async (t) => {
  const { store, created } = await fixture(t);
  const { runId } = created.state;
  await store.transitionRun(created.lease, { counters: { rounds: 1 } });
  const path = join(created.directoryPath, "events.jsonl");
  const original = await readFile(path, "utf8");
  const metadata = await stat(path);
  for (const replacement of [false, true]) {
    await store.loadRun(runId);
    const changed = original.replace('"model":"base"', '"model":"fake"');
    assert.equal(Buffer.byteLength(changed), Buffer.byteLength(original));
    const destination = replacement ? `${path}.replacement` : path;
    await writeFile(destination, changed);
    if (replacement) await rename(destination, path);
    await utimes(path, metadata.atime, metadata.mtime);
    await assert.rejects(store.loadRun(runId), {
      code: "ERR_INVALID_EVENT_LOG",
    });
    await writeFile(path, original);
  }
  await store.loadRun(runId);
  const decoded = eventDecodes(t);
  await copyFile(path, `${path}.replacement`);
  await rename(`${path}.replacement`, path);
  await store.loadRun(runId);
  assert.deepEqual(
    decoded,
    [1, 2],
    "even identical replacement bytes require cold validation",
  );
  decoded.length = 0;
  const priorDirectory = `${created.directoryPath}.prior`;
  await rename(created.directoryPath, priorDirectory);
  await mkdir(created.directoryPath);
  for (const filename of ["events.jsonl", "state.json"])
    await rename(
      join(priorDirectory, filename),
      join(created.directoryPath, filename),
    );
  await store.loadRun(runId);
  assert.deepEqual(
    decoded,
    [1, 2],
    "directory replacement invalidates the checkpoint",
  );
});

test("a prefix changed during suffix validation is revalidated even with restored mtime", async (t) => {
  const { store, created } = await fixture(t);
  const { runId } = created.state;
  const previous = await store.transitionRun(created.lease, {
    counters: { rounds: 1 },
  });
  await store.loadRun(runId);
  const path = join(created.directoryPath, "events.jsonl");
  const original = await readFile(path, "utf8");
  const metadata = await stat(path);
  const state = { ...previous, revision: 3, counters: { rounds: 2 } };
  await writeFile(
    join(created.directoryPath, "events-000001.jsonl"),
    `${JSON.stringify({
      schemaVersion: state.schemaVersion,
      revision: 3,
      runId,
      recordedAt: state.updatedAt,
      state,
      activity: null,
    })}\n`,
  );
  let changed = false;
  const decoded = eventDecodes(t, (event) => {
    if (event.revision !== 3 || changed) return;
    changed = true;
    writeFileSync(path, original.replace("Run created.", "Run updated."));
    utimesSync(path, metadata.atime, metadata.mtime);
  });
  assert.deepEqual(await store.loadRun(runId), state);
  assert.deepEqual(decoded, [3, 1, 2, 3]);
});

test("namespace changes during suffix validation require canonical proof", async (t) => {
  for (const contiguous of [true, false]) {
    await t.test(contiguous ? "appended segment" : "segment gap", async (t) => {
      const { store, created } = await fixture(t);
      const { runId } = created.state;
      const previous = await store.transitionRun(created.lease, {
        counters: { rounds: 1 },
      });
      function record(revision) {
        const state = {
          ...previous,
          revision,
          counters: { rounds: revision - 1 },
        };
        return {
          state,
          source: `${JSON.stringify({
            schemaVersion: state.schemaVersion,
            revision,
            runId,
            recordedAt: state.updatedAt,
            state,
            activity: null,
          })}\n`,
        };
      }
      await writeFile(
        join(created.directoryPath, "events-000001.jsonl"),
        record(3).source,
      );
      const next = record(4);
      let changed = false;
      const decoded = eventDecodes(t, (event) => {
        if (event.revision !== 3 || changed) return;
        changed = true;
        writeFileSync(
          join(
            created.directoryPath,
            contiguous ? "events-000002.jsonl" : "events-000003.jsonl",
          ),
          next.source,
        );
      });
      if (contiguous) {
        assert.deepEqual(await store.loadRun(runId), next.state);
        assert.deepEqual(
          decoded.filter((revision) => revision <= 2),
          [1, 2],
        );
        // Complete state publication so this read tests the new certificate,
        // rather than the separate canonical proof for an older lagging state.
        await writeFile(
          join(created.directoryPath, "state.json"),
          JSON.stringify(next.state),
        );
        decoded.length = 0;
        assert.deepEqual(await store.loadRun(runId), next.state);
        assert.deepEqual(
          decoded,
          [],
          "the new complete prefix can be certified",
        );
      } else {
        await assert.rejects(store.loadRun(runId), {
          code: "ERR_INVALID_EVENT_LOG",
        });
      }
      assert.equal(changed, true);
    });
  }
});

test("snapshot mismatch, old lagging snapshots, and partial tails require canonical proof", async (t) => {
  const { store, created } = await fixture(t);
  const { runId } = created.state;
  for (let rounds = 1; rounds <= 3; rounds += 1)
    await store.transitionRun(created.lease, { counters: { rounds } });
  const latest = await store.loadRun(runId);
  const statePath = join(created.directoryPath, "state.json");
  await writeFile(
    statePath,
    JSON.stringify({ ...latest, counters: { rounds: 99 } }),
  );
  await assert.rejects(store.loadRun(runId), { code: "ERR_INVALID_RUN_STATE" });
  await writeFile(statePath, JSON.stringify(latest));
  await store.loadRun(runId);
  await writeFile(statePath, JSON.stringify(created.state));
  const decoded = eventDecodes(t);
  assert.deepEqual(await store.loadRun(runId), latest);
  assert.deepEqual(decoded, [1, 2, 3, 4]);
  await appendFile(join(created.directoryPath, "events.jsonl"), '{"partial":');
  assert.deepEqual(await store.recoverRun(created.lease), latest);
  assert.ok(
    (
      await readFile(join(created.directoryPath, "events.jsonl"), "utf8")
    ).endsWith("\n"),
  );
});

test("journal recovery returns its verified immutable value while preserving the original capture", async (t) => {
  const { store, created } = await fixture(t);
  const directory = created.directoryPath;
  const { runId } = created.state;
  const latest = await store.transitionRun(created.lease, {
    counters: { rounds: 1 },
  });
  const journal = createStateJournal({ onTransitionBoundary: async () => {} });
  const eventsPath = join(directory, "events.jsonl");
  const statePath = join(directory, "state.json");
  const prefix = await readFile(eventsPath, "utf8");
  const handle = await open(eventsPath, "r");
  const prototype = Object.getPrototypeOf(handle);
  await handle.close();
  const nativeStat = prototype.stat;
  const nativeTruncate = prototype.truncate;
  const inode = (await stat(eventsPath)).ino;
  let truncations = 0;
  const truncateMock = t.mock.method(
    prototype,
    "truncate",
    async function (...args) {
      if ((await nativeStat.call(this)).ino === inode) truncations += 1;
      return nativeTruncate.apply(this, args);
    },
  );
  try {
    for (const lagged of [false, true]) {
      if (lagged) await writeFile(statePath, JSON.stringify(created.state));
      const capture = await journal.loadSnapshot(directory, runId);
      assert.equal(capture.stateLagged, lagged);
      const recovered = await journal.recover(directory, capture);
      assert.equal(recovered, capture, "no tail requires no replacement proof");
      assert.equal(recovered.hasPartialTail, false);
      assert.equal(Object.isFrozen(recovered), true);
      assert.deepEqual(JSON.parse(await readFile(statePath, "utf8")), latest);
      assert.equal(await readFile(eventsPath, "utf8"), prefix);
      assert.equal(truncations, 0);
    }
    await appendFile(eventsPath, '{"partial":');
    const capture = await journal.loadSnapshot(directory, runId);
    const original = structuredClone(capture);
    assert.equal(capture.hasPartialTail, true);
    const recovered = await journal.recover(directory, capture);
    assert.notEqual(recovered, capture);
    assert.equal(recovered.hasPartialTail, false);
    assert.equal(recovered.certificate, capture.certificate);
    assert.equal(recovered.state, capture.state);
    assert.equal(recovered.lastEvent, capture.lastEvent);
    assert.equal(recovered.validByteLength, capture.validByteLength);
    assert.deepEqual(capture, original);
    assert.equal(Object.isFrozen(recovered), true);
    assert.equal(Object.isFrozen(recovered.fileObservations), true);
    assert.equal(Object.isFrozen(recovered.fileObservations[0]), true);
    assert.equal(recovered.fileObservations[0].size, Buffer.byteLength(prefix));
    assert.equal(
      capture.fileObservations[0].size,
      Buffer.byteLength(prefix + '{"partial":'),
    );
    assert.equal(truncations, 1);
    assert.equal(await journal.recover(directory, recovered), recovered);
    assert.equal(truncations, 1);
    assert.equal(await readFile(eventsPath, "utf8"), prefix);

    // Independently invoked appends also repair using their own returned value.
    await appendFile(eventsPath, '{"partial":');
    const appendCapture = await journal.loadSnapshot(directory, runId);
    const next = {
      ...latest,
      revision: latest.revision + 1,
      counters: { rounds: 2 },
    };
    await journal.appendTransition(directory, next, appendCapture, null);
    assert.equal(truncations, 2);
    assert.equal(appendCapture.hasPartialTail, true);
    const source = await readFile(eventsPath, "utf8");
    assert.equal(source.slice(0, prefix.length), prefix);
    assert.deepEqual(JSON.parse(source.slice(prefix.length)).state, next);
    assert.deepEqual(JSON.parse(await readFile(statePath, "utf8")), next);
    assert.match(
      await readFile(join(directory, "progress.md"), "utf8"),
      new RegExp(`Revision: ${next.revision}\\n`, "u"),
    );
  } finally {
    truncateMock.mock.restore();
  }
});

test("tail repair rejects changed original proof and unverified post-truncation evidence", async (t) => {
  for (const change of [
    "before-prefix",
    "before-namespace",
    "after-prefix",
    "after-namespace",
    "after-size",
  ]) {
    await t.test(change, async (t) => {
      const { created } = await fixture(t);
      const directory = created.directoryPath;
      const eventsPath = join(directory, "events.jsonl");
      const statePath = join(directory, "state.json");
      const progressPath = join(directory, "progress.md");
      const prefix = await readFile(eventsPath, "utf8");
      const state = await readFile(statePath, "utf8");
      const progress = await readFile(progressPath, "utf8");
      await appendFile(eventsPath, '{"partial":');
      const journal = createStateJournal({
        onTransitionBoundary: async () => {},
      });
      const capture = await journal.loadSnapshot(
        directory,
        created.state.runId,
      );
      const original = structuredClone(capture);
      const mutate = async () => {
        if (change.endsWith("prefix")) {
          const source = await readFile(eventsPath, "utf8");
          await writeFile(eventsPath, source.replace("IMPLEMENT", "CORRUPTED"));
        } else if (change.endsWith("namespace")) {
          await writeFile(join(directory, "events-000001.jsonl"), "");
        }
      };
      const handle = await open(eventsPath, "r");
      const prototype = Object.getPrototypeOf(handle);
      await handle.close();
      const nativeStat = prototype.stat;
      const nativeTruncate = prototype.truncate;
      const inode = (await stat(eventsPath)).ino;
      let truncations = 0;
      const truncateMock = t.mock.method(
        prototype,
        "truncate",
        async function (...args) {
          if ((await nativeStat.call(this)).ino !== inode)
            return nativeTruncate.apply(this, args);
          truncations += 1;
          if (change === "after-size") return;
          await nativeTruncate.apply(this, args);
          await mutate();
        },
      );
      try {
        if (change.startsWith("before")) await mutate();
        await assert.rejects(journal.recover(directory, capture), {
          code: "ERR_INVALID_EVENT_LOG",
        });
        assert.equal(truncations, change.startsWith("before") ? 0 : 1);
        assert.deepEqual(capture, original);
        assert.equal(capture.hasPartialTail, true);
        assert.equal(await readFile(statePath, "utf8"), state);
        assert.equal(await readFile(progressPath, "utf8"), progress);
        if (change.endsWith("size"))
          assert.equal(
            await readFile(eventsPath, "utf8"),
            prefix + '{"partial":',
          );
      } finally {
        truncateMock.mock.restore();
      }
    });
  }
});

test("bounded checkpoint retention evicts older runs without losing canonical history", async (t) => {
  const { store, created, input } = await fixture(t);
  await store.loadRun(created.state.runId);
  const runs = [created.state];
  for (let index = 0; index < 8; index += 1) {
    const next = await store.createRun(input);
    await next.lease.release();
    runs.push(await store.loadRun(next.state.runId));
  }
  const decoded = eventDecodes(t);
  assert.equal((await store.readPublicActivity(runs.at(-1).runId)).cursor, 1);
  assert.deepEqual(await store.loadRun(runs.at(-1).runId), runs.at(-1));
  assert.deepEqual(decoded, []);
  assert.equal((await store.readPublicActivity(runs[0].runId)).cursor, 1);
  assert.deepEqual(decoded, [1]);
  assert.deepEqual(await store.loadRun(runs[0].runId), runs[0]);
});

test("checkpoint byte overflow falls back to complete validation", async (t) => {
  const { store, created } = await fixture(t);
  await seedActivities({ created }, 1030, "Checkpoint recorded.");
  const latest = await store.transitionRun(created.lease, {
    pipelineState: {
      workflowState: "IMPLEMENT",
      records: Array(90).fill("x".repeat(100_000)),
    },
  });
  await store.loadRun(latest.runId);
  const decoded = eventDecodes(t);
  assert.deepEqual(await store.loadRun(latest.runId), latest);
  assert.equal(decoded.normalized.length, latest.revision);
  decoded.normalized.length = 0;
  assert.equal(
    (await store.readPublicActivity(latest.runId, { limit: 1 })).activities[0]
      .revision,
    1,
  );
  assert.equal(
    decoded.normalized.length,
    latest.revision,
    "unretained checkpoints still validate complete history",
  );
  await store.recoverRun(created.lease);
  const progress = await readFile(
    join(created.directoryPath, "progress.md"),
    "utf8",
  );
  assert.equal(
    progress.split("\n").filter((line) => line.startsWith("- ")).length,
    1031,
  );
  decoded.normalized.length = 0;
  const next = await store.transitionRun(created.lease, {
    counters: { rounds: 2000 },
  });
  assert.equal(
    decoded.normalized.length,
    next.revision,
    "unretained operation-local certificates prevent a second historical normalization",
  );
  let published;
  await publishDuringStreams(
    t,
    join(created.directoryPath, "events-000010.jsonl"),
    [1],
    async () => {
      // Keep the capture oversized without another large event.
      published = await store.transitionRun(
        created.lease,
        {
          counters: { rounds: 2001 },
          pipelineState: { workflowState: "IMPLEMENT" },
        },
        { activity: concurrentActivity },
      );
    },
    { afterRead: true },
  );
  assert.equal(
    (await store.readPublicActivity(latest.runId, { limit: 1 })).cursor,
    1,
  );
  const tail = await store.readPublicActivity(latest.runId, {
    afterRevision: next.revision,
  });
  assert.deepEqual(pageEntries(tail), [
    { revision: published.revision, message: concurrentActivity.message },
  ]);
  assert.equal(tail.cursor, published.revision);
});

test("combined checkpoint bytes evict runs before the entry cap", async (t) => {
  const { store, input } = await fixture(t);
  const runs = [];
  for (let index = 0; index < 4; index += 1) {
    const run = await store.createRun({
      ...input,
      pipelineState: {
        workflowState: "IMPLEMENT",
        records: Array(22).fill("x".repeat(100_000)),
      },
    });
    await run.lease.release();
    runs.push(run.state);
  }
  const decoded = eventDecodes(t);
  await store.loadRun(runs.at(-1).runId);
  assert.deepEqual(decoded.normalized, []);
  assert.deepEqual(await store.loadRun(runs[0].runId), runs[0]);
  assert.deepEqual(decoded.normalized, [1]);
});

test("publication interruption clears projections populated by callback reads at every boundary", async (t) => {
  let interruptPublication;
  const { store, created } = await fixture(t, {
    async onTransitionBoundary(point) {
      await interruptPublication?.(point);
    },
  });
  const { runId } = created.state;
  const statePath = join(created.directoryPath, "state.json");
  const progressPath = join(created.directoryPath, "progress.md");
  const { latest } = await seedActivities(
    { created },
    1030,
    "Checkpoint recorded.",
  );
  await store.loadRun(runId);
  const decoded = eventDecodes(t);
  let current = latest;
  for (const boundary of [
    "event-appended",
    "state-replaced",
    "progress-replaced",
  ]) {
    const revision = current.revision + 1;
    const counters = { rounds: current.counters.rounds + 1 };
    const message = `Interrupted publication at ${boundary}.`;
    const interruption = new Error(message);
    let callbackPage;
    interruptPublication = async (point) => {
      if (point !== boundary) return;
      decoded.length = 0;
      callbackPage = await store.readPublicActivity(runId);
      assert.equal(decoded.at(-1), revision, "callback reads the new event");
      throw interruption;
    };
    await assert.rejects(
      store.transitionRun(
        created.lease,
        { counters },
        {
          expectedRevision: current.revision,
          activity: {
            actor: "runner",
            phase: "run",
            kind: "recorded",
            message,
          },
        },
      ),
      (error) => error === interruption,
    );
    interruptPublication = undefined;

    decoded.normalized.length = 0;
    const page = await store.readPublicActivity(runId);
    assert.equal(page.cursor, 50);
    assert.deepEqual(page, callbackPage);
    assert.deepEqual(
      decoded.normalized,
      Array.from({ length: revision }, (_, index) => index + 1),
      "the next read revalidates every revision",
    );

    await rm(progressPath);
    current = await store.recoverRun(created.lease);
    assert.equal(current.revision, revision);
    assert.deepEqual(current.counters, counters);
    assert.deepEqual(JSON.parse(await readFile(statePath, "utf8")), current);
    const progress = await readFile(progressPath, "utf8");
    assert.ok(progress.includes(`\nRevision: ${revision}\n`));
    assert.match(progress, /Checkpoint recorded\./u);
    assert.ok(progress.endsWith(` — runner/run/recorded: ${message}\n`));

    decoded.normalized.length = 0;
    assert.deepEqual(await store.readPublicActivity(runId), page);
    assert.deepEqual(decoded.normalized, [], "recovery warms the checkpoint");
  }
});

test("progress and activity revalidate prefix bytes after publication callbacks", async (t) => {
  let changePrefix;
  const { store, created } = await fixture(t, {
    async onTransitionBoundary(boundary) {
      if (boundary === "state-replaced" && changePrefix) await changePrefix();
    },
  });
  const { runId } = created.state;
  const path = join(created.directoryPath, "events.jsonl");
  changePrefix = async () => {
    const metadata = await stat(path);
    const source = await readFile(path, "utf8");
    await writeFile(path, source.replace("Run created.", "Run updated."));
    await utimes(path, metadata.atime, metadata.mtime);
  };
  await assert.rejects(
    store.transitionRun(created.lease, { counters: { rounds: 1 } }),
    { code: "ERR_INVALID_EVENT_LOG" },
  );
  assert.equal(
    (await store.readPublicActivity(runId)).activities[0].message,
    "Run updated.",
  );
  changePrefix = null;
  await store.recoverRun(created.lease);
  const progressPath = join(created.directoryPath, "progress.md");
  assert.match(await readFile(progressPath, "utf8"), /Run updated\./u);
  changePrefix = async () => {
    const source = await readFile(path, "utf8");
    await writeFile(path, source.replace('"model":"base"', '"model":"fake"'));
  };
  await assert.rejects(
    store.transitionRun(created.lease, { counters: { rounds: 2 } }),
    { code: "ERR_INVALID_EVENT_LOG" },
  );
  await assert.rejects(store.readPublicActivity(runId), {
    code: "ERR_INVALID_EVENT_LOG",
  });
});

test("lock-free activity readers see one complete prefix during interrupted state publication", async (t) => {
  let reached;
  let release;
  const arrived = new Promise((resolve) => {
    reached = resolve;
  });
  const proceed = new Promise((resolve) => {
    release = resolve;
  });
  let pause = false;
  const { store, created, stateRoot } = await fixture(t, {
    async onTransitionBoundary(boundary) {
      if (pause && boundary === "event-appended") {
        reached();
        await proceed;
      }
    },
  });
  const { runId } = created.state;
  pause = true;
  const transition = store.transitionRun(
    created.lease,
    { counters: { rounds: 1 } },
    {
      activity: {
        actor: "worker",
        phase: "implement",
        kind: "summary",
        message: "Candidate updated.",
      },
    },
  );
  try {
    await arrived;
    const peer = createRunStore({ stateRoot });
    const pages = await Promise.all([
      store.readPublicActivity(runId),
      store.readPublicActivity(runId),
      peer.readPublicActivity(runId),
    ]);
    assert.equal(pages[0].cursor, 2);
    assert.equal(pages[0].activities.at(-1).message, "Candidate updated.");
    assert.deepEqual(pages[1], pages[0]);
    assert.deepEqual(pages[2], pages[0]);
  } finally {
    release();
    await transition;
  }
});

const concurrentActivity = {
  actor: "worker",
  phase: "implement",
  kind: "summary",
  message: "Candidate updated.",
};

function pageEntries(page) {
  return page.activities.map(({ revision, message }) => ({
    revision,
    message,
  }));
}

// Publish through the lease owner once each selected stream has taken its
// opening observation of the active segment, before it reads (or immediately
// after the selected read captures its bytes when afterRead is set). Loading a
// snapshot or an extension proof observes that segment twice, and each stream
// observes it when opening and closing, so the three bounded drains open at
// observations three, seven and eleven. Writer observations are excluded.
async function publishDuringStreams(
  t,
  path,
  openings,
  publish,
  { afterRead = false, isPublishing = () => false } = {},
) {
  const metadata = await stat(path, { bigint: true });
  const handle = await open(path, "r");
  const prototype = Object.getPrototypeOf(handle);
  await handle.close();
  const nativeStat = prototype.stat;
  const nativeRead = prototype.read;
  let observations = 0;
  let publishing = false;
  let stream = null;
  t.mock.method(prototype, "stat", async function (...args) {
    const observation = await nativeStat.apply(this, args);
    if (
      !publishing &&
      !isPublishing() &&
      args[0]?.bigint &&
      observation.ino === metadata.ino &&
      openings.includes(++observations)
    )
      stream = this;
    return observation;
  });
  t.mock.method(prototype, "read", async function (...args) {
    if (this !== stream) return nativeRead.apply(this, args);
    // Claim the selected read before awaiting I/O.
    stream = null;
    const captured = afterRead ? await nativeRead.apply(this, args) : null;
    publishing = true;
    try {
      await publish();
    } finally {
      publishing = false;
    }
    return captured ?? nativeRead.apply(this, args);
  });
  return prototype;
}

function publishActivity(store, created, rounds) {
  return store.transitionRun(
    created.lease,
    { counters: { rounds } },
    { activity: concurrentActivity },
  );
}

async function readCanonicalFiles(directory) {
  const names = (await readdir(directory))
    .filter(
      (name) =>
        ["state.json", "progress.md", ".preparation-custody.jsonl"].includes(
          name,
        ) || /^events(?:-[0-9]+)?\.jsonl$/u.test(name),
    )
    .sort();
  return Promise.all(
    names.map(async (name) => [
      name,
      await readFile(join(directory, name), "utf8"),
    ]),
  );
}

function authoringFixture(t, options = {}) {
  return fixture(t, {
    ...options,
    pipelineId: "plan-authoring",
    runInput: {
      pipelineStateVersion: planAuthoringPipeline.stateVersion,
      roles: Object.fromEntries(
        planAuthoringPipeline.roles.map((role) => [role, { backend: "codex" }]),
      ),
      pipelineState: createPlanAuthoringState(),
    },
  });
}

test("public lease observations leave an in-flight publication to its owner", async (t) => {
  const linked = Promise.withResolvers();
  const settle = Promise.withResolvers();
  let leasePath;
  const { store, created, stateRoot } = await authoringFixture(t, {
    async onLeasePublicationBoundary({ filePath, phase }) {
      if (filePath === leasePath && phase === "published") {
        linked.resolve();
        await settle.promise;
      }
    },
  });
  const { directoryPath } = created;
  const { runId } = created.state;
  await created.lease.release();
  leasePath = join(directoryPath, ".lease");
  const acquisition = store.acquireRunLease(runId);
  const observer = createRunStore({ stateRoot });
  const probe = Promise.withResolvers();
  let watching = false;
  const control = createMcpControlPlane({
    runner: createRunner({ runStore: observer }),
    runStore: {
      ...observer,
      waitForRunChange(...args) {
        watching = true;
        return observer.waitForRunChange(...args);
      },
    },
  });
  const abort = new AbortController();
  let waiting;
  try {
    await Promise.race([linked.promise, acquisition]);
    const temporaryName = (await readdir(directoryPath)).find((name) =>
      name.startsWith("..lease.publish."),
    );
    assert.ok(temporaryName);
    const temporaryPath = join(directoryPath, temporaryName);
    const unexpected = join(directoryPath, "unexpected-lease-link");
    const lstat = filesystem.lstat;
    let addLink;
    const inspection = t.mock.method(
      filesystem,
      "lstat",
      async (path, ...args) => {
        if (path === temporaryPath && addLink === "before") {
          addLink = undefined;
          await link(leasePath, unexpected);
        }
        const stats = await lstat(path, ...args);
        if (path === temporaryPath && addLink === "after") {
          addLink = undefined;
          await link(leasePath, unexpected);
        }
        if (watching && path === temporaryPath) probe.resolve();
        return stats;
      },
    );
    syncBuiltinESMExports();
    t.after(() => {
      inspection.mock.restore();
      syncBuiltinESMExports();
    });

    const before = await stat(leasePath, { bigint: true });
    assert.equal(before.nlink, 2n);
    const status = await control.runStatus({ runId });
    assert.equal(status.execution.leaseOwner, "unverifiable");
    const timedOut = await control.runWait({ runId, cursor: 1, timeoutMs: 0 });
    assert.equal(timedOut.timedOut, true);
    assert.equal(timedOut.execution.leaseOwner, "unverifiable");
    waiting = control.runWait(
      { runId, cursor: 1, timeoutMs: 10_000 },
      { signal: abort.signal },
    );
    await Promise.race([probe.promise, waiting]);
    abort.abort();
    await assert.rejects(waiting, { name: "AbortError" });
    for (const path of [leasePath, temporaryPath]) {
      const after = await stat(path, { bigint: true });
      assert.equal(after.ino, before.ino);
      assert.equal(after.nlink, 2n);
    }

    for (const timing of ["before", "after"]) {
      addLink = timing;
      try {
        await assert.rejects(
          control.runStatus({ runId }),
          { code: "ERR_UNSAFE_STATE_FILE" },
          `Added a third link ${timing} the temporary path observation.`,
        );
        for (const path of [leasePath, temporaryPath, unexpected]) {
          const after = await stat(path, { bigint: true });
          assert.equal(after.ino, before.ino);
          assert.equal(after.nlink, 3n);
        }
      } finally {
        addLink = undefined;
        await rm(unexpected, { force: true });
      }
    }

    settle.resolve();
    await acquisition;
    await assert.rejects(stat(temporaryPath), { code: "ENOENT" });
    const settled = await control.runStatus({ runId });
    assert.equal(settled.execution.leaseOwner, "live");
    await link(leasePath, unexpected);
    try {
      await assert.rejects(control.runStatus({ runId }), {
        code: "ERR_UNSAFE_STATE_FILE",
      });
      assert.equal((await stat(unexpected)).nlink, 2);
    } finally {
      await rm(unexpected);
    }
  } finally {
    abort.abort();
    await waiting?.catch(() => {});
    settle.resolve();
    await (await acquisition).release();
  }
});

function interceptOpen(t, intercept) {
  const nativeOpen = filesystem.open;
  const mocked = t.mock.method(filesystem, "open", (path, flags, mode) =>
    intercept(path, flags, () => nativeOpen(path, flags, mode)),
  );
  syncBuiltinESMExports();
  t.after(() => {
    mocked.mock.restore();
    syncBuiltinESMExports();
  });
}

function replaceOnSnapshotStat(t, { created }, replace, afterOpen = () => {}) {
  const path = join(created.directoryPath, "state.json");
  let pending = 0;
  let replacing = false;
  let replacements = 0;
  interceptOpen(t, async (filePath, _flags, openFile) => {
    const handle = await openFile();
    if (replacing) return handle;
    afterOpen(filePath, handle);
    if (filePath === path && pending > 0) {
      const handleStat = handle.stat.bind(handle);
      const readFile = handle.readFile.bind(handle);
      let detached = false;
      t.mock.method(handle, "stat", async (...args) => {
        if (detached || replacing || pending === 0) return handleStat(...args);
        pending -= 1;
        replacing = true;
        try {
          await replace(++replacements, handle);
          const observed = await handleStat(...args);
          assert.equal(Number(observed.nlink), 0);
          detached = true;
          return observed;
        } finally {
          replacing = false;
        }
      });
      t.mock.method(handle, "readFile", (...args) => {
        // A successful predecessor read leaves the real successor in place.
        if (detached) pending = 0;
        return readFile(...args);
      });
    }
    return handle;
  });
  return {
    arm: (count = 1) => {
      pending = count;
    },
    get replacements() {
      return replacements;
    },
  };
}

test("public snapshot observations retain a publication that exhausts strict admission", async (t) => {
  const f = await authoringFixture(t);
  const { store, created, stateRoot } = f;
  const { runId } = created.state;
  const path = join(created.directoryPath, "state.json");
  const observer = createRunStore({ stateRoot });
  let published;
  let canonical;
  const race = replaceOnSnapshotStat(t, f, async (count) => {
    published = await store.transitionRun(
      created.lease,
      {
        counters: { revisionRounds: count },
        ...(count === 8
          ? {
              pause: {
                reason: "workspace_changed",
                code: "ERR_WORKSPACE_DRIFT",
              },
              pipelineState: {
                ...created.state.pipelineState,
                workflowState: "WAITING_FOR_USER",
              },
            }
          : {}),
      },
      { activity: concurrentActivity },
    );
    canonical = await readCanonicalFiles(created.directoryPath);
  });
  const names = (await readdir(stateRoot, { recursive: true })).sort();
  race.arm(5);
  await assert.rejects(observer.acquireRunLease(runId), {
    code: "ERR_UNSAFE_STATE_FILE",
    message: `Managed state path is not a regular file: ${path}.`,
  });
  assert.equal(race.replacements, 5);
  assert.equal(published.revision, 6);

  const runner = createRunner({ runStore: observer });
  const control = createMcpControlPlane({ runner, runStore: observer });
  const progress = [];
  race.arm(5);
  const waited = await control.runWait(
    { runId, cursor: 5, timeoutMs: 0, progress: true },
    {
      progressToken: "test-wait",
      notify: async ({ params }) => progress.push(params.progress),
    },
  );
  assert.equal(race.replacements, 6);
  assert.equal(waited.revision, published.revision);
  assert.equal(waited.activityCursor, 7);
  assert.deepEqual(progress, [6, 7]);

  const activityControl = createMcpControlPlane({
    runner,
    runStore: {
      ...observer,
      readPublicActivity(...args) {
        race.arm();
        return observer.readPublicActivity(...args);
      },
    },
  });
  const page = await activityControl.runActivity({
    runId,
    cursor: 7,
    limit: 1,
  });
  assert.equal(race.replacements, 7);
  assert.equal(page.cursor, published.revision);
  assert.deepEqual(pageEntries(page), [
    { revision: 8, message: concurrentActivity.message },
  ]);

  race.arm();
  let output = "";
  assert.equal(
    await main(["status", "--run", runId], {
      runner,
      stdout: { write: (chunk) => (output += chunk) },
      stderr: { write: (chunk) => assert.fail(chunk) },
    }),
    0,
  );
  assert.equal(race.replacements, 8);
  assert.match(output, /State: WAITING_FOR_USER\n/u);
  assert.deepEqual(await readCanonicalFiles(created.directoryPath), canonical);
  assert.deepEqual(
    (await readdir(stateRoot, { recursive: true })).sort(),
    names,
  );
});

for (const timing of ["wake", "deadline"]) {
  test(`an observation wait reads a detached snapshot on ${timing}`, async (t) => {
    const f = await fixture(t);
    const { store, created, stateRoot } = f;
    const { runId } = created.state;
    const observer = createRunStore({ stateRoot });
    const race = replaceOnSnapshotStat(t, f, () =>
      publishActivity(store, created, 1),
    );
    const inspected = Promise.withResolvers();
    const watch = nativeFilesystem.watch;
    const lstat = filesystem.lstat;
    const custody = join(created.directoryPath, ".preparation-custody.jsonl");
    let reads = 0;
    // Let the initial read and the post-registration check see revision one.
    // Drive the subsequent wake or clock deadline after the latter has replayed.
    const stats = t.mock.method(filesystem, "lstat", (path, ...args) => {
      if (path === custody && ++reads === 2) inspected.resolve();
      return lstat(path, ...args);
    });
    let wake;
    const watches = t.mock.method(
      nativeFilesystem,
      "watch",
      (path, options, onChange) => {
        wake = onChange;
        return watch(path, options, () => {});
      },
    );
    syncBuiltinESMExports();
    t.after(() => {
      stats.mock.restore();
      watches.mock.restore();
      syncBuiltinESMExports();
    });
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const abort = new AbortController();
    const waiting = observer.waitForRunChange(runId, {
      afterRevision: 1,
      timeoutMs: 1000,
      signal: abort.signal,
      observe: true,
    });
    t.after(async () => {
      abort.abort();
      await waiting.catch(() => {});
    });
    await Promise.race([inspected.promise, waiting]);
    race.arm(5);
    if (timing === "wake") wake("rename", "state.json");
    else t.mock.timers.tick(1000);
    assert.equal((await waiting).revision, 2);
    assert.equal(race.replacements, 1);
  });
}

test("cold public status rejects a different directory with the same snapshot and history", async (t) => {
  const f = await authoringFixture(t);
  const { store, created, stateRoot } = f;
  const directory = created.directoryPath;
  const observer = createRunStore({ stateRoot });
  const control = createMcpControlPlane({
    runner: createRunner({ runStore: observer }),
    runStore: observer,
  });
  const race = replaceOnSnapshotStat(t, f, async () => {
    await publishActivity(store, created, 1);
    await cp(directory, directory + ".copy", { recursive: true });
    await rename(directory, directory + ".original");
    await rename(directory + ".copy", directory);
  });
  race.arm();
  await assert.rejects(control.runStatus({ runId: created.state.runId }), {
    code: "ERR_INVALID_EVENT_LOG",
  });
  assert.equal(race.replacements, 1);
});

test("history from a detached snapshot binds migration proof to the original journal", async (t) => {
  const proof = { checkpoint: "recorded predecessor" };
  const assertProposedTransition = (_previous, _next, activity) =>
    activity?.kind === concurrentActivity.kind ? proof : null;
  const f = await fixture(t, { assertProposedTransition });
  const { store, created, stateRoot } = f;
  const { runId } = created.state;
  const path = join(created.directoryPath, "events.jsonl");
  await publishActivity(store, created, 1);
  const race = replaceOnSnapshotStat(t, f, () =>
    store.migrateRun(
      created.lease,
      {
        pipelineStateVersion: 2,
        pipelineState: created.state.pipelineState,
      },
      {
        activity: {
          actor: "runner",
          phase: "runtime",
          kind: "migrated",
          message: "Migrated the saved checkpoint.",
        },
      },
    ),
  );
  race.arm();
  const history = await createRunStore({
    stateRoot,
    assertProposedTransition,
  }).loadRunHistory(runId, {
    observe: true,
    stream: true,
    includeMigrationProof: true,
  });
  assert.equal(race.replacements, 1);
  assert.equal(history.run.revision, 3);
  const events = await Array.fromAsync(history.events);
  assert.equal(events.at(-2).migrationProof, undefined);
  assert.deepEqual(events.at(-1).migrationProof, proof);
  await copyFile(path, path + ".replacement");
  await rename(path + ".replacement", path);
  await assert.rejects(Array.fromAsync(history.events), {
    code: "ERR_INVALID_EVENT_LOG",
  });
});

for (const change of ["rewrite", "replacement", "predecessor", "successor"]) {
  test(`detached observation rejects snapshot ${change} during certification`, async (t) => {
    const f = await fixture(t);
    const { store, created, stateRoot } = f;
    const path = join(created.directoryPath, "state.json");
    const { runId } = created.state;
    const changed = (state) =>
      `${JSON.stringify({ ...state, counters: { rounds: 9 } }, null, 2)}\n`;
    let duringReplay;
    let mutated;
    if (change === "rewrite") {
      const lstat = filesystem.lstat;
      const observed = t.mock.method(
        filesystem,
        "lstat",
        async (filePath, ...args) => {
          const stats = await lstat(filePath, ...args);
          if (filePath === path && args[0]?.bigint && mutated)
            stats.ctimeNs = 2n;
          return stats;
        },
      );
      syncBuiltinESMExports();
      t.after(() => {
        observed.mock.restore();
        syncBuiltinESMExports();
      });
    }
    const race = replaceOnSnapshotStat(
      t,
      f,
      async () => {
        const published = await publishActivity(store, created, 1);
        if (change === "predecessor") {
          await predecessor.writeFile(changed(created.state));
        } else if (change === "successor") {
          await writeFile(path, changed(published));
        } else {
          await utimes(path, 10, 10);
          duringReplay = async () => {
            if (change === "replacement") {
              await copyFile(path, path + ".replacement");
              await rename(path + ".replacement", path);
              return;
            }
            const before = await stat(path, { bigint: true });
            await writeFile(path, changed(published));
            await utimes(path, 10, 10);
            const after = await stat(path, { bigint: true });
            for (const field of [
              "dev",
              "ino",
              "nlink",
              "mode",
              "size",
              "mtimeNs",
            ])
              assert.equal(after[field], before[field]);
          };
        }
      },
      (filePath, handle) => {
        if (filePath === path && change === "rewrite" && duringReplay) {
          // Keep the real rewrite and filesystem identity. Control only the
          // observed change time so filesystem clock granularity cannot race it.
          const stat = handle.stat.bind(handle);
          t.mock.method(handle, "stat", async (...args) => {
            const stats = await stat(...args);
            stats.ctimeNs = mutated ? 2n : 1n;
            return stats;
          });
        }
        if (
          !duringReplay ||
          filePath !== join(created.directoryPath, "events.jsonl")
        )
          return;
        const read = handle.read.bind(handle);
        t.mock.method(handle, "read", async (...args) => {
          if (duringReplay) {
            const changeFile = duringReplay;
            duringReplay = null;
            await changeFile();
            mutated = true;
          }
          return read(...args);
        });
      },
    );
    const predecessor =
      change === "predecessor" ? await open(path, "r+") : null;
    try {
      race.arm();
      await assert.rejects(
        createRunStore({ stateRoot }).loadRun(runId, { observe: true }),
        {
          code: ["predecessor", "successor"].includes(change)
            ? "ERR_INVALID_RUN_STATE"
            : "ERR_UNSAFE_STATE_FILE",
        },
      );
      assert.equal(race.replacements, 1);
      if (["rewrite", "replacement"].includes(change))
        assert.equal(mutated, true);
    } finally {
      await predecessor?.close();
    }
  });
}

for (const substitute of ["fifo", "hard link", "unmatched zero-link file"]) {
  test(`observation rejects a substituted ${substitute} before reading bytes`, async (t) => {
    const { created, stateRoot } = await fixture(t);
    const path = join(created.directoryPath, "state.json");
    const source = await readFile(path);
    let opens = 0;
    interceptOpen(t, async (filePath, flags, openFile) => {
      if (filePath !== path) return openFile();
      opens += 1;
      assert.equal(
        flags,
        constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW,
      );
      // Substitute after the canonical path's lstat and before the actual open.
      if (substitute === "fifo") {
        await rename(path, path + ".original");
        await promisify(execFile)("mkfifo", [path]);
      } else {
        await writeFile(path + ".replacement", source);
        await rename(path + ".replacement", path);
        if (substitute === "hard link") await link(path, path + ".link");
      }
      const handle = await openFile();
      const read = () => assert.fail("Unsafe snapshot bytes read.");
      t.mock.method(handle, "readFile", read);
      t.mock.method(handle, "read", read);
      if (substitute === "unmatched zero-link file") {
        await writeFile(path + ".canonical", source);
        await rename(path + ".canonical", path);
      }
      return handle;
    });
    await assert.rejects(
      createRunStore({ stateRoot }).loadRun(created.state.runId, {
        observe: true,
      }),
      { code: "ERR_UNSAFE_STATE_FILE" },
    );
    assert.equal(opens, substitute === "unmatched zero-link file" ? 5 : 1);
  });
}

test("an unstable full scan retains its consumed prefix without granting mutation authority", async (t) => {
  const { store, created } = await fixture(t);
  const directory = created.directoryPath;
  const { runId } = created.state;
  const journal = createStateJournal({ onTransitionBoundary: async () => {} });
  let published;
  await publishDuringStreams(
    t,
    join(directory, "events.jsonl"),
    [1],
    async () => {
      published = await publishActivity(store, created, 1);
    },
    { afterRead: true },
  );
  const capture = await journal.loadSnapshot(directory, runId);
  assert.equal(capture.certificate, null);
  assert.equal(capture.capturedPrefix.lastRevision, 1);
  assert.deepEqual(capture.state, created.state);
  const original = structuredClone(capture);
  const decoded = eventDecodes(t);
  const extended = await journal.extendSnapshot(directory, capture);
  assert.deepEqual(decoded.normalized, [1, 2]);
  assert.deepEqual(extended.state, published);
  assert.ok(extended.certificate);
  const canonical = await Promise.all(
    ["events.jsonl", "state.json", "progress.md"].map((name) =>
      readFile(join(directory, name), "utf8"),
    ),
  );
  await assert.rejects(journal.recover(directory, capture), {
    code: "ERR_INVALID_EVENT_LOG",
  });
  await assert.rejects(
    journal.appendTransition(directory, published, capture, concurrentActivity),
    { code: "ERR_INVALID_EVENT_LOG" },
  );
  assert.deepEqual(capture, original);
  assert.deepEqual(
    await Promise.all(
      ["events.jsonl", "state.json", "progress.md"].map((name) =>
        readFile(join(directory, name), "utf8"),
      ),
    ),
    canonical,
  );
});

for (const mode of ["cold", "evicted"]) {
  test(`full-scan activity certification proves concurrent append with ${mode} checkpoints`, async (t) => {
    const { store, created, input, stateRoot } = await fixture(t);
    const { runId } = created.state;
    const observer = createRunStore({ stateRoot });
    if (mode === "evicted") {
      await observer.loadRun(runId);
      for (let index = 0; index < 8; index += 1) {
        const extra = await observer.createRun(input);
        await extra.lease.release();
      }
    }
    await publishDuringStreams(
      t,
      join(created.directoryPath, "events.jsonl"),
      [1],
      () => publishActivity(store, created, 1),
      { afterRead: true },
    );
    const page = await observer.readPublicActivity(runId, { observe: true });
    assert.deepEqual(pageEntries(page), [
      { revision: 1, message: "Run created." },
      { revision: 2, message: concurrentActivity.message },
    ]);
    assert.equal(page.cursor, 2);
  });
}

for (const mode of ["warm", "cold", "evicted", "overflow"]) {
  test(`activity certifies its consumed prefix through capture, recertification and extension publication: ${mode}`, async (t) => {
    const { store, created, input, stateRoot } = await fixture(t);
    const { runId } = created.state;
    const overflow = mode === "overflow";
    const base = overflow
      ? (await seedActivities({ created }, 1030, "Checkpoint recorded.")).latest
      : created.state;
    const observer = createRunStore({ stateRoot });
    if (["warm", "evicted"].includes(mode)) await observer.loadRun(runId);
    if (mode === "evicted") {
      for (let index = 0; index < 8; index += 1) {
        const extra = await observer.createRun(input);
        await extra.lease.release();
      }
    }
    const readCanonical = () => readCanonicalFiles(created.directoryPath);
    let publications = 0;
    let canonical;
    await publishDuringStreams(
      t,
      join(
        created.directoryPath,
        overflow ? "events-000010.jsonl" : "events.jsonl",
      ),
      mode === "warm" ? [3, 5] : [1, 3, 5],
      async () => {
        await publishActivity(
          store,
          created,
          (base.counters.rounds ?? 0) + ++publications,
        );
        canonical = await readCanonical();
      },
      { afterRead: true },
    );
    const page = await observer.readPublicActivity(runId, {
      limit: overflow ? 2 : 100,
    });
    assert.equal(publications, mode === "warm" ? 2 : 3);
    assert.deepEqual(
      pageEntries(page),
      overflow
        ? [
            { revision: 1, message: "Run created." },
            { revision: 2, message: "Checkpoint recorded." },
          ]
        : [
            { revision: 1, message: "Run created." },
            { revision: 2, message: concurrentActivity.message },
            { revision: 3, message: concurrentActivity.message },
          ].slice(0, mode === "warm" ? 2 : 3),
    );
    // The certified endpoint precedes the last publication. Its cursor must
    // match that prefix, rather than the newer canonical state or a lost page.
    assert.equal(page.cursor, overflow || mode === "warm" ? 2 : 3);
    assert.equal(
      (
        await observer.readPublicActivity(runId, {
          afterRevision: base.revision,
        })
      ).cursor,
      base.revision + publications,
    );
    assert.deepEqual(
      await readCanonical(),
      canonical,
      "observation writes nothing",
    );
  });
}

test("publication during recertification and extension consumes the existing observation bound", async (t) => {
  const { store, created, stateRoot } = await fixture(t);
  let publications = 0;
  let canonical;
  await publishDuringStreams(
    t,
    join(created.directoryPath, "events.jsonl"),
    [1, 3, 5, 9, 11, 15, 17],
    async () => {
      await publishActivity(store, created, ++publications);
      canonical = await readCanonicalFiles(created.directoryPath);
    },
    { afterRead: true },
  );
  const observer = createRunStore({ stateRoot });
  await assert.rejects(
    observer.readPublicActivity(created.state.runId),
    (error) => {
      assert.ok(error instanceof RunObservationBusyError);
      assert.equal(error.retryable, true);
      return true;
    },
  );
  assert.equal(publications, 7);
  assert.deepEqual(await readCanonicalFiles(created.directoryPath), canonical);
  assert.equal(
    (await observer.readPublicActivity(created.state.runId)).cursor,
    8,
  );
});

for (const change of [
  "original-bytes",
  "extension-bytes",
  "control",
  "link",
  "namespace",
  "sealed-tail",
]) {
  test(`raced recertification cannot certify changed ${change}`, async (t) => {
    const { store, created, stateRoot } = await fixture(t);
    const path = join(created.directoryPath, "events.jsonl");
    let publications = 0;
    let editCapturedExtension = false;
    eventDecodes(t, () => {
      if (!editCapturedExtension) return;
      editCapturedExtension = false;
      // The extension has already consumed and hashed these bytes, including
      // records beyond the original capture. Its final prefix proof must catch
      // this change even though the initial capture's bytes remain unchanged.
      const metadata = nativeFilesystem.statSync(path);
      const source = nativeFilesystem.readFileSync(path, "utf8");
      writeFileSync(
        path,
        source.replace(concurrentActivity.message, "Candidate changed."),
      );
      utimesSync(path, metadata.atime, metadata.mtime);
    });
    await publishDuringStreams(
      t,
      path,
      [1, 3, 5],
      async () => {
        const published = await publishActivity(store, created, ++publications);
        if (publications !== 3) return;
        if (change === "extension-bytes") {
          editCapturedExtension = true;
        } else if (change === "original-bytes") {
          const metadata = await stat(path);
          const source = await readFile(path, "utf8");
          await writeFile(path, source.replace("Run created.", "Run updated."));
          await utimes(path, metadata.atime, metadata.mtime);
        } else if (change === "control") {
          await filesystem.chmod(path, 0o400);
        } else if (change === "link") {
          await link(path, join(stateRoot, "linked-events"));
        } else if (change === "sealed-tail") {
          await appendFile(path, '{"partial":');
          const next = { ...published, revision: published.revision + 1 };
          await writeFile(
            join(created.directoryPath, "events-000001.jsonl"),
            `${JSON.stringify({
              schemaVersion: next.schemaVersion,
              revision: next.revision,
              runId: next.runId,
              recordedAt: next.updatedAt,
              state: next,
              activity: concurrentActivity,
            })}\n`,
          );
        } else {
          await copyFile(
            path,
            join(created.directoryPath, "events-000002.jsonl"),
          );
        }
      },
      { afterRead: true },
    );
    await assert.rejects(
      createRunStore({ stateRoot }).readPublicActivity(created.state.runId),
      {
        code: "ERR_INVALID_EVENT_LOG",
      },
    );
    assert.equal(publications, 3);
  });
}

for (const rotation of [false, true]) {
  test(`full-scan semantic validation retains proof through ${rotation ? "rotation" : "append"}`, async (t) => {
    const { created, stateRoot } = await fixture(t);
    const { runId } = created.state;
    const path = join(created.directoryPath, "events.jsonl");
    const original = await readFile(path, "utf8");
    const next = { ...created.state, revision: 2, counters: { rounds: 1 } };
    let published = false;
    eventDecodes(t, (event) => {
      if (event.revision !== 1 || published) return;
      published = true;
      const source = `${JSON.stringify({
        schemaVersion: next.schemaVersion,
        revision: 2,
        runId,
        recordedAt: next.updatedAt,
        state: next,
        activity: concurrentActivity,
      })}\n`;
      // Small legal segments expose namespace rollover without a 64 MiB file.
      writeFileSync(
        rotation ? join(created.directoryPath, "events-000001.jsonl") : path,
        rotation ? source : original + source,
      );
      writeFileSync(
        join(created.directoryPath, "state.json"),
        JSON.stringify(next),
      );
    });
    const observer = createRunStore({ stateRoot });
    const page = await observer.readPublicActivity(runId, { limit: 1 });
    assert.equal(published, true);
    assert.deepEqual(pageEntries(page), [
      { revision: 1, message: "Run created." },
    ]);
    assert.equal(page.cursor, 1);
    const tail = await observer.readPublicActivity(runId, { afterRevision: 1 });
    assert.deepEqual(pageEntries(tail), [
      { revision: 2, message: concurrentActivity.message },
    ]);
    assert.equal(tail.cursor, 2);
  });
}

for (const change of [
  "bytes",
  "advanced-bytes",
  "file",
  "directory",
  "namespace",
  "control",
]) {
  test(`canonical certification cannot replace a full scan's ${change} proof`, async (t) => {
    const { created, stateRoot } = await fixture(t);
    const directory = created.directoryPath;
    const path = join(directory, "events.jsonl");
    const original = await readFile(path, "utf8");
    const metadata = await stat(path);
    let changed = false;
    eventDecodes(t, () => {
      if (changed) return;
      changed = true;
      if (["bytes", "advanced-bytes"].includes(change)) {
        let source = original.replace("Run created.", "Run updated.");
        if (change === "advanced-bytes") {
          const next = { ...created.state, revision: 2 };
          source += `${JSON.stringify({
            schemaVersion: next.schemaVersion,
            revision: 2,
            runId: next.runId,
            recordedAt: next.updatedAt,
            state: next,
            activity: concurrentActivity,
          })}\n`;
          writeFileSync(join(directory, "state.json"), JSON.stringify(next));
        }
        writeFileSync(path, source);
        utimesSync(path, metadata.atime, metadata.mtime);
      } else if (change === "file") {
        copyFileSync(path, `${path}.replacement`);
        renameSync(`${path}.replacement`, path);
      } else if (change === "directory") {
        const prior = `${directory}.prior`;
        renameSync(directory, prior);
        mkdirSync(directory);
        for (const name of readdirSync(prior))
          renameSync(join(prior, name), join(directory, name));
      } else if (change === "namespace") {
        writeFileSync(join(directory, "events-000002.jsonl"), original);
      } else {
        nativeFilesystem.chmodSync(path, 0o400);
      }
    });
    await assert.rejects(
      createRunStore({ stateRoot }).readPublicActivity(created.state.runId),
      { code: "ERR_INVALID_EVENT_LOG" },
    );
    assert.equal(changed, true);
  });
}

for (const mode of [
  "new-warm",
  "held-cold",
  "new-evicted",
  "full-scan",
  "recertification",
]) {
  test(`MCP waits retain their activity proof through a second concurrent publication: ${mode}`, async (t) => {
    const { store, created, input, stateRoot } = await authoringFixture(t);
    const { runId } = created.state;
    const held = mode === "held-cold";
    const observer = createRunStore({ stateRoot });
    const wakeCompleted = Promise.withResolvers();
    let pageStore = observer;
    let publications = 0;
    let canonical;
    const readCanonical = () =>
      Promise.all(
        ["events.jsonl", "state.json", "progress.md"].map((name) =>
          readFile(join(created.directoryPath, name), "utf8"),
        ),
      );
    const reader = {
      ...observer,
      async readPublicActivity(...args) {
        if (held) await wakeCompleted.promise;
        if (["held-cold", "full-scan", "recertification"].includes(mode))
          pageStore = createRunStore({ stateRoot });
        if (mode === "new-evicted") {
          for (let index = 0; index < 8; index += 1) {
            const extra = await observer.createRun(input);
            await extra.lease.release();
          }
        }
        const recertification = mode === "recertification";
        const firstPage = publications === 0;
        if (firstPage)
          await publishDuringStreams(
            t,
            join(created.directoryPath, "events.jsonl"),
            recertification
              ? [1, 3, 5]
              : mode === "full-scan"
                ? [1, 7]
                : [3, 7],
            async () => {
              publications += 1;
              await store.transitionRun(
                created.lease,
                {
                  counters: { revisionRounds: publications + Number(held) },
                  ...(publications === (recertification ? 3 : 2)
                    ? {
                        pause: {
                          reason: "workspace_changed",
                          code: "ERR_WORKSPACE_DRIFT",
                        },
                        pipelineState: {
                          ...created.state.pipelineState,
                          workflowState: "WAITING_FOR_USER",
                        },
                      }
                    : {}),
                },
                { activity: concurrentActivity },
              );
              canonical = await readCanonical();
            },
            { afterRead: mode === "full-scan" || recertification },
          );
        const decoded = firstPage ? eventDecodes(t) : null;
        const page = await pageStore.readPublicActivity(...args);
        if (decoded)
          assert.equal(decoded.normalized.includes(1), mode !== "new-warm");
        return page;
      },
    };
    const control = createMcpControlPlane({
      runner: createRunner({ runStore: reader }),
      runStore: reader,
    });
    const watching = Promise.withResolvers();
    if (held) {
      const watch = nativeFilesystem.watch;
      t.mock.method(nativeFilesystem, "watch", (...args) => {
        const watcher = watch(...args);
        watching.resolve();
        return watcher;
      });
      syncBuiltinESMExports();
      t.after(() => {
        t.mock.restoreAll();
        syncBuiltinESMExports();
      });
    }
    const abort = new AbortController();
    const progress = [];
    const waiting = control.runWait(
      {
        runId,
        cursor: held ? 1 : 0,
        timeoutMs: held ? 10_000 : 0,
        progress: true,
      },
      {
        signal: abort.signal,
        progressToken: "wait-progress",
        notify: async ({ params }) => progress.push(params.progress),
      },
    );
    t.after(async () => {
      wakeCompleted.resolve();
      abort.abort();
      await waiting.catch(() => {});
    });
    if (held) {
      await Promise.race([watching.promise, waiting]);
      assert.deepEqual(await readdir(stateRoot), ["runs"]);
      try {
        await store.transitionRun(
          created.lease,
          { counters: { revisionRounds: 1 } },
          { activity: concurrentActivity },
        );
      } finally {
        wakeCompleted.resolve();
      }
    }
    const waited = await waiting;
    const recertification = mode === "recertification";
    assert.equal(publications, recertification ? 3 : 2);
    assert.equal(waited.status, "WAITING_FOR_USER");
    assert.equal(waited.timedOut, false);
    assert.equal(waited.revision, held || recertification ? 4 : 3);
    assert.deepEqual(
      progress,
      held ? [2, 3, 4] : recertification ? [1, 2, 3, 4] : [1, 2, 3],
    );
    if (recertification) {
      const activity = await control.runActivity({
        runId,
        cursor: 0,
        limit: 100,
      });
      assert.deepEqual(
        activity.activities.map(({ revision }) => revision),
        [1, 2, 3, 4],
      );
      assert.equal(activity.cursor, waited.revision);
      let output = "";
      assert.equal(
        await main(["status", "--run", runId], {
          runner: createRunner({ runStore: createRunStore({ stateRoot }) }),
          stdout: {
            write: (chunk) => {
              output += chunk;
            },
          },
          stderr: { write: (chunk) => assert.fail(chunk) },
        }),
        0,
      );
      assert.match(output, /State: WAITING_FOR_USER/u);
    }
    assert.deepEqual(
      await readCanonical(),
      canonical,
      "observation writes nothing",
    );
  });
}

test("a retained activity page rereads once after a proven concurrent publication", async (t) => {
  const { store, created } = await fixture(t);
  const { runId } = created.state;
  await store.loadRun(runId);
  let published;
  await publishDuringStreams(
    t,
    join(created.directoryPath, "events.jsonl"),
    [3],
    async () => {
      published = await publishActivity(store, created, 1);
    },
  );
  const page = await store.readPublicActivity(runId);
  assert.equal(published.revision, 2);
  assert.deepEqual(pageEntries(page), [
    { revision: 1, message: "Run created." },
    { revision: 2, message: concurrentActivity.message },
  ]);
  assert.equal(page.cursor, 2);
});

test("an overflow activity stream rereads once after a proven concurrent publication", async (t) => {
  const { store, created, stateRoot } = await fixture(t);
  const { runId } = created.state;
  const { latest } = await seedActivities(
    { created },
    1030,
    "Checkpoint recorded.",
  );
  await store.loadRun(runId);
  const peer = createRunStore({ stateRoot });
  let published;
  await publishDuringStreams(
    t,
    join(created.directoryPath, "events-000010.jsonl"),
    [3],
    async () => {
      published = await publishActivity(
        store,
        created,
        latest.counters.rounds + 1,
      );
    },
  );
  const page = await peer.readPublicActivity(runId, { limit: 2 });
  assert.equal(published.revision, latest.revision + 1);
  assert.deepEqual(pageEntries(page), [
    { revision: 1, message: "Run created." },
    { revision: 2, message: "Checkpoint recorded." },
  ]);
  assert.equal(page.cursor, 2);
  const next = await peer.readPublicActivity(runId, {
    afterRevision: latest.revision,
  });
  assert.deepEqual(pageEntries(next), [
    { revision: published.revision, message: concurrentActivity.message },
  ]);
  assert.equal(next.cursor, published.revision);
});

for (const cold of [false, true]) {
  test(`proved publication exhaustion returns a retryable observation outcome after ${cold ? "full-scan" : "retained"} capture`, async (t) => {
    const { store, created, stateRoot } = await fixture(t);
    const { runId } = created.state;
    await store.loadRun(runId);
    let rounds = 0;
    await publishDuringStreams(
      t,
      join(created.directoryPath, "events.jsonl"),
      cold ? [1, 7, 11] : [3, 7, 11],
      async () => {
        rounds += 1;
        await publishActivity(store, created, rounds);
      },
      { afterRead: cold },
    );
    const observer = cold ? createRunStore({ stateRoot }) : store;
    await assert.rejects(observer.readPublicActivity(runId), (error) => {
      assert.ok(error instanceof RunObservationBusyError);
      assert.equal(error.code, "ERR_RUN_OBSERVATION_BUSY");
      assert.equal(error.retryable, true);
      return true;
    });
    assert.equal(rounds, 3, "each bounded drain observed a publication");
    assert.equal((await observer.readPublicActivity(runId)).cursor, 4);
  });
}

for (const interference of ["edited-prefix", "unavailable-proof"]) {
  test(`publication exhaustion cannot classify ${interference} as retryable`, async (t) => {
    const { store, created, stateRoot } = await fixture(t);
    const { runId } = created.state;
    const path = join(created.directoryPath, "events.jsonl");
    let publications = 0;
    await publishDuringStreams(t, path, [3, 7, 11], async () => {
      await publishActivity(store, created, ++publications);
      if (publications !== 3) return;
      if (interference === "unavailable-proof") {
        await link(path, join(stateRoot, "linked-events"));
      } else {
        const source = await readFile(path, "utf8");
        const metadata = await stat(path);
        await writeFile(path, source.replace("Run created.", "Run updated."));
        await utimes(path, metadata.atime, metadata.mtime);
        // A nested reader may cache different, semantically valid history.
        // It cannot replace this operation's original byte certificate.
        await store.loadRun(runId);
      }
    });
    await assert.rejects(store.readPublicActivity(runId), {
      code: "ERR_INVALID_EVENT_LOG",
    });
    assert.equal(publications, 3);
  });
}

test("a concurrent publication cannot certify a prefix edited in place", async (t) => {
  const { store, created } = await fixture(t);
  const { runId } = created.state;
  await store.loadRun(runId);
  const path = join(created.directoryPath, "events.jsonl");
  await publishDuringStreams(t, path, [3], async () => {
    await publishActivity(store, created, 1);
    const source = await readFile(path, "utf8");
    const metadata = await stat(path);
    await writeFile(path, source.replace("Run created.", "Run updated."));
    await utimes(path, metadata.atime, metadata.mtime);
  });
  await assert.rejects(store.readPublicActivity(runId), {
    code: "ERR_INVALID_EVENT_LOG",
    message: "Run changed during projection streaming.",
  });
});

// Only unavailable proof falls back to the original read error. Compatibility,
// validation, filesystem and programming failures found by the extension
// propagate unchanged.
for (const [name, interfere, expected] of [
  [
    "runtime version skew",
    ({ path, published }) =>
      writeFile(
        path,
        JSON.stringify({
          ...published,
          runtimeCompatibility: {
            ...published.runtimeCompatibility,
            runnerVersion: published.runtimeCompatibility.runnerVersion + 1,
          },
        }),
      ),
    { code: "ERR_RUNTIME_VERSION_SKEW" },
  ],
  [
    "malformed state",
    ({ path }) => writeFile(path, "{"),
    { code: "ERR_INVALID_RUN_STATE" },
  ],
  [
    "a hard-linked state file",
    ({ path, stateRoot }) => link(path, join(stateRoot, "linked-state")),
    { code: "ERR_UNSAFE_STATE_FILE" },
  ],
]) {
  test(`an extension failure from ${name} is not hidden by the original read error`, async (t) => {
    const { store, created, stateRoot } = await fixture(t);
    const { runId } = created.state;
    await store.loadRun(runId);
    await publishDuringStreams(
      t,
      join(created.directoryPath, "events.jsonl"),
      [3],
      async () =>
        interfere({
          path: join(created.directoryPath, "state.json"),
          published: await publishActivity(store, created, 1),
          stateRoot,
        }),
    );
    await assert.rejects(store.readPublicActivity(runId), expected);
  });
}

for (const failure of [
  Object.assign(new Error("Injected read failure."), { code: "EIO" }),
  new TypeError("Injected programming failure."),
]) {
  test(`an extension ${failure.code ?? failure.name} failure is not hidden by the original read error`, async (t) => {
    const { store, created } = await fixture(t);
    const { runId } = created.state;
    await store.loadRun(runId);
    let armed = false;
    const prototype = await publishDuringStreams(
      t,
      join(created.directoryPath, "events.jsonl"),
      [3],
      async () => {
        await publishActivity(store, created, 1);
        armed = true;
      },
    );
    const nativeReadFile = prototype.readFile;
    t.mock.method(prototype, "readFile", async function (...args) {
      if (!armed) return nativeReadFile.apply(this, args);
      armed = false;
      throw failure;
    });
    await assert.rejects(
      store.readPublicActivity(runId),
      (error) => error === failure,
    );
    assert.equal(armed, false, "the extension consumed the injected failure");
  });
}

test("bounded public projections preserve overflowed history, gaps, segments, and exact progress", async (t) => {
  const decoded = eventDecodes(t);
  for (const [count, message] of [
    [1030, "Checkpoint recorded."],
    [600, "\u{1f642}".repeat(500)],
    [1030, "\u{1f642}".repeat(500)],
  ]) {
    const { store, created, stateRoot, input } = await fixture(t);
    const { runId } = created.state;
    await store.loadRun(runId);
    const expected = [
      {
        revision: 1,
        recordedAt: created.state.updatedAt,
        actor: "runner",
        phase: "run",
        kind: "created",
        message: "Run created.",
      },
    ];
    const seeded = await seedActivities({ store, created }, count, message);
    expected.push(...seeded.expected);
    assert.equal((await store.loadRun(runId)).revision, count + 2);
    decoded.length = 0;
    decoded.normalized.length = 0;
    assert.deepEqual(
      await store.readPublicActivity(runId, {
        afterRevision: count - 1,
        limit: 1,
      }),
      { activities: [expected[count - 1]], cursor: count },
    );
    assert.deepEqual(
      await store.readPublicActivity(runId, {
        afterRevision: count,
        limit: 1,
      }),
      { activities: [expected[count]], cursor: count + 1 },
    );
    assert.deepEqual(
      await store.readPublicActivity(runId, { afterRevision: count }),
      { activities: [expected[count]], cursor: count + 2 },
    );
    assert.deepEqual(
      await store.readPublicActivity(runId, { afterRevision: count + 1 }),
      { activities: [], cursor: count + 2 },
    );
    assert.deepEqual(decoded, [], "recent pages reuse bounded projections");
    assert.deepEqual(await store.readPublicActivity(runId, { limit: 2 }), {
      activities: expected.slice(0, 2),
      cursor: 2,
    });
    assert.equal(
      decoded.length,
      count + 2,
      "even early pages prove the complete prefix",
    );
    assert.deepEqual(
      decoded.normalized,
      [],
      "certified history is decoded without full normalization",
    );
    const progressPath = join(created.directoryPath, "progress.md");
    await writeFile(progressPath, "Stale progress.\n");
    await store.recoverRun(created.lease);
    assert.equal(
      await readFile(progressPath, "utf8"),
      [
        "# Agent Runner Progress",
        "",
        `Run: \`${runId}\``,
        `Pipeline: \`${created.state.pipelineId}\``,
        `Revision: ${count + 2}`,
        "",
        "## Activity",
        "",
        "",
      ].join("\n") +
        expected
          .map(
            (activity) =>
              `- ${activity.recordedAt} — ${activity.actor}/${activity.phase}/${activity.kind}: ${activity.message}\n`,
          )
          .join(""),
    );
    assert.deepEqual(decoded.normalized, []);
    if (message === "Checkpoint recorded.") {
      await writeFile(
        join(created.directoryPath, "state.json"),
        JSON.stringify(created.state),
      );
      await store.recoverRun(created.lease);
      assert.equal(decoded.normalized.length, count + 2);
      decoded.normalized.length = 0;
      assert.deepEqual(await store.readPublicActivity(runId, { limit: 2 }), {
        activities: expected.slice(0, 2),
        cursor: 2,
      });
      assert.deepEqual(decoded.normalized, []);
    }
    const cold = createRunStore({ stateRoot });
    assert.deepEqual(await cold.readPublicActivity(runId, { limit: 2 }), {
      activities: expected.slice(0, 2),
      cursor: 2,
    });
    assert.equal(decoded.normalized.length, count + 2);
    for (let index = 0; index < 8; index += 1) {
      const other = await store.createRun(input);
      await other.lease.release();
    }
    decoded.normalized.length = 0;
    assert.deepEqual(await store.readPublicActivity(runId, { limit: 2 }), {
      activities: expected.slice(0, 2),
      cursor: 2,
    });
    assert.equal(
      decoded.normalized.length,
      count + 2,
      "evicted coverage is revalidated",
    );
    for (let round = 1; round <= 2; round += 1) {
      decoded.normalized.length = 0;
      const next = await store.transitionRun(created.lease, {
        counters: { rounds: count + round + 1 },
      });
      assert.deepEqual(
        decoded.normalized,
        [next.revision],
        "only appended states require semantic validation",
      );
    }
    if (message === "Checkpoint recorded.") {
      await appendFile(
        join(created.directoryPath, "events-000010.jsonl"),
        '{"partial":',
      );
      decoded.normalized.length = 0;
      assert.deepEqual(await store.readPublicActivity(runId, { limit: 2 }), {
        activities: expected.slice(0, 2),
        cursor: 2,
      });
      assert.equal(
        decoded.normalized.length,
        0,
        "complete consumed bytes retain operation-local proof",
      );
      decoded.normalized.length = 0;
      await store.readPublicActivity(runId, { limit: 2 });
      assert.equal(
        decoded.normalized.length,
        count + 4,
        "partial tails are never cached",
      );
      await store.recoverRun(created.lease);
    }
    const history = await store.loadRunHistory(runId);
    assert.deepEqual(
      history.events.map((event) => event.revision),
      Array.from({ length: count + 4 }, (_, index) => index + 1),
    );
  }
});

test("overflow operations establish missing proof and reject unavailable evidence before publishing", async (t) => {
  for (const phase of [
    "transient",
    "persistent",
    "stream",
    "callback",
    "snapshot",
    "control",
  ]) {
    await t.test(phase, async (t) => {
      let unavailable = 0;
      let callback = false;
      let afterPublication = false;
      let publishing = false;
      let publications = 0;
      const f = await fixture(t, {
        onLeasePublicationBoundary: async ({ filePath, phase }) => {
          if (filePath.includes("/.mutation-") && phase === "published")
            publications += 1;
        },
        async onTransitionBoundary(boundary) {
          if (callback && boundary === "progress-replaced") {
            afterPublication = true;
            if (phase === "callback") unavailable = Infinity;
          }
        },
      });
      await seedActivities(f, 1030, "Checkpoint recorded.");
      await f.store.recoverRun(f.created.lease);
      const { runId } = f.created.state;
      const progressPath = join(f.created.directoryPath, "progress.md");
      const progress = await readFile(progressPath, "utf8");
      const nativeLstat = filesystem.lstat;
      const observation = t.mock.method(
        filesystem,
        "lstat",
        async (path, options) => {
          const metadata = await nativeLstat(path, options);
          if (
            phase === "snapshot" &&
            afterPublication &&
            path.endsWith("/state.json")
          )
            unavailable = Infinity;
          if (
            phase === "control" &&
            path === f.created.directoryPath &&
            options?.bigint &&
            !publishing
          ) {
            publishing = true;
            try {
              for (let index = 0; index < 4; index += 1)
                await f.store.writeRunArtifact(
                  f.created.lease,
                  "control-note.md",
                  "Note.\n",
                );
            } finally {
              publishing = false;
            }
          }
          if (
            unavailable &&
            options?.bigint &&
            path.endsWith("/events.jsonl")
          ) {
            unavailable -= 1;
            // Controlled missing binding evidence; no historical bytes change.
            metadata.ctimeNs += 1n;
          }
          return metadata;
        },
      );
      syncBuiltinESMExports();
      try {
        let streaming = phase === "stream";
        const decoded = eventDecodes(t, (event) => {
          if (streaming && event.revision === 1) {
            streaming = false;
            unavailable = Infinity;
          }
        });
        if (["transient", "control"].includes(phase)) {
          unavailable = phase === "transient" ? 2 : 0;
          assert.equal(
            (await f.store.readPublicActivity(runId, { limit: 1 })).cursor,
            1,
          );
          if (phase === "transient")
            assert.ok(
              decoded.normalized.includes(1032),
              "missing evidence requires canonical validation",
            );
          else {
            assert.ok(publications >= 4);
            assert.deepEqual(
              decoded.normalized,
              [],
              "control claims preserve certified history",
            );
          }
        } else {
          unavailable = phase === "persistent" ? Infinity : 0;
          callback = ["callback", "snapshot"].includes(phase);
          await assert.rejects(
            callback
              ? f.store.transitionRun(f.created.lease, {
                  counters: { rounds: 2000 },
                })
              : f.store.readPublicActivity(runId, { limit: 1 }),
            { code: "ERR_INVALID_EVENT_LOG" },
          );
          if (!callback) {
            await assert.rejects(f.store.recoverRun(f.created.lease), {
              code: "ERR_INVALID_EVENT_LOG",
            });
            assert.equal(await readFile(progressPath, "utf8"), progress);
          }
        }
        unavailable = 0;
        afterPublication = false;
        decoded.normalized.length = 0;
        await f.store.loadRun(runId);
        if (!["transient", "control"].includes(phase))
          assert.equal(decoded.normalized.length, callback ? 1033 : 1032);
      } finally {
        observation.mock.restore();
        syncBuiltinESMExports();
      }
    });
  }
});

test("overflow pages prove unread ranges and identities before returning an early limit", async (t) => {
  let change;
  const decoded = eventDecodes(t, (event) => {
    if (event.revision !== 1 || !change) return;
    const apply = change;
    change = null;
    apply();
  });
  for (const race of [
    "bytes",
    "consumed",
    "sealed-growth",
    "file",
    "directory",
  ]) {
    const { store, created } = await fixture(t);
    const { runId } = created.state;
    await seedActivities({ created }, 1030, "\u{1f642}".repeat(500));
    await store.loadRun(runId);
    const path = join(
      created.directoryPath,
      race === "sealed-growth" ? "events-000009.jsonl" : "events-000010.jsonl",
    );
    const source = await readFile(path, "utf8");
    const metadata = await stat(path);
    const firstPath = join(created.directoryPath, "events.jsonl");
    const firstSource = await readFile(firstPath, "utf8");
    const firstMetadata = await stat(firstPath);
    change = () => {
      if (race === "bytes") {
        writeFileSync(path, source.replace("\u{1f642}", "\u{1f643}"));
        utimesSync(path, metadata.atime, metadata.mtime);
      } else if (race === "consumed") {
        writeFileSync(
          firstPath,
          firstSource.replace("Run created.", "Run updated."),
        );
        utimesSync(firstPath, firstMetadata.atime, firstMetadata.mtime);
      } else if (race === "sealed-growth") {
        writeFileSync(path, source + " ");
      } else if (race === "file") {
        copyFileSync(path, `${path}.replacement`);
        renameSync(`${path}.replacement`, path);
      } else {
        const prior = `${created.directoryPath}.prior`;
        renameSync(created.directoryPath, prior);
        mkdirSync(created.directoryPath);
        for (const name of readdirSync(prior))
          renameSync(join(prior, name), join(created.directoryPath, name));
      }
    };
    await assert.rejects(store.readPublicActivity(runId, { limit: 1 }), {
      code: "ERR_INVALID_EVENT_LOG",
    });
    if (race === "sealed-growth") await writeFile(path, source);
    decoded.normalized.length = 0;
    const page = await store.readPublicActivity(runId, {
      afterRevision: 1001,
      limit: 1,
    });
    assert.equal(
      decoded.normalized.length,
      1032,
      "uncertain evidence receives complete validation",
    );
    assert.equal(
      page.activities[0].message,
      race === "bytes"
        ? "\u{1f643}" + "\u{1f642}".repeat(499)
        : "\u{1f642}".repeat(500),
    );
  }
});

test("overflow streaming rejects a hard link added after its safe-open inspection", async (t) => {
  const { store, created, stateRoot } = await fixture(t);
  await seedActivities({ created }, 1030, "Checkpoint recorded.");
  await store.loadRun(created.state.runId);
  const path = join(created.directoryPath, "events.jsonl");
  const metadata = await stat(path);
  const handle = await open(path, "r");
  const prototype = Object.getPrototypeOf(handle);
  await handle.close();
  const originalStat = prototype.stat;
  let opens = 0;
  t.mock.method(prototype, "stat", async function (...args) {
    const observation = await originalStat.apply(this, args);
    if (
      args.length === 0 &&
      observation.ino === metadata.ino &&
      ++opens === 2
    ) {
      // The first open verifies the checkpoint; the second streams it. Add the
      // link after the safe-open observation, before the stream's observation.
      await link(path, join(stateRoot, "linked-events"));
    }
    return observation;
  });
  await assert.rejects(
    store.readPublicActivity(created.state.runId, { limit: 1 }),
    { code: "ERR_INVALID_EVENT_LOG" },
  );
});

test("overflow progress is atomic on projection races and rejects successful callback tampering", async (t) => {
  let callback;
  const { store, created } = await fixture(t, {
    async onTransitionBoundary(boundary) {
      if (boundary === "progress-replaced" && callback) await callback();
    },
  });
  const { runId } = created.state;
  await seedActivities({ created }, 1030, "Checkpoint recorded.");
  await store.recoverRun(created.lease);
  const progressPath = join(created.directoryPath, "progress.md");
  const progress = await readFile(progressPath, "utf8");
  const path = join(created.directoryPath, "events-000010.jsonl");
  const original = await readFile(path, "utf8");
  const metadata = await stat(path);
  let change = true;
  const decoded = eventDecodes(t, (event) => {
    if (event.revision !== 1 || !change) return;
    change = false;
    writeFileSync(path, original.replace('"model":"base"', '"model":"fake"'));
    utimesSync(path, metadata.atime, metadata.mtime);
  });
  await assert.rejects(store.recoverRun(created.lease), {
    code: "ERR_INVALID_EVENT_LOG",
  });
  assert.equal(await readFile(progressPath, "utf8"), progress);
  await assert.rejects(store.readPublicActivity(runId), {
    code: "ERR_INVALID_EVENT_LOG",
  });
  await writeFile(path, original);
  await store.loadRun(runId);
  let callbackFailure = false;
  callback = async () => {
    const source = await readFile(path, "utf8");
    await writeFile(
      path,
      source.replace("Checkpoint recorded.", "Checkpoint adjusted."),
    );
    // The callback can populate a different valid checkpoint; it cannot certify
    // the progress that was just published from the original bytes.
    await store.readPublicActivity(runId);
    if (callbackFailure) throw new Error("Interrupted callback.");
  };
  for (const rounds of [2000, 2001]) {
    callbackFailure = rounds === 2001;
    await assert.rejects(
      store.transitionRun(created.lease, { counters: { rounds } }),
      { code: "ERR_INVALID_EVENT_LOG" },
    );
    decoded.normalized.length = 0;
    await store.readPublicActivity(runId);
    assert.equal(decoded.normalized.length, rounds - 2000 + 1033);
  }
});

test("publication cannot replace its original prefix during lagging-state validation", async (t) => {
  const { store, created } = await fixture(t);
  for (let rounds = 1; rounds <= 2; rounds += 1)
    await store.transitionRun(created.lease, { counters: { rounds } });
  const statePath = join(created.directoryPath, "state.json");
  await writeFile(statePath, JSON.stringify(created.state));
  assert.equal(
    (await store.transitionRun(created.lease, { counters: { rounds: 3 } }))
      .revision,
    4,
    "unchanged lagging history remains publishable",
  );
  await writeFile(statePath, JSON.stringify(created.state));
  const progressPath = join(created.directoryPath, "progress.md");
  const progress = await readFile(progressPath, "utf8");
  const path = join(created.directoryPath, "events.jsonl");
  const nativeLstat = filesystem.lstat;
  let reads = 0;
  const observation = t.mock.method(filesystem, "lstat", async (...args) => {
    const metadata = await nativeLstat(...args);
    if (args[0] === statePath && ++reads === 2) {
      // The original prefix has been proved after append. The older snapshot
      // now forces a canonical scan, which must not adopt different history.
      const source = await readFile(path, "utf8");
      const original = await stat(path);
      await writeFile(path, source.replace("Run created.", "Run updated."));
      await utimes(path, original.atime, original.mtime);
    }
    return metadata;
  });
  syncBuiltinESMExports();
  try {
    await assert.rejects(
      store.transitionRun(created.lease, { counters: { rounds: 4 } }),
      { code: "ERR_INVALID_EVENT_LOG" },
    );
    assert.equal(await readFile(progressPath, "utf8"), progress);
  } finally {
    observation.mock.restore();
    syncBuiltinESMExports();
  }
});

test("publication verification retains its certificates when state rolls back beyond the adjacent pair", async (t) => {
  let callback;
  const { store, created } = await fixture(t, {
    async onTransitionBoundary(boundary) {
      if (boundary === "progress-replaced" && callback) await callback();
    },
  });
  const { runId } = created.state;
  for (let rounds = 1; rounds <= 2; rounds += 1)
    await store.transitionRun(created.lease, { counters: { rounds } });
  const path = join(created.directoryPath, "events.jsonl");
  callback = async () => {
    const source = await readFile(path, "utf8");
    const metadata = await stat(path);
    await writeFile(path, source.replace("Run created.", "Run updated."));
    await utimes(path, metadata.atime, metadata.mtime);
    await writeFile(
      join(created.directoryPath, "state.json"),
      JSON.stringify(created.state),
    );
    // Cold replay accepts this valid history and can populate a new checkpoint,
    // but neither can prove the bytes used for the already published progress.
    assert.equal(
      (await store.readPublicActivity(runId)).activities[0].message,
      "Run updated.",
    );
  };
  await assert.rejects(
    store.transitionRun(created.lease, { counters: { rounds: 3 } }),
    { code: "ERR_INVALID_EVENT_LOG" },
  );
  assert.match(
    await readFile(join(created.directoryPath, "progress.md"), "utf8"),
    /Run created\./u,
  );
  // Failure must discard the callback's checkpoint too. Restore the latest
  // snapshot so the next read's full replay proves eviction, not snapshot lag.
  const latest = JSON.parse(
    (await readFile(path, "utf8")).trim().split("\n").at(-1),
  ).state;
  await writeFile(
    join(created.directoryPath, "state.json"),
    JSON.stringify(latest),
  );
  const decoded = eventDecodes(t);
  await store.readPublicActivity(runId);
  assert.deepEqual(decoded.normalized, [1, 2, 3, 4]);
});

test("reused and streamed records keep dispatch redaction and each event's stop summary", async (t) => {
  const { store, created, stateRoot } = await fixture(t);
  const { runId } = created.state;
  const dispatch = {
    id: "11111111-1111-4111-8111-111111111111",
    expectedRevision: 1,
  };
  await store.recordRecoveryDispatch(created.lease, dispatch);
  await store.recordRecoveryDispatch(created.lease, dispatch, true);
  const stop = await store.requestOperatorStop({
    runId,
    kind: "pause_requested",
    expectedRevision: 3,
    idempotencyKey: "pause-request",
  });
  await store.completeOperatorStop(created.lease, {
    requestId: stop.requestId,
    patch: {
      pipelineState: { workflowState: "WAITING_FOR_USER" },
      pause: {
        reason: "operator_paused",
        resumeAction: null,
        operatorResume: {
          workflowState: "IMPLEMENT",
          pause: null,
          activeTurn: null,
        },
      },
    },
    outcomeMessage: "Operator pause settled.",
  });
  const decoded = eventDecodes(t);
  const page = await store.readPublicActivity(runId);
  assert.deepEqual(decoded, []);
  assert.deepEqual(
    page.activities.slice(1, 3).map((activity) => activity.message),
    [
      "Detached recovery acquired execution ownership.",
      "Detached recovery reached checkpoint continuation.",
    ],
  );
  assert.deepEqual(
    page.activities.slice(3).map((activity) => activity.stop),
    [
      {
        kind: "pause_requested",
        revision: 4,
        timing: "immediate",
        effectiveTiming: "immediate",
        targetStep: null,
        state: "applicable",
        settlement: null,
      },
      {
        kind: "pause_requested",
        revision: 4,
        timing: "immediate",
        effectiveTiming: "immediate",
        targetStep: null,
        state: "settled",
        settlement: { kind: "quiescent", commit: null },
      },
    ],
  );
  const progress = await readFile(
    join(created.directoryPath, "progress.md"),
    "utf8",
  );
  assert.doesNotMatch(
    JSON.stringify(page) + progress,
    new RegExp(`${dispatch.id}|${stop.requestId}|requestId|"checkpoint":`, "u"),
  );
  assert.match(progress, /Operator pause settled\./u);
  const base = await store.loadRun(runId);
  await seedActivities({ created }, 1030, "Checkpoint recorded.", base);
  await store.loadRun(runId);
  decoded.normalized.length = 0;
  assert.deepEqual(
    (await store.readPublicActivity(runId, { limit: 5 })).activities,
    page.activities,
  );
  assert.deepEqual(decoded.normalized, []);

  // Historical immediate stops omitted timing and settlement fields. Read-time
  // migration must agree with canonical validation, without rewriting records.
  for (const name of (await readdir(created.directoryPath)).filter((name) =>
    /^events.*\.jsonl$/u.test(name),
  )) {
    const path = join(created.directoryPath, name);
    const events = (await readFile(path, "utf8"))
      .trim()
      .split("\n")
      .map(JSON.parse);
    for (const event of events) {
      if (event.activity)
        event.activity.message = ` ${event.activity.message} `;
      const stopRequest = event.state.stopRequest;
      if (stopRequest === null) continue;
      for (const field of [
        "timing",
        "effectiveTiming",
        "targetBoundary",
        "settlement",
        "identityVersion",
      ])
        delete stopRequest[field];
    }
    await writeFile(
      path,
      events.map((event) => JSON.stringify(event)).join("\n") + "\n",
    );
  }
  const statePath = join(created.directoryPath, "state.json");
  const legacy = JSON.parse(await readFile(statePath, "utf8"));
  for (const field of [
    "timing",
    "effectiveTiming",
    "targetBoundary",
    "settlement",
    "identityVersion",
  ])
    delete legacy.stopRequest[field];
  await writeFile(statePath, JSON.stringify(legacy));
  const peer = createRunStore({ stateRoot });
  const canonical = (await peer.loadRunHistory(runId)).events.slice(0, 5);
  const legacyPage = await store.readPublicActivity(runId, { limit: 5 });
  assert.deepEqual(
    legacyPage.activities,
    page.activities.map((activity) => ({
      ...activity,
      ...(activity.stop
        ? { stop: { ...activity.stop, settlement: null } }
        : {}),
    })),
  );
  assert.deepEqual(
    legacyPage.activities.map((activity) => activity.stop?.settlement ?? null),
    canonical.map((event) => event.state.stopRequest?.settlement ?? null),
  );
  decoded.normalized.length = 0;
  assert.deepEqual(
    await store.readPublicActivity(runId, { limit: 5 }),
    legacyPage,
  );
  assert.deepEqual(decoded.normalized, []);
  assert.doesNotMatch(
    JSON.stringify(legacyPage),
    new RegExp(`${dispatch.id}|${stop.requestId}`, "u"),
  );
});

test("retained, streamed and cold activity use each event's own capability diagnostic", async (t) => {
  const { store, created, stateRoot } = await fixture(t);
  const { runId } = created.state;
  const blocked = {
    reason: "environment_blocked",
    code: "ERR_REQUIRED_CHECK_CAPABILITY_UNAVAILABLE",
    resumeState: "IMPLEMENT",
  };
  const diagnostic = {
    schemaVersion: 1,
    blockers: [
      {
        checkIndex: 0,
        reason: "insufficient-authority",
        missingCapabilities: [],
        unmatchedArtifactDigests: [],
        commandIdentityMismatch: true,
        omittedArtifactDigests: 0,
      },
    ],
    omittedBlockers: 0,
  };
  for (const [kind, pause] of [
    ["legacy", blocked],
    ["typed", { ...blocked, capabilityDiagnostic: diagnostic }],
    [
      "retained",
      {
        reason: "operator_paused",
        resumeAction: null,
        operatorResume: {
          workflowState: "IMPLEMENT",
          pause: { ...blocked, capabilityDiagnostic: diagnostic },
          activeTurn: null,
        },
      },
    ],
    ["cleared", null],
  ])
    await store.transitionRun(
      created.lease,
      { pause },
      {
        activity: { actor: "runner", phase: "run", kind, message: "Paused." },
      },
    );
  // A valid JSON spelling can differ from the value canonicalized on replay.
  const eventPath = join(created.directoryPath, "events.jsonl");
  const source = await readFile(eventPath, "utf8");
  await writeFile(
    eventPath,
    source.replaceAll('"checkIndex":0', '"checkIndex":-0'),
  );
  const reader = createRunStore({ stateRoot });
  const page = await reader.readPublicActivity(runId);
  const decoded = eventDecodes(t);
  assert.deepEqual(await reader.readPublicActivity(runId), page);
  assert.deepEqual(decoded, []);
  // Only events whose own pause is a capability pause carry the field.
  assert.deepEqual(
    page.activities.map((activity) => [
      activity.kind,
      activity.capabilityDiagnostic,
    ]),
    [
      [page.activities[0].kind, undefined],
      ["legacy", null],
      ["typed", diagnostic],
      ["retained", undefined],
      ["cleared", undefined],
    ],
  );
  const base = await reader.loadRun(runId);
  await seedActivities({ created }, 1030, "Checkpoint recorded.", base);
  await reader.loadRun(runId);
  decoded.length = 0;
  decoded.normalized.length = 0;
  assert.deepEqual(
    (await reader.readPublicActivity(runId, { limit: 5 })).activities,
    page.activities,
  );
  assert.ok(decoded.includes(page.activities[2].revision));
  assert.deepEqual(decoded.normalized, []);
});

test("CLI status and MCP status, wait and activity share the bounded capability blocker projection", async (t) => {
  const { store, created, stateRoot } = await fixture(t, {
    runInput: {
      pipelineStateVersion: planExecutionPipeline.stateVersion,
      roles: Object.fromEntries(
        planExecutionPipeline.roles.map((role) => [role, { backend: "codex" }]),
      ),
      pipelineState: createPlanExecutionState(),
    },
  });
  const { runId } = created.state;
  const command =
    "npm run check -- --token=PRIVATE_ARGUMENT https://private.example.invalid/archive";
  const ownership = createOwnershipDiagnostic("launcher-setup");
  const blocker = (checkIndex, reason, details = {}) => ({
    checkIndex,
    reason,
    missingCapabilities: [],
    unmatchedArtifactDigests: [],
    commandIdentityMismatch: false,
    omittedArtifactDigests: 0,
    ...details,
  });
  const diagnostic = {
    schemaVersion: 1,
    blockers: [
      blocker(3, "insufficient-authority", {
        missingCapabilities: ["cache"],
        unmatchedArtifactDigests: ["c".repeat(64)],
        commandIdentityMismatch: true,
      }),
      blocker(5, "not-selected"),
      blocker(7, "unsupported"),
    ],
    omittedBlockers: 0,
  };
  await store.transitionRun(
    created.lease,
    {
      pipelineState: {
        ...created.state.pipelineState,
        workflowState: "WAITING_FOR_USER",
      },
      // Historical free text is never published for this pause.
      pause: {
        reason: "environment_blocked",
        code: "ERR_REQUIRED_CHECK_CAPABILITY_UNAVAILABLE",
        explanation: `PRIVATE_EXPLANATION ${command}`,
        evidence: [
          `${command}: insufficient-authority`,
          "PRIVATE_EVIDENCE",
          `Ownership diagnostic: ${JSON.stringify(ownership)}`,
          'Ownership diagnostic: {"PRIVATE_ENVELOPE":true}',
        ],
        capabilityDiagnostic: diagnostic,
        // Index 3 is bound at position 2; 5 is unsafe, 7 unbound, 4 extra.
        capabilityChecks: [
          { checkIndex: 5, label: "https://private.example.invalid/C5" },
          { checkIndex: 4, label: "C4" },
          { checkIndex: 3, label: "C2" },
        ],
      },
    },
    {
      activity: {
        actor: "runner",
        phase: "plan-execution",
        kind: "paused",
        message: "Plan execution paused: environment_blocked.",
      },
    },
  );
  const runner = createRunner({ runStore: createRunStore({ stateRoot }) });
  const control = createMcpControlPlane({ runner, runStore: store });
  const status = await control.runStatus({ runId });
  const waited = await control.runWait({ runId, cursor: 0, timeoutMs: 0 });
  const page = await control.runActivity({ runId, cursor: 0, limit: 100 });
  let output = "";
  assert.equal(
    await main(["status", "--run", runId], {
      runner,
      stdout: { write: (chunk) => (output += chunk) },
      stderr: { write: (chunk) => assert.fail(chunk) },
    }),
    0,
  );
  const evidence = [
    `Check C2 at inventory index 3: insufficient-authority; missing capabilities cache; unmatched artifact digests ${"c".repeat(64)}; omitted artifact digests 0; command identity mismatch yes.`,
    "Check unknown at inventory index 5: not-selected; missing capabilities none; unmatched artifact digests none; omitted artifact digests 0; command identity mismatch no.",
    "Check unknown at inventory index 7: unsupported; missing capabilities none; unmatched artifact digests none; omitted artifact digests 0; command identity mismatch no.",
    `Ownership diagnostic: ${JSON.stringify(ownership)}`,
  ];
  // Unknown labels leave the saved blocker in force.
  assert.equal(status.status, "WAITING_FOR_USER");
  assert.equal(status.pause.reason, "environment_blocked");
  assert.equal(status.pause.code, "ERR_REQUIRED_CHECK_CAPABILITY_UNAVAILABLE");
  assert.match(status.pause.explanation, /^Required check capabilities/u);
  assert.deepEqual(status.pause.evidence, evidence);
  assert.deepEqual(waited.pause, status.pause);
  const paused = page.activities.at(-1);
  assert.deepEqual(paused.capabilityDiagnostic, diagnostic);
  assert.deepEqual(paused.capabilityChecks, [
    { checkIndex: 3, label: "C2" },
    { checkIndex: 5, label: null },
    { checkIndex: 7, label: null },
  ]);
  assert.deepEqual(paused.ownershipDiagnostics, [ownership]);
  for (const line of [status.pause.explanation, ...evidence])
    assert.ok(output.includes(line), line);
  for (const value of [status, waited, page, output])
    assert.doesNotMatch(
      typeof value === "string" ? value : JSON.stringify(value),
      /PRIVATE|private\.example|npm run/u,
    );
  // An extra binding for an index without a blocker is never published.
  assert.doesNotMatch(JSON.stringify([status.pause, paused]), /C4/u);

  // A later caught refusal has no mismatch details. Each event keeps its own
  // revalidated ownership facts; a malformed envelope is never published.
  const refusal = createOwnershipDiagnostic("trusted-resource-custody");
  await store.transitionRun(
    created.lease,
    {
      pause: {
        reason: "environment_blocked",
        code: "ERR_REQUIRED_CHECK_CAPABILITY_UNAVAILABLE",
        explanation: "PRIVATE_EXPLANATION",
        evidence: [
          "PRIVATE_EVIDENCE",
          `Ownership diagnostic: ${JSON.stringify({ ...refusal, extra: "PRIVATE_FIELD" })}`,
          `Ownership diagnostic: ${JSON.stringify(refusal)}`,
        ],
      },
    },
    {
      activity: {
        actor: "runner",
        phase: "plan-execution",
        kind: "paused",
        message: "Plan execution paused: environment_blocked.",
      },
    },
  );
  const refused = await control.runStatus({ runId });
  const history = await control.runActivity({ runId, cursor: 0, limit: 100 });
  assert.deepEqual(refused.pause.evidence, [
    "Capability mismatch details: unknown.",
    `Ownership diagnostic: ${JSON.stringify(refusal)}`,
  ]);
  assert.deepEqual(
    history.activities
      .filter((activity) => activity.capabilityDiagnostic !== undefined)
      .map(
        ({ capabilityDiagnostic, capabilityChecks, ownershipDiagnostics }) => [
          capabilityDiagnostic === null,
          capabilityChecks.length,
          ownershipDiagnostics,
        ],
      ),
    [
      [false, 3, [ownership]],
      [true, 0, [refusal]],
    ],
  );
  assert.doesNotMatch(JSON.stringify([refused, history]), /PRIVATE/u);

  // One saved ID for two blocker indexes is ambiguous for both; a distinct ID
  // stays bound and every blocker is preserved.
  await store.transitionRun(
    created.lease,
    {
      pause: {
        reason: "environment_blocked",
        code: "ERR_REQUIRED_CHECK_CAPABILITY_UNAVAILABLE",
        explanation: "PRIVATE_EXPLANATION",
        evidence: [],
        capabilityDiagnostic: diagnostic,
        capabilityChecks: [
          { checkIndex: 3, label: "C2" },
          { checkIndex: 5, label: "C2" },
          { checkIndex: 7, label: "C4" },
        ],
      },
    },
    {
      activity: {
        actor: "runner",
        phase: "plan-execution",
        kind: "paused",
        message: "Plan execution paused: environment_blocked.",
      },
    },
  );
  const ambiguous = await control.runStatus({ runId });
  assert.deepEqual(
    ambiguous.pause.evidence.map((line) => line.split(":")[0]),
    [
      "Check unknown at inventory index 3",
      "Check unknown at inventory index 5",
      "Check C4 at inventory index 7",
    ],
  );
  const latest = await control.runActivity({ runId, cursor: 0, limit: 100 });
  assert.deepEqual(latest.activities.at(-1).capabilityChecks, [
    { checkIndex: 3, label: null },
    { checkIndex: 5, label: null },
    { checkIndex: 7, label: "C4" },
  ]);

  // An ID repeated within one index still makes its other index ambiguous,
  // while a row outside the diagnostic never suppresses a valid label.
  await store.transitionRun(
    created.lease,
    {
      pause: {
        reason: "environment_blocked",
        code: "ERR_REQUIRED_CHECK_CAPABILITY_UNAVAILABLE",
        explanation: "PRIVATE_EXPLANATION",
        evidence: [],
        capabilityDiagnostic: diagnostic,
        capabilityChecks: [
          { checkIndex: 3, label: "C2" },
          { checkIndex: 3, label: "C3" },
          { checkIndex: 5, label: "C2" },
          { checkIndex: 4, label: "C4" },
          { checkIndex: 7, label: "C4" },
        ],
      },
    },
    {
      activity: {
        actor: "runner",
        phase: "plan-execution",
        kind: "paused",
        message: "Plan execution paused: environment_blocked.",
      },
    },
  );
  const repeated = await control.runStatus({ runId });
  assert.deepEqual(
    repeated.pause.evidence.map((line) => line.split(":")[0]),
    [
      "Check unknown at inventory index 3",
      "Check unknown at inventory index 5",
      "Check C4 at inventory index 7",
    ],
  );
  const final = await control.runActivity({ runId, cursor: 0, limit: 100 });
  assert.deepEqual(final.activities.at(-1).capabilityChecks, [
    { checkIndex: 3, label: null },
    { checkIndex: 5, label: null },
    { checkIndex: 7, label: "C4" },
  ]);
});

const preparationSnapshot = createTrustedValidationSnapshot(
  {
    check: {
      command: "node required-check",
      executable: process.execPath,
      arguments: [
        "--eval",
        "throw new Error('configured check body must not run')",
      ],
    },
  },
  ["check"],
);
const preparationBindings = {
  commandIdentity: preparationSnapshot.commands[0].identity,
  commandFingerprint: preparationSnapshot.commandFingerprint,
  configurationFingerprint: preparationSnapshot.configurationFingerprint,
  contentFingerprint: "a".repeat(64),
};
const boundary = {
  capability: "verified-commit-v1",
  step: 1,
  completedCommits: 0,
  baselineHead: "a".repeat(40),
};

async function preparationFixture(t, options = {}) {
  const f = await fixture(t, options);
  f.current = await f.store.transitionRun(f.created.lease, {
    pipelineState: {
      ...f.created.state.pipelineState,
      trustedValidation: preparationSnapshot,
    },
  });
  f.reserve = () =>
    f.store.reservePreparation(f.created.lease, preparationBindings);
  f.proof = async () => {
    const identity = await readProcessIdentity(process.pid);
    return {
      processIdentity: identity,
      launchCutoff: identity,
      namespaceId: "pid:[1]",
      ancestryBaseline: null,
      controlGroup: null,
    };
  };
  f.attach = async (authority, canRelease = () => true) =>
    f.store.recordPreparationProcess(
      f.created.lease,
      authority,
      process.pid,
      await f.proof(),
      { canRelease },
    );
  f.retire = (authority) =>
    f.store.recordPreparationProcess(f.created.lease, authority, null);
  f.settle = () => f.store.settlePreparation(f.created.lease);
  f.recover = (retire) => f.store.recoverPreparation(f.created.lease, retire);
  f.saved = () => f.store.loadRun(f.current.runId);
  f.history = () => f.store.loadRunHistory(f.current.runId);
  f.stop = async (
    kind = "cancel_requested",
    timing = "immediate",
    expectedRevision,
  ) =>
    f.store.requestOperatorStop({
      runId: f.current.runId,
      kind,
      timing,
      expectedRevision: expectedRevision ?? (await f.saved()).revision,
      idempotencyKey: `${kind}-${timing}`,
    });
  return f;
}

test("terminal ownership evidence cannot first appear under preparation or process custody", async (t) => {
  for (const custody of ["preparation", "executionProcess"]) {
    await t.test(custody, async (t) => {
      const f = await preparationFixture(t, {
        runInput: {
          pipelineStateVersion: planExecutionPipeline.stateVersion,
          pipelineState: {
            planKind: "commit",
            workflowState: "COMMIT",
            pendingCommit: null,
          },
        },
      });
      const { lease, directoryPath } = f.created;
      const authority = custody === "preparation" ? await f.reserve() : null;
      if (authority === null)
        await f.store.recordExecutionProcess(lease, process.pid);
      const before = await f.saved();
      assert.notEqual(before[custody], null);
      const patch = {
        pipelineState: { ...before.pipelineState, workflowState: "FAILED" },
        pause: {
          reason: "internal_failure",
          code: "ERR_TRUSTED_VALIDATION_RESOURCE_UNVERIFIABLE",
          ownershipDiagnostic: createOwnershipDiagnostic(
            "trusted-resource-custody",
          ),
        },
      };
      const activity = {
        actor: "runner",
        phase: "plan-execution",
        kind: "failed",
        message: "Recorded terminal failure.",
      };
      const eventsPath = join(directoryPath, "events.jsonl");
      const original = await readFile(eventsPath, "utf8");
      try {
        await assert.rejects(
          f.store.transitionRun(lease, patch, { activity }),
          {
            code: "ERR_EXECUTION_PROCESS_ACTIVE",
          },
        );
        const revision = before.revision + 1;
        const forged = {
          schemaVersion: before.schemaVersion,
          runId: before.runId,
          revision,
          recordedAt: before.updatedAt,
          state: { ...before, ...patch, revision },
          activity,
        };
        await appendFile(eventsPath, JSON.stringify(forged) + "\n");
        await assert.rejects(
          createRunStore({ stateRoot: f.stateRoot }).loadRun(before.runId),
          {
            code: "ERR_INVALID_EVENT_LOG",
            message: "Terminal ownership history is inconsistent.",
          },
        );
      } finally {
        await writeFile(eventsPath, original);
        if (authority === null) {
          await f.store.recordExecutionProcess(lease, null);
        } else {
          await f.store.recordPreparationProcess(lease, authority, undefined);
          await f.settle();
        }
      }
      const failed = await f.store.transitionRun(lease, patch, { activity });
      assert.deepEqual(
        await createRunStore({ stateRoot: f.stateRoot }).loadRun(before.runId),
        failed,
      );
    });
  }
});

// Publish only after the observer captured its snapshot. Exclude the owner's
// recursive inspections from both this schedule and the stream schedule.
function publishDuringCustodyChecks(t, directory, checks, publish) {
  const path = join(directory, ".preparation-custody.jsonl");
  const nativeStat = filesystem.lstat;
  let inspections = 0;
  let publishing = false;
  async function publishOwned(operation) {
    const previous = publishing;
    publishing = true;
    try {
      return await operation();
    } finally {
      publishing = previous;
    }
  }
  t.mock.method(filesystem, "lstat", async (filePath, ...args) => {
    const inspect = () => nativeStat(filePath, ...args);
    if (filePath !== path || publishing) return inspect();
    if (!checks.includes(++inspections)) return inspect();
    return publishOwned(() => publish(inspections, inspect));
  });
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });
  return {
    publish: publishOwned,
    isPublishing: () => publishing,
    get inspections() {
      return inspections;
    },
  };
}

async function settleUnstartedPreparation(f, authority) {
  await f.store.recordPreparationProcess(f.created.lease, authority, undefined);
  await f.settle();
}

for (const mode of ["initial", "warm", "cold-settled", "evicted", "overflow"]) {
  test(`activity reconciles published preparation custody: ${mode}`, async (t) => {
    const f = await preparationFixture(t);
    const { runId } = f.current;
    const directory = f.created.directoryPath;
    const overflow = mode === "overflow";
    const seeded = overflow
      ? await seedActivities(f, 1030, "Checkpoint recorded.", f.current)
      : null;
    const base = seeded?.latest ?? f.current;
    const observer = createRunStore({ stateRoot: f.stateRoot });
    if (["warm", "evicted", "overflow"].includes(mode))
      await observer.loadRun(runId);
    if (mode === "evicted") {
      for (let index = 0; index < 8; index += 1) {
        const extra = await observer.createRun(f.input);
        await extra.lease.release();
      }
    }
    const initial = mode === "initial";
    const settled = mode === "cold-settled";
    let authority;
    let canonical;
    const custody = publishDuringCustodyChecks(
      t,
      directory,
      [initial ? 1 : 2],
      async (unused, inspect) => {
        authority = await f.reserve();
        // Preserve the presence observation even when the owner settles before
        // the observer's once-only reload, as a real concurrent lstat may do.
        const observed = await inspect();
        if (settled) await settleUnstartedPreparation(f, authority);
        canonical = await readCanonicalFiles(directory);
        return observed;
      },
    );
    let publications = 0;
    if (!initial)
      await publishDuringStreams(
        t,
        join(directory, overflow ? "events-000010.jsonl" : "events.jsonl"),
        [3],
        async () => {
          publications += 1;
          await custody.publish(() => publishActivity(f.store, f.created, 1));
        },
        { isPublishing: custody.isPublishing },
      );
    try {
      const expected = [
        { revision: 1, message: "Run created." },
        ...(seeded?.expected.map(({ revision, message }) => ({
          revision,
          message,
        })) ?? []),
        ...(!initial
          ? [
              {
                revision: base.revision + 1,
                message: concurrentActivity.message,
              },
            ]
          : []),
        {
          revision: base.revision + (initial ? 1 : 2),
          message: "Trusted preparation custody reserved.",
        },
        ...(settled
          ? [
              {
                revision: base.revision + 3,
                message: "Trusted preparation custody settled.",
              },
              {
                revision: base.revision + 4,
                message: "Trusted preparation custody cleared.",
              },
            ]
          : []),
      ];
      const page = await observer.readPublicActivity(runId, {
        limit: overflow ? 2 : 100,
      });
      assert.ok(authority, "the controlled custody publication ran");
      assert.equal(publications, initial ? 0 : 1);
      assert.deepEqual(
        pageEntries(page),
        overflow ? expected.slice(0, 2) : expected,
      );
      assert.equal(page.cursor, overflow ? 3 : expected.at(-1).revision);
      const remaining = await observer.readPublicActivity(runId, {
        afterRevision: overflow ? base.revision : page.cursor,
      });
      assert.deepEqual(
        pageEntries(remaining),
        overflow ? expected.slice(-2) : [],
      );
      assert.equal(remaining.cursor, expected.at(-1).revision);
      assert.deepEqual(await readCanonicalFiles(directory), canonical);
      assert.equal(
        (await observer.loadRun(runId)).preparation?.id ?? null,
        settled ? null : authority.id,
      );
    } finally {
      if (authority && !settled) await settleUnstartedPreparation(f, authority);
    }
  });
}

for (const exhausted of [false, true]) {
  test(`activity custody publication preserves the ${exhausted ? "three-drain" : "once-only reload"} bound`, async (t) => {
    const f = await preparationFixture(t);
    const directory = f.created.directoryPath;
    let authority;
    let canonical;
    const custody = publishDuringCustodyChecks(
      t,
      directory,
      exhausted ? [2, 4, 6] : [2, 3],
      async (inspection, inspect) => {
        authority = await f.reserve();
        const observed = await inspect();
        if (exhausted || inspection === 2) {
          await settleUnstartedPreparation(f, authority);
          authority = null;
        }
        canonical = await readCanonicalFiles(directory);
        return observed;
      },
    );
    let publications = 0;
    // Each settled reservation adds one authorization extension (two handle
    // observations) to the existing four observations between drain openings.
    await publishDuringStreams(
      t,
      join(directory, "events.jsonl"),
      exhausted ? [3, 9, 15] : [3],
      async () => {
        await custody.publish(() =>
          publishActivity(f.store, f.created, ++publications),
        );
      },
      { isPublishing: custody.isPublishing },
    );
    try {
      const observer = createRunStore({ stateRoot: f.stateRoot });
      await assert.rejects(
        observer.readPublicActivity(f.current.runId),
        (error) => {
          if (exhausted) {
            assert.ok(error instanceof RunObservationBusyError);
            assert.equal(error.retryable, true);
          } else {
            assert.equal(error.code, "ERR_EXECUTION_PROCESS_UNVERIFIABLE");
          }
          return true;
        },
      );
      assert.equal(publications, exhausted ? 3 : 1);
      assert.equal(custody.inspections, exhausted ? 7 : 3);
      assert.deepEqual(await readCanonicalFiles(directory), canonical);
      const page = await observer.readPublicActivity(f.current.runId);
      assert.deepEqual(
        page.activities.map(({ revision }) => revision),
        exhausted
          ? [1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]
          : [1, 3, 4, 5, 6, 7],
      );
      assert.equal(page.cursor, exhausted ? 14 : 7);
    } finally {
      if (authority) await settleUnstartedPreparation(f, authority);
    }
  });
}

for (const change of [
  "orphan",
  "rollback",
  "original-bytes",
  "extension-bytes",
  "control",
  "unavailable-proof",
]) {
  test(`activity custody reload refuses ${change} despite journal advancement`, async (t) => {
    const f = await preparationFixture(t);
    const directory = f.created.directoryPath;
    const path = join(directory, "events.jsonl");
    let authority;
    let reserved;
    let canonical;
    const metadata = await stat(path);
    const custody = publishDuringCustodyChecks(
      t,
      directory,
      [2],
      async (unused, inspect) => {
        const base = await f.saved();
        const before = await readCanonicalFiles(directory);
        if (change === "orphan") {
          const issued = await f.reserve();
          const custodyPath = join(directory, ".preparation-custody.jsonl");
          const orphan = await readFile(custodyPath, "utf8");
          await settleUnstartedPreparation(f, issued);
          const cleared = await f.saved();
          await writeFile(custodyPath, orphan);
          await seedActivities(f, 1, "Unrelated publication.", cleared);
        } else {
          authority = await f.reserve();
          reserved = await readCanonicalFiles(directory);
          if (change === "rollback") {
            for (const [name, source] of before)
              await writeFile(join(directory, name), source);
            await seedActivities(f, 1, "Unrelated publication.", base);
          } else if (change === "control") {
            await filesystem.chmod(path, 0o400);
          } else if (change === "unavailable-proof") {
            await link(path, join(f.stateRoot, "linked-events"));
          } else {
            const source = await readFile(path, "utf8");
            await writeFile(
              path,
              change === "original-bytes"
                ? source.replace("Run created.", "Run updated.")
                : source.replace(
                    concurrentActivity.message,
                    "Candidate changed.",
                  ),
            );
            await utimes(path, metadata.atime, metadata.mtime);
          }
        }
        canonical = await readCanonicalFiles(directory);
        return inspect();
      },
    );
    await publishDuringStreams(
      t,
      path,
      [3],
      () => custody.publish(() => publishActivity(f.store, f.created, 1)),
      {
        isPublishing: custody.isPublishing,
      },
    );
    try {
      await assert.rejects(
        createRunStore({ stateRoot: f.stateRoot }).readPublicActivity(
          f.current.runId,
        ),
        { code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE" },
      );
      assert.equal(
        custody.inspections,
        ["orphan", "rollback"].includes(change) ? 3 : 2,
      );
      assert.deepEqual(await readCanonicalFiles(directory), canonical);
    } finally {
      if (authority) {
        if (change === "unavailable-proof")
          await rm(join(f.stateRoot, "linked-events"));
        await filesystem.chmod(path, metadata.mode);
        for (const [name, source] of reserved)
          await writeFile(join(directory, name), source);
        await settleUnstartedPreparation(f, authority);
      }
    }
  });
}

for (const consumer of ["activity", "new-wait", "held-wait"]) {
  test(`MCP ${consumer} consumes activity reconciled with published custody`, async (t) => {
    const f = await preparationFixture(t, {
      runInput: {
        pipelineStateVersion: planExecutionPipeline.stateVersion,
        roles: Object.fromEntries(
          planExecutionPipeline.roles.map((role) => [
            role,
            { backend: "codex" },
          ]),
        ),
        pipelineState: createPlanExecutionState(),
      },
    });
    const { runId } = f.current;
    const directory = f.created.directoryPath;
    const observer = createRunStore({ stateRoot: f.stateRoot });
    const held = consumer === "held-wait";
    const wakeCompleted = Promise.withResolvers();
    const watching = Promise.withResolvers();
    let now = Date.now();
    t.mock.method(Date, "now", () => now);
    let authority;
    let canonical;
    let armed = true;
    const reader = {
      ...observer,
      async readPublicActivity(...args) {
        if (held) await wakeCompleted.promise;
        if (armed) {
          armed = false;
          const custody = publishDuringCustodyChecks(
            t,
            directory,
            [2],
            async (unused, inspect) => {
              authority = await f.reserve();
              canonical = await readCanonicalFiles(directory);
              return inspect();
            },
          );
          await publishDuringStreams(
            t,
            join(directory, "events.jsonl"),
            [3],
            () =>
              custody.publish(() =>
                f.store.transitionRun(
                  f.created.lease,
                  {},
                  { activity: concurrentActivity },
                ),
              ),
            { isPublishing: custody.isPublishing },
          );
        }
        return observer.readPublicActivity(...args);
      },
    };
    const control = createMcpControlPlane({
      runner: createRunner({ runStore: reader }),
      runStore: reader,
    });
    const abort = new AbortController();
    let waiting;
    const progress = [];
    try {
      if (consumer === "activity") {
        const page = await control.runActivity({ runId, cursor: 0, limit: 2 });
        assert.deepEqual(pageEntries(page), [
          { revision: 1, message: "Run created." },
          { revision: 3, message: concurrentActivity.message },
        ]);
        assert.equal(page.cursor, 3);
        const remaining = await control.runActivity({
          runId,
          cursor: page.cursor,
          limit: 2,
        });
        assert.deepEqual(pageEntries(remaining), [
          { revision: 4, message: "Trusted preparation custody reserved." },
        ]);
        assert.equal(remaining.cursor, 4);
      } else {
        if (held) {
          const watch = nativeFilesystem.watch;
          t.mock.method(nativeFilesystem, "watch", (...args) => {
            const watcher = watch(...args);
            watching.resolve();
            return watcher;
          });
          syncBuiltinESMExports();
        }
        const context = {
          signal: abort.signal,
          progressToken: "wait-progress",
          notify: async ({ params }) => progress.push(params.progress),
        };
        waiting = control.runWait(
          {
            runId,
            cursor: held ? 2 : 0,
            timeoutMs: held ? 10_000 : 0,
            progress: true,
          },
          context,
        );
        if (held) {
          await Promise.race([watching.promise, waiting]);
          await f.store.transitionRun(
            f.created.lease,
            {},
            { activity: concurrentActivity },
          );
          // Expire only this client's wait after its controlled wake. The run
          // remains nonterminal and the recorded execution owner stays live.
          now += 10_000;
          wakeCompleted.resolve();
        }
        const waited = await waiting;
        assert.equal(waited.status, "CLARIFY");
        assert.equal(waited.timedOut, true);
        assert.equal(waited.revision, held ? 5 : 4);
        assert.equal(waited.execution.leaseOwner, "live");
        assert.deepEqual(progress, held ? [3, 4, 5] : [1, 3, 4]);
        const consumed = await control.runWait(
          { runId, cursor: waited.revision, timeoutMs: 0, progress: true },
          context,
        );
        assert.equal(consumed.revision, waited.revision);
        assert.deepEqual(progress, held ? [3, 4, 5] : [1, 3, 4]);
      }
      assert.ok(
        authority,
        "the public consumer reached custody reconciliation",
      );
      assert.deepEqual(await readCanonicalFiles(directory), canonical);
      assert.equal(
        (await observer.loadRun(runId)).preparation.id,
        authority.id,
      );
    } finally {
      wakeCompleted.resolve();
      abort.abort();
      await waiting?.catch(() => {});
      if (authority) await settleUnstartedPreparation(f, authority);
      t.mock.restoreAll();
      syncBuiltinESMExports();
    }
  });
}

test("preparation custody requires owner identity and namespace with optional historical proofs", async (t) => {
  const f = await preparationFixture(t);
  const proof = await f.proof();
  const authority = await f.reserve();
  for (const [change, code] of [
    [
      { processIdentity: null, launchCutoff: null },
      "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    ],
    [{ namespaceId: null }, "ERR_EXECUTION_PROCESS_UNVERIFIABLE"],
    [{ ancestryBaseline: [] }, "ERR_INVALID_RUN_STATE"],
    [{ controlGroup: "invalid" }, "ERR_INVALID_RUN_STATE"],
  ]) {
    f.proof = () => ({ ...proof, ...change });
    await assert.rejects(f.attach(authority), { code });
  }
  for (const historical of [false, true]) {
    f.proof = () => ({
      ...proof,
      ancestryBaseline: historical
        ? [{ ...proof.processIdentity, pid: process.pid }]
        : null,
      controlGroup: historical ? "a".repeat(64) : null,
    });
    const currentAuthority = historical ? await f.reserve() : authority;
    await f.attach(currentAuthority);
    await f.retire(currentAuthority);
    await f.settle();
    const cold = createRunStore({ stateRoot: f.stateRoot });
    const loaded = await cold.loadRun(f.current.runId);
    assert.equal(loaded.preparation, null);
  }
});

// Reuse the journal growth/rotation fixture and normalization counter above.
// Count actual bytes and hashing as well as expensive canonical publications.
for (const mode of [
  "cold",
  "warm",
  "evicted",
  "oversized",
  "polishing",
  "stopped",
  "interrupted-execution",
  "interrupted-polishing",
  "expired",
  "canceled",
  "canceled-before-attachment",
  "not-launched",
  "not-launched-async",
  "not-launched-canceled",
  "replaced-proof",
  "lost-admission",
  "queued-publication",
]) {
  test(`preparation custody: monitored ${mode} registration is independent of history publication`, async (t) => {
    const work = { bytes: 0, compact: 0, hashed: 0, publications: 0 };
    const registering = Promise.withResolvers(),
      release = Promise.withResolvers(),
      closed = Promise.withResolvers();
    let elapsed = 0;
    let launchClosed = false;
    let originalCustody;
    let base;
    let holdPublication = false;
    let attachmentPending = false;
    const controller = new AbortController();
    const interrupted = mode.startsWith("interrupted-");
    const notLaunched = mode.startsWith("not-launched");
    const blocked = notLaunched || ["stopped", "expired"].includes(mode);
    const tampering = ["replaced-proof", "lost-admission"].includes(mode);
    if (notLaunched) {
      const kill = ChildProcess.prototype.kill;
      t.mock.method(ChildProcess.prototype, "kill", function (...args) {
        // A regression must fail before a failed native handle can signal PID 0.
        assert.ok(Number.isSafeInteger(this.pid), "no process was created");
        return kill.apply(this, args);
      });
    }
    const f = await preparationFixture(t, {
      pipelineId: mode.includes("polishing") ? "polishing" : "plan-execution",
      resolveStopBoundary:
        mode === "queued-publication" ? () => boundary : null,
      async processIdentity(pid) {
        if (
          mode === "canceled-before-attachment" &&
          pid !== process.pid &&
          !attachmentPending
        ) {
          attachmentPending = true;
          registering.resolve();
          await release.promise;
        }
        return readProcessIdentity(pid);
      },
      async onTransitionBoundary(point) {
        work.publications++;
        if (holdPublication && point === "event-appended") {
          holdPublication = false;
          registering.resolve();
          await release.promise;
        }
      },
      async onPreparationBoundary({ phase, directory }) {
        if (mode === "canceled-before-attachment" && phase === "admitted")
          throw new Error("denied attachment interrupted");
        if (
          (mode === "replaced-proof" && phase === "attached") ||
          (mode === "lost-admission" && phase === "admitted")
        ) {
          const path = join(directory, ".preparation-custody.jsonl");
          originalCustody = await readFile(path, "utf8");
          const records = originalCustody.trimEnd().split("\n").map(JSON.parse);
          if (mode === "replaced-proof") records.at(-1).value.pid++;
          else records.pop();
          await writeFile(
            path,
            records.map((record) => JSON.stringify(record)).join("\n") + "\n",
          );
        }
        if (phase === "no-launch") {
          if (mode !== "not-launched") {
            assert.equal(launchClosed, true);
            assert.equal(child.pid, undefined);
          }
          samples.push({ ...work, normalizations: decodes.normalized.length });
        }
        if (phase !== "attached") return;
        if (interrupted) throw new Error("attachment interrupted");
        if (["expired", "canceled"].includes(mode)) {
          registering.resolve();
          await release.promise;
        }
      },
    });
    const seeded = await seedActivities(
      f,
      mode === "warm" ? 1030 : 105,
      "Preparation history.",
      f.current,
    );
    if (mode === "oversized")
      await f.store.transitionRun(f.created.lease, {
        pipelineState: {
          ...seeded.latest.pipelineState,
          records: Array(90).fill("x".repeat(100_000)),
        },
      });
    if (mode === "cold") {
      // A new store may not use the old store's live execution capability.
      await f.created.lease.release();
      f.store = createRunStore({
        stateRoot: f.stateRoot,
        onTransitionBoundary() {
          work.publications++;
        },
      });
      f.created = {
        ...f.created,
        lease: await f.store.acquireRunLease(f.current.runId),
      };
      t.after(() => f.created.lease.release().catch(() => {}));
    }
    if (mode === "evicted")
      for (let index = 0; index < 8; index++) {
        const extra = await f.store.createRun(f.input);
        await extra.lease.release();
      }
    const decodes = eventDecodes(t);
    const nativeOpen = filesystem.open;
    t.mock.method(filesystem, "open", async (path, ...args) => {
      const handle = await nativeOpen(path, ...args);
      const nativeRead = handle.read.bind(handle);
      t.mock.method(handle, "read", async (...values) => {
        const result = await nativeRead(...values);
        if (/events(?:-[0-9]+)?\.jsonl$/u.test(String(path)))
          work.bytes += result.bytesRead;
        else work.compact += result.bytesRead;
        return result;
      });
      return handle;
    });
    const nativeHash = crypto.createHash;
    t.mock.method(crypto, "createHash", (...args) => {
      const hash = nativeHash(...args),
        update = hash.update.bind(hash);
      hash.update = (value, ...rest) => {
        work.hashed += Buffer.byteLength(value);
        return update(value, ...rest);
      };
      return hash;
    });
    syncBuiltinESMExports();
    t.after(() => {
      t.mock.restoreAll();
      syncBuiltinESMExports();
    });
    const waiting = Promise.withResolvers();
    const monitor = createStopMonitor({
      runId: f.current.runId,
      lease: f.created.lease,
      publish: async () => {},
      runStore: {
        ...f.store,
        async waitForRunChange(_id, { signal }) {
          waiting.resolve();
          await new Promise((resolve) =>
            signal.aborted
              ? resolve()
              : signal.addEventListener("abort", resolve, { once: true }),
          );
          return f.current;
        },
      },
    });
    await waiting.promise;
    t.after(() => monitor.close());
    const samples = [];
    let proofBytes = 0,
      capturedProof,
      child;
    const service = createTrustedValidationService({
      git: {
        snapshot: async () => ({
          projectPath: f.input.projectPath,
          contentFingerprint: preparationBindings.contentFingerprint,
        }),
        assertUnchanged: async () => {},
      },
      sandboxCommand(command, settings) {
        const sandbox = sandboxTrustedCommand(command, {
          ...settings,
          bubblewrapPath: "/usr/bin/bwrap",
        });
        assert.deepEqual(sandbox.command.arguments.slice(-3), [
          process.execPath,
          "--eval",
          "",
        ]);
        assert.ok(
          !sandbox.command.arguments.includes(command.arguments.at(-1)),
        );
        // Controlled sandbox transport; retain the real inert supervisor and IPC.
        return {
          command: { executable: process.execPath, arguments: ["--eval", ""] },
          environment: process.env,
          ownershipMode: "native-sandbox-provider",
        };
      },
      async runCommand(command, settings) {
        if (mode === "stopped") await f.stop(); // Watcher remains deliberately delayed.
        let publication;
        if (mode === "queued-publication") {
          await f.stop("pause_requested", "after-current-commit");
          holdPublication = true;
          publication = monitor.persist(() =>
            f.store.recordStopActivity(f.created.lease, {
              actor: "runner",
              phase: "stop",
              kind: "stopping",
              message: "Publishing stop activity.",
            }),
          );
          void publication.catch(() => {});
          await registering.promise;
        }
        const before = { ...work, normalizations: decodes.normalized.length };
        base = process.hrtime.bigint();
        const result = await runExactCommand(command, {
          ...settings,
          monotonicNow: () => base + BigInt(elapsed) * 1_000_000n,
          spawnProcess(file, args, options) {
            if (mode === "not-launched") throw new Error("launch unavailable");
            child = spawnOwnedProcess(file, args, {
              ...options,
              resolveLauncher: (cwd, settings) =>
                notLaunched
                  ? {
                      file: join(f.input.projectPath, "missing-supervisor"),
                      arguments: [],
                      isolatedNamespace: false,
                    }
                  : resolveOwnedProcessLauncher(cwd, {
                      ...settings,
                      bubblewrap: process.execPath,
                      cache: new Map(),
                      namespaceId: "pid:[4026531836]",
                      probe: () => ({ status: 1 }),
                    }),
              onProcess: async (pid, proof, admission) => {
                if (pid === null) {
                  samples.push({
                    ...work,
                    normalizations: decodes.normalized.length,
                  });
                  if (mode === "queued-publication") release.resolve();
                } else {
                  proofBytes = Buffer.byteLength(JSON.stringify(proof));
                  capturedProof = structuredClone(proof);
                }
                return options.onProcess(pid, proof, admission);
              },
            });
            child.once("close", () => {
              launchClosed = true;
              closed.resolve();
            });
            if (mode === "not-launched-canceled")
              controller.abort(new Error("preparation canceled during spawn"));
            return child;
          },
        });
        await publication;
        assert.equal(result.status, blocked ? "BLOCKED" : "PASS");
        assert.equal(child?.ownedPayloadRequested ?? false, !blocked);
        assert.equal(samples[0].normalizations, before.normalizations);
        assert.equal(samples[0].publications, before.publications);
        assert.equal(
          samples[0].bytes,
          before.bytes,
          "registration reads no historical journal bytes",
        );
        assert.ok(samples[0].compact > before.compact);
        assert.ok(
          samples[0].hashed - before.hashed < proofBytes * 16 + 20_000,
          "compact hashing is bounded by the process proof",
        );
        assert.ok(
          work.publications > before.publications,
          "settlement publishes complete canonical evidence",
        );
        return result;
      },
    });
    const inspecting = inspectTrustedRequirements(
      {
        trustedValidation: service,
        runStore: f.store,
        lease: f.created.lease,
        run: f.current,
        monitor,
        checkConfiguration: async () => {},
        validatePersistedBoundary: async () => {},
        storageForbiddenPaths: () => [],
      },
      {
        inventory: [preparationSnapshot.commands[0].command],
        signal: controller.signal,
      },
    );
    void inspecting.catch(() => {});
    t.after(async () => {
      release.resolve();
      child?.kill("SIGKILL");
      await inspecting.catch(() => {});
    });
    if (["expired", "canceled", "canceled-before-attachment"].includes(mode)) {
      await registering.promise;
      if (mode === "expired") elapsed = 10_000;
      else controller.abort(new Error("preparation canceled"));
      if (mode === "canceled-before-attachment") {
        await closed.promise;
        assert.equal(await readProcessIdentity(child.ownedPid), null);
      }
      release.resolve();
    }
    if (
      interrupted ||
      mode === "canceled" ||
      mode === "canceled-before-attachment" ||
      tampering ||
      mode === "not-launched-canceled"
    ) {
      await assert.rejects(inspecting);
      if (mode === "canceled-before-attachment") {
        const records = (
          await readFile(
            join(f.created.directoryPath, ".preparation-custody.jsonl"),
            "utf8",
          )
        )
          .trimEnd()
          .split("\n")
          .map(JSON.parse);
        const attachment = records.find(({ kind }) => kind === "attached");
        assert.ok(
          attachment,
          "the exited supervisor's complete proof is retained",
        );
        const attached = attachment.value;
        assert.equal(attached.pid, child.ownedPid);
        for (const [name, value] of Object.entries(capturedProof))
          assert.deepEqual(attached[name], value);
        assert.equal(records.at(-1).kind, "admitted");
        assert.equal(records.at(-1).value, false);
        await assert.rejects(
          f.recover(async () => {
            throw new Error("retirement uncertain");
          }),
          /retirement uncertain/u,
        );
        assert.ok((await f.saved()).preparation);
        await assert.rejects(f.created.lease.release(), {
          code: "ERR_EXECUTION_PROCESS_ACTIVE",
        });
      }
      if (originalCustody !== undefined) {
        await assert.rejects(f.recover(assert.fail));
        assert.ok((await f.saved()).preparation);
        await writeFile(
          join(f.created.directoryPath, ".preparation-custody.jsonl"),
          originalCustody,
        );
      }
      if (mode === "not-launched-canceled")
        assert.equal((await f.saved()).preparation, null);
      else
        await f.recover((owner, inspect) =>
          terminateOwnedProcess(owner.pid, inspect),
        );
      assert.equal(child.ownedPayloadRequested, false);
    } else
      assert.equal((await inspecting).status, blocked ? "BLOCKED" : "READY");
    const saved = await f.saved();
    assert.equal(saved.preparation, null);
    assert.equal(saved.executionProcess, null);
    assert.deepEqual(saved.counters, seeded.latest.counters);
    const history = await f.store.loadRunHistory(saved.runId);
    const settled = history.events.filter(
      (event) => event.activity?.kind === "settled",
    );
    assert.equal(settled.length, 1);
    assert.deepEqual(
      settled[0].state.preparation.targetBoundary,
      mode === "queued-publication" ? boundary : null,
    );
    assert.equal(
      settled[0].state.preparation.settlement.records.at(-1).kind,
      notLaunched ? "no-launch" : "retired",
    );
    assert.ok(decodes.normalized.length > 0);
  });
}

for (const order of ["stop-first", "attach-first", "interrupted-acceptance"]) {
  test(
    `preparation custody: ${order} uses the same compact admission gate`,
    { timeout: 5000 },
    async (t) => {
      const entered = Promise.withResolvers(),
        release = Promise.withResolvers();
      let claims = 0;
      const operations = [];
      t.after(async () => {
        release.resolve();
        await Promise.allSettled(operations);
      });
      let interrupt = order === "interrupted-acceptance";
      const f = await preparationFixture(t, {
        onLeasePublicationBoundary({ filePath, phase }) {
          if (
            phase === "published" &&
            filePath.includes("/.custody-") &&
            ++claims === 3
          )
            release.resolve();
        },
        async onPreparationBoundary({ phase }) {
          if (
            order !== "interrupted-acceptance" &&
            phase === (order === "stop-first" ? "stop" : "attached")
          ) {
            entered.resolve();
            await release.promise;
          }
          if (phase === "stop" && interrupt) {
            interrupt = false;
            throw new Error("acceptance interrupted");
          }
        },
      });
      const authority = await f.reserve();
      if (interrupt) {
        await assert.rejects(f.stop(), /acceptance interrupted/u);
        assert.equal(await f.attach(authority), false);
      } else {
        const first = order === "attach-first" ? f.attach(authority) : f.stop();
        operations.push(first);
        await entered.promise;
        const second =
          order === "attach-first" ? f.stop() : f.attach(authority);
        operations.push(second);
        const results = await Promise.all(operations);
        assert.equal(
          claims,
          3,
          "the second caller contended at the held custody gate",
        );
        assert.equal(
          results[order === "attach-first" ? 0 : 1],
          order === "attach-first",
        );
      }
      const log = await readFile(
        join(f.created.directoryPath, ".preparation-custody.jsonl"),
        "utf8",
      );
      assert.ok(log.includes('"kind":"stop"'));
      await assert.rejects(f.created.lease.release(), {
        code:
          order === "interrupted-acceptance"
            ? "ERR_EXECUTION_PROCESS_ACTIVE"
            : "ERR_STOP_RECONCILIATION_REQUIRED",
      });
      await f.retire(authority);
      await f.settle();
      assert.equal((await f.saved()).preparation, null);
    },
  );
}

for (const target of [null, boundary, { ...boundary, step: 2 }]) {
  test(`preparation custody: explicit ${target === null ? "null" : target.step} target preserves deferred-stop rules`, async (t) => {
    let selected = target;
    const f = await preparationFixture(t, {
      resolveStopBoundary: () => selected,
    });
    const authority = await f.reserve();
    if (target === null) {
      await assert.rejects(f.stop("pause_requested", "after-current-commit"), {
        code: "ERR_STOP_BOUNDARY_UNSUPPORTED",
      });
      assert.equal(await f.attach(authority), true);
    } else {
      selected = boundary;
      await f.stop("pause_requested", "after-current-commit");
      assert.equal(await f.attach(authority), target.step === 1);
    }
    await f.retire(authority);
    await f.settle();
  });
}

test("preparation custody: cancellation cannot defer an immediate pause", async (t) => {
  const f = await preparationFixture(t, {
    resolveStopBoundary: () => boundary,
  });
  const authority = await f.reserve();
  await f.stop("pause_requested");
  const receipt = await f.stop("cancel_requested", "after-current-commit");
  assert.equal(receipt.effectiveTiming, "immediate");
  assert.equal(await f.attach(authority), false);
  await f.retire(authority);
  await f.settle();
});

test("preparation custody: admission rejects a hard link added after safe open", async (t) => {
  let armed = false;
  const f = await preparationFixture(t, {
    onPreparationBoundary({ phase }) {
      if (phase === "admitted") armed = true;
    },
  });
  const authority = await f.reserve();
  const path = join(f.created.directoryPath, ".preparation-custody.jsonl");
  const linked = join(f.stateRoot, "linked-custody");
  const inode = (await stat(path)).ino;
  const handle = await open(path, "r");
  const prototype = Object.getPrototypeOf(handle);
  await handle.close();
  const nativeStat = prototype.stat;
  t.mock.method(prototype, "stat", async function (...args) {
    const metadata = await nativeStat.apply(this, args);
    if (armed && args.length === 0 && metadata.ino === inode) {
      armed = false;
      await link(path, linked);
    }
    return metadata;
  });
  await assert.rejects(f.attach(authority), { code: "ERR_UNSAFE_STATE_FILE" });
  await rm(linked);
  await f.retire(authority);
  await f.settle();
});

test("preparation custody: competing interrupted stop acceptance preserves the recoverable log", async (t) => {
  let interrupt = true;
  const f = await preparationFixture(t, {
    onPreparationBoundary({ phase }) {
      if (phase === "stop" && interrupt) {
        interrupt = false;
        throw new Error("acceptance interrupted");
      }
    },
  });
  const authority = await f.reserve();
  await assert.rejects(f.stop("pause_requested"), /acceptance interrupted/u);
  const path = join(f.created.directoryPath, ".preparation-custody.jsonl");
  const source = await readFile(path, "utf8");
  await assert.rejects(f.stop(), {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
  });
  assert.equal(await readFile(path, "utf8"), source);
  assert.equal((await f.saved()).stopRequest, null);
  assert.equal(await f.attach(authority), false);
  await f.retire(authority);
  await f.settle();
});

test("preparation custody: other live reservations cannot evict a stop disposition's prefix proof", async (t) => {
  const f = await preparationFixture(t);
  const authority = await f.reserve();
  const path = join(f.created.directoryPath, ".preparation-custody.jsonl");
  const header = await readFile(path, "utf8");
  await f.stop();
  const stopped = await readFile(path, "utf8");
  const pending = [];
  for (let index = 0; index < 8; index++) {
    const created = await f.store.createRun({
      ...f.input,
      pipelineState: {
        ...f.input.pipelineState,
        trustedValidation: preparationSnapshot,
      },
    });
    t.after(() => created.lease.release().catch(() => {}));
    pending.push({
      lease: created.lease,
      authority: await f.store.reservePreparation(
        created.lease,
        preparationBindings,
      ),
    });
  }
  await writeFile(path, header);
  await assert.rejects(f.attach(authority), {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
  });
  await writeFile(path, stopped);
  const line = stopped.trimEnd().split("\n").at(-1);
  const duplicate = {
    ...JSON.parse(line),
    previous: crypto.createHash("sha256").update(line).digest("hex"),
  };
  await appendFile(path, JSON.stringify(duplicate) + "\n");
  await assert.rejects(f.attach(authority), {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
  });
  await writeFile(path, stopped);
  pending.push({ lease: f.created.lease, authority });
  for (const entry of pending) {
    await f.store.recordPreparationProcess(
      entry.lease,
      entry.authority,
      undefined,
    );
    await f.store.settlePreparation(entry.lease);
  }
});

for (const phase of [
  "attached",
  "admitted",
  "retired",
  "before-removal",
  "removed",
  "settlement-publication",
]) {
  test(`preparation custody: ${phase} interruption reconciles one exact endpoint`, async (t) => {
    let fail = true,
      settling = false;
    let originalLive = true;
    const identity = await readProcessIdentity(process.pid);
    const owners = {
      processIdentity: async () => identity,
      processIsAlive: (pid) => pid !== 41001 || originalLive,
    };
    const f = await preparationFixture(t, {
      ...owners,
      processId: 41001,
      onPreparationBoundary({ phase: point }) {
        if (point === phase && fail) {
          fail = false;
          throw new Error("custody interrupted");
        }
      },
      onTransitionBoundary(point) {
        if (
          phase === "settlement-publication" &&
          settling &&
          point === "event-appended" &&
          fail
        ) {
          fail = false;
          throw new Error("custody interrupted");
        }
      },
    });
    const authority = await f.reserve();
    if (["attached", "admitted"].includes(phase))
      await assert.rejects(f.attach(authority), /custody interrupted/u);
    else {
      assert.equal(await f.attach(authority), true);
      if (phase === "retired")
        await assert.rejects(f.retire(authority), /custody interrupted/u);
      else {
        await f.retire(authority);
        settling = true;
        await assert.rejects(f.settle(), /custody interrupted/u);
      }
    }
    originalLive = false;
    const replacement = createRunStore({
      stateRoot: f.stateRoot,
      ...owners,
      processId: 41002,
    });
    const lease = await replacement.acquireRunLease(f.current.runId);
    t.after(() => lease.release().catch(() => {}));
    const recover = (retire) => replacement.recoverPreparation(lease, retire);
    if (phase === "attached") {
      for (let attempt = 0; attempt < 18; attempt++)
        await assert.rejects(
          recover(async () => {
            throw new Error("retirement uncertain");
          }),
          /retirement uncertain/u,
        );
      const records = (
        await readFile(
          join(f.created.directoryPath, ".preparation-custody.jsonl"),
          "utf8",
        )
      )
        .trimEnd()
        .split("\n")
        .map(JSON.parse);
      assert.equal(records.filter(({ kind }) => kind === "revoked").length, 1);
    }
    let retirements = 0;
    const recovered = await recover(async (owner, inspect) => {
      retirements++;
      assert.equal(owner.pid, process.pid);
      assert.equal((await inspect()).status, "live");
      // State policy fixture: production supplies the existing tree retire proof.
    });
    assert.equal(recovered.preparation, null);
    assert.equal(retirements, ["attached", "admitted"].includes(phase) ? 1 : 0);
    assert.equal(
      (await f.history()).events.filter(
        (event) => event.activity?.kind === "settled",
      ).length,
      1,
    );
    assert.deepEqual(await recover(assert.fail), recovered);
  });
}

test("preparation custody: partial final records require the issued prefix and verified retirement", async (t) => {
  const f = await preparationFixture(t);
  const authority = await f.reserve();
  await f.attach(authority);
  const path = join(f.created.directoryPath, ".preparation-custody.jsonl");
  await appendFile(path, '{"kind":"ret');
  await assert.rejects(
    f.recover(async () => {
      throw new Error("retirement uncertain");
    }),
    /retirement uncertain/u,
  );
  assert.ok((await f.saved()).preparation);
  await f.recover(async () => {});
  assert.equal((await f.saved()).preparation, null);
});

for (const change of ["replacement", "tail-completion"]) {
  test(`preparation custody: tail repair rejects ${change} after inspection`, async (t) => {
    const f = await preparationFixture(t);
    const authority = await f.reserve();
    await f.attach(authority);
    const path = join(f.created.directoryPath, ".preparation-custody.jsonl");
    const prefix = await readFile(path, "utf8");
    const previous = crypto
      .createHash("sha256")
      .update(prefix.trimEnd().split("\n").at(-1))
      .digest("hex");
    const line = JSON.stringify({ kind: "revoked", value: null, previous });
    await appendFile(path, line.slice(0, -1));
    let changed;
    const nativeOpen = filesystem.open;
    const opened = t.mock.method(
      filesystem,
      "open",
      async (filePath, flags, ...args) => {
        if (
          changed === undefined &&
          ((filePath === path &&
            flags === (constants.O_RDWR | (constants.O_NOFOLLOW ?? 0))) ||
            (String(filePath).includes("..preparation-custody.jsonl.") &&
              flags === "wx"))
        ) {
          if (change === "replacement") {
            changed = await readFile(path, "utf8");
            await writeFile(path + ".replacement", changed);
            await rename(path + ".replacement", path);
          } else {
            await appendFile(path, "}\n");
            changed = await readFile(path, "utf8");
          }
        }
        return nativeOpen(filePath, flags, ...args);
      },
    );
    syncBuiltinESMExports();
    t.after(() => {
      opened.mock.restore();
      syncBuiltinESMExports();
    });
    let retirements = 0;
    const retire = async () => {
      retirements++;
    };
    await assert.rejects(f.recover(retire), { code: "ERR_INVALID_EVENT_LOG" });
    assert.equal(retirements, 1);
    assert.equal(await readFile(path, "utf8"), changed);
    assert.equal((await f.saved()).preparation.settlement, null);
    await assert.rejects(f.created.lease.release(), {
      code: "ERR_EXECUTION_PROCESS_ACTIVE",
    });
    await f.recover(retire);
    const settled = (await f.history()).events.filter(
      (event) => event.activity?.kind === "settled",
    );
    assert.equal(settled.length, 1);
    const records = settled[0].state.preparation.settlement.records;
    assert.equal(records.at(-1).kind, "retired");
    assert.equal(
      records.some((record) => record.kind === "revoked"),
      change === "tail-completion",
    );
    assert.equal((await f.saved()).preparation, null);
  });
}

test("preparation custody: settlement rechecks the exact log endpoint before removal", async (t) => {
  let original;
  const f = await preparationFixture(t, {
    async onPreparationBoundary({ phase, directory }) {
      if (phase !== "before-removal") return;
      const path = join(directory, ".preparation-custody.jsonl");
      original = await readFile(path, "utf8");
      await appendFile(path, "{");
    },
  });
  const authority = await f.reserve();
  await f.attach(authority);
  await f.retire(authority);
  await assert.rejects(f.settle(), {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
  });
  const path = join(f.created.directoryPath, ".preparation-custody.jsonl");
  assert.equal(await readFile(path, "utf8"), original + "{");
  assert.ok((await f.saved()).preparation.settlement);
  await assert.rejects(f.created.lease.release(), {
    code: "ERR_EXECUTION_PROCESS_ACTIVE",
  });
});

test("preparation custody: missing registration and changed original history retain ownership", async (t) => {
  const f = await preparationFixture(t);
  await f.reserve();
  await assert.rejects(f.recover(assert.fail), {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
  });
  const path = join(f.created.directoryPath, "events.jsonl");
  const source = await readFile(path, "utf8");
  await writeFile(path, source.replace('"model":"base"', '"model":"next"'));
  await assert.rejects(f.recover(assert.fail));
  await assert.rejects(f.created.lease.release());
});

test("preparation custody: cold rollback cannot hide an unmerged custody log", async (t) => {
  const f = await preparationFixture(t);
  const eventsPath = join(f.created.directoryPath, "events.jsonl");
  const statePath = join(f.created.directoryPath, "state.json");
  const beforeEvents = await readFile(eventsPath, "utf8");
  const beforeState = await readFile(statePath, "utf8");
  const authority = await f.reserve();
  await f.attach(authority);
  const reservedEvents = await readFile(eventsPath, "utf8");
  const reservedState = await readFile(statePath, "utf8");
  const custodyPath = join(
    f.created.directoryPath,
    ".preparation-custody.jsonl",
  );
  const custody = await readFile(custodyPath, "utf8");
  await writeFile(eventsPath, beforeEvents);
  await writeFile(statePath, beforeState);
  const replacement = createRunStore({ stateRoot: f.stateRoot });
  for (const inspect of [
    () => replacement.loadRun(f.current.runId),
    () => replacement.runIsLeased(f.current.runId),
    () => replacement.acquireRunLease(f.current.runId),
  ])
    await assert.rejects(inspect(), (cause) => {
      assert.equal(cause.code, "ERR_EXECUTION_PROCESS_UNVERIFIABLE");
      assert.equal(cause.ownershipDiagnostic.site, "state-custody");
      assert.equal(cause.ownershipDiagnostic.inspection, null);
      return true;
    });
  assert.equal(await readFile(custodyPath, "utf8"), custody);
  assert.equal(await readFile(eventsPath, "utf8"), beforeEvents);
  assert.equal(await readFile(statePath, "utf8"), beforeState);
  await writeFile(eventsPath, reservedEvents);
  await writeFile(statePath, reservedState);
  await f.retire(authority);
  await f.settle();
});

for (const settled of [false, true]) {
  test(`preparation custody: lock-free reads reconcile concurrent ${settled ? "settlement" : "reservation"}`, async (t) => {
    const f = await preparationFixture(t);
    const nativeStat = filesystem.lstat;
    const path = join(f.created.directoryPath, ".preparation-custody.jsonl");
    let authority;
    let armed = true;
    t.mock.method(filesystem, "lstat", async (filePath, ...args) => {
      if (!armed || filePath !== path) return nativeStat(filePath, ...args);
      armed = false;
      authority = await f.reserve();
      const metadata = await nativeStat(filePath, ...args);
      if (settled) {
        await f.store.recordPreparationProcess(
          f.created.lease,
          authority,
          undefined,
        );
        await f.settle();
      }
      return metadata;
    });
    syncBuiltinESMExports();
    t.after(() => {
      t.mock.restoreAll();
      syncBuiltinESMExports();
    });
    const read = await f.saved();
    assert.equal(read.preparation?.id ?? null, settled ? null : authority.id);
    if (!settled) {
      await f.store.recordPreparationProcess(
        f.created.lease,
        authority,
        undefined,
      );
      await f.settle();
    }
  });
}

test("preparation custody: cold canonical replay rejects clearing without settlement", async (t) => {
  const f = await preparationFixture(t);
  const authority = await f.reserve();
  await f.attach(authority);
  await f.retire(authority);
  await f.settle();
  const path = join(f.created.directoryPath, "events.jsonl");
  const events = (await readFile(path, "utf8"))
    .trimEnd()
    .split("\n")
    .map(JSON.parse);
  events.find(
    ({ activity }) => activity?.kind === "settled",
  ).state.preparation = null;
  await writeFile(path, events.map(JSON.stringify).join("\n") + "\n");
  const replacement = createRunStore({ stateRoot: f.stateRoot });
  await assert.rejects(replacement.loadRun(f.current.runId), {
    code: "ERR_INVALID_EVENT_LOG",
  });
});

test("preparation custody: replacement owner cannot reuse a live issuer's release capability", async (t) => {
  let originalLive = true;
  const identity = await readProcessIdentity(process.pid);
  const options = {
    processId: 41001,
    processIdentity: async () => identity,
    processIsAlive: (pid) => pid !== 41001 || originalLive,
  };
  const f = await preparationFixture(t, options);
  const authority = await f.reserve();
  await f.attach(authority);
  originalLive = false;
  const replacement = createRunStore({
    stateRoot: f.stateRoot,
    ...options,
    processId: 41002,
  });
  const lease = await replacement.acquireRunLease(f.current.runId);
  t.after(() => lease.release().catch(() => {}));
  await assert.rejects(f.attach(authority), { code: "ERR_INVALID_RUN_LEASE" });
  await assert.rejects(
    replacement.recordPreparationProcess(
      lease,
      authority,
      process.pid,
      await f.proof(),
      { canRelease: () => true },
    ),
    { code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE" },
  );
  await replacement.recoverPreparation(lease, async (owner) =>
    assert.equal(owner.pid, process.pid),
  );
  assert.equal((await replacement.loadRun(f.current.runId)).preparation, null);
});

for (const publication of [
  "event-appended",
  "state-replaced",
  "progress-replaced",
]) {
  test(`preparation custody: interrupted reservation ${publication} never issues launch authority`, async (t) => {
    let fail = false;
    const f = await preparationFixture(t, {
      onTransitionBoundary(point) {
        if (fail && point === publication) {
          fail = false;
          throw new Error("reservation interrupted");
        }
      },
    });
    fail = true;
    await assert.rejects(f.reserve(), /reservation interrupted/u);
    assert.ok((await f.saved()).preparation);
    await assert.rejects(f.recover(assert.fail));
    await assert.rejects(f.created.lease.release(), {
      code: "ERR_EXECUTION_PROCESS_ACTIVE",
    });
  });
}

async function codexCustodyFixture(
  t,
  options = {},
  { publishIntent = true, writableLossCheckpoint } = {},
) {
  const f = await fixture(t, options);
  const { lease } = f.created;
  const scope = await f.store.acquireWorktreeLease(
    f.input.projectPath,
    f.created.state.runId,
  );
  t.after(() => scope.release().catch(() => {}));
  const turn = { role: "worker", phase: "implement" };
  const started = await f.store.startAgentTurn(lease, turn, {
    writableLossCheckpoint,
    activity: {
      actor: turn.role,
      phase: turn.phase,
      kind: "turn-started",
      message: "Worker turn started.",
    },
  });
  const observed =
    writableLossCheckpoint === undefined
      ? null
      : await f.store.startObservationAttempt(lease, {
          role: turn.role,
          checkpoint: writableLossCheckpoint,
        });
  const { CODEX_STORAGE_IDENTITY } = await import("../../src/agents/index.js");
  const { hostname } = await import("node:os");
  const id = "11111111-1111-4111-8111-111111111111";
  const root = {
    path: "/tmp/agent-runner-codex-1000",
    device: "1",
    inode: "2",
  };
  const record = (resource, operation) =>
    f.store.recordStorageCustody(lease, scope, resource, operation, "worker");
  const request = {
    id,
    hostname: hostname(),
    commandIdentity: CODEX_STORAGE_IDENTITY,
    phase: "allocating",
    path: join(root.path, `agent-runner-codex-workspace-${id}`),
    root,
    directory: null,
    children: null,
  };
  const intent = publishIntent
    ? await record(request, { kind: "intent" })
    : null;
  return {
    ...f,
    record,
    request,
    intent,
    scope,
    lease,
    started,
    observed,
    runId: f.created.state.runId,
  };
}

test("the original leases fence scratch after intent preflight fails", async (t) => {
  const f = await codexCustodyFixture(t, {}, { publishIntent: false });
  const statePath = join(f.created.directoryPath, "state.json");
  const stateBytes = await readFile(statePath);
  const before = await f.store.loadRun(f.runId);
  await writeFile(statePath, "{");
  await assert.rejects(f.record(f.request, { kind: "intent" }), {
    code: "ERR_INVALID_RUN_STATE",
  });
  await writeFile(statePath, stateBytes);
  assert.deepEqual(await f.store.loadRun(f.runId), before);
  const clear = { kind: "clear", settle: () => "fenced-non-issuance" };
  await assert.rejects(
    f.record(
      { ...f.request, path: f.request.path + "-foreign" },
      {
        ...clear,
        settle: () => assert.fail("A crossed request cannot settle."),
      },
    ),
    { code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE" },
  );
  await f.record(f.request, clear);
  assert.deepEqual(await f.store.loadRun(f.runId), before);
  await f.scope.release();
  await f.lease.release();
});

test("a replacement workspace lease cannot fence a failed scratch intent", async (t) => {
  const f = await codexCustodyFixture(t, {}, { publishIntent: false });
  const statePath = join(f.created.directoryPath, "state.json");
  const stateBytes = await readFile(statePath);
  await writeFile(statePath, "{");
  await assert.rejects(f.record(f.request, { kind: "intent" }), {
    code: "ERR_INVALID_RUN_STATE",
  });
  await writeFile(statePath, stateBytes);
  await f.scope.release();
  const replacement = await f.store.acquireWorktreeLease(
    f.input.projectPath,
    f.runId,
  );
  try {
    await assert.rejects(
      f.store.recordStorageCustody(
        f.lease,
        replacement,
        f.request,
        { kind: "clear", settle: assert.fail },
        "worker",
      ),
      { code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE" },
    );
    assert.equal((await f.store.loadRun(f.runId)).executionResource, null);
  } finally {
    await replacement.release();
    await f.lease.release();
  }
});

test("scratch issuance and settlement reject recertified replacement journal bytes", async (t) => {
  const f = await codexCustodyFixture(t);
  const { directoryPath } = f.created;
  const eventsPath = join(directoryPath, "events.jsonl");
  const original = await readFile(eventsPath, "utf8");
  const replacement = original.replace(
    "Worker turn started.",
    "Worker turn began.",
  );
  assert.notEqual(replacement, original);
  try {
    await writeFile(eventsPath, replacement);
    // Both histories are structurally valid and agree on the latest state.
    assert.deepEqual(
      (await f.store.loadRun(f.runId)).executionResource,
      f.intent,
    );
    await assert.rejects(
      f.record(f.intent, {
        kind: "mkdir",
        canIssue: () => true,
        verify: assert.fail,
        initiate: assert.fail,
      }),
      { code: "ERR_INVALID_EVENT_LOG" },
    );
    await assert.rejects(
      f.record(f.intent, { kind: "clear", settle: assert.fail }),
      { code: "ERR_INVALID_EVENT_LOG" },
    );
  } finally {
    await writeFile(eventsPath, original);
  }
  await f.record(f.intent, {
    kind: "clear",
    settle: () => "fenced-non-issuance",
  });
  await f.scope.release();
  await f.lease.release();
});

test("a cold reader retains an interrupted scratch retirement process and its reservation", async (t) => {
  const identity = {
    bootId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    startTicks: "123",
  };
  const f = await codexCustodyFixture(t, {
    processIdentity: async () => identity,
  });
  await f.record(f.intent, {
    kind: "mkdir",
    canIssue: () => true,
    verify() {},
    initiate() {},
  });
  const interrupted = new Error("Interrupted after retirement admission.");
  await assert.rejects(
    f.record(f.intent, {
      kind: "clear",
      async settle(onProcess) {
        await onProcess(321, {
          processIdentity: identity,
          namespaceId: "pid:[4026531836]",
        });
        throw interrupted;
      },
    }),
    (cause) => cause === interrupted,
  );

  const cold = createRunStore({ stateRoot: f.stateRoot });
  const { run, events } = await cold.loadRunHistory(f.runId);
  assert.equal(events.at(-1).activity.kind, "storage-retirement-started");
  assert.equal(run.executionProcess.pid, 321);
  assert.deepEqual(run.executionProcess.processIdentity, identity);
  assert.deepEqual(run.executionResource, f.intent);
  for (const handle of [f.scope, f.lease])
    await assert.rejects(handle.release(), {
      code: "ERR_EXECUTION_PROCESS_ACTIVE",
    });
  await assert.rejects(
    f.record(f.intent, {
      kind: "clear",
      settle: () =>
        assert.fail("Unretired scratch mover must prevent settlement."),
    }),
    { code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE" },
  );

  // Model recovery after verified process retirement. No scratch clear exists
  // until the original owner confirms removal under the original leases.
  await f.store.recordExecutionProcess(f.lease, null);
  assert.deepEqual((await cold.loadRun(f.runId)).executionResource, f.intent);
  await f.record(f.intent, { kind: "clear", settle: () => "synced-removal" });
  assert.equal((await cold.loadRun(f.runId)).executionResource, null);
});

for (const rewrite of [false, true]) {
  test(`scratch removal after the helper loses its stop acknowledgement ${rewrite ? "rejects a rewritten clear" : "finishes once"}`, async (t) => {
    const identity = {
      bootId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      startTicks: "123",
    };
    const lost = new Error("Lost the helper stop acknowledgement.");
    let loseAcknowledgement = false;
    let lostAcknowledgements = 0;
    let eventsPath;
    const f = await codexCustodyFixture(t, {
      processIdentity: async () => identity,
      async onTransitionBoundary(phase) {
        if (loseAcknowledgement && phase === "event-appended") {
          loseAcknowledgement = false;
          lostAcknowledgements++;
          if (rewrite) {
            const original = await readFile(eventsPath, "utf8");
            const replacement = original.replace(
              "Owned execution process stopped.",
              "Owned execution process retired.",
            );
            assert.notEqual(replacement, original);
            await writeFile(eventsPath, replacement);
          }
          throw lost;
        }
      },
    });
    eventsPath = join(f.created.directoryPath, "events.jsonl");
    await f.record(f.intent, {
      kind: "mkdir",
      canIssue: () => true,
      verify() {},
      initiate() {},
    });
    const resource = await f.record(f.intent, {
      kind: "allocated",
      directory: { device: "1", inode: "3" },
      children: {
        tmp: { device: "1", inode: "4" },
        cache: { device: "1", inode: "5" },
        runtime: { device: "1", inode: "6" },
      },
      verify() {},
    });
    let finished = 0;
    const settle = f.record(resource, {
      kind: "clear",
      prepare() {},
      discardPreparation() {},
      async settle(onProcess) {
        await onProcess(321, {
          processIdentity: identity,
          namespaceId: "pid:[4026531836]",
        });
        loseAcknowledgement = true;
        await onProcess(null);
        finished++;
        return "synced-removal";
      },
    });
    if (rewrite) {
      await assert.rejects(settle, { code: "ERR_INVALID_EVENT_LOG" });
      assert.equal(finished, 0);
      assert.equal(lostAcknowledgements, 1);
      const cold = createRunStore({ stateRoot: f.stateRoot });
      const { run } = await cold.loadRunHistory(f.runId);
      assert.equal(run.executionProcess, null);
      assert.deepEqual(run.executionResource, resource);
      return;
    }
    await settle;
    assert.equal(lostAcknowledgements, 1);
    assert.equal(finished, 1);
    const cold = createRunStore({ stateRoot: f.stateRoot });
    const { run, events } = await cold.loadRunHistory(f.runId);
    const [registered, stopped, removed] = events.slice(-3);
    assert.equal(registered.activity.kind, "storage-retirement-started");
    assert.equal(registered.state.executionProcess.pid, 321);
    assert.equal(stopped.activity.kind, "stopped");
    assert.equal(stopped.state.executionProcess, null);
    assert.deepEqual(stopped.state.executionResource, resource);
    assert.equal(removed.resourceWitness.kind, "synced-removal");
    assert.equal(run.executionResource, null);
    await f.scope.release();
    await f.lease.release();
  });
}

for (const boundary of ["before append", "lost acknowledgement"]) {
  test(`scratch clear confirms the exact obligation after ${boundary}`, async (t) => {
    let fail = false;
    const failure = new Error(boundary);
    const f = await codexCustodyFixture(t, {
      onStorageClearBoundary() {
        if (fail && boundary === "before append") throw failure;
      },
      onTransitionBoundary(phase) {
        if (
          fail &&
          boundary === "lost acknowledgement" &&
          phase === "event-appended"
        )
          throw failure;
      },
    });
    let issued = 0;
    const issue = {
      kind: "mkdir",
      canIssue: () => true,
      verify() {},
      initiate() {
        issued += 1;
      },
    };
    await f.record(f.intent, issue);
    await assert.rejects(f.record(f.intent, issue), {
      code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
    });
    assert.equal(issued, 1);
    const resource = await f.record(f.intent, {
      kind: "allocated",
      directory: { device: "1", inode: "3" },
      children: {
        tmp: { device: "1", inode: "4" },
        cache: { device: "1", inode: "5" },
        runtime: { device: "1", inode: "6" },
      },
      verify() {},
    });
    let removals = 0;
    const remove = {
      kind: "clear",
      settle() {
        removals += 1;
        return "synced-removal";
      },
    };
    fail = true;
    await assert.rejects(
      f.record(resource, remove),
      (cause) => cause === failure,
    );
    const cold = createRunStore({ stateRoot: f.stateRoot });
    const retained = (await cold.loadRun(f.runId)).executionResource;
    assert.deepEqual(retained, boundary === "before append" ? resource : null);
    fail = false;
    await assert.rejects(
      f.record(
        { ...resource, id: "22222222-2222-4222-8222-222222222222" },
        remove,
      ),
      { code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE" },
    );
    if (retained !== null) {
      // An append-only observation extends the original removal predecessor.
      await f.store.transitionRun(
        f.lease,
        {},
        {
          activity: {
            actor: "runner",
            phase: "environment",
            kind: "cleanup-pending",
            message: "Cleanup remains pending.",
          },
        },
      );
    }
    await f.record(resource, remove);
    assert.equal(removals, 1);
    const { events, run } = await cold.loadRunHistory(f.runId);
    assert.equal(run.executionResource, null);
    const clears = events.filter(
      (event) => event.resourceWitness !== undefined,
    );
    assert.equal(clears.length, 1);
    assert.deepEqual(clears[0].resourceWitness.resource, resource);
    assert.equal(
      clears[0].resourceWitness.previousRevision,
      clears[0].revision - 1,
    );
    const filename = join(f.created.directoryPath, "events.jsonl");
    const journal = await readFile(filename, "utf8");
    const crossed = {
      ...clears[0],
      resourceWitness: {
        ...clears[0].resourceWitness,
        resource: {
          ...resource,
          directory: { ...resource.directory, inode: "99" },
        },
      },
    };
    const invalidClears = [
      crossed,
      ...["fenced-non-issuance", ["fenced-non-issuance"]].map((kind) => ({
        ...clears[0],
        activity: { ...clears[0].activity, kind: "storage-creation-fenced" },
        resourceWitness: { ...clears[0].resourceWitness, kind },
      })),
    ];
    for (const invalid of invalidClears) {
      const lines = journal.trimEnd().split("\n");
      lines[invalid.revision - 1] = JSON.stringify(invalid);
      await writeFile(filename, `${lines.join("\n")}\n`);
      await assert.rejects(
        createRunStore({ stateRoot: f.stateRoot }).loadRun(f.runId),
        {
          code: "ERR_INVALID_EVENT_LOG",
        },
      );
    }
    await writeFile(filename, journal);
  });
}

for (const kind of ["pause_requested", "cancel_requested"]) {
  test(`scratch intent is fenced when ${kind} precedes mkdir`, async (t) => {
    const f = await codexCustodyFixture(t);
    const state = await f.store.loadRun(f.runId);
    await f.store.requestOperatorStop({
      runId: f.runId,
      expectedRevision: state.revision,
      kind,
      idempotencyKey: "stop-before-mkdir",
    });
    await assert.rejects(
      f.record(f.intent, {
        kind: "mkdir",
        canIssue: () => true,
        verify() {},
        initiate() {
          assert.fail("A stopped allocation must never issue.");
        },
      }),
      { code: "ERR_STOP_RECONCILIATION_REQUIRED" },
    );
    await f.record(f.intent, {
      kind: "clear",
      settle: () => "fenced-non-issuance",
    });
    const { events } = await f.store.loadRunHistory(f.runId);
    assert.equal(events.at(-1).resourceWitness.kind, "fenced-non-issuance");
    assert.equal(events.at(-1).state.executionResource, null);
  });
}

test(
  "an operator stop accepted during scratch helper preparation fences removal",
  { timeout: 5000 },
  async (t) => {
    const f = await codexCustodyFixture(t);
    await f.record(f.intent, {
      kind: "mkdir",
      canIssue: () => true,
      verify() {},
      initiate() {},
    });
    const resource = await f.record(f.intent, {
      kind: "allocated",
      verify() {},
      directory: { device: "1", inode: "3" },
      children: {
        tmp: { device: "1", inode: "4" },
        cache: { device: "1", inode: "5" },
        runtime: { device: "1", inode: "6" },
      },
    });
    const current = await f.store.loadRun(f.runId);
    const entered = Promise.withResolvers();
    const release = Promise.withResolvers();
    const discarding = Promise.withResolvers();
    const discardDone = Promise.withResolvers();
    let discarded = false;
    const clearing = f.record(resource, {
      kind: "clear",
      async prepare() {
        entered.resolve();
        await release.promise;
      },
      async discardPreparation() {
        discarding.resolve();
        await discardDone.promise;
        discarded = true;
      },
      settle(_onProcess, { skipPreparation }) {
        assert.equal(skipPreparation, true);
        assert.equal(discarded, true);
        return {
          kind: "retained-without-removal",
          reason: "stopped-before-removal",
        };
      },
    });
    try {
      await Promise.race([entered.promise, clearing]);
      assert.equal(discarded, false);
      await assert.rejects(f.scope.release(), { code: "ERR_RUN_LEASE_BUSY" });
      await assert.rejects(f.lease.release(), { code: "ERR_RUN_LEASE_BUSY" });
      const pause = await f.store.requestOperatorStop({
        runId: f.runId,
        expectedRevision: current.revision,
        kind: "pause_requested",
        idempotencyKey: "pause-during-scratch-preparation",
      });
      release.resolve();
      await Promise.race([discarding.promise, clearing]);
      const receipt = await f.store.requestOperatorStop({
        runId: f.runId,
        expectedRevision: pause.revision,
        kind: "cancel_requested",
        idempotencyKey: "cancel-during-scratch-disposal",
      });
      const stopped = await f.store.loadRun(f.runId);
      assert.equal(stopped.revision, receipt.revision);
      assert.equal(stopped.executionResource.id, resource.id);
    } finally {
      release.resolve();
      discardDone.resolve();
      await clearing;
    }
    const { run, events } = await f.store.loadRunHistory(f.runId);
    assert.equal(run.executionResource, null);
    assert.equal(
      events.at(-1).resourceWitness.reason,
      "stopped-before-removal",
    );
    assert.equal(run.stopRequest.kind, "cancel_requested");
  },
);

test("a retained clear validates its exact resource, attempt, and custody-only transition", async (t) => {
  const firstOwner = 41001;
  let interrupt = false;
  const checkpoint = "implement:workspace-write:1";
  const options = {
    processIdentity: async (pid) => ({
      bootId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      startTicks: String(pid),
    }),
    processIsAlive: () => true,
    allowsWritableTurnLoss: (_state, turn, value) =>
      turn.role === "worker" &&
      turn.phase === "implement" &&
      value === checkpoint,
  };
  const f = await codexCustodyFixture(
    t,
    {
      ...options,
      processId: firstOwner,
      onTransitionBoundary(phase) {
        if (interrupt && phase === "event-appended") {
          interrupt = false;
          throw new Error("Owner lost before loss observation flush.");
        }
      },
    },
    { writableLossCheckpoint: checkpoint },
  );
  await f.record(f.intent, {
    kind: "mkdir",
    canIssue: () => true,
    verify() {},
    initiate() {},
  });
  const resource = await f.record(f.intent, {
    kind: "allocated",
    verify() {},
    directory: { device: "1", inode: "3" },
    children: {
      tmp: { device: "1", inode: "4" },
      cache: { device: "1", inode: "5" },
      runtime: { device: "1", inode: "6" },
    },
  });
  const before = await f.store.loadRun(f.runId);
  const original = {
    id: "22222222-2222-4222-8222-222222222222",
    expectedRevision: before.revision,
  };
  await f.store.recordRecoveryDispatch(f.lease, original);
  const proof = {
    turnStartRevision: f.started.revision,
    attemptId: f.observed.observations.attempts.at(-1).id,
    role: "worker",
    access: "workspace-write",
    checkpoint,
    failure: {
      failureClass: "app_server_stdin_fault",
      checkpoint: "turn",
      outcome: "ambiguous",
      effect: "possible",
      retry: "terminal",
    },
  };
  interrupt = true;
  await assert.rejects(
    f.record(resource, {
      kind: "clear",
      writableLoss: proof,
      settle: () => ({
        kind: "retained-without-removal",
        reason: "helper-unavailable",
      }),
    }),
    /Owner lost before loss observation flush/u,
  );
  const predecessor = await f.store.loadRunHistory(f.runId);
  assert.deepEqual(predecessor.pendingRetainedWritableLoss, proof);
  assert.equal(predecessor.run.executionResource, null);
  await assert.rejects(f.store.recoverRun(f.lease), {
    code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
  });
  await assert.rejects(f.lease.release(), {
    code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
  });
  const journal = join(f.created.directoryPath, "events.jsonl");
  const savedBytes = await readFile(journal, "utf8");
  const clear = predecessor.events.at(-1);
  for (const invalid of [
    {
      ...clear,
      resourceWitness: {
        ...clear.resourceWitness,
        writableLoss: { ...proof, attemptId: proof.attemptId + 1 },
      },
    },
    {
      ...clear,
      state: {
        ...clear.state,
        pipelineState: {
          ...clear.state.pipelineState,
          workflowState: "CLARIFY",
        },
      },
    },
  ]) {
    const prefix = savedBytes.trimEnd().split("\n").slice(0, -1).join("\n");
    await writeFile(journal, `${prefix}\n${JSON.stringify(invalid)}\n`);
    await assert.rejects(
      createRunStore({ ...options, stateRoot: f.stateRoot }).loadRun(f.runId),
      { code: "ERR_INVALID_EVENT_LOG" },
    );
  }
  await writeFile(journal, savedBytes);

  assert.deepEqual(await f.store.inspectRecoveryDispatch(f.runId, original), {
    started: true,
    ready: false,
    retryable: true,
  });
});
