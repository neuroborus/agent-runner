import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  copyFileSync,
  mkdirSync,
  readdirSync,
  renameSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { appendFile, readFile, rm, stat, writeFile } from "node:fs/promises";
import filesystem from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import test from "node:test";

import { createRunStore } from "../../src/state/index.js";
import {
  concurrentActivity,
  eventDecodes,
  journalFixture as fixture,
  pageEntries,
  publishActivity,
  publishDuringStreams,
  readCanonicalFiles,
  seedActivities,
} from "./journal-checkpoint-support.js";
import {
  monitoredRegistrationCase,
  preparationBindings,
  preparationFixture,
  preparationSnapshot,
  publishedCustodyActivityCase,
} from "./preparation-custody-support.js";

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

test("overflow activity pages preserve their consumed prefix across concurrent publications", async (t) => {
  const { store, created, stateRoot } = await fixture(t);
  const { runId } = created.state;
  const directory = created.directoryPath;
  const message = "Checkpoint recorded.";
  let { latest } = await seedActivities({ created }, 1030, message);
  await store.loadRun(runId);

  for (const [name, openings, afterRead] of [
    ["one-shot retry", [3], false],
    ["capture, recertification and extension", [1, 3, 5], true],
  ]) {
    await t.test(name, async (t) => {
      const start = latest;
      const observer = createRunStore({ stateRoot });
      let publications = 0;
      let canonical;
      await publishDuringStreams(
        t,
        join(directory, "events-000010.jsonl"),
        openings,
        async () => {
          latest = await publishActivity(
            store,
            created,
            start.counters.rounds + ++publications,
          );
          canonical = await readCanonicalFiles(directory);
        },
        { afterRead },
      );
      const page = await observer.readPublicActivity(runId, { limit: 2 });
      assert.equal(publications, openings.length);
      assert.deepEqual(pageEntries(page), [
        { revision: 1, message: "Run created." },
        { revision: 2, message },
      ]);
      assert.equal(page.cursor, 2);

      const tail = await observer.readPublicActivity(runId, {
        afterRevision: start.revision,
      });
      assert.deepEqual(
        pageEntries(tail),
        openings.map((_, index) => ({
          revision: start.revision + index + 1,
          message: concurrentActivity.message,
        })),
      );
      assert.equal(tail.cursor, start.revision + openings.length);
      assert.deepEqual(await readCanonicalFiles(directory), canonical);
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

for (const mode of ["overflow"]) {
  test(`activity reconciles published preparation custody: ${mode}`, (t) =>
    publishedCustodyActivityCase(t, mode));
}

for (const mode of ["warm", "oversized"]) {
  test(`preparation custody: monitored ${mode} registration is independent of history publication`, (t) =>
    monitoredRegistrationCase(t, mode));
}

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
