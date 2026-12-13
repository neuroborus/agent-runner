import assert from "node:assert/strict";
import { ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import filesystem, { readFile, writeFile } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";

import {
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

import { createRunStore } from "../../src/state/index.js";
import {
  concurrentActivity,
  eventDecodes,
  journalFixture,
  pageEntries,
  publishActivity,
  publishDuringStreams,
  readCanonicalFiles,
  seedActivities,
} from "./journal-checkpoint-support.js";

export const preparationSnapshot = createTrustedValidationSnapshot(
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
export const preparationBindings = {
  commandIdentity: preparationSnapshot.commands[0].identity,
  commandFingerprint: preparationSnapshot.commandFingerprint,
  configurationFingerprint: preparationSnapshot.configurationFingerprint,
  contentFingerprint: "a".repeat(64),
};
export const boundary = {
  capability: "verified-commit-v1",
  step: 1,
  completedCommits: 0,
  baselineHead: "a".repeat(40),
};

export async function preparationFixture(t, options = {}) {
  const f = await journalFixture(t, options);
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

// Publish only after the observer captured its snapshot. Exclude the owner's
// recursive inspections from both this schedule and the stream schedule.
export function publishDuringCustodyChecks(t, directory, checks, publish) {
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

export async function settleUnstartedPreparation(f, authority) {
  await f.store.recordPreparationProcess(f.created.lease, authority, undefined);
  await f.settle();
}

export async function publishedCustodyActivityCase(t, mode) {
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
}

// Reuse the journal growth/rotation fixture and normalization counter above.
// Count actual bytes and hashing as well as expensive canonical publications.
export async function monitoredRegistrationCase(t, mode) {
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
    resolveStopBoundary: mode === "queued-publication" ? () => boundary : null,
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
      assert.ok(!sandbox.command.arguments.includes(command.arguments.at(-1)));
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
  } else assert.equal((await inspecting).status, blocked ? "BLOCKED" : "READY");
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
}
