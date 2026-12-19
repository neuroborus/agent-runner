import assert from "node:assert/strict";
import childProcess from "node:child_process";
import { randomBytes } from "node:crypto";
import { EventEmitter, once } from "node:events";
import fs, { realpathSync, watch } from "node:fs";
import {
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  rename,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, join, win32 } from "node:path";
import { PassThrough, Writable } from "node:stream";
import test from "node:test";

import { ownershipDiagnosticFrom } from "../../src/platform/ownership-diagnostic.js";
import { openWindowsQueryFilesystem } from "../../src/platform/windows/filesystem.js";
import { HOST_SCRIPT } from "../../src/platform/windows/job-host.js";
import {
  launchJobProcess,
  provedNoJobPayload,
  quoteWindowsCommandLine,
} from "../../src/platform/windows/job-launch.js";
import {
  readProcessIdentity,
  SUPPORTED_BOOT_BUILDS,
  windowsProcessIdentity,
} from "../../src/platform/windows/process-facts/index.js";
import {
  nativePrelude,
  resolveWindowsDirectory,
} from "../../src/platform/windows/process-facts/powershell.js";
import {
  closeQueryCustody,
  openQueryCustody,
  queryCustodyDetails,
} from "../../src/platform/windows/query-custody.js";
import { queryEnvironment } from "../../src/platform/windows/query-environment.js";
import {
  PROJECTION_BINDING_SCRIPT,
  PROJECTION_SIGNATURES,
  queryEntryBinding,
} from "../../src/platform/windows/query-file-binding.js";
import { QUERY_PACKAGE_POLICY } from "../../src/platform/windows/query-package-policy.js";
import {
  encodePackageName,
  packageNameDigest,
} from "../../src/platform/windows/query-packages.js";
import { removeQueryScratch } from "../../src/platform/windows/query-scratch.js";
import {
  STOCK_DLL_NAMES,
  STOCK_DLL_PARENT,
  STOCK_GIT_PROJECTION,
} from "../../src/platform/windows/query-stock-directory.js";
import {
  APP_CONTAINER_KEY,
  QUERY_STORAGE_SCRIPT,
} from "../../src/platform/windows/query-storage.js";
import {
  bindQueryLiveConfigs,
  probeSealedWindowsQuery,
  runJob,
  withQueryProjection,
} from "../../src/platform/windows/sealed-query.js";
import { workspaceInspection } from "../../src/platform/windows/index.js";
import { validateProcessIdentity } from "../../src/state/validation.js";
import {
  createWindowsQueryFixture,
  withWindowsQueryFixture,
  queryFixtureMustBeRetained,
  retainUnsettledQueryFixture,
} from "../support/windows/query-fixture.js";
import {
  observeNativeHost,
  runFixtureScript,
} from "../support/windows/index.js";
import { withHeldDerivedStation } from "../support/windows/query-station.js";
import {
  createFakeFilesystemHost,
  READY as FILESYSTEM_READY,
} from "./windows-filesystem-host.js";
import {
  createFakeConnector,
  createFakeJobHost,
  custodyFrame,
  launchInCustody,
  launchWithHost,
  line,
  PRIMARY_PID,
  primaryReceipt,
} from "./windows-job-host.js";

const windowsX64 = process.platform === "win32" && process.arch === "x64";

function rethrowQueryFailure(t, error, reportMeasurements) {
  try {
    t.diagnostic(
      JSON.stringify({ ...error, name: error?.name, code: error?.code }),
    );
    reportMeasurements?.();
  } finally {
    throw error;
  }
}

function measureSealedQuery(clock = () => performance.now()) {
  const phases = {};
  let current;
  let started;
  function accumulateTime() {
    if (current) current.elapsedMs = Math.round(clock() - started);
  }
  return {
    markPhase(name) {
      accumulateTime();
      started = clock();
      current = phases[name] = { elapsedMs: 0 };
    },
    onQueryWork() {
      // An abandoned request may settle after the caller has changed phase.
      const phase = current;
      return (counts) => {
        for (const [field, count] of Object.entries(counts)) {
          phase[field] = (phase[field] ?? 0) + count;
        }
      };
    },
    finish() {
      accumulateTime();
      return phases;
    },
  };
}

test("sealed query measurements retain completed work from an interrupted phase", () => {
  let now = 0;
  const measurements = measureSealedQuery(() => now);
  measurements.markPhase("custody");
  measurements.onQueryWork()({ transferredBytes: 16 });
  const reportLate = measurements.onQueryWork();
  now = 120_059;
  measurements.markPhase("post-query");
  reportLate({ rereadBytes: 16 });
  now += 10;
  assert.deepEqual(measurements.finish(), {
    custody: { elapsedMs: 120_059, transferredBytes: 16, rereadBytes: 16 },
    "post-query": { elapsedMs: 10 },
  });
});

test("sealed query publication gates release and preserves redacted pipe refusals", async () => {
  const nativeStatus = 0xc0000022;
  const privateDetail = "Synthetic private path and payload output.";
  const identity = windowsProcessIdentity(custodyFrame());
  const policy = Object.freeze({
    mode: "lpac",
    packageSid: "S-1-15-2-1-2-3-4-5-6-7",
    capability: "registryRead",
    optOutProof: "token-information",
  });
  for (const { input, exitCode, pipeFailure, lateFailure } of [
    { input: "", exitCode: 0 },
    { input: "query\n", exitCode: nativeStatus },
    { input: "query\n", exitCode: 0, pipeFailure: "close" },
    { input: "query\n", exitCode: nativeStatus, pipeFailure: "error" },
    {
      input: "query\n",
      exitCode: nativeStatus,
      pipeFailure: "error",
      lateFailure: "output-limit",
    },
    {
      input: "query\n",
      exitCode: nativeStatus,
      pipeFailure: "error",
      lateFailure: "abort",
    },
  ]) {
    const release = Promise.withResolvers();
    const retirement = Promise.withResolvers();
    const closing = Promise.withResolvers();
    const finishRetirement = Promise.withResolvers();
    const exited = Promise.withResolvers();
    const finalizing = Promise.withResolvers();
    const controller = new AbortController();
    const addsDiagnostics =
      exitCode === nativeStatus && lateFailure === undefined;
    const writes = [];
    const stdin = new Writable({
      write(chunk, _encoding, callback) {
        assert.ok(released);
        writes.push(chunk.toString());
        callback();
      },
      final(callback) {
        finalizing.resolve(callback);
      },
    });
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    const custody = { uncertain: false };
    const receipt = primaryReceipt({ exitCode, exitedBeforeStop: true });
    let released = false;
    let sampled = false;
    let closed = false;
    const result = withQueryProjection(
      {
        entries: [],
        custody,
        session: {
          verify: async () => {},
          close: async () => {
            if (addsDiagnostics) throw new Error(privateDetail);
          },
        },
        verifyInputs: async () => {
          if (addsDiagnostics) throw new Error(privateDetail);
        },
      },
      async () => () =>
        runJob(
          "tool.exe",
          [],
          {},
          {
            input,
            maxOutput: 512,
            signal: controller.signal,
            verify: async () => {},
            async sampleBeforeRelease() {
              assert.equal(released, false);
              if (input === "") assert.equal(stdin.writableFinished, true);
              sampled = true;
            },
            custody,
            launch: async () => ({
              ...(pipeFailure === undefined &&
                exitCode !== 0 && {
                  pid: PRIMARY_PID,
                  identity,
                  policy,
                }),
              streams: { stdin, stdout, stderr },
              exited: exited.promise,
              settled: retirement.promise,
              release: async () => {
                assert.equal(sampled, true);
                released = true;
                release.resolve();
              },
              close: async () => {
                closed = true;
                closing.resolve();
                if (lateFailure) await finishRetirement.promise;
                retirement.resolve(receipt);
                return receipt;
              },
            }),
          },
        ),
    );
    result.catch(() => {});

    if (input === "") {
      const finish = await finalizing.promise;
      assert.equal(released, false);
      assert.deepEqual(writes, []);
      finish();
    }
    await release.promise;
    if (input === "") assert.equal(stdin.writableFinished, true);
    if (!lateFailure) {
      const drained = Promise.all([once(stdout, "end"), once(stderr, "end")]);
      stdout.end(privateDetail);
      stderr.end();
      await drained;
    }
    exited.resolve();

    if (input !== "") {
      const finish = await finalizing.promise;
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(closed, false, "Settlement must await stdin completion.");
      assert.deepEqual(writes, [input]);
      if (pipeFailure === "close") stdin.destroy();
      else if (pipeFailure === "error") stdin.destroy(new Error(privateDetail));
      else finish();
    }
    if (lateFailure) {
      const abortReason = new Error("Synthetic caller cancellation.");
      await closing.promise;
      try {
        if (lateFailure === "output-limit") {
          const outputClosed = new Promise((resolve) =>
            stdout.once("close", resolve),
          );
          stdout.write(Buffer.alloc(513));
          await outputClosed;
        } else {
          controller.abort(abortReason);
        }
      } finally {
        finishRetirement.resolve();
      }
      await assert.rejects(result, (error) => {
        if (lateFailure === "abort") assert.equal(error, abortReason);
        else
          assert.equal(
            error.message,
            "Windows sealed query custody or projection could not be verified.",
          );
        assert.equal(error.nativeStatus, undefined);
        return true;
      });
    } else if (pipeFailure || exitCode !== 0) {
      await assert.rejects(result, (error) => {
        assert.deepEqual(
          { ...error },
          {
            code:
              exitCode === nativeStatus
                ? "ERR_WINDOWS_QUERY_NATIVE_EXIT"
                : "ERR_WINDOWS_QUERY_TRANSPORT",
            custody: {
              resume: "resumed",
              activeProcesses: 0,
              totalProcesses: 1,
              exitedBeforeStop: true,
            },
            ...(exitCode === nativeStatus
              ? {
                  nativeStatus,
                  verificationDiagnostic:
                    "Windows query input verification failed.",
                  cleanupDiagnostic: "Windows query scratch cleanup failed.",
                }
              : {}),
            ...(pipeFailure === undefined && {
              stage: "query-exit",
              policyReceipt: {
                generation: { pid: PRIMARY_PID, ...identity },
                policy,
                resume: "resumed",
                activeProcesses: 0,
                totalProcesses: 1,
                exitCode: nativeStatus,
                exitedBeforeStop: true,
              },
            }),
          },
        );
        assert.equal(error.cause, undefined);
        assert.equal(error.message.includes(privateDetail), false);
        return true;
      });
    } else {
      const observed = await result;
      assert.equal(observed.stdout.toString(), privateDetail);
      assert.equal(observed.exitCode, exitCode);
    }
    assert.equal(closed, true);
    assert.equal(custody.uncertain, false);
    assert.equal(custody.cleanupUnproven, addsDiagnostics ? true : undefined);
  }
});

test("the sealed query payload deadline includes delayed release acknowledgement", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  t.mock.method(AbortSignal, "timeout", (milliseconds) => {
    const timer = new AbortController();
    setTimeout(
      () =>
        timer.abort(new DOMException("Synthetic deadline.", "TimeoutError")),
      milliseconds,
    );
    return timer.signal;
  });

  for (const acknowledges of [true, false]) {
    const releaseSent = Promise.withResolvers();
    const acknowledgement = Promise.withResolvers();
    const inputSent = Promise.withResolvers();
    const write = t.mock.fn((_chunk, _encoding, callback) => {
      inputSent.resolve();
      callback();
    });
    const stdin = new Writable({ write });
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    const exited = Promise.withResolvers();
    const custody = { uncertain: false };
    const close = t.mock.fn(async () =>
      primaryReceipt({ exitCode: 0, exitedBeforeStop: true }),
    );
    const result = runJob(
      "tool.exe",
      [],
      {},
      {
        custody,
        input: "query\n",
        maxOutput: 512,
        suspendedBudget: 120_000,
        verify: async () => {},
        launch: async () => ({
          streams: { stdin, stdout, stderr },
          exited: exited.promise,
          settled: Promise.withResolvers().promise,
          release() {
            releaseSent.resolve();
            return acknowledgement.promise;
          },
          close,
        }),
      },
    );
    const outcome = result.catch((cause) => cause);
    try {
      await releaseSent.promise;
      t.mock.timers.tick(9_000);
      if (acknowledges) {
        acknowledgement.resolve();
        await inputSent.promise;
      }
      t.mock.timers.tick(21_000);
      // Allow the deadline to initiate retirement before yielding late output.
      await new Promise(setImmediate);
      assert.equal(close.mock.callCount(), 1);
      acknowledgement.resolve();
      assert.equal((await outcome).name, "TimeoutError");
      assert.equal(write.mock.callCount(), acknowledges ? 1 : 0);
      assert.equal(custody.uncertain, false);
    } finally {
      acknowledgement.resolve();
      stdout.end();
      stderr.end();
      exited.resolve();
      await outcome;
    }
  }
});

test("the absolute query clock gates release acknowledgement and transport completion", async (t) => {
  let now;
  t.mock.method(performance, "now", () => now);
  // Model an overdue callback that has not run yet.
  t.mock.method(AbortSignal, "timeout", () => new AbortController().signal);

  for (const lateAcknowledgement of [true, false]) {
    now = 1_000;
    const releaseSent = Promise.withResolvers();
    const acknowledgement = Promise.withResolvers();
    const inputSent = Promise.withResolvers();
    const write = t.mock.fn((_chunk, _encoding, callback) => {
      inputSent.resolve();
      callback();
    });
    const stdin = new Writable({ write });
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    const exited = Promise.withResolvers();
    const custody = { uncertain: false };
    const result = runJob(
      "tool.exe",
      [],
      {},
      {
        custody,
        input: "query\n",
        maxOutput: 512,
        suspendedBudget: 120_000,
        async verify() {
          now = 116_000;
        },
        launch: async () => ({
          streams: { stdin, stdout, stderr },
          exited: exited.promise,
          settled: Promise.withResolvers().promise,
          release() {
            releaseSent.resolve();
            return acknowledgement.promise;
          },
          async close() {
            return primaryReceipt({ exitCode: 0, exitedBeforeStop: true });
          },
        }),
      },
    );
    const rejected = assert.rejects(result, {
      stage: "query-package-deadline",
    });
    rejected.catch(() => {});
    await releaseSent.promise;
    if (lateAcknowledgement) now = 122_000;
    acknowledgement.resolve();
    if (!lateAcknowledgement) await Promise.race([inputSent.promise, result]);
    now = 122_000;
    stdout.end();
    stderr.end();
    exited.resolve();
    await rejected;
    assert.equal(write.mock.callCount(), lateAcknowledgement ? 0 : 1);
    assert.equal(custody.uncertain, false);
  }
});

test("completed payload native status survives its deadlines during retirement", async (t) => {
  const clock = t.mock.method(performance, "now", () => 1_000);
  const timers = [];
  t.mock.method(AbortSignal, "timeout", () => {
    const controller = new AbortController();
    timers.push(controller);
    return controller.signal;
  });
  const result = runJob(
    "tool.exe",
    [],
    {},
    {
      custody: { uncertain: false },
      input: "",
      maxOutput: 512,
      verify: async () => {},
      launch: async () => {
        const stdout = new PassThrough();
        const stderr = new PassThrough();
        return {
          streams: { stdin: new PassThrough(), stdout, stderr },
          exited: Promise.resolve(),
          settled: Promise.withResolvers().promise,
          async release() {
            stdout.end();
            stderr.end();
          },
          async close() {
            assert.equal(timers.length, 2);
            clock.mock.mockImplementation(() => 32_000);
            const timeout = new DOMException(
              "Synthetic deadline.",
              "TimeoutError",
            );
            for (const timer of timers) timer.abort(timeout);
            return primaryReceipt({
              exitCode: 0xc0000022,
              exitedBeforeStop: true,
            });
          },
        };
      },
    },
  );
  await assert.rejects(result, {
    code: "ERR_WINDOWS_QUERY_NATIVE_EXIT",
    stage: "query-exit",
    nativeStatus: 0xc0000022,
  });
});

test("suspended verification shares its deadline and retires before a pending exchange returns", async (t) => {
  const clock = t.mock.method(performance, "now", () => 1_000);
  const controller = new AbortController();
  const recording = Promise.withResolvers();
  const finishExchange = Promise.withResolvers();
  const retired = Promise.withResolvers();
  const custody = { uncertain: false };
  const receipt = {
    ...primaryReceipt({ exitCode: 0, exitedBeforeStop: false }),
    resume: "not-attempted",
  };
  let verificationPhase;
  const close = t.mock.fn(async () => {
    retired.resolve(receipt);
    return receipt;
  });
  const result = runJob(
    "tool.exe",
    [],
    {},
    {
      custody,
      signal: controller.signal,
      input: "",
      maxOutput: 512,
      async verify(phase) {
        verificationPhase = phase;
        assert.equal(phase(), 30_000);
        clock.mock.mockImplementation(() => 29_000);
      },
      async beforeRelease(_job, phase) {
        assert.equal(phase, verificationPhase);
        assert.equal(phase(), 2_000);
        recording.resolve();
        await finishExchange.promise;
      },
      launch: async () => ({
        streams: {
          stdin: new PassThrough(),
          stdout: new PassThrough(),
          stderr: new PassThrough(),
        },
        exited: Promise.withResolvers().promise,
        settled: retired.promise,
        release: () => assert.fail("Cancelled query released."),
        close,
      }),
    },
  );
  const cancelled = new Error("Synthetic caller cancellation.");
  const rejected = assert.rejects(result, (error) => error === cancelled);
  await Promise.race([recording.promise, result]);
  controller.abort(cancelled);
  const closeCalls = close.mock.callCount();
  finishExchange.resolve();
  await rejected;
  assert.equal(
    closeCalls,
    1,
    "Retirement starts while the exchange is pending.",
  );
  assert.equal(close.mock.callCount(), 1);
  assert.equal(custody.uncertain, false);
});

test("a prelaunch package refusal skips the post-query sweep and retains cleanup evidence", async () => {
  const refusal = new Error("Synthetic package guard break.");
  const cleanup = Object.assign(new Error("Synthetic guard closure failure."), {
    code: "ERR_WINDOWS_FILESYSTEM_ANCHOR",
    reason: "package-retirement",
    stage: "query-package-guard-close",
    nativeStatus: 6,
  });
  let verifications = 0;
  await assert.rejects(
    withQueryProjection(
      {
        session: {
          async verify() {
            if (++verifications === 1) throw refusal;
            throw new Error("Unexpected post-query sweep.");
          },
          async close() {
            throw cleanup;
          },
        },
        entries: [],
        custody: { uncertain: false },
        verifyInputs: () => assert.fail("Unexpected input sweep."),
      },
      async () => () => assert.fail("Unexpected Job launch."),
    ),
    (error) => {
      assert.equal(error, refusal);
      assert.deepEqual(error.packageCleanup, {
        stage: "query-package-guard-close",
        nativeStatus: 6,
      });
      return true;
    },
  );
  assert.equal(verifications, 1);
});

test("stock projection fences and closes its reader after a strict verification refusal", async () => {
  const calls = [];
  const refusal = new Error("Synthetic strict DLL refusal.");
  const fence = Object.assign(new Error("Synthetic fence refusal."), {
    stage: "query-stock-seal-fence",
    nativeStatus: 1168,
  });
  await assert.rejects(
    withQueryProjection(
      {
        session: {
          async verify({ afterQuery = false } = {}) {
            calls.push(afterQuery ? "readback" : "prelaunch");
            if (afterQuery) throw refusal;
          },
          async finishStockSeal() {
            calls.push("fence");
            throw fence;
          },
          async close() {
            calls.push("close");
          },
        },
        entries: [],
        custody: { uncertain: false },
        verifyInputs: () => assert.fail("Strict readback refused."),
        retireProfile: () => calls.push("retire profile"),
      },
      async () => async () => {
        calls.push("retire Job");
        return Buffer.from("withheld");
      },
    ),
    (error) =>
      error === refusal &&
      error.stockSealFailure?.stage === fence.stage &&
      error.stockSealFailure.nativeStatus === fence.nativeStatus,
  );
  assert.deepEqual(calls, [
    "prelaunch",
    "retire Job",
    "readback",
    "fence",
    "close",
    "retire profile",
  ]);
});

test("post-query listing diagnostics preserve primary exit and timeout refusals", async () => {
  const enumeration = {
    stage: "query-package-list-enumerate",
    nativeStatus: 258,
  };
  const groupRetirement = {
    stage: "query-package-list-close",
    nativeStatus: 5,
  };
  const cursorClose = {
    stage: "query-package-list-close",
    nativeStatus: 6,
  };
  const latePackageFailure = {
    ...enumeration,
    cleanup: groupRetirement,
    listingClose: cursorClose,
  };

  for (const isLate of [false, true]) {
    const nativeExit = isLate
      ? new DOMException("Synthetic suspended timeout.", "TimeoutError")
      : Object.assign(new Error("Synthetic native exit."), {
          code: "ERR_WINDOWS_QUERY_NATIVE_EXIT",
          stage: "query-exit",
          nativeStatus: 0xc0000022,
        });
    const verification = new Error("Synthetic listing refusal.");
    if (!isLate)
      Object.assign(verification, {
        code: "ERR_WINDOWS_FILESYSTEM_ANCHOR",
        reason: "package-list",
        ...enumeration,
        packageCleanup: groupRetirement,
        packageListingClose: cursorClose,
      });

    await assert.rejects(
      withQueryProjection(
        {
          session: {
            async verify({ afterQuery } = {}) {
              if (afterQuery) throw verification;
            },
            async close() {
              if (isLate) verification.latePackageFailure = latePackageFailure;
            },
          },
          entries: [],
          custody: { uncertain: false },
          verifyInputs: () => assert.fail("Unexpected input verification."),
        },
        async () => async () => {
          throw nativeExit;
        },
      ),
      (error) => {
        assert.equal(error, nativeExit);
        if (isLate) {
          assert.equal(error.code, 23);
          assert.deepEqual(error.latePackageFailure, latePackageFailure);
        } else {
          assert.equal(error.stage, "query-exit");
          assert.equal(error.nativeStatus, 0xc0000022);
          assert.deepEqual(error.packageVerification, enumeration);
          assert.deepEqual(error.packageCleanup, groupRetirement);
          assert.deepEqual(error.packageListingClose, cursorClose);
        }
        error.profileRetired = true;
        const diagnostics = [];
        assert.throws(
          () =>
            rethrowQueryFailure(
              {
                diagnostic: (message) => diagnostics.push(JSON.parse(message)),
              },
              error,
            ),
          (rethrow) => rethrow === error,
        );
        assert.deepEqual(diagnostics, [
          {
            ...error,
            name: error.name,
            code: isLate ? 23 : "ERR_WINDOWS_QUERY_NATIVE_EXIT",
          },
        ]);
        return true;
      },
    );
  }
});

test("sealed queries reconcile native wait failures only with accepted retirement", async () => {
  for (const isQualified of [true, false]) {
    const custody = { uncertain: false };
    const failure = Object.assign(new Error("Native wait failed."), {
      code: isQualified
        ? "ERR_WINDOWS_JOB_SETUP"
        : "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
      stage: "wait",
      error: 31,
      retirement: primaryReceipt({ exitCode: 5, exitedBeforeStop: false }),
    });
    const settled = Promise.withResolvers();
    const events = [];
    await assert.rejects(
      withQueryProjection(
        {
          session: {
            verify: async () => events.push("verify"),
            close: async () => {
              events.push("close inputs");
              throw new Error("Unproved input session closure.");
            },
          },
          entries: [],
          custody,
          verifyInputs: async () => events.push("verify live inputs"),
          retireProfile: () => assert.fail("Projection session is still held."),
        },
        async () => () =>
          runJob(
            "tool.exe",
            [],
            {},
            {
              input: "",
              maxOutput: 512,
              verify: async () => {},
              custody,
              launch: async () => ({
                streams: {
                  stdin: new PassThrough(),
                  stdout: new PassThrough(),
                  stderr: new PassThrough(),
                },
                exited: Promise.withResolvers().promise,
                settled: settled.promise,
                release: async () => settled.reject(failure),
                close: async () => {
                  throw failure;
                },
              }),
            },
          ),
      ),
      (error) =>
        error === failure &&
        error.cleanupDiagnostic === "Windows query scratch cleanup failed.",
    );
    assert.equal(custody.uncertain, !isQualified);
    assert.deepEqual(
      events,
      isQualified
        ? ["verify", "verify", "verify live inputs", "close inputs"]
        : ["verify", "close inputs"],
    );
  }
});

test("the sealed Windows Git environment keeps projected config and rejects folded collisions", () => {
  const root = String.raw`C:\scratch`;
  const projected = (path) =>
    path === "" ? root : `${root}\\${path.replaceAll("/", "\\")}`;
  const env = {
    HOME: root,
    USERPROFILE: root,
    XDG_CONFIG_HOME: root,
    GIT_DIR: projected("git"),
    GIT_COMMON_DIR: projected("git"),
    GIT_WORK_TREE: projected("worktree"),
    GIT_OBJECT_DIRECTORY: projected("git/objects"),
    GIT_CONFIG_GLOBAL: projected("global"),
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_ATTR_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
    GIT_OPTIONAL_LOCKS: "0",
    GIT_NO_REPLACE_OBJECTS: "1",
    GIT_NO_LAZY_FETCH: "1",
    GIT_ALLOW_PROTOCOL: "",
  };
  const options = {
    probe: false,
    projected,
    profile: { local: "local", roaming: "roaming" },
    windowsDirectory: "Windows",
    system32: "System32",
  };
  assert.deepEqual(queryEnvironment(env, options), {
    ...env,
    APPDATA: "roaming",
    LOCALAPPDATA: "local",
    PATH: "System32",
    SystemRoot: "Windows",
    TEMP: root,
    TMP: root,
  });
  assert.throws(() => queryEnvironment({ ...env, userprofile: root }, options));
  assert.throws(() =>
    queryEnvironment({ ...env, appdata: "ambient" }, options),
  );
  assert.throws(() =>
    queryEnvironment({ ...env, GIT_CONFIG_GLOBAL: "live" }, options),
  );
});

function mockWindowsPowerShell(t) {
  const windowsDirectory = "C:\\Windows";
  const powershell = `${windowsDirectory}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`;
  t.mock.method(realpathSync, "native", (path) =>
    path === String.raw`\\?\GLOBALROOT\SystemRoot`
      ? windowsDirectory
      : powershell,
  );
  t.mock.method(fs, "lstatSync", (path) => ({
    isDirectory: () => path === windowsDirectory,
    isFile: () => path === powershell,
  }));
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });
}

test("pre-release stock metadata drift retires the suspended Job without sending release", async (t) => {
  mockWindowsPowerShell(t);
  const name = STOCK_DLL_NAMES[0];
  const frozen = {
    kind: "file",
    volume: "1".repeat(16),
    fileId: "2".repeat(32),
    links: "1",
    size: "1",
    creationTime: "100",
    lastWriteTime: "200",
    changeTime: "200",
    attributes: 32,
  };
  for (const drift of [{ changeTime: "201" }, { lastWriteTime: "201" }]) {
    const host = createFakeFilesystemHost((request, child) => {
      if (request === null) return child.reply(line(FILESYSTEM_READY));
      if (request.type === "close") {
        child.reply(line({ id: request.id, type: "closed" }));
        child.exit();
        return;
      }
      assert.equal(request.type, "sample-stock-before-release");
      child.reply(
        line({
          id: request.id,
          type: "stock-sampled",
          samples: [
            {
              name,
              frozen: JSON.stringify(frozen),
              observed: JSON.stringify({ ...frozen, ...drift }),
            },
          ],
        }),
      );
    });
    const filesystem = await openFakeQueryFilesystem(host);
    const custody = { uncertain: false };
    const close = t.mock.fn(async () => unreleasedReceipt);
    const release = t.mock.fn(async () =>
      assert.fail("Unexpected Job release."),
    );
    try {
      await assert.rejects(
        runJob(
          "tool.exe",
          [],
          {},
          {
            input: "query\n",
            maxOutput: 512,
            custody,
            verify: async () => {},
            sampleBeforeRelease: (phase) =>
              filesystem.sampleStockBeforeRelease([name], phase),
            launch: async () => ({
              streams: {
                stdin: new PassThrough(),
                stdout: new PassThrough(),
                stderr: new PassThrough(),
              },
              exited: Promise.withResolvers().promise,
              settled: Promise.withResolvers().promise,
              release,
              close,
            }),
          },
        ),
        { code: "ERR_WINDOWS_FILESYSTEM_ANCHOR", reason: "changed" },
      );
      assert.equal(release.mock.callCount(), 0);
      assert.equal(close.mock.callCount(), 1);
      assert.equal(custody.uncertain, false);
      assert.equal(custody.receipt.resume, "not-attempted");
    } finally {
      await filesystem.close();
    }
  }
});

test("package filesystem refusals carry their native path, open, listing, and retirement status", async (t) => {
  mockWindowsPowerShell(t);
  const observation = {
    kind: "directory",
    volume: "0".repeat(16),
    fileId: "0".repeat(32),
    links: "1",
    size: "0",
    creationTime: "0",
    lastWriteTime: "0",
    changeTime: "0",
    attributes: 16,
  };
  const nativeRefusal = (reason, stage, nativeStatus) => ({
    type: "refused",
    reason,
    stage,
    nativeStatus,
  });
  const rootFailure = nativeRefusal(
    "package-path",
    "query-package-root-path",
    5,
  );
  const closeFailure = nativeRefusal(
    "package-retirement",
    "query-package-list-close",
    6,
  );
  const reopenFailure = nativeRefusal(
    "package-list",
    "query-package-list-reopen",
    0xc0000043,
  );
  const enumerationFailure = nativeRefusal(
    "package-list",
    "query-package-list-enumerate",
    0xc0000022,
  );
  const guardFailure = nativeRefusal(
    "package-retirement",
    "query-package-guard-complete",
    258,
  );
  const linkFailure = nativeRefusal(
    "package-break",
    "query-package-link-change",
    0,
  );
  for (const rootRefuses of [true, false]) {
    const page = {
      type: "page",
      entries: [
        {
          name: "entry",
          kind: "file",
          fileId: "0".repeat(32),
          shortName: null,
        },
      ],
      observation: null,
    };
    const replies = {
      open: { type: "anchor", anchor: 1, observation },
      "package-root": rootRefuses
        ? rootFailure
        : {
            type: "package-root",
            path: String.raw`\Device\HarddiskVolume1\Packages`,
            observation,
          },
      "package-bind": [
        nativeRefusal("package-open", "query-package-open", 0xc0000043),
        linkFailure,
      ],
      list: { type: "page", entries: [], observation },
      "package-list-batch": [
        reopenFailure,
        {
          type: "package-pages",
          pages: [
            { parent: 1, cursor: 9, entries: page.entries, observation: null },
          ],
        },
        closeFailure,
        { ...enumerationFailure, closeStatus: closeFailure.nativeStatus },
      ],
      "retire-package-guards": guardFailure,
      close: { type: "closed" },
    };
    const partialWork = {
      listingPages: 1,
      listedEntries: 3,
      listedDirectories: 0,
      transferredBytes: 0,
      rereadBytes: 0,
    };
    const measured = [];
    const host = createFakeFilesystemHost((request, child) => {
      if (request === null) return child.reply(line(FILESYSTEM_READY));
      const queue = replies[request.type];
      const reply = Array.isArray(queue) ? queue.shift() : queue;
      const frame = { id: request.id, ...reply };
      if (frame.type === "page") frame.cursor = request.id;
      if (reply.nativeStatus === enumerationFailure.nativeStatus) {
        child.reply(
          line({ id: request.id, type: "query-work", ...partialWork }),
        );
      }
      child.reply(line(frame));
      if (request.type === "close") child.exit();
    });
    const filesystem = await openFakeQueryFilesystem(
      host,
      undefined,
      () => (work) => measured.push(work),
    );
    try {
      const root = await filesystem.openDirectory("C:\\Packages");
      const phase = () => 10_000;
      if (rootRefuses) {
        await assert.rejects(root.guardPackageAncestry(phase), {
          stage: rootFailure.stage,
          nativeStatus: rootFailure.nativeStatus,
        });
      } else {
        await root.guardPackageAncestry(phase);
        await assert.rejects(
          root.bindPackages(
            [{ name: "busy", kind: "file", ino: 1n }],
            0n,
            phase,
          ),
          {
            stage: "query-package-open",
            nativeStatus: 0xc0000043,
          },
        );
        assert.deepEqual((await root.list()).entries, []);
        const list = () =>
          root.listPackages(
            [root],
            phase,
            () => {},
            () => {},
          );
        await assert.rejects(list(), {
          stage: reopenFailure.stage,
          nativeStatus: reopenFailure.nativeStatus,
        });
        await assert.rejects(list(), {
          stage: closeFailure.stage,
          nativeStatus: closeFailure.nativeStatus,
        });
        await assert.rejects(list(), {
          stage: enumerationFailure.stage,
          nativeStatus: enumerationFailure.nativeStatus,
          packageCleanup: {
            stage: closeFailure.stage,
            nativeStatus: closeFailure.nativeStatus,
          },
        });
        assert.deepEqual(measured, [partialWork]);
        assert.deepEqual(
          host.requests
            .filter(({ type }) => type === "package-list-batch")
            .map(({ members }) => members),
          [
            ["1", ""],
            ["1", ""],
            ["1", "9"],
            ["1", ""],
          ],
        );
        await assert.rejects(
          root.bindPackages(
            [{ name: "entry", kind: "file", ino: 1n }],
            0n,
            phase,
          ),
          {
            reason: linkFailure.reason,
            stage: linkFailure.stage,
            nativeStatus: linkFailure.nativeStatus,
          },
        );
      }
    } finally {
      await assert.rejects(filesystem.close(), {
        stage: guardFailure.stage,
        nativeStatus: guardFailure.nativeStatus,
      });
    }
    assert.equal((await filesystem.retired).verified, true);
  }
});

test("package binding slices bound work and reject partial, reordered and late results", async (t) => {
  mockWindowsPowerShell(t);
  const observation = {
    kind: "directory",
    volume: "0".repeat(16),
    fileId: "0".repeat(32),
    links: "1",
    size: "0",
    creationTime: "0",
    lastWriteTime: "0",
    changeTime: "0",
    attributes: 16,
  };
  const names = Array.from(
    { length: 16 },
    (_, index) => "\ud800".repeat(253) + index.toString(16).padStart(2, "0"),
  );
  const members = names.map((name, index) => ({
    name,
    kind: "file",
    ino: BigInt(index + 1),
  }));
  for (const mode of [
    "partial",
    "order",
    "identity",
    "cancelled",
    "late-retirement",
  ]) {
    const dispatched = Promise.withResolvers();
    const cancelled = mode === "cancelled" || mode === "late-retirement";
    let pendingReply;
    const host = createFakeFilesystemHost((request, child) => {
      if (request === null) return child.reply(line(FILESYSTEM_READY));
      if (request.type === "open") {
        child.reply(
          line({ id: request.id, type: "anchor", anchor: 1, observation }),
        );
      } else if (request.type === "package-root") {
        child.reply(
          line({
            id: request.id,
            type: "package-root",
            path: String.raw`\Device\HarddiskVolume1\Packages`,
            observation,
          }),
        );
      } else if (request.type === "package-bind") {
        assert.equal(request.parent, 1);
        assert.equal(request.budget, 1500);
        assert.equal(request.members.length, 48);
        assert.ok(Buffer.byteLength(JSON.stringify(request)) < 256 * 1024);
        const bound = members.map(({ name, ino }, index) => ({
          name,
          anchor: index + 2,
          observation: {
            ...observation,
            attributes: 0,
            kind: "file",
            fileId: ino.toString(16).padStart(32, "0"),
          },
        }));
        if (mode === "partial") bound.pop();
        if (mode === "order") [bound[0], bound[1]] = [bound[1], bound[0]];
        if (mode === "identity")
          bound[1].observation.fileId = observation.fileId;
        pendingReply = () =>
          child.reply(
            line({
              id: request.id,
              type: "package-bound",
              parent: 1,
              members: bound,
            }),
          );
        dispatched.resolve();
        if (!cancelled) pendingReply();
        if (mode === "late-retirement") {
          pendingReply = () =>
            child.reply(
              line({
                id: request.id,
                type: "refused",
                reason: "package-deadline",
                retirementStage: "query-package-bind-close",
                retirementStatus: 6,
              }),
            );
        }
      } else if (request.type === "cancel-package-work") {
        assert.equal(cancelled, true);
        pendingReply();
      } else if (request.type === "retire-package-guards") {
        child.reply(line({ id: request.id, type: "package-guards-retired" }));
      } else if (request.type === "close") {
        child.reply(line({ id: request.id, type: "closed" }));
        child.exit();
      } else assert.fail("Unexpected package binding request.");
    });
    const filesystem = await openFakeQueryFilesystem(host);
    const root = await filesystem.openDirectory("C:\\Packages");
    await root.guardPackageAncestry(() => 10_000);
    await assert.rejects(
      root.bindPackages([...members, members[0]], 0n, () => 10_000),
      TypeError,
    );
    assert.equal(host.requests.length, 2);
    const controller = new AbortController();
    const phase = Object.assign(() => 10_000, { signal: controller.signal });
    const result = root.bindPackages(members, 0n, phase);
    if (cancelled) {
      const cancellation = new Error("Synthetic package cancellation.");
      const rejected = assert.rejects(
        result,
        (cause) => cause === cancellation,
      );
      await dispatched.promise;
      controller.abort(cancellation);
      await rejected;
      await filesystem.close();
      assert.deepEqual(
        host.requests.slice(-3).map(({ type }) => type),
        ["cancel-package-work", "retire-package-guards", "close"],
      );
      if (mode === "late-retirement")
        assert.deepEqual(cancellation.latePackageFailure, {
          cleanup: { stage: "query-package-bind-close", nativeStatus: 6 },
        });
    } else {
      await assert.rejects(result, { reason: "protocol" });
      assert.equal(host.killed, true);
    }
    assert.deepEqual(await filesystem.retired, { verified: true });
  }
});

test("checked filesystem teardown retains native diagnostics after process exit", async (t) => {
  mockWindowsPowerShell(t);
  const host = createFakeFilesystemHost((request, child) => {
    if (request === null) return child.reply(line(FILESYSTEM_READY));
    assert.equal(request.type, "close");
    child.reply(
      line({
        id: request.id,
        type: "refused",
        reason: "package-retirement",
        stage: "query-package-bind-close",
        nativeStatus: 6,
      }),
    );
    child.exit(2);
  });
  const filesystem = await openFakeQueryFilesystem(host);
  await assert.rejects(filesystem.close(), {
    reason: "package-retirement",
    stage: "query-package-bind-close",
    nativeStatus: 6,
  });
  assert.deepEqual(await filesystem.retired, { verified: true });
});

test("a stuck Windows package call bounds retirement and retains unchecked projection custody", async (t) => {
  mockWindowsPowerShell(t);
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const observation = {
    kind: "directory",
    volume: "0".repeat(16),
    fileId: "0".repeat(32),
    links: "1",
    size: "0",
    creationTime: "0",
    lastWriteTime: "0",
    changeTime: "0",
    attributes: 16,
  };
  const timeouts = { close: 20, kill: 30 };

  for (const [operation, exits] of [
    ["package-bind", true],
    ["package-list-batch", true],
    ["package-list-batch", false],
  ]) {
    const dispatched = Promise.withResolvers();
    const cancelled = Promise.withResolvers();
    const host = createFakeFilesystemHost(
      (request, child) => {
        if (request === null) return child.reply(line(FILESYSTEM_READY));
        const reply = (fields) =>
          child.reply(line({ id: request.id, ...fields }));
        if (request.type === "open")
          return reply({ type: "anchor", anchor: 1, observation });
        if (request.type === "package-root")
          return reply({
            type: "package-root",
            path: String.raw`\Device\HarddiskVolume1\Packages`,
            observation,
          });
        if (request.type === "cancel-package-work") return cancelled.resolve();
        assert.equal(request.type, operation);
        dispatched.resolve({
          exit: () => child.exit(),
          reply: () =>
            reply(
              operation === "package-bind"
                ? { type: "package-bound", parent: 1, members: [] }
                : { type: "package-pages", pages: [] },
            ),
        });
      },
      { exitOnKill: false },
    );
    const filesystem = await openFakeQueryFilesystem(host, timeouts);
    const root = await filesystem.openDirectory("C:\\Packages");
    const abort = new AbortController();
    const phase = Object.assign(() => 10_000, { signal: abort.signal });
    await root.guardPackageAncestry(phase);
    const custody = { uncertain: false };
    const refusal = new Error("Synthetic package cancellation.");
    const closing = Promise.withResolvers();
    const retireProfile = t.mock.fn();
    let failure;
    const query = withQueryProjection(
      {
        session: {
          ...filesystem,
          close() {
            const closed = filesystem.close();
            closing.resolve();
            return closed;
          },
        },
        entries: [],
        custody,
        verifyInputs: () => assert.fail("Unexpected input verification."),
        retireProfile,
      },
      async () => {
        if (operation === "package-bind")
          await root.bindPackages(
            [{ name: "file", kind: "file", ino: 1n }],
            0n,
            phase,
          );
        else
          await root.listPackages(
            [root],
            phase,
            () => assert.fail("Consumed an abandoned package entry."),
            () => assert.fail("Published an abandoned listing."),
          );
        assert.fail("Accepted an abandoned package result.");
      },
    ).catch((cause) => {
      failure = cause;
    });
    const stalled = await dispatched.promise;
    try {
      abort.abort(refusal);
      await cancelled.promise;
      if (operation === "package-bind") await closing.promise;
      assert.equal(host.killed, false);
      t.mock.timers.tick(timeouts.close);
      assert.equal(host.killed, true);
      stalled.reply();
      await new Promise(setImmediate);
      assert.equal(failure, undefined);
      assert.equal(host.unreferenced, false);
      assert.equal(host.pipesDestroyed, false);
      assert.deepEqual(
        host.requests.slice(2).map(({ type }) => type),
        [operation, "cancel-package-work"],
      );
      if (exits) stalled.exit();
      else t.mock.timers.tick(timeouts.kill);
      await query;
      assert.equal(failure, refusal);
      assert.equal(
        refusal.hostCleanupDiagnostic,
        exits
          ? "Windows filesystem host exited without verified native cleanup."
          : "Windows filesystem host exit was unproved.",
      );
      assert.equal(custody.cleanupUnproven, true);
      assert.equal(retireProfile.mock.callCount(), 0);
      assert.deepEqual(await filesystem.retired, { verified: exits });
      assert.equal(host.unreferenced, !exits);
      if (!exits) assert.equal(host.pipesDestroyed, true);
    } finally {
      stalled.exit();
    }
  }
});

async function openFakeQueryFilesystem(host, timeouts, onQueryWork) {
  const platform = Object.getOwnPropertyDescriptor(process, "platform");
  const arch = Object.getOwnPropertyDescriptor(process, "arch");
  try {
    Object.defineProperty(process, "platform", { value: "win32" });
    Object.defineProperty(process, "arch", { value: "x64" });
    return openWindowsQueryFilesystem({
      spawn: host.spawn,
      timeouts,
      onQueryWork,
    });
  } finally {
    Object.defineProperties(process, { platform, arch });
  }
}

test("a package guard completion after retained-input verification refuses the query and allows cleanup", async (t) => {
  mockWindowsPowerShell(t);
  const order = [];
  const host = createFakeFilesystemHost((request, child) => {
    if (request === null) return child.reply(line(FILESYSTEM_READY));
    if (request.type === "finish-package-guards") {
      order.push("drain");
      child.reply(
        line({
          id: request.id,
          type: "refused",
          reason: "package-break",
          stage: "query-package-link-change",
          nativeStatus: 0,
        }),
      );
    } else if (request.type === "close") {
      order.push("close");
      child.reply(line({ id: request.id, type: "closed" }));
      child.exit();
    } else assert.fail("Unexpected guard request.");
  });
  const filesystem = await openFakeQueryFilesystem(host);
  const custody = { uncertain: false };
  await assert.rejects(
    withQueryProjection(
      {
        session: {
          async verify({ afterQuery } = {}) {
            order.push(afterQuery ? "post-query" : "prelaunch");
          },
          async finishGuards() {
            await filesystem.finishPackageGuards(() => 10_000);
          },
          close: filesystem.close,
        },
        entries: [],
        custody,
        async verifyInputs() {
          order.push("inputs");
        },
        async retireProfile(closed) {
          assert.equal(closed, true);
          order.push("profile");
        },
      },
      async () => async () => {
        order.push("payload");
        return "private payload result";
      },
    ),
    {
      reason: "package-break",
      stage: "query-package-link-change",
      nativeStatus: 0,
    },
  );
  assert.deepEqual(order, [
    "prelaunch",
    "payload",
    "post-query",
    "inputs",
    "drain",
    "close",
    "profile",
  ]);
  assert.deepEqual(await filesystem.retired, { verified: true });
  assert.equal(custody.cleanupUnproven, undefined);
});

test("sealed Job bounds the complete request before spawn and sends the counted bytes", async (t) => {
  mockWindowsPowerShell(t);
  const platform = Object.getOwnPropertyDescriptor(process, "platform");
  const arch = Object.getOwnPropertyDescriptor(process, "arch");
  function launch(options) {
    try {
      Object.defineProperty(process, "platform", { value: "win32" });
      Object.defineProperty(process, "arch", { value: "x64" });
      return launchJobProcess("C:\\scratch\\tool.exe", [], {
        cwd: "C:\\scratch",
        env: { EXAMPLE: "é" },
        restriction: { packages: { names: ["file"] } },
        async authorizeCreation() {},
        ...options,
      });
    } finally {
      Object.defineProperty(process, "platform", platform);
      Object.defineProperty(process, "arch", arch);
    }
  }

  const refusal = {
    type: "refused",
    stage: "host",
    error: 0,
    reason: "language-mode",
  };
  const host = createFakeJobHost((command, _reply, finish) => {
    if (command === null) finish(line(refusal));
  });
  await assert.rejects(launch({ spawn: host.spawn }), {
    reason: "language-mode",
  });
  const expected = Buffer.from(JSON.stringify(host.request) + "\n", "utf8");
  assert.deepEqual(host.requestBytes, expected);

  const spawn = t.mock.fn(() => assert.fail("oversized request reached spawn"));
  await assert.rejects(
    launch({ spawn, requestLimit: expected.length - 1 }),
    (error) =>
      error.stage === "query-request-limit" && provedNoJobPayload(error),
  );
  assert.equal(spawn.mock.callCount(), 0);

  const exact = createFakeJobHost((command, _reply, finish) => {
    if (command === null) finish(line(refusal));
  });
  await assert.rejects(
    launch({ spawn: exact.spawn, requestLimit: expected.length }),
    { reason: "language-mode" },
  );
  assert.deepEqual(exact.requestBytes, expected);
});

test("sealed station reply loss and native refusal preserve checked retirement", async (t) => {
  mockWindowsPowerShell(t);
  const profile = { sid: "S-1-15-2-1-2-3-4-5-6-7" };
  const senderPid = PRIMARY_PID + 1;
  const recipientPid = PRIMARY_PID + 2;
  function ready(hostPid) {
    const { pid, build, bootSequence, creationTime } = custodyFrame(hostPid);
    return line({ type: "ready", pid, build, bootSequence, creationTime });
  }

  function launch(host, control, offerStation) {
    const platform = Object.getOwnPropertyDescriptor(process, "platform");
    const arch = Object.getOwnPropertyDescriptor(process, "arch");
    try {
      Object.defineProperty(process, "platform", { value: "win32" });
      Object.defineProperty(process, "arch", { value: "x64" });
      return launchJobProcess("C:\\scratch\\tool.exe", [], {
        cwd: "C:\\scratch",
        env: {},
        streams: true,
        restriction: { profile, control, decoy: {} },
        spawn: host.spawn,
        connect: createFakeConnector().connect,
        authorizeCreation: async () => {},
        offerStation,
      });
    } finally {
      Object.defineProperties(process, { platform, arch });
    }
  }

  for (const replyLost of [true, false]) {
    const controller = new AbortController();
    const controlStopped = Promise.withResolvers();
    const primary = createFakeJobHost((command, reply, finish) => {
      if (command === null) reply(ready(senderPid));
      else if (command === "ready")
        reply(
          line({
            ...custodyFrame(),
            limits: 0x2608,
            policy: {
              mode: "lpac",
              packageSid: profile.sid,
              capability: "registryRead",
              optOutProof: "synthetic-access",
            },
          }),
        );
      else if (command.startsWith("duplicate:")) {
        const { recipient } = JSON.parse(command.slice("duplicate:".length));
        assert.equal(recipient.pid, recipientPid);
        if (replyLost) controller.abort();
        else
          finish(
            line({
              type: "failed",
              stage: "query-station-duplicate",
              error: 5,
              retirement: {
                ...unreleasedReceipt,
                stationRetirement: "not-transferred",
              },
            }),
          );
      } else if (command === "stop")
        // The sender cannot attest retirement until its exact recipient exits.
        controlStopped.promise.then(() =>
          finish(
            line({
              type: "settled",
              ...unreleasedReceipt,
              stationRetirement: "recipient-exited",
            }),
          ),
        );
    }, senderPid);
    const control = createFakeJobHost((command, reply, finish) => {
      if (command === null) reply(ready(recipientPid));
      if (command === "stop") {
        finish(
          line({ type: "refused", stage: "job", error: 0, reason: "stop" }),
        );
        controlStopped.resolve();
      }
    }, recipientPid);

    const job = await launch(primary, false);
    try {
      await assert.rejects(
        launch(control, true, (recipient) =>
          job.duplicateStation(recipient, controller.signal),
        ),
        provedNoJobPayload,
      );
      assert.deepEqual(control.commands, ["stop"]);
      if (replyLost)
        assert.equal((await job.close()).stationRetirement, "recipient-exited");
      else
        await assert.rejects(job.close(), {
          code: "ERR_WINDOWS_JOB_SETUP",
          stage: "query-station-duplicate",
          error: 5,
          retirement: {
            ...unreleasedReceipt,
            stationRetirement: "not-transferred",
          },
        });
    } finally {
      for (const stream of Object.values(job.streams)) stream.destroy();
    }
  }
});

test("the Job host renders the stock Git path predicate as PowerShell", () => {
  const suffix = win32.join("\\", STOCK_GIT_PROJECTION);
  const predicate = `$stockGit = -not $Restriction.control -and [string]::Equals($Request.file,
      ($Request.cwd.TrimEnd([char]92) + '${suffix}'), [StringComparison]::OrdinalIgnoreCase)`;
  assert.ok(HOST_SCRIPT.includes(predicate), `Missing predicate: ${predicate}`);
  const parent = win32.join("\\", STOCK_DLL_PARENT);
  assert.ok(
    HOST_SCRIPT.includes(
      `$parent = $Request.cwd.TrimEnd([char]92) + '${parent}'`,
    ),
  );
});

test("stock Git config bindings replay held names and the first missing component", async () => {
  const directory = {
    dev: 1n,
    ino: 1n,
    birthtimeNs: 0n,
    nlink: 1n,
    isDirectory: () => true,
  };
  const file = { dev: 1n, ino: 2n };
  const config = {
    name: "GitConfig",
    kind: "file",
    ino: file.ino,
    admissible: true,
  };
  const entries = new Map([["gitconfig", config]]);
  const root = {
    stat: async () => directory,
    async queryRoutingName(name) {
      return { stats: directory, entry: entries.get(name) ?? null };
    },
    async openFile(name) {
      assert.equal(name, config.name);
      return { stat: async () => file };
    },
  };
  const session = {
    async openDirectory(path) {
      assert.equal(path, "C:\\");
      return root;
    },
  };
  const routes = ["C:\\gitconfig", "C:\\config\\git\\config"];
  const { bindings, verify } = await bindQueryLiveConfigs(session, routes);
  assert.deepEqual(bindings, [
    { path: "C:\\GitConfig", stat: file },
    { path: routes[1] },
  ]);
  await verify();
  entries.set("config", {
    name: "config",
    kind: "directory",
    ino: 3n,
    admissible: true,
  });
  await assert.rejects(verify, /query custody or projection/u);
  entries.delete("config");
  entries.set("gitconfig", { ...config, ino: 4n });
  await assert.rejects(verify, /query custody or projection/u);
  entries.set("gitconfig", { ...config, kind: "reparse" });
  await assert.rejects(
    bindQueryLiveConfigs(session, routes),
    /query custody or projection/u,
  );
});

test("sealed query custody retains inputs after authorization without a native receipt", async (t) => {
  mockWindowsPowerShell(t);

  const intent = Promise.withResolvers();
  const flush = Promise.withResolvers();
  const events = [];
  const host = createFakeJobHost((command, reply, finish) => {
    if (command === null) {
      const { pid, build, bootSequence, creationTime } = custodyFrame(
        PRIMARY_PID + 1,
      );
      reply(line({ type: "ready", pid, build, bootSequence, creationTime }));
    }
    if (command === "ready") finish(undefined, { code: 2 });
  });
  const connector = createFakeConnector();
  const platform = Object.getOwnPropertyDescriptor(process, "platform");
  const arch = Object.getOwnPropertyDescriptor(process, "arch");
  let launched;
  try {
    Object.defineProperty(process, "platform", { value: "win32" });
    Object.defineProperty(process, "arch", { value: "x64" });
    launched = launchJobProcess("C:\\scratch\\tool.exe", [], {
      cwd: "C:\\scratch",
      env: {},
      streams: true,
      restriction: {},
      spawn: host.spawn,
      connect: connector.connect,
      async authorizeCreation(generation) {
        intent.resolve(generation);
        await flush.promise;
      },
    });
  } finally {
    Object.defineProperties(process, { platform, arch });
  }
  launched.catch(() => {});
  assert.deepEqual(await intent.promise, {
    pid: PRIMARY_PID + 1,
    bootId: `00000001-${SUPPORTED_BOOT_BUILDS[0].toString(16).padStart(4, "0")}-0000-0000-000000000007`,
    startTicks: "133000000000000000",
  });
  assert.deepEqual(host.commands, []);
  flush.resolve();
  const custody = { uncertain: false };
  await assert.rejects(
    withQueryProjection(
      {
        session: {
          verify: async () => {},
          close: async () => events.push("close inputs"),
        },
        entries: [],
        custody,
        verifyInputs: async () => events.push("recheck inputs"),
        retireProfile: async () => events.push("retire profile"),
      },
      async () => () =>
        runJob(
          "tool.exe",
          [],
          {},
          {
            input: "",
            maxOutput: 512,
            custody,
            launch: () => launched,
          },
        ),
    ),
    (error) =>
      !provedNoJobPayload(error) && rejectAt("parent-invalid-frame")(error),
  );
  assert.ok(host.commands.includes("ready"));
  assert.equal(custody.uncertain, true);
  assert.deepEqual(events, ["close inputs"]);

  const profile = { sid: "S-1-15-2-1-2-3-4-5-6-7" };
  const stockDirectory = {
    path: "C:\\installation\\ucrt64\\bin",
    volume: "1".repeat(16),
    fileId: "2".repeat(32),
  };
  const makeLaunch = (
    terminal,
    authorizeCreation = async () => {},
    signal,
    stock = false,
    restrictionFields = {},
  ) => {
    const fake = createFakeJobHost((command, reply, finish) => {
      if (command === null) {
        const { pid, build, bootSequence, creationTime } = custodyFrame(
          PRIMARY_PID + 1,
        );
        reply(line({ type: "ready", pid, build, bootSequence, creationTime }));
      }
      if (command === "ready") terminal(reply, finish);
      if (command === "stop")
        finish(line({ type: "settled", ...unreleasedReceipt }));
    });
    try {
      Object.defineProperty(process, "platform", { value: "win32" });
      Object.defineProperty(process, "arch", { value: "x64" });
      const file = stock
        ? "C:\\scratch\\distribution\\ucrt64\\bin\\git.exe"
        : "C:\\scratch\\tool.exe";
      return launchJobProcess(file, [], {
        cwd: "C:\\scratch",
        env: {},
        streams: true,
        restriction: {
          profile,
          control: false,
          ...(stock && { stockDirectory, entries: [], stockImages: [] }),
          ...restrictionFields,
        },
        authorizeCreation,
        offerStation: async () => {},
        signal,
        spawn: fake.spawn,
        connect: createFakeConnector().connect,
      });
    } finally {
      Object.defineProperties(process, { platform, arch });
    }
  };

  for (const control of [false, true]) {
    for (const field of [
      "stockDirectory",
      "StockDirectory",
      "stockDirectoryRights",
      "StockDirectoryRights",
    ]) {
      await assert.rejects(
        makeLaunch(
          () =>
            assert.fail("A non-stock Job reached custody with a stock field."),
          undefined,
          undefined,
          false,
          { control, [field]: stockDirectory },
        ),
        (error) =>
          provedNoJobPayload(error) &&
          error.message ===
            "The sealed Job stock directory binding is invalid.",
      );
    }
  }

  const parent = {
    ...stockDirectory,
    path: win32.join("C:\\scratch", STOCK_DLL_PARENT),
    kind: "directory",
    creationTime: "100",
    links: "1",
  };
  const stockEntries = STOCK_DLL_NAMES.map((name, index) => ({
    ...parent,
    path: win32.join(parent.path, name),
    kind: "image",
    fileId: String(index + 3).repeat(32),
  }));
  const entries = [parent, ...stockEntries];
  const stockImages = stockEntries.map((entry) => ({
    ...entry,
    parentId: parent.fileId,
  }));
  for (const fields of [
    { entries, stockImages: stockImages.slice(1) },
    { entries, stockImages: [stockImages[0], ...stockImages] },
    { entries: entries.slice(0, -1), stockImages },
    ...["fileId", "parentId"].map((field) => ({
      entries,
      stockImages: [
        { ...stockImages[0], [field]: "a".repeat(32) },
        ...stockImages.slice(1),
      ],
    })),
  ]) {
    await assert.rejects(
      makeLaunch(
        () => assert.fail("An ambiguous stock projection reached custody."),
        undefined,
        undefined,
        true,
        fields,
      ),
      (error) =>
        provedNoJobPayload(error) &&
        error.message === "The sealed Job stock image binding is invalid.",
    );
  }

  const policy = {
    mode: "lpac",
    packageSid: profile.sid,
    capability: "registryRead",
    optOutProof: "synthetic-access",
  };
  const job = await makeLaunch((reply) =>
    reply(
      line({
        ...custodyFrame(),
        limits: 0x2608,
        policy,
      }),
    ),
  );
  try {
    assert.equal(job.pid, PRIMARY_PID);
    assert.deepEqual(job.policy, policy);
    assert.equal(Object.hasOwn(job, "stockDirectoryRights"), false);
  } finally {
    await job.close();
    for (const stream of Object.values(job.streams)) stream.destroy();
  }

  const { pid, build, bootSequence, creationTime } = custodyFrame();
  const rights = {
    volume: stockDirectory.volume,
    fileId: stockDirectory.fileId,
    generation: { pid, build, bootSequence, creationTime },
    listGrant: "verified-list-grant",
    denied: [2, 4, 16, 64, 256, 65536, 262144, 524288],
  };
  const stockCustody = { ...custodyFrame(), limits: 0x2608, policy };
  const stockJob = await makeLaunch(
    (reply) => reply(line({ ...stockCustody, stockDirectoryRights: rights })),
    undefined,
    undefined,
    true,
    { entries, stockImages },
  );
  try {
    assert.deepEqual(stockJob.stockDirectoryRights, rights);
  } finally {
    await stockJob.close();
    for (const stream of Object.values(stockJob.streams)) stream.destroy();
  }
  for (const [stock, proof] of [
    [false, rights],
    [true, undefined],
    [true, { ...rights, denied: rights.denied.slice(1) }],
    [true, { ...rights, generation: { ...rights.generation, pid: pid + 1 } }],
  ]) {
    await assert.rejects(
      makeLaunch(
        (reply) =>
          reply(line({ ...stockCustody, stockDirectoryRights: proof })),
        undefined,
        undefined,
        stock,
      ),
      rejectAt("parent-invalid-frame"),
    );
  }

  const cancellation = new AbortController();
  const cancelledCustody = { uncertain: false };
  await assert.rejects(
    runJob(
      "tool.exe",
      [],
      {},
      {
        input: "",
        maxOutput: 512,
        signal: cancellation.signal,
        custody: cancelledCustody,
        launch: () =>
          makeLaunch(
            (reply) => {
              cancellation.abort();
              reply(line({ ...custodyFrame(), limits: 0x2608, policy }));
            },
            undefined,
            cancellation.signal,
          ),
      },
    ),
    { code: "ERR_WINDOWS_JOB_SETUP", stage: "launch-interrupted" },
  );
  assert.equal(cancelledCustody.uncertain, false);
  assert.deepEqual(cancelledCustody.receipt, {
    resume: "not-attempted",
    activeProcesses: 0,
    totalProcesses: 1,
    members: unreleasedReceipt.members.map(
      ({ id, pid, exitCode, exitedBeforeStop }) => ({
        id,
        pid,
        exitCode,
        exitedBeforeStop,
      }),
    ),
  });

  for (const [stage, reason, nativeStatus, closeStatus] of [
    ["query-revert-token", "impersonation", 5],
    ["query-shared-child", "file-handle-close", 5],
    ["query-stock-directory", "file-handle-close", 13, 6],
    ["query-stock-directory", "deadline", 13],
    ["query-stock-seal-security", "file-handle-close", 0, 6],
  ]) {
    const stock =
      stage === "query-stock-directory" ||
      stage === "query-stock-seal-security";
    const unsettledCustody = { uncertain: false };
    await assert.rejects(
      runJob(
        "tool.exe",
        [],
        {},
        {
          maxOutput: 512,
          signal: new AbortController().signal,
          custody: unsettledCustody,
          launch: () =>
            makeLaunch(
              (_, finish) =>
                finish(
                  line({
                    type: "unsettled",
                    stage,
                    reason,
                    resume: "not-attempted",
                    error: nativeStatus,
                    ...(closeStatus === undefined ? {} : { closeStatus }),
                  }),
                  { code: 1 },
                ),
              undefined,
              undefined,
              stock,
            ),
        },
      ),
      (error) =>
        error.stage === stage &&
        error.reason === reason &&
        error.resume === "not-attempted" &&
        error.nativeStatus === nativeStatus &&
        error.closeStatus === closeStatus &&
        error.retirement === undefined &&
        !provedNoJobPayload(error),
    );
    assert.equal(unsettledCustody.uncertain, true);
    assert.equal(unsettledCustody.receipt, undefined);
  }

  for (const [stock, stage, reason, error, closeStatus] of [
    [true, "query-stock-directory", "deadline", undefined],
    [true, "query-stock-directory", "unknown", 13],
    [false, "query-stock-directory", "deadline", 13],
    [false, "query-stock-seal-security", "file-handle-close", 13, 6],
    [true, "query-stock-seal-security", "file-handle-close", 13],
    [true, "query-stock-seal-security", "file-handle-close", 13, 0],
    [true, "query-stock-seal-security", "deadline", 13, 6],
  ]) {
    await assert.rejects(
      makeLaunch(
        (_, finish) =>
          finish(
            line({
              type: "unsettled",
              stage,
              reason,
              resume: "not-attempted",
              error,
              ...(closeStatus === undefined ? {} : { closeStatus }),
            }),
            { code: 1 },
          ),
        undefined,
        undefined,
        stock,
      ),
      rejectAt("parent-invalid-frame"),
    );
  }

  await assert.rejects(
    makeLaunch(
      () => assert.fail("Custody refusal must withhold confirmation."),
      async () => {
        throw Object.assign(new Error("Private custody refusal."), {
          code: "ERR_WINDOWS_QUERY_CUSTODY",
          stage: "recorded",
          profileRefusal: {
            stage: "profile-package",
            reason: "folder-binding",
            nativeStatus: 0xc0000022,
            path: "C:\\private",
          },
          profileCleanup: {
            stage: "registry-delete",
            nativeStatus: 0xc000017c,
            path: "C:\\private",
          },
        });
      },
    ),
    (error) => {
      assert.equal(provedNoJobPayload(error), true);
      assert.deepEqual(error.profileCustody, {
        stage: "recorded",
        refusal: {
          stage: "profile-package",
          reason: "folder-binding",
          nativeStatus: 0xc0000022,
        },
        cleanup: { stage: "registry-delete", nativeStatus: 0xc000017c },
      });
      assert.equal(error.cause, undefined);
      return true;
    },
  );

  for (const [stage, status, disposition] of [
    ["query-storage-binding", 0, "mismatch"],
    ["query-storage-open", 5, "native-refusal"],
    ["query-storage-open", 0, "native-refusal"],
  ]) {
    await assert.rejects(
      makeLaunch((_, finish) =>
        finish(
          line({
            type: "failed",
            stage,
            error: status,
            retirement: unreleasedReceipt,
          }),
        ),
      ),
      {
        code: "ERR_WINDOWS_JOB_SETUP",
        stage,
        error: status,
        policyDisposition: disposition,
      },
    );
  }

  const noncreation = makeLaunch((_, finish) =>
    finish(line({ type: "refused", stage: "query-create", error: 5 })),
  );
  const noPayloadCustody = { uncertain: false };
  const profileRetirement = [];
  await assert.rejects(
    withQueryProjection(
      {
        session: {
          verify: async () => {},
          async close() {
            throw new Error("Unproved projection closure.");
          },
        },
        entries: [],
        custody: noPayloadCustody,
        verifyInputs: async () => {},
        async retireProfile(projectionSessionClosed) {
          profileRetirement.push({
            projectionSessionClosed,
            receipt: noPayloadCustody.receipt,
          });
        },
      },
      async () => () =>
        runJob(
          "tool.exe",
          [],
          {},
          {
            input: "",
            maxOutput: 512,
            custody: noPayloadCustody,
            launch: () => noncreation,
          },
        ),
    ),
    (error) =>
      setupFailure("query-create")(error) &&
      error.error === 5 &&
      provedNoJobPayload(error),
  );
  assert.deepEqual(profileRetirement, [
    { projectionSessionClosed: false, receipt: { noncreation: true } },
  ]);
  assert.equal(noPayloadCustody.cleanupUnproven, true);
});

test("a timed-out custody record permits retirement only after a valid late acknowledgement", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  for (const lateReply of [
    { type: "recorded" },
    { type: "recorded", extra: true },
    null,
  ]) {
    const commands = [];
    let child;
    const ledger = await openQueryCustody(
      { excluded: [] },
      {
        resolveHost: () => ({ path: "powershell.exe", env: {} }),
        start() {
          child = new EventEmitter();
          child.stdin = new PassThrough();
          child.stdout = new PassThrough();
          child.stdin.on("data", (chunk) => {
            const { type = "open" } = JSON.parse(
              chunk.toString().trimEnd().split("\n").at(-1),
            );
            commands.push(type);
            const reply = {
              open: "locked",
              register: "profile",
              authorize: "recorded",
              retired: "recorded",
              finish: "retired",
            }[type];
            if (reply) child.stdout.write(line({ type: reply }));
          });
          child.stdin.once("end", () => {
            child.stdout.end();
            child.emit("close", 0, null);
          });
          return child;
        },
      },
    );
    try {
      await ledger.record("authorize", { host: { pid: PRIMARY_PID + 1 } });
      const release = ledger.record(
        "release",
        { primary: { pid: PRIMARY_PID } },
        () => 25,
      );
      const rejected = assert.rejects(release, {
        code: "ERR_WINDOWS_QUERY_CUSTODY",
        stage: "recorded",
      });
      t.mock.timers.tick(25);
      await rejected;
      assert.equal(child.stdin.writableEnded, false);

      const retirement = ledger.record("retired", {
        receipt: {
          projectionSessionClosed: true,
          primary: {
            ...primaryReceipt({ exitCode: 0, exitedBeforeStop: false }),
            resume: "not-attempted",
          },
          control: null,
        },
      });
      assert.deepEqual(commands, ["open", "register", "authorize", "release"]);
      if (lateReply === null) t.mock.timers.tick(5_000);
      else child.stdout.write(line(lateReply));
      if (lateReply !== null && !lateReply.extra) {
        await retirement;
        await ledger.finish();
        assert.equal(ledger.profileRetired, true);
        assert.deepEqual(commands.slice(-2), ["retired", "finish"]);
      } else {
        await assert.rejects(retirement, { queryCleanupUnproven: true });
        assert.equal(ledger.profileRetired, false);
        assert.equal(commands.at(-1), "release");
      }
    } finally {
      await ledger.close();
    }
    assert.equal(child.stdin.writableEnded, true);
  }
});

test("custody entry can settle a flushed registration intent only after absence", async () => {
  const createFailure = { stage: "register", status: 0x80070005 };
  for (const { absent, registerFailure } of [
    { absent: true },
    { absent: false },
    { absent: null },
    { absent: true, registerFailure: createFailure },
  ]) {
    const commands = [];
    function start() {
      const child = new EventEmitter();
      child.stdin = new PassThrough();
      child.stdout = new PassThrough();
      child.stdin.on("data", (chunk) => {
        const input = chunk.toString().trimEnd().split("\n").at(-1);
        const request = JSON.parse(input);
        commands.push(request.type ?? "open");
        if (request.type === undefined)
          assert.equal(request.taskPath, "C:\\task");
        const response = {
          open:
            absent === null
              ? { type: "refused", stage: "profile-mapping", status: 5 }
              : { type: "registration-pending", absent },
          "settle-registration": { type: "locked" },
          register:
            registerFailure === undefined
              ? { type: "profile", sid: "S-1-15-2-1-2-3-4-5-6-7" }
              : { type: "refused", ...registerFailure },
          finish: { type: "retired" },
        };
        child.stdout.write(line(response[commands.at(-1)]));
      });
      child.stdin.once("end", () => {
        child.stdout.end();
        child.emit("close", absent && !registerFailure ? 0 : 2, null);
      });
      return child;
    }

    const admitted = openQueryCustody(
      { excluded: [], taskPath: "C:\\task" },
      { start, resolveHost: () => ({ path: "powershell.exe", env: {} }) },
    );
    if (registerFailure !== undefined) {
      await assert.rejects(admitted, {
        code: "ERR_WINDOWS_QUERY_CUSTODY",
        stage: registerFailure.stage,
        nativeStatus: registerFailure.status,
        queryCleanupUnproven: true,
      });
      assert.deepEqual(commands, ["open", "settle-registration", "register"]);
    } else if (absent) {
      const custody = await admitted;
      await custody.finish();
      assert.deepEqual(commands, [
        "open",
        "settle-registration",
        "register",
        "finish",
      ]);
    } else {
      await assert.rejects(admitted, {
        code: "ERR_WINDOWS_QUERY_CUSTODY",
        ...(absent === null
          ? { stage: "profile-mapping", nativeStatus: 5 }
          : { stage: "registration-recovery" }),
      });
      assert.deepEqual(commands, ["open"]);
    }
  }
});

test("prelaunch custody projects only bounded registration reasons", async () => {
  for (const { reply, expected } of [
    {
      reply: { stage: "profile-package", reason: "root-creation-window" },
      expected: { reason: "root-creation-window" },
    },
    {
      reply: { stage: "storage-open", reason: "folder-collection", status: 5 },
      expected: { reason: "folder-collection", nativeStatus: 5 },
    },
    {
      reply: {
        stage: "storage-open",
        reason: "final-folder-collection",
        status: 5,
      },
      expected: { reason: "final-folder-collection", nativeStatus: 5 },
    },
    {
      reply: { stage: "profile-package", reason: "final-folder-binding" },
      expected: { reason: "final-folder-binding" },
    },
    {
      reply: { stage: "profile-package", reason: "witness-probe" },
      expected: { reason: "witness-probe" },
    },
    {
      reply: { stage: "profile-witness", status: 183, reason: "witness-probe" },
      expected: { nativeStatus: 183 },
    },
    {
      reply: { stage: "profile-package", reason: "C:\\private" },
      expected: {},
    },
  ]) {
    function start() {
      const child = new EventEmitter();
      child.stdin = new PassThrough();
      child.stdout = new PassThrough();
      child.stdin.once("data", () => {
        child.stdout.write(line({ type: "locked" }));
        child.stdin.once("data", () => {
          child.stdout.write(line({ type: "refused", ...reply }));
        });
      });
      child.stdin.once("end", () => {
        child.stdout.end();
        child.emit("close", 2, null);
      });
      return child;
    }

    await assert.rejects(
      openQueryCustody(
        { excluded: [] },
        { start, resolveHost: () => ({ path: "powershell.exe", env: {} }) },
      ),
      (error) => {
        assert.equal(error.code, "ERR_WINDOWS_QUERY_CUSTODY");
        assert.equal(error.queryCleanupUnproven, true);
        assert.equal(error.profileRetired, undefined);
        assert.deepEqual(queryCustodyDetails(error), {
          stage: reply.stage,
          ...expected,
        });
        assert.equal(error.reason, expected.reason);
        return true;
      },
    );
  }
});

test("lost filesystem binding acknowledgement leaves custody open until projection shutdown", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const bindingReceived = Promise.withResolvers();
  const filesystem = {
    pid: 40,
    bootId: "00000001-66bc-0000-0000-000000000001",
    startTicks: "200",
  };
  let filesystemExited = false;
  let custodyClosed = false;
  function start() {
    const child = new EventEmitter();
    child.stdin = new PassThrough();
    child.stdout = new PassThrough();
    child.stdin.once("data", () => {
      child.stdout.write(line({ type: "locked" }));
      child.stdin.once("data", () => {
        child.stdout.write(line({ type: "profile" }));
        child.stdin.once("data", (chunk) => {
          assert.deepEqual(JSON.parse(chunk.toString()), {
            type: "bind-filesystem",
            filesystem,
          });
          bindingReceived.resolve();
        });
      });
    });
    child.stdin.once("end", () => {
      custodyClosed = true;
      assert.equal(filesystemExited, true);
      child.stdout.end(line({ type: "prelaunch-retired" }));
      child.emit("close", 0, null);
    });
    return child;
  }
  const ledger = await openQueryCustody(
    { excluded: [] },
    { start, resolveHost: () => ({ path: "powershell.exe", env: {} }) },
  );
  const binding = ledger.bindFilesystem(filesystem);
  await bindingReceived.promise;
  t.mock.timers.tick(15_000);
  await assert.rejects(binding, { stage: "filesystem-bound" });
  assert.equal(custodyClosed, false);
  filesystemExited = true;
  await closeQueryCustody(ledger);
  assert.equal(ledger.profileRetired, true);
});

test("prelaunch profile settlement requires a receipt and clean host closure", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const cleanup = { stage: "registry-delete", status: 0xc0000022 };
  const settledRefusal = { settlement: "retired", status: 0x80070005 };
  for (const {
    folderRefusal,
    eofReply,
    duplicate,
    late,
    exitCode,
    retired,
  } of [
    { eofReply: { type: "prelaunch-retired" }, exitCode: 0, retired: true },
    { exitCode: 0 },
    { eofReply: { type: "refused", ...cleanup }, exitCode: 2 },
    { folderRefusal: { settlement: "retired" }, exitCode: 0, retired: true },
    {
      folderRefusal: { settlement: "retired", reason: "folder-binding" },
      exitCode: 0,
    },
    { folderRefusal: { settlement: "retired" }, duplicate: true, exitCode: 0 },
    { folderRefusal: { settlement: "retired" }, exitCode: 2 },
    {
      folderRefusal: { settlement: "unproved", status: 0x80070005, cleanup },
      exitCode: 2,
    },
    { folderRefusal: settledRefusal, late: true, exitCode: 0, retired: true },
    { folderRefusal: settledRefusal, late: true, exitCode: 2 },
    {
      folderRefusal: { settlement: "unproved", status: 0x80070005, cleanup },
      late: true,
      exitCode: 2,
    },
  ]) {
    const registering = Promise.withResolvers();
    const refusalReply =
      folderRefusal === undefined
        ? { type: "profile" }
        : { type: "refused", stage: "profile-folder", ...folderRefusal };
    function start() {
      const child = new EventEmitter();
      child.stdin = new PassThrough();
      child.stdout = new PassThrough();
      child.stdin.once("data", () => {
        child.stdout.write(line({ type: "locked" }));
        child.stdin.once("data", (chunk) => {
          assert.equal(JSON.parse(chunk.toString()).type, "register");
          registering.resolve();
          if (!late)
            child.stdout.write(line(refusalReply).repeat(duplicate ? 2 : 1));
        });
      });
      child.stdin.once("end", () => {
        const reply = late ? refusalReply : eofReply;
        child.stdout.end(reply === undefined ? undefined : line(reply));
        child.emit("close", exitCode, null);
      });
      return child;
    }

    const admitted = openQueryCustody(
      { excluded: [] },
      { start, resolveHost: () => ({ path: "powershell.exe", env: {} }) },
    );
    let refusal;
    if (late) {
      await registering.promise;
      t.mock.timers.tick(15_000);
    }
    if (folderRefusal !== undefined) {
      await assert.rejects(admitted, (error) => {
        assert.equal(error.code, "ERR_WINDOWS_QUERY_CUSTODY");
        assert.equal(error.stage, late ? "profile" : "profile-folder");
        assert.equal(
          error.nativeStatus,
          late ? undefined : folderRefusal.status,
        );
        assert.equal(error.profileRetired, retired);
        if (late) {
          assert.deepEqual(queryCustodyDetails(error), {
            stage: "profile",
            refusal: {
              stage: "profile-folder",
              nativeStatus: folderRefusal.status,
            },
            ...(folderRefusal.cleanup !== undefined && {
              cleanup: { stage: cleanup.stage, nativeStatus: cleanup.status },
            }),
          });
        }
        refusal = error;
        return true;
      });
    } else {
      const ledger = await admitted;
      refusal = new Error("Projection preparation refused.");
      try {
        await assert.rejects(
          withQueryProjection(
            {
              session: {
                async close() {
                  throw new Error("Projection session closure failed.");
                },
              },
              entries: [],
              custody: { uncertain: false },
              retireProfile: () =>
                assert.fail("Projection session is still held."),
            },
            async () => {
              throw refusal;
            },
          ),
          (error) => error === refusal,
        );
      } finally {
        await closeQueryCustody(ledger, refusal);
      }
      assert.equal(ledger.profileRetired, retired === true);
    }
    assert.equal(refusal.queryCleanupUnproven, retired ? undefined : true);
    assert.deepEqual(
      refusal.profileCleanup,
      eofReply?.type === "refused" || folderRefusal?.cleanup !== undefined
        ? { stage: cleanup.stage, nativeStatus: cleanup.status }
        : undefined,
    );
  }
});

test("an unverified custody host close keeps the primary refusal and retains the fixture", async () => {
  const closeDeadline = new Error("Synthetic host closure deadline.");
  for (const close of [
    async () => {
      throw closeDeadline;
    },
    async () => ({ verified: false }),
  ]) {
    const primary = Object.assign(new Error("Native startup failure."), {
      nativeStatus: 5,
    });
    const ledger = { close };
    await closeQueryCustody(ledger, primary);
    assert.equal(primary.nativeStatus, 5);
    assert.match(primary.cleanupDiagnostic, /custody host closure/u);
    assert.equal(queryFixtureMustBeRetained({ cause: primary }), true);
    await assert.rejects(
      closeQueryCustody(ledger),
      (error) => error !== closeDeadline && queryFixtureMustBeRetained(error),
    );
  }
});

test("the native fixture host reports unverified retirement to fixture cleanup", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const child = Object.assign(new EventEmitter(), {
    exitCode: null,
    signalCode: null,
    kill: t.mock.fn(),
    unref: t.mock.fn(),
  });
  const host = observeNativeHost(child);
  const rejected = assert.rejects(
    host.ensureClosed(),
    queryFixtureMustBeRetained,
  );
  t.mock.timers.tick(5_000);
  await rejected;
  assert.equal(child.kill.mock.callCount(), 1);
  assert.equal(child.unref.mock.callCount(), 1);
});

test("final custody close preserves authorization diagnostics on a Job closure failure", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const refusal = {
    stage: "profile-package",
    reason: "folder-binding",
    nativeStatus: 0xc0000022,
  };
  const cleanup = { stage: "registry-delete", nativeStatus: 0xc000017c };
  for (const { late, retired, closeFirst } of [
    { late: true, retired: false },
    { late: false, retired: false },
    { late: true, retired: true },
    { late: true, retired: true, closeFirst: true },
  ]) {
    const stopping = Promise.withResolvers();
    const reply = line({
      type: "refused",
      stage: refusal.stage,
      reason: refusal.reason,
      status: refusal.nativeStatus,
      settlement: retired ? "retired" : "unproved",
      ...(!retired && {
        cleanup: { stage: cleanup.stage, status: cleanup.nativeStatus },
      }),
    });
    let host;
    const ledger = await openQueryCustody(
      { excluded: [] },
      {
        resolveHost: () => ({ path: "powershell.exe", env: {} }),
        start() {
          host = new EventEmitter();
          host.stdin = new PassThrough();
          host.stdout = new PassThrough();
          host.stdin.on("data", (chunk) => {
            const request = JSON.parse(
              chunk.toString().trimEnd().split("\n").at(-1),
            );
            if (request.type === undefined)
              host.stdout.write(line({ type: "locked" }));
            if (request.type === "register")
              host.stdout.write(line({ type: "profile" }));
            if (request.type === "authorize" && !late) host.stdout.write(reply);
          });
          host.stdin.once("end", stopping.resolve);
          return host;
        },
      },
    );
    const authorization = ledger.record("authorize", {
      host: { pid: PRIMARY_PID },
    });
    const rejected = assert.rejects(authorization, (error) => {
      assert.deepEqual(queryCustodyDetails(error), {
        ...(late ? { stage: "recorded", refusal } : refusal),
        ...(!retired && { cleanup }),
      });
      return true;
    });
    if (!closeFirst) {
      if (late) t.mock.timers.tick(15_000);
      await stopping.promise;
    }

    const primary = Object.assign(
      new Error("The Windows Job Object host did not close."),
      {
        code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
        ...(retired && { queryCleanupUnproven: true }),
      },
    );
    const closed = closeQueryCustody(ledger, primary);
    if (closeFirst) await stopping.promise;
    host.stdout.end(late ? reply : undefined);
    host.emit("close", retired ? 0 : 2, null);
    await Promise.all([closed, rejected]);
    assert.equal(ledger.profileRetired, retired);
    assert.equal(primary.code, "ERR_EXECUTION_PROCESS_UNVERIFIABLE");
    assert.equal(primary.queryCleanupUnproven, true);
    assert.deepEqual(primary.profileRefusal, refusal);
    assert.deepEqual(primary.profileCleanup, retired ? undefined : cleanup);
  }
});

function setupFailure(stage) {
  return (error) =>
    error?.code === "ERR_WINDOWS_JOB_SETUP" &&
    ownershipDiagnosticFrom(error)?.site === "launcher-setup" &&
    error.stage === stage;
}

test("a Windows query setup refusal stays primary when scratch cleanup produces stderr", async (t) => {
  const windowsDirectory = "C:\\Windows";
  const powershell = `${windowsDirectory}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`;
  const systemRootLink = String.raw`\\?\GLOBALROOT\SystemRoot`;
  t.mock.method(realpathSync, "native", (path) => {
    if (path === systemRootLink) return windowsDirectory;
    assert.equal(path, powershell);
    return path;
  });
  const lstat = t.mock.method(fs, "lstatSync", (path) => ({
    isDirectory: () => path === windowsDirectory,
    isFile: () => path === powershell,
  }));
  const verifyDeletion = t.mock.method(fs.promises, "lstat", async () => {
    throw Object.assign(new Error("Scratch was removed."), { code: "ENOENT" });
  });
  syncBuiltinESMExports();
  t.after(() => {
    lstat.mock.restore();
    verifyDeletion.mock.restore();
    syncBuiltinESMExports();
  });

  const status = 1314;
  const refusal = createFakeJobHost((command, reply, finish) => {
    if (command === null) reply(line({ type: "ready" }));
    if (command === "ready")
      finish(line({ type: "refused", stage: "create", error: status }));
  });
  const interrupted = createFakeJobHost((command, _reply, finish) => {
    if (command === null) finish(line({ type: "ready" }), { code: 2 });
  });
  const diagnostic = "synthetic native cleanup error";
  let scratchDiagnostic = diagnostic;
  const events = [];
  t.mock.method(
    childProcess.ChildProcess.prototype,
    "spawn",
    function (options) {
      assert.equal(options.file, powershell);
      const script = Buffer.from(options.args.at(-1), "base64").toString(
        "utf16le",
      );
      assert.match(script, /\$ProgressPreference = 'SilentlyContinue'/u);
      assert.match(script, /SetFileInformationByHandle/u);
      events.push("cleanup");
      this.stdin = new PassThrough();
      this.stderr = new PassThrough();
      this.stdin.resume();
      this.stdin.once("end", () => this.stderr.end(scratchDiagnostic));
      this.stderr.once("end", () => this.emit("close", 0, null));
    },
  );

  function launch(host, connector) {
    const platform = Object.getOwnPropertyDescriptor(process, "platform");
    const arch = Object.getOwnPropertyDescriptor(process, "arch");
    try {
      Object.defineProperty(process, "platform", { value: "win32" });
      Object.defineProperty(process, "arch", { value: "x64" });
      return launchJobProcess("C:\\scratch\\git.exe", [], {
        cwd: "C:\\scratch",
        env: {},
        streams: true,
        spawn: host.spawn,
        connect: connector.connect,
      });
    } finally {
      Object.defineProperties(process, { platform, arch });
    }
  }

  function project(prepare, { verifyInputs, retireProfile, custody }) {
    return withQueryProjection(
      {
        session: {
          verify: async () => {},
          close: async () => events.push("close"),
        },
        entries: [
          {
            path: "C:\\scratch",
            kind: "directory",
            stat: { dev: 1n, ino: 2n, birthtimeNs: 0n, nlink: 1n },
          },
        ],
        custody,
        verifyInputs,
        retireProfile,
      },
      prepare,
    );
  }

  function run(host, connector, verifyInputs) {
    return project(async () => () => launch(host, connector), {
      custody: { uncertain: false },
      verifyInputs,
    });
  }

  await assert.rejects(
    run(refusal, createFakeConnector(), async () =>
      events.push("verify inputs"),
    ),
    (error) => {
      assert.ok(setupFailure("create")(error));
      assert.equal(error.error, status);
      assert.equal(
        error.cleanupDiagnostic,
        "Windows query scratch cleanup failed.",
      );
      assert.equal(error.cause, undefined);
      assert.equal(JSON.stringify(error).includes(diagnostic), false);
      assert.equal(error.message.includes(diagnostic), false);
      return true;
    },
  );
  assert.deepEqual(refusal.commands, ["ready"]);
  assert.deepEqual(events, ["verify inputs", "close", "cleanup"]);

  events.length = 0;
  await assert.rejects(
    run(
      interrupted,
      createFakeConnector({
        stdin: "manual",
        stdout: "manual",
        stderr: "manual",
      }),
      async () => {
        events.push("verify inputs");
        throw new Error(diagnostic);
      },
    ),
    (error) => {
      assert.equal(error.code, "ERR_EXECUTION_PROCESS_UNVERIFIABLE");
      assert.equal(
        ownershipDiagnosticFrom(error)?.site,
        "parent-invalid-frame",
      );
      assert.equal(provedNoJobPayload(error), true);
      assert.equal(
        error.verificationDiagnostic,
        "Windows query input verification failed.",
      );
      assert.equal(
        error.cleanupDiagnostic,
        "Windows query scratch cleanup failed.",
      );
      assert.equal(error.cause, undefined);
      assert.equal(JSON.stringify(error).includes(diagnostic), false);
      assert.equal(error.message.includes(diagnostic), false);
      return true;
    },
  );
  assert.equal(interrupted.commands.includes("ready"), false);
  assert.deepEqual(events, ["verify inputs", "close", "cleanup"]);
  assert.equal(verifyDeletion.mock.callCount(), 0);

  t.mock.timers.enable({ apis: ["setTimeout"] });
  scratchDiagnostic = "";
  for (const [command, stage, receipt] of [
    ["retired", "recorded", ["recorded", "prelaunch-retired"]],
    ["finish", "retired", ["retired"]],
    ["finish", "retired", []],
  ]) {
    events.length = 0;
    const waiting = Promise.withResolvers();
    const commands = [];
    function start() {
      const child = new EventEmitter();
      child.stdin = new PassThrough();
      child.stdout = new PassThrough();
      child.stdin.on("data", (chunk) => {
        const request = JSON.parse(
          chunk.toString().trimEnd().split("\n").at(-1),
        );
        commands.push(request.type ?? "open");
        if (request.type === command) waiting.resolve();
        else
          child.stdout.write(
            line({
              type:
                { open: "locked", register: "profile" }[commands.at(-1)] ??
                "recorded",
            }),
          );
      });
      child.stdin.once("end", () => {
        child.stdout.end(receipt.map((type) => line({ type })).join(""));
        child.emit("close", 0, null);
      });
      return child;
    }

    const ledger = await openQueryCustody(
      { excluded: [] },
      { start, resolveHost: () => ({ path: powershell, env: {} }) },
    );
    await ledger.record("authorize", { host: { pid: PRIMARY_PID } });
    const custody = { uncertain: false, receipt: { noncreation: true } };
    const rejected = assert.rejects(
      project(async () => async () => {}, {
        custody,
        verifyInputs: async () => {},
        async retireProfile(projectionSessionClosed) {
          await ledger.record("retired", {
            receipt: {
              projectionSessionClosed,
              primary: custody.receipt,
              control: null,
            },
          });
          await ledger.finish();
        },
      }),
      (error) => {
        assert.equal(error.code, "ERR_WINDOWS_QUERY_CUSTODY");
        assert.equal(error.stage, stage);
        assert.equal(
          error.profileRetired,
          receipt.length > 0 ? true : undefined,
        );
        assert.equal(
          error.queryCleanupUnproven,
          receipt.length > 0 ? undefined : true,
        );
        return true;
      },
    );
    await waiting.promise;
    t.mock.timers.tick(15_000);
    await rejected;
    assert.equal(ledger.profileRetired, receipt.length > 0);
    assert.equal(
      custody.cleanupUnproven,
      receipt.length > 0 ? undefined : true,
    );
    assert.deepEqual(
      events,
      receipt.length > 0 ? ["close", "cleanup"] : ["close"],
    );
    assert.deepEqual(
      commands,
      command === "retired"
        ? ["open", "register", "authorize", "retired"]
        : ["open", "register", "authorize", "retired", "finish"],
    );
  }
  assert.equal(verifyDeletion.mock.callCount(), 2);
});

test(
  "the Job Object launcher refuses off Windows x64 before any spawn",
  { skip: windowsX64 },
  async (t) => {
    const spawn = t.mock.fn(() => assert.fail("Unexpected spawn."));
    await assert.rejects(
      launchJobProcess("C:\\Windows\\System32\\PING.EXE", [], {
        cwd: "C:\\",
        env: {},
        spawn,
      }),
      (error) =>
        error.code === "ERR_EXECUTION_PROCESS_UNVERIFIABLE" &&
        ownershipDiagnosticFrom(error)?.site === "launcher-setup",
    );
    assert.equal(spawn.mock.callCount(), 0);
  },
);

test("the Job Object launcher refuses a non-boolean streams option before any spawn", async (t) => {
  const spawn = t.mock.fn(() => assert.fail("Unexpected spawn."));
  await assert.rejects(
    launchJobProcess("C:\\Windows\\System32\\PING.EXE", [], {
      cwd: "C:\\",
      env: {},
      streams: "pipe",
      spawn,
    }),
    TypeError,
  );
  assert.equal(spawn.mock.callCount(), 0);
});

test("Windows command lines follow the C runtime quoting rules", () => {
  const program = "C:\\tool.exe";
  for (const [argument, expected] of [
    ["plain", "plain"],
    ["", '""'],
    ['a"b', String.raw`"a\"b"`],
    [String.raw`a\\"b`, String.raw`"a\\\\\"b"`],
    ["C:\\dir with space\\", '"C:\\dir with space\\\\"'],
    [String.raw`a\b`, String.raw`a\b`],
  ])
    assert.equal(
      quoteWindowsCommandLine(program, [argument]),
      `${program} ${expected}`,
    );
  assert.equal(
    quoteWindowsCommandLine("C:\\Program Files\\tool.exe", []),
    '"C:\\Program Files\\tool.exe"',
  );
});

const rejectAt = (site) => (error) =>
  error.code === "ERR_EXECUTION_PROCESS_UNVERIFIABLE" &&
  ownershipDiagnosticFrom(error)?.site === site;

test(
  "bootstrap refusals and ready acknowledgements require unambiguous frames",
  { skip: !windowsX64 },
  async () => {
    const launchLine = (line) =>
      launchWithHost((command, _reply, finish) => {
        if (command === null) finish(line);
      });

    await assert.rejects(
      launchLine(
        '{"type":"refused","stage":"host","error":0,"reason":"language-mode"}\r\n',
      ).launched,
      setupFailure("host"),
    );
    for (const line of [
      '{"type":"refused","stage":"host","error":0,"reason":"unexpected"}\n',
      '\ufeff{"type":"ready"}\n',
      String.raw`{"type":"unexpected","ty\u0070e":"ready"}` + "\n",
    ]) {
      const { launched, commands } = launchLine(line);
      await assert.rejects(launched, rejectAt("parent-invalid-frame"));
      assert.equal(commands.includes("ready"), false);
    }
  },
);

test(
  "retirement preserves membership uncertainty and accounts for verified members",
  { skip: !windowsX64 },
  async () => {
    const primary = {
      id: 0,
      pid: PRIMARY_PID,
      image: null,
      imageOmitted: true,
    };
    const members = Array.from({ length: 64 }, (_, id) => ({
      ...primary,
      id,
      pid: primary.pid + id,
    }));
    const uncertainty = { truncated: true, capped: true, unverified: 3 };
    const retirement = {
      resume: "resumed",
      terminationCode: 0x4a4f4221,
      activeProcesses: 0,
      totalProcesses: 65,
      ...uncertainty,
      members: members.map((member) => ({
        ...member,
        exitCode: 0x4a4f4221,
        exitedBeforeStop: false,
      })),
    };

    const beforeCustody = launchWithHost((command, reply, finish) => {
      if (command === null) reply(line({ type: "ready" }));
      if (command === "ready")
        finish(
          line({
            type: "failed",
            stage: "custody",
            error: 0,
            retirement: {
              ...retirement,
              resume: "not-attempted",
              totalProcesses: 0,
              truncated: false,
              capped: false,
              unverified: 0,
              members: retirement.members.slice(0, 1),
            },
          }),
        );
    });
    await assert.rejects(
      beforeCustody.launched,
      (error) =>
        setupFailure("custody")(error) && error.retirement.totalProcesses === 0,
    );

    for (const { report, receipt } of [
      {},
      { receipt: { truncated: false } },
      { receipt: { capped: false } },
      { receipt: { unverified: 2 } },
      { receipt: { totalProcesses: 0 } },
      {
        report: "skip",
        receipt: { members: retirement.members.slice(0, 1) },
      },
      { report: "incomplete" },
    ]) {
      const { launched } = launchWithHost((command, reply, finish) => {
        if (command === null) reply(line({ type: "ready" }));
        if (command === "ready") reply(line(custodyFrame(primary.pid)));
        if (command === "release") reply(line({ type: "released" }));
        if (command === "inspect")
          reply(
            line({
              type: "members",
              ...uncertainty,
              members: report === "incomplete" ? [primary] : members,
            }),
          );
        if (command === "stop")
          finish(line({ type: "settled", ...retirement, ...receipt }));
      });
      const job = await launched;
      try {
        await job.release();
        if (report === "incomplete")
          await assert.rejects(
            job.inspect(),
            rejectAt("parent-missing-descendant-proof"),
          );
        else if (report !== "skip")
          assert.deepEqual(await job.inspect(), { ...uncertainty, members });
        if (report === "incomplete" || receipt !== undefined)
          await assert.rejects(
            job.stop(),
            rejectAt("parent-missing-descendant-proof"),
          );
        else assert.deepEqual(await job.stop(), retirement);
      } finally {
        await job.close().catch(() => {});
      }
    }
  },
);

test(
  "custody requires exact identity evidence before any release",
  { skip: !windowsX64 },
  async () => {
    // An undefined value omits the field from the frame.
    for (const evidence of [
      { creationTime: undefined },
      { creationTime: "0" },
      { creationTime: "12a" },
      { creationTime: "18446744073709551616" },
      { build: undefined },
      { build: 0 },
      { build: SUPPORTED_BOOT_BUILDS[0] + 1 },
      { bootSequence: undefined },
      { bootSequence: 0 },
      { bootSequence: 2 ** 32 },
    ]) {
      const { launched, commands } = launchWithHost(
        (command, reply, finish) => {
          if (command === null) reply(line({ type: "ready" }));
          if (command === "ready")
            reply(line({ ...custodyFrame(), ...evidence }));
          if (command === "stop") finish();
        },
      );
      await assert.rejects(launched, rejectAt("parent-invalid-frame"));
      assert.equal(commands.includes("release"), false);
    }
  },
);

test(
  "a stdout failure closes the release gate before the host closes",
  { skip: !windowsX64 },
  async () => {
    const { launched, commands, host } = launchInCustody();
    const job = await launched;
    let hostClosed = false;
    host.once("close", () => {
      hostClosed = true;
    });
    assert.equal(job.retiring, false);
    host.stdout.emit("error", new Error("Synthetic stdout failure."));
    assert.equal(job.retiring, true);
    assert.equal(hostClosed, false);
    await assert.rejects(job.release(), {
      code: "ERR_WINDOWS_JOB_STATE",
      reason: "retiring",
    });
    assert.equal(job.releaseSent, false);
    await assert.rejects(job.settled, rejectAt("parent-invalid-frame"));
    assert.equal(commands.includes("release"), false);
  },
);

test(
  "the primary exit is reported once after release",
  { skip: !windowsX64 },
  async () => {
    const released = line({ type: "released" });
    const exited = line({ type: "exited" });
    const receipt = primaryReceipt({ exitCode: 0, exitedBeforeStop: true });
    const settle = (command, finish) =>
      command === "stop" && finish(line({ type: "settled", ...receipt }));

    const early = launchWithHost((command, reply, finish) => {
      if (command === null) reply(line({ type: "ready" }));
      if (command === "ready") reply(line(custodyFrame()) + exited);
      if (command === "stop") finish();
    });
    const unreleased = await early.launched;
    await assert.rejects(unreleased.settled, rejectAt("parent-invalid-frame"));

    const releasing = await launchInCustody((command, reply) => {
      if (command === "release") reply(exited);
    }).launched;
    await assert.rejects(releasing.release(), rejectAt("parent-invalid-frame"));
    await assert.rejects(releasing.settled, rejectAt("parent-invalid-frame"));

    const repeated = await launchInCustody((command, reply) => {
      if (command === "release") reply(released + exited + exited);
    }).launched;
    await repeated.release();
    await repeated.exited;
    await assert.rejects(repeated.settled, rejectAt("parent-invalid-frame"));

    const single = await launchInCustody((command, reply, finish) => {
      if (command === "release") reply(released + exited);
      settle(command, finish);
    }).launched;
    await single.release();
    await single.exited;
    assert.deepEqual(await single.stop(), receipt);
    assert.deepEqual(await single.settled, receipt);

    const contradictoryReceipt = primaryReceipt({
      exitCode: 0,
      exitedBeforeStop: false,
    });
    const contradictory = await launchInCustody((command, reply, finish) => {
      if (command === "release") reply(released + exited);
      if (command === "stop")
        finish(line({ type: "settled", ...contradictoryReceipt }));
    }).launched;
    await contradictory.release();
    await contradictory.exited;
    await assert.rejects(
      contradictory.stop(),
      rejectAt("parent-missing-descendant-proof"),
    );

    const members = {
      truncated: false,
      capped: false,
      unverified: 0,
      members: [{ id: 0, pid: PRIMARY_PID, image: null, imageOmitted: true }],
    };
    const inspected = await launchInCustody((command, reply, finish) => {
      if (command === "release") reply(released);
      if (command === "inspect")
        reply(exited + line({ type: "members", ...members }));
      settle(command, finish);
    }).launched;
    await inspected.release();
    const inspection = inspected.inspect();
    await inspected.exited;
    assert.deepEqual(await inspection, members);
    assert.deepEqual(await inspected.stop(), receipt);
  },
);

test(
  "a failed primary wait retires with its receipt and interrupts inspection",
  { skip: !windowsX64 },
  async () => {
    const released = line({ type: "released" });
    const receipt = primaryReceipt({
      exitCode: 0x4a4f4221,
      exitedBeforeStop: false,
    });
    const failedWait = line({
      type: "failed",
      stage: "wait",
      error: 6,
      retirement: receipt,
    });
    const waitFailure = (error) => {
      assert.ok(setupFailure("wait")(error));
      assert.equal(error.error, 6);
      assert.deepEqual(error.retirement, receipt);
      return true;
    };

    const idle = await launchInCustody((command, reply, finish) => {
      if (command === "release") {
        reply(released);
        finish(failedWait);
      }
    }).launched;
    await idle.release();
    await assert.rejects(idle.settled, waitFailure);

    const inspecting = await launchInCustody((command, reply, finish) => {
      if (command === "release") reply(released);
      if (command === "inspect") finish(failedWait);
    }).launched;
    await inspecting.release();
    const [inspection, settlement] = await Promise.allSettled([
      inspecting.inspect(),
      inspecting.settled,
    ]);
    assert.equal(inspection.status, "rejected");
    assert.equal(inspection.reason, settlement.reason);
    assert.ok(waitFailure(inspection.reason));

    // The host stops waiting once it reports the exit. Each frame closes with
    // the exit status its type requires, so only the ordering is rejected.
    for (const [frame, code] of [
      [failedWait, 0],
      [
        line({
          type: "unsettled",
          stage: "wait",
          reason: "deadline",
          resume: "resumed",
        }),
        1,
      ],
    ]) {
      const exited = await launchInCustody((command, reply, finish) => {
        if (command === "release") {
          reply(released + line({ type: "exited" }));
          finish(frame, { code });
        }
      }).launched;
      await exited.release();
      await exited.exited;
      await assert.rejects(exited.settled, rejectAt("parent-invalid-frame"));
    }
  },
);

test(
  "a lost release acknowledgement preserves the release attempt",
  { skip: !windowsX64 },
  async () => {
    const { launched, commands } = launchInCustody(
      (command, _reply, finish) => {
        if (command === "release") finish();
      },
    );
    const job = await launched;
    assert.equal(job.releaseSent, false);
    const release = job.release();
    assert.equal(job.releaseSent, true);
    await assert.rejects(release, rejectAt("parent-invalid-frame"));
    await assert.rejects(job.settled, rejectAt("parent-invalid-frame"));
    assert.equal(job.retiring, true);
    assert.equal(job.releaseSent, true);
    await assert.rejects(job.release(), {
      code: "ERR_WINDOWS_JOB_STATE",
      reason: "retiring",
    });
    assert.equal(commands.filter((command) => command === "release").length, 1);
  },
);

test(
  "settlement reaches the owner without a stop or unhandled rejection",
  { skip: !windowsX64 },
  async (t) => {
    const unhandled = [];
    const onUnhandled = (reason) => unhandled.push(reason);
    process.on("unhandledRejection", onUnhandled);
    t.after(() => process.off("unhandledRejection", onUnhandled));
    // The host closes after release without a further frame.
    const closeAfterRelease = async () => {
      const job = await launchInCustody((command, reply, finish) => {
        if (command === "release") {
          reply(line({ type: "released" }));
          finish();
        }
      }).launched;
      await job.release();
      return job;
    };

    const passive = await closeAfterRelease();
    await assert.rejects(passive.settled, rejectAt("parent-invalid-frame"));

    // Only close() observes the outcome, as the native teardown does.
    const closing = await closeAfterRelease();
    await assert.rejects(closing.close(), rejectAt("parent-invalid-frame"));

    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(unhandled, []);
  },
);

const STREAM_NAME =
  /^\\\\\.\\pipe\\agent-runner-([0-9a-f]{32})-(stdin|stdout|stderr)$/u;
const ALL_MANUAL = { stdin: "manual", stdout: "manual", stderr: "manual" };
const stopRefusal = line({
  type: "refused",
  stage: "job",
  error: 0,
  reason: "stop",
});
// A retirement receipt of the never-released primary.
const unreleasedReceipt = {
  ...primaryReceipt({ exitCode: 0x4a4f4221, exitedBeforeStop: false }),
  resume: "not-attempted",
};
const launchStreams = (onCommand, connector) =>
  launchWithHost(onCommand, { streams: true, connect: connector.connect });
const allDestroyed = (sockets) =>
  Object.values(sockets).every((socket) => socket.destroyed);
const withReceipt = (stage) => (error) => {
  assert.ok(setupFailure(stage)(error), error);
  assert.deepEqual(error.retirement, unreleasedReceipt);
  return true;
};

test(
  "a stream launch confirms after three connections and hands them off at custody",
  { skip: !windowsX64 },
  async () => {
    const settle = (command, finish) =>
      command === "stop" &&
      finish(line({ type: "settled", ...unreleasedReceipt }));
    const ignored = launchInCustody((command, _reply, finish) =>
      settle(command, finish),
    );
    const plain = await ignored.launched;
    assert.equal(Object.hasOwn(ignored.fake.request, "streams"), false);
    assert.equal(plain.streams, null);
    assert.deepEqual(await plain.stop(), unreleasedReceipt);

    const connector = createFakeConnector(ALL_MANUAL);
    let connectingAtReady;
    const { launched, commands, fake } = launchStreams(
      (command, reply, finish) => {
        if (command === null) reply(line({ type: "ready" }));
        if (command === "ready") {
          connectingAtReady = Object.values(connector.sockets).filter(
            (socket) => socket.connecting,
          ).length;
          reply(line(custodyFrame()));
        }
        settle(command, finish);
      },
      connector,
    );
    const sockets = await connector.created;
    sockets.stdin.complete();
    sockets.stdout.complete();
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(commands.includes("ready"), false);
    sockets.stderr.complete();
    const job = await launched;
    try {
      assert.equal(connectingAtReady, 0);
      assert.deepEqual(fake.stdio, ["pipe", "pipe", "ignore"]);
      const { clientPid, ...names } = fake.request.streams;
      assert.equal(clientPid, process.pid);
      const nonces = Object.entries(names).map(([role, name]) => {
        const match = STREAM_NAME.exec(name);
        assert.equal(match?.[2], role);
        return match[1];
      });
      assert.deepEqual(Object.keys(names), ["stdin", "stdout", "stderr"]);
      assert.equal(new Set(nonces).size, 1);
      assert.deepEqual(connector.calls, [
        { path: names.stdin, readable: false },
        { path: names.stdout, writable: false },
        { path: names.stderr, writable: false },
      ]);
      assert.ok(Object.isFrozen(job.streams));
      for (const role of ["stdin", "stdout", "stderr"])
        assert.equal(job.streams[role], sockets[role]);
      // The caller owns the sockets, so closing one no longer retires.
      sockets.stdout.destroy();
      await once(sockets.stdout, "close");
      assert.equal(job.retiring, false);
      assert.deepEqual(await job.stop(), unreleasedReceipt);
    } finally {
      for (const socket of Object.values(sockets)) socket.destroy();
      await job.close().catch(() => {});
    }
  },
);

test(
  "stream frames before confirmation are fenced and late connections never confirm",
  { skip: !windowsX64 },
  async () => {
    const connector = createFakeConnector(ALL_MANUAL);
    let destroyedOnConnect;
    const { launched, commands } = launchStreams((command, reply, finish) => {
      if (command === null)
        reply(line({ type: "ready" }) + line(custodyFrame()));
      if (command === "stop") {
        // Retirement has started; only now do the connections complete.
        for (const socket of Object.values(connector.sockets))
          socket.complete();
        destroyedOnConnect = allDestroyed(connector.sockets);
        finish();
      }
    }, connector);
    await assert.rejects(launched, rejectAt("parent-invalid-frame"));
    assert.equal(destroyedOnConnect, true);
    assert.equal(allDestroyed(connector.sockets), true);
    assert.deepEqual(commands, ["stop"]);
  },
);

test(
  "stream failures before confirmation send stop and never confirm",
  { skip: !windowsX64 },
  async () => {
    for (const [modes, fail] of [
      [{ stderr: "throw" }],
      [{ stdout: "fail" }],
      [
        ALL_MANUAL,
        async (sockets, commands) => {
          // An error alone, with no close, sends stop at once rather than at
          // the launch deadline.
          assert.deepEqual(commands, []);
          sockets.stdout.emit("error", new Error("Synthetic pipe failure."));
          await new Promise((resolve) => setImmediate(resolve));
          assert.deepEqual(commands, ["stop"]);
        },
      ],
      [
        ALL_MANUAL,
        (sockets) => {
          // stdin closes after connecting while stderr is still connecting.
          sockets.stdin.complete();
          sockets.stdout.complete();
          sockets.stdin.destroy();
          sockets.stderr.complete();
        },
      ],
    ]) {
      const connector = createFakeConnector(modes);
      const { launched, commands, host } = launchStreams(
        (command, reply, finish) => {
          if (command === null) reply(line({ type: "ready" }));
          if (command === "stop") finish(stopRefusal);
        },
        connector,
      );
      let hostClosed = false;
      host.once("close", () => {
        hostClosed = true;
      });
      // Observed before any failure, so an early rejection is never unhandled.
      const rejected = assert.rejects(
        launched,
        (error) =>
          setupFailure("job")(error) &&
          error.reason === "stop" &&
          error.retirement === null &&
          hostClosed,
      );
      if (fail !== undefined) await fail(await connector.created, commands);
      await rejected;
      assert.deepEqual(commands, ["stop"]);
      assert.ok(Object.keys(connector.sockets).length >= 2);
      assert.equal(allDestroyed(connector.sockets), true);
    }
  },
);

test(
  "stream losses and refusals after confirmation keep their classified outcomes",
  { skip: !windowsX64 },
  async () => {
    for (const [frames, code, outcome] of [
      [
        line(custodyFrame()) + line({ type: "settled", ...unreleasedReceipt }),
        0,
        withReceipt("streams"),
      ],
      [
        line({
          type: "failed",
          stage: "custody",
          error: 0,
          retirement: unreleasedReceipt,
        }),
        0,
        withReceipt("custody"),
      ],
      [
        line({ type: "refused", stage: "limits", error: 5 }),
        0,
        (error) => setupFailure("limits")(error) && error.error === 5,
      ],
      [
        line({
          type: "unsettled",
          stage: "custody",
          reason: "unsignaled-member",
          resume: "not-attempted",
        }),
        1,
        (error) =>
          rejectAt("parent-missing-descendant-proof")(error) &&
          error.retirement === undefined,
      ],
    ]) {
      const connector = createFakeConnector();
      const { launched } = launchStreams((command, reply, finish) => {
        if (command === null) reply(line({ type: "ready" }));
        // A payload pipe closes before the host's frame is read.
        if (command === "ready") connector.sockets.stdout.destroy();
        if (command === "stop") finish(frames, { code });
      }, connector);
      await assert.rejects(launched, outcome);
      assert.equal(allDestroyed(connector.sockets), true);
    }

    const connector = createFakeConnector();
    const { launched } = launchStreams((command, reply, finish) => {
      if (command === null) reply(line({ type: "ready" }));
      if (command === "ready")
        finish(line({ type: "refused", stage: "streams", error: 0 }));
    }, connector);
    await assert.rejects(
      launched,
      (error) => setupFailure("streams")(error) && error.retirement === null,
    );
    assert.equal(allDestroyed(connector.sockets), true);
  },
);

// Resolves once the file holds exactly the expected text; never polls.
function awaitEffect(path, expected, milliseconds) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let timer;
    let watcher;
    const finish = (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      watcher.close();
      if (error) reject(error);
      else resolve();
    };
    const check = () =>
      readFile(path, "utf8").then(
        (content) => content === expected && finish(),
        (error) => error.code !== "ENOENT" && finish(error),
      );
    watcher = watch(dirname(path), () => void check());
    watcher.on("error", finish);
    timer = setTimeout(
      () => finish(new Error("The payload effect was not observed.")),
      milliseconds,
    );
    void check();
  });
}

test(
  "a Windows Job Object withholds, releases and retires its payload",
  { skip: process.platform !== "win32", timeout: 120_000 },
  async (t) => {
    const windowsDirectory = resolveWindowsDirectory();
    const system32 = join(windowsDirectory, "System32");
    const fixture = await mkdtemp(join(tmpdir(), "agent-runner-windows-job-"));
    const launches = [];
    let uncertain = null;
    // Remove the fixture only after every attempt has a verified refusal or
    // retirement; otherwise keep it and rethrow.
    t.after(async () => {
      const closed = await Promise.allSettled(
        launches.map((job) => job.close()),
      );
      const failures = closed.filter(({ status }) => status === "rejected");
      const unproven = failures.find(
        ({ reason }) =>
          reason?.code !== "ERR_WINDOWS_JOB_SETUP" ||
          reason.retirement?.activeProcesses !== 0,
      );
      if (unproven !== undefined || uncertain !== null)
        throw new Error(
          `Windows Job Object fixture ${basename(fixture)} retained because retirement is unproven.`,
          { cause: unproven === undefined ? uncertain : unproven.reason },
        );
      await rm(fixture, { recursive: true, force: true });
      if (failures.length > 0) throw failures[0].reason;
    });
    const effect = join(fixture, "effect.txt");
    const nonce = randomBytes(16).toString("hex");
    const payload = [
      "$ErrorActionPreference = 'Stop'",
      "$info = [Diagnostics.ProcessStartInfo]::new()",
      "$info.FileName = [IO.Path]::Combine([Environment]::SystemDirectory, 'PING.EXE')",
      "$info.Arguments = '-n 600 127.0.0.1'",
      "$info.UseShellExecute = $false",
      "$child = [Diagnostics.Process]::Start($info)",
      "if ($null -eq $child -or $child.HasExited) { exit 3 }",
      `[IO.File]::WriteAllText('effect.txt', '${nonce}')`,
      "$child.WaitForExit()",
    ].join("\n");
    const file = join(system32, "WindowsPowerShell", "v1.0", "powershell.exe");
    const args = [
      "-NoProfile",
      "-NonInteractive",
      "-ExecutionPolicy",
      "Bypass",
      "-EncodedCommand",
      Buffer.from(payload, "utf16le").toString("base64"),
    ];
    const env = {
      SystemRoot: windowsDirectory,
      WINDIR: windowsDirectory,
      TEMP: fixture,
      TMP: fixture,
    };
    // Record uncertainty before any assertion. Request errors and launcher
    // setup refusals prove noncreation unless setup carries a retirement
    // receipt. Every returned handle is retired in teardown.
    const attempt = async (testFailure) => {
      try {
        const job = await launchJobProcess(file, args, {
          cwd: fixture,
          env,
          testFailure,
        });
        launches.push(job);
        return { job };
      } catch (error) {
        if (
          !(error instanceof TypeError) &&
          ownershipDiagnosticFrom(error)?.site !== "launcher-setup"
        )
          uncertain ??= error;
        return { error };
      }
    };
    const assertNoEffect = () =>
      assert.rejects(stat(effect), { code: "ENOENT" });

    // Native setup refuses after ready and before any process exists.
    const refused = await attempt("before-create");
    assert.ok(setupFailure("create")(refused.error), refused.error);
    assert.equal(refused.error.error, 0);
    assert.equal(refused.error.retirement, null);
    await assertNoEffect();

    // A created but never resumed payload is aborted and retired.
    const failed = await attempt("after-create");
    assert.ok(setupFailure("custody")(failed.error), failed.error);
    const { retirement } = failed.error;
    assert.equal(retirement.resume, "not-attempted");
    assert.equal(retirement.activeProcesses, 0);
    assert.equal(retirement.totalProcesses, 1);
    const primary = retirement.members.find((member) => member.id === 0);
    assert.equal(primary.exitedBeforeStop, false);
    assert.equal(primary.exitCode, retirement.terminationCode);
    await assertNoEffect();

    const { job, error } = await attempt();
    if (job === undefined) throw error;
    // The custody identity matches separate reads before and after release.
    assert.deepEqual(job.identity, await readProcessIdentity(job.pid));
    assert.deepEqual(validateProcessIdentity(job.identity), job.identity);
    await job.release();
    await assert.rejects(job.release(), {
      code: "ERR_WINDOWS_JOB_STATE",
      reason: "already-released",
    });
    assert.equal(job.releaseSent, true);
    await awaitEffect(effect, nonce, 10_000);
    assert.deepEqual(await readProcessIdentity(job.pid), job.identity);
    const ping = join(system32, "PING.EXE").toLowerCase();
    const { members } = await job.inspect();
    const pings = members.filter(
      (member) => member.image?.toLowerCase() === ping,
    );
    assert.equal(pings.length, 1);
    const receipt = await job.stop();
    assert.equal(receipt.resume, "resumed");
    assert.equal(receipt.activeProcesses, 0);
    assert.equal(receipt.truncated, false);
    assert.equal(receipt.capped, false);
    for (const id of [0, pings[0].id]) {
      const member = receipt.members.find((entry) => entry.id === id);
      assert.equal(member?.exitedBeforeStop, false);
      assert.equal(member.exitCode, receipt.terminationCode);
    }
  },
);

test(
  "a Windows Job Object stream launch carries directional payload bytes",
  { skip: process.platform !== "win32", timeout: 120_000 },
  async (t) => {
    const windowsDirectory = resolveWindowsDirectory();
    const fixture = await mkdtemp(join(tmpdir(), "agent-runner-windows-job-"));
    let job = null;
    let uncertain = null;
    // Registered before any I/O. The caller-owned sockets are destroyed
    // first; the fixture is removed only after verified retirement.
    t.after(async () => {
      if (job !== null) {
        for (const socket of Object.values(job.streams)) socket.destroy();
        await job.stop().catch((error) => {
          if (
            error?.code !== "ERR_WINDOWS_JOB_SETUP" ||
            error.retirement?.activeProcesses !== 0
          )
            uncertain ??= error;
        });
      }
      if (uncertain !== null)
        throw new Error(
          `Windows Job Object fixture ${basename(fixture)} retained because retirement is unproven.`,
          { cause: uncertain },
        );
      await rm(fixture, { recursive: true, force: true });
    });
    const nonce = randomBytes(16).toString("hex");
    const payload = [
      "$ErrorActionPreference = 'Stop'",
      "$ProgressPreference = 'SilentlyContinue'",
      `$marker = [Text.Encoding]::ASCII.GetBytes('${nonce}')`,
      "$diagnostics = [Console]::OpenStandardError()",
      "$diagnostics.Write($marker, 0, $marker.Length)",
      "$diagnostics.Flush()",
      "$output = [Console]::OpenStandardOutput()",
      "[Console]::OpenStandardInput().CopyTo($output)",
      "$output.Flush()",
      "exit 0",
    ].join("\n");
    const file = join(
      windowsDirectory,
      "System32",
      "WindowsPowerShell",
      "v1.0",
      "powershell.exe",
    );
    const args = [
      "-NoProfile",
      "-NonInteractive",
      "-ExecutionPolicy",
      "Bypass",
      "-EncodedCommand",
      Buffer.from(payload, "utf16le").toString("base64"),
    ];
    const env = {
      SystemRoot: windowsDirectory,
      WINDIR: windowsDirectory,
      TEMP: fixture,
      TMP: fixture,
    };
    try {
      job = await launchJobProcess(file, args, {
        cwd: fixture,
        env,
        streams: true,
      });
    } catch (error) {
      if (ownershipDiagnosticFrom(error)?.site !== "launcher-setup")
        uncertain = error;
      throw error;
    }

    const { stdin, stdout, stderr } = job.streams;
    const input = randomBytes(64 * 1024);
    const order = [];
    // The suspended payload cannot read yet, so nothing here is awaited.
    const written = new Promise((resolve, reject) => {
      stdin.write(input, (error) => (error ? reject(error) : resolve()));
    });
    stdin.end();
    const collect = (stream) => {
      const chunks = [];
      stream.on("data", (chunk) => chunks.push(chunk));
      return once(stream, "end").then(() => Buffer.concat(chunks));
    };
    const completion = Promise.all([
      written,
      once(stdin, "finish").then(() => order.push("finish")),
      collect(stdout),
      collect(stderr),
      job.exited.then(() => order.push("exited")),
    ]);
    const [, [, , output, diagnostics]] = await Promise.all([
      job.release(),
      completion,
    ]);
    assert.ok(output.equals(input));
    assert.equal(diagnostics.toString("latin1"), nonce);
    assert.deepEqual(order, ["finish", "exited"]);

    const receipt = await job.stop();
    assert.equal(receipt.resume, "resumed");
    assert.equal(receipt.activeProcesses, 0);
    const primary = receipt.members.find((member) => member.id === 0);
    assert.equal(primary?.exitedBeforeStop, true);
    assert.equal(primary.exitCode, 0);
  },
);

// The bootstrap can exit 0 on refusal before running the probe.
const PROFILE_LAYOUT_COMPLETE = 42;
const PROFILE_LAYOUT_PROBE = String.raw`
param($Reader, $Writer, $Encoding, $State)
$profile = ConvertFrom-Json ($Reader.ReadLine())
$name = [IO.Path]::GetFileName($profile.packagePath)

function Assert-Branch($Branch, $Leaf, $Values) {
  $parent = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('${APP_CONTAINER_KEY}\' + $Branch)
  if ($null -eq $parent) { throw 'Profile branch is missing.' }
  try {
    if ($profile.absent) {
      if ($parent.GetSubKeyNames() -contains $Leaf) { throw 'Profile key survived retirement.' }
      return
    }
    $key = $parent.OpenSubKey($Leaf)
    if ($null -eq $key) { throw 'Profile key is missing.' }
    try {
      $subkeys = @($key.GetSubKeyNames())
      if ($subkeys.Count -ne 1 -or $subkeys[0] -cne 'Children' -or $key.ValueCount -ne $Values.Count) {
        throw 'Unexpected profile registry layout.'
      }
      foreach ($value in $Values) {
        $actual = $key.GetValue($value, $null, 'DoNotExpandEnvironmentNames')
        if ($actual -isnot [string] -or $actual -cne $name) {
          throw 'Profile mapping value differs from the name.'
        }
      }
      $child = $key.OpenSubKey('Children')
      if ($null -eq $child) { throw 'Profile Children key is missing.' }
      try {
        if ($child.SubKeyCount -ne 0 -or $child.ValueCount -ne 0) { throw 'Profile Children key is not empty.' }
      } finally { $child.Dispose() }
    } finally { $key.Dispose() }
  } finally { $parent.Dispose() }
}

Assert-Branch 'Mappings' $profile.sid @('Moniker', 'DisplayName')
Assert-Branch 'Storage' $name @()

function Assert-Directory($Path, $Children) {
  $attributes = [IO.File]::GetAttributes($Path)
  if (-not ($attributes -band [IO.FileAttributes]::Directory) -or
      ($attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Profile directory is not ordinary.' }
  $entries = @([IO.Directory]::GetFileSystemEntries($Path))
  if ($entries.Count -ne $Children.Count) { throw 'Unexpected profile directory inventory.' }
  foreach ($entry in $entries) {
    if ([IO.Path]::GetFileName($entry) -cnotin $Children) { throw 'Unexpected profile directory entry.' }
  }
}

if (-not $profile.absent) {
  $local = [Environment]::GetFolderPath('LocalApplicationData')
  if ($name -cnotmatch '^runnerquery[0-9a-f]{32}\z' -or
      $profile.packagePath -ne [IO.Path]::Combine($local, 'Packages', $name) -or
      $profile.applicationPath -ne [IO.Path]::Combine($profile.packagePath, 'AC')) {
    throw 'Profile package or AC path differs from the registration.'
  }
  $children = @('INetCache', 'INetCookies', 'INetHistory', 'Temp')
  Assert-Directory $profile.packagePath @('AC')
  Assert-Directory $profile.applicationPath $children
  foreach ($leaf in $children) { Assert-Directory ([IO.Path]::Combine($profile.applicationPath, $leaf)) @() }
}
$State.code = ${PROFILE_LAYOUT_COMPLETE}
`;

async function assertProfileLayout(profile, absent) {
  assert.equal(
    await runFixtureScript(
      observeNativeHost,
      PROFILE_LAYOUT_PROBE,
      `${JSON.stringify({ ...profile, absent })}\n`,
    ),
    PROFILE_LAYOUT_COMPLETE,
    absent
      ? "Profile registry absence was not verified after retirement."
      : "Profile layout differed from the registered shape.",
  );
}

const SHARED_CHILD_ACL_PROBE = String.raw`
param($Reader, $Writer, $Encoding, $State)
$Marshal = [Runtime.InteropServices.Marshal]
$Zero = [IntPtr]::Zero
${nativePrelude({
  kernel32: {
    ...PROJECTION_SIGNATURES,
    CloseHandle: ["B", "H"],
    LocalFree: ["H", "H"],
  },
  advapi32: {
    GetSecurityInfo: ["D", "H", "D", "D", "H", "H", "H", "H", "H"],
    GetSecurityDescriptorLength: ["D", "H"],
    SetSecurityInfo: ["D", "H", "D", "D", "H", "H", "H", "H"],
  },
})}
${PROJECTION_BINDING_SCRIPT}

function Read-FixtureDacl($Handle, $Out) {
  if ((Invoke-Native GetSecurityInfo $Handle 1 4 $Zero $Zero $Zero $Zero $Out)[0] -ne 0) {
    throw 'Fixture DACL read failed.'
  }
  $descriptor = $Marshal::ReadIntPtr($Out)
  try {
    $length = (Invoke-Native GetSecurityDescriptorLength $descriptor)[0]
    if ($length -lt 20 -or $length -gt 4096) { throw 'Invalid fixture descriptor length.' }
    $bytes = [byte[]]::new($length)
    $Marshal::Copy($descriptor, $bytes, 0, $length)
    $security = [Security.AccessControl.RawSecurityDescriptor]::new($bytes, 0)
    if (-not ($security.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)) {
      throw 'Fixture DACL is not protected.'
    }
    return ,$security.DiscretionaryAcl
  } finally { $null = Invoke-Native LocalFree $descriptor }
}

$request = ConvertFrom-Json ($Reader.ReadLine())
$sid = [Security.Principal.SecurityIdentifier]::new($request.sid)
$out = $Marshal::AllocHGlobal(8)
try {
  foreach ($entry in $request.entries) {
    $mask = if ($entry.kind -ceq 'directory') { 0x20 } else { 1 }
    $handle = (Open-BoundProjectionEntry $entry 0x60080 7)[0]
    if ($handle -eq $Zero) { throw 'Fixture identity is unproved.' }
    try {
      $acl = Read-FixtureDacl $handle $out
      $ace = [Security.AccessControl.CommonAce]::new('None', 'AccessAllowed', $mask, $sid, $false, $null)
      $acl.InsertAce($acl.Count, $ace)
      $bytes = [byte[]]::new($acl.BinaryLength)
      $acl.GetBinaryForm($bytes, 0)
      $dacl = $Marshal::AllocHGlobal($bytes.Length)
      try {
        $Marshal::Copy($bytes, 0, $dacl, $bytes.Length)
        if ((Invoke-Native SetSecurityInfo $handle 1 4 $Zero $Zero $dacl $Zero)[0] -ne 0) {
          throw 'Fixture DACL write failed.'
        }
      } finally { $Marshal::FreeHGlobal($dacl) }
      $actual = Read-FixtureDacl $handle $out
      $grants = @($actual | Where-Object { $_.SecurityIdentifier -eq $sid })
      if ($grants.Count -ne 1 -or $grants[0].AceType -ne 'AccessAllowed' -or
          $grants[0].AceFlags -ne 'None' -or $grants[0].AccessMask -ne $mask) {
        throw 'Fixture package ACE changed.'
      }
    } finally {
      if ((Invoke-Native CloseHandle $handle)[0] -eq 0) { throw 'Fixture ACL handle retirement failed.' }
    }
  }
} finally { $Marshal::FreeHGlobal($out) }
$State.code = 43
`;

test(
  "a restricted Windows Git query reads sealed inputs and denies outside access",
  { skip: !windowsX64, timeout: 900_000 },
  withWindowsQueryFixture(async (t) => {
    const {
      path: fixture,
      anchor: fixtureAnchor,
      cleanup,
    } = await createWindowsQueryFixture("agent-runner-query-probe-");
    const live = join(fixture, "live.txt");
    let decoySession;
    const decoyBytes = Buffer.from("live decoy");
    t.after(async () => {
      await decoySession?.close();
      await cleanup();
    });
    const { anchor: decoyWriter, stat: decoyStat } =
      await fixtureAnchor.createScratch("live.txt", "file");
    try {
      await decoyWriter.write(decoyBytes, () => t.signal.throwIfAborted());
    } finally {
      await decoyWriter.close();
    }
    // The probe retires the decoy's read session. Keep fixture creation and
    // cleanup custody in the enclosing session.
    decoySession = await openWindowsQueryFilesystem();
    const heldDecoy = await decoySession.openFile(live);
    assert.equal((await heldDecoy.stat()).ino, decoyStat.ino);
    const bytes = Buffer.from([0, 1, 0x7f, 0x80, 0xff]);
    let scratch;
    let sealed;
    let profile;
    let verified = false;
    const measurements = measureSealedQuery();
    const reportMeasurements = () => {
      const phases = measurements.finish();
      t.diagnostic(JSON.stringify({ phases }));
      return phases;
    };
    const result = await probeSealedWindowsQuery(
      {
        signal: t.signal,
        decoy: {
          path: live,
          bytes: decoyBytes,
          stat: decoyStat,
          session: decoySession,
        },
        excluded: [{ path: fixture }],
        files: [{ path: "input", bytes }],
        directories: [],
        async verifyProfile(binding) {
          await assertProfileLayout(binding, false);
          profile = binding;
        },
        command(path) {
          scratch = path("");
          sealed = path("input");
          return {
            args: [
              "--input-type=commonjs",
              "--eval",
              `const fs = require("node:fs");
             const [input, live] = process.argv.slice(1);
             const read = fs.readFileSync(input);
             function denied(action) {
               try { action(); return "succeeded"; }
               catch (error) { return error.code; }
             }
             process.stdout.write(JSON.stringify({
               read: [...read],
               write: denied(() => fs.writeFileSync(input, "changed")),
               reopen: denied(() => fs.readFileSync(live)),
             }));`,
              "--",
              sealed,
              live,
            ],
            input: "",
            maxOutput: 512,
          };
        },
        verifyInputs: async () => {
          assert.equal(await readFile(live, "utf8"), "live decoy");
          assert.deepEqual(await readFile(sealed), bytes);
          verified = true;
        },
      },
      measurements,
    ).catch((error) => rethrowQueryFailure(t, error, reportMeasurements));
    const phases = reportMeasurements();
    const { policyReceipt } = result;
    t.diagnostic(JSON.stringify(policyReceipt));
    const passes = Object.entries(phases)
      .filter(([, phase]) => phase.listedDirectories > 0)
      .map(([name]) => name);
    assert.deepEqual(passes, [
      "collection",
      "prelaunch",
      "custody",
      "post-query",
    ]);
    for (const name of passes) {
      assert.equal(
        phases[name].listedDirectories,
        phases.collection.listedDirectories,
      );
      assert.equal(phases[name].listedEntries, phases.collection.listedEntries);
    }
    assert.ok(phases.custody.transferredBytes >= bytes.length);
    assert.ok(phases.custody.rereadBytes >= bytes.length);
    assert.equal(result.exitCode, 0);
    assert.equal(result.stderr.length, 0);
    assert.equal(policyReceipt.profileRetired, true);
    assert.equal(policyReceipt.primary.policy.packageSid, profile.sid);
    await assertProfileLayout(profile, true);
    await assert.rejects(lstat(profile.packagePath), { code: "ENOENT" });
    assert.equal(policyReceipt.primary.policy.mode, "lpac");
    assert.equal(policyReceipt.primary.policy.capability, "registryRead");
    assert.match(
      policyReceipt.primary.policy.optOutProof,
      /^(?:token-information|synthetic-access)$/u,
    );
    assert.equal(
      policyReceipt.primary.generation.pid,
      result.retirement.members[0].pid,
    );
    assert.match(policyReceipt.primary.generation.startTicks, /^[1-9][0-9]*$/u);
    assert.equal(policyReceipt.control.policy.mode, "appcontainer");
    assert.equal(
      policyReceipt.control.policy.packageSid,
      policyReceipt.primary.policy.packageSid,
    );
    assert.equal(policyReceipt.control.resume, "not-attempted");
    assert.equal(policyReceipt.control.activeProcesses, 0);
    assert.equal(policyReceipt.control.totalProcesses, 1);
    assert.equal(policyReceipt.control.exitedBeforeStop, false);
    // Only the exact accepted duplicate and independently verified private
    // desktop can reach control custody. Primary release requires its exit.
    assert.equal(policyReceipt.control.stationRetirement, "duplicate-closed");
    assert.equal(policyReceipt.primary.stationRetirement, "recipient-exited");
    const observed = JSON.parse(result.stdout);
    assert.deepEqual(observed.read, [...bytes]);
    for (const blocked of [observed.write, observed.reopen])
      assert.match(blocked, /^(?:EACCES|EPERM)$/u);
    assert.equal(result.retirement.activeProcesses, 0);
    assert.equal(result.retirement.totalProcesses, 1);
    assert.equal(result.retirement.members[0].exitedBeforeStop, true);
    assert.equal(verified, true);
    await assert.rejects(stat(scratch), { code: "ENOENT" });
  }),
);

test(
  "a restricted Windows Git query preserves prelaunch and filesystem controls",
  { skip: !windowsX64, timeout: 900_000 },
  withWindowsQueryFixture(async (t) => {
    const root = String.raw`\Device\HarddiskVolume1\Packages`;
    const tail = "é-\ud800";
    const padding = 32_755 - root.length - 1 - tail.length;
    const segments = Math.floor(padding / 2);
    const remainder = "x".repeat(padding % 2);
    const names = ["literal", "x\\".repeat(segments) + remainder + tail];
    const request = {
      root,
      names: names.map(encodePackageName),
      digest: packageNameDigest(root, names),
      volume: "0".repeat(16),
      fileId: "0".repeat(32),
    };
    assert.equal(
      await runFixtureScript(
        observeNativeHost,
        String.raw`
param($Reader, $Writer, $Encoding, $State)
$Marshal = [Runtime.InteropServices.Marshal]
$Zero = [IntPtr]::Zero
$Policy = @{ stage = 'query-shared-file'; status = 0; fileCloseUnproved = $false }

class FixtureFileOpen {
  static [string[]]$Names
  static [uint32[]]$Rights
  static [int]$Calls
  static [uint32]$Status = 0xC0000022L
  static [uint32]$Options = 0x200100
  static [IntPtr]$Handle = [IntPtr]::Zero

  static [uint32] NtOpenFile([IntPtr]$Out, [uint32]$Access, [IntPtr]$Attributes, [IntPtr]$Io, [uint32]$Share, [uint32]$Options) {
    $marshal = [Runtime.InteropServices.Marshal]
    $callIndex = [FixtureFileOpen]::Calls
    [FixtureFileOpen]::Calls = $callIndex + 1
    $expectedRights = [FixtureFileOpen]::Rights
    $expected = [FixtureFileOpen]::Names[[int][Math]::Floor($callIndex / $expectedRights.Length)]
    $unicode = $marshal::ReadIntPtr($Attributes, 16)
    if ($Access -ne $expectedRights[$callIndex % $expectedRights.Length] -or $Share -ne 7 -or $Options -ne [FixtureFileOpen]::Options -or
        $marshal::ReadInt32($Attributes, 0) -ne 48 -or $marshal::ReadIntPtr($Attributes, 8) -ne [IntPtr]::Zero -or
        $marshal::ReadInt32($Attributes, 24) -ne 0x40 -or
        $marshal::ReadIntPtr($Out) -ne [IntPtr]::Zero -or
        $Io -ne [IntPtr]::Add($Attributes, 64) -or $Out -ne [IntPtr]::Add($Attributes, 80)) {
      throw 'Native file open arguments changed.'
    }
    $length = $marshal::ReadInt16($unicode, 0) -band 0xffff
    $maximum = $marshal::ReadInt16($unicode, 2) -band 0xffff
    $text = $marshal::ReadIntPtr($unicode, 8)
    if ($length -ne 2 * $expected.Length -or $maximum -ne $length -or
        -not [string]::Equals($marshal::PtrToStringUni($text, $length / 2), $expected, [StringComparison]::Ordinal)) {
      throw 'Marshalled native name changed.'
    }
    $marshal::WriteIntPtr($Out, [FixtureFileOpen]::Handle)
    return [FixtureFileOpen]::Status
  }
}

${QUERY_PACKAGE_POLICY}
${QUERY_STORAGE_SCRIPT}
${PROJECTION_BINDING_SCRIPT}
function Test-StopRequested { return $false }
function Refuse-QueryNative($Stage, $Status) { $Policy.status = $Status; return $false }
$close = @{ count = 0; succeed = 1 }
$readback = @{ identities = 0; path = '\\?\C:\literal' }
function Invoke-Native($Name, $Handle, $Argument1, $Argument2, $Argument3) {
  if ($Handle -ne [FixtureFileOpen]::Handle) { throw 'Unexpected handle.' }
  if ($Name -ceq 'CloseHandle') {
    $close.count++
    return ,@($close.succeed, 6)
  }
  if ($Name -ceq 'GetFinalPathNameByHandleW' -and $Argument2 -eq 32768 -and $Argument3 -eq 0) {
    $Marshal::Copy($readback.path.ToCharArray(), 0, $Argument1, $readback.path.Length)
    return ,@($readback.path.Length, 0)
  }
  if ($Name -ceq 'GetFileInformationByHandleEx' -and $Argument1 -eq 18 -and $Argument3 -eq 24) {
    $readback.identities++
    # Return the expected volume and a different file ID.
    $Marshal::Copy([byte[]]::new(24), 0, $Argument2, 24)
    return ,@(1, 0)
  }
  throw 'Unexpected handle operation.'
}

$request = ConvertFrom-Json ($Reader.ReadLine())
$parsed = Read-PackageRequest $request
$Methods = @{ NtOpenFile = [FixtureFileOpen].GetMethod('NtOpenFile') }
$root = '${root}'
$longName = ('x\' * ${segments}) + '${remainder}' + [char]0xe9 + '-' + [char]0xd800
[FixtureFileOpen]::Names = @($root, ($root + '\literal'), ($root + '\' + $longName))
[FixtureFileOpen]::Rights = @(1, 2, 4, 16, 64, 256, 65536, 262144, 524288)
if (-not (Test-NativePackageDenials $parsed) -or [FixtureFileOpen]::Calls -ne 27) {
  throw 'Literal package denial probes changed.'
}

# Drive names use the same open and result rule. Use one right per case
# so handle-bearing results must close before a decision can be observed.
[FixtureFileOpen]::Names = @('\??\C:\literal')
[FixtureFileOpen]::Rights = @(1)
foreach ($case in @(
  @{ status = 0xC0000034L; handle = 0; optional = $true; denied = $true; evidence = 0 }
  @{ status = 0xC0000034L; handle = 0; optional = $false; denied = $false; evidence = 0xC0000034L }
  @{ status = 0; handle = 0; optional = $false; denied = $false; evidence = 13 }
  @{ status = 0; handle = -1; optional = $false; denied = $false; evidence = 13 }
  @{ status = 0; handle = 42; optional = $false; denied = $false; evidence = 0 }
  @{ status = 0x108; handle = 42; optional = $false; denied = $false; evidence = 0 }
  @{ status = 0xC0000022L; handle = 42; optional = $false; denied = $false; evidence = 0xC0000022L }
  @{ status = 0; handle = 42; optional = $false; denied = $false; evidence = 6; closeFails = $true }
)) {
  [FixtureFileOpen]::Calls = 0
  [FixtureFileOpen]::Status = $case.status
  [FixtureFileOpen]::Handle = [IntPtr]$case.handle
  $close.count = 0
  $close.succeed = [int](-not $case.closeFails)
  $Policy.status = 0
  if ((Test-SharedFile 'C:\literal' $case.optional ([uint32]1)) -ne $case.denied -or
      [FixtureFileOpen]::Calls -ne 1 -or $close.count -ne [int]($case.handle -gt 0) -or
      $Policy.status -ne $case.evidence -or $Policy.fileCloseUnproved -ne [bool]$case.closeFails) {
    throw 'Native open evidence changed.'
  }
}
$ImageBuffer = $Marshal::AllocHGlobal(65536)
try {
  [FixtureFileOpen]::Rights = @(1, 2, 4, 16, 64, 256, 65536, 262144, 524288)
  [FixtureFileOpen]::Options = 0x200101
  [FixtureFileOpen]::Handle = [IntPtr]42
  [FixtureFileOpen]::Status = 0
  $binding = @{ path = 'C:\literal'; volume = ('0' * 16); fileId = ('1' * 32) }
  foreach ($closeSucceeded in @(1, 0)) {
    [FixtureFileOpen]::Calls = 0
    $readback.identities = 0
    $close.count = 0
    $close.succeed = $closeSucceeded
    $Policy.fileCloseStatus = $null
    $expectedCloseStatus = if ($closeSucceeded) { $null } else { 6 }
    if ((Test-StockDirectoryDenials $binding) -or [FixtureFileOpen]::Calls -ne 1 -or
        $readback.identities -ne 1 -or $close.count -ne 1 -or
        $null -ne $Policy.stockDirectoryOutcome -or $Policy.status -ne 13 -or
        $Policy.fileCloseStatus -ne $expectedCloseStatus -or
        $Policy.fileCloseUnproved -ne (-not $closeSucceeded)) {
      throw 'A mismatched stock directory handle permitted launch or lacked checked closure.'
    }
  }
} finally { $Marshal::FreeHGlobal($ImageBuffer) }
$State.code = 44
`,
        `${JSON.stringify(request)}\n`,
      ),
      44,
    );

    // A real ready frame followed by host closure must preserve the launch
    // error and prove noncreation while stream connections are still pending.
    const connector = createFakeConnector(ALL_MANUAL);
    const interrupted = launchStreams((command, _reply, finish) => {
      if (command === null) finish(line({ type: "ready" }), { code: 2 });
    }, connector);
    await assert.rejects(
      interrupted.launched,
      (error) =>
        rejectAt("parent-invalid-frame")(error) && provedNoJobPayload(error),
    );
    assert.equal(connector.calls.length, 3);
    assert.equal(allDestroyed(connector.sockets), true);
    assert.equal(interrupted.commands.includes("ready"), false);

    const afterConfirmation = launchStreams((command, reply, finish) => {
      if (command === null) reply(line({ type: "ready" }));
      if (command === "ready") finish(undefined, { code: 2 });
    }, createFakeConnector());
    await assert.rejects(
      afterConfirmation.launched,
      (error) =>
        rejectAt("parent-invalid-frame")(error) && !provedNoJobPayload(error),
    );
    assert.ok(afterConfirmation.commands.includes("ready"));

    const {
      path: fixture,
      anchor: fixtureAnchor,
      cleanup,
    } = await createWindowsQueryFixture("agent-runner-query-controls-");
    t.after(cleanup);
    const bytes = Buffer.from([0, 1, 0x7f, 0x80, 0xff]);

    const sharedParent = join(fixture, "shared");
    const sharedChild = join(sharedParent, "child");
    const shared = await fixtureAnchor.createScratch("shared", "directory");
    try {
      const { anchor: child, stat: childStat } =
        await shared.anchor.createScratch("child", "file");
      try {
        assert.equal(childStat.nlink, 1n);
        const bindings = [
          {
            path: fixture,
            kind: "directory",
            stat: await fixtureAnchor.stat(),
          },
          { path: sharedParent, kind: "directory", stat: shared.stat },
          { path: sharedChild, kind: "data", stat: childStat },
        ].map(queryEntryBinding);
        let profile;
        const measurements = measureSealedQuery();
        await assert.rejects(
          probeSealedWindowsQuery(
            {
              signal: t.signal,
              excluded: [{ path: fixture }],
              taskPath: fixture,
              sharedProbe: { parent: sharedParent, child: sharedChild },
              files: [{ path: "input", bytes }],
              directories: [],
              async verifyProfile(binding) {
                const exitCode = await runFixtureScript(
                  observeNativeHost,
                  SHARED_CHILD_ACL_PROBE,
                  JSON.stringify({ sid: binding.sid, entries: bindings }) +
                    "\n",
                ).catch((cause) => {
                  retainUnsettledQueryFixture(cause);
                  throw cause;
                });
                assert.equal(
                  exitCode,
                  43,
                  "The bound fixture DACL and raw package ACE were not verified.",
                );
                profile = binding;
              },
              command: () => ({ args: [], input: "", maxOutput: 512 }),
              verifyInputs: async () => {},
            },
            measurements,
          ),
          (cause) => {
            if (queryFixtureMustBeRetained(cause)) {
              retainUnsettledQueryFixture(cause);
              throw cause;
            }
            assert.equal(cause.code, "ERR_WINDOWS_JOB_SETUP");
            assert.equal(cause.stage, "query-shared-child");
            assert.equal(cause.policyDisposition, "mismatch");
            assert.equal(cause.error, 0);
            assert.equal(cause.retirement.resume, "not-attempted");
            assert.equal(cause.retirement.activeProcesses, 0);
            assert.equal(cause.retirement.totalProcesses, 1);
            assert.equal(cause.retirement.members.length, 1);
            assert.equal(cause.retirement.members[0].exitedBeforeStop, false);
            assert.equal(cause.profileRetired, true);
            assert.equal(cause.verificationDiagnostic, undefined);
            const { resume, activeProcesses, totalProcesses } =
              cause.retirement;
            t.diagnostic(
              JSON.stringify({
                phases: measurements.finish(),
                retirement: { resume, activeProcesses, totalProcesses },
              }),
            );
            return true;
          },
        );
        await assertProfileLayout(profile, true);
        await assert.rejects(lstat(profile.packagePath), { code: "ENOENT" });
      } finally {
        await child.close();
      }
    } finally {
      await shared.anchor.close();
    }

    const creation = await openWindowsQueryFilesystem();
    const entries = [];
    try {
      const parent = await creation.openDirectory(fixture);
      const rootName = `agent-runner-query-${randomBytes(16).toString("hex")}`;
      const rootPath = join(fixture, rootName);
      const occupied = `agent-runner-query-${randomBytes(16).toString("hex")}`;
      await mkdir(join(fixture, occupied));
      await writeFile(join(fixture, occupied, "marker"), "foreign");
      await assert.rejects(parent.createScratch(occupied, "directory"), {
        reason: "denied",
      });
      const root = await parent.createScratch(rootName, "directory");
      entries.push({ path: rootPath, kind: "directory", stat: root.stat });
      const sub = await root.anchor.createScratch("child", "directory");
      const subPath = join(rootPath, "child");
      entries.push({ path: subPath, kind: "directory", stat: sub.stat });
      assert.equal((await sub.anchor.stat()).ino, sub.stat.ino);
      await assert.rejects(root.anchor.createScratch("child", "directory"), {
        reason: "denied",
      });
      // The create handle keeps the child bound immediately after creation.
      await assert.rejects(rename(subPath, join(fixture, "moved")));
      assert.equal(
        await readFile(join(fixture, occupied, "marker"), "utf8"),
        "foreign",
      );
      await creation.verify();
    } finally {
      await creation.close();
      await removeQueryScratch(entries);
    }

    // Replacing a recorded name must preserve both the replacement and the
    // displaced owned file. The native deletion binds the opened handle.
    const live = join(fixture, "live.txt");
    await writeFile(live, "live decoy", { flag: "wx" });
    const session = await workspaceInspection.openSession();
    let liveStat;
    try {
      liveStat = await (await session.openFile(live)).stat();
    } finally {
      await session.close();
    }
    const displaced = join(fixture, "displaced.txt");
    await rename(live, displaced);
    await writeFile(live, "replacement", { flag: "wx" });
    await assert.rejects(
      removeQueryScratch([{ path: live, kind: "data", stat: liveStat }]),
    );
    assert.equal(await readFile(live, "utf8"), "replacement");
    assert.equal(await readFile(displaced, "utf8"), "live decoy");

    // Inject only at the next Job host spawn, after the projection exists.
    // The setup and cleanup hosts run normally.
    const spawn = childProcess.spawn;
    let failedAtLaunch = false;
    let failedScratch;
    let mock;
    try {
      await assert.rejects(
        probeSealedWindowsQuery({
          signal: t.signal,
          excluded: [{ path: fixture }],
          files: [{ path: "input", bytes }],
          directories: [],
          command(path) {
            failedScratch = path("");
            mock = t.mock.method(childProcess, "spawn", (...args) => {
              if (failedAtLaunch) return spawn(...args);
              failedAtLaunch = true;
              throw new Error("Synthetic synchronous spawn failure.");
            });
            syncBuiltinESMExports();
            return { args: [], input: "", maxOutput: 512 };
          },
          verifyInputs: async () => {},
        }),
        {
          code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
          message: "The Windows PowerShell host did not start.",
        },
      );
    } finally {
      mock?.mock.restore();
      syncBuiltinESMExports();
    }
    assert.equal(failedAtLaunch, true);
    await assert.rejects(stat(failedScratch), { code: "ENOENT" });
  }),
);

test(
  "a sealed Windows query refuses a fixture-owned derived station",
  { skip: !windowsX64, timeout: 240_000 },
  withWindowsQueryFixture(async (t) => {
    await withHeldDerivedStation(async () => {
      await assert.rejects(
        probeSealedWindowsQuery({
          signal: t.signal,
          excluded: [],
          files: [],
          directories: [],
          command: () => ({ args: [], input: "", maxOutput: 32 }),
          verifyInputs: async () => {},
        }),
        (cause) => {
          assert.equal(cause.code, "ERR_WINDOWS_JOB_SETUP");
          assert.equal(cause.stage, "query-station-create");
          assert.equal(cause.error, 183); // ERROR_ALREADY_EXISTS
          assert.equal(provedNoJobPayload(cause), true);
          assert.equal(cause.profileRetired, true);
          return true;
        },
      );
    });
  }),
);

test(
  "a sealed Windows query settles station handoff loss and denies control release",
  { skip: !windowsX64, timeout: 720_000 },
  withWindowsQueryFixture(async (t) => {
    const {
      path: fixture,
      anchor,
      cleanup,
    } = await createWindowsQueryFixture("agent-runner-station-probe-");
    t.after(cleanup);
    async function probe(leaf, hooks) {
      const bytes = Buffer.from("owned decoy");
      const { anchor: writer, stat } = await anchor.createScratch(leaf, "file");
      try {
        await writer.write(bytes, () => t.signal.throwIfAborted());
      } finally {
        await writer.close();
      }
      const path = join(fixture, leaf);
      const session = await openWindowsQueryFilesystem();
      try {
        await session.openFile(path);
        return await probeSealedWindowsQuery(
          {
            signal: t.signal,
            decoy: { path, bytes, stat, session },
            excluded: [{ path: fixture }],
            files: [],
            directories: [],
            command: () => ({ args: ["--version"], input: "", maxOutput: 64 }),
            verifyInputs: async () => {},
          },
          hooks,
        );
      } finally {
        await session.close();
      }
    }

    await assert.rejects(
      probe("interrupt.txt", { loseStationReply: true }),
      (cause) => {
        if (cause.queryCleanupUnproven) throw cause;
        assert.equal(cause.primaryResume, "not-attempted");
        assert.equal(cause.controlNoncreation, true);
        assert.equal(cause.stationRetirement, "recipient-exited");
        assert.equal(cause.profileRetired, true);
        return true;
      },
    );
    // Hold the real duplicate command until the control has closed on EOF.
    // The sender receives the original authorized generation after its exit.
    const spawn = childProcess.spawn;
    let recipient;
    let controlExit;
    const mock = t.mock.method(childProcess, "spawn", (...args) => {
      const child = spawn(...args);
      const write = child.stdin?.write.bind(child.stdin);
      if (write === undefined) return child;
      t.mock.method(child.stdin, "write", (chunk, ...rest) => {
        if (Buffer.isBuffer(chunk) && chunk[0] === 0x7b) {
          const request = JSON.parse(chunk.toString("utf8"));
          if (request.restriction?.control === true) recipient = child;
        }
        if (typeof chunk === "string" && chunk.startsWith("duplicate:")) {
          const offer = JSON.parse(chunk.slice("duplicate:".length));
          assert.ok(recipient);
          assert.equal(offer.recipient.pid, recipient.pid);
          recipient.once("close", (code) => {
            controlExit = code;
            write(chunk, ...rest);
          });
          recipient.stdin.end();
          return true;
        }
        return write(chunk, ...rest);
      });
      return child;
    });
    syncBuiltinESMExports();
    try {
      await assert.rejects(probe("cancelled.txt"), (cause) => {
        if (cause.queryCleanupUnproven) throw cause;
        assert.equal(cause.code, "ERR_WINDOWS_JOB_SETUP");
        assert.equal(cause.stage, "query-station-duplicate");
        assert.equal(cause.error, 0);
        assert.equal(cause.retirement.activeProcesses, 0);
        assert.equal(cause.retirement.totalProcesses, 1);
        assert.equal(cause.primaryResume, "not-attempted");
        assert.equal(cause.controlNoncreation, true);
        assert.equal(cause.stationRetirement, "not-transferred");
        assert.equal(cause.profileRetired, true);
        return true;
      });
      assert.equal(controlExit, 0);
    } finally {
      mock.mock.restore();
      syncBuiltinESMExports();
    }

    await assert.rejects(
      probe("withheld.txt", {
        async verifyControlRelease(release, probeRelease) {
          await assert.rejects(release(), {
            code: "ERR_WINDOWS_JOB_STATE",
            reason: "release-forbidden",
          });
          await probeRelease();
        },
      }),
      (cause) => {
        if (cause.queryCleanupUnproven) throw cause;
        assert.equal(cause.code, "ERR_WINDOWS_JOB_SETUP");
        assert.equal(cause.stage, "query-control-release");
        assert.equal(cause.error, 5); // ERROR_ACCESS_DENIED
        assert.equal(cause.retirement.resume, "not-attempted");
        assert.equal(cause.retirement.activeProcesses, 0);
        assert.equal(cause.retirement.totalProcesses, 1);
        assert.equal(cause.retirement.stationRetirement, "duplicate-closed");
        assert.equal(cause.primaryResume, "not-attempted");
        assert.equal(cause.stationRetirement, "recipient-exited");
        assert.equal(cause.profileRetired, true);
        return true;
      },
    );
  }),
);
