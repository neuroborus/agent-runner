import assert from "node:assert/strict";
import { spawn as spawnChild } from "node:child_process";
import test from "node:test";

import {
  spawnFilesystemHost,
  startWindowsFilesystemHost,
} from "../../src/platform/windows/filesystem-host.js";
import {
  createFakeFilesystemHost,
  line,
  READY,
} from "./windows-filesystem-host.js";

const windowsX64 = process.platform === "win32" && process.arch === "x64";
const FRAME_LIMIT = 256 * 1024;
const REQUEST_LIMIT = 262_144;

const anchorFailure = (reason) => (error) =>
  error?.code === "ERR_WINDOWS_FILESYSTEM_ANCHOR" && error.reason === reason;

// Answers ready, then passes each request on.
const readyHost = (onRequest = () => {}, options) =>
  createFakeFilesystemHost((request, host) => {
    if (request === null) return host.reply(line(READY));
    onRequest(request, host);
  }, options);

test(
  "the Windows filesystem host refuses off Windows x64 before spawn",
  { skip: windowsX64 },
  async (t) => {
    const spawn = t.mock.fn(() => assert.fail("Unexpected spawn."));
    assert.throws(
      () => spawnFilesystemHost({ spawn }),
      anchorFailure("unavailable"),
    );
    await assert.rejects(
      startWindowsFilesystemHost({ spawn }),
      anchorFailure("unavailable"),
    );
    assert.equal(spawn.mock.callCount(), 0);
  },
);

test(
  "fake filesystem host refusals reject as host refusals",
  { skip: !windowsX64 },
  async () => {
    const refusal = (reason) => ({
      type: "refused",
      stage: "host",
      error: 0,
      reason,
    });
    for (const [frame, reason, failInput] of [
      [
        '{"type":"refused","stage":"host","error":0,"reason":"language-mode"}\r\n',
        "host",
        true,
      ],
      [line(refusal("architecture")), "host"],
      [line(refusal("build")), "host"],
      [line({ ...READY, build: 1 }), "host"],
      [line({ ...READY, build: "26300" }), "protocol"],
      [line({ type: "refused", stage: "host", reason: "build" }), "protocol"],
      [line({ ...refusal("build"), error: 5 }), "protocol", true],
    ]) {
      const fake = createFakeFilesystemHost((request, host) => {
        if (request !== null) return;
        if (failInput) host.failInput();
        host.reply(frame);
      });
      await assert.rejects(
        startWindowsFilesystemHost({ spawn: fake.spawn }),
        anchorFailure(reason),
      );
      assert.deepEqual(fake.requests, []);
    }

    const broken = createFakeFilesystemHost((_request, host) =>
      host.failInput(),
    );
    await assert.rejects(
      startWindowsFilesystemHost({
        spawn: broken.spawn,
        timeouts: { ready: 20 },
      }),
      anchorFailure("host"),
    );
    assert.equal(broken.killed, true);
  },
);

test(
  "fake filesystem host frames are validated against the pending close",
  { skip: !windowsX64 },
  async () => {
    for (const reply of [
      `\uFEFF${line({ id: 1, type: "closed" })}`,
      '{"id":1,"type":"closed","type":"closed"}\n',
      '{"id":1,"ID":1,"type":"closed"}\n',
      line({ id: 1, type: "closed", extra: null }),
      Buffer.alloc(FRAME_LIMIT + 1, 0x20),
      Buffer.from([0x7b, 0xff, 0x7d, 0x0a]),
      line({ type: "failed", reason: "protocol" }),
      line({ id: 2, type: "closed" }),
      line({ id: 1, type: "released" }),
    ]) {
      const fake = readyHost((_request, host) => host.reply(reply));
      const session = await startWindowsFilesystemHost({ spawn: fake.spawn });
      await assert.rejects(session.close(), (error) => {
        assert.equal(fake.killed, true);
        return anchorFailure("protocol")(error);
      });
      assert.deepEqual(await session.retired, { verified: true });
    }

    const bounded = readyHost((_request, host) => {
      const reply = line({ id: 1, type: "closed" });
      host.reply(" ".repeat(FRAME_LIMIT - (reply.length - 1)));
      host.reply(reply);
      host.exit();
    });
    const session = await startWindowsFilesystemHost({ spawn: bounded.spawn });
    await session.close();
    assert.deepEqual(await session.retired, { verified: true });

    for (const frame of [
      { type: "failed", reason: "protocol" },
      { type: "refused", reason: "unlisted" },
      { type: "refused", reason: "allowed", extra: null },
    ]) {
      const reserved = readyHost((request, host) => {
        host.reply(line({ id: request.id, ...frame }));
      });
      const opened = await startWindowsFilesystemHost({
        spawn: reserved.spawn,
      });
      await assert.rejects(
        opened.request(
          "close",
          {},
          {
            reply: frame.type,
            fields: Object.keys(frame).filter((key) => key !== "type"),
            refusals: ["allowed"],
          },
        ),
        anchorFailure("protocol"),
      );
      assert.equal(reserved.killed, true);
      assert.deepEqual(await opened.retired, { verified: true });
    }

    const refusal = readyHost((request, host) => {
      host.reply(
        line(
          request.id === 1
            ? { id: request.id, type: "refused", reason: "allowed" }
            : { id: request.id, type: "closed" },
        ),
      );
      if (request.id === 2) host.exit();
    });
    const opened = await startWindowsFilesystemHost({ spawn: refusal.spawn });
    await assert.rejects(
      opened.request(
        "close",
        {},
        {
          reply: "refused",
          fields: ["reason"],
          refusals: ["allowed"],
        },
      ),
      anchorFailure("allowed"),
    );
    await opened.close();
    assert.equal(refusal.killed, false);
  },
);

test(
  "fake filesystem host bounds ready, requests and aborts",
  { skip: !windowsX64 },
  async () => {
    const silent = createFakeFilesystemHost(() => {});
    await assert.rejects(
      startWindowsFilesystemHost({
        spawn: silent.spawn,
        timeouts: { ready: 20 },
      }),
      anchorFailure("timeout"),
    );
    assert.equal(silent.killed, true);

    const mute = readyHost();
    const session = await startWindowsFilesystemHost({
      spawn: mute.spawn,
      timeouts: { request: 20 },
    });
    await assert.rejects(
      session.request("close", {}, { reply: "closed" }),
      anchorFailure("timeout"),
    );
    assert.equal(mute.killed, true);
    await assert.rejects(
      session.request("close", {}, { reply: "closed" }),
      anchorFailure("closed"),
    );
    assert.equal(mute.requests.length, 1);
    assert.deepEqual(await session.retired, { verified: true });

    const broken = readyHost((_request, host) => host.failInput());
    const disconnected = await startWindowsFilesystemHost({
      spawn: broken.spawn,
    });
    await assert.rejects(
      disconnected.request("close", {}, { reply: "closed" }),
      anchorFailure("host"),
    );
    assert.equal(broken.killed, true);
    assert.deepEqual(await disconnected.retired, { verified: true });

    const controller = new AbortController();
    const reason = new Error("Synthetic abort.");
    const held = readyHost(() => controller.abort(reason));
    const aborted = await startWindowsFilesystemHost({
      spawn: held.spawn,
      signal: controller.signal,
    });
    await assert.rejects(
      aborted.request("close", {}, { reply: "closed" }),
      (error) => error === reason,
    );
    assert.equal(held.killed, true);
    assert.deepEqual(await aborted.retired, { verified: true });

    const spawning = new AbortController();
    const duringSpawn = readyHost();
    await assert.rejects(
      startWindowsFilesystemHost({
        spawn: (...args) => {
          spawning.abort(reason);
          return duringSpawn.spawn(...args);
        },
        signal: spawning.signal,
      }),
      (error) => error === reason,
    );
    assert.equal(duringSpawn.killed, true);
    assert.deepEqual(duringSpawn.requests, []);
  },
);

test(
  "fake filesystem host close is shared and bounded",
  { skip: !windowsX64 },
  async () => {
    const fake = readyHost((request, host) => {
      host.reply(line({ id: request.id, type: "closed" }));
      host.exit(0);
    });
    const session = await startWindowsFilesystemHost({ spawn: fake.spawn });
    const closing = session.close();
    assert.equal(session.close(), closing);
    await assert.rejects(
      session.request("close", {}, { reply: "closed" }),
      anchorFailure("closed"),
    );
    await closing;
    assert.deepEqual(fake.requests, [{ id: 1, type: "close" }]);
    assert.equal(fake.killed, false);
    assert.deepEqual(await session.retired, { verified: true });

    const exiting = readyHost((_request, host) => host.exit(0));
    const exited = await startWindowsFilesystemHost({ spawn: exiting.spawn });
    await exited.close();
    assert.deepEqual(await exited.retired, { verified: true });

    // Exiting can only settle close if it is already the queue head.
    const early = readyHost((request, host) => {
      if (request.id === 1) host.exit(0);
    });
    const pending = await startWindowsFilesystemHost({ spawn: early.spawn });
    const unanswered = pending.request("close", {}, { reply: "closed" });
    await Promise.all([
      assert.rejects(unanswered, anchorFailure("host")),
      assert.rejects(pending.close(), anchorFailure("host")),
    ]);
    assert.deepEqual(await pending.retired, { verified: true });

    const fifo = readyHost((request, host) => {
      if (request.id === 2) {
        host.reply(line({ id: 1, type: "closed" }));
        host.reply(line({ id: 2, type: "closed" }));
        host.exit(0);
      }
    });
    const queued = await startWindowsFilesystemHost({ spawn: fifo.spawn });
    const first = queued.request("close", {}, { reply: "closed" });
    const last = queued.close();
    assert.deepEqual(await first, { id: 1, type: "closed" });
    await last;
    assert.deepEqual(await queued.retired, { verified: true });

    // A close acknowledgement leaves the exchange live until retirement.
    for (const failure of ["abort", "protocol", "host"]) {
      const controller = new AbortController();
      const reason = new Error("Synthetic abort after closed.");
      const acknowledged = readyHost((request, host) => {
        host.reply(line({ id: request.id, type: "closed" }));
        queueMicrotask(() => {
          if (failure === "abort") controller.abort(reason);
          else if (failure === "host") {
            host.failInput();
            host.exit();
          } else host.reply(line({ id: request.id, type: "closed" }));
        });
      });
      const retiring = await startWindowsFilesystemHost({
        signal: controller.signal,
        spawn: acknowledged.spawn,
      });
      await assert.rejects(
        retiring.close(),
        failure === "abort"
          ? (error) => error === reason
          : anchorFailure(failure),
      );
      assert.equal(acknowledged.killed, true);
      assert.deepEqual(await retiring.retired, { verified: true });
    }

    const delayed = readyHost(() => {}, {
      afterKillExit: (host) =>
        host.reply(line({ type: "failed", reason: "protocol" })),
    });
    const draining = await startWindowsFilesystemHost({
      spawn: delayed.spawn,
      timeouts: { close: 20 },
    });
    await assert.rejects(draining.close(), anchorFailure("protocol"));
    assert.equal(delayed.killed, true);
    assert.deepEqual(await draining.retired, { verified: true });

    const stuck = readyHost(
      (request, host) => host.reply(line({ id: request.id, type: "closed" })),
      { exitOnKill: false },
    );
    const unverified = await startWindowsFilesystemHost({
      spawn: stuck.spawn,
      timeouts: { close: 20, kill: 20 },
    });
    await assert.rejects(unverified.close(), anchorFailure("retirement"));
    assert.equal(stuck.killed, true);
    assert.deepEqual(await unverified.retired, { verified: false });
  },
);

test(
  "the Windows filesystem host reports ready for build 26300 and retires on close",
  { skip: !windowsX64 },
  async () => {
    let host;
    try {
      const session = await startWindowsFilesystemHost({
        spawn: (...args) => {
          host = observeNativeHost(spawnChild(...args));
          return host.child;
        },
      });
      assert.equal(session.build, 26300);
      await session.close();
      assert.deepEqual(await session.retired, { verified: true });
      assert.equal(
        await within(host.closed, 5_000, "Native host streams did not close."),
        0,
      );
    } finally {
      await host?.ensureClosed();
    }
  },
);

test(
  "aborting the Windows filesystem host before ready verifies its exit",
  { skip: !windowsX64 },
  async () => {
    let host;
    const controller = new AbortController();
    const reason = new Error("Synthetic abort.");
    try {
      const started = startWindowsFilesystemHost({
        signal: controller.signal,
        spawn: (...args) => {
          host = observeNativeHost(spawnChild(...args));
          return host.child;
        },
      });
      controller.abort(reason);
      await assert.rejects(started, (error) => error === reason);
      assert.ok(host.child.pid > 0);
      await within(host.closed, 5_000, "Aborted host exit was not verified.");
    } finally {
      await host?.ensureClosed();
    }
  },
);

async function within(promise, milliseconds, message) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(message)), milliseconds);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function observeNativeHost(child) {
  let finished = false;
  const closed = new Promise((resolve) => {
    child.once("close", (code) => {
      finished = true;
      resolve(code);
    });
  });
  // Keep the close listener in place even when spawn itself fails.
  child.on("error", () => {});
  return {
    child,
    closed,
    async ensureClosed() {
      if (finished) return;
      if (child.exitCode === null && child.signalCode === null) {
        try {
          child.kill();
        } catch {}
      }
      try {
        await within(
          closed,
          5_000,
          `Native host retirement was not verified (PID ${child.pid ?? "unknown"}).`,
        );
      } catch (error) {
        // Release the test's references so an unverified child cannot keep
        // the suite alive. The timeout remains a retirement failure.
        child.stdin?.destroy();
        child.stdout?.destroy();
        child.unref();
        throw error;
      }
    },
  };
}

// Keep stdin open for the oversize probes so EOF cannot explain the refusal.
async function exchangeRaw(input, eof = false) {
  const host = observeNativeHost(spawnFilesystemHost());
  const { child } = host;
  try {
    const greeting = Promise.withResolvers();
    let output = Buffer.alloc(0);
    let overflow = false;
    let readFailure;
    child.stdout.once("error", (error) => {
      readFailure = error;
      greeting.reject(error);
    });
    host.closed.then(() =>
      greeting.reject(new Error("Host exited before ready.")),
    );
    child.stdout.on("data", (chunk) => {
      if (output.length + chunk.length > 1024) {
        overflow = true;
        greeting.reject(new Error("Excess native host output."));
        return;
      }
      output = Buffer.concat([output, chunk]);
      const newline = output.indexOf(0x0a);
      if (newline !== -1)
        greeting.resolve(output.subarray(0, newline + 1).toString("utf8"));
    });
    assert.equal(
      await within(
        greeting.promise,
        10_000,
        "Native host did not report ready.",
      ),
      line(READY),
    );
    if (eof) child.stdin.end(input);
    else child.stdin.write(input);
    const code = await within(
      host.closed,
      10_000,
      "Native host did not exit after input.",
    );
    if (readFailure) throw readFailure;
    assert.equal(overflow, false, "Excess native host output.");
    return { output: output.toString("utf8"), code };
  } finally {
    await host.ensureClosed();
  }
}

test(
  "the Windows filesystem host refuses malformed and oversized requests before acting",
  { skip: !windowsX64 },
  async () => {
    const inputs = [
      // Never followed by an LF; stdin stays open.
      Buffer.alloc(REQUEST_LIMIT + 1, 0x61),
      "a".repeat(REQUEST_LIMIT - 8) + "é€😀",
      Buffer.from([0x7b, 0xff, 0x7d, 0x0a]),
      '{"id":1,"type":"close"}\r\n',
      "[]\n",
      "1\n",
      '{"id":1,"type":"close",}\n',
      '{"id":1 "type":"close"}\n',
      '{"id":1,"type":"close"} x\n',
      "{'id':1,'type':'close'}\n",
      '{"id":1,"type":"clo\u0001se"}\n',
      '{"id":1.0,"type":"close"}\n',
      '{"id":1,"id":1,"type":"close"}\n',
      '{"id":1,"ID":1,"type":"close"}\n',
      '{"id":1,"\\u0069d":1,"type":"close"}\n',
      '{"ID":1,"type":"close"}\n',
      '{"id":1,"type":"close","extra":null}\n',
      '{"id":1,"type":"unknown"}\n',
      '{"id":2,"type":"close"}\n',
    ];
    for (let offset = 0; offset < inputs.length; offset += 4) {
      // Join each batch even if one host fails. A failed batch spawns no more
      // children, and each child gets its own bounded retirement cleanup.
      const results = await Promise.allSettled(
        inputs.slice(offset, offset + 4).map(async (input, index) => {
          assert.deepEqual(
            await exchangeRaw(input),
            {
              output: `${line(READY)}${line({ type: "failed", reason: "protocol" })}`,
              code: 2,
            },
            `input ${offset + index}`,
          );
        }),
      );
      const failures = results
        .filter((result) => result.status === "rejected")
        .map((result) => result.reason);
      if (failures.length > 0)
        throw new AggregateError(failures, "Native request cases failed.");
    }
    const close = line({ id: 1, type: "close" });
    assert.deepEqual(
      await exchangeRaw(" ".repeat(REQUEST_LIMIT - (close.length - 1)) + close),
      { output: `${line(READY)}${line({ id: 1, type: "closed" })}`, code: 0 },
    );
    assert.deepEqual(await exchangeRaw("", true), {
      output: line(READY),
      code: 0,
    });
    assert.deepEqual(await exchangeRaw("{}", true), {
      output: `${line(READY)}${line({ type: "failed", reason: "protocol" })}`,
      code: 2,
    });
  },
);
