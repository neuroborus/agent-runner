import assert from "node:assert/strict";
import { spawn as spawnChild } from "node:child_process";
import {
  appendFileSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { win32 } from "node:path";
import test from "node:test";

import {
  assertComponent,
  decodeObservation,
  openWindowsFilesystem,
  parseAnchorPath,
} from "../../src/platform/windows/filesystem.js";
import {
  LISTING_LIMIT,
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
async function exchangeRaw(
  input,
  eof = false,
  host = observeNativeHost(spawnFilesystemHost()),
) {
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

test("Windows anchor components share one grammar", () => {
  for (const component of [
    "notes.txt",
    "a.b.c",
    "CONSOLE",
    "COM0",
    ".profile",
    "x".repeat(255),
  ])
    assert.doesNotThrow(() => assertComponent(component), component);
  for (const component of [
    "",
    "x".repeat(256),
    ".",
    "..",
    ...'\\/:*?"<>|'.split("").map((character) => `a${character}b`),
    "a\u0000b",
    "a\u001fb",
    "x.",
    "x ",
    "con",
    "NUL.txt",
    "aux .log",
    "COM1",
    "lpt9",
    "COM\u00b9",
    "LPT\u00b3.txt",
    1,
  ])
    assert.throws(
      () => assertComponent(component),
      anchorFailure("path"),
      JSON.stringify(component),
    );
  assert.deepEqual(parseAnchorPath("c:\\"), { drive: "C", components: [] });
  assert.deepEqual(parseAnchorPath("D:\\work\\notes.txt"), {
    drive: "D",
    components: ["work", "notes.txt"],
  });
  for (const path of [
    "\\\\?\\C:\\work",
    "\\\\.\\C:\\work",
    "\\\\server\\share\\work",
    "C:work",
    "C:",
    "C:/work",
    "C:\\work\\",
    "C:\\work\\\\notes.txt",
    "C:\\work.\\notes.txt",
    "C:\\notes.txt:stream",
    "C:\\CON\\notes.txt",
  ])
    assert.throws(() => parseAnchorPath(path), anchorFailure("path"), path);
});

const OBSERVATION = Object.freeze({
  kind: "file",
  volume: "ffffffffffffffff",
  fileId: "ffffffffffffffff0000000000000001",
  links: "1",
  size: "9007199254740993",
  creationTime: "116444736000000001",
  lastWriteTime: "116444736000000000",
  changeTime: "116444736000000000",
  attributes: 32,
});

test("Windows anchor observations decode native evidence losslessly", () => {
  const stats = decodeObservation(OBSERVATION);
  assert.equal(stats.ino, 0xffffffffffffffff0000000000000001n);
  assert.equal(stats.dev, 0xffffffffffffffffn);
  assert.equal(stats.size, 9007199254740993n);
  assert.equal(stats.nlink, 1n);
  assert.equal(stats.birthtimeNs, 100n);
  assert.equal(stats.mtimeNs, 0n);
  assert.deepEqual(
    [stats.isDirectory(), stats.isFile(), stats.isReparsePoint()],
    [false, true, false],
  );
  assert.ok(Object.isFrozen(stats));
  assert.equal(
    decodeObservation({ ...OBSERVATION, size: "9223372036854775807" }).size,
    9223372036854775807n,
  );
  for (const change of [
    { size: "9223372036854775808" },
    { size: "01" },
    { size: "+1" },
    { changeTime: "-1" },
    { lastWriteTime: "1e3" },
    { size: 1 },
    { links: "4294967296" },
    { attributes: 4294967296 },
    { volume: "FFFFFFFFFFFFFFFF" },
    { kind: "link" },
    { extra: null },
  ])
    assert.throws(
      () => decodeObservation({ ...OBSERVATION, ...change }),
      anchorFailure("protocol"),
      JSON.stringify(change),
    );
});

test(
  "fake filesystem host decodes replies before settling them",
  { skip: !windowsX64 },
  async () => {
    const fake = readyHost((request, host) => {
      if (request.id !== 2) return;
      host.reply(
        line({
          id: 1,
          type: "stat",
          observation: { ...OBSERVATION, size: "01" },
        }) + line({ id: 2, type: "stat", observation: OBSERVATION }),
      );
    });
    const session = await startWindowsFilesystemHost({ spawn: fake.spawn });
    const expectation = {
      reply: "stat",
      fields: ["observation"],
      refusals: [],
      decode: ({ observation }) => decodeObservation(observation),
    };
    assert.throws(
      () =>
        session.request("stat", { anchor: 1 }, { ...expectation, decode: 1 }),
      TypeError,
    );
    await Promise.all([
      assert.rejects(
        session.request("stat", { anchor: 1 }, expectation),
        anchorFailure("protocol"),
      ),
      assert.rejects(
        session.request("stat", { anchor: 1 }, expectation),
        anchorFailure("protocol"),
      ),
    ]);
    assert.equal(fake.killed, true);
    assert.deepEqual(await session.retired, { verified: true });

    // A decoder that aborts settles nothing after the abort.
    const controller = new AbortController();
    const reason = new Error("Synthetic abort in decode.");
    const aborting = readyHost((request, host) => {
      if (request.id === 2)
        host.reply(line({ id: 1, type: "stat", observation: OBSERVATION }));
    });
    const aborted = await startWindowsFilesystemHost({
      signal: controller.signal,
      spawn: aborting.spawn,
    });
    const abortingExpectation = {
      ...expectation,
      decode: () => controller.abort(reason),
    };
    await Promise.all([
      assert.rejects(
        aborted.request("stat", { anchor: 1 }, abortingExpectation),
        (error) => error === reason,
      ),
      assert.rejects(
        aborted.request("stat", { anchor: 1 }, abortingExpectation),
        (error) => error === reason,
      ),
    ]);
    assert.equal(aborting.killed, true);
    assert.deepEqual(await aborted.retired, { verified: true });
  },
);

test(
  "fake filesystem anchors refuse oversized and closed calls locally",
  { skip: !windowsX64 },
  async () => {
    const fake = readyHost((request, host) => {
      if (request.type === "close") {
        host.reply(line({ id: request.id, type: "closed" }));
        return host.exit(0);
      }
      host.reply(
        line({
          id: request.id,
          type: "anchor",
          anchor: 1,
          observation: { ...OBSERVATION, kind: "directory", attributes: 16 },
        }),
      );
    });
    const filesystem = await openWindowsFilesystem({ spawn: fake.spawn });
    // Each further 255-character component adds 258 bytes with its quotes
    // and comma; the last one fills the payload to the exact limit.
    const components = Array(1015).fill("a".repeat(255));
    const payload = (list) =>
      Buffer.byteLength(
        JSON.stringify({
          id: 1,
          type: "open",
          kind: "directory",
          drive: "C",
          components: list,
        }),
      );
    const last = "a".repeat(REQUEST_LIMIT - payload(components) - 3);
    assert.equal(payload([...components, last]), REQUEST_LIMIT);
    const path = (tail) => `C:\\${[...components, tail].join("\\")}`;

    await assert.rejects(
      filesystem.openDirectory(path(`${last}a`)),
      anchorFailure("path"),
    );
    assert.deepEqual(fake.requests, []);
    const anchor = await filesystem.openDirectory(path(last));
    assert.equal(fake.requests[0].id, 1);
    assert.equal(
      Buffer.byteLength(JSON.stringify(fake.requests[0])),
      REQUEST_LIMIT,
    );

    const closing = filesystem.close();
    assert.equal(filesystem.close(), closing);
    await assert.rejects(anchor.metadata("x."), anchorFailure("closed"));
    await assert.rejects(
      filesystem.openDirectory("C:\\x."),
      anchorFailure("closed"),
    );
    const released = anchor.close();
    assert.equal(anchor.close(), released);
    await assert.rejects(released, anchorFailure("closed"));
    await closing;
    assert.deepEqual(
      fake.requests.map(({ type }) => type),
      ["open", "close"],
    );
    assert.deepEqual(await filesystem.retired, { verified: true });
  },
);

test(
  "fake filesystem listings decode bounded pages",
  { skip: !windowsX64 },
  async () => {
    const directory = { ...OBSERVATION, kind: "directory", attributes: 16 };
    const file = (name) => ({ name, kind: "file", fileId: OBSERVATION.fileId });
    const page = (overrides) => ({
      type: "page",
      cursor: 9,
      entries: [],
      observation: directory,
      ...overrides,
    });
    const more = (entries) => page({ entries, observation: null });
    async function withListingHost(onList, run) {
      const fake = readyHost((request, host) => {
        const reply = (fields) =>
          host.reply(line({ id: request.id, ...fields }));
        switch (request.type) {
          case "open":
            return reply({
              type: "anchor",
              anchor: request.id,
              observation: directory,
            });
          case "stat":
            return reply({ type: "stat", observation: directory });
          case "release":
            return reply({ type: "released" });
          case "close":
            reply({ type: "closed" });
            return host.exit(0);
          default:
            return onList(request, reply);
        }
      });
      const filesystem = await openWindowsFilesystem({ spawn: fake.spawn });
      try {
        await run(await filesystem.openDirectory("C:\\"), fake, filesystem);
      } finally {
        await filesystem.close();
        assert.deepEqual(await filesystem.retired, { verified: true });
      }
    }

    const names = ["\ud800", "trailing.", ".claude", ".CLAUDE"];
    const pages = [
      more(names.slice(0, 2).map(file)),
      more(names.slice(2).map(file)),
      page(),
    ];
    await withListingHost(
      (_, reply) => reply(pages.shift()),
      async (anchor, fake) => {
        const listing = await anchor.list();
        assert.equal(listing.stats.isDirectory(), true);
        assert.deepEqual(
          listing.entries,
          names.map((name) => ({
            name,
            admissible: name !== "trailing.",
            kind: "file",
            ino: 0xffffffffffffffff0000000000000001n,
          })),
        );
        assert.ok(Object.isFrozen(listing));
        assert.ok(Object.isFrozen(listing.entries));
        assert.ok(listing.entries.every(Object.isFrozen));
        assert.deepEqual(fake.requests.slice(1), [
          { id: 2, type: "list", anchor: 1 },
          { id: 3, type: "list-next", cursor: 9 },
          { id: 4, type: "list-next", cursor: 9 },
        ]);
        await anchor.close();
        await assert.rejects(anchor.list(), anchorFailure("closed"));
        assert.equal(fake.requests.length, 5);
      },
    );

    for (const [label, replies, reason] of [
      [
        "ordinal duplicate",
        [more([file("x")]), page({ entries: [file("x")] })],
        "changed",
      ],
      ["changed cursor", [more([file("x")]), page({ cursor: 10 })], "protocol"],
      ["fractional cursor", [page({ cursor: 1.5 })], "protocol"],
      ["negative cursor", [page({ cursor: -1 })], "protocol"],
      ["empty nonterminal page", [more([])], "protocol"],
      ["non-array entries", [page({ entries: {} })], "protocol"],
      ["extra reply field", [page({ extra: null })], "protocol"],
      ["file observation", [page({ observation: OBSERVATION })], "protocol"],
      ...[
        file(""),
        file("."),
        file(".."),
        file("x".repeat(256)),
        { ...file("x"), kind: "link" },
        { ...file("x"), fileId: OBSERVATION.fileId.toUpperCase() },
        { ...file("x"), extra: null },
        { name: "x", kind: "file" },
      ].map((entry) => [
        "invalid entry",
        [page({ entries: [entry] })],
        "protocol",
      ]),
      ...["changed", "limit"].map((reason) => [
        "host refusal",
        [more([file("x")]), { type: "refused", reason }],
        reason,
      ]),
    ]) {
      const requestCount = 1 + replies.length;
      await withListingHost(
        (_, reply) => reply(replies.shift()),
        async (anchor, fake) => {
          await assert.rejects(anchor.list(), anchorFailure(reason), label);
          assert.equal(replies.length, 0, label);
          assert.equal(fake.requests.length, requestCount, label);
          assert.equal(fake.killed, reason === "protocol", label);
          if (reason !== "protocol")
            assert.equal((await anchor.stat()).isDirectory(), true);
        },
      );
    }

    let sent = 0;
    await withListingHost(
      (_, reply) => {
        const length = Math.min(2_500, LISTING_LIMIT + 1 - sent);
        const entries = Array.from({ length }, () => file(String(sent++)));
        reply(sent <= LISTING_LIMIT ? more(entries) : page({ entries }));
      },
      async (anchor, fake) => {
        await assert.rejects(anchor.list(), anchorFailure("protocol"));
        assert.equal(sent, LISTING_LIMIT + 1);
        assert.equal(fake.killed, true);
      },
    );

    const firstPage = Promise.withResolvers();
    await withListingHost(
      (_, reply) => firstPage.resolve(() => reply(more([file("x")]))),
      async (anchor, fake, filesystem) => {
        const sibling = await filesystem.openDirectory("C:\\sibling");
        const pending = assert.rejects(anchor.list(), anchorFailure("closed"));
        const sendPage = await firstPage.promise;
        const closing = anchor.close();
        sendPage();
        await Promise.all([pending, closing]);
        assert.equal((await sibling.stat()).isDirectory(), true);
        assert.deepEqual(
          fake.requests.slice(2).map(({ type }) => type),
          ["list", "release", "stat"],
        );
      },
    );
  },
);

const renameRefused = (error) =>
  ["EACCES", "EBUSY", "EPERM"].includes(error?.code);

// Removes the fixture only after every spawned host's retirement is
// verified, including hosts whose startup rejected; otherwise it is kept and
// reported.
async function withAnchorFixture(t, run) {
  const root = mkdtempSync(
    win32.join(realpathSync.native(tmpdir()), "agent-runner-anchors-"),
  );
  const hosts = [];
  const sessions = [];
  const observe = (child) => {
    const host = observeNativeHost(child);
    hosts.push(host);
    return host;
  };
  const start = async ({ beforeRequest, ...options } = {}) => {
    const filesystem = await openWindowsFilesystem({
      ...options,
      spawn: (...args) => {
        const { child } = observe(spawnChild(...args));
        if (beforeRequest) {
          const write = child.stdin.write.bind(child.stdin);
          let bootstrap = true;
          child.stdin.write = (chunk, ...args) => {
            if (bootstrap) bootstrap = false;
            else beforeRequest(JSON.parse(chunk).type);
            return write(chunk, ...args);
          };
        }
        return child;
      },
    });
    sessions.push(filesystem);
    return filesystem;
  };
  let completed = false;
  try {
    await run({
      root,
      path: (...names) => win32.join(root, ...names),
      start,
      raw: (input) => exchangeRaw(input, false, observe(spawnFilesystemHost())),
    });
    completed = true;
  } finally {
    let verified = true;
    for (const filesystem of sessions) {
      await filesystem.close().catch(() => {});
      if (!(await filesystem.retired).verified) verified = false;
    }
    for (const host of hosts) {
      try {
        await host.ensureClosed();
      } catch {
        verified = false;
      }
    }
    if (verified)
      rmSync(win32.toNamespacedPath(root), { recursive: true, force: true });
    else {
      t.diagnostic(`Retained fixture with unverified retirement: ${root}`);
      if (completed) assert.fail("Host retirement was not verified.");
    }
  }
}

test(
  "Windows anchors allow the root and descendants",
  { skip: !windowsX64 },
  (t) =>
    withAnchorFixture(t, async ({ root, path, start }) => {
      mkdirSync(path("nested"));
      writeFileSync(path("nested", "notes.txt"), "notes");
      const filesystem = await start();
      const drive = await filesystem.openDirectory(root.slice(0, 3));
      const base = await filesystem.openDirectory(root);
      const nested = await base.openDirectory("nested");
      const byName = await nested.openFile("notes.txt");
      const byPath = await filesystem.openFile(path("nested", "notes.txt"));
      const [driveStats, baseStats, nestedStats, nameStats, pathStats] =
        await Promise.all(
          [drive, base, nested, byName, byPath].map((anchor) => anchor.stat()),
        );
      for (const stats of [driveStats, baseStats, nestedStats])
        assert.equal(stats.isDirectory(), true);
      assert.notEqual(baseStats.ino, nestedStats.ino);
      assert.deepEqual(
        [nameStats.isFile(), nameStats.isReparsePoint(), nameStats.nlink],
        [true, false, 1n],
      );
      assert.equal(nameStats.size, 5n);
      assert.equal(pathStats.dev, nameStats.dev);
      assert.equal(pathStats.ino, nameStats.ino);
      assert.equal(await nested.metadata("missing.txt"), null);
      await filesystem.verify();
    }),
);

test("Windows anchor requests settle in order", { skip: !windowsX64 }, (t) =>
  withAnchorFixture(t, async ({ root, path, start }) => {
    mkdirSync(path("nested"));
    writeFileSync(path("notes.txt"), "notes");
    const filesystem = await start();
    const base = await filesystem.openDirectory(root);
    const nested = await base.openDirectory("nested");
    const [baseStats, nestedStats, metadata, file] = await Promise.all([
      base.stat(),
      nested.stat(),
      base.metadata("notes.txt"),
      base.openFile("notes.txt"),
    ]);
    assert.equal(baseStats.isDirectory(), true);
    assert.equal(nestedStats.isDirectory(), true);
    assert.notEqual(baseStats.ino, nestedStats.ino);
    assert.equal(metadata.isFile(), true);
    assert.equal((await file.stat()).ino, metadata.ino);
  }),
);

test("Windows anchors refuse aliases", { skip: !windowsX64 }, (t) =>
  withAnchorFixture(t, async ({ root, path, start }) => {
    mkdirSync(path("Nested"));
    writeFileSync(path("notes.txt"), "notes");
    const filesystem = await start();
    const base = await filesystem.openDirectory(root);
    await assert.rejects(base.openDirectory("NESTED"), anchorFailure("alias"));
    await assert.rejects(
      filesystem.openDirectory(path("nested")),
      anchorFailure("alias"),
    );
    await assert.rejects(
      filesystem.openFile(`${path("notes.txt")}.`),
      anchorFailure("path"),
    );
    await assert.rejects(
      base.openFile("notes.txt:stream"),
      anchorFailure("path"),
    );
    await filesystem.verify();
  }),
);

test(
  "Windows anchors refuse reparse points without following them",
  { skip: !windowsX64 },
  (t) =>
    withAnchorFixture(t, async ({ root, path, start }) => {
      mkdirSync(path("target", "inside"), { recursive: true });
      mkdirSync(path("plain"));
      symlinkSync(path("target"), path("junction"), "junction");
      symlinkSync(path("absent"), path("dangling"), "junction");
      const filesystem = await start();
      const base = await filesystem.openDirectory(root);
      await assert.rejects(
        filesystem.openDirectory(path("junction", "inside")),
        anchorFailure("reparse-point"),
      );
      await assert.rejects(
        base.openDirectory("junction"),
        anchorFailure("reparse-point"),
      );
      const dangling = await base.metadata("dangling");
      assert.deepEqual(
        [dangling.isReparsePoint(), dangling.isDirectory(), dangling.isFile()],
        [true, false, false],
      );
      assert.equal((await base.metadata("plain")).isDirectory(), true);
      rmSync(path("plain"), { recursive: true });
      symlinkSync(path("target"), path("plain"), "junction");
      await assert.rejects(
        base.openDirectory("plain"),
        anchorFailure("reparse-point"),
      );
    }),
);

test(
  "Windows anchors apply link and identity policy",
  { skip: !windowsX64 },
  (t) =>
    withAnchorFixture(t, async ({ root, path, start }) => {
      writeFileSync(path("original.txt"), "original");
      linkSync(path("original.txt"), path("linked.txt"));
      writeFileSync(path("other.txt"), "other");
      mkdirSync(path("held"));
      writeFileSync(path("held", "anchored.txt"), "anchored");
      const filesystem = await start();
      const base = await filesystem.openDirectory(root);
      const [original, linked, other] = await Promise.all(
        ["original.txt", "linked.txt", "other.txt"].map(async (name) =>
          (await base.openFile(name)).stat(),
        ),
      );
      assert.equal(linked.dev, original.dev);
      assert.equal(linked.ino, original.ino);
      assert.equal(linked.nlink, 2n);
      assert.notEqual(other.ino, original.ino);

      const held = await base.openDirectory("held");
      await held.openFile("anchored.txt");
      assert.throws(
        () =>
          renameSync(path("held", "anchored.txt"), path("held", "moved.txt")),
        renameRefused,
      );
      assert.throws(
        () => renameSync(path("held"), path("moved")),
        renameRefused,
      );
      appendFileSync(path("held", "anchored.txt"), " and appended");
      await filesystem.verify();

      linkSync(path("other.txt"), path("other-link.txt"));
      await assert.rejects(filesystem.verify(), anchorFailure("changed"));
    }),
);

test("Windows anchors detect a rebound name", { skip: !windowsX64 }, (t) =>
  withAnchorFixture(t, async ({ root, path, start }) => {
    writeFileSync(path("notes.txt"), "notes");
    const filesystem = await start();
    const base = await filesystem.openDirectory(root);
    await base.openFile("notes.txt", { testFault: "share-delete" });
    await filesystem.verify();
    renameSync(path("notes.txt"), path("moved.txt"));
    await assert.rejects(filesystem.verify(), anchorFailure("changed"));
    renameSync(path("moved.txt"), path("notes.txt"));
    await filesystem.verify();
    renameSync(path("notes.txt"), path("moved.txt"));
    writeFileSync(path("notes.txt"), "replacement");
    await assert.rejects(filesystem.verify(), anchorFailure("changed"));

    const second = await start();
    await second.openFile(path("notes.txt"));
    assert.throws(
      () => renameSync(path("notes.txt"), path("renamed.txt")),
      renameRefused,
    );
  }),
);

test("Windows anchors retire their handles", { skip: !windowsX64 }, (t) =>
  withAnchorFixture(t, async ({ root, path, start }) => {
    for (const name of ["child", "kept", "walk", "target", "aborted"])
      mkdirSync(path(name));
    symlinkSync(path("target"), path("walk", "junction"), "junction");
    const filesystem = await start();
    const base = await filesystem.openDirectory(root);

    const child = await base.openDirectory("child");
    assert.throws(
      () => renameSync(path("child"), path("child-moved")),
      renameRefused,
    );
    await child.close();
    renameSync(path("child"), path("child-moved"));
    await assert.rejects(child.stat(), anchorFailure("closed"));
    await assert.rejects(child.metadata("x"), anchorFailure("closed"));

    await base.openDirectory("kept");
    await assert.rejects(
      filesystem.openDirectory(path("walk", "junction")),
      anchorFailure("reparse-point"),
    );
    renameSync(path("walk"), path("walk-moved"));
    assert.throws(
      () => renameSync(path("kept"), path("kept-moved")),
      renameRefused,
    );

    const controller = new AbortController();
    const reason = new Error("Synthetic abort.");
    const aborted = await start({ signal: controller.signal });
    await aborted.openDirectory(path("aborted"));
    assert.throws(
      () => renameSync(path("aborted"), path("aborted-moved")),
      renameRefused,
    );
    const pending = aborted.openDirectory(path("aborted"));
    controller.abort(reason);
    await assert.rejects(pending, (error) => error === reason);
    assert.deepEqual(await aborted.retired, { verified: true });
    renameSync(path("aborted"), path("aborted-moved"));

    await filesystem.close();
    assert.deepEqual(await filesystem.retired, { verified: true });
    renameSync(path("kept"), path("kept-moved"));
    renameSync(root, `${root}-moved`);
    renameSync(`${root}-moved`, root);
    await assert.rejects(
      filesystem.openDirectory(root),
      anchorFailure("closed"),
    );
    await assert.rejects(base.stat(), anchorFailure("closed"));
  }),
);

test(
  "Windows anchors list directories through held handles",
  { skip: !windowsX64 },
  (t) =>
    withAnchorFixture(t, async ({ root, path, start }) => {
      mkdirSync(path("empty"));
      mkdirSync(path("wide"));
      writeFileSync(path("original.txt"), "original");
      writeFileSync(path("original.txt:extra"), "stream");
      linkSync(path("original.txt"), path("linked.txt"));
      symlinkSync(path("empty"), path("junction"), "junction");
      const trailing = win32.toNamespacedPath(path("trailing."));
      writeFileSync(trailing, "exact name");

      const names = Array.from({ length: 150 }, (_, index) =>
        String(index).padStart(3, "0").padEnd(200, "x"),
      );
      for (const name of names) writeFileSync(path("wide", name), "");

      let continuations = 0;
      const filesystem = await start({
        beforeRequest(type) {
          if (type === "list-next") continuations += 1;
        },
      });
      const base = await filesystem.openDirectory(root);
      const { entries, stats } = await base.list();
      const byName = new Map(entries.map((entry) => [entry.name, entry]));
      assert.deepEqual([...byName.keys()].sort(), [
        "empty",
        "junction",
        "linked.txt",
        "original.txt",
        "trailing.",
        "wide",
      ]);
      const original = await base.openFile("original.txt");
      const originalStats = await original.stat();
      assert.equal(stats.dev, originalStats.dev);
      assert.equal(byName.get("original.txt").kind, "file");
      assert.equal(byName.get("original.txt").ino, originalStats.ino);
      assert.equal(byName.get("linked.txt").ino, originalStats.ino);
      assert.equal(byName.get("empty").kind, "directory");
      assert.equal(byName.get("junction").kind, "reparse");
      assert.equal(byName.get("trailing.").admissible, false);
      await assert.rejects(
        base.openDirectory("junction"),
        anchorFailure("reparse-point"),
      );
      await assert.rejects(base.openFile("trailing."), anchorFailure("path"));

      const empty = await base.openDirectory("empty");
      assert.deepEqual((await empty.list()).entries, []);
      const wide = await base.openDirectory("wide");
      const before = continuations;
      const expected = await wide.list();
      assert.ok(continuations - before >= 2);
      assert.deepEqual(expected.entries.map(({ name }) => name).sort(), names);
      const [first, second] = await Promise.all([wide.list(), wide.list()]);
      assert.deepEqual(first.entries, expected.entries);
      assert.deepEqual(second.entries, expected.entries);
      await filesystem.verify();
      await filesystem.close();
      unlinkSync(trailing);
    }),
);

test(
  "Windows listings refuse an observed directory change",
  { skip: !windowsX64 },
  (t) =>
    withAnchorFixture(t, async ({ root, path, start }) => {
      writeFileSync(path("before.txt"), "before");
      let added = false;
      const filesystem = await start({
        beforeRequest(type) {
          if (type !== "list-next" || added) return;
          writeFileSync(path("added.txt"), "added");
          added = true;
        },
      });
      const base = await filesystem.openDirectory(root);
      await assert.rejects(base.list(), anchorFailure("changed"));
      assert.equal(added, true);
      assert.deepEqual(
        (await base.list()).entries.map(({ name }) => name).sort(),
        ["added.txt", "before.txt"],
      );
    }),
);

test(
  "the Windows filesystem host refuses malformed anchor fields before acting",
  { skip: !windowsX64 },
  async (t) => {
    const open = (fields) => line({ id: 1, type: "open", ...fields });
    const drive = { kind: "directory", drive: "C", components: [] };
    const inputs = [
      open({ ...drive, extra: null }),
      ...["..", "a\\b", "NUL.txt", "x."].map((component) =>
        open({ ...drive, components: [component] }),
      ),
      open({ ...drive, kind: "link" }),
      open({ ...drive, drive: "c" }),
      open({ ...drive, drive: "CD" }),
      open({ ...drive, kind: "file", testFault: "other" }),
      // Ordinal comparison: an embedded U+0000 never matches.
      open({ ...drive, kind: "directory\u0000" }),
      open({ ...drive, kind: "file", testFault: "share-delete\u0000" }),
      open({ ...drive, components: "Windows" }),
      open({ ...drive, kind: 1 }),
      open({ kind: "directory", parent: "1", name: "x" }),
      open({ kind: "directory", parent: 1, name: "x" }),
      open({ ...drive, testFault: "share-delete" }),
      line({ id: 1, type: "list-next", cursor: 9 }),
    ];
    for (let offset = 0; offset < inputs.length; offset += 4) {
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
        throw new AggregateError(failures, "Native anchor cases failed.");
    }

    await withAnchorFixture(t, async ({ root, path, raw }) => {
      writeFileSync(path("notes.txt"), "notes");
      const components = root.slice(3).split("\\");
      const drive = root[0].toUpperCase();
      for (const [kind, names, extra] of [
        ["file", [...components, "notes.txt"], {}],
        ["directory", components, { extra: null }],
      ]) {
        const { output, code } = await raw(
          open({ kind, drive, components: names }) +
            line({ id: 2, type: "list", anchor: 1, ...extra }),
        );
        const frames = output.trimEnd().split("\n").map(JSON.parse);
        assert.equal(frames.length, 3);
        const [ready, anchor, failed] = frames;
        assert.equal(code, 2);
        assert.deepEqual(ready, READY);
        assert.equal(anchor.type, "anchor");
        assert.equal(anchor.anchor, 1);
        assert.equal(anchor.observation.kind, kind);
        assert.deepEqual(failed, { type: "failed", reason: "protocol" });
      }
    });
  },
);
