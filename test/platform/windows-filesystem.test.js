import assert from "node:assert/strict";
import { spawn as spawnChild } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import {
  appendFileSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { win32 } from "node:path";
import test from "node:test";

import {
  assertComponent,
  decodeNameQuery,
  decodeObservation,
  openWindowsFilesystem,
  openWindowsQueryFilesystem,
  openWindowsStateFilesystem,
  parseAnchorPath,
} from "../../src/platform/windows/filesystem.js";
import {
  DIRECTORY_NAME_QUERY_SCRIPT,
  FILESYSTEM_HOST_SCRIPT,
  LISTING_LIMIT,
  READ_CHUNK,
  RECHECK_BATCH,
  spawnFilesystemHost,
  startWindowsFilesystemHost,
  VERIFY_BATCH_MS,
} from "../../src/platform/windows/filesystem-host.js";
import { kernel32Prelude } from "../../src/platform/windows/process-facts/index.js";
import {
  QUERY_DUPLICATE_SCRIPT,
  QUERY_DUPLICATE_SIGNATURE,
} from "../../src/platform/windows/query-custody-host.js";
import { queryEntryBinding } from "../../src/platform/windows/query-file-binding.js";
import { PACKAGE_BATCH_SCRIPT } from "../../src/platform/windows/query-package-batch.js";
import { PACKAGE_GUARD_SCRIPT } from "../../src/platform/windows/query-package-guards.js";
import {
  createFakeFilesystemHost,
  line,
  READY,
  startOnEmulatedWindows,
} from "./windows-filesystem-host.js";
import {
  assignDosName,
  observeNativeHost,
  runFixtureScript,
  within,
} from "../support/windows/index.js";
import {
  createWindowsQueryFixture,
  removeBoundWindowsFixture,
  withWindowsQueryFixture,
} from "../support/windows/query-fixture.js";

const windowsX64 = process.platform === "win32" && process.arch === "x64";
const witnessProfile = "runnerquery" + "0".repeat(32);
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

// Keep stdin open for the oversize probes so EOF cannot explain the refusal.
async function exchangeRaw(
  input,
  eof = false,
  host = observeNativeHost(spawnFilesystemHost()),
  continueListing,
) {
  const { child } = host;
  let pendingContinuation;
  try {
    const greeting = Promise.withResolvers();
    const continuation = continueListing ? Promise.withResolvers() : null;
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
      if (overflow) return;
      if (output.length + chunk.length > 1024) {
        overflow = true;
        greeting.reject(new Error("Excess native host output."));
        return;
      }
      output = Buffer.concat([output, chunk]);
      const newline = output.indexOf(0x0a);
      if (newline === -1) return;
      greeting.resolve(output.subarray(0, newline + 1).toString("utf8"));
      if (!pendingContinuation) return;
      const anchorEnd = output.indexOf(0x0a, newline + 1);
      if (anchorEnd === -1) return;
      const pageEnd = output.indexOf(0x0a, anchorEnd + 1);
      if (pageEnd === -1) return;
      const nextRequest = pendingContinuation;
      pendingContinuation = undefined;
      try {
        assert.equal(
          pageEnd + 1,
          output.length,
          "Unexpected output before listing continuation.",
        );
        const page = JSON.parse(
          output.subarray(anchorEnd + 1, pageEnd).toString("utf8"),
        );
        child.stdin.write(nextRequest(page), (error) => {
          if (error) continuation.reject(error);
          else continuation.resolve();
        });
      } catch (error) {
        continuation.reject(error);
      }
    });
    assert.equal(
      await within(
        greeting.promise,
        10_000,
        "Native host did not report ready.",
      ),
      line(READY),
    );
    pendingContinuation = continueListing;
    if (eof) child.stdin.end(input);
    else child.stdin.write(input);
    const [code] = await within(
      Promise.all([
        host.closed.then((exitCode) => {
          if (readFailure) throw readFailure;
          assert.equal(overflow, false, "Excess native host output.");
          assert.equal(pendingContinuation, undefined, "Missing listing page.");
          return exitCode;
        }),
        continuation?.promise,
      ]),
      10_000,
      "Native host did not exit after input.",
    );
    return { output: output.toString("utf8"), code };
  } finally {
    pendingContinuation = undefined;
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

test("Windows name queries require a clean terminal status", () => {
  const observation = { ...OBSERVATION, kind: "directory", attributes: 0x10 };
  const match = {
    name: "Long notes.txt",
    shortName: "NOTES~7.TXT",
    kind: "file",
    fileId: "1234567890abcdef0000000000000001",
  };
  assert.equal(
    decodeNameQuery({ status: "no-such-file", match: null, observation }).match,
    null,
  );
  assert.deepEqual(
    decodeNameQuery({ status: "no-more-files", match, observation }).match,
    {
      name: match.name,
      shortName: match.shortName,
      admissible: true,
      kind: "file",
      ino: BigInt(`0x${match.fileId}`),
    },
  );
  for (const [status, candidate] of [
    ["success", null],
    ["buffer-overflow", null],
    ["access-denied", null],
    ["no-more-files", null],
    ["no-such-file", match],
  ])
    assert.throws(
      () => decodeNameQuery({ status, match: candidate, observation }),
      anchorFailure("protocol"),
    );
});

test(
  "fake Windows name queries require the full listed FileId",
  { skip: !windowsX64 },
  async () => {
    const observation = { ...OBSERVATION, kind: "directory", attributes: 0x10 };
    const entry = {
      name: "Long notes.txt",
      kind: "file",
      fileId: "1234567890abcdef0000000000000001",
    };
    let listedId = "00000000000000000000000000000001";
    let queryObservation = observation;
    const fake = readyHost(({ id, type }, host) => {
      const reply = (fields) => host.reply(line({ id, ...fields }));
      if (type === "open")
        return reply({ type: "anchor", anchor: id, observation });
      if (type === "query-name" || type === "query-routing-name")
        return reply({
          type: "name-query",
          status: "no-more-files",
          match: { ...entry, shortName: "NOTES~7.TXT" },
          observation: queryObservation,
        });
      if (type === "list")
        return reply({
          type: "page",
          cursor: id,
          entries: [{ ...entry, shortName: "NOTES~7.TXT", fileId: listedId }],
          observation,
        });
      assert.equal(type, "close");
      reply({ type: "closed" });
      host.exit(0);
    });
    const filesystem = await openWindowsFilesystem({ spawn: fake.spawn });
    try {
      const parent = await filesystem.openDirectory("C:\\");
      await assert.rejects(
        parent.queryName("NOTES~7.TXT"),
        anchorFailure("changed"),
      );
      const tampered = await parent.list();
      await assert.rejects(
        parent.queryName("NOTES~7.TXT", tampered),
        anchorFailure("changed"),
      );

      listedId = entry.fileId;
      const listing = await parent.list();
      const start = fake.requests.length;
      const match = await parent.queryName("NOTES~7.TXT", listing);
      assert.equal(match.entry.ino, listing.entries[0].ino);
      queryObservation = { ...observation, changeTime: "116444736000000001" };
      await assert.rejects(
        parent.queryName("NOTES~7.TXT", listing),
        anchorFailure("changed"),
      );
      const routing = await parent.queryRoutingName("NOTES~7.TXT");
      assert.deepEqual(routing.entry, match.entry);
      assert.deepEqual(
        fake.requests.slice(start).map(({ type }) => type),
        ["query-name", "query-name", "query-routing-name"],
      );
    } finally {
      await filesystem.close();
      assert.deepEqual(await filesystem.retired, { verified: true });
    }
  },
);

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
    const file = (name) => ({
      name,
      shortName: null,
      kind: "file",
      fileId: OBSERVATION.fileId,
    });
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
            shortName: null,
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
        { ...file("x"), shortName: "x".repeat(13) },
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

test(
  "fake filesystem reads bound chunks and digests",
  { skip: !windowsX64 },
  async () => {
    const options = { maxBytes: READ_CHUNK + 1, links: "single" };
    const head = Buffer.alloc(READ_CHUNK, 7);
    const tail = Buffer.from([8]);
    const bytes = Buffer.concat([head, tail]);
    const file = { ...OBSERVATION, links: "1", size: String(bytes.length) };
    const digest = createHash("sha256").update(bytes).digest("hex");
    const chunk = (fields) => ({
      type: "chunk",
      cursor: 9,
      data: tail.toString("base64"),
      observation: file,
      digest,
      ...fields,
    });
    const first = chunk({
      data: head.toString("base64"),
      observation: null,
      digest: null,
    });

    async function withReadHost(onRead, run) {
      const fake = readyHost((request, host) => {
        const reply = (fields) =>
          host.reply(line({ id: request.id, ...fields }));
        switch (request.type) {
          case "open":
            return reply({
              type: "anchor",
              anchor: request.id,
              observation: file,
            });
          case "stat":
            return reply({ type: "stat", observation: file });
          case "release":
            return reply({ type: "released" });
          case "close":
            reply({ type: "closed" });
            return host.exit(0);
          default:
            return onRead(request, reply);
        }
      });
      const filesystem = await openWindowsFilesystem({ spawn: fake.spawn });
      try {
        await run(await filesystem.openFile("C:\\file"), fake, filesystem);
      } finally {
        await filesystem.close();
        assert.deepEqual(await filesystem.retired, { verified: true });
      }
    }

    const replies = [first, chunk()];
    await withReadHost(
      (_, reply) => reply(replies.shift()),
      async (anchor, fake) => {
        for (const invalid of [
          undefined,
          null,
          [],
          {},
          { maxBytes: 1 },
          { ...options, extra: true },
          { ...options, maxBytes: -1 },
          { ...options, maxBytes: 1.5 },
          { ...options, maxBytes: Number.MAX_SAFE_INTEGER + 1 },
          { ...options, maxBytes: "1" },
          { ...options, links: "single\u0000" },
        ]) {
          await assert.rejects(anchor.read(invalid), TypeError);
        }
        assert.equal(fake.requests.length, 1);
        const result = await anchor.read(options);
        assert.deepEqual(result.bytes, bytes);
        assert.equal(result.stats.size, BigInt(bytes.length));
        assert.equal(result.stats.nlink, 1n);
        assert.ok(Object.isFrozen(result));
        assert.deepEqual(fake.requests.slice(1), [
          { id: 2, type: "read", anchor: 1, ...options },
          { id: 3, type: "read-next", cursor: 9 },
        ]);
        await anchor.close();
        await assert.rejects(anchor.read(null), anchorFailure("closed"));
        assert.equal(fake.requests.length, 4);
      },
    );

    for (const [label, replies, maxBytes = options.maxBytes] of [
      ["over limit", [first, chunk()], READ_CHUNK],
      ["short nonterminal chunk", [{ ...first, data: "CA==" }]],
      ["digest without observation", [chunk({ observation: null })]],
      ["observation without digest", [first, chunk({ digest: null })]],
      ["digest mismatch", [first, chunk({ digest: "0".repeat(64) })]],
      ["noncanonical base64", [first, chunk({ data: "CB==" })]],
      ["noninteger cursor", [{ ...first, cursor: 1.5 }]],
      ["changed cursor", [first, chunk({ cursor: 10 })]],
      ["wrong size", [first, chunk({ observation: { ...file, size: "1" } })]],
      [
        "wrong kind",
        [first, chunk({ observation: { ...file, kind: "directory" } })],
      ],
    ]) {
      const requestCount = 1 + replies.length;
      await withReadHost(
        (_, reply) => reply(replies.shift()),
        async (anchor, fake) => {
          await assert.rejects(
            anchor.read({ ...options, maxBytes }),
            anchorFailure("protocol"),
            label,
          );
          assert.equal(fake.requests.length, requestCount, label);
          assert.equal(fake.killed, true, label);
        },
      );
    }

    for (const reason of ["changed", "limit", "streams", "links"]) {
      await withReadHost(
        (request, reply) =>
          reply(request.type === "read" ? first : { type: "refused", reason }),
        async (anchor) => {
          await assert.rejects(anchor.read(options), anchorFailure(reason));
          assert.equal((await anchor.stat()).isFile(), true);
        },
      );
    }

    const firstChunk = Promise.withResolvers();
    await withReadHost(
      (_, reply) => firstChunk.resolve(() => reply(first)),
      async (anchor, fake, filesystem) => {
        const sibling = await filesystem.openFile("C:\\sibling");
        const pending = assert.rejects(
          anchor.read(options),
          anchorFailure("closed"),
        );
        const sendChunk = await firstChunk.promise;
        const closing = anchor.close();
        sendChunk();
        await Promise.all([pending, closing]);
        assert.equal((await sibling.stat()).isFile(), true);
        assert.deepEqual(
          fake.requests.slice(2).map(({ type }) => type),
          ["read", "release", "stat"],
        );
      },
    );
  },
);

test("fake filesystem verification follows the FIFO step machine", async (t) => {
  const file = { ...OBSERVATION, links: "1", size: "1" };
  const options = { maxBytes: 1, links: "single" };
  const terminal = {
    type: "chunk",
    cursor: 9,
    data: "Bw==",
    observation: file,
    digest: createHash("sha256")
      .update(Buffer.from([7]))
      .digest("hex"),
  };
  const verified = (cursor) => ({ type: "verified", cursor });

  async function withVerifyHost(onRequest, run, { deferRead = false } = {}) {
    const fake = readyHost((request, host) => {
      const reply = (fields) => host.reply(line({ id: request.id, ...fields }));
      switch (request.type) {
        case "open":
          return reply({
            type: "anchor",
            anchor: request.id,
            observation: file,
          });
        case "stat":
          return reply({ type: "stat", observation: file });
        case "read":
          if (deferRead) return onRequest(request, reply);
          assert.equal(
            request.expected,
            createHash("sha256").update(JSON.stringify(file)).digest("hex"),
          );
          return reply(terminal);
        case "release":
          return reply({ type: "released" });
        case "close":
          reply({ type: "closed" });
          return host.exit(0);
        default:
          return onRequest(request, reply);
      }
    });
    const filesystem = await openFakeFilesystem(
      t,
      fake.spawn,
      {},
      openWindowsFilesystem,
    );
    try {
      await run(filesystem, fake);
    } finally {
      await filesystem.close();
      assert.deepEqual(await filesystem.retired, { verified: true });
    }
  }

  async function record(filesystem, name = "file") {
    const anchor = await filesystem.openFile(`C:\\${name}`);
    const result = await anchor.readDigest(options, await anchor.stat());
    assert.equal(result.digest, terminal.digest);
    assert.equal(result.stats.size, 1n);
    assert.deepEqual(Object.keys(result).sort(), ["digest", "stats"]);
    return anchor;
  }

  await withVerifyHost(
    (_, reply) => reply(verified(null)),
    async (filesystem, fake) => {
      await filesystem.verify();
      assert.deepEqual(fake.requests, [{ id: 1, type: "verify" }]);
    },
  );

  const cases = [
    ["exact steps", [7, 7, null]],
    ["missing initial cursor", [null], "protocol"],
    ["premature null", [7, null], "protocol"],
    ["extra step", [7, 7, 7], "protocol"],
    ["changed cursor", [7, 8], "protocol"],
    ["noninteger cursor", [7, 1.5], "protocol"],
    ["negative initial cursor", [-1], "protocol"],
    ["cursor without records", [7], "protocol", false],
    [
      "later refusal",
      [7, 7, { type: "refused", reason: "changed" }],
      "changed",
    ],
    ["fatal failure", [7, { type: "failed", reason: "protocol" }], "protocol"],
  ];
  for (const [label, replies, reason, hasRecord = true] of cases) {
    let step = 0;
    await withVerifyHost(
      (_, reply) => {
        const value = replies[step++];
        assert.notEqual(value, undefined, label);
        reply(
          value !== null && typeof value === "object" ? value : verified(value),
        );
      },
      async (filesystem, fake) => {
        if (hasRecord) await record(filesystem);
        const start = fake.requests.length;
        if (reason)
          await assert.rejects(
            filesystem.verify(),
            anchorFailure(reason),
            label,
          );
        else await filesystem.verify();
        assert.deepEqual(
          fake.requests.slice(start).map(({ type, cursor }) => [type, cursor]),
          [
            ["verify", undefined],
            ...replies.slice(1).map(() => ["verify-next", 7]),
          ],
          label,
        );
        assert.equal(fake.killed, reason === "protocol", label);
      },
    );
  }

  const refusal = (anchor) => ({
    type: "refused",
    reason: "changed",
    anchor,
  });
  for (const phase of [
    "initial sweep",
    "other live file",
    "released file",
    "current file",
  ]) {
    const firstStep = Promise.withResolvers();
    let firstId;
    let secondId;
    let continuations = 0;
    await withVerifyHost(
      ({ type }, reply) => {
        if (type === "verify") {
          reply(phase === "initial sweep" ? refusal(firstId) : verified(7));
        } else if (phase === "released file" && ++continuations === 1) {
          firstStep.resolve(() => reply(verified(7)));
        } else {
          reply(refusal(phase === "other live file" ? secondId : firstId));
        }
      },
      async (filesystem, fake) => {
        const first = await record(filesystem, "first");
        await record(filesystem, "second");
        [firstId, secondId] = fake.requests
          .filter(({ type }) => type === "open")
          .map(({ id }) => id);
        const pending = filesystem.verify();
        const expected = phase === "current file" ? "changed" : "protocol";
        const rejected = assert.rejects(pending, (error) => {
          assert.ok(anchorFailure(expected)(error), phase);
          assert.equal(
            filesystem.verificationFile(error),
            phase === "current file" ? first : undefined,
            phase,
          );
          return true;
        });
        if (phase === "released file") {
          const send = await firstStep.promise;
          const released = first.close();
          send();
          await released;
        }
        await rejected;
        assert.equal(fake.killed, expected === "protocol", phase);
      },
    );
  }

  let sendRead;
  let continuations = 0;
  await withVerifyHost(
    ({ type }, reply) => {
      if (type === "read") sendRead = () => reply(terminal);
      else if (type === "verify") {
        sendRead();
        reply(verified(7));
      } else reply(verified(++continuations === 2 ? null : 7));
    },
    async (filesystem) => {
      const anchor = await filesystem.openFile("C:\\file");
      await Promise.all([anchor.read(options), filesystem.verify()]);
      assert.equal(continuations, 2);
    },
    { deferRead: true },
  );

  const firstStep = Promise.withResolvers();
  continuations = 0;
  await withVerifyHost(
    ({ type }, reply) => {
      if (type === "verify") reply(verified(7));
      else if (++continuations === 1)
        firstStep.resolve(() => reply(verified(7)));
      else reply(verified(null));
    },
    async (filesystem, fake) => {
      const first = await record(filesystem, "first");
      const second = await record(filesystem, "second");
      const start = fake.requests.length;
      const pending = filesystem.verify();
      await Promise.all([
        pending,
        (async () => {
          const sendFirstStep = await firstStep.promise;
          const releases = Promise.all([first.close(), second.close()]);
          sendFirstStep();
          await releases;
        })(),
      ]);
      assert.deepEqual(
        fake.requests.slice(start).map(({ type }) => type),
        ["verify", "verify-next", "release", "release", "verify-next"],
      );
    },
  );

  // Batched continuations and read rechecks decode exact host units.
  const batchVerified = (cursor, steps) => ({
    type: "verified",
    cursor,
    steps,
  });
  const refused = (fields) => ({
    type: "refused",
    reason: "changed",
    ...fields,
  });
  // Two single-chunk records A (anchor 1) and B (anchor 3) take four units:
  // A content, B content, A recheck and B recheck.
  const A = 1;
  const B = 3;

  async function withBatchHost(onRequest, run, sessionOptions = {}) {
    const fake = readyHost((request, host) => {
      const reply = (fields) => host.reply(line({ id: request.id, ...fields }));
      switch (request.type) {
        case "open":
          return reply({
            type: "anchor",
            anchor: request.id,
            observation:
              request.kind === "directory"
                ? { ...file, kind: "directory", attributes: 0x10 }
                : file,
          });
        case "read":
          return reply(terminal);
        case "release":
          return reply({ type: "released" });
        case "close":
          reply({ type: "closed" });
          return host.exit(0);
        default:
          return onRequest(request, reply);
      }
    });
    const filesystem = await openFakeFilesystem(
      t,
      fake.spawn,
      { batchVerification: true, ...sessionOptions },
      openWindowsFilesystem,
    );
    try {
      await run(filesystem, fake);
    } finally {
      await filesystem.close();
      assert.deepEqual(await filesystem.retired, { verified: true });
    }
  }
  async function records(filesystem) {
    const held = [];
    for (const name of ["a", "b"]) {
      const anchor = await filesystem.openFile(`C:\\${name}`);
      await anchor.read(options);
      held.push(anchor);
    }
    return held;
  }
  const requested = (fake, start) =>
    fake.requests.slice(start).map(({ id: _, ...request }) => request);

  await withBatchHost(
    ({ type }, reply) =>
      reply(
        type === "verify"
          ? { type: "verified", cursor: 7 }
          : batchVerified(null, 4),
      ),
    async (filesystem, fake) => {
      const [a] = await records(filesystem);
      assert.equal(filesystem.openedStats(a).ino, BigInt(`0x${file.fileId}`));
      assert.throws(() => filesystem.openedStats({}), TypeError);
      const start = fake.requests.length;
      await filesystem.verify();
      assert.deepEqual(requested(fake, start), [
        { type: "verify" },
        { type: "verify-next", cursor: 7, budget: VERIFY_BATCH_MS },
      ]);
    },
  );

  // A shorter configured request bound caps the slice, and an explicit phase
  // timeout both caps it and still bounds the request itself.
  await withBatchHost(
    ({ type }, reply) => {
      if (type === "verify") reply({ type: "verified", cursor: 7 });
    },
    async (filesystem, fake) => {
      await records(filesystem);
      const start = fake.requests.length;
      const flush = () => new Promise((resolve) => setImmediate(resolve));
      t.mock.timers.enable({ apis: ["setTimeout"] });
      try {
        let outcome;
        filesystem
          .verify(undefined, () => 30)
          .then(
            () => (outcome = { fulfilled: true }),
            (error) => (outcome = { error }),
          );
        // Bounded, so a missing continuation fails instead of stalling.
        for (
          let turn = 0;
          turn < 20 &&
          outcome === undefined &&
          fake.requests.length < start + 2;
          turn++
        )
          await flush();
        assert.equal(outcome, undefined);
        assert.deepEqual(requested(fake, start)[1], {
          type: "verify-next",
          cursor: 7,
          budget: 30,
        });
        // The phase timeout, not the 300 ms request bound, times the request.
        t.mock.timers.tick(29);
        await flush();
        assert.equal(outcome, undefined);
        t.mock.timers.tick(1);
        await flush();
        assert.ok(anchorFailure("timeout")(outcome?.error));
        // The abandoned request keeps FIFO custody until its settlement bound.
        assert.equal(fake.killed, false);
        t.mock.timers.tick(19);
        await flush();
        assert.equal(fake.killed, false);
        t.mock.timers.tick(1);
        await flush();
        assert.equal(fake.killed, true);
      } finally {
        t.mock.timers.reset();
      }
      assert.deepEqual(await filesystem.retired, { verified: true });
    },
    { timeouts: { request: 300, close: 20 } },
  );
  const bounded = { request: 300 };
  await withBatchHost(
    ({ type }, reply) =>
      reply(
        type === "verify"
          ? { type: "verified", cursor: 7 }
          : batchVerified(null, 4),
      ),
    async (filesystem, fake) => {
      await records(filesystem);
      // The slice follows the bound validated at startup, not later options.
      bounded.request = 0;
      await filesystem.verify();
      assert.equal(fake.requests.at(-1).budget, 300);
    },
    { timeouts: bounded },
  );

  for (const [label, reply, reason, attributed] of [
    ["split batches", [batchVerified(7, 1), batchVerified(null, 3)]],
    ["attributed refusal", [refused({ anchor: B, steps: 1 })], "changed", B],
    ["unattributed sweep", [refused({ steps: 4 })], "changed", null],
    ["premature null", [batchVerified(null, 3)], "protocol"],
    ["extra cursor", [batchVerified(7, 4)], "protocol"],
    ["extra step", [batchVerified(null, 5)], "protocol"],
    ["no step while live", [batchVerified(7, 0)], "protocol"],
    ["early anchor", [refused({ anchor: B, steps: 0 })], "protocol"],
    ["late anchor", [refused({ anchor: A, steps: 5 })], "protocol"],
    ["explicit null anchor", [refused({ anchor: null, steps: 4 })], "protocol"],
    ["negative steps", [refused({ steps: -1 })], "protocol"],
    ["fractional steps", [refused({ anchor: B, steps: 1.5 })], "protocol"],
    ["unattributed while live", [refused({ steps: 3 })], "protocol"],
    ["missing steps", [refused({})], "protocol"],
    ["anchor without steps", [refused({ anchor: B })], "protocol"],
  ]) {
    let step = 0;
    await withBatchHost(
      ({ type }, send) =>
        send(
          type === "verify" ? { type: "verified", cursor: 7 } : reply[step++],
        ),
      async (filesystem, fake) => {
        const [, b] = await records(filesystem);
        if (reason === undefined) await filesystem.verify();
        else
          await assert.rejects(filesystem.verify(), (error) => {
            assert.ok(anchorFailure(reason)(error), label);
            assert.equal(
              filesystem.verificationFile(error),
              attributed === B ? b : undefined,
              label,
            );
            return true;
          });
        assert.equal(step, reply.length, label);
        assert.equal(fake.killed, reason === "protocol", label);
      },
    );
  }

  // Default sessions keep one unit per continuation and send no budget.
  continuations = 0;
  await withBatchHost(
    ({ type }, reply) =>
      reply({
        type: "verified",
        cursor: type === "verify" || ++continuations < 4 ? 7 : null,
      }),
    async (filesystem, fake) => {
      await records(filesystem);
      const start = fake.requests.length;
      await filesystem.verify();
      assert.deepEqual(requested(fake, start), [
        { type: "verify" },
        ...Array(4).fill({ type: "verify-next", cursor: 7 }),
      ]);
    },
    { batchVerification: false },
  );

  for (const [label, reply, reason] of [
    ["success", { type: "reads-rechecked" }],
    ["attributed refusal", refused({ anchor: B }), "changed"],
    ["unrequested anchor", refused({ anchor: 5 }), "protocol"],
    ["bare refusal", refused({}), "protocol"],
  ])
    await withBatchHost(
      (_, send) => send(reply),
      async (filesystem, fake) => {
        const [a, b] = await records(filesystem);
        const start = fake.requests.length;
        const files = [b, a];
        const pending = filesystem.recheckReads(files);
        // Attribution uses the batch as requested.
        files.reverse();
        if (reason === undefined) await pending;
        else
          await assert.rejects(pending, (error) => {
            assert.ok(anchorFailure(reason)(error), label);
            // A protocol failure ends the host before the request settles.
            assert.equal(fake.killed, reason === "protocol", label);
            assert.equal(
              filesystem.verificationFile(error),
              reason === "changed" ? b : undefined,
              label,
            );
            return true;
          });
        assert.deepEqual(requested(fake, start), [
          { type: "recheck-reads", anchors: [String(B), String(A)] },
        ]);
      },
    );

  await withBatchHost(
    (_, send) => send({ type: "reads-rechecked" }),
    async (filesystem, fake) => {
      const [a, b] = await records(filesystem);
      const unread = await filesystem.openFile("C:\\c");
      const directory = await filesystem.openDirectory("C:\\");
      const start = fake.requests.length;
      for (const files of [
        Array(RECHECK_BATCH + 1).fill(a),
        [],
        [a, a],
        [{}],
        "a",
        [unread],
        [directory],
      ])
        await assert.rejects(filesystem.recheckReads(files), TypeError);
      await a.close();
      await assert.rejects(
        filesystem.recheckReads([b, a]),
        anchorFailure("closed"),
      );
      assert.equal(fake.requests.length, start + 1);
      await filesystem.recheckReads([b]);
      assert.equal(fake.killed, false);
    },
  );

  for (const open of [openWindowsQueryFilesystem, openWindowsStateFilesystem]) {
    const fake = readyHost((request, host) => {
      host.reply(line({ id: request.id, type: "closed" }));
      host.exit(0);
    });
    await assert.rejects(
      openFakeFilesystem(t, fake.spawn, { batchVerification: true }, open),
      TypeError,
    );
    const filesystem = await openFakeFilesystem(t, fake.spawn, {}, open);
    await assert.rejects(filesystem.recheckReads([{}]), TypeError);
    await filesystem.close();
    assert.deepEqual(fake.requests, [{ id: 1, type: "close" }]);
  }
});

// Opens a client session over a fake host on any OS.
async function openFakeFilesystem(t, spawn, options, open) {
  return startOnEmulatedWindows(t, () => open({ ...options, spawn }));
}

const renameRefused = (error) =>
  ["EACCES", "EBUSY", "EPERM"].includes(error?.code);

const observedFile = (size, fields) => ({
  ...OBSERVATION,
  size: String(size),
  ...fields,
});

// A fake private-state host holding one observed file. Reads return at most
// 40,000 bytes. `respond` may replace a reply frame.
function observationHost(content, respond = () => undefined) {
  function reply({ type, offset, count }) {
    switch (type) {
      case "open":
        return {
          type: "anchor",
          anchor: 1,
          observation: { ...OBSERVATION, kind: "directory", attributes: 16 },
        };
      case "state-observe":
        return {
          type: "anchor",
          anchor: 2,
          observation: observedFile(content.length),
        };
      case "state-observe-retired":
        return {
          type: "state-retired",
          observation: observedFile(content.length, { links: "0" }),
          deletePending: true,
        };
      case "release":
        return { type: "released" };
      case "close":
        return { type: "closed" };
      default: {
        const end = offset + Math.min(count, 40_000);
        return {
          type: "state-data",
          data: content.subarray(offset, end).toString("base64"),
        };
      }
    }
  }
  return readyHost((request, host) => {
    host.reply(
      line({ id: request.id, ...(respond(request) ?? reply(request)) }),
    );
    if (request.type === "close") host.exit(0);
  });
}

async function observeFake(t, fake) {
  const filesystem = await openFakeFilesystem(
    t,
    fake.spawn,
    {},
    openWindowsStateFilesystem,
  );
  const directory = await filesystem.openDirectory("C:\\state");
  return { filesystem, directory };
}

test("fake Windows state observations read exact sizes in bounded chunks", async (t) => {
  const content = Buffer.alloc(READ_CHUNK + 5, 7);
  const fake = observationHost(content);
  const { filesystem, directory } = await observeFake(t, fake);
  const observed = await directory.observeState("record");
  assert.deepEqual(Object.keys(observed), [
    "stats",
    "read",
    "observeRetired",
    "readRetired",
    "close",
  ]);
  assert.equal(observed.stats.size, BigInt(content.length));

  // The cap and options refuse before any buffer or request.
  const start = fake.requests.length;
  for (const read of [observed.read, observed.readRetired])
    await assert.rejects(
      read({ maxBytes: content.length - 1 }),
      anchorFailure("limit"),
    );
  for (const options of [
    undefined,
    {},
    { maxBytes: -1 },
    { maxBytes: 1.5 },
    { maxBytes: content.length, links: "any" },
  ])
    await assert.rejects(observed.read(options), TypeError);
  // The validated value is the enforced value.
  let reads = 0;
  const changing = {
    get maxBytes() {
      reads += 1;
      return reads === 1 ? 0 : String(content.length);
    },
  };
  await assert.rejects(observed.read(changing), anchorFailure("limit"));
  assert.equal(reads, 1);
  assert.equal(fake.requests.length, start);

  const { bytes, stats } = await observed.read({ maxBytes: content.length });
  assert.deepEqual(bytes, content);
  assert.equal(stats, observed.stats);
  const chunks = (from, type) =>
    fake.requests
      .slice(from)
      .filter((request) => request.type === type)
      .map(({ anchor, offset, count }) => [anchor, offset, count]);
  // Each request advances by the short reply, and a one-byte probe finds EOF.
  const expected = [
    [2, 0, READ_CHUNK],
    [2, 40_000, content.length - 40_000],
    [2, content.length, 1],
  ];
  assert.deepEqual(chunks(start, "state-observe-read"), expected);

  const reread = fake.requests.length;
  const retired = await observed.readRetired({ maxBytes: content.length });
  assert.deepEqual(retired.bytes, content);
  assert.equal(retired.receipt.deletePending, true);
  assert.equal(retired.receipt.stats.nlink, 0n);
  assert.deepEqual(
    fake.requests.slice(reread).map(({ type }) => type),
    [
      "state-observe-retired",
      ...expected.map(() => "state-observe-retired-read"),
      "state-observe-retired",
    ],
  );
  assert.deepEqual(chunks(reread, "state-observe-retired-read"), expected);

  await observed.close();
  await assert.rejects(observed.read({ maxBytes: 1 }), anchorFailure("closed"));
  await filesystem.close();
  assert.equal(fake.requests.at(-2).type, "release");
});

test("fake Windows state observations refuse changed content and receipts", async (t) => {
  const content = Buffer.from("abc");
  const receipt = (fields, deletePending = false) => ({
    type: "state-retired",
    observation: observedFile(content.length, fields),
    deletePending,
  });
  let respond;
  const fake = observationHost(content, (request) => respond?.(request));
  const { filesystem, directory } = await observeFake(t, fake);
  const observed = await directory.observeState("record");
  const refused = { type: "refused", reason: "changed" };
  const cases = [
    // Early EOF after a short reply.
    ({ type, offset }) =>
      type === "state-observe-read" && offset < content.length
        ? { type: "state-data", data: offset === 0 ? "YQ==" : "" }
        : undefined,
    // Trailing data at the EOF probe.
    ({ offset }) =>
      offset === content.length
        ? { type: "state-data", data: "AA==" }
        : undefined,
    // Host refusal for name, chain or opening observation drift.
    ({ type }) => (type === "state-observe-read" ? refused : undefined),
    ({ type }) => (type === "state-observe-retired-read" ? refused : undefined),
    // Host refusal for retired metadata or policy drift.
    ({ type }) => (type === "state-observe-retired" ? refused : undefined),
  ];
  for (const [index, current] of cases.entries()) {
    respond = current;
    const read = index < 3 ? observed.read : observed.readRetired;
    await assert.rejects(read({ maxBytes: 3 }), anchorFailure("changed"));
  }
  respond = cases.at(-1);
  await assert.rejects(observed.observeRetired(), anchorFailure("changed"));

  // Two individually valid receipts that disagree across the reread.
  for (const [before, after] of [
    [receipt({}), receipt({}, true)],
    [receipt({}), receipt({ links: "0" })],
    [receipt({}), receipt({ changeTime: "116444736000000001" })],
  ]) {
    const receipts = [before, after];
    respond = ({ type }) =>
      type === "state-observe-retired" ? receipts.shift() : undefined;
    await assert.rejects(
      observed.readRetired({ maxBytes: 3 }),
      anchorFailure("changed"),
    );
    assert.equal(receipts.length, 0);
  }
  respond = undefined;
  assert.deepEqual((await observed.read({ maxBytes: 3 })).bytes, content);
  await filesystem.close();
  assert.equal(fake.killed, false);
});

test("fake Windows state observations decode replies strictly", async (t) => {
  const file = observedFile(3);
  const retired = (fields, deletePending = false) => ({
    type: "state-retired",
    observation: { ...file, ...fields },
    deletePending,
  });
  for (const [type, frame] of [
    [
      "state-observe",
      {
        type: "anchor",
        anchor: 2,
        observation: { ...file, kind: "directory" },
      },
    ],
    ["state-observe", { type: "anchor", anchor: 1, observation: file }],
    // The opening observation is the retired link ceiling.
    [
      "state-observe",
      { type: "anchor", anchor: 2, observation: { ...file, links: "2" } },
    ],
    [
      "state-observe",
      { type: "anchor", anchor: 2, observation: { ...file, size: "03" } },
    ],
    // Longer than the request, then noncanonical base64.
    ["state-observe-read", { type: "state-data", data: "YWJjZA==" }],
    ["state-observe-read", { type: "state-data", data: "YWJ=" }],
    ["state-observe-read", { type: "state-data", data: "YWJj", extra: 1 }],
    ["state-observe-retired", retired({}, "false")],
    ["state-observe-retired", { ...retired({}), extra: null }],
    ["state-observe-retired", retired({ size: "4" })],
    ["state-observe-retired", retired({ lastWriteTime: "116444736000000001" })],
    ["state-observe-retired", retired({ attributes: 33 })],
    ["state-observe-retired", retired({ links: "2" })],
    ["state-observe-retired", retired({ kind: "reparse" })],
  ]) {
    const fake = observationHost(Buffer.from("abc"), (request) =>
      request.type === type ? frame : undefined,
    );
    const { directory } = await observeFake(t, fake);
    const operation =
      type === "state-observe"
        ? directory.observeState("record")
        : directory
            .observeState("record")
            .then((observed) =>
              type === "state-observe-read"
                ? observed.read({ maxBytes: 3 })
                : observed.observeRetired(),
            );
    await assert.rejects(operation, anchorFailure("protocol"), type);
    assert.equal(fake.killed, true);
  }
});

test("fake Windows state file creation frames one bounded body and decodes its reply strictly", async (t) => {
  const content = Buffer.alloc(READ_CHUNK, 7);
  const created = (fields) => ({
    type: "state-file",
    anchor: 2,
    written: observedFile(content.length),
    observation: observedFile(content.length),
    ...fields,
  });
  const fake = observationHost(Buffer.alloc(0), (request) =>
    request.type === "state-create-file" ? created() : undefined,
  );
  const { filesystem, directory } = await observeFake(t, fake);
  const start = fake.requests.length;
  for (const bytes of [
    Buffer.alloc(0),
    Buffer.alloc(READ_CHUNK + 1),
    new Uint8Array(1),
    "a",
  ])
    assert.throws(() => directory.createStateFile("record", bytes), TypeError);
  assert.equal(fake.requests.length, start);

  const file = await directory.createStateFile("record", content);
  const { body, ...frame } = fake.requests.at(-1);
  assert.deepEqual(frame, {
    id: start + 1,
    type: "state-create-file",
    parent: 1,
    name: "record",
    length: body.length,
  });
  assert.deepEqual(Buffer.from(body, "base64"), content);
  assert.ok(Object.isFrozen(file));
  assert.ok(file.written.isFile());
  assert.equal(file.stat.size, BigInt(content.length));
  await file.anchor.close();
  assert.deepEqual(fake.requests.at(-1), {
    id: start + 2,
    type: "release",
    anchor: 2,
  });
  await filesystem.close();

  for (const reply of [
    created({ observation: { ...OBSERVATION, kind: "directory" } }),
    created({ written: undefined }),
  ]) {
    const broken = observationHost(Buffer.alloc(0), (request) =>
      request.type === "state-create-file" ? reply : undefined,
    );
    const { directory: parent } = await observeFake(t, broken);
    await assert.rejects(
      parent.createStateFile("record", Buffer.from("a")),
      anchorFailure("protocol"),
    );
    assert.equal(broken.killed, true);
  }
});

test(
  "Windows package slices stop before another open and retire refused listing groups",
  {
    skip: !windowsX64,
  },
  async () => {
    const script = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
$Zero = [IntPtr]::Zero
$Invariant = [Globalization.CultureInfo]::InvariantCulture
$FrameLimit = 262144
$Listings = [Collections.Generic.Dictionary[long, object]]::new()
$PackageGuardState = @{ root = [long]1; collecting = $true; coverage = $null }
$PackageOwnedEventIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$PackageForeignIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$PackageVolumeEventIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$probe = @{ opens = 0; closes = 0; started = 0; fail = $true; lines = [Collections.Generic.List[string]]::new() }
${PACKAGE_BATCH_SCRIPT}
function Get-Anchor($Id, $Kind) { return @{ chain = @(@{ path = 'C:\parent' }) } }
function Get-Leaf($Anchor) { return $Anchor.chain[0] }
function Assert-Component($Name) { if ($Name -notin @('one', 'two')) { throw 'Unexpected name.' } }
function Join-Component($Parent, $Name) { return "$Parent\$Name" }
function Test-Same($Left, $Right) { return $Left -ceq $Right }
function Send-Line($Json) { $probe.lines.Add($Json) }
function Format-PackageRetirement($Failure) { return '' }
function Send-PackageNativeRefusal($Id, $Reason, $Stage, $Status, $CloseStatus, $Retirement) {
  Send-Line "$Reason/$Stage/$Status"
}
function Open-Entry($Parent, $Name, $Path, $Directory, $ShareDelete, $Acquired) {
  $probe.opens += 1
  if ($Name -cne 'one') { throw 'Cancellation allowed a second open.' }
  $Acquired.Add(@{ handle = [IntPtr]1 })
  $PackageInput.buffer[0] = [char]33
  $read = [Threading.Tasks.TaskCompletionSource[int]]::new()
  $read.SetResult(1)
  $PackageInput.read = $read.Task
  return @{ kind = 'file'; fileId = '00000000000000000000000000000001'; links = '1' }
}
function Invoke-Native($Name, $Handle) {
  if ($Name -ne 'CloseHandle' -or $Handle -ne [IntPtr]1) { throw 'Unexpected close.' }
  $probe.closes += 1
  return ,@(1, 0)
}
$PackageInput.clock = [Diagnostics.Stopwatch]::StartNew()
$PackageInput.budget = 10000
Bind-PackageChildren @{
  id = 1; parent = [long]1
  members = [string[]]@('one', 'file', '00000000000000000000000000000001',
    'two', 'file', '00000000000000000000000000000002')
}
if ($probe.opens -ne 1 -or $probe.closes -ne 1 -or
    $probe.lines.Count -ne 1 -or (ConvertFrom-Json $probe.lines[0]).reason -cne 'package-deadline') {
  throw 'Canceled binding did not retire before refusing.'
}

function Close-ListingCursor($Cursor, $Checked) {
  if (-not $Checked) { throw 'Expected a checked cursor close.' }
  $probe.closes += 1
  $null = $Listings.Remove($Cursor)
}
function Start-Listing($Request, $Batch) {
  $probe.started += 1
  if ($probe.fail -and $Request.anchor -eq 2) {
    Send-PackageListingRefusal $Request.id 'package-list' 'query-package-list-reopen' 5
    return
  }
  $Listings.Add($Request.anchor, @{ anchor = $Request.anchor; package = $true; retiring = $false })
  $Batch.pages.Add('{}')
}
$PackageInput.clock = [Diagnostics.Stopwatch]::StartNew()
$PackageInput.cancelled = $false
$PackageBindings.Add([long]2, @{})
$listing = @{ id = 2; members = [string[]]@('1', '', '2', '') }
Send-PackageListings $listing
if ($probe.started -ne 2 -or $probe.closes -ne 2 -or $Listings.Count -ne 0 -or
    $probe.lines[1] -cne 'package-list/query-package-list-reopen/5') {
  throw 'Later-parent refusal lost the primary failure or left a live cursor.'
}
$probe.fail = $false
Send-PackageListings $listing
if ($Listings.Count -ne 2 -or (ConvertFrom-Json $probe.lines[2]).type -cne 'package-pages') {
  throw 'Next verification could not restart the group.'
}
$null = Close-PackageListings
if ($Listings.Count -ne 0 -or $probe.closes -ne 4) { throw 'Cursor teardown was not checked.' }
$State.code = 0
`;
    assert.equal(await runFixtureScript(observeNativeHost, script), 0);
  },
);

test(
  "Windows package enumeration retains a pending buffer after a wait fault",
  { skip: !windowsX64 },
  async () => {
    const script = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
$Zero = [IntPtr]::Zero
$Marshal = [Runtime.InteropServices.Marshal]
$probe = @{ stage = 'poll' }
${PACKAGE_BATCH_SCRIPT}
function Read-UInt32([IntPtr]$Pointer, [int]$Offset) {
  return [uint32]([long]$Marshal::ReadInt32($Pointer, $Offset) -band 0xFFFFFFFFL)
}
function Invoke-Native($Name, $Handle, $Argument) {
  if ($Handle -ne $listing.handle) { throw 'Unexpected listing handle.' }
  if ($probe.stage -eq 'poll' -and $Name -eq 'WaitForSingleObject') {
    throw [IO.IOException]::new('Synthetic enumeration wait fault.')
  }
  if ($Name -eq 'CancelIoEx' -and $Argument -eq $Zero) { return ,@(1, 0) }
  if ($Name -ne 'WaitForSingleObject' -or $Argument -ne 100) {
    throw 'Unexpected listing retirement call.'
  }
  if ($probe.stage -eq 'pending') { return ,@(258, 0) }
  # Stand in for the kernel writing completion into the still-owned buffer.
  $Marshal::WriteInt64($listing.pending, 0, 0xC0000120L)
  return ,@(0, 0)
}
$io = $Marshal::AllocHGlobal(16)
$original = $io
$listing = @{ handle = [IntPtr]1; pending = $Zero }
try {
  $Marshal::WriteInt64($io, 0, 0x103)
  $PackageInput.clock = [Diagnostics.Stopwatch]::StartNew()
  $PackageInput.budget = 10000
  try {
    $null = Wait-PackageListing $listing ([ref]$io)
    throw 'Enumeration wait did not fault.'
  } catch [IO.IOException] {}
  if ($io -ne $Zero -or $listing.pending -ne $original) {
    throw 'Faulted enumeration lost cursor ownership.'
  }
  $probe.stage = 'pending'
  if ((Stop-PackageListing $listing) -ne 258 -or $listing.pending -ne $original) {
    throw 'Unsettled enumeration released its buffer.'
  }
  $probe.stage = 'settled'
  if ($null -ne (Stop-PackageListing $listing) -or $listing.pending -ne $Zero) {
    throw 'Completed cancellation did not release its buffer.'
  }
  $State.code = 0
} finally {
  if ($io -ne $Zero) { $Marshal::FreeHGlobal($io) }
  if ($listing.pending -ne $Zero -and $listing.pending -ne $io) {
    $Marshal::FreeHGlobal($listing.pending)
  }
}
`;
    assert.equal(await runFixtureScript(observeNativeHost, script), 0);
  },
);

test(
  "Windows native name queries refuse incomplete and failed results",
  { skip: !windowsX64 },
  async () => {
    const directory = {
      ...OBSERVATION,
      kind: "directory",
      size: "0",
      attributes: 0x10,
    };
    const later = {
      ...directory,
      lastWriteTime: "116444736000000002",
      changeTime: "116444736000000002",
    };
    const changedAttributes = { ...later, attributes: 0x11 };
    const laterAgain = {
      ...later,
      lastWriteTime: "116444736000000003",
      changeTime: "116444736000000003",
    };
    const match = {
      name: "x",
      shortName: null,
      kind: "file",
      fileId: OBSERVATION.fileId,
    };
    const differentMatch = {
      ...match,
      fileId: "00000000000000000000000000000001",
    };
    const differentAlias = { ...match, shortName: "X~1" };
    const script = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
$Marshal = [Runtime.InteropServices.Marshal]
$Zero = [IntPtr]::Zero
$DirectoryBufferSize = 32 * 1024
$ListingLimit = 100000
$Sizes = @{ UnicodeString = 16; IoStatusBlock = 16; BothNameOffset = 114; BothShortLengthOffset = 88; BothShortNameOffset = 90 }
${DIRECTORY_NAME_QUERY_SCRIPT}

function Read-UInt32([IntPtr]$Pointer, [int]$Offset) {
  return [uint32]$Marshal::ReadInt32($Pointer, $Offset)
}

function Invoke-Native([string]$Operation) {
  if ($Operation -ne 'NtQueryDirectoryFile' -or $args[10] -ne 1) {
    throw 'Expected only the first directory query.'
  }
  $Marshal::WriteInt64($args[4], 8, $bytes)
  $buffer = $args[5]
  $Marshal::WriteInt32($buffer, 0, 0)
  $Marshal::WriteInt32($buffer, 60, 2)
  $Marshal::WriteByte($buffer, 88, 0)
  $Marshal::WriteInt16($buffer, 114, [int16][char]'x')
  return ,@($status, 0)
}

# Clean no-match is the positive control. A reported count that stops
# before the name cannot use bytes beyond that count, even on success.
$status = 0xC000000FL
$bytes = 0
$result = Query-LiteralName $Zero 'x'
if ($null -eq $result -or $result.status -ne 'no-such-file' -or $result.match -ne 'null') {
  $State.code = 3; return
}
$bytes = 114
if ($null -ne (Query-LiteralName $Zero 'x')) { $State.code = 4; return }
$status = 0
if ($null -ne (Query-LiteralName $Zero 'x')) { $State.code = 5; return }
$status = 0x80000005L # STATUS_BUFFER_OVERFLOW
if ($null -ne (Query-LiteralName $Zero 'x')) { $State.code = 6; return }
$status = 0xC0000022L # STATUS_ACCESS_DENIED
$bytes = 0
if ($null -ne (Query-LiteralName $Zero 'x')) { $State.code = 7; return }

# Exercise the held-parent window without timing a concurrent NTFS write.
function Test-Same($Left, [string]$Right) {
  return [string]::Equals($Left, $Right, [StringComparison]::Ordinal)
}
function Get-Leaf($Anchor) { return $Anchor }
function Get-Anchor($Id, $Kind) { return @{ kind = $Kind } }
function Get-HeldObservation($Entry) {
  return (Read-ProbeObservation $probe.observations[$probe.closed])
}
function Read-ProbeObservation($Json) {
  $observation = ConvertFrom-Json $json
  $observation | Add-Member -NotePropertyName json -NotePropertyValue $json
  return $observation
}
function Open-Native($Entry, $Name, $Access, $Share, $Options) {
  $probe.opened += 1
  if ($probe.opened -eq $probe.failOpen) { return @{ handle = $null } }
  return @{ handle = [IntPtr]$probe.opened }
}
function Invoke-Native([string]$Operation, [IntPtr]$Handle) {
  if ($Operation -eq 'NtQueryDirectoryFile') {
    if ($Handle.ToInt64() -ne $probe.opened -or $args[6] -ne 63 -or $args[8] -ne $Zero) {
      throw 'Expected unfiltered enumeration on the current query handle.'
    }
    if ($probe.nextRecord -eq $probe.records.Count) {
      return ,@($probe.endStatus, 0)
    }
    $item = $probe.records[$probe.nextRecord]
    $probe.nextRecord += 1
    $buffer = $args[4]
    $name = [Text.Encoding]::Unicode.GetBytes($item.name)
    $short = [Text.Encoding]::Unicode.GetBytes($item.shortName)
    $Marshal::WriteInt32($buffer, 0, 0)
    $Marshal::WriteInt32($buffer, 56, 32)
    $Marshal::WriteInt32($buffer, 60, $name.Length)
    $Marshal::WriteByte($buffer, 72, $item.id)
    $Marshal::WriteByte($buffer, 88, $short.Length)
    $Marshal::Copy($short, 0, [IntPtr]::Add($buffer, 90), $short.Length)
    $Marshal::Copy($name, 0, [IntPtr]::Add($buffer, 114), $name.Length)
    $Marshal::WriteInt64($args[3], 8, 114 + $name.Length)
    return ,@(0, 0)
  }
  if ($Operation -ne 'CloseHandle' -or $Handle.ToInt64() -ne $probe.opened) {
    throw 'Expected to close the current query handle.'
  }
  $probe.closeAttempts += 1
  if ($Handle.ToInt64() -eq $probe.failClose) { return ,@(0, 6) }
  $probe.closed += 1
  return ,@(1, 0)
}
function Get-Observation([IntPtr]$Handle) {
  $json = $probe.freshObservations[$Handle.ToInt64() - 1]
  if ($null -eq $json) { $json = $probe.observations[$probe.closed] }
  $observation = Read-ProbeObservation $json
  if ($Handle.ToInt64() -eq $probe.failIdentity) { $observation.fileId = 'wrong' }
  return $observation
}
function Test-Identity($Entry, $Observation) { return $Observation.fileId -ne 'wrong' }
function Query-LiteralName([IntPtr]$Handle, [string]$Name) {
  if ($Handle.ToInt64() -eq $probe.failIdentity) { throw 'Queried a different parent.' }
  return $probe.results[$Handle.ToInt64() - 1]
}
function Compare-OrdinalName([string]$Left, [string]$Right) {
  if ($Left -ceq $probe.failComparison) { return $null }
  return [StringComparer]::OrdinalIgnoreCase.Equals($Left, $Right)
}
function Format-ListingName([string]$Name) { return $Name }
function Get-Kind([uint32]$Attributes) { return 'file' }
function Format-FileId([IntPtr]$Pointer, [int]$Offset) {
  return $Marshal::ReadByte($Pointer, $Offset).ToString('x32')
}
function Send-Line($Json) { $probe.reply = ConvertFrom-Json $Json }
function Send-Refusal($Id, $Reason) {
  $probe.reason = $Reason
  $probe.closedAtRefusal = $probe.closed
}

$DirectoryAccess = 0
$ShareHeld = 0
$OpenOptions = 0
$before = '${JSON.stringify(directory)}'
$after = '${JSON.stringify(later)}'
$changedAttributes = '${JSON.stringify(changedAttributes)}'
$laterAgain = '${JSON.stringify(laterAgain)}'
$miss = @{ status = 'no-such-file'; match = 'null' }
$hit = @{ status = 'no-more-files'; match = '${JSON.stringify(match)}' }
$differentHit = @{ status = 'no-more-files'; match = '${JSON.stringify(differentMatch)}' }
$differentDosName = @{ status = 'no-more-files'; match = '${JSON.stringify(differentAlias)}' }
$request = @{ id = 1; parent = 1; name = 'x' }
function New-QueryProbe {
  return @{
    observations = @($before, $after, $after); results = @($miss, $miss)
    freshObservations = @($null, $null)
    opened = 0; closed = 0; closeAttempts = 0
    failOpen = 0; failIdentity = 0; failClose = 0
    records = @(); nextRecord = 0; endStatus = 0x80000006L; failComparison = ''
    reply = $null; reason = $null; closedAtRefusal = $null
  }
}
$probe = New-QueryProbe
Send-NameQuery $request
if ($null -eq $probe.reply -or $probe.reply.status -ne 'no-such-file' -or
  $probe.reply.observation.changeTime -ne '116444736000000002' -or
  $probe.opened -ne 2 -or $probe.closed -ne 2) { $State.code = 8; return }

$probe = New-QueryProbe
$probe.results = @($miss, $hit)
Send-NameQuery $request
if ($probe.reason -ne 'changed' -or $null -ne $probe.reply -or
  $probe.opened -ne 2 -or $probe.closedAtRefusal -ne 2) { $State.code = 9; return }

foreach ($failOpen in @(1, 2)) {
  $probe = New-QueryProbe
  $probe.failOpen = $failOpen
  Send-NameQuery $request
  $expected = if ($failOpen -eq 1) { 'query' } else { 'changed' }
  if ($probe.reason -ne $expected -or $null -ne $probe.reply -or
    $probe.opened -ne $failOpen -or $probe.closed -ne ($failOpen - 1)) { $State.code = 10; return }
}

$probe = New-QueryProbe
$probe.failIdentity = 2
Send-NameQuery $request
if ($probe.reason -ne 'changed' -or $null -ne $probe.reply -or
  $probe.opened -ne 2 -or $probe.closedAtRefusal -ne 2) { $State.code = 11; return }

$probe = New-QueryProbe
$probe.results = @($hit, $differentHit)
Send-NameQuery $request
if ($probe.reason -ne 'changed' -or $null -ne $probe.reply -or
  $probe.opened -ne 2 -or $probe.closedAtRefusal -ne 2) { $State.code = 12; return }

$probe = New-QueryProbe
$probe.observations[1] = $changedAttributes
Send-NameQuery $request
if ($probe.reason -ne 'changed' -or $null -ne $probe.reply -or
  $probe.opened -ne 1 -or $probe.closedAtRefusal -ne 1) { $State.code = 13; return }

$probe = New-QueryProbe
$probe.observations[2] = $laterAgain
Send-NameQuery $request
if ($probe.reason -ne 'changed' -or $null -ne $probe.reply -or
  $probe.opened -ne 2 -or $probe.closedAtRefusal -ne 2) { $State.code = 14; return }

foreach ($failClose in @(1, 2)) {
  $probe = New-QueryProbe
  $probe.failClose = $failClose
  $closeError = $null
  try { Send-NameQuery $request }
  catch { $closeError = $_.Exception.Message }
  if ($closeError -ne 'Name query handle did not close.' -or
    $probe.opened -ne $failClose -or $probe.closeAttempts -ne $failClose -or
    $probe.closed -ne ($failClose - 1) -or $null -ne $probe.reply -or $null -ne $probe.reason) {
    $State.code = 15; return
  }
}

foreach ($result in @($hit, $miss)) {
  $probe = New-QueryProbe
  $probe.results = @($result, $result)
  $probe.observations[2] = $laterAgain
  Send-NameQuery $request $true
  if ($null -eq $probe.reply -or $probe.reply.status -ne $result.status -or
    $probe.reply.observation.lastWriteTime -ne '116444736000000003' -or
    $probe.reply.observation.changeTime -ne '116444736000000003' -or
    $probe.opened -ne 2 -or $probe.closed -ne 2) { $State.code = 16; return }
}

# A stable first hit still needs independent corroboration, without a listing.
foreach ($different in @($differentHit, $differentDosName, $miss)) {
  $probe = New-QueryProbe
  $probe.results = @($hit, $different)
  $probe.observations = @($before, $before, $laterAgain)
  Send-NameQuery $request $true
  if ($probe.reason -ne 'changed' -or $null -ne $probe.reply -or
    $probe.opened -ne 2 -or $probe.closedAtRefusal -ne 2) { $State.code = 17; return }
}

$probe = New-QueryProbe
$probe.observations[2] = $changedAttributes
Send-NameQuery $request $true
if ($probe.reason -ne 'changed' -or $null -ne $probe.reply -or
  $probe.opened -ne 2 -or $probe.closedAtRefusal -ne 2) { $State.code = 18; return }

$probe = New-QueryProbe
$probe.observations = @($before, $before, $before)
$probe.freshObservations[0] = $after
Send-NameQuery $request $true
if ($null -eq $probe.reply -or $probe.reply.status -ne 'no-such-file' -or
  $probe.opened -ne 2 -or $probe.closed -ne 2) { $State.code = 19; return }

# The volume filter may omit a match that the ordinal comparator accepts.
# The hidden record alone negates a literal miss. Beside an exact hit, it
# negates uniqueness. Exercise both long and DOS names in later batches.
foreach ($hidden in @(
  @{ name = 'X'; shortName = ''; id = 2 },
  @{ name = 'other'; shortName = 'X'; id = 2 }
)) {
  $probe = New-QueryProbe
  $probe.observations = @($before, $before)
  $probe.records = @(@{ name = 'unrelated'; shortName = ''; id = 3 }, $hidden)
  Send-NameQuery $request
  if ($probe.reply.status -ne 'no-such-file') { $State.code = 20; return }
  $probe = New-QueryProbe
  $probe.observations = @($before, $before)
  $probe.records = @(@{ name = 'unrelated'; shortName = ''; id = 3 }, $hidden)
  Send-NameQuery $request $false $true
  if ($null -eq $probe.reply -or $probe.reply.status -ne 'no-more-files' -or
    $probe.reply.match.name -cne $hidden.name -or
    $probe.reply.match.fileId -ne ('{0:x32}' -f $hidden.id) -or $probe.closed -ne 1) {
    $State.code = 21; return
  }

  $probe = New-QueryProbe
  $probe.observations = @($before, $before)
  $probe.results = @($hit)
  $probe.records = @(@{ name = 'x'; shortName = ''; id = 1 }, $hidden)
  Send-NameQuery $request
  if ($probe.reply.match.name -cne 'x') { $State.code = 22; return }
  $probe = New-QueryProbe
  $probe.observations = @($before, $before)
  $probe.records = @(@{ name = 'x'; shortName = ''; id = 1 }, $hidden)
  Send-NameQuery $request $false $true
  if ($probe.reason -ne 'query' -or $null -ne $probe.reply -or
    $probe.closedAtRefusal -ne 1) { $State.code = 23; return }
}

$probe = New-QueryProbe
$probe.observations = @($before, $before)
$probe.records = @(@{ name = 'other'; shortName = 'OTHER~1'; id = 1 })
Send-NameQuery $request $false $true
if ($null -eq $probe.reply -or $probe.reply.status -ne 'no-such-file' -or
  $probe.closed -ne 1) { $State.code = 24; return }

foreach ($fault in @('compare', 'enumerate', 'changed')) {
  $probe = New-QueryProbe
  $probe.observations = @($before, $before)
  $probe.records = @(@{ name = 'x'; shortName = ''; id = 1 }, @{ name = 'other'; shortName = 'OTHER~1'; id = 2 })
  $expected = 'query'
  if ($fault -eq 'compare') { $probe.failComparison = 'OTHER~1' }
  elseif ($fault -eq 'enumerate') { $probe.endStatus = 0xC0000022L }
  else { $probe.observations[1] = $after; $expected = 'changed' }
  Send-NameQuery $request $false $true
  if ($probe.reason -ne $expected -or $null -ne $probe.reply -or
    $probe.closedAtRefusal -ne 1) { $State.code = 25; return }
}
$State.code = 0
`;
    assert.equal(
      await runFixtureScript(observeNativeHost, script),
      0,
      "Native query classification failed (3: clean miss, 4: nonzero miss, 5: truncated success, 6: overflow, 7: access denial, 8: parent timestamp recheck, 9: changed status, 10: failed reopen classification, 11: identity refusal after closure, 12: changed FileId, 13: non-timestamp change, 14: strict retry drift, 15: failed close, 16: stable routing result, 17: changed routing result, 18: non-timestamp routing change, 19: fresh-handle-only drift, 20: literal miss, 21: hidden ordinal match, 22: literal hit, 23: hidden ordinal ambiguity, 24: complete ordinal miss, 25: incomplete ordinal proof).",
    );
  },
);

// Removes the fixture only after every spawned host's retirement is
// verified, including hosts whose startup rejected; otherwise it is kept and
// reported.
async function withAnchorFixture(t, run, qualifiedFixture) {
  const root =
    qualifiedFixture?.path ??
    mkdtempSync(
      win32.join(realpathSync.native(tmpdir()), "agent-runner-anchors-"),
    );
  const hosts = [];
  const sessions = [];
  const observe = (child) => {
    const host = observeNativeHost(child);
    hosts.push(host);
    return host;
  };
  const start = async ({ beforeRequest, query = false, ...options } = {}) => {
    const open = query ? openWindowsQueryFilesystem : openWindowsFilesystem;
    const filesystem = await open({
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
      assignDosName: (file, shortName) =>
        assignDosName(observe, file, shortName),
      runScript: (script, input) => runFixtureScript(observe, script, input),
      raw: (input, continueListing) =>
        exchangeRaw(
          input,
          false,
          observe(spawnFilesystemHost()),
          continueListing,
        ),
    });
    completed = true;
  } finally {
    let verified = true;
    for (const filesystem of sessions) {
      await filesystem.close().catch(() => {
        if (qualifiedFixture) verified = false;
      });
      if (!(await filesystem.retired).verified) verified = false;
    }
    for (const host of hosts) {
      try {
        await host.ensureClosed();
      } catch {
        verified = false;
      }
    }
    if (!verified) {
      t.diagnostic(`Retained fixture with unverified retirement: ${root}`);
      if (completed) assert.fail("Host retirement was not verified.");
    } else if (qualifiedFixture) {
      // The enclosing qualification session closes before the cleanup hook.
      t.after(() => qualifiedFixture.cleanup());
    } else {
      rmSync(win32.toNamespacedPath(root), { recursive: true, force: true });
    }
  }
}

const CUSTODY_DUPLICATE_SCRIPT = String.raw`
param($Reader, $Writer, $Encoding, $State)
$Marshal = [Runtime.InteropServices.Marshal]
$Zero = [IntPtr]::Zero
${kernel32Prelude({
  CreateFileW: ["H", "H", "D", "D", "H", "D", "D", "H"],
  CloseHandle: ["B", "H"],
  OpenProcess: ["H", "D", "B", "D"],
  GetProcessTimes: ["B", "H", "H", "H", "H", "H"],
  DuplicateHandle: QUERY_DUPLICATE_SIGNATURE,
})}
function Stop-NativeProfile($Stage, $Status) { throw 'DuplicateHandle failed.' }
${QUERY_DUPLICATE_SCRIPT}
$request = ConvertFrom-Json ($Reader.ReadLine())
$file = $Marshal::StringToHGlobalUni('\\?\' + $request.path)
try {
  if ($request.target -eq 0) {
    $probe = Invoke-Native CreateFileW $file 0x10000 7 $Zero 3 0x02200000 $Zero
    if ($probe[0] -eq [IntPtr](-1)) {
      if ($probe[1] -eq 32) { $State.code = 32 }
    } else {
      Close-Native $probe[0]
      $State.code = 0
    }
    return
  }
  $original = (Invoke-Native CreateFileW $file 0x10081 3 $Zero 3 0x02200000 $Zero)[0]
  if ($original -eq [IntPtr](-1)) { throw 'Original fixture handle is unavailable.' }
  $target = $Zero
  $out = $Marshal::AllocHGlobal(32)
  try {
    $target = (Invoke-Native OpenProcess 0x1040 0 $request.target)[0]
    if ($target -eq $Zero) { throw 'Fixture filesystem host is unavailable.' }
    $times = Invoke-Native GetProcessTimes $target $out ([IntPtr]::Add($out, 8)) ([IntPtr]::Add($out, 16)) ([IntPtr]::Add($out, 24))
    if ($times[0] -eq 0 -or $Marshal::ReadInt64($out) -ne [long]$request.startTicks) {
      throw 'Fixture filesystem host generation changed.'
    }
    $duplicate = Copy-QueryPackageHandle $original $target $out
  } finally {
    if ($target -ne $Zero) { Close-Native $target }
    $Marshal::FreeHGlobal($out)
    if ((Invoke-Native CloseHandle $original)[0] -eq 0) { throw 'Fixture original did not close.' }
  }
  $receipt = [IO.File]::Open($request.receipt, [IO.FileMode]::CreateNew)
  try {
    $bytes = $Encoding.GetBytes($duplicate)
    $receipt.Write($bytes, 0, $bytes.Length)
  } finally { $receipt.Dispose() }
  $State.code = 0
} finally { $Marshal::FreeHGlobal($file) }
`;

async function bindFixturePackage(
  filesystem,
  parent,
  ownedPath,
  receipt,
  runScript,
) {
  const ordinary = await parent.openDirectory(witnessProfile);
  let stat;
  try {
    stat = await ordinary.stat();
  } finally {
    await ordinary.close();
  }
  const binding = queryEntryBinding({
    path: ownedPath,
    kind: "directory",
    stat,
  });
  const generation = await filesystem.generation();
  const run = (target) =>
    runScript(
      CUSTODY_DUPLICATE_SCRIPT,
      line({
        path: ownedPath,
        receipt,
        target,
        startTicks: generation.startTicks,
      }),
    );
  assert.equal(await run(generation.pid), 0);
  await filesystem.bindOwnedPackage(readFileSync(receipt, "utf8"), binding);
  return { binding, probeDelete: () => run(0) };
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
  "Windows anchors query long names, absence and DOS names independently",
  { skip: !windowsX64 },
  (t) =>
    withAnchorFixture(t, async ({ root, path, start, assignDosName }) => {
      const longName = "Long notes.txt";
      const shortName = "NOTES~7.TXT";
      const missing = "missing.txt";
      writeFileSync(path(longName), "notes");
      await assignDosName(path(longName), shortName);
      const filesystem = await start();
      const parent = await filesystem.openDirectory(root);
      const long = await parent.metadata(longName);
      const short = await parent.metadata(shortName);
      assert.equal(short.dev, long.dev);
      assert.equal(short.ino, long.ino);

      const byLong = await parent.queryName(longName);
      const absent = await parent.queryName(missing);
      const byShort = await parent.queryName(shortName);
      assert.equal(absent.entry, null);
      for (const result of [byLong, byShort]) {
        assert.equal(result.stats.dev, long.dev);
        assert.deepEqual(result.entry, {
          name: longName,
          shortName,
          admissible: true,
          kind: "file",
          ino: long.ino,
        });
      }
      assert.equal(await filesystem.compareControlName(".GiT", ".git"), true);
      assert.equal(await filesystem.compareControlName(missing, ".git"), false);
      await assert.rejects(
        filesystem.compareControlName("é", ".git"),
        anchorFailure("comparison"),
      );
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

    await filesystem.close();
    await second.close();
  }),
);

test(
  "Windows package guards detect a restored name",
  { skip: !windowsX64 },
  (t) =>
    withAnchorFixture(t, async ({ path, start, runScript }) => {
      // The pinned ancestry and the watches allow disjoint and confined activity.
      mkdirSync(path("parent", "packages"), { recursive: true });
      mkdirSync(path("parent", "packages", witnessProfile));
      const guardedName = path("parent", "packages", "entry");
      const movedName = path("parent", "packages", "moved-entry");
      writeFileSync(guardedName, "original");
      const requests = [];
      const query = await start({
        query: true,
        beforeRequest: (type) => requests.push(type),
      });
      const guarded = await query.openDirectory(path("parent", "packages"));
      const phase = () => 10_000;
      await bindFixturePackage(
        query,
        guarded,
        path("parent", "packages", witnessProfile),
        path("duplicate.txt"),
        runScript,
      );
      await guarded.guardPackageAncestry(
        phase,
        await guarded.openOwnedPackage(witnessProfile, phase),
      );
      assert.throws(
        () => renameSync(path("parent"), path("moved-parent")),
        renameRefused,
      );
      await guarded.listPackages(
        [guarded],
        phase,
        () => {},
        () => {},
      );
      await query.verifyPackageGuards(phase);
      requests.length = 0;
      writeFileSync(path("parent", "unrelated"), "unrelated");
      appendFileSync(guardedName, " updated");
      writeFileSync(
        path("parent", "packages", witnessProfile, "new"),
        "confined",
      );
      await query.verifyPackageGuards(phase);
      assert.deepEqual(requests, ["package-guards"]);

      // Rename and restore after the last successful check. Terminal
      // cancellation must observe the actual completion and retire cleanly.
      renameSync(guardedName, movedName);
      renameSync(movedName, guardedName);
      await assert.rejects(query.finishPackageGuards(phase), {
        code: "ERR_WINDOWS_FILESYSTEM_ANCHOR",
        reason: "package-break",
        stage: "query-package-guard-complete",
        nativeStatus: 0,
      });
      await query.close();
      assert.deepEqual(await query.retired, { verified: true });
      renameSync(path("parent"), path("moved-parent"));
      renameSync(path("moved-parent"), path("parent"));
    }),
);

const REPARSE_TOGGLE_SCRIPT = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
$Marshal = [Runtime.InteropServices.Marshal]
$Zero = [IntPtr]::Zero
${kernel32Prelude({
  CloseHandle: ["B", "H"],
  CreateFileW: ["H", "H", "D", "D", "H", "D", "D", "H"],
  DeviceIoControl: ["B", "H", "D", "H", "D", "H", "D", "H", "H"],
  GetFileInformationByHandleEx: ["B", "H", "D", "H", "D"],
})}
function Open-TestDirectory($Name, [uint32]$Access) {
  $text = $Marshal::StringToHGlobalUni($Name)
  try { return (Invoke-Native CreateFileW $text $Access 7 $Zero 3 0x2200000 $Zero)[0] }
  finally { $Marshal::FreeHGlobal($text) }
}
$template = Open-TestDirectory ($Reader.ReadLine()) 0
$directory = Open-TestDirectory ($Reader.ReadLine()) 0x40000000
$data = $Marshal::AllocHGlobal(16384)
$count = $Marshal::AllocHGlobal(4)
$attributes = $Marshal::AllocHGlobal(8)
try {
  if ($template -eq [IntPtr](-1) -or $directory -eq [IntPtr](-1)) { $State.code = 3; return }
  $read = Invoke-Native DeviceIoControl $template 0x900A8 $Zero 0 $data 16384 $count $Zero
  if ($read[0] -eq 0) { $State.code = 4; return }
  $length = $Marshal::ReadInt32($count)
  $set = Invoke-Native DeviceIoControl $directory 0x900A4 $data $length $Zero 0 $count $Zero
  if ($set[0] -eq 0) { $State.code = 5; return }
  try {
    $read = Invoke-Native GetFileInformationByHandleEx $directory 9 $attributes 8
    $changed = $read[0] -ne 0 -and ($Marshal::ReadInt32($attributes) -band 0x400) -ne 0
  } finally {
    $Marshal::WriteInt32($data, 4, 0)
    $removed = Invoke-Native DeviceIoControl $directory 0x900AC $data 8 $Zero 0 $count $Zero
  }
  $read = Invoke-Native GetFileInformationByHandleEx $directory 9 $attributes 8
  if (-not $changed -or $removed[0] -eq 0 -or $read[0] -eq 0 -or
      ($Marshal::ReadInt32($attributes) -band 0x400) -ne 0) { $State.code = 6; return }
  $State.code = 0
} finally {
  if ($template -ne [IntPtr](-1)) { Close-Native $template }
  if ($directory -ne [IntPtr](-1)) { Close-Native $directory }
  $Marshal::FreeHGlobal($attributes)
  $Marshal::FreeHGlobal($count)
  $Marshal::FreeHGlobal($data)
}
`;

test(
  "Windows package retirement refuses reparse metadata set and restored on the held Packages root",
  { skip: !windowsX64 },
  (t) =>
    withAnchorFixture(t, async ({ path, start, runScript }) => {
      mkdirSync(path("packages"));
      mkdirSync(path("target"));
      symlinkSync(path("target"), path("template"), "junction");
      const query = await start({ query: true });
      const root = await query.openDirectory(path("packages"));
      const phase = () => 10_000;
      await root.guardPackageAncestry(phase);
      await query.verifyPackageGuards(phase);
      const template = win32.toNamespacedPath(path("template"));
      const packages = win32.toNamespacedPath(path("packages"));
      assert.equal(
        await runScript(
          REPARSE_TOGGLE_SCRIPT,
          template + "\n" + packages + "\n",
        ),
        0,
        "The held root must become a junction and then an ordinary directory again.",
      );
      await query.verify();
      await assert.rejects(query.finishPackageGuards(phase), {
        code: "ERR_WINDOWS_FILESYSTEM_ANCHOR",
        reason: "package-break",
        stage: "query-package-guard-complete",
        nativeStatus: 0,
      });
      await query.close();
      assert.deepEqual(await query.retired, { verified: true });
    }),
);

test(
  "Windows package retirement requires a terminal record even when cancellation settles a rearm",
  { skip: !windowsX64 },
  async () => {
    const script = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
$Marshal = [Runtime.InteropServices.Marshal]
$Zero = [IntPtr]::Zero
${PACKAGE_GUARD_SCRIPT}

$probe = @{ rearmed = $false; cancelled = $false; retired = 0; bufferedStatus = 1022 }
$PackageGuardState.owned = [long]2
function Get-Anchor($Id, $Kind) { return @{ parent = @{}; name = '${witnessProfile}' } }
function Get-Leaf($Anchor) { return $Anchor }
function Test-PackageWatchBinding {}
function New-PackageWatchWitness($Parent, $Name) { return @{ name = $Name } }
function Test-PackageWatchCompletion($Guard, $Result) {
  if ($Result.status -ne 0 -or $Result.bytes -ne 100) { throw 'Expected the harmless first completion.' }
  return $true
}
function Submit-PackageWatch($Guard) {
  if ($Guard.pending -or $probe.rearmed) { throw 'Unexpected rearm.' }
  $probe.rearmed = $true
  $Guard.pending = $true
}
function Observe-PackageWatch($Guard, [uint32]$Wait) {
  if ($Guard.scope -ceq 'parent' -and -not $probe.rearmed) {
    $Guard.pending = $false
    return @{ pending = $false; status = 0; bytes = 100 }
  }
  if ($Guard.scope -ceq 'parent' -and -not $probe.cancelled) {
    # The second request has yet to reach the buffered overflow.
    return @{ pending = $true; status = 258; bytes = 0 }
  }
  $Guard.pending = $false
  return @{ pending = $false; status = 995; bytes = 0 }
}
function Invoke-Native($Name, $Handle, $Storage = $Zero) {
  if ($Name -ceq 'CancelIoEx') {
    if ($Handle -eq [IntPtr]1 -and $probe.rearmed) { $probe.cancelled = $true }
    return ,@(1, 0)
  }
  if ($Name -cne 'CloseHandle') { throw 'Unexpected native call.' }
  $probe.retired += 1
  return ,@(1, 0)
}
$id = 0
foreach ($scope in @('parent', 'packages', 'volume')) {
  $id += 1
  $PackageGuards.Add(@{ scope = $scope; handle = [IntPtr]$id; storage = $Zero
    pending = $true; witness = $null; witnessSeen = $false; witnessName = $null })
}
$result = Close-PackageGuards 5000 $true
if ($result.coverage.stage -cne 'query-package-watch-fence' -or
    $result.coverage.status -ne 258 -or $null -ne $result.retirement -or
    -not $probe.cancelled -or $probe.bufferedStatus -ne 1022 -or
    $probe.retired -ne 3 -or $PackageGuards.Count -ne 0) {
  throw 'Cancellation certified an undrained stream or lost checked retirement.'
}
$State.code = 0
`;
    assert.equal(await runFixtureScript(observeNativeHost, script), 0);
  },
);

test(
  "Windows package retirement rejects contradictory witness records in one batch",
  { skip: !windowsX64 },
  async () => {
    const script = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
$Marshal = [Runtime.InteropServices.Marshal]
$Zero = [IntPtr]::Zero
${PACKAGE_GUARD_SCRIPT}
function Get-Anchor($Id, $Kind) { return @{} }
function Get-Leaf($Anchor) { return $Anchor }
function Test-Same($Left, $Right) { return $Left -ceq $Right }
function Read-UInt32([IntPtr]$Pointer, [int]$Offset) {
  return [uint32]$Marshal::ReadInt32($Pointer, $Offset)
}
function Write-WitnessRecord([IntPtr]$Record, [int]$Next, [int]$Action) {
  $name = [Text.Encoding]::Unicode.GetBytes('marker')
  $Marshal::WriteInt32($Record, 0, $Next)
  $Marshal::WriteInt32($Record, 4, $Action)
  $Marshal::WriteInt64($Record, 64, 5)
  $Marshal::WriteInt64($Record, 72, 7)
  $Marshal::WriteInt32($Record, 80, $name.Length)
  $Marshal::Copy($name, 0, [IntPtr]::Add($Record, 84), $name.Length)
}
$data = $Marshal::AllocHGlobal(192)
try {
  $guard = @{
    scope = 'volume'; capacity = 192; buffer = $data; witnessName = 'marker'; witnessSeen = $false
    witness = @{ fileId = '00000000000000000000000000000005'
      parent = @{ fileId = '00000000000000000000000000000007' } }
  }
  Write-WitnessRecord $data 0 1
  if (-not (Test-PackageWatchRecords $guard 96) -or -not $guard.witnessSeen) { throw 'Creation was not accepted.' }
  foreach ($action in @(1, 2, 4, 5)) {
    $guard.witnessSeen = $false
    Write-WitnessRecord $data 96 1
    Write-WitnessRecord ([IntPtr]::Add($data, 96)) 0 $action
    if (Test-PackageWatchRecords $guard 192) { throw 'Contradictory terminal batch was accepted.' }
  }
} finally { $Marshal::FreeHGlobal($data) }
$State.code = 0
`;
    assert.equal(await runFixtureScript(observeNativeHost, script), 0);
  },
);

test(
  "Windows package retirement observes and removes terminal witnesses",
  { skip: !windowsX64 },
  (t) =>
    withAnchorFixture(t, async ({ path, start, runScript }) => {
      mkdirSync(path("packages", witnessProfile), { recursive: true });
      const query = await start({ query: true });
      const root = await query.openDirectory(path("packages"));
      const phase = () => 10_000;
      const ordinary = await root.openDirectory(witnessProfile);
      await assert.rejects(
        root.guardPackageAncestry(phase, ordinary),
        anchorFailure("changed"),
      );
      await ordinary.close();
      await bindFixturePackage(
        query,
        root,
        path("packages", witnessProfile),
        path("duplicate.txt"),
        runScript,
      );
      await root.guardPackageAncestry(
        phase,
        await root.openOwnedPackage(witnessProfile, phase),
      );
      await root.completePackageCollection(phase);
      writeFileSync(path("packages", witnessProfile, "earlier"), "confined");
      writeFileSync(path("unrelated"), "disjoint");
      await query.finishPackageGuards(phase);
      await query.close();
      assert.deepEqual(await query.retired, { verified: true });
      assert.deepEqual(readdirSync(path()).sort(), [
        "duplicate.txt",
        "packages",
        "unrelated",
      ]);
      assert.deepEqual(readdirSync(path("packages", witnessProfile)), [
        "earlier",
      ]);
    }),
);

test(
  "Windows package retirement refuses overflow buffered after a clean drain",
  { skip: !windowsX64 },
  (t) =>
    withAnchorFixture(t, async ({ path, start, runScript }) => {
      mkdirSync(path("packages", witnessProfile), { recursive: true });
      const query = await start({ query: true });
      const root = await query.openDirectory(path("packages"));
      const phase = () => 10_000;
      await bindFixturePackage(
        query,
        root,
        path("packages", witnessProfile),
        path("duplicate.txt"),
        runScript,
      );
      await root.guardPackageAncestry(
        phase,
        await root.openOwnedPackage(witnessProfile, phase),
      );
      await query.verifyPackageGuards(phase);

      // The first harmless completion leaves notifications buffered on the
      // same file object. Fill that buffer entirely with confined events.
      for (let index = 0; index < 256; index++) {
        writeFileSync(path("packages", witnessProfile, "entry-" + index), "");
      }
      await assert.rejects(query.finishPackageGuards(phase), (error) => {
        assert.equal(error.code, "ERR_WINDOWS_FILESYSTEM_ANCHOR");
        assert.equal(error.reason, "package-break");
        assert.equal(error.stage, "query-package-guard-complete");
        assert.ok([1022, 234].includes(error.nativeStatus));
        assert.equal(error.packageCleanup, undefined);
        return true;
      });
      await query.close();
      assert.deepEqual(await query.retired, { verified: true });
    }),
);

test(
  "Windows package binding refuses files linked outside the watched tree",
  { skip: !windowsX64 },
  (t) =>
    withAnchorFixture(t, async ({ path, start }) => {
      mkdirSync(path("packages"));
      writeFileSync(path("outside"), "shared object");
      linkSync(path("outside"), path("packages", "entry"));
      const query = await start({ query: true });
      const root = await query.openDirectory(path("packages"));
      const phase = () => 10_000;
      await root.guardPackageAncestry(phase);
      const { entries } = await root.list();
      assert.equal(entries.length, 1);
      await assert.rejects(
        root.bindPackages(entries, (await root.stat()).dev, phase),
        anchorFailure("links"),
      );
      await query.close();
      assert.deepEqual(await query.retired, { verified: true });
    }),
);

test(
  "Windows package retirement refuses a transient hard link outside both watched paths",
  { skip: !windowsX64 },
  (t) =>
    withAnchorFixture(t, async ({ path, start }) => {
      mkdirSync(path("local", "packages"), { recursive: true });
      mkdirSync(path("outside"));
      const source = path("local", "packages", "entry");
      const alias = path("outside", "alias");
      writeFileSync(source, "shared object");
      const query = await start({ query: true });
      const root = await query.openDirectory(path("local", "packages"));
      const phase = () => 10_000;
      const { stats } = await root.guardPackageAncestry(phase);
      const { entries } = await root.list();
      assert.equal(entries.length, 1);
      const [bound] = await root.bindPackages(entries, stats.dev, phase);
      assert.equal((await bound.stat()).nlink, 1n);
      await root.completePackageCollection(phase);

      linkSync(source, alias);
      assert.equal(lstatSync(source).nlink, 2);
      unlinkSync(alias);
      assert.equal((await bound.stat()).nlink, 1n);

      await assert.rejects(query.finishPackageGuards(phase), {
        code: "ERR_WINDOWS_FILESYSTEM_ANCHOR",
        reason: "package-break",
        stage: "query-package-link-change",
        nativeStatus: 0,
      });
      await query.close();
      assert.deepEqual(await query.retired, { verified: true });
    }),
);

test(
  "Windows package binding refuses a transient hard link drained after listing",
  { skip: !windowsX64 },
  (t) =>
    withAnchorFixture(t, async ({ path, start }) => {
      mkdirSync(path("local", "packages"), { recursive: true });
      mkdirSync(path("outside"));
      const source = path("local", "packages", "entry");
      const alias = path("outside", "alias");
      writeFileSync(source, "shared object");
      const query = await start({ query: true });
      const root = await query.openDirectory(path("local", "packages"));
      const phase = () => 10_000;
      const { stats } = await root.guardPackageAncestry(phase);
      const entries = [];
      await root.listPackages(
        [root],
        phase,
        (_index, entry) => entries.push(entry),
        () => {},
      );
      assert.equal(entries.length, 1);
      linkSync(source, alias);
      assert.equal(lstatSync(source).nlink, 2);
      unlinkSync(alias);
      assert.equal(lstatSync(source).nlink, 1);
      // Force a successful drain while this file ID is still unbound.
      await query.verifyPackageGuards(phase);
      await assert.rejects(root.bindPackages(entries, stats.dev, phase), {
        code: "ERR_WINDOWS_FILESYSTEM_ANCHOR",
        reason: "package-break",
        stage: "query-package-link-change",
        nativeStatus: 0,
      });
      await query.close();
      assert.deepEqual(await query.retired, { verified: true });
    }),
);

test(
  "Windows custody duplicate blocks deletion after original handle closes",
  { skip: !windowsX64 },
  withWindowsQueryFixture(async (t) => {
    const fixture = await createWindowsQueryFixture("agent-runner-custody-");
    await withAnchorFixture(
      t,
      async ({ path, start, runScript }) => {
        const ownedPath = path("Packages", witnessProfile);
        mkdirSync(ownedPath, { recursive: true });
        const filesystem = await start({ query: true });
        const parent = await filesystem.openDirectory(path("Packages"));
        const { binding, probeDelete } = await bindFixturePackage(
          filesystem,
          parent,
          ownedPath,
          path("duplicate.txt"),
          runScript,
        );
        await assert.rejects(
          parent.openDirectory(witnessProfile),
          anchorFailure("denied"),
        );
        const observation = await parent.openOwnedPackage(
          witnessProfile,
          () => 10_000,
        );
        assert.deepEqual(
          queryEntryBinding({
            path: ownedPath,
            kind: "directory",
            stat: await observation.stat(),
          }),
          binding,
        );
        await observation.close();
        assert.equal(await probeDelete(), 32);
        assert.throws(
          () => renameSync(ownedPath, path("Packages", "moved")),
          renameRefused,
        );

        await filesystem.close();
        assert.deepEqual(await filesystem.retired, { verified: true });
        assert.equal(await probeDelete(), 0);
        renameSync(ownedPath, path("Packages", "moved"));
      },
      fixture,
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
  "Windows anchors read regular files through held handles",
  { skip: !windowsX64 },
  (t) =>
    withAnchorFixture(t, async ({ root, path, start }) => {
      const filesystem = await start();
      const base = await filesystem.openDirectory(root);
      for (const size of [0, 1, READ_CHUNK, 100_000]) {
        const name = `size-${size}`;
        const bytes = Buffer.from(
          Array.from({ length: size }, (_, index) => index % 251),
        );
        writeFileSync(path(name), bytes);
        const file = await base.openFile(name);
        const options = { maxBytes: size, links: "single" };
        const reading = file.read(options);
        const results =
          size > READ_CHUNK
            ? await Promise.all([reading, file.read(options)])
            : [await reading];
        for (const result of results) {
          assert.deepEqual(result.bytes, bytes);
          assert.equal(result.stats.size, BigInt(size));
          assert.equal(result.stats.nlink, 1n);
        }
      }

      writeFileSync(path("original"), "original");
      linkSync(path("original"), path("link"));
      const linked = await base.openFile("link");
      const result = await linked.read({ maxBytes: 8, links: "any" });
      assert.deepEqual(result.bytes, Buffer.from("original"));
      assert.equal(result.stats.nlink, 2n);
      await assert.rejects(
        linked.read({ maxBytes: 8, links: "single" }),
        anchorFailure("links"),
      );
      await assert.rejects(
        linked.read({ maxBytes: 7, links: "any" }),
        anchorFailure("limit"),
      );

      writeFileSync(path("streams"), "unnamed");
      writeFileSync(path("streams:extra"), "named");
      const streamed = await base.openFile("streams");
      await assert.rejects(
        streamed.read({ maxBytes: 7, links: "single" }),
        anchorFailure("streams"),
      );

      writeFileSync(path("replace"), "held");
      const replaced = await base.openFile("replace", {
        testFault: "share-delete",
      });
      renameSync(path("replace"), path("moved"));
      writeFileSync(path("replace"), "replacement");
      await assert.rejects(
        replaced.read({ maxBytes: 0, links: "single" }),
        anchorFailure("changed"),
      );

      writeFileSync(path("protected"), "held");
      await base.openFile("protected", { testFault: "rebound-name" });
      assert.throws(
        () => renameSync(path("protected"), path("renamed")),
        renameRefused,
      );
    }),
);

test("Windows reads bound concurrent change", { skip: !windowsX64 }, (t) =>
  withAnchorFixture(t, async ({ root, path, start }) => {
    const original = Buffer.alloc(READ_CHUNK, 3);
    for (const name of ["limited", "grown", "stable"])
      writeFileSync(path(name), original);

    let mutate;
    const filesystem = await start({
      beforeRequest(type) {
        if (type !== "read-next" || mutate === undefined) return;
        const action = mutate;
        mutate = undefined;
        action();
      },
    });
    const base = await filesystem.openDirectory(root);
    const single = (maxBytes) => ({ maxBytes, links: "single" });
    const appended = Buffer.from([4, 5]);
    const grown = Buffer.concat([original, appended]);
    for (const [name, maxBytes, reason] of [
      ["limited", original.length, "limit"],
      ["grown", grown.length, "changed"],
    ]) {
      const file = await base.openFile(name);
      mutate = () => appendFileSync(path(name), appended);
      await assert.rejects(file.read(single(maxBytes)), anchorFailure(reason));
      assert.equal(mutate, undefined);
      assert.deepEqual((await file.read(single(grown.length))).bytes, grown);
    }

    const rebound = await base.openFile("stable", {
      testFault: "rebound-name",
    });
    const heldEvidence = async () => {
      const { dev, ino, nlink, size, birthtimeNs, mtimeNs, ctimeNs } =
        await rebound.stat();
      return { dev, ino, nlink, size, birthtimeNs, mtimeNs, ctimeNs };
    };
    const before = await heldEvidence();
    mutate = () => writeFileSync(path("stable.rebound"), original);
    await assert.rejects(
      rebound.read(single(original.length)),
      anchorFailure("changed"),
    );
    assert.equal(mutate, undefined);
    assert.deepEqual(await heldEvidence(), before);
    const stable = await base.openFile("stable");
    assert.deepEqual(
      (await stable.read(single(original.length))).bytes,
      original,
    );
  }),
);

test(
  "Windows anchor verification rereads recorded content",
  { skip: !windowsX64 },
  (t) =>
    withAnchorFixture(t, async ({ root, path, start }) => {
      let continuations = 0;
      let beforeStep;
      const filesystem = await start({
        beforeRequest(type) {
          if (type === "verify") continuations = 0;
          if (type === "verify-next") {
            continuations++;
            beforeStep?.(continuations);
          }
        },
      });
      const base = await filesystem.openDirectory(root);
      const single = (maxBytes) => ({ maxBytes, links: "single" });
      async function record(name, size, testFault) {
        writeFileSync(path(name), Buffer.alloc(size));
        const anchor = await base.openFile(name, { testFault });
        await anchor.read(single(size));
        return anchor;
      }

      async function verifyChanged(expectedSteps, mutateAt, mutate) {
        beforeStep = (step) => {
          if (step === mutateAt) mutate();
        };
        try {
          await assert.rejects(filesystem.verify(), anchorFailure("changed"));
          assert.equal(continuations, expectedSteps);
        } finally {
          beforeStep = undefined;
        }
      }

      writeFileSync(path("small"), "a");
      const small = await base.openFile("small");
      const exact = await record("exact", READ_CHUNK);
      const large = await record("large", 100_000);
      await Promise.all([
        small.read({ maxBytes: 1, links: "any" }),
        filesystem.verify(),
      ]);
      assert.equal(continuations, 7);
      assert.deepEqual((await small.read(single(1))).bytes, Buffer.from("a"));

      appendFileSync(path("small"), "b");
      await assert.rejects(small.read(single(2)), anchorFailure("changed"));
      await verifyChanged(1);
      await small.close();
      await exact.close();

      const released = Promise.withResolvers();
      beforeStep = (step) => {
        // Forward the first continuation before enqueuing the release.
        if (step === 1) queueMicrotask(() => released.resolve(large.close()));
      };
      await Promise.all([
        filesystem.verify().then(() => assert.equal(continuations, 2)),
        released.promise,
      ]);
      beforeStep = undefined;

      const empty = await record("empty", 0);
      await filesystem.verify();
      assert.equal(continuations, 2);
      await empty.close();

      const corrupted = await record("corrupted", 1, "verify-bytes");
      assert.throws(
        () => renameSync(path("corrupted"), path("renamed")),
        renameRefused,
      );
      await verifyChanged(1);
      await corrupted.close();
      const growing = await record("growing", READ_CHUNK + 10, "verify-growth");
      await verifyChanged(2);
      assert.equal((await growing.stat()).size, BigInt(READ_CHUNK + 10));
      await growing.close();

      const appended = await record("appended", 100_000);
      await verifyChanged(2, 2, () => appendFileSync(path("appended"), "x"));
      await appended.close();
      const streamed = await record("streamed", 100_000);
      await verifyChanged(2, 2, () =>
        writeFileSync(path("streamed:extra"), "x"),
      );
      await streamed.close();

      const first = await record("first", 1);
      const second = await record("second", 100_000);
      // The write lands after the first content check, during the second
      // record. The first record's metadata recheck must still see it.
      await verifyChanged(4, 3, () => appendFileSync(path("first"), "x"));
      await first.close();
      await filesystem.verify();
      assert.equal(continuations, 3);
      await second.close();
      await filesystem.verify();
      assert.equal(continuations, 0);
    }),
);

test(
  "Windows batched anchor verification rereads and attributes recorded content",
  { skip: !windowsX64 },
  (t) =>
    withAnchorFixture(t, async ({ root, path, start }) => {
      const filesystem = await start({ batchVerification: true });
      const base = await filesystem.openDirectory(root);
      const single = (maxBytes) => ({ maxBytes, links: "single" });
      async function record(name, size, testFault) {
        writeFileSync(path(name), Buffer.alloc(size, 0x61));
        const anchor = await base.openFile(name, { testFault });
        await anchor.read(single(size));
        return anchor;
      }
      async function refusedAt(pending, file) {
        await assert.rejects(pending, (error) => {
          assert.ok(anchorFailure("changed")(error));
          assert.equal(filesystem.verificationFile(error), file);
          return true;
        });
      }

      const held = [
        await record("small", 1),
        await record("exact", READ_CHUNK),
        await record("large", 100_000),
      ];
      await filesystem.verify();
      await filesystem.recheckReads(held);
      assert.deepEqual((await held[0].read(single(1))).bytes, Buffer.from("a"));
      for (const anchor of held) await anchor.close();

      const corrupted = await record("corrupted", 1, "verify-bytes");
      await refusedAt(filesystem.verify(), corrupted);
      await corrupted.close();
      const appended = await record("appended", 100_000);
      appendFileSync(path("appended"), "x");
      await refusedAt(filesystem.verify(), appended);
      await appended.close();

      // A timestamp-only change keeps bytes and size but changes the
      // recorded observation and the selected one.
      writeFileSync(path("touched"), "a");
      const touched = await base.openFile("touched");
      const selected = await touched.stat();
      const recorded = await touched.readDigest(single(1), selected);
      assert.equal(recorded.stats.size, 1n);
      const later = new Date(Date.now() + 3_600_000);
      utimesSync(path("touched"), later, later);
      await assert.rejects(
        touched.readDigest(single(0), selected),
        anchorFailure("changed"),
      );
      await refusedAt(filesystem.verify(), touched);
      await refusedAt(filesystem.recheckReads([touched]), touched);
      await touched.close();

      const first = await record("first", 1);
      const second = await record("second", 1);
      await filesystem.recheckReads([first, second]);
      appendFileSync(path("first"), "x");
      appendFileSync(path("second"), "x");
      await refusedAt(filesystem.recheckReads([first, second]), first);
      await refusedAt(filesystem.recheckReads([second, first]), second);
      await filesystem.close();
      assert.deepEqual(await filesystem.retired, { verified: true });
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
      open({ ...drive, testFault: "rebound-name" }),
      open({ ...drive, testFault: "verify-bytes" }),
      line({ id: 1, type: "list-next", cursor: 9 }),
      line({ id: 1, type: "verify-next", cursor: 9 }),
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
      const read = { type: "read", anchor: 1, maxBytes: 5, links: "single" };
      for (const [kind, requests, continueListing] of [
        ["file", [{ type: "list", anchor: 1 }]],
        ["directory", [{ type: "list", anchor: 1, extra: null }]],
        ["directory", [read]],
        ["file", [{ ...read, maxBytes: "5" }]],
        ["file", [{ ...read, maxBytes: Number.MAX_SAFE_INTEGER + 1 }]],
        ["file", [{ ...read, links: "single\u0000" }]],
        [
          "directory",
          [{ type: "list", anchor: 1 }],
          ({ id, type, cursor, entries, observation }) => {
            assert.equal(id, 2);
            assert.equal(type, "page");
            assert.ok(Number.isSafeInteger(cursor) && cursor >= 0);
            assert.ok(Array.isArray(entries) && entries.length > 0);
            assert.equal(observation, null);
            return line({ id: id + 1, type: "read-next", cursor });
          },
        ],
      ]) {
        const names =
          kind === "file" ? [...components, "notes.txt"] : components;
        const { output, code } = await raw(
          open({ kind, drive, components: names }) +
            requests
              .map((fields, index) => line({ id: index + 2, ...fields }))
              .join(""),
          continueListing,
        );
        const frames = output.trimEnd().split("\n").map(JSON.parse);
        assert.equal(
          frames.length,
          requests.length + (continueListing ? 3 : 2),
        );
        const [ready, anchor] = frames;
        assert.equal(code, 2);
        assert.deepEqual(ready, READY);
        assert.equal(anchor.type, "anchor");
        assert.equal(anchor.anchor, 1);
        assert.equal(anchor.observation.kind, kind);
        assert.deepEqual(frames.at(-1), { type: "failed", reason: "protocol" });
      }
    });
  },
);

test(
  "Windows retired state streams refuse a failed query",
  { skip: !windowsX64 },
  async () => {
    const start = FILESYSTEM_HOST_SCRIPT.indexOf("function Test-DefaultStream");
    const end = FILESYSTEM_HOST_SCRIPT.indexOf("\n}\n", start) + 2;
    // Inject the native query and its last error without a compiler.
    const query = "$Kernel32Native::GetFileInformationByHandleEx(";
    const lastError = "$Marshal::GetLastWin32Error()";
    const source = FILESYSTEM_HOST_SCRIPT.slice(start, end);
    assert.equal(source.split(query).length, 2);
    assert.equal(source.split(lastError).length, 2);
    const probed = source
      .replace(query, "$Probe.Query(")
      .replace(lastError, "$Probe.error");
    const script = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
$Marshal = [Runtime.InteropServices.Marshal]
$StreamBufferSize = 4 * 1024
$StreamZeros = [byte[]]::new($StreamBufferSize)
$Sizes = @{ StreamNameOffset = 24 }
function Read-UInt32([IntPtr]$Pointer, [int]$Offset) {
  return [uint32]$Marshal::ReadInt32($Pointer, $Offset)
}
function Test-Same($Left, [string]$Right) { return $Left -ceq $Right }
$Probe = [pscustomobject]@{ result = 0; error = 0 }
$Probe | Add-Member ScriptMethod Query { param($Handle, $Class, $Buffer, $Size) return $this.result }
${probed}
function Test-Throws([scriptblock]$Block) {
  try { $null = & $Block; return $false } catch { return $true }
}
$StreamBuffer = $Marshal::AllocHGlobal($StreamBufferSize)
try {
  # ERROR_ACCESS_DENIED stays fatal for ordinary callers.
  $Probe.error = 5
  if (-not (Test-Throws { Test-DefaultStream ([IntPtr]::Zero) })) { $State.code = 3; return }
  if ((Test-DefaultStream ([IntPtr]::Zero) -Refusable) -ne $false) { $State.code = 4; return }
  # ERROR_MORE_DATA refuses for every caller.
  $Probe.error = 234
  if ((Test-DefaultStream ([IntPtr]::Zero)) -ne $false) { $State.code = 5; return }
  # A returned record with an empty name remains malformed.
  $Probe.result = 1
  if (-not (Test-Throws { Test-DefaultStream ([IntPtr]::Zero) -Refusable })) { $State.code = 6; return }
} finally { $Marshal::FreeHGlobal($StreamBuffer) }
$State.code = 0
`;
    assert.ok(start !== -1 && end > start);
    assert.equal(
      await runFixtureScript(observeNativeHost, script),
      0,
      "Stream query classification failed (3: fatal query failure, 4: refusable query failure, 5: incomplete stream set, 6: malformed record).",
    );
  },
);

// The predecessor stays held through a transacted replacement of its name.
test(
  "Windows private state observes a held predecessor across replacement",
  { skip: !windowsX64, timeout: 240_000 },
  async (t) => {
    const parentPath = realpathSync(tmpdir());
    const name = `runner-state-observation-${randomUUID()}`;
    const filesystem = await openWindowsStateFilesystem();
    let root;
    t.after(async () => {
      // Session close releases every held handle. Keep the fixture unless
      // retirement is verified.
      await filesystem.close();
      assert.deepEqual(await filesystem.retired, { verified: true });
      if (root !== undefined)
        await removeBoundWindowsFixture({
          path: win32.join(parentPath, name),
          kind: "directory",
          stat: root.stat,
        });
    });
    const parent = await filesystem.openDirectory(parentPath);
    const stateRoot = await parent.openState(name, "directory", {
      root: true,
      create: true,
    });
    root = { stat: await stateRoot.stat() };
    // A private directory held through state-open beneath the root.
    const directory = await stateRoot.openState("records", "directory", {
      create: true,
    });
    await stateRoot.syncState();
    const identity = ({ dev, ino, birthtimeNs }) => ({ dev, ino, birthtimeNs });
    async function prepare(file, bytes) {
      const anchor = await directory.openState(file, "file", {
        access: "write",
        create: true,
      });
      const stats = await anchor.stat();
      await anchor.stateWrite(0, bytes);
      await anchor.stateSync();
      await anchor.close();
      await directory.syncState();
      const digest = createHash("sha256").update(bytes).digest("hex");
      return { stats, proof: { size: bytes.length, digest } };
    }

    const original = Buffer.from("held predecessor\n");
    const predecessor = await prepare("record", original);
    const observed = await directory.observeState("record");
    assert.deepEqual(identity(observed.stats), identity(predecessor.stats));
    const captured = await observed.read({ maxBytes: 1024 });
    assert.deepEqual(captured.bytes, original);

    const replacement = Buffer.from("published successor bytes\n");
    const successor = await prepare("record.next", replacement);
    await directory.changeStateName("record.next", successor.stats, "record", {
      previous: predecessor.stats,
      sourceProof: successor.proof,
    });
    const published = await directory.observeState("record");
    assert.deepEqual(identity(published.stats), identity(successor.stats));
    assert.deepEqual(
      (await published.read({ maxBytes: 1024 })).bytes,
      replacement,
    );
    await published.close();

    await assert.rejects(
      observed.read({ maxBytes: 1024 }),
      anchorFailure("changed"),
    );
    const receipt = await observed.observeRetired();
    assert.deepEqual(identity(receipt.stats), identity(captured.stats));
    assert.equal(receipt.stats.size, BigInt(original.length));
    const retired = await observed.readRetired({ maxBytes: 1024 });
    assert.deepEqual(identity(retired.receipt.stats), identity(captured.stats));
    assert.deepEqual(retired.bytes, original);
    await observed.close();
  },
);
