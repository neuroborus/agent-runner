import assert from "node:assert/strict";
import { once } from "node:events";
import { join, resolve } from "node:path";
import { PassThrough, Writable } from "node:stream";
import test from "node:test";
import { setImmediate } from "node:timers/promises";

import {
  CLAUDE_READ_TOOL,
  createClaudeReadGrant,
  serveClaudeReadTool,
} from "../../src/agents/claude/read-tool.js";

const root = resolve("workspace");
const grant = createClaudeReadGrant({
  root,
  protectedPaths: [".git", "ςK"],
  maxBytes: 64,
});
const refusal = {
  isError: true,
  content: [{ type: "text", text: "Read refused." }],
};

function frame(method, params, id) {
  return JSON.stringify({ jsonrpc: "2.0", method, params, id }) + "\n";
}

function call(id, path = "docs/allowed.txt") {
  return frame("tools/call", { name: "read", arguments: { path } }, id);
}

function fixture(t, readFile, stdout = new PassThrough()) {
  const stdin = new PassThrough();
  const controller = new AbortController();
  const { closed } = serveClaudeReadTool({
    grant,
    readFile,
    stdin,
    stdout,
    signal: controller.signal,
  });
  const unexpectedClose = closed.then(() => {
    throw new Error("Read service closed before responding.");
  });
  unexpectedClose.catch(() => {});
  t.after(async () => {
    controller.abort();
    stdin.destroy();
    stdout.destroy();
    await closed.catch(() => {});
  });
  async function exchange(...chunks) {
    const response = once(stdout, "data");
    for (const chunk of chunks) stdin.write(chunk);
    const [chunk] = await Promise.race([response, unexpectedClose]);
    // Let stdout's write callback release the request ID before reuse.
    await setImmediate();
    return JSON.parse(chunk);
  }
  async function initialize() {
    const response = await exchange(
      frame(
        "initialize",
        {
          protocolVersion: "2025-11-25",
          capabilities: {},
          clientInfo: { name: "fixture", version: "1.0.0" },
        },
        "init",
      ),
    );
    assert.equal(response.result.serverInfo.name, CLAUDE_READ_TOOL.server);
    stdin.write(frame("notifications/initialized"));
  }
  return { stdin, stdout, closed, exchange, initialize, controller };
}

function protocolFailure(closed, failureClass) {
  return assert.rejects(closed, {
    code: "ERR_CLAUDE_READ_TOOL_PROTOCOL",
    class: failureClass,
  });
}

test("validates and freezes the caller's read grant", () => {
  const protectedPaths = [".git", ".GIT", "ςK", "σk"];
  const options = { root, protectedPaths, maxBytes: 256 * 1024 };
  const admitted = createClaudeReadGrant(options);
  protectedPaths.length = 0;
  assert.deepEqual(admitted.protectedPaths, [".git", "ςK"]);
  assert(Object.isFrozen(admitted));
  assert(Object.isFrozen(admitted.protectedPaths));
  for (const invalid of [
    { root: "relative" },
    { root: root + "/../workspace" },
    { protectedPaths: ["../elsewhere"] },
    { maxBytes: 0 },
    { maxBytes: 256 * 1024 + 1 },
  ]) {
    assert.throws(() => createClaudeReadGrant({ ...options, ...invalid }), {
      code: "ERR_CLAUDE_READ_TOOL_GRANT",
    });
  }
});

test("advertises only the strict read tool and binds the authorized read", async (t) => {
  const calls = [];
  const io = fixture(t, (options) => {
    calls.push(options);
    return "allowed marker";
  });
  await io.initialize();
  const list = await io.exchange(frame("tools/list", {}, 1));
  assert.deepEqual(list.result.tools, [
    {
      name: "read",
      inputSchema: {
        $schema: "http://json-schema.org/draft-07/schema#",
        type: "object",
        properties: { path: { type: "string", minLength: 1, maxLength: 1024 } },
        required: ["path"],
        additionalProperties: false,
      },
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
  ]);
  assert.equal(CLAUDE_READ_TOOL.id, "mcp__agent-runner__read");
  const request = call(2);
  const response = await io.exchange(request.slice(0, 20), request.slice(20));
  assert.deepEqual(response.result, {
    content: [{ type: "text", text: "allowed marker" }],
  });
  assert.deepEqual(calls, [
    {
      path: join(root, "docs", "allowed.txt"),
      projectPath: root,
      maxBytes: 64,
    },
  ]);
  io.stdin.end();
  assert.deepEqual(await io.closed, { outcome: "ended" });
});

test("refuses malformed arguments and denied paths before any capability call", async (t) => {
  const calls = [];
  const io = fixture(t, async ({ path }) => {
    calls.push(path);
    throw new Error("private diagnostic");
  });
  await io.initialize();
  for (const path of [
    ".GIT/config",
    "σk/child",
    ".git./config",
    "docs /file",
    "docs//file",
    "docs/../file",
    "/absolute",
    "C:drive",
    "docs\\file",
    "docs/COM¹.txt",
    "docs/NUL .txt",
    "docs/file:stream",
    "DOCUME~1/file",
    "file\x7f",
    "file\ud800",
    "x".repeat(1025),
  ]) {
    assert.deepEqual((await io.exchange(call(1, path))).result, refusal, path);
  }
  for (const args of [null, { path: "file", extra: true }]) {
    const reply = await io.exchange(
      frame("tools/call", { name: "read", arguments: args }, 2),
    );
    assert.deepEqual(reply.result, refusal);
  }
  for (const args of [{ path: "file" }, null]) {
    const unknown = await io.exchange(
      frame("tools/call", { name: "write", arguments: args }, 3),
    );
    assert.deepEqual(unknown.error, {
      code: -32602,
      message: "Invalid params for tools/call: name: Unknown tool.",
    });
  }
  assert.deepEqual(calls, []);
  assert.deepEqual((await io.exchange(call(4))).result, refusal);
  assert.deepEqual(calls, [join(root, "docs", "allowed.txt")]);
});

test("closes at the first malformed or oversized frame", async (t) => {
  const invalidUtf8 = Buffer.from(call(0, "marker"));
  invalidUtf8[invalidUtf8.indexOf("marker")] = 0xff;
  for (const [label, invalid, failureClass] of [
    ["JSON", "{\n", "frame-malformed"],
    ["UTF-8", invalidUtf8, "frame-malformed"],
    ["envelope", '{"jsonrpc":"1.0","method":"ping"}\n', "frame-malformed"],
    ["size", " ".repeat(64 * 1024 + 1) + "\n", "frame-oversize"],
  ]) {
    await t.test(label, async (t) => {
      const readFile = t.mock.fn();
      const io = fixture(t, readFile);
      await io.initialize();
      io.stdin.write(
        Buffer.concat([Buffer.from(invalid), Buffer.from(call(1))]),
      );
      await protocolFailure(io.closed, failureClass);
      assert.equal(readFile.mock.callCount(), 0);
    });
  }
  const readFile = t.mock.fn();
  const io = fixture(t, readFile);
  await io.initialize();
  io.stdin.end(call(1).trimEnd());
  await protocolFailure(io.closed, "frame-malformed");
  assert.equal(readFile.mock.callCount(), 0);
});

function pendingReads(t) {
  const entered = Promise.withResolvers();
  const pending = Promise.withResolvers();
  const readFile = t.mock.fn(() => {
    entered.resolve();
    return pending.promise;
  });
  t.after(() => pending.resolve("late"));
  return { entered: entered.promise, pending, readFile };
}

test("rejects duplicate IDs before a second read can start", async (t) => {
  const { entered, readFile } = pendingReads(t);
  const io = fixture(t, readFile);
  await io.initialize();
  io.stdin.write(call(1));
  await entered;
  io.stdin.write(call(1));
  await protocolFailure(io.closed, "duplicate-request-id");
  assert.equal(readFile.mock.callCount(), 1);
});

test("charges a cancelled read until settlement", async (t) => {
  const { entered, readFile } = pendingReads(t);
  const io = fixture(t, readFile);
  await io.initialize();
  io.stdin.write(call(0));
  await entered;
  io.stdin.write(frame("notifications/cancelled", { requestId: 0 }));
  io.stdin.write(call(1) + call(2) + call(3));
  await setImmediate();
  assert.equal(readFile.mock.callCount(), 4);
  io.stdin.write(call(4));
  await protocolFailure(io.closed, "request-limit");
  assert.equal(readFile.mock.callCount(), 4);
});

test("suppresses late replies after cancellation, EOF or abort", async (t) => {
  for (const outcome of ["client", "ended", "cancelled"]) {
    await t.test(outcome, async (t) => {
      const { entered, pending, readFile } = pendingReads(t);
      const io = fixture(t, readFile);
      await io.initialize();
      const replies = [];
      io.stdout.on("data", (chunk) => replies.push(JSON.parse(chunk)));
      io.stdin.write(call(0));
      await entered;
      if (outcome === "client")
        io.stdin.write(frame("notifications/cancelled", { requestId: 0 }));
      else if (outcome === "ended") io.stdin.end();
      else io.controller.abort();
      if (outcome !== "client") assert.deepEqual(await io.closed, { outcome });

      pending.resolve("late");
      await setImmediate();
      assert.deepEqual(replies, []);
      if (outcome === "client") {
        assert.equal((await io.exchange(frame("ping", {}, 0))).id, 0);
      } else if (outcome === "cancelled") {
        io.stdin.write(call(1));
        await setImmediate();
        assert.equal(readFile.mock.callCount(), 1);
      }
    });
  }
});

test("a stalled write expires and tears down pending and queued output", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const entered = Promise.withResolvers();
  const delivered = [];
  let pending;
  const stdout = new Writable({
    write(chunk, _encoding, callback) {
      pending = () => {
        delivered.push(JSON.parse(chunk));
        callback();
      };
      entered.resolve();
    },
    destroy(error, callback) {
      pending = undefined;
      callback(error);
    },
  });
  const io = fixture(t, t.mock.fn(), stdout);
  io.stdin.write(frame("ping", {}, 1) + frame("ping", {}, 2));
  await entered.promise;
  t.mock.timers.tick(5000);
  await protocolFailure(io.closed, "write-timeout");
  pending?.();
  await setImmediate();
  assert(stdout.destroyed);
  assert.deepEqual(delivered, []);
});

test("refuses direct use of inherited stdout before writing", () => {
  const stdin = new PassThrough();
  try {
    assert.throws(
      () =>
        serveClaudeReadTool({
          grant,
          readFile: () => "",
          stdin,
          stdout: process.stdout,
        }),
      { code: "ERR_CLAUDE_READ_TOOL_PROTOCOL", class: "output-failed" },
    );
  } finally {
    stdin.destroy();
  }
});

test("an asynchronously failed write reports one typed failure through teardown", async (t) => {
  const stdout = new Writable({
    write(_chunk, _encoding, callback) {
      Promise.resolve().then(() => callback(new Error("private diagnostic")));
    },
  });
  const outputClosed = new Promise((resolve) => stdout.once("close", resolve));
  const io = fixture(t, t.mock.fn(), stdout);
  io.stdin.write(frame("ping", {}, 1));
  await protocolFailure(io.closed, "output-failed");
  await outputClosed;
  assert.equal(stdout.listenerCount("error"), 0);
});

test("closes before emitting an oversized encoded response", async (t) => {
  const io = fixture(t, () => "\0".repeat(400_000));
  await io.initialize();
  const data = t.mock.fn();
  io.stdout.on("data", data);
  io.stdin.write(call(1));
  await protocolFailure(io.closed, "response-oversize");
  assert.equal(data.mock.callCount(), 0);
});
