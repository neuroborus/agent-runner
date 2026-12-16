import assert from "node:assert/strict";
import { EventEmitter, once } from "node:events";
import { duplexPair } from "node:stream";
import test from "node:test";

import { createPayloadStreams } from "../../src/platform/windows/payload-streams.js";

const payloadFailure = (cause) => (error) =>
  error.code === "ERR_WINDOWS_PAYLOAD_STREAM" && error.cause === cause;

function pair() {
  const [socket, peer] = duplexPair();
  // Like the launcher's passive observer, which outlives the handoff.
  for (const side of [socket, peer]) side.on("error", () => {});
  return { socket, peer };
}

function payload(t) {
  const failures = [];
  const streams = createPayloadStreams({
    onTransportFailure: (cause) => failures.push(cause),
  });
  const pairs = { stdin: pair(), stdout: pair(), stderr: pair() };
  const sockets = Object.fromEntries(
    Object.entries(pairs).map(([role, { socket }]) => [role, socket]),
  );
  const attach = (overrides = {}) =>
    streams.attach({ ...sockets, ...overrides });
  t.after(async () => {
    streams.abandon();
    for (const { socket, peer } of Object.values(pairs)) {
      socket.destroy();
      peer.destroy();
    }
    await nextTurn();
  });
  return { streams, failures, pairs, attach };
}

function collect(stream) {
  const chunks = [];
  stream.on("data", (chunk) => chunks.push(chunk));
  return once(stream, "end").then(() => Buffer.concat(chunks));
}

function recordErrors(stream) {
  const errors = [];
  stream.on("error", (error) => errors.push(error));
  return errors;
}

// A write or end callback that records every call.
function recorder() {
  const calls = [];
  const { promise, resolve } = Promise.withResolvers();
  return {
    calls,
    settled: promise,
    callback(error) {
      calls.push(error);
      resolve();
    },
  };
}

const nextTurn = () => new Promise((resolve) => setImmediate(resolve));

async function isPending(promise) {
  let pending = true;
  promise.then(
    () => (pending = false),
    () => (pending = false),
  );
  await nextTurn();
  return pending;
}

// Completes a write or end callback with a failure before its stream emits
// the matching error event.
function failingPipe(cause, stage) {
  const pipe = new EventEmitter();
  function fail(callback) {
    queueMicrotask(() => {
      callback(cause);
      pipe.emit("error", cause);
    });
  }
  pipe.write = (_chunk, callback) =>
    stage === "write" ? fail(callback) : callback();
  pipe.end = (callback) => (stage === "final" ? fail(callback) : callback());
  pipe.destroy = () => {
    pipe.destroyed = true;
  };
  return pipe;
}

test("stdin forwards writes held before attach in order", async (t) => {
  const { streams, failures, pairs, attach } = payload(t);
  const received = collect(pairs.stdin.peer);
  const finished = once(streams.stdin, "finish");
  streams.stdin.write("first,");
  streams.stdin.write("second,");
  streams.stdin.end("third");
  attach();
  assert.equal((await received).toString(), "first,second,third");
  await finished;
  assert.deepEqual(failures, []);
});

test("an early stdin end gives the payload EOF without a failure", async (t) => {
  const { streams, failures, pairs, attach } = payload(t);
  const finished = once(streams.stdin, "finish");
  const closed = once(pairs.stdin.socket, "close");
  streams.stdin.end();
  attach();
  assert.equal((await collect(pairs.stdin.peer)).length, 0);
  await finished;
  await closed;
  assert.equal(streams.transportIntact(), true);
  assert.deepEqual(failures, []);
});

test("stdin destroyed before attach ends the payload input", async (t) => {
  const { streams, failures, pairs, attach } = payload(t);
  const closed = once(pairs.stdin.socket, "close");
  streams.stdin.destroy();
  attach();
  assert.equal((await collect(pairs.stdin.peer)).length, 0);
  await closed;
  assert.equal(streams.transportIntact(), true);
  assert.deepEqual(failures, []);
});

test("abandon settles held stdin callbacks once without an error", async (t) => {
  const { streams, failures } = payload(t);
  const errors = recordErrors(streams.stdin);
  const written = recorder();
  const ended = recorder();
  streams.stdin.write("held", written.callback);
  streams.stdin.end(ended.callback);
  streams.abandon();
  streams.abandon();
  await Promise.all([
    written.settled,
    ended.settled,
    once(streams.stdin, "close"),
  ]);
  await nextTurn();
  for (const { calls } of [written, ended]) {
    assert.equal(calls.length, 1);
    assert.ok(calls[0] instanceof Error);
  }
  assert.deepEqual(errors, []);
  assert.deepEqual(failures, []);
});

test("a stdin end awaiting finish still reports a transport failure once", async (t) => {
  const { streams, failures, pairs, attach } = payload(t);
  const errors = recordErrors(streams.stdin);
  attach();
  const written = recorder();
  const ended = recorder();
  streams.stdin.write("pending", written.callback);
  streams.stdin.end(ended.callback);
  assert.equal(streams.stdin.writableEnded, true);
  assert.equal(streams.stdin.writableFinished, false);
  const cause = new Error("Synthetic stdin pipe failure.");
  const socketError = once(pairs.stdin.socket, "error");
  pairs.stdin.socket.destroy(cause);
  // Classified before the socket's error listener runs.
  assert.equal(streams.transportIntact(), false);
  assert.deepEqual(failures, [cause]);
  await socketError;
  await Promise.all([written.settled, ended.settled]);
  await nextTurn();
  assert.deepEqual(failures, [cause]);
  assert.deepEqual(written.calls, [cause]);
  assert.equal(ended.calls.length, 1);
  assert.ok(ended.calls[0] instanceof Error);
  assert.deepEqual(errors, []);
});

test("a failed stdin pipe callback breaks stdin once before its error event", async (t) => {
  for (const stage of ["write", "final"]) {
    const { streams, failures, attach } = payload(t);
    const errors = recordErrors(streams.stdin);
    const cause = new Error(`Synthetic ${stage} failure.`);
    const pipe = failingPipe(cause, stage);
    const pipeError = once(pipe, "error");
    let notifiedBeforeError;
    pipe.once("error", () => {
      notifiedBeforeError = failures.length;
    });
    attach({ stdin: pipe });
    const settled = recorder();
    if (stage === "write") streams.stdin.write("lost", settled.callback);
    else streams.stdin.end(settled.callback);
    await pipeError;
    await settled.settled;
    await nextTurn();
    assert.equal(notifiedBeforeError, 1);
    assert.deepEqual(settled.calls, [cause]);
    assert.deepEqual(failures, [cause]);
    assert.deepEqual(errors, []);
    streams.stdout.destroy();
    streams.stderr.destroy();
    await streams.delivered();
  }
});

test("a stdin pipe already failed at attach settles held callbacks", async (t) => {
  for (const cause of [new Error("Synthetic stdin failure."), null]) {
    const { streams, failures, pairs, attach } = payload(t);
    const errors = recordErrors(streams.stdin);
    const written = recorder();
    const ended = recorder();
    streams.stdin.write("held", written.callback);
    streams.stdin.end(ended.callback);
    pairs.stdin.socket.destroy(cause);
    attach();
    await Promise.all([written.settled, ended.settled]);
    await nextTurn();
    assert.equal(failures.length, 1);
    if (cause !== null) assert.equal(failures[0], cause);
    assert.deepEqual(written.calls, [failures[0]]);
    assert.equal(ended.calls.length, 1);
    assert.ok(ended.calls[0] instanceof Error);
    assert.deepEqual(errors, []);
  }
});

test("an output is delivered only after its caller consumes EOF", async (t) => {
  for (const [moment, data] of [
    ["after-attach", ""],
    ["before-attach", ""],
    ["buffered-before-attach", "buffered payload"],
    ["ended-then-errored", ""],
  ]) {
    const { streams, failures, pairs, attach } = payload(t);
    const { socket, peer } = pairs.stdout;
    streams.stderr.destroy();
    const socketEnded = once(socket, "end");
    if (moment === "buffered-before-attach") {
      peer.end(data);
      assert.equal(socket.readableEnded, false);
    }
    if (moment === "before-attach" || moment === "ended-then-errored") {
      peer.end();
      socket.resume();
      await socketEnded;
      assert.equal(socket.readableEnded, true);
      if (moment === "ended-then-errored") {
        socket.destroy(new Error("Synthetic late failure."));
        assert.ok(socket.errored);
      }
    }
    attach();
    if (moment === "after-attach") peer.end();
    await socketEnded;
    assert.equal(await isPending(streams.delivered()), true);
    assert.equal(streams.transportIntact(), true);
    assert.equal((await collect(streams.stdout)).toString(), data);
    await streams.delivered();
    assert.deepEqual(failures, []);
  }
});

test("an output applies backpressure until its caller reads", async (t) => {
  const { streams, pairs, attach } = payload(t);
  const { socket, peer } = pairs.stdout;
  streams.stderr.destroy();
  const size = streams.stdout.readableHighWaterMark / 4;
  const chunks = Array.from({ length: 16 }, (_, index) =>
    Buffer.alloc(size, index),
  );
  const paused = once(socket, "pause");
  attach();
  const written = Promise.all(
    chunks.map(
      (chunk) =>
        new Promise((resolve, reject) =>
          peer.write(chunk, (error) => (error ? reject(error) : resolve())),
        ),
    ),
  );
  void written.catch(() => {});
  peer.end();
  await paused;
  assert.equal(socket.isPaused(), true);
  assert.ok(streams.stdout.readableLength < size * chunks.length);
  const collected = collect(streams.stdout);
  await written;
  assert.deepEqual(await collected, Buffer.concat(chunks));
  await streams.delivered();
});

test("an output transport failure records incomplete delivery", async (t) => {
  const unhandled = t.mock.fn();
  process.on("unhandledRejection", unhandled);
  t.after(() => process.off("unhandledRejection", unhandled));
  for (const cause of [new Error("Synthetic output failure."), null])
    for (const atAttach of [true, false]) {
      const { streams, failures, pairs, attach } = payload(t);
      let ended = false;
      streams.stdout.on("end", () => {
        ended = true;
      });
      const closed = once(streams.stdout, "close");
      if (atAttach) pairs.stdout.socket.destroy(cause);
      attach();
      if (!atAttach) pairs.stdout.socket.destroy(cause);
      await closed;
      // Nobody awaited delivery while it failed.
      await nextTurn();
      assert.equal(ended, false);
      assert.equal(failures.length, 1);
      if (cause !== null) assert.equal(failures[0], cause);
      await assert.rejects(streams.delivered(), payloadFailure(failures[0]));
      assert.equal(streams.transportIntact(), false);
    }
  assert.equal(unhandled.mock.callCount(), 0);
});

test("transport checks classify an output failure before its error event", async (t) => {
  const { streams, failures, pairs, attach } = payload(t);
  attach();
  const cause = new Error("Synthetic output failure.");
  const socketError = once(pairs.stdout.socket, "error");
  pairs.stdout.socket.destroy(cause);
  assert.equal(streams.transportIntact(), false);
  assert.deepEqual(failures, [cause]);
  await socketError;
  await nextTurn();
  assert.deepEqual(failures, [cause]);
  await assert.rejects(streams.delivered(), payloadFailure(cause));
  streams.abandon();
  assert.equal(streams.transportIntact(), false);
});

test("caller destruction relinquishes an output without a failure", async (t) => {
  for (const moment of ["before-attach", "open", "after-eof"]) {
    const { streams, failures, pairs, attach } = payload(t);
    const { socket, peer } = pairs.stdout;
    const closed = once(socket, "close");
    const socketEnded = moment === "after-eof" ? once(socket, "end") : null;
    if (moment === "before-attach") streams.stdout.destroy();
    if (moment === "after-eof") peer.end("unread");
    attach();
    await socketEnded;
    if (moment !== "before-attach") streams.stdout.destroy();
    streams.stderr.destroy();
    await closed;
    assert.equal(streams.transportIntact(), true);
    await streams.delivered();
    assert.deepEqual(failures, []);
  }
});
