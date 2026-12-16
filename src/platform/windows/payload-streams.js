// Private caller-facing payload streams for the Windows owned-process adapter.
// The wrappers exist before custody and take over the launcher's payload
// sockets at attach. They never read the launcher's control channel. Transport
// failures are classified once, synchronously when asked, and kept apart from
// caller delivery so that retirement never waits on a reader.
import { Readable, Writable } from "node:stream";

export function payloadStreamError(cause) {
  return Object.assign(
    new Error("A Windows payload stream failed.", { cause }),
    { code: "ERR_WINDOWS_PAYLOAD_STREAM" },
  );
}

const closedError = (role) =>
  new Error(`The Windows payload ${role} stream closed.`);
const destroyedError = () =>
  Object.assign(new Error("The Windows payload stdin stream was destroyed."), {
    code: "ERR_STREAM_DESTROYED",
  });

function createStdin(onFailure) {
  let socket = null;
  // "open", then "closed" (a successful finish or caller destruction) or
  // "broken" (every other stop). Both are terminal.
  let state = "open";
  let failure = null;
  let breakCause = null;
  let abandoned = false;
  let held = null;
  let writeCallback = null;
  let finalCallback = null;

  function forward(chunk) {
    const callback = writeCallback;
    socket.write(chunk, (error) => {
      if (error) return fail(error);
      if (writeCallback !== callback) return;
      writeCallback = null;
      callback();
    });
  }

  function finalize() {
    const callback = finalCallback;
    socket.end((error) => {
      if (error) return fail(error);
      if (finalCallback !== callback) return;
      finalCallback = null;
      state = "closed";
      callback();
      socket.destroy();
    });
  }

  const stream = new Writable({
    write(chunk, _encoding, callback) {
      writeCallback = callback;
      if (socket === null) held = chunk;
      else forward(chunk);
    },
    final(callback) {
      finalCallback = callback;
      if (socket !== null) finalize();
    },
    destroy(error, callback) {
      const internal = state === "broken";
      if (!internal) state = "closed";
      const cause = breakCause ?? error ?? destroyedError();
      const write = writeCallback;
      const final = finalCallback;
      held = writeCallback = finalCallback = null;
      write?.(cause);
      final?.(cause);
      socket?.destroy();
      callback(internal ? null : error);
    },
  });

  // The single stdin failure path. The wrapper is destroyed without an error,
  // so stdin never emits `error`.
  function breakStdin(cause, unexpected = false) {
    if (state !== "open") return;
    state = "broken";
    breakCause = cause;
    if (unexpected) {
      failure = cause;
      onFailure(cause);
    }
    stream.destroy();
  }

  function fail(cause) {
    breakStdin(cause, true);
  }

  function attach(incoming) {
    socket = incoming;
    incoming.on("error", fail);
    incoming.on("close", () => fail(closedError("stdin")));
    if (abandoned) return incoming.destroy();
    if (state !== "open") {
      // Caller destruction before attach still gives the payload EOF.
      incoming.end(() => incoming.destroy());
      return;
    }
    if (incoming.errored || incoming.destroyed)
      return fail(incoming.errored ?? closedError("stdin"));
    if (held !== null) {
      const chunk = held;
      held = null;
      forward(chunk);
    } else if (finalCallback !== null) finalize();
  }

  function transportIntact() {
    if (failure !== null) return false;
    if (state !== "open" || socket === null) return true;
    if (!socket.destroyed && !socket.errored) return true;
    fail(socket.errored ?? closedError("stdin"));
    return false;
  }

  function abandon() {
    abandoned = true;
    breakStdin(destroyedError());
    socket?.destroy();
  }

  return {
    stream,
    attach,
    transportIntact,
    abandon,
    breakStdin: () => breakStdin(destroyedError()),
  };
}

function createOutput(role, onFailure, onSettle) {
  let socket = null;
  // Transport: "open", then "eof" or "failed". Delivery: "pending", then
  // "delivered", "relinquished" or "incomplete".
  let transport = "open";
  let delivery = "pending";
  let cause = null;
  let internal = false;
  let abandoned = false;

  const stream = new Readable({
    read() {
      socket?.resume();
    },
    destroy(error, callback) {
      if (!internal && delivery === "pending") {
        delivery = "relinquished";
        onSettle();
      }
      socket?.destroy();
      callback(internal ? null : error);
    },
  });
  stream.once("end", () => {
    if (delivery !== "pending") return;
    delivery = "delivered";
    onSettle();
  });

  function reachEnd() {
    if (transport !== "open") return;
    transport = "eof";
    stream.push(null);
  }

  function fail(error) {
    // Caller destruction tears down its socket without a transport failure.
    if (transport !== "open" || abandoned || delivery === "relinquished")
      return;
    if (socket.readableEnded) return reachEnd();
    transport = "failed";
    delivery = "incomplete";
    cause = error;
    onFailure(error);
    internal = true;
    stream.destroy();
    onSettle();
  }

  function attach(incoming) {
    socket = incoming;
    incoming.on("error", fail);
    incoming.on("close", () => fail(closedError(role)));
    if (abandoned || delivery !== "pending") return incoming.destroy();
    if (!transportIntact() || transport === "eof") return;
    incoming.on("data", (chunk) => {
      if (!stream.push(chunk)) incoming.pause();
    });
    incoming.on("end", reachEnd);
    incoming.resume();
  }

  function transportIntact() {
    if (transport === "failed") return false;
    if (abandoned || delivery === "relinquished" || transport === "eof")
      return true;
    // EOF takes precedence over a later error or destruction.
    if (socket?.readableEnded) reachEnd();
    else if (socket?.destroyed || socket?.errored)
      fail(socket.errored ?? closedError(role));
    return transport !== "failed";
  }

  function abandon() {
    abandoned = true;
    internal = true;
    stream.destroy();
    socket?.destroy();
  }

  return {
    stream,
    attach,
    transportIntact,
    abandon,
    get delivery() {
      return delivery;
    },
    get cause() {
      return cause;
    },
  };
}

export function createPayloadStreams({ onTransportFailure }) {
  let resolveDelivery;
  let rejectDelivery;
  // Observed at once, so an incomplete output is recorded when it happens.
  const delivered = new Promise((resolve, reject) => {
    resolveDelivery = resolve;
    rejectDelivery = reject;
  });
  void delivered.catch(() => {});

  function settle() {
    const incomplete = outputs.find(
      ({ delivery }) => delivery === "incomplete",
    );
    if (incomplete !== undefined)
      rejectDelivery(payloadStreamError(incomplete.cause));
    else if (outputs.every(({ delivery }) => delivery !== "pending"))
      resolveDelivery();
  }

  const stdin = createStdin(onTransportFailure);
  const outputs = ["stdout", "stderr"].map((role) =>
    createOutput(role, onTransportFailure, settle),
  );
  const parts = [stdin, ...outputs];
  let attached = false;

  return {
    stdin: stdin.stream,
    stdout: outputs[0].stream,
    stderr: outputs[1].stream,
    attach(sockets) {
      if (attached) return;
      attached = true;
      stdin.attach(sockets.stdin);
      outputs[0].attach(sockets.stdout);
      outputs[1].attach(sockets.stderr);
    },
    // Every part is checked even after a failure, so each is classified now.
    transportIntact: () =>
      parts.map((part) => part.transportIntact()).every(Boolean),
    breakStdin: stdin.breakStdin,
    delivered: () => delivered,
    abandon() {
      for (const part of parts) part.abandon();
    },
  };
}
