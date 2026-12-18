import { EventEmitter } from "node:events";
import { join } from "node:path";
import { Duplex, PassThrough } from "node:stream";

import { launchJobProcess } from "../../src/platform/windows/job-launch.js";
import { SUPPORTED_BOOT_BUILDS } from "../../src/platform/windows/process-facts/index.js";
import { resolveWindowsDirectory } from "../../src/platform/windows/process-facts/powershell.js";

export function createFakeJobHost(onCommand, pid = PRIMARY_PID + 1) {
  const commands = [];
  let host;
  let request;
  let requestBytes;
  let stdio;
  function spawn(_file, _args, options) {
    const child = new EventEmitter();
    host = child;
    child.pid = pid;
    stdio = options.stdio;
    child.stdin = new PassThrough();
    child.stdout = new PassThrough();
    let exitCode = null;
    child.stdout.once("end", () => {
      child.stdin.destroy();
      child.emit("close", exitCode, null);
    });
    const reply = (line) => child.stdout.write(line);
    // Ends stdout, then closes with the given exit status. Only the first
    // call counts, so a later queued stop cannot replace the status.
    const finish = (line, { code = 0 } = {}) => {
      if (exitCode !== null) return;
      exitCode = code;
      child.stdout.end(line);
    };
    child.stdin.on("data", (chunk) => {
      // The script and request both arrive before any protocol command.
      for (const command of chunk.toString().trimEnd().split("\n")) {
        if (command.startsWith("{") && request === undefined) {
          request = JSON.parse(command);
          requestBytes = chunk.subarray(chunk.indexOf(0x7b));
        }
        if (
          !["ready", "release", "inspect", "stop"].includes(command) &&
          !command.startsWith("duplicate:")
        )
          continue;
        commands.push(command);
        queueMicrotask(() => onCommand(command, reply, finish));
      }
    });
    queueMicrotask(() => {
      child.emit("spawn");
      onCommand(null, reply, finish);
    });
    return child;
  }
  return {
    commands,
    get host() {
      return host;
    },
    // The parsed launch request and the host's spawn stdio.
    get request() {
      return request;
    },
    get requestBytes() {
      return requestBytes;
    },
    get stdio() {
      return stdio;
    },
    spawn,
  };
}

export function launchWithHost(onCommand, options = {}) {
  const windowsDirectory = resolveWindowsDirectory();
  const fake = createFakeJobHost(onCommand);
  const launched = launchJobProcess(join(windowsDirectory, "tool.exe"), [], {
    cwd: windowsDirectory,
    env: {},
    spawn: fake.spawn,
    ...options,
  });
  return { launched, commands: fake.commands, host: fake.host, fake };
}

const STREAM_ROLES = ["stdin", "stdout", "stderr"];

// A payload pipe stand-in. Like a socket, it completes its connection only
// while it is not destroyed.
class PipeStandIn extends Duplex {
  connecting = true;
  _read() {}
  _write(_chunk, _encoding, callback) {
    callback();
  }
  complete() {
    if (this.destroyed) return;
    this.connecting = false;
    this.emit("connect");
  }
}

// Records one stand-in per role. A role's mode is "connect" (asynchronous,
// the default), "manual" (the test calls `complete()`), "fail" (an
// asynchronous error with its close) or "throw" (a synchronous connector
// throw). A test closes a connected stand-in with `destroy()`.
export function createFakeConnector(modes = {}) {
  const calls = [];
  const sockets = {};
  let notifyCreated;
  // Resolves with the stand-ins once all three exist.
  const created = new Promise((resolve) => {
    notifyCreated = resolve;
  });
  function connect(options) {
    calls.push(options);
    const role = STREAM_ROLES.find((name) => options.path.endsWith(`-${name}`));
    const mode = modes[role] ?? "connect";
    if (mode === "throw") throw new Error("Synthetic connect failure.");
    const socket = new PipeStandIn({
      readable: options.readable,
      writable: options.writable,
    });
    sockets[role] = socket;
    if (mode === "connect") setImmediate(() => socket.complete());
    if (mode === "fail")
      setImmediate(() => socket.destroy(new Error("Synthetic pipe failure.")));
    if (Object.keys(sockets).length === STREAM_ROLES.length)
      notifyCreated(sockets);
    return socket;
  }
  return { calls, sockets, created, connect };
}

export const line = (frame) => `${JSON.stringify(frame)}\r\n`;
export const PRIMARY_PID = 123;
export const custodyFrame = (
  pid = PRIMARY_PID,
  creationTime = "133000000000000000",
) => ({
  type: "custody",
  pid,
  limits: 0x2400,
  jobHandleInheritable: false,
  creationTime,
  build: SUPPORTED_BOOT_BUILDS[0],
  bootSequence: 7,
});

// A retirement receipt of the primary alone after release.
export const primaryReceipt = ({
  exitCode,
  exitedBeforeStop,
  pid = PRIMARY_PID,
}) => ({
  resume: "resumed",
  terminationCode: 0x4a4f4221,
  activeProcesses: 0,
  totalProcesses: 1,
  truncated: false,
  capped: false,
  unverified: 0,
  members: [
    {
      id: 0,
      pid,
      image: null,
      imageOmitted: true,
      exitCode,
      exitedBeforeStop,
    },
  ],
});

// Answers ready with valid custody and passes every later command on. A stop
// that the script leaves unanswered ends the host without a terminal frame.
export function launchInCustody(onCommand = () => {}) {
  return launchWithHost((command, reply, finish) => {
    if (command === null) return reply(line({ type: "ready" }));
    if (command === "ready") return reply(line(custodyFrame()));
    let ended = false;
    onCommand(command, reply, (...args) => {
      ended = true;
      finish(...args);
    });
    if (command === "stop" && !ended) finish();
  });
}
