import { EventEmitter } from "node:events";
import { join } from "node:path";
import { PassThrough } from "node:stream";

import { launchJobProcess } from "../../src/platform/windows/job-launch.js";
import { SUPPORTED_BOOT_BUILDS } from "../../src/platform/windows/process-facts/index.js";
import { resolveWindowsDirectory } from "../../src/platform/windows/process-facts/powershell.js";

export function createFakeJobHost(onCommand) {
  const commands = [];
  let host;
  function spawn() {
    const child = new EventEmitter();
    host = child;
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
      // The script and request arrive together before any protocol command.
      for (const command of chunk.toString().trimEnd().split("\n")) {
        if (!["ready", "release", "inspect", "stop"].includes(command))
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
    spawn,
  };
}

export function launchWithHost(onCommand) {
  const windowsDirectory = resolveWindowsDirectory();
  const fake = createFakeJobHost(onCommand);
  const launched = launchJobProcess(join(windowsDirectory, "tool.exe"), [], {
    cwd: windowsDirectory,
    env: {},
    spawn: fake.spawn,
  });
  return { launched, commands: fake.commands, host: fake.host };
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
