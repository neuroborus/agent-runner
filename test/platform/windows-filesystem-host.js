import { EventEmitter } from "node:events";
import fs, { realpathSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { PassThrough } from "node:stream";

import { SUPPORTED_BOOT_BUILDS } from "../../src/platform/windows/process-facts/index.js";

export const line = (frame) => `${JSON.stringify(frame)}\n`;
export const READY = Object.freeze({
  type: "ready",
  build: SUPPORTED_BOOT_BUILDS[0],
});

// Control frames whose next line is their base64 body.
const BODY_FRAMES = new Set([
  "state-create-file",
  "state-write",
  "write-scratch",
]);

// A fake filesystem host child. `onRequest` receives null once the script
// line arrives, then each parsed request, with controls to reply and exit.
// A body frame's request carries its body line as `body`.
// `kill()` exits the host unless `exitOnKill` is false. `afterKillExit`
// can deliver stdout after process exit but before stream closure.
export function createFakeFilesystemHost(
  onRequest,
  { exitOnKill = true, afterKillExit } = {},
) {
  const requests = [];
  let killed = false;
  let unreferenced = false;
  let pipesDestroyed;
  function spawn() {
    const child = new EventEmitter();
    child.stdin = new PassThrough();
    child.stdout = new PassThrough();
    pipesDestroyed = () => child.stdin.destroyed && child.stdout.destroyed;
    let status = null;
    const host = {
      reply: (text) => child.stdout.write(text),
      failInput: () =>
        child.stdin.emit(
          "error",
          Object.assign(new Error("Synthetic broken pipe."), { code: "EPIPE" }),
        ),
      exit: (code = 0, signal = null, afterExit) => {
        if (status !== null) return;
        status = { code, signal };
        child.emit("exit", code, signal);
        if (afterExit) {
          queueMicrotask(() => {
            afterExit(host);
            child.stdout.end();
          });
        } else child.stdout.end();
      },
    };
    child.stdout.once("end", () => {
      child.stdin.destroy();
      child.emit("close", status.code, status.signal);
    });
    child.kill = () => {
      killed = true;
      if (exitOnKill)
        queueMicrotask(() => host.exit(null, "SIGTERM", afterKillExit));
      return true;
    };
    child.unref = () => {
      unreferenced = true;
    };
    let script = false;
    let pending = "";
    let awaitingBody = null;
    child.stdin.on("data", (chunk) => {
      pending += chunk.toString();
      while (pending.length !== 0) {
        if (script && pending.startsWith("!")) {
          pending = pending.slice(1);
          const request = { type: "cancel-package-work" };
          requests.push(request);
          queueMicrotask(() => onRequest(request, host));
          continue;
        }
        const index = pending.indexOf("\n");
        if (index === -1) break;
        const text = pending.slice(0, index);
        pending = pending.slice(index + 1);
        if (!script) {
          script = true;
          queueMicrotask(() => onRequest(null, host));
          continue;
        }
        if (awaitingBody !== null) {
          const request = awaitingBody;
          awaitingBody = null;
          if (text.length !== request.length)
            throw new Error("Unexpected request body length.");
          request.body = text;
          requests.push(request);
          queueMicrotask(() => onRequest(request, host));
          continue;
        }
        const request = JSON.parse(text);
        if (BODY_FRAMES.has(request.type)) {
          awaitingBody = request;
          continue;
        }
        requests.push(request);
        queueMicrotask(() => onRequest(request, host));
      }
    });
    queueMicrotask(() => child.emit("spawn"));
    return child;
  }
  return {
    requests,
    spawn,
    get killed() {
      return killed;
    },
    get unreferenced() {
      return unreferenced;
    },
    get pipesDestroyed() {
      return pipesDestroyed();
    },
  };
}

// Runs a host start on any OS. Only its synchronous part sees the emulated
// Windows x64 process and inbox PowerShell.
export function startOnEmulatedWindows(t, start) {
  const windowsDirectory = "C:\\Windows";
  const powershell = `${windowsDirectory}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`;
  const platform = Object.getOwnPropertyDescriptor(process, "platform");
  const arch = Object.getOwnPropertyDescriptor(process, "arch");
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
  try {
    Object.defineProperty(process, "platform", { value: "win32" });
    Object.defineProperty(process, "arch", { value: "x64" });
    return start();
  } finally {
    Object.defineProperties(process, { platform, arch });
    t.mock.restoreAll();
    syncBuiltinESMExports();
  }
}
