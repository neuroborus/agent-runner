import { spawn } from "node:child_process";

import { assertOwnedLaunchAvailable } from "./unsupported.js";

// Windows detached controllers. A launch without a dispatch keeps the plain
// detached Node spawn with ignored standard streams. The private admission
// channel stays unavailable, so dispatched continuation remains refused.
export function launchDetachedProcess(
  command,
  args,
  {
    environment,
    removed = [],
    bindings = {},
    ipc = false,
    spawnProcess = spawn,
    onStart,
    onExit,
    onError,
  },
) {
  if (ipc) assertOwnedLaunchAvailable();
  const inherited = { ...environment };
  for (const name of removed) delete inherited[name];
  const child = spawnProcess(command, args, {
    detached: true,
    env: { ...inherited, ...bindings },
    stdio: "ignore",
  });
  child.once("error", onError);
  child.once("exit", onExit);
  child.once("spawn", onStart);
  return {
    get pid() {
      return child.pid;
    },
    release(terminate) {
      if (terminate) child.kill();
      child.unref();
    },
  };
}

// No Windows child is admitted through a channel yet.
export function receiveDetachedDispatch() {
  return null;
}
