import { spawn } from "node:child_process";

import { assertOwnedLaunchAvailable } from "./unsupported.js";

// Private transport for Windows detached controllers. Callers own every
// binding, ordering, registration and admission decision; this module owns
// only the spawn, the one-shot IPC framing and process-handle cleanup. The
// controller is a plain detached spawn and never enters a payload Job Object.
const LISTENING = "dispatch-listening";
const DISPATCH = "dispatch";

// Starts `command` detached with ignored standard streams. Inherited names
// matching a `removed` name in any letter case are dropped before the caller's
// `bindings` apply, because the child reads its environment case-insensitively.
// `ipc` adds the private admission channel, which only Windows x64 carries,
// and `onListening` reports the child's receiver.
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
    onListening,
    onExit,
    onError,
  },
) {
  if (ipc && (process.platform !== "win32" || process.arch !== "x64"))
    assertOwnedLaunchAvailable();
  const names = new Set(removed.map((name) => name.toUpperCase()));
  const inherited = Object.fromEntries(
    Object.entries(environment).filter(
      ([name]) => !names.has(name.toUpperCase()),
    ),
  );
  const child = spawnProcess(command, args, {
    detached: true,
    env: { ...inherited, ...bindings },
    stdio: ipc ? ["ignore", "ignore", "ignore", "ipc"] : "ignore",
  });
  const receive = (message) => {
    if (message?.type === LISTENING) onListening();
  };
  if (ipc) child.on("message", receive);
  child.once("error", onError);
  child.once("exit", onExit);
  child.once("spawn", onStart);
  return {
    get pid() {
      return child.pid;
    },
    // Sends the one dispatch message; `callback` receives any send error.
    deliver(dispatch, callback) {
      child.send({ type: DISPATCH, dispatch }, callback);
    },
    // Stops listening, terminates the child only when asked, and leaves any
    // surviving child outside the caller's lifetime.
    release(terminate) {
      if (ipc) child.removeListener("message", receive);
      if (terminate) child.kill();
      child.unref();
    },
  };
}

// Child half of the handoff. Without a connected channel it returns `null`
// and changes nothing. Otherwise it announces listening and resolves with the
// first dispatch message; disconnect, another message, a failed send or
// `timeoutMs` reject. The channel is always closed before settling, so no
// later child inherits it.
export function receiveDetachedDispatch(timeoutMs) {
  if (!process.connected) return null;
  return new Promise((resolve, reject) => {
    const finish = (error, value) => {
      clearTimeout(timer);
      process.removeListener("message", receive);
      process.removeListener("disconnect", disconnected);
      if (process.connected) process.disconnect();
      if (error) reject(error);
      else resolve(value);
    };
    const disconnected = () =>
      finish(new Error("Detached dispatch channel closed before admission."));
    const receive = (message) => {
      if (message?.type === DISPATCH) finish(null, message.dispatch);
      else disconnected();
    };
    const timer = setTimeout(disconnected, timeoutMs);
    process.on("message", receive);
    process.once("disconnect", disconnected);
    process.send({ type: LISTENING }, (error) => {
      if (error) disconnected();
    });
  });
}
