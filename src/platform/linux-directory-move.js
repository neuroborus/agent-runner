import { createInterface } from "node:readline";

import { spawnOwnedProcess } from "./linux-owned-process.js";
import {
  SCRATCH_EXECUTABLE_FD_PATH,
  verifyScratchExecutable,
} from "./linux-scratch-executable.js";

// One owned Linux worker handles all no-replace renames for the allocation.
// Closing or losing the owner's input ends the worker's authority to read moves.
export async function withScratchRetirement(
  { attemptName, parent, root, retirement, onProcess, executable },
  operation,
  { spawn = spawnOwnedProcess } = {},
) {
  const fd = await verifyScratchExecutable(executable);
  const child = spawn(SCRATCH_EXECUTABLE_FD_PATH, [attemptName], {
    cwd: "/",
    env: {},
    ownershipMode: "codex-storage-retirement",
    onProcess,
    scratchExecutable: executable,
    stdio: ["pipe", "pipe", "ignore", parent, root, retirement, fd],
  });
  const completion = child.ownedCompletion;
  const stopped = new AbortController();
  void completion.then(
    () =>
      stopped.abort(
        new Error("Owned scratch retirement ended before responding."),
      ),
    (error) => stopped.abort(error),
  );
  child.stdin.on("error", () => {});
  const replies = createInterface({ input: child.stdout });
  const lines = replies[Symbol.asyncIterator]();
  async function bounded(operation) {
    let timer;
    try {
      return await Promise.race([
        operation,
        new Promise((_, reject) => {
          timer = setTimeout(() => {
            child.kill("SIGKILL");
            reject(
              new Error("Owned scratch retirement did not settle in time."),
            );
          }, 10_000);
        }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }
  async function move(request) {
    stopped.signal.throwIfAborted();
    let onStop;
    const response = (async () => {
      await new Promise((accept, reject) => {
        child.stdin.write(`${JSON.stringify(request)}\n`, (error) =>
          error ? reject(error) : accept(),
        );
      });
      const { value, done } = await lines.next();
      if (done || value !== "0")
        throw new Error("Owned scratch directory rename was refused.");
    })();
    try {
      await bounded(
        Promise.race([
          response,
          new Promise((_, reject) => {
            onStop = () => reject(stopped.signal.reason);
            stopped.signal.addEventListener("abort", onStop, { once: true });
          }),
        ]),
      );
    } finally {
      stopped.signal.removeEventListener("abort", onStop);
    }
  }
  try {
    await operation(move);
  } finally {
    child.stdin.end();
    try {
      const { outcome } = await bounded(completion);
      if (outcome?.type !== "close" || outcome.exitCode !== 0)
        throw new Error("Owned scratch retirement failed to retire cleanly.");
    } finally {
      replies.close();
    }
  }
}
