import { addAbortListener } from "node:events";

import { createOwnershipDiagnostic } from "../ownership-diagnostic.js";
import { absoluteWindowsJobPath } from "./job-launch.js";

const NS_PER_MS = 1_000_000n;
const MAX_TIMER_MS = 2_147_483_647n;
const INVALID_PATH_CHARACTERS = /[<>:"|?*\u0000-\u001f]/u;
const UNC_ROOT = /^\\\\[^\\/]+\\(?!\.{1,2}(?:[\\/]|$))[^\\/]+/u;

function bindPath(value, name) {
  const path = absoluteWindowsJobPath(value, name);
  const unc = path.startsWith("\\\\");
  if (
    INVALID_PATH_CHARACTERS.test(unc ? path : path.slice(2)) ||
    (unc && !UNC_ROOT.test(path))
  )
    throw new TypeError(name + " must be a valid Windows drive or UNC path.");
  return path;
}

function deadlineError() {
  return Object.assign(new Error("Owned process launch deadline expired."), {
    code: "ERR_OWNED_PROCESS_DEADLINE",
    ownershipDiagnostic: createOwnershipDiagnostic("launcher-setup"),
  });
}

export async function executeBufferedProcess(file, args, options, start, now) {
  const {
    cwd = process.cwd(),
    signal,
    deadlineNs,
    timeout = 0,
    encoding = "utf8",
    maxBuffer = 1024 * 1024,
    input,
    onStdout,
    ...launchOptions
  } = options;
  const executable = bindPath(file, "file");
  const directory = bindPath(cwd, "cwd");
  if (
    !Buffer.isEncoding(encoding) ||
    typeof maxBuffer !== "number" ||
    !(maxBuffer >= 0) ||
    (input !== undefined &&
      typeof input !== "string" &&
      !ArrayBuffer.isView(input)) ||
    (onStdout !== undefined && typeof onStdout !== "function") ||
    !Number.isSafeInteger(timeout) ||
    timeout < 0 ||
    (deadlineNs !== undefined &&
      (typeof deadlineNs !== "string" ||
        !/^(?:0|[1-9]\d{0,31})$/u.test(deadlineNs)))
  )
    throw new TypeError("Invalid Windows buffered process options.");

  const deadline = deadlineNs === undefined ? null : BigInt(deadlineNs);
  const timeoutAt = timeout === 0 ? null : now() + BigInt(timeout) * NS_PER_MS;
  const timesOut =
    timeoutAt !== null && (deadline === null || timeoutAt < deadline);
  const end = timesOut ? timeoutAt : deadline;
  const controller = new AbortController();
  const stopSignal = signal
    ? AbortSignal.any([signal, controller.signal])
    : controller.signal;
  let timer;

  function checkDeadline() {
    if (end === null || stopSignal.aborted) return null;
    const remaining = end - now();
    if (remaining > 0n) return remaining;
    controller.abort(
      timesOut
        ? Object.assign(new Error("Owned process timed out."), {
            code: "ETIMEDOUT",
          })
        : deadlineError(),
    );
    return null;
  }

  function scheduleDeadline() {
    const remaining = checkDeadline();
    if (remaining === null) return;
    const milliseconds = (remaining + NS_PER_MS - 1n) / NS_PER_MS;
    timer = setTimeout(
      scheduleDeadline,
      Number(milliseconds > MAX_TIMER_MS ? MAX_TIMER_MS : milliseconds),
    );
    timer.unref();
  }

  let discard;
  try {
    scheduleDeadline();
    const child = start(
      executable,
      args,
      { ...launchOptions, cwd: directory, stdio: "pipe", signal: stopSignal },
      checkDeadline,
    );
    const output = { stdout: [], stderr: [] };
    const captured = () => ({
      stdout: Buffer.concat(output.stdout).toString(encoding),
      stderr: Buffer.concat(output.stderr).toString(encoding),
    });
    discard = addAbortListener(stopSignal, () => {
      child.stdin.destroy();
      child.stdout.destroy();
      child.stderr.destroy();
    });
    let size = 0;
    for (const [name, stream] of [
      ["stdout", child.stdout],
      ["stderr", child.stderr],
    ]) {
      stream.on("data", (chunk) => {
        if (stopSignal.aborted) return;
        size += chunk.length;
        if (size > maxBuffer) {
          controller.abort(
            Object.assign(
              new Error("Owned process output exceeded maxBuffer."),
              {
                code: "ERR_CHILD_PROCESS_STDIO_MAXBUFFER",
                ...captured(),
              },
            ),
          );
          return;
        }
        output[name].push(chunk);
        if (name === "stdout") {
          try {
            onStdout?.(chunk);
          } catch (error) {
            controller.abort(error);
          }
        }
      });
    }
    try {
      child.stdin.end(input);
    } catch (error) {
      controller.abort(error);
    }
    // Completion joins retirement and any acknowledged clear, even after the
    // buffered consumer has stopped reading. Custody failures take precedence.
    const { outcome } = await child.ownedCompletion;
    checkDeadline();
    stopSignal.throwIfAborted();
    const result = captured();
    if (outcome.type !== "close" || outcome.exitCode !== 0)
      throw Object.assign(new Error("Owned process failed."), {
        code: outcome.exitCode ?? "ERR_OWNED_PROCESS_FAILED",
        signal: outcome.signal,
        ...result,
      });
    return result;
  } finally {
    clearTimeout(timer);
    discard?.[Symbol.dispose]();
  }
}
