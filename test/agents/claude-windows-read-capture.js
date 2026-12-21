import { finished } from "node:stream/promises";

import { spawnOwnedProcess } from "../../src/platform/index.js";
import { observeWitness, witness } from "./claude-native-fixture.js";
import { SCENARIO } from "./claude-windows-read-fixture.js";

const MAX_CAPTURE_BYTES = 64 * 1024;

function collect(stream) {
  const bytes = Buffer.alloc(MAX_CAPTURE_BYTES);
  let length = 0;
  let truncated = false;
  stream.on("data", (chunk) => {
    const size = Math.min(chunk.length, bytes.length - length);
    chunk.copy(bytes, length, 0, size);
    length += size;
    truncated ||= size !== chunk.length;
  });
  return finished(stream, { cleanup: true }).then(
    () => ({
      bytes: bytes.subarray(0, length),
      truncated,
      eof: stream.readableEnded,
    }),
    () => ({ bytes: bytes.subarray(0, length), truncated, eof: false }),
  );
}

// Preserve both raw streams through settlement, even if cancellation,
// a transport failure, or a full capture prevents accepting the transcript.
export async function captureClaude(
  executable,
  args,
  { cwd, env, signal, onProcess },
) {
  const registrations = [];
  const deadline = AbortSignal.timeout(
    args[0] === "--version" ? 30_000 : 60_000,
  );
  const controller = new AbortController();
  const launchSignal = AbortSignal.any([signal, deadline, controller.signal]);
  let completion;
  let launchFailed = false;
  let drainTimedOut = false;
  let drainDeadline;
  let stdout;
  let stderr;
  try {
    const child = spawnOwnedProcess(executable, args, {
      cwd,
      env,
      signal: launchSignal,
      stdio: "pipe",
      async onProcess(pid, ownership, admission) {
        const accepted = await onProcess?.(pid, ownership, admission);
        if (accepted !== false) {
          registrations.push(pid);
          if (pid === null) {
            // A stream still open after verified retirement has a bounded
            // chance to deliver its remaining bytes and EOF.
            drainDeadline = setTimeout(() => {
              drainTimedOut = true;
              child.stdout.destroy();
              child.stderr.destroy();
            }, 5000);
          }
        }
        return accepted;
      },
    });
    stdout = collect(child.stdout);
    stderr = collect(child.stderr);
    child.stdin.on("error", (error) => controller.abort(error));
    try {
      child.stdin.end();
    } catch (error) {
      controller.abort(error);
    }
    completion = await child.ownedCompletion;
  } catch {
    launchFailed = true;
  } finally {
    clearTimeout(drainDeadline);
  }
  const empty = { bytes: Buffer.alloc(0), truncated: false, eof: false };
  return {
    stdout: stdout ? await stdout : empty,
    stderr: stderr ? await stderr : empty,
    // The Windows surface calls clear only after verified Job retirement.
    retired:
      registrations.length === 2 &&
      Number.isSafeInteger(registrations[0]) &&
      registrations[0] > 0 &&
      registrations[1] === null &&
      (completion === undefined || completion.retirement.activeProcesses === 0),
    exitCode: completion?.outcome.exitCode ?? null,
    failure: signal.aborted
      ? "cancelled"
      : deadline.aborted
        ? "deadline"
        : drainTimedOut
          ? "native-output-drain-timeout"
          : controller.signal.aborted || launchFailed
            ? "owned-process-failed"
            : null,
  };
}

export function requireCapture(result) {
  witness(SCENARIO, "job-retirement-unverified", result.retired);
  witness(
    SCENARIO,
    "native-output-overflow",
    !result.stdout.truncated && !result.stderr.truncated,
  );
  witness(
    SCENARIO,
    result.failure ?? "native-exit",
    result.failure === null && result.exitCode === 0,
  );
  witness(
    SCENARIO,
    "native-output-incomplete",
    result.stdout.eof && result.stderr.eof,
  );
  return observeWitness(SCENARIO, "native-output-encoding", () =>
    new TextDecoder("utf-8", { fatal: true }).decode(result.stdout.bytes),
  );
}

export async function saveCapture(
  scratch,
  stage,
  { stdout, stderr, ...metadata },
  reason,
) {
  await scratch.writeDiagnostic(stage + ".stdout", stdout.bytes);
  await scratch.writeDiagnostic(stage + ".stderr", stderr.bytes);
  await scratch.writeDiagnostic(
    stage + ".json",
    JSON.stringify({
      ...metadata,
      reason,
      stdoutTruncated: stdout.truncated,
      stderrTruncated: stderr.truncated,
      stdoutEof: stdout.eof,
      stderrEof: stderr.eof,
    }),
  );
}
