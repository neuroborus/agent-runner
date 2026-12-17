import { spawn } from "node:child_process";
import { addAbortListener } from "node:events";
import { randomBytes } from "node:crypto";
import { createInterface } from "node:readline";

import {
  BOOTSTRAP_SCRIPT,
  parseFrame,
  resolveWindowsPowerShell,
} from "./process-facts/index.js";
import { QUERY_CUSTODY_HOST } from "./query-custody-host.js";

function unavailable(details) {
  return Object.assign(
    new Error("Windows sealed query profile custody could not be verified."),
    { code: "ERR_WINDOWS_QUERY_CUSTODY", ...details },
  );
}

export async function openQueryCustody(
  {
    excluded,
    excludedBindings = [],
    taskPath = null,
    taskBinding = null,
    signal,
  },
  { start = spawn, resolveHost = resolveWindowsPowerShell } = {},
) {
  const host = resolveHost();
  const child = start(
    host.path,
    [
      "-NoProfile",
      "-NonInteractive",
      "-EncodedCommand",
      Buffer.from(BOOTSTRAP_SCRIPT, "utf16le").toString("base64"),
    ],
    { env: host.env, windowsHide: true, stdio: ["pipe", "pipe", "ignore"] },
  );
  child.on("error", () => {});
  child.stdin.on("error", () => {});
  child.stdout.on("error", () => {});
  const closed = new Promise((resolve) =>
    child.once("close", (code, signal) =>
      resolve(code === 0 && signal === null),
    ),
  );
  const lines = createInterface({ input: child.stdout, crlfDelay: Infinity });
  const reader = lines[Symbol.asyncIterator]();
  let stopped;

  function stop() {
    stopped ??= (async () => {
      child.stdin.end();
      const kill = setTimeout(() => {
        try {
          if (child.exitCode === null && child.signalCode === null)
            child.kill();
        } catch {}
      }, 5000);
      let deadline;
      try {
        return await Promise.race([
          closed,
          new Promise((_, reject) => {
            deadline = setTimeout(
              () => reject(unavailable({ stage: "host-close" })),
              10_000,
            );
          }),
        ]);
      } catch (cause) {
        child.stdin.destroy();
        child.stdout.destroy();
        child.unref?.();
        throw cause;
      } finally {
        clearTimeout(kill);
        clearTimeout(deadline);
        lines.close();
      }
    })();
    return stopped;
  }

  async function exchange(input, type, timeout = 15_000, abort) {
    let timer;
    let listener;
    try {
      child.stdin.write(input);
      const next = await Promise.race([
        reader.next(),
        new Promise((_, reject) => {
          timer = setTimeout(
            () => reject(unavailable({ stage: type })),
            timeout,
          );
          if (abort !== undefined)
            listener = addAbortListener(abort, () => reject(abort.reason));
        }),
      ]);
      if (next.done || next.value.length > 16_384)
        throw unavailable({ stage: type });
      const reply = parseFrame(next.value);
      if (
        reply?.type === "refused" &&
        [
          "derive",
          "register",
          "profile-folder",
          "profile-key",
          "profile-key-open",
          "profile-key-create",
          "registry-delete",
          "storage-open",
          "storage-list",
          "storage-delete",
          "storage-close",
        ].includes(reply.stage) &&
        Number.isInteger(reply.status) &&
        reply.status >= 0 &&
        reply.status <= 0xffffffff
      )
        throw unavailable({ stage: reply.stage, nativeStatus: reply.status });
      if (
        reply?.type !== type &&
        !(type === "locked" && reply?.type === "registration-pending")
      )
        throw unavailable({ stage: type });
      return reply;
    } catch (cause) {
      const failure =
        cause?.code === "ERR_WINDOWS_QUERY_CUSTODY"
          ? cause
          : unavailable({ stage: type });
      await closeQueryCustody({ close: stop }, failure);
      if (!failure.queryCleanupUnproven) abort?.throwIfAborted();
      throw failure;
    } finally {
      clearTimeout(timer);
      listener?.[Symbol.dispose]();
    }
  }

  const name = `runnerquery${randomBytes(16).toString("hex")}`;
  const source = Buffer.from(QUERY_CUSTODY_HOST).toString("base64");
  const admission = await exchange(
    `${source}\n${JSON.stringify({ name, excluded, excludedBindings, taskPath, taskBinding })}\n`,
    "locked",
    75_000,
    signal,
  );
  if (admission.type === "registration-pending") {
    if (admission.absent !== true) {
      const failure = unavailable({ stage: "registration-recovery" });
      await closeQueryCustody({ close: stop }, failure);
      throw failure;
    }
    const settled = await exchange(
      '{"type":"settle-registration"}\n',
      "locked",
      15_000,
      signal,
    );
    if (settled.type !== "locked") {
      const failure = unavailable({ stage: "registration-recovery" });
      await closeQueryCustody({ close: stop }, failure);
      throw failure;
    }
  }
  if (signal?.aborted) {
    await closeQueryCustody({ close: stop });
    signal.throwIfAborted();
  }
  const { type: _type, ...profile } = await exchange(
    '{"type":"register"}\n',
    "profile",
  );
  const record = (type, evidence) =>
    exchange(`${JSON.stringify({ type, ...evidence })}\n`, "recorded");
  return {
    profile,
    record,
    close: stop,
    async finish() {
      await exchange('{"type":"finish"}\n', "retired");
      if (!(await stop())) throw unavailable();
    },
  };
}

export async function closeQueryCustody(ledger, primaryFailure) {
  try {
    if ((await ledger.close()) === true) return;
  } catch {
    // Timeout and abnormal exit both leave retirement unproved.
  }
  const failure =
    primaryFailure instanceof Error
      ? primaryFailure
      : unavailable({ stage: "host-close" });
  failure.queryCleanupUnproven = true;
  failure.cleanupDiagnostic =
    "Windows query custody host closure could not be verified.";
  if (failure !== primaryFailure) throw failure;
}
