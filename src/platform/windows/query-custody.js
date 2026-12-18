import { spawn } from "node:child_process";
import { addAbortListener } from "node:events";
import { randomBytes } from "node:crypto";
import { createInterface } from "node:readline";

import {
  BOOTSTRAP_SCRIPT,
  parseFrame,
  resolveWindowsPowerShell,
} from "./process-facts/index.js";
import {
  PROFILE_JOURNAL_WAIT_MS,
  QUERY_CUSTODY_HOST,
} from "./query-custody-host.js";
import {
  settleReleasedQueryRecovery,
  validRecoveryRequest,
} from "./query-custody-recovery.js";

const refusalStages = new Set([
  "derive",
  "register",
  "profile-account",
  "profile-journal",
  "profile-prior-absence",
  "profile-mapping",
  "profile-registry",
  "profile-registry-name",
  "profile-registry-children",
  "profile-package",
  "profile-witness",
  "profile-inventory",
  "profile-folder",
  "profile-filesystem",
  "profile-protocol",
  "profile-retirement",
  "registry-delete",
  "storage-open",
  "storage-list",
  "storage-delete",
  "storage-close",
]);

const LATE_RECORD_BOUND_MS = 5_000;

const refusalReasons = new Map([
  [
    "profile-package",
    new Set([
      "folder-collection",
      "folder-binding",
      "final-folder-collection",
      "final-folder-binding",
      "witness-probe",
      "root-count",
      "root-volume",
      "root-creation-window",
      "retained-root-binding",
      "final-root-binding",
    ]),
  ],
  [
    "storage-open",
    new Set([
      "folder-collection",
      "final-folder-collection",
      "retained-root-binding",
    ]),
  ],
]);

const exchangeStages = new Set([
  "locked",
  "registration-recovery",
  "recovery-journal",
  "recovery-inspected",
  "recovery-intent-durable",
  "recovery-deleted",
  "recovery-completion-durable",
  "recovery-complete",
  "recovery-acknowledged",
  "profile",
  "filesystem-bound",
  "recorded",
  "retired",
  "host-close",
]);

function refusalDetails(reply, statusField = "status") {
  if (!refusalStages.has(reply?.stage)) return;
  const { stage, reason } = reply;
  const status = reply[statusField];
  if (
    status !== undefined &&
    !(Number.isInteger(status) && status >= 0 && status <= 0xffffffff)
  )
    return;
  return {
    stage,
    ...(refusalReasons.get(stage)?.has(reason) && { reason }),
    ...(status !== undefined && { nativeStatus: status }),
  };
}

function hostRefusalDetails(reply) {
  const details = refusalDetails(reply);
  if (details === undefined) return;
  const cleanup =
    reply.settlement === "unproved" ? refusalDetails(reply.cleanup) : undefined;
  return cleanup === undefined
    ? details
    : { ...details, profileCleanup: cleanup };
}

function refusalFields(details) {
  const { profileCleanup, ...profileRefusal } = details;
  return {
    profileRefusal,
    ...(profileCleanup !== undefined && { profileCleanup }),
  };
}

function reportsRetirement(reply, expected) {
  if (expected === "retired" && reply?.type === "retired")
    return Object.keys(reply).length === 1;
  return (
    ["profile", "recorded", "filesystem-bound"].includes(expected) &&
    reply?.type === "refused" &&
    reply.settlement === "retired" &&
    Object.keys(reply).every((key) =>
      ["type", "stage", "reason", "status", "settlement"].includes(key),
    ) &&
    (reply.reason === undefined ||
      refusalReasons.get(reply.stage)?.has(reply.reason)) &&
    refusalDetails(reply) !== undefined
  );
}

const exactReplyStages = new Set([
  "recorded",
  "recovery-intent-durable",
  "recovery-deleted",
  "recovery-completion-durable",
  "recovery-acknowledged",
]);

function replyLimit(type) {
  // The protected journal is at most 512 KiB before JSON escaping.
  return type === "recovery-journal" ? 4 * 1024 * 1024 : 16_384;
}

function matchesReply(reply, expected) {
  if (exactReplyStages.has(expected))
    return reply?.type === expected && Object.keys(reply).length === 1;
  return (
    reply?.type === expected ||
    (expected === "locked" && reply?.type === "registration-pending")
  );
}

function unavailable(details) {
  return Object.assign(
    new Error("Windows sealed query profile custody could not be verified."),
    { code: "ERR_WINDOWS_QUERY_CUSTODY", ...details },
  );
}

export function queryCustodyDetails(cause) {
  if (cause?.code !== "ERR_WINDOWS_QUERY_CUSTODY") return;
  const details =
    refusalDetails(cause, "nativeStatus") ??
    (exchangeStages.has(cause.stage) ? { stage: cause.stage } : undefined);
  if (details === undefined) return;
  const cleanup = refusalDetails(cause.profileCleanup, "nativeStatus");
  const refusal = refusalDetails(cause.profileRefusal, "nativeStatus");
  return {
    ...details,
    ...(cleanup !== undefined && { cleanup }),
    ...(refusal !== undefined && { refusal }),
  };
}

export function attachProfileCleanup(failure, cause) {
  const details = queryCustodyDetails(cause);
  if (failure instanceof Error && details !== undefined)
    failure.profileCleanup ??= details;
}

export function openQueryCustody(options, transport) {
  return runQueryCustody(options, transport);
}

// Private operator exchange. The callback observes and records the checkpoint
// before returning its exact acknowledgement. This host never registers.
export async function recoverReleasedQueryCustody(
  request,
  acknowledge,
  transport,
) {
  if (!validRecoveryRequest(request) || typeof acknowledge !== "function")
    throw unavailable({ stage: "profile-journal" });
  return runQueryCustody({ excluded: [] }, transport, {
    request: { ...request },
    acknowledge,
  });
}

async function runQueryCustody(
  {
    excluded,
    excludedBindings = [],
    taskPath = null,
    taskBinding = null,
    signal,
  },
  { start = spawn, resolveHost = resolveWindowsPowerShell } = {},
  recovery,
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
  let reading;
  let lateRecord;
  let stopped;
  let registrationRequested = false;
  let retirementReported = false;
  let profileRetired = false;
  let refusal;

  function stop(expectedReply = reading?.type) {
    stopped ??= (async () => {
      const pendingRead = reading;
      async function drain() {
        // Continue the exchange's read after a timeout and inspect any
        // already buffered frames before accepting the host's closure.
        let next = await (pendingRead?.next ?? reader.next());
        let count = 0;
        while (!next.done) {
          // Shutdown can receive one pending reply and one EOF receipt.
          if (++count > 2 || next.value.length > replyLimit(expectedReply))
            return false;
          if (retirementReported || refusal !== undefined) return false;
          const reply = parseFrame(next.value);
          const retired =
            reportsRetirement(reply, expectedReply) ||
            (registrationRequested &&
              reply?.type === "prelaunch-retired" &&
              Object.keys(reply).length === 1);
          if (
            ["retired", "prelaunch-retired", "refused"].includes(reply?.type)
          ) {
            if (retired) retirementReported = true;
            if (reply.type === "refused") {
              refusal = hostRefusalDetails(reply) ?? null;
              if (refusal === null) return false;
            } else if (!retired) return false;
          } else if (
            count !== 1 ||
            pendingRead === undefined ||
            !matchesReply(reply, expectedReply)
          ) {
            return false;
          }
          next = await reader.next();
        }
        return true;
      }
      child.stdin.end();
      const kill = setTimeout(() => {
        try {
          if (child.exitCode === null && child.signalCode === null)
            child.kill();
        } catch {}
      }, 5000);
      let deadline;
      let verified = false;
      let closeFailure;
      try {
        const [closedCleanly, validSettlement] = await Promise.race([
          Promise.all([closed, drain().catch(() => false)]),
          new Promise((_, reject) => {
            deadline = setTimeout(
              () => reject(unavailable({ stage: "host-close" })),
              10_000,
            );
          }),
        ]);
        const closedVerified = closedCleanly && validSettlement;
        profileRetired = closedVerified && retirementReported;
        verified =
          closedVerified &&
          (profileRetired || (!registrationRequested && refusal === undefined));
      } catch (cause) {
        child.stdin.destroy();
        child.stdout.destroy();
        child.unref?.();
        closeFailure = queryCustodyDetails(cause);
      } finally {
        clearTimeout(kill);
        clearTimeout(deadline);
        lines.close();
      }
      // Both the pending exchange and final close get the native diagnostics,
      // even when a refusal also proves that the profile was retired.
      if (refusal !== undefined && refusal !== null) {
        return expectedReply === undefined
          ? { verified, profileCleanup: refusal }
          : { verified, ...refusalFields(refusal) };
      }
      return { verified, profileCleanup: closeFailure };
    })();
    return stopped;
  }

  async function waitForReply(next, timeout, timeoutFailure, abort) {
    let timer;
    let listener;
    try {
      return await Promise.race([
        next,
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(timeoutFailure), timeout);
          if (abort !== undefined)
            listener = addAbortListener(abort, () => reject(abort.reason));
        }),
      ]);
    } finally {
      clearTimeout(timer);
      listener?.[Symbol.dispose]();
    }
  }

  function acceptReply(next, type) {
    // Once shutdown starts it owns the pending read and any buffered frames.
    if (stopped !== undefined) throw unavailable({ stage: type });
    reading = undefined;
    if (next.done || next.value.length > replyLimit(type))
      throw unavailable({ stage: type });
    const reply = parseFrame(next.value);
    if (reportsRetirement(reply, type)) retirementReported = true;
    if (reply?.type === "refused") {
      refusal = hostRefusalDetails(reply) ?? null;
      if (refusal !== null) throw unavailable(refusal);
    }
    if (!matchesReply(reply, type)) throw unavailable({ stage: type });
    if (type === "retired" && !retirementReported)
      throw unavailable({ stage: type });
    return reply;
  }

  async function shutDownExchange(type, failure) {
    await closeQueryCustody({ close: () => stop(type) }, failure);
    if (profileRetired) failure.profileRetired = true;
    if (type === "profile" && !failure.profileRetired)
      failure.queryCleanupUnproven = true;
  }

  async function settleLateRecord(failure) {
    try {
      const next = await waitForReply(
        reading.next,
        LATE_RECORD_BOUND_MS,
        failure,
      );
      acceptReply(next, "recorded");
    } catch {
      await shutDownExchange("recorded", failure);
    } finally {
      lateRecord = undefined;
    }
  }

  async function exchange(
    input,
    type,
    timeout = 15_000,
    abort,
    settleRecord = false,
  ) {
    const timeoutFailure = unavailable({ stage: type });
    try {
      if (lateRecord !== undefined) await lateRecord;
      if (stopped !== undefined) throw unavailable({ stage: type });
      child.stdin.write(input);
      reading = { type, next: reader.next() };
      const next = await waitForReply(
        reading.next,
        timeout,
        timeoutFailure,
        abort,
      );
      return acceptReply(next, type);
    } catch (cause) {
      if (settleRecord && cause === timeoutFailure && stopped === undefined) {
        // Refuse the launch or release now. Only cleanup may use a late
        // acknowledgement, and it must settle before the next journal write.
        lateRecord = settleLateRecord(cause);
        throw cause;
      }
      const failure =
        cause?.code === "ERR_WINDOWS_QUERY_CUSTODY"
          ? cause
          : unavailable({ stage: type });
      // Binding may be durable even when this reply never arrives. Let the
      // caller close the target filesystem host before sending custody EOF.
      if (type === "filesystem-bound") throw failure;
      await shutDownExchange(type, failure);
      if (!failure.queryCleanupUnproven) abort?.throwIfAborted();
      throw failure;
    }
  }

  const source = Buffer.from(QUERY_CUSTODY_HOST).toString("base64");
  if (recovery !== undefined) {
    let failure;
    try {
      const request = recovery.request;
      const facts = await exchange(
        `${source}\n${JSON.stringify({ excluded, excludedBindings, taskPath, taskBinding, recovery: request })}\n`,
        "recovery-journal",
        PROFILE_JOURNAL_WAIT_MS + 15_000,
      );
      return await settleReleasedQueryRecovery(
        request,
        facts,
        (message, type) => exchange(`${JSON.stringify(message)}\n`, type),
        recovery.acknowledge,
        unavailable,
      );
    } catch (cause) {
      failure = cause;
      throw cause;
    } finally {
      await closeQueryCustody({ close: stop }, failure);
    }
  }
  const name = `runnerquery${randomBytes(16).toString("hex")}`;
  const admission = await exchange(
    `${source}\n${JSON.stringify({ name, excluded, excludedBindings, taskPath, taskBinding })}\n`,
    "locked",
    PROFILE_JOURNAL_WAIT_MS + 15_000,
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
  registrationRequested = true;
  const { type: _type, ...profile } = await exchange(
    '{"type":"register"}\n',
    "profile",
  );
  async function record(type, evidence, phase) {
    const input = `${JSON.stringify({ type, ...evidence })}\n`;
    const timeout = phase === undefined ? undefined : Math.min(phase(), 15_000);
    const reply = await exchange(
      input,
      "recorded",
      timeout,
      undefined,
      phase !== undefined,
    );
    phase?.();
    return reply;
  }
  return {
    profile,
    record,
    async bindFilesystem(filesystem) {
      const reply = await exchange(
        `${JSON.stringify({ type: "bind-filesystem", filesystem })}\n`,
        "filesystem-bound",
      );
      if (
        Object.keys(reply).length !== 3 ||
        typeof reply.handle !== "string" ||
        !/^[1-9][0-9]{0,18}$/u.test(reply.handle) ||
        reply.filesystem === null ||
        typeof reply.filesystem !== "object" ||
        Object.keys(reply.filesystem).length !== 3 ||
        !Object.keys(filesystem).every(
          (key) => reply.filesystem[key] === filesystem[key],
        )
      )
        throw unavailable({ stage: "filesystem-bound" });
      return reply.handle;
    },
    close: stop,
    get profileRetired() {
      return profileRetired;
    },
    async finish() {
      await exchange('{"type":"finish"}\n', "retired");
      await closeQueryCustody({ close: stop });
    },
  };
}

export async function closeQueryCustody(ledger, primaryFailure) {
  let result;
  try {
    result = await ledger.close();
  } catch (cause) {
    result = { verified: false, profileCleanup: queryCustodyDetails(cause) };
  }
  const { verified, profileRefusal, profileCleanup } = result;
  if (verified && !(primaryFailure instanceof Error)) return;
  const failure =
    primaryFailure instanceof Error
      ? primaryFailure
      : unavailable({ stage: "host-close" });
  if (
    profileRefusal !== undefined &&
    (failure.stage !== profileRefusal.stage ||
      failure.nativeStatus !== profileRefusal.nativeStatus ||
      failure.reason !== profileRefusal.reason)
  )
    failure.profileRefusal ??= profileRefusal;
  if (profileCleanup !== undefined) failure.profileCleanup ??= profileCleanup;
  if (verified) return;
  failure.queryCleanupUnproven = true;
  failure.cleanupDiagnostic ??=
    "Windows query custody host closure could not be verified.";
  if (failure !== primaryFailure) throw failure;
}
