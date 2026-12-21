import { addAbortListener, EventEmitter } from "node:events";
import { hostname } from "node:os";

import {
  createOwnershipDiagnostic,
  ownershipDiagnosticFrom,
} from "../ownership-diagnostic.js";
import { executeBufferedProcess } from "./buffered-process.js";
import { launchJobProcess, provedNoJobPayload } from "./job-launch.js";
import { createPayloadStreams, payloadStreamError } from "./payload-streams.js";
import {
  compareBootEvidence,
  parseWindowsBootId,
  readProcessIdentity,
} from "./process-facts/index.js";

const LAUNCH_OPTIONS = new Set([
  "cwd",
  "env",
  "signal",
  "onProcess",
  "stdio",
  "ownershipMode",
]);
const MAX_RETAINED_RECEIPTS = 64;
const STREAM_MODES = new Set(["ignore", "pipe"]);
const IGNORED_STREAMS = Object.freeze({
  stdin: null,
  stdout: null,
  stderr: null,
  attach() {},
  transportIntact: () => true,
  breakStdin() {},
  delivered: () => Promise.resolve(),
  abandon() {},
});

function unverifiable(message, site) {
  return Object.assign(new Error(message), {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    ownershipDiagnostic: createOwnershipDiagnostic(site),
  });
}

// Returns the stream mode: "ignore" or "pipe" for all three streams.
function streamMode(stdio) {
  if (STREAM_MODES.has(stdio)) return stdio;
  if (!Array.isArray(stdio) || stdio.length !== 3) return null;
  const mode = stdio[0];
  if (
    STREAM_MODES.has(mode) &&
    [0, 1, 2].every(
      (index) => Object.hasOwn(stdio, index) && stdio[index] === mode,
    )
  )
    return mode;
  return null;
}

function validateOrdinaryOptions(options) {
  if (options === null || typeof options !== "object")
    throw unverifiable(
      "Windows owned-process options must be an object.",
      "launcher-setup",
    );
  if ("ownershipMode" in options && options.ownershipMode !== "ordinary")
    throw unverifiable(
      "Windows owned processes require ordinary ownership.",
      "launcher-setup",
    );
}

function validateOptions(options) {
  validateOrdinaryOptions(options);
  const { onProcess, stdio } = options;
  const mode = streamMode(stdio);
  if (
    typeof onProcess !== "function" ||
    mode === null ||
    Reflect.ownKeys(options).some((key) => !LAUNCH_OPTIONS.has(key))
  )
    throw unverifiable(
      "Windows owned-process options require ignored or piped streams and ordinary ownership.",
      "launcher-setup",
    );
  return mode;
}

function generationKey(host, pid, identity) {
  const { bootId, startTicks } = identity ?? {};
  if (typeof bootId !== "string" || typeof startTicks !== "string") return null;
  return JSON.stringify([host, pid, bootId, startTicks]);
}

// The launcher supplies a receipt only after validating retirement and close.
function failureReceipt(error) {
  return error?.code === "ERR_WINDOWS_JOB_SETUP"
    ? (error.retirement ?? null)
    : null;
}

function requestStop(job) {
  // The command and passive settlement share the same retirement. Only the
  // passive result supplies evidence to the adapter.
  void job.stop().catch(() => {});
}

function completedOutcome(retirement) {
  const { members, truncated, capped, unverified, totalProcesses } = retirement;
  const primary = members.find(({ id }) => id === 0);
  return {
    outcome: {
      type: "close",
      exitCode: primary.exitedBeforeStop ? primary.exitCode : null,
      signal: null,
    },
    descendantsStopped:
      truncated ||
      capped ||
      unverified !== 0 ||
      totalProcesses !== members.length ||
      members.some(({ id, exitedBeforeStop }) => id !== 0 && !exitedBeforeStop),
    retirement,
  };
}

// A previous-boot claim is proven only by same-host, in-scope format-1 boot
// evidence on both sides that differs in build or boot sequence.
async function provenPreviousBoot(owner, { hostName, readCurrentIdentity }) {
  if (owner.hostname !== hostName) return false;
  const recordedBootId = owner.processIdentity?.bootId;
  if (parseWindowsBootId(recordedBootId) === null) return false;
  let currentBootId;
  try {
    currentBootId = (await readCurrentIdentity())?.bootId;
  } catch {
    // A failed read is unavailable current evidence.
    return false;
  }
  return compareBootEvidence(recordedBootId, currentBootId) === "previous";
}

function refuseMismatchedPid(owner, pid) {
  if (owner.pid !== pid)
    throw unverifiable(
      "Owned execution process PID does not match the recorded owner.",
      "recovery-identity",
    );
}

// Kept private to the Windows adapter. Tests inject the launcher through this
// factory while the adapter index exposes only the default instance's methods.
export function createWindowsOwnedProcesses({
  launch = launchJobProcess,
  monotonicNow = process.hrtime.bigint,
} = {}) {
  const active = new Map();
  const retained = new Map();

  function retainReceipt(key, receipt) {
    retained.set(key, receipt);
    if (retained.size > MAX_RETAINED_RECEIPTS)
      retained.delete(retained.keys().next().value);
  }

  function spawnOwnedProcess(file, args, options = {}) {
    return startOwnedProcess(file, args, options);
  }

  async function executeOwnedProcess(file, args, options = {}) {
    validateOrdinaryOptions(options);
    return executeBufferedProcess(
      file,
      args,
      options,
      startOwnedProcess,
      monotonicNow,
    );
  }

  function startOwnedProcess(file, args, options, checkDeadline) {
    const mode = validateOptions(options);
    const { onProcess, signal } = options;
    checkDeadline?.();
    signal?.throwIfAborted();
    if (process.platform !== "win32" || process.arch !== "x64")
      throw unverifiable(
        "Owned Windows processes require Windows x64.",
        "launcher-setup",
      );
    const { cwd = process.cwd(), env = process.env } = options;

    let job;
    let key;
    let entry;
    let cancellation;
    let terminationRequested = false;
    let streamFailure = null;
    let payloadRequested = false;
    let containmentRetained = false;
    let retirement = null;
    let completed;
    let primaryExitedBeforeTermination = false;
    let outcomeBeforeTermination;
    let supervising = true;
    const { promise: retired, resolve: notifyRetired } =
      Promise.withResolvers();

    function recordRetirement(receipt) {
      retirement = receipt;
      if (receipt === null) return;
      completed = completedOutcome(receipt);
      if (primaryExitedBeforeTermination && completed.outcome.exitCode !== null)
        outcomeBeforeTermination = Object.freeze({ ...completed.outcome });
    }

    function requestTermination() {
      terminationRequested = true;
      if (job !== undefined) requestStop(job);
    }

    function cancel(reason) {
      if (cancellation !== undefined) return;
      cancellation = { reason };
      requestTermination();
    }

    // Only an unexpected transport failure while release is still eligible
    // closes the gate. Later failures stay with the streams.
    function onTransportFailure(cause) {
      if (streamFailure !== null || job.releaseSent || job.retiring) return;
      streamFailure = cause;
      requestStop(job);
    }

    const streams =
      mode === "pipe"
        ? createPayloadStreams({ onTransportFailure })
        : IGNORED_STREAMS;
    const abort =
      signal && addAbortListener(signal, () => cancel(signal.reason));
    // The launcher stops watching the payload sockets at custody, so the
    // adapter checks them synchronously in the same turn as the release.
    const canRelease = () => {
      checkDeadline?.();
      return (
        cancellation === undefined &&
        streamFailure === null &&
        !signal?.aborted &&
        !job.retiring &&
        streams.transportIntact()
      );
    };

    async function register({ pid, identity }) {
      const admission = Object.defineProperty({ canRelease }, "retirement", {
        get: () => retirement,
      });
      let allowed;
      try {
        allowed = await onProcess(
          pid,
          {
            processIdentity: identity,
            namespaceId: null,
            launchCutoff: identity,
            ancestryBaseline: null,
            controlGroup: null,
          },
          admission,
        );
      } catch (error) {
        requestStop(job);
        throw error;
      }
      if (allowed === false || !canRelease()) {
        requestStop(job);
        return;
      }
      const released = job.release();
      payloadRequested = job.releaseSent;
      void released.catch(() => {});
    }

    async function supervise() {
      try {
        job = await launch(file, args, {
          cwd,
          env,
          ...(mode === "pipe" ? { streams: true } : {}),
          ...(checkDeadline === undefined ? {} : { signal }),
        });
      } catch (error) {
        recordRetirement(failureReceipt(error));
        containmentRetained =
          retirement === null &&
          !(error instanceof TypeError) &&
          ownershipDiagnosticFrom(error)?.site !== "launcher-setup";
        if (
          checkDeadline !== undefined &&
          cancellation !== undefined &&
          (retirement !== null || provedNoJobPayload(error))
        )
          throw cancellation.reason;
        throw error;
      }

      const { pid, identity } = job;
      streams.attach(job.streams);
      void job.exited.then(() => {
        // Record caller ordering before requesting the adapter's cleanup stop.
        primaryExitedBeforeTermination = !terminationRequested;
        streams.breakStdin();
        requestStop(job);
      });
      void job.settled.then(streams.breakStdin, streams.breakStdin);

      checkDeadline?.();
      const cancelledBeforeCustody = cancellation !== undefined;
      let registration;
      if (cancelledBeforeCustody) {
        requestStop(job);
      } else {
        key = generationKey(hostname(), pid, identity);
        entry = {
          requestTermination,
          retired,
          receipt: null,
          settlementError: null,
        };
        active.set(key, entry);
        registration = register(job);
      }

      const [registered, settled] = await Promise.allSettled([
        registration,
        job.settled,
      ]);
      recordRetirement(
        settled.status === "fulfilled"
          ? settled.value
          : failureReceipt(settled.reason),
      );
      containmentRetained = retirement === null;
      if (entry !== undefined) {
        entry.receipt = retirement;
        if (settled.status === "rejected")
          entry.settlementError = settled.reason;
      }

      if (registered.status === "rejected") {
        if (retirement !== null) retainReceipt(key, retirement);
        throw registered.reason;
      }
      if (retirement !== null) {
        if (cancelledBeforeCustody) throw cancellation.reason;
        try {
          await onProcess(null);
        } catch (error) {
          retainReceipt(key, retirement);
          throw error;
        }
      }
      if (settled.status === "rejected") throw settled.reason;
    }

    // The retirement and durable-clear boundary. The registry entry and abort
    // listener leave on every path, independently of payload delivery.
    async function retire() {
      try {
        await supervise();
      } finally {
        supervising = false;
        abort?.[Symbol.dispose]();
        if (entry !== undefined && active.get(key) === entry)
          active.delete(key);
        notifyRetired();
      }
    }

    function emitLifecycle(event, ...args) {
      try {
        child.emit(event, ...args);
      } catch {
        // Listener failures cannot change supervision or suppress later events.
      }
    }

    async function complete() {
      try {
        try {
          await retire();
        } finally {
          // A failed clear or registration can still leave a verified receipt.
          if (completed !== undefined)
            emitLifecycle("exit", completed.outcome.exitCode, null);
        }
        if (streamFailure !== null) throw payloadStreamError(streamFailure);
        await streams.delivered();
        return completed;
      } catch (error) {
        streams.abandon();
        if (job === undefined && child.listenerCount("error") > 0)
          emitLifecycle("error", error);
        throw error;
      } finally {
        if (completed !== undefined)
          emitLifecycle("close", completed.outcome.exitCode, null);
      }
    }

    const child = Object.defineProperties(
      new EventEmitter(),
      Object.getOwnPropertyDescriptors({
        stdin: streams.stdin,
        stdout: streams.stdout,
        stderr: streams.stderr,
        stdio: [streams.stdin, streams.stdout, streams.stderr],
        get pid() {
          return job?.pid;
        },
        get ownedPid() {
          return job?.pid;
        },
        kill(signal) {
          if (
            !supervising ||
            (signal !== undefined &&
              signal !== "SIGTERM" &&
              signal !== "SIGKILL")
          )
            return false;
          cancel(
            unverifiable(
              "Owned process ended without supervision evidence.",
              "parent-missing-supervision",
            ),
          );
          return true;
        },
        get ownedPayloadRequested() {
          return payloadRequested;
        },
        get ownedContainmentRetained() {
          return containmentRetained;
        },
        get ownedRetirement() {
          return retirement;
        },
        get ownedOutcomeBeforeTermination() {
          return outcomeBeforeTermination;
        },
      }),
    );
    child.ownedCompletion = complete();
    void child.ownedCompletion.catch(() => {});
    return child;
  }

  async function terminateOwnedProcess(
    pid,
    inspect,
    {
      hostName = hostname(),
      readCurrentIdentity = () => readProcessIdentity(process.pid),
    } = {},
  ) {
    let owner = await inspect();
    if (owner === null) return;
    refuseMismatchedPid(owner, pid);

    if (owner.hostname === hostName) {
      const key = generationKey(hostName, pid, owner.processIdentity);
      const entry = active.get(key);
      if (entry !== undefined) {
        entry.requestTermination();
        await entry.retired;
        if (entry.receipt !== null) return;
        throw entry.settlementError;
      }
      if (retained.has(key)) return;
    }

    // The durable owner may have been cleared while the initial inspection
    // held its generation. Only a fresh absence can reconcile this race.
    owner = await inspect();
    if (owner === null) return;
    refuseMismatchedPid(owner, pid);
    if (owner.previousBoot === true) {
      if (await provenPreviousBoot(owner, { hostName, readCurrentIdentity }))
        return;
      throw unverifiable(
        "Owned execution process boot evidence is unverifiable.",
        "recovery-identity",
      );
    }
    if (owner.status === "dead")
      throw unverifiable(
        "Owned execution process descendants are unverifiable.",
        "recovery-inspection",
      );
    throw unverifiable(
      "Owned execution process cannot be safely terminated.",
      "recovery-identity",
    );
  }

  return { executeOwnedProcess, spawnOwnedProcess, terminateOwnedProcess };
}

export const { executeOwnedProcess, spawnOwnedProcess, terminateOwnedProcess } =
  createWindowsOwnedProcesses();
