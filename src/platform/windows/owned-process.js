import { addAbortListener, EventEmitter } from "node:events";
import { hostname } from "node:os";

import {
  createOwnershipDiagnostic,
  ownershipDiagnosticFrom,
} from "../ownership-diagnostic.js";
import { executeBufferedProcess } from "./buffered-process.js";
import {
  failedJobCustody,
  launchJobProcess,
  provedNoJobPayload,
} from "./job-launch.js";
import { createPayloadStreams, payloadStreamError } from "./payload-streams.js";
import {
  compareBootEvidence,
  parseWindowsBootId,
  readProcessIdentity,
} from "./process-facts/index.js";
import {
  activeProviderBinding,
  holdProviderBinding,
  providerLaunchFenced,
  retainProviderBinding,
} from "./provider-executable.js";

const LAUNCH_OPTIONS = new Set([
  "cwd",
  "env",
  "signal",
  "onProcess",
  "stdio",
  "ownershipMode",
  "executableBinding",
]);
const NOT_STARTED = Object.freeze({ state: "not-started" });
const RETAINED = Object.freeze({ state: "retained" });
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

function validateOwnership(options, boundMode) {
  if (options === null || typeof options !== "object")
    throw unverifiable(
      "Windows owned-process options must be an object.",
      "launcher-setup",
    );
  const mode = "ownershipMode" in options ? options.ownershipMode : "ordinary";
  if (mode !== "ordinary" && mode !== boundMode)
    throw unverifiable(
      "The Windows owned-process ownership mode is unavailable.",
      "launcher-setup",
    );
  return mode;
}

function validateStreams(options, ownershipMode) {
  const { onProcess, stdio } = options;
  const mode = streamMode(stdio);
  if (
    typeof onProcess !== "function" ||
    mode === null ||
    (ownershipMode === "native-sandbox-provider" && mode !== "pipe") ||
    Reflect.ownKeys(options).some((key) => !LAUNCH_OPTIONS.has(key))
  )
    throw unverifiable(
      "The Windows owned-process options or streams are unavailable.",
      "launcher-setup",
    );
  return mode;
}

function launchBinding(handle, mode, file, cwd) {
  if (mode === "ordinary" && handle === undefined) return null;
  const identity = activeProviderBinding(handle, mode, file, cwd);
  if (identity === null || providerLaunchFenced())
    throw unverifiable(
      "Windows bound provider launch is unavailable.",
      "launcher-setup",
    );
  return { handle, identity };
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
    const mode = validateOwnership(options, "native-sandbox-provider");
    return startOwnedProcess(file, args, options, mode);
  }

  async function executeOwnedProcess(file, args, options = {}) {
    let child;
    let onDisposition;
    let bound = false;
    try {
      const {
        onDisposition: report,
        executableBinding,
        cwd = process.cwd(),
        ...launchOptions
      } = options !== null && typeof options === "object" ? options : {};
      onDisposition = report;
      bound =
        executableBinding !== undefined ||
        options?.ownershipMode === "codex-mcp-discovery";
      const mode = validateOwnership(options, "codex-mcp-discovery");
      if (onDisposition !== undefined && typeof onDisposition !== "function")
        throw unverifiable("Invalid disposition callback.", "launcher-setup");
      launchBinding(executableBinding, mode, file, cwd);
      return await executeBufferedProcess(
        file,
        args,
        { ...launchOptions, cwd, executableBinding },
        (executable, argv, childOptions, checkDeadline) => {
          child = startOwnedProcess(
            executable,
            argv,
            childOptions,
            mode,
            checkDeadline,
          );
          return child;
        },
        monotonicNow,
      );
    } finally {
      if (bound && typeof onDisposition === "function") {
        try {
          void Promise.resolve(
            onDisposition(child?.ownedDisposition ?? NOT_STARTED),
          ).catch(() => {});
        } catch {
          // Reporting cannot change the launch outcome or the caller's reason.
        }
      }
    }
  }

  function startOwnedProcess(
    file,
    args,
    options,
    ownershipMode,
    checkDeadline,
  ) {
    const mode = validateStreams(options, ownershipMode);
    const { onProcess, signal, executableBinding } = options;
    const { cwd = process.cwd(), env = process.env } = options;
    if (
      checkDeadline === undefined &&
      ownershipMode === "ordinary" &&
      executableBinding !== undefined
    )
      throw unverifiable(
        "Windows bound ordinary execution requires a buffered launch.",
        "launcher-setup",
      );
    checkDeadline?.();
    const binding = launchBinding(executableBinding, ownershipMode, file, cwd);
    signal?.throwIfAborted();
    if (process.platform !== "win32" || process.arch !== "x64")
      throw unverifiable(
        "Owned Windows processes require Windows x64.",
        "launcher-setup",
      );

    let job;
    let key;
    let entry;
    let cancellation;
    let terminationRequested = false;
    let streamFailure = null;
    let payloadRequested = false;
    let containmentRetained = false;
    let retirement = null;
    let cleared = false;
    let noPayload = false;
    let releaseFailure;
    let disposition;
    let publishedDisposition;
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
        streams.transportIntact() &&
        (binding === null ||
          (binding.handle.state === "active" && !providerLaunchFenced()))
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
      try {
        if (binding !== null) await binding.handle.verify();
        if (allowed === false || !canRelease()) {
          if (binding !== null) {
            if (binding.handle.state !== "active")
              await binding.handle.verify();
            if (providerLaunchFenced())
              throw unverifiable(
                "The Windows bound provider launch fence is active.",
                "registration",
              );
          }
          requestStop(job);
          return;
        }
      } catch (error) {
        // Registration acknowledged custody. Keep its clear on the receipt path.
        releaseFailure = error;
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
          ...binding?.identity,
          ...(mode === "pipe" ? { streams: true } : {}),
          ...(checkDeadline === undefined ? {} : { signal }),
        });
      } catch (error) {
        const custody = failedJobCustody(error);
        if (custody !== undefined)
          key = generationKey(hostname(), custody.pid, custody.identity);
        noPayload = provedNoJobPayload(error);
        if (!noPayload) recordRetirement(failureReceipt(error));
        containmentRetained =
          retirement === null &&
          (binding !== null
            ? !noPayload
            : !(error instanceof TypeError) &&
              ownershipDiagnosticFrom(error)?.site !== "launcher-setup");
        if (
          checkDeadline !== undefined &&
          cancellation !== undefined &&
          (retirement !== null || noPayload)
        )
          throw cancellation.reason;
        throw error;
      }

      const { pid, identity } = job;
      key = generationKey(hostname(), pid, identity);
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
          cleared = true;
        } catch (error) {
          retainReceipt(key, retirement);
          throw error;
        }
      }
      if (settled.status === "rejected" && retirement === null)
        throw settled.reason;
      if (releaseFailure !== undefined) throw releaseFailure;
      if (settled.status === "rejected") throw settled.reason;
      if (binding !== null) await binding.handle.verify();
    }

    // The retirement and durable-clear boundary. The registry entry and abort
    // listener leave on every path, independently of payload delivery.
    async function retire() {
      try {
        await supervise();
      } finally {
        supervising = false;
        abort?.[Symbol.dispose]();
        if (binding !== null) {
          if (retirement !== null)
            disposition = Object.freeze({
              state: "retired",
              receipt: retirement,
              cleared,
            });
          else if (noPayload) disposition = NOT_STARTED;
          else {
            containmentRetained = true;
            retainProviderBinding(
              binding.handle,
              key ?? Symbol("provider launch"),
            );
            disposition = RETAINED;
          }
          releaseBinding();
        }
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
        publishedDisposition = disposition;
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
        get ownedDisposition() {
          return publishedDisposition;
        },
        get ownedOutcomeBeforeTermination() {
          return outcomeBeforeTermination;
        },
      }),
    );
    const releaseBinding = binding && holdProviderBinding(binding.handle);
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
