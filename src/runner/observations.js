import { isDeepStrictEqual } from "node:util";

import { ownershipDiagnosticFrom } from "../platform/index.js";
import {
  AgentBoundaryError,
  MODEL_UNAVAILABLE_DIAGNOSTIC,
  normalizeFailureRecord,
  normalizeNativeTurnLoss,
  normalizeProviderObservation,
  normalizeTrueCommandReceipt,
  PROVIDER_REGISTRY,
} from "../agents/index.js";
import { observationActivity, RunStoreError } from "../state/index.js";
import { RunnerError } from "./input.js";

// The attempt keeps the normalized rejection for its actual access, even
// when a read-only restatement uses its original writable recovery checkpoint.
function catalogRejectionFrom(cause, { access, session }) {
  if (
    !["local-commit", "workspace-write", "read-only"].includes(access) ||
    (access === "read-only" && session?.mode === "fork") ||
    !(cause instanceof AgentBoundaryError) ||
    cause.failure?.failureClass !== MODEL_UNAVAILABLE_DIAGNOSTIC
  )
    return undefined;
  let failure;
  try {
    failure = normalizeFailureRecord(cause.failure, [
      MODEL_UNAVAILABLE_DIAGNOSTIC,
    ]);
  } catch {
    return undefined;
  }
  if (
    failure.outcome !== "rejected" ||
    failure.effect !== "none" ||
    failure.retry !== "terminal"
  )
    return undefined;
  if (access === "local-commit") {
    return failure.checkpoint === "commit" &&
      failure.commitExecutor === "not_started" &&
      Object.keys(failure).length === 6
      ? { commitRejection: failure }
      : undefined;
  }
  if (failure.checkpoint !== "turn" || Object.keys(failure).length !== 5)
    return undefined;
  return access === "workspace-write"
    ? {
        writableRejection: failure,
        ...(session?.mode === "fork" ? {} : { writableRetryEligible: true }),
      }
    : { readOnlyRejection: failure };
}

function writableTurnLossFrom(cause, request, identity, started, options) {
  if (
    options === undefined ||
    request.access !== "workspace-write" ||
    options.checkpoint !== identity.checkpoint ||
    !(cause instanceof AgentBoundaryError)
  )
    return undefined;
  const { providers = PROVIDER_REGISTRY, turnStartRevision } = options;
  const backend = started.roles[identity.role]?.backend;
  let failure;
  try {
    failure = normalizeNativeTurnLoss(backend, cause.failure, providers);
  } catch {
    return undefined;
  }
  if (failure === null) return undefined;
  return {
    turnStartRevision,
    attemptId: identity.id,
    role: identity.role,
    access: request.access,
    checkpoint: identity.checkpoint,
    failure,
  };
}

const INCONCLUSIVE_RECEIPT = Object.freeze({
  result: "inconclusive",
  stages: Object.freeze([]),
  otherOutput: false,
});

function trueCommandReceiptFrom(sidecar) {
  try {
    if (
      sidecar === null ||
      typeof sidecar !== "object" ||
      Reflect.ownKeys(sidecar).length !== 1 ||
      !Object.hasOwn(sidecar, "trueCommandReceipt")
    )
      return INCONCLUSIVE_RECEIPT;
    return normalizeTrueCommandReceipt(sidecar.trueCommandReceipt);
  } catch {
    return INCONCLUSIVE_RECEIPT;
  }
}

// Several reported receipts, as after a fresh-session fallback, cannot name
// one correlated command result.
function trueCommandSummary(receipts) {
  if (receipts.size === 0) return undefined;
  const reported = [...receipts.values()].filter((value) => value !== null);
  if (reported.length === 0) return "none";
  if (reported.length > 1) return "inconclusive";
  const [{ result, stages, otherOutput }] = reported;
  return [
    result,
    ...(stages.length === 0 ? [] : [`stages ${stages.join(",")}`]),
    ...(otherOutput ? ["other output"] : []),
  ].join(" ");
}

// A safety blocker or stop can retire the active turn without publishing a
// native-loss settlement. Save the independently established proof first.
export async function persistHeldWritableLoss(runStore, lease, run, held) {
  if (
    held === undefined &&
    !(await runStore.hasPendingRetainedWritableLoss?.(run.runId))
  )
    return run;
  const readHistory = () =>
    runStore.loadRunHistory(run.runId, { stream: true });
  const history = await readHistory();
  const proof = history.pendingRetainedWritableLoss ?? held?.proof;
  if (proof === undefined) return history.run;
  const turn = held?.turn ?? history.run.activeTurn;
  const matches = (current) =>
    current.observations?.attempts.some(
      (attempt) =>
        attempt.id === proof.attemptId &&
        isDeepStrictEqual(attempt.writableTurnLoss, proof),
    ) === true;
  const unavailable = () =>
    new RunnerError("The held writable-loss proof is not confirmed.", {
      code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
    });
  if (matches(history.run)) return history.run;
  if (
    history.activeTurnStart?.previousRevision !== proof.turnStartRevision - 1 ||
    history.activeTurnStart.writableLossCheckpoint !== proof.checkpoint ||
    !isDeepStrictEqual(history.run.activeTurn, turn) ||
    history.writableTurnLoss !== null ||
    (held !== undefined && !isDeepStrictEqual(held.proof, proof)) ||
    history.run.preparation != null ||
    history.run.executionProcess !== null ||
    history.run.executionResource !== null
  )
    throw unavailable();

  const identity = {
    id: proof.attemptId,
    role: proof.role,
    checkpoint: proof.checkpoint,
  };
  const record = () =>
    runStore.recordObservationBatch(lease, identity, [], {
      status: "interrupted",
      incomplete: true,
      writableTurnLoss: proof,
      confirmHeldLoss: true,
    });
  for (let attempt = 0; ; attempt++) {
    try {
      await record();
    } catch (cause) {
      const latest = await readHistory();
      if (matches(latest.run)) return latest.run;
      if (attempt === 1) throw cause;
      continue;
    }
    const latest = await readHistory();
    if (matches(latest.run)) return latest.run;
    throw unavailable();
  }
}

// Adapters publish sealed native turns synchronously. Batch their bounded facts
// at fallback and terminal boundaries rather than writing per notification.
export async function runObservedAttempt({
  runStore,
  lease,
  role,
  checkpoint,
  request,
  operation,
  persist = (write) => write(),
  publish = async () => {},
  isInterrupted = () => request.signal?.aborted === true,
  writableLoss,
  bindResponse,
}) {
  const bytes = (value) =>
    typeof value === "string" ? Buffer.byteLength(value, "utf8") : null;
  const jsonBytes = (value) => {
    try {
      return value == null ? null : bytes(JSON.stringify(value));
    } catch {
      return null;
    }
  };
  const started = await persist(
    () =>
      runStore.startObservationAttempt(
        lease,
        { role, checkpoint },
        {
          promptBytes: bytes(request.prompt),
          recoveryPromptBytes: bytes(request.recoveryPrompt ?? request.prompt),
          schemaBytes: jsonBytes(request.schema),
          resultBytes: null,
          structuredResultBytes: null,
          referencedFileCount: null,
          referencedFileBytes: null,
        },
      ),
    "start",
  );
  await publish(
    observationActivity(started.observations.attempts.at(-1)),
    started,
  );
  let publishedAttempt = started.observations.attempts.at(-1);
  const { id } = started.observations.attempts.at(-1);
  const identity = { id, role, checkpoint };
  const records = new Map();
  // Transient receipts bind first-record-wins to their accepted native record.
  const receipts = new Map();
  let incomplete = false;
  let closed = false;
  let failure;
  let writableTurnLoss;
  let response;
  let responseBinding = null;
  function onObservation(value, sidecar) {
    if (closed) return;
    try {
      const normalized = normalizeProviderObservation(value);
      const key = `${normalized.attempt}:${normalized.turn}`;
      if (records.has(key)) return;
      records.set(key, normalized);
      if (sidecar !== undefined)
        receipts.set(key, trueCommandReceiptFrom(sidecar));
    } catch {
      incomplete = true;
    }
  }
  async function flush(status) {
    const binding = status === "completed" ? responseBinding : null;
    let readCompletion;
    function matchesCompletion(run) {
      const attempt = run?.observations?.attempts.at(-1);
      return (
        attempt?.id === id &&
        attempt.role === role &&
        attempt.checkpoint === checkpoint &&
        attempt.status === "completed" &&
        isDeepStrictEqual(attempt.responseBinding, binding)
      );
    }
    async function confirmCompletion(cause) {
      try {
        const run = await readCompletion?.();
        if (matchesCompletion(run)) return run;
      } catch {
        // The issuing operation's byte proof is required for this reply.
      }
      throw new RunStoreError(
        "Bound response publication could not be confirmed. The active turn remains recoverable.",
        { code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED", cause },
      );
    }
    const ownershipDiagnostic = ["failed", "interrupted"].includes(status)
      ? ownershipDiagnosticFrom(failure)
      : null;
    const catalogRejection =
      status === "failed" ? catalogRejectionFrom(failure, request) : undefined;
    const trueCommand =
      status === "active" ? undefined : trueCommandSummary(receipts);
    // Only the certified summary-bearing event is published; it is never
    // recomputed from a later or recovered snapshot.
    let appended;
    let next;
    try {
      next = await persist(() =>
        runStore.recordObservationBatch(
          lease,
          identity,
          [...records.values()],
          {
            status,
            incomplete,
            ...(ownershipDiagnostic === null ? {} : { ownershipDiagnostic }),
            ...catalogRejection,
            ...(writableTurnLoss === undefined ? {} : { writableTurnLoss }),
            ...(trueCommand === undefined
              ? {}
              : {
                  trueCommand,
                  onActivityAppended(value) {
                    appended = value;
                  },
                }),
            ...(status === "completed"
              ? {
                  resultBytes: bytes(response?.output),
                  structuredResultBytes: jsonBytes(response?.structured),
                  ...(binding === null
                    ? {}
                    : {
                        responseBinding: binding,
                        onBoundCompletion(readback) {
                          readCompletion = readback;
                        },
                      }),
                }
              : {}),
          },
        ),
      );
    } catch (cause) {
      if (binding !== null) {
        next = await confirmCompletion(cause);
      } else {
        if (writableTurnLoss === undefined) throw cause;
        // The journal can lead state.json or the observation acknowledgement.
        // A rejected append leaves the proof with the original held failure.
        const history = await runStore
          .loadRunHistory(started.runId, { stream: true })
          .catch(() => null);
        if (!isDeepStrictEqual(history?.writableTurnLoss, writableTurnLoss))
          throw cause;
        next = history.run;
      }
    }
    if (binding !== null && !matchesCompletion(next))
      next = await confirmCompletion();
    const latest = next?.observations.attempts.at(-1);
    if (
      latest?.id === id &&
      latest.status === status &&
      !isDeepStrictEqual(latest, publishedAttempt) &&
      (appended === undefined ||
        (next.revision === appended.revision &&
          next.updatedAt === appended.recordedAt))
    ) {
      publishedAttempt = latest;
      try {
        await publish(appended?.activity ?? observationActivity(latest), next);
      } catch (cause) {
        if (binding === null) throw cause;
        await confirmCompletion(cause);
      }
    }
  }
  try {
    response = await operation({
      ...request,
      onObservation,
      async onNativeAttemptSettled(ordinal, cause) {
        const expiry = await request.onNativeAttemptSettled?.(ordinal);
        const proof = writableTurnLossFrom(
          cause,
          request,
          identity,
          started,
          writableLoss,
        );
        if (proof !== undefined) {
          writableTurnLoss = proof;
          writableLoss.hold(cause, proof);
        }
        return expiry;
      },
      onFreshSession: async () => {
        try {
          await flush("active");
        } catch {
          // Retry/effect authority stays with the existing recovery policy.
          // The terminal flush retries all available bounded evidence.
        }
        return request.onFreshSession?.();
      },
    });
  } catch (cause) {
    failure = cause;
    const proof = writableTurnLossFrom(
      cause,
      request,
      identity,
      started,
      writableLoss,
    );
    if (proof !== undefined) {
      writableTurnLoss ??= proof;
      if (isDeepStrictEqual(writableTurnLoss, proof))
        writableLoss.hold(cause, proof);
    }
  } finally {
    closed = true;
    // Only the actual successful reply can derive its private binding.
    if (
      failure === undefined &&
      !isInterrupted(failure) &&
      bindResponse !== undefined
    ) {
      try {
        responseBinding = (await bindResponse(started, response, id)) ?? null;
      } catch {
        responseBinding = null;
      }
    }
    try {
      await flush(
        isInterrupted(failure)
          ? "interrupted"
          : failure === undefined
            ? "completed"
            : "failed",
      );
    } catch (cause) {
      // An established provider, effect, ownership, or safety failure wins.
      failure ??=
        cause?.code === "ERR_EXECUTION_RECEIPT_UNPUBLISHED"
          ? cause
          : request.signal?.aborted
            ? request.signal.reason
            : new RunnerError("Attempt observations could not be persisted.", {
                code: "ERR_OBSERVATION_PERSISTENCE",
              });
    }
  }
  if (failure !== undefined) throw failure;
  if (responseBinding === null) return response;
  // Keep adapter-owned non-enumerable markers on the returned response.
  return Object.defineProperty(
    Object.create(
      Object.getPrototypeOf(response),
      Object.getOwnPropertyDescriptors(response),
    ),
    "responseBinding",
    { value: responseBinding, enumerable: true },
  );
}
