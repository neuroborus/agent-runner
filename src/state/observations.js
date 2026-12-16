import { isDeepStrictEqual } from "node:util";

import {
  COMMAND_REFUSAL_STAGES,
  MODEL_UNAVAILABLE_DIAGNOSTIC,
  normalizeNativeTurnLoss,
  normalizeProviderObservation,
} from "../agents/index.js";
import { normalizeOwnershipDiagnostic } from "../platform/index.js";

const MAX_ATTEMPTS = 32;
const MAX_OBSERVATIONS = 9;
const STATUSES = ["active", "completed", "failed", "interrupted"];
const CHECKPOINT_PATTERN = /^[A-Za-z][A-Za-z0-9:._-]{0,127}$/u;
const count = (value) => Number.isSafeInteger(value) && value >= 0;
const CATALOG_REJECTION_SCHEMA_VERSION = 28;
const WRITABLE_LOSS_SCHEMA_VERSION = 30;
const WRITABLE_LOSS_FIELDS = [
  "turnStartRevision",
  "attemptId",
  "role",
  "access",
  "checkpoint",
  "failure",
];
const NATIVE_LOSS_FIELDS = [
  "failureClass",
  "checkpoint",
  "outcome",
  "effect",
  "retry",
];
const TURN_CATALOG_REJECTION = Object.freeze({
  failureClass: MODEL_UNAVAILABLE_DIAGNOSTIC,
  checkpoint: "turn",
  outcome: "rejected",
  effect: "none",
  retry: "terminal",
});
const COMMIT_CATALOG_REJECTION = Object.freeze({
  ...TURN_CATALOG_REJECTION,
  checkpoint: "commit",
  commitExecutor: "not_started",
});
const key = ({ attempt, turn }) => `${attempt}:${turn}`;
const MEASUREMENT_FIELDS = [
  "promptBytes",
  "recoveryPromptBytes",
  "schemaBytes",
  "resultBytes",
  "structuredResultBytes",
  "referencedFileCount",
  "referencedFileBytes",
];

const REFUSAL_STAGE = `(?:${COMMAND_REFUSAL_STAGES.join("|")})`;
// The closed true-command summary grammar of a terminal attempt activity.
const TRUE_COMMAND_SUMMARY = new RegExp(
  "^(?:none|succeeded|missing|inconclusive|failed_other(?: other output)?|" +
    `exit_125(?: stages ${REFUSAL_STAGE}(?:,${REFUSAL_STAGE}){0,3})?(?: other output)?)$`,
  "u",
);
const RESPONSE_BINDING_FIELDS = ["turnStartRevision", "attemptId", "digest"];
const DIGEST_PATTERN = /^[a-f0-9]{64}$/u;

// Execution state 52 and its runtime fence admit a private completed-response
// binding; every other run keeps the closed historical attempt shape.
export function admitsResponseBinding(state) {
  return (
    state.pipelineId === "plan-execution" && state.pipelineStateVersion >= 52
  );
}

function validResponseBinding(
  state,
  attempt,
  binding = attempt.responseBinding,
) {
  return (
    admitsResponseBinding(state) &&
    state.observations?.schemaVersion !== 1 &&
    attempt.status === "completed" &&
    attempt.checkpoint.split(":")[1] === "read-only" &&
    exact(binding, RESPONSE_BINDING_FIELDS) &&
    Reflect.ownKeys(binding).length === RESPONSE_BINDING_FIELDS.length &&
    count(binding.turnStartRevision) &&
    binding.turnStartRevision > 0 &&
    binding.turnStartRevision < attempt.id &&
    binding.attemptId === attempt.id &&
    typeof binding.digest === "string" &&
    DIGEST_PATTERN.test(binding.digest)
  );
}

// The binding belongs only to the active turn's own open attempt.
function boundResponse(state, attempt, binding, turnStart) {
  return (
    turnStart != null &&
    activeTurnAttempt(state, turnStart)?.id === attempt.id &&
    binding.turnStartRevision === turnStart.previousRevision + 1
  );
}

function exact(value, fields) {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

function invalid() {
  throw new TypeError("Run observations are invalid.");
}

export function assertWritableLossTurnStart(event, allowsWritableTurnLoss) {
  const { writableLossCheckpoint, state, activity } = event;
  if (writableLossCheckpoint === undefined) return;
  const turn = state.activeTurn;
  if (
    state.schemaVersion < WRITABLE_LOSS_SCHEMA_VERSION ||
    turn === null ||
    allowsWritableTurnLoss?.(state, turn, writableLossCheckpoint) !== true ||
    activity?.kind !== "turn-started" ||
    activity.actor !== turn.role ||
    activity.phase !== turn.phase ||
    typeof writableLossCheckpoint !== "string" ||
    !CHECKPOINT_PATTERN.test(writableLossCheckpoint) ||
    !writableLossCheckpoint.startsWith(`${turn.phase}:workspace-write:`) ||
    (event.catalogCheckpoint !== undefined &&
      event.catalogCheckpoint !== writableLossCheckpoint)
  )
    invalid();
}

function normalizeWritableTurnLoss(state, attempt) {
  const proof = attempt.writableTurnLoss;
  if (
    state.schemaVersion < WRITABLE_LOSS_SCHEMA_VERSION ||
    state.observations?.schemaVersion !== 2 ||
    !["failed", "interrupted"].includes(attempt.status) ||
    ["writableRejection", "readOnlyRejection", "commitRejection"].some(
      (field) => Object.hasOwn(attempt, field),
    ) ||
    !exact(proof, WRITABLE_LOSS_FIELDS) ||
    Reflect.ownKeys(proof).length !== WRITABLE_LOSS_FIELDS.length ||
    !count(proof.turnStartRevision) ||
    proof.turnStartRevision < 1 ||
    proof.turnStartRevision >= attempt.id ||
    proof.attemptId !== attempt.id ||
    proof.role !== attempt.role ||
    proof.access !== "workspace-write" ||
    proof.checkpoint !== attempt.checkpoint ||
    proof.checkpoint.split(":")[1] !== proof.access ||
    !exact(proof.failure, NATIVE_LOSS_FIELDS) ||
    Reflect.ownKeys(proof.failure).length !== NATIVE_LOSS_FIELDS.length
  )
    invalid();
  const failure = normalizeNativeTurnLoss(
    state.roles[attempt.role].backend,
    proof.failure,
  );
  if (failure === null) invalid();
  return { ...proof, failure };
}

function boundWritableTurnLoss(attempt, turn, turnStart) {
  const proof = attempt?.writableTurnLoss;
  return (
    proof !== undefined &&
    turn != null &&
    turnStart != null &&
    proof.turnStartRevision === turnStart.previousRevision + 1 &&
    proof.checkpoint === turnStart.writableLossCheckpoint &&
    proof.role === turn.role
  );
}

export function writableTurnLossAttempt(state, turnStart) {
  const attempts = state.observations?.attempts;
  const attempt = attempts?.at(-1);
  return boundWritableTurnLoss(attempt, state.activeTurn, turnStart) &&
    (attempts.at(-2)?.id ?? 0) <= attempt.writableTurnLoss.turnStartRevision
    ? attempt
    : null;
}

const recordsCatalogRejection = (state, observations) =>
  state.schemaVersion >= CATALOG_REJECTION_SCHEMA_VERSION &&
  observations?.schemaVersion === 2;

function isWritableRejection(value, status, checkpoint) {
  return (
    status === "failed" &&
    checkpoint.split(":")[1] === "workspace-write" &&
    isDeepStrictEqual(value, TURN_CATALOG_REJECTION)
  );
}

function isReadOnlyRejection(
  value,
  status,
  writableRejection,
  commitRejection,
) {
  return (
    status === "failed" &&
    writableRejection === undefined &&
    commitRejection === undefined &&
    isDeepStrictEqual(value, TURN_CATALOG_REJECTION)
  );
}

function isCommitRejection(value, status, checkpoint) {
  return (
    status === "failed" &&
    checkpoint.startsWith("commit:") &&
    isDeepStrictEqual(value, COMMIT_CATALOG_REJECTION)
  );
}

function normalizeMeasurements(value) {
  if (
    !exact(value, MEASUREMENT_FIELDS) ||
    MEASUREMENT_FIELDS.some(
      (field) => value[field] !== null && !count(value[field]),
    ) ||
    // References in a prompt are not evidence that their contents were read.
    value.referencedFileCount !== null ||
    value.referencedFileBytes !== null
  )
    invalid();
  return { ...value };
}

function accounting(attempt) {
  return attempt.status === "completed" &&
    !attempt.incomplete &&
    attempt.observations.length > 0 &&
    attempt.observations.every(
      (value) => value.accounting === "reported" && !value.factsIncomplete,
    )
    ? "reported"
    : "incomplete";
}

export function normalizeObservationState(state) {
  const value = state.observations;
  if (state.schemaVersion < 18) {
    if (value !== undefined && value !== null) invalid();
    return null;
  }
  if (value === null) return null;
  if (
    !exact(value, ["schemaVersion", "omittedAttempts", "attempts"]) ||
    ![1, ...(state.schemaVersion >= 27 ? [2] : [])].includes(
      value.schemaVersion,
    ) ||
    !count(value.omittedAttempts) ||
    !Array.isArray(value.attempts) ||
    value.attempts.length < 1 ||
    value.attempts.length > MAX_ATTEMPTS
  )
    invalid();
  let previousId = 0;
  const attempts = value.attempts.map((attempt, index) => {
    if (
      !exact(attempt, [
        "id",
        "role",
        "checkpoint",
        "status",
        "accounting",
        "incomplete",
        "observations",
        ...(value.schemaVersion === 2 &&
        attempt != null &&
        Object.hasOwn(attempt, "ownershipDiagnostic")
          ? ["ownershipDiagnostic"]
          : []),
        ...(state.schemaVersion >= 19 &&
        attempt != null &&
        Object.hasOwn(attempt, "measurements")
          ? ["measurements"]
          : []),
        ...(attempt != null && Object.hasOwn(attempt, "writableRejection")
          ? ["writableRejection"]
          : []),
        ...(attempt != null && Object.hasOwn(attempt, "writableRetryEligible")
          ? ["writableRetryEligible"]
          : []),
        ...(attempt != null && Object.hasOwn(attempt, "readOnlyRejection")
          ? ["readOnlyRejection"]
          : []),
        ...(attempt != null && Object.hasOwn(attempt, "commitRejection")
          ? ["commitRejection"]
          : []),
        ...(attempt != null && Object.hasOwn(attempt, "writableTurnLoss")
          ? ["writableTurnLoss"]
          : []),
        ...(attempt != null && Object.hasOwn(attempt, "responseBinding")
          ? ["responseBinding"]
          : []),
      ]) ||
      !count(attempt.id) ||
      attempt.id <= previousId ||
      attempt.id > state.revision ||
      typeof attempt.role !== "string" ||
      !Object.hasOwn(state.roles, attempt.role) ||
      typeof attempt.checkpoint !== "string" ||
      !CHECKPOINT_PATTERN.test(attempt.checkpoint) ||
      !STATUSES.includes(attempt.status) ||
      (attempt.status === "active" && index !== value.attempts.length - 1) ||
      typeof attempt.incomplete !== "boolean" ||
      !Array.isArray(attempt.observations) ||
      attempt.observations.length > MAX_OBSERVATIONS ||
      (Object.hasOwn(attempt, "writableRejection") &&
        (!recordsCatalogRejection(state, value) ||
          !isWritableRejection(
            attempt.writableRejection,
            attempt.status,
            attempt.checkpoint,
          ))) ||
      (Object.hasOwn(attempt, "writableRetryEligible") &&
        (attempt.writableRetryEligible !== true ||
          !Object.hasOwn(attempt, "writableRejection"))) ||
      (Object.hasOwn(attempt, "readOnlyRejection") &&
        (!recordsCatalogRejection(state, value) ||
          !isReadOnlyRejection(
            attempt.readOnlyRejection,
            attempt.status,
            attempt.writableRejection,
            attempt.commitRejection,
          ))) ||
      (Object.hasOwn(attempt, "commitRejection") &&
        (!recordsCatalogRejection(state, value) ||
          !isCommitRejection(
            attempt.commitRejection,
            attempt.status,
            attempt.checkpoint,
          ))) ||
      (Object.hasOwn(attempt, "responseBinding") &&
        !validResponseBinding({ ...state, observations: value }, attempt))
    )
      invalid();
    previousId = attempt.id;
    const observations = attempt.observations.map(normalizeProviderObservation);
    const ownershipDiagnostic = normalizeOwnershipDiagnostic(
      Object.hasOwn(attempt, "ownershipDiagnostic")
        ? attempt.ownershipDiagnostic
        : null,
    );
    if (
      ownershipDiagnostic !== null &&
      !["failed", "interrupted"].includes(attempt.status)
    )
      invalid();
    const measurements = Object.hasOwn(attempt, "measurements")
      ? normalizeMeasurements(attempt.measurements)
      : undefined;
    if (
      new Set(observations.map(key)).size !== observations.length ||
      attempt.accounting !== accounting({ ...attempt, observations }) ||
      (attempt.status !== "completed" &&
        (measurements?.resultBytes != null ||
          measurements?.structuredResultBytes != null))
    )
      invalid();
    return {
      ...attempt,
      observations,
      ...(Object.hasOwn(attempt, "ownershipDiagnostic")
        ? { ownershipDiagnostic }
        : {}),
      ...(Object.hasOwn(attempt, "measurements") ? { measurements } : {}),
      ...(Object.hasOwn(attempt, "writableRejection")
        ? { writableRejection: { ...TURN_CATALOG_REJECTION } }
        : {}),
      ...(Object.hasOwn(attempt, "readOnlyRejection")
        ? { readOnlyRejection: { ...TURN_CATALOG_REJECTION } }
        : {}),
      ...(Object.hasOwn(attempt, "commitRejection")
        ? { commitRejection: { ...COMMIT_CATALOG_REJECTION } }
        : {}),
      ...(Object.hasOwn(attempt, "writableTurnLoss")
        ? { writableTurnLoss: normalizeWritableTurnLoss(state, attempt) }
        : {}),
      ...(Object.hasOwn(attempt, "responseBinding")
        ? { responseBinding: { ...attempt.responseBinding } }
        : {}),
    };
  });
  return { ...value, attempts };
}

// Recovery and replacement retain accepted facts, but never infer terminal usage.
export function interruptObservations(value) {
  if (value?.attempts.at(-1).status !== "active") return value;
  const attempts = [...value.attempts];
  attempts[attempts.length - 1] = {
    ...attempts.at(-1),
    status: "interrupted",
    accounting: "incomplete",
  };
  return { ...value, attempts };
}

// Only the active turn's own open attempt, after custody settles, may retire
// with the turn; earlier or orphaned attempts stay for leased recovery.
export function activeTurnAttempt(state, turnStart) {
  const attempts = state.observations?.attempts ?? [];
  const attempt = attempts.at(-1);
  if (
    turnStart == null ||
    state.activeTurn == null ||
    state.preparation !== null ||
    state.executionProcess !== null ||
    state.executionResource !== null ||
    attempt?.status !== "active" ||
    attempt.role !== state.activeTurn.role
  )
    return null;
  const turnStartedAt = turnStart.previousRevision + 1;
  return attempt.id > turnStartedAt &&
    (attempts.at(-2)?.id ?? 0) <= turnStartedAt
    ? attempt
    : null;
}

export function beginObservationAttempt(
  state,
  identity,
  measurements,
  turnStart,
) {
  if (
    !exact(identity, ["role", "checkpoint"]) ||
    state.schemaVersion < 18 ||
    (state.schemaVersion < 19 && measurements !== undefined) ||
    state.activeTurn?.role !== identity.role ||
    writableTurnLossAttempt(state, turnStart) !== null ||
    measurements?.resultBytes != null ||
    measurements?.structuredResultBytes != null
  )
    invalid();
  const value = interruptObservations(state.observations) ?? {
    schemaVersion: 1,
    omittedAttempts: 0,
    attempts: [],
  };
  const attempts = [
    ...value.attempts,
    {
      id: state.revision + 1,
      ...identity,
      status: "active",
      accounting: "incomplete",
      incomplete: false,
      observations: [],
      ...(measurements === undefined
        ? {}
        : { measurements: normalizeMeasurements(measurements) }),
    },
  ];
  const omitted = Math.max(0, attempts.length - MAX_ATTEMPTS);
  return {
    ...value,
    schemaVersion: state.schemaVersion >= 27 ? 2 : 1,
    omittedAttempts: Math.min(
      Number.MAX_SAFE_INTEGER,
      value.omittedAttempts + omitted,
    ),
    attempts: attempts.slice(-MAX_ATTEMPTS),
  };
}

export function recordObservations(
  state,
  identity,
  records,
  status,
  incomplete,
  {
    resultBytes,
    structuredResultBytes,
    ownershipDiagnostic,
    writableRejection,
    writableRetryEligible,
    readOnlyRejection,
    commitRejection,
    writableTurnLoss,
    responseBinding,
    turnStart,
  } = {},
) {
  if (
    !exact(identity, ["id", "role", "checkpoint"]) ||
    !count(identity.id) ||
    !Array.isArray(records) ||
    records.length > MAX_OBSERVATIONS ||
    !STATUSES.includes(status) ||
    typeof incomplete !== "boolean" ||
    (resultBytes !== undefined &&
      resultBytes !== null &&
      !count(resultBytes)) ||
    (structuredResultBytes !== undefined &&
      structuredResultBytes !== null &&
      !count(structuredResultBytes)) ||
    (status !== "completed" &&
      (resultBytes != null || structuredResultBytes != null))
  )
    invalid();
  const diagnostic = normalizeOwnershipDiagnostic(ownershipDiagnostic ?? null);
  if (
    diagnostic !== null &&
    (state.schemaVersion < 27 ||
      state.observations?.schemaVersion !== 2 ||
      !["failed", "interrupted"].includes(status))
  )
    invalid();
  if (
    (writableRejection !== undefined &&
      !isWritableRejection(writableRejection, status, identity.checkpoint)) ||
    (writableRetryEligible !== undefined &&
      (writableRetryEligible !== true || writableRejection === undefined)) ||
    (readOnlyRejection !== undefined &&
      !isReadOnlyRejection(
        readOnlyRejection,
        status,
        writableRejection,
        commitRejection,
      )) ||
    (commitRejection !== undefined &&
      !isCommitRejection(commitRejection, status, identity.checkpoint))
  )
    invalid();
  const value = state.observations;
  const current = value?.attempts.at(-1);
  // A callback belongs only to the currently open runner attempt, even when a
  // replacement uses the same role and checkpoint or resets native ordinals.
  if (
    current?.status !== "active" ||
    ["id", "role", "checkpoint"].some(
      (field) => current[field] !== identity[field],
    )
  ) {
    if (writableTurnLoss !== undefined || responseBinding !== undefined)
      invalid();
    return value;
  }
  const observations = [...current.observations];
  for (const record of records.map(normalizeProviderObservation)) {
    if (observations.some((prior) => key(prior) === key(record))) continue;
    if (observations.length === MAX_OBSERVATIONS) {
      incomplete = true;
      continue;
    }
    observations.push(record);
  }
  const next = {
    ...current,
    status,
    observations,
    incomplete: current.incomplete || incomplete,
  };
  if (diagnostic !== null) next.ownershipDiagnostic = diagnostic;
  // Older envelopes keep their closed attempt shape and therefore grant nothing.
  if (recordsCatalogRejection(state, value)) {
    if (writableRejection !== undefined)
      next.writableRejection = { ...TURN_CATALOG_REJECTION };
    if (writableRetryEligible === true) next.writableRetryEligible = true;
    if (readOnlyRejection !== undefined)
      next.readOnlyRejection = { ...TURN_CATALOG_REJECTION };
    if (commitRejection !== undefined)
      next.commitRejection = { ...COMMIT_CATALOG_REJECTION };
  }
  if (writableTurnLoss !== undefined) {
    next.writableTurnLoss = normalizeWritableTurnLoss(state, {
      ...next,
      writableTurnLoss,
    });
    if (
      activeTurnAttempt(state, turnStart) === null ||
      !boundWritableTurnLoss(next, state.activeTurn, turnStart)
    )
      invalid();
  }
  if (responseBinding !== undefined) {
    if (
      !validResponseBinding(state, next, responseBinding) ||
      !boundResponse(state, current, responseBinding, turnStart)
    )
      invalid();
    next.responseBinding = { ...responseBinding };
  }
  if (current.measurements !== undefined)
    next.measurements = {
      ...current.measurements,
      resultBytes: resultBytes ?? null,
      structuredResultBytes: structuredResultBytes ?? null,
    };
  next.accounting = accounting(next);
  return { ...value, attempts: [...value.attempts.slice(0, -1), next] };
}

export function assertObservationContinuity(previous, current, turnStart) {
  const before = previous.observations;
  const after = current.observations;
  if (isDeepStrictEqual(before, after)) return;
  if (after === null) invalid();
  const started = after.attempts.at(-1).id === current.revision;
  if (started) {
    const latest = after.attempts.at(-1);
    const expected = beginObservationAttempt(
      previous,
      {
        role: latest.role,
        checkpoint: latest.checkpoint,
      },
      latest.measurements,
      turnStart,
    );
    if (!isDeepStrictEqual(expected, after)) invalid();
    return;
  }
  const prior = before?.attempts.at(-1);
  const next = after.attempts.at(-1);
  if (
    before.schemaVersion !== after.schemaVersion ||
    prior?.status !== "active" ||
    before.omittedAttempts !== after.omittedAttempts ||
    !isDeepStrictEqual(
      before.attempts.slice(0, -1),
      after.attempts.slice(0, -1),
    ) ||
    ["id", "role", "checkpoint"].some(
      (field) => prior[field] !== next[field],
    ) ||
    (prior.incomplete && !next.incomplete) ||
    (next.writableTurnLoss !== undefined &&
      (activeTurnAttempt(previous, turnStart) === null ||
        !boundWritableTurnLoss(next, previous.activeTurn, turnStart) ||
        current.preparation !== null ||
        current.executionProcess !== null ||
        current.executionResource !== null ||
        (current.activeTurn === null
          ? next.status !== "interrupted" ||
            current.pipelineState.workflowState !== "FAILED"
          : !isDeepStrictEqual(previous.activeTurn, current.activeTurn) ||
            !isDeepStrictEqual(previous.pause, current.pause) ||
            !isDeepStrictEqual(previous.hashes, current.hashes) ||
            !isDeepStrictEqual(previous.counters, current.counters) ||
            !isDeepStrictEqual(
              previous.pipelineState,
              current.pipelineState,
            )))) ||
    (next.responseBinding !== undefined &&
      (prior.responseBinding !== undefined ||
        !boundResponse(previous, prior, next.responseBinding, turnStart) ||
        !isDeepStrictEqual(
          { ...current, observations: null, revision: 0, updatedAt: null },
          { ...previous, observations: null, revision: 0, updatedAt: null },
        ))) ||
    (prior.ownershipDiagnostic !== undefined &&
      !isDeepStrictEqual(
        prior.ownershipDiagnostic,
        next.ownershipDiagnostic,
      )) ||
    !isDeepStrictEqual(
      prior.measurements,
      next.measurements === undefined
        ? undefined
        : {
            ...next.measurements,
            resultBytes: null,
            structuredResultBytes: null,
          },
    ) ||
    !isDeepStrictEqual(
      prior.observations,
      next.observations.slice(0, prior.observations.length),
    )
  )
    invalid();
}

// Public evidence is copied from validated state, never from provider errors or
// native session state. Legacy absence stays distinguishable from missing usage.
export function projectObservations(run) {
  const value = run.observations;
  if (value == null) return null;
  return {
    omittedAttempts: value.omittedAttempts,
    attempts: value.attempts.map((attempt) => ({
      id: attempt.id,
      role: attempt.role,
      checkpoint: attempt.checkpoint,
      status: attempt.status,
      accounting: attempt.accounting,
      incomplete: attempt.incomplete,
      ownershipDiagnostic: normalizeOwnershipDiagnostic(
        attempt.ownershipDiagnostic ?? null,
      ),
      measurements:
        attempt.measurements === undefined
          ? null
          : normalizeMeasurements(attempt.measurements),
      observations: attempt.observations.map(normalizeProviderObservation),
    })),
  };
}

// Only a terminal attempt may carry the transient true-command summary.
export function assertTrueCommandSummary(status, trueCommand) {
  if (
    trueCommand !== undefined &&
    (!["completed", "failed", "interrupted"].includes(status) ||
      typeof trueCommand !== "string" ||
      !TRUE_COMMAND_SUMMARY.test(trueCommand))
  )
    invalid();
}

export function observationActivity(attempt, trueCommand) {
  assertTrueCommandSummary(attempt.status, trueCommand);
  const measured = attempt.measurements;
  const known = (value) => value ?? "unknown";
  const receipt =
    trueCommand === undefined ? "" : `; true command ${trueCommand}`;
  return {
    actor: attempt.role,
    phase: "observations",
    kind: attempt.status,
    message: `Attempt ${attempt.id} ${attempt.checkpoint}: ${attempt.status}; accounting ${attempt.accounting}; native turns ${attempt.observations.length}; prompt/schema/output/structured bytes ${known(measured?.promptBytes)}/${known(measured?.schemaBytes)}/${known(measured?.resultBytes)}/${known(measured?.structuredResultBytes)}${receipt}.`,
  };
}
