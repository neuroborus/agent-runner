import { isDeepStrictEqual } from "node:util";

import {
  assertRunId,
  CERTIFIED_DISPATCH_READY_KIND,
  CONFIGURATION_REFUSAL_ACTIVITY,
  RunStoreError,
  validateProcessIdentity,
} from "./validation.js";
import { interruptObservations } from "./observations.js";

const PREPARATION_FIELDS = new Map([
  [
    "runtime/migrated",
    [
      "schemaVersion",
      "runtimeCompatibility",
      "pipelineStateVersion",
      "pipelineState",
    ],
  ],
  ["runtime/provider-policy-recorded", ["providerPolicies"]],
  ["runtime/observations-interrupted", ["observations"]],
  ["runtime/held-writable-loss-confirmed", ["observations"]],
  ["execution/stopped", ["executionProcess"]],
  ["execution/storage-retirement-started", ["executionProcess"]],
  ["preparation/settled", ["preparation"]],
  ["preparation/cleared", ["preparation"]],
  ["execution/resource-recorded", ["executionResource"]],
  ["execution/resource-cleaned", ["executionResource"]],
  ["execution/storage-creation-fenced", ["executionResource"]],
  ["execution/storage-removal-confirmed", ["executionResource"]],
  ["execution/storage-retained", ["executionResource"]],
  ["stop/resumed", ["pause", "activeTurn", "pipelineState"]],
  // Certified refusal evidence preserves the complete state.
  ["configuration/refused-during-custody", []],
]);

// Only pre-continuation reconciliation may inherit an incomplete dispatch.
// A different admission, CLI turn, or checkpoint advance consumes that authority.
export function isRecoveryPreparation(previous, event) {
  if (event.activity?.actor !== "runner") return false;
  const fields = PREPARATION_FIELDS.get(
    `${event.activity.phase}/${event.activity.kind}`,
  );
  if (fields === undefined) return false;
  if (
    event.activity.kind === "observations-interrupted" &&
    (previous.observations?.attempts.at(-1).status !== "active" ||
      !isDeepStrictEqual(
        interruptObservations(previous.observations),
        event.state.observations,
      ))
  )
    return false;
  if (
    event.activity.kind === CONFIGURATION_REFUSAL_ACTIVITY.kind &&
    !isDeepStrictEqual(event.activity, CONFIGURATION_REFUSAL_ACTIVITY)
  )
    return false;
  if (
    event.activity.kind === "resource-recorded" &&
    !(
      previous.executionResource?.phase === "acquiring" &&
      event.state.executionResource?.phase === "allocated"
    )
  )
    return false;
  if (
    event.activity.kind === "held-writable-loss-confirmed" &&
    (previous.observations?.attempts.at(-1)?.status !== "active" ||
      event.state.observations?.attempts.at(-1)?.writableTurnLoss ===
        undefined ||
      event.state.observations.attempts.at(-1).status !== "interrupted")
  )
    return false;
  if (
    event.activity.kind === "storage-retained" &&
    (event.resourceWitness?.kind !== "retained-without-removal" ||
      !isDeepStrictEqual(
        event.resourceWitness.resource,
        previous.executionResource,
      ) ||
      event.state.executionResource !== null)
  )
    return false;
  return changesOnly(previous, event.state, fields);
}

// An admitted stop recovery can resume a state-only reconciliation marker
// for that same pending request. It carries no settlement or workflow credit.
export function isStopRecoveryPreparation(previous, event, stopRequest) {
  return (
    event.activity?.actor === "runner" &&
    event.activity.phase === "stop" &&
    event.activity.kind === "reconciling" &&
    isDeepStrictEqual(previous.stopRequest, stopRequest) &&
    changesOnly(previous, event.state, [])
  );
}

export function changesOnly(previous, next, fields) {
  const omit = (state) =>
    Object.fromEntries(
      Object.entries(state).filter(
        ([field]) => !["revision", "updatedAt", ...fields].includes(field),
      ),
    );
  return isDeepStrictEqual(omit(previous), omit(next));
}

export function restoresCertifiedCheckpoint(previous, next) {
  const saved = previous.pause.operatorResume;
  return (
    previous.stopRequest?.reconciledRevision !== null &&
    next.activeTurn === null &&
    changesOnly(previous, next, ["pause", "pipelineState"]) &&
    isDeepStrictEqual(next.pause, saved.pause) &&
    isDeepStrictEqual(next.pipelineState, {
      ...previous.pipelineState,
      workflowState: saved.workflowState,
    })
  );
}

export function normalizeRecoveryDispatch(value) {
  if (
    value === null ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).length !== 2 ||
    !Object.hasOwn(value, "id") ||
    !Object.hasOwn(value, "expectedRevision") ||
    !Number.isSafeInteger(value.expectedRevision) ||
    value.expectedRevision < 1
  )
    throw new RunStoreError("Detached dispatch is invalid.", {
      code: "ERR_INVALID_MCP_ACTION",
    });
  assertRunId(value.id);
  return Object.freeze({
    id: value.id,
    expectedRevision: value.expectedRevision,
  });
}

export function normalizeDispatchOwner(value) {
  if (
    value === null ||
    typeof value !== "object" ||
    ![Object.prototype, null].includes(Object.getPrototypeOf(value)) ||
    Reflect.ownKeys(value).length !== 3 ||
    !Number.isSafeInteger(value.pid) ||
    value.pid < 1 ||
    typeof value.hostname !== "string" ||
    value.hostname.length < 1 ||
    value.hostname.length > 255 ||
    /[\p{Cc}\p{Zl}\p{Zp}]/u.test(value.hostname) ||
    validateProcessIdentity(value.processIdentity) === null
  )
    throw new RunStoreError("Detached owner identity is invalid.", {
      code: "ERR_INVALID_MCP_ACTION",
    });
  return Object.freeze({
    pid: value.pid,
    hostname: value.hostname,
    processIdentity: Object.freeze(
      validateProcessIdentity(value.processIdentity),
    ),
  });
}

// Correlation evidence lives in the private journal; public activity omits IDs.
export function dispatchActivity(dispatch, ready = false) {
  return {
    actor: "runner",
    phase: "recovery",
    kind: ready ? "dispatch-ready" : "dispatch-started",
    message: `Detached recovery ${dispatch.id} ${ready ? "ready" : "started"}.`,
  };
}

export function certifiedDispatchActivity(dispatch) {
  return {
    ...dispatchActivity(dispatch, true),
    kind: CERTIFIED_DISPATCH_READY_KIND,
    message: `Detached recovery ${dispatch.id} settled revision ${dispatch.expectedRevision}.`,
  };
}

export function publicDispatchActivity(activity) {
  if (
    activity?.actor !== "runner" ||
    activity.phase !== "recovery" ||
    ![
      "dispatch-started",
      "dispatch-ready",
      CERTIFIED_DISPATCH_READY_KIND,
    ].includes(activity.kind)
  )
    return activity;
  return {
    ...activity,
    kind:
      activity.kind === "dispatch-started"
        ? "dispatch-started"
        : "dispatch-ready",
    message:
      activity.kind === "dispatch-started"
        ? "Detached recovery acquired execution ownership."
        : "Detached recovery reached checkpoint continuation.",
  };
}
