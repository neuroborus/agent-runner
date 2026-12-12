import { isDeepStrictEqual } from "node:util";

import {
  changesOnly,
  dispatchActivity,
  isRecoveryPreparation,
} from "./dispatch.js";
import { activeTurnAttempt } from "./observations.js";
import { stopIsPending } from "./stop-policy.js";
import { assertRunId, isBootId } from "./validation.js";

function isDispatchAdmission(event) {
  const id = event.activity.message.split(" ")[2];
  try {
    assertRunId(id);
  } catch {
    return false;
  }
  return isDeepStrictEqual(event.activity, dispatchActivity({ id }));
}

// Check the complete record, including keys ordinary deep equality ignores.
function matchesRetirement(value, persisted) {
  if (persisted === null || typeof persisted !== "object")
    return Object.is(value, persisted);
  if (
    value === null ||
    typeof value !== "object" ||
    Object.getPrototypeOf(value) !== Object.getPrototypeOf(persisted)
  )
    return false;
  const keys = Reflect.ownKeys(persisted);
  return (
    Reflect.ownKeys(value).length === keys.length &&
    keys.every((key) => {
      const field = Object.getOwnPropertyDescriptor(value, key);
      return (
        field !== undefined &&
        Object.hasOwn(field, "value") &&
        field.enumerable ===
          Object.prototype.propertyIsEnumerable.call(persisted, key) &&
        matchesRetirement(field.value, persisted[key])
      );
    })
  );
}

export async function certifyVolatileAbsence(
  history,
  { retired = null, dispatch = null },
  currentBootId,
  allowsVolatileAbsence,
) {
  const {
    state,
    activeTurnStart,
    pendingRetainedWritableLoss,
    retainedScratchFailure,
    events,
  } = history;
  if (stopIsPending(state)) return { kind: "stop" };
  if (!isBootId(currentBootId)) return null;

  const resource = state.executionResource;
  const provenance = resource?.provenance;
  if (
    state.schemaVersion !== 35 ||
    ["DONE", "FAILED", "CANCELED"].includes(
      state.pipelineState.workflowState,
    ) ||
    resource?.phase !== "allocated" ||
    provenance === undefined ||
    activeTurnStart === null ||
    activeTurnStart.previousRevision + 1 !== provenance.turnStartRevision ||
    state.activeTurn === null ||
    state.executionProcess !== null ||
    state.preparation !== null ||
    state.pause !== null ||
    state.availabilityRetry !== null ||
    state.inactivityRecovery !== null ||
    state.modelCatalogResume !== null ||
    state.workspacePreparation !== null ||
    pendingRetainedWritableLoss !== null ||
    retainedScratchFailure !== null ||
    allowsVolatileAbsence?.(state) !== true
  )
    return null;

  const { attemptId, turnStartRevision } = provenance;
  const intent = { ...resource, phase: "allocating", directory: null };
  let previous = null;
  let opened = false;
  let started = false;
  let retirement = null;
  let admission = null;
  let canSupersede = true;
  let valid = false;

  // Drain the entire certified prefix, including its closing byte checks,
  // before returning a candidate.
  for await (const event of events) {
    const next = event.state;
    if (event.revision === turnStartRevision) {
      valid =
        next.executionResource === null &&
        next.executionProcess === null &&
        next.observations?.attempts.at(-1)?.id !== attemptId;
    } else if (event.revision > turnStartRevision && valid) {
      const activity = event.activity;
      const key = `${activity?.phase}/${activity?.kind}`;
      // Only a successor needs to inherit the last admission's interval.
      if (key !== "recovery/dispatch-started" && admission !== null)
        canSupersede &&= isRecoveryPreparation(previous, event);

      if (key === "observations/active") {
        const attempt = next.observations?.attempts.at(-1);
        valid =
          activity.actor === state.activeTurn.role &&
          attempt?.id === attemptId &&
          attempt.status === "active" &&
          !isDeepStrictEqual(previous.observations, next.observations) &&
          changesOnly(previous, next, ["observations"]) &&
          (opened || activeTurnAttempt(next, activeTurnStart) === attempt);
        opened = valid;
      } else if (activity?.actor !== "runner") {
        valid = false;
      } else {
        switch (key) {
          case "execution/resource-recorded":
            valid =
              opened &&
              !started &&
              changesOnly(previous, next, ["executionResource"]) &&
              (previous.executionResource === null
                ? isDeepStrictEqual(next.executionResource, intent)
                : isDeepStrictEqual(previous.executionResource, intent) &&
                  isDeepStrictEqual(next.executionResource, resource));
            break;
          case "execution/started":
            valid =
              !started &&
              previous.executionProcess === null &&
              next.executionProcess !== null &&
              isDeepStrictEqual(previous.executionResource, resource) &&
              changesOnly(previous, next, ["executionProcess"]);
            started = valid;
            break;
          case "execution/stopped":
            valid =
              started &&
              retirement === null &&
              previous.executionProcess !== null &&
              next.executionProcess === null &&
              changesOnly(previous, next, ["executionProcess"]);
            if (valid) retirement = previous.executionProcess;
            break;
          case "recovery/dispatch-started":
            valid =
              dispatch !== null &&
              started &&
              canSupersede &&
              isDispatchAdmission(event) &&
              changesOnly(previous, next, []);
            admission = event;
            canSupersede = true;
            break;
          default:
            // This also refuses dispatch-ready and cleanup-pending.
            valid = false;
        }
      }
    }
    previous = next;
  }
  if (
    !valid ||
    !isDeepStrictEqual(previous, state) ||
    retirement?.processIdentity?.bootId !== provenance.bootId ||
    currentBootId === provenance.bootId ||
    (retired !== null && !matchesRetirement(retired, retirement)) ||
    (dispatch !== null &&
      (admission?.revision !== dispatch.expectedRevision + 1 ||
        !isDeepStrictEqual(admission.activity, dispatchActivity(dispatch))))
  )
    return null;
  return {
    kind: "candidate",
    revision: state.revision,
    resource,
    retired: retirement,
  };
}
