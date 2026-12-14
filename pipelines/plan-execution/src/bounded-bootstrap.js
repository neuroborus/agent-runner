import { isDeepStrictEqual } from "node:util";
import {
  acceptBootstrapBatch,
  applicabilityRequest,
  assembleBootstrapInventory,
  consumeBootstrapCorrection,
  correctBootstrapCatalog,
  createBootstrapWork,
  normalizeRepositoryDiscovery,
  subdivideBootstrapWork,
} from "./bootstrap-units.js";
import {
  APPLICABILITY_BATCH_SCHEMA,
  REPOSITORY_DISCOVERY_SCHEMA,
  SINGLETON_APPLICABILITY_SCHEMA,
} from "./bootstrap-unit-schemas.js";
import {
  BOOTSTRAP_LIMITS as LIMITS,
  MAX_BOOTSTRAP_SUBDIVISIONS as MAX_SUBDIVISIONS,
  bootstrapScopeFor as scopeFor,
} from "./bootstrap-progress.js";
import { validationEvidenceFingerprint as fingerprint } from "./validation-schedule.js";
import { acceptRevisionValidation } from "./revision-validation.js";
import { PlanExecutionWorkflowError } from "./errors.js";
import {
  BOOTSTRAP_FAILURE_CONTRACTS,
  hasExactFields,
  isOutputDiagnostic,
  isRecord,
  normalizeBootstrapResultCandidate,
  workflowError,
} from "./workflow-contract.js";
import {
  APPLICABILITY_INSTRUCTIONS,
  CATALOG_CORRECTION_INSTRUCTIONS,
  CORRECTED_APPLICABILITY_INSTRUCTIONS,
  REPOSITORY_DISCOVERY_INSTRUCTIONS,
  SINGLETON_APPLICABILITY_INSTRUCTIONS,
} from "./prompts.js";

// Only a pipeline-constructed invalid-output error proves a Runner-owned
// violation; provider, foreign and malformed diagnostics stay unlabelled.
function terminalDiagnostic(cause, context, boundary) {
  if (
    !(cause instanceof PlanExecutionWorkflowError) ||
    cause.code !== "ERR_INVALID_PLAN_EXECUTION_OUTPUT"
  )
    return undefined;
  const contract = BOOTSTRAP_FAILURE_CONTRACTS[boundary];
  const { diagnostic } = cause;
  if (isOutputDiagnostic(diagnostic))
    return diagnostic.role === context.role &&
      diagnostic.phase === context.phase &&
      diagnostic.contract === context.contract
      ? Object.freeze({ ...diagnostic, contract })
      : undefined;
  if (
    !isRecord(diagnostic) ||
    !hasExactFields(diagnostic, ["field", "constraint"])
  )
    return undefined;
  const labelled = Object.freeze({
    role: context.role,
    phase: context.phase,
    contract,
    field: diagnostic.field,
    constraint: diagnostic.constraint,
  });
  return isOutputDiagnostic(labelled) ? labelled : undefined;
}

const PRESERVATION_REJECTION = Object.freeze({
  field: "discovery",
  constraint: "preserve-prior-revision-requirements",
});

export async function runBoundedBootstrap({
  role,
  checkpoint,
  state,
  run,
  transition,
  runContract,
  correctionAttempt,
  chargeCorrection,
  fingerprintInfrastructure,
  guidance,
  recordTerminalFailure,
  pauseRejectedDiscovery,
}) {
  const context = { role, phase: checkpoint, contract: "bootstrap" };
  // Report a Runner-proven boundary, then rethrow the unchanged cause.
  const at = async (boundary, operation) => {
    try {
      return await operation();
    } catch (cause) {
      const diagnostic = terminalDiagnostic(cause, context, boundary);
      if (diagnostic !== undefined) recordTerminalFailure?.(cause, diagnostic);
      throw cause;
    }
  };
  const contractAt = (boundary, request) =>
    at(boundary, () => runContract(request));
  // A pending correction diagnostic retires only with the work its accepted
  // replacement publishes, so an interruption replays the same correction.
  const retirement = () =>
    state().pendingBootstrapCorrection?.diagnostics.every(
      (diagnostic) =>
        diagnostic.role === role &&
        diagnostic.phase === checkpoint &&
        diagnostic.contract === "bootstrap",
    )
      ? { pendingBootstrapCorrection: null }
      : {};
  const save = async (work, retire = false) =>
    transition({
      ...state(),
      ...(retire ? retirement() : {}),
      bootstrapProgress: {
        ...state().bootstrapProgress,
        [role]: {
          ...state().bootstrapProgress[role],
          work,
        },
      },
    });
  const correctionPatch = () => {
    const progress = state().bootstrapProgress;
    if (progress[role].work === null) return {};
    return {
      bootstrapProgress: {
        ...progress,
        [role]: {
          ...progress[role],
          work: consumeBootstrapCorrection(scope, progress[role].work),
        },
      },
    };
  };
  const inputFingerprint = fingerprint(run().hashes);
  let scope;
  for (;;) {
    let work = state().bootstrapProgress[role].work;
    const infrastructureFingerprint =
      work === null
        ? fingerprint([])
        : await fingerprintInfrastructure(
            work.discovery.validationInfrastructure,
          );
    scope = scopeFor(
      state(),
      role,
      inputFingerprint,
      infrastructureFingerprint,
    );
    if (work !== null && !isDeepStrictEqual(work.binding, scope.binding)) {
      await save(null);
      continue;
    }
    if (work === null || work.catalogCorrection !== null) {
      const boundary = work === null ? "discovery" : "catalog-correction";
      if (work !== null && work.pendingCorrection !== "catalog") {
        if (correctionAttempt(context) !== 0) {
          const error = workflowError(
            "Bootstrap catalog correction allowance exhausted.",
            "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
          );
          recordTerminalFailure?.(
            error,
            Object.freeze({
              ...context,
              contract: BOOTSTRAP_FAILURE_CONTRACTS["catalog-correction"],
              field: "catalogCorrection",
              constraint: "role-correction-exhausted",
            }),
          );
          throw error;
        }
        await at(boundary, () => chargeCorrection(context, correctionPatch()));
        work = state().bootstrapProgress[role].work;
      }
      // Only effective discovery may pause on this attempt's own normalizer
      // proof of a dropped inherited requirement; nothing else is rerouted.
      const pausable =
        work === null &&
        scope.binding.effectivePlan &&
        pauseRejectedDiscovery !== undefined;
      let proven = null;
      const result = await contractAt(boundary, {
        role,
        checkpoint,
        context,
        schema: REPOSITORY_DISCOVERY_SCHEMA,
        correctionPatch,
        deferCorrectionClear: true,
        wrapped: true,
        deferredDiagnostics: true,
        buildPrompt: (evidence) =>
          `${REPOSITORY_DISCOVERY_INSTRUCTIONS}\n${role === "reviewer" ? "As Reviewer, also state what you intend to verify." : ""}\n${checkpoint === "validation-migration" ? "This is a versioned-state migration checkpoint. Re-establish provisional legacy evidence independently." : ""}\n${scope.binding.effectivePlan ? `Read-only effective-revision discovery: inspect the accepted steps and exact correspondence below, preserving the prior catalog, reports and future obligations. Rediscover replacement applicability before any materialization. No checks or writable work are authorized. Accepted revision and prior inventory (data):\n${JSON.stringify({ binding: scope.binding, steps: scope.steps, correspondence: scope.stepMapping, previousValidation: scope.previousValidation, validationAmendment: scope.validationAmendment })}` : ""}\n${guidance()}\n${work === null ? "" : `${CATALOG_CORRECTION_INSTRUCTIONS}\nCorrect this accepted catalog and its missing requirements (data):\n${JSON.stringify(work)}`}\n${evidence}`,
        onSpentRejection: pausable
          ? (diagnostics) =>
              proven !== null &&
              diagnostics.length === 1 &&
              isDeepStrictEqual(diagnostics[0], {
                ...context,
                ...PRESERVATION_REJECTION,
              })
                ? pauseRejectedDiscovery(proven)
                : undefined
          : undefined,
        normalize: (output) => {
          proven = null;
          if (output.result?.status !== undefined) {
            const candidate = normalizeBootstrapResultCandidate(
              output.result,
              role,
              scope.steps.length,
              {
                trustedCommands: scope.trustedCommands,
                allowEmpty: state().planKind === "custom",
              },
            );
            if (
              candidate.result.status === "READY" ||
              (checkpoint === "validation-migration" &&
                candidate.result.status === "PRODUCT_DECISION_REQUIRED")
            )
              throw workflowError(
                "Discovery requires the repository catalog contract.",
                "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
                {
                  field: "status",
                  constraint: "discovery-status",
                },
              );
            return candidate;
          }
          const pending = state().bootstrapProgress[role].work;
          let candidate;
          try {
            candidate = normalizeRepositoryDiscovery(output.result, scope, {
              deferredDiagnostics: true,
              inherited:
                pending === null
                  ? []
                  : [pending.discovery, pending.catalogCorrection],
            });
          } catch (cause) {
            if (
              pausable &&
              cause instanceof PlanExecutionWorkflowError &&
              cause.code === "ERR_INVALID_PLAN_EXECUTION_OUTPUT" &&
              isDeepStrictEqual(cause.diagnostic, PRESERVATION_REJECTION)
            )
              proven = PRESERVATION_REJECTION;
            throw cause;
          }
          // Validate preservation and publish only canonical corrected discovery.
          return pending === null
            ? candidate
            : {
                ...candidate,
                result: correctBootstrapCatalog(
                  scope,
                  pending,
                  candidate.result,
                ).discovery,
              };
        },
      });
      if (result === null) return null;
      if (result.status !== undefined) {
        // A stop from catalog correction leaves the accepted work replayable.
        if (work === null) {
          const retired = retirement();
          if (Object.keys(retired).length !== 0)
            await transition({ ...state(), ...retired });
        }
        return result;
      }
      const infrastructure = await fingerprintInfrastructure(
        result.validationInfrastructure,
      );
      const previous = state().bootstrapProgress[role].work;
      // The expanded fingerprint cannot establish that the previously accepted
      // paths still match the binding of the coverage we would carry forward.
      if (
        previous !== null &&
        (await fingerprintInfrastructure(
          previous.discovery.validationInfrastructure,
        )) !== previous.binding.infrastructureFingerprint
      ) {
        await save(null);
        continue;
      }
      const verifiedScope = scopeFor(
        state(),
        role,
        inputFingerprint,
        infrastructure,
      );
      // Catalog replacement invalidates all coverage while retaining both ledgers
      // and the response contract of the work it replaces.
      await at(boundary, () =>
        save(
          previous === null
            ? createBootstrapWork(
                verifiedScope,
                result,
                LIMITS,
                correctionAttempt(context),
              )
            : correctBootstrapCatalog(scope, previous, result, verifiedScope),
          true,
        ),
      );
      continue;
    }
    if (work.accepted.length === work.units.length)
      return at("applicability", async () => {
        if (scope.binding.effectivePlan)
          await transition(
            acceptRevisionValidation(state(), role, scope, work),
          );
        return assembleBootstrapInventory(scope, work);
      });
    const unit = work.units[work.accepted.length];
    const request = await at("applicability", () =>
      applicabilityRequest(scope, work.discovery, unit.start, unit.end, work),
    );
    const previousSubdivisions = state().bootstrapProgress[role].subdivisions;
    // Only persisted singleton work uses the singleton response; all other work,
    // including legacy records, keeps assignment batches.
    const singleton = work.applicability !== undefined;
    const result = await contractAt("applicability", {
      role,
      checkpoint,
      context,
      schema: singleton
        ? SINGLETON_APPLICABILITY_SCHEMA
        : APPLICABILITY_BATCH_SCHEMA,
      semanticContext: false,
      correctionPatch,
      deferCorrectionClear: true,
      wrapped: true,
      outputExhaustionPatch: () => {
        const progress = state().bootstrapProgress[role];
        if (
          unit.start === unit.end ||
          progress.subdivisions >= MAX_SUBDIVISIONS
        )
          return undefined;
        return {
          bootstrapProgress: {
            ...state().bootstrapProgress,
            [role]: {
              work: subdivideBootstrapWork(scope, progress.work),
              subdivisions: progress.subdivisions + 1,
            },
          },
        };
      },
      focusedContext: ({ inputs, clarification }) =>
        `Frozen input files (read if needed):\n${JSON.stringify({
          ...Object.fromEntries(
            Object.entries(inputs).map(([name, input]) => [
              name,
              input?.path ?? null,
            ]),
          ),
          executionClarifications: clarification.transcriptPath,
        })}\nFrozen input hashes:\n${JSON.stringify(run().hashes)}`,
      buildPrompt: (evidence) =>
        `${singleton ? SINGLETON_APPLICABILITY_INSTRUCTIONS : APPLICABILITY_INSTRUCTIONS}${request.requestVersion === undefined ? "" : `\n${CORRECTED_APPLICABILITY_INSTRUCTIONS}`}\nApplicability request (data):\n${JSON.stringify(request)}\n${evidence}`,
      normalize: (output) => {
        const result = acceptBootstrapBatch(
          scope,
          state().bootstrapProgress[role].work,
          output.result,
        );
        // Reject a dropped inherited obligation while the final unit still owns
        // its existing bounded correction attempt, before publishing coverage.
        if (
          scope.binding.effectivePlan &&
          result.accepted.length === result.units.length
        )
          acceptRevisionValidation(state(), role, scope, result);
        return result;
      },
    });
    if (result === null) {
      const progress = state().bootstrapProgress[role];
      if (progress.subdivisions === previousSubdivisions) return null;
      continue;
    }
    await at("applicability", () => save(result, true));
  }
}
