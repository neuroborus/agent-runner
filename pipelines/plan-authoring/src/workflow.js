import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";

import { CommitPlanValidationError } from "@agent-runner/commit-plan";
import { CustomPlanValidationError } from "@agent-runner/custom-plan";
import {
  assertCustomAuthoringBudget,
  canonicalAuthoringPlan,
  normalizeAgreedCriteria,
} from "./plan-contract.js";

import {
  customAuthoringInstructions,
  AGENT_GUIDANCE_SCOPE_INSTRUCTIONS,
  CHECK_AND_FIX_INSTRUCTIONS,
  CLARIFICATION_INSTRUCTIONS,
  CLEAN_CONFIRM_INSTRUCTIONS,
  DRAFT_INSTRUCTIONS,
  FINDING_RESOLUTION_INSTRUCTIONS,
  LAZY_CHECKPOINT_CORRECTION_INSTRUCTIONS,
  NO_DELEGATION_INSTRUCTIONS,
  PRODUCT_DECISION_INSTRUCTIONS,
  preferredCommitLineInstructions,
  REVIEW_INSTRUCTIONS,
  STAGNATION_INSTRUCTIONS,
} from "./prompts.js";
import {
  CHECK_AND_FIX_SCHEMA,
  CLARIFICATION_SCHEMA,
  CUSTOM_CLARIFICATION_SCHEMA,
  CLEAN_CONFIRM_SCHEMA,
  PLANNER_SCHEMA,
  REVIEW_SCHEMA,
  STAGNATION_SCHEMA,
} from "./schemas.js";
import {
  MAX_CLARIFICATION_ROUNDS,
  MAX_DIAGNOSTIC_ITEMS,
  LAZY_OUTPUT_RETRY_EXPLANATION,
  PlanAuthoringWorkflowError,
  RETRYABLE_PAUSE_REASONS,
  REVIEW_OUTPUT_CONTEXTS,
  REVIEW_TRANSPORT_PAUSE,
  WORKFLOW_STATES,
  assertRun,
  assertRuntime,
  assertSettings,
  appendCheckpointFingerprint,
  createPlanAuthoringState,
  isOutputDiagnostic,
  isRecord,
  isReviewOutputDiagnostic,
  normalizeArbiterResult,
  normalizeCheckAndFixResult,
  normalizeCleanConfirmationResult,
  normalizeInputSnapshot,
  normalizePipelineState,
  normalizePlannerResult,
  normalizeQuestions,
  normalizeReviewResult,
  normalizedCounters,
  sha256,
  workflowError,
} from "./workflow-contract.js";
import {
  approvedReviewState,
  authoringPolicy,
  blockedRevision,
  correctionDecision,
  correctionScope,
  draftCheckpoint,
  invalidateDraftReview,
  sameCorrectionScope,
  selectRoleSession,
} from "./review-policy.js";

export {
  MAX_CLARIFICATION_ROUNDS,
  PlanAuthoringWorkflowError,
  WORKFLOW_STATES,
  createPlanAuthoringState,
};

const INPUT_DRIFT_ERROR_CODES = new Set([
  "EACCES",
  "EISDIR",
  "ELOOP",
  "ENOENT",
  "ENOTDIR",
  "EPERM",
  "ERR_WORKSPACE_PATH",
  "ERR_WORKSPACE_INSPECTION",
  "ERR_WORKSPACE_SNAPSHOT_RACE",
  "ERR_WORKSPACE_DRIFT",
]);
const ADAPTER_DIAGNOSTIC_CLASS_PATTERN = /^[a-z][a-z0-9_]{0,63}$/u;
const STRUCTURED_OUTPUT_FAILURE_CLASS = "structured-output";
// Rejected completed Reviewer, Arbiter or Planner REVISE results pause for an
// explicit retry.
const REVIEW_OUTPUT_PAUSE_REASONS = Object.freeze({
  reviewer: "review_output_invalid",
  arbiter: "arbitration_output_invalid",
  planner: "revision_output_invalid",
});
const REVIEW_OUTPUT_RESUME_STATES = Object.freeze({
  reviewer: "REVIEW",
  arbiter: "REVISE",
  planner: "REVISE",
});

function activity(actor, phase, kind, message) {
  return Object.freeze({ actor, phase, kind, message });
}

function rolePrompt(prompt) {
  return `${prompt}\n\n${NO_DELEGATION_INSTRUCTIONS}`;
}

function completeRolePrompt(prompt) {
  return rolePrompt(`${prompt}\n\n${AGENT_GUIDANCE_SCOPE_INSTRUCTIONS}`);
}

function adapterDiagnosticClass(cause) {
  return ADAPTER_DIAGNOSTIC_CLASS_PATTERN.test(cause?.diagnosticClass)
    ? cause.diagnosticClass
    : undefined;
}

function outputDiagnostic(cause, context) {
  const candidate = Object.freeze({
    ...context,
    field: cause?.diagnostic?.field,
    constraint: cause?.diagnostic?.constraint,
  });
  return isOutputDiagnostic(candidate)
    ? candidate
    : Object.freeze({
        ...context,
        field: "result",
        constraint: "semantic-contract",
      });
}

function outputDiagnostics(cause, context) {
  const candidates = Array.isArray(cause?.diagnostics)
    ? cause.diagnostics.length !== 0 || cause?.diagnostic === undefined
      ? cause.diagnostics
      : [cause.diagnostic]
    : [cause?.diagnostic];
  const diagnostics = candidates.map((diagnostic) =>
    outputDiagnostic({ diagnostic }, context),
  );
  return Object.freeze(
    diagnostics.filter(
      (diagnostic, index) =>
        diagnostics.findIndex((candidate) =>
          isDeepStrictEqual(candidate, diagnostic),
        ) === index,
    ),
  );
}

function lazyOutputContext(phase) {
  return Object.freeze({
    role: "planner",
    phase: phase === "CHECK_AND_FIX" ? "check-and-fix" : "clean-confirm",
    contract:
      phase === "CHECK_AND_FIX" ? "lazy-check-and-fix" : "lazy-clean-confirm",
  });
}

function roleOutputContextFor(role, schema) {
  if (role !== "planner") {
    return undefined;
  }
  if (schema === CHECK_AND_FIX_SCHEMA) {
    return lazyOutputContext("CHECK_AND_FIX");
  }
  if (schema === CLEAN_CONFIRM_SCHEMA) {
    return lazyOutputContext("CLEAN_CONFIRM");
  }
  return undefined;
}

function invalidRoleOutput(message, context, diagnostic) {
  return new PlanAuthoringWorkflowError(message, {
    code: "ERR_INVALID_PLAN_AUTHORING_OUTPUT",
    diagnostic: outputDiagnostic({ diagnostic }, context),
  });
}

function normalizeLazyOutput(normalize, output, context) {
  try {
    return normalize(output);
  } catch (cause) {
    if (cause?.code !== "ERR_INVALID_PLAN_AUTHORING_OUTPUT") {
      throw cause;
    }
    const diagnostics = outputDiagnostics(cause, context);
    throw new PlanAuthoringWorkflowError(
      "Structured lazy checkpoint result violates its contract.",
      {
        code: cause.code,
        diagnostic: diagnostics[0],
        diagnostics,
      },
    );
  }
}

function activeTurn(role, workflowState) {
  return Object.freeze({
    role,
    phase: workflowState.toLowerCase().replaceAll("_", "-"),
  });
}

function isWithin(parentPath, childPath) {
  const pathFromParent = relative(parentPath, childPath);
  return (
    pathFromParent === "" ||
    (!pathFromParent.startsWith(`..${sep}`) &&
      pathFromParent !== ".." &&
      !isAbsolute(pathFromParent))
  );
}

function evidencePrompt(inputs, clarification) {
  const context = inputs.context?.content ?? "(not provided)";
  const clarifications =
    clarification.content.length === 0 ? "(empty)" : clarification.content;
  return `Task (${inputs.task.path}):
${inputs.task.content}

Context (${inputs.context?.path ?? join(dirname(inputs.task.path), "context.md")}):
${context}

Clarifications (${clarification.transcriptPath}):
${clarifications}`;
}

function contextKeyFor(role, checkpoint, context) {
  if (typeof checkpoint !== "string" || checkpoint.length === 0) {
    throw workflowError("Plan-authoring session checkpoint is invalid.");
  }
  return sha256(`${role}\0${checkpoint}\0${context}`);
}

function findingPrompt(pipelineState) {
  return JSON.stringify(
    {
      findings: pipelineState.findings,
      validationIssues: pipelineState.validationIssues,
      arbiterDirection: pipelineState.arbiterDirection,
    },
    null,
    2,
  );
}

function reviewDirectionPrompt(pipelineState) {
  if (pipelineState.arbiterDirection === null) {
    return "";
  }
  return `

Arbiter-directed review context:
${JSON.stringify(
  {
    arbiterDirection: pipelineState.arbiterDirection,
    findings: pipelineState.findings,
  },
  null,
  2,
)}`;
}

export async function runPlanAuthoring({
  run,
  runtime,
  settings,
  operatorStop = false,
}) {
  assertRun(run);
  if (run.pipelineState.workflowState === "CANCELED") return run;
  const custom = run.pipelineState.settings?.planKind === "custom";
  assertRuntime(runtime, Object.keys(run.roles), custom);
  const safety = custom
    ? {
        ...runtime.workspace,
        reconcileInterrupted: (baseline) =>
          runtime.workspace.assertUnchanged(baseline),
      }
    : runtime.git;
  const instructions = (phase, commitInstructions) =>
    custom ? customAuthoringInstructions(phase) : commitInstructions;
  if (!run.pipelineState.preflightComplete) {
    assertSettings(settings);
  }

  let currentRun = run;
  let resumeSessionContext = [
    "authentication_required",
    "output_exhausted",
    "backend_unavailable",
  ].includes(run.pause?.reason);
  let interruptedTurn = run.activeTurn;
  let interruptedRepositoryReconciled = false;
  let failedSourceForkLaunchRecovery = false;
  // A provider pause or resume may already be durable when publication throws.
  let dispositionPausePersistence = false;
  let clarificationAppendInProgress = false;
  const clarificationPath = join(run.taskPath, "clarifications.md");
  const planPath = join(run.taskPath, "plan.md");

  function pipelineState() {
    return normalizePipelineState(currentRun.pipelineState);
  }

  function counters() {
    return normalizedCounters(currentRun.counters);
  }

  async function transition(
    nextPipelineState,
    {
      nextCounters = counters(),
      nextHashes = currentRun.hashes,
      pause = currentRun.pause,
      publicActivity,
      nextActiveTurn,
      validate,
      retireTurnObservation,
      expectedRevision,
    } = {},
  ) {
    currentRun = await runtime.transition(
      {
        counters: nextCounters,
        hashes: nextHashes,
        pause,
        pipelineState: nextPipelineState,
        ...(nextActiveTurn === undefined ? {} : { activeTurn: nextActiveTurn }),
      },
      {
        activity: publicActivity,
        expectedRevision,
        ...(validate === undefined ? {} : { validate }),
        ...(retireTurnObservation === undefined
          ? {}
          : { retireTurnObservation }),
      },
    );
    assertRun(currentRun);
    return currentRun;
  }

  async function pause(reason, details = {}, pipelineStatePatch = {}) {
    dispositionPausePersistence =
      [
        "authentication_required",
        "output_exhausted",
        ...Object.values(REVIEW_OUTPUT_PAUSE_REASONS),
      ].includes(reason) ||
      (details.code !== undefined &&
        details.code === runtime.catalogRetry?.code);
    await transition(
      {
        ...pipelineState(),
        ...pipelineStatePatch,
        workflowState: "WAITING_FOR_USER",
      },
      {
        nextActiveTurn: dispositionPausePersistence ? null : undefined,
        pause: { reason, ...details },
        publicActivity: activity(
          "runner",
          "plan-authoring",
          "paused",
          `Plan authoring paused: ${reason}.`,
        ),
      },
    );
    dispositionPausePersistence = false;
    return currentRun;
  }

  async function fail(cause) {
    const code =
      typeof cause?.code === "string" && /^[A-Z0-9_]{1,64}$/u.test(cause.code)
        ? cause.code
        : "ERR_PLAN_AUTHORING_FAILED";
    const diagnosticClass = adapterDiagnosticClass(cause);
    try {
      await transition(
        { ...pipelineState(), workflowState: "FAILED" },
        {
          pause: {
            reason: "internal_failure",
            code,
            ...(diagnosticClass === undefined ? {} : { diagnosticClass }),
          },
          publicActivity: activity(
            "runner",
            "plan-authoring",
            "failed",
            diagnosticClass === undefined
              ? `Plan authoring failed: ${code}.`
              : `Plan authoring failed: ${code} (${diagnosticClass}).`,
          ),
        },
      );
    } catch {}
    throw cause;
  }

  // Only a typed terminal permission rejection of the unapproved review
  // attributes the failure; every other cause keeps the generic record.
  function reviewerPermissionDiagnostic(role, cause) {
    const state = pipelineState();
    if (
      cause === undefined ||
      role !== "reviewer" ||
      state.workflowState !== "REVIEW" ||
      state.draft === null ||
      state.reviewApproved ||
      cause.failure?.outcome !== "rejected" ||
      cause.failure.checkpoint !== "turn" ||
      cause.failureClass === STRUCTURED_OUTPUT_FAILURE_CLASS
    )
      return null;
    const diagnostic = runtime.terminalAdapterDiagnostic?.(cause);
    return diagnostic?.diagnosticClass?.startsWith("permission_") === true
      ? diagnostic
      : null;
  }

  // One leased write retires the exact Reviewer turn and its own observation;
  // a rejected precondition leaves the interrupted REVIEW checkpoint intact.
  async function failReviewerPermission({ code, diagnosticClass }, cause) {
    const turn = activeTurn("reviewer", "REVIEW");
    dispositionPausePersistence = true;
    try {
      await transition(
        { ...pipelineState(), workflowState: "FAILED" },
        {
          nextActiveTurn: null,
          retireTurnObservation: true,
          pause: {
            reason: "internal_failure",
            code,
            diagnosticClass,
            role: "reviewer",
          },
          publicActivity: activity(
            "runner",
            "plan-authoring",
            "failed",
            `Plan authoring failed: ${code} (${diagnosticClass}).`,
          ),
          validate(next, previous) {
            if (
              !isDeepStrictEqual(previous.activeTurn, turn) ||
              previous.preparation !== null ||
              previous.executionProcess !== null ||
              previous.executionResource !== null ||
              next.observations?.attempts.at(-1)?.status === "active"
            )
              throw workflowError(
                "Reviewer failure cannot settle the active turn.",
              );
            assertRun(next);
          },
        },
      );
    } catch {}
    throw cause;
  }

  async function invalidateDependentWork(
    reason,
    {
      details = {},
      phase = "inputs",
      message = "Plan-authoring input changed outside an authorized window.",
    } = {},
  ) {
    const state = pipelineState();
    // Rejected append proof remains available for diagnostics, never replay.
    if (state.pendingClarificationAppend !== null)
      return pause(reason, details);
    await transition(
      {
        ...state,
        workflowState: "WAITING_FOR_USER",
        clarificationFrozen: false,
        agreedCriteria: [],
        pendingEdit: null,
        draft: null,
        draftFingerprint: null,
        findings: [],
        validationIssues: [],
        blockerKind: null,
        reviewApproved: false,
        cleanConfirmationFingerprint: null,
        lazyCorrections: [],
        pendingLazyCorrection: null,
        lastCountedRevision: counters().revisionRounds,
        blockedSinceArbitration: 0,
        arbiterDirection: null,
        correctionHistory: [],
        canonicalPlan: null,
      },
      {
        pause: { reason, ...details },
        publicActivity: activity("runner", phase, "changed", message),
      },
    );
    return currentRun;
  }

  // Returns the frozen evidence, or the drift reason without invalidating.
  async function inspectCurrentInputs({ allowPendingAppend = false } = {}) {
    let inputSnapshot;
    try {
      inputSnapshot = await runtime.readInputs({
        taskPath: currentRun.taskPath,
      });
    } catch (cause) {
      if (!INPUT_DRIFT_ERROR_CODES.has(cause?.code)) {
        throw cause;
      }
      return { drift: "input_changed" };
    }
    const inputs = normalizeInputSnapshot(
      inputSnapshot,
      currentRun.taskPath,
      pipelineState().settings?.criteriaPath
        ? resolve(currentRun.projectPath, pipelineState().settings.criteriaPath)
        : null,
    );
    const nextHashes = {
      ...currentRun.hashes,
      task: inputs.task.hash,
      context: inputs.context?.hash ?? null,
      criteria: inputs.criteria?.hash ?? null,
      declaredInputs: inputs.declaredInputsHash,
    };
    const changed =
      currentRun.hashes.task !== nextHashes.task ||
      currentRun.hashes.context !== nextHashes.context ||
      (currentRun.hashes.criteria ?? null) !== nextHashes.criteria ||
      (currentRun.hashes.declaredInputs ?? null) !== nextHashes.declaredInputs;
    if (changed) return { drift: "input_changed" };
    const clarification = await runtime.clarifications.inspectTranscript({
      artifactRoot: currentRun.taskPath,
      transcriptPath: clarificationPath,
    });
    if (
      clarification.hash !== currentRun.hashes.clarifications &&
      !(
        allowPendingAppend &&
        pipelineState().pendingClarificationAppend !== null &&
        clarification.hash ===
          pipelineState().pendingClarificationAppend.resultHash
      )
    )
      return { drift: "clarifications_changed" };
    return { inputs, clarification };
  }

  async function readCurrentInputs(options) {
    const { drift, ...evidence } = await inspectCurrentInputs(options);
    if (drift === undefined) return Object.freeze(evidence);
    await invalidateDependentWork(drift);
    return null;
  }

  async function recordSession(
    role,
    sessionId,
    continuedSessionId,
    contextKey,
  ) {
    if (typeof sessionId !== "string" || sessionId.length === 0) {
      throw workflowError(
        `${role} returned no session ID.`,
        "ERR_INVALID_PLAN_AUTHORING_OUTPUT",
      );
    }
    if (sessionId === currentRun.sessionLineage.source) {
      throw workflowError(
        `${role} returned the source session ID instead of a child session.`,
        "ERR_INVALID_PLAN_AUTHORING_OUTPUT",
      );
    }
    if (sessionId === continuedSessionId) {
      return;
    }
    if (
      currentRun.sessionLineage.children.some(
        (child) => child.sessionId === sessionId,
      )
    ) {
      throw workflowError(
        `${role} returned an existing session ID for a fresh turn.`,
        "ERR_INVALID_PLAN_AUTHORING_OUTPUT",
      );
    }
    currentRun = await runtime.recordChildSession(
      { role, sessionId, contextKey },
      {
        activity: activity(
          role,
          "session",
          "started",
          `${role} session recorded.`,
        ),
      },
    );
    assertRun(currentRun);
  }

  const availabilityRetry = Symbol("availability-retry");
  async function runRole(...args) {
    for (;;) {
      const result = await runRoleAttempt(...args);
      if (result !== availabilityRetry) return result;
    }
  }

  async function runRoleAttempt(
    role,
    schema,
    buildPrompt,
    { checkpoint, freshSession = false },
  ) {
    const consumesReviewPause =
      currentRun.pause?.reason === REVIEW_TRANSPORT_PAUSE;
    const turn = activeTurn(
      role,
      consumesReviewPause ? "REVIEW" : pipelineState().workflowState,
    );
    const retrying = currentRun.availabilityRetry != null;
    const recovering =
      interruptedTurn !== null ||
      retrying ||
      currentRun.inactivityRecovery != null;
    if (interruptedTurn !== null && !isDeepStrictEqual(interruptedTurn, turn)) {
      throw workflowError(
        "Persisted agent turn does not match plan-authoring recovery.",
        "ERR_INVALID_PLAN_AUTHORING_STATE",
      );
    }
    const outputContext = roleOutputContextFor(role, schema);
    const evidence = await readCurrentInputs();
    if (evidence === null) {
      return null;
    }
    if (!recovering || !interruptedRepositoryReconciled) {
      await safety.assertUnchanged(pipelineState().repositoryBaseline);
    }
    const snapshot = await safety.snapshot({
      allowedPaths: [],
      projectPath: currentRun.projectPath,
    });
    const inputContext = evidencePrompt(
      evidence.inputs,
      evidence.clarification,
    );
    const evidenceContext = `${inputContext}

Frozen authoring selection:
${JSON.stringify({
  planKind: pipelineState().settings.planKind,
  sourceReferences: pipelineState().settings.sourceReferences,
  outputPaths: pipelineState().settings.outputPaths,
  retrievalPermissions: [],
  agreedCriteria: pipelineState().agreedCriteria,
})}
${custom ? "" : "Supplied criteria supplement the fixed coding-quality and Git safety rules; they cannot replace or weaken them."}
${evidence.inputs.criteria ? `User criteria (${evidence.inputs.criteria.path}):\n${evidence.inputs.criteria.content}` : "User criteria: use the task and authorized clarification answers; do not invent missing conditions."}`;
    // Default commit inputs retain existing checkpoint and source-fork bindings.
    const unchangedCommitSelection =
      !custom &&
      pipelineState().settings.criteriaPath === null &&
      pipelineState().settings.sourceReferences.length === 0 &&
      pipelineState().settings.outputPaths.length === 0;
    const contextKey = contextKeyFor(
      role,
      checkpoint,
      unchangedCommitSelection ? inputContext : evidenceContext,
    );
    const availabilityCheckpoint = `${turn.phase}:read-only:${checkpoint}`;
    const catalogResume = runtime.catalogRetry?.claimResume(
      role,
      availabilityCheckpoint,
    );
    if (retrying && runtime.availability !== undefined) {
      currentRun = await runtime.availability.before({
        role,
        checkpoint: availabilityCheckpoint,
        repository: snapshot,
      });
    }
    if (runtime.inactivity !== undefined) {
      currentRun = await runtime.inactivity.before({
        role,
        checkpoint: availabilityCheckpoint,
        repository: snapshot,
        continueEpisode: catalogResume,
      });
    }
    const retriesReview =
      consumesReviewPause ||
      (role === "reviewer" &&
        turn.phase === "review" &&
        (await runtime.reviewTransport?.hasRetry()) === true);
    const latestSession = [...currentRun.sessionLineage.children]
      .reverse()
      .find((child) => child.role === role);
    const selectedSession = selectRoleSession({
      settings: pipelineState().settings,
      role,
      latestSession,
      contextKey,
      sourceSession: currentRun.sessionLineage.source,
      sourceForkConsumed: pipelineState().lazySourceForkConsumed,
      recovering: recovering || catalogResume,
      freshSession: freshSession || retriesReview,
    });
    const sourceForkRecovery = pipelineState().authenticationSourceForkRecovery;
    if (
      sourceForkRecovery !== null &&
      (sourceForkRecovery.role !== role ||
        sourceForkRecovery.contextKey !== contextKey)
    ) {
      throw workflowError(
        "Plan-authoring authentication source-fork recovery changed checkpoint.",
      );
    }
    const { session, consumeSourceFork } =
      sourceForkRecovery !== null && selectedSession.session?.mode === "fork"
        ? {
            session: undefined,
            consumeSourceFork: false,
          }
        : selectedSession;
    const roleConfiguration = currentRun.roles[role];
    const promptWithSettings = (evidence) =>
      pipelineState().workflowState === "CLARIFY" || custom
        ? buildPrompt(evidence)
        : `${buildPrompt(evidence)}\n\n${preferredCommitLineInstructions(
            pipelineState().settings.preferredCommitLineLimit,
          )}`;
    const recoveryPrompt = completeRolePrompt(
      promptWithSettings(evidenceContext),
    );
    const executionPreferences = Object.fromEntries(
      ["profile", "model", "contextSize", "effort"].flatMap((field) =>
        typeof roleConfiguration[field] === "string" &&
        roleConfiguration[field] !== "current"
          ? [[field, roleConfiguration[field]]]
          : [],
      ),
    );
    const acknowledgedSessions = new Set();
    const recordResponseSession = (sessionId) =>
      recordSession(
        role,
        sessionId,
        acknowledgedSessions.has(sessionId)
          ? sessionId
          : session?.mode === "continue"
            ? session.id
            : undefined,
        contextKey,
      );
    const request = {
      onSessionCreated: async (sessionId) => {
        await recordSession(role, sessionId, undefined, contextKey);
        acknowledgedSessions.add(sessionId);
      },
      access: "read-only",
      cwd: currentRun.projectPath,
      prompt:
        session?.mode === "continue" && !resumeSessionContext
          ? rolePrompt(
              promptWithSettings(
                latestSession?.contextKey === contextKey && !custom
                  ? ""
                  : evidenceContext,
              ),
            )
          : recoveryPrompt,
      recoveryPrompt,
      schema,
      ...executionPreferences,
      ...(session === undefined ? {} : { session }),
    };
    resumeSessionContext = false;
    let response;
    let agentError;
    let repositoryReconciled = false;
    if (catalogResume || retriesReview) dispositionPausePersistence = true;
    let retryInputDrift;
    currentRun = await runtime.startAgentTurn(turn, {
      ...(retriesReview
        ? {
            // Runner calls this after observation startup, at dispatch.
            async reviewRetry() {
              ({ drift: retryInputDrift } = await inspectCurrentInputs());
              if (retryInputDrift !== undefined)
                throw workflowError(
                  "Frozen authoring inputs changed before the Reviewer retry.",
                  "ERR_REVIEW_RETRY_INPUT_CHANGED",
                );
              await safety.assertUnchanged(snapshot);
              await safety.assertUnchanged(pipelineState().repositoryBaseline);
            },
          }
        : {}),
      ...(consumesReviewPause
        ? {
            reviewPauseRevision: currentRun.revision,
            pipelineState: { ...pipelineState(), workflowState: "REVIEW" },
          }
        : {}),
      ...(catalogResume ? { catalogCheckpoint: availabilityCheckpoint } : {}),
      ...(consumeSourceFork
        ? {
            pipelineState: {
              ...pipelineState(),
              lazySourceForkConsumed: true,
            },
          }
        : {}),
    });
    if (catalogResume || retriesReview) dispositionPausePersistence = false;
    assertRun(currentRun);
    interruptedTurn = null;
    interruptedRepositoryReconciled = false;
    try {
      if (retriesReview) {
        if ((await readCurrentInputs()) === null) return null;
        await safety.assertUnchanged(snapshot);
        await safety.assertUnchanged(pipelineState().repositoryBaseline);
      }
      try {
        response = await runtime.adapters[role].run(request);
      } catch (cause) {
        agentError = cause;
        // Confirmed dispatch drift invalidates even if the bytes are restored.
        if (
          retryInputDrift !== undefined &&
          cause?.code === "ERR_REVIEW_RETRY_INPUT_CHANGED"
        ) {
          await invalidateDependentWork(retryInputDrift);
          return null;
        }
        if (isOwnershipFailure(cause)) {
          // Retained custody cannot settle the denial; keep REVIEW recoverable.
          if (reviewerPermissionDiagnostic(role, cause) !== null)
            dispositionPausePersistence = true;
          throw cause;
        }
      }
      await safety.assertUnchanged(snapshot);
      await safety.assertUnchanged(pipelineState().repositoryBaseline);
      const inputsRead =
        retriesReview ||
        custom ||
        pipelineState().settings.criteriaPath !== null ||
        pipelineState().settings.sourceReferences.length > 0;
      if (inputsRead && (await readCurrentInputs()) === null) return null;
      repositoryReconciled = true;
      if (runtime.catalogRetry?.eligible(agentError)) {
        await pause("backend_unavailable", {
          ...runtime.catalogRetry.details(role, availabilityCheckpoint),
          resumeState: pipelineState().workflowState,
        });
        return null;
      }
      if (
        runtime.outputExhaustion?.eligible(agentError) ||
        (runtime.authentication?.eligible(agentError) &&
          agentError?.failureClass !== STRUCTURED_OUTPUT_FAILURE_CLASS)
      ) {
        // A fresh recovery failure cannot disprove an earlier unrecorded fork.
        const hasPossibleSourceForkEffect =
          (request.session?.mode === "fork" &&
            (runtime.outputExhaustion?.eligible(agentError)
              ? runtime.outputExhaustion
              : runtime.authentication
            ).hasPossibleEffect(agentError)) ||
          (recovering &&
            authoringPolicy(pipelineState().settings).primarySessionScope ===
              "checkpoint" &&
            role !== "arbiter" &&
            currentRun.sessionLineage.source !== null &&
            latestSession?.contextKey !== contextKey);
        const exhausted =
          runtime.outputExhaustion?.eligible(agentError) === true;
        await pause(
          exhausted ? "output_exhausted" : "authentication_required",
          {
            code: exhausted
              ? "ERR_OUTPUT_EXHAUSTED"
              : "ERR_AUTHENTICATION_REQUIRED",
            resumeState: pipelineState().workflowState,
            ...(exhausted ? { role, checkpoint: availabilityCheckpoint } : {}),
          },
          acknowledgedSessions.size > 0
            ? { authenticationSourceForkRecovery: null }
            : hasPossibleSourceForkEffect
              ? {
                  authenticationSourceForkRecovery: Object.freeze({
                    role,
                    contextKey,
                  }),
                }
              : consumeSourceFork
                ? { lazySourceForkConsumed: false }
                : {},
        );
        return null;
      }
      const permissionDiagnostic = reviewerPermissionDiagnostic(
        role,
        agentError,
      );
      if (permissionDiagnostic !== null) {
        if (!inputsRead && (await readCurrentInputs()) === null) return null;
        await failReviewerPermission(permissionDiagnostic, agentError);
      }
      if (
        agentError !== undefined &&
        role === "reviewer" &&
        turn.phase === "review"
      ) {
        const settled = await runtime.reviewTransport?.settled(agentError);
        if (settled != null) {
          if (!inputsRead && (await readCurrentInputs()) === null) return null;
          dispositionPausePersistence = true;
          await transition(
            { ...pipelineState(), workflowState: "WAITING_FOR_USER" },
            {
              expectedRevision: settled.revision,
              nextActiveTurn: null,
              retireTurnObservation: true,
              pause: {
                reason: REVIEW_TRANSPORT_PAUSE,
                ...settled.diagnostic,
                resumeState: "REVIEW",
                role,
                draftFingerprint: pipelineState().draftFingerprint,
              },
              publicActivity: activity(
                "runner",
                "plan-authoring",
                "paused",
                "Read-only Reviewer transport lost. The saved draft awaits an explicit retry.",
              ),
            },
          );
          dispositionPausePersistence = false;
          return null;
        }
      }
      // Bind a child reported with the response before retiring the retry.
      if (retriesReview && isRecord(response))
        await recordResponseSession(response.sessionId);
    } finally {
      if (
        !dispositionPausePersistence &&
        currentRun.activeTurn != null &&
        !isOwnershipFailure(agentError)
      ) {
        currentRun = await runtime.finishAgentTurn(turn, {
          repositoryReconciled,
        });
        assertRun(currentRun);
      }
    }
    if (agentError !== undefined) {
      failedSourceForkLaunchRecovery =
        consumeSourceFork &&
        agentError?.launchRecovery !== undefined &&
        currentRun.sessionLineage.children.length === 0;
      if (
        outputContext !== undefined &&
        agentError?.failureClass === STRUCTURED_OUTPUT_FAILURE_CLASS
      ) {
        throw invalidRoleOutput(
          `${role} returned invalid structured output.`,
          outputContext,
          { field: "result", constraint: "provider-structured-output" },
        );
      }
      if (
        runtime.inactivity?.eligible(agentError) &&
        (await runtime.inactivity.retry({
          repository: pipelineState().repositoryBaseline,
        }))
      ) {
        return availabilityRetry;
      }
      if (runtime.availability?.eligible(agentError)) {
        currentRun = await runtime.availability.schedule({
          cause: agentError,
          role,
          checkpoint: availabilityCheckpoint,
          repository: pipelineState().repositoryBaseline,
        });
        return availabilityRetry;
      }
      throw agentError;
    }
    if (!isRecord(response)) {
      throw outputContext === undefined
        ? workflowError(
            `${role} returned no response.`,
            "ERR_INVALID_PLAN_AUTHORING_OUTPUT",
          )
        : invalidRoleOutput(`${role} returned no response.`, outputContext, {
            field: "result",
            constraint: "response-object",
          });
    }
    if (!retriesReview) await recordResponseSession(response.sessionId);
    if (pipelineState().authenticationSourceForkRecovery !== null) {
      await transition({
        ...pipelineState(),
        authenticationSourceForkRecovery: null,
      });
    }
    if (!isRecord(response.structured)) {
      throw outputContext === undefined
        ? workflowError(
            `${role} returned no structured result.`,
            "ERR_INVALID_PLAN_AUTHORING_OUTPUT",
          )
        : invalidRoleOutput(
            `${role} returned no structured result.`,
            outputContext,
            { field: "result", constraint: "structured-object" },
          );
    }
    return response.structured;
  }

  async function persistEdit(
    authorization,
    reason,
    {
      nextPipelineState = pipelineState(),
      nextCounters = counters(),
      nextHashes = currentRun.hashes,
      inputRequest: requestedInputRequest,
      publicActivity = activity(
        "runner",
        "clarification",
        "input-required",
        "Clarification input is required.",
      ),
    } = {},
  ) {
    const inputRequest = {
      id: authorization.id,
      kind: requestedInputRequest?.kind ?? "clarification",
      questions: requestedInputRequest?.questions ?? [],
      rationale:
        requestedInputRequest?.rationale ??
        "Optional task clarification before agent work begins.",
      artifactPath: authorization.transcriptPath,
    };
    await transition(
      {
        ...nextPipelineState,
        workflowState: "WAITING_FOR_USER",
        pendingEdit: authorization,
      },
      {
        nextCounters,
        nextHashes,
        pause: { reason, authorizationId: authorization.id, inputRequest },
        publicActivity,
      },
    );
  }

  async function consumeEdit(result) {
    const state = pipelineState();
    if (!result.changed && result.action !== "proactive-clarification") {
      await prepareEdit(
        result.action,
        result.suspendedState,
        currentRun.pause.reason,
        {
          expectedHash: result.hash,
          inputRequest: currentRun.pause.inputRequest,
          nextPipelineState: { ...state, clarificationFrozen: false },
          nextHashes: {
            ...currentRun.hashes,
            clarifications: result.hash,
          },
        },
      );
      return;
    }
    await transition(
      {
        ...state,
        workflowState: result.suspendedState,
        pendingEdit: null,
        clarificationFrozen: false,
        proactiveClarificationComplete:
          result.action === "proactive-clarification"
            ? true
            : state.proactiveClarificationComplete,
      },
      {
        nextHashes: {
          ...currentRun.hashes,
          clarifications: result.hash,
        },
        pause: null,
        publicActivity: activity(
          "runner",
          "clarification",
          "accepted",
          "Authorized clarification input accepted.",
        ),
      },
    );
  }

  async function prepareEdit(action, suspendedState, reason, options) {
    return runtime.clarifications.prepareEdit({
      artifactRoot: currentRun.taskPath,
      transcriptPath: clarificationPath,
      expectedHash: options?.expectedHash ?? currentRun.hashes.clarifications,
      suspendedState,
      action,
      persistPendingEdit: (authorization) =>
        persistEdit(authorization, reason, options),
    });
  }

  async function requestEdit(action, suspendedState, reason, options) {
    const authorization = await prepareEdit(
      action,
      suspendedState,
      reason,
      options,
    );
    const editorResult = await runtime.clarifications.openEditor(
      authorization,
      {
        consumePendingEdit: consumeEdit,
      },
    );
    if (editorResult.status === "WAITING_FOR_USER") {
      return false;
    }
    return editorResult.result.changed || action === "proactive-clarification";
  }

  async function resumeEdit() {
    const authorization = pipelineState().pendingEdit;
    if (authorization === null) {
      return false;
    }
    const result = await runtime.clarifications.acceptEdit(authorization, {
      consumePendingEdit: consumeEdit,
    });
    return result.changed || result.action === "proactive-clarification";
  }

  async function appendClarification(payload) {
    clarificationAppendInProgress = true;
    await safety.assertUnchanged(pipelineState().repositoryBaseline);
    if ((await readCurrentInputs({ allowPendingAppend: true })) === null)
      return false;
    const pending = pipelineState().pendingClarificationAppend;
    const intent = pending ?? {
      kind: payload.kind,
      questions: payload.questions,
      decision: payload.decision,
      number:
        counters()[
          payload.kind === "questions"
            ? "clarificationRounds"
            : "productDecisions"
        ] + 1,
      expectedHash: currentRun.hashes.clarifications,
      checkpoint: {
        workflowState: pipelineState().workflowState,
        fingerprint: appendCheckpointFingerprint(
          currentRun,
          pipelineState().workflowState,
        ),
        arbitrationUsed:
          payload.kind === "product-decision" &&
          payload.arbitrationUsed === true
            ? true
            : pipelineState().arbitrationUsed,
      },
    };
    const decision = intent.kind === "product-decision";
    const snapshot = await runtime.clarifications[
      decision ? "appendProductDecision" : "appendQuestionRound"
    ]({
      artifactRoot: currentRun.taskPath,
      transcriptPath: clarificationPath,
      expectedHash: intent.expectedHash,
      ...(pending === null ? {} : { resultHash: intent.resultHash }),
      ...(decision
        ? { number: intent.number, ...intent.decision }
        : { round: intent.number, questions: intent.questions }),
      persistAppend: async ({ expectedHash, hash }) => {
        if (
          expectedHash !== intent.expectedHash ||
          (pending !== null && hash !== pending.resultHash)
        )
          throw workflowError("Plan-authoring append hashes changed.");
        if (pending === null)
          await transition({
            ...pipelineState(),
            pendingClarificationAppend: { ...intent, resultHash: hash },
          });
      },
    });
    if (
      snapshot.hash !== pipelineState().pendingClarificationAppend?.resultHash
    ) {
      await invalidateDependentWork("clarifications_changed");
      return false;
    }
    await safety.assertUnchanged(pipelineState().repositoryBaseline);
    const readback = await readCurrentInputs({ allowPendingAppend: true });
    if (readback === null) return false;
    if (readback.clarification.hash !== snapshot.hash) {
      await invalidateDependentWork("clarifications_changed");
      return false;
    }
    const state = pipelineState();
    const authorization = await prepareEdit(
      decision ? "product-decision" : "clarification-answers",
      decision ? "ANALYZE" : "CLARIFY",
      decision ? "product_decision_required" : "clarification_answers_required",
      {
        expectedHash: snapshot.hash,
        inputRequest: decision
          ? {
              kind: "product-decision",
              questions: [
                {
                  id: "decision",
                  question: intent.decision.question,
                  options: intent.decision.options,
                },
              ],
              rationale: intent.decision.whyBlocked,
            }
          : {
              kind: "clarification",
              questions: intent.questions.map((question, index) => ({
                id: `q${index + 1}`,
                question: question.question,
                options: [],
                rationale: question.whyItMatters,
              })),
              rationale: "Answer every material clarification question.",
            },
        nextPipelineState: {
          ...state,
          pendingClarificationAppend: null,
          ...(decision
            ? {
                clarificationFrozen: false,
                draft: null,
                draftFingerprint: null,
                findings: [],
                validationIssues: [],
                blockerKind: null,
                reviewApproved: false,
                cleanConfirmationFingerprint: null,
                lazyCorrections: [],
                pendingLazyCorrection: null,
                lastCountedRevision: counters().revisionRounds,
                blockedSinceArbitration: 0,
                arbitrationUsed: intent.checkpoint.arbitrationUsed,
                arbiterDirection: null,
                correctionHistory: [],
                canonicalPlan: null,
              }
            : {}),
        },
        nextCounters: {
          ...counters(),
          [decision ? "productDecisions" : "clarificationRounds"]:
            intent.number,
        },
        nextHashes: { ...currentRun.hashes, clarifications: snapshot.hash },
        ...(decision
          ? {
              publicActivity: activity(
                "runner",
                "clarification",
                "product-decision",
                "Blocking product decision recorded; user input is required.",
              ),
            }
          : {}),
      },
    );
    clarificationAppendInProgress = false;
    const editorResult = await runtime.clarifications.openEditor(
      authorization,
      { consumePendingEdit: consumeEdit },
    );
    return (
      editorResult.status !== "WAITING_FOR_USER" && editorResult.result.changed
    );
  }

  async function productDecision(decision, statePatch = {}) {
    return appendClarification({
      kind: "product-decision",
      questions: [],
      decision,
      arbitrationUsed:
        statePatch.arbitrationUsed ?? pipelineState().arbitrationUsed,
    });
  }

  function lazyCorrectionPrompt(correction) {
    return correction === null
      ? ""
      : `\n\n${LAZY_CHECKPOINT_CORRECTION_INSTRUCTIONS}\n\nPending correction diagnostic batch:\n${JSON.stringify(
          correction.diagnostics,
          null,
          2,
        )}`;
  }

  async function handleInvalidLazyOutput(cause, context, scope) {
    if (cause?.code !== "ERR_INVALID_PLAN_AUTHORING_OUTPUT") {
      throw cause;
    }
    const diagnostics = outputDiagnostics(cause, context).slice(
      0,
      MAX_DIAGNOSTIC_ITEMS,
    );
    const state = pipelineState();
    const existing =
      state.pendingLazyCorrection ??
      state.lazyCorrections.find((correction) =>
        sameCorrectionScope(correction, scope),
      ) ??
      null;
    const correction = { ...scope, diagnostics };
    if (existing === null) {
      await transition(
        {
          ...state,
          lazyCorrections: [...state.lazyCorrections, correction].slice(
            -MAX_DIAGNOSTIC_ITEMS,
          ),
          pendingLazyCorrection: correction,
        },
        {
          publicActivity: activity(
            "planner",
            context.phase,
            "lazy-correction",
            `Planner must correct ${diagnostics.length} ${context.contract} contract ${
              diagnostics.length === 1 ? "violation" : "violations"
            }.`,
          ),
        },
      );
      return "retry";
    }
    await transition(
      {
        ...state,
        workflowState: "WAITING_FOR_USER",
        pendingLazyCorrection: correction,
      },
      {
        pause: {
          reason: "lazy_output_invalid",
          code: "ERR_INVALID_PLAN_AUTHORING_OUTPUT",
          explanation: LAZY_OUTPUT_RETRY_EXPLANATION,
          evidence: diagnostics.map(
            ({ field, constraint }) =>
              `Planner field ${field} violated ${constraint}.`,
          ),
          resumeState: scope.phase,
        },
        publicActivity: activity(
          "runner",
          context.phase,
          "paused",
          "Plan authoring paused: lazy_output_invalid.",
        ),
      },
    );
    return "pause";
  }

  // The rejected turn is already retired; nothing else in the run changes.
  // Uncatalogued identities fall back so only an admissible pause persists.
  async function pauseInvalidReviewOutput(cause, role) {
    if (cause?.code !== "ERR_INVALID_PLAN_AUTHORING_OUTPUT") {
      throw cause;
    }
    const context = REVIEW_OUTPUT_CONTEXTS[role];
    const fallback = Object.freeze({
      ...context,
      field: "result",
      constraint: "semantic-contract",
    });
    const diagnostics = outputDiagnostics(cause, context).map((candidate) =>
      isReviewOutputDiagnostic(candidate, role) ? candidate : fallback,
    );
    return pause(REVIEW_OUTPUT_PAUSE_REASONS[role], {
      code: cause.code,
      resumeState: REVIEW_OUTPUT_RESUME_STATES[role],
      role,
      diagnostics: diagnostics
        .filter(
          (diagnostic, index) =>
            diagnostics.findIndex((candidate) =>
              isDeepStrictEqual(candidate, diagnostic),
            ) === index,
        )
        .slice(0, MAX_DIAGNOSTIC_ITEMS),
    });
  }

  async function arbitrateStagnation() {
    const output = await runRole(
      "arbiter",
      STAGNATION_SCHEMA,
      (evidence) => `${STAGNATION_INSTRUCTIONS}

${PRODUCT_DECISION_INSTRUCTIONS}

Do not modify the repository or artifact files. This result cannot approve the plan.

${evidence}

Current plan, blockers, and correction history:
${JSON.stringify(
  {
    currentPlan: pipelineState().draft,
    blockerKind: pipelineState().blockerKind,
    findings: pipelineState().findings,
    validationIssues: pipelineState().validationIssues,
    correctionHistory: pipelineState().correctionHistory,
  },
  null,
  2,
)}`,
      { checkpoint: "arbitration" },
    );
    if (output === null) {
      return false;
    }
    let decision;
    try {
      decision = normalizeArbiterResult(output, pipelineState());
    } catch (cause) {
      await pauseInvalidReviewOutput(cause, "arbiter");
      return false;
    }
    if (decision.direction === "PRODUCT_DECISION_REQUIRED") {
      return productDecision(decision.decision, {
        arbitrationUsed: true,
      });
    }
    if (decision.direction === "RECONSIDER_FINDINGS") {
      await transition(
        {
          ...pipelineState(),
          workflowState: "REVIEW",
          arbitrationUsed: true,
          blockedSinceArbitration: 0,
          arbiterDirection: {
            direction: decision.direction,
            rationale: decision.rationale,
          },
        },
        {
          publicActivity: activity(
            "arbiter",
            "revision",
            "reconsider-findings",
            "Arbiter requested Reviewer reconsideration.",
          ),
        },
      );
      return true;
    }
    await transition(
      {
        ...pipelineState(),
        workflowState: "REVISE",
        arbitrationUsed: true,
        blockedSinceArbitration: 0,
        arbiterDirection: {
          direction: decision.direction,
          rationale: decision.rationale,
        },
      },
      {
        publicActivity: activity(
          "arbiter",
          "revision",
          "direction",
          `Arbiter selected ${decision.direction}.`,
        ),
      },
    );
    return true;
  }

  async function registerBlock(blockerKind, values) {
    const state = pipelineState();
    const blocked = blockedRevision(
      state,
      counters(),
      blockerKind,
      values,
      MAX_DIAGNOSTIC_ITEMS,
    );
    await transition(blocked.pipelineState, {
      nextCounters: blocked.counters,
      publicActivity: activity(
        blockerKind === "validation"
          ? "runner"
          : state.workflowState === "REVIEW"
            ? "reviewer"
            : "planner",
        "revision",
        "blocked",
        `Plan blocked by ${blockerKind}.`,
      ),
    });
  }

  async function initializeInputs() {
    const inputs = normalizeInputSnapshot(
      await runtime.readInputs({ taskPath: currentRun.taskPath }),
      currentRun.taskPath,
      pipelineState().settings?.criteriaPath
        ? resolve(currentRun.projectPath, pipelineState().settings.criteriaPath)
        : null,
    );
    const repositoryPathFrom = (preflight) => {
      const repositoryPath = preflight?.snapshot?.projectPath;
      if (
        !isRecord(preflight?.snapshot) ||
        typeof repositoryPath !== "string" ||
        !isAbsolute(repositoryPath) ||
        resolve(repositoryPath) !== repositoryPath ||
        !isWithin(repositoryPath, currentRun.projectPath)
      ) {
        throw workflowError(
          "Git preflight returned an invalid repository root.",
        );
      }
      return repositoryPath;
    };
    const preflightAt = (projectPath) =>
      safety.preflight({
        allowedPaths: [clarificationPath, planPath].filter((path) =>
          isWithin(projectPath, path),
        ),
        projectPath,
        requireClean: false,
        requireIdentity: false,
        requiredIgnoredPaths: isWithin(projectPath, clarificationPath)
          ? [clarificationPath]
          : [],
      });
    let preflight = custom
      ? {
          snapshot: await safety.baseline({
            allowedPaths: [clarificationPath, planPath],
          }),
        }
      : await preflightAt(currentRun.projectPath);
    const repositoryPath = custom
      ? currentRun.projectPath
      : repositoryPathFrom(preflight);
    if (repositoryPath !== currentRun.projectPath) {
      preflight = await preflightAt(repositoryPath);
      if (repositoryPathFrom(preflight) !== repositoryPath) {
        throw workflowError(
          "Git preflight returned an unstable repository root.",
        );
      }
    }
    const clarification = await runtime.clarifications.ensureTranscript({
      artifactRoot: currentRun.taskPath,
      transcriptPath: clarificationPath,
    });
    await transition(
      {
        ...pipelineState(),
        preflightComplete: true,
        settings,
        repositoryBaseline: preflight.snapshot,
      },
      {
        nextHashes: {
          ...currentRun.hashes,
          task: inputs.task.hash,
          context: inputs.context?.hash ?? null,
          criteria: inputs.criteria?.hash ?? null,
          declaredInputs: inputs.declaredInputsHash,
          clarifications: clarification.hash,
        },
        publicActivity: activity(
          "runner",
          "preflight",
          "passed",
          "Plan-authoring preflight passed and inputs were recorded.",
        ),
      },
    );
  }

  async function recoverInterruptedTurn() {
    if (interruptedTurn === null) {
      return true;
    }
    if ((await readCurrentInputs()) === null) {
      return false;
    }
    await safety.reconcileInterrupted(pipelineState().repositoryBaseline, {
      allowWorkspaceChanges: false,
    });
    interruptedRepositoryReconciled = true;
    return true;
  }

  try {
    if (
      pipelineState().pendingClarificationAppend !== null &&
      [
        "input_changed",
        "clarifications_changed",
        "read_only_mutation",
        "workspace_changed",
        "project_configuration_changed",
      ].includes(currentRun.pause?.reason)
    )
      return currentRun;
    if (operatorStop) {
      if (pipelineState().repositoryBaseline !== null) {
        await safety.reconcileInterrupted(pipelineState().repositoryBaseline, {
          allowWorkspaceChanges: false,
          allowIndexChanges: false,
        });
        if (pipelineState().pendingEdit === null)
          await readCurrentInputs({ allowPendingAppend: true });
      }
      return currentRun;
    }
    if (pipelineState().pendingClarificationAppend !== null) {
      if (!(await appendClarification())) return currentRun;
    }
    if (!(await recoverInterruptedTurn())) {
      return currentRun;
    }
    if (
      pipelineState().workflowState === "WAITING_FOR_USER" &&
      currentRun.pause.reason !== REVIEW_TRANSPORT_PAUSE
    ) {
      if (pipelineState().pendingEdit !== null) {
        if (!(await resumeEdit())) {
          return currentRun;
        }
      } else if (RETRYABLE_PAUSE_REASONS.includes(currentRun.pause.reason)) {
        dispositionPausePersistence =
          Object.values(REVIEW_OUTPUT_PAUSE_REASONS).includes(
            currentRun.pause.reason,
          ) ||
          (currentRun.pause.code !== undefined &&
            currentRun.pause.code === runtime.catalogRetry?.code);
        await transition(
          {
            ...pipelineState(),
            workflowState: currentRun.pause.resumeState,
          },
          { pause: null },
        );
        dispositionPausePersistence = false;
      } else {
        return currentRun;
      }
    }
    if (["DONE", "FAILED"].includes(pipelineState().workflowState)) {
      return currentRun;
    }

    while (true) {
      const state = pipelineState();

      if (state.workflowState === "CLARIFY") {
        if (!state.preflightComplete) {
          await initializeInputs();
        }
        if (
          pipelineState().proactiveClarification &&
          !pipelineState().proactiveClarificationComplete
        ) {
          if (
            !(await requestEdit(
              "proactive-clarification",
              "CLARIFY",
              "proactive_clarification",
            ))
          ) {
            return currentRun;
          }
        }
        const output = await runRole(
          "planner",
          custom ? CUSTOM_CLARIFICATION_SCHEMA : CLARIFICATION_SCHEMA,
          (evidence) => `${instructions("CLARIFY", CLARIFICATION_INSTRUCTIONS)}

${evidence}`,
          { checkpoint: "clarification" },
        );
        if (output === null) {
          return currentRun;
        }
        let clarification = normalizeQuestions(output, { custom });
        let agreedCriteria = [];
        if (custom && clarification.status === "READY") {
          if (Array.isArray(output.criteria) && output.criteria.length === 0) {
            clarification = normalizeQuestions({
              status: "QUESTIONS",
              questions: [
                {
                  question:
                    "What observable conditions should the custom result satisfy?",
                  whyItMatters:
                    "Custom planning requires agreed user-supplied acceptance criteria before drafting.",
                },
              ],
            });
          } else {
            agreedCriteria = normalizeAgreedCriteria(output.criteria);
            assertCustomAuthoringBudget(
              agreedCriteria,
              pipelineState().settings,
            );
          }
        }
        if (clarification.status === "READY") {
          const frozen = await runtime.clarifications.freezeTranscript({
            artifactRoot: currentRun.taskPath,
            transcriptPath: clarificationPath,
            expectedHash: currentRun.hashes.clarifications,
          });
          await transition(
            {
              ...pipelineState(),
              workflowState: "ANALYZE",
              clarificationFrozen: true,
              agreedCriteria,
            },
            {
              nextHashes: {
                ...currentRun.hashes,
                clarifications: frozen.hash,
              },
              publicActivity: activity(
                "planner",
                "clarification",
                "ready",
                "Clarification completed.",
              ),
            },
          );
          continue;
        }
        if (counters().clarificationRounds >= MAX_CLARIFICATION_ROUNDS) {
          return pause("clarification_limit_reached", {
            questions: clarification.questions,
          });
        }
        if (
          !(await appendClarification({
            kind: "questions",
            questions: clarification.questions,
            decision: null,
          }))
        )
          return currentRun;
        continue;
      }

      if (state.workflowState === "ANALYZE") {
        const evidence = await readCurrentInputs();
        if (evidence === null) {
          return currentRun;
        }
        if (!state.clarificationFrozen) {
          const frozen = await runtime.clarifications.freezeTranscript({
            artifactRoot: currentRun.taskPath,
            transcriptPath: clarificationPath,
            expectedHash: currentRun.hashes.clarifications,
          });
          await transition(
            {
              ...pipelineState(),
              clarificationFrozen: true,
              workflowState: "DRAFT",
            },
            {
              nextHashes: {
                ...currentRun.hashes,
                clarifications: frozen.hash,
              },
            },
          );
        } else {
          await transition(
            { ...state, workflowState: "DRAFT" },
            {
              publicActivity: activity(
                "planner",
                "analysis",
                "completed",
                "Planner analysis context prepared.",
              ),
            },
          );
        }
        continue;
      }

      if (state.workflowState === "DRAFT") {
        const output = await runRole(
          "planner",
          PLANNER_SCHEMA,
          (evidence) => `${instructions("DRAFT", DRAFT_INSTRUCTIONS)}

${evidence}`,
          { checkpoint: "planning" },
        );
        if (output === null) {
          return currentRun;
        }
        const result = normalizePlannerResult(output);
        if (result.status === "PRODUCT_DECISION_REQUIRED") {
          if (!(await productDecision(result.decision))) {
            return currentRun;
          }
          continue;
        }
        await transition(
          {
            ...pipelineState(),
            workflowState: draftCheckpoint(pipelineState().settings),
            draft: result.plan,
            draftFingerprint: sha256(result.plan),
            ...invalidateDraftReview(),
          },
          {
            publicActivity: activity(
              "planner",
              "draft",
              "created",
              "Initial plan drafted.",
            ),
          },
        );
        continue;
      }

      if (state.workflowState === "CHECK_AND_FIX") {
        const decision = correctionDecision(state, counters());
        if (decision === "limit") {
          return pause("plan_revision_limit_reached", {
            revisionRounds: counters().revisionRounds,
          });
        }
        if (decision === "stagnation") {
          return pause("plan_revision_not_converging", {
            correctionRounds: counters().correctionRounds,
          });
        }
        const context = lazyOutputContext("CHECK_AND_FIX");
        while (true) {
          const current = pipelineState();
          const correction = current.pendingLazyCorrection;
          const scope = correction ?? correctionScope("CHECK_AND_FIX", current);
          const inspectedFingerprint = current.draftFingerprint;
          try {
            const output = await runRole(
              "planner",
              CHECK_AND_FIX_SCHEMA,
              (
                evidence,
              ) => `${instructions("CHECK_AND_FIX", CHECK_AND_FIX_INSTRUCTIONS)}

${evidence}

Draft fingerprint: ${inspectedFingerprint}
Plan to check and fix:
${pipelineState().draft}

Current blocking evidence:
${findingPrompt(pipelineState())}${lazyCorrectionPrompt(correction)}`,
              {
                checkpoint:
                  correction === null
                    ? "planning"
                    : "lazy-correction:check-and-fix",
                freshSession: correction !== null,
              },
            );
            if (output === null) {
              return currentRun;
            }
            if (pipelineState().draftFingerprint !== inspectedFingerprint) {
              throw workflowError(
                "Plan changed during lazy check/fix.",
                "ERR_INVALID_PLAN_AUTHORING_STATE",
              );
            }
            const result = normalizeLazyOutput(
              (candidate) =>
                normalizeCheckAndFixResult(candidate, current.draft),
              output,
              context,
            );
            if (result.status === "PRODUCT_DECISION_REQUIRED") {
              if (!(await productDecision(result.decision))) {
                return currentRun;
              }
              break;
            }
            const revisionRounds = counters().revisionRounds + 1;
            if (result.status === "CHANGED") {
              await transition(
                {
                  ...pipelineState(),
                  workflowState: "CHECK_AND_FIX",
                  draft: result.plan,
                  draftFingerprint: sha256(result.plan),
                  ...invalidateDraftReview(),
                },
                {
                  nextCounters: { ...counters(), revisionRounds },
                  publicActivity: activity(
                    "planner",
                    "check-and-fix",
                    "changed",
                    `Plan check/fix round ${revisionRounds} changed the draft.`,
                  ),
                },
              );
              break;
            }
            await transition(
              {
                ...pipelineState(),
                workflowState: "CLEAN_CONFIRM",
                ...invalidateDraftReview(),
              },
              {
                nextCounters: { ...counters(), revisionRounds },
                publicActivity: activity(
                  "planner",
                  "check-and-fix",
                  "unchanged",
                  `Plan check/fix round ${revisionRounds} found no change.`,
                ),
              },
            );
            break;
          } catch (cause) {
            const resolution = await handleInvalidLazyOutput(
              cause,
              context,
              scope,
            );
            if (resolution === "retry") {
              continue;
            }
            return currentRun;
          }
        }
        continue;
      }

      if (state.workflowState === "CLEAN_CONFIRM") {
        const context = lazyOutputContext("CLEAN_CONFIRM");
        while (true) {
          const current = pipelineState();
          const correction = current.pendingLazyCorrection;
          const scope = correction ?? correctionScope("CLEAN_CONFIRM", current);
          const inspectedFingerprint = current.draftFingerprint;
          try {
            const output = await runRole(
              "planner",
              CLEAN_CONFIRM_SCHEMA,
              (
                evidence,
              ) => `${instructions("CLEAN_CONFIRM", CLEAN_CONFIRM_INSTRUCTIONS)}

${evidence}

Draft fingerprint: ${inspectedFingerprint}
Exact plan to confirm:
${pipelineState().draft}${lazyCorrectionPrompt(correction)}`,
              {
                checkpoint:
                  correction === null
                    ? "planning"
                    : "lazy-correction:clean-confirm",
                freshSession: correction !== null,
              },
            );
            if (output === null) {
              return currentRun;
            }
            const result = normalizeLazyOutput(
              normalizeCleanConfirmationResult,
              output,
              context,
            );
            if (pipelineState().draftFingerprint !== inspectedFingerprint) {
              throw workflowError(
                "Plan changed during clean confirmation.",
                "ERR_INVALID_PLAN_AUTHORING_STATE",
              );
            }
            if (result.status === "PRODUCT_DECISION_REQUIRED") {
              if (!(await productDecision(result.decision))) {
                return currentRun;
              }
              break;
            }
            if (result.status === "FINDINGS") {
              await registerBlock("findings", { findings: result.findings });
              break;
            }
            await transition(
              {
                ...pipelineState(),
                workflowState: authoringPolicy(current.settings)
                  .independentReview
                  ? "REVIEW"
                  : "VALIDATE",
                findings: [],
                validationIssues: [],
                blockerKind: null,
                reviewApproved: !authoringPolicy(current.settings)
                  .independentReview,
                cleanConfirmationFingerprint: inspectedFingerprint,
                pendingLazyCorrection: null,
                arbiterDirection: null,
              },
              {
                publicActivity: activity(
                  "planner",
                  "clean-confirm",
                  "clean",
                  "Planner clean confirmation accepted for the unchanged draft.",
                ),
              },
            );
            break;
          } catch (cause) {
            const resolution = await handleInvalidLazyOutput(
              cause,
              context,
              scope,
            );
            if (resolution === "retry") {
              continue;
            }
            return currentRun;
          }
        }
        continue;
      }

      if (
        state.workflowState === "REVIEW" ||
        currentRun.pause?.reason === REVIEW_TRANSPORT_PAUSE
      ) {
        const output = await runRole(
          "reviewer",
          REVIEW_SCHEMA,
          (evidence) => `${instructions("REVIEW", REVIEW_INSTRUCTIONS)}

${evidence}

Plan under review:
${pipelineState().draft}${reviewDirectionPrompt(pipelineState())}`,
          { checkpoint: "planning" },
        );
        if (output === null) {
          return currentRun;
        }
        let result;
        try {
          result = normalizeReviewResult(output);
        } catch (cause) {
          return await pauseInvalidReviewOutput(cause, "reviewer");
        }
        if (result.status === "PRODUCT_DECISION_REQUIRED") {
          if (!(await productDecision(result.decision))) {
            return currentRun;
          }
          continue;
        }
        if (result.status === "FINDINGS") {
          await registerBlock("findings", { findings: result.findings });
          continue;
        }
        await transition(approvedReviewState(pipelineState()), {
          publicActivity: activity(
            "reviewer",
            "review",
            "approved",
            "Plan review approved.",
          ),
        });
        continue;
      }

      if (state.workflowState === "REVISE") {
        const decision = correctionDecision(state, counters());
        if (decision === "limit") {
          return pause("plan_revision_limit_reached", {
            revisionRounds: counters().revisionRounds,
          });
        }
        if (decision === "stagnation") {
          return pause("plan_revision_not_converging", {
            correctionRounds: counters().correctionRounds,
          });
        }
        if (decision === "arbitrate") {
          if (!(await arbitrateStagnation())) return currentRun;
          continue;
        }
        const output = await runRole(
          "planner",
          PLANNER_SCHEMA,
          (
            evidence,
          ) => `${instructions("REVISE", FINDING_RESOLUTION_INSTRUCTIONS)}

Treat deterministic validation issues as blocking correction input; do not waive or rewrite the validation rules.

${evidence}

Current plan:
${pipelineState().draft}

Blocking correction input:
${findingPrompt(pipelineState())}`,
          { checkpoint: "planning" },
        );
        if (output === null) {
          return currentRun;
        }
        let result;
        try {
          result = normalizePlannerResult(output);
        } catch (cause) {
          return await pauseInvalidReviewOutput(cause, "planner");
        }
        if (result.status === "PRODUCT_DECISION_REQUIRED") {
          if (!(await productDecision(result.decision))) {
            return currentRun;
          }
          continue;
        }
        const revisionRounds = counters().revisionRounds + 1;
        await transition(
          {
            ...pipelineState(),
            workflowState: draftCheckpoint(pipelineState().settings),
            draft: result.plan,
            draftFingerprint: sha256(result.plan),
            ...invalidateDraftReview(),
          },
          {
            nextCounters: { ...counters(), revisionRounds },
            publicActivity: activity(
              "planner",
              "revision",
              "completed",
              `Plan revision ${revisionRounds} completed.`,
            ),
          },
        );
        continue;
      }

      if (state.workflowState === "VALIDATE") {
        let canonicalPlan;
        try {
          canonicalPlan = canonicalAuthoringPlan(
            state.draft,
            state.settings,
            state.agreedCriteria,
          );
        } catch (cause) {
          if (
            !(cause instanceof CommitPlanValidationError) &&
            !(cause instanceof CustomPlanValidationError)
          ) {
            throw cause;
          }
          await registerBlock("validation", {
            validationIssues: cause.issues.slice(0, MAX_DIAGNOSTIC_ITEMS),
          });
          continue;
        }
        await transition(
          {
            ...state,
            workflowState: "WRITE_PLAN",
            canonicalPlan,
          },
          {
            publicActivity: activity(
              "runner",
              "validation",
              "passed",
              "Selected plan-kind validation passed.",
            ),
          },
        );
        continue;
      }

      if (state.workflowState === "WRITE_PLAN") {
        if ((await readCurrentInputs()) === null) {
          return currentRun;
        }
        await safety.assertUnchanged(state.repositoryBaseline);
        const canonicalPlan = canonicalAuthoringPlan(
          state.draft,
          state.settings,
          state.agreedCriteria,
        );
        if (canonicalPlan !== state.canonicalPlan) {
          throw workflowError(
            "Canonical plan does not match the reviewed draft.",
          );
        }
        const writtenPath = await runtime.writePlan({
          artifactRoot: currentRun.taskPath,
          path: planPath,
          content: canonicalPlan,
        });
        if (writtenPath !== planPath) {
          throw workflowError("Plan writer returned an unexpected path.");
        }
        if ((await readCurrentInputs()) === null) {
          return currentRun;
        }
        await safety.assertUnchanged(state.repositoryBaseline);
        await transition(
          {
            ...state,
            workflowState: "DONE",
            planPath: writtenPath,
          },
          {
            pause: null,
            publicActivity: activity(
              "runner",
              "plan",
              "written",
              "Validated plan written.",
            ),
          },
        );
        return currentRun;
      }

      if (
        ["WAITING_FOR_USER", "DONE", "FAILED"].includes(state.workflowState)
      ) {
        return currentRun;
      }

      throw workflowError(
        `Unsupported workflow state: ${state.workflowState}.`,
      );
    }
  } catch (cause) {
    if (
      dispositionPausePersistence ||
      pipelineState().workflowState === "FAILED" ||
      [
        "ERR_AVAILABILITY_RECOVERY",
        "ERR_INACTIVITY_RECOVERY",
        "ERR_REVIEW_TRANSPORT_BINDING",
      ].includes(cause?.code)
    )
      throw cause;
    if (isOwnershipFailure(cause)) {
      if (
        cause.executionResourceRetained === true &&
        cause.failure?.retry === "terminal" &&
        ![
          "ERR_EXECUTION_PROCESS_ACTIVE",
          "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
        ].includes(cause.code)
      )
        return fail(cause);
      throw cause;
    }
    if (cause?.code === "ERR_PROJECT_CONFIGURATION_CHANGED") {
      throw cause;
    }
    const preflightComplete = pipelineState().preflightComplete;
    const causePath = cause?.path ?? cause?.cause?.path;
    const filesystemDrift =
      INPUT_DRIFT_ERROR_CODES.has(cause?.code) ||
      INPUT_DRIFT_ERROR_CODES.has(cause?.cause?.code);
    const clarificationPathDrift =
      causePath === clarificationPath && filesystemDrift;
    const inputPathDrift =
      filesystemDrift &&
      [
        join(currentRun.taskPath, "task.md"),
        join(currentRun.taskPath, "context.md"),
      ].includes(causePath);
    if (
      ["ERR_READ_ONLY_REPOSITORY_CHANGED", "ERR_WORKSPACE_DRIFT"].includes(
        cause?.code,
      )
    ) {
      return invalidateDependentWork("read_only_mutation", {
        details: { code: cause.code },
        phase: "repository",
        message: "Repository changed during a read-only plan-authoring turn.",
      });
    }
    if (
      preflightComplete &&
      ([
        "ERR_CLARIFICATIONS_CHANGED",
        "ERR_CLARIFICATION_NOT_FOUND",
        "ERR_INVALID_CLARIFICATION",
        "ERR_UNSAFE_CLARIFICATION_PATH",
      ].includes(cause?.code) ||
        clarificationPathDrift)
    ) {
      return invalidateDependentWork("clarifications_changed");
    }
    if (preflightComplete && inputPathDrift) {
      return invalidateDependentWork("input_changed");
    }
    if (
      pipelineState().pendingClarificationAppend !== null &&
      ["ERR_CLARIFICATION_READ", "ERR_CLARIFICATION_WRITE"].includes(
        cause?.code,
      )
    ) {
      return pause("clarification_append_interrupted", { code: cause.code });
    }
    if (
      clarificationAppendInProgress ||
      pipelineState().pendingClarificationAppend !== null
    )
      throw cause;
    if (cause?.recoverable === true) {
      const code =
        typeof cause.code === "string" && /^[A-Z0-9_]{1,64}$/u.test(cause.code)
          ? cause.code
          : "ERR_BACKEND_UNAVAILABLE";
      const current = pipelineState();
      const restoreLazySourceFork =
        failedSourceForkLaunchRecovery &&
        current.settings.mode === "lazy" &&
        currentRun.sessionLineage.source !== null &&
        current.lazySourceForkConsumed &&
        currentRun.sessionLineage.children.length === 0;
      return pause(
        "backend_unavailable",
        {
          code,
          resumeState: current.workflowState,
          ...(cause.launchRecovery === undefined
            ? {}
            : { launchRecovery: cause.launchRecovery }),
        },
        restoreLazySourceFork ? { lazySourceForkConsumed: false } : {},
      );
    }
    return fail(cause);
  }
}

function isOwnershipFailure(cause) {
  return (
    cause?.executionResourceRetained === true ||
    [
      "ERR_EXECUTION_PROCESS_ACTIVE",
      "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
      "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
      "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
    ].includes(cause?.code)
  );
}
