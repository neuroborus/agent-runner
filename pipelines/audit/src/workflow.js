import { join } from "node:path";

import { recheckRole } from "./cycles.js";
import {
  CORRECTION_STATES,
  createCorrectionFeedback,
} from "./correction-feedback.js";
import {
  acceptDiscovery,
  assertAudit,
  assertAuditResultSize,
  AuditWorkflowError,
  emptyReport,
  fingerprint,
  finishPass,
  MAX_CLARIFICATION_ROUNDS,
  normalizeClarification,
  sessionContextKey,
} from "./discovery-contract.js";
import {
  AUDIT_INSTRUCTIONS,
  CLARIFICATION_INSTRUCTIONS,
  COMBINED_INSTRUCTIONS,
  CORRECTION_INSTRUCTIONS,
  DISCOVERY_INSTRUCTIONS,
  OUTPUT_RECOVERY_INSTRUCTIONS,
  RECHECK_INSTRUCTIONS,
} from "./prompts.js";
import {
  auditCheckpoint,
  createOutputRecovery,
  reserveOutputRecovery,
} from "./output-recovery.js";
import { publicationContent, reportPaths } from "./publication-contract.js";
import {
  CLARIFICATION_SCHEMA,
  DISCOVERY_SCHEMA,
  RECHECK_SCHEMA,
} from "./schemas.js";
import {
  acceptRecheck,
  assertAuditRun,
  AUDIT_RACE_ADAPTER_CHECKPOINTS,
  AUDIT_SNAPSHOT_RACE_CODE,
  finishRecheck,
  reserveRecheck,
} from "./verification-contract.js";

const STRUCTURED_OUTPUT_FAILURE_CLASS = "structured-output";

function raceFailureMessage({ auditSnapshotRace: race }) {
  return race === undefined
    ? `Audit failed: ${AUDIT_SNAPSHOT_RACE_CODE}.`
    : `Audit failed: ${AUDIT_SNAPSHOT_RACE_CODE} (guard ${race.guard}, checkpoint ${race.checkpoint}, workspace guard ${race.workspaceGuard ?? "unavailable"}, scope ${race.scopes?.join(",") ?? "unavailable"}).`;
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

/** Discovery and finding verification; public completion is owned by runAudit. */
export async function runAuditDiscovery({
  run,
  runtime,
  operatorStop = false,
}) {
  assertAuditRun(run);
  let current = run;
  const state = () => current.pipelineState;
  const transcript = {
    artifactRoot: run.taskPath,
    transcriptPath: join(run.taskPath, "clarifications.md"),
  };
  const save = async (pipelineState, patch = {}, options = {}) => {
    current = await runtime.transition({ pipelineState, ...patch }, options);
    assertAuditRun(current);
  };
  const pausePatch = (
    reason,
    resumeState = state().workflowState,
    details = {},
    settled = {},
  ) => ({
    pipelineState: {
      ...state(),
      ...settled,
      workflowState: "WAITING_FOR_USER",
    },
    pause: { reason, resumeState, ...details },
  });
  const pause = async (...args) => {
    const { pipelineState, pause: next } = pausePatch(...args);
    // A labeled race stop is validated in the same write that settles it.
    await save(
      pipelineState,
      { pause: next },
      Object.hasOwn(next, "auditSnapshotRace")
        ? { validate: assertAuditRun }
        : {},
    );
    return current;
  };
  // Workspace evidence is path-free; other causes keep code-less pauses.
  function baselineRace(cause, checkpoint) {
    if (cause?.code !== AUDIT_SNAPSHOT_RACE_CODE) return null;
    const detail = runtime.workspace.snapshotRace?.describe(cause) ?? null;
    return {
      code: AUDIT_SNAPSHOT_RACE_CODE,
      auditSnapshotRace: {
        guard: "audit-workflow",
        checkpoint,
        ...(detail?.workspaceGuard === undefined
          ? {}
          : { workspaceGuard: detail.workspaceGuard }),
        ...(detail?.scopes === undefined ? {} : { scopes: detail.scopes }),
      },
    };
  }
  async function rejectResult(phase, cause) {
    const recovery = state().outputRecovery;
    // A rejected identity without an acknowledged replacement must not expose
    // the retired child again on the next ordinary correction reservation.
    const unlaunched =
      recovery !== null &&
      current.sessionLineage.children.length === recovery.retiredChildren;
    const pipelineState =
      phase === "recheck"
        ? finishRecheck(state(), "invalid")
        : phase === "discovery"
          ? finishPass(state(), "invalid")
          : state();
    await save(
      {
        ...pipelineState,
        workflowState: "WAITING_FOR_USER",
        outputRecovery: unlaunched ? recovery : null,
        correctionFeedback: createCorrectionFeedback(
          current,
          phase,
          cause?.diagnostics,
        ),
      },
      {
        pause: {
          reason: phase === "recheck" ? "invalid_recheck" : "invalid_discovery",
          resumeState: CORRECTION_STATES[phase],
        },
      },
    );
    return current;
  }
  // Write-free input check: returns the inputs or the pause to persist.
  async function readInputState({ allowPendingAppend = false } = {}) {
    const inputs = await runtime.readInputs({ taskPath: run.taskPath });
    let clarification;
    try {
      clarification =
        await runtime.clarifications.inspectTranscript(transcript);
    } catch (cause) {
      if (state().pendingClarificationAppend === null) throw cause;
      if (cause?.code === "ERR_CLARIFICATION_READ")
        return {
          pause: [
            "clarification_append_interrupted",
            "CLARIFY",
            { code: cause.code },
          ],
        };
      if (
        [
          "ERR_CLARIFICATION_NOT_FOUND",
          "ERR_UNSAFE_CLARIFICATION_PATH",
          "ERR_INVALID_CLARIFICATION",
        ].includes(cause?.code)
      )
        return { pause: ["input_changed", "CLARIFY"] };
      throw cause;
    }
    const hashes = {
      task: inputs.task.hash,
      context: inputs.context?.hash ?? null,
      clarifications: clarification.hash,
    };
    if (
      current.hashes.task !== undefined &&
      Object.keys(hashes).some(
        (key) =>
          current.hashes[key] !== hashes[key] &&
          !(
            key === "clarifications" &&
            allowPendingAppend &&
            state().pendingClarificationAppend !== null &&
            hashes[key] === state().pendingClarificationAppend.resultHash
          ),
      )
    )
      return { pause: ["input_changed"] };
    return { inputs, clarification, hashes };
  }
  async function inspectInputs(options) {
    const result = await readInputState(options);
    if (result.pause === undefined) return result;
    await pause(...result.pause);
    return null;
  }
  async function prepareEdit(
    action,
    reason,
    {
      expectedHash = current.hashes.clarifications,
      round = state().clarificationRounds,
      settled = {},
      inputRequest = action === "proactive-clarification"
        ? {
            kind: "clarification",
            questions: [],
            rationale: "Optional task clarification before agent work begins.",
          }
        : undefined,
    } = {},
  ) {
    return runtime.clarifications.prepareEdit({
      ...transcript,
      expectedHash,
      action,
      suspendedState: "CLARIFY",
      persistPendingEdit: async (authorization) =>
        save(
          {
            ...state(),
            ...settled,
            workflowState: "WAITING_FOR_USER",
            clarificationRounds: round,
            pendingEdit: authorization,
          },
          {
            hashes: { ...current.hashes, clarifications: expectedHash },
            pause: {
              reason,
              resumeState: "CLARIFY",
              authorizationId: authorization.id,
              ...(inputRequest === undefined
                ? {}
                : {
                    inputRequest: {
                      ...inputRequest,
                      id: authorization.id,
                      artifactPath: authorization.transcriptPath,
                    },
                  }),
            },
          },
        ),
    });
  }
  async function consumeEdit(result) {
    assertAudit(
      result.authorizationId === state().pendingEdit.id,
      "Audit edit authorization changed.",
    );
    if (!result.changed && result.action !== "proactive-clarification") {
      // Unanswered material questions retain their round and receive a new one-shot window.
      await prepareEdit(result.action, current.pause.reason, {
        expectedHash: result.hash,
        inputRequest: current.pause.inputRequest,
      });
      return;
    }
    await save(
      {
        ...state(),
        workflowState: "CLARIFY",
        pendingEdit: null,
        proactiveClarificationComplete:
          result.action === "proactive-clarification"
            ? true
            : state().proactiveClarificationComplete,
      },
      {
        hashes: { ...current.hashes, clarifications: result.hash },
        pause: null,
      },
    );
  }
  async function requestEdit(action, reason, options) {
    const authorization = await prepareEdit(action, reason, options);
    const result = await runtime.clarifications.openEditor(authorization, {
      consumePendingEdit: consumeEdit,
    });
    return result.status !== "WAITING_FOR_USER" && state().pendingEdit === null;
  }
  async function appendQuestions(questions) {
    // The same guards precede initial mutation and cold replay. A stop only
    // inspects this proof; it cannot consume intent or create an edit window.
    try {
      await runtime.workspace.assertUnchanged(state().repositoryBaseline);
    } catch {
      await pause("workspace_changed", "CLARIFY");
      return false;
    }
    if ((await inspectInputs({ allowPendingAppend: true })) === null)
      return false;
    const pending = state().pendingClarificationAppend;
    const intent = pending ?? {
      kind: "questions",
      questions,
      round: state().clarificationRounds + 1,
      expectedHash: current.hashes.clarifications,
      checkpoint: {
        workflowState: "CLARIFY",
        contextKey: sessionContextKey(current, "clarify"),
        snapshotFingerprint: state().repositoryBaseline.contentFingerprint,
        settlementFingerprint: fingerprint({
          correctionFeedback: state().correctionFeedback,
          outputRecovery: state().outputRecovery,
        }),
      },
    };
    try {
      const appended = await runtime.clarifications.appendQuestionRound({
        ...transcript,
        expectedHash: intent.expectedHash,
        ...(pending === null ? {} : { resultHash: intent.resultHash }),
        round: intent.round,
        questions: intent.questions,
        persistAppend: async ({ expectedHash, hash }) => {
          assertAudit(
            expectedHash === intent.expectedHash,
            "Audit append prior hash changed.",
          );
          if (pending !== null) {
            assertAudit(
              hash === pending.resultHash,
              "Audit append result hash changed.",
            );
            return;
          }
          await save({
            ...state(),
            pendingClarificationAppend: { ...intent, resultHash: hash },
          });
        },
      });
      if (appended.hash !== state().pendingClarificationAppend?.resultHash) {
        await pause("input_changed", "CLARIFY");
        return false;
      }
      try {
        await runtime.workspace.assertUnchanged(state().repositoryBaseline);
      } catch {
        await pause("workspace_changed", "CLARIFY");
        return false;
      }
      const readback = await inspectInputs({ allowPendingAppend: true });
      if (readback === null) return false;
      if (readback.clarification.hash !== appended.hash) {
        await pause("input_changed", "CLARIFY");
        return false;
      }
      return await requestEdit(
        "clarification-answers",
        "clarification_answers_required",
        {
          expectedHash: appended.hash,
          round: intent.round,
          settled: {
            correctionFeedback: null,
            outputRecovery: null,
            pendingClarificationAppend: null,
          },
          inputRequest: {
            kind: "clarification",
            questions: intent.questions.map((question, index) => ({
              id: `q${index + 1}`,
              question: question.question,
              options: [],
              rationale: question.whyItMatters,
            })),
            rationale: "Answer every material clarification question.",
          },
        },
      );
    } catch (cause) {
      if (
        (cause?.code === "ERR_CLARIFICATIONS_CHANGED" &&
          state().pendingEdit === null) ||
        (state().pendingClarificationAppend !== null &&
          [
            "ERR_CLARIFICATION_NOT_FOUND",
            "ERR_UNSAFE_CLARIFICATION_PATH",
            "ERR_INVALID_CLARIFICATION",
          ].includes(cause?.code))
      ) {
        await pause("input_changed", "CLARIFY");
        return false;
      }
      if (
        state().pendingClarificationAppend !== null &&
        ["ERR_CLARIFICATION_READ", "ERR_CLARIFICATION_WRITE"].includes(
          cause?.code,
        )
      ) {
        await pause("clarification_append_interrupted", "CLARIFY", {
          code: cause.code,
        });
        return false;
      }
      throw cause;
    }
  }
  const retry = Symbol("retry");
  const nextPassNumber = (history) =>
    history.length + (history.at(-1)?.outcome === "running" ? 0 : 1);

  async function probePausedPass(stage) {
    const stateAtPause = state();
    const { history, recheckHistory, settings } = stateAtPause;
    if (stage === "VERIFY_FINDINGS") {
      const number = nextPassNumber(recheckHistory);
      if (number <= settings.maxFindingRecheckPasses) {
        const role = recheckRole(stateAtPause, number);
        await runtime.adapters[role]?.probe?.();
      }
    } else if (
      stage === "DISCOVER" &&
      nextPassNumber(history) <= settings.maxDiscoveryPasses
    ) {
      await runtime.adapters.auditor.probe?.();
    }
  }

  async function turn(phase, evidence, role = "auditor") {
    for (;;) {
      const result = await attempt(phase, evidence, role);
      if (result !== retry) return result;
    }
  }
  async function attempt(phase, evidence, role) {
    const recheck = phase === "recheck";
    const resumeState = CORRECTION_STATES[phase];
    // A clarification turn without output recovery holds no reservation.
    const unreserved = () =>
      phase === "clarify" && state().outputRecovery === null;
    const reservedState = (outcome) => ({
      ...(recheck
        ? finishRecheck(state(), outcome)
        : phase === "discovery"
          ? finishPass(state(), outcome)
          : state()),
      outputRecovery: null,
    });
    // Exactly what an interrupted reservation saves, for a combined write.
    const settlement = () =>
      unreserved() ? state() : reservedState("interrupted");
    const finishReserved = async (outcome) => {
      if (unreserved()) return;
      await save(reservedState(outcome));
    };
    try {
      await runtime.workspace.assertUnchanged(state().repositoryBaseline);
    } catch (cause) {
      const race = baselineRace(cause, "audit-pre-turn-baseline");
      if (race !== null)
        return {
          failure: "workspace_changed",
          details: race,
          ...(current.modelCatalogResume == null
            ? { settled: settlement() }
            : {}),
        };
      if (current.modelCatalogResume == null) {
        await finishReserved("interrupted");
      }
      return { failure: "workspace_changed" };
    }
    const lazy = state().settings.mode === "lazy";
    const combined = state().settings.mode === "combined";
    const { contextKey: key, number } = auditCheckpoint(current, phase);
    const checkpoint = `audit:${phase}:read-only:${number}`;
    const catalogCheckpoint = `${phase}:read-only:${number}`;
    const repository = state().repositoryBaseline;
    const catalogResume = runtime.catalogRetry?.claimResume(
      role,
      catalogCheckpoint,
    );
    try {
      if (
        current.availabilityRetry != null &&
        runtime.availability !== undefined
      ) {
        current = await runtime.availability.before({
          role,
          checkpoint,
          repository,
        });
      }
      if (runtime.inactivity !== undefined) {
        current = await runtime.inactivity.before({
          role,
          checkpoint,
          repository,
          continueEpisode: catalogResume,
        });
      }
    } catch (cause) {
      if (cause?.recoverable !== true) throw cause;
      return {
        failure: "backend_unavailable",
        details: { code: safeCode(cause) },
      };
    }
    const recovery = state().outputRecovery;
    const previous = current.sessionLineage.children
      .slice(recovery?.retiredChildren ?? 0)
      .reverse()
      .find((child) => child.role === role && child.contextKey === key);
    const source = current.sessionLineage.source;
    const reconstructing = current.inactivityRecovery != null;
    const session =
      !reconstructing && previous
        ? { mode: "continue", id: previous.sessionId }
        : !reconstructing &&
            !catalogResume &&
            recovery === null &&
            state().sourceForkRecovery !== key &&
            source !== null &&
            (!lazy || !state().sourceForkConsumed) &&
            (!combined || !state().sourceForkContexts.includes(key))
          ? { mode: "fork", id: source }
          : undefined;
    const activeTurn = { role, phase };
    current = await runtime.startAgentTurn(activeTurn, {
      ...(catalogResume ? { catalogCheckpoint } : {}),
      pipelineState: {
        ...state(),
        sourceForkConsumed:
          state().sourceForkConsumed || (lazy && session?.mode === "fork"),
        sourceForkRecovery:
          session?.mode === "fork" ? key : state().sourceForkRecovery,
        sourceForkContexts:
          combined && session?.mode === "fork"
            ? [...state().sourceForkContexts, key]
            : state().sourceForkContexts,
      },
    });
    const feedback = state().correctionFeedback;
    const correcting = feedback?.phase === phase;
    const sourceSelection = {
      sourceScope: state().settings.sourceScope ?? "directory",
      excludePaths: state().settings.excludePaths ?? [],
      fingerprint: current.workspace?.sourceSelection?.fingerprint ?? null,
    };
    const recoveryEvidence =
      recovery === null
        ? {}
        : {
            outputRecovery: {
              phase,
              number,
              contextKey: key,
              discoveryHistory: state().history,
              recheckHistory: state().recheckHistory,
              acceptedBatches: state().acceptedBatches.map(
                ({ batch, recheckPass }) => ({
                  recheckPass,
                  batchFingerprint: fingerprint(batch),
                  entries: batch.entries.map(
                    ({ finding, version, sourcePass }) => ({
                      id: finding.id,
                      version,
                      sourcePass,
                    }),
                  ),
                  dispositions: batch.dispositions,
                }),
              ),
            },
          };
    const prompt = `${AUDIT_INSTRUCTIONS}\n\n${phase === "clarify" ? CLARIFICATION_INSTRUCTIONS : recheck ? RECHECK_INSTRUCTIONS : DISCOVERY_INSTRUCTIONS}${combined ? `\n\n${COMBINED_INSTRUCTIONS}` : ""}${correcting ? `\n\n${CORRECTION_INSTRUCTIONS}` : ""}${recovery === null ? "" : `\n\n${OUTPUT_RECOVERY_INSTRUCTIONS}`}\n\n${JSON.stringify({ ...evidence, sourceSelection, ...recoveryEvidence, ...(correcting ? { correctionFeedback: feedback } : {}) })}`;
    const configuration = current.roles[role];
    let response;
    let agentError;
    const acknowledgedSessions = new Set();
    try {
      response = await runtime.adapters[role].run({
        onSessionCreated: async (sessionId) => {
          if (
            sessionId === source ||
            sessionId === previous?.sessionId ||
            current.sessionLineage.children.some(
              (child) => child.sessionId === sessionId,
            )
          )
            throw new Error("Audit created child session identity is invalid.");
          current = await runtime.recordChildSession({
            role,
            sessionId,
            contextKey: key,
          });
          acknowledgedSessions.add(sessionId);
        },
        access: "read-only",
        cwd: current.projectPath,
        prompt,
        recoveryPrompt: prompt,
        schema:
          phase === "clarify"
            ? CLARIFICATION_SCHEMA
            : recheck
              ? RECHECK_SCHEMA
              : DISCOVERY_SCHEMA,
        ...Object.fromEntries(
          ["profile", "model", "contextSize", "effort"].flatMap((key) =>
            typeof configuration[key] === "string" &&
            configuration[key] !== "current"
              ? [[key, configuration[key]]]
              : [],
          ),
        ),
        ...(session ? { session } : {}),
      });
    } catch (cause) {
      if (isOwnershipFailure(cause)) throw cause;
      agentError = cause;
    }
    try {
      await runtime.workspace.assertUnchanged(state().repositoryBaseline);
    } catch (cause) {
      if (isOwnershipFailure(cause)) throw cause;
      const race = baselineRace(cause, "audit-post-turn-baseline");
      if (race !== null) {
        current = await runtime.finishAgentTurn(activeTurn, {
          repositoryReconciled: false,
          patch: pausePatch(
            "workspace_changed",
            resumeState,
            race,
            settlement(),
          ),
        });
        return { paused: true };
      }
      current = await runtime.finishAgentTurn(activeTurn, {
        repositoryReconciled: false,
      });
      await finishReserved("interrupted");
      return { failure: "workspace_changed" };
    }
    // A wrapper race replaced the response or error. Settle it with the turn,
    // accepting nothing; verified input drift keeps its own pause.
    if (
      agentError?.code === AUDIT_SNAPSHOT_RACE_CODE &&
      agentError.failureClass !== STRUCTURED_OUTPUT_FAILURE_CLASS &&
      !runtime.inactivity?.eligible(agentError) &&
      !runtime.availability?.eligible(agentError) &&
      agentError.recoverable !== true
    ) {
      let inputState = null;
      try {
        inputState = await readInputState();
      } catch (cause) {
        if (isOwnershipFailure(cause)) throw cause;
      }
      if (inputState?.pause !== undefined) {
        current = await runtime.finishAgentTurn(activeTurn, {
          repositoryReconciled: false,
          patch: pausePatch(...inputState.pause),
        });
        return { paused: true };
      }
      const detail = runtime.workspace.snapshotRace?.describe(agentError);
      const labels = detail?.snapshotRace;
      const failure = {
        reason: "internal_failure",
        code: AUDIT_SNAPSHOT_RACE_CODE,
        ...(labels?.guard === "runner-adapter" &&
        AUDIT_RACE_ADAPTER_CHECKPOINTS.includes(labels.checkpoint)
          ? {
              auditSnapshotRace: {
                ...labels,
                ...Object.fromEntries(
                  ["workspaceGuard", "scopes", "turnResult"]
                    .filter((field) => Object.hasOwn(detail, field))
                    .map((field) => [field, detail[field]]),
                ),
              },
            }
          : {}),
      };
      current = await runtime.finishAgentTurn(activeTurn, {
        repositoryReconciled: false,
        patch: {
          pipelineState: { ...settlement(), workflowState: "FAILED" },
          pause: failure,
        },
        activity: {
          actor: "runner",
          phase: "audit",
          kind: "failed",
          message: raceFailureMessage(failure),
        },
      });
      throw agentError;
    }
    if ((await inspectInputs()) === null) {
      current = await runtime.finishAgentTurn(activeTurn, {
        repositoryReconciled: false,
      });
      return { paused: true };
    }
    if (agentError !== undefined) {
      if (runtime.catalogRetry?.eligible(agentError)) {
        await save(
          { ...state(), workflowState: "WAITING_FOR_USER" },
          {
            activeTurn: null,
            pause: {
              reason: "backend_unavailable",
              resumeState,
              ...runtime.catalogRetry.details(role, catalogCheckpoint),
            },
          },
        );
        return { paused: true };
      }
      const exhausted = runtime.outputExhaustion?.eligible(agentError) === true;
      const authentication =
        runtime.authentication?.eligible(agentError) === true;
      if (exhausted || authentication) {
        const policy = exhausted
          ? runtime.outputExhaustion
          : runtime.authentication;
        // Authentication can restore only a proven unused fork. Exhaustion
        // always reconstructs without another source fork at this checkpoint.
        const noForkEffect =
          !exhausted &&
          acknowledgedSessions.size === 0 &&
          session?.mode === "fork" &&
          !policy.hasPossibleEffect(agentError);
        await save(
          {
            ...state(),
            workflowState: "WAITING_FOR_USER",
            outputRecovery: exhausted
              ? createOutputRecovery(current, phase)
              : state().outputRecovery,
            sourceForkConsumed:
              noForkEffect && lazy ? false : state().sourceForkConsumed,
            sourceForkRecovery:
              acknowledgedSessions.size > 0 || noForkEffect
                ? null
                : state().sourceForkRecovery,
            sourceForkContexts: noForkEffect
              ? state().sourceForkContexts.filter((context) => context !== key)
              : state().sourceForkContexts,
          },
          {
            activeTurn: null,
            pause: {
              reason: exhausted
                ? "output_exhausted"
                : "authentication_required",
              code: exhausted
                ? "ERR_OUTPUT_EXHAUSTED"
                : "ERR_AUTHENTICATION_REQUIRED",
              resumeState,
              ...(exhausted ? { role, checkpoint } : {}),
            },
          },
        );
        return { paused: true };
      }
      current = await runtime.finishAgentTurn(activeTurn);
      if (agentError.failureClass === STRUCTURED_OUTPUT_FAILURE_CLASS) {
        await rejectResult(phase);
        return { paused: true };
      }
      if (
        runtime.inactivity?.eligible(agentError) &&
        (await runtime.inactivity.retry({ repository }))
      )
        return retry;
      if (runtime.availability?.eligible(agentError)) {
        current = await runtime.availability.schedule({
          cause: agentError,
          role,
          checkpoint,
          repository,
        });
        return retry;
      }
      if (agentError.recoverable === true) {
        if (
          acknowledgedSessions.size === 0 &&
          session?.mode === "fork" &&
          ["spawn", "initialize"].includes(
            agentError.launchRecovery?.checkpoint,
          )
        ) {
          await save({
            ...state(),
            sourceForkConsumed: lazy ? false : state().sourceForkConsumed,
            sourceForkRecovery: null,
            sourceForkContexts: state().sourceForkContexts.filter(
              (context) => context !== key,
            ),
          });
        }
        return {
          failure: "backend_unavailable",
          details: { code: safeCode(agentError) },
        };
      }
      await finishReserved("interrupted");
      const code = safeCode(agentError);
      const diagnosticClass = agentError.diagnosticClass;
      await save(
        { ...state(), workflowState: "FAILED" },
        {
          pause: {
            reason: "internal_failure",
            code,
            ...(diagnosticClass === undefined ? {} : { diagnosticClass }),
          },
        },
        {
          activity: {
            actor: "runner",
            phase: "audit",
            kind: "failed",
            message:
              diagnosticClass === undefined
                ? `Audit failed: ${code}.`
                : `Audit failed: ${code} (${diagnosticClass}).`,
          },
        },
      );
      throw agentError;
    }
    if (
      typeof response?.sessionId !== "string" ||
      response.sessionId.trim().length === 0 ||
      response.sessionId.length > 1024 ||
      /[\0\p{Cc}\p{Zl}\p{Zp}]/u.test(response.sessionId) ||
      response.sessionId === source ||
      (!acknowledgedSessions.has(response.sessionId) &&
        response.sessionId !== previous?.sessionId &&
        current.sessionLineage.children.some(
          (child) => child.sessionId === response.sessionId,
        ))
    ) {
      current = await runtime.finishAgentTurn(activeTurn);
      await rejectResult(phase);
      return { paused: true };
    }
    if (
      !acknowledgedSessions.has(response.sessionId) &&
      response.sessionId !== previous?.sessionId
    ) {
      current = await runtime.recordChildSession({
        role,
        sessionId: response.sessionId,
        contextKey: key,
      });
    }
    if (state().sourceForkRecovery === key)
      await save({ ...state(), sourceForkRecovery: null });
    current = await runtime.finishAgentTurn(activeTurn);
    try {
      assertAuditResultSize(response.structured);
    } catch (cause) {
      if (!(cause instanceof AuditWorkflowError)) throw cause;
      await rejectResult(phase, cause);
      return { paused: true };
    }
    return { output: response.structured };
  }

  function assertUpdateSize(pipelineState) {
    assertAudit(
      Buffer.byteLength(JSON.stringify({ ...current, pipelineState })) <=
        32 * 1024 * 1024,
      "Audit result exceeds the enclosing persistent run limit.",
    );
    // Markdown escaping can exceed the publisher's bound even when JSON fits.
    publicationContent(pipelineState);
  }

  function safeCode(cause) {
    return typeof cause?.code === "string" &&
      /^[A-Z0-9_]{1,64}$/u.test(cause.code)
      ? cause.code
      : "ERR_AUDIT_PROVIDER_FAILED";
  }

  if (["FAILED", "CANCELED"].includes(state().workflowState)) return current;

  if (
    state().pendingClarificationAppend !== null &&
    [
      "input_changed",
      "workspace_changed",
      "project_configuration_changed",
    ].includes(current.pause?.reason)
  )
    return current;
  if (operatorStop) {
    if (state().repositoryBaseline !== null) {
      try {
        await runtime.workspace.assertUnchanged(state().repositoryBaseline);
      } catch {
        return pause("workspace_changed");
      }
      if (state().pendingEdit === null)
        await inspectInputs({ allowPendingAppend: true });
    }
    return current;
  }
  if (state().pendingClarificationAppend !== null) {
    if (!(await appendQuestions())) return current;
  }
  if (state().pendingEdit !== null) {
    // An edit window authorizes only the transcript, never changed task inputs or sources.
    try {
      await runtime.workspace.assertUnchanged(state().repositoryBaseline);
    } catch {
      return pause("workspace_changed");
    }
    const inputs = await runtime.readInputs({ taskPath: run.taskPath });
    if (
      inputs.task.hash !== current.hashes.task ||
      (inputs.context?.hash ?? null) !== current.hashes.context
    ) {
      return pause("input_changed");
    }
    if (["workspace_changed", "input_changed"].includes(current.pause?.reason))
      return current;
    await runtime.clarifications.acceptEdit(state().pendingEdit, {
      consumePendingEdit: consumeEdit,
    });
    if (state().pendingEdit !== null) return current;
  } else if (state().workflowState === "WAITING_FOR_USER") {
    if (
      ![
        "audit_scope_blocked",
        "discovery_interrupted",
        "invalid_discovery",
        "discovery_incomplete",
        "invalid_recheck",
        "recheck_incomplete",
        "authentication_required",
        "output_exhausted",
        "backend_unavailable",
      ].includes(current.pause?.reason)
    )
      return current;
    // Keep the existing pause and any retry evidence until the role can run.
    await probePausedPass(current.pause.resumeState);
    await save(
      { ...state(), workflowState: current.pause.resumeState },
      { pause: null },
    );
  }
  if (state().repositoryBaseline === null) {
    const clarification =
      await runtime.clarifications.ensureTranscript(transcript);
    const inputs = await runtime.readInputs({ taskPath: run.taskPath });
    await save(
      {
        ...state(),
        repositoryBaseline: await runtime.workspace.baseline({
          allowedPaths: [
            transcript.transcriptPath,
            ...reportPaths(run.taskPath),
          ],
        }),
      },
      {
        hashes: {
          ...current.hashes,
          task: inputs.task.hash,
          context: inputs.context?.hash ?? null,
          clarifications: clarification.hash,
        },
      },
    );
  }
  try {
    await runtime.workspace.assertUnchanged(state().repositoryBaseline);
  } catch {
    return pause("workspace_changed");
  }
  if ((await inspectInputs()) === null) return current;
  const recovering =
    state().outputRecovery !== null ||
    current.modelCatalogResume != null ||
    current.inactivityRecovery != null ||
    current.availabilityRetry != null ||
    [
      "authentication_required",
      "output_exhausted",
      "backend_unavailable",
    ].includes(run.pause?.reason);
  if (state().history.at(-1)?.outcome === "running" && !recovering) {
    await save(finishPass(state(), "interrupted"));
  }
  if (state().recheckHistory.at(-1)?.outcome === "running" && !recovering) {
    await save(finishRecheck(state(), "interrupted"));
  }
  if (current.activeTurn !== null && !recovering)
    current = await runtime.finishAgentTurn(current.activeTurn, {
      repositoryReconciled: false,
    });

  while (state().workflowState === "CLARIFY") {
    if (
      state().proactiveClarification &&
      !state().proactiveClarificationComplete
    ) {
      if (
        !(await requestEdit(
          "proactive-clarification",
          "proactive_clarification",
        ))
      )
        return current;
    }
    const evidence = await inspectInputs();
    if (evidence === null) return current;
    await runtime.adapters.auditor.probe?.();
    const result = await turn("clarify", {
      task: evidence.inputs.task.content,
      context: evidence.inputs.context?.content ?? "",
      clarifications: evidence.clarification.content,
    });
    if (result.paused) return current;
    if (result.failure)
      return pause(result.failure, "CLARIFY", result.details, result.settled);
    if ((await inspectInputs()) === null) return current;
    let output;
    try {
      output = normalizeClarification(result.output);
    } catch (cause) {
      if (
        !(cause instanceof AuditWorkflowError) &&
        cause?.code !== "ERR_INVALID_AUDIT_REPORT"
      )
        throw cause;
      return rejectResult("clarify", cause);
    }
    const settled = { correctionFeedback: null, outputRecovery: null };
    if (output.status === "READY") {
      const inputs = output.inputs;
      const frozen = await runtime.clarifications.freezeTranscript({
        ...transcript,
        expectedHash: current.hashes.clarifications,
      });
      const report = emptyReport(inputs, {
        fingerprint: state().repositoryBaseline.contentFingerprint,
        description: "Inspected audit workspace",
      });
      await save({
        ...state(),
        ...settled,
        workflowState: "DISCOVER",
        inputs,
        clarificationHash: frozen.hash,
        inputsFingerprint: fingerprint({
          inputs,
          clarificationHash: frozen.hash,
        }),
        report,
        reportFingerprint: fingerprint(report),
      });
      break;
    }
    if (output.status === "BLOCKED") {
      return pause(
        "audit_scope_blocked",
        "CLARIFY",
        { explanation: output.reason },
        settled,
      );
    }
    if (state().clarificationRounds >= MAX_CLARIFICATION_ROUNDS)
      return pause("clarification_limit_reached", "CLARIFY", {}, settled);
    if (!(await appendQuestions(output.questions))) return current;
  }

  while (["DISCOVER", "VERIFY_FINDINGS"].includes(state().workflowState)) {
    if (state().workflowState === "VERIFY_FINDINGS") {
      const history = state().recheckHistory;
      const reserved = history.at(-1)?.outcome === "running";
      const role = recheckRole(state(), nextPassNumber(history));
      if (role === "reviewer" && current.roles.reviewer === undefined)
        return pause("audit_reviewer_required", "VERIFY_FINDINGS", {
          code: "ERR_AUDIT_REVIEWER_REQUIRED",
          explanation:
            "This run has no frozen finding Reviewer. Start a new independent audit run to verify findings.",
        });
      if (
        !reserved &&
        history.length >= state().settings.maxFindingRecheckPasses
      )
        return pause("finding_recheck_limit_reached");
      const evidence = await inspectInputs();
      if (evidence === null) return current;
      // Publication recovery has already run. Prove the selected role's
      // capability before charging a pass or journaling a turn.
      await runtime.adapters[role].probe?.();
      if (!reserved)
        await save(reserveOutputRecovery(current, reserveRecheck(current)));
      const recheckEvidence = {
        task: evidence.inputs.task.content,
        context: evidence.inputs.context?.content ?? "",
        clarifications: evidence.clarification.content,
        inputs: state().inputs,
        inputsFingerprint: state().inputsFingerprint,
        clarificationHash: state().clarificationHash,
        report: {
          limitations: state().report.limitations,
          hypotheses: state().report.hypotheses,
        },
        batch: state().pendingBatch,
        batchFingerprint: fingerprint(state().pendingBatch),
        accumulatedFindings: state().ledger,
        priorDecisions: state().recheckHistory.filter(({ outcome }) =>
          ["corrected", "clean"].includes(outcome),
        ),
      };
      const result = await turn("recheck", recheckEvidence, role);
      if (result.paused) return current;
      if (result.failure)
        return pause(
          result.failure,
          "VERIFY_FINDINGS",
          result.details,
          result.settled,
        );
      let accepted;
      try {
        accepted = {
          ...acceptRecheck(state(), result.output),
          correctionFeedback: null,
          outputRecovery: null,
        };
        assertUpdateSize(accepted);
      } catch (cause) {
        if (
          !(cause instanceof AuditWorkflowError) &&
          cause?.code !== "ERR_INVALID_AUDIT_REPORT"
        )
          throw cause;
        return rejectResult("recheck", cause);
      }
      await save(accepted);
      if (state().recheckHistory.at(-1).outcome === "incomplete")
        return pause("recheck_incomplete", "VERIFY_FINDINGS");
      continue;
    }
    const reserved = state().history.at(-1)?.outcome === "running";
    if (
      !reserved &&
      state().history.length >= state().settings.maxDiscoveryPasses
    )
      return pause("discovery_limit_reached");
    const evidence = await inspectInputs();
    if (evidence === null) return current;
    await runtime.adapters.auditor.probe?.();
    const number = state().history.length + 1;
    const contextKey = sessionContextKey(current, "discovery", number);
    // Write-ahead reservation charges interrupted launches exactly once.
    if (!reserved)
      await save(
        reserveOutputRecovery(current, {
          ...state(),
          history: [
            ...state().history,
            {
              number,
              contextKey,
              outcome: "running",
              reportFingerprint: state().reportFingerprint,
              candidateIds: [],
            },
          ],
        }),
      );
    const result = await turn("discovery", {
      task: evidence.inputs.task.content,
      context: evidence.inputs.context?.content ?? "",
      clarifications: evidence.clarification.content,
      inputs: state().inputs,
      clarificationHash: state().clarificationHash,
      inputsFingerprint: state().inputsFingerprint,
      snapshotFingerprint: state().repositoryBaseline.contentFingerprint,
      report: {
        limitations: state().report.limitations,
        hypotheses: state().report.hypotheses,
      },
      accumulatedFindings: state().ledger.map(({ finding, version }) => ({
        ...finding,
        version,
      })),
      acceptedDispositions: state().acceptedBatches.map(({ batch }) => ({
        entries: batch.entries.map(({ finding, version }) => ({
          id: finding.id,
          version,
        })),
        dispositions: batch.dispositions,
      })),
    });
    if (result.paused) return current;
    if (result.failure)
      return pause(result.failure, "DISCOVER", result.details, result.settled);
    if ((await inspectInputs()) === null) return current;
    let accepted;
    try {
      accepted = {
        ...acceptDiscovery(state(), result.output),
        correctionFeedback: null,
        outputRecovery: null,
      };
      assertUpdateSize(accepted);
    } catch (cause) {
      if (
        !(cause instanceof AuditWorkflowError) &&
        cause?.code !== "ERR_INVALID_AUDIT_REPORT"
      )
        throw cause;
      return rejectResult("discovery", cause);
    }
    await save(accepted);
    if (state().history.at(-1).outcome === "incomplete")
      return pause("discovery_incomplete", "DISCOVER");
  }
  // Clean discovery remains separate from public completion/publication.
  return current;
}
