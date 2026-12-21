import { isDeepStrictEqual } from "node:util";

import {
  EFFORT_DIAGNOSTIC_CLASS,
  MODEL_CATALOG_INVALID_DIAGNOSTIC,
  MODEL_UNAVAILABLE_DIAGNOSTIC,
  SETTINGS_CAPACITY_DIAGNOSTIC_CLASS,
} from "../agents/index.js";
import { terminateOwnedProcess } from "../platform/index.js";
import { MODEL_CATALOG_RETRY_CODE } from "../state/index.js";
import {
  describeSnapshotRace,
  observeSnapshotRace,
  workspaceChangePause,
} from "../workspace/index.js";

import { RunnerError } from "./input.js";
import { persistHeldWritableLoss } from "./observations.js";

export function stopPending(run) {
  return (
    run?.stopRequest !== null &&
    run?.stopRequest !== undefined &&
    run.stopRequest.reconciledRevision === null
  );
}

export function projectOperatorPause(pause, retainedScratchFailure, revision) {
  const nextAction = retainedScratchFailure?.nextAction;
  if (
    pause?.reason !== "operator_paused" ||
    (nextAction !== "cancel" && nextAction !== "resume-stop")
  )
    return pause;
  return Object.freeze({
    ...pause,
    explanation:
      nextAction === "cancel"
        ? `The operator paused this run. Cancel the open checkpoint at revision ${revision}.`
        : `The operator paused this run. Resume without an action at revision ${revision} to reconcile the pending stop.`,
    nextActions: Object.freeze([]),
  });
}

function stopImmediately(run) {
  return (
    stopPending(run) &&
    run.stopRequest.effectiveTiming !== "after-current-commit"
  );
}

function stopError() {
  return Object.assign(
    new RunnerError("Operator stop requested.", {
      code: "ERR_OPERATOR_STOP_BEFORE_COMMIT",
    }),
    { effectStarted: false },
  );
}

export function restoreOperatorPause(run) {
  const checkpoint = run.pause.operatorResume;
  return Object.freeze({
    pipelineState: Object.freeze({
      ...run.pipelineState,
      workflowState: checkpoint.workflowState,
    }),
    pause: checkpoint.pause,
    activeTurn: checkpoint.activeTurn,
  });
}

function withoutLaunchRecovery(pause) {
  if (pause === null || !Object.hasOwn(pause, "launchRecovery")) return pause;
  const retained = { ...pause };
  delete retained.launchRecovery;
  return retained;
}

export function createStopMonitor({ runId, lease, runStore, publish }) {
  const controller = new AbortController();
  const watcher = new AbortController();
  let closed = false;
  let waiting = false;
  let stopping = null;
  let preEffectRejection = null;
  let writableNoEffectTurn = null;
  let monitoringFailure = null;
  let pendingWrite = Promise.resolve();

  function write(operation) {
    const result = pendingWrite.then(operation);
    pendingWrite = result.catch(() => {});
    return result;
  }

  function rejectBeforeCommit(authorizationId, cause) {
    const diagnosticClass = cause?.failure?.failureClass;
    if (
      typeof authorizationId !== "string" ||
      cause?.effectStarted !== false ||
      diagnosticClass === MODEL_UNAVAILABLE_DIAGNOSTIC
    )
      return;
    preEffectRejection = {
      authorizationId,
      rejection: {
        code: cause.code ?? "ERR_OPERATOR_STOP_BEFORE_COMMIT",
        recoverable: cause.recoverable === true,
        ...([
          MODEL_CATALOG_INVALID_DIAGNOSTIC,
          EFFORT_DIAGNOSTIC_CLASS,
          SETTINGS_CAPACITY_DIAGNOSTIC_CLASS,
        ].includes(diagnosticClass)
          ? { diagnosticClass }
          : {}),
      },
    };
  }

  async function detect(current = null) {
    current ??= await runStore.loadRun(runId);
    if (!(stopImmediately(current) || (waiting && stopPending(current))))
      return current;
    if (stopping === null) {
      if (!controller.signal.aborted) controller.abort(stopError());
      stopping = (async () => {
        const activity = {
          actor: "runner",
          phase: "stop",
          kind: "stopping",
          message: "Operator stop requested; owned execution is stopping.",
        };
        const next = await write(() =>
          runStore.recordStopActivity(lease, activity),
        );
        await publish(activity, next);
        return next;
      })();
    }
    await stopping;
    return current;
  }

  const watching = (async () => {
    let current = await runStore.loadRun(runId);
    while (
      !closed &&
      !(stopImmediately(current) || (waiting && stopPending(current)))
    ) {
      current = await runStore.waitForRunChange(runId, {
        afterRevision: current.revision,
        timeoutMs: 1_000,
        signal: watcher.signal,
      });
    }
    if (!closed) await detect(current);
  })().catch((cause) => {
    if (!closed && !watcher.signal.aborted && !controller.signal.aborted) {
      monitoringFailure = new RunnerError("Operator stop monitoring failed.", {
        cause,
        code: "ERR_STOP_MONITOR_FAILED",
      });
      controller.abort(monitoringFailure);
    }
  });

  return Object.freeze({
    persist: write,
    signal: controller.signal,
    async wait(operation) {
      waiting = true;
      try {
        await detect();
        controller.signal.throwIfAborted();
        return await operation(controller.signal);
      } finally {
        waiting = false;
      }
    },
    get preEffectRejection() {
      return preEffectRejection;
    },
    get writableNoEffectTurn() {
      return writableNoEffectTurn;
    },
    recordWritableNoEffect(turn) {
      writableNoEffectTurn = turn;
    },
    async check() {
      await detect();
      controller.signal.throwIfAborted();
    },
    async invoke(operation, request, reviewProcess) {
      const committing = request.access === "local-commit";
      if (committing) preEffectRejection = null;
      const signal =
        request.signal === undefined
          ? controller.signal
          : AbortSignal.any([request.signal, controller.signal]);
      try {
        await detect();
        controller.signal.throwIfAborted();
        let processRegistration;
        let reviewBinding;
        let reviewScope;
        return await operation({
          ...request,
          signal,
          ...(request.onResource === undefined
            ? {}
            : {
                onResource: (...args) =>
                  write(() => request.onResource(...args)),
              }),
          onProcess: (pid, proof, admission, scope) =>
            write(async () => {
              let binding;
              if (reviewProcess !== undefined) {
                if (pid !== null) {
                  reviewProcess.retired(null);
                  if (scope?.purpose === reviewProcess.purpose) {
                    const current = await runStore.loadRun(runId);
                    binding = {
                      purpose: scope.purpose,
                      turnStartRevision: reviewProcess.turnStartRevision,
                      observationId: current.observations?.attempts.at(-1)?.id,
                      registrationRevision: current.revision + 1,
                    };
                  }
                } else {
                  if (
                    processRegistration != null &&
                    scope !== reviewScope &&
                    (reviewScope !== undefined ||
                      scope?.purpose === reviewProcess.purpose)
                  )
                    throw new RunnerError(
                      "Execution process retirement changed its registration.",
                      { code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE" },
                    );
                  binding = reviewBinding;
                }
              }
              let recorded;
              try {
                recorded = await runStore.recordExecutionProcess(
                  lease,
                  pid,
                  proof,
                  binding,
                );
              } catch (cause) {
                if (pid !== null || processRegistration == null) throw cause;
                recorded = await runStore
                  .confirmStorageProcessClear?.(lease, processRegistration)
                  .catch(() => null);
                if (recorded == null) throw cause;
              }
              if (
                pid === null &&
                binding !== undefined &&
                processRegistration != null &&
                recorded?.executionProcess === null
              )
                reviewProcess.retired(binding);
              reviewBinding = pid === null ? undefined : binding;
              reviewScope = reviewBinding === undefined ? undefined : scope;
              processRegistration = recorded?.executionProcess;
              if (pid !== null && admission?.canRelease() === false)
                return false;
              return recorded;
            }),
        });
      } catch (cause) {
        if (committing) rejectBeforeCommit(request.authorizationId, cause);
        throw cause;
      }
    },
    resetCommitRejection() {
      preEffectRejection = null;
    },
    rejectBeforeCommit,
    async close() {
      closed = true;
      watcher.abort();
      await watching;
      await stopping?.catch(() => {});
      await pendingWrite;
      if (monitoringFailure !== null) throw monitoringFailure;
    },
  });
}

export function hasSubmittedClarificationDrift(run, pause = run.pause) {
  return (
    run.pipelineId === "init" &&
    pause?.reason === "workspace_changed" &&
    pause.code === "ERR_CLARIFICATIONS_CHANGED" &&
    pause.inputResponse !== undefined
  );
}

// A settled native writable loss is terminal, even beneath an operator pause.
// Later configuration drift cannot replace that checkpoint.
export function retainsWritableLoss(pipeline, run) {
  const checkpoint =
    run.pause?.reason === "operator_paused"
      ? run.pause.operatorResume
      : { workflowState: run.pipelineState.workflowState, pause: run.pause };
  return (
    pipeline?.writableTurnLoss === true &&
    checkpoint?.workflowState === "FAILED" &&
    checkpoint.pause?.code === "ERR_NATIVE_WRITABLE_TURN_LOST"
  );
}

export function retainsTerminalFailure(
  run,
  pause = run.pause?.operatorResume?.pause ?? run.pause,
) {
  return (
    pause?.ownershipDiagnostic !== undefined ||
    (run.pipelineId === "plan-execution" &&
      pause?.reviewControlRefusal !== undefined)
  );
}

// Wrap a pipeline-owned checkpoint without losing its underlying blocker.
export function stopSettlement(
  current,
  patch,
  activity,
  configurationFailure = null,
  continuesDeferredBoundary = false,
  configurationSnapshotRace = patch.pause?.snapshotRace,
) {
  if (
    configurationFailure !== null &&
    !retainsTerminalFailure(current, patch.pause) &&
    !hasSubmittedClarificationDrift(current, patch.pause)
  ) {
    patch = {
      ...patch,
      pipelineState: {
        ...patch.pipelineState,
        workflowState: "WAITING_FOR_USER",
      },
      pause: {
        reason: "project_configuration_changed",
        code: "ERR_PROJECT_CONFIGURATION_CHANGED",
        ...(configurationSnapshotRace === undefined
          ? {}
          : { snapshotRace: configurationSnapshotRace }),
      },
      activeTurn: null,
    };
  }
  if (
    !stopPending(current) ||
    (continuesDeferredBoundary && configurationFailure === null)
  )
    return { patch, activity };
  const canceled = current.stopRequest.kind === "cancel_requested";
  return {
    patch: {
      ...patch,
      pipelineState: {
        ...patch.pipelineState,
        workflowState: canceled ? "CANCELED" : "WAITING_FOR_USER",
      },
      pause: {
        reason: canceled ? "operator_canceled" : "operator_paused",
        resumeAction: null,
        operatorResume: {
          workflowState: patch.pipelineState.workflowState,
          pause: canceled ? withoutLaunchRecovery(patch.pause) : patch.pause,
          activeTurn: patch.activeTurn ?? null,
        },
      },
    },
    activity: {
      actor: "runner",
      phase: "stop",
      kind: "reconciled",
      message: canceled
        ? "Operator cancellation reconciled."
        : "Operator pause reconciled.",
    },
  };
}

export function hasPendingCertificate(pipeline, run) {
  return pipeline?.hasPendingCertificate?.(run) === true;
}

// A durable pipeline certificate settles state-only, ahead of configuration,
// workspace and workflow reconciliation; a pending stop wraps it once.
export async function settleCertifiedCheckpoint({
  pipeline,
  lease,
  runStore,
  publish,
  dispatch = null,
}) {
  await runStore.completeCertifiedInventoryChangeRecovery(lease);
  let outcomeActivity;
  const completed = await runStore.settleCheckpoint(
    lease,
    (latest) => {
      const checkpoint = pipeline.certifiedSettlement(latest);
      if (checkpoint === null)
        throw new RunnerError("Certified checkpoint cannot settle.", {
          code: "ERR_INVALID_RUN_TRANSITION",
        });
      const settlement = stopSettlement(
        latest,
        {
          counters: latest.counters,
          hashes: latest.hashes,
          pipelineState: checkpoint.pipelineState,
          pause: checkpoint.pause,
          activeTurn: null,
        },
        checkpoint.activity,
      );
      outcomeActivity = settlement.activity;
      return settlement;
    },
    { validate: pipeline.workflow.validateRun, dispatch },
  );
  await publish(outcomeActivity, completed);
  return completed;
}

function reconciliationRuntime(runtime, initialRun) {
  let current = initialRun;
  let settlement = { kind: "quiescent", commit: null };
  const rejectEffect = () => {
    throw new RunnerError(
      "Stop reconciliation cannot start execution or write artifacts.",
      { code: "ERR_STOP_RECONCILIATION_EFFECT" },
    );
  };
  const update = (patch) => {
    current = Object.freeze({
      ...current,
      ...patch,
      revision: current.revision + 1,
    });
    return current;
  };
  return {
    runtime: Object.freeze({
      ...runtime,
      adapters: Object.freeze(
        Object.fromEntries(
          Object.keys(runtime.adapters).map((role) => [
            role,
            Object.freeze({ probe: rejectEffect, run: rejectEffect }),
          ]),
        ),
      ),
      clarifications: Object.freeze({
        ...runtime.clarifications,
        acceptEdit: rejectEffect,
        appendProductDecision: rejectEffect,
        appendQuestionRound: rejectEffect,
        ensureTranscript: rejectEffect,
        freezeTranscript: rejectEffect,
        openEditor: rejectEffect,
        prepareEdit: rejectEffect,
      }),
      git: Object.freeze({
        ...runtime.git,
        prepareCommit: rejectEffect,
        stagePolishingHandoff: rejectEffect,
      }),
      workspace: Object.freeze({
        ...runtime.workspace,
        reportArtifact: rejectEffect,
      }),
      trustedValidation: Object.freeze({
        ...runtime.trustedValidation,
        execute: rejectEffect,
        preflight: rejectEffect,
        inspectRequirements: rejectEffect,
      }),
      transition: async (patch) => update(patch),
      settleVerifiedCommit: async (patch, { verifiedCommit }) => {
        settlement = { kind: "commit", commit: verifiedCommit };
        return update(patch);
      },
      startAgentTurn: async (activeTurn, { pipelineState } = {}) =>
        update({
          activeTurn,
          ...(pipelineState === undefined ? {} : { pipelineState }),
        }),
      finishAgentTurn: async () => update({ activeTurn: null }),
      recordChildSession: async () => current,
      recordInventoryChangeCertificate: rejectEffect,
      settleCertifiedInventoryChange: rejectEffect,
      writePlan: rejectEffect,
      writeRunArtifact: rejectEffect,
    }),
    current: () => current,
    settlement: () => settlement,
  };
}

export async function reconcileOperatorStop({
  run,
  pipeline,
  lease,
  runStore,
  runtime,
  publish,
  preEffectRejection = null,
  writableNoEffectTurn = null,
  heldWritableTurnLoss,
  configurationFailure = null,
  boundaryFailure = null,
  compatibleWorkspaceState = null,
  migrateAfterRetirement = null,
  validate = pipeline.workflow.validateRun,
  recoverActions,
  cleanupResources = async (run) => run,
  onRetiredProcess = () => {},
  inspectSessionProcesses,
  onRecoveryStage = () => {},
}) {
  onRecoveryStage("state-recovery");
  let current = await runStore.loadRun(run.runId);
  if (!stopPending(current)) return current;
  if (current.preparation != null) {
    current = await runStore.recoverPreparation(lease, (owner, inspect) =>
      terminateOwnedProcess(owner.pid, inspect, { inspectSessionProcesses }),
    );
  }
  if (current.executionProcess !== null) {
    onRecoveryStage("process-recovery");
    const owner = await runStore.inspectExecutionProcess(current.runId);
    await terminateOwnedProcess(
      owner.pid,
      () => runStore.inspectExecutionProcess(current.runId),
      { inspectSessionProcesses },
    );
    onRetiredProcess(current);
    current = await runStore.recordExecutionProcess(lease, null);
  }
  onRecoveryStage("resource-recovery");
  current = await cleanupResources(current);
  onRecoveryStage("state-recovery");
  if (migrateAfterRetirement !== null)
    current = await migrateAfterRetirement(current);
  if (pipeline.writableTurnLoss === true) {
    // The classified loss preceded stop-driven cleanup. Publish it before
    // generic recovery can retire the open attempt without that evidence.
    current = await persistHeldWritableLoss(
      runStore,
      lease,
      current,
      heldWritableTurnLoss,
    );
  }
  // A known boundary failure settles with the stop in one journal event once
  // ownership is quiescent. Ordinary attempts do not retire separately.
  if (boundaryFailure === null && current.pause?.snapshotRace === undefined) {
    if (current.observations?.attempts.at(-1).status === "active")
      current = await runStore.recoverRun(lease);
    const activity = {
      actor: "runner",
      phase: "stop",
      kind: "reconciling",
      message: "Operator stop is reconciling repository and effect state.",
    };
    current = await runStore.recordStopActivity(lease, activity);
    await publish(activity, current);
  }

  onRecoveryStage("checkpoint-continuation");
  const history =
    current.workspacePreparation == null &&
    pipeline.prepareRecovery !== undefined &&
    runStore.loadRunHistory
      ? await runStore.loadRunHistory(current.runId, {
          stream: true,
          includeMigrationProof: true,
        })
      : null;
  // A cancellation can supersede the pause while activity is published.
  // Give recovery the same quiescent checkpoint as its certified history.
  current = history?.run ?? current;
  if (!stopPending(current)) return current;
  // Cancelling a settled pause reconciles its underlying checkpoint so that
  // settlement wraps it once rather than nesting operator checkpoints.
  if (current.pause?.reason === "operator_paused")
    current = { ...current, ...restoreOperatorPause(current) };
  const hasWritableNoEffect =
    (writableNoEffectTurn !== null &&
      isDeepStrictEqual(current.activeTurn, writableNoEffectTurn)) ||
    (history?.hasWritableCatalogRejection === true &&
      isDeepStrictEqual(current.activeTurn, history.run.activeTurn));
  const readOnlyCatalogRejection =
    current.stopRequest.kind === "pause_requested"
      ? (history?.readOnlyCatalogRejection ?? null)
      : null;
  if (history !== null)
    await pipeline.prepareRecovery(
      compatibleWorkspaceState ?? current,
      history,
    );
  const simulated =
    current.workspacePreparation == null
      ? reconciliationRuntime(runtime, current)
      : null;
  let workspaceFailure = boundaryFailure;
  let driftVerified = false;
  let inspectionFailure = null;
  const custom = current.pipelineState.planKind === "custom";
  const submittedDrift = hasSubmittedClarificationDrift(current);
  if (
    !submittedDrift &&
    simulated !== null &&
    runtime.workspace?.kind === "directory"
  ) {
    // Settle saved action records under the held leases before the read-only snapshot.
    await recoverActions?.(current);
    try {
      if (custom)
        await observeSnapshotRace(
          { guard: "stop-reconciliation", checkpoint: "stop-boundary" },
          () => runtime.workspace.snapshot(),
        );
      else await runtime.workspace.snapshot();
    } catch (cause) {
      inspectionFailure = pipeline.inspectionFailure?.(current, cause) ?? null;
      if (
        inspectionFailure === null &&
        !cause?.code?.startsWith("ERR_WORKSPACE_")
      )
        throw cause;
      workspaceFailure ??= cause;
      driftVerified = cause?.code === "ERR_WORKSPACE_DRIFT";
    }
  }
  // Directory turns have no Git effects to reconcile. A saved workspace
  // blocker remains authoritative even if another inspection fails.
  const retainedBlocker =
    pipeline.retainsWorkspaceBlocker?.(current.pause) === true;
  const workspaceBlocked =
    submittedDrift ||
    retainedBlocker ||
    (custom &&
      [
        "workspace_changed",
        "project_configuration_changed",
        "validation_policy_blocked",
      ].includes(current.pause?.reason));
  const pipelineState =
    compatibleWorkspaceState?.pipelineState ?? current.pipelineState;
  // Configuration drift blocks even loss reconciliation. Keep the saved
  // baseline, reservation and accounting for stopSettlement to wrap.
  const configurationBlocksLoss =
    configurationFailure !== null &&
    history?.writableTurnLoss != null &&
    workspaceFailure === null &&
    isDeepStrictEqual(current.activeTurn, history.run.activeTurn);
  let reconciled =
    current.workspacePreparation != null ||
    current.pause?.ownershipDiagnostic !== undefined ||
    workspaceBlocked ||
    configurationBlocksLoss
      ? {
          ...current,
          pipelineState,
          ...(history?.writableTurnLoss != null ? { activeTurn: null } : {}),
        }
      : workspaceFailure === null
        ? await pipeline.workflow.run({
            action: null,
            operatorStop: true,
            operatorStopPreEffectRejection: preEffectRejection,
            operatorStopReadOnlyCatalogRejection: readOnlyCatalogRejection,
            interruptedWritableNoEffect: hasWritableNoEffect,
            run: current,
            settings: current.pipelineState.settings,
            runtime: simulated.runtime,
          })
        : inspectionFailure !== null
          ? { ...current, ...inspectionFailure }
          : {
              ...current,
              pipelineState: {
                ...pipelineState,
                workflowState: "WAITING_FOR_USER",
              },
              pause: custom
                ? workspaceChangePause(workspaceFailure)
                : { reason: "workspace_changed", code: "ERR_WORKSPACE_DRIFT" },
              activeTurn: null,
            };
  reconciled ??= simulated.current();
  if (
    driftVerified &&
    reconciled.pause?.reason === "workspace_changed" &&
    reconciled.pause.snapshotRace !== undefined
  ) {
    reconciled = {
      ...reconciled,
      pause: { ...reconciled.pause, workspaceDriftVerified: true },
    };
  }
  let outcomeActivity;
  const completed = await runStore.settleCheckpoint(
    lease,
    (latest) => {
      // The simulated restatement retry only retires the turn. If cancellation
      // won, keep the certified reservation and retire it without a retry.
      const canceledRestatement =
        latest.stopRequest?.kind === "cancel_requested" &&
        readOnlyCatalogRejection !== null &&
        current.pause === null &&
        reconciled.pause?.code === MODEL_CATALOG_RETRY_CODE;
      // Reconciliation still inspects the workspace and frozen inputs. A
      // drift pause from that inspection cannot replace a saved terminal failure.
      const checkpoint = canceledRestatement
        ? latest
        : retainsTerminalFailure(current)
          ? current
          : reconciled;
      const settlement = stopSettlement(
        latest,
        {
          counters: checkpoint.counters,
          hashes: checkpoint.hashes,
          pipelineState: checkpoint.pipelineState,
          pause: checkpoint.pause,
          activeTurn: canceledRestatement ? null : checkpoint.activeTurn,
        },
        null,
        // A retained workspace blocker, a consumed restatement's published
        // safety stop, including contamination, or a settled native loss
        // keeps precedence over configuration.
        retainedBlocker ||
          pipeline.retainsRestatementStop?.(checkpoint) === true ||
          retainsWritableLoss(pipeline, checkpoint)
          ? null
          : configurationFailure,
        false,
        checkpoint.pause?.snapshotRace ??
          describeSnapshotRace(workspaceFailure)?.snapshotRace,
      );
      outcomeActivity = settlement.activity;
      return {
        ...settlement,
        pipelineStateVersion: compatibleWorkspaceState?.pipelineStateVersion,
        settlement: simulated?.settlement() ?? {
          kind: "quiescent",
          commit: null,
        },
      };
    },
    { validate },
  );
  await publish(outcomeActivity, completed);
  return completed;
}
